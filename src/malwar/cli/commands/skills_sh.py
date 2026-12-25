"""CLI commands for collecting snapshots from the skills.sh directory."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from malwar.crawl.skills_sh.client import SkillsShPolicyError
from malwar.crawl.skills_sh.collector import collect as run_collect
from malwar.crawl.skills_sh.collector import load_snapshot

app = typer.Typer(help="Collect snapshots from the skills.sh directory.")
console = Console()


@app.command("collect")
def collect_command(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Snapshot file. Use .gz to compress."),
    ] = None,
    limit: Annotated[
        int | None,
        typer.Option("--limit", "-n", help="Collect at most N skills (smoke runs)."),
    ] = None,
    interval: Annotated[
        float,
        typer.Option(
            "--interval",
            help="Minimum seconds between requests. Slow by design.",
        ),
    ] = 1.0,
    max_seconds: Annotated[
        float | None,
        typer.Option(
            "--max-seconds",
            help="Stop after roughly this long and resume next run.",
        ),
    ] = None,
    no_resume: Annotated[
        bool,
        typer.Option("--no-resume", help="Re-collect URLs already in the output."),
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Log progress.")] = False,
) -> None:
    """Collect a snapshot of the directory.

    Reads only paths the site's robots.txt permits: the sitemap set for
    discovery, individual skill pages for detail. Refuses to run at all if
    robots.txt cannot be read.

    Records are appended as they are fetched, so an interrupted run leaves
    usable data and the next run resumes from it.
    """
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(levelname)s %(message)s",
    )

    if output is None:
        stamp = datetime.now(UTC).strftime("%Y%m%d")
        output = Path(f"snapshots/skills-sh-{stamp}.jsonl.gz")

    console.print(f"[dim]Collecting to {output}[/dim]")

    try:
        summary = asyncio.run(
            run_collect(
                output,
                limit=limit,
                min_interval=interval,
                resume=not no_resume,
                progress_every=100 if verbose else 0,
                max_seconds=max_seconds,
            )
        )
    except SkillsShPolicyError as exc:
        console.print(f"[red]Refused to collect:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(summary.render())
    if not summary.usable:
        raise typer.Exit(code=1)


@app.command("audits")
def audits_command(
    snapshot: Annotated[Path, typer.Argument(help="Snapshot file to summarize.")],
) -> None:
    """Summarize the published scanner verdicts in a snapshot.

    This reports what the directory *says* about each skill. It is not a
    measurement of scanner accuracy, and it should not be read as one: the
    LeaderboardCoup campaign carried passing verdicts on thousands of
    skills that were delivering an infostealer.
    """
    records = load_snapshot(snapshot)
    if not records:
        console.print("[red]No records in snapshot.[/red]")
        raise typer.Exit(code=1)

    by_scanner: dict[str, dict[str, int]] = {}
    unaudited = 0
    degraded = 0

    for record in records:
        if record.parse_degraded():
            degraded += 1
        if not record.audits:
            unaudited += 1
        for audit in record.audits:
            by_scanner.setdefault(audit.scanner, {})
            by_scanner[audit.scanner][audit.verdict] = (
                by_scanner[audit.scanner].get(audit.verdict, 0) + 1
            )

    table = Table(title=f"Published verdicts across {len(records)} skills")
    table.add_column("Scanner")
    table.add_column("Verdict")
    table.add_column("Count", justify="right")
    for scanner in sorted(by_scanner):
        for verdict, count in sorted(by_scanner[scanner].items()):
            table.add_row(scanner, verdict, str(count))
    console.print(table)

    pct = 100.0 * unaudited / len(records)
    console.print(f"\nSkills with no published audit: {unaudited} ({pct:.1f}%)")
    if degraded:
        console.print(
            f"[yellow]{degraded} records failed to parse cleanly; "
            f"treat these counts as incomplete.[/yellow]"
        )
