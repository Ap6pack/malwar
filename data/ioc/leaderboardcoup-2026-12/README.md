# LeaderboardCoup indicator lists (skills.sh, December 2026)

These two CSVs are **JFrog Security Research's published indicator lists**,
not our own work. They are vendored here because the artifacts they
describe no longer exist and cannot be recovered, so the lists are now the
only durable record of the campaign's shape.

## What the campaign was

On **21 December 2026** JFrog disclosed a campaign it named
*LeaderboardCoup*: roughly **10,025 malicious skills** published to the
skills.sh agent skill directory, delivering a Windows infostealer that
targets browser passwords, cookies and crypto wallets. Install counts were
inflated so the skills reached the directory's Hot and Trending lists.
JFrog's updates ran to 24 December and reported the campaign as "over for
now," with infected machines still infected.

The detail that matters for this project: of the 6,247 skills in the
GitHub wave, the directory's three integrated scanners rated **6,066**
(Gen Agent Trust Hub), **4,212** (Socket) and **3,383** (Snyk) as *Safe*.
The 3,778 skills in the surge.sh wave had no audit result from any
scanner at all. Snyk disputes JFrog's figures for its own ratings and the
two have not been reconciled; both are vendors.

## Provenance

| | |
|---|---|
| Published by | JFrog Security Research |
| Disclosure date | 2026-12-21 (updates through 2026-12-24) |
| Fetched | 2026-12-25 |
| Report | https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/ |

Source URLs:

- `campaign-skills-surge.csv` ←
  `https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv`
- `campaign-skills-github-kit.csv` ←
  `https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv`

Stored **byte-for-byte as published**, so these hashes can be checked
against a re-fetch:

```
92a1388bf989743b7a282b5a1ef117684aa9a741a694a2450e6f02702390e35e  campaign-skills-surge.csv
811786ac25aa4a38f6969e5b161f80e3cf244d2351f1e95c2e507563e03ae289  campaign-skills-github-kit.csv
```

Row counts verify against JFrog's stated figures exactly: **3,778** surge
rows across **33** distinct hosts, **6,247** GitHub rows across **488**
distinct repositories.

## Schema

`campaign-skills-surge.csv` — `host,skill,digest,url`

- `digest` is a per-zip SHA-256; every zip has its own.
- `url` follows `https://<host>/.well-known/skills/<skill>/skill.zip`.

`campaign-skills-github-kit.csv` — `repo,skill,helper_sha256_prefix,repo_status`

- `helper_sha256_prefix` is a short hash of the bundled loader.
  Predominantly `f2fd395d`, with `9a62e8e4` on at least one repo JFrog
  identifies as the same family.
- `repo_status` is JFrog's observation **at their check time**, not now:
  4,603 rows read `helper confirmed`, 1,644 read
  `repo not found (404) when checked`.

## Two warnings before you use these

**The files are CRLF.** Every field parsed from the last column carries a
trailing `\r`. Strip it. An unstripped `url` field makes curl reject every
row as malformed and return status `000`, which reads as "host
unreachable" and is not. This cost two rounds of wrong conclusions on
2026-12-25 before it was caught.

**Do not fetch the URLs.** They pointed at live infostealer droppers. They
are also dead: on 2026-12-25 all **33** surge hosts returned **HTTP 451**
(Unavailable For Legal Reasons) from Surge's own server, serving an
identical 8,241-byte takedown page. There is nothing at the other end but
a notice.

## What we verified ourselves, and what we did not

Checked on 2026-12-25:

- **Surge wave: confirmed dead.** All 33 hosts return HTTP 451. Verified
  directly, after first ruling out our own proxy as the cause (the hosts
  still resolve, and surge.sh is reachable).
- **GitHub wave: not verified.** All 488 repository lookups returned HTTP
  403 because this project's GitHub access is scoped to its own
  repository. That is our restriction, not repo status. Secondary
  reporting says the repos and owner accounts were removed by 22 December,
  and JFrog's own `repo_status` column already recorded 1,644 as 404.
- **No archival recovery.** Four campaign sources sampled against the
  Wayback Machine (two surge paths, two repos): none archived.

## What these lists are good for, and what they are not

They are an **index**, not a **corpus**. They identify a sample if one
ever surfaces, and they record the campaign's naming and distribution
shape. They cannot be used to measure any scanner's recall, because there
is no longer anything to scan. Writing detection rules from JFrog's
published mechanism and then scoring those rules against this campaign
would be circular.

The reason they are vendored rather than merely cited is the timeline:
roughly a quarter of the implicated repositories were already gone when
JFrog checked, and four days after disclosure nothing was recoverable from
any source. That is the argument for
`malwar.crawl.skills_sh`, which collects continuously so that the next
campaign is observable before it is announced rather than after it is
gone.

## Relationship to `data/campaigns.yml`

Deliberately kept separate. `campaigns.yml` holds **our own unverified
name-prefix clusters on ClawHub**, gated behind `published: false`. This
is a **third-party confirmed campaign on a different registry**, with a
different schema and a different evidentiary standard. Merging them would
blur that line.
