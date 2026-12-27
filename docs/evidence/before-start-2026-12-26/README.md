# Check the package before the server starts: measurements of 26 December 2026

## How long until a malicious release is on a public list

`time_to_record.py` takes the npm packages with `mcp` in their name from WARDEN's list of that day (294; the run was
capped at 500), asks [OSV](https://osv.dev) for the OpenSSF record of each and npm for the publication times, and
subtracts: first malicious release → first import of a record. Rows: `time-to-record.json`.

| Packages with more than three other releases (46) | Listed within |
|---|---|
| 29 | 1 day |
| 34 | 2 days |
| 35 | 3 days |
| 37 | 7 days |

The nine others took from 14 to 247 days. "More than three other releases" stands for "an existing package that somebody
took over"; no package was looked at by hand. 118 names had no usable npm record (no OpenSSF record, no times, or gone
from the registry). The date of a record is not the date the release was pulled: npm often pulls it earlier. All of it
describes attacks that were found.

## What a wait costs

Of 998 packages drawn at random from the npm and PyPI servers in HISTOR's daily file, the newest release was younger
than three days for 4.6 % (26 December 2026).

## protect and wrap on real packages, in gVisor

One CPU, 1.5 GB, `runsc`, the package built from this source and not yet published (it still called itself 0.44.0).
Scripts: `npm.sh`, `uv.sh`, `offline.sh`, with `client.mjs` as the MCP client. Transcripts: the `.txt` files.

| | npm 10.9.9 | npm 11.21.3 | uv 0.14.0 |
|---|---|---|---|
| Two installs of the written line from empty caches | same 9 packages, same hashes | – | same 46 (`fetch`) and 31 (`time`) packages |
| `wrap`, first start | 13.2 s | 11.7 s | 11.6 s |
| `wrap` with the registries unreachable | 4.0 s | 3.7 s | 4.2 s |

`npm-first-run.txt` shows 73.8 s for the last row: npx asked the registry again and again before it ran the copy it had.
`wrap` now passes `--prefer-offline` when the registry did not answer; `npm-10-offline.txt` and `npm-11-offline.txt`
are the runs after that change. In `npm-first-run.txt` one server also did not install within the 30 seconds `scan`
gives it; the message now says so.

## The same config line before and after 0.45.0

`before-after.sh` scans one unpinned line with WARDEN 0.43.5 from npm and with this source, while `mark.cjs`, loaded into
every Node process, notes when code of the server's package first runs. The newest release was 19 hours old
(2026-12-25 23:47 UTC). 0.43.5 started it and answered allow; 0.45.0 blocked it and the code did not run; `wrap` started
2.5.0. Transcript: `before-after.txt`.

## How far an exact version drifts in a month

`drift.py` takes the version of 18 servers that was newest on 26 November and resolves it as of eleven dates, three days
apart (npm 11.19.1 `--before`, uv 0.14.0 `--exclude-newer`; nothing installed). Nine servers had another set of packages
on every date, four had ten sets, `@playwright/mcp` and `chrome-devtools-mcp` one. Rows: `drift.json`. The servers were
chosen by hand from well-known ones; they are not a sample. Two resolutions of one date from empty caches gave the same
result (three servers).

## Do the launchers keep to a release age by themselves?

`age-npm.sh`, `age-npm2.sh`, `age-uv.sh`; output in `age-settings.txt`.

| Setting | Result |
|---|---|
| `min-release-age=3` in `.npmrc`, npx of npm 10.9.9 | ignored without a message, the 19-hour-old 2.5.1 ran |
| the same, npx of npm 11.19.1 | 2.5.0 |
| `--before`, `@latest`, npm 10.9.9 on Node 22 | 1.0.0: the newest release whose `engines` accept Node 22 |
| `--before` with `@2.5.0`, same machine | 2.5.0 |
| `exclude-newer = "30 days"` in `~/.config/uv/uv.toml`, uvx 0.14.0 | kept: `mcp-server-time` 2026.11.18 instead of 2026.12.25 |

## Launch lines in READMEs

`readme-launch-lines.json`: 1,800 packages (900 npm, 900 PyPI, seed 20261226) from the servers in HISTOR's daily file.
1,248 READMEs show a launch line for their own package; 1,211 of them name no exact version, 9 do in some lines, 28 in all.

The malware list answered 404 in these runs, because the hourly job was not installed yet; the list in the package was
used, and the transcripts say so.
