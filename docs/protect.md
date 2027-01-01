# Check the package before the server starts

> 🌐 **English** · [Русский](protect.ru.md) · [Español](protect.es.md) · [Français](protect.fr.md) · [中文](protect.zh.md)

*Since 0.45.0.*

`"command": "npx", "args": ["-y", "some-mcp"]` means: run whatever was published under that name last. If the package was taken over an hour ago, its code runs before there is a tool description to read, so a check of the descriptions comes too late. Such a release keeps the package's name, its publisher and often its tool list. What it does not have is age: of 46 npm packages with `mcp` in the name that look taken over, OpenSSF had listed 35 within three days of the malicious release ([data](https://github.com/alexar76/warden/tree/main/docs/evidence/before-start-2026-12-26)).

So before a server starts, WARDEN looks at the release its line would get:

| What WARDEN finds | `scan`, `wrap` | Code |
|---|---|---|
| Published less than three days ago | not started; `wrap` starts the newest release that is old enough | `RELEASE_TOO_NEW`, `RELEASE_HELD_BACK` |
| On today's list of malicious packages | not started; if the line names no version, `wrap` starts the newest release that is old enough and not on the list | `KNOWN_MALICIOUS_PACKAGE`, `RELEASE_HELD_BACK` |
| A launcher's cache on this machine holds a release from that list | not started: it was fetched here and most likely ran | `MALICIOUS_COPY_CACHED` |
| The exact version was taken down | not started | `RELEASE_REMOVED` |
| PyPI has quarantined the project, or npm has put an empty placeholder in place of the package | not started | `RELEASE_QUARANTINED` |
| WARDEN cannot tell which code would start: an option it does not know, a shell line with several launchers, a git repository without a commit | reported, with the reason | `RELEASE_NOT_CHECKED` |
| Nobody has registered the name | reported: whoever registers it decides what you run | `PACKAGE_NOT_FOUND` |
| The registry did not answer | reported; `wrap` starts the release of the last start | `RELEASE_AGE_UNKNOWN`, `RELEASE_REMEMBERED` |

It covers `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run` and `pipx run`, with several packages in one line too. It looks through `env …`, `cmd /c …` and `sh -c "…"`, and follows `npm_config_…` and `UV_…` settings in the entry. A server started from a path or from Docker has no release to look up.

What happens to one line, from its text to the running server:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  L["launch line<br/>npx -y some-mcp"] --> Q["WARDEN looks up the release it would get<br/>npm or PyPI · today's malware list<br/>and the launcher caches on this machine"]
  Q -- "older than 3 days,<br/>on no list" --> S["the server starts"]
  Q -- "younger than 3 days,<br/>or listed as malware" --> O["wrap looks for the newest release that is<br/>old enough and not listed"]
  Q -- "taken down, quarantined,<br/>or a listed copy in the cache" --> X["not started"]
  O -- "found" --> S
  O -- "none, or exact<br/>version in the line" --> X
  S --> T["its tool definitions are read now:<br/>rules, pins, lock file"]
```

`scan` does not look for another release: for it, too new means not started. It names the release to use instead.

## One command: `protect`

```bash
npx -y @aimarket/warden@0.46.1 protect
```

It reads the configs of Claude Code, Claude Desktop, Cursor, VS Code and Windsurf and prints what it would write. Nothing changes until you add `--apply`. This is what it wrote for the reference server on 26 December 2026, when release 2.5.1 was 19 hours old:

```text
  changed  everything
           - @modelcontextprotocol/server-everything@latest
           + --before=2026-12-23T19:02:58Z
           + @modelcontextprotocol/server-everything@2.5.0
           @modelcontextprotocol/server-everything 2.5.1 is 19 hours old, under the limit of 3 days until 2026-12-28; 2.5.0 is 8 days old.
           Its dependencies stay as they were on 2026-12-23.
```

- **The exact release** means a later one does not run until you say so.
- **The date** holds the packages below it. An exact version does not: its dependencies are resolved again on every new machine and after every cache clean. `npx --before` and `uvx --exclude-newer` ignore everything published later, for the whole tree. Installed twice from empty caches, the written lines gave the same packages with the same hashes. The other launchers have no such option for one run, so they get the version only. The date is also left out where npm already waits by itself (`min-release-age` in `.npmrc`): npm 11.11 to 11.15 refuses the two together.
- **Only the launch line changes.** Comments, order and formatting of the file stay. `protect --undo` puts back the lines of the last `--apply`, unless you edited them since; called again, those of the one before. `CONFIG…`, `--project` and `--client` limit it to these files. A file that is read-only or not UTF-8 is left alone and named.

Restart the client afterwards. Later, `protect --update` moves versions and dates forward to the newest release that is old enough.

`protect --wrap --apply` writes `warden-mcp wrap` in front of each server instead. Then the check runs at every start, the newest release that is old enough is taken by itself, and the tool definitions are pinned as well. The first way has nothing between the client and the server; this one keeps itself up to date. The options you give go into the line, and a line with an older WARDEN in it is moved to this version.

| Option | Does |
|---|---|
| `--project`, `--client NAME`, `CONFIG…` | only these files |
| `--min-release-age 7`, `12h` | how long to wait: days or hours |
| `--min-release-age-exclude NAME` | take the newest release of this package at any age; `@scope/*` for a scope |
| `--no-dependency-cutoff` | write no date |
| `--json` | the plan as JSON |

Exit code `0`: done, or nothing to do. `1`: a server should not be started, or a line needs a person, also when the registry did not answer. `2`: a file could not be read or written, or another error.

`scan` and `wrap` take the same `--min-release-age` options; `0` turns the wait off there. For the Claude Code plugin set `WARDEN_MIN_RELEASE_AGE` and `WARDEN_MIN_RELEASE_AGE_EXCLUDE`. With `scan --no-launch`, and so in the GitHub Action, a line without an exact version gets a note instead of a block: nothing is started there, and otherwise every job would fail for three days after each release.

## Without installing anything

[warden.modelmarket.dev/pin](https://warden.modelmarket.dev/pin/) does the same in the browser: paste a config or one launch line and copy it back with exact versions. The part of a config that a README prints will do. Codex keeps its servers in TOML, which the page does not read: paste the launch line. The config stays in the page. Package names go to npm and PyPI, which your launcher asks anyway.

## Today's list of malicious packages

WARDEN ships with a list, and that list is as old as the release. HISTOR rebuilds it every hour from [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) and [Datadog's dataset of malicious packages](https://github.com/DataDog/malicious-software-packages-dataset) and publishes it as [one signed file](https://histor.modelmarket.dev/datasets/malware/). WARDEN downloads it at most every six hours (about 2.4 MB) and keeps a copy in its state directory.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  A["OpenSSF malicious-packages<br/>a match blocks"] --> H["HISTOR rebuilds the list<br/>and signs it, every hour"]
  B["Datadog's dataset<br/>a match is only reported"] --> H
  H --> F["one file, the same bytes for everybody"]
  F -- "at most every 6 hours" --> V["WARDEN checks the signature,<br/>size, SHA-256 and date"]
  V -- "all right" --> U["this list is used"]
  V -- "anything wrong, or no answer" --> P["the last good copy is used,<br/>without one the list in the package"]
```

- Everybody downloads the same bytes, so the server does not learn which packages you run.
- The signature (Ed25519, the key of the HISTOR log), the size and the SHA-256 are checked. A file that is unsigned, altered, older than the one at hand, or missing a large part of the known packages is not used.
- Without it the list in the package is used, and the report says so: `malware list 2026-12-26 (not today's)`. The same goes for a signed list that has not been renewed for three days.
- Datadog's records are in the list since 31 December 2026. Until 30 December the second source was OpenSourceMalware.com, whose terms ask for a licence to pass its records on. When today's list has no records from a source that the list in the package has, the report names it: `(nothing from Datadog)`.

`--no-malware-update` keeps to the list in the package.

## What leaves your machine

The name of each npm and PyPI package goes to the registry it comes from, and one request for the list goes to HISTOR. If `.npmrc`, `uv.toml` or the entry's environment name another registry, WARDEN does not ask the public one about that package. `WARDEN_OFFLINE=1` turns off both requests; `protect` then has nothing to work with and stops.

## Limits

- Waiting helps against what others find in that time. Of those 46 packages nine took two weeks or longer.
- A fix waits too. When a release repairs a hole you are exposed to, name the package in `--min-release-age-exclude`.
- The date holds dependencies, it does not judge them: a package that was already malicious on that day stays in.
- An install that a launcher cached earlier is compared with the list by name and version. Its files and its dependencies are not inspected.
- A package that is old enough and on no list can still be bad. The rules for tool descriptions, the lock file and [the flow guard](flow-guard.md) work after this check, not instead of it.
