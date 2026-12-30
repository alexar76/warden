# Open WebUI checks against the npm release, 2026-12-29

## What goes into npm

The public `@aimarket/warden@0.45.1` archive contains 612 files. The local `npm pack` build at the same
version contains 603. All nine omitted files remain in the repository. They account for 87,365 bytes
before compression.

- `examples/openwebui/docker-compose.yml`
- `scripts/openwebui-live-check.sh`, `scripts/openwebui-turnkey-check.sh`, `scripts/openwebui-local-deploy.sh`
- `scripts/openwebui-live/` with `browser.py`, `client-cdp.mjs`, `drive.py`, `fixtures.mjs` and `mail_tool.py`

The new download helper also stays in the repository. Installing the local archive in an empty directory
added one package. The library import and `warden-mcp openwebui --help` worked. All 109 JavaScript files
under `dist/`, `warden_filter.py` and `warden_guard.py` matched the published bytes. The local archive
was used only for the packaging check. It was never published.

| Archive | SHA-256 |
|---|---|
| npm 0.45.1 | `370b68b1feceaec5fdc2cee62b73bedfd49c908cb67b3043853a591a9f5602d0` |
| Local packaging check | `e06fc58c789f66c4de74f42c445b700bc36f821a2af40273d538d9a2dbeb8a50` |

## What the repository tests

Both runs used OpenWebUI `v0.11.4-slim` in Docker Desktop on macOS, with a scripted model and test tools.
The CLI, gateway and Python adapters came from the npm archive above. The first command selected the
release from the checkout's `package.json`. The second selected the same version explicitly.

```sh
scripts/openwebui-live-check.sh
scripts/openwebui-turnkey-check.sh --warden-version 0.45.1
```

On the first complete run of each stack, S3, L3/L4 and O3 expected a refusal after reading a test key.
The gateway logged `SECRET×1` for the read. The model never saw the raw key, so it made no send request.
Each suite now checks masking on the read and separately tries to send the same synthetic value from the
scripted model's own copy. The second check requires both a `secret` refusal in that chat and zero
corresponding sends at the tool server. These are two assertions per scenario.

## Final Docker runs

| Stack | Native | Legacy | OpenAPI |
|---|---:|---:|---:|
| Preconfigured gateway | 11/11 | 5/5 | 8/8 |
| CLI setup on a fresh instance | 11/11 | 5/5 | 8/8 |

[Individual assertions](checks.tsv) come from the six final JSON reports. Both stacks ran the same
scenarios. The preconfigured stack's gateway build and both adapters matched the extracted npm files
byte for byte. The CLI stack mounted the same npm archive. Its setup installed the Filter and routed
all three servers through the gateway. The test driver added only the guarded mail tool at bootstrap.
The CLI check passed. Undo restored all three direct connections and switched the Filter off.
