#!/usr/bin/env bash
# The step behind action.yml. Inputs arrive as environment variables, never spliced into the
# script, so a workflow input cannot become shell code.
set -euo pipefail

fail() { echo "::error title=WARDEN::$1"; exit 2; }
[[ "${WARDEN_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$ ]] || fail "version must look like 1.2.3 or 1.2.3-prerelease"
[[ "${WARDEN_FAIL_ON:-high}" =~ ^(info|low|medium|high|critical)$ ]] || fail "fail-on must be info, low, medium, high or critical"
command -v node >/dev/null || fail "WARDEN needs Node 20 or later on the runner (actions/setup-node)"
major="$(node -p 'process.versions.node.split(".")[0]')"
(( major >= 20 )) || fail "WARDEN needs Node 20 or later; the runner has $(node --version)"

tmp="${RUNNER_TEMP:-$(mktemp -d)}"
summary="$tmp/warden-summary.md"
report="$tmp/warden-report.json"
args=(scan --no-color --markdown "$summary" --json-file "$report" --fail-on "${WARDEN_FAIL_ON:-high}")

configs=()
if [[ -n "${WARDEN_CONFIG:-}" ]]; then
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
    [[ -n "$line" ]] && configs+=("$line")
  done <<< "$WARDEN_CONFIG"
fi
if (( ${#configs[@]} == 0 )); then args+=(--project); fi
[[ "${WARDEN_LAUNCH_STDIO:-false}" == "true" ]] || args+=(--no-launch)
[[ "${WARDEN_PUBLIC_ONLY:-true}" == "true" ]] && args+=(--public-only)
[[ "${WARDEN_HISTOR:-false}" == "true" ]] && args+=(--histor)
[[ "${WARDEN_MIN_RELEASE_AGE:-3}" =~ ^[0-9]{1,4}[dh]?$ ]] || fail "min-release-age must be a whole number of days (3) or hours (12h)"
# WARDEN before 0.45.0 does not look at release ages and refuses the options.
minor="${WARDEN_VERSION#0.}"
if [[ "$WARDEN_VERSION" != 0.* ]] || (( ${minor%%.*} >= 45 )); then
  args+=(--min-release-age "${WARDEN_MIN_RELEASE_AGE:-3}")
  while IFS= read -r name; do
    name="${name//[[:space:]]/}"
    [[ -z "$name" ]] || args+=(--min-release-age-exclude "$name")
  done <<< "${WARDEN_MIN_RELEASE_AGE_EXCLUDE:-}"
fi
# A lock that is not there used to be skipped without a word, so a pull request that deleted
# the lock was compared with nothing and the job stayed green. With require-lock the step
# fails instead; without it the summary says the comparison did not happen.
[[ "${WARDEN_REQUIRE_LOCK:-false}" =~ ^(true|false)$ ]] || fail "require-lock must be true or false"
if [[ -n "${WARDEN_LOCK:-}" ]]; then
  if [[ -f "$WARDEN_LOCK" ]]; then
    args+=(--lock "$WARDEN_LOCK")
  elif [[ "${WARDEN_REQUIRE_LOCK:-false}" == "true" ]]; then
    fail "the lock file is missing and require-lock is on: no server was compared with reviewed definitions. Restore it, or run warden-mcp scan --lock FILE --update-lock and commit the result."
  else
    echo "::notice title=WARDEN::No lock file found, so servers were not compared with reviewed definitions. Commit one (warden-mcp scan --lock FILE --update-lock) and set require-lock: true."
  fi
elif [[ "${WARDEN_REQUIRE_LOCK:-false}" == "true" ]]; then
  fail "require-lock is on and the lock input is empty"
fi
sarif=""
if [[ -n "${WARDEN_SARIF:-}" ]]; then sarif="$WARDEN_SARIF"; args+=(--sarif "$sarif"); fi
if [[ -n "${WARDEN_CLASSIFIER_URL_INPUT:-}" || -n "${WARDEN_CLASSIFIER_MODEL_INPUT:-}" ]]; then
  [[ -n "${WARDEN_CLASSIFIER_URL_INPUT:-}" && -n "${WARDEN_CLASSIFIER_MODEL_INPUT:-}" ]] || fail "classifier-url and classifier-model go together"
  args+=(--classifier-url "$WARDEN_CLASSIFIER_URL_INPUT" --classifier-model "$WARDEN_CLASSIFIER_MODEL_INPUT")
  [[ "${WARDEN_CLASSIFIER_BLOCKS:-false}" == "true" ]] && args+=(--classifier-blocks)
fi

# WARDEN_BIN runs a local build instead of the registry package (used by WARDEN's own tests).
if [[ -n "${WARDEN_BIN:-}" ]]; then cmd=(node "$WARDEN_BIN"); else cmd=(npx --yes "@aimarket/warden@$WARDEN_VERSION"); fi

set +e
"${cmd[@]}" "${args[@]}" ${configs[@]+"${configs[@]}"}
code=$?
set -e

[[ -f "$summary" && -n "${GITHUB_STEP_SUMMARY:-}" ]] && cat "$summary" >> "$GITHUB_STEP_SUMMARY"
blocked=0; servers=0; skills_blocked=0
if [[ -f "$report" ]]; then
  skills_blocked="$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String((r.skillSummary||{}).blocked||0))' "$report")"
  blocked="$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(r.summary.blocked))' "$report")"
  servers="$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(r.summary.servers))' "$report")"
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  { echo "blocked=$blocked"; echo "servers=$servers"; [[ -n "$sarif" && -f "$sarif" ]] && echo "sarif=$sarif" || echo "sarif="; } >> "$GITHUB_OUTPUT"
fi
if (( code == 1 )); then
  if (( skills_blocked > 0 )); then echo "::error title=WARDEN::$blocked MCP server(s) and $skills_blocked agent skill(s) blocked. See the job summary."
  else echo "::error title=WARDEN::$blocked MCP server(s) blocked. See the job summary."; fi
fi
exit "$code"
