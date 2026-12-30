#!/usr/bin/env bash
# Fetch one exact release for the CLI, Docker gateway and Python adapters.
# Run from the repository root with a fresh work directory as the first argument.
set -euo pipefail
version="${2:-$(node -p "require('./package.json').version")}"
if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "Expected --warden-version X.Y.Z, got $version" >&2
  exit 2
fi

cd "${1:?missing work directory}"
echo "Checking published @aimarket/warden@$version"
npm pack --ignore-scripts --registry=https://registry.npmjs.org --loglevel=error "@aimarket/warden@$version" >/dev/null
mv "aimarket-warden-$version.tgz" warden.tgz
tar -xzf warden.tgz package/package.json package/dist package/integrations/openwebui
node - "$version" <<'JS'
const fs = require('node:fs');
const pkg = require('./package/package.json');
if (pkg.name !== '@aimarket/warden' || pkg.version !== process.argv[2]) {
  throw new Error(`Unexpected npm package ${pkg.name}@${pkg.version}`);
}
for (const file of ['dist/mcp-server.js', 'integrations/openwebui/warden_filter.py', 'integrations/openwebui/warden_guard.py']) {
  if (!fs.statSync('package/' + file).isFile()) throw new Error(`Missing release file: ${file}`);
}
console.log('warden.tgz SHA-256', require('node:crypto').createHash('sha256').update(fs.readFileSync('warden.tgz')).digest('hex'));
JS
