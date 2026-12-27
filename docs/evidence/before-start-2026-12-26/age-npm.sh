export HOME=/tmp/h; mkdir -p $HOME; cd $HOME; echo "node $(node -v) npm $(npm -v) · $(date -u +%FT%TZ)"
ran() { cat $1/_npx/*/node_modules/@modelcontextprotocol/server-everything/package.json 2>/dev/null | grep '"version"' || echo "  nothing installed"; }
echo "min-release-age=3" > .npmrc
echo "== .npmrc min-release-age=3, @latest"; npm_config_cache=/tmp/a npx -y @modelcontextprotocol/server-everything@latest </dev/null >/tmp/o 2>&1; echo "exit $?"; ran /tmp/a; grep -iE "min-release|unknown|ETARGET" /tmp/o | head -3
rm .npmrc
echo "== --before three days ago, @latest"; npm_config_cache=/tmp/b npx -y --before=$(date -u -d '3 days ago' +%FT%TZ) @modelcontextprotocol/server-everything@latest </dev/null >/tmp/o 2>&1; echo "exit $?"; ran /tmp/b
