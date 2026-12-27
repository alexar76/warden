export HOME=/tmp/h; mkdir -p $HOME; cd $HOME; echo "node $(node -v) npm $(npm -v)"; D=$(date -u -d '3 days ago' +%FT%TZ)
ran() { cat $1/_npx/*/node_modules/@modelcontextprotocol/server-everything/package.json 2>/dev/null | grep '"version"' || echo "  nothing installed"; }
echo "== --before, @2.5.0"; npm_config_cache=/tmp/c npx -y --before=$D @modelcontextprotocol/server-everything@2.5.0 </dev/null >/tmp/o 2>&1; ran /tmp/c
echo "== --before, @latest, once more"; npm_config_cache=/tmp/d npx -y --before=$D @modelcontextprotocol/server-everything@latest </dev/null >/tmp/o 2>&1; ran /tmp/d; head -5 /tmp/o
echo "== no --before, @latest"; npm_config_cache=/tmp/e npx -y @modelcontextprotocol/server-everything@latest </dev/null >/tmp/o 2>&1; ran /tmp/e; head -5 /tmp/o
