set -u; export HOME=/tmp/h; mkdir -p $HOME /tmp/p /tmp/new /tmp/old; cd /tmp/p; echo "node $(node -v) npm $(npm -v) · $(date -u +%FT%TZ)"
tar xzf /work/*.tgz -C /tmp/new; (cd /tmp/old && npm init -y >/dev/null && npm i --silent @aimarket/warden@0.43.5)
echo '{ "mcpServers": { "everything": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything@latest"] } } }' > .mcp.json
npm view @modelcontextprotocol/server-everything dist-tags.latest time.modified; npm view @modelcontextprotocol/server-everything time --json | grep -E '"2\.5\.'
npx -y @modelcontextprotocol/server-everything@latest </dev/null >/dev/null 2>&1   # fill the npm cache so that the 30 s limit is not what is measured
export NODE_OPTIONS="--require /work/mark.cjs"
for v in old new; do rm -f /tmp/started.log; [ $v = old ] && B=/tmp/old/node_modules/@aimarket/warden/dist/mcp-server.js || B=/tmp/new/package/dist/mcp-server.js
 echo "== $v: scan --project"; node $B scan --project; echo "exit $?"; cat /tmp/started.log 2>/dev/null || echo "server code did not run"; done
echo "== new: wrap"; rm -f /tmp/started.log; node /work/client.mjs node /tmp/new/package/dist/mcp-server.js wrap --id everything -- npx -y @modelcontextprotocol/server-everything@latest; cat /tmp/started.log
