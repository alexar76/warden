set -u; export HOME=/tmp/h; mkdir -p $HOME /tmp/p; cd /tmp/p
echo "node $(node -v) npm $(npm -v)"
npm i -g --ignore-scripts --no-audit --no-fund --prefix /tmp/g /work/*.tgz 2>&1 | tail -1; export PATH=/tmp/g/bin:$PATH
cat > .mcp.json <<'J'
{ "mcpServers": {
  "memory": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"] },
  "everything": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything@latest"] },
  "missing": { "command": "npx", "args": ["-y", "mcp-server-nobody-registered-this-20261226"] }
} }
J
echo "== protect --apply"; warden-mcp protect .mcp.json --apply; echo "exit $?"; grep args .mcp.json
echo "== scan of the pinned config, servers started"; warden-mcp scan .mcp.json --no-color 2>&1 | head -40
tree() { cat $1/_npx/*/package-lock.json | node -e 'const l=JSON.parse(require("fs").readFileSync(0));console.log(Object.keys(l.packages).length+" packages "+require("crypto").createHash("sha256").update(JSON.stringify(Object.entries(l.packages).map(([k,v])=>[k,v.version,v.integrity]))).digest("hex").slice(0,16))'; }
LINE=$(node -p 'JSON.parse(require("fs").readFileSync(".mcp.json")).mcpServers.memory.args.join(" ")')
for i in 1 2; do echo "== fresh install $i: npx $LINE"; npm_config_cache=/tmp/c$i node /work/client.mjs npx $LINE; tree /tmp/c$i; done
echo "== wrap of the unpinned line"; node /work/client.mjs warden-mcp wrap --id memory -- npx -y @modelcontextprotocol/server-memory
echo "== wrap again, registries unreachable"; echo "127.0.0.1 registry.npmjs.org histor.modelmarket.dev pypi.org" >> /etc/hosts
node /work/client.mjs warden-mcp wrap --id memory -- npx -y @modelcontextprotocol/server-memory
