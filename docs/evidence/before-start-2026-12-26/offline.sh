set -u; export HOME=/tmp/h; mkdir -p $HOME /tmp/p /tmp/g; cd /tmp/p; tar xzf /work/*.tgz -C /tmp/g
[ "$1" = 11 ] && npm i -g --no-audit --no-fund npm@11 2>&1 | tail -1
echo "node $(node -v) npm $(npm -v)"
W="node /tmp/g/package/dist/mcp-server.js"
echo "== wrap"; node /work/client.mjs $W wrap --id memory -- npx -y @modelcontextprotocol/server-memory | cut -c1-300 | grep -v child
cat $HOME/.npm/_npx/*/package-lock.json | node -e 'const l=JSON.parse(require("fs").readFileSync(0));console.log(Object.keys(l.packages).length+" packages "+require("crypto").createHash("sha256").update(JSON.stringify(Object.entries(l.packages).map(([k,v])=>[k,v.version,v.integrity]))).digest("hex").slice(0,16))'
echo "== wrap again, registries unreachable"; echo "127.0.0.1 registry.npmjs.org histor.modelmarket.dev pypi.org" >> /etc/hosts
node /work/client.mjs $W wrap --id memory -- npx -y @modelcontextprotocol/server-memory | cut -c1-300 | grep -v child
