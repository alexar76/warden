set -u; export HOME=/tmp/h; mkdir -p $HOME /tmp/p; cd /tmp/p
pip install -q --root-user-action=ignore uv 2>&1 | tail -1; echo "node $(node -v 2>&1) $(uv --version 2>&1)"
mkdir -p /tmp/g && tar xzf /work/*.tgz -C /tmp/g; w() { node /tmp/g/package/dist/mcp-server.js "$@"; }
cat > .mcp.json <<'J'
{ "mcpServers": {
  "fetch": { "command": "uvx", "args": ["mcp-server-fetch"] },
  "time": { "command": "uvx", "args": ["--from", "mcp-server-time", "mcp-server-time", "--local-timezone", "UTC"] }
} }
J
echo "== protect --apply"; w protect .mcp.json --apply; echo "exit $?"; grep args .mcp.json
for k in fetch time; do LINE=$(node -p "JSON.parse(require('fs').readFileSync('.mcp.json')).mcpServers.$k.args.join(' ')")
 for i in 1 2; do echo "== fresh install $i: uvx $LINE"; UV_CACHE_DIR=/tmp/u$k$i node /work/client.mjs uvx $LINE; ls -d /tmp/u$k$i/archive-v*/*/lib/python*/site-packages/*.dist-info 2>/dev/null | xargs -n1 basename | sort | sha256sum | cut -c1-16; ls /tmp/u$k$i/wheels-v*/pypi 2>/dev/null | wc -l; done; done
echo "== wrap of the unpinned line"; node /work/client.mjs node /tmp/g/package/dist/mcp-server.js wrap --id fetch -- uvx mcp-server-fetch
echo "== wrap again, registries unreachable"; echo "127.0.0.1 registry.npmjs.org histor.modelmarket.dev pypi.org files.pythonhosted.org" >> /etc/hosts
node /work/client.mjs node /tmp/g/package/dist/mcp-server.js wrap --id fetch -- uvx mcp-server-fetch
