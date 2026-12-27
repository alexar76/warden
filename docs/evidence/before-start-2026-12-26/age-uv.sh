export HOME=/tmp/h; mkdir -p $HOME/.config/uv; cd $HOME; pip install -q uv 2>/dev/null; uv --version; date -u +%FT%TZ
v() { find /tmp/$1/archive-v* -name 'mcp_server_time-*.dist-info' | sed 's/.*mcp_server_time-/  mcp-server-time /;s/.dist-info//' | sort -u; }
echo "== no setting"; UV_CACHE_DIR=/tmp/a uvx mcp-server-time --help >/dev/null 2>&1; echo "exit $?"; v a
echo 'exclude-newer = "30 days"' > .config/uv/uv.toml
echo '== ~/.config/uv/uv.toml: exclude-newer = "30 days"'; UV_CACHE_DIR=/tmp/b uvx mcp-server-time --help >/dev/null 2>&1; echo "exit $?"; v b
rm .config/uv/uv.toml
echo "== snippet of the article"
for day in 2026-11-26 2026-12-11 2026-12-26; do
  echo "mcp-server-fetch==2026.11.18" |
    uv pip compile -q --no-header --no-annotate --exclude-newer "${day}T12:00:00Z" - | cksum
done
