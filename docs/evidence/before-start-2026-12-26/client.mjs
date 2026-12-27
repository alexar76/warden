// A minimal MCP client: start the command, initialize, list tools, print what came back.
import { spawn } from 'node:child_process';
const [command, ...args] = process.argv.slice(2), t0 = Date.now();
const p = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
let out = '', err = '', step = 0;
const send = m => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
const end = text => { console.log(`${text} (${((Date.now() - t0) / 1000).toFixed(1)} s)`); for (const l of err.split('\n').filter(l => /^warden:/.test(l))) console.log('   ' + l.slice(0, 420)); p.kill(); setTimeout(() => process.exit(0), 200); };
setTimeout(() => end('TIMEOUT ' + err.slice(-600)), 100_000).unref?.();
p.stderr.on('data', d => { err += d; });
p.on('exit', c => { if (step < 3) end(`EXIT ${c} ${out.slice(0, 700)} ${err.slice(-500)}`); });
p.stdout.on('data', d => { out += d; for (const l of out.split('\n').slice(0, -1)) { let m; try { m = JSON.parse(l); } catch { continue; }
  if (m.id === 1 && step === 0) { step = 1; if (m.error) { step = 3; return end('REFUSED ' + m.error.message.slice(0, 600)); } send({ method: 'notifications/initialized' }); send({ id: 2, method: 'tools/list' }); }
  if (m.id === 2 && step === 1) { step = 3; end(m.error ? 'REFUSED ' + m.error.message.slice(0, 600) : `TOOLS ${m.result.tools.length} ${m.result.tools.map(t => t.name).slice(0, 5).join(', ')}`); } } });
send({ id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'check', version: '1' } } });
