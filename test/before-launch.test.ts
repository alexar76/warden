import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { exitCode, parseScanArgs, runScan } from '../src/scan.js';
import { toJson, toSarif, toTable } from '../src/scan-report.js';
import { sessionStart } from '../src/claude-hook.js';
import { McpClientError } from '../src/mcp-client.js';
import { npmDoc, registry, type FakeNpm } from './helpers/registry.js';

// scan and wrap from end to end, with an `npx` that writes down what it was asked to start. What matters is what is
// NOT in that file: a release WARDEN stopped was never handed to the launcher.
const here = fileURLToPath(new URL('.', import.meta.url)), fixture = join(here, 'fixtures/wrap-server.mjs');
const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

const age = (days: number) => days + (Date.parse('2026-12-26T12:00:00Z') - Date.now()) / 86_400_000; // the helper counts from its own NOW
const packages = (): Record<string, FakeNpm> => ({
  'fixture-steady': { versions: { '1.0.0': age(200), '1.1.0': age(40) } }, 'fixture-hot': { versions: { '1.0.0': age(200), '1.1.0': age(40), '1.2.0': age(1) } },
  'fixture-only': { versions: { '0.0.1': age(1) } }, 'fixture-gone': { versions: { '1.0.0': age(200) }, gone: { '1.0.1': age(4) } } });

function world(servers: Record<string, string[]>) {
  const dir = mkdtempSync(join(tmpdir(), 'warden-before-')), bin = join(dir, 'bin'), log = join(dir, 'started.txt');
  dirs.push(dir);
  mkdirSync(bin);
  writeFileSync(join(dir, 'fixture.json'), '{}');
  writeFileSync(join(bin, 'npx'), `#!/bin/sh\necho "$*" >> '${log}'\nexec '${process.execPath}' '${fixture}'\n`);
  chmodSync(join(bin, 'npx'), 0o755);
  const env = { PATH: `${bin}${delimiter}${process.env.PATH}`, WARDEN_FIXTURE_CONFIG: join(dir, 'fixture.json'), WARDEN_FIXTURE_PID: join(dir, 'pid') };
  writeFileSync(join(dir, '.mcp.json'), JSON.stringify({ mcpServers: Object.fromEntries(Object.entries(servers).map(([k, args]) => [k, { command: 'npx', args, env }])) }));
  return { dir, env, started: () => existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').sort() : [] };
}

describe('scan: the package is checked before the server starts', () => {
  it('starts what is old enough, and hands nothing else to the launcher', async () => {
    const w = world({ steady: ['-y', 'fixture-steady'], hot: ['-y', 'fixture-hot'], only: ['-y', 'fixture-only'], gone: ['-y', 'fixture-gone@1.0.1'] }), net = registry(packages());
    const opts = await parseScanArgs(['--project', '--cwd', w.dir, '--state-dir', join(w.dir, 'state'), '--no-color', '--timeout', '10000'], {});
    const r = await runScan(opts, { lookupFetch: net.fetchImpl });
    const by = Object.fromEntries(r.servers.map(s => [s.key, s]));
    expect(Object.fromEntries(r.servers.map(s => [s.key, s.status]))).toEqual({ steady: 'scanned', hot: 'blocked-at-launch', only: 'blocked-at-launch', gone: 'blocked-at-launch' });
    expect(w.started()).toEqual(['-y fixture-steady']);
    expect(exitCode(r, opts)).toBe(1);
    expect(by.hot!.release).toEqual([expect.objectContaining({ package: 'npm:fixture-hot', version: '1.2.0', state: 'too-new', use: '1.1.0' })]);
    const table = toTable(r, w.dir, false);
    expect(table).toContain('Use fixture-hot@1.1.0');
    expect(table).toContain('warden-mcp protect');
    expect(JSON.parse(toJson(r)).minReleaseAgeHours).toBe(72);
    expect(JSON.stringify(toSarif(r, w.dir))).toContain('RELEASE_TOO_NEW');
    // The list was asked for as one file; no address carries a package name except the package's own registry.
    expect(net.asked.filter(u => !u.startsWith('https://registry.npmjs.org/fixture-'))).toEqual(['https://histor.modelmarket.dev/datasets/malware/warden-malware-list.gz']);
  }, 30_000);

  it('--no-launch: an exact version that is too new blocks, a line without one gets a note', async () => {
    const run = async (spec: string, ...extra: string[]) => {
      const w = world({ hot: ['-y', spec] }), net = registry(packages());
      const opts = await parseScanArgs(['--project', '--cwd', w.dir, '--state-dir', join(w.dir, 'state'), '--no-launch', '--no-malware-update', ...extra], {});
      const s = (await runScan(opts, { lookupFetch: net.fetchImpl })).servers[0]!, f = s.findings.find(x => x.code === 'RELEASE_TOO_NEW');
      return [s.status, net.asked.length, ...(f ? [f.severity, !!f.advisory] : [])];
    };
    expect(await run('fixture-hot@1.2.0')).toEqual(['blocked-at-launch', 1, 'high', false]);
    // Nothing is started here, and which release this line gets is decided later: a note.
    expect(await run('fixture-hot')).toEqual(['launch-only', 1, 'high', true]);
    expect(await run('fixture-hot@1.2.0', '--min-release-age', '12h')).toEqual(['launch-only', 1]);
    expect(await run('fixture-hot@1.2.0', '--min-release-age-exclude', 'fixture-hot')).toEqual(['launch-only', 1]);
    expect(await run('fixture-hot@1.2.0', '--min-release-age', '0')).toEqual(['launch-only', 0]);
  });

  it('says that a first install may be what took too long', async () => {
    const w = world({ steady: ['-y', 'fixture-steady'] }), net = registry(packages());
    const opts = await parseScanArgs(['--project', '--cwd', w.dir, '--state-dir', join(w.dir, 'state'), '--no-malware-update'], {});
    const r = await runScan(opts, { lookupFetch: net.fetchImpl, fetch: async () => { throw new McpClientError('timeout', 'no answer within 30000 ms'); } });
    expect(r.servers[0]!.error).toBe('the package was not installed and answering within 30 s. A first install can take longer: run the scan again, or give it --timeout 120000. no answer within 30000 ms');
  });

  it('the Claude Code session check names the way out, and takes its limits from the environment', async () => {
    const run = async (env: NodeJS.ProcessEnv) => {
      const w = world({ hot: ['-y', 'fixture-hot'] }), net = registry(packages());
      const out = await sessionStart({ session_id: 's', cwd: w.dir }, { WARDEN_STATE_DIR: join(w.dir, 'state'), ...env }, { discovery: { home: join(w.dir, 'home') }, lookupFetch: net.fetchImpl }) as any;
      return [out.systemMessage, w.started().length];
    };
    expect(await run({})).toEqual([expect.stringMatching(/1 blocked \(hot\).*warden-mcp protect --client claude-code$/), 0]);
    expect(await run({ WARDEN_MIN_RELEASE_AGE_EXCLUDE: 'other, fixture-hot' })).toEqual([expect.not.stringContaining('protect'), 1]);
    expect(await run({ WARDEN_MIN_RELEASE_AGE: '12h' })).toEqual([expect.not.stringContaining('protect'), 1]);
    // A typing error costs the setting, not the check.
    expect(await run({ WARDEN_MIN_RELEASE_AGE: '3 days' })).toEqual([expect.stringMatching(/1 blocked.*WARDEN_MIN_RELEASE_AGE=3 days was not used .*; the limit is 3 days\.$/), 0]);
  }, 30_000);
});

describe('wrap: the checked release is the one that starts', () => {
  const run = (w: ReturnType<typeof world>, args: string[], flags: string[] = []) => new Promise<{ replies: any[]; stderr: string }>((done, fail) => {
    const file = join(w.dir, 'registry.json');
    writeFileSync(file, JSON.stringify(Object.fromEntries(Object.entries(packages()).map(([n, p]) => [`https://registry.npmjs.org/${n}`, npmDoc(n, p)]))));
    const child = spawn(process.execPath, ['--import', join(here, 'fixtures/registry-preload.mjs'), join(here, '../dist/mcp-server.js'), 'wrap', '--id', 'x', '--state-dir', join(w.dir, 'state'), ...flags, '--', 'npx', ...args],
      { cwd: w.dir, env: { ...process.env, ...w.env, HOME: w.dir, WARDEN_OFFLINE: '', WARDEN_FIXTURE_REGISTRY: file } });
    const timer = setTimeout(() => { child.kill('SIGKILL'); fail(new Error(`no answer: ${out}\n${stderr}`)); }, 10_000);
    let out = '', stderr = '';
    child.stderr.on('data', d => { stderr += d; });
    child.stdout.on('data', d => {
      out += d;
      const replies = out.split('\n').filter(Boolean).flatMap(l => { try { return [JSON.parse(l)]; } catch { return []; } }).filter(m => m.id !== undefined && !m.method);
      const end = () => { clearTimeout(timer); child.on('close', () => done({ replies, stderr })); child.stdin.end(); };
      if (replies[0]?.error) return end(); // a blocked server answers `initialize` with the reason and nothing follows
      if (replies.length === 1) child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
      if (replies.length === 2) end();
    });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) + '\n');
  });

  it('starts the newest release that is old enough instead of the newest one', async () => {
    const w = world({}), { replies, stderr } = await run(w, ['-y', 'fixture-hot', '--flag']);
    expect(w.started()).toEqual([expect.stringMatching(/^-y --before=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ fixture-hot@1\.1\.0 --flag$/)]);
    expect(replies[1].result.tools.length).toBeGreaterThan(0);
    expect(stderr).toMatch(/newest release 1\.2\.0 was published 24 hours ago/);
  }, 30_000);

  it('starts nothing when no release is old enough, and tells the client why', async () => {
    const w = world({}), { replies } = await run(w, ['-y', 'fixture-only']);
    expect(w.started()).toEqual([]);
    expect(JSON.stringify(replies)).toContain('RELEASE_TOO_NEW');
  }, 30_000);

  it('--audit-only starts the configured line and says what it would have started', async () => {
    const w = world({}), { stderr } = await run(w, ['-y', 'fixture-hot'], ['--audit-only']);
    expect(w.started()).toEqual(['-y fixture-hot']);
    expect(stderr).toContain('would start fixture-hot@1.1.0');
  }, 30_000);
});
