import { afterEach, describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { baselineCheck, fetchBaseline, parseBaseline, readBaseline, BASELINE_TYPE, HISTOR_LOG_DID } from '../src/histor-baseline.js';
import { canonicalizeRfc8785 } from '../src/jcs.js';
import { mtlToolSetDigest } from '../src/mtl.js';
import { toTable } from '../src/scan-report.js';
import { parseScanArgs, runScan } from '../src/scan.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
function tmp() { const d = mkdtempSync(join(tmpdir(), 'warden-baseline-')); dirs.push(d); return d; }

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function didOf(key: KeyObject): string {
  let n = BigInt('0x' + Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from((key.export({ format: 'jwk' }) as { x: string }).x, 'base64url')]).toString('hex')), out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  return `did:key:z${out}`;
}
const pair = generateKeyPairSync('ed25519'), did = didOf(pair.publicKey);
const tools = [{ name: 'get_job', description: 'Fetch a job.', inputSchema: { type: 'object' } }];
const [now, old, handshake] = [mtlToolSetDigest(tools), mtlToolSetDigest([{ ...tools[0]!, description: 'Old.' }]), mtlToolSetDigest([])];
const ROW = { endpoint: 'https://jobs.example.org/mcp', id: '0123456789abcdef', name: 'org.example/jobs', toolSetDigest: now, toolCount: 1,
  firstPinned: '2026-09-23T10:00:00Z', unchangedSince: '2026-11-02T10:00:00Z', lastObserved: '2026-12-23T10:00:00Z', changes: 2,
  earlier: [old], otherRevision: handshake };

function file(rows: object[] = [ROW], over: Record<string, unknown> = {}, tamper: (header: string, rows: string) => string = (h, r) => `${h}\n${r}`) {
  const body = rows.map(r => JSON.stringify(r) + '\n').join('');
  const header: Record<string, unknown> = { type: BASELINE_TYPE, log: did, createdAt: '2026-12-24T04:40:00Z', rows: rows.length,
    rowsBytes: Buffer.byteLength(body), rowsSha256: createHash('sha256').update(body).digest('hex'), ...over };
  const value = sign(null, Buffer.from(canonicalizeRfc8785(header)), pair.privateKey).toString('base64url');
  return gzipSync(tamper(JSON.stringify({ ...header, signature: { alg: 'Ed25519', value } }), body));
}

describe('HISTOR baseline: verified before it answers', () => {
  it('answers in the words of /api/v1/check', () => {
    const b = parseBaseline(file(), did);
    const ask = (toolSetDigest?: string, endpoint = ROW.endpoint) => baselineCheck(b, { endpoint, toolSetDigest }, 'https://histor.example').match;
    expect([ask(now), ask(old), ask(handshake), ask('sha256-x'), ask(), ask(now, 'https://nowhere.example/mcp')])
      .toEqual(['same', 'previously-observed', 'same-other-revision', 'different', 'no-digest', 'not-in-baseline']);
    expect(baselineCheck(b, {}, 'https://histor.example').match).toBe('not-in-baseline');
    expect(baselineCheck(b, { endpoint: ROW.endpoint, toolSetDigest: now }, 'https://histor.example')).toMatchObject({
      checkedAt: '2026-12-24T04:40:00Z', target: { page: 'https://histor.example/s/0123456789abcdef' }, observed: { unchangedSince: ROW.unchangedSince } });
  });

  it('refuses anything the log did not sign', () => {
    const cases: Array<[Buffer, RegExp]> = [
      [file([ROW], {}, (h, r) => `${h}\n${r.replace('"changes":2', '"changes":0')}`), /not the ones its header signs/],
      [file([ROW], {}, (h, r) => `${h}\n${r}${r}`), /not the ones its header signs/],
      [file([ROW], {}, (h, r) => `${h.replace('2026-12-24', '2026-12-25')}\n${r}`), /not signed by/],
      [file([ROW], { type: 'histor.dataset/v1' }), /not signed by/],
      [file([ROW], { log: HISTOR_LOG_DID }), /not signed by/],
      [file([ROW], {}, (h, r) => `${h.replace(/"signature".*$/, '"signature":null}')}\n${r}`), /not signed by/],
      [file([ROW], {}, () => 'no header'), /no header/],
      [file([ROW], {}, () => 'null\n'), /not signed by/],
      [Buffer.from('not gzip'), /readable gzip/],
    ];
    for (const [bytes, why] of cases) expect(() => parseBaseline(bytes, did)).toThrow(why);
    expect(() => parseBaseline(file())).toThrow(/not signed by did:key:z6Mko1/); // signed, but not by the public log
    for (const bad of ['did:web:x', 'did:key:z6Mk0', 'did:key:z6Mk', `did:key:z${'z'.repeat(80)}`]) expect(() => parseBaseline(file(), bad)).toThrow(/did:key/);
  });

  it('downloads once a day, never goes back to an older file, and keeps what it has when the download fails', async () => {
    const cache = join(tmp(), 'state', 'b.gz');
    const at = (day: string) => () => new Date(`${day}T05:00:00Z`);
    let serve: () => Response = () => new Response(file());
    const asked: string[] = [];
    const fetchImpl = (async (url: unknown, init?: RequestInit) => { asked.push(`${init?.method ?? 'GET'} ${String(url)} ${init?.body ?? ''}`); return serve(); }) as typeof fetch;
    const get = (day: string) => fetchBaseline('https://histor.example', cache, { did, fetchImpl, now: at(day) });
    expect((await get('2026-12-24')).createdAt).toBe('2026-12-24T04:40:00Z');
    await get('2026-12-24');
    expect(asked).toEqual(['GET https://histor.example/datasets/baseline/histor-baseline.jsonl.gz ']);
    const kept = readFileSync(cache);
    serve = () => new Response(file([ROW], { createdAt: '2026-12-01T04:40:00Z' }));
    expect((await get('2026-12-26')).createdAt).toBe('2026-12-24T04:40:00Z');
    serve = () => new Response('gone', { status: 503 });
    expect((await get('2026-12-26')).createdAt).toBe('2026-12-24T04:40:00Z');
    expect(readFileSync(cache)).toEqual(kept);
    serve = () => new Response(file([ROW], { createdAt: '2026-12-26T04:40:00Z' }));
    expect((await get('2026-12-26')).createdAt).toBe('2026-12-26T04:40:00Z');
    expect((await readBaseline(cache, did)).createdAt).toBe('2026-12-26T04:40:00Z');

    const none = (impl: typeof fetch) => fetchBaseline('https://histor.example', join(tmp(), 'b.gz'), { did, fetchImpl: impl });
    await expect(none((async () => new Response('', { status: 404 })) as typeof fetch)).rejects.toThrow(/HTTP 404/);
    await expect(none((async () => { throw new Error('offline'); }) as typeof fetch)).rejects.toThrow(/could not be fetched \(offline\)/);
    // A cache that cannot be written costs the next scan a download, not this scan its answer.
    writeFileSync(join(tmp(), 'plain'), '');
    const blocked = join(dirs.at(-1)!, 'plain', 'b.gz');
    serve = () => new Response(file());
    expect((await fetchBaseline('https://histor.example', blocked, { did, fetchImpl })).rows.size).toBe(1);
    expect(existsSync(blocked)).toBe(false);
  });
});

describe('scan with a baseline', () => {
  const setup = () => {
    const dir = tmp(), cfg = join(dir, 'c.json'), base = join(dir, 'b.gz');
    writeFileSync(cfg, JSON.stringify({ mcpServers: {
      jobs: { type: 'http', url: 'https://jobs.example.org/mcp?api_key=SECRET123' }, other: { type: 'http', url: 'https://other.example.org/mcp' },
      priv: { type: 'http', url: 'http://10.0.0.5/mcp' }, pkg: { command: 'npx', args: ['-y', 'some-mcp'] } } }));
    writeFileSync(base, file([ROW, { ...ROW, endpoint: 'npm:some-mcp', toolSetDigest: old, earlier: undefined }]));
    return { dir, cfg, base, flags: [cfg, '--histor-key', did, '--state-dir', join(dir, 's')] };
  };
  const by = (r: Awaited<ReturnType<typeof runScan>>) => Object.fromEntries(r.servers.map(s => [s.key, s]));

  it('--histor-baseline FILE compares without any request', async () => {
    const { flags, base, dir } = setup();
    const historFetch = (async () => { throw new Error('a request was made'); }) as typeof fetch;
    const report = await runScan(await parseScanArgs([...flags, '--histor-baseline', base], {}), { fetch: async () => ({ tools }), historFetch });
    const s = by(report);
    expect(s.jobs!.histor).toMatchObject({ match: 'same', baselineOf: '2026-12-24T04:40:00Z', unchangedSince: ROW.unchangedSince });
    expect(s.jobs!.findings.filter(f => f.gate === 'histor')).toEqual([]);
    expect(s.other!.histor).toMatchObject({ match: 'not-in-baseline' });
    expect(s.priv!.histor).toEqual({ notSent: 'private address' });
    expect(s.pkg!.histor!.match).toBe('different');
    const f = s.pkg!.findings.find(x => x.code === 'HISTOR_UNSEEN_TOOLSET')!;
    expect(f).toMatchObject({ advisory: true, severity: 'medium' });
    expect(f.message).toMatch(/baseline of 2026-12-24 records another tool set for this package \(1 tool, unchanged since 2026-11-02\)/);
    expect(s.pkg!.allow).toBe(true);
    expect(report.historWatch).toBeUndefined(); // that link would name the servers
    expect(report.historAvailable).toBeUndefined();
    const table = toTable(report, dir, false);
    expect(table).toMatch(/histor: same since 2026-11-02 \(baseline of 2026-12-24\)/);
    expect(table).toMatch(/histor: not-in-baseline \(baseline of 2026-12-24\)/);
  });

  it('--histor-offline asks for the one public file and nothing else; a failed download is said per server', async () => {
    const { flags } = setup();
    const asked: string[] = [];
    const historFetch = (async (url: unknown, init?: RequestInit) => { asked.push(`${String(url)} ${JSON.stringify(init?.body ?? null)}`); return new Response(file()); }) as typeof fetch;
    const at = () => new Date('2026-12-24T06:00:00Z');
    const run = async (extra: string[], impl = historFetch) => by(await runScan(await parseScanArgs([...flags, '--histor-offline', ...extra], {}), { fetch: async () => ({ tools }), historFetch: impl, now: at }));
    expect((await run(['--histor-url', 'https://histor.example'])).jobs!.histor!.match).toBe('same');
    expect(asked).toEqual(['https://histor.example/datasets/baseline/histor-baseline.jsonl.gz null']);
    const failed = await run(['--state-dir', join(tmp(), 'empty')], (async () => new Response('', { status: 500 })) as typeof fetch);
    expect(failed.jobs!.histor).toEqual({ error: 'HISTOR answered HTTP 500 for the baseline' });
    expect(failed.jobs!.allow).toBe(true);
  });

  it('a file the user named must be a good one, and flags that name servers to the log are refused beside it', async () => {
    const { flags, cfg, base } = setup();
    writeFileSync(base, 'broken');
    await expect(runScan(await parseScanArgs([...flags, '--histor-baseline', base], {}), { fetch: async () => ({ tools }) })).rejects.toThrow(/readable gzip/);
    await expect(parseScanArgs([cfg, '--histor', '--histor-offline'], {})).rejects.toThrow(/Choose one/);
    await expect(parseScanArgs([cfg, '--histor-contribute', '--histor-baseline', base], {})).rejects.toThrow(/Choose one/);
    await expect(parseScanArgs([cfg, '--histor-offline', '--histor-baseline', base], {})).rejects.toThrow(/alternatives/);
    await expect(parseScanArgs([cfg, '--histor-key', did], {})).rejects.toThrow(/needs/);
    expect((await parseScanArgs([cfg, '--histor-url', 'https://histor.example'], {})).histor).toBe(true);
    expect((await parseScanArgs([cfg, '--histor-offline', '--histor-url', 'https://histor.example'], {})).histor).toBe(false);
  });
});
