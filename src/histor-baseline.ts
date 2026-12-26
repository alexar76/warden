/**
 * HISTOR's signed baseline (`histor.baseline/v1`): the comparison `scan --histor` asks the log for, made on
 * this machine. Everybody downloads the same file, so HISTOR does not learn which servers a user or a company
 * runs; `--histor-baseline FILE` needs no network at all.
 *
 * The file is gzip JSON Lines (https://histor.modelmarket.dev/datasets/baseline/): line 1 is a header signed with
 * the log's key (Ed25519 over RFC 8785) that carries the size and SHA-256 of every byte after it; then one line per
 * server or package. Nothing is read from it before both the signature and the hash hold.
 */
import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { canonicalizeRfc8785 } from './jcs.js';
import { HistorError, type HistorCheck, type HistorOptions, type HistorQuery } from './histor.js';

export const BASELINE_TYPE = 'histor.baseline/v1';
export const BASELINE_PATH = '/datasets/baseline/histor-baseline.jsonl.gz';
/** The key of the public log. A private instance signs with its own (`--histor-key`). */
export const HISTOR_LOG_DID = 'did:key:z6Mko1qrqDuDGZmbYanhUTadkRZ5JUWPfY7mUnZVcjPaVc3u';
const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 256 * 1024 * 1024;
/** A new file is written once a day; a cached copy younger than this is not asked about again. */
export const BASELINE_FRESH_MS = 24 * 60 * 60 * 1000;

export interface BaselineRow {
  endpoint: string; id: string; name: string; toolSetDigest: string; toolCount?: number;
  firstPinned?: string; unchangedSince?: string; lastObserved?: string; changes?: number;
  /** Other sets HISTOR read there before, newest first. */
  earlier?: string[];
  /** The set listed after `initialize`, where the log holds another one for MCP 2026-07-28. */
  otherRevision?: string;
}

export interface HistorBaseline { createdAt: string; rows: Map<string, BaselineRow> }

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** The Ed25519 key of a `did:key:z6Mk…`. */
function ed25519FromDid(did: string): Buffer {
  const text = did.startsWith('did:key:z') ? did.slice('did:key:z'.length) : '';
  let n = 0n;
  for (const ch of text) {
    const at = B58.indexOf(ch);
    if (at < 0 || text.length > 60) throw new HistorError('not an Ed25519 did:key');
    n = n * 58n + BigInt(at);
  }
  const bytes = Buffer.from(n.toString(16).padStart(68, '0'), 'hex');
  if (bytes.length !== 34 || bytes[0] !== 0xed || bytes[1] !== 0x01) throw new HistorError('not an Ed25519 did:key');
  return bytes.subarray(2);
}

function historPublicKey(did: string): KeyObject {
  return createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: ed25519FromDid(did).toString('base64url') } });
}

function verifyEnvelope(document: Record<string, unknown>, key: KeyObject): boolean {
  const { signature, ...body } = document;
  try {
    return verify(null, Buffer.from(canonicalizeRfc8785(body), 'utf8'), key,
      Buffer.from(String((signature as { value?: unknown })?.value), 'base64url'));
  } catch { return false; }
}

/** Verify HISTOR's RFC 8785 envelope using the caller's pinned issuer key. */
export function verifyHistorDocument(document: Record<string, unknown>, did: string): boolean {
  return verifyEnvelope(document, historPublicKey(did));
}

/** Verify the file and index it by endpoint; throws {@link HistorError} on anything the log did not sign. */
export function parseBaseline(file: Uint8Array, did: string = HISTOR_LOG_DID): HistorBaseline {
  const key = historPublicKey(did);
  let data: Buffer;
  try { data = gunzipSync(file, { maxOutputLength: MAX_UNPACKED_BYTES }); }
  catch { throw new HistorError('the baseline is not a readable gzip file'); }
  const nl = data.indexOf(10);
  let header: Record<string, unknown>;
  try { header = JSON.parse(data.subarray(0, nl < 0 ? 0 : nl).toString('utf8')) as Record<string, unknown>; }
  catch { throw new HistorError('the baseline has no header'); }
  if (header?.type !== BASELINE_TYPE || header.log !== did || !verifyEnvelope(header, key))
    throw new HistorError(`the baseline is not signed by ${did}`);
  const rest = data.subarray(nl + 1);
  if (rest.length !== header.rowsBytes || createHash('sha256').update(rest).digest('hex') !== header.rowsSha256)
    throw new HistorError('the baseline rows are not the ones its header signs');
  const rows = new Map<string, BaselineRow>();
  for (const line of rest.toString('utf8').split('\n')) {
    if (!line) continue;
    const row = JSON.parse(line) as BaselineRow;
    rows.set(row.endpoint, row);
  }
  return { createdAt: String(header.createdAt), rows };
}

/** The comparison, in the shape and words of `/api/v1/check`, plus `not-in-baseline` for a server the file lacks. */
export function baselineCheck(baseline: HistorBaseline, query: HistorQuery, base: string): HistorCheck {
  const row = baseline.rows.get(query.endpoint ?? query.package ?? '');
  if (!row) return { match: 'not-in-baseline', checkedAt: baseline.createdAt };
  const digest = query.toolSetDigest;
  const match = !digest ? 'no-digest' : digest === row.toolSetDigest ? 'same' : row.earlier?.includes(digest) ? 'previously-observed'
    : digest === row.otherRevision ? 'same-other-revision' : 'different';
  return {
    match, checkedAt: baseline.createdAt,
    target: { id: row.id, name: row.name, endpoint: row.endpoint, page: new URL(`/s/${row.id}`, base).toString(), listed: true },
    observed: { toolSetDigest: row.toolSetDigest, toolCount: row.toolCount, firstPinned: row.firstPinned,
      unchangedSince: row.unchangedSince, lastObserved: row.lastObserved, changes: row.changes },
  };
}

/** `--histor-baseline FILE`: a file somebody already fetched; no network. */
export async function readBaseline(path: string, did?: string): Promise<HistorBaseline> {
  return parseBaseline(await readFile(path), did);
}

/**
 * `--histor-offline`: today's file from *base*, kept in *cache*. The request names no server. A cached copy is used
 * without asking while it is younger than a day, and whenever the download fails or offers an older file than the
 * cached one (an old file still carries a good signature, so it must not replace a newer one).
 */
export async function fetchBaseline(base: string, cache: string, opts: HistorOptions & { did?: string; now?: () => Date } = {}): Promise<HistorBaseline> {
  let kept: HistorBaseline | undefined;
  try { kept = await readBaseline(cache, opts.did); } catch { /* none yet, or not one this key signed */ }
  const now = (opts.now ?? (() => new Date()))().getTime();
  if (kept && now - Date.parse(kept.createdAt) < BASELINE_FRESH_MS) return kept;
  try {
    const res = await (opts.fetchImpl ?? fetch)(new URL(BASELINE_PATH, base), {
      signal: AbortSignal.timeout(Math.max(opts.timeoutMs ?? 0, 60_000)), redirect: 'error',
      headers: { accept: 'application/gzip', 'user-agent': opts.userAgent ?? 'warden-scan' },
    });
    if (!res.ok) throw new HistorError(`HISTOR answered HTTP ${res.status} for the baseline`);
    const file = await readBytes(res, MAX_FILE_BYTES);
    const fresh = parseBaseline(file, opts.did);
    if (kept && Date.parse(fresh.createdAt) < Date.parse(kept.createdAt)) return kept;
    await store(cache, file);
    return fresh;
  } catch (err) {
    if (kept) return kept;
    throw err instanceof HistorError ? err : new HistorError(`the HISTOR baseline could not be fetched (${err instanceof Error ? err.message : String(err)})`);
  }
}

async function readBytes(res: Response, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of (res.body ?? []) as unknown as AsyncIterable<Uint8Array>) {
    total += chunk.byteLength;
    if (total > limit) throw new HistorError(`the baseline exceeds ${limit} bytes`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/** Written beside and renamed, so a scan running next to this one never reads half a file; a full disk only costs the cache. */
async function store(path: string, file: Buffer): Promise<void> {
  const partial = `${path}.${process.pid}.partial`;
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(partial, file, { mode: 0o600 });
    await rename(partial, path);
  } catch { await rm(partial, { force: true }).catch(() => {}); }
}
