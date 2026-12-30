import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { legacyPinToolsHash, pinToolsHash, serverIdentityHash } from './pinning.js';
import { diffToolDefinitions, hintMoves, hintsMovedAlone, type HintMove } from './review-diff.js';
import { displaySafe } from './sanitize.js';
import { signPin, validApprovalShape, type ApproverSigner } from './approver.js';
import { skillDigest, validSkillEntry, type SkillLockEntry } from './scan-skills.js';
import type { McpServerRef, PinStore, PinnedServer, RulesetRef, ToolDef } from './types.js';

/**
 * `warden.lock.json` — reviewed tool definitions committed next to the MCP config.
 *
 * The lock is the pull-request form of a pin. Whoever adds or changes a server
 * runs `scan --update-lock`; the diff of this file is what reviewers read — the
 * tool descriptions that will reach the model, not just the command line. CI then
 * runs `scan --lock` and fails when the config starts a server the lock does not
 * know, starts it differently, or the server now advertises different tools.
 *
 * Stored entries are ordinary {@link PinnedServer} records (plus the MTL/1 digest
 * HISTOR keys tool sets by), so the same {@link PinningGate} decides drift for
 * `wrap` and for `scan`.
 */
export const LOCK_VERSION = 1;

export interface LockEntry extends PinnedServer {
  /** MTL/1 digest (HISTOR's key); absent when the set has no MTL/1 form. */
  mtlDigest?: string;
}

export interface LockFile {
  lockfileVersion: number;
  generatedBy: string;
  ruleset: RulesetRef;
  servers: Record<string, LockEntry>;
  /**
   * Reviewed agent skills (scan-skills.ts). Absent in a lock written before skills were read:
   * then no skill is compared, and `--update-lock` adds the section.
   */
  skills?: Record<string, SkillLockEntry>;
}

export class LockStore implements PinStore {
  readonly entries: Map<string, LockEntry>;
  constructor(entries: Record<string, LockEntry> = {}) { this.entries = new Map(Object.entries(entries)); }
  async getPin(id: string): Promise<PinnedServer | undefined> { return this.entries.get(id); }
  async putPin(): Promise<void> { /* the lock changes only through --update-lock */ }
}

function validEntry(id: string, e: unknown): e is LockEntry {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return false;
  const p = e as LockEntry;
  return p.serverId === id && typeof p.toolsHash === 'string' && /^(?:rfc8785:)?[a-f0-9]{64}$/.test(p.toolsHash) &&
    typeof p.approvedAt === 'string' && Array.isArray(p.toolNames) && p.toolNames.every(n => typeof n === 'string') &&
    (p.approvalMode === undefined || ['operator', 'automatic'].includes(p.approvalMode)) &&
    (p.identityHash === undefined || /^[a-f0-9]{64}$/.test(p.identityHash)) &&
    (p.tools === undefined || Array.isArray(p.tools)) && validApprovalShape(p.approval);
}

/**
 * Why an entry's hash is not the hash of the text beside it, or undefined when it is.
 *
 * The header of this file says what a lock is for: reviewers read the `tools` text. Nothing
 * tied that text to `toolsHash`, and only the hash is compared with what a server serves. A
 * change to the hash lines alone left the reviewed descriptions as they were and made `scan
 * --lock` pass, and the interceptor answer "unchanged", for a different tool set. A hand
 * edit or a bad merge does the same by accident. An entry without `tools` has no text to
 * check and is left alone.
 */
function entryMismatch(entry: LockEntry): string | undefined {
  if (entry.tools === undefined) return undefined;
  const tools = entry.tools as ToolDef[];
  if (tools.some(t => !t || typeof t !== 'object' || Array.isArray(t) || typeof t.name !== 'string')) return '"tools" holds something that is not a tool';
  const names = tools.map(t => t.name).sort(), listed = [...entry.toolNames].sort();
  if (names.length !== listed.length || names.some((n, i) => n !== listed[i])) return '"toolNames" is not the list of names in "tools"';
  let hash: string | undefined;
  try { hash = entry.toolsHashVersion === 2 ? pinToolsHash(tools) : legacyPinToolsHash(tools); }
  catch { hash = undefined; }
  if (hash === undefined) return entry.toolsHashVersion === 2 ? '"tools" cannot be hashed' : undefined;
  return hash === entry.toolsHash ? undefined : '"toolsHash" is not the hash of "tools"';
}

const EDITED = 'the lock was edited by hand or merged badly; run `scan --update-lock` and review the diff';

/** Read a lock. A missing file is an empty lock; a malformed one is an error, never "empty". */
export async function readLock(path: string): Promise<LockFile | undefined> {
  if (!existsSync(path)) return undefined;
  let raw: unknown;
  try { raw = JSON.parse(await readFile(path, 'utf8')); }
  catch (err) { throw new Error(`${path}: not JSON (${err instanceof Error ? err.message : String(err)})`); }
  const lock = raw as LockFile;
  if (!lock || typeof lock !== 'object' || lock.lockfileVersion !== LOCK_VERSION || !lock.servers || typeof lock.servers !== 'object' || Array.isArray(lock.servers)) {
    throw new Error(`${path}: not a WARDEN lock file (lockfileVersion ${LOCK_VERSION})`);
  }
  for (const [id, entry] of Object.entries(lock.servers)) {
    if (!validEntry(id, entry)) throw new Error(`${path}: entry ${displaySafe(JSON.stringify(id), 140)} is malformed; refusing to read the lock as partly empty`);
    const mismatch = entryMismatch(entry);
    if (mismatch) throw new Error(`${path}: entry ${displaySafe(JSON.stringify(id), 140)}: ${mismatch}; ${EDITED}`);
  }
  if (lock.skills !== undefined) {
    if (!lock.skills || typeof lock.skills !== 'object' || Array.isArray(lock.skills)) throw new Error(`${path}: "skills" is not an object; refusing to read the lock as partly empty`);
    for (const [id, entry] of Object.entries(lock.skills)) {
      if (!validSkillEntry(id, entry)) throw new Error(`${path}: skill entry ${displaySafe(JSON.stringify(id), 140)} is malformed; refusing to read the lock as partly empty`);
      if (skillDigest(entry.files) !== entry.digest) throw new Error(`${path}: skill entry ${displaySafe(JSON.stringify(id), 140)}: "digest" is not the digest of "files"; ${EDITED}`);
    }
  }
  return lock;
}

/** Recursively sort object keys so the committed file diffs line by line, not reorder by reorder. */
export function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) out[key] = sortKeys((value as Record<string, unknown>)[key]);
    return out;
  }
  return value;
}

export function lockEntryFor(server: McpServerRef, tools: ToolDef[], mtlDigest: string | undefined, previous: LockEntry | undefined, now: string,
  signer?: ApproverSigner): LockEntry {
  const toolsHash = pinToolsHash(tools), identityHash = serverIdentityHash(server);
  const unchanged = previous && previous.toolsHash === toolsHash && previous.identityHash === identityHash;
  const sorted = [...tools].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const entry: LockEntry = {
    serverId: server.id,
    toolsHash, toolsHashVersion: 2, identityHash, approvalMode: "operator",
    // An unchanged entry keeps its date, so re-running --update-lock produces no diff.
    approvedAt: unchanged ? previous.approvedAt : now,
    toolNames: sorted.map(t => t.name),
    tools: structuredClone(sorted),
    ...(mtlDigest ? { mtlDigest } : {}),
  };
  // A new signer signs; without one, an unchanged entry keeps the approval it had (same statement, still valid).
  if (signer) return signPin(entry, signer);
  return unchanged && previous.approval ? { ...entry, approval: previous.approval } : entry;
}

export async function writeLock(path: string, lock: LockFile): Promise<void> {
  const text = JSON.stringify(sortKeys(lock), null, 2) + '\n';
  // Pretty, sorted and atomic: the lock is read in a diff, and a failed write keeps the old one.
  await mkdir(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.tmp`;
  try { await writeFile(temp, text, { mode: 0o644 }); await rename(temp, path); }
  finally { await unlink(temp).catch(() => {}); }
}

export interface ToolChange { tool: string; kind: 'added' | 'removed' | 'changed'; before?: ToolDef; after?: ToolDef; hints?: HintMove[]; hintsAlone?: boolean;
  /** Every changed value is one an SDK writes around a definition, with no new text (review-diff.ts, Generated). Still a change. */
  generatedOnly?: boolean }

/** What changed between the reviewed tools and the ones served now, tool by tool. */
export function diffTools(before: readonly ToolDef[] | undefined, after: readonly ToolDef[]): ToolChange[] {
  const old = new Map((before ?? []).map(t => [t.name, t])), now = new Map(after.map(t => [t.name, t]));
  const names = [...new Set([...old.keys(), ...now.keys()])].sort();
  const changes: ToolChange[] = [];
  for (const name of names) {
    const a = old.get(name), b = now.get(name);
    if (!a && b) changes.push({ tool: name, kind: 'added', after: b });
    else if (a && !b) changes.push({ tool: name, kind: 'removed', before: a });
    else if (a && b && pinToolsHash([a]) !== pinToolsHash([b])) {
      const hints = hintMoves(a, b);
      const generatedOnly = diffToolDefinitions([a], [b]).generatedOnly === 1;
      changes.push({ tool: name, kind: 'changed', before: a, after: b, ...(hints.length ? { hints, hintsAlone: hintsMovedAlone(a, b) } : {}),
        ...(generatedOnly ? { generatedOnly } : {}) });
    }
  }
  return changes;
}
