import { createHash, randomUUID } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, readdirSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { DEFAULT_HISTOR_URL, HISTOR_RESPONSE_BYTES, readBounded } from './histor.js';
import { TOOL_SET_DIGEST_SPEC, type PerToolValue } from './tool-set-digest.js';

const CALL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CHANGE_ID = /^[1-9][0-9]{0,15}$/;

export interface CallDefinition {
  profile: typeof TOOL_SET_DIGEST_SPEC;
  toolSetDigest?: string;
  contract: PerToolValue;
  extras: PerToolValue | null;
}

type Event =
  | { stage: 'requested'; server: string; tool: string; endpointDigest?: string }
  | { stage: 'definition'; definition: CallDefinition; staticRuleset: { version: string; digest: string } }
  | { stage: 'decision'; decision: 'allow' | 'deny' | 'ask'; mode: string; reason?: string; wouldRefuse?: string;
      resolution?: 'approved' | 'policy' | 'audit'; policyRevision?: string; approvalRequestId?: string }
  | { stage: 'approval'; outcome: 'granted' | 'declined'; source: 'platform_adapter' }
  | { stage: 'not_forwarded'; reason: 'definition_unavailable' | 'tool_not_exposed' | 'decision_error' | 'mask_scope' | 'guard_error' }
  | { stage: 'forwarding' }
  | { stage: 'upstream_response'; outcome: 'result' | 'tool_error' | 'http_error'; httpStatus?: number }
  | { stage: 'withheld'; reason: 'result_screen' | 'guard_error' }
  | { stage: 'response_written'; outcome: 'result' | 'tool_error' | 'http_error' }
  | { stage: 'outcome_unknown'; reason: 'no_upstream_response' | 'unreadable_response' | 'stream_ended' | 'stream_error' };

type Entry = Event & { type: 'warden-mcp-call-trace/1'; callId: string; at: string };
export interface CallTrace { id: string; record(event: Event): void }

export function isCallId(id: string): boolean { return CALL_ID.test(id); }
export function isChangeId(id: string): boolean { return CHANGE_ID.test(id) && Number.isSafeInteger(Number(id)); }

/** Match a HISTOR endpoint locally. A configured URL with credentials, fragments or query values is ineligible. */
export function traceEndpointDigest(value: string): string | undefined {
  let url: URL;
  try { url = new URL(value); } catch { return undefined; }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return undefined;
  return createHash('sha256').update(url.href).digest('hex');
}

export class GatewayCallTraces {
  private readonly dir: string;

  constructor(stateDir: string, private readonly reportError: (message: string) => void = () => {}) {
    this.dir = join(stateDir, 'gateway', 'call-traces');
  }

  begin(server: string, tool: string, endpoint: string): CallTrace {
    const id = randomUUID();
    const record = (event: Event) => this.record(id, event);
    const endpointDigest = traceEndpointDigest(endpoint);
    record({ stage: 'requested', server, tool, ...(endpointDigest ? { endpointDigest } : {}) });
    return { id, record };
  }

  record(id: string, event: Event): void {
    if (!isCallId(id)) return;
    try {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      const entry: Entry = { type: 'warden-mcp-call-trace/1', callId: id, at: new Date().toISOString(), ...event };
      appendFileSync(join(this.dir, id + '.jsonl'), JSON.stringify(entry) + '\n', { mode: 0o600 });
    } catch { this.reportError(`could not write MCP call trace ${id}`); }
  }

  read(id: string): Entry[] {
    if (!isCallId(id)) throw new Error('call id must be the UUID from X-WARDEN-Call-Id');
    return readFileSync(join(this.dir, id + '.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line) as Entry);
  }

  recent(limit = 20) {
    let names: string[];
    try { names = readdirSync(this.dir); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw error;
    }
    const files = names.flatMap(name => {
      const callId = name.slice(0, -6);
      if (!name.endsWith('.jsonl') || !isCallId(callId)) return [];
      try { return [{ callId, modified: statSync(join(this.dir, name)).mtimeMs }]; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
        throw error;
      }
    });
    return files.sort((a, b) => b.modified - a.modified).slice(0, limit).flatMap(({ callId }) => {
      try {
        const events = this.read(callId);
        const requested = events.find(event => event.stage === 'requested');
        return requested ? [{ callId, at: requested.at, server: requested.server, tool: requested.tool, lastStage: events.at(-1)?.stage }] : [];
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
        throw error;
      }
    });
  }

  purge(retentionDays: number): void {
    const cutoff = Date.now() - retentionDays * 86_400_000;
    let names: string[];
    try { names = readdirSync(this.dir); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') this.reportError('could not read MCP call trace directory for retention');
      return;
    }
    for (const name of names) {
      if (!name.endsWith('.jsonl') || !isCallId(name.slice(0, -6))) continue;
      const path = join(this.dir, name);
      try { if (statSync(path).mtimeMs < cutoff) unlinkSync(path); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') this.reportError('could not expire an MCP call trace');
      }
    }
  }
}

/** An approval was for the call the adapter presented. Compare the selected tool's two recorded definitions. */
export function linkedApproval(call: readonly Entry[], traces: GatewayCallTraces) {
  const approvalRequestId = call.find(event => event.stage === 'decision')?.approvalRequestId;
  if (!approvalRequestId || !isCallId(approvalRequestId)) return undefined;
  let events: Entry[];
  try { events = traces.read(approvalRequestId); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return { callId: approvalRequestId, definitionMatch: 'unknown' as const };
  }
  const current = call.find(event => event.stage === 'definition')?.definition;
  const requested = events.find(event => event.stage === 'definition')?.definition;
  const comparable = (definition: CallDefinition | undefined): definition is CallDefinition => !!definition &&
    'hex' in definition.contract && (definition.extras === null || 'hex' in definition.extras);
  let definitionMatch: 'same' | 'different' | 'unknown' = 'unknown';
  if (comparable(current) && comparable(requested)) {
    definitionMatch = JSON.stringify([current.contract, current.extras]) === JSON.stringify([requested.contract, requested.extras]) ? 'same' : 'different';
  }
  return { callId: approvalRequestId, definitionMatch, events };
}

/** Only the operator's public change ID is sent. The endpoint and exact observed contract are compared locally. */
export async function publicTraceEvidence(call: readonly Entry[], changeId: string, fetchImpl: typeof fetch = fetch) {
  if (!isChangeId(changeId)) throw new Error('HISTOR change id must be a positive integer');
  const request = call.find(event => event.stage === 'requested');
  const definition = call.find(event => event.stage === 'definition');
  if (!request?.endpointDigest || !definition?.definition.toolSetDigest) return { status: 'unavailable' as const };
  const url = new URL('/api/v1/changes/' + changeId + '/evidence', DEFAULT_HISTOR_URL);
  const response = await fetchImpl(url, { signal: AbortSignal.timeout(10_000), redirect: 'error', headers: { accept: 'application/json' } });
  if (response.status === 404 || response.status === 409) return { status: 'unavailable' as const };
  if (!response.ok) throw new Error(`HISTOR answered HTTP ${response.status}`);
  const evidence = JSON.parse(await readBounded(response, HISTOR_RESPONSE_BYTES));
  if (evidence?.type !== 'histor.change-evidence/v1' || evidence.changeId !== Number(changeId) ||
      evidence.digestProfile !== TOOL_SET_DIGEST_SPEC || typeof evidence.target?.endpoint !== 'string')
    return { status: 'unavailable' as const };
  if (traceEndpointDigest(evidence.target.endpoint) === request.endpointDigest) {
    for (const side of ['before', 'after'] as const) {
      const snapshot = evidence[side];
      if (snapshot?.toolSetDigest === definition.definition.toolSetDigest) {
        return { status: 'contract_match' as const, side, changeId: Number(changeId), evidenceUrl: url.href };
      }
    }
  }
  return { status: 'different' as const };
}
