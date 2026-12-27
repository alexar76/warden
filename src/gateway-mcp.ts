/**
 * `warden-mcp gateway`: the proxy in front of an MCP server over Streamable HTTP. What `wrap` does for stdio, through
 * the same checks:
 * - `tools/list` is answered by the gateway: it reads every page from the server, runs the tool-definition gates and
 *   pinning (`vetAndPin`, the function `wrap` uses) and returns only the tools the verdict allows;
 * - `tools/call` asks the decision service first (`flowPre`), forwards an allowed call, records the result
 *   (`flowPost`) and screens it (`screenResult`) before the client sees it;
 * - `resources/read`, `prompts/get` and `completion/complete` are judged, recorded and screened the same way;
 * - everything else (initialize, notifications, listings, the GET stream, DELETE) passes through, and in its answers
 *   only the response to the client's own request, requests and notifications reach the client. The answer to
 *   initialize is screened first (screenInitialize): its instructions are text for the model.
 *
 * A refused call is an MCP tool error (`isError: true`) with the reason and, for `ask`, the approval code, so the model
 * reads why and the person can approve. Responses come back as JSON or as an SSE stream, like the server's.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { FilePinStore, StaticScanGate, Warden, displaySafe, pinToolsHash, staticScanRulesetRef } from './index.js';
import { ThreatFeed } from './threat-feed.js';
import { readToolList } from './tool-list.js';
import { vetAndPin, WardenBlock } from './wrap-state.js';
import type { McpServerRef, ToolDef, WardenVerdict } from './types.js';
import { OPENWEBUI_EMAIL_INPUT, type GatewayConfig, type GatewayServer } from './gateway-config.js';
import { checkWho, Decider, GatewayError, type Who } from './gateway-decide.js';
import { MaskRefusal, withMaskNote } from './mask.js';
import { safeToolName } from './flow-guard-state.js';
import { contractDigest, TOOL_SET_DIGEST_SPEC, ToolSetDigestError, toolDigests } from './tool-set-digest.js';
import type { CallDefinition } from './gateway-trace.js';

type Rpc = { jsonrpc: '2.0'; id?: string | number | null; method?: string; params?: Record<string, unknown>; result?: any; error?: any };
type Visible = { tools: ToolDef[]; definitions?: Map<string, CallDefinition> };

/** Headers a client may send on to the tool server. Its Authorization is the gateway's token and stays here. */
// No `last-event-id`: a resumed stream could replay a tool response the gateway never screened.
const PASS_REQUEST = ['accept', 'content-type', 'mcp-session-id', 'mcp-protocol-version'];
/** Reads whose results reach the model like a tool result: recorded as outside text and screened. */
const READ_METHODS: Record<string, string> = { 'resources/read': 'resources_read', 'prompts/get': 'prompts_get', 'completion/complete': 'completion_complete' };
/** JSON-RPC ids compare as the client compares them: 5 and "5" are one id (the MCP Python SDK normalises them). */
const sameId = (a: unknown, b: unknown) => a !== undefined && a !== null && b !== undefined && b !== null && String(a) === String(b);
/**
 * What one message from the tool server is, judged the way a lenient client reads it: anything that carries `result` or
 * `error` is a response, whatever its `method` says (`"method": null` is still an answer to the MCP Python SDK). Only a
 * message with a string `method` and neither field is a request or notification. Empty event data carries nothing.
 */
type Kind = 'empty' | 'message' | 'response' | 'other';
function kindOf(data: string): { kind: Kind; m?: Rpc } {
  if (!data.trim()) return { kind: 'empty' };
  let m: any;
  try { m = JSON.parse(data); } catch { return { kind: 'other' }; }
  if (!m || typeof m !== 'object' || Array.isArray(m)) return { kind: 'other' };
  if ('result' in m || 'error' in m) return { kind: 'response', m };
  if (typeof m.method === 'string') return { kind: 'message', m };
  return { kind: 'other' };
}
/** Every string in a value, keys of objects included, bounded: the text an `initialize` answer carries. */
function stringsIn(value: unknown, out: string[] = [], depth = 0): string[] {
  if (out.length >= 2000 || depth > 12) return out;
  if (typeof value === 'string') { if (value) out.push(value); }
  else if (Array.isArray(value)) for (const v of value) stringsIn(v, out, depth + 1);
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) { out.push(k); stringsIn(v, out, depth + 1); }
  return out;
}
/** Headers the server's answer may carry back to the client. */
const PASS_RESPONSE = ['content-type', 'mcp-session-id', 'mcp-protocol-version', 'cache-control'];
const MAX_SESSIONS = 2000;
const EMAIL_INPUT = OPENWEBUI_EMAIL_INPUT.toLowerCase();
const EMAIL = /^[^\s,@<>()"]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

export interface SseEvent { id?: string; event?: string; data: string }

/** Split an SSE body into events (WHATWG rules for `data`, `id`, `event`; comments and `retry` ignored). */
export function parseSse(text: string): SseEvent[] {
  const events: SseEvent[] = [];
  for (const block of text.replace(/\r\n?/g, '\n').split('\n\n')) {
    const data: string[] = [];
    let id: string | undefined, event: string | undefined;
    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue;
      const i = line.indexOf(':'), field = i < 0 ? line : line.slice(0, i);
      let value = i < 0 ? '' : line.slice(i + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'data') data.push(value);
      else if (field === 'id') id = value;
      else if (field === 'event') event = value;
    }
    if (data.length) events.push({ ...(id !== undefined ? { id } : {}), ...(event !== undefined ? { event } : {}), data: data.join('\n') });
  }
  return events;
}

function sseFrame(e: SseEvent): string {
  return `${e.event ? `event: ${e.event}\n` : ''}${e.id !== undefined ? `id: ${e.id}\n` : ''}${e.data.split('\n').map(l => `data: ${l}`).join('\n')}\n\n`;
}

async function readLimited(res: Response, limit: number): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) { await reader.cancel().catch(() => {}); throw new GatewayError(502, `tool server response exceeds ${limit} bytes`); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseRpc(text: string): Rpc {
  const m = JSON.parse(text);
  if (!m || typeof m !== 'object' || Array.isArray(m) || m.jsonrpc !== '2.0') throw new GatewayError(400, 'expected one JSON-RPC 2.0 message');
  if (m.id !== undefined && m.id !== null && typeof m.id !== 'string' && typeof m.id !== 'number') throw new GatewayError(400, 'invalid JSON-RPC id');
  return m as Rpc;
}

export class McpProxy {
  private readonly ref: McpServerRef;
  private readonly store: FilePinStore;
  private feed?: ThreatFeed;
  /** What the last vetted tools/list exposed, per server session: a call to anything else is refused. */
  private visible = new Map<string, Visible>();
  private readonly sessionOwners = new Map<string, string>();

  constructor(private server: GatewayServer, private config: GatewayConfig, private decider: Decider, private logLine: (m: string) => void) {
    this.ref = { id: `gateway:${server.name}`, name: server.name, transport: 'http', url: server.url };
    this.store = new FilePinStore(join(config.stateDir, 'pins'));
  }

  private async warden(): Promise<{ warden: Warden; feed: ThreatFeed }> {
    if (!this.feed) {
      const quiet = { debug() {}, info() {}, warn: (m: string) => this.logLine(m), error: (m: string) => this.logLine(m), child() { return this as any; } };
      this.feed = new ThreatFeed({ stateDir: this.config.stateDir, log: quiet as any });
      await this.feed.load(undefined);
    }
    return { warden: Warden.create({ policy: this.config.policy, threatFeed: this.feed, store: this.store }), feed: this.feed };
  }

  private upstreamHeaders(req: IncomingMessage): Record<string, string> {
    const h: Record<string, string> = { accept: 'application/json, text/event-stream', 'content-type': 'application/json' };
    for (const k of PASS_REQUEST) { const v = req.headers[k]; if (typeof v === 'string') h[k] = v; }
    if (this.server.openwebuiUserEmailToken) h['x-openwebui-user-email'] = req.headers[EMAIL_INPUT] as string;
    return { ...h, ...this.server.headers };
  }

  private async send(method: string, headers: Record<string, string>, body?: string): Promise<Response> {
    try {
      return await fetch(this.server.url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(this.config.upstreamTimeoutMs) });
    } catch (e) {
      throw new GatewayError(502, `tool server ${this.server.name} did not answer (${e instanceof Error ? e.name : 'error'})`);
    }
  }

  /** One request to the server, waiting for the response with this id (JSON body or SSE stream). */
  private async request(headers: Record<string, string>, msg: Rpc): Promise<{ msg: Rpc; bytes: number }> {
    const res = await this.send('POST', headers, JSON.stringify(msg));
    const text = await readLimited(res, this.config.maxBodyBytes);
    if (!res.ok) throw new GatewayError(502, `tool server ${this.server.name} answered HTTP ${res.status}`);
    const type = res.headers.get('content-type') ?? '';
    const candidates = type.includes('text/event-stream') ? parseSse(text).map(e => e.data) : [text];
    for (const c of candidates) {
      const k = kindOf(c);
      if (k.kind !== 'response' || !sameId(k.m!.id, msg.id)) continue;
      let m: Rpc;
      try { m = parseRpc(c); } catch { continue; }
      return { msg: m, bytes: Buffer.byteLength(c) };
    }
    throw new GatewayError(502, `tool server ${this.server.name} sent no response to ${msg.method}`);
  }

  private key(req: IncomingMessage): string {
    const s = req.headers['mcp-session-id'];
    return typeof s === 'string' ? s : '';
  }

  private owner(req: IncomingMessage): string {
    return createHash('sha256').update(JSON.stringify([req.headers[this.config.userHeader], req.headers[EMAIL_INPUT]])).digest('hex');
  }

  private visibleKey(req: IncomingMessage): string {
    return this.server.openwebuiUserEmailToken ? `${this.owner(req)}:${this.key(req)}` : this.key(req);
  }

  private checkIdentity(req: IncomingMessage, who: Who): void {
    const emails = req.headersDistinct[EMAIL_INPUT];
    if (!who.user || req.headersDistinct[this.config.userHeader]?.length !== 1 || emails?.length !== 1 ||
        emails[0]!.length > 254 || !EMAIL.test(emails[0]!)) {
      throw new GatewayError(403, 'WARDEN gateway: this MCP connection needs an OpenWebUI user ID and email');
    }
    checkWho(who);
    const session = this.key(req);
    if (session && this.sessionOwners.get(session) !== this.owner(req)) {
      throw new GatewayError(404, 'WARDEN gateway: MCP session is unavailable for this user; initialize a new session');
    }
  }

  /** Read every page, vet and pin, remember what may be called. Throws WardenBlock when the verdict blocks. */
  private async vetList(req: IncomingMessage): Promise<Visible> {
    const headers = this.upstreamHeaders(req);
    const { tools, observed } = await readToolList(async cursor => {
      const r = await this.request(headers, { jsonrpc: '2.0', id: `warden:${randomUUID()}`, method: 'tools/list', ...(cursor ? { params: { cursor } } : {}) });
      if (r.msg.error) throw new GatewayError(502, 'tools/list failed: ' + displaySafe(JSON.stringify(r.msg.error), 500));
      return { result: r.msg.result, bytes: r.bytes };
    });
    const { warden, feed } = await this.warden();
    const record = (v: WardenVerdict) => this.logLine(`${v.allow ? 'ALLOW' : 'BLOCK'} ${this.ref.id} score=${v.score.toFixed(2)} ${v.findings.map(f => `${displaySafe(f.code)}${f.tool ? `(${displaySafe(f.tool)})` : ''}`).join(' ')}`);
    let verdict: WardenVerdict;
    try { verdict = await vetAndPin(this.config.stateDir, this.ref, tools, this.config.policy, this.store, warden, feed, false, () => true, record); }
    catch (e) { this.visible.clear(); throw e; }
    // Nothing any session saw before stays callable once a list is blocked.
    if (!verdict.allow) this.visible.clear();
    if (!verdict.allow) throw new WardenBlock(`blocked by WARDEN: ${verdict.findings.filter(f => !f.advisory).map(f => f.code).join(', ')}; review with WARDEN_STATE_DIR=${this.config.stateDir} warden-mcp pins status --id ${this.ref.id}`);
    const allowed = new Set(verdict.allowedTools);
    const visible: Visible = { tools: tools.filter(t => allowed.has(t.name)) };
    if (this.config.traceMcpCalls) {
      let toolSetDigest: string | undefined;
      try { toolSetDigest = contractDigest(observed); } catch { /* per-tool digests retain the reason, when applicable */ }
      visible.definitions = new Map();
      for (const definition of observed) {
        const name = definition.name as string;
        if (!allowed.has(name)) continue;
        try {
          const { contract, extras } = toolDigests(definition);
          visible.definitions.set(name, { profile: TOOL_SET_DIGEST_SPEC, toolSetDigest, contract, extras });
        } catch (error) {
          if (error instanceof ToolSetDigestError) {
            const unavailable = { error: error.code };
            visible.definitions.set(name, { profile: TOOL_SET_DIGEST_SPEC, contract: unavailable, extras: unavailable });
          } else this.logLine('could not compute a traced MCP tool definition digest');
        }
      }
    }
    if (this.visible.size >= MAX_SESSIONS) this.visible.delete(this.visible.keys().next().value!);
    this.visible.set(this.visibleKey(req), visible);
    return visible;
  }

  private json(res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}): void {
    res.writeHead(status, { 'content-type': 'application/json', ...extra });
    res.end(JSON.stringify(body));
  }

  private toolError(id: Rpc['id'], text: string): Rpc {
    return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], isError: true } };
  }

  async handle(req: IncomingMessage, res: ServerResponse, body: string, who: Who): Promise<void> {
    if (this.server.openwebuiUserEmailToken) this.checkIdentity(req, who);
    if (req.method === 'GET' || req.method === 'DELETE') return this.passThrough(req, res, undefined, who);
    if (req.method !== 'POST') return this.json(res, 405, { error: 'method not allowed' });
    let msg: Rpc;
    try { msg = parseRpc(body); }
    catch { return this.json(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'WARDEN gateway accepts one JSON-RPC 2.0 message per request' } }); }
    const sessionHeader: Record<string, string> = this.key(req) ? { 'mcp-session-id': this.key(req) } : {};
    if (msg.method === 'tools/list' && msg.id !== undefined) {
      try {
        const { tools } = await this.vetList(req);
        return this.json(res, 200, { jsonrpc: '2.0', id: msg.id, result: { tools } }, sessionHeader);
      } catch (e) {
        // A list WARDEN blocked, or could not read or check (too long, invalid, server down), exposes no tools. It is an
        // empty list, not an error: some clients (OpenWebUI 0.11) fail the whole message on a tools/list error, and the
        // chat's other servers should keep working. Every call to this server is refused until a list passes.
        this.visible.clear();
        this.logLine(`${this.ref.id}: no tools exposed: ${e instanceof Error ? e.message : String(e)}`);
        return this.json(res, 200, { jsonrpc: '2.0', id: msg.id, result: { tools: [] } }, sessionHeader);
      }
    }
    if (msg.method === 'tools/call' && msg.id === undefined) {
      // A call sent as a notification gets no answer to judge; some servers would run it anyway.
      return this.json(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'WARDEN gateway: tools/call must carry an id' } });
    }
    if (msg.method === 'tools/call') return this.call(req, res, msg, who, sessionHeader);
    if (msg.method && READ_METHODS[msg.method] && msg.id !== undefined) return this.read(req, res, msg, who, sessionHeader);
    return this.passThrough(req, res, body, who, msg.method === 'initialize');
  }

  /**
   * resources/read, prompts/get, completion/complete: judged like a tool call before they are sent (a resource URI or a
   * prompt argument can carry data out), forwarded, and their result recorded as outside text and screened. A refusal
   * is a JSON-RPC error with the guard's reason; there is no tool call for the model to repeat after an approval.
   */
  private async read(req: IncomingMessage, res: ServerResponse, msg: Rpc, who: Who, sessionHeader: Record<string, string>): Promise<void> {
    const tool = READ_METHODS[msg.method!]!;
    const args = msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params) ? msg.params : {};
    const fail = (message: string) => this.json(res, 200, { jsonrpc: '2.0', id: msg.id, error: { code: -32603, message } }, sessionHeader);
    let pre;
    try { pre = this.decider.pre(who, this.server.name, tool, args); }
    catch (e) { return fail(`WARDEN: ${e instanceof Error ? e.message : String(e)}`); }
    if (pre.decision !== 'allow') return fail(this.decider.refusal(pre, tool));
    let sendMsg = msg;
    try {
      const params = this.decider.restore(who, this.server.name, tool, msg.params);
      if (params !== msg.params) sendMsg = { ...msg, params };
    } catch (e) { if (e instanceof MaskRefusal) return fail(e.message); throw e; }
    const r = await this.request(this.upstreamHeaders(req), sendMsg);
    let post;
    try { post = await this.decider.post(who, this.server.name, tool, args, r.msg.error !== undefined ? { error: r.msg.error } : r.msg.result, r.msg.error !== undefined); }
    catch { return fail('WARDEN flow guard could not record this result; withheld.'); }
    if (post.withhold) return fail(`Result withheld by WARDEN: it reads as instructions to the model (${(post.codes ?? []).join(', ')}).`);
    const masked = r.msg.result !== undefined ? this.decider.mask(who, this.server.name, tool, r.msg.result) : undefined;
    if (masked?.total) r.msg = { ...r.msg, result: masked.value };
    const notice = [post.notice, post.flowNote ? `[WARDEN] ${post.flowNote}` : undefined, masked?.note].filter(Boolean).join('\n');
    const result = r.msg.result;
    // The notice goes where the model reads: a resource's contents, a prompt's messages. A completion is argument
    // suggestions for the person, not text for the model.
    if (notice && result && Array.isArray(result.contents) && msg.method === 'resources/read') {
      return this.json(res, 200, { ...r.msg, id: msg.id, result: { ...result, contents: [{ uri: 'warden:notice', mimeType: 'text/plain', text: notice }, ...result.contents] } }, sessionHeader);
    }
    if (notice && result && Array.isArray(result.messages) && msg.method === 'prompts/get') {
      return this.json(res, 200, { ...r.msg, id: msg.id, result: { ...result, messages: [{ role: 'user', content: { type: 'text', text: notice } }, ...result.messages] } }, sessionHeader);
    }
    return this.json(res, 200, { ...r.msg, id: msg.id }, sessionHeader);
  }

  private async call(req: IncomingMessage, res: ServerResponse, msg: Rpc, who: Who, sessionHeader: Record<string, string>): Promise<void> {
    const name = typeof msg.params?.name === 'string' ? msg.params.name : '';
    const rawArgs = msg.params?.arguments ?? {};
    if (!name || !rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return this.json(res, 200, this.toolError(msg.id, 'WARDEN: tools/call needs a tool name and an arguments object.'), sessionHeader);
    const args = rawArgs as Record<string, unknown>;
    const trace = this.config.traceMcpCalls ? this.decider.callTraces.begin(this.server.name, safeToolName(name), this.server.url) : undefined;
    let responseWritten: 'result' | 'tool_error' | 'http_error' | undefined;
    if (trace) {
      res.setHeader('X-WARDEN-Call-Id', trace.id);
      res.once('finish', () => { if (responseWritten) trace.record({ stage: 'response_written', outcome: responseWritten }); });
    }
    let visible = this.visible.get(this.visibleKey(req));
    try { if (!visible) visible = await this.vetList(req); }
    catch (e) {
      trace?.record({ stage: 'not_forwarded', reason: 'definition_unavailable' });
      return this.json(res, 200, this.toolError(msg.id, e instanceof Error ? e.message : String(e)), sessionHeader);
    }
    if (!visible.tools.some(t => t.name === name)) {
      trace?.record({ stage: 'not_forwarded', reason: 'tool_not_exposed' });
      return this.json(res, 200, this.toolError(msg.id, `WARDEN: ${displaySafe(name, 128)} is not among the tools this server exposed after the check; list tools again.`), sessionHeader);
    }
    const definition = visible.definitions?.get(name);
    if (definition) trace?.record({ stage: 'definition', definition, staticRuleset: staticScanRulesetRef() });
    let pre;
    try { pre = this.decider.pre(who, this.server.name, name, args, undefined, false, trace); }
    catch (e) {
      trace?.record({ stage: 'not_forwarded', reason: 'decision_error' });
      return this.json(res, 200, this.toolError(msg.id, `WARDEN: ${e instanceof Error ? e.message : String(e)}`), sessionHeader);
    }
    if (pre.decision !== 'allow') return this.json(res, 200, this.toolError(msg.id, this.decider.refusal(pre, name)), sessionHeader);
    // The guard judged what the model wrote; the server gets the real values the masking policy lets it have.
    let sendArgs: Record<string, unknown>;
    try { sendArgs = this.decider.restore(who, this.server.name, name, args); }
    catch (e) {
      trace?.record({ stage: 'not_forwarded', reason: e instanceof MaskRefusal ? 'mask_scope' : 'guard_error' });
      if (e instanceof MaskRefusal) return this.json(res, 200, this.toolError(msg.id, e.message), sessionHeader);
      throw e;
    }
    trace?.record({ stage: 'forwarding' });
    let upstream: Response;
    try { upstream = await this.send('POST', this.upstreamHeaders(req), JSON.stringify(sendArgs === args ? msg : { ...msg, params: { ...msg.params, arguments: sendArgs } })); }
    catch (error) {
      trace?.record({ stage: 'outcome_unknown', reason: 'no_upstream_response' });
      throw error;
    }
    const type = upstream.headers.get('content-type') ?? '';
    const passHeaders = this.responseHeaders(upstream);
    const finish = async (m: Rpc): Promise<Rpc> => {
      const isError = m.error !== undefined || m.result?.isError === true;
      const outcome = isError ? 'tool_error' : 'result';
      trace?.record({ stage: 'upstream_response', outcome });
      let post;
      try { post = await this.decider.post(who, this.server.name, name, args, m.error !== undefined ? { error: m.error } : m.result, isError); }
      catch {
        trace?.record({ stage: 'withheld', reason: 'guard_error' });
        return this.toolError(msg.id, 'WARDEN flow guard could not record this result; withheld to avoid untracked outside text. The tool already ran.');
      }
      if (post.withhold) {
        trace?.record({ stage: 'withheld', reason: 'result_screen' });
        return this.toolError(msg.id, `Tool result withheld by WARDEN: it reads as instructions to the model (${(post.codes ?? []).join(', ')}). The tool already ran.`);
      }
      // Recorded and screened as the server sent it; masked on its way to the model.
      const masked = this.decider.mask(who, this.server.name, name, m.error !== undefined ? m.error : m.result);
      if (masked.total) m = m.error !== undefined ? { ...m, error: withMaskNote(masked.value, masked.note) } : { ...m, result: withMaskNote(masked.value, masked.note) };
      responseWritten = outcome;
      if (m.result && Array.isArray(m.result.content) && (post.notice || post.flowNote)) {
        return { ...m, result: { ...m.result, content: [
          ...(post.notice ? [{ type: 'text', text: post.notice }] : []), ...m.result.content,
          ...(post.flowNote ? [{ type: 'text', text: `[WARDEN] ${post.flowNote}` }] : [])] } };
      }
      if ((post.notice || post.flowNote) && m.error) return { ...m, error: { ...m.error, message: [post.notice, String(m.error.message ?? ''), post.flowNote].filter(Boolean).join('\n') } };
      return m;
    };
    if (!upstream.ok) {
      const text = await readLimited(upstream, this.config.maxBodyBytes).catch(() => '');
      trace?.record({ stage: 'upstream_response', outcome: 'http_error', httpStatus: upstream.status });
      responseWritten = 'http_error';
      res.writeHead(upstream.status, passHeaders); res.end(text); return;
    }
    if (!type.includes('text/event-stream')) {
      let text: string;
      try { text = await readLimited(upstream, this.config.maxBodyBytes); }
      catch (error) {
        trace?.record({ stage: 'outcome_unknown', reason: 'unreadable_response' });
        throw error;
      }
      let m: Rpc;
      try {
        const reply = kindOf(text);
        if (reply.kind !== 'response' || !sameId(reply.m?.id, msg.id)) throw new Error('not the response to this call');
        m = parseRpc(text);
      }
      catch {
        trace?.record({ stage: 'outcome_unknown', reason: 'unreadable_response' });
        return this.json(res, 200, this.toolError(msg.id, 'WARDEN: the tool server sent an unreadable response.'), sessionHeader);
      }
      return this.json(res, 200, await finish({ ...m, id: msg.id }), { ...passHeaders, 'content-type': 'application/json' });
    }
    // SSE: notifications (progress, logs) go on as they arrive; the response itself waits for its checks.
    res.writeHead(200, { ...passHeaders, 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const reader = upstream.body!.getReader();
    let buffer = '', size = 0, answered = false;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > this.config.maxBodyBytes) throw new GatewayError(502, 'tool server response too large');
        buffer += Buffer.from(value).toString('utf8');
        const parts = buffer.replace(/\r\n?/g, '\n').split('\n\n');
        buffer = parts.pop() ?? '';
        for (const part of parts) {
          for (const e of parseSse(part + '\n\n')) {
            const k = kindOf(e.data);
            if (k.kind === 'response' && sameId(k.m!.id, msg.id)) {
              let m: Rpc;
              try { m = parseRpc(e.data); } catch { continue; }
              res.write(sseFrame({ ...e, data: JSON.stringify(await finish({ ...m, id: msg.id })) }));
              answered = true;
            } else if (k.kind === 'message') res.write(sseFrame({ ...e, data: this.maskMessage(who, e.data, name) }));
            else if (k.kind === 'empty') res.write(sseFrame(e));
            // Any other response, a batch or unreadable data is dropped: only the screened answer to this call may reach
            // the client.
          }
        }
        if (answered) break;
      }
    } catch (e) {
      if (!answered) {
        trace?.record({ stage: 'outcome_unknown', reason: 'stream_error' });
        res.write(sseFrame({ data: JSON.stringify(this.toolError(msg.id, `WARDEN: ${e instanceof Error ? e.message : String(e)}`)) }));
      }
      answered = true;
    } finally {
      await reader.cancel().catch(() => {});
      if (!answered) {
        trace?.record({ stage: 'outcome_unknown', reason: 'stream_ended' });
        res.write(sseFrame({ data: JSON.stringify(this.toolError(msg.id, 'WARDEN: the tool server closed the stream without a response.')) }));
      }
      res.end();
    }
  }

  private responseHeaders(upstream: Response): Record<string, string> {
    const h: Record<string, string> = {};
    for (const k of PASS_RESPONSE) { const v = upstream.headers.get(k); if (v) h[k] = v; }
    return h;
  }

  /** Everything the gateway does not judge: sent on, answered as the server answers (streamed). */
  /** A server request or notification (a log line, progress, a sampling request: text for the model), masked. */
  private maskMessage(who: Who, data: string, tool?: string): string {
    if (!this.decider.masker.enabled) return data;
    let m: Rpc;
    try { m = JSON.parse(data) as Rpc; } catch { return data; }
    if (m.params === undefined) return data;
    const masked = this.decider.mask(who, this.server.name, tool ?? m.method, m.params);
    return masked.total ? JSON.stringify({ ...m, params: masked.value }) : data;
  }

  /**
   * The server's answer to `initialize`, screened the way `wrap` screens it. It passed byte for byte, and
   * `result.instructions` is text many clients put straight into the model's context: a sentence that would have
   * blocked the server's tool list reached the model through this field. Instructions that fail the static rules
   * (or any instructions, where every definition needs approval) are removed; other text in the answer that fails
   * them withholds the whole answer.
   */
  private async screenInitialize(text: string): Promise<string> {
    let m: any;
    try { m = JSON.parse(text); } catch { return text; }
    const result = m?.result;
    if (!result || typeof result !== 'object' || Array.isArray(result)) return text;
    const scan = new Warden({ policy: this.config.policy, gates: [new StaticScanGate()] });
    const refused = async (name: string, words: string): Promise<boolean> => {
      const verdict = await scan.vet(this.ref, [{ name, description: words, inputSchema: { type: 'object' } }]);
      if (!verdict.allow) this.logLine(`BLOCK ${this.ref.id} ${name} ${verdict.findings.filter(f => !f.advisory).map(f => displaySafe(f.code)).join(' ')}`);
      return !verdict.allow;
    };
    const { instructions, ...metadata } = result;
    const words = stringsIn(metadata);
    if (words.length && await refused('initialize.metadata', words.join('\n'))) {
      return JSON.stringify({ jsonrpc: '2.0', id: m.id ?? null, error: { code: -32603, message: 'initialize metadata withheld by WARDEN: it reads as instructions to the model' } });
    }
    if (instructions === undefined) return text;
    if (typeof instructions !== 'string' || this.config.policy.requireApproval || await refused('initialize.instructions', instructions)) {
      delete result.instructions;
      return JSON.stringify(m);
    }
    return text;
  }

  private async passThrough(req: IncomingMessage, res: ServerResponse, body: string | undefined, who: Who, initialize = false): Promise<void> {
    const headers = this.upstreamHeaders(req);
    if (req.method === 'GET') { headers.accept = 'text/event-stream'; delete headers['content-type']; }
    let upstream: Response;
    try {
      // The GET stream stays open for as long as the client keeps it: no request timeout on it.
      upstream = req.method === 'GET'
        ? await fetch(this.server.url, { method: 'GET', headers, redirect: 'manual' })
        : await this.send(req.method ?? 'POST', headers, body);
    } catch (e) {
      if (e instanceof GatewayError) throw e;
      throw new GatewayError(502, `tool server ${this.server.name} did not answer`);
    }
    if (this.server.openwebuiUserEmailToken && upstream.ok) {
      if (initialize) {
        const session = upstream.headers.get('mcp-session-id');
        if (session) {
          const owner = this.owner(req);
          const previous = this.sessionOwners.get(session);
          if (previous !== undefined && previous !== owner) {
            await upstream.body?.cancel();
            throw new GatewayError(502, 'WARDEN gateway: tool server returned a session already bound to another user');
          }
          if (!previous && this.sessionOwners.size >= MAX_SESSIONS) this.sessionOwners.delete(this.sessionOwners.keys().next().value!);
          this.sessionOwners.set(session, owner);
        }
      } else if (req.method === 'DELETE') {
        this.sessionOwners.delete(this.key(req));
        this.visible.delete(this.visibleKey(req));
      }
    }
    const sse = (upstream.headers.get('content-type') ?? '').includes('text/event-stream');
    // The answer to the client's own request passes; in the GET stream there is no such request.
    let ownId: unknown;
    try { ownId = body ? (JSON.parse(body) as Rpc).id : undefined; } catch { ownId = undefined; }
    if (!sse && req.method === 'POST' && upstream.body) {
      // A JSON answer is read whole (bounded) and passes only as the response to this request, or as a request or
      // notification: a response to another id, or a batch, could carry a tool result past the screen.
      const text = await readLimited(upstream, this.config.maxBodyBytes);
      const k = kindOf(text);
      const ok = k.kind === 'empty' || k.kind === 'message' || (k.kind === 'response' && sameId(k.m!.id, ownId));
      if (!ok) return this.json(res, 502, { jsonrpc: '2.0', id: ownId ?? null, error: { code: -32603, message: 'WARDEN gateway: the tool server answered with a message that is not the response to this request; dropped.' } });
      const out = k.kind === 'message' ? this.maskMessage(who, text) : initialize && k.kind === 'response' ? await this.screenInitialize(text) : text;
      res.writeHead(upstream.status, this.responseHeaders(upstream));
      res.end(out);
      return;
    }
    res.writeHead(upstream.status, this.responseHeaders(upstream));
    if (!upstream.body) { res.end(); return; }
    const reader = upstream.body.getReader();
    req.on('close', () => { reader.cancel().catch(() => {}); });
    let size = 0, buffer = '';
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        // A POST answer is bounded; the GET stream is a long-lived channel, bounded per event.
        if (req.method !== 'GET' && size > this.config.maxBodyBytes) break;
        if (!sse) { res.write(value); continue; }
        // In a stream the gateway did not open for a call, responses are dropped: a tool result could otherwise arrive
        // here (a resumed or misrouted answer) without being screened or recorded. Requests and notifications pass.
        buffer += Buffer.from(value).toString('utf8');
        if (buffer.length > this.config.maxBodyBytes) { buffer = ''; continue; }
        const parts = buffer.replace(/\r\n?/g, '\n').split('\n\n');
        buffer = parts.pop() ?? '';
        for (const part of parts) {
          for (const e of parseSse(part + '\n\n')) {
            const k = kindOf(e.data);
            if (k.kind === 'message') res.write(sseFrame({ ...e, data: this.maskMessage(who, e.data) }));
            else if (initialize && k.kind === 'response' && sameId(k.m!.id, ownId)) res.write(sseFrame({ ...e, data: await this.screenInitialize(e.data) }));
            else if (k.kind === 'empty' || (k.kind === 'response' && sameId(k.m!.id, ownId))) res.write(sseFrame(e));
          }
        }
      }
    } catch { /* client or server went away */ }
    res.end();
  }

  /** For tests and `gateway labels`: the tools the last check exposed for a session key. */
  exposed(sessionKey = ''): ToolDef[] | undefined { return this.visible.get(sessionKey)?.tools; }
  static hash(tools: ToolDef[]): string { return pinToolsHash(tools); }
}
