import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { chmod, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { align, findLaunches, rewriteLaunch, type LaunchEntry } from './config-edit.js';
import { checkLaunch, startsPackage } from './launch-check.js';
import { launchLine } from './launch-package.js';
import { currentMalwareList } from './malware-feed.js';
import { MalwareList, missingSources, type MalwareSource } from './malware-list.js';
import { namedRelease } from './malware-match.js';
import { historUserAgent } from './histor.js';
import { packageVersion } from './mcp-rpc.js';
import { planLine, type LinePlan, type PlanNote } from './protect-plan.js';
import { DEFAULT_MIN_AGE_MS, describeAge, HOUR_MS, parseAge, type PackageReleases } from './release-age.js';
import { displaySafe } from './sanitize.js';
import { CLIENT_KINDS, guessClient, knownConfigSources, pinIdFor, unwrapWarden, type ClientKind } from './scan-config.js';
import { defaultStateDir, readState, writeState } from './state.js';

/**
 * `warden-mcp protect`: write the releases WARDEN checked into the clients' own config files.
 *
 * Without --apply it only shows the plan. With it, each file is read again, edited in place (config-edit.ts) and
 * replaced in one step; what was changed is kept in the state directory, so --undo puts the same lines back. The
 * record holds the changed arguments only: a launch line may carry a token. One --undo goes back one --apply.
 */
export const PROTECT_USAGE = `Usage: warden-mcp protect [CONFIG...] [options]

For every MCP server your clients start with npx, uvx and the like: look up which release the line gets today, how old
it is and whether it is known malware, and write that exact release into the config. A date beside it keeps the
package's own dependencies from changing (npx --before, uvx --exclude-newer). Shows the plan; writes with --apply.

  CONFIG...              config files (.mcp.json, claude_desktop_config.json, mcp.json …); default: every known one
  --project              only the project's files (.mcp.json, .cursor/mcp.json, .vscode/mcp.json)
  --client NAME          only this client (repeatable): ${CLIENT_KINDS.join(', ')}

  --apply                write the plan into the files. Restart the client afterwards
  --update               also move exact releases and dates forward to the newest release that is old enough
  --wrap                 instead of pinning, start each server through "warden-mcp wrap", which repeats the check at
                         every start, takes the newest release that is old enough and pins the tool definitions.
                         The options below go into the line
  --undo                 put back the launch lines the last --apply changed; again for the one before it. Takes
                         CONFIG, --project and --client to undo only those

  --min-release-age AGE  the newest release to accept: days (3) or hours (12h). Default 3 days
  --min-release-age-exclude NAME   take the newest release of this package at any age (repeatable; @scope/* for a scope)
  --no-dependency-cutoff do not write a date
  --no-malware-update    use the malware list in this package instead of today's signed one
  --state-dir DIR        default ${'~/.local/state/warden'}
  --json                 print the plan as JSON

Exit code: 0 done or nothing to do; 1 a server should not be started, or a line needs a person (also when the registry
did not answer); 2 a file could not be read or written, or another error.`;

export interface ProtectOptions {
  configs: string[]; project: boolean; clients?: ClientKind[]; cwd: string; home: string; env: Record<string, string | undefined>;
  apply: boolean; update: boolean; wrap: boolean; undo: boolean; json: boolean;
  minAgeMs: number; exclude: string[]; dependencies: boolean; malwareUpdate: boolean; stateDir: string;
}
export interface ProtectDeps { lookupFetch?: typeof fetch; now?: () => Date; globalNodeModules?: string }

export function parseProtectArgs(argv: readonly string[], env: Record<string, string | undefined> = process.env): ProtectOptions | 'help' {
  const o: ProtectOptions = { configs: [], project: false, cwd: process.cwd(), home: homedir(), env, apply: false, update: false, wrap: false, undo: false, json: false,
    minAgeMs: DEFAULT_MIN_AGE_MS, exclude: [], dependencies: true, malwareUpdate: true, stateDir: defaultStateDir() };
  const rest = [...argv];
  const value = (flag: string) => { const v = rest.shift(); if (!v || v.startsWith('--')) throw new Error(`Missing value for ${flag}`); return v; };
  while (rest.length) {
    const arg = rest.shift()!;
    switch (arg) {
      case '--help': case '-h': return 'help';
      case '--project': o.project = true; break;
      case '--client': {
        const v = value(arg);
        if (!(CLIENT_KINDS as readonly string[]).includes(v)) throw new Error(`--client must be one of ${CLIENT_KINDS.join(', ')}`);
        (o.clients ??= []).push(v as ClientKind); break;
      }
      case '--apply': o.apply = true; break;
      case '--update': o.update = true; break;
      case '--wrap': o.wrap = true; break;
      case '--undo': o.undo = true; break;
      case '--json': o.json = true; break;
      case '--min-release-age': o.minAgeMs = parseAge(value(arg)); break;
      case '--min-release-age-exclude': o.exclude.push(value(arg)); break;
      case '--no-dependency-cutoff': o.dependencies = false; break;
      case '--no-malware-update': o.malwareUpdate = false; break;
      case '--state-dir': o.stateDir = resolve(value(arg)); break;
      default:
        if (arg.startsWith('-')) throw new Error(`Unknown option ${arg}`);
        o.configs.push(arg);
    }
  }
  if (o.undo && (o.apply || o.update || o.wrap)) throw new Error('--undo goes alone');
  if (o.minAgeMs <= 0) throw new Error('--min-release-age 0 would write whatever was published last; give the packages to accept with --min-release-age-exclude');
  return o;
}

export interface ServerPlan extends LinePlan { key: string; command: string; before: { command: string; args: string[] }; entry: LaunchEntry }
export interface FilePlan { path: string; client: ClientKind; servers: ServerPlan[]; error?: string; written?: boolean }
export interface ProtectReport {
  files: FilePlan[]; applied: boolean; malwareList?: { from: string; date?: string; error?: string; missing?: MalwareSource[] };
  undone?: UndoResult[]; undoneOf?: string; earlier?: number;
}

/**
 * One changed launch line. *args* is the old line: the index of an argument that stayed, in the new line, or the text of
 * one that did not. So an argument that stayed, a token for instance, is not written down a second time.
 */
interface Recorded { path: string; key: string; at: string[]; command?: string; args: Array<number | string>; before: string; after: string }
interface ProtectRecord { runs: Array<{ at: string; changes: Recorded[] }> }
/** So many --apply can be undone. */
const MAX_RUNS = 20;
export interface UndoResult { path: string; key: string; ok: boolean; why?: string }

const digest = (command: string, args: readonly string[]) => createHash('sha256').update(JSON.stringify([command, args])).digest('hex');
const recordPath = (dir: string) => join(dir, 'protect.json');

interface Source { path: string; client: ClientKind; /** Where this file's servers start, as far as it says. */ folder: string }

/** The file behind a path, whatever links lead to it; the path itself when there is no file. */
const real = (path: string) => realpath(path).catch(() => path);

async function sources(o: ProtectOptions): Promise<Source[]> {
  const known = knownConfigSources({ cwd: o.cwd, home: o.home, env: o.env as NodeJS.ProcessEnv, platform: process.platform });
  const userFiles = new Set(await Promise.all(known.filter(s => s.scope === 'user').map(s => real(s.path))));
  const wanted = o.configs.length ? o.configs.map(p => ({ path: resolve(o.cwd, p), client: guessClient(p) }))
    : known.filter(s => (!o.project || s.scope === 'project') && (!o.clients || o.clients.includes(s.client)));
  const out: Source[] = [], seen = new Set<string>();
  for (const { path, client } of wanted) {
    // In the home folder Cursor's project file and its user file are one file.
    const file = await real(path);
    if (seen.has(file)) continue;
    seen.add(file);
    // A client starts the servers of a user file wherever it was opened, not in the folder this command runs in.
    const dir = dirname(path), project = /^\.(cursor|vscode)$/.test(basename(dir)) ? dirname(dir) : dir;
    out.push({ path, client, folder: userFiles.has(file) ? o.home : project });
  }
  return out;
}

/** The text of a config. A byte that is no UTF-8 would be lost in the reading and never come back, so such a file is refused. */
async function readConfig(path: string): Promise<string> {
  const bytes = await readFile(path);
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { throw new Error('it is not UTF-8 text'); }
}
const reason = (err: unknown) => err instanceof Error ? err.message : String(err);

export async function runProtect(o: ProtectOptions, deps: ProtectDeps = {}): Promise<ProtectReport> {
  if (o.undo) return { files: [], applied: false, ...await undo(o) };
  if (!deps.lookupFetch && o.env.WARDEN_OFFLINE === '1') throw new Error('WARDEN_OFFLINE=1 is set, and protect has to ask npm and PyPI which releases there are');
  const files: FilePlan[] = [], now = (deps.now ?? (() => new Date()))(), version = packageVersion();
  const found: Array<{ file: FilePlan; entry: LaunchEntry; folder: string }> = [];
  for (const { path, client, folder } of await sources(o)) {
    const file: FilePlan = { path, client, servers: [] };
    let text: string;
    try { text = await readConfig(path); }
    catch (err) {
      // A file nobody named need not exist.
      if (o.configs.length || (err as NodeJS.ErrnoException).code !== 'ENOENT') files.push({ ...file, error: `not read: ${reason(err)}` });
      continue;
    }
    files.push(file);
    // `projects` of ~/.claude.json: servers of one folder.
    try { for (const entry of findLaunches(text)) found.push({ file, entry, folder: entry.path[0] === 'projects' && isAbsolute(entry.path[1] ?? '') ? entry.path[1]! : folder }); }
    catch (err) { file.error = `not read: ${reason(err)}`; }
  }
  const fromRegistry = found.some(({ entry }) => startsPackage(launchLine(entry.command, entry.args)));
  const malware = fromRegistry && o.malwareUpdate ? await currentMalwareList(o.stateDir, { fetchImpl: deps.lookupFetch, userAgent: historUserAgent(version), now: deps.now }) : undefined;
  const list = malware?.list ?? MalwareList.bundled(), cache = new Map<string, Promise<PackageReleases>>();
  const plans = await Promise.all(found.map(async ({ entry, folder }): Promise<ServerPlan> => {
    const server = { key: entry.key, command: entry.command, before: { command: entry.command, args: entry.args }, entry };
    if (entry.problem) return { ...server, verdict: 'ask', args: [], notes: [{ code: 'not-checked', detail: entry.problem }] };
    if (unwrapWarden(entry.command, entry.args, { env: entry.env })) return { ...server, ...wrappedPlan(entry.args, version) };
    const line = launchLine(entry.command, entry.args);
    if (line.specs[0]?.name === WARDEN) return { ...server, verdict: 'keep', args: entry.args, notes: [{ code: 'not-a-package', detail: 'WARDEN itself' }] };
    const result = await checkLaunch({ id: entry.key, name: entry.key, transport: 'stdio', command: entry.command, args: entry.args, env: entry.env }, {
      minAgeMs: o.minAgeMs, exclude: o.exclude, malwareList: list, cache, fetchImpl: deps.lookupFetch, now: deps.now, userAgent: `warden-protect/${version}`,
      registry: { env: o.env, cwd: folder, alsoCwd: o.cwd, home: o.home, ...(deps.globalNodeModules ? { globalNodeModules: deps.globalNodeModules } : {}) } });
    const plan = planLine(entry.args, line, result?.checked ?? [], { minAgeMs: o.minAgeMs, now: now.getTime(), dependencies: o.dependencies && !o.wrap, update: o.update && !o.wrap, repairOnly: o.wrap,
      npmWaits: result?.npmWaits, limit: result?.limit, listed: (spec, v) => namedRelease(list, spec.ecosystem!, spec.name!, v) });
    // A malicious release in a launcher cache ran here before; no launch line mends that.
    for (const f of result?.findings ?? []) if (f.code === 'MALICIOUS_COPY_CACHED') { plan.notes.push({ code: 'malicious', detail: f.message }); plan.verdict = 'stop'; plan.args = [...entry.args]; }
    if (o.wrap && result && startsPackage(line) && plan.verdict !== 'stop') return { ...server, ...wrapLine(o, entry, plan.args, version), verdict: 'change', notes: plan.notes, ...(plan.person ? { person: true } : {}) };
    return { ...server, ...plan };
  }));
  plans.forEach((plan, i) => found[i]!.file.servers.push(plan));
  if (o.apply) await apply(o, files, now);
  return { files, applied: o.apply, ...(malware ? { malwareList: { from: malware.from, ...(malware.createdAt ?? list?.sources.length ? { date: malware.createdAt ?? list!.sources.map(s => s.date).sort().pop() } : {}), ...(malware.error ? { error: malware.error } : {}), ...(malware.missing ? { missing: malware.missing } : {}) } } : {}) };
}

const WARDEN = '@aimarket/warden';
/** The first WARDEN that looks a release up before it starts a server. */
const CHECKS_SINCE = '0.45.0';
const checksReleases = (written: string) => { const m = /^[\^~=v]*0\.(\d+)/.exec(written); return !m || Number(m[1]) >= 45; };

/** A line that starts through WARDEN already: is that WARDEN one that checks releases, and is it told to? */
function wrappedPlan(args: string[], version: string): LinePlan {
  const at = args.findIndex(a => a === WARDEN || a.startsWith(`${WARDEN}@`)), written = at < 0 ? undefined : args[at]!.slice(WARDEN.length + 1);
  const own = args.slice(0, args.indexOf('--', at + 1)), age = own[own.indexOf('--min-release-age') + 1];
  if (own.includes('--min-release-age') && /^0[dh]?$/.test(age ?? '')) return { verdict: 'keep', args, notes: [{ code: 'not-a-package', detail: 'started through WARDEN with the release check switched off (--min-release-age 0)' }] };
  if (written && !checksReleases(written)) {
    return { verdict: 'change', args: args.map((a, i) => i === at ? `${WARDEN}@${version}` : a), notes: [{ code: 'not-a-package', detail: `started through WARDEN ${written}, which does not look at releases; ${version} does, at every start` }] };
  }
  return { verdict: 'keep', args, notes: [{ code: 'not-a-package', detail: at < 0 ? `started through the WARDEN installed here, which checks the release at every start from ${CHECKS_SINCE} on` : 'started through WARDEN, which checks the release at every start' }] };
}

const ageText = (ms: number) => ms % (24 * HOUR_MS) ? `${ms / HOUR_MS}h` : String(ms / (24 * HOUR_MS));

/** `npx -y @aimarket/warden@… wrap … -- <the line>`, in the form this entry can be started with. */
function wrapLine(o: ProtectOptions, entry: LaunchEntry, args: string[], version: string): { command: string; args: string[] } {
  // Two clients, or two projects, may each have a `github` that starts something else; under one id the second would be
  // refused as a changed server. So the id says which line it stands for.
  const id = `${pinIdFor(entry.key).slice(0, 119)}-${digest(entry.command, entry.args).slice(0, 8)}`;
  const options = [...(o.minAgeMs !== DEFAULT_MIN_AGE_MS ? ['--min-release-age', ageText(o.minAgeMs)] : []),
    ...o.exclude.flatMap(name => ['--min-release-age-exclude', name]), ...(o.dependencies ? [] : ['--no-dependency-cutoff']), ...(o.malwareUpdate ? [] : ['--no-malware-update'])];
  const start = ['-y', `${WARDEN}@${version}`, 'wrap', '--id', id, ...options, '--', entry.command, ...args];
  // A Windows client that needs `cmd /c` for npx needs it for this npx too.
  if (/^cmd(\.exe)?$/i.test(basename(entry.command))) return { command: entry.command, args: ['/c', 'npx', ...start] };
  // A full path in a config is there because the client does not find programs by name.
  if (!isAbsolute(entry.command)) return { command: 'npx', args: start };
  if (/^npx(\.cmd)?$/i.test(basename(entry.command))) return { command: entry.command, args: start };
  const beside = [dirname(entry.command), dirname(process.execPath)].map(d => join(d, process.platform === 'win32' ? 'npx.cmd' : 'npx')).find(p => existsSync(p));
  return { command: beside ?? 'npx', args: start };
}

/** Replace a file in one step, through a link if it is one, with its own permissions. */
async function replaceFile(path: string, text: string): Promise<void> {
  const file = await realpath(path), mode = (await stat(file)).mode & 0o777, temp = `${file}.warden-${process.pid}`;
  // Renaming needs no right to the file itself, but whoever made it read-only did not want it changed.
  if (!(mode & 0o222)) throw new Error('the file is read-only');
  try { await writeFile(temp, text, { mode, flag: 'wx' }); await chmod(temp, mode); await rename(temp, file); }
  finally { await rm(temp, { force: true }).catch(() => {}); }
}

const at = (path: readonly string[]) => JSON.stringify(path);

async function apply(o: ProtectOptions, files: FilePlan[], now: Date): Promise<void> {
  const file = recordPath(o.stateDir), run: ProtectRecord['runs'][number] = { at: now.toISOString(), changes: [] };
  const earlier = (await readState<ProtectRecord>(file).catch(() => undefined))?.runs ?? [];
  const keep = (changes: Recorded[]) => writeState(file, { runs: [...earlier, ...(changes.length ? [{ ...run, changes }] : [])].slice(-MAX_RUNS) } satisfies ProtectRecord);
  for (const f of files) {
    const wanted = f.servers.filter(s => s.verdict === 'change');
    if (!wanted.length) continue;
    const done: Recorded[] = [];
    try {
      // Claude Code keeps its own state in ~/.claude.json and may have written it since the plan was made.
      let text = await readConfig(f.path);
      for (const s of wanted) {
        const entry = findLaunches(text).find(e => at(e.path) === at(s.entry.path) && digest(e.command, e.args) === digest(s.before.command, s.before.args));
        if (!entry) { s.notes.push({ code: 'cannot-edit', detail: 'the file changed while the plan was made' }); s.verdict = 'ask'; continue; }
        text = rewriteLaunch(text, entry, s.command, s.args);
        done.push({ path: f.path, key: s.key, at: entry.path, ...(entry.command !== s.command ? { command: entry.command } : {}),
          args: align(entry.args, s.args).map((to, i) => to ?? entry.args[i]!), before: digest(entry.command, entry.args), after: digest(s.command, s.args) });
      }
      if (!done.length) continue;
      // The record goes first: a change that is on disk can always be undone.
      await keep([...run.changes, ...done]);
      await replaceFile(f.path, text);
      run.changes.push(...done);
      f.written = true;
    } catch (err) {
      f.error = `not written: ${reason(err)}`;
      if (done.length) await keep(run.changes).catch(() => {});
    }
  }
}

/** One step back: the last --apply that changed something in the files asked for. */
async function undo(o: ProtectOptions): Promise<Pick<ProtectReport, 'undone' | 'undoneOf' | 'earlier'>> {
  const runs = (await readState<ProtectRecord>(recordPath(o.stateDir)))?.runs ?? [];
  const only = o.configs.length || o.project || o.clients ? new Set(await Promise.all((await sources(o)).map(s => real(s.path)))) : undefined;
  const files = new Map<string, string>();
  for (const c of runs.flatMap(r => r.changes)) if (!files.has(c.path)) files.set(c.path, await real(c.path));
  const mine = (c: Recorded) => !only || only.has(files.get(c.path)!);
  const run = runs.filter(r => r.changes.some(mine)).pop();
  if (!run) return { undone: [], earlier: 0 };
  const out: UndoResult[] = [], left: Recorded[] = run.changes.filter(c => !mine(c));
  for (const path of [...new Set(run.changes.filter(mine).map(c => c.path))]) {
    const changes = run.changes.filter(c => c.path === path), results: UndoResult[] = [];
    try {
      let text = await readConfig(path), changed = false;
      for (const c of changes) {
        const entry = findLaunches(text).find(e => at(e.path) === at(c.at) && digest(e.command, e.args) === c.after);
        if (!entry) { results.push({ path, key: c.key, ok: false, why: 'its launch line was changed or removed since; left as it is' }); continue; }
        const command = c.command ?? entry.command, args = c.args.map(a => typeof a === 'number' ? entry.args[a]! : a);
        if (digest(command, args) !== c.before) throw new Error('the record of this change is damaged');
        text = rewriteLaunch(text, entry, command, args);
        results.push({ path, key: c.key, ok: true });
        changed = true;
      }
      if (changed) await replaceFile(path, text);
      out.push(...results);
    } catch (err) {
      left.push(...changes);
      out.push(...changes.map(c => ({ path, key: c.key, ok: false, why: reason(err) })));
    }
  }
  const rest = runs.flatMap(r => r !== run ? [r] : left.length ? [{ ...r, changes: left }] : []);
  const earlier = runs.filter(r => r !== run && r.changes.some(mine)).length;
  await writeState(recordPath(o.stateDir), { runs: rest } satisfies ProtectRecord);
  return { undone: out, undoneOf: run.at, earlier };
}

// ── text ─────────────────────────────────────────────────────────────────────

const day = (iso: string) => iso.slice(0, 10);

function sentence(n: PlanNote, now: number, minAgeMs: number): string {
  const v = displaySafe(n.version ?? '', 60), was = displaySafe(n.instead ?? '', 60), detail = displaySafe(n.detail ?? '', 400);
  const age = (iso?: string) => iso ? describeAge(now - Date.parse(iso)) : 'an unknown time';
  const name = displaySafe((n.package ?? '').replace(/^(npm|pypi):/, ''), 120);
  switch (n.code) {
    case 'pinned': return `${name} ${v} was published ${age(n.publishedAt)} ago${n.excluded ? '; accepted at any age, as you asked' : ''}.`;
    case 'held-back': return `${name} ${was} is ${age(n.insteadPublishedAt)} old, under the limit of ${describeAge(minAgeMs)}${n.readyAt ? ` until ${day(n.readyAt)}` : ''}; ${v} is ${age(n.publishedAt)} old.`;
    case 'replaced-removed': return `The registry no longer has ${name} ${was}. A release is pulled when it is broken or malicious: find out which before you go on. ${v} is ${age(n.publishedAt)} old.`;
    case 'replaced-malicious': return `${name} ${was} is listed as malware (${detail}). ${v} is not listed and is ${age(n.publishedAt)} old.`;
    case 'updated': return `${name}: ${was} -> ${v}, published ${age(n.publishedAt)} ago.`;
    case 'exact': return `${name} ${v} is exact already, ${age(n.publishedAt)} old${n.newer ? `; ${displaySafe(n.newer, 60)} is newer${n.excluded ? '' : ' and old enough'} (--update)` : ''}.`;
    case 'exact-too-new': return `${name} ${v} is pinned and only ${age(n.publishedAt)} old. ${was ? `${was} is old enough; ` : ''}wait until ${day(n.readyAt!)} or change it yourself.`;
    case 'no-older': return `${name} has no release older than ${describeAge(minAgeMs)}: ${v} is ${age(n.publishedAt)} old. Wait until ${day(n.readyAt!)}.`;
    case 'malicious': return n.package ? `${name} ${v} is listed as malware (${detail}). Do not start it.` : detail;
    case 'removed': return `The registry no longer has ${name} ${v}, and there is no other release to use. Do not start a cached copy.`;
    case 'quarantined': return `${n.package?.startsWith('npm:') ? `npm has replaced ${name} with a placeholder, which it does after removing malware` : `PyPI has quarantined ${name}: it was reported as malware`}. Do not start a cached copy.`;
    case 'not-found': return `The public registry has no ${name}: whoever registers the name decides what runs here. Check the spelling.`;
    case 'unknown': return `${name}: ${detail || 'the registry did not answer'}. Its release was not checked.`;
    case 'not-checked': return `Which release this line gets was not checked: ${detail}.`;
    case 'npm-waits': return `No date is written for its dependencies: npm waits by itself here (min-release-age=${detail}), and some versions of npm 11 refuse the two together.`;
    case 'private': return `${name}: ${detail}.`;
    case 'installed': return `${name}${v ? ` ${v}` : ''} runs from ${detail}, not from the registry.`;
    case 'excluded': return `${name}${v ? ` ${v}` : ''}: accepted at any age, as you asked.`;
    case 'not-a-package': return detail ? `${detail[0]!.toUpperCase()}${detail.slice(1)}.` : 'Not started from npm or PyPI.';
    case 'cannot-edit': return `${name ? `${name} ${v} would be right, but ` : ''}the line cannot be edited: ${detail}.`;
    case 'dependencies': return `Its dependencies stay as they were on ${day(n.date!)}.`;
  }
}

function displayPath(path: string, o: ProtectOptions): string {
  const rel = relative(o.cwd, path);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return rel;
  return path.startsWith(o.home + sep) ? '~' + path.slice(o.home.length) : path;
}

/** Only the arguments that change are printed: a launch line may carry a token. */
function diff(s: ServerPlan): string[] {
  const was = s.before.args, inner = unwrapWarden(s.before.command, was) ? undefined : unwrapWarden(s.command, s.args), args = inner?.args ?? s.args;
  const to = align(was, args), stays = new Set(to);
  return [...(inner ? [`+ ${[s.command, ...s.args.slice(0, s.args.length - inner.args.length - 1)].map(a => displaySafe(a, 200)).join(' ')} (then the line as it was)`] : []),
    ...was.filter((_, i) => to[i] === undefined).map(a => `- ${displaySafe(a, 300)}`), ...args.filter((_, i) => !stays.has(i)).map(a => `+ ${displaySafe(a, 300)}`)];
}

const word = (a: string) => /^[\w@%+=:,./~^-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`;
/** The command to give next, with the choices this one was given. */
function again(o: ProtectOptions, ...flags: string[]): string {
  const start = o.env.npm_command === 'exec' ? `npx -y ${WARDEN}@${packageVersion()}` : 'warden-mcp';
  const chosen = flags[0] === '--undo' ? [] : [...(o.update ? ['--update'] : []), ...(o.wrap ? ['--wrap'] : []), ...(o.minAgeMs !== DEFAULT_MIN_AGE_MS ? ['--min-release-age', ageText(o.minAgeMs)] : []),
    ...o.exclude.flatMap(n => ['--min-release-age-exclude', n]), ...(o.dependencies ? [] : ['--no-dependency-cutoff']), ...(o.malwareUpdate ? [] : ['--no-malware-update'])];
  return [start, 'protect', ...flags, ...o.configs, ...(o.project ? ['--project'] : []), ...(o.clients ?? []).flatMap(c => ['--client', c]), ...chosen,
    ...(o.stateDir !== defaultStateDir() ? ['--state-dir', o.stateDir] : [])].map(word).join(' ');
}

export function protectText(r: ProtectReport, o: ProtectOptions, now = Date.now()): string {
  const out: string[] = [];
  if (r.undone) {
    if (!r.undone.length) return 'Nothing to undo: no launch line changed by protect is on record.';
    for (const u of r.undone) out.push(`${u.ok ? 'restored' : 'NOT restored'}  ${displaySafe(u.key, 60)}  ${displayPath(u.path, o)}${u.why ? `: ${displaySafe(u.why, 300)}` : ''}`);
    return [...out, '', `This was the change of ${r.undoneOf!.slice(0, 16).replace('T', ' ')} UTC. Restart the clients to use the restored lines.${r.earlier ? ` ${r.earlier} earlier change${r.earlier === 1 ? '' : 's'} can be undone the same way.` : ''}`].join('\n');
  }
  const all = r.files.flatMap(f => f.servers), count = (v: LinePlan['verdict']) => all.filter(s => s.verdict === v).length;
  const n = r.applied ? r.files.filter(f => f.written).flatMap(f => f.servers).filter(s => s.verdict === 'change').length : count('change');
  if (!r.files.length) return 'No MCP client config found. Pass a file, or run where .mcp.json lives. `scan` lists every place that is looked in.';
  for (const f of r.files) {
    out.push(`${displayPath(f.path, o)}${f.error ? `: ${displaySafe(f.error, 300)}` : f.servers.length ? '' : ': no server is started as a program here'}`);
    for (const s of f.servers) {
      const mark = { change: f.written ? 'changed' : 'change', keep: 'keep', stop: 'STOP', ask: 'CHECK' }[s.verdict];
      out.push(`  ${mark.padEnd(8)} ${displaySafe(s.key, 60)}`);
      if (s.verdict === 'change') for (const line of diff(s)) out.push(`           ${line}`);
      for (const n of s.notes) out.push(`           ${sentence(n, now, o.minAgeMs)}`);
    }
    out.push('');
  }
  if (r.malwareList?.error) out.push(`Today's malware list is not in use (${displaySafe(r.malwareList.error, 200)}); the one of ${day(r.malwareList.date ?? '')} was used.`);
  if (r.malwareList?.missing) out.push(`The malware list in use has no records from ${missingSources(r.malwareList.missing)}.`);
  const lines = (k: number) => `${k} launch line${k === 1 ? '' : 's'}`;
  if (r.applied) out.push(n ? `${lines(n)} changed. Restart the clients to use them. To go back: ${again(o, '--undo')}` : 'Nothing was changed.');
  else out.push(n ? `${lines(n)} would change. Nothing was written. To write: ${again(o, '--apply')}` : 'Nothing to change.');
  if (count('stop')) out.push(`${count('stop')} server${count('stop') === 1 ? '' : 's'} should not be started: see STOP above.`);
  const people = all.filter(s => s.verdict !== 'stop' && needsPerson(s)).length;
  if (people) out.push(`${people} server${people === 1 ? ' needs' : 's need'} a decision of yours: see ${all.some(s => s.verdict === 'ask') ? 'CHECK' : 'the notes'} above.`);
  return out.join('\n');
}
const needsPerson = (s: ServerPlan) => s.verdict === 'stop' || s.verdict === 'ask' || !!s.person;

/** `warden-mcp protect …`: returns the process exit code. */
export async function runProtectCli(argv: string[]): Promise<number> {
  try {
    const o = parseProtectArgs(argv);
    if (o === 'help') { process.stdout.write(PROTECT_USAGE + '\n'); return 0; }
    const report = await runProtect(o);
    if (o.json) {
      const servers = (f: FilePlan) => f.servers.map(s => ({ key: s.key, verdict: s.verdict, ...(s.person ? { person: true } : {}), changes: s.verdict === 'change' ? diff(s) : [], notes: s.notes }));
      process.stdout.write(JSON.stringify({ tool: 'warden-protect', version: packageVersion(), applied: report.applied, minReleaseAgeHours: o.minAgeMs / 3_600_000,
        ...(report.malwareList ? { malwareList: report.malwareList } : {}), ...(report.undone ? { undone: report.undone, ...(report.undoneOf ? { undoneOf: report.undoneOf } : {}), earlier: report.earlier } : {}),
        files: report.files.map(f => ({ path: f.path, client: f.client, ...(f.error ? { error: f.error } : {}), ...(f.written ? { written: true } : {}), servers: servers(f) })) }, null, 2) + '\n');
    } else process.stdout.write(protectText(report, o) + '\n');
    if (report.undone) return report.undone.every(u => u.ok) ? 0 : 1;
    if (report.files.some(f => f.error)) return 2;
    return report.files.some(f => f.servers.some(needsPerson)) ? 1 : 0;
  } catch (err) {
    process.stderr.write(`warden-mcp protect: ${displaySafe(err instanceof Error ? err.message : String(err), 2000)}\nRun warden-mcp protect --help for options.\n`);
    return 2;
  }
}
