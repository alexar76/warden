/**
 * The page https://warden.modelmarket.dev/pin/ without its markup: text in, checked text out.
 *
 * Accepts a client's config file or launch lines as READMEs print them (`npx -y pkg`, `claude mcp add x -- uvx pkg`).
 * Decisions come from the modules `warden-mcp protect` uses, so both give the same answer.
 */
import { findLaunches, rewriteLaunch } from '../src/config-edit.js';
import { elsewhere, npmFromEnv, withSettings, type Env } from '../src/launch-env.js';
import { launchLine, steps, type LaunchSpec } from '../src/launch-package.js';
import { limitAt, lineCutoff } from '../src/launch-pin.js';
import { confirmedMalware, type MalwareIndex } from '../src/malware-match.js';
import { planLine, type LinePlan } from '../src/protect-plan.js';
import { checkRelease, isExcluded, registrySpecs, type PackageReleases, type ReleaseCheck } from '../src/release-age.js';

export interface PinOptions {
  minAgeMs: number;
  dependencies: boolean;
  /** Packages of a private registry: their names are not sent anywhere. */
  skip?: readonly string[];
  list?: MalwareIndex;
  fetchImpl?: typeof fetch;
  now?: () => Date;
}
export interface PinRow extends LinePlan { key: string; warden?: boolean }
/** `toml`: Codex keeps its servers in a TOML file, which this page does not read. */
export interface PinResult { kind: 'config' | 'lines' | 'toml'; rows: PinRow[]; output: string }

const WARDEN = '@aimarket/warden';

async function plan(command: string, args: readonly string[], entryEnv: Env, o: PinOptions, cache: Map<string, Promise<PackageReleases>>): Promise<LinePlan & { warden?: boolean }> {
  const line = launchLine(command, args);
  if (line.specs[0]?.name === WARDEN || /(^|[\\/])warden-mcp(\.cmd)?$/.test(command)) return { verdict: 'keep', args: [...args], notes: [], warden: true };
  const listed = (spec: LaunchSpec, version: string) => confirmedMalware(o.list, spec.ecosystem!, spec.name!, version);
  // What the entry's own `env` says; the settings of the reader's computer stay unknown here, and the page says so.
  const env = { ...entryEnv, ...line.env }, npm = npmFromEnv(env), now = (o.now ?? (() => new Date()))().getTime();
  const checked = await Promise.all(registrySpecs(line).map(async asked => {
    const spec = withSettings(asked, { tag: npm.get('tag'), prerelease: env.UV_PRERELEASE }), other = elsewhere(asked, env), base = { package: `${spec.ecosystem}:${spec.name}`, exact: spec.version !== undefined, state: 'private' as const };
    const check: ReleaseCheck = isExcluded(spec.ecosystem!, spec.name!, o.skip) ? base : other ? { ...base, note: other }
      : await checkRelease(spec, { minAgeMs: o.minAgeMs, now: o.now, fetchImpl: o.fetchImpl, cache, asOf: lineCutoff(line) ?? (line.cutoff?.flag === '--exclude-newer' ? limitAt(line.cutoff.value, now) : undefined), avoid: (_e, _n, v) => listed(spec, v) !== undefined });
    return { spec: asked, check };
  }));
  return planLine(args, line, checked, { minAgeMs: o.minAgeMs, now, dependencies: o.dependencies, listed, npmWaits: npm.get('min-release-age') });
}

/** READMEs print a part of a config: `"mcpServers": {…}`, one `"name": {…}`, or the inside of one. What makes it whole. */
function around(text: string): [string, string] | undefined {
  const key = /^\ufeff?\s*"((?:\\.|[^"\\])+)"\s*:\s*\{/.exec(text)?.[1];
  if (key) return /^(mcpServers|servers|context_servers)$/.test(key) ? ['{', '\n}'] : ['{"mcpServers":{', '\n}}'];
  return /^\s*\{\s*"(type|command|args|env)"\s*:/.test(text) ? ['{"mcpServers":{"server":', '\n}}'] : undefined;
}

/** Throws a SyntaxError when the text looks like a config and cannot be read as one. */
export async function checkText(text: string, o: PinOptions): Promise<PinResult> {
  const cache = new Map<string, Promise<PackageReleases>>(), started = (o.now ?? (() => new Date()))();
  o = { ...o, now: () => started }; // one moment for the whole text, so every line gets the same date
  if (/^\s*\[[\w."' -]+\]\s*(#.*)?$/m.test(text) && /^\s*command\s*=/m.test(text)) return { kind: 'toml', rows: [], output: text };
  const whole = around(text);
  if (whole) { const r = await checkText(whole[0] + text + whole[1], o); return { ...r, output: r.output.slice(whole[0].length, -whole[1].length) }; }
  if (!/^\ufeff?\s*(\{|\/\/|\/\*)/.test(text)) return checkLines(text, o, cache);
  const entries = findLaunches(text), rows: PinRow[] = await Promise.all(entries.map(async e => ({ key: e.key, ...(e.problem ? { verdict: 'ask' as const, args: [], notes: [{ code: 'not-checked' as const, detail: e.problem }] } : await plan(e.command, e.args, e.env, o, cache)) })));
  let output = text;
  rows.forEach((row, i) => { if (row.verdict === 'change') output = rewriteLaunch(output, findLaunches(output)[i]!, entries[i]!.command, row.args); });
  return { kind: 'config', rows, output };
}

/** Words of a shell line with the text they were written as. */
function words(line: string): Array<{ raw: string; value: string }> {
  return [...line.matchAll(/(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s"'\\])+/g)].map(([raw]) => ({ raw, value: raw.replace(/"((?:\\.|[^"\\])*)"|'([^']*)'|\\(.)/g, (_m, d, s, c) => d !== undefined ? d.replace(/\\(["\\$`])/g, '$1') : s ?? c) }));
}
const quoted = (value: string) => /^[\w@%+=:,./~^-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;

async function checkLines(text: string, o: PinOptions, cache: Map<string, Promise<PackageReleases>>): Promise<PinResult> {
  const lines = text.replace(/\\\r?\n\s*/g, '').split(/\r?\n/);
  const one = async (line: string): Promise<{ row?: PinRow; line: string }> => {
    const w = words(line), at = w.findIndex((t, i) => launchLine(t.value, w.slice(i + 1).map(x => x.value)).manager !== undefined);
    if (at < 0) return { line };
    const args = w.slice(at + 1), p = await plan(w[at]!.value, args.map(a => a.value), Object.fromEntries(w.slice(0, at).flatMap(t => { const m = /^([A-Za-z_]\w*)=(.*)$/s.exec(t.value); return m ? [[m[1]!, m[2]!]] : []; })), o, cache);
    const row = { key: line.trim(), ...p };
    if (p.verdict !== 'change') return { row, line };
    const written = p.args.map(a => args.find(x => x.value === a)?.raw ?? quoted(a));
    return { row, line: /^\s*/.exec(line)![0] + [...w.slice(0, at + 1).map(t => t.raw), ...written].join(' ') + /\s*$/.exec(line)![0] };
  };
  const done = await Promise.all(lines.map(async (line) => {
    if (/^\s*#/.test(line)) return { rows: [], line };
    // `npm i -g x && npx y`: every command of the line is one of its own.
    const parts = await Promise.all(steps(line).map(async s => ({ ...await one(s.text), end: s.end })));
    return { rows: parts.flatMap(p => p.row ? [p.row] : []), line: parts.map(p => p.line + p.end).join('') };
  }));
  return { kind: 'lines', rows: done.flatMap(d => d.rows), output: done.map(d => d.line).join('\n') };
}
