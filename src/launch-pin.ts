/**
 * Write the version WARDEN checked into a launch line, and a date that holds its dependencies.
 *
 *   npx -y some-mcp            ->  npx -y --before=2026-12-23T10:00:00Z some-mcp@1.4.2
 *   uvx some-mcp serve         ->  uvx --exclude-newer=2026-12-23T10:00:00Z some-mcp@1.4.2 serve
 *
 * An exact version fixes the package itself. Its dependencies are resolved again whenever the launcher builds a new
 * environment (another machine, a cleared cache), so the same pin can run different code next week. A date fixes
 * those too: npm's `before` and uv's `exclude-newer` ignore every release published after it, for the whole tree.
 * npm 10 and 11 both honour `before` for `npx`; `min-release-age` is silently ignored by npm 10.
 *
 * No Node imports: the page at docs/landing/pin loads this file in a browser.
 */
import type { LaunchLine, LaunchManager, LaunchSpec } from './launch-package.js';
import { HOUR_MS } from './release-age.js';

/** The option that hides later releases from the whole dependency tree. Other launchers have none that works per run. */
const CUTOFF_OPTION: Partial<Record<LaunchManager, string>> = { npx: '--before', npm: '--before', uvx: '--exclude-newer' };
/** Options that only say "do not ask": the date goes after them, so the line still starts the way people know it. */
const QUIET = new Set(['-y', '--yes', '-q', '--quiet', '--silent']);

export function holdsDependencies(manager: LaunchManager | undefined): boolean {
  return !!manager && !!CUTOFF_OPTION[manager];
}

/** A limit as uv takes it: a date, or an age such as `3 days`, `1 week`, `P3D`; undefined for anything else. */
export function limitAt(value: string, now: number): number | undefined {
  if (/^\d{4}-\d\d-\d\d/.test(value)) { const at = Date.parse(value); return Number.isNaN(at) ? undefined : at; }
  const m = /^(\d{1,4})\s*(h|hours?|d|days?|w|weeks?)(?:\s+ago)?$/i.exec(value.trim()) ?? /^PT?(\d{1,4})([HDW])$/i.exec(value.trim());
  return m ? now - Number(m[1]) * ({ h: 1, d: 24, w: 168 } as Record<string, number>)[m[2]![0]!.toLowerCase()]! * HOUR_MS : undefined;
}

/** The date limit a line already carries, when it is an absolute one its launcher is known to honour. */
export function lineCutoff(line: LaunchLine): number | undefined {
  if (!line.cutoff || !line.manager || line.cutoff.flag !== CUTOFF_OPTION[line.manager] || !/^\d{4}-\d\d-\d\d/.test(line.cutoff.value)) return undefined;
  const at = Date.parse(line.cutoff.value);
  return Number.isNaN(at) ? undefined : at;
}

/**
 * The date to write: old enough that a dependency hijacked today is out of reach, and an hour after the package itself
 * was published, because packages released together (a workspace) reach the registry minutes apart.
 */
export function dependencyCutoff(publishedAt: number, now: number, minAgeMs: number): number {
  // Whole seconds, as it is written, so that a remembered date and the one in a config are the same.
  return Math.floor(Math.min(now, Math.max(now - minAgeMs, publishedAt + HOUR_MS)) / 1000) * 1000;
}

/**
 * *args* told to use what npm has on disk before asking the registry. For a start while the registry does not answer:
 * npx otherwise retries for more than a minute before it runs the copy it has, and an MCP client gives up sooner.
 */
export function fromDisk(args: readonly string[], line: LaunchLine): string[] {
  if (line.inShell || (line.manager !== 'npx' && line.manager !== 'npm') || args.some(a => /^--(prefer-)?offline/.test(a))) return [...args];
  let at = line.options;
  while (QUIET.has(args[at] ?? '')) at++;
  return [...args.slice(0, at), '--prefer-offline', ...args.slice(at)];
}

/** Why this spec cannot be rewritten, or undefined when it can. */
export function unpinnable(spec: LaunchSpec, args: readonly string[], line?: LaunchLine): string | undefined {
  if (line?.inShell) return 'it stands inside a shell command';
  if (!spec.at) return 'it has no argument of its own';
  if (spec.alias) return 'it is an npm alias';
  if (args[spec.at.index]!.includes(';')) return 'it carries an environment marker';
  return undefined;
}

function pinnedText(line: LaunchLine, spec: LaunchSpec, written: string, version: string): string {
  if (spec.ecosystem === 'npm') return `${spec.name}@${version}`;
  const name = /^[A-Za-z0-9._-]+/.exec(written)![0];
  // `uvx pkg@1.2` is uv's own form for a command; a requirement (--from, --with, --spec, extras) is written with ==.
  return spec.at!.positional && line.manager === 'uvx' && !spec.extras ? `${name}@${version}` : `${name}${spec.extras ?? ''}==${version}`;
}

/**
 * *args* with each spec in *versions* pinned and, when *cutoff* is given, the date option set. A date the line already
 * carries stays unless *moveCutoff*. Throws for a spec {@link unpinnable} names.
 */
export function pinLaunch(args: readonly string[], line: LaunchLine, versions: ReadonlyMap<LaunchSpec, string>, cutoff?: number, moveCutoff = false): string[] {
  const out = [...args];
  for (const [spec, version] of versions) {
    const why = unpinnable(spec, args, line);
    if (why) throw new Error(`${spec.name} cannot be pinned: ${why}`);
    const { index, prefix } = spec.at!;
    out[index] = prefix + pinnedText(line, spec, args[index]!.slice(prefix.length), version);
  }
  const option = line.manager && CUTOFF_OPTION[line.manager];
  if (!option || cutoff === undefined || line.inShell) return out;
  const value = new Date(cutoff).toISOString().slice(0, 19) + 'Z';
  if (line.cutoff) {
    if (!moveCutoff || line.cutoff.flag !== option) return out;
    const inline = out.findIndex(a => a.startsWith(`${option}=`));
    if (inline >= 0) out[inline] = `${option}=${value}`;
    else { const at = out.indexOf(option); if (at >= 0) out[at + 1] = value; }
    return out;
  }
  let at = line.options;
  while (QUIET.has(out[at] ?? '')) at++;
  out.splice(at, 0, `${option}=${value}`);
  return out;
}
