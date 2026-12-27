/**
 * What a launch line should be: the releases WARDEN would start today, written down.
 *
 * `protect` and the page docs/landing/pin both ask here, so a person who pastes a config into the page gets the lines
 * the command would write. The answer is data (codes and values), because the page says it in five languages.
 *
 * No Node imports: the page loads this file in a browser.
 */
import type { LaunchLine, LaunchSpec } from './launch-package.js';
import { dependencyCutoff, holdsDependencies, lineCutoff, pinLaunch, unpinnable } from './launch-pin.js';
import type { ReleaseCheck } from './release-age.js';

export type PlanCode =
  /** The newest release is old enough: it is written down. */
  | 'pinned'
  /** The newest release is too new: the newest older one is written down. */
  | 'held-back'
  /** The release the line names is gone from the registry, or is listed as malware: another one is written down. */
  | 'replaced-removed' | 'replaced-malicious'
  /** `--update`: a newer release that is old enough is written down. */
  | 'updated'
  /** The line names an exact release already. */
  | 'exact'
  /** The exact release is younger than the limit: left as it is, for a person to decide. */
  | 'exact-too-new'
  /** Nothing in the registry can be started: too new without an older one, malicious, gone, quarantined. */
  | 'no-older' | 'malicious' | 'removed' | 'quarantined'
  /** The registry has no package of this name: anybody can register it. */
  | 'not-found'
  | 'unknown' | 'private' | 'installed' | 'excluded' | 'not-a-package' | 'cannot-edit'
  /** A package manager starts here, but which release it gets cannot be told from the line. */
  | 'not-checked'
  /** No date is written: npm is told to wait here (`min-release-age`) and refuses both together. */
  | 'npm-waits'
  /** A date now holds the dependencies. */
  | 'dependencies';

export interface PlanNote {
  code: PlanCode;
  /** `npm:pkg` or `pypi:pkg`. */
  package?: string;
  /** The release the line now names, or the one the note is about. */
  version?: string;
  publishedAt?: string;
  /** held-back and replaced: the release that was not taken. */
  instead?: string;
  insteadPublishedAt?: string;
  /** The operator accepts this package at any age. */
  excluded?: boolean;
  /** exact: a newer release that is old enough. */
  newer?: string;
  readyAt?: string;
  /** An advisory id, a path, a registry's answer, a reason. */
  detail?: string;
  /** dependencies: the date. */
  date?: string;
}

export interface LinePlan {
  /** `change`: *args* is the new line. `keep`: fine as it is. `stop`: do not start it. `ask`: a person has to decide. */
  verdict: 'change' | 'keep' | 'stop' | 'ask';
  args: string[];
  notes: PlanNote[];
  /** Another package of the line needs a person, whatever happens to the rest. */
  person?: boolean;
}

export interface PlanOptions {
  minAgeMs: number;
  now: number;
  /** Write a date that holds the dependencies, where the launcher has an option for it. */
  dependencies?: boolean;
  /** Move exact releases and dates forward to the newest release that is old enough. */
  update?: boolean;
  /** Change only a release that cannot be started any more: `wrap` picks the others at every start. */
  repairOnly?: boolean;
  /** npm's own `min-release-age` here: `--before` beside it makes npm 11.11 to 11.15 stop. */
  npmWaits?: string;
  /** A date limit npm or uv has set here: the written date does not go past it. */
  limit?: number;
  /** The advisory that lists this release as malware. */
  listed?: (spec: LaunchSpec, version: string) => string | undefined;
}

/** Reasons a line is not looked up that ask nothing of a person: the package is theirs. */
const OWN = new Set(['a private registry', 'a local path']);

export function planLine(args: readonly string[], line: LaunchLine, checked: ReadonlyArray<{ spec: LaunchSpec; check: ReleaseCheck }>, opts: PlanOptions): LinePlan {
  const same = (verdict: LinePlan['verdict'], notes: PlanNote[]): LinePlan => ({ verdict, args: [...args], notes });
  if (!checked.length && line.unread) return same(OWN.has(line.unread) ? 'keep' : 'ask', [{ code: 'not-checked', detail: line.unread }]);
  if (!checked.length) return same('keep', [{ code: 'not-a-package', ...(line.specs[0]?.reason ? { detail: line.specs[0].reason } : {}) }]);
  const notes: PlanNote[] = [], versions = new Map<LaunchSpec, string>();
  let settled = true, stop = false, ask = false, newestAt = 0;
  for (const { spec, check } of checked) {
    const note = decide(spec, check, opts);
    const cannot = note.version !== undefined && note.version !== spec.version ? unpinnable(spec, args, line) : undefined;
    if (cannot && CHANGES.has(note.code)) {
      settled = false;
      // `wrap` holds such a line to the same rules at every start, so only a release that must not run is said here.
      const bad = note.code.startsWith('replaced');
      if (bad) { notes.push(note); stop = true; } else if (!opts.repairOnly) ask = true;
      notes.push({ code: 'cannot-edit', package: check.package, version: note.version, detail: cannot });
      continue;
    }
    notes.push(note);
    if (STOPS.has(note.code)) stop = true;
    if (note.code === 'exact-too-new' || note.code === 'not-found' || (note.code === 'unknown' && !opts.repairOnly)) ask = true;
    if (CHANGES.has(note.code)) { if (!opts.repairOnly || note.code.startsWith('replaced')) versions.set(spec, note.version!); }
    else if (note.code !== 'exact') settled = false;
    if (note.publishedAt) newestAt = Math.max(newestAt, Date.parse(note.publishedAt));
  }
  if (line.unread) { notes.push({ code: 'not-checked', detail: line.unread }); settled = false; if (!OWN.has(line.unread)) ask = true; }
  if (stop) return same('stop', notes);
  const moves = opts.update && lineCutoff(line) !== undefined;
  const wantsDate = opts.dependencies && settled && holdsDependencies(line.manager) && !line.inShell && (!line.cutoff || moves);
  if (wantsDate && opts.npmWaits) notes.push({ code: 'npm-waits', detail: opts.npmWaits });
  const cutoff = wantsDate && !opts.npmWaits ? Math.min(dependencyCutoff(newestAt, opts.now, opts.minAgeMs), opts.limit ?? Infinity) : undefined;
  const next = pinLaunch(args, line, versions, cutoff, moves);
  if (cutoff !== undefined) notes.push({ code: 'dependencies', date: new Date(cutoff).toISOString() });
  const changed = JSON.stringify(next) !== JSON.stringify(args);
  return { verdict: changed ? 'change' : ask ? 'ask' : 'keep', args: next, notes, ...(ask ? { person: true } : {}) };
}

const CHANGES = new Set<PlanCode>(['pinned', 'held-back', 'replaced-removed', 'replaced-malicious', 'updated']);
const STOPS = new Set<PlanCode>(['no-older', 'malicious', 'removed', 'quarantined']);

function decide(spec: LaunchSpec, check: ReleaseCheck, opts: PlanOptions): PlanNote {
  const base = { package: check.package };
  const now = { ...(check.version ? { version: check.version } : {}), ...(check.publishedAt ? { publishedAt: check.publishedAt } : {}) };
  const use = check.use ? { version: check.use, ...(check.usePublishedAt ? { publishedAt: check.usePublishedAt } : {}),
    ...(check.version ? { instead: check.version } : {}), ...(check.publishedAt ? { insteadPublishedAt: check.publishedAt } : {}) } : undefined;
  const id = check.version ? opts.listed?.(spec, check.version) : undefined;
  if (id) return check.use && check.state !== 'installed' ? { ...base, code: 'replaced-malicious', ...use, detail: id } : { ...base, code: 'malicious', ...now, detail: id };
  switch (check.state) {
    case 'quarantined': return { ...base, code: 'quarantined' };
    case 'removed': return use ? { ...base, code: 'replaced-removed', ...use } : { ...base, code: 'removed', ...now };
    case 'unknown': case 'private': case 'installed':
      if (check.missing) return { ...base, code: 'not-found', ...now };
      return { ...base, code: check.state, ...now, ...(check.note ? { detail: check.note } : {}) };
    case 'excluded':
      if (check.missing || !check.version) return { ...base, code: 'excluded', ...now };
      if (!check.exact) return { ...base, code: 'pinned', ...now, excluded: true };
      return { ...exact(base, now, check, opts), excluded: true };
    case 'too-new':
      if (check.exact) return { ...base, code: 'exact-too-new', ...now, ...(check.readyAt ? { readyAt: check.readyAt } : {}), ...(check.use ? { instead: check.use } : {}) };
      return use ? { ...base, code: 'held-back', ...use, ...(check.readyAt ? { readyAt: check.readyAt } : {}) } : { ...base, code: 'no-older', ...now, ...(check.readyAt ? { readyAt: check.readyAt } : {}) };
    case 'ok':
      if (!check.exact) return { ...base, code: 'pinned', ...now };
      return exact(base, now, check, opts);
  }
}

function exact(base: { package: string }, now: Pick<PlanNote, 'version' | 'publishedAt'>, check: ReleaseCheck, opts: PlanOptions): PlanNote {
  return check.newer && opts.update ? { ...base, code: 'updated', version: check.newer, ...(check.usePublishedAt ? { publishedAt: check.usePublishedAt } : {}), instead: check.version! }
    : { ...base, code: 'exact', ...now, ...(check.newer ? { newer: check.newer } : {}) };
}
