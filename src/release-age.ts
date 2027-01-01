/**
 * How long ago was the release published that a launch line is about to run?
 *
 * A hijacked package keeps its name, its publisher, its provenance and its tool definitions, so nothing that reads
 * the tools can see it, and `npx -y pkg` or `uvx pkg` runs the code before there is anything to read. What such a
 * release cannot have is age: it is found and pulled within hours or days. So this module asks the public registry
 * which release the line would get and when it was published, and holds one that is younger than the limit.
 *
 * The question goes to the registry the launcher itself asks (registry.npmjs.org, pypi.org), names only the package,
 * and is answered from the registry's own clock: npm's `time`, PyPI's `upload-time` (PEP 700). The gates in index.ts
 * open no socket; this runs beside them, in `scan`, `wrap`, `protect` and on the page docs/landing/pin.
 *
 * Not covered: a launcher may start a copy it cached earlier, which can only be older than what the registry gives
 * today; and the package's own dependencies, which have ages of their own (launch-pin.ts holds those back by date).
 *
 * No Node imports: the page loads this file in a browser.
 */
import type { LaunchLine, LaunchSpec } from './launch-package.js';
import { compareReleases, isPrerelease, specTest, type Ecosystem } from './versions.js';

export const HOUR_MS = 3_600_000;
/** Of 46 npm packages with "mcp" in the name that look hijacked, OpenSSF listed 29 within a day, 35 within three, 37 within seven (docs/evidence/before-start-2026-12-26). */
export const DEFAULT_MIN_AGE_MS = 72 * HOUR_MS;
const MAX_ANSWER_BYTES = 96 * 1024 * 1024;

export interface Release {
  version: string;
  /** When its newest file was uploaded: PyPI accepts more files for a release after the first one. */
  publishedAt: number;
  /** PyPI yank or npm deprecation, with the reason if one was given. */
  withdrawn?: string;
}

export interface PackageReleases {
  ecosystem: Ecosystem;
  name: string;
  /** npm dist-tags. */
  tags: Record<string, string>;
  /** What the registry serves today. */
  releases: Release[];
  /** npm keeps the time of a release it no longer serves. */
  gone: Map<string, number>;
  /** PyPI project status other than `active` (PEP 792), e.g. `quarantined`. */
  status?: string;
}

export class RegistryError extends Error {
  constructor(message: string, readonly notFound = false) { super(message); }
}

export interface RegistryOptions { fetchImpl?: typeof fetch; timeoutMs?: number; userAgent?: string }

async function ask(url: string, accept: string, opts: RegistryOptions): Promise<any> {
  let res: Response;
  try {
    res = await (opts.fetchImpl ?? fetch)(url, {
      signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000),
      // A browser sends its own; a header it does not allow would cost a preflight the registries refuse.
      headers: { accept, ...(opts.userAgent ? { 'user-agent': opts.userAgent } : {}) },
    });
  } catch (err) { throw new RegistryError(`${new URL(url).host} did not answer (${err instanceof Error ? err.message : String(err)})`); }
  if (res.status === 404) throw new RegistryError(`${new URL(url).host} has no such package`, true);
  if (!res.ok) throw new RegistryError(`${new URL(url).host} answered HTTP ${res.status}`);
  const chunks: Uint8Array[] = [];
  let total = 0;
  const reader = res.body?.getReader();
  if (reader) for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_ANSWER_BYTES) { await reader.cancel().catch(() => {}); throw new RegistryError(`${new URL(url).host} sent more than ${MAX_ANSWER_BYTES} bytes`); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { bytes.set(c, at); at += c.byteLength; }
  try { return JSON.parse(new TextDecoder().decode(bytes)); }
  catch { throw new RegistryError(`${new URL(url).host} did not answer in JSON`); }
}

/** Every release of a public package, with its publication time. */
export async function fetchReleases(ecosystem: Ecosystem, name: string, opts: RegistryOptions = {}): Promise<PackageReleases> {
  return ecosystem === 'npm' ? fromNpm(name, await ask(`https://registry.npmjs.org/${encodeURIComponent(name)}`, 'application/json', opts))
    : fromPypi(name, await ask(`https://pypi.org/simple/${encodeURIComponent(name)}/`, 'application/vnd.pypi.simple.v1+json', opts));
}

export function fromNpm(name: string, doc: any): PackageReleases {
  const time = doc?.time && typeof doc.time === 'object' ? doc.time as Record<string, unknown> : {};
  const versions = doc?.versions && typeof doc.versions === 'object' ? doc.versions as Record<string, any> : {};
  const releases: Release[] = [], gone = new Map<string, number>();
  for (const [version, meta] of Object.entries(versions)) {
    const at = Date.parse(String(time[version] ?? ''));
    if (Number.isNaN(at)) continue;
    releases.push({ version, publishedAt: at, ...(meta?.deprecated ? { withdrawn: `deprecated: ${String(meta.deprecated)}` } : {}) });
  }
  for (const [version, at] of Object.entries(time)) {
    if (version === 'created' || version === 'modified' || version === 'unpublished' || Object.hasOwn(versions, version)) continue;
    const ms = Date.parse(String(at));
    if (!Number.isNaN(ms)) gone.set(version, ms);
  }
  const tags: Record<string, string> = {};
  for (const [tag, v] of Object.entries(doc?.['dist-tags'] ?? {})) if (typeof v === 'string') tags[tag] = v;
  return { ecosystem: 'npm', name, tags, releases, gone };
}

export function fromPypi(name: string, doc: any): PackageReleases {
  // The index lists files, not releases; `versions` names the releases, longest first so 1.0.post1 is not read as 1.0.
  const versions = (Array.isArray(doc?.versions) ? doc.versions.filter((v: unknown) => typeof v === 'string') as string[] : []).sort((a, b) => b.length - a.length);
  const byVersion = new Map<string, { at: number; yanked: string[]; files: number }>();
  for (const f of Array.isArray(doc?.files) ? doc.files : []) {
    const filename = String(f?.filename ?? ''), at = Date.parse(String(f?.['upload-time'] ?? ''));
    if (Number.isNaN(at)) continue;
    const written = /\.whl$/i.test(filename) ? filename.split('-')[1] ?? '' : filename.replace(/\.(tar\.(gz|bz2|xz|Z)|tgz|zip|egg|exe|msi|rpm|deb|dmg)$/i, '');
    const version = versions.find(v => written === v || written.endsWith(`-${v}`))
      ?? versions.find(v => compareReleases('pypi', v, written.slice(written.lastIndexOf('-') + 1).replace(/_/g, '-')) === 0);
    if (!version) continue;
    const known = byVersion.get(version) ?? { at: 0, yanked: [], files: 0 };
    known.files++;
    known.at = Math.max(known.at, at);
    if (f.yanked) known.yanked.push(typeof f.yanked === 'string' ? f.yanked : '');
    byVersion.set(version, known);
  }
  const releases = [...byVersion].map(([version, r]): Release => ({ version, publishedAt: r.at,
    ...(r.yanked.length === r.files ? { withdrawn: `yanked${r.yanked[0] ? `: ${r.yanked[0]}` : ''}` } : {}) }));
  const status = doc?.['project-status']?.status;
  return { ecosystem: 'pypi', name, tags: {}, releases, gone: new Map(), ...(typeof status === 'string' && status !== 'active' ? { status } : {}) };
}

// ── which release a spec gets ────────────────────────────────────────────────

/** What a launch asks for, without the parts that only the launcher reads. */
export type Wanted = Pick<LaunchSpec, 'spec' | 'version' | 'prerelease'>;

function find(p: PackageReleases, version: string): Release | undefined {
  return p.releases.find(r => r.version === version) ?? p.releases.find(r => compareReleases(p.ecosystem, r.version, version) === 0);
}

/** `latest`, a dist-tag, a range or nothing: the releases it allows, and the tag it follows if it is one. */
function allowed(p: PackageReleases, wanted: Wanted): { releases: Release[]; tag?: string } {
  let spec = wanted.spec.trim();
  if (p.ecosystem === 'npm') {
    if (!spec || spec === '*' || spec === 'latest') return { releases: p.releases, tag: 'latest' };
    const test = specTest('npm', spec);
    // A tag the package does not have, or a placeholder the client fills in (`${VERSION}`): npm fails, and so does this.
    if (!test) return p.tags[spec] ? { releases: p.releases, tag: spec } : { releases: [] };
    return { releases: p.releases.filter(r => test(r.version)) };
  }
  if (/^@/.test(spec)) spec = '';                       // uv's `pkg@latest`
  const test = specTest('pypi', spec);
  const inRange = test ? p.releases.filter(r => test(r.version)) : p.releases;
  const kept = inRange.filter(r => !r.withdrawn);
  const final = kept.filter(r => !isPrerelease('pypi', r.version));
  // A resolver takes a prerelease only when there is nothing else, or when the spec names one.
  return { releases: final.length && !wanted.prerelease && !/\d(a|b|rc|\.?dev)\d/i.test(spec) ? final : kept };
}

/**
 * The registry as a launch with a date limit of its own sees it (`npx --before`, `uvx --exclude-newer`): releases
 * published later do not exist for it, and a tag that points at one of them points nowhere.
 */
export function asOf(p: PackageReleases, limit: number | undefined): PackageReleases {
  if (limit === undefined) return p;
  const releases = p.releases.filter(r => r.publishedAt <= limit);
  const tags = Object.fromEntries(Object.entries(p.tags).filter(([, v]) => releases.some(r => r.version === v)));
  return { ...p, releases, tags };
}

function newest(ecosystem: Ecosystem, releases: Release[]): Release | undefined {
  return releases.reduce<Release | undefined>((best, r) => !best || (compareReleases(ecosystem, r.version, best.version) ?? 0) > 0 ? r : best, undefined);
}

/** The release the registry hands out for this spec today. */
export function resolveRelease(p: PackageReleases, wanted: Wanted): Release | undefined {
  if (wanted.version !== undefined) return find(p, wanted.version);
  const { releases, tag } = allowed(p, wanted);
  if (tag && p.tags[tag]) return find(p, p.tags[tag]!);
  // npm takes `latest` when the range allows it, else the highest version, and a deprecated one only as a last resort.
  if (p.ecosystem === 'npm') {
    const latest = releases.find(r => r.version === p.tags.latest);
    if (latest) return latest;
    const plain = tag ? releases.filter(r => !isPrerelease('npm', r.version)) : releases;
    const good = plain.filter(r => !r.withdrawn);
    return newest('npm', good.length ? good : plain.length ? plain : releases);
  }
  return newest('pypi', releases);
}

/**
 * The newest release this spec allows that was published before *before*: what to run while the newest one waits.
 * Never one the registry marks as withdrawn or *avoid* names, never a prerelease the spec did not ask for, and never
 * one above the release the spec gives today (npm's `latest` may stand below the highest version on purpose).
 */
export function newestBefore(p: PackageReleases, wanted: Wanted, before: number, avoid: (version: string) => boolean = () => false): Release | undefined {
  const { releases, tag } = allowed(p, wanted);
  const top = resolveRelease(p, { spec: wanted.spec, prerelease: wanted.prerelease });
  const pre = !!wanted.prerelease || !!top && isPrerelease(p.ecosystem, top.version) && !!tag && tag !== 'latest';
  const old = releases.filter(r => r.publishedAt <= before && !avoid(r.version)
    && (pre || !isPrerelease(p.ecosystem, r.version) || (p.ecosystem === 'pypi' && !releases.some(x => !isPrerelease('pypi', x.version))))
    && (!top || (compareReleases(p.ecosystem, r.version, top.version) ?? 0) <= 0));
  // A deprecated npm release only when every one is: the package as a whole is deprecated, and it still runs.
  return newest(p.ecosystem, old.filter(r => !r.withdrawn)) ?? (p.ecosystem === 'npm' ? newest('npm', old) : undefined);
}

// ── the check ────────────────────────────────────────────────────────────────

export type ReleaseState =
  /** Old enough. */
  | 'ok'
  /** Younger than the limit. */
  | 'too-new'
  /** The pinned release is not on the registry any more. */
  | 'removed'
  /** The registry has closed the whole project: PyPI quarantine, or npm's placeholder in place of removed malware. */
  | 'quarantined'
  /** The age could not be read: no answer, or the public registry has no such package. */
  | 'unknown'
  /** This machine fetches the package from another registry, so the public one was not asked. */
  | 'private'
  /** The operator excluded this package from the check. */
  | 'excluded'
  /** A copy installed on this machine runs instead of a release from the registry. */
  | 'installed';

export interface ReleaseCheck {
  /** `npm:<name>` or `pypi:<name>`. */
  package: string;
  /** The launch line names one exact version. */
  exact: boolean;
  /** What the line asks for, when it is not one version (`latest`, `^1.2`, or nothing). */
  spec?: string;
  state: ReleaseState;
  /** The release the line gets today. */
  version?: string;
  publishedAt?: string;
  ageHours?: number;
  /** too-new: when it reaches the limit. */
  readyAt?: string;
  /** The newest release that is old enough and not known to be malicious, when the line would not get it by itself. */
  use?: string;
  usePublishedAt?: string;
  /** ok or excluded, and pinned: a newer release this check accepts too. */
  newer?: string;
  /** Why the age is unknown, the registry's own remark about the release (yanked, deprecated), or where the installed
   *  copy is. */
  note?: string;
  /** The public registry has no package of this name, or none of its releases is left. */
  missing?: true;
}

export interface ReleaseCheckOptions extends RegistryOptions {
  minAgeMs?: number;
  now?: () => Date;
  /** Packages to let through at any age: `name` or `@scope/*`, with or without `npm:` / `pypi:`. */
  exclude?: readonly string[];
  /** A release known to be malicious is never offered as the one to use. */
  avoid?: (ecosystem: Ecosystem, name: string, version: string) => boolean;
  /** The launch line's own date limit, in milliseconds: it does not see releases published later. */
  asOf?: number;
  /** One answer per package for a whole run. */
  cache?: Map<string, Promise<PackageReleases>>;
}

export function releasesOf(ecosystem: Ecosystem, name: string, opts: ReleaseCheckOptions): Promise<PackageReleases> {
  const key = `${ecosystem}:${name}`;
  let known = opts.cache?.get(key);
  if (!known) { known = fetchReleases(ecosystem, name, opts); opts.cache?.set(key, known); }
  return known;
}

export function isExcluded(ecosystem: Ecosystem, name: string, exclude: readonly string[] = []): boolean {
  return exclude.some(raw => {
    const m = /^(?:(npm|pypi):)?(.+)$/.exec(raw);
    if (!m || (m[1] && m[1] !== ecosystem)) return false;
    const want = ecosystem === 'pypi' ? m[2]!.toLowerCase().replace(/[-_.]+/g, '-') : m[2]!;
    return want === name || (want.endsWith('/*') && name.startsWith(want.slice(0, -1)));
  });
}

/** npm puts this in place of a package it removed as malware, under the same name. */
const PLACEHOLDER = /^0\.0\.\d+-security(\.\d+)?$/;

/** Look one package of a launch line up. Never throws: a registry that does not answer gives `unknown`. */
export async function checkRelease(spec: LaunchSpec, opts: ReleaseCheckOptions = {}): Promise<ReleaseCheck> {
  const ecosystem = spec.ecosystem!, name = spec.name!;
  const now = (opts.now ?? (() => new Date()))().getTime(), minAge = opts.minAgeMs ?? DEFAULT_MIN_AGE_MS;
  const base = { package: `${ecosystem}:${name}`, exact: spec.version !== undefined, ...(spec.version === undefined && spec.spec ? { spec: spec.spec } : {}) };
  const excluded = isExcluded(ecosystem, name, opts.exclude), pre = spec.prerelease ? { prerelease: true as const } : {};
  let p: PackageReleases;
  try { p = await releasesOf(ecosystem, name, opts); }
  catch (err) { return { ...base, state: excluded ? 'excluded' : 'unknown', ...(spec.version ? { version: spec.version } : {}), note: err instanceof Error ? err.message : String(err),
    ...(err instanceof RegistryError && err.notFound ? { missing: true as const } : {}) }; }
  // A pinned release is looked up in full: the limit makes the launcher fail on a later one, it does not remove it.
  const any = p.releases.length > 0;
  if (spec.version === undefined) p = asOf(p, opts.asOf);
  if (p.status === 'quarantined') return { ...base, state: 'quarantined', ...(spec.version ? { version: spec.version } : {}) };
  const use = newestBefore(p, { spec: spec.version === undefined ? spec.spec : '', ...pre }, excluded ? now : now - minAge, v => opts.avoid?.(ecosystem, name, v) ?? false);
  const instead = (v?: string) => use && use.version !== v ? { use: use.version, usePublishedAt: new Date(use.publishedAt).toISOString() } : {};
  const release = resolveRelease(p, spec);
  if (!release) {
    if (spec.version === undefined) return { ...base, state: 'unknown', ...(any ? {} : { missing: true as const }),
      note: any && !p.releases.length ? 'the registry has no release as old as the date limit of this launch' : `the registry has no release that "${spec.spec || 'latest'}" allows` };
    const at = p.gone.get(spec.version);
    return { ...base, state: 'removed', version: spec.version, ...(at !== undefined ? { publishedAt: new Date(at).toISOString() } : {}), ...instead() };
  }
  const age = now - release.publishedAt;
  if (ecosystem === 'npm' && PLACEHOLDER.test(release.version)) return { ...base, state: 'quarantined', version: release.version };
  const facts = { ...base, version: release.version, publishedAt: new Date(release.publishedAt).toISOString(), ageHours: Math.max(0, Math.floor(age / HOUR_MS)),
    ...(release.withdrawn ? { note: release.withdrawn } : {}) };
  const newer = () => use && (compareReleases(ecosystem, use.version, release.version) ?? 0) > 0 ? { newer: use.version, usePublishedAt: new Date(use.publishedAt).toISOString() } : {};
  if (excluded) return { ...facts, state: 'excluded', ...(base.exact ? newer() : {}) };
  if (age < minAge) return { ...facts, state: 'too-new', readyAt: new Date(release.publishedAt + minAge).toISOString(), ...instead(release.version) };
  if (base.exact && !opts.avoid?.(ecosystem, name, release.version)) return { ...facts, state: 'ok', ...newer() };
  return { ...facts, state: 'ok', ...(opts.avoid?.(ecosystem, name, release.version) ? instead(release.version) : {}) };
}

/** `3`, `3d`, `12h`, `0`: the limit in milliseconds. A bare number is days, as in npm's `min-release-age`. */
export function parseAge(text: string): number {
  const m = /^(\d{1,4})(d|h)?$/.exec(text.trim());
  if (!m) throw new Error('an age is a number of days (3 or 3d) or hours (12h); 0 turns the check off');
  return Number(m[1]) * (m[2] === 'h' ? HOUR_MS : 24 * HOUR_MS);
}

export function describeAge(ms: number): string {
  const hours = Math.floor(ms / HOUR_MS);
  if (hours < 1) return 'less than an hour';
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'}`;
  return `${Math.floor(hours / 24)} days`;
}

/** The packages of a line that a public registry can answer for. */
export function registrySpecs(line: LaunchLine): LaunchSpec[] {
  return line.specs.filter(s => s.ecosystem && s.name);
}
