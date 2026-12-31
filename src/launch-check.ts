import { npmFromEnv, withSettings } from './launch-env.js';
import { launchLine, type LaunchLine, type LaunchSpec } from './launch-package.js';
import { limitAt, lineCutoff } from './launch-pin.js';
import { MalwareList } from './malware-list.js';
import { confirmedMalware, namedRelease } from './malware-match.js';
import { cachedCopies, installedCopy, type Copy, type DiskContext } from './package-cache.js';
import { npmChoice, privateRegistry, uvChoice } from './registry-config.js';
import { checkRelease, describeAge, registrySpecs, releasesOf, DEFAULT_MIN_AGE_MS, HOUR_MS, type ReleaseCheck, type ReleaseCheckOptions } from './release-age.js';
import { displaySafe } from './sanitize.js';
import type { McpServerRef, WardenFinding } from './types.js';
import { compareReleases } from './versions.js';

/**
 * Everything that is looked up before a stdio server is started: which release its launch line gets from the public
 * registry, how long ago that was published, and whether that very release is on the malware list. `scan`, `wrap` and
 * `protect` ask through here; the answer comes as findings, so the policy decides what blocks as it does for a gate.
 */
export const RELEASE_GATE = 'release-age';

export interface LaunchCheckOptions extends Omit<ReleaseCheckOptions, 'avoid' | 'asOf'> {
  /** The list in use; undefined: the one in this build. */
  malwareList?: MalwareList;
  /**
   * Nothing is started from this answer (`scan --no-launch`, CI). A line without an exact version then gets a note for a new
   * release and no block: which release it gets is decided when a client starts it, and a job would fail for three days after
   * every release of every server. An exact version that is too new still blocks: that one is in the file.
   */
  startsNothing?: boolean;
  /** Where this machine keeps registry settings, installed packages and launcher caches. */
  registry?: DiskContext;
}

export interface CheckedSpec {
  spec: LaunchSpec;
  check: ReleaseCheck;
}

export interface LaunchCheck {
  line: LaunchLine;
  checked: CheckedSpec[];
  findings: WardenFinding[];
  /** npm waits for a release age of its own here (`min-release-age`), so no date goes into the line. */
  npmWaits?: string;
  /** The date limit npm or uv has set here, outside the line. */
  limit?: number;
}

/** A package manager starts here: there is a release to ask about, or a reason why not to report. */
export const startsPackage = (line: LaunchLine): boolean => registrySpecs(line).length > 0 || !!line.unread;

const utc = (iso: string) => `${iso.slice(0, 16).replace('T', ' ')} UTC`;
export const label = (ecosystem: string, name: string) => `${ecosystem === 'pypi' ? 'PyPI' : 'npm'} package ${displaySafe(name, 120)}`;
/** `name@1.2.3` or `name==1.2.3`, as the launch line would carry it. */
export const pinnedName = (ecosystem: string, name: string, version: string) => `${displaySafe(name, 120)}${ecosystem === 'pypi' ? '==' : '@'}${displaySafe(version, 60)}`;

export function finding(severity: WardenFinding['severity'], code: string, message: string, advisory = false): WardenFinding {
  return { gate: RELEASE_GATE, severity, code, message, ...(advisory ? { advisory } : {}) };
}

export function releaseFindings(check: ReleaseCheck, minAgeMs: number, startsNothing = false): WardenFinding[] {
  const at = check.package.indexOf(':'), ecosystem = check.package.slice(0, at), name = check.package.slice(at + 1);
  const what = label(ecosystem, name), version = displaySafe(check.version ?? '', 60);
  const use = check.use ? ` Use ${pinnedName(ecosystem, name, check.use)}, the newest release that is old enough.` : '';
  switch (check.state) {
    case 'too-new':
      return [finding('high', 'RELEASE_TOO_NEW', `${what}: this launch ${check.exact ? 'pins' : 'gets'} ${version}, published ${describeAge(check.ageHours! * HOUR_MS)} ago (${utc(check.publishedAt!)}). `
        + `WARDEN waits ${describeAge(minAgeMs)} before it starts a new release: a hijacked one is usually found and pulled by then.`
        + `${use || ' There is no older release to use instead.'} This one is old enough on ${utc(check.readyAt!)}. If you trust it now: --min-release-age-exclude ${displaySafe(name, 120)}`, startsNothing && !check.exact)];
    case 'removed':
      return [finding('high', 'RELEASE_REMOVED', `${what}: the registry has no ${version}, the release this launch pins${check.publishedAt ? `; it was published ${utc(check.publishedAt)} and taken down since` : ''}. `
        + `A release is pulled when it is broken or malicious, and a copy in a launcher's cache keeps running after that. Find out why before you start it.${use}`)];
    case 'quarantined':
      return [finding('critical', 'RELEASE_QUARANTINED', `${what}: ${ecosystem === 'pypi' ? `PyPI has quarantined the project, which it does when a release is reported as malware. Do not start a cached copy; see https://pypi.org/project/${encodeURIComponent(name)}/`
        : `npm has put a placeholder (${version}) in place of this package, which it does after removing malware. Do not start a cached copy; see https://www.npmjs.com/package/${name}`}`)];
    case 'unknown': case 'private':
      // The line, or an earlier start here, names a release of a package that is not there any more.
      if (check.missing && check.version) return [finding('high', 'RELEASE_REMOVED', `${what}: the public registry has no package of this name, so ${version}, the release this launch names, was taken down with it or comes from another registry. `
        + `Do not start a cached copy before you know which. If it is from your own registry, name that registry in .npmrc or uv.toml, or accept the package with --min-release-age-exclude ${displaySafe(name, 120)}`, startsNothing)];
      if (check.missing) return [finding('medium', 'PACKAGE_NOT_FOUND', `${what} does not exist on the public registry, so whoever registers the name decides what this launch runs. Check the spelling; `
        + 'if it comes from your own registry, name that registry in .npmrc or uv.toml and WARDEN will not ask about it.', true)];
      return [finding('medium', 'RELEASE_AGE_UNKNOWN', `${what}: WARDEN could not read when the release this launch gets was published (${displaySafe(check.note ?? 'no answer', 200)}).`, true)];
    default:
      return check.state !== 'installed' && check.exact && check.publishedAt && check.note ? [finding('low', 'RELEASE_WITHDRAWN', `${what} ${version} is marked by the registry as ${displaySafe(check.note, 200)}.`, true)] : [];
  }
}

/** What a launch line that cannot be read leaves unchecked. */
function notChecked(line: LaunchLine): WardenFinding[] {
  return line.unread ? [finding('low', 'RELEASE_NOT_CHECKED', `WARDEN did not check which release this launch gets, nor how old it is: ${displaySafe(line.unread, 200)}.`, true)] : [];
}

/** Undefined for a server no package manager starts. With a limit of 0 only this machine is looked at, no registry. */
export async function checkLaunch(server: McpServerRef, opts: LaunchCheckOptions = {}): Promise<LaunchCheck | undefined> {
  if (server.transport !== 'stdio' || !server.command) return undefined;
  const minAgeMs = opts.minAgeMs ?? DEFAULT_MIN_AGE_MS;
  const line = launchLine(server.command, server.args ?? []);
  // `npm_config_package` in the entry: npm installs that package and only looks for the command of this name in it.
  const swapped = line.manager === 'npx' || line.manager === 'npm' ? npmFromEnv({ ...server.env, ...line.env }).get('package') : undefined;
  const specs = swapped ? registrySpecs(launchLine('npx', [`--package=${swapped}`, 'x'])).map(({ at: _at, version: _version, ...s }): LaunchSpec => s) : registrySpecs(line);
  if (!specs.length) return line.unread && minAgeMs > 0 ? { line, checked: [], findings: notChecked(line) } : undefined;
  const list = opts.malwareList ?? MalwareList.bundled();
  const confirmed = (spec: LaunchSpec, version: string): string | undefined => {
    const id = confirmedMalware(list, spec.ecosystem!, spec.name!, version);
    return id === undefined ? undefined : displaySafe(id, 60);
  };
  // One source names this release as compromised and OpenSSF does not (yet): said, and not chosen while there is another.
  const reported = (spec: LaunchSpec, version: string): string | undefined => {
    const by = confirmed(spec, version) === undefined ? namedRelease(list, spec.ecosystem!, spec.name!, version) : undefined;
    return by === undefined ? undefined : displaySafe(by, 60);
  };
  const disk: DiskContext = { ...opts.registry, env: { ...(opts.registry?.env ?? process.env), ...server.env, ...line.env } };
  // Settings outside the line that change what it gets: npm's `tag` and `before`, uv's `prerelease` and `exclude-newer`.
  const pypi = specs[0]!.ecosystem === 'pypi', now = (opts.now ?? (() => new Date()))().getTime();
  const npm = pypi || minAgeMs <= 0 ? {} : await npmChoice(disk), uv = pypi && line.manager !== 'pipx' && minAgeMs > 0 ? await uvChoice(disk, line.manager === 'uv') : {};
  const set = line.cutoff ? undefined : npm.before ? limitAt(npm.before, now) : uv.excludeNewer ? limitAt(uv.excludeNewer, now) : undefined;
  const limit = lineCutoff(line) ?? (line.cutoff?.flag === '--exclude-newer' ? limitAt(line.cutoff.value, now) : undefined) ?? set;
  const asking: ReleaseCheckOptions = { ...opts, minAgeMs, cache: opts.cache ?? new Map(), asOf: limit };
  const results = await Promise.all(specs.map(async (spec) => {
    const [installed, cached] = await Promise.all([installedCopy(line, spec, disk), cachedCopies(spec, disk)]);
    const base = { package: `${spec.ecosystem}:${spec.name}`, exact: spec.version !== undefined, ...(spec.version ? { version: spec.version } : {}) };
    let check: ReleaseCheck | undefined;
    if (installed) check = { ...base, ...(installed.version ? { version: installed.version } : {}), state: 'installed', note: installed.path };
    else if (minAgeMs > 0) {
      const elsewhere = await privateRegistry(spec, disk, line.manager);
      check = elsewhere ? { ...base, state: 'private', note: `${elsewhere}; the package name was not sent anywhere` }
        : await checkRelease(withSettings(spec, { tag: npm.tag, prerelease: uv.prerelease }), { ...asking, avoid: (_e, _n, v) => !!(confirmed(spec, v) ?? reported(spec, v)) });
    }
    return { spec, check, findings: [...copyFindings(spec, cached, confirmed), ...await strayCopies(line, spec, cached, check, asking, confirmed), ...listedFindings(spec, check, confirmed, reported)] };
  }));
  return {
    line, ...(npm.waits ? { npmWaits: npm.waits } : {}), ...(set !== undefined ? { limit: set } : {}),
    checked: results.flatMap(r => r.check ? [{ spec: r.spec, check: r.check }] : []),
    findings: [...results.flatMap(r => [...r.findings, ...(r.check ? releaseFindings(r.check, minAgeMs, opts.startsNothing) : [])]), ...(minAgeMs > 0 ? notChecked(line) : [])],
  };
}

const advisoryUrl = (id: string) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;

/** The gate that reads the launch line alone cannot tell which release an unpinned launch gets. Here it is known. */
type Named = (s: LaunchSpec, v: string) => string | undefined;
function listedFindings(spec: LaunchSpec, check: ReleaseCheck | undefined, confirmed: Named, reported: Named): WardenFinding[] {
  if (!check?.version || (spec.version !== undefined && check.state !== 'installed')) return [];
  const id = confirmed(spec, check.version), by = id ? undefined : reported(spec, check.version);
  if (!id && !by) return [];
  const gets = `${label(spec.ecosystem!, spec.name!)}: this launch ${check.state === 'installed' ? `runs the installed copy of` : 'gets'} ${displaySafe(check.version, 60)}`;
  const instead = check.use ? ` The newest release that is old enough and not listed: ${pinnedName(spec.ecosystem!, spec.name!, check.use)}.` : '';
  return [id ? finding('critical', 'KNOWN_MALICIOUS_PACKAGE', `${gets}, which OpenSSF malicious-packages lists as malware (${id}).${instead} Details: ${advisoryUrl(id)}`)
    : finding('high', 'REPORTED_MALICIOUS_PACKAGE', `${gets}, a compromised release according to ${by}; OpenSSF malicious-packages does not name it, so it is not blocked.${instead}`, true)];
}

/** A malicious release in a launcher's cache got there by being started. */
function copyFindings(spec: LaunchSpec, cached: Copy[], confirmed: (s: LaunchSpec, v: string) => string | undefined): WardenFinding[] {
  return cached.flatMap(copy => {
    const id = confirmed(spec, copy.version);
    return id ? [finding('critical', 'MALICIOUS_COPY_CACHED', `${label(spec.ecosystem!, spec.name!)}: a launcher cache on this machine holds ${displaySafe(copy.version, 60)}, which OpenSSF malicious-packages lists as malware (${id}). `
      + `It was fetched here and most likely ran, so treat the keys and files this account can read as exposed. Remove it with ${spec.ecosystem === 'pypi' ? `uv cache clean ${displaySafe(spec.name!, 120)}` : `rm -r of its npx folder`}: ${displaySafe(copy.path, 300)}. Details: ${advisoryUrl(id)}`)] : [];
  });
}

/** `uvx pkg` keeps running the environment it built earlier, also from a release the index has dropped since. */
async function strayCopies(line: LaunchLine, spec: LaunchSpec, cached: Copy[], check: ReleaseCheck | undefined, asking: ReleaseCheckOptions,
  confirmed: (s: LaunchSpec, v: string) => string | undefined): Promise<WardenFinding[]> {
  if (line.manager !== 'uvx' || spec.version !== undefined || !cached.length || !check || !['ok', 'too-new', 'excluded'].includes(check.state)) return [];
  const known = await releasesOf('pypi', spec.name!, asking);
  return cached.filter(c => !confirmed(spec, c.version) && !known.releases.some(r => compareReleases('pypi', r.version, c.version) === 0))
    .map(c => finding('medium', 'CACHED_RELEASE_REMOVED', `${label('pypi', spec.name!)}: uv's cache holds ${displaySafe(c.version, 60)}, which PyPI no longer has, and a launch without an exact version may still run it. Pin a version, or clear it with uv cache clean ${displaySafe(spec.name!, 120)}.`, true));
}
