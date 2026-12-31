import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { serverIdentityHash } from './index.js';
import { checkLaunch, finding, label, pinnedName, releaseFindings, RELEASE_GATE, type LaunchCheckOptions } from './launch-check.js';
import { dependencyCutoff, fromDisk, holdsDependencies, pinLaunch, unpinnable } from './launch-pin.js';
import type { LaunchLine, LaunchSpec } from './launch-package.js';
import { MalwareList } from './malware-list.js';
import { confirmedMalware } from './malware-match.js';
import { DEFAULT_MIN_AGE_MS, describeAge, HOUR_MS, type ReleaseCheck } from './release-age.js';
import { displaySafe } from './sanitize.js';
import { readState, writeState } from './state.js';
import type { McpServerRef, WardenFinding } from './types.js';

/**
 * What `wrap` starts instead of the line in the client's config.
 *
 * `npx -y pkg` means "whatever was published last", so the release WARDEN looked up and the one the launcher fetches a
 * second later need not be the same, and a release published an hour ago runs like any other. `wrap` therefore starts
 * the exact release it checked: the newest one that is old enough, with a date that keeps its dependencies from
 * changing. The choice is remembered, so the next start gets the same dependencies and works without a registry.
 *
 * The server's identity for pins and approvals stays the configured line; only the started process differs.
 */
export interface WrapLaunch {
  args: string[];
  findings: WardenFinding[];
  /** What is started, for the log; absent when the configured line is started as it is. */
  started?: string;
}

interface Remembered {
  identity: string;
  /** `npm:pkg` -> the release started last. */
  versions: Record<string, string>;
  /** The date limit those releases were started with. */
  cutoff?: number;
}

export interface WrapLaunchOptions extends LaunchCheckOptions {
  stateDir: string;
  /** Hold dependencies to releases published before a fixed date. */
  dependencyCutoff?: boolean;
}

const rememberedPath = (dir: string, id: string) => join(dir, 'wrap', `${createHash('sha256').update(id).digest('hex')}.launch.json`);

export async function prepareLaunch(server: McpServerRef, opts: WrapLaunchOptions): Promise<WrapLaunch> {
  const args = server.args ?? [], minAgeMs = opts.minAgeMs ?? DEFAULT_MIN_AGE_MS;
  const result = await checkLaunch(server, opts);
  if (!result) return { args, findings: [] };
  const now = (opts.now ?? (() => new Date()))().getTime(), path = rememberedPath(opts.stateDir, server.id), identity = serverIdentityHash(server);
  let last: Remembered | undefined;
  try { last = await readState<Remembered>(path); } catch { /* unreadable: choose again */ }
  if (last?.identity !== identity) last = undefined;

  const list = opts.malwareList ?? MalwareList.bundled();
  const listed = (spec: LaunchSpec, version: string) => confirmedMalware(list, spec.ecosystem!, spec.name!, version) !== undefined;
  const versions = new Map<LaunchSpec, string>(), findings = [...result.findings];
  let newestAt = 0, complete = true;
  for (const { spec, check } of result.checked) {
    const remembered = last?.versions[check.package], choice = choose(spec, check, remembered, args, result.line);
    // The package this server ran from is gone as a whole: a copy in the launcher's cache is not a reason to go on.
    if (check.missing && !check.version && remembered) {
      const unknown = findings.findIndex(f => f.code === 'PACKAGE_NOT_FOUND' && f.message.startsWith(`${labelOf(check)} `));
      findings.splice(unknown, unknown < 0 ? 0 : 1, ...releaseFindings({ ...check, version: remembered }, minAgeMs));
    }
    if (choice === undefined || listed(spec, choice)) { complete = false; continue; }
    if (check.state === 'unknown' && remembered !== choice) complete = false;
    versions.set(spec, choice);
    const at = choice === check.version ? check.publishedAt : choice === check.use ? check.usePublishedAt : undefined;
    if (at) newestAt = Math.max(newestAt, Date.parse(at));
    if (choice !== check.version || check.state === 'unknown') replaceFinding(findings, check, choice, minAgeMs);
  }
  if (!versions.size) return { args, findings };

  const chosen = Object.fromEntries([...versions].map(([spec, v]) => [`${spec.ecosystem}:${spec.name}`, v]));
  const same = !!last && JSON.stringify(Object.entries(last.versions).sort()) === JSON.stringify(Object.entries(chosen).sort());
  let cutoff: number | undefined;
  // A private registry may not record publication times, and then a date makes every install fail.
  // npm 11.11 to 11.15 refuses a date beside its own min-release-age, which holds the dependencies as well.
  if (opts.dependencyCutoff && complete && !result.npmWaits && !result.line.cutoff && !result.line.inShell && holdsDependencies(result.line.manager)) {
    cutoff = same && last!.cutoff !== undefined ? last!.cutoff : Math.min(dependencyCutoff(newestAt, now, minAgeMs), result.limit ?? Infinity);
  }
  if (!same || last!.cutoff !== cutoff) {
    try { await writeState(path, { identity, versions: chosen, ...(cutoff !== undefined ? { cutoff } : {}) } satisfies Remembered); }
    catch { /* a full or read-only disk costs the memory, not the start */ }
  }
  let pinned = pinLaunch(args, result.line, versions, cutoff);
  if (result.checked.some(({ check }) => check.state === 'unknown' && !check.missing)) pinned = fromDisk(pinned, result.line);
  return { args: pinned, findings, started: [...versions].map(([spec, v]) => pinnedName(spec.ecosystem!, spec.name!, v)).join(' ')
    + (cutoff !== undefined ? `, dependencies as of ${new Date(cutoff).toISOString().slice(0, 16).replace('T', ' ')} UTC` : '') };
}

/** The release to start, or undefined to leave this package as the line has it (its findings then decide). */
function choose(spec: LaunchSpec, check: ReleaseCheck, remembered: string | undefined, args: readonly string[], line: LaunchLine): string | undefined {
  if (check.state === 'installed' || check.missing || unpinnable(spec, args, line)) return undefined;
  if (spec.version !== undefined) return check.state === 'ok' || check.state === 'excluded' || check.state === 'unknown' ? spec.version : undefined;
  switch (check.state) {
    case 'ok': case 'excluded': return check.use ?? check.version;
    case 'too-new': return check.use;
    // The registry did not answer: the release that ran last time was old enough then.
    case 'unknown': return remembered;
    default: return undefined;
  }
}

const labelOf = (check: ReleaseCheck) => label(check.package.slice(0, check.package.indexOf(':')), check.package.slice(check.package.indexOf(':') + 1));

/** A finding about a release that is not the one started no longer holds the server back; say what runs instead. */
function replaceFinding(findings: WardenFinding[], check: ReleaseCheck, choice: string, minAgeMs: number): void {
  const [ecosystem, name] = [check.package.slice(0, check.package.indexOf(':')), check.package.slice(check.package.indexOf(':') + 1)];
  const about = (f: WardenFinding) => f.message.startsWith(`${label(ecosystem, name)}: `);
  const drop = (code: string) => { const i = findings.findIndex(f => f.gate === RELEASE_GATE && f.code === code && about(f)); if (i >= 0) findings.splice(i, 1); };
  if (check.exact) return;
  if (check.state === 'unknown') {
    drop('RELEASE_AGE_UNKNOWN');
    findings.push(finding('low', 'RELEASE_REMEMBERED', `${label(ecosystem, name)}: ${displaySafe(check.note ?? 'the registry did not answer', 200)}; started ${displaySafe(choice, 60)}, the release of the last start.`, true));
    return;
  }
  const why = findings.some(f => f.code === 'KNOWN_MALICIOUS_PACKAGE' && about(f)) ? 'is listed as malware by OpenSSF'
    : findings.some(f => f.gate === RELEASE_GATE && f.code === 'REPORTED_MALICIOUS_PACKAGE' && about(f)) ? 'is reported as a compromised release'
    : `was published ${describeAge(check.ageHours! * HOUR_MS)} ago (WARDEN waits ${describeAge(minAgeMs)})`;
  drop('RELEASE_TOO_NEW');
  drop('KNOWN_MALICIOUS_PACKAGE');
  drop('REPORTED_MALICIOUS_PACKAGE');
  findings.push(finding('medium', 'RELEASE_HELD_BACK', `${label(ecosystem, name)}: the newest release ${displaySafe(check.version!, 60)} ${why}; started ${displaySafe(choice, 60)} instead.`, true));
}
