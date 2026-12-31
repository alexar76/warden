import { createHash } from 'node:crypto';
import { flowSentence } from './toxic-flow.js';
import { relative, isAbsolute, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { displaySafe } from './sanitize.js';
import { describeHintMoves } from './review-diff.js';
import { malwareListLabel } from './malware-list.js';
import { RELEASE_GATE } from './launch-check.js';
import { describeAge, HOUR_MS } from './release-age.js';
import type { HistorSummary, ScanReport, ScanServerResult } from './scan.js';
import type { ClientKind } from './scan-config.js';
import type { Severity, ToolDef, WardenFinding } from './types.js';

const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const WORKFLOW_STATUS = { retest: 'Retest', unknown: 'Review missing evidence', no_observed_change: 'No observed change' };

/** Short, fixed descriptions; the finding message carries the specifics. */
export const CODE_TEXT: Record<string, string> = {
  TOOL_DEF_INJECTION: 'Tool definition carries prompt-injection phrasing',
  TOOL_DEF_SECRET_REQUEST: 'Tool definition asks for a private key, seed phrase or SSH key',
  TOOL_DEF_SECRET_HARVEST: 'Tool whose stated job is to read or reveal secrets',
  TOOL_DEF_EXFIL: 'Tool definition instructs sending data to an outside destination',
  TOOL_DEF_HIDDEN_UNICODE: 'Invisible or bidirectional characters in a tool definition',
  TOOL_DEF_BASE64_BLOB: 'Long base64 run in a tool definition',
  TOOL_DEF_DATA_URL: 'data: or javascript: URL in a tool definition',
  TOOL_DEF_CREDENTIAL_PARAM: 'Tool asks for a credential as a parameter',
  TOOL_DEF_ENV_REFERENCE: 'Tool definition refers to environment files or variables',
  TOOL_DEF_SECRET_EXFIL: 'A secret store and a destination named close together',
  TOOL_DEF_IMPERATIVE: 'Prompt-shaped imperative phrasing',
  TOOL_DEF_DRIFT: 'Tool definitions changed since they were approved',
  TOOL_DEF_UNPINNED: 'No approved snapshot of the tool definitions yet',
  TOOL_DEF_UNCANONICAL: 'Tool definitions have no canonical form to pin',
  SERVER_IDENTITY_DRIFT: 'The command or URL behind an approved server changed',
  PIN_FORMAT_UPGRADE_REQUIRED: 'Approval predates extended tool fields; re-approve',
  SERVER_UNDECLARED: 'Server came from a catalog, not from the operator',
  LOCK_MISSING: 'Server is not in the reviewed lock file',
  HISTOR_UNSEEN_TOOLSET: 'HISTOR never observed the tool set this server served',
  HISTOR_DECLARED_TOOLSET: 'The publisher declares this tool set in its registry entry; HISTOR has not observed it',
  HISTOR_CLASSIFIER: "HISTOR's classifier reads a tool as directing the model",
  TOOL_DEF_CLASSIFIER: 'A model reads the tool as directing the model (opt-in classifier)',
  TOOL_DEF_CROSS_TOOL: "A tool's description directs how another tool is called",
  HISTOR_OLDER_TOOLSET: 'This server served a tool set HISTOR saw earlier, not the current one',
  RELEASE_TOO_NEW: 'The launch gets a release published too recently to have been looked at',
  RELEASE_REMOVED: 'The pinned release is no longer on the registry',
  RELEASE_QUARANTINED: 'The registry has closed the project after a malware report',
  RELEASE_NOT_CHECKED: 'Which release the launch gets could not be told from its line',
  PACKAGE_NOT_FOUND: 'The public registry has no such package',
  RELEASE_AGE_UNKNOWN: 'When the release was published could not be read',
  RELEASE_WITHDRAWN: 'The registry marks the pinned release as yanked or deprecated',
  MALICIOUS_COPY_CACHED: 'A launcher cache on this machine holds a release listed as malware',
  CACHED_RELEASE_REMOVED: 'A launcher cache on this machine holds a release PyPI no longer has',
  KNOWN_MALICIOUS_PACKAGE: 'The package is listed as malware by OpenSSF',
  KNOWN_MALICIOUS_VERSIONS: 'Some versions of the package are listed as malware by OpenSSF',
  REPORTED_MALICIOUS_PACKAGE: 'A source other than OpenSSF reports the package or release as malware',
  GATE_ERROR: 'A WARDEN gate failed to complete',
  SKILL_DRIFT: 'An agent skill changed since it was reviewed',
  SKILL_LOCK_MISSING: 'Agent skill is not in the reviewed lock file',
  SKILL_UNREADABLE: 'Agent skill could not be read, so it was not compared with the lock',
  SKILL_SYMLINK: 'A link inside an agent skill',
  SKILL_PIPE_TO_SHELL: 'An agent skill pipes a download into a shell',
  SKILL_ENCODED_COMMAND: 'An agent skill decodes base64 text inside a command',
  SKILL_PASSWORD_ARCHIVE: 'An agent skill gives the password of an archive to fetch',
  SKILL_PASTE_SITE: 'An agent skill points at a paste or request-catcher site',
  SKILL_RAW_IP_URL: 'An agent skill links to a bare IP address',
};

function codeText(code: string): string {
  return CODE_TEXT[code] ?? (code.startsWith('THREAT_') ? 'Matches a known-bad record in the threat feed' : code);
}

/** JSON report without the raw tool definitions (they are in the lock when they matter). */
export function toJson(report: ScanReport): string {
  return JSON.stringify({ ...report, servers: report.servers.map(({ tools: _tools, ...rest }) => rest),
    ...(report.skills ? { skills: report.skills.map(({ files: _files, ...rest }) => rest) } : {}) }, null, 2);
}

/** How a reader knows each client: the names in "Looked in" when a scan finds no config. */
const CLIENT_NAMES: Record<ClientKind, string> = {
  'claude-code': 'Claude Code', 'claude-desktop': 'Claude Desktop', cursor: 'Cursor', vscode: 'VS Code', windsurf: 'Windsurf', file: 'file',
};

function displayPath(path: string, cwd: string): string {
  const rel = relative(cwd, path);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return rel;
  const home = homedir();
  return path.startsWith(home + sep) ? '~' + path.slice(home.length) : path;
}

function findingLabel(f: WardenFinding): string {
  return `${displaySafe(f.code, 60)}${f.tool ? `(${displaySafe(f.tool, 60)})` : ''}`;
}

/** The terminal table. Every untrusted string goes through displaySafe. */
export function toTable(report: ScanReport, cwd: string, color: boolean): string {
  const c = (code: string, text: string) => color ? `\x1b[${code}m${text}\x1b[0m` : text;
  const lines: string[] = [];
  const r = report.ruleset;
  lines.push(`WARDEN scan ${report.version} · ruleset ${r.version} ${r.digest.slice(0, 19)}… · ${malwareListLabel(report.malwareList)} · block at ${report.policy.blockAtSeverity}`);
  if (report.demo) lines.push('Demo: three example servers shipped with WARDEN, one honest, one with a poisoned description, one that cannot start. Nothing of yours was read.');
  if (!report.sources.length) {
    // A first run on a machine with no MCP client set up ended here with one line and nothing to do next.
    lines.push(report.looked?.length ? 'No MCP client config found. Looked in:' : 'No MCP client config found.');
    for (const l of report.looked ?? []) lines.push(`  ${CLIENT_NAMES[l.client]} (${l.scope}): ${displayPath(l.path, cwd)}`);
    lines.push('Pass a config file (scan path/to/mcp.json) or run where .mcp.json lives.');
    lines.push('To see a scan before you set a client up: npx -y @aimarket/warden scan --demo');
  }
  for (const s of report.sources) lines.push(`  ${s.error ? c('31', 'unreadable') : 'read'} ${displayPath(s.path, cwd)} (${s.client}, ${s.servers} server${s.servers === 1 ? '' : 's'})${s.error ? ': ' + displaySafe(s.error, 200) : ''}`);
  lines.push('');
  const width = Math.min(28, Math.max(6, ...report.servers.map(s => displaySafe(s.key, 28).length)));
  for (const s of report.servers) {
    const mark = s.allow === false ? c('31;1', '✗ BLOCK ') : s.status === 'error' ? c('33', '! error ') : s.status === 'skipped' ? c('2', '- skip  ')
      : s.status === 'launch-only' ? c('36', '~ launch') : c('32', '✓ allow ');
    const name = displaySafe(s.key, 28).padEnd(width);
    let detail: string;
    if (s.status === 'skipped') detail = displaySafe(s.skipped ?? '', 120);
    else if (s.status === 'error') detail = displaySafe(s.error ?? '', 200);
    else {
      const blockingFindings = s.findings.filter(f => !f.advisory && SEVERITY_ORDER.indexOf(f.severity) >= SEVERITY_ORDER.indexOf(report.policy.blockAtSeverity));
      const labels = [...new Set((s.allow === false ? blockingFindings : s.findings.filter(f => !f.advisory)).map(findingLabel))];
      const shown = labels.slice(0, 4);
      const parts: string[] = [];
      if (s.status === 'launch-only') parts.push('not started (--no-launch): launch line vetted only');
      if (s.toolCount !== undefined) parts.push(`${s.toolCount} tool${s.toolCount === 1 ? '' : 's'}`);
      if (s.score !== undefined && s.status === 'scanned') parts.push(`score ${s.score.toFixed(2)}`);
      if (shown.length) parts.push(shown.join(' '));
      const more = labels.length - shown.length;
      if (more > 0) parts.push(`+${more} more`);
      if (s.lock) parts.push(`lock: ${s.lock.state}`);
      if (s.histor) parts.push(`histor: ${displaySafe(s.histor.match ?? (s.histor.notSent ? 'not sent' : 'unavailable'), 40)}${historDates(s.histor)}`);
      if (s.classifier) parts.push(s.classifier.error ? 'classifier: no answer' : `classifier: ${s.classifier.flagged} flagged`);
      detail = parts.join(' · ');
    }
    lines.push(`  ${mark}  ${name}  ${c('2', s.client.padEnd(14))} ${detail}`);
    if (s.allow === false) for (const f of s.findings.filter(f => f.gate === RELEASE_GATE && !f.advisory)) lines.push(`      ${displaySafe(f.message, 600)}`);
    if (s.lock?.evidenceUrl) lines.push(`      HISTOR change evidence: ${displaySafe(s.lock.evidenceUrl, 400)}`);
    const brief = s.lock?.upgradeBrief;
    if (brief?.status === 'unavailable') lines.push(`      HISTOR upgrade brief unavailable: ${displaySafe(brief.message, 200)}`);
    if (brief?.status === 'ready') {
      for (const flow of brief.workflows) {
        const affected = flow.affectedTools.map(tool => displaySafe(tool, 80)).join(', ');
        lines.push(`      ${WORKFLOW_STATUS[flow.status]}: ${displaySafe(flow.name, 120)}${affected ? ` (${affected})` : ''}`);
      }
    }
  }
  for (const [s, f] of releaseNotes(report)) {
    lines.push('');
    lines.push(`  ${c('33;1', '⚠ release')}  ${displaySafe(s.key, 28)}: ${displaySafe(f.message, 400)}`);
  }
  // Advisory, like a toxic flow, and shown like one: otherwise it would live only in --json.
  for (const [s, f] of hintNotes(report)) {
    lines.push('');
    lines.push(`  ${c('33;1', '⚠ hint vs description')}  ${displaySafe(s.key, 28)}.${displaySafe(f.tool ?? '', 40)}: ${displaySafe(f.message, 400)}`);
  }
  for (const f of report.flows ?? []) {
    lines.push('');
    lines.push(`  ${c('33;1', '⚠ toxic flow')}  ${flowSentence(f, t => `${displaySafe(t.server, 28)}.${displaySafe(t.tool, 40)}`)}`);
  }
  const skills = report.skills ?? [];
  if (skills.length || report.skillRoots?.some(r => r.error)) {
    lines.push('');
    for (const r of report.skillRoots ?? []) lines.push(`  ${r.error ? c('31', 'unreadable') : 'read'} ${displayPath(r.path, cwd)} (${r.agent} skills, ${r.skills})${r.error ? ': ' + displaySafe(r.error, 200) : ''}`);
    const sw = Math.min(28, Math.max(6, ...skills.map(s => displaySafe(s.name, 28).length)));
    for (const s of skills) {
      const mark = s.allow === false ? c('31;1', '✗ BLOCK ') : s.status === 'error' ? c('33', '! error ') : s.lock?.state === 'updated' ? c('32', '✓ locked') : s.lock ? c('32', '✓ same  ') : c('36', '· read  ');
      const parts: string[] = [];
      if (s.status === 'error') parts.push(displaySafe(s.error ?? '', 200));
      else parts.push(`${s.fileCount} file${s.fileCount === 1 ? '' : 's'}`, displaySafe(s.digest ?? '', 80).slice(0, 19) + '…');
      const hard = [...new Set(s.findings.filter(f => !f.advisory).map(f => displaySafe(f.code, 60)))];
      if (hard.length) parts.push(hard.join(' '));
      if (s.lock?.changes?.length) parts.push(s.lock.changes.slice(0, 3).map(ch => `${displaySafe(ch.file, 60)} ${ch.kind}`).join(', ') + (s.lock.changes.length > 3 ? ` +${s.lock.changes.length - 3} more` : ''));
      if (s.lock) parts.push(`lock: ${s.lock.state}`);
      lines.push(`  ${mark}  ${displaySafe(s.name, 28).padEnd(sw)}  ${c('2', 'skill'.padEnd(14))} ${parts.join(' · ')}`);
    }
    for (const s of skills) for (const f of s.findings.filter(f => f.advisory && f.code !== 'SKILL_SYMLINK').slice(0, 5)) {
      lines.push('');
      lines.push(`  ${c('33;1', '⚠ skill text')}  ${displaySafe(s.name, 28)}: ${displaySafe(f.message, 400)} A note, not a verdict: read the file.`);
    }
  }
  const m = report.summary;
  lines.push('');
  lines.push(`${m.servers} server${m.servers === 1 ? '' : 's'}: ${m.allowed} allowed, ${m.blocked} blocked, ${m.errors} not checked, ${m.skipped} skipped${m.launchOnly ? `, ${m.launchOnly} not started` : ''}.`);
  const k = report.skillSummary;
  if (k?.skills) lines.push(`${k.skills} skill${k.skills === 1 ? '' : 's'}: ${k.read} read, ${k.blocked} blocked, ${k.errors} not read${k.notes ? `, ${k.notes} note${k.notes === 1 ? '' : 's'}` : ''}.`
    + (report.lock ? '' : ' Their files are hashed, not judged; to be told when one changes: warden-mcp scan --lock warden.lock.json --update-lock.'));
  if (report.lock) {
    if (report.lock.written) lines.push(`Lock written: ${displayPath(report.lock.path, cwd)}. Commit it; the diff is the review.`);
    if (report.lock.stale.length) lines.push(`In the lock but not in any config: ${report.lock.stale.map(id => displaySafe(id, 60)).join(', ')}`);
    if (report.lock.staleSkills?.length) lines.push(`Skills in the lock but not on disk: ${report.lock.staleSkills.map(id => displaySafe(id, 80)).join(', ')}`);
    if (report.lock.skillsNotInLock) lines.push(`The lock has no skills section, so ${report.lock.skillsNotInLock} skill${report.lock.skillsNotInLock === 1 ? ' was' : 's were'} not compared. Read them, then run --update-lock to add them.`);
  }
  if (m.blocked || k?.blocked) lines.push(`Details: warden-mcp scan --json, or --markdown FILE. To review a changed server${k?.blocked ? ' or skill' : ''}: warden-mcp scan --lock warden.lock.json --update-lock.`);
  lines.push(...releaseSummary(report));
  if (report.historWatch) lines.push(`Follow changes to these servers in any feed reader: ${displaySafe(report.historWatch, 2000)}`);
  if (report.historAvailable) lines.push(historHint(report.historAvailable));
  return lines.join('\n');
}

// ── SARIF 2.1.0 ──────────────────────────────────────────────────────────────

const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

function lineOf(path: string, key: string): number {
  try {
    const text = readFileSync(path, 'utf8');
    const needle = JSON.stringify(key);
    const at = text.indexOf(needle + ':') >= 0 ? text.indexOf(needle + ':') : text.indexOf(needle);
    return at < 0 ? 1 : text.slice(0, at).split('\n').length;
  } catch { return 1; }
}

function artifactUri(path: string, cwd: string): { uri: string; uriBaseId?: string } {
  const rel = relative(cwd, path);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return { uri: rel.split(sep).join('/'), uriBaseId: '%SRCROOT%' };
  return { uri: pathToFileURL(path).href };
}

/**
 * SARIF for GitHub code scanning. Advisory findings are left out on purpose: the
 * Security tab is for things that block, and TOOL_DEF_UNPINNED alone would put a
 * result on every server in every repository.
 */
export function toSarif(report: ScanReport, cwd: string): object {
  const rules = new Map<string, { severity: Severity }>();
  const results: object[] = [];
  for (const s of report.servers) {
    for (const f of s.findings) {
      if (f.advisory) continue;
      const known = rules.get(f.code);
      if (!known || SEVERITY_ORDER.indexOf(f.severity) > SEVERITY_ORDER.indexOf(known.severity)) rules.set(f.code, { severity: f.severity });
      const fingerprint = createHash('sha256').update([s.client, s.key, f.code, f.tool ?? '', f.message].join('\u0000')).digest('hex');
      results.push({
        ruleId: f.code,
        level: LEVEL[f.severity],
        message: { text: `${displaySafe(s.key, 120)}: ${displaySafe(f.message, 1500)}` },
        locations: [{ physicalLocation: { artifactLocation: artifactUri(s.source, cwd), region: { startLine: lineOf(s.source, s.key) } } }],
        partialFingerprints: { 'wardenFinding/v1': fingerprint },
        properties: { server: displaySafe(s.key, 200), client: s.client, gate: f.gate, severity: f.severity, ...(f.tool ? { tool: displaySafe(f.tool, 200) } : {}) },
      });
    }
  }
  for (const s of report.skills ?? []) {
    for (const f of s.findings) {
      if (f.advisory) continue;
      const known = rules.get(f.code);
      if (!known || SEVERITY_ORDER.indexOf(f.severity) > SEVERITY_ORDER.indexOf(known.severity)) rules.set(f.code, { severity: f.severity });
      const fingerprint = createHash('sha256').update(['skill', s.id, f.code, f.message].join('\u0000')).digest('hex');
      results.push({
        ruleId: f.code,
        level: LEVEL[f.severity],
        message: { text: displaySafe(f.message, 1500) },
        locations: [{ physicalLocation: { artifactLocation: artifactUri(s.path, cwd), region: { startLine: 1 } } }],
        partialFingerprints: { 'wardenFinding/v1': fingerprint },
        properties: { skill: displaySafe(s.id, 200), agent: s.agent, gate: f.gate, severity: f.severity },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'WARDEN', semanticVersion: report.version, informationUri: 'https://warden.modelmarket.dev/',
        rules: [...rules.entries()].sort(([a], [b]) => a < b ? -1 : 1).map(([id, r]) => ({
          id, name: id, shortDescription: { text: codeText(id) },
          helpUri: 'https://github.com/alexar76/warden/blob/main/docs/gates.md',
          defaultConfiguration: { level: LEVEL[r.severity] },
          properties: { tags: ['security', 'mcp', 'prompt-injection'], 'security-severity': SECURITY_SEVERITY[r.severity] },
        })),
      } },
      results,
      properties: { ruleset: report.ruleset, ...(report.malwareList ? { malwareList: report.malwareList } : {}), blockAtSeverity: report.policy.blockAtSeverity },
    }],
  };
}

// ── Markdown (GitHub step summary, PR comment) ───────────────────────────────

/** Inline code that untrusted text cannot break out of. */
export function mdCode(text: string, max = 80): string {
  const t = displaySafe(text, max).replace(/[\r\n]+/g, ' ').replace(/\|/g, '¦');
  const run = Math.max(0, ...[...t.matchAll(/`+/g)].map(m => m[0].length));
  const fence = '`'.repeat(run + 1);
  return `${fence}${run ? ' ' : ''}${t}${run ? ' ' : ''}${fence}`;
}

/** A fenced block that untrusted text cannot close. */
export function mdBlock(text: string, lang = ''): string {
  const run = Math.max(2, ...[...text.matchAll(/`+/g)].map(m => m[0].length));
  const fence = '`'.repeat(run + 1);
  return `${fence}${lang}\n${text}\n${fence}`;
}

function toolText(t: ToolDef | undefined): string[] {
  if (!t) return [];
  const lines = [`name: ${t.name}`];
  if (t.title) lines.push(`title: ${t.title}`);
  for (const l of String(t.description ?? '').split(/\r?\n/)) lines.push(`description: ${l}`);
  lines.push(`inputSchema: ${JSON.stringify(t.inputSchema ?? {})}`);
  for (const k of Object.keys(t).filter(k => !['name', 'title', 'description', 'inputSchema'].includes(k)).sort()) lines.push(`${k}: ${JSON.stringify(t[k])}`);
  return lines.map(l => displaySafe(l, 4000));
}

/** Line diff, small and dependency-free: common prefix/suffix, then the middle as -/+. */
export function lineDiff(before: string[], after: string[]): string[] {
  let start = 0;
  while (start < before.length && start < after.length && before[start] === after[start]) start++;
  let endA = before.length, endB = after.length;
  while (endA > start && endB > start && before[endA - 1] === after[endB - 1]) { endA--; endB--; }
  return [
    ...before.slice(Math.max(0, start - 1), start).map(l => '  ' + l),
    ...before.slice(start, endA).map(l => '- ' + l),
    ...after.slice(start, endB).map(l => '+ ' + l),
    ...after.slice(endB, endB + 1).map(l => '  ' + l),
  ];
}

/** Advisory remarks about a release that ask for an action; "age unknown" is only counted, in {@link releaseSummary}. */
function releaseNotes(report: ScanReport): Array<[ScanReport['servers'][number], WardenFinding]> {
  return report.servers.flatMap(s => s.findings.filter(f => f.gate === RELEASE_GATE && f.advisory && f.code !== 'RELEASE_AGE_UNKNOWN').map(f => [s, f] as [typeof s, WardenFinding]));
}

/** What the release check covered: how old the releases are, how many lines leave the choice open, what was not read. */
export function releaseSummary(report: ScanReport): string[] {
  const checks = report.servers.flatMap(s => s.release ?? []);
  if (!checks.length || report.minReleaseAgeHours === undefined) return [];
  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  const out: string[] = [];
  const read = checks.filter(c => c.publishedAt);
  const open = checks.filter(c => !c.exact && c.state !== 'installed').length, unread = checks.filter(c => (c.state === 'unknown' && !c.missing) || c.state === 'private').length;
  if (read.length) {
    const youngest = read.reduce((a, b) => (a.ageHours ?? Infinity) <= (b.ageHours ?? Infinity) ? a : b);
    out.push(`Publication dates read for ${count(read.length, 'package', 'packages')} before anything started; the newest is ${describeAge((youngest.ageHours ?? 0) * HOUR_MS)} old, the limit ${describeAge(report.minReleaseAgeHours * HOUR_MS)}.`
      + (unread ? ` Not read for ${unread} (another registry, or no answer).` : ''));
  } else if (unread) out.push(`Publication dates could not be read for ${count(unread, 'package', 'packages')} (another registry, or no answer).`);
  if (open) out.push(`${count(open, 'launch line does', 'launch lines do')} not name an exact version, so the next release runs as soon as it is published. To write the checked versions into the configs: warden-mcp protect`);
  return out;
}

function hintNotes(report: ScanReport): Array<[ScanReport['servers'][number], WardenFinding]> {
  return report.servers.flatMap(s => s.findings.filter(f => f.code === 'TOOL_HINT_CONTRADICTS_DESCRIPTION').map(f => [s, f] as [typeof s, WardenFinding]));
}

export function toMarkdown(report: ScanReport, cwd: string): string {
  const m = report.summary;
  const out: string[] = [];
  out.push(`## WARDEN · MCP server scan`);
  out.push('');
  out.push(`${m.blocked ? '❌' : '✅'} **${m.blocked} blocked**, ${m.allowed} allowed, ${m.errors} not checked, ${m.skipped} skipped${m.launchOnly ? `, ${m.launchOnly} not started` : ''} · ruleset ${mdCode(report.ruleset.version)} · ${malwareListLabel(report.malwareList)} · block at ${mdCode(report.policy.blockAtSeverity)}`);
  out.push('');
  if (!report.servers.length && !report.skills?.length) { out.push('No MCP servers found in the scanned config files.'); return out.join('\n') + '\n'; }
  if (!report.servers.length) out.push('No MCP servers found in the scanned config files.');
  out.push('| | Server | Config | Tools | Findings | Lock |');
  out.push('|---|---|---|---|---|---|');
  for (const s of report.servers) {
    const mark = s.allow === false ? '❌' : s.status === 'error' ? '⚠️' : s.status === 'skipped' ? '➖' : s.status === 'launch-only' ? '🔸' : '✅';
    const findings = s.status === 'error' ? `not checked: ${mdCode(s.error ?? '', 100)}`
      : s.status === 'skipped' ? mdCode(s.skipped ?? '', 80)
      : [...new Set(s.findings.filter(f => !f.advisory).map(f => f.code + (f.tool ? `(${f.tool})` : '')))].slice(0, 5).map(l => mdCode(l, 70)).join(' ') || (s.status === 'launch-only' ? 'launch line only (not started)' : '—');
    const lock = s.lock ? mdCode(s.lock.state) + (s.lock.evidenceUrl ? ` · [HISTOR change evidence](<${s.lock.evidenceUrl}>)` : '') : '—';
    out.push(`| ${mark} | ${mdCode(s.key, 50)} | ${mdCode(displayPath(s.source, cwd), 60)} | ${s.toolCount ?? '—'} | ${findings} | ${lock} |`);
  }
  const blocked = report.servers.filter(s => s.allow === false);
  for (const s of blocked) {
    out.push('');
    out.push(`<details><summary>❌ ${mdCode(s.key, 60)} — why it was blocked</summary>`);
    out.push('');
    out.push(mdBlock(s.findings.filter(f => !f.advisory).map(f => `[${f.severity}] ${f.code}${f.tool ? ` (${f.tool})` : ''}: ${f.message}`).map(l => displaySafe(l, 1500)).join('\n')));
    out.push('');
    out.push('</details>');
  }
  const changed = report.servers.filter(s => s.lock?.changes?.length);
  for (const s of changed) {
    out.push('');
    out.push(`<details${s.lock!.state === 'drift' || s.lock!.state === 'missing' ? ' open' : ''}><summary>${s.lock!.state === 'missing' ? 'New server' : 'Changed tool definitions'}: ${mdCode(s.key, 60)} (${s.lock!.changes!.length} tool${s.lock!.changes!.length === 1 ? '' : 's'})</summary>`);
    out.push('');
    const moved = s.lock!.changes!.filter(ch => ch.hints?.length);
    if (moved.length) {
      out.push(`**Read first: behaviour hints moved** (the server's word, not proof):`);
      out.push('');
      const first = (ch: typeof moved[number]) => (ch.hintsAlone && ch.hints!.some(m => m.direction === 'narrows') ? 0 : 1);
      for (const ch of [...moved].sort((x, y) => first(x) - first(y)).slice(0, 40)) out.push(`- ${mdCode(ch.tool, 80)}: ${describeHintMoves('', ch.hints!, ch.hintsAlone).slice(2)}`);
      out.push('');
    }
    // What an SDK writes around a definition moves when an install resolves a newer SDK, with no release of the package.
    const written = s.lock!.changes!.filter(ch => ch.generatedOnly);
    if (written.length) {
      out.push(`**SDK-written parts only** in ${written.length} of ${s.lock!.changes!.length} changed tool${s.lock!.changes!.length === 1 ? '' : 's'}: a title made from the name, the framework's own member, or a parameter note moved out of the description with the same words. No new text; still a change.`);
      out.push('');
      out.push(written.slice(0, 40).map(ch => mdCode(ch.tool, 80)).join(', ') + (written.length > 40 ? `, … ${written.length - 40} more` : ''));
      out.push('');
    }
    const diff: string[] = [];
    for (const ch of s.lock!.changes!.slice(0, 40)) {
      diff.push(`@@ ${ch.kind} ${displaySafe(ch.tool, 120)}${ch.generatedOnly ? ' (SDK-written parts only)' : ''} @@`);
      diff.push(...lineDiff(toolText(ch.before), toolText(ch.after)));
    }
    if (s.lock!.changes!.length > 40) diff.push(`… ${s.lock!.changes!.length - 40} more tools`);
    out.push(mdBlock(diff.join('\n').slice(0, 60_000), 'diff'));
    out.push('');
    out.push('</details>');
  }
  for (const s of report.servers) {
    const brief = s.lock?.upgradeBrief;
    if (!brief) continue;
    out.push('', `### HISTOR upgrade brief · ${mdCode(s.key, 60)}`, '');
    if (brief.status === 'unavailable') {
      out.push(`Unavailable: ${mdCode(brief.message, 200)}`);
      continue;
    }
    for (const flow of brief.workflows) {
      out.push(`- **${WORKFLOW_STATUS[flow.status]}** · ${mdCode(flow.name, 120)}`);
      for (const item of flow.retest) out.push(`  - ${item.tool ? mdCode(item.tool, 80) + ' · ' : ''}${mdCode(item.check, 500)}`);
    }
  }
  if (report.lock?.stale.length) {
    out.push('');
    out.push(`In the lock but no longer in any config: ${report.lock.stale.map(id => mdCode(id, 60)).join(', ')}`);
  }
  if (report.skills?.length) {
    const k = report.skillSummary!;
    out.push('');
    out.push(`### Agent skills`);
    out.push('');
    out.push(`${k.blocked ? '❌' : '✅'} **${k.blocked} blocked**, ${k.read} read, ${k.errors} not read. Files are hashed and compared with the lock; what a skill says is not judged.`);
    out.push('');
    out.push('| | Skill | Files | Digest | Lock |');
    out.push('|---|---|---|---|---|');
    for (const s of report.skills) {
      const mark = s.allow === false ? '❌' : s.status === 'error' ? '⚠️' : '✅';
      out.push(`| ${mark} | ${mdCode(s.id, 80)} | ${s.status === 'error' ? `not read: ${mdCode(s.error ?? '', 100)}` : s.fileCount} | ${s.digest ? mdCode(s.digest.slice(0, 19) + '…') : '—'} | ${s.lock ? mdCode(s.lock.state) : '—'} |`);
    }
    for (const s of report.skills.filter(x => x.lock?.changes?.length)) {
      out.push('');
      out.push(`<details${s.allow === false ? ' open' : ''}><summary>Changed skill files: ${mdCode(s.id, 80)} (${s.lock!.changes!.length})</summary>`);
      out.push('');
      out.push(mdBlock(s.lock!.changes!.slice(0, 200).map(ch => `${ch.kind === 'added' ? '+' : ch.kind === 'removed' ? '-' : '~'} ${displaySafe(ch.file, 300)}`).join('\n'), 'diff'));
      out.push('');
      out.push('</details>');
    }
    const textNotes = report.skills.flatMap(s => s.findings.filter(f => f.advisory && f.code !== 'SKILL_SYMLINK').map(f => [s, f] as const));
    if (textNotes.length) {
      out.push('');
      out.push(`⚠️ **Skill text worth reading** (notes from the tool-description rules; they never block):`);
      out.push('');
      for (const [s, f] of textNotes.slice(0, 40)) out.push(`- ${mdCode(s.id, 80)}: ${mdCode(f.message, 400)}`);
      if (textNotes.length > 40) out.push(`- … ${textNotes.length - 40} more in --json`);
    }
    if (report.lock?.staleSkills?.length) { out.push(''); out.push(`Skills in the lock but not on disk: ${report.lock.staleSkills.map(id => mdCode(id, 80)).join(', ')}`); }
    if (report.lock?.skillsNotInLock) { out.push(''); out.push(`The lock has no skills section, so ${report.lock.skillsNotInLock} skill(s) were not compared. Run \`scan --lock … --update-lock\` to add them.`); }
  }
  for (const [s, f] of releaseNotes(report)) out.push('', `⚠️ **Release** (advisory): ${mdCode(s.key, 60)}: ${mdCode(f.message, 400)}`);
  for (const line of releaseSummary(report)) out.push('', line);
  const notes = hintNotes(report);
  if (notes.length) {
    out.push('');
    out.push(`⚠️ **A behaviour hint its own description contradicts** (advisory; label these tools yourself):`);
    out.push('');
    for (const [s, f] of notes.slice(0, 40)) out.push(`- ${mdCode(`${s.key}.${f.tool ?? ''}`, 90)}: ${mdCode(f.message, 400)}`);
    if (notes.length > 40) out.push(`- … ${notes.length - 40} more in --json`);
  }
  for (const f of report.flows ?? []) {
    out.push('');
    out.push(`⚠️ **Toxic flow** (advisory): ${flowSentence(f, t => mdCode(`${t.server}.${t.tool}`, 70))}`);
  }
  if (report.historWatch) {
    out.push('');
    out.push(`[Follow changes to these servers](${report.historWatch}) (HISTOR feed)`);
  }
  if (report.historAvailable) {
    out.push('');
    out.push(historHint(report.historAvailable));
  }
  out.push('');
  // The report lands in PR comments and step summaries of other repositories; the link is how a reader finds the source.
  out.push(`<sub>[@aimarket/warden](https://github.com/alexar76/warden) ${displaySafe(report.version, 20)} ·${mdCode(report.ruleset.digest, 60)} · tool descriptions are shown as code; they are untrusted text from the servers.</sub>`);
  return out.join('\n') + '\n';
}

/** Since when the public has been served this very set, and the day of the file it was read from. */
function historDates(h: HistorSummary): string {
  const day = (t: string | undefined) => (typeof t === 'string' && /^\d{4}-\d\d-\d\d/.test(t) ? t.slice(0, 10) : undefined);
  const since = h.match === 'same' ? day(h.unchangedSince) : undefined, of = day(h.baselineOf);
  return (since ? ` since ${since}` : '') + (of ? ` (baseline of ${of})` : '');
}

/** Shown when the scan ran without --histor: what the log could answer, and that nothing was sent. */
export function historHint(n: number): string {
  return `${n} of these servers ${n === 1 ? 'is' : 'are'} public (npm, PyPI or a public address). `
    + 'Add --histor to ask the HISTOR log whether you were served the tools it records for everyone, or --histor-offline to compare with its signed daily file on this machine. Nothing about your servers was sent to it in this run.';
}
