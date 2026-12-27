/**
 * The npm or PyPI packages named directly by a stdio launch line.
 *
 * `npx -y some-mcp@1.2.3`, `uvx --from 'pkg==1.0' pkg`, `pnpm dlx @a/b` and the like name a
 * package from the public registry. A local path, a git or tarball URL, or a private registry
 * (`--registry`, `--index-url`) names nothing a public list could know, so it is reported with
 * the reason and no name. A shell line (`bash -c "npx …"`), `env` and `op run -- npx …` are looked through. Used by HISTOR lookups, by the known-malicious package list, by the
 * release-age check (release-age.ts) and by the code that writes exact versions (launch-pin.ts).
 *
 * No Node imports: the page at docs/landing/pin loads this file in a browser.
 */

export type LaunchEcosystem = 'npm' | 'pypi';

export interface LaunchPackage {
  ecosystem?: LaunchEcosystem;
  /** npm: as written; PyPI: lower case with runs of `-_.` folded to `-` (PEP 503). */
  name?: string;
  /** Set only when the launch pins one exact version; a tag or range leaves it unset. */
  version?: string;
  /** Why no registry package was read from the launch line. */
  reason?: string;
}

/** One package of a launch line, with what the line asks for and where it says so. */
export interface LaunchSpec extends LaunchPackage {
  /** What follows the name: `` when nothing does, else a tag, a range or a version, as written. `npx --tag next pkg`
   *  asks for `next` as well. */
  spec: string;
  /** An npm alias (`a@npm:b@1`): the name is the aliased package. */
  alias?: boolean;
  /** PyPI extras, with the brackets. */
  extras?: string;
  /** The line lets uv take a prerelease (`--prerelease=allow`). */
  prerelease?: true;
  /** The argument that holds this spec, and what stands before it in that argument (`--package=`). Unset when it cannot
   *  be rewritten there: an argument with several specs, or a shell command. `positional`: it is the command itself,
   *  not the operand of an option. */
  at?: { index: number; prefix: string; positional?: boolean };
}

export type LaunchManager = 'npx' | 'npm' | 'pnpm' | 'pnpx' | 'yarn' | 'bun' | 'bunx' | 'uvx' | 'uv' | 'pipx';

export interface LaunchLine {
  manager?: LaunchManager;
  /** Index of the first argument the package manager's own options may stand at. */
  options: number;
  specs: LaunchSpec[];
  /** The line's own limit on how new a release may be: a flag and its value, as written. */
  cutoff?: { flag: string; value: string };
  /** A package manager starts here, but which release it gets cannot be told from the line, and why. */
  unread?: string;
  /** With an option nobody here knows it is unclear which word is the package: every word that may be it. */
  suspects?: LaunchSpec[];
  /** What `env NAME=value …` or a shell line sets before the launcher starts. */
  env?: Record<string, string>;
  /** The launcher stands inside a shell command, so its arguments are not arguments of this line. */
  inShell?: true;
}

// Capital letters: names from before npm forbade them (`JSONStream`) are still installed.
const NPM_PACKAGE = /^(@[a-z0-9][a-z0-9._~-]{0,100}\/)?[a-z0-9][a-z0-9._~-]{0,100}$/i;
const PYPI_PACKAGE = /^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const NPM_EXACT = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?$/;
const PYPI_EXACT = /^v?([0-9][0-9A-Za-z.!+_-]{0,63})$/;
const NON_REGISTRY = /^(?:file:|git[+:]|github:|link:|workspace:|\.|\/|~|[A-Za-z]:\\)/;
/** Code that no registry keeps: an address, a git repository, npm's `user/repo` for one on GitHub. */
const REMOTE = /:\/\/|^(?:git[+:]|git@|github:|gitlab:|bitbucket:|gist:)|\s@\s*git\+/, GITHUB = /^[\w-][\w.-]*\/[\w.-]+(?:#.*)?$/;
/** A git reference that cannot move: a full commit id. */
const COMMIT = /[@#][0-9a-f]{40}(?:#.*)?$/i;
const PUBLIC_NPM = /^https?:\/\/registry\.npmjs\.org\/?$/i;
const PUBLIC_PYPI = /^https?:\/\/pypi\.org\/simple\/?$/i;

// ── the launchers' own options ───────────────────────────────────────────────
//
// `npx --omit dev pkg` starts `pkg`, `npx --offline dev` starts `dev`: which word is the package depends on whether the
// option before it takes a value. So each launcher has its full list here, and an option on neither list is not guessed
// at. npm: the definitions of @npmcli/config 10.4 to 11.2 (npm 10.9 to 12.2); uv: `uvx --help` of 0.4 to 0.11.

interface Options { flags: Set<string>; values: Set<string>; short: Record<string, string> }
const set = (text: string) => new Set(text.trim().split(/\s+/));

const NPM: Options = {
  flags: set(`all allow-same-version allow-scripts-pending allow-scripts-pin allow-unused-patches always-spawn audit bin-links browser bypass-2fa
    color commit-hooks dangerously-allow-all-scripts desc description dev diff-ignore-all-space diff-name-only diff-no-prefix diff-text dry-run
    engine-strict expect-results force foreground-scripts format-package-lock fund git-tag-version global global-style help if-present
    ignore-existing ignore-extension ignore-patch-failures ignore-scripts include-attestations include-staged include-workspace-root init-private
    install install-links iwr json keep-edit-dir legacy-bundling legacy-peer-deps link local long offline omit-lockfile-registry-resolved optional
    package-lock package-lock-only packages-all parseable porcelain prefer-dedupe prefer-offline prefer-online production progress provenance quiet
    read-only readonly rebuild-bundle save save-bundle save-dev save-exact save-optional save-peer save-prod shell-auto-fallback shrinkwrap
    sign-git-commit sign-git-tag silent strict-allow-scripts strict-npmrc strict-peer-deps strict-ssl timing unicode update-notifier usage verbose
    version versions workspaces workspaces-update ws yes d dd ddd`),
  values: set(`_auth access allow-directory allow-file allow-git allow-remote allow-scripts also audit-level auth-type before ca cache cache-max
    cache-min cafile call cert cidr cpu depth diff diff-dst-prefix diff-src-prefix diff-unified edit-dir editor expect-result-count expires
    extension-file fetch-retries fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout git global-ignore-file
    globalconfig heading https-proxy include init-author-email init-author-name init-author-url init-license init-module init-type init-version
    init.author.email init.author.name init.author.url init.license init.module init.version install-strategy key libc local-address location
    lockfile-version loglevel logs-dir logs-max maxsockets message min-release-age min-release-age-exclude name node-gyp node-options noproxy omit
    only orgs orgs-permission os otp pack-destination package packages packages-and-scopes-permission password patches-dir prefix preid
    provenance-file proxy registry replace-registry-host save-prefix sbom-format sbom-type scope scopes script-shell searchexclude searchlimit
    searchopts searchstaleness shell tag tag-version-prefix to token-description umask user-agent userconfig viewer which workspace`),
  short: { 'enjoy-by': 'before', reg: 'registry', a: 'all', c: 'call', f: 'force', g: 'global', L: 'location', l: 'long', m: 'message', C: 'prefix',
    S: 'save', B: 'save-bundle', D: 'save-dev', E: 'save-exact', O: 'save-optional', P: 'save-prod', h: 'help', H: 'help', '?': 'help', v: 'version',
    w: 'workspace', y: 'yes', q: 'quiet', s: 'silent', n: 'no-yes', no: 'no-yes', p: 'parseable' },
};
/** `npx -p` names a package, `npm exec -p` is npm's `--parseable`; `npx -n` was removed and takes a value with it. */
const NPX: Options = { ...NPM, short: Object.fromEntries([...Object.entries(NPM.short).filter(([k]) => k !== 'n' && k !== 'p'), ['p', 'package']]) };
const PNPM: Options = {
  flags: set('aggregate-output color help ignore-scripts ignore-workspace offline prefer-offline recursive shell-mode silent stream use-stderr version workspace-root yes'),
  values: set('allow-build before cache-dir config-dir dir filter filter-prod loglevel minimum-release-age minimum-release-age-exclude package registry reporter state-dir store-dir tag'),
  short: { c: 'shell-mode', s: 'silent', r: 'recursive', w: 'workspace-root', C: 'dir', F: 'filter', y: 'yes', h: 'help', v: 'version', p: 'package' },
};
const YARN: Options = { flags: set('quiet silent verbose yes help'), values: set('package cwd'), short: { p: 'package', q: 'quiet', s: 'silent', y: 'yes', h: 'help' } };
const BUN: Options = {
  flags: set('bun help ignore-scripts install no-install prefer-latest prefer-offline silent smol verbose version yes'),
  values: set('backend cache-dir config cwd env-file minimum-release-age package registry'),
  short: { p: 'package', c: 'config', y: 'yes', h: 'help', v: 'version', b: 'bun' },
};
const UV: Options = {
  flags: set(`active all-extras all-groups all-packages allow-python-downloads compile-bytecode dev exact
    frozen gui-script help isolated lfs locked managed-python module native-tls no-build no-build-isolation no-binary no-cache no-config
    no-default-groups no-dev no-editable no-env-file no-index no-managed-python no-native-tls no-progress no-project no-python-downloads no-sources
    no-sync offline only-dev preview progress quiet refresh reinstall script show-settings system-certs upgrade verbose version`),
  values: set(`allow-insecure-host build-constraint build-constraints cache-dir color config-file config-setting config-settings config-settings-package
    constraint constraints default-index directory env-file exclude-newer exclude-newer-package extra extra-index-url find-links fork-strategy from
    generate-shell-completion group index index-strategy index-url keyring-provider link-mode no-binary-package no-build-isolation-package
    no-build-package no-editable-package no-extra no-group no-sources-package only-group override overrides package prerelease preview-feature
    preview-features project python python-fetch python-platform python-preference refresh-package reinstall-package resolution torch-backend
    upgrade-group upgrade-package with with-editable with-requirements`),
  short: { w: 'with', c: 'constraints', b: 'build-constraints', i: 'index-url', f: 'find-links', U: 'upgrade', P: 'upgrade-package', C: 'config-setting',
    n: 'no-cache', p: 'python', q: 'quiet', v: 'verbose', V: 'version', h: 'help', m: 'module', s: 'script' },
};
const PIPX: Options = {
  flags: set('editable fetch-missing-python global help no-cache path pypackages quiet system-site-packages verbose version'),
  values: set('backend cooldown fetch-python index-url pip-args python python-args spec with'),
  short: { i: 'index-url', e: 'editable', q: 'quiet', v: 'verbose', h: 'help' },
};
const OPTIONS: Record<LaunchManager, Options> = { npx: NPX, npm: NPM, pnpm: PNPM, pnpx: PNPM, yarn: YARN, bun: BUN, bunx: BUN, uvx: UV, uv: UV, pipx: PIPX };
const FAMILY = (manager: LaunchManager): 'npm' | 'pypi' => manager === 'uvx' || manager === 'uv' || manager === 'pipx' ? 'pypi' : 'npm';

interface Option { name: string; takes: boolean; value?: string; prefix: string }

/** One option as its launcher reads it; undefined when it is on neither list. */
function readOption(manager: LaunchManager, a: string): Option | undefined {
  const { flags, values, short } = OPTIONS[manager];
  const eq = a.indexOf('='), dashes = /^-+/.exec(a)![0].length, npm = manager === 'npx' || manager === 'npm';
  const written = a.slice(dashes, eq < 0 ? undefined : eq), given = eq < 0 ? {} : { value: a.slice(eq + 1) };
  const prefix = eq < 0 ? '' : a.slice(0, eq + 1);
  const named = (key: string): Option | undefined => {
    const name = short[key] !== undefined && (dashes === 1 || npm) ? short[key]! : key;
    if (values.has(name)) return { name, takes: true, prefix, ...given };
    if (flags.has(name) || (name.startsWith('no-') && flags.has(name.slice(3)))) return { name, takes: false, prefix, ...given };
    return undefined;
  };
  const whole = named(written);
  if (whole || dashes > 1 || !written) return whole;
  // `-yq`: several one-letter flags. uv also takes `-wextra` and `-qp 3.12`: the last letter with its value, attached or not.
  for (let k = 0; k < written.length; k++) {
    const o = named(written[k]!);
    if (!o) return undefined;
    if (!o.takes) continue;
    if (FAMILY(manager) !== 'pypi') return undefined;
    const value = a.slice(dashes + k + 1).replace(/^=/, '');
    return { name: o.name, takes: true, prefix: a.slice(0, a.length - value.length), ...(value ? { value } : {}) };
  }
  return eq < 0 ? { name: written, takes: false, prefix: '' } : undefined;
}

export function normalisePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

/** The primary package for a single package lookup, such as HISTOR. */
export function launchPackage(command: string, args: readonly string[]): LaunchPackage {
  return launchPackages(command, args)[0]!;
}

/** The primary spec first, then any additional explicit package specs. */
export function launchPackages(command: string, args: readonly string[]): LaunchPackage[] {
  return launchLine(command, args).specs.map(plain);
}
const plain = ({ ecosystem, name, version, reason }: LaunchSpec): LaunchPackage => reason !== undefined ? { reason }
  : version !== undefined ? { ecosystem, name, version } : { ecosystem, name };

/** What to hold against a list of known-malicious packages: with an option nobody knows, every word that may be the package. */
export function listedCandidates(command: string, args: readonly string[]): LaunchPackage[] {
  const { specs, suspects = [] } = launchLine(command, args);
  return [...specs, ...suspects].map(plain);
}

const NOT_STARTED = 'not started from a package manager (npx, uvx …)';
const program = (text: string) => (text.split(/[\\/]/).pop() ?? '').toLowerCase().replace(/\.(cmd|exe|ps1)$/, '');
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash']);
const LAUNCHERS = new Set(['npx', 'npm', 'pnpm', 'pnpx', 'yarn', 'bun', 'bunx', 'uvx', 'uv', 'pipx']);
const LAUNCHER_WORDS = /(?:^|[\s;&|("'`/])(?:npx|bunx|pnpx|uvx|pnpm\s+(?:-\S+\s+)*dlx|yarn\s+dlx|bun\s+x|npm\s+(?:-\S+\s+)*(?:exec|x)|pipx\s+run|uv\s+(?:-\S+\s+)*(?:tool\s+run|run))(?=\s|$)/;

/** The launch line taken apart: which package manager, which packages, and where in the arguments they stand. */
export function launchLine(command: string, args: readonly string[]): LaunchLine {
  return parseFrom(command, args, 0, 0);
}

function parseFrom(command: string, args: readonly string[], start: number, depth: number): LaunchLine {
  const none: LaunchLine = { options: 0, specs: [{ spec: '', reason: NOT_STARTED }] };
  const base = program(command);
  if (depth > 5) return none;
  // `cmd /c npx -y pkg`, the usual form in a Windows config: what follows /c is the launch line.
  if (base === 'cmd') {
    let at = start;
    while (/^\/[dqsev](:\w+)?$/i.test(args[at] ?? '')) at++;
    if (!/^\/[ck]$/i.test(args[at] ?? '') || !args[at + 1]) return none;
    return /\s/.test(args[at + 1]!) ? inShell(args[at + 1]!, depth) ?? none : parseFrom(args[at + 1]!, args, at + 2, depth + 1);
  }
  if (SHELLS.has(base) || base === 'powershell' || base === 'pwsh') {
    const at = args.findIndex((a, i) => i >= start && (SHELLS.has(base) ? /^-[a-z]*c$/ : /^-c(ommand)?$/i).test(a));
    return at >= 0 && args[at + 1] ? inShell(args[at + 1]!, depth) ?? none : none;
  }
  if (base === 'env') {
    const env: Record<string, string> = {};
    let at = start;
    for (; at < args.length; at++) {
      const a = args[at]!, set = /^([A-Za-z_@][^=\s]*)=(.*)$/s.exec(a);
      if (set) env[set[1]!] = set[2]!;
      else if (a === '-u' || a === '-C' || a === '--unset' || a === '--chdir') at++;
      else if (a === '-S' || a === '--split-string') return args[at + 1] ? withEnv(inShell(args[at + 1]!, depth) ?? none, env) : none;
      else if (!a.startsWith('-')) break;
    }
    return args[at] ? withEnv(parseFrom(args[at]!, args, at + 1, depth + 1), env) : none;
  }
  if (!LAUNCHERS.has(base)) {
    // Some clients take the whole line in `command`.
    if (/\s/.test(command) && LAUNCHER_WORDS.test(command)) return inShell([command, ...args.slice(start)].join(' '), depth) ?? none;
    // `op run -- npx …`, `dotenvx run -- uvx …`: a program that starts what stands behind `--`.
    const dash = args.indexOf('--', start);
    return dash >= 0 && args[dash + 1] && LAUNCHERS.has(program(args[dash + 1]!)) ? parseFrom(args[dash + 1]!, args, dash + 2, depth + 1) : none;
  }
  const manager = base as LaunchManager;
  if (manager === 'npx' || manager === 'bunx' || manager === 'pnpx' || manager === 'uvx') return packageSpecs(manager, args, [], start);
  // `npm --silent exec`, `uv --quiet tool run`: options may stand before the subcommand, and count.
  const before: number[] = [];
  let at = start;
  const skip = () => {
    for (; at < args.length && args[at]!.startsWith('-') && args[at] !== '--'; at++) {
      const o = readOption(manager, args[at]!);
      if (o?.takes && o.value === undefined) at++;
    }
  };
  const from = at;
  skip();
  const sub = args[at];
  for (let i = from; i < at; i++) before.push(i);
  const found = manager === 'npm' ? sub === 'exec' || sub === 'x' : manager === 'pnpm' || manager === 'yarn' ? sub === 'dlx'
    : manager === 'bun' ? sub === 'x' : manager === 'pipx' ? sub === 'run' : sub === 'tool' || sub === 'run';
  if (!found) return none;
  at++;
  if (manager !== 'uv') return packageSpecs(manager, args, before, at);
  if (sub === 'run') return packageSpecs('uv', args, before, at);
  const second = at;
  skip();
  for (let i = second; i < at; i++) before.push(i);
  return args[at] === 'run' ? packageSpecs('uvx', args, before, at + 1) : none;
}

function withEnv(line: LaunchLine, env: Record<string, string>): LaunchLine {
  return line.manager && Object.keys(env).length ? { ...line, env: { ...env, ...line.env } } : line;
}

/** Words of one shell command up to the first redirect or comment; undefined where the shell would run something to make them. */
function shellWords(text: string): string[] | undefined {
  const out: string[] = [];
  let word: string | undefined;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\\') { word = (word ?? '') + (text[++i] ?? ''); continue; }
    if (c === "'") { const end = text.indexOf("'", i + 1); if (end < 0) return undefined; word = (word ?? '') + text.slice(i + 1, end); i = end; continue; }
    if (c === '"') {
      word ??= '';
      for (i++; text[i] !== '"'; i++) {
        if (i >= text.length || text[i] === '`' || text.startsWith('$(', i)) return undefined;
        if (text[i] === '\\' && /["\\$`]/.test(text[i + 1] ?? '')) i++;
        word += text[i];
      }
      continue;
    }
    if (c === '`' || text.startsWith('$(', i)) return undefined;
    if (/[<>&]/.test(c)) { if (/^\d$/.test(word ?? '')) word = undefined; break; }
    if (c === '#' && word === undefined) break;
    if (/[\s()]/.test(c)) { if (word !== undefined) out.push(word); word = undefined; continue; }
    word = (word ?? '') + c;
  }
  if (word !== undefined) out.push(word);
  return out;
}

/** What may stand before a command and does not change which one it is. */
const BEFORE_COMMAND = new Set(['exec', 'export', 'time', 'nohup', 'then', 'else', 'do', '{', '!']);

/** The launcher inside `sh -c "…"`: read when exactly one step of the command is one. */
function inShell(script: string, depth: number): LaunchLine | undefined {
  if (!LAUNCHER_WORDS.test(script)) return undefined;
  const unread = (unread: string): LaunchLine => ({ manager: 'npx', options: 0, specs: [{ spec: '', reason: unread }], unread, inShell: true });
  const env: Record<string, string> = {}, lines: LaunchLine[] = [];
  let handed = false; // `sudo npx pkg`: a launcher given to a program nobody here knows
  for (const { text: step } of steps(script)) {
    const words = shellWords(step);
    if (!words) { if (LAUNCHER_WORDS.test(step)) return unread('a shell command that builds its own words'); continue; }
    while (BEFORE_COMMAND.has(words[0]!) || /^[A-Za-z_]\w*=/.test(words[0] ?? '')) {
      const set = /^([A-Za-z_]\w*)=(.*)$/s.exec(words.shift()!);
      if (set) env[set[1]!] = set[2]!;
    }
    if (!words.length) continue;
    const line = parseFrom(words[0]!, words.slice(1), 0, depth + 1);
    if (line.manager) lines.push(line);
    else if (words.slice(1).some(w => LAUNCHERS.has(program(w)))) handed = true;
  }
  if (!lines.length) return handed ? unread('a shell command that hands it to another program') : undefined;
  if (lines.length > 1) return unread('a shell command that starts several package managers');
  const line = lines[0]!;
  return withEnv({ ...line, inShell: true, options: 0, specs: line.specs.map(({ at: _at, ...s }) => s) }, env);
}

/** A script cut into its commands: at `;`, `&`, `|`, their doubles and line breaks, outside quotes. *end* is what cut it. */
export function steps(script: string): Array<{ text: string; end: string }> {
  const out: Array<{ text: string; end: string }> = [];
  let from = 0, quote = '';
  for (let i = 0; i < script.length; i++) {
    const c = script[i]!;
    if (quote) { if (c === '\\' && quote === '"') i++; else if (c === quote) quote = ''; continue; }
    if (c === '\\') i++;
    else if (c === '"' || c === "'") quote = c;
    // `2>&1` and `&>file` belong to the command.
    else if (c === ';' || c === '\n' || c === '|' || (c === '&' && script[i - 1] !== '>' && script[i + 1] !== '>')) {
      const end = script[i + 1] === c && c !== '\n' ? c + c : c;
      out.push({ text: script.slice(from, i), end });
      i += end.length - 1; from = i + 1;
    }
  }
  out.push({ text: script.slice(from), end: '' });
  return out;
}

const CUTOFF_OPTIONS = new Set(['before', 'min-release-age', 'minimum-release-age', 'exclude-newer', 'cooldown']);

interface SpecText { text: string; at?: { index: number; prefix: string; positional?: boolean } }

function packageSpecs(base: LaunchManager, rest: readonly string[], before: readonly number[], from: number): LaunchLine {
  const kind = FAMILY(base);
  const line: LaunchLine = { manager: base, options: from, specs: [] };
  const none = (reason: string, suspects?: LaunchSpec[]): LaunchLine => ({ ...line, specs: [{ spec: '', reason }], unread: reason, ...(suspects?.length ? { suspects } : {}) });
  const explicit: SpecText[] = [], extras: SpecText[] = [];
  let executable: SpecText | undefined, tag = '', prerelease = false, call = false;
  const order = [...before, ...rest.keys()].filter((i, n) => n < before.length || i >= from);
  for (let n = 0; n < order.length; n++) {
    const i = order[n]!, a = rest[i]!;
    if (a === '--') { if (rest[i + 1] !== undefined) executable ??= { text: rest[i + 1]!, at: { index: i + 1, prefix: '', positional: true } }; break; }
    if (!a.startsWith('-') || a === '-') {
      executable ??= { text: a, at: { index: i, prefix: '', positional: true } };
      // npm exec parses its own options anywhere before --. The other launchers forward
      // arguments after the executable, so server flags there must not influence the gate.
      if (base !== 'npm') break;
      continue;
    }
    // `--@scope:registry=https://…`: npm's registry for one scope.
    if (kind === 'npm' && /^--?@[^:=]+:registry(=|$)/.test(a)) {
      if (!PUBLIC_NPM.test(a.includes('=') ? a.slice(a.indexOf('=') + 1) : rest[order[++n] ?? -1] ?? '')) return none('a private registry');
      continue;
    }
    const o = readOption(base, a);
    if (!o) {
      // Behind the package `npm exec` meets the server's own options; only a shortened npm option could still matter.
      if (executable && !['package', 'registry', 'userconfig', 'globalconfig', 'before', 'tag'].some(k => k.startsWith(a.replace(/^-+/, '').split('=')[0]!))) continue;
      return none(`an option of ${base} WARDEN does not know (${/^-+[\w.-]{1,40}/.exec(a)?.[0] ?? '-'}), so it cannot tell which package is started`,
        rest.slice(i + 1, i + 4).filter(w => !w.startsWith('-')).map(w => registryPackage(kind, w)).filter(s => s.name));
    }
    /** The operand and where it stands: in this argument after `flag=`, or in the next one. */
    const operand = (): SpecText => {
      if (o.value !== undefined) return { text: o.value, at: { index: i, prefix: o.prefix } };
      const next = order[++n];
      return next === undefined ? { text: '' } : { text: rest[next]!, at: { index: next, prefix: '' } };
    };
    if (!o.takes) {
      if (base === 'pipx' && o.name === 'path') return none('a local path');
      if (kind === 'pypi' && o.name === 'no-index') return none('no package index (--no-index)');
      continue;
    }
    if (o.name === 'registry') { if (!PUBLIC_NPM.test(operand().text)) return none('a private registry'); continue; }
    if (['index-url', 'default-index', 'index', 'extra-index-url', 'find-links'].includes(o.name)) {
      if (o.name === 'find-links' || !PUBLIC_PYPI.test(operand().text)) return none('a private registry');
      continue;
    }
    if (o.name === 'userconfig' || o.name === 'globalconfig' || o.name === 'config-file' || (o.name === 'config' && kind === 'npm')) return none(`settings from another file (--${o.name})`);
    if (o.name === 'pip-args') return none('options for pip (--pip-args)');
    if (o.name === 'resolution') { if (operand().text !== 'highest') return none('the lowest release its ranges allow (--resolution)'); continue; }
    if (CUTOFF_OPTIONS.has(o.name)) { line.cutoff = { flag: `--${o.name}`, value: operand().text }; continue; }
    if (o.name === 'package' && base !== 'uvx' && base !== 'uv') { explicit.push(operand()); continue; }
    if ((base === 'uvx' && o.name === 'from') || (base === 'pipx' && o.name === 'spec')) { explicit.push(operand()); continue; }
    if (kind === 'pypi' && (o.name === 'with' || o.name === 'with-editable')) {
      const whole = operand(), list = requirements(whole.text);
      extras.push(...(list.length === 1 && list[0] === whole.text ? [whole] : list.map(text => ({ text }))));
      continue;
    }
    const value = operand().text;
    if (o.name === 'tag') tag = value;
    if (o.name === 'call') call = true;
    if (o.name === 'prerelease' && value === 'allow') prerelease = true;
  }
  // `uv run` starts a program of the project; the packages it fetches by name are those of --with.
  // `uvx python -m …` starts Python itself.
  const python = base === 'uvx' && !explicit.length && /^pythonw?[\d.]*(?:[@=<>!~].*)?$/i.test(executable?.text ?? '');
  const main = explicit.length ? explicit : base === 'uv' || python ? [] : [executable ?? { text: '' }];
  if (main.concat(extras).some(({ text }) => (REMOTE.test(text) || (FAMILY(base) === 'npm' && GITHUB.test(text) && !/\.t(?:ar\.)?gz$/.test(text))) && !COMMIT.test(text))) line.unread = 'it comes from an address or a git repository, where the code can change at any time';
  if (base !== 'uv' && !explicit.length && !executable) return call ? none('a shell command (--call)') : none('no package in the launch line');
  line.specs = [...main, ...extras].map(({ text, at }) => {
    const spec = registryPackage(kind, text);
    if (spec.reason !== undefined) return spec;
    return { ...spec, ...(tag && kind === 'npm' && !spec.spec ? { spec: tag } : {}), ...(prerelease ? { prerelease: true as const } : {}), ...(at ? { at } : {}) };
  });
  if (!line.specs.length) line.specs = [{ spec: '', reason: python ? 'Python itself (uvx python)' : 'a program of your own project (uv run)' }];
  return line;
}

/** A comma between requirements, excluding extras, specifier lists and quoted markers. */
function requirements(list: string): string[] {
  const out: string[] = [];
  let start = 0, inExtras = false, quote = '';
  for (let i = 0; i < list.length; i++) {
    const c = list[i]!;
    if (quote) {
      if (c === quote) quote = '';
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[' || c === ']') inExtras = c === '[';
    else if (c === ',' && !inExtras && !/^\s*[<>=!~]/.test(list.slice(i + 1))) {
      out.push(list.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(list.slice(start).trim());
  return out;
}

function registryPackage(kind: LaunchEcosystem, text: string): LaunchSpec {
  const none = (reason: string): LaunchSpec => ({ spec: '', reason });
  if (!text) return none('no package in the launch line');
  if (text.includes('://') || NON_REGISTRY.test(text)) return none('not a registry package');
  if (kind === 'npm') {
    let alias = false;
    if (text.startsWith('npm:')) { text = text.slice(4); alias = true; }
    let at = text.indexOf('@', 1);
    if (at > 0 && NPM_PACKAGE.test(text.slice(0, at)) && text.startsWith('npm:', at + 1)) {
      text = text.slice(at + 5); alias = true;
      at = text.indexOf('@', 1);
    }
    const name = at > 0 ? text.slice(0, at) : text;
    const spec = at > 0 ? text.slice(at + 1).trim() : '';
    if (!NPM_PACKAGE.test(name) || /[:/\\]/.test(spec) || /\.(tgz|tar\.gz)$/.test(spec || name)) return none('not a registry package');
    const exact = NPM_EXACT.exec(spec.replace(/^=/, ''));
    return { ecosystem: 'npm', name, spec, ...(exact ? { version: exact[1] } : {}), ...(alias ? { alias } : {}) };
  }
  const name = text.split(/[[=<>!~@; ]/)[0]!;
  if (!PYPI_PACKAGE.test(name)) return none('not a registry package');
  const extras = /^\s*\[[^\]]*\]/.exec(text.slice(name.length))?.[0] ?? '';
  // After the name and any [extras]: `==1.2`, `===1.2` or uv's `@1.2` pin one version; anything else does not.
  const spec = text.slice(name.length + extras.length).split(';', 1)[0]!.trim();
  const pin = /^(?:===?|@)\s*([^;]+)$/.exec(spec);
  const exact = pin && !/[,;*\s]/.test(pin[1]!) ? PYPI_EXACT.exec(pin[1]!) : null;
  const version = exact && exact[1]!.toLowerCase() !== 'latest' ? exact[1]!.toLowerCase() : undefined;
  return { ecosystem: 'pypi', name: normalisePypiName(name), spec, ...(version ? { version } : {}), ...(extras ? { extras: extras.trim() } : {}) };
}
