import { readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { npmElsewhere, npmFromEnv, npmFromFile, npmSetting, pypiElsewhere, type Env, type NpmSettings } from './launch-env.js';
import type { LaunchManager, LaunchSpec } from './launch-package.js';

/**
 * Is this package fetched from the public registry on this machine, and what else do npm and uv have set here?
 *
 * A launch line rarely says: a company points npm or uv at its own registry in `.npmrc`, `uv.toml` or the environment.
 * Asking npmjs.org about such a package would hand a stranger the name of an internal package, which is what a
 * dependency-confusion attack needs. So a machine with another registry configured is not asked about, and the report
 * says why the age is unknown. When in doubt a package counts as private: that costs a date, not a name.
 */
export interface RegistryContext {
  /** The environment the server starts with: the client's `env` over this process's own. */
  env?: Env;
  cwd?: string;
  home?: string;
  /** A second folder the launch may be made from: its settings count too, so that no private name is sent out. */
  alsoCwd?: string;
}

async function text(path: string): Promise<string> {
  try { return await readFile(path, 'utf8'); } catch { return ''; }
}
async function exists(path: string): Promise<boolean> {
  try { await stat(path); return true; } catch { return false; }
}
function* upwards(from: string): Generator<string> {
  for (let dir = resolve(from); ; dir = dirname(dir)) { yield dir; if (dir === dirname(dir)) return; }
}

/** The folder npm takes for the project: the nearest one with a package.json or node_modules, else the current one. */
async function npmProject(cwd: string, home: string): Promise<string> {
  for (const dir of upwards(cwd)) if (dir !== resolve(home) && (await exists(join(dir, 'package.json')) || await exists(join(dir, 'node_modules')))) return dir;
  return cwd;
}

/** npm's settings here in the order npm reads them: environment, project, user, global. */
export async function npmSettings(context: RegistryContext = {}): Promise<NpmSettings[]> {
  const env = context.env ?? process.env, home = context.home ?? homedir(), cwd = context.cwd ?? process.cwd(), set = npmFromEnv(env);
  const user = set.get('userconfig') ?? join(home, '.npmrc'), windows = process.platform === 'win32';
  // The global file stands beside the npm that runs. Which one that is depends on PATH, so every candidate counts.
  const prefixes = [set.get('prefix'), ...(windows ? [env.APPDATA && join(env.APPDATA, 'npm')] : []), ...(env.PATH ?? env.Path ?? '').split(delimiter).filter(Boolean).slice(0, 60).map(d => windows ? d : dirname(d))];
  const globals = set.get('globalconfig') ? [set.get('globalconfig')!] : [...new Set(prefixes.filter((p): p is string => !!p))].map(p => join(p, 'etc', 'npmrc'));
  const projects = [...new Set(await Promise.all([cwd, ...(context.alsoCwd ? [context.alsoCwd] : [])].map(d => npmProject(d, home))))];
  const files = [...projects.map(d => join(d, '.npmrc')), user, ...globals];
  return [set, ...(await Promise.all(files.map(text))).map(npmFromFile)];
}

/** uv's settings files for this launch. `uvx` works at user level and ignores the project's; `uv run` reads them. */
async function uvConfigs(context: RegistryContext, project: boolean): Promise<string[]> {
  const env = context.env ?? process.env, home = context.home ?? homedir();
  if (env.UV_NO_CONFIG && /^(1|true|yes)$/i.test(env.UV_NO_CONFIG)) return [];
  if (env.UV_CONFIG_FILE) return [await text(env.UV_CONFIG_FILE)];
  const paths = [join(env.XDG_CONFIG_HOME || join(home, '.config'), 'uv', 'uv.toml'), ...(env.XDG_CONFIG_DIRS || '/etc/xdg').split(':').map(d => join(d, 'uv', 'uv.toml')), '/etc/uv/uv.toml'];
  if (process.platform === 'win32') paths.push(join(env.APPDATA || join(home, 'AppData', 'Roaming'), 'uv', 'uv.toml'), join(env.PROGRAMDATA || 'C:\\ProgramData', 'uv', 'uv.toml'));
  const out = await Promise.all(paths.map(text));
  if (project) for (const dir of new Set([context.cwd ?? process.cwd(), ...(context.alsoCwd ? [context.alsoCwd] : [])].flatMap(d => [...upwards(d)]))) {
    out.push(await text(join(dir, 'uv.toml')));
    // Only uv's own tables: a pyproject names many addresses that are not package indexes.
    out.push(...(await text(join(dir, 'pyproject.toml'))).split(/^(?=\s*\[)/m).filter(t => /^\s*\[\[?tool\.uv\b/.test(t)));
  }
  return out;
}
const withoutComments = (toml: string) => toml.replace(/^((?:[^"'#\n]|"[^"\n]*"|'[^'\n]*')*)#.*$/gm, '$1');

/** What uv has set here that changes which release a line gets: `prerelease` and `exclude-newer`. */
export async function uvChoice(context: RegistryContext = {}, project = false): Promise<{ prerelease?: string; excludeNewer?: string }> {
  const env = context.env ?? process.env, files = (await uvConfigs(context, project)).map(withoutComments);
  const set = (variable: string, key: string) => env[variable] || files.map(c => new RegExp(`^\\s*${key}\\s*=\\s*["']([^"'\\n]+)["']`, 'm').exec(c)?.[1]).find(Boolean);
  const prerelease = set('UV_PRERELEASE', 'prerelease'), excludeNewer = set('UV_EXCLUDE_NEWER', 'exclude-newer');
  return { ...(prerelease ? { prerelease } : {}), ...(excludeNewer ? { excludeNewer } : {}) };
}

async function pipConfigs(context: RegistryContext): Promise<string[]> {
  const env = context.env ?? process.env, home = context.home ?? homedir();
  return Promise.all([env.PIP_CONFIG_FILE, join(env.XDG_CONFIG_HOME || join(home, '.config'), 'pip', 'pip.conf'), join(home, '.pip', 'pip.conf'), join(home, 'Library', 'Application Support', 'pip', 'pip.conf'),
    join(home, 'pip', 'pip.ini'), ...(env.APPDATA ? [join(env.APPDATA, 'pip', 'pip.ini')] : []), '/etc/pip.conf', '/etc/xdg/pip/pip.conf', '/Library/Application Support/pip/pip.conf'].filter((p): p is string => !!p).map(text));
}

/** Why the package is not looked up on the public registry; undefined when it is public as far as this machine says. */
export async function privateRegistry(spec: LaunchSpec, context: RegistryContext = {}, manager?: LaunchManager): Promise<string | undefined> {
  if (spec.ecosystem === 'npm') return npmElsewhere(spec, await npmSettings(context));
  const fromEnv = pypiElsewhere(context.env ?? process.env);
  if (fromEnv) return fromEnv;
  if (manager === 'pipx') {
    for (const c of await pipConfigs(context)) if (/^\s*(?:(?:extra-)?index-url|find-links)\s*=(?!\s*https?:\/\/pypi\.org\/simple\/?\s*$)/m.test(c)) return 'pip is configured to use another package index here';
    return undefined;
  }
  for (const c of await uvConfigs(context, manager === 'uv')) {
    // Any other address in the file counts, in whatever form it is written; these keys name something else.
    const rest = withoutComments(c).replace(/^\s*(?:publish-url|check-url|python-install-mirror|pypy-install-mirror|python-downloads-json-url|torch-backend)\s*=.*$/gm, '');
    if (/^\s*(?:find-links)\s*=/m.test(rest) || (rest.match(/https?:\/\/[^"'\s]+/g) ?? []).some(u => !/^https?:\/\/pypi\.org\/simple\/?$/i.test(u))) return 'uv is configured to use another package index here';
  }
  return undefined;
}

/** What npm has set here that changes which release a line gets, or whether a date may stand beside it. */
export async function npmChoice(context: RegistryContext = {}): Promise<{ tag?: string; before?: string; waits?: string }> {
  const places = await npmSettings(context), tag = npmSetting(places, 'tag'), before = npmSetting(places, 'before'), waits = npmSetting(places, 'min-release-age');
  return { ...(tag && tag !== 'latest' ? { tag } : {}), ...(before && before !== 'null' ? { before } : {}),
    // npm 11.11 to 11.15 refuses `--before` beside this setting, so no date is written where it is set.
    ...(waits && !/^(0|null)$/.test(waits) ? { waits } : {}) };
}
