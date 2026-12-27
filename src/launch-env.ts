/**
 * What the environment of a launch says about registries: npm and uv read every setting from variables as well, and a
 * config entry often carries them in its `env`.
 *
 * No Node imports: the page at docs/landing/pin loads this file in a browser.
 */
import type { LaunchSpec } from './launch-package.js';

export type Env = Record<string, string | undefined>;

const PUBLIC_NPM = /^https?:\/\/registry\.npmjs\.org\/?$/i;
const PUBLIC_PYPI = /^https?:\/\/pypi\.org\/simple\/?$/i;
const PY_INDEXES = ['UV_DEFAULT_INDEX', 'UV_INDEX_URL', 'UV_INDEX', 'UV_EXTRA_INDEX_URL', 'UV_FIND_LINKS', 'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_FIND_LINKS'];

/** Settings of npm by name, from one place: `registry`, `@scope:registry`, `tag`, `min-release-age` … */
export type NpmSettings = Map<string, string>;

/** npm's own reading of `npm_config_min_release_age=3`: any case, `_` for `-` except at the start. */
export function npmFromEnv(env: Env): NpmSettings {
  const out: NpmSettings = new Map();
  for (const [key, value] of Object.entries(env)) {
    if (value && /^npm_config_/i.test(key)) { const name = key.slice(11).toLowerCase(); out.set(name.startsWith('@') ? name : name.replace(/(?!^)_/g, '-'), value); }
  }
  return out;
}

export function npmFromFile(content: string): NpmSettings {
  const out: NpmSettings = new Map();
  for (const line of content.split(/\r?\n/)) {
    const m = /^\s*([^#;=\s][^=]*?)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && m[2]) out.set(m[1]!.toLowerCase(), m[2].replace(/^["']|["']$/g, ''));
  }
  return out;
}

/** The value npm uses: the first of *places* (environment, project, user, global) that has one. */
export function npmSetting(places: readonly NpmSettings[], name: string): string | undefined {
  for (const p of places) if (p.has(name)) return p.get(name);
  return undefined;
}

/** Why npm would ask another registry for this package; undefined when it is the public one. */
export function npmElsewhere(spec: LaunchSpec, places: readonly NpmSettings[]): string | undefined {
  const scope = spec.name!.startsWith('@') ? spec.name!.slice(0, spec.name!.indexOf('/')).toLowerCase() : undefined;
  // npm reads the scope's registry before the general one.
  const url = (scope && npmSetting(places, `${scope}:registry`)) ?? npmSetting(places, 'registry');
  return url && !PUBLIC_NPM.test(url) ? 'npm is configured to use another registry here' : undefined;
}

/** Why uv or pipx would ask another index; undefined when the environment names none, or only pypi.org. */
export function pypiElsewhere(env: Env): string | undefined {
  // UV_INDEX and UV_EXTRA_INDEX_URL hold several, separated by spaces, each with an optional `name=` before it.
  for (const key of PY_INDEXES) if ((env[key] ?? '').split(/\s+/).some(u => u && !PUBLIC_PYPI.test(u.replace(/^[\w.-]+=/, '')))) return `${key} names another package index here`;
  return undefined;
}

/** Why the launch's own environment sends this package elsewhere. */
export function elsewhere(spec: LaunchSpec, env: Env): string | undefined {
  if (spec.ecosystem === 'pypi') return pypiElsewhere(env);
  if (env.npm_config_userconfig || env.NPM_CONFIG_USERCONFIG) return 'npm reads its settings from another file here';
  return npmElsewhere(spec, [npmFromEnv(env)]);
}

/** The spec as the launch resolves it: npm's `tag` setting and uv's `prerelease` change what a line without a version gets. */
export function withSettings(spec: LaunchSpec, settings: { tag?: string; prerelease?: string }): LaunchSpec {
  if (spec.ecosystem === 'npm') return settings.tag && !spec.spec ? { ...spec, spec: settings.tag } : spec;
  return settings.prerelease === 'allow' ? { ...spec, prerelease: true } : spec;
}
