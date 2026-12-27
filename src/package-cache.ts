import { readFile, readdir, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { normalisePypiName, type LaunchLine, type LaunchSpec } from './launch-package.js';
import { compareReleases, specTest } from './versions.js';
import type { RegistryContext } from './registry-config.js';

/**
 * Copies of a launched package that are already on this disk.
 *
 * A launcher does not always ask the registry. `npx pkg` runs the copy in the project's `node_modules`, or a global one,
 * before it looks anywhere else; `uvx pkg` runs a tool that `uv tool install` put there, and otherwise an environment it
 * built earlier from its cache. So the release the registry hands out today is not always the release that runs, and a
 * malicious release that was pulled a day later keeps running wherever it was cached on that day.
 *
 * Read-only, best effort: names and versions are read from the layouts of npm 10/11 and uv 0.4–0.11, nothing is executed.
 */
export interface DiskContext extends RegistryContext {
  /** Where the running node keeps global packages; tests give their own. */
  globalNodeModules?: string;
}

export interface Copy { version: string; path: string }

async function names(dir: string): Promise<string[]> {
  try { return await readdir(dir); } catch { return []; }
}
async function isFile(path: string): Promise<boolean> {
  try { return (await stat(path)).isFile(); } catch { return false; }
}
async function npmVersion(modules: string, name: string): Promise<Copy | undefined> {
  const path = join(modules, ...name.split('/'));
  try {
    const { version } = JSON.parse(await readFile(join(path, 'package.json'), 'utf8')) as { version?: unknown };
    return typeof version === 'string' ? { version, path } : undefined;
  } catch { return undefined; }
}

function places(ctx: DiskContext) {
  const env = ctx.env ?? process.env, home = ctx.home ?? homedir(), windows = process.platform === 'win32';
  const local = env.LOCALAPPDATA || join(home, 'AppData', 'Local');
  return {
    cwd: ctx.cwd ?? process.cwd(),
    globalModules: ctx.globalNodeModules ?? (env.npm_config_prefix ? join(env.npm_config_prefix, ...(windows ? [] : ['lib']), 'node_modules')
      : windows ? join(env.APPDATA || join(home, 'AppData', 'Roaming'), 'npm', 'node_modules') : join(dirname(dirname(process.execPath)), 'lib', 'node_modules')),
    npx: join(env.npm_config_cache || (windows ? join(local, 'npm-cache') : join(home, '.npm')), '_npx'),
    uvCache: env.UV_CACHE_DIR || (windows ? join(local, 'uv', 'cache') : join(env.XDG_CACHE_HOME || join(home, '.cache'), 'uv')),
    uvTools: env.UV_TOOL_DIR || (windows ? join(env.APPDATA || join(home, 'AppData', 'Roaming'), 'uv', 'tools') : join(env.XDG_DATA_HOME || join(home, '.local', 'share'), 'uv', 'tools')),
  };
}

/** The version of an installed distribution, from the name of its `.dist-info` folder. */
async function distInfo(sitePackages: string, name: string): Promise<Copy | undefined> {
  for (const entry of await names(sitePackages)) {
    const m = /^(.+?)-([^-]+)\.dist-info$/.exec(entry);
    if (m && normalisePypiName(m[1]!) === name) return { version: m[2]!, path: join(sitePackages, entry) };
  }
  return undefined;
}

/**
 * The installed copy this launch runs without asking a registry, if there is one: a project or global npm install for
 * `npx` and `bunx`, a `uv tool install` for `uvx`. It was installed on purpose and does not change by itself.
 */
export async function installedCopy(line: LaunchLine, spec: LaunchSpec, ctx: DiskContext = {}): Promise<Copy | undefined> {
  const at = places(ctx);
  if (spec.ecosystem === 'npm') {
    if (!line.manager || !['npx', 'npm', 'bunx', 'bun'].includes(line.manager)) return undefined;
    const accepts = (v: string) => spec.version !== undefined ? compareReleases('npm', v, spec.version) === 0
      : !spec.spec || (specTest('npm', spec.spec)?.(v) ?? false);
    for (let dir = resolve(at.cwd); ; dir = dirname(dir)) {
      const copy = await npmVersion(join(dir, 'node_modules'), spec.name!);
      if (copy && accepts(copy.version)) return copy;
      // `npx name` runs a program called `name` from node_modules/.bin, whichever package it belongs to.
      if (!spec.spec && spec.at?.positional && !spec.name!.includes('/') && await isFile(join(dir, 'node_modules', '.bin', spec.name!))) {
        return { version: '', path: join(dir, 'node_modules', '.bin', spec.name!) };
      }
      if (dir === dirname(dir)) break;
    }
    const global = await npmVersion(at.globalModules, spec.name!);
    return global && accepts(global.version) ? global : undefined;
  }
  if (line.manager !== 'uvx' || spec.spec || spec !== line.specs[0]) return undefined;
  const lib = join(at.uvTools, spec.name!, 'lib');
  for (const site of [...(await names(lib)).map(python => join(lib, python, 'site-packages')), join(at.uvTools, spec.name!, 'Lib', 'site-packages')]) {
    const copy = await distInfo(site, spec.name!);
    if (copy) return copy;
  }
  return undefined;
}

/** Every version of this package in the launcher caches: it was fetched on this machine, and most likely ran. */
export async function cachedCopies(spec: LaunchSpec, ctx: DiskContext = {}): Promise<Copy[]> {
  const at = places(ctx), found = new Map<string, Copy>();
  const add = (copy: Copy | undefined) => { if (copy && !found.has(copy.version)) found.set(copy.version, copy); };
  if (spec.ecosystem === 'npm') {
    await Promise.all((await names(at.npx)).map(async run => add(await npmVersion(join(at.npx, run, 'node_modules'), spec.name!))));
    return [...found.values()];
  }
  for (const bucket of await names(at.uvCache)) {
    const wheels = /^wheels-v\d+$/.test(bucket), sdists = /^sdists-v\d+$/.test(bucket);
    if (!wheels && !sdists) continue;
    const dir = join(at.uvCache, bucket, 'pypi', spec.name!);
    // Wheels: `1.13.0-py3-none-any` and files beside it. Source releases: a folder per version.
    for (const entry of await names(dir)) {
      const version = wheels ? entry.split('-')[0]! : entry;
      if (compareReleases('pypi', version, version) === 0) add({ version, path: join(dir, entry) });
    }
  }
  return [...found.values()];
}
