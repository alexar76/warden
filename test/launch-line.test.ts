import { describe, expect, it } from 'vitest';
import { launchLine, launchPackages, listedCandidates } from '../src/launch-package.js';
import { elsewhere, npmFromEnv } from '../src/launch-env.js';

const line = (words: string) => { const [command, ...args] = words.split(' ') as [string, ...string[]]; return launchLine(command, args); };
/** What a line starts: `name spec`, or the reason it cannot be told. */
const said = (words: string) => { const l = line(words); return l.unread ?? l.specs.map(s => s.name ? [s.name, s.spec].filter(Boolean).join(' ') : s.reason).join(', '); };

describe('which word of a launch line is the package', () => {
  it('npm: an option takes its value along, a switch does not', () => {
    for (const [words, want] of [
      ['npx --omit dev pkg', 'pkg'], ['npx --offline dev', 'dev'], ['npx --fetch-timeout 60000 pkg', 'pkg'], ['npx --loglevel=silent pkg', 'pkg'],
      ['npx --token s3cr3t pkg', 'an option of npx WARDEN does not know (--token), so it cannot tell which package is started'], ['npx --scope @me pkg', 'pkg'], ['npx --no-audit --no-fund pkg', 'pkg'], ['npx -yq pkg', 'pkg'],
      ['npx --tag next pkg', 'pkg next'], ['npx --tag next pkg@1', 'pkg 1'], ['npm --silent exec -y pkg', 'pkg'], ['npm --prefix /x exec -- pkg --tag next', 'pkg'],
      ['npm exec pkg --port 1', 'pkg'], ['npx -p a -p b@2 run', 'a, b 2'], ['pnpm --silent dlx pkg', 'pkg'], ['pnpm dlx --allow-build esbuild pkg', 'pkg'],
      ['bun --silent x pkg', 'pkg'], ['yarn dlx -q -p a run', 'a']] as const) expect.soft(said(words), words).toBe(want);
  });

  it('uv and pipx', () => {
    for (const [words, want] of [
      ['uvx --isolated pkg', 'pkg'], ['uvx --python 3.12 pkg', 'pkg'], ['uvx -p 3.12 pkg', 'pkg'], ['uvx -p3.12 pkg', 'pkg'], ['uvx --with other pkg', 'pkg, other'], ['uvx -wother pkg', 'pkg, other'], ['uvx -qp 3.12 pkg', 'pkg'], ['uvx python@3.12 -m server', 'Python itself (uvx python)'], ['uvx --with mcp python -m mcp', 'mcp'],
      ['uv --quiet tool run pkg', 'pkg'], ['uv --directory /srv tool --offline run pkg', 'pkg'], ['uv run --with mcp[cli] mcp run x.py', 'mcp'], ['uv run server.py', 'a program of your own project (uv run)'],
      ['pipx run --spec pkg==1 cmd', 'pkg ==1'], ['pipx run --python 3.12 pkg', 'pkg'],
      ['uvx --resolution lowest pkg', 'the lowest release its ranges allow (--resolution)'], ['pipx run --pip-args=--pre pkg', 'options for pip (--pip-args)']] as const) expect.soft(said(words), words).toBe(want);
    expect(line('uvx --prerelease=allow pkg').specs[0]).toMatchObject({ name: 'pkg', prerelease: true });
  });

  it('another registry or settings file is said, and no name leaves', () => {
    for (const words of ['npx --reg=https://npm.corp/ pkg', 'npx --registry https://npm.corp/ pkg', 'npx --@me:registry=https://npm.corp/ @me/pkg', 'uvx --index-url https://pypi.corp/simple pkg', 'uvx -i https://pypi.corp/simple pkg', 'uvx -f /wheels pkg', 'bunx --registry=https://npm.corp pkg']) {
      expect.soft(said(words), words).toBe('a private registry');
      expect.soft(launchPackages(words.split(' ')[0]!, words.split(' ').slice(1)).every(p => p.name === undefined), words).toBe(true);
    }
    expect(said('npx --userconfig=/x/.npmrc pkg')).toContain('settings from another file');
    expect(said('uvx --config-file x.toml pkg')).toContain('settings from another file');
    expect(said('npx --registry=https://registry.npmjs.org/ pkg')).toBe('pkg');
  });

  it('an option nobody here knows: nothing is guessed, and every candidate is held against the malware list', () => {
    expect(said('npx --brand-new evil good')).toBe('an option of npx WARDEN does not know (--brand-new), so it cannot tell which package is started');
    expect(listedCandidates('npx', ['--brand-new', 'evil', 'good']).map(p => p.name).filter(Boolean)).toEqual(['evil', 'good']);
    // The value may be a secret: the reason names the option alone.
    expect(said('npx --mystery=s3cr3t good')).not.toContain('s3cr3t');
  });

  it('looks through env, a shell, a runner and a command written as one text', () => {
    const inside = (c: string, ...a: string[]) => { const l = launchLine(c, a); return [l.manager, l.unread ?? l.specs[0]!.name, l.inShell ?? false, l.env ?? {}]; };
    expect(inside('env', 'A=1', 'npx', '-y', 'pkg')).toEqual(['npx', 'pkg', false, { A: '1' }]);
    expect(inside('/usr/bin/env', '-u', 'B', 'uvx', 'pkg')).toEqual(['uvx', 'pkg', false, {}]);
    expect(inside('bash', '-lc', 'cd /srv && export A=1; exec npx -y "pkg" --x 2>&1')).toEqual(['npx', 'pkg', true, { A: '1' }]);
    expect(inside('sh', '-c', 'A=1 npx -y pkg | tee log')).toEqual(['npx', 'pkg', true, { A: '1' }]);
    expect(inside('op', 'run', '--', 'npx', 'pkg')).toEqual(['npx', 'pkg', false, {}]);
    expect(inside('npx -y pkg')).toEqual(['npx', 'pkg', true, {}]);
    expect(inside('sh', '-c', 'npx $(cat name)')[1]).toContain('builds its own words');
    for (const both of ['npx a & npx b', 'npx a && npx b', 'npx a | npx b']) expect(inside('sh', '-c', both)[1]).toContain('several package managers');
    expect(inside('sh', '-c', 'if true; then (npx -y pkg); fi')).toEqual(['npx', 'pkg', true, {}]);
    expect(inside('sh', '-c', 'sudo npx pkg')[1]).toContain('hands it to another program');
    for (const script of ['node server.js # not npx', 'echo "npx x" && node server.js', 'npm run start']) expect.soft(launchLine('sh', ['-c', script]).manager, script).toBeUndefined();
    expect(launchLine('docker', ['run', 'image']).manager).toBeUndefined();
    // Where the words stand is known for a line that is not a shell command, so it can be edited.
    expect(launchLine('env', ['A=1', 'npx', 'pkg']).specs[0]!.at).toEqual({ index: 2, prefix: '', positional: true });
    expect(launchLine('sh', ['-c', 'npx pkg']).specs[0]!.at).toBeUndefined();
  });

  it('code from a git repository is said to be unchecked, unless a commit is named', () => {
    for (const words of ['npx -y github:me/server', 'npx -y me/server', 'uvx --from git+https://github.com/me/server server', 'uvx https://x.example/server.whl']) expect.soft(line(words).unread, words).toContain('can change at any time');
    for (const words of [`uvx --from git+https://github.com/me/server@${'a'.repeat(40)} server`, `npx -y me/server#${'b'.repeat(40)}`, 'npx -y ./server', 'npx -y /srv/server.tgz', 'npx -y dist/server.tgz', 'uvx --from tools/server server', 'npx -y @me/server', 'npx -y JSONStream']) expect.soft(line(words).unread, words).toBeUndefined();
  });

  it('settings from the environment of the entry', () => {
    const spec = line('npx pkg').specs[0]!, py = line('uvx pkg').specs[0]!;
    expect(elsewhere(spec, { npm_config_registry: 'https://npm.corp' })).toBeDefined();
    expect(elsewhere(spec, { NPM_CONFIG_REGISTRY: 'https://registry.npmjs.org/' })).toBeUndefined();
    expect(elsewhere(py, { UV_INDEX: 'corp=https://pypi.corp/simple' })).toContain('UV_INDEX');
    expect([...npmFromEnv({ npm_config_min_release_age: '3', 'npm_config_@me:registry': 'x' })]).toEqual([['min-release-age', '3'], ['@me:registry', 'x']]);
  });
});
