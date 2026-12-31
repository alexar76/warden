import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { checkLaunch, type LaunchCheckOptions } from '../src/launch-check.js';
import { MalwareList } from '../src/malware-list.js';
import { NOW, registry } from './helpers/registry.js';

const LIST = MalwareList.fromText(['#warden-malware-list/1', '#source\tossf\tO\thttps://o\tc\t2026-12-01T00:00:00Z', '#source\tosm\tM\thttps://m\tc\t2026-12-01T00:00:00Z',
  '#source\tdatadog\tD\thttps://d\tc\t2026-12-01T00:00:00Z', 'npm\taside\tdatadog\t*\t-\t-', 'npm\thit\tdatadog\t1.1.0\t-\t-',
  'npm\thot\tossf\t1.2.0\t-\tMAL-1', 'npm\tsteady\tosm\t1.1.0\t-\tGCVE-1', 'pypi\ttool\tossf\t1.2\t-\tMAL-2'].join('\n') + '\n');
const npm = { aside: { versions: { '1.0.0': 200 } }, hit: { versions: { '1.0.0': 200, '1.1.0': 40 } }, steady: { versions: { '1.0.0': 200, '1.1.0': 40 } }, hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 10 } },
  young: { versions: { '1.0.0': 200, '1.1.0': 1 } }, gone: { versions: { '1.0.0': 200 }, gone: { '1.0.1': 4 } } };
const pypi = { tool: { versions: { '1.0': 200, '1.1': 40 } }, shut: { versions: { '1.0': 200 }, status: 'quarantined' } };

let home: string, net: ReturnType<typeof registry>;
beforeEach(async () => { home = await mkdtemp(join(tmpdir(), 'warden-check-')); net = registry(npm, pypi); });
const check = (command: string, args: string[], over: LaunchCheckOptions = {}, env: Record<string, string> = {}) =>
  checkLaunch({ id: 's', name: 's', transport: 'stdio', command, args, env }, { malwareList: LIST, fetchImpl: net.fetchImpl, now: () => NOW,
    registry: { home, cwd: join(home, 'project'), env: {}, globalNodeModules: join(home, 'global') }, ...over });
const codes = async (...a: Parameters<typeof check>) => (await check(...a))?.findings.map(f => [f.code, f.severity, !!f.advisory]);
const put = async (path: string, text = '{}') => { await mkdir(join(home, path, '..'), { recursive: true }); await writeFile(join(home, path), text); };

describe('before a server starts: the release its launch line gets', () => {
  it('nothing to say about a release that is old enough', async () => {
    expect(await codes('npx', ['-y', 'steady'])).toEqual([]);
    expect(await check('node', ['server.js'])).toBeUndefined();
  });

  it('blocks a release that is too new, gone or quarantined, and names the one to use', async () => {
    expect(await codes('npx', ['-y', 'young'])).toEqual([['RELEASE_TOO_NEW', 'high', false]]);
    expect((await check('npx', ['-y', 'young']))!.findings[0]!.message).toMatch(/gets 1\.1\.0, published 24 hours ago .* Use young@1\.0\.0.*--min-release-age-exclude young/);
    expect(await codes('npx', ['-y', 'gone@1.0.1'])).toEqual([['RELEASE_REMOVED', 'high', false]]);
    expect(await codes('uvx', ['shut'])).toEqual([['RELEASE_QUARANTINED', 'critical', false]]);
  });

  it('knows the release an unpinned line gets, so a listed one is named; a reported-only record does not block', async () => {
    const r = await check('npx', ['-y', 'hot']);
    expect(r!.findings.map(f => f.code)).toEqual(['KNOWN_MALICIOUS_PACKAGE']);
    expect(r!.findings[0]!.message).toMatch(/gets 1\.2\.0, which OpenSSF .*MAL-1.*not listed: hot@1\.1\.0/);
    expect(await codes('npx', ['-y', 'steady'])).toEqual([]);
  });

  it('says that a line gets a release only Datadog names, and which one to use; a mark on the whole package is the gate\'s to report', async () => {
    const r = await check('npx', ['-y', 'hit']);
    expect(r!.findings.map(f => [f.code, f.severity, f.advisory])).toEqual([['REPORTED_MALICIOUS_PACKAGE', 'high', true]]);
    expect(r!.findings[0]!.message).toMatch(/gets 1\.1\.0, a compromised release according to Datadog; OpenSSF malicious-packages does not name it, so it is not blocked\. The newest release .*: hit@1\.0\.0\./);
    expect(r!.checked[0]!.check).toMatchObject({ state: 'ok', version: '1.1.0', use: '1.0.0' });
    expect(await codes('npx', ['-y', 'hit@1.0.0'])).toEqual([]);
    expect(await codes('npx', ['-y', 'aside'])).toEqual([]);
  });

  it('finds a malicious release in a launcher cache, also when today’s release is clean', async () => {
    await put('.cache/uv/wheels-v5/pypi/tool/1.2-py3-none-any/x');
    expect(await codes('uvx', ['tool'])).toEqual([['MALICIOUS_COPY_CACHED', 'critical', false]]);
    await put('.npm/_npx/abc/node_modules/hot/package.json', '{"version":"1.2.0"}');
    expect(await codes('npx', ['-y', 'hot@1.1.0'])).toEqual([['MALICIOUS_COPY_CACHED', 'critical', false]]);
  });

  it('mentions a cached release PyPI has dropped when the line would still run it', async () => {
    await put('.cache/uv/sdists-v9/pypi/tool/1.3/x');
    expect(await codes('uvx', ['tool'])).toEqual([['CACHED_RELEASE_REMOVED', 'medium', true]]);
    expect(await codes('uvx', ['tool@1.1'])).toEqual([]);
  });

  it('an installed copy runs without the registry, so the registry is not asked', async () => {
    await put('project/node_modules/young/package.json', '{"version":"1.1.0"}');
    const r = await check('npx', ['young']);
    expect(r!.checked[0]!.check).toMatchObject({ state: 'installed', version: '1.1.0' });
    expect([r!.findings, net.asked]).toEqual([[], []]);
    await put('.local/share/uv/tools/tool/lib/python3.12/site-packages/tool-1.2.dist-info/METADATA');
    expect(await codes('uvx', ['tool'])).toEqual([['KNOWN_MALICIOUS_PACKAGE', 'critical', false]]);
  });

  it('never sends the name of a package from a private registry anywhere', async () => {
    await put('.npmrc', '@corp:registry=https://npm.corp.example/\n');
    expect(await codes('npx', ['-y', '@corp/secret-project'])).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
    expect(await codes('uvx', ['secret-tool'], {}, { UV_INDEX_URL: 'https://pypi.corp.example/simple' })).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
    await put('project/.npmrc', 'registry = "https://npm.corp.example"\n');
    expect(await codes('npx', ['-y', 'internal'])).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
    await put('.config/uv/uv.toml', '[[index]]\nurl = "https://pypi.corp.example/simple"\n');
    expect(await codes('uvx', ['other-tool'])).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
    expect(net.asked).toEqual([]);
    // The project's file counts before the user's, and it names the public registry here.
    await put('project/.npmrc', 'registry=https://registry.npmjs.org/\n');
    expect(await codes('npx', ['-y', 'steady'])).toEqual([]);
  });

  it('a pinned release of a package that is gone as a whole was taken down, or is a private one', async () => {
    expect(await codes('npx', ['-y', 'vanished@1.2.3'])).toEqual([['RELEASE_REMOVED', 'high', false]]);
    expect((await check('npx', ['-y', 'vanished@1.2.3']))!.findings[0]!.message).toMatch(/taken down with it or comes from another registry/);
    expect(await codes('npx', ['-y', 'vanished@1.2.3'], { startsNothing: true })).toEqual([['RELEASE_REMOVED', 'high', true]]);
    expect(await codes('npx', ['-y', 'vanished@1.2.3'], { exclude: ['vanished'] })).toEqual([]);
  });

  it('npm’s placeholder for removed malware stops like a quarantine', async () => {
    net = registry({ held: { versions: { '0.0.1-security': 3 }, gone: { '1.0.0': 5 } } });
    expect(await codes('npx', ['-y', 'held'])).toEqual([['RELEASE_QUARANTINED', 'critical', false]]);
  });

  it('says what it could not check, and with a limit of 0 stays silent', async () => {
    expect(await codes('npx', ['--brand-new', 'x', 'steady'])).toEqual([['RELEASE_NOT_CHECKED', 'low', true]]);
    expect(await codes('npx', ['--brand-new', 'x', 'steady'], { minAgeMs: 0 })).toBeUndefined();
    expect(net.asked).toEqual([]);
  });

  it('npm_config_package in the entry is the package that is installed', async () => {
    expect(await codes('npx', ['-y', 'steady'], {}, { npm_config_package: 'young@1.1.0' })).toEqual([['RELEASE_TOO_NEW', 'high', false]]);
    expect(net.asked).toEqual(['https://registry.npmjs.org/young']);
  });

  it('a date limit older than every release is not a missing package', async () => {
    expect(await codes('npx', ['--before=2020-01-01', 'steady'])).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
  });

  it('settings of this machine change which release a line gets', async () => {
    net = registry({ beta: { versions: { '1.0.0': 200, '2.0.0-rc.1': 1 }, tags: { latest: '1.0.0', next: '2.0.0-rc.1' } }, steady: npm.steady }, { pre: { versions: { '1.0': 200, '2.0rc1': 1 } } });
    const got = async (...a: Parameters<typeof check>) => (await check(...a))!.checked[0]!.check;
    expect(await got('npx', ['beta'], {}, { npm_config_tag: 'next' })).toMatchObject({ version: '2.0.0-rc.1', state: 'too-new' });
    expect(await got('npx', ['--tag', 'next', 'beta'])).toMatchObject({ version: '2.0.0-rc.1', state: 'too-new' });
    expect(await got('npx', ['beta@${VERSION}'])).toMatchObject({ state: 'unknown' });
    expect(await got('uvx', ['pre'])).toMatchObject({ version: '1.0', state: 'ok' });
    expect(await got('uvx', ['pre'], {}, { UV_PRERELEASE: 'allow' })).toMatchObject({ version: '2.0rc1', state: 'too-new' });
    expect(await got('uvx', ['--prerelease=allow', 'pre'])).toMatchObject({ version: '2.0rc1', state: 'too-new' });
    await put('.npmrc', 'before=2026-07-01\n');
    expect(await got('npx', ['steady'])).toMatchObject({ version: '1.0.0', state: 'ok' });
    await put('.config/uv/uv.toml', 'exclude-newer = "100 days"\n');
    expect((await check('uvx', ['pre']))!.limit).toBe(NOW.getTime() - 100 * 86_400_000);
  });

  it('finds another registry wherever npm, uv and pip keep it', async () => {
    const state = async (...a: Parameters<typeof check>) => (await check(...a))!.checked[0]!.check.state;
    await put('project/sub/x'); await put('project/package.json'); await put('project/.npmrc', '@corp:registry=https://npm.corp/\n');
    expect(await state('npx', ['@corp/secret'], { registry: { home, cwd: join(home, 'project', 'sub'), env: {} } })).toBe('private');
    await put('node/etc/npmrc', 'registry = https://npm.corp/\n'); await put('node/bin/npx');
    expect(await state('npx', ['steady'], { registry: { home, cwd: join(home, 'project'), env: { PATH: join(home, 'node', 'bin') } } })).toBe('private');
    await put('.config/pip/pip.conf', '[global]\nindex-url = https://pypi.corp/simple\n');
    expect([await state('pipx', ['run', 'tool']), await state('uvx', ['tool'])]).toEqual(['private', 'ok']);
    await put('.config/uv/uv.toml', '# https://not.an/index\n[[index]]\nname = "corp"\nurl = "https://pypi.corp/simple"\n');
    expect(await state('uvx', ['tool'])).toBe('private');
    await put('.config/uv/uv.toml', 'publish-url = "https://pypi.corp/upload"\n[[index]]\nurl = "https://pypi.org/simple"\n');
    expect(await state('uvx', ['tool'])).toBe('ok');
    expect(net.asked.some(u => u.includes('corp') || u.includes('secret'))).toBe(false);
  });

  it('a name nobody has registered is said aloud, because somebody can', async () => {
    expect(await codes('npx', ['-y', 'stedy'])).toEqual([['PACKAGE_NOT_FOUND', 'medium', true]]);
    expect(await codes('uvx', ['mcp-tol'])).toEqual([['PACKAGE_NOT_FOUND', 'medium', true]]);
  });

  it('an unanswered lookup is advisory, and a limit of 0 asks nobody', async () => {
    net.state.down = true;
    expect(await codes('npx', ['-y', 'young'])).toEqual([['RELEASE_AGE_UNKNOWN', 'medium', true]]);
    net.asked.length = 0;
    expect(await codes('npx', ['-y', 'young'], { minAgeMs: 0 })).toEqual([]);
    expect(net.asked).toEqual([]);
  });

  it('escapes what a registry or a launch line says before it is shown', async () => {
    const evil = registry({ x: { versions: { '1.0.0': 200 }, deprecated: ['1.0.0'] } });
    const fetchImpl = (async (u: URL | string) => new Response((await (await evil.fetchImpl(u)).text()).replace('use another one', 'a\\u001b[2Kb'))) as typeof fetch;
    const [f] = (await check('npx', ['x@1.0.0'], { fetchImpl }))!.findings;
    expect(f!.code).toBe('RELEASE_WITHDRAWN');
    expect(f!.message).not.toContain('\u001b');
  });
});
