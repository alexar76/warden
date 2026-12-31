import { mkdtemp, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { MalwareList } from '../src/malware-list.js';
import { prepareLaunch, type WrapLaunchOptions } from '../src/wrap-launch.js';
import { NOW, registry } from './helpers/registry.js';

const LIST = MalwareList.fromText('#warden-malware-list/1\nnpm\tbad\tossf\t1.1.0\t-\tMAL-1\nnpm\thit\tdatadog\t1.1.0\t-\t-\n');
const world = () => ({
  npm: { steady: { versions: { '1.0.0': 200, '1.1.0': 40 } }, hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 1 } }, only: { versions: { '0.0.1': 1 } },
    bad: { versions: { '1.0.0': 200, '1.1.0': 40 } }, hit: { versions: { '1.0.0': 200, '1.1.0': 40 } }, gone: { versions: { '1.0.0': 200 }, gone: { '1.0.1': 4 } } } as Record<string, { versions: Record<string, number>; gone?: Record<string, number> }>,
  pypi: { tool: { versions: { '1.0': 200, '1.1': 40, '1.2': 1 } } } as Record<string, { versions: Record<string, number> }>,
});
let dir: string, w: ReturnType<typeof world>, net: ReturnType<typeof registry>;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), 'warden-wl-')); w = world(); net = registry(w.npm, w.pypi); });
const go = (command: string, args: string[], over: Partial<WrapLaunchOptions> = {}, id = 's') => prepareLaunch({ id, name: id, transport: 'stdio', command, args }, {
  stateDir: dir, dependencyCutoff: true, malwareList: LIST, fetchImpl: net.fetchImpl, now: () => NOW, registry: { home: dir, cwd: dir, env: {}, globalNodeModules: join(dir, 'g') }, ...over });
const CUT = '2026-12-23T12:00:00Z';

describe('wrap: the release that is started', () => {
  it('starts the exact release it checked, with a date for the dependencies', async () => {
    expect(await go('npx', ['-y', 'steady', '--port', '1'])).toEqual({ args: ['-y', `--before=${CUT}`, 'steady@1.1.0', '--port', '1'], findings: [],
      started: 'steady@1.1.0, dependencies as of 2026-12-23 12:00 UTC' });
    expect((await go('uvx', ['tool'])).args).toEqual([`--exclude-newer=${CUT}`, 'tool@1.1']);
    expect((await go('npx', ['-y', 'steady'], { dependencyCutoff: false })).args).toEqual(['-y', 'steady@1.1.0']);
    expect(await go('node', ['server.js'])).toEqual({ args: ['server.js'], findings: [] });
  });

  it('holds a new or a listed release back and says so, without blocking', async () => {
    const r = await go('npx', ['-y', 'hot']);
    expect(r.args.at(-1)).toBe('hot@1.1.0');
    expect(r.findings.map(f => [f.code, f.advisory])).toEqual([['RELEASE_HELD_BACK', true]]);
    expect(r.findings[0]!.message).toMatch(/newest release 1\.2\.0 was published 24 hours ago \(WARDEN waits 3 days\); started 1\.1\.0 instead/);
    const b = await go('npx', ['-y', 'bad']);
    expect([b.args.at(-1), b.findings.map(f => f.code)]).toEqual(['bad@1.0.0', ['RELEASE_HELD_BACK']]);
    expect(b.findings[0]!.message).toContain('is listed as malware by OpenSSF');
    // One source names 1.1.0: an unpinned line gets the release before it, a line that pins it starts what it says.
    const h = await go('npx', ['-y', 'hit']);
    expect([h.args.at(-1), h.findings.map(f => [f.code, f.advisory])]).toEqual(['hit@1.0.0', [['RELEASE_HELD_BACK', true]]]);
    expect(h.findings[0]!.message).toContain('the newest release 1.1.0 is reported as a compromised release; started 1.0.0 instead');
    expect((await go('npx', ['-y', 'hit@1.1.0'], {}, 'pinned')).args.at(-1)).toBe('hit@1.1.0');
  });

  it('leaves the finding in force when there is no release to start instead', async () => {
    expect((await go('npx', ['-y', 'only'])).findings.map(f => [f.code, !!f.advisory])).toEqual([['RELEASE_TOO_NEW', false]]);
    expect((await go('npx', ['-y', 'gone@1.0.1'])).findings.map(f => [f.code, !!f.advisory])).toEqual([['RELEASE_REMOVED', false]]);
    expect((await go('npx', ['-y', 'hot@1.2.0'])).findings.map(f => [f.code, !!f.advisory])).toEqual([['RELEASE_TOO_NEW', false]]);
  });

  it('keeps the same date while the release is the same, so the dependencies stay the same', async () => {
    await go('npx', ['-y', 'steady']);
    const later = () => new Date(NOW.getTime() + 30 * 86_400_000);
    expect((await go('npx', ['-y', 'steady'], { now: later })).args[1]).toBe(`--before=${CUT}`);
    w.npm.steady!.versions['1.2.0'] = -20; // published 20 days after the first start
    expect((await go('npx', ['-y', 'steady'], { now: later })).args.slice(1)).toEqual(['--before=2027-01-22T12:00:00Z', 'steady@1.2.0']);
  });

  it('without a registry it starts the release of the last start', async () => {
    await go('npx', ['-y', 'steady']);
    net.state.down = true;
    const r = await go('npx', ['-y', 'steady']);
    // npx would retry the registry for over a minute before it runs the copy it has (74 s measured, npm 10.9).
    expect(r.args).toEqual(['-y', '--prefer-offline', `--before=${CUT}`, 'steady@1.1.0']);
    expect(r.findings.map(f => f.code)).toEqual(['RELEASE_REMEMBERED']);
    // Another line under the same name, or a server never started: the line stays as it is.
    expect((await go('npx', ['-y', 'steady', '--other'])).args).toEqual(['-y', 'steady', '--other']);
    expect((await go('npx', ['-y', 'hot'], {}, 'new')).findings.map(f => f.code)).toEqual(['RELEASE_AGE_UNKNOWN']);
  });

  it('a package that was taken down as a whole does not run on from the cache', async () => {
    await go('npx', ['-y', 'steady']);
    net = registry({}, {});
    const r = await go('npx', ['-y', 'steady']);
    expect([r.args, r.findings.map(f => [f.code, f.severity, !!f.advisory])]).toEqual([['-y', 'steady'], [['RELEASE_REMOVED', 'high', false]]]);
    expect(r.findings[0]!.message).toContain('1.1.0');
    // Never started here: only a name nobody has.
    expect((await go('npx', ['-y', 'steady'], {}, 'new')).findings.map(f => f.code)).toEqual(['PACKAGE_NOT_FOUND']);
  });

  it('puts no date beside npm’s own waiting, and none later than the one set on this machine', async () => {
    const env = (e: Record<string, string>) => ({ registry: { home: dir, cwd: dir, env: e, globalNodeModules: join(dir, 'g') } });
    expect((await go('npx', ['-y', 'steady'], env({ npm_config_min_release_age: '3' }))).args).toEqual(['-y', 'steady@1.1.0']);
    expect((await go('npx', ['-y', 'steady'], env({ npm_config_before: '2026-12-01' }), 'b')).args).toEqual(['-y', '--before=2026-12-01T00:00:00Z', 'steady@1.1.0']);
  });

  it('checks a line inside a shell command and leaves it as written', async () => {
    const line = ['-c', 'exec npx -y steady'];
    expect(await go('sh', line)).toMatchObject({ args: line, findings: [] });
    expect((await go('sh', ['-c', 'npx -y hot'])).findings.map(f => [f.code, !!f.advisory])).toEqual([['RELEASE_TOO_NEW', false]]);
  });

  it('a remembered release that is on the list today is not started', async () => {
    await go('npx', ['-y', 'steady']);
    net.state.down = true;
    const malwareList = MalwareList.fromText('#warden-malware-list/1\nnpm\tsteady\tossf\t1.1.0\t-\tMAL-5\n');
    expect((await go('npx', ['-y', 'steady'], { malwareList })).args).toEqual(['-y', 'steady']);
  });

  it('an excluded package starts at its newest release', async () => {
    const r = await go('npx', ['-y', 'hot'], { exclude: ['hot'] });
    expect([r.args.at(-1), r.findings]).toEqual(['hot@1.2.0', []]);
    expect(r.args[1]).toBe('--before=2026-12-25T13:00:00Z');
  });

  it('writes one small file per server', async () => {
    await go('npx', ['-y', 'steady']); await go('npx', ['-y', 'hot'], {}, '../../x');
    expect((await readdir(join(dir, 'wrap'))).every(f => /^[0-9a-f]{64}\.launch\.json$/.test(f))).toBe(true);
  });
});
