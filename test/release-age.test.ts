import { describe, expect, it } from 'vitest';
import { launchLine } from '../src/launch-package.js';
import { checkRelease, describeAge, fetchReleases, fromPypi, isExcluded, parseAge, HOUR_MS, type ReleaseCheckOptions } from '../src/release-age.js';
import { ago, NOW, registry } from './helpers/registry.js';

const now = () => NOW;
const spec = (command: string, ...args: string[]) => launchLine(command, args).specs[0]!;
const npm = {
  steady: { versions: { '1.0.0': 200, '1.1.0': 40 } },
  hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 1 } },
  tagged: { versions: { '1.0.0': 200, '2.0.0-beta.1': 30, '2.0.0-beta.2': 1, '1.1.0': 90, '3.0.0': 20 }, tags: { latest: '1.1.0', next: '2.0.0-beta.2' } },
  only: { versions: { '0.0.1': 0.2 } },
  hijacked: { versions: { '1.0.0': 200, '1.0.2': 10 }, gone: { '1.0.1': 11 } },
  old: { versions: { '1.0.0': 900, '1.1.0': 800 }, deprecated: ['1.0.0', '1.1.0'] },
  '@corp/tool': { versions: { '1.0.0': 100 } },
};
const pypi = {
  steady: { versions: { '1.0': 200, '1.1': 40, '1.2rc1': 20 } },
  hot: { versions: { '1.0': 200, '1.1': 40, '1.2': 0.5 } },
  yanked: { versions: { '1.0': 200, '1.1': 40, '1.2': 20 }, yanked: ['1.2'] },
  shut: { versions: { '1.0': 200 }, status: 'quarantined' },
};
const ask = (s: ReturnType<typeof spec>, over: ReleaseCheckOptions = {}) => checkRelease(s, { now, fetchImpl: registry(npm, pypi).fetchImpl, ...over });

describe('release age: what a launch line gets today', () => {
  it('lets a release that is old enough through and says how old it is', async () => {
    expect(await ask(spec('npx', '-y', 'steady'))).toEqual({ package: 'npm:steady', exact: false, version: '1.1.0', publishedAt: ago(40), ageHours: 960, state: 'ok' });
    expect(await ask(spec('uvx', 'steady', 'serve'))).toMatchObject({ package: 'pypi:steady', version: '1.1', state: 'ok' });
  });

  it('holds a new release and names the newest one that is old enough', async () => {
    expect(await ask(spec('npx', '-y', 'hot'))).toMatchObject({ version: '1.2.0', ageHours: 24, state: 'too-new', use: '1.1.0', readyAt: ago(-2) });
    expect(await ask(spec('uvx', 'hot'))).toMatchObject({ version: '1.2', state: 'too-new', use: '1.1' });
    expect(await ask(spec('npx', '-y', 'hot@1.2.0'))).toMatchObject({ exact: true, version: '1.2.0', state: 'too-new', use: '1.1.0' });
    expect(await ask(spec('npx', '-y', 'hot@~1.1'))).toMatchObject({ spec: '~1.1', version: '1.1.0', state: 'ok' });
    const only = await ask(spec('npx', '-y', 'only'));
    expect(only.state).toBe('too-new');
    expect(only.use).toBeUndefined();
  });

  it('follows npm tags, and offers no version above the one latest points at', async () => {
    expect(await ask(spec('npx', '-y', 'tagged'))).toMatchObject({ version: '1.1.0', state: 'ok' });
    expect(await ask(spec('npx', '-y', 'tagged@latest'))).toMatchObject({ version: '1.1.0', state: 'ok' });
    expect(await ask(spec('npx', '-y', 'tagged@next'))).toMatchObject({ version: '2.0.0-beta.2', state: 'too-new', use: '2.0.0-beta.1' });
    expect(await ask(spec('npx', '-y', 'tagged@>=3'))).toMatchObject({ version: '3.0.0', state: 'ok' });
  });

  it('reports a pinned release the registry no longer serves', async () => {
    expect(await ask(spec('npx', '-y', 'hijacked@1.0.1'))).toMatchObject({ state: 'removed', version: '1.0.1', publishedAt: ago(11), use: '1.0.2' });
    expect(await ask(spec('uvx', 'steady==9.9'))).toMatchObject({ state: 'removed', version: '9.9', use: '1.1' });
  });

  it('PyPI: a quarantined project stops, a yanked release is passed over unless pinned', async () => {
    expect((await ask(spec('uvx', 'shut'))).state).toBe('quarantined');
    expect(await ask(spec('uvx', 'yanked'))).toMatchObject({ version: '1.1', state: 'ok' });
    expect(await ask(spec('uvx', 'yanked==1.2'))).toMatchObject({ version: '1.2', state: 'ok', note: 'yanked: broken' });
  });

  it('a package deprecated as a whole still has a release to run', async () => {
    expect(await ask(spec('npx', '-y', 'old'))).toMatchObject({ version: '1.1.0', state: 'ok' });
    expect(await ask(spec('npx', '-y', 'old@1.0.0'))).toMatchObject({ newer: '1.1.0', note: 'deprecated: use another one' });
  });

  it('counts the age of a PyPI release from its newest file: a file can be added to an old release', () => {
    const p = fromPypi('x', { versions: ['1.0', '1.0.post1'], files: [
      { filename: 'x-1.0-py3-none-any.whl', 'upload-time': ago(300) }, { filename: 'x-1.0-cp312-cp312-win_amd64.whl', 'upload-time': ago(1) },
      { filename: 'x-1.0.post1.tar.gz', 'upload-time': ago(100) }] });
    expect(p.releases).toEqual([{ version: '1.0', publishedAt: Date.parse(ago(1)) }, { version: '1.0.post1', publishedAt: Date.parse(ago(100)) }]);
  });

  it('respects a date the launch line sets itself', async () => {
    expect(await ask(spec('npx', '-y', 'hot'), { asOf: Date.parse(ago(10)) })).toMatchObject({ version: '1.1.0', state: 'ok' });
  });

  it('never names a release to use that is known to be malicious', async () => {
    expect(await ask(spec('npx', '-y', 'hot'), { avoid: (_e, _n, v) => v === '1.1.0' })).toMatchObject({ state: 'too-new', use: '1.0.0' });
    expect(await ask(spec('npx', '-y', 'steady'), { avoid: (_e, _n, v) => v === '1.1.0' })).toMatchObject({ state: 'ok', version: '1.1.0', use: '1.0.0' });
  });

  it('says why when it cannot tell', async () => {
    const r = registry(npm, pypi);
    r.state.down = true;
    expect(await ask(spec('npx', '-y', 'steady'), { fetchImpl: r.fetchImpl })).toMatchObject({ state: 'unknown', note: expect.stringMatching(/registry\.npmjs\.org did not answer/) });
    expect(await ask(spec('npx', '-y', 'nobody'))).toMatchObject({ state: 'unknown', missing: true, note: 'registry.npmjs.org has no such package' });
    expect(await ask(spec('npx', '-y', 'steady@^9'))).toMatchObject({ state: 'unknown', note: expect.stringMatching(/\^9/) });
  });

  it('sends the package name and nothing else, once per run', async () => {
    const r = registry(npm, pypi), cache = new Map();
    for (const s of [spec('npx', '-y', '@corp/tool'), spec('npx', '-y', '@corp/tool@1.0.0')]) await ask(s, { fetchImpl: r.fetchImpl, cache });
    expect(r.asked).toEqual(['https://registry.npmjs.org/%40corp%2Ftool']);
  });

  it('encodes every reserved character in the registry URL, including a second slash', async () => {
    const r = registry(npm, pypi);
    await fetchReleases('npm', '@corp/tool', { fetchImpl: r.fetchImpl });
    await expect(fetchReleases('npm', 'a/b/c', { fetchImpl: r.fetchImpl })).rejects.toThrow(/no such package/);
    await fetchReleases('pypi', 'steady', { fetchImpl: r.fetchImpl });
    expect(r.asked).toEqual([
      'https://registry.npmjs.org/%40corp%2Ftool',
      'https://registry.npmjs.org/a%2Fb%2Fc',
      'https://pypi.org/simple/steady/',
    ]);
  });

  it('exclusions and ages as people write them', async () => {
    expect((await ask(spec('npx', '-y', 'hot'), { exclude: ['hot'] })).state).toBe('excluded');
    expect(isExcluded('npm', '@corp/tool', ['@corp/*'])).toBe(true);
    expect(isExcluded('npm', '@corporate/tool', ['@corp/*'])).toBe(false);
    expect(isExcluded('pypi', 'my-tool', ['My_Tool'])).toBe(true);
    expect(isExcluded('npm', 'x', ['pypi:x'])).toBe(false);
    expect([parseAge('3'), parseAge('2d'), parseAge('12h'), parseAge('0')]).toEqual([72 * HOUR_MS, 48 * HOUR_MS, 12 * HOUR_MS, 0]);
    expect(() => parseAge('soon')).toThrow(/number of days/);
    expect([describeAge(0), describeAge(HOUR_MS), describeAge(30 * HOUR_MS), describeAge(72 * HOUR_MS)]).toEqual(['less than an hour', '1 hour', '30 hours', '3 days']);
  });
});
