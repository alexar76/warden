import { describe, expect, it } from 'vitest';
import { compareReleases, isPrerelease, specTest } from '../src/versions.js';

// 60,000 random npm range/version pairs were compared with npm's own semver 7 and 40,000 PyPI ones with packaging 24.2
// (2026-12-26): PyPI without a difference; npm in 111 pairs, all of them a prerelease of 0.0.0 under two comparators.
const accepts = (eco: 'npm' | 'pypi', spec: string, versions: string[]) => versions.filter(v => specTest(eco, spec)!(v));

describe('versions: npm', () => {
  it('orders versions as semver does', () => {
    const order = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.2.0', '1.10.0', '2.0.0'];
    for (let i = 1; i < order.length; i++) expect(compareReleases('npm', order[i - 1]!, order[i]!)).toBe(-1);
    expect(compareReleases('npm', '1.0.0+build.1', '1.0.0+build.2')).toBe(0);
    expect(compareReleases('npm', 'latest', '1.0.0')).toBeUndefined();
  });
  it('reads the ranges launch lines carry', () => {
    const all = ['0.2.3', '0.3.0', '1.0.0', '1.2.3', '1.3.0-beta.1', '1.9.9', '2.0.0-rc.1', '2.0.0', '3.1.0'];
    expect(accepts('npm', '^1.2.0', all)).toEqual(['1.2.3', '1.9.9']);
    expect(accepts('npm', '^0.2', all)).toEqual(['0.2.3']);
    expect(accepts('npm', '~1.2', all)).toEqual(['1.2.3']);
    expect(accepts('npm', '1', all)).toEqual(['1.0.0', '1.2.3', '1.9.9']);
    expect(accepts('npm', '1.x || >=3', all)).toEqual(['1.0.0', '1.2.3', '1.9.9', '3.1.0']);
    expect(accepts('npm', '1.2.3 - 2', all)).toEqual(['1.2.3', '1.9.9', '2.0.0']);
    expect(accepts('npm', '>= 1.0.0 < 2', all)).toEqual(['1.0.0', '1.2.3', '1.9.9']);
    expect(accepts('npm', '^2.0.0-rc.0', all)).toEqual(['2.0.0-rc.1', '2.0.0']);
    expect(specTest('npm', 'next')).toBeUndefined();
    expect(specTest('npm', '>=1 banana')).toBeUndefined();
  });
});

describe('versions: PyPI', () => {
  it('orders versions as PEP 440 does', () => {
    const order = ['1.0.dev1', '1.0a1.dev2', '1.0a1', '1.0b2', '1.0rc1', '1.0', '1.0+local.1', '1.0.post1', '1.1', '1!0.1'];
    for (let i = 1; i < order.length; i++) expect(compareReleases('pypi', order[i - 1]!, order[i]!), `${order[i - 1]} < ${order[i]}`).toBe(-1);
    expect(compareReleases('pypi', '1.0', '1.0.0')).toBe(0);
    expect(compareReleases('pypi', '1.0-1', '1.0.post1')).toBe(0);
    expect(compareReleases('pypi', '2026.12.25', '2026.7.10')).toBe(1);
    expect([isPrerelease('pypi', '1.0rc1'), isPrerelease('pypi', '1.0.dev3'), isPrerelease('pypi', '1.0.post1')]).toEqual([true, true, false]);
  });
  it('reads requirement specifiers', () => {
    const all = ['0.9', '1.0', '1.4.2', '1.4.9', '1.5', '2.0rc1', '2.0'];
    expect(accepts('pypi', '~=1.4.2', all)).toEqual(['1.4.2', '1.4.9']);
    expect(accepts('pypi', '>=1.0,<2', all)).toEqual(['1.0', '1.4.2', '1.4.9', '1.5']);
    expect(accepts('pypi', '==1.4.*', all)).toEqual(['1.4.2', '1.4.9']);
    expect(accepts('pypi', '!=1.4.*,>0.9', all)).toEqual(['1.0', '1.5', '2.0rc1', '2.0']);
    expect(accepts('pypi', '', all)).toEqual(all);
    expect(specTest('pypi', '@ https://x.example/a.whl')).toBeUndefined();
  });
});
