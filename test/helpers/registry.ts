import { gzipSync } from 'node:zlib';

/** npm and PyPI for tests: answers in the registries' own shapes, and counts what was asked. */
export const NOW = new Date('2026-12-26T12:00:00Z');
export const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();

export interface FakeNpm { versions: Record<string, number>; gone?: Record<string, number>; tags?: Record<string, string>; deprecated?: string[] }
export interface FakePypi { versions: Record<string, number>; yanked?: string[]; status?: string }

export function npmDoc(name: string, p: FakeNpm): object {
  const latest = Object.keys(p.versions).at(-1);
  return { name, 'dist-tags': p.tags ?? (latest ? { latest } : {}),
    versions: Object.fromEntries(Object.keys(p.versions).map(v => [v, { name, version: v, ...(p.deprecated?.includes(v) ? { deprecated: 'use another one' } : {}) }])),
    time: { created: ago(900), modified: ago(0), ...Object.fromEntries(Object.entries({ ...p.versions, ...p.gone }).map(([v, d]) => [v, ago(d)])) } };
}
export function pypiDoc(name: string, p: FakePypi): object {
  const file = name.replace(/-/g, '_');
  return { meta: { 'api-version': '1.4' }, name, versions: Object.keys(p.versions), ...(p.status ? { 'project-status': { status: p.status } } : {}),
    files: Object.entries(p.versions).flatMap(([v, d]) => [
      { filename: `${file}-${v}-py3-none-any.whl`, 'upload-time': ago(d + 0.001), yanked: p.yanked?.includes(v) ? 'broken' : false },
      { filename: `${file}-${v}.tar.gz`, 'upload-time': ago(d), yanked: p.yanked?.includes(v) ? 'broken' : false }]) };
}

export function registry(npm: Record<string, FakeNpm> = {}, pypi: Record<string, FakePypi> = {}, feed?: Uint8Array) {
  const asked: string[] = [];
  const state = { down: false };
  const fetchImpl = (async (input: URL | string, init?: RequestInit) => {
    const url = String(input);
    asked.push(url);
    if (state.down) throw new Error('getaddrinfo ENOTFOUND');
    if (url.includes('/datasets/malware/')) {
      const tag = (init?.headers as Record<string, string> | undefined)?.['if-none-match'];
      if (!feed) return new Response('no', { status: 404 });
      return tag === '"v1"' ? new Response(null, { status: 304 }) : new Response(feed as BodyInit, { headers: { etag: '"v1"' } });
    }
    const n = /^https:\/\/registry\.npmjs\.org\/(.+)$/.exec(url), p = /^https:\/\/pypi\.org\/simple\/([^/]+)\/$/.exec(url);
    const name = n ? decodeURIComponent(n[1]!) : p ? decodeURIComponent(p[1]!) : '';
    const doc = n ? npm[name] && npmDoc(name, npm[name]!) : pypi[name] && pypiDoc(name, pypi[name]!);
    return doc ? new Response(JSON.stringify(doc)) : new Response('{}', { status: 404 });
  }) as typeof fetch;
  return { fetchImpl, asked, state };
}
export const gz = (text: string) => gzipSync(text);
