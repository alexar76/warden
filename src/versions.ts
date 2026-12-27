/**
 * npm and PyPI versions: order, and whether a version satisfies what a launch line asks for.
 *
 * Written for one question, "which release would the registry hand out for this spec", so it follows the two
 * resolvers where they agree with their documentation (semver ranges, PEP 440 specifiers) and answers `undefined`
 * for a spec it cannot read. The caller then considers every release instead of guessing.
 *
 * No imports: the page at docs/landing/pin loads this file in a browser.
 */
export type Ecosystem = 'npm' | 'pypi';

// ── npm (semver) ─────────────────────────────────────────────────────────────

interface Semver { n: [number, number, number]; pre: string[] }

const SEMVER = /^[v=\s]*(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

function semver(v: string): Semver | undefined {
  const m = SEMVER.exec(v.trim());
  return m ? { n: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split('.') : [] } : undefined;
}

function cmpSemver(a: Semver, b: Semver): number {
  for (let i = 0; i < 3; i++) if (a.n[i] !== b.n[i]) return a.n[i]! < b.n[i]! ? -1 : 1;
  if (!a.pre.length || !b.pre.length) return a.pre.length ? -1 : b.pre.length ? 1 : 0;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const p = a.pre[i], q = b.pre[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    const pn = /^\d+$/.test(p), qn = /^\d+$/.test(q);
    if (pn && qn) { if (Number(p) !== Number(q)) return Number(p) < Number(q) ? -1 : 1; continue; }
    if (pn !== qn) return pn ? -1 : 1;
    if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

type Test = (v: Semver) => boolean;
interface Comparator { test: Test; pre?: Semver }

/** One comparator (`^1.2`, `>=1`, `1.x`, `~1.2.3-beta`), or undefined when it is not one. */
function comparator(token: string): Comparator | undefined {
  const m = /^(\^|~>?|>=|<=|>|<|=)?\s*v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(token);
  if (!m) return undefined;
  const op = m[1] ?? '';
  const part = (s: string | undefined) => s === undefined || /^[xX*]$/.test(s) ? undefined : Number(s);
  const major = part(m[2]), minor = major === undefined ? undefined : part(m[3]), patch = minor === undefined ? undefined : part(m[4]);
  const pre = m[5] && patch !== undefined ? m[5].split('.') : [];
  const at = (a: number, b: number, c: number, p: string[] = []): Semver => ({ n: [a, b, c], pre: p });
  const between = (lo: Semver, hi?: Semver): Test => v => cmpSemver(v, lo) >= 0 && (!hi || cmpSemver(v, hi) < 0);
  // `-0` is the lowest prerelease, so 2.0.0-beta stays outside `<2.0.0-0`.
  const before = (a: number, b: number, c: number) => at(a, b, c, ['0']);
  if (major === undefined) return op === '<' || op === '>' ? { test: () => false } : { test: () => true };
  const lo = at(major, minor ?? 0, patch ?? 0, pre);
  const next = minor === undefined ? before(major + 1, 0, 0) : patch === undefined ? before(major, minor + 1, 0) : undefined;
  const note = pre.length ? { pre: lo } : {};
  switch (op) {
    case '^': {
      const hi = major > 0 || minor === undefined ? before(major + 1, 0, 0) : minor > 0 || patch === undefined ? before(0, minor + 1, 0) : before(0, 0, patch + 1);
      return { test: between(lo, hi), ...note };
    }
    case '~': case '~>': return { test: between(lo, minor === undefined ? before(major + 1, 0, 0) : before(major, minor + 1, 0)), ...note };
    case '>=': return { test: between(lo), ...note };
    case '>': return next ? { test: v => cmpSemver(v, next) >= 0 } : { test: v => cmpSemver(v, lo) > 0, ...note };
    case '<': return { test: v => cmpSemver(v, next ? at(major, minor ?? 0, 0, ['0']) : lo) < 0, ...note };
    case '<=': return { test: v => next ? cmpSemver(v, next) < 0 : cmpSemver(v, lo) <= 0, ...note };
    default: return next ? { test: between(lo, next) } : { test: v => cmpSemver(v, lo) === 0, ...note };
  }
}

function npmRange(range: string): ((v: Semver) => boolean) | undefined {
  const sets: Comparator[][] = [];
  for (const part of range.split('||')) {
    const hyphen = /^\s*(\S+)\s+-\s+(\S+)\s*$/.exec(part);
    const text = hyphen ? `>=${hyphen[1]} <=${hyphen[2]}` : part.trim().replace(/(\^|~>?|[<>]=?|=)\s+/g, '$1');
    const set: Comparator[] = [];
    for (const token of text.split(/\s+/).filter(Boolean)) {
      const c = comparator(token);
      if (!c) return undefined;
      set.push(c);
    }
    sets.push(set);
  }
  return v => sets.some(set => set.every(c => c.test(v))
    // A prerelease counts only when the range names a prerelease of the same release.
    && (!v.pre.length || set.some(c => c.pre && c.pre.n.every((x, i) => x === v.n[i]))));
}

// ── PyPI (PEP 440) ───────────────────────────────────────────────────────────

interface Pep440 { epoch: number; release: number[]; pre?: [string, number]; post?: number; dev?: number; local: string }

const PEP440 = /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$/i;

function pep440(v: string): Pep440 | undefined {
  const m = PEP440.exec(v);
  if (!m) return undefined;
  const release = m[2]!.split('.').map(Number);
  while (release.length > 1 && release[release.length - 1] === 0) release.pop();
  const letter = m[3]?.toLowerCase();
  const pre = letter ? [letter[0] === 'a' ? 'a' : letter[0] === 'b' ? 'b' : 'rc', Number(m[4] || 0)] as [string, number] : undefined;
  const post = m[5] !== undefined ? Number(m[5]) : m[6] ? Number(m[7] || 0) : undefined;
  return { epoch: Number(m[1] ?? 0), release, ...(pre ? { pre } : {}), ...(post !== undefined ? { post } : {}), ...(m[8] ? { dev: Number(m[9] || 0) } : {}), local: (m[10] ?? '').toLowerCase() };
}

function cmpRelease(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0) ? -1 : 1;
  return 0;
}

function cmpPep440(a: Pep440, b: Pep440): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  const r = cmpRelease(a.release, b.release);
  if (r) return r;
  // dev < a < b < rc < final < post
  const stage = (v: Pep440): number[] => {
    const pre = v.pre ? [{ a: 1, b: 2, rc: 3 }[v.pre[0]]!, v.pre[1]] : v.dev !== undefined && v.post === undefined ? [0, 0] : [4, 0];
    return [...pre, v.post ?? -1, v.dev ?? Number.MAX_SAFE_INTEGER];
  };
  const x = stage(a), y = stage(b);
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i]! < y[i]! ? -1 : 1;
  return a.local === b.local ? 0 : a.local < b.local ? -1 : 1;
}

function pypiSpec(spec: string): ((v: Pep440) => boolean) | undefined {
  const tests: Array<(v: Pep440) => boolean> = [];
  for (const raw of spec.split(',').map(s => s.trim()).filter(Boolean)) {
    const m = /^(===|==|!=|~=|>=|<=|>|<)\s*(\S+)$/.exec(raw);
    if (!m) return undefined;
    const op = m[1]!, wild = /^(.*)\.\*$/.exec(m[2]!);
    const want = pep440(wild ? wild[1]! : m[2]!);
    if (!want || (wild && op !== '==' && op !== '!=')) return undefined;
    // `1.0.*` keeps the zero the parsed release drops.
    const prefix = wild ? wild[1]!.replace(/^v?(?:\d+!)?/i, '').split('.').map(Number) : [];
    const under = (v: Pep440, p: number[]) => v.epoch === want.epoch && p.every((x, i) => (v.release[i] ?? 0) === x);
    const same = (v: Pep440) => cmpPep440(want.local ? v : { ...v, local: '' }, want) === 0;
    switch (op) {
      case '==': case '===': tests.push(wild ? v => under(v, prefix) : same); break;
      case '!=': tests.push(wild ? v => !under(v, prefix) : v => !same(v)); break;
      case '~=': {
        const given = m[2]!.replace(/^v?(?:\d+!)?/i, '').match(/^\d+(?:\.\d+)*/)![0].split('.').map(Number);
        if (given.length < 2) return undefined;
        tests.push(v => cmpPep440(v, want) >= 0 && under(v, given.slice(0, -1))); break;
      }
      case '>=': tests.push(v => cmpPep440(v, want) >= 0); break;
      case '<=': tests.push(v => cmpPep440({ ...v, local: '' }, want) <= 0); break;
      case '>': tests.push(v => cmpPep440(v, want) > 0 && !(want.post === undefined && v.post !== undefined && cmpRelease(v.release, want.release) === 0)); break;
      case '<': tests.push(v => cmpPep440(v, want) < 0 && !(!isPre(want) && isPre(v) && cmpRelease(v.release, want.release) === 0)); break;
    }
  }
  return v => tests.every(t => t(v));
}

const isPre = (v: Pep440): boolean => !!v.pre || v.dev !== undefined;

// ── what callers use ─────────────────────────────────────────────────────────

/** Order of two versions; undefined when either is not a version of this ecosystem. */
export function compareReleases(ecosystem: Ecosystem, a: string, b: string): number | undefined {
  if (ecosystem === 'npm') {
    const x = semver(a), y = semver(b);
    return x && y ? cmpSemver(x, y) : undefined;
  }
  const x = pep440(a), y = pep440(b);
  return x && y ? cmpPep440(x, y) : undefined;
}

export function isPrerelease(ecosystem: Ecosystem, version: string): boolean {
  if (ecosystem === 'npm') return !!semver(version)?.pre.length;
  const v = pep440(version);
  return !!v && isPre(v);
}

/** A test for the versions *spec* accepts; undefined when the spec cannot be read. An empty spec accepts all. */
export function specTest(ecosystem: Ecosystem, spec: string): ((version: string) => boolean) | undefined {
  if (ecosystem === 'npm') {
    const test = npmRange(spec);
    return test && (v => { const p = semver(v); return !!p && test(p); });
  }
  const test = pypiSpec(spec);
  return test && (v => { const p = pep440(v); return !!p && test(p); });
}
