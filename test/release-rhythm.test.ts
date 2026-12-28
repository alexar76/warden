import { describe, expect, it } from 'vitest';
import { releases, rhythmProblems } from '../scripts/check-release-rhythm.mjs';

const log = (...headings: string[]) => ['# Changelog', '', '## Unreleased', '', ...headings.flatMap(h => [h, '', '- change', ''])].join('\n');

describe('release rhythm', () => {
  it('reads dated headings newest first and skips Unreleased', () => {
    expect(releases(log('## 0.43.0 — 2026-12-08 (batch)', '## 0.42.0 — 2026-12-01'))).toEqual([
      { version: '0.43.0', date: '2026-12-08', title: '(batch)' },
      { version: '0.42.0', date: '2026-12-01', title: '' },
    ]);
  });

  it('lets a release out three days after the previous one', () => {
    expect(rhythmProblems(log('## 0.43.0 — 2026-12-04 (batch)', '## 0.42.0 — 2026-12-01'), '0.43.0')).toEqual([]);
  });

  it('refuses a release two days after the previous one', () => {
    const [problem] = rhythmProblems(log('## 0.43.0 — 2026-12-03 (batch)', '## 0.42.0 — 2026-12-01'), '0.43.0');
    expect(problem).toContain('2 day(s) after 0.42.0');
    expect(problem).toContain('at most once in 3 days');
  });

  it('refuses a second dated heading on the same calendar day', () => {
    const [problem] = rhythmProblems(log('## 0.43.0 — 2026-12-01 (batch)', '## 0.42.0 — 2026-12-01'), '0.43.0');
    expect(problem).toContain('0 day(s) after 0.42.0');
  });

  it('refuses the same-day patch that made November noisy', () => {
    expect(rhythmProblems(log('## 0.41.1 — 2026-12-01 (Open Terminal)', '## 0.41.0 — 2026-12-01'), '0.41.1')).toHaveLength(1);
  });

  it('lets a security release out at once', () => {
    expect(rhythmProblems(log('## 0.42.1 — 2026-12-02 (security: wrap bypass reported by a user)', '## 0.42.0 — 2026-12-01'), '0.42.1')).toEqual([]);
  });

  it('limits the approved early Open WebUI pilot release to its exact version and dates', () => {
    const pilot = '## 0.45.1 — 2026-12-28 (Open WebUI pilot labels)';
    const previous = '## 0.45.0 — 2026-12-27';
    expect(rhythmProblems(log(pilot, previous), '0.45.1')).toEqual([]);
    expect(rhythmProblems(log(pilot.replace('12-28', '12-29'), previous), '0.45.1')).toHaveLength(1);
    expect(rhythmProblems(log(pilot, previous.replace('0.45.0', '0.44.9')), '0.45.1')).toHaveLength(1);
    expect(rhythmProblems(log(pilot.replace('0.45.1', '0.45.2'), previous), '0.45.2')).toHaveLength(1);
  });

  it('needs a heading for the version being published', () => {
    expect(rhythmProblems(log('## 0.42.0 — 2026-12-01'), '0.43.0')[0]).toContain('no "## 0.43.0');
  });

  it('a first release has nothing to wait for', () => {
    expect(rhythmProblems(log('## 0.1.0 — 2026-08-01'), '0.1.0')).toEqual([]);
  });
});
