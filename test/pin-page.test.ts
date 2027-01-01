import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { MalwareIndex } from '../src/malware-match.js';
import { checkText, type PinOptions } from '../web/pin-core.js';
import { LANGS, TEXT } from '../web/pin-text.js';
import { NOW, registry } from './helpers/registry.js';
// @ts-expect-error a build script without types
import { buildPinPage } from '../scripts/build-pin-page.mjs';

const npm = { steady: { versions: { '1.0.0': 200, '1.1.0': 40 } }, hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 1 } }, bad: { versions: { '1.0.0': 200, '1.1.0': 40 } } };
const pypi = { tool: { versions: { '1.0': 200, '1.1': 40 } } };
const list = new MalwareIndex('#warden-malware-list/1\nnpm\tbad\tossf\t1.1.0\t-\tMAL-1\n');
const CUT = '2026-12-23T12:00:00Z';
const go = (text: string, over: Partial<PinOptions> = {}, net = registry(npm, pypi)) => checkText(text, { minAgeMs: 72 * 3_600_000, dependencies: true, list, fetchImpl: net.fetchImpl, now: () => NOW, ...over });

describe('the page /pin/: text in, checked text out', () => {
  it('replaces a release only Datadog names, and leaves a package it marks as a whole to the reader', async () => {
    const reported = new MalwareIndex('#warden-malware-list/1\nnpm\tbad\tdatadog\t1.1.0\t-\t-\nnpm\tsteady\tdatadog\t*\t-\t-\n');
    const r = await go('npx -y bad@1.1.0\nnpx -y steady', { list: reported });
    expect(r.rows.map(x => [x.verdict, x.notes[0]!.code, x.notes[0]!.version, x.notes[0]!.detail])).toEqual([['change', 'replaced-malicious', '1.0.0', 'Datadog'], ['change', 'pinned', '1.1.0', undefined]]);
  });

  it('rewrites a config and leaves the rest of it as it was', async () => {
    const text = '{\n  // mine\n  "mcpServers": {\n    "a": { "command": "npx", "args": ["-y", "hot"], "env": { "TOKEN": "s3cret" } },\n    "b": { "command": "uvx", "args": ["tool", "serve"] },\n    "c": { "command": "node", "args": ["x.js"] },\n    "d": { "command": "npx", "args": ["bad@1.1.0"] }\n  }\n}\n';
    const r = await go(text);
    expect(r.output).toBe(text.replace('["-y", "hot"]', `["-y", "--before=${CUT}", "hot@1.1.0"]`).replace('["tool", "serve"]', `["--exclude-newer=${CUT}", "tool@1.1", "serve"]`).replace('["bad@1.1.0"]', `["--before=${CUT}", "bad@1.0.0"]`));
    expect(r.rows.map(x => [x.key, x.verdict, x.notes[0]!.code])).toEqual([['a', 'change', 'held-back'], ['b', 'change', 'pinned'], ['c', 'keep', 'not-a-package'], ['d', 'change', 'replaced-malicious']]);
  });

  it('reads launch lines the way READMEs print them', async () => {
    const text = '# install\nclaude mcp add hot -- npx -y hot --root "$HOME/my docs"\nuvx tool\nnpm install steady\ncmd /c npx steady\n';
    const r = await go(text);
    expect(r.output.split('\n')).toEqual(['# install', `claude mcp add hot -- npx -y --before=${CUT} hot@1.1.0 --root "$HOME/my docs"`, `uvx --exclude-newer=${CUT} tool@1.1`, 'npm install steady', `cmd /c npx --before=${CUT} steady@1.1.0`, '']);
    expect(r.rows).toHaveLength(3);
    expect((await go('npx -y \\\n  steady', { dependencies: false })).output).toBe('npx -y steady@1.1.0');
  });

  it('asks nobody about the packages it is told to leave out, and leaves WARDEN lines alone', async () => {
    const net = registry(npm, pypi);
    const r = await go('npx -y @corp/secret\nnpx -y @aimarket/warden wrap --id x -- npx hot', { skip: ['@corp/*'] }, net);
    expect([net.asked, r.rows.map(x => [x.verdict, x.notes[0]?.code, !!x.warden])]).toEqual([[], [['keep', 'private', false], ['keep', undefined, true]]]);
  });

  it('checks every command of a line, and what the entry sets for npm and uv', async () => {
    expect((await go('cd /srv && npx -y hot; uvx tool | tee log')).output).toBe(`cd /srv && npx -y --before=${CUT} hot@1.1.0; uvx --exclude-newer=${CUT} tool@1.1 | tee log`);
    const net = registry(npm, pypi), r = await go(JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['secret'], env: { npm_config_registry: 'https://npm.corp/' } }, b: { command: 'npx', args: ['steady'], env: { npm_config_min_release_age: '3' } },
      c: { command: 'npx', args: [null] }, d: { command: 'npx', args: ['--registry=https://npm.corp/', 'secret'] } } }), {}, net);
    expect(r.rows.map(x => [x.verdict, x.notes.map(n => n.code), x.args])).toEqual([['keep', ['private'], ['secret']], ['change', ['pinned', 'npm-waits'], ['steady@1.1.0']], ['ask', ['not-checked'], []], ['keep', ['not-checked'], ['--registry=https://npm.corp/', 'secret']]]);
    expect(net.asked.some(u => u.includes('secret'))).toBe(false);
  });

  it('reads the parts of a config that READMEs print', async () => {
    for (const text of ['"mcpServers": {\n  "a": { "command": "npx", "args": ["-y", "hot"] }\n}', '"a": { "command": "npx", "args": ["-y", "hot"] },', '{ "command": "npx", "args": ["-y", "hot"] }']) {
      expect.soft((await go(text)).output, text).toBe(text.replace('"hot"', `"--before=${CUT}", "hot@1.1.0"`));
    }
  });

  it('stops at a listed release it cannot edit, and names TOML as what it does not read', async () => {
    expect((await go('npx -y mine@npm:bad@1.1.0')).rows.map(x => [x.verdict, x.notes.map(n => n.code)])).toEqual([['stop', ['replaced-malicious', 'cannot-edit']]]);
    expect(await go('[mcp_servers.x]\ncommand = "npx"\nargs = ["-y", "hot"]\n')).toMatchObject({ kind: 'toml', rows: [] });
  });

  it('leaves a package that does not exist to the person', async () => {
    expect((await go('npx -y nobody-has-this')).rows.map(x => [x.verdict, x.notes[0]!.code])).toEqual([['ask', 'not-found']]);
  });

  it('says that a broken config is broken', async () => {
    await expect(go('{ "mcpServers": { ')).rejects.toThrow(SyntaxError);
  });
});

describe('the page /pin/: as committed', () => {
  const page = readFileSync(new URL('../docs/landing/pin/index.html', import.meta.url), 'utf8');

  it('is what the sources give', async () => { expect(page === await buildPinPage(), 'run node scripts/build-pin-page.mjs').toBe(true); }, 20_000);

  it('encodes the npm package name in the registry URL', () => {
    expect(page).toContain('encodeURIComponent');
    expect(page).not.toMatch(/replace\([`'"]\/[`'"],\s*[`'"]%2f[`'"]\)/);
  });

  it('allows its one script by hash and may only talk to the two registries and the list', () => {
    const [, script] = /<script>([\s\S]*)<\/script>/.exec(page)!, policy = /Content-Security-Policy" content="([^"]+)"/.exec(page)![1]!;
    expect(page.match(/<script/g)).toHaveLength(1);
    expect(policy).toContain(`script-src 'sha256-${createHash('sha256').update(script!).digest('base64')}';`);
    expect(policy).toContain('connect-src https://registry.npmjs.org https://pypi.org https://histor.modelmarket.dev;');
    expect(page).not.toMatch(/innerHTML|<link[^>]+stylesheet|src="http/);
  });

  it('fills the same places in every language', () => {
    const slots = (s: string) => [...s.matchAll(/\{\w+\}/g)].map(m => m[0]).sort().join();
    for (const lang of LANGS) {
      for (const [code, said] of Object.entries(TEXT.en.said)) expect(slots(TEXT[lang].said[code as keyof typeof TEXT.en.said]), `${lang} ${code}`).toBe(slots(said));
      for (const key of ['broken', 'list'] as const) expect(slots(TEXT[lang][key]), `${lang} ${key}`).toBe(slots(TEXT.en[key]));
      expect(page).toContain(`hreflang="${lang}"`);
    }
  });
});
