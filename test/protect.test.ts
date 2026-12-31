import { mkdir, mkdtemp, readFile, stat, symlink, writeFile, chmod, lstat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MalwareList } from '../src/malware-list.js';
import { packageVersion } from '../src/mcp-rpc.js';
import { parseProtectArgs, protectText, runProtect, type ProtectOptions } from '../src/protect.js';
import { NOW, registry } from './helpers/registry.js';

const npm = {
  steady: { versions: { '1.0.0': 200, '1.1.0': 40 } },
  hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 1 } },
  hijacked: { versions: { '1.0.0': 200, '1.0.2': 10 }, gone: { '1.0.1': 11 } },
  only: { versions: { '0.0.1': 0.2 } },
  '@aimarket/warden': { versions: { '0.1.0': 100 } },
};
const pypi = { tool: { versions: { '1.0': 200, '1.1': 40 } } };
const CONFIG = `{
  // the team's servers
  "servers": {
    "a": {
      "command": "npx",
      "args": [
        "-y",
        "hot", // notes
        "--token=s3cret"
      ],
    },
    "b": { "command": "uvx", "args": ["tool"] },
    "win": { "command": "cmd", "args": ["/c", "npx", "steady@latest"] },
    "gone": { "command": "npx", "args": ["-y", "hijacked@1.0.1"] },
    "own": { "command": "node", "args": ["server.js"] }
  }
}
`;
let dir: string, file: string, net: ReturnType<typeof registry>;
const run = (...argv: string[]) => {
  const o = { ...parseProtectArgs(argv, {}) as ProtectOptions, stateDir: join(dir, 'state'), cwd: dir, home: dir, env: {}, malwareUpdate: false };
  return runProtect(o, { lookupFetch: net.fetchImpl, now: () => NOW, globalNodeModules: join(dir, 'none') }).then(r => ({ r, text: protectText(r, o, NOW.getTime()) }));
};
const read = () => readFile(file, 'utf8');

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'warden-protect-')); file = join(dir, 'mcp.json');
  await writeFile(file, CONFIG); net = registry(npm, pypi);
});

describe('warden-mcp protect', () => {
  it('says when the malware list in use lacks a source', async () => {
    const { r } = await run('mcp.json'), o = { ...parseProtectArgs(['mcp.json'], {}) as ProtectOptions, cwd: dir, home: dir, env: {} };
    const text = protectText({ ...r, malwareList: { from: 'today', date: '2026-12-31T10:00:00Z', missing: ['datadog'] } }, o, NOW.getTime());
    expect(text).toContain('The malware list in use has no records from Datadog.');
    expect(protectText({ ...r, malwareList: { from: 'today' } }, o, NOW.getTime())).not.toContain('no records from');
  });

  it('shows a plan, writes nothing and prints no argument it does not change', async () => {
    const { r, text } = await run('mcp.json');
    expect(await read()).toBe(CONFIG);
    expect(r.files[0]!.servers.map(s => [s.key, s.verdict, s.args])).toEqual([
      ['a', 'change', ['-y', '--before=2026-12-23T12:00:00Z', 'hot@1.1.0', '--token=s3cret']],
      ['b', 'change', ['--exclude-newer=2026-12-23T12:00:00Z', 'tool@1.1']],
      ['win', 'change', ['/c', 'npx', '--before=2026-12-23T12:00:00Z', 'steady@1.1.0']],
      ['gone', 'change', ['-y', '--before=2026-12-23T12:00:00Z', 'hijacked@1.0.2']],
      ['own', 'keep', ['server.js']]]);
    expect(text).toContain('hot 1.2.0 is 24 hours old, under the limit of 3 days until 2026-12-28; 1.1.0 is 40 days old.');
    expect(text).toContain('The registry no longer has hijacked 1.0.1.');
    expect(text).toContain('4 launch lines would change. Nothing was written.');
    expect(text).not.toContain('s3cret');
  });

  it('writes only the launch lines, settles, and goes back to the same bytes', async () => {
    await chmod(file, 0o600);
    await run('mcp.json', '--apply');
    const pinned = await read();
    expect(pinned).toBe(CONFIG.replace('"hot", //', '"--before=2026-12-23T12:00:00Z",\n        "hot@1.1.0", //').replace('["tool"]', '["--exclude-newer=2026-12-23T12:00:00Z", "tool@1.1"]')
      .replace('"steady@latest"', '"--before=2026-12-23T12:00:00Z", "steady@1.1.0"').replace('"hijacked@1.0.1"', '"--before=2026-12-23T12:00:00Z", "hijacked@1.0.2"'));
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    expect((await run('mcp.json')).text).toContain('Nothing to change.');
    expect(await readFile(join(dir, 'state', 'protect.json'), 'utf8')).not.toContain('s3cret');
    const { r } = await run('--undo');
    expect(r.undone!.map(u => [u.key, u.ok]).sort()).toEqual([['a', true], ['b', true], ['gone', true], ['win', true]]);
    expect(await read()).toBe(CONFIG);
    expect((await run('--undo')).text).toContain('Nothing to undo');
  });

  it('--wrap keeps the line behind WARDEN, repairs a release that is gone, and undoes to the same bytes', async () => {
    const { r } = await run('mcp.json', '--apply', '--wrap');
    const at = (k: string) => r.files[0]!.servers.find(s => s.key === k)!;
    expect([at('a').command, at('a').args.slice(2)]).toEqual(['npx', ['wrap', '--id', expect.stringMatching(/^a-[0-9a-f]{8}$/), '--no-malware-update', '--', 'npx', '-y', 'hot', '--token=s3cret']]);
    expect(at('gone').args.slice(-3)).toEqual(['npx', '-y', 'hijacked@1.0.2']);
    expect([at('win').command, ...at('win').args.slice(0, 3)]).toEqual(['cmd', '/c', 'npx', '-y']);
    expect(await read()).toContain('// notes');
    expect((await run('mcp.json', '--wrap')).text).toContain('Nothing to change.');
    await run('--undo');
    expect(await read()).toBe(CONFIG);
  });

  it('--update moves an exact release and its date forward; undo walks back through both changes', async () => {
    await run('mcp.json', '--apply');
    net = registry({ ...npm, hot: { versions: { '1.0.0': 200, '1.1.0': 40, '1.2.0': 5 } } }, pypi);
    expect((await run('mcp.json')).text).toContain('1.2.0 is newer and old enough (--update)');
    const { r } = await run('mcp.json', '--apply', '--update');
    expect(r.files[0]!.servers[0]!.args[2]).toBe('hot@1.2.0');
    expect((await run('--undo')).text).toMatch(/restored {2}a .*\n\nThis was the change of .* 1 earlier change can be undone/s);
    expect(await read()).toContain('hot@1.1.0');
    await run('--undo');
    expect(await read()).toBe(CONFIG);
  });

  it('leaves a line that somebody changed afterwards', async () => {
    await run('mcp.json', '--apply');
    const edited = (await read()).replace('tool@1.1', 'tool@1.0');
    await writeFile(file, edited);
    const { r, text } = await run('--undo');
    expect(r.undone!.find(u => u.key === 'b')).toMatchObject({ ok: false });
    expect(text).toContain('NOT restored');
    expect(await read()).toContain('tool@1.0');
    expect(await read()).toContain('"hot", // notes');
  });

  it('stops at a package with no release that is old enough, and leaves a young pin to a person', async () => {
    await writeFile(file, JSON.stringify({ mcpServers: { n: { command: 'npx', args: ['only'] }, p: { command: 'npx', args: ['hot@1.2.0'] }, me: { command: 'npx', args: ['-y', '@aimarket/warden'] } } }));
    const { r, text } = await run('mcp.json', '--apply');
    expect(r.files[0]!.servers.map(s => s.verdict)).toEqual(['stop', 'ask', 'keep']);
    expect(r.files[0]!.written).toBeUndefined();
    expect(text).toContain('1 server should not be started');
  });

  it('changes nothing when the registry does not answer', async () => {
    net.state.down = true;
    const { r } = await run('mcp.json', '--apply');
    // Nothing was achieved, and the exit code says so.
    expect(r.files[0]!.servers.map(s => s.verdict)).toEqual(['ask', 'ask', 'ask', 'ask', 'keep']);
    expect(await read()).toBe(CONFIG);
  });

  it('writes through a symbolic link and reports a file that is not JSON', async () => {
    const link = join(dir, 'link.json'), bad = join(dir, 'bad.json');
    await symlink(file, link); await writeFile(bad, '{ "mcpServers": ');
    const { r, text } = await run('link.json', 'bad.json', 'absent.json', '--apply');
    expect((await lstat(link)).isSymbolicLink()).toBe(true);
    expect(await read()).toContain('hot@1.1.0');
    expect(r.files.map(f => !!f.error)).toEqual([false, true, true]);
    expect(text).toContain('bad.json: not read:');
  });

  const one = async (command: string, args: unknown[], ...argv: string[]) => {
    await writeFile(file, JSON.stringify({ mcpServers: { s: { command, args } } }));
    const { r, text } = await run('mcp.json', ...argv);
    return { s: r.files[0]!.servers[0]!, text, r };
  };

  it('a release that must not run stops the line, also where the line cannot be edited', async () => {
    const list = MalwareList.fromText('#warden-malware-list/1\nnpm\thot\tossf\t1.0.0\t-\tMAL-7\n');
    vi.spyOn(MalwareList, 'bundled').mockReturnValue(list);
    try {
      const alias = await one('npx', ['-y', 'mine@npm:hot@1.0.0']);
      expect([alias.s.verdict, alias.s.notes.map(n => n.code)]).toEqual(['stop', ['replaced-malicious', 'cannot-edit']]);
      expect(alias.text).toMatch(/STOP[\s\S]*hot 1\.0\.0 is listed as malware \(MAL-7\)/);
    } finally { vi.restoreAllMocks(); }
    const gone = await one('sh', ['-c', 'npx -y hijacked@1.0.1']);
    expect([gone.s.verdict, gone.s.notes.map(n => n.code)]).toEqual(['stop', ['replaced-removed', 'cannot-edit']]);
    const young = await one('npx', ['-y', 'mine@npm:hot']);
    expect([young.s.verdict, young.s.notes[0]!.code]).toEqual(['ask', 'cannot-edit']);
    const mixed = await one('npx', ['-p', 'steady', '-p', 'nobody-has-this', 'run']);
    expect([mixed.s.verdict, mixed.s.person, mixed.s.args]).toEqual(['change', true, ['-p', 'steady@1.1.0', '-p', 'nobody-has-this', 'run']]);
    const odd = await one('npx', ['--no-such-option', 'steady']);
    expect([odd.s.verdict, odd.s.notes[0]!.code]).toEqual(['ask', 'not-checked']);
    expect((await one('npx', ['steady', null])).s.verdict).toBe('ask');
  });

  it('writes no date where npm is told to wait by itself', async () => {
    await writeFile(join(dir, '.npmrc'), 'min-release-age=7\n');
    const { s, text } = await one('npx', ['-y', 'steady']);
    expect(s.args).toEqual(['-y', 'steady@1.1.0']);
    expect(text).toContain('min-release-age=7');
  });

  it('an excluded package is written down at its newest release', async () => {
    const { s, text } = await one('npx', ['-y', 'hot'], '--min-release-age-exclude', 'hot');
    expect(s.args).toEqual(['-y', '--before=2026-12-25T13:00:00Z', 'hot@1.2.0']);
    expect(text).toContain('accepted at any age, as you asked');
    expect((await one('npx', ['-y', 'hot@1.1.0'], '--min-release-age-exclude', 'hot', '--update')).s.args).toContain('hot@1.2.0');
  });

  it('--wrap: an id per launch line, the options given here, npx found the way the line finds its own', async () => {
    const bin = join(dir, 'bin'), full = join(bin, 'npx');
    await mkdir(bin); await writeFile(full, ''); await writeFile(join(bin, 'uvx'), '');
    await writeFile(file, JSON.stringify({ mcpServers: { s: { command: 'npx', args: ['steady'] }, full: { command: full, args: ['steady'] }, uvx: { command: join(bin, 'uvx'), args: ['tool'] } },
      projects: { [dir]: { mcpServers: { s: { command: 'npx', args: ['hot'] } } } } }));
    const { r, text } = await run('mcp.json', '--wrap', '--min-release-age', '36h', '--min-release-age-exclude', '@me/*', '--no-dependency-cutoff');
    const s = r.files[0]!.servers, ids = s.map(x => x.args[x.args.indexOf('--id') + 1]);
    expect(new Set(ids).size).toBe(4);
    expect(s.map(x => x.command)).toEqual(['npx', full, full, 'npx']);
    expect(s[0]!.args.slice(5)).toEqual(['--min-release-age', '36h', '--min-release-age-exclude', '@me/*', '--no-dependency-cutoff', '--no-malware-update', '--', 'npx', 'steady']);
    expect(text).toMatch(/warden-mcp protect --apply mcp\.json --wrap --min-release-age 36h --min-release-age-exclude '@me\/\*' --no-dependency-cutoff --no-malware-update/);
  });

  it('a line that starts through an older WARDEN gets this one; one with the check off is called that', async () => {
    const old = await one('npx', ['-y', '@aimarket/warden@0.43.5', 'wrap', '--id', 'x', '--', 'npx', 'hot'], '--apply');
    expect(old.s.args).toEqual(['-y', `@aimarket/warden@${packageVersion()}`, 'wrap', '--id', 'x', '--', 'npx', 'hot']);
    expect(old.text).toContain('- @aimarket/warden@0.43.5');
    await run('--undo');
    expect(await read()).toContain('@0.43.5');
    expect((await one('npx', ['-y', '@aimarket/warden', 'wrap', '--min-release-age', '0', '--', 'npx', 'hot'])).text).toContain('release check switched off');
    expect((await one('npx', ['-y', '@aimarket/warden', 'wrap', '--', 'npx', 'hot'])).s.verdict).toBe('keep');
  });

  it('refuses a file it could not give back: not UTF-8, or read-only', async () => {
    const bytes = Buffer.concat([Buffer.from('{"mcpServers":{"caf'), Buffer.from([0xe9]), Buffer.from('":{"command":"npx","args":["steady"]}}}')]);
    await writeFile(file, bytes);
    const { r, text } = await run('mcp.json', '--apply');
    expect(r.files[0]!.error).toBe('not read: it is not UTF-8 text');
    expect(text).toContain('mcp.json: not read: it is not UTF-8 text');
    expect((await readFile(file)).equals(bytes)).toBe(true);
    await writeFile(file, CONFIG); await chmod(file, 0o444);
    const ro = await run('mcp.json', '--apply');
    expect(ro.r.files[0]).toMatchObject({ error: 'not written: the file is read-only' });
    expect(ro.text).toContain('Nothing was changed.');
    expect(await read()).toBe(CONFIG);
    expect((await run('--undo')).text).toContain('Nothing to undo');
  });

  it('one file that cannot be written does not hide what happened to the others', async () => {
    const other = join(dir, 'other.json');
    await writeFile(other, CONFIG); await chmod(file, 0o444);
    const { r, text } = await run('mcp.json', 'other.json', '--apply');
    expect(r.files.map(f => [!!f.written, !!f.error])).toEqual([[false, true], [true, false]]);
    expect(text).toContain('4 launch lines changed.');
    await chmod(file, 0o644);
    expect((await run('--undo')).r.undone!.every(u => u.ok && u.path === other)).toBe(true);
    expect(await readFile(other, 'utf8')).toBe(CONFIG);
  });

  it('--undo keeps to the files it is given, and to one of two servers with one name', async () => {
    const other = join(dir, 'other.json'), twins = JSON.stringify({ projects: { '/a': { mcpServers: { s: { command: 'npx', args: ['steady'] } } }, '/b': { mcpServers: { s: { command: 'npx', args: ['steady'] } } } } });
    await writeFile(other, twins);
    await run('mcp.json', 'other.json', '--apply');
    const pinned = await readFile(other, 'utf8');
    expect(pinned.match(/steady@1\.1\.0/g)).toHaveLength(2);
    expect((await run('--undo', 'mcp.json')).r.undone).toHaveLength(4);
    expect([await read(), await readFile(other, 'utf8')]).toEqual([CONFIG, pinned]);
    expect((await run('--undo', '--project')).r.undone).toEqual([]);
    expect((await run('--undo')).r.undone!.map(u => u.ok)).toEqual([true, true]);
    expect(await readFile(other, 'utf8')).toBe(twins);
  });

  it('reads one file once, and looks for installed copies where the file belongs', async () => {
    await mkdir(join(dir, '.cursor'), { recursive: true });
    await writeFile(join(dir, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: { s: { command: 'npx', args: ['steady'] } } }));
    expect((await run('--client', 'cursor')).r.files).toHaveLength(1);
    // The home folder is where the config stands; the copy in the folder the command runs in is another project's.
    const cwd = join(dir, 'work');
    await mkdir(join(cwd, 'node_modules', 'steady'), { recursive: true });
    await writeFile(join(cwd, 'node_modules', 'steady', 'package.json'), '{"version":"1.0.0"}');
    const o = { ...parseProtectArgs(['--client', 'cursor'], {}) as ProtectOptions, stateDir: join(dir, 'state'), cwd, home: dir, env: {}, malwareUpdate: false };
    const r = await runProtect(o, { lookupFetch: net.fetchImpl, now: () => NOW, globalNodeModules: join(dir, 'none') });
    expect(r.files[0]!.servers[0]!.args).toContain('steady@1.1.0');
  });

  it('does not go to the network when lookups are switched off', async () => {
    const o = { ...parseProtectArgs(['mcp.json'], { WARDEN_OFFLINE: '1' }) as ProtectOptions, cwd: dir, home: dir, stateDir: join(dir, 'state') };
    await expect(runProtect(o)).rejects.toThrow(/WARDEN_OFFLINE=1/);
  });

  it('refuses options that contradict each other', () => {
    expect(() => parseProtectArgs(['--undo', '--apply'])).toThrow(/alone/);
    expect(() => parseProtectArgs(['--min-release-age', '0'])).toThrow(/exclude/);
    expect(() => parseProtectArgs(['--force'])).toThrow(/Unknown option/);
    expect(parseProtectArgs(['--help'])).toBe('help');
  });
});
