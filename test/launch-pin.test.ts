import { describe, expect, it } from 'vitest';
import { launchLine } from '../src/launch-package.js';
import { dependencyCutoff, lineCutoff, pinLaunch, unpinnable } from '../src/launch-pin.js';
import { HOUR_MS, registrySpecs } from '../src/release-age.js';

const AT = Date.parse('2026-12-23T12:00:00Z');
const pin = (words: string, version = '1.2.3', cutoff: number | undefined = AT, move = false) => {
  const [command, ...args] = words.split(' ') as [string, ...string[]];
  const line = launchLine(command, args), specs = registrySpecs(line);
  return pinLaunch(args, line, new Map(specs.map(s => [s, version])), cutoff, move).join(' ');
};

describe('launch lines: found and pinned in the launcher’s own words', () => {
  it('npm launchers', () => {
    expect(pin('npx some-mcp')).toBe('--before=2026-12-23T12:00:00Z some-mcp@1.2.3');
    expect(pin('npx -y @scope/mcp@latest --port 1')).toBe('-y --before=2026-12-23T12:00:00Z @scope/mcp@1.2.3 --port 1');
    expect(pin('npx --yes --package=some-mcp run-it')).toBe('--yes --before=2026-12-23T12:00:00Z --package=some-mcp@1.2.3 run-it');
    expect(pin('npm exec -y -- some-mcp serve')).toBe('exec -y --before=2026-12-23T12:00:00Z -- some-mcp@1.2.3 serve');
    expect(pin('cmd /c npx -y some-mcp')).toBe('/c npx -y --before=2026-12-23T12:00:00Z some-mcp@1.2.3');
    expect(pin('cmd /d /s /c npx.cmd some-mcp')).toBe('/d /s /c npx.cmd --before=2026-12-23T12:00:00Z some-mcp@1.2.3');
  });

  it('launchers without a date option get the version only', () => {
    expect(pin('bunx some-mcp')).toBe('some-mcp@1.2.3');
    expect(pin('pnpm dlx some-mcp')).toBe('dlx some-mcp@1.2.3');
    expect(pin('pnpx some-mcp')).toBe('some-mcp@1.2.3');
    expect(pin('pipx run some-mcp')).toBe('run some-mcp==1.2.3');
  });

  it('uvx: @ for a command, == for a requirement', () => {
    expect(pin('uvx some-mcp serve')).toBe('--exclude-newer=2026-12-23T12:00:00Z some-mcp@1.2.3 serve');
    expect(pin('uvx --from some-mcp[cli] some-mcp')).toBe('--exclude-newer=2026-12-23T12:00:00Z --from some-mcp[cli]==1.2.3 some-mcp');
    expect(pin('uvx --from=some-mcp>=1 some-mcp')).toBe('--exclude-newer=2026-12-23T12:00:00Z --from=some-mcp==1.2.3 some-mcp');
    expect(pin('uv tool run some-mcp')).toBe('tool run --exclude-newer=2026-12-23T12:00:00Z some-mcp@1.2.3');
  });

  it('keeps a date the line carries, unless it is to move', () => {
    expect(pin('npx --before=2026-01-01 some-mcp')).toBe('--before=2026-01-01 some-mcp@1.2.3');
    expect(pin('npx --before=2026-01-01 some-mcp', '1.2.3', AT, true)).toBe('--before=2026-12-23T12:00:00Z some-mcp@1.2.3');
    expect(pin('uvx --exclude-newer 2026-01-01 some-mcp', '1.2.3', AT, true)).toBe('--exclude-newer 2026-12-23T12:00:00Z some-mcp@1.2.3');
    expect(lineCutoff(launchLine('npx', ['--before=2026-01-01', 'x']))).toBe(Date.parse('2026-01-01'));
    expect(lineCutoff(launchLine('uvx', ['--exclude-newer', '3 days', 'x']))).toBeUndefined();
  });

  it('says why a spec cannot be pinned', () => {
    const args = ['-y', 'mine@npm:some-mcp@^1'], line = launchLine('npx', args);
    expect(unpinnable(line.specs[0]!, args)).toBe('it is an npm alias');
    expect(() => pinLaunch(args, line, new Map([[line.specs[0]!, '1.0.0']]))).toThrow(/npm alias/);
  });

  it('holds dependencies at a date that no release published after the package can pass', () => {
    const now = AT + 72 * HOUR_MS;
    expect(dependencyCutoff(AT - 1000 * HOUR_MS, now, 72 * HOUR_MS)).toBe(AT);
    // An excluded package may be newer than the limit; the date still has to let it and its siblings through.
    expect(dependencyCutoff(now - 5 * HOUR_MS, now, 72 * HOUR_MS)).toBe(now - 4 * HOUR_MS);
    expect(dependencyCutoff(now - 1000, now, 72 * HOUR_MS)).toBe(now);
  });

  it('leaves programs that no package manager starts alone', () => {
    for (const [c, a] of [['node', ['x.js']], ['cmd', ['/c', 'server.exe']], ['docker', ['run', 'x']], ['npm', ['run', 'x']], ['cmd', []]] as Array<[string, string[]]>) {
      expect(registrySpecs(launchLine(c, a))).toEqual([]);
    }
  });
});
