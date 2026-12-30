import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const root = join(__dirname, '..');
const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;

// Exercise the real entry points without a registry, a daemon or a persistent deployment.
it.each(['live-check', 'turnkey-check', 'local-deploy'])('Open WebUI %s requires an exact published release', (script) => {
  const dir = mkdtempSync(join(tmpdir(), 'warden-release-'));
  try {
    const env = { ...process.env, PATH: dir + ':' + process.env.PATH, TMPDIR: dir, WARDEN_OWUI_DIR: join(dir, 'stack') };
    writeFileSync(join(dir, 'npm'), '#!/bin/sh\nprintf "%s\\n" "$@" >&2\nexit 42\n', { mode: 0o755 });
    writeFileSync(join(dir, 'docker'), '#!/bin/sh\ntouch "$TMPDIR/docker-called"\nexit 1\n', { mode: 0o755 });
    const run = (...args: string[]) => spawnSync('bash', [`scripts/openwebui-${script}.sh`, ...args],
      { cwd: root, env, encoding: 'utf8' });

    for (const [wanted, ...args] of [[version], ['1.2.3', '--warden-version', '1.2.3']]) {
      const result = run(...args);
      expect(result.status, result.stderr).toBe(42);
      expect(result.stderr.split('\n')).toEqual(expect.arrayContaining([
        'pack', '--ignore-scripts', '--registry=https://registry.npmjs.org', `@aimarket/warden@${wanted}`,
      ]));
    }
    for (const invalid of ['latest', '../local.tgz', '^1.2.3']) {
      expect(run('--warden-version', invalid).status).toBe(2);
    }
    expect(existsSync(env.WARDEN_OWUI_DIR)).toBe(false);
    expect(existsSync(join(dir, 'docker-called'))).toBe(false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
