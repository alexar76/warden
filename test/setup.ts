import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'vitest';
const dir = mkdtempSync(join(tmpdir(), 'warden-test-state-'));
process.env.WARDEN_STATE_DIR = dir;
// No test asks npm, PyPI or HISTOR: a test of those lookups passes its own fetch.
process.env.WARDEN_OFFLINE = '1';
afterAll(() => rmSync(dir, { recursive: true, force: true }));
