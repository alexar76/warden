import { expect, it } from 'vitest';
import { findLaunches, rewriteLaunch } from '../src/config-edit.js';

it('random argument lists, comments and line breaks: what is written reads back, and wrapping can be undone to the byte', () => {
  let seed = 7;
  const rnd = (n: number) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  const words = ['-y', 'npx', 'pkg', 'pkg@1', '--', 'wrap', '--before=X', '80', 'a', 'b'], pick = (n: number) => Array.from({ length: rnd(n) }, () => words[rnd(words.length)]!);
  for (let n = 0; n < 1500; n++) {
    const args = pick(7), next = pick(10), lines = rnd(2) === 1;
    const body = args.map((a, i) => JSON.stringify(a) + (i + 1 < args.length || rnd(2) ? ',' : '') + (lines ? (rnd(2) ? ` // c${i}` : '') : rnd(3) ? '' : ` /* c${i} */`)).join(lines ? '\n    ' : ' ');
    const text = `{"mcpServers":{"k":{"args":[${lines ? '\n    ' : ''}${body}${lines ? '\n  ' : ''}],"command":"npx"}}}`;
    const read = (t: string) => findLaunches(t)[0]!, write = (t: string, to: string[]) => rewriteLaunch(t, read(t), 'npx', to);
    expect(read(text).args).toEqual(args);
    const there = write(text, next);
    expect(read(there).args).toEqual(next);
    expect(read(write(there, args)).args).toEqual(args);
    if (args.length) expect(write(write(text, ['-y', '@aimarket/warden@1', 'wrap', '--id', 'x', '--', 'npx', ...args]), args)).toBe(text);
  }
});
