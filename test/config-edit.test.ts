import { describe, expect, it } from 'vitest';
import { align, findLaunches, rewriteLaunch } from '../src/config-edit.js';

const VSCODE = `{
  // the team's servers
  "servers": {
    "memory": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-memory", // keeps notes
      ],
    },
    "docs": { "type": "http", "url": "https://docs.example/mcp" },
    /* off for now */
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch"], "env": { "A": "b" }, "disabled": true }
  },
  "inputs": []
}
`;

describe('config edit: only the launch line changes', () => {
  it('finds programs wherever a client keeps them', () => {
    expect(findLaunches(VSCODE).map(({ at: _at, ...e }) => e)).toEqual([
      { key: 'memory', command: 'npx', args: ['-y', '@modelcontextprotocol/server-memory'], env: {}, disabled: false, path: ['servers', 'memory'] },
      { key: 'fetch', command: 'uvx', args: ['mcp-server-fetch'], env: { A: 'b' }, disabled: true, path: ['servers', 'fetch'] }]);
    const claude = JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['a'] } }, projects: { '/p': { mcpServers: { b: { command: 'uvx', args: ['b'] }, c: { command: 'run' } } } },
      history: [{ command: 'npx', args: ['not-a-server'] }] });
    expect(findLaunches(claude).map(e => [e.key, e.args])).toEqual([['a', ['a']], ['b', ['b']], ['c', []]]);
    // A number is passed as its text; anything that is no text at all is said, not dropped.
    expect(findLaunches('{"mcpServers":{"x":{"command":"npx","args":["p","--port",8080,true]},"y":{"command":"npx","args":["p",null]},"z":{"command":"npx","args":"p"}}}').map(e => [e.args, e.problem]))
      .toEqual([[['p', '--port', '8080', 'true'], undefined], [[], 'its "args" is not a list of texts'], [[], 'its "args" is not a list of texts']]);
  });

  it('keeps comments, trailing commas and the indent', () => {
    const [memory, fetch] = findLaunches(VSCODE) as [never, never];
    const one = rewriteLaunch(VSCODE, memory, 'npx', ['-y', '--before=2026-12-23T12:00:00Z', '@modelcontextprotocol/server-memory@2.2.4']);
    expect(one).toBe(VSCODE.replace('"@modelcontextprotocol/server-memory",', '"--before=2026-12-23T12:00:00Z",\n        "@modelcontextprotocol/server-memory@2.2.4",'));
    const two = rewriteLaunch(VSCODE, fetch, 'uvx', ['--exclude-newer=2026-12-23T12:00:00Z', 'mcp-server-fetch@2026.12.18']);
    expect(two).toBe(VSCODE.replace('["mcp-server-fetch"]', '["--exclude-newer=2026-12-23T12:00:00Z", "mcp-server-fetch@2026.12.18"]'));
  });

  it('goes back to the same bytes', () => {
    for (const [i, args] of [[0, ['-y', '--before=X', 'p@1']], [1, ['--exclude-newer=X', 'p@1']], [1, ['a', 'b', 'c', 'd']], [0, ['one']]] as Array<[number, string[]]>) {
      const entry = findLaunches(VSCODE)[i]!;
      const changed = rewriteLaunch(VSCODE, entry, 'node', args);
      const back = rewriteLaunch(changed, findLaunches(changed)[i]!, entry.command, entry.args);
      expect(findLaunches(back)[i]).toMatchObject({ command: entry.command, args: entry.args });
      if (args.length > 1) expect(back).toBe(VSCODE);
      expect(changed.includes("// the team's servers") && changed.includes('/* off for now */')).toBe(true);
    }
  });

  it('keeps every comment when a line gets longer or shorter, and a number as it was', () => {
    const text = '{"mcpServers":{"a":{"command":"npx","args":[\n  // why\n  "-y", // quiet\n  "pkg", /* one */\n  "--port", 80, // web\n]}}}';
    const [e] = findLaunches(text);
    const longer = rewriteLaunch(text, e!, 'npx', ['-y', 'w@1', 'wrap', '--', 'npx', '-y', '--before=X', 'pkg@1', '--port', '80']);
    expect(longer).toBe(text.replace('"npx"', '"npx"').replace('  "-y",', '  "-y",\n  "w@1",\n  "wrap",\n  "--",\n  "npx",\n  "-y",').replace('"pkg"', '"--before=X",\n  "pkg@1"'));
    expect(rewriteLaunch(longer, findLaunches(longer)[0]!, 'npx', e!.args)).toBe(text);
    expect(align(['-y', 'p', 'x'], ['-y', 'w', '-y', 'p@1', 'x'])).toEqual([2, undefined, 4]);
  });

  it('tells two servers of one name apart by where they stand', () => {
    const text = '{"projects":{"/a":{"mcpServers":{"s":{"command":"npx","args":["p"]}}},"/b":{"mcpServers":{"s":{"command":"npx","args":["p"]}}}}}';
    const [, b] = findLaunches(text);
    expect(rewriteLaunch(text, b!, 'npx', ['p@1'])).toBe('{"projects":{"/a":{"mcpServers":{"s":{"command":"npx","args":["p"]}}},"/b":{"mcpServers":{"s":{"command":"npx","args":["p@1"]}}}}}');
  });

  it('reads escapes, a byte order mark and a string that looks like a comment', () => {
    const text = '\ufeff{"mcpServers":{"a\\u0062":{"command":"C:\\\\npx.cmd","args":["//x","/* y */","p"]}}}';
    const [e] = findLaunches(text);
    expect(e).toMatchObject({ key: 'ab', command: 'C:\\npx.cmd', args: ['//x', '/* y */', 'p'] });
    expect(rewriteLaunch(text, e!, e!.command, ['//x', '/* y */', 'p@1'])).toBe(text.replace('"p"', '"p@1"'));
  });

  it('refuses text that is not JSON and says where', () => {
    expect(() => findLaunches('{\n "mcpServers": {\n  "a" 1 }}')).toThrow(/expected : at line 3/);
    expect(() => findLaunches('{"a": "x')).toThrow(/unclosed string/);
    expect(() => findLaunches('{} {}')).toThrow(/after the end/);
    expect(() => findLaunches('[' .repeat(500))).toThrow(/nested/);
  });
});
