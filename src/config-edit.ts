/**
 * Change a launch line inside a client's config file and nothing else.
 *
 * These files belong to people: JSON with comments and trailing commas in VS Code, a long state file in Claude Code
 * (`~/.claude.json`). Parsing one and writing it back would drop the comments and reformat the rest, so the text is
 * edited in place: this module finds where each `args` array and `command` string stands and replaces only the elements
 * that differ.
 *
 * No Node imports: the page at docs/landing/pin loads this file in a browser.
 */
interface Span { start: number; end: number }
interface StringNode extends Span { kind: 'string'; value: string }
interface ArrayNode extends Span { kind: 'array'; items: Node[] }
interface ObjectNode extends Span { kind: 'object'; entries: Map<string, Node> }
interface OtherNode extends Span { kind: 'other'; value: unknown }
type Node = StringNode | ArrayNode | ObjectNode | OtherNode;

/** One server entry that a client starts as a program. */
export interface LaunchEntry {
  key: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  /** The entry is switched off in the client (`disabled: true`). */
  disabled: boolean;
  /** The keys that lead to the entry: two projects in one file may each have a server of this name. */
  path: string[];
  /** Why the launch line cannot be read; *args* is empty then. */
  problem?: string;
  /** Where the entry stands, for {@link rewriteLaunch}. */
  at: { command: Span; args?: ArrayNode; entry: ObjectNode };
}

/** JSON with `//` and block comments and trailing commas. Throws a SyntaxError with the position. */
function parse(text: string): Node {
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  const fail = (what: string): never => { throw new SyntaxError(`${what} at line ${text.slice(0, i).split('\n').length}`); };
  const space = () => {
    for (;;) {
      while (/\s/.test(text[i] ?? '')) i++;
      if (text.startsWith('//', i)) { while (i < text.length && text[i] !== '\n') i++; continue; }
      if (text.startsWith('/*', i)) { const end = text.indexOf('*/', i + 2); if (end < 0) fail('unclosed comment'); i = end + 2; continue; }
      return;
    }
  };
  const string = (): StringNode => {
    const start = i;
    for (i++; text[i] !== '"'; i++) { if (i >= text.length) fail('unclosed string'); if (text[i] === '\\') i++; }
    i++;
    try { return { kind: 'string', start, end: i, value: JSON.parse(text.slice(start, i)) as string }; }
    catch { return fail('bad string'); }
  };
  const value = (depth: number): Node => {
    if (depth > 200) fail('too deeply nested');
    space();
    const start = i, c = text[i];
    if (c === '"') return string();
    if (c === '[') {
      const items: Node[] = [];
      for (i++, space(); text[i] !== ']'; space()) {
        items.push(value(depth + 1)); space();
        if (text[i] === ',') i++; else if (text[i] !== ']') fail('expected , or ]');
      }
      return { kind: 'array', start, end: ++i, items };
    }
    if (c === '{') {
      const entries = new Map<string, Node>();
      for (i++, space(); text[i] !== '}'; space()) {
        if (text[i] !== '"') fail('expected a key');
        const key = string().value;
        space(); if (text[i] !== ':') fail('expected :'); i++;
        entries.set(key, value(depth + 1)); space();
        if (text[i] === ',') i++; else if (text[i] !== '}') fail('expected , or }');
      }
      return { kind: 'object', start, end: ++i, entries };
    }
    const word = /^[-+.\w]+/.exec(text.slice(i, i + 64))?.[0] ?? '';
    i += word.length;
    try { return { kind: 'other', start, end: i, value: JSON.parse(word) as unknown }; }
    catch { return fail('unexpected character'); }
  };
  const root = value(0);
  space();
  if (i < text.length) fail('unexpected text after the end');
  return root;
}

/** The members the known clients keep their servers under. */
const CONTAINERS = new Set(['mcpServers', 'servers', 'context_servers']);

/** The arguments as the client passes them: a number or a boolean becomes its text. */
const strings = (node: Node | undefined): string[] | undefined =>
  node?.kind === 'array' && node.items.every(n => n.kind === 'string' || (n.kind === 'other' && n.value !== null)) ? node.items.map(n => String((n as StringNode | OtherNode).value)) : undefined;

/** Every program a config file starts, wherever in the file its container stands. Throws on text that is not JSON. */
export function findLaunches(text: string): LaunchEntry[] {
  const out: LaunchEntry[] = [];
  const entry = (key: string, node: Node, path: string[]) => {
    if (node.kind !== 'object') return;
    const command = node.entries.get('command'), args = node.entries.get('args');
    if (command?.kind !== 'string' || !command.value) return;
    const list = args === undefined ? [] : strings(args);
    const env = node.entries.get('env'), off = node.entries.get('disabled');
    out.push({ key, command: command.value, args: list ?? [], disabled: off?.kind === 'other' && off.value === true, path,
      ...(list ? {} : { problem: 'its "args" is not a list of texts' }),
      env: env?.kind === 'object' ? Object.fromEntries([...env.entries].flatMap(([k, v]) => v.kind === 'string' || (v.kind === 'other' && v.value !== null) ? [[k, String(v.value)]] : [])) : {},
      at: { command, entry: node, ...(list && args ? { args: args as ArrayNode } : {}) } });
  };
  const walk = (node: Node, path: string[]) => {
    if (node.kind === 'array') { node.items.forEach((n, i) => walk(n, [...path, String(i)])); return; }
    if (node.kind !== 'object') return;
    for (const [key, child] of node.entries) {
      const here = [...path, key];
      if (CONTAINERS.has(key) && child.kind === 'object') for (const [name, server] of child.entries) entry(name, server, [...here, name]);
      else walk(child, here);
    }
  };
  walk(parse(text), []);
  return out;
}

/**
 * Which element of *next* each element of *now* is, as few changes as possible (longest common subsequence); undefined
 * for one that is gone. Equal elements are matched from the end, where a launch line has its package.
 */
export function align(now: readonly string[], next: readonly string[]): Array<number | undefined> {
  const best = Array.from({ length: now.length + 1 }, () => new Array<number>(next.length + 1).fill(0));
  for (let i = 1; i <= now.length; i++) for (let j = 1; j <= next.length; j++) best[i]![j] = now[i - 1] === next[j - 1] ? best[i - 1]![j - 1]! + 1 : Math.max(best[i - 1]![j]!, best[i]![j - 1]!);
  const out = new Array<number | undefined>(now.length).fill(undefined);
  // Backwards to the nearest pair that is part of a longest match: the way there and the way back find the same pairs.
  search: for (let i = now.length, j = next.length; best[i]![j]! > 0;) {
    for (let d = 0; d <= i + j; d++) for (let di = Math.max(0, d - j + 1); di <= d && di < i; di++) {
      const a = i - 1 - di, b = j - 1 - (d - di);
      if (now[a] === next[b] && best[a + 1]![b + 1] === best[i]![j]) { out[a] = b; i = a; j = b; continue search; }
    }
    break;
  }
  return out;
}

interface Edit extends Span { text: string }

/** Edits that turn the array at *node* into *next*, touching only the elements that differ: comments stay where they are. */
function arrayEdits(text: string, node: ArrayNode, next: readonly string[]): Edit[] {
  const now = strings(node)!, items = node.items, json = (v: string) => JSON.stringify(v);
  if (!next.length) return items.length ? [{ start: node.start, end: node.end, text: '[]' }] : [];
  if (!items.length) return [{ start: node.start + 1, end: node.start + 1, text: next.map(json).join(', ') }];
  const between = items.slice(1).map((n, i) => text.slice(items[i]!.end, n.start)), before = text.slice(node.start + 1, items[0]!.start);
  /** What stands between two elements here: `, ` or a line break with this file's indent. */
  const newline = between.length ? between.map(t => /\r?\n[ \t]*$/.exec(t)?.[0]).find(Boolean) : /\r?\n[ \t]*$/.exec(before)?.[0];
  const separator = newline ? `,${newline}` : between.find(t => /^\s*,\s*$/.test(t)) ?? ', ';
  const to = align(now, next), edits: Edit[] = [];
  // Between two elements that stay, the last ones on both sides replace each other; the rest is new or gone.
  for (let i = 0, j = 0; i <= items.length; i++, j++) {
    let end = i;
    while (end < items.length && to[end] === undefined) end++;
    const until = end < items.length ? to[end]! : next.length, gone = end - i, fresh = until - j, both = Math.min(gone, fresh);
    for (let k = 1; k <= both; k++) edits.push({ start: items[end - k]!.start, end: items[end - k]!.end, text: json(next[until - k]!) });
    if (fresh > both) {
      const added = next.slice(j, until - both).map(json), at = end - both;
      edits.push(at < items.length ? { start: items[at]!.start, end: items[at]!.start, text: added.map(v => v + separator).join('') }
        : { start: items[at - 1]!.end, end: items[at - 1]!.end, text: added.map(v => separator + v).join('') });
    } else if (gone > both) {
      const stop = end - both;
      edits.push(stop < items.length ? { start: items[i]!.start, end: items[stop]!.start, text: '' } : { start: items[i - 1]!.end, end: items[stop - 1]!.end, text: '' });
    }
    i = end; j = until;
  }
  return edits;
}

/**
 * *text* with this entry started as *command* and *args*. The result is read again and compared: if anything but this
 * entry's launch line would change, or the new line does not read back, it throws and the caller writes nothing.
 */
export function rewriteLaunch(text: string, entry: LaunchEntry, command: string, args: readonly string[]): string {
  const edits: Edit[] = [];
  if (command !== entry.command) edits.push({ ...entry.at.command, text: JSON.stringify(command) });
  if (entry.at.args) edits.push(...arrayEdits(text, entry.at.args, args));
  else if (args.length) edits.push({ start: entry.at.command.end, end: entry.at.command.end, text: `, "args": [${args.map(v => JSON.stringify(v)).join(', ')}]` });
  let out = text;
  // From the end, so that the earlier positions stay valid; an insertion goes in after a replacement at the same place.
  for (const e of edits.sort((a, b) => b.start - a.start || b.end - a.end)) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  const where = JSON.stringify(entry.path), after = findLaunches(out).find(e => JSON.stringify(e.path) === where);
  if (!after || after.command !== command || JSON.stringify(after.args) !== JSON.stringify(args)
    || shape(out, after) !== shape(text, entry)) throw new Error(`the launch line of ${entry.key} could not be edited in place`);
  return out;
}

/** The file's text without this entry's launch line: equal before and after an edit. */
function shape(text: string, entry: LaunchEntry): string {
  const cut = [entry.at.command, ...(entry.at.args ? [entry.at.args] : [])].map(({ start, end }) => ({ start, end })).sort((a, b) => b.start - a.start);
  let out = text;
  for (const { start, end } of cut) out = out.slice(0, start) + out.slice(end);
  return entry.at.args ? out : out.replace(/, "args": $/m, '');
}
