/// <reference lib="dom" />
/// <reference lib="dom.iterable" />
import { MalwareIndex } from '../src/malware-match.js';
import type { PlanNote } from '../src/protect-plan.js';
import { checkText, type PinResult, type PinRow } from './pin-core.js';
import { LANGS, TEXT, type Lang, type Said } from './pin-text.js';

declare const WARDEN_VERSION: string;
const LIST_URL = 'https://histor.modelmarket.dev/datasets/malware/warden-malware-list.gz';
const EXAMPLE = `{
  "mcpServers": {
    "memory": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-memory"]
    },
    "fetch": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    },
    "devtools": {
      "command": "npx",
      "args": ["-y", "chrome-devtools-mcp@latest"]
    }
  }
}`;

const el = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const make = (tag: string, className: string, text?: string) => { const n = document.createElement(tag); n.className = className; if (text !== undefined) n.textContent = text; return n; };
let lang: Lang = 'en';
let last: { result?: PinResult; list?: MalwareIndex; error?: string } = {};

function age(iso: string | undefined): string {
  if (!iso) return '?';
  const minutes = Math.max(0, (Date.now() - Date.parse(iso)) / 60_000);
  const [n, unit] = minutes < 60 ? [minutes, 'minute'] : minutes < 48 * 60 ? [minutes / 60, 'hour'] : [minutes / 1440, 'day'];
  return new Intl.NumberFormat(lang, { style: 'unit', unit, unitDisplay: 'long', maximumFractionDigits: 0 }).format(Math.floor(n));
}
const day = (iso: string | undefined) => iso ? new Intl.DateTimeFormat(lang, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(iso)).replace(/ г\.$/, ' года') : '?';
const fill = (text: string, values: Record<string, string>) => text.replace(/\{(\w+)\}/g, (_m, k: string) => values[k] ?? '');

/** Why a line was not checked, where the page has words of its own for it; the rest is said in the words of the check. */
const reason = (detail = ''): Said => detail === 'a private registry' ? 'elsewhere' : /git repository/.test(detail) ? 'remote' : /does not know \(/.test(detail) ? 'option' : /^a shell command/.test(detail) ? 'shell' : 'not-checked';

function sentence(n: PlanNote): string {
  const code = (n.code === 'exact' && n.newer ? 'exact-newer' : n.code === 'private' && n.detail ? 'elsewhere' : n.code === 'not-checked' ? reason(n.detail) : n.code) as Said;
  return fill(TEXT[lang].said[code] ?? n.code, { name: (n.package ?? '').replace(/^(npm|pypi):/, ''), v: n.version ?? '', was: n.instead ?? '', age: age(n.publishedAt), wasAge: age(n.insteadPublishedAt),
    newer: n.newer ?? '', date: day(n.date ?? n.readyAt), id: n.detail ?? '', detail: n.detail ?? '', option: /\((-[^)]*)\)/.exec(n.detail ?? '')?.[1] ?? '' });
}

/** Loaded on the first check and kept while the page is open. */
let list: Promise<MalwareIndex | undefined> | undefined;
async function malwareList(): Promise<MalwareIndex | undefined> {
  try {
    const res = await fetch(LIST_URL, { credentials: 'omit' });
    if (!res.ok || !res.body) return undefined;
    const text = await new Response(res.body.pipeThrough(new DecompressionStream('gzip'))).text();
    return new MalwareIndex(text.slice(text.indexOf('\n') + 1)); // the first line is the signed header
  } catch { return undefined; }
}

function showRow(row: PinRow): HTMLElement {
  const box = make('li', `row ${row.verdict}`), head = make('div', 'rowhead');
  head.append(make('span', 'pill', TEXT[lang].verdict[row.verdict]), make('span', 'key', row.key));
  box.append(head);
  if (row.warden) box.append(make('p', '', TEXT[lang].said.warden));
  for (const n of row.notes) box.append(make('p', '', sentence(n)));
  return box;
}

function show(): void {
  const t = TEXT[lang], { result, error } = last, message = el('message');
  message.textContent = error ? fill(t.broken, { error }) : result?.kind === 'toml' ? t.toml : result && !result.rows.length ? t.none : '';
  el('result').hidden = !result?.rows.length;
  if (!result?.rows.length) return;
  el('rows').replaceChildren(...result.rows.map(showRow));
  const date = last.list?.sources.map(s => new Date(s.date).toISOString()).sort().pop();
  el('listline').textContent = last.list ? fill(t.list, { date: day(date), n: new Intl.NumberFormat(lang).format(last.list.size) }) : t.noList;
  const changed = result.rows.some(r => r.verdict === 'change'), before = new Set(el<HTMLTextAreaElement>('config').value.split(/\r?\n/));
  el('nothing').hidden = changed;
  el('outbox').hidden = !changed;
  // Lines that were not in the pasted text are marked, so that a person sees what changed before copying.
  el('output').replaceChildren(...result.output.split('\n').flatMap((line, i) => [...(i ? ['\n'] : []), before.has(line) ? line : make('mark', '', line)]));
  el('restart').hidden = result.kind !== 'config';
}

async function check(): Promise<void> {
  const button = el<HTMLButtonElement>('check'), text = el<HTMLTextAreaElement>('config').value;
  if (!text.trim()) { el('config').focus(); return; }
  button.disabled = true; button.textContent = TEXT[lang].checking;
  try {
    const index = await (list ??= malwareList());
    if (!index) list = undefined;
    const days = Number(el<HTMLInputElement>('days').value);
    last = { list: index, result: await checkText(text, { minAgeMs: (Number.isFinite(days) && days > 0 ? days : 3) * 86_400_000, dependencies: el<HTMLInputElement>('deps').checked,
      skip: el<HTMLInputElement>('skip').value.split(/[\s,]+/).filter(Boolean), list: index }) };
  } catch (err) { last = { error: err instanceof Error ? err.message : String(err) }; }
  button.disabled = false; button.textContent = TEXT[lang].check;
  show();
}

/** The command is shown once npm serves a release that has it. */
async function offerCommand(): Promise<void> {
  try {
    const res = await fetch(`https://registry.npmjs.org/@aimarket%2fwarden/${WARDEN_VERSION}`, { credentials: 'omit' });
    el('cli').hidden = !res.ok;
  } catch { /* the page works without it */ }
}

function setLang(next: string, keep: boolean): void {
  lang = (LANGS as readonly string[]).includes(next) ? next as Lang : 'en';
  const t = TEXT[lang] as unknown as Record<string, string>;
  document.documentElement.lang = lang;
  document.title = `${t.title} · WARDEN`;
  document.querySelectorAll<HTMLElement>('[data-t]').forEach(n => { n.textContent = t[n.dataset.t!]!; });
  document.querySelectorAll<HTMLButtonElement>('[data-lang]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
  if (keep) try { localStorage.setItem('warden-lang', lang); } catch { /* private window */ }
  show();
}

document.querySelectorAll<HTMLButtonElement>('[data-lang]').forEach(b => b.addEventListener('click', () => setLang(b.dataset.lang!, true)));
el('check').addEventListener('click', () => { void check().then(offerCommand); });
el('example').addEventListener('click', () => { el<HTMLTextAreaElement>('config').value = EXAMPLE; void check().then(offerCommand); });
el('config').addEventListener('keydown', e => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) void check(); });
el('copy').addEventListener('click', () => {
  void navigator.clipboard.writeText(last.result?.output ?? '').then(() => { el('copy').textContent = TEXT[lang].copied; setTimeout(() => { el('copy').textContent = TEXT[lang].copy; }, 1600); });
});
let first = new URLSearchParams(location.search).get('lang');
if (!first) try { first = localStorage.getItem('warden-lang'); } catch { /* private window */ }
setLang(first ?? navigator.language.slice(0, 2), false);
