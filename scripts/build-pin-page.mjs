// Build docs/landing/pin/index.html, the page that checks an MCP config without installing anything.
//
//   node scripts/build-pin-page.mjs           # write the page
//   node scripts/build-pin-page.mjs --check   # fail when the committed page is not what the sources give
//
// One file, no external script: web/pin.ts and the modules of src/ it shares with `warden-mcp protect` are bundled into
// it, and the page's own policy allows that one script by its hash. People paste configs with tokens into this page.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rolldown } from 'rolldown';

const root = join(dirname(fileURLToPath(import.meta.url)), '..'), target = join(root, 'docs/landing/pin/index.html');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

async function bundle(input, format, define = {}) {
  const build = await rolldown({ input: join(root, input), platform: format === 'iife' ? 'browser' : 'node', transform: { define }, logLevel: 'silent' });
  const { output } = await build.generate({ format, minify: format === 'iife' });
  await build.close();
  if (output.length !== 1) throw new Error(`${input} did not bundle into one file`);
  return output[0].code;
}

export async function buildPinPage() {
  const text = await bundle('web/pin-text.ts', 'esm');
  const { TEXT, LANGS } = await import(`data:text/javascript;base64,${Buffer.from(text).toString('base64')}`);
  const script = (await bundle('web/pin.ts', 'iife', { WARDEN_VERSION: JSON.stringify(version) })).trim();
  if (/<\/script|<!--/i.test(script)) throw new Error('the script would end its own tag');
  if (/\bfrom\s*["']node:|require\(/.test(script)) throw new Error('a Node module reached the page');
  const escape = s => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  const url = 'https://warden.modelmarket.dev/pin/', names = { en: 'EN', ru: 'RU', es: 'ES', fr: 'FR', zh: '中文' };
  return readFileSync(join(root, 'web/pin.html'), 'utf8')
    .replace('%ALTERNATES%', [...LANGS.map(l => `<link rel="alternate" hreflang="${l}" href="${url}?lang=${l}"/>`), `<link rel="alternate" hreflang="x-default" href="${url}"/>`].join('\n'))
    .replace('%LANG_BUTTONS%', LANGS.map(l => `<button data-lang="${l}" aria-pressed="${l === 'en'}" lang="${l}">${names[l]}</button>`).join(''))
    .replace('%VERSION%', version)
    .replace(/%([a-z]\w*)%/g, (_m, key) => { if (typeof TEXT.en[key] !== 'string') throw new Error(`no text for ${key}`); return escape(TEXT.en[key]); })
    .replace('%SCRIPT_HASH%', () => `sha256-${createHash('sha256').update(script).digest('base64')}`)
    .replace('%SCRIPT%', () => script);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const page = await buildPinPage();
  if (process.argv.includes('--check')) {
    if (readFileSync(target, 'utf8') !== page) { console.error('docs/landing/pin/index.html is out of date: node scripts/build-pin-page.mjs'); process.exit(1); }
  } else { mkdirSync(dirname(target), { recursive: true }); writeFileSync(target, page); console.log(`docs/landing/pin/index.html: ${page.length} characters`); }
}
