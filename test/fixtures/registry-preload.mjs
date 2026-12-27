// Loaded with --import before the CLI: npm and PyPI answer from WARDEN_FIXTURE_REGISTRY, a JSON file of url -> document.
// Every address asked for is written beside it, one per line.
import { appendFileSync, readFileSync } from 'node:fs';
const file = process.env.WARDEN_FIXTURE_REGISTRY;
globalThis.fetch = async (input) => {
  const url = String(input), doc = JSON.parse(readFileSync(file, 'utf8'))[url];
  appendFileSync(`${file}.asked`, url + '\n');
  return doc ? new Response(JSON.stringify(doc)) : new Response('{}', { status: 404 });
};
