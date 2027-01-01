// Dev-only: turns LLM-drafted candidates into a reviewed world corpus.
// Runs on the operator machine, never inside the honeypot container
// (tools/ is excluded from the image via .dockerignore). The runtime
// honeypot consumes only the promoted corpus, deterministically.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { summary, validate } from './validate.mjs';

const PROMPT = `You generate fictional content for a honeypot world. Invent everything: no real companies, brands, people, domains or secrets.

Return ONLY a JSON object with this shape:
{
  "company": {"name": string, "industry": string, "domain": string ending in .test},
  "letters": [{"id": slug, "subject": string, "from": email@companydomain, "body": string >= 80 chars}],
  "baitDocs": [{"id": slug, "title": string, "kind": string, "body": string >= 40 chars}],
  "dbTables": [{"name": snake_case, "columns": [snake_case, ...]}],
  "weakPasswords": [common weak decoy passwords],
  "serviceVersions": {"ssh": string, "mysql": string, "postgresql": string, "redis": string, "smb": string, "smtp": string}
}

Letter bodies may use {{slot}} placeholders (lowercase snake_case). Write varied,
plausible operational text: handover notes, schedules, maintenance warnings.
No real brands. No private keys. JSON only.`;

function args() {
  const out = { llm: false, out: 'tools/gen-world/world-corpus.json', input: null };
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--llm') out.llm = true;
    else if (argv[i] === '--out') out.out = argv[++i];
    else if (argv[i] === '--input') out.input = argv[++i];
    else if (!out.input) out.input = argv[i];
    else throw new Error(`unexpected argument: ${argv[i]}`);
  }
  return out;
}

async function draftWithLlm() {
  const { GENWORLD_LLM_URL: url, GENWORLD_LLM_KEY: key, GENWORLD_LLM_MODEL: model } = process.env;
  if (!url || !key || !model) {
    throw new Error('Set GENWORLD_LLM_URL, GENWORLD_LLM_KEY and GENWORLD_LLM_MODEL (any OpenAI-compatible endpoint), or generate candidates with any LLM and pass --input <file>');
  }
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    body: JSON.stringify({
      model,
      messages: [{ role: 'user', content: PROMPT }],
      response_format: { type: 'json_object' },
    }),
  });
  if (!res.ok) throw new Error(`LLM endpoint answered HTTP ${res.status}`);
  const text = res.json ? (await res.json()).choices?.[0]?.message?.content : null;
  if (!text) throw new Error('LLM endpoint returned no message content');
  return JSON.parse(text.replace(/```(?:json)?|```/g, '').trim());
}

async function main() {
  const opt = args();
  const bundle = opt.llm ? await draftWithLlm() : JSON.parse(readFileSync(opt.input || '', 'utf8'));
  const errors = validate(bundle);
  if (errors.length) {
    console.error(`INVALID (${errors.length} errors), nothing written:`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  mkdirSync(dirname(opt.out), { recursive: true });
  writeFileSync(opt.out, `${JSON.stringify(bundle, null, 2)}\n`);
  console.log(`Wrote ${opt.out}: ${summary(bundle)}`);
  console.log('Review it by hand, then promote it to src/content/world-corpus.json (wiring into world.js is phase 4).');
}

main().catch((e) => { console.error(`gen-world: ${e.message}`); process.exit(1); });
