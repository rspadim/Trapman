// Validates a world-content bundle produced with LLM assistance.
// The honeypot runtime never imports this file; it only gates what may be
// promoted into src/content/ after human review.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const BRANDS = [
  'microsoft', 'google', 'amazon', 'apple', 'oracle', 'cisco', 'vmware',
  'samsung', 'netflix', 'huawei', 'salesforce', 'adobe', 'intel', 'ibm',
];
const FICTIONAL_TLD = /\.(test|example|localhost|invalid|local)$/;
const SLUG = /^[a-z0-9-]+$/;
const SNAKE = /^[a-z][a-z0-9_]*$/;
const MAX_BYTES = 256 * 1024;

function walk(value, path, out, depth = 0) {
  if (depth > 100) throw new Error('nesting too deep');
  if (typeof value === 'string') out.push([path, value]);
  else if (Array.isArray(value)) value.forEach((v, i) => walk(v, `${path}[${i}]`, out, depth + 1));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) walk(v, `${path}.${k}`, out, depth + 1);
}

function walkKeys(value, path, out, depth = 0) {
  if (depth > 100) throw new Error('nesting too deep');
  if (Array.isArray(value)) value.forEach((v, i) => walkKeys(v, `${path}[${i}]`, out, depth + 1));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) { out.push([path, k]); walkKeys(v, `${path}.${k}`, out, depth + 1); }
}

// Fold confusables before brand/secret scans: NFKC + zero-width removal +
// numeric entity decoding, so "Micro\u200bsoft" or "&#77;icrosoft" still hit.
function scanText(text) {
  return text.normalize('NFKC').replace(/[\u200B-\uFEFF]/g, '')
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16) || 63))
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n) || 63));
}

function checkSlots(text, path, errors) {
  const opens = (text.match(/\{\{/g) || []).length;
  const tokens = text.match(/\{\{[^}]*\}\}/g) || [];
  if (opens !== tokens.length) errors.push(`${path}: unbalanced {{ }} slots`);
  for (const t of tokens) if (!/^\{\{[a-z][a-z0-9_]*\}\}$/.test(t)) errors.push(`${path}: bad slot ${t}`);
}

function checkTexts(items, kind, minBody, errors) {
  const seen = new Set();
  items.forEach((item, i) => {
    const at = `${kind}[${i}]`;
    if (!item || typeof item !== 'object') { errors.push(`${at}: not an object`); return; }
    if (!SLUG.test(item.id || '')) errors.push(`${at}.id: must be a slug like handover-1`);
    else if (seen.has(item.id)) errors.push(`${at}.id: duplicate id ${item.id}`);
    seen.add(item.id);
    const head = kind === 'letters' ? item.subject : item.title;
    if (typeof head !== 'string' || head.length < 3 || head.length > 200) errors.push(`${at}: missing or oversized subject/title`);
    if (typeof item.body !== 'string' || item.body.length < minBody) errors.push(`${at}.body: must be at least ${minBody} characters`);
    if (typeof item.body === 'string') checkSlots(item.body, `${at}.body`, errors);
    if (kind === 'baitDocs' && (typeof item.kind !== 'string' || !item.kind)) errors.push(`${at}.kind: missing`);
    if (item.from !== undefined && (typeof item.from !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(item.from))) errors.push(`${at}.from: must be an email address`);
  });
}

export function validate(bundle) {
  const errors = [];
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) return ['bundle: must be a JSON object'];
  if (Buffer.byteLength(JSON.stringify(bundle), 'utf8') > MAX_BYTES) errors.push(`bundle: larger than ${MAX_BYTES} bytes`);

  const company = bundle.company || {};
  if (typeof company.name !== 'string' || company.name.length < 3) errors.push('company.name: missing');
  if (typeof company.industry !== 'string' || !company.industry) errors.push('company.industry: missing');
  const domain = typeof company.domain === 'string' ? company.domain.toLowerCase() : '';
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) errors.push('company.domain: must be a domain name');
  else if (!FICTIONAL_TLD.test(domain)) errors.push('company.domain: must use a fictional TLD (.test, .example, .localhost, .invalid, .local)');

  const strings = [];
  const keys = [];
  try {
    walk(bundle, 'bundle', strings);
    walkKeys(bundle, 'bundle', keys);
  } catch { errors.push('bundle: nesting too deep'); return errors; }
  for (const [p, k] of keys) strings.push([`${p} (key)`, k]);
  const brandRes = BRANDS.map((b) => [b, new RegExp(`\\b${b}\\b`, 'i')]);
  for (const [path, text] of strings) {
    const scanned = scanText(text);
    for (const [brand, re] of brandRes) if (re.test(scanned)) errors.push(`${path}: real brand "${brand}" is not allowed`);
    if (/BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY/.test(scanned) || /\bAKIA[0-9A-Z]{16}\b/.test(scanned)
      || /\bghp_[A-Za-z0-9]{20,}/.test(scanned) || /\bxox[baprs]-[A-Za-z0-9-]{10,}/.test(scanned)) errors.push(`${path}: looks like a real secret`);
    for (const m of text.matchAll(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/gi)) {
      const host = m[1].toLowerCase();
      if (domain && host !== domain && !host.endsWith(`.${domain}`)) errors.push(`${path}: email domain ${host} is not the fictional company domain`);
    }
  }

  if (!Array.isArray(bundle.letters) || !bundle.letters.length) errors.push('letters: at least one letter is required');
  else checkTexts(bundle.letters, 'letters', 80, errors);
  if (!Array.isArray(bundle.baitDocs) || !bundle.baitDocs.length) errors.push('baitDocs: at least one document is required');
  else checkTexts(bundle.baitDocs, 'baitDocs', 40, errors);

  if (!Array.isArray(bundle.dbTables) || !bundle.dbTables.length) errors.push('dbTables: at least one table is required');
  else {
    const names = new Set();
    bundle.dbTables.forEach((t, i) => {
      if (!SNAKE.test(t?.name || '')) errors.push(`dbTables[${i}].name: must be snake_case`);
      else if (names.has(t.name)) errors.push(`dbTables[${i}].name: duplicate ${t.name}`);
      names.add(t?.name);
      const cols = t?.columns;
      if (!Array.isArray(cols) || !cols.length || cols.some((c) => typeof c !== 'string' || !SNAKE.test(c))) errors.push(`dbTables[${i}].columns: must be snake_case names`);
      else if (new Set(cols).size !== cols.length) errors.push(`dbTables[${i}].columns: duplicates`);
    });
  }

  if (bundle.shares !== undefined) {
    if (!Array.isArray(bundle.shares)) errors.push('shares: must be an array');
    else bundle.shares.forEach((s, i) => {
      if (!s || typeof s !== 'object' || typeof s.name !== 'string' || !s.name || !Array.isArray(s.files) || s.files.some((f) => typeof f !== 'string')) {
        errors.push(`shares[${i}]: needs a name and files[] strings`);
      }
    });
  }

  if (bundle.archives !== undefined) {
    if (!Array.isArray(bundle.archives)) errors.push('archives: must be an array');
    else bundle.archives.forEach((a, i) => {
      const at = `archives[${i}]`;
      if (!a || typeof a !== 'object') { errors.push(`${at}: not an object`); return; }
      if (!/\.(zip|xlsx)$/i.test(a.filename || '')) errors.push(`${at}.filename: must end in .zip or .xlsx`);
      if (!['sealed', 'hinted'].includes(a.tier)) errors.push(`${at}.tier: must be sealed or hinted`);
      if (a.tier === 'hinted') {
        if (typeof a.passwordPattern !== 'string' || !a.passwordPattern) errors.push(`${at}.passwordPattern: required for hinted archives`);
        else checkSlots(a.passwordPattern, `${at}.passwordPattern`, errors);
        if (typeof a.hintText !== 'string' || a.hintText.length < 10) errors.push(`${at}.hintText: required (>= 10 chars) for hinted archives`);
      }
      if (a.hintIn !== undefined && typeof a.hintIn !== 'string') errors.push(`${at}.hintIn: must be a string`);
    });
  }

  if (bundle.weakPasswords !== undefined) {
    if (!Array.isArray(bundle.weakPasswords)) errors.push('weakPasswords: must be an array');
    else {
      const seen = new Set();
      for (const p of bundle.weakPasswords) {
        if (typeof p !== 'string' || p.length < 4 || p.length > 64) errors.push('weakPasswords: each entry must be 4-64 characters');
        else if (seen.has(p)) errors.push(`weakPasswords: duplicate "${p}"`);
        seen.add(p);
      }
    }
  }

  if (bundle.serviceVersions !== undefined) {
    if (!bundle.serviceVersions || typeof bundle.serviceVersions !== 'object') errors.push('serviceVersions: must be an object');
    else for (const [k, v] of Object.entries(bundle.serviceVersions)) {
      if (!SLUG.test(k)) errors.push(`serviceVersions: bad key ${k}`);
      if (typeof v !== 'string' || !v) errors.push(`serviceVersions.${k}: must be a non-empty string`);
    }
  }

  return errors;
}

export function summary(bundle) {
  return `letters=${bundle.letters?.length || 0} baitDocs=${bundle.baitDocs?.length || 0} dbTables=${bundle.dbTables?.length || 0}`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2];
  if (!file) { console.error('usage: node tools/gen-world/validate.mjs <candidates.json>'); process.exit(2); }
  let bundle;
  try { bundle = JSON.parse(readFileSync(file, 'utf8')); }
  catch (e) { console.error(`INVALID: cannot read JSON from ${file}: ${e.message}`); process.exit(1); }
  const errors = validate(bundle);
  if (errors.length) {
    console.error(`INVALID (${errors.length} errors):`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`OK ${file}: ${summary(bundle)}`);
}
