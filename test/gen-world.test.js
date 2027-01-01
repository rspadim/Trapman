import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validate } from '../tools/gen-world/validate.mjs';
import { crawlSeed } from '../tools/gen-world/crawl.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/[\\/]+$/, '');
const CONSOLE = join(ROOT, 'tools/gen-world/console.mjs');
const GENERATE = join(ROOT, 'tools/gen-world/generate.mjs');
const EXAMPLE = join(ROOT, 'tools/gen-world/example-candidates.json');
const example = () => JSON.parse(readFileSync(EXAMPLE, 'utf8'));
const clone = () => structuredClone(example());

function runConsole(args, { mode, log } = {}) {
  return spawnSync(process.execPath, [CONSOLE, ...args], {
    cwd: ROOT, encoding: 'utf8', timeout: 90000,
    env: { ...process.env, ...(mode ? { GW_STUB_MODE: mode } : {}), ...(log ? { GW_STUB_LOG: log } : {}) },
  });
}

function makeStub(dir) {
  const stubLines = [
    "import { readFileSync, writeFileSync, appendFileSync } from 'node:fs';",
    `const EXAMPLE_ABS = ${JSON.stringify(EXAMPLE)};`,
    "const promptArg = process.argv.slice(2).join(' ');",
    "const pm = promptArg.match(/follow (\\S+?) exactly/);",
    "const promptText = pm ? readFileSync(pm[1], 'utf8') : promptArg;",
    "const out = (promptText.match(/candidates to (\\S+)/) || [])[1];",
    "if (process.env.GW_STUB_LOG) appendFileSync(process.env.GW_STUB_LOG, 'x\\n');",
    "const mode = process.env.GW_STUB_MODE || 'ok';",
    "const data = JSON.parse(readFileSync(EXAMPLE_ABS, 'utf8'));",
    "if (mode === 'ok' || mode === 'valid-exit3' || (mode === 'invalid-then-ok' && promptText.includes('Round 2'))) {",
    "  writeFileSync(out, JSON.stringify(data, null, 2));",
    "} else if (mode === 'invalid-then-ok' || mode === 'always-invalid') {",
    "  data.company.domain = 'gmail.com';",
    "  writeFileSync(out, JSON.stringify(data));",
    "} else if (mode === 'garbage') {",
    "  writeFileSync(out, 'not json');",
    "}",
    "if (mode === 'valid-exit3') process.exit(3);",
    '',
  ];
  const stub = join(dir, 'stub-harness.mjs');
  writeFileSync(stub, stubLines.join('\n'));
  return stub;
}

function stubRun(t, mode, { rounds = 3, prefillValid = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'genworld-'));
  const stub = makeStub(dir);
  const log = join(dir, 'stub.log');
  const candidates = join(dir, 'candidates.json');
  const out = join(dir, 'corpus.json');
  if (prefillValid) writeFileSync(candidates, JSON.stringify(example(), null, 2));
  const res = runConsole([
    '--command', `node ${stub}`, '--rounds', String(rounds),
    '--candidates', candidates, '--out', out,
  ], { mode, log });
  const calls = existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean).length : 0;
  return { res, out, candidates, calls };
}

// ---- validate() unit cases -------------------------------------------------

test('validator accepts the example bundle', () => {
  assert.deepEqual(validate(example()), []);
});

test('validator rejects TLD-suffix tricks and foreign domains', () => {
  const b = clone();
  b.company.domain = 'foo.contest';
  assert.ok(validate(b).some((e) => e.includes('fictional TLD')), validate(b).join('; '));
  const c = clone();
  c.company.domain = 'foo.test';
  assert.ok(validate(c).length > 0); // emails no longer match the company domain
});

test('validator reports (never throws on) string columns and deep nesting', () => {
  const b = clone();
  b.dbTables[0].columns = 'id,name';
  let errors;
  assert.doesNotThrow(() => { errors = validate(b); });
  assert.ok(errors.some((e) => e.includes('columns')));
  let deep = {};
  let cur = deep;
  for (let i = 0; i < 2000; i++) { cur.next = {}; cur = cur.next; }
  const d = { ...clone(), extra: deep };
  assert.doesNotThrow(() => { errors = validate(d); });
  assert.ok(errors.some((e) => e.includes('nesting')), errors.join('; '));
});

test('validator checks shares, baitDoc kind, and letter from', () => {
  const s = clone();
  s.shares = [{ name: 'documents' }];
  assert.ok(validate(s).some((e) => e.includes('shares')));
  const k = clone();
  delete k.baitDocs[0].kind;
  assert.ok(validate(k).some((e) => e.includes('kind')));
  const f = clone();
  f.letters[0].from = 'not-an-email';
  assert.ok(validate(f).some((e) => e.includes('from')));
});

test('validator checks archives (zip/xlsx bait tiers)', () => {
  const good = clone();
  good.archives = [
    { filename: 'backup.zip', tier: 'sealed' },
    { filename: 'budget-2024.xlsx', tier: 'hinted', passwordPattern: '{{word}}-{{year}}-{{word}}', hintText: 'same pattern as the handover archive', hintIn: 'handover-march' },
  ];
  assert.deepEqual(validate(good), []);
  const badTier = clone();
  badTier.archives = [{ filename: 'backup.zip', tier: 'open' }];
  assert.ok(validate(badTier).some((e) => e.includes('archives[0].tier')));
  const noPattern = clone();
  noPattern.archives = [{ filename: 'archive-2024.zip', tier: 'hinted', hintText: 'a clue that is long enough' }];
  assert.ok(validate(noPattern).some((e) => e.includes('passwordPattern')));
  const badName = clone();
  badName.archives = [{ filename: 'notes.rar', tier: 'sealed' }];
  assert.ok(validate(badName).some((e) => e.includes('filename')));
});

test('validator folding catches confusable brands and secret shapes', () => {
  const zwsp = clone();
  zwsp.letters[0].body += ' Micro\u200bsoft';
  assert.ok(validate(zwsp).some((e) => e.includes('microsoft')));
  const ent = clone();
  ent.letters[0].body += ' &#77;icrosoft';
  assert.ok(validate(ent).some((e) => e.includes('microsoft')));
  const tok = clone();
  tok.baitDocs[0].body += ' ghp_' + 'a'.repeat(30);
  assert.ok(validate(tok).some((e) => e.includes('secret')));
  const rsa = clone();
  rsa.baitDocs[0].body += ' -----BEGIN RSA PRIVATE KEY-----';
  assert.ok(validate(rsa).some((e) => e.includes('secret')));
  const key = clone();
  key.letters[0].Microsoft = 'x';
  assert.ok(validate(key).some((e) => e.includes('microsoft')), validate(key).join('; '));
});

// ---- console CLI contract ---------------------------------------------------

test('console: help, bad flags, and missing values exit 2', () => {
  const help = runConsole(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--rounds/);
  assert.equal(runConsole(['--bogus']).status, 2);
  const missing = runConsole(['--harness']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /--harness needs a value/);
  assert.equal(runConsole(['--rounds', 'abc']).status, 2);
  assert.equal(runConsole(['--model', 'a b;rm', '--harness', 'opencode', '--dry-run']).status, 2);
});

test('console: unknown harness exits 2, absent harness exits 1, dry-run previews absent harness', () => {
  assert.equal(runConsole(['--harness', 'nosuchharness']).status, 2);
  const absent = runConsole(['--harness', 'gemini']);
  assert.equal(absent.status, 1);
  assert.match(absent.stderr, /not found on PATH/);
  const preview = runConsole(['--harness', 'gemini', '--dry-run']);
  assert.equal(preview.status, 0);
  assert.match(preview.stdout, /Command:/);
});

test('console: dry-run with --url crawls nothing', () => {
  const res = runConsole(['--harness', 'opencode', '--dry-run', '--url', 'http://127.0.0.1:9/x']);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /would crawl/);
  assert.doesNotMatch(res.stdout, /refs: crawled/);
});

test('console: model with #variant is accepted by validation', () => {
  const res = runConsole(['--harness', 'opencode', '--model', 'prov/model#var', '--dry-run']);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /prov\/model#var/);
});

// ---- console loop with stub harness ----------------------------------------

test('console loop: stub ok writes corpus in one round', () => {
  const { res, out, calls } = stubRun(null, 'ok', { rounds: 1 });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(calls, 1);
  assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), example());
});

test('console loop: invalid-then-ok recovers in round 2', () => {
  const { res, out, calls } = stubRun(null, 'invalid-then-ok', { rounds: 2 });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(calls, 2);
  assert.ok(existsSync(out));
});

test('console loop: always-invalid exhausts rounds without corpus', () => {
  const { res, out, calls } = stubRun(null, 'always-invalid', { rounds: 2 });
  assert.equal(res.status, 1);
  assert.equal(calls, 2);
  assert.ok(!existsSync(out));
});

test('console loop: stale candidates are not false-accepted on a noop harness', () => {
  const { res, out } = stubRun(null, 'noop', { rounds: 1, prefillValid: true });
  assert.equal(res.status, 1);
  assert.ok(!existsSync(out));
});

test('console loop: garbage output fails cleanly; valid file survives harness exit 3', () => {
  const g = stubRun(null, 'garbage', { rounds: 2 });
  assert.equal(g.res.status, 1);
  assert.ok(!existsSync(g.out));
  const v = stubRun(null, 'valid-exit3', { rounds: 1 });
  assert.equal(v.res.status, 0, v.res.stderr);
  assert.ok(existsSync(v.out));
});

// ---- generate.mjs ------------------------------------------------------------

test('generate.mjs: help, valid file, invalid file writes nothing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'genworld-gen-'));
  assert.equal(spawnSync(process.execPath, [GENERATE, '--help'], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync(process.execPath, [GENERATE], { encoding: 'utf8' }).status, 2);
  const good = join(dir, 'good.json');
  const bad = join(dir, 'bad.json');
  const corpus = join(dir, 'corpus.json');
  writeFileSync(good, JSON.stringify(example()));
  const badBundle = clone();
  badBundle.company.domain = 'gmail.com';
  writeFileSync(bad, JSON.stringify(badBundle));
  const ok = spawnSync(process.execPath, [GENERATE, '--input', good, '--out', corpus], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.ok(existsSync(corpus));
  const corpus2 = join(dir, 'corpus2.json');
  const ko = spawnSync(process.execPath, [GENERATE, '--input', bad, '--out', corpus2], { encoding: 'utf8' });
  assert.equal(ko.status, 1);
  assert.ok(!existsSync(corpus2));
});

// ---- crawl (local server) -----------------------------------------------------

test('crawl: private hosts refused by default; allowed crawl honors robots', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': req.url === '/robots.txt' ? 'text/plain' : 'text/html' });
    if (req.url === '/robots.txt') { res.end('User-agent: *\nDisallow: /secret\n'); return; }
    if (req.url === '/secret') { res.end('<html><title>secret</title>hidden</html>'); return; }
    if (req.url === '/a') { res.end('<html><title>A page</title><body>alpha content</body></html>'); return; }
    res.end('<html><title>Home</title><body><a href="/a">a</a> <a href="/secret">s</a></body></html>');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const port = server.address().port;
  const seed = `http://127.0.0.1:${port}/`;
  await assert.rejects(() => crawlSeed(seed, { depth: 1, maxPages: 10 }), /private\/loopback/);
  const dir = mkdtempSync(join(tmpdir(), 'genworld-crawl-'));
  const r = await crawlSeed(seed, { depth: 1, maxPages: 10, allowPrivate: true, outDir: dir });
  assert.ok(r.pages.length >= 2, JSON.stringify(r.pages));
  assert.ok(r.skipped.some((s) => s.url.endsWith('/secret')), JSON.stringify(r.skipped));
  assert.ok(readFileSync(r.indexPath, 'utf8').includes('Reference crawl'));
});

// ---- harnesses.json contract ---------------------------------------------------

test('harnesses.json: unique names, sane templates', () => {
  const doc = JSON.parse(readFileSync(join(ROOT, 'tools/gen-world/harnesses.json'), 'utf8'));
  const names = doc.harnesses.map((h) => h.name);
  assert.equal(new Set(names).size, names.length);
  assert.equal(names.length, 18);
  for (const h of doc.harnesses) {
    assert.ok(Array.isArray(h.run) && h.run.length > 0, h.name);
    assert.ok(!h.run[0].includes(' '), h.name);
  }
});
