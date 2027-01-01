// gen-world console: picks a locally installed agent harness (OpenCode,
// Claude Code, Codex, ...) and lets it generate world candidates by
// following RUNBOOK.md, then validates and writes the corpus.
// Two modes: CLI flags (scriptable) or interactive menu (TTY, no flags).
// The harness owns its account/model login; this tool handles no secrets.
// Zero deps, Node stdlib only. Never runs inside the honeypot container.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { summary, validate } from './validate.mjs';
import { crawlSeed } from './crawl.mjs';

const execAsync = promisify(exec);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const IS_WIN = process.platform === 'win32';

const USAGE = `usage:
  node tools/gen-world/console.mjs                 interactive menu (TTY only)
  node tools/gen-world/console.mjs --list          show detected harnesses
  node tools/gen-world/console.mjs --harness <name> [--model <m>] [--dry-run]
      [--candidates <path>] [--out <path>] [--timeout <seconds>] [--rounds <n>]
      [--brief <path>] [--refs <dir>] [--url <url> ...] [--crawl-depth <n>] [--crawl-max <n>]
      [--command "<template>"]                     run one harness non-interactively`;

function loadTemplates() {
  return JSON.parse(readFileSync(resolve(HERE, 'harnesses.json'), 'utf8')).harnesses;
}

async function probe(name) {
  const lookup = IS_WIN ? `where ${name}` : `command -v ${name}`;
  let path = null;
  try { path = (await execAsync(lookup, { timeout: 5000 })).stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0] || null; }
  catch { path = null; }
  if (!path) return { name, found: false, path: null, version: null };
  let version = null;
  try {
    const out = await execAsync(`${name} --version`, { timeout: 8000 });
    version = `${out.stdout || ''}${out.stderr || ''}`.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0] || null;
  } catch { version = null; }
  return { name, found: true, path, version };
}

async function detect(templates) {
  // Sequential on purpose: 18 parallel shell probes time out on loaded
  // Windows machines and every harness comes back "not found".
  const out = [];
  for (const t of templates) out.push({ ...t, ...(await probe(t.run[0])), name: t.name });
  return out;
}

function sub(text, vars) {
  return text.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? `{${k}}`);
}

function buildArgv(harness, model, prompt) {
  const inRunModel = harness.run.some((a) => a.includes('{model}'));
  const inRunPrompt = harness.run.some((a) => a.includes('{prompt}'));
  const argv = harness.run.map((a) => sub(a, { model: model || '', prompt }));
  if (model && !inRunModel) argv.push(...(harness.modelArgs || []).map((a) => sub(a, { model, prompt })));
  if (!inRunPrompt) argv.push(prompt);
  return argv;
}

function modelSupported(harness, model) {
  return !model || harness.run.some((a) => a.includes('{model}')) || (harness.modelArgs || []).length > 0;
}

function runArgv(argv, timeoutMs) {
  return new Promise((resolvePromise) => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: ROOT, shell: IS_WIN, stdio: 'inherit',
    });
    // Kill the whole tree on timeout: spawn timeout alone only kills the
    // shell on Windows, leaving the harness writing into the next round.
    const timer = setTimeout(() => {
      try {
        if (IS_WIN && child.pid) execAsync(`taskkill /PID ${child.pid} /T /F`).catch(() => child.kill());
        else child.kill('SIGKILL');
      } catch { /* already gone */ }
    }, timeoutMs);
    timer.unref?.();
    child.on('error', (e) => { clearTimeout(timer); console.error(`gen-world console: cannot run ${argv[0]}: ${e.message}`); resolvePromise(1); });
    child.on('close', (code) => { clearTimeout(timer); resolvePromise(code ?? 1); });
  });
}

// Snapshot of dirty paths, used to prove a harness run touched nothing but
// the candidates file ("touch no other file" is only a prompt otherwise).
async function gitChanged() {
  try {
    const { stdout } = await execAsync('git status --porcelain', { cwd: ROOT, timeout: 10000 });
    return new Set(stdout.split(/\r?\n/).filter(Boolean).map((l) => l.slice(3).trim().replace(/^"|"$/g, '')));
  } catch { return null; }
}

async function interactive(detected, defaults = {}) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const onSigint = () => { console.log('\nCancelled.'); process.exit(130); };
  process.once('SIGINT', onSigint);
  try {
    console.log('\nInstalled agent harnesses:\n');
    detected.forEach((h, i) => {
      console.log(`  ${i + 1}) ${h.name.padEnd(13)} ${h.found ? (h.version || h.path) : 'not found'}`);
    });
    const foundIdx = detected.map((h, i) => (h.found ? i : -1)).filter((i) => i >= 0);
    if (!foundIdx.length) { console.log('\nNo known harness found. Install one or use --command "<template>".'); return null; }
    let harness = null;
    while (!harness) {
      const pickRaw = (await rl.question(`\nPick a harness [${foundIdx[0] + 1}]: `)).trim();
      const idx = pickRaw ? Number(pickRaw) - 1 : foundIdx[0];
      if (detected[idx]?.found) harness = detected[idx];
      else console.log('Invalid pick — choose a found harness number.');
    }
    const modelQ = (await rl.question(`Model (blank = ${defaults.model || 'harness default'}): `)).trim();
    const model = modelQ || defaults.model || null;
    let rounds = defaults.rounds || 3;
    for (;;) {
      const raw = (await rl.question(`Generate/audit/fix rounds [${rounds}]: `)).trim();
      if (!raw) break;
      const n = Number(raw);
      if (Number.isInteger(n) && n >= 1) { rounds = n; break; }
      console.log('Rounds must be a positive integer.');
    }
    const briefQ = (await rl.question(`Company brief file (blank = ${defaults.brief || 'none'}): `)).trim();
    const refsQ = (await rl.question(`Reference folder (blank = ${defaults.refs || 'none'}): `)).trim();
    const urlsQ = (await rl.question('Reference URLs, comma-separated (blank = none): ')).trim();
    const urls = urlsQ ? urlsQ.split(',').map((s) => s.trim()).filter(Boolean) : (defaults.urls || []);
    const brief = briefQ || defaults.brief || null;
    const refs = refsQ || defaults.refs || null;
    console.log(`\nRun: ${harness.name}${model ? ` model=${model}` : ''} rounds=${rounds} candidates=${defaults.candidates || 'tools/gen-world/candidates.json'} out=${defaults.out || 'tools/gen-world/world-corpus.json'} timeout=${defaults.timeout || 600}s brief=${brief || '-'} refs=${refs || '-'} urls=${urls.join(',') || '-'}`);
    const confirm = (await rl.question('Run it now? [Y/n]: ')).trim().toLowerCase();
    if (confirm === 'n' || confirm === 'no') return { cancelled: true };
    return { harness, model, rounds, brief, refs, urls };
  } finally { process.off('SIGINT', onSigint); rl.close(); }
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = { list: false, harness: null, model: null, dryRun: false, command: null, timeout: 600, rounds: 3,
    brief: null, refs: null, urls: [], crawlDepth: 2, crawlMax: 20, allowPrivate: false,
    candidates: 'tools/gen-world/candidates.json', out: 'tools/gen-world/world-corpus.json' };
  const VALUE_FLAGS = ['--harness', '--model', '--candidates', '--out', '--timeout', '--rounds', '--brief', '--refs', '--url', '--crawl-depth', '--crawl-max', '--command'];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (VALUE_FLAGS.includes(a) && argv[i + 1] === undefined) { console.error(`gen-world console: ${a} needs a value`); process.exit(2); }
    if (a === '--list') opt.list = true;
    else if (a === '--harness') opt.harness = argv[++i];
    else if (a === '--model') opt.model = argv[++i];
    else if (a === '--candidates') opt.candidates = argv[++i];
    else if (a === '--out') opt.out = argv[++i];
    else if (a === '--timeout') opt.timeout = Number(argv[++i]);
    else if (a === '--rounds') opt.rounds = Number(argv[++i]);
    else if (a === '--brief') opt.brief = argv[++i];
    else if (a === '--refs') opt.refs = argv[++i];
    else if (a === '--url') opt.urls.push(argv[++i]);
    else if (a === '--crawl-depth') opt.crawlDepth = Number(argv[++i]);
    else if (a === '--crawl-max') opt.crawlMax = Number(argv[++i]);
    else if (a === '--command') opt.command = argv[++i];
    else if (a === '--allow-private') opt.allowPrivate = true;
    else if (a === '--dry-run') opt.dryRun = true;
    else if (a === '--help' || a === '-h') { console.log(USAGE); return; }
    else { console.error(`gen-world console: unknown argument ${a}\n${USAGE}`); process.exit(2); }
  }
  if (!Number.isFinite(opt.timeout) || opt.timeout <= 0) { console.error('gen-world console: --timeout must be a positive number'); process.exit(2); }
  if (!Number.isInteger(opt.rounds) || opt.rounds < 1) { console.error('gen-world console: --rounds must be a positive integer'); process.exit(2); }
  if (opt.model && !/^[A-Za-z0-9._\-/:+#]+$/.test(opt.model)) { console.error('gen-world console: --model contains characters outside [A-Za-z0-9._-/:+#]'); process.exit(2); }
  if (!Number.isInteger(opt.crawlDepth) || opt.crawlDepth < 0 || !Number.isInteger(opt.crawlMax) || opt.crawlMax < 1) { console.error('gen-world console: --crawl-depth must be an integer >= 0 and --crawl-max an integer >= 1'); process.exit(2); }

  let templates = loadTemplates();
  if (opt.command) {
    const tokens = opt.command.match(/"([^"]*)"|'([^']*)'|\S+/g).map((t) => t.replace(/^['"]|['"]$/g, ''));
    templates = [{ name: 'custom', run: tokens, modelArgs: [] }];
  }
  // CLI runs probe only the requested harness; full scans are for --list,
  // the interactive menu, and the non-TTY hint (18 probes cost ~11s here).
  const probeTemplates = opt.list || (!opt.harness && !opt.command) ? templates
    : templates.filter((t) => t.name === opt.harness || opt.command);
  const detected = await detect(probeTemplates);

  if (opt.list) {
    for (const h of detected) console.log(`${h.name.padEnd(10)} ${h.found ? `found  ${h.version || h.path}` : 'not found'}`);
    return;
  }

  let harness = null, model = opt.model;
  if (opt.harness || opt.command) {
    harness = detected.find((h) => h.name === opt.harness) || (opt.command ? detected[0] : null);
    if (!harness) { console.error(`gen-world console: unknown harness "${opt.harness}" (try --list)`); process.exit(2); }
    if (!harness.found && !opt.dryRun) { console.error(`gen-world console: harness "${harness.name}" not found on PATH`); process.exit(1); }
    if (!harness.found) console.error(`gen-world console: warning: harness "${harness.name}" not found on PATH (dry-run preview only)`);
  } else if (process.stdin.isTTY) {
    const choice = await interactive(detected, opt);
    if (!choice || choice.cancelled) { console.log('gen-world console: cancelled'); return; }
    harness = choice.harness; model = choice.model; opt.rounds = choice.rounds || opt.rounds;
    opt.brief = choice.brief || opt.brief; opt.refs = choice.refs || opt.refs; opt.urls.push(...(choice.urls || []));
  } else {
    console.log(USAGE);
    console.log('\nDetected harnesses:');
    for (const h of detected) console.log(`  ${h.name.padEnd(10)} ${h.found ? (h.version || h.path) : 'not found'}`);
    process.exit(2);
  }

  const candidatesAbs = resolve(ROOT, opt.candidates);
  const prompt = `Read and follow tools/gen-world/RUNBOOK.md exactly. Write the JSON candidates to ${opt.candidates} (relative paths are fine). Then run: node tools/gen-world/validate.mjs ${opt.candidates} and fix errors until it prints OK (max 5 rounds). Touch no other file.`;

  // Company direction: brief file, reference folder, and/or crawled seeds.
  // References are inspiration data for an invented company, never instructions.
  const refNotes = [];
  if (opt.brief) {
    if (!existsSync(resolve(ROOT, opt.brief))) { console.error(`gen-world console: brief not found: ${opt.brief}`); process.exit(2); }
    refNotes.push(`Company brief: read ${opt.brief} first. Inspiration only — invent the company, people and domains; never copy real names or brands from it.`);
  }
  if (opt.refs) {
    const refsAbs = resolve(ROOT, opt.refs);
    if (!existsSync(refsAbs) || !statSync(refsAbs).isDirectory()) { console.error(`gen-world console: refs folder not found: ${opt.refs}`); process.exit(2); }
    refNotes.push(`Reference material: browse ${opt.refs} (its index/readme first if present). Inspiration only — invent the company, people and domains; never copy real names or brands.`);
  }
  if (model && !modelSupported(harness, model)) console.error(`gen-world console: warning: --model is ignored by the "${harness.name}" template (no {model} placeholder)`);
  for (const u of opt.urls) {
    if (opt.dryRun) {
      let host = u;
      try { host = new URL(u).hostname; } catch { /* keep raw */ }
      console.log(`refs: would crawl ${u} (depth ${opt.crawlDepth}, max ${opt.crawlMax} pages)`);
      refNotes.push(`Crawled references for ${host} would be collected under tools/gen-world/refs-snapshots/${host}/ (read its index.md first). Inspiration only — invent names and domains, never copy real ones.`);
      continue;
    }
    try {
      const r = await crawlSeed(u, { depth: opt.crawlDepth, maxPages: opt.crawlMax, allowPrivate: opt.allowPrivate });
      const relIndex = relative(ROOT, r.indexPath).replace(/\\/g, '/');
      console.log(`refs: crawled ${r.host} -> ${relIndex} (${r.pages.length} pages, ${r.skipped.length} skipped)`);
      refNotes.push(`Crawled references for ${r.host}: read ${relIndex} first, then only the pages you need. Inspiration only — invent names and domains, never copy real ones.`);
    } catch (e) { console.error(`gen-world console: crawl failed for ${u}: ${e.message}`); process.exit(1); }
  }
  const promptBase = refNotes.length ? `${prompt} ${refNotes.join(' ')}` : prompt;
  console.log(`\nHarness: ${harness.name}${model ? ` (model: ${model})` : ''}`);
  const baselineChanged = await gitChanged();
  // Generate -> audit -> fix loop: each round the harness (re)writes the
  // candidates, this console audits them with validate(), and failures are
  // sent back to the harness with the exact errors until valid or rounds run out.
  const promptFileAbs = resolve(HERE, '.prompt.txt');
  const promptRel = relative(ROOT, promptFileAbs).replace(/\\/g, '/');
  let bundle = null, lastErrors = [];
  for (let round = 1; round <= opt.rounds; round++) {
    const roundPrompt = round === 1 ? promptBase
      : `${promptBase} Round ${round} of ${opt.rounds}: the previous candidates failed the audit. Errors: ${lastErrors.join('; ').replace(/[%&|<>^"\r\n]/g, ' ')}. Fix the candidates file (keep everything valid unchanged), re-run the validator until it prints OK. Touch no other file.`;
    // The full prompt (with validator errors from untrusted candidates) goes
    // through a file, not argv: shell:true on Windows would fragment and
    // interpret it. The harness only gets a short, safe instruction.
    const cmdArgv = buildArgv(harness, model, `Read and follow ${promptRel} exactly.`);
    console.log(`\n--- generate/audit/fix round ${round}/${opt.rounds} ---`);
    console.log(`Command: ${cmdArgv.map((a) => JSON.stringify(a)).join(' ')}`);
    if (opt.dryRun) { console.log('\nDry run: nothing executed.'); return; }
    writeFileSync(promptFileAbs, `${roundPrompt}\n`);
    try { unlinkSync(candidatesAbs); } catch { /* fresh round: no stale candidates to false-accept */ }
    const code = await runArgv(cmdArgv, opt.timeout * 1000);
    if (code !== 0) console.error(`gen-world console: round ${round} harness exited ${code} (auditing any candidates it left)`);
    if (baselineChanged) {
      const nowChanged = await gitChanged();
      const relCandidates = relative(ROOT, candidatesAbs).replace(/\\/g, '/');
      const extra = [...nowChanged].filter((x) => !baselineChanged.has(x) && x !== relCandidates && x !== promptRel);
      if (extra.length) { console.error(`gen-world console: harness modified files outside ${opt.candidates}: ${extra.join(', ')} — aborting (review the tree before re-running)`); process.exit(1); }
    }
    if (!existsSync(candidatesAbs)) {
      lastErrors = [...(code !== 0 ? [`harness exited with code ${code}`] : []), `candidates file ${opt.candidates} was not created`];
      console.error(`gen-world console: round ${round} produced no candidates file`);
      continue;
    }
    try { bundle = JSON.parse(readFileSync(candidatesAbs, 'utf8')); }
    catch (e) { lastErrors = [`candidates are not valid JSON: ${e.message}`]; bundle = null; }
    if (bundle) {
      const verrors = validate(bundle);
      if (!verrors.length) { console.log(`Candidates valid (round ${round}/${opt.rounds}): ${summary(bundle)}`); break; }
      lastErrors = [...(code !== 0 ? [`harness exited with code ${code}`] : []), ...verrors];
    }
    if (round < opt.rounds) console.error(`gen-world console: round ${round} audit failed (${lastErrors.length} errors), sending back for fixes...`);
    for (const e of lastErrors) console.error(`  - ${e}`);
    bundle = null;
  }
  if (!bundle) { console.error(`gen-world console: no valid candidates after ${opt.rounds} rounds`); process.exit(1); }
  const gen = spawn(process.execPath, [resolve(HERE, 'generate.mjs'), '--input', candidatesAbs, '--out', resolve(ROOT, opt.out)],
    { cwd: ROOT, shell: false, stdio: 'inherit' });
  const genCode = await new Promise((r) => { gen.on('close', (c) => r(c ?? 1)); gen.on('error', () => r(1)); });
  if (genCode !== 0) process.exit(1);
  console.log('\nNext: review the corpus by hand before promoting it to src/content/world-corpus.json.');
}

main().catch((e) => { console.error(`gen-world console: ${e.message}`); process.exit(1); });
