// gen-world console: picks a locally installed agent harness (OpenCode,
// Claude Code, Codex, ...) and lets it generate world candidates by
// following RUNBOOK.md, then validates and writes the corpus.
// Two modes: CLI flags (scriptable) or interactive menu (TTY, no flags).
// The harness owns its account/model login; this tool handles no secrets.
// Zero deps, Node stdlib only. Never runs inside the honeypot container.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { summary, validate } from './validate.mjs';

const execAsync = promisify(exec);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const IS_WIN = process.platform === 'win32';

const USAGE = `usage:
  node tools/gen-world/console.mjs                 interactive menu (TTY only)
  node tools/gen-world/console.mjs --list          show detected harnesses
  node tools/gen-world/console.mjs --harness <name> [--model <m>] [--dry-run]
      [--candidates <path>] [--out <path>] [--timeout <seconds>] [--rounds <n>]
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
  return Promise.all(templates.map(async (t) => ({ ...t, ...(await probe(t.run[0])), name: t.name })));
}

function sub(text, vars) {
  return text.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? `{${k}}`);
}

function buildArgv(harness, model, prompt) {
  const argv = [...harness.run];
  if (model) argv.push(...(harness.modelArgs || []).map((a) => sub(a, { model, prompt })));
  argv.push(prompt);
  return argv;
}

function runArgv(argv, timeoutMs) {
  return new Promise((resolvePromise) => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: ROOT, shell: IS_WIN, stdio: 'inherit', timeout: timeoutMs,
    });
    child.on('error', (e) => { console.error(`gen-world console: cannot run ${argv[0]}: ${e.message}`); resolvePromise(1); });
    child.on('close', (code) => resolvePromise(code ?? 1));
  });
}

async function interactive(detected) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    console.log('\nInstalled agent harnesses:\n');
    detected.forEach((h, i) => {
      console.log(`  ${i + 1}) ${h.name.padEnd(10)} ${h.found ? (h.version || h.path) : 'not found'}`);
    });
    const foundIdx = detected.map((h, i) => (h.found ? i : -1)).filter((i) => i >= 0);
    if (!foundIdx.length) { console.log('\nNo known harness found. Install one or use --command "<template>".'); return null; }
    const pickRaw = (await rl.question(`\nPick a harness [${foundIdx[0] + 1}]: `)).trim();
    const idx = pickRaw ? Number(pickRaw) - 1 : foundIdx[0];
    const harness = detected[idx];
    if (!harness?.found) throw new Error('invalid selection');
    const model = (await rl.question('Model (blank = harness default): ')).trim() || null;
    const roundsRaw = (await rl.question('Generate/audit/fix rounds [3]: ')).trim();
    const rounds = roundsRaw ? Number(roundsRaw) : 3;
    if (!Number.isInteger(rounds) || rounds < 1) throw new Error('rounds must be a positive integer');
    const confirm = (await rl.question('Run it now? [Y/n]: ')).trim().toLowerCase();
    if (confirm === 'n' || confirm === 'no') return { cancelled: true };
    return { harness, model, rounds };
  } finally { rl.close(); }
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = { list: false, harness: null, model: null, dryRun: false, command: null, timeout: 600, rounds: 3,
    candidates: 'tools/gen-world/candidates.json', out: 'tools/gen-world/world-corpus.json' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--list') opt.list = true;
    else if (a === '--harness') opt.harness = argv[++i];
    else if (a === '--model') opt.model = argv[++i];
    else if (a === '--candidates') opt.candidates = argv[++i];
    else if (a === '--out') opt.out = argv[++i];
    else if (a === '--timeout') opt.timeout = Number(argv[++i]);
    else if (a === '--rounds') opt.rounds = Number(argv[++i]);
    else if (a === '--command') opt.command = argv[++i];
    else if (a === '--dry-run') opt.dryRun = true;
    else if (a === '--help' || a === '-h') { console.log(USAGE); return; }
    else { console.error(`gen-world console: unknown argument ${a}\n${USAGE}`); process.exit(2); }
  }
  if (!Number.isFinite(opt.timeout) || opt.timeout <= 0) { console.error('gen-world console: --timeout must be a positive number'); process.exit(2); }
  if (!Number.isInteger(opt.rounds) || opt.rounds < 1) { console.error('gen-world console: --rounds must be a positive integer'); process.exit(2); }

  let templates = loadTemplates();
  if (opt.command) {
    const tokens = opt.command.match(/"([^"]*)"|'([^']*)'|\S+/g).map((t) => t.replace(/^['"]|['"]$/g, ''));
    templates = [{ name: 'custom', run: tokens, modelArgs: [] }];
  }
  const detected = await detect(templates);

  if (opt.list) {
    for (const h of detected) console.log(`${h.name.padEnd(10)} ${h.found ? `found  ${h.version || h.path}` : 'not found'}`);
    return;
  }

  let harness = null, model = opt.model;
  if (opt.harness || opt.command) {
    harness = detected.find((h) => h.name === opt.harness) || (opt.command ? detected[0] : null);
    if (!harness) { console.error(`gen-world console: unknown harness "${opt.harness}" (try --list)`); process.exit(2); }
    if (!harness.found) { console.error(`gen-world console: harness "${harness.name}" not found on PATH`); process.exit(1); }
  } else if (process.stdin.isTTY) {
    const choice = await interactive(detected);
    if (!choice || choice.cancelled) { console.log('gen-world console: cancelled'); return; }
    harness = choice.harness; model = choice.model; opt.rounds = choice.rounds || opt.rounds;
  } else {
    console.log(USAGE);
    console.log('\nDetected harnesses:');
    for (const h of detected) console.log(`  ${h.name.padEnd(10)} ${h.found ? (h.version || h.path) : 'not found'}`);
    process.exit(2);
  }

  const candidatesAbs = resolve(ROOT, opt.candidates);
  const prompt = `Read and follow tools/gen-world/RUNBOOK.md exactly. Write the JSON candidates to ${opt.candidates} (relative paths are fine). Then run: node tools/gen-world/validate.mjs ${opt.candidates} and fix errors until it prints OK (max 5 rounds). Touch no other file.`;
  console.log(`\nHarness: ${harness.name}${model ? ` (model: ${model})` : ''}`);
  // Generate -> audit -> fix loop: each round the harness (re)writes the
  // candidates, this console audits them with validate(), and failures are
  // sent back to the harness with the exact errors until valid or rounds run out.
  let bundle = null, lastErrors = [];
  for (let round = 1; round <= opt.rounds; round++) {
    const roundPrompt = round === 1 ? prompt
      : `${prompt} Round ${round} of ${opt.rounds}: the previous candidates failed the audit. Errors: ${lastErrors.join('; ')}. Fix the candidates file (keep everything valid unchanged), re-run the validator until it prints OK. Touch no other file.`;
    const cmdArgv = buildArgv(harness, model, roundPrompt);
    console.log(`\n--- generate/audit/fix round ${round}/${opt.rounds} ---`);
    console.log(`Command: ${cmdArgv.join(' ')}`);
    if (opt.dryRun) { console.log('\nDry run: nothing executed.'); return; }
    const code = await runArgv(cmdArgv, opt.timeout * 1000);
    if (code !== 0) {
      lastErrors = [`harness exited with code ${code}`];
      console.error(`gen-world console: round ${round} harness failed (${code})`);
      continue;
    }
    if (!existsSync(candidatesAbs)) {
      lastErrors = [`candidates file ${opt.candidates} was not created`];
      console.error(`gen-world console: round ${round} produced no candidates file`);
      continue;
    }
    try { bundle = JSON.parse(readFileSync(candidatesAbs, 'utf8')); }
    catch (e) { lastErrors = [`candidates are not valid JSON: ${e.message}`]; bundle = null; }
    if (bundle) lastErrors = validate(bundle);
    if (!lastErrors.length) { console.log(`Candidates valid (round ${round}/${opt.rounds}): ${summary(bundle)}`); break; }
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
