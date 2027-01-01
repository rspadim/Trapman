// gen-fleet console: picks a locally installed agent harness, lets it
// propose a fleet topology by following RUNBOOK-FLEET.md, audits the spec
// with validate-fleet.mjs (generate -> audit -> fix rounds), then renders
// compose.override.yml + nginx.conf deterministically via gen-fleet.mjs.
// Two modes: CLI flags (scriptable) or interactive menu (TTY, no flags).
// The harness owns its account/model login; this tool handles no secrets.
// Zero deps, Node stdlib only. Never runs inside the honeypot container.
import { spawn } from 'node:child_process';
import { exec } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { summary, validateFleet } from './validate-fleet.mjs';
import { renderFleet } from './gen-fleet.mjs';
import { parsePortsList, probeHost } from './probe.mjs';

const execAsync = promisify(exec);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const IS_WIN = process.platform === 'win32';
const PROMPT_FILE = resolve(HERE, '.fleet-prompt.txt');

const USAGE = `usage:
  node tools/gen-fleet/console.mjs                  interactive menu (TTY only)
  node tools/gen-fleet/console.mjs --list           show detected harnesses
  node tools/gen-fleet/console.mjs --harness <name> [--model <m>] [--brief <path>]
      [--rounds <n>] [--timeout <seconds>] [--out-dir <dir>] [--dry-run]
      [--probe <host>] [--probe-ports <csv>] [--allow-private]
      [--command "<template>"]                      run one harness non-interactively
  --probe <host> probes a host you own read-only first and writes
  <out-dir>/inventory.json for the harness to design the fleet from.`;

function loadTemplates() {
  return JSON.parse(readFileSync(resolve(HERE, '../gen-world/harnesses.json'), 'utf8')).harnesses;
}

async function probe(name) {
  const lookup = IS_WIN ? `where ${name}` : `command -v ${name}`;
  let path = null;
  try { path = (await execAsync(lookup, { timeout: 10000 })).stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0] || null; }
  catch { path = null; }
  if (!path) return { name, found: false, path: null, version: null };
  let version = null;
  try {
    const out = await execAsync(`${name} --version`, { timeout: 10000 });
    version = `${out.stdout || ''}${out.stderr || ''}`.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0] || null;
  } catch { version = null; }
  return { name, found: true, path, version };
}

async function detect(templates) {
  // Sequential: many parallel shell probes time out on loaded Windows hosts.
  const out = [];
  for (const t of templates) out.push({ ...t, ...(await probe(t.run[0])), name: t.name });
  return out;
}

const sub = (text, vars) => text.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? `{${k}}`);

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
    const child = spawn(argv[0], argv.slice(1), { cwd: ROOT, shell: IS_WIN, stdio: 'inherit' });
    const timer = setTimeout(() => {
      try {
        if (IS_WIN && child.pid) execAsync(`taskkill /PID ${child.pid} /T /F`).catch(() => child.kill());
        else child.kill('SIGKILL');
      } catch { /* already gone */ }
    }, timeoutMs);
    timer.unref?.();
    child.on('error', (e) => { clearTimeout(timer); console.error(`gen-fleet console: cannot run ${argv[0]}: ${e.message}`); resolvePromise(1); });
    child.on('close', (code) => { clearTimeout(timer); resolvePromise(code ?? 1); });
  });
}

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
    detected.forEach((h, i) => console.log(`  ${i + 1}) ${h.name.padEnd(13)} ${h.found ? (h.version || h.path) : 'not found'}`));
    const foundIdx = detected.map((h, i) => (h.found ? i : -1)).filter((i) => i >= 0);
    if (!foundIdx.length) { console.log('\nNo known harness found. Install one or use --command "<template>".'); return null; }
    let harness = null;
    while (!harness) {
      const raw = (await rl.question(`\nPick a harness [${foundIdx[0] + 1}]: `)).trim();
      const idx = raw ? Number(raw) - 1 : foundIdx[0];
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
    const briefQ = (await rl.question(`Topology brief file (blank = ${defaults.brief || 'none'}): `)).trim();
    const brief = briefQ || defaults.brief || null;
    let probeTarget = defaults.probe || null;
    if (!probeTarget) {
      const probeQ = (await rl.question('Probe host you own (blank = skip): ')).trim();
      probeTarget = probeQ || null;
    }
    console.log(`\nRun: ${harness.name}${model ? ` model=${model}` : ''} rounds=${rounds} brief=${brief || '-'} probe=${probeTarget || '-'} out-dir=${defaults.outDir || 'tools/fleet/out'}`);
    const confirm = (await rl.question('Run it now? [Y/n]: ')).trim().toLowerCase();
    if (confirm === 'n' || confirm === 'no') return { cancelled: true };
    return { harness, model, rounds, brief, probe: probeTarget };
  } finally { process.off('SIGINT', onSigint); rl.close(); }
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = {
    list: false, harness: null, model: null, brief: null, dryRun: false, command: null,
    timeout: 600, rounds: 3, outDir: 'tools/fleet/out',
    probe: null, probePorts: null, allowPrivate: false,
  };
  const VALUE_FLAGS = ['--harness', '--model', '--brief', '--rounds', '--timeout', '--out-dir', '--command', '--probe', '--probe-ports'];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (VALUE_FLAGS.includes(a) && argv[i + 1] === undefined) { console.error(`gen-fleet console: ${a} needs a value`); process.exit(2); }
    if (a === '--list') opt.list = true;
    else if (a === '--harness') opt.harness = argv[++i];
    else if (a === '--model') opt.model = argv[++i];
    else if (a === '--brief') opt.brief = argv[++i];
    else if (a === '--rounds') opt.rounds = Number(argv[++i]);
    else if (a === '--timeout') opt.timeout = Number(argv[++i]);
    else if (a === '--out-dir') opt.outDir = argv[++i];
    else if (a === '--command') opt.command = argv[++i];
    else if (a === '--probe') opt.probe = argv[++i];
    else if (a === '--probe-ports') opt.probePorts = argv[++i];
    else if (a === '--allow-private') opt.allowPrivate = true;
    else if (a === '--dry-run') opt.dryRun = true;
    else if (a === '--help' || a === '-h') { console.log(USAGE); return; }
    else { console.error(`gen-fleet console: unknown argument ${a}\n${USAGE}`); process.exit(2); }
  }
  if (!Number.isFinite(opt.timeout) || opt.timeout <= 0) { console.error('gen-fleet console: --timeout must be a positive number'); process.exit(2); }
  if (!Number.isInteger(opt.rounds) || opt.rounds < 1) { console.error('gen-fleet console: --rounds must be a positive integer'); process.exit(2); }
  if (opt.model && !/^[A-Za-z0-9._\-/:+#]+$/.test(opt.model)) { console.error('gen-fleet console: --model contains characters outside [A-Za-z0-9._-/:+#]'); process.exit(2); }

  let probePortsList;
  if (opt.probePorts !== null && opt.probePorts !== undefined) {
    try { probePortsList = parsePortsList(opt.probePorts); }
    catch (e) { console.error(`gen-fleet console: --probe-ports ${e.message}`); process.exit(2); }
  }

  const outAbs = resolve(ROOT, opt.outDir);
  const fleetAbs = resolve(outAbs, 'fleet.json');
  const inventoryAbs = resolve(outAbs, 'inventory.json');
  let refNote = '';
  let inventoryDone = false;
  async function runProbe(host) {
    console.log(`\nProbing ${host} (read-only discovery, authorized target only)...`);
    let inventory;
    try {
      inventory = await probeHost(host, { ports: probePortsList, allowPrivate: opt.allowPrivate });
    } catch (e) {
      console.error(`gen-fleet console: probe failed: ${e.message}`);
      process.exit(1);
    }
    mkdirSync(outAbs, { recursive: true });
    writeFileSync(inventoryAbs, `${JSON.stringify(inventory, null, 2)}\n`);
    const openTcp = inventory.tcp.filter((x) => x.state === 'open').length;
    const liveUdp = inventory.udp.filter((x) => x.state === 'open' || x.state === 'responded').length;
    const relInv = relative(ROOT, inventoryAbs);
    const invPath = relInv.startsWith('..') ? inventoryAbs : relInv.replace(/\\/g, '/');
    refNote = `Discovery inventory: read ${invPath} first. Real services are exactly the listening ones listed there; propose real machines/backends from them (banner/TLS facts), assign contested ports to the real service, decoys elsewhere.`;
    inventoryDone = true;
    console.log(`Discovery inventory written to ${inventoryAbs}: ${openTcp} open TCP, ${liveUdp} live UDP of ${inventory.tcp.length}/${inventory.udp.length} probed ports.`);
  }
  if (opt.probe) await runProbe(opt.probe);

  let templates = loadTemplates();
  if (opt.command) {
    const tokens = opt.command.match(/"([^"]*)"|'([^']*)'|\S+/g).map((t) => t.replace(/^['"]|['"]$/g, ''));
    templates = [{ name: 'custom', run: tokens, modelArgs: [] }];
  }
  const probeTemplates = opt.list || (!opt.harness && !opt.command) ? templates
    : templates.filter((t) => t.name === opt.harness || opt.command);
  const detected = await detect(probeTemplates);

  if (opt.list) {
    for (const h of detected) console.log(`${h.name.padEnd(13)} ${h.found ? `found  ${h.version || h.path}` : 'not found'}`);
    return;
  }

  let harness = null, model = opt.model;
  if (opt.harness || opt.command) {
    harness = detected.find((h) => h.name === opt.harness) || (opt.command ? detected[0] : null);
    if (!harness) { console.error(`gen-fleet console: unknown harness "${opt.harness}" (try --list)`); process.exit(2); }
    if (!harness.found && !opt.dryRun) { console.error(`gen-fleet console: harness "${harness.name}" not found on PATH`); process.exit(1); }
    if (!harness.found) console.error(`gen-fleet console: warning: harness "${harness.name}" not found on PATH (dry-run preview only)`);
  } else if (process.stdin.isTTY) {
    const choice = await interactive(detected, opt);
    if (!choice || choice.cancelled) { console.log('gen-fleet console: cancelled'); return; }
    harness = choice.harness; model = choice.model; opt.rounds = choice.rounds || opt.rounds;
    opt.brief = choice.brief || opt.brief;
    opt.probe = choice.probe || opt.probe;
    if (opt.probe && !inventoryDone) await runProbe(opt.probe);
  } else {
    console.log(USAGE);
    console.log('\nDetected harnesses:');
    for (const h of detected) console.log(`  ${h.name.padEnd(13)} ${h.found ? (h.version || h.path) : 'not found'}`);
    process.exit(2);
  }

  if (opt.brief && !existsSync(resolve(ROOT, opt.brief))) { console.error(`gen-fleet console: brief not found: ${opt.brief}`); process.exit(2); }
  if (model && !modelSupported(harness, model)) console.error(`gen-fleet console: warning: --model is ignored by the "${harness.name}" template (no {model} placeholder)`);

  const promptBase = `Read and follow tools/gen-fleet/RUNBOOK-FLEET.md exactly. Write the fleet JSON to ${fleetAbs}. Then run: node tools/gen-fleet/validate-fleet.mjs ${fleetAbs} and fix errors until it prints OK (max 5 rounds). Touch no other file.${opt.brief ? ` Topology brief: read ${opt.brief} first. Inspiration only — invent names and addresses; never copy real ones.` : ''}${refNote ? ` ${refNote}` : ''}`;
  const promptRel = relative(ROOT, PROMPT_FILE).replace(/\\/g, '/');
  console.log(`\nHarness: ${harness.name}${model ? ` (model: ${model})` : ''}`);
  const baselineChanged = await gitChanged();

  let spec = null, lastErrors = [];
  for (let round = 1; round <= opt.rounds; round++) {
    const roundPrompt = round === 1 ? promptBase
      : `${promptBase} Round ${round} of ${opt.rounds}: the previous fleet spec failed the audit. Errors: ${lastErrors.join('; ').replace(/[%&|<>^"\r\n]/g, ' ')}. Fix the fleet JSON (keep everything valid unchanged), re-run the validator until it prints OK. Touch no other file.`;
    const cmdArgv = buildArgv(harness, model, `Read and follow ${promptRel} exactly.`);
    console.log(`\n--- generate/audit/fix round ${round}/${opt.rounds} ---`);
    console.log(`Command: ${cmdArgv.map((a) => JSON.stringify(a)).join(' ')}`);
    if (opt.dryRun) { console.log('\nDry run: nothing executed.'); return; }
    const { mkdirSync } = await import('node:fs');
    mkdirSync(outAbs, { recursive: true });
    writeFileSync(PROMPT_FILE, `${roundPrompt}\n`);
    try { unlinkSync(fleetAbs); } catch { /* fresh round: no stale spec */ }
    const code = await runArgv(cmdArgv, opt.timeout * 1000);
    if (code !== 0) console.error(`gen-fleet console: round ${round} harness exited ${code} (auditing any fleet spec it left)`);
    if (baselineChanged) {
      const nowChanged = await gitChanged();
      const relFleet = relative(ROOT, fleetAbs).replace(/\\/g, '/');
      const extra = [...nowChanged].filter((x) => !baselineChanged.has(x) && x !== relFleet && x !== promptRel && !x.startsWith('tools/fleet/out/'));
      if (extra.length) { console.error(`gen-fleet console: harness modified files outside ${opt.outDir}: ${extra.join(', ')} — aborting (review the tree before re-running)`); process.exit(1); }
    }
    if (!existsSync(fleetAbs)) {
      lastErrors = [...(code !== 0 ? [`harness exited with code ${code}`] : []), `fleet spec ${opt.outDir}/fleet.json was not created`];
      console.error(`gen-fleet console: round ${round} produced no fleet spec`);
      continue;
    }
    try { spec = JSON.parse(readFileSync(fleetAbs, 'utf8')); }
    catch (e) { lastErrors = [`fleet spec is not valid JSON: ${e.message}`]; spec = null; }
    if (spec) {
      const verrors = validateFleet(spec);
      if (!verrors.length) { console.log(`Fleet spec valid (round ${round}/${opt.rounds}): ${summary(spec)}`); break; }
      lastErrors = [...(code !== 0 ? [`harness exited with code ${code}`] : []), ...verrors];
    }
    if (round < opt.rounds) console.error(`gen-fleet console: round ${round} audit failed (${lastErrors.length} errors), sending back for fixes...`);
    for (const e of lastErrors) console.error(`  - ${e}`);
    spec = null;
  }
  if (!spec) { console.error(`gen-fleet console: no valid fleet spec after ${opt.rounds} rounds`); process.exit(1); }

  const { compose, nginx } = renderFleet(spec);
  const { writeFileSync: write } = await import('node:fs');
  write(resolve(outAbs, 'compose.override.yml'), compose);
  write(resolve(outAbs, 'nginx.conf'), nginx);
  console.log(`\nRendered ${resolve(outAbs, 'compose.override.yml')} and nginx.conf from the validated spec.`);
  console.log('Review both files, then merge with: docker compose -f compose.yml -f <out-dir>/compose.override.yml up -d --build');
}

main().catch((e) => { console.error(`gen-fleet console: ${e.message}`); process.exit(1); });
