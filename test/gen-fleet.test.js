import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateFleet } from '../tools/gen-fleet/validate-fleet.mjs';
import { renderFleet } from '../tools/gen-fleet/gen-fleet.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/[\\/]+$/, '');
const EXAMPLE = join(ROOT, 'tools/gen-fleet/fleet.example.json');
const CONSOLE = join(ROOT, 'tools/gen-fleet/console.mjs');
const GEN = join(ROOT, 'tools/gen-fleet/gen-fleet.mjs');
const example = () => JSON.parse(readFileSync(EXAMPLE, 'utf8'));
const clone = () => structuredClone(example());

test('validator accepts the example fleet', () => {
  assert.deepEqual(validateFleet(example()), []);
});

test('validator rejects YAML-injection in image, protocols and network.parent', () => {
  const badImage = clone();
  badImage.machines.find((m) => m.role === 'real').image = 'nginx:alpine\n    privileged: true';
  assert.ok(validateFleet(badImage).some((e) => e.includes('.image:')), validateFleet(badImage).join('; '));

  const badProto = clone();
  badProto.machines.find((m) => m.role === 'honeypot').protocols = 'bogus';
  assert.ok(validateFleet(badProto).some((e) => e.includes('.protocols:')), validateFleet(badProto).join('; '));

  const badParent = clone();
  badParent.network = { name: 'fleet', driver: 'macvlan', parent: 'eth 0' };
  assert.ok(validateFleet(badParent).some((e) => e.includes('network.parent:')), validateFleet(badParent).join('; '));
});

test('renderFleet threads nginxPath into frontend volume, default keeps legacy path', () => {
  assert.match(renderFleet(example()).compose, /- \.\/tools\/fleet\/out\/nginx\.conf:\/etc\/nginx\/nginx\.conf:ro/);
  assert.match(renderFleet(example(), { nginxPath: './custom/out/nginx.conf' }).compose, /- \.\/custom\/out\/nginx\.conf:\/etc\/nginx\/nginx\.conf:ro/);
});

test('validator enforces port collisions, dashboard loopback, single honeypot', () => {
  const dup = clone();
  dup.published.push({ machine: 'honeypot', bind: 'external', hostPort: 6379, containerPort: 6380, proto: 'tcp' });
  assert.ok(validateFleet(dup).some((e) => e.includes('collision')));

  const dash = clone();
  dash.published.push({ machine: 'honeypot', bind: 'external', hostPort: 9091, containerPort: 9091, proto: 'tcp' });
  assert.ok(validateFleet(dash).some((e) => e.includes('loopback')));

  const two = clone();
  two.machines.push({ name: 'honeypot', role: 'honeypot', protocols: 'all' });
  assert.ok(validateFleet(two).length > 0);

  const badStream = clone();
  badStream.streams = [{ listen: 2222, to: 'honeypot:22' }];
  assert.ok(validateFleet(badStream).some((e) => e.includes('frontend must publish')));

  const badKind = clone();
  badKind.vhosts[1].upstream = 'app:80';
  assert.ok(validateFleet(badKind).some((e) => e.includes('decoy vhosts must point at the honeypot')));
});

test('renderFleet is deterministic and contains frontend, decoy vhost and stream', () => {
  const a = renderFleet(example());
  const b = renderFleet(example());
  assert.deepEqual(a, b);
  assert.match(a.compose, /frontend:/);
  assert.match(a.compose, /ports: !override/);
  assert.match(a.compose, /127\.0\.0\.1:9091:9091/);
  assert.match(a.nginx, /server_name example\.com/);
  assert.match(a.nginx, /server_name old\.example\.com/);
  assert.match(a.nginx, /listen 22;/);
  assert.match(a.nginx, /proxy_pass http:\/\/honeypot:8088;/);
});

test('gen-fleet CLI renders files and refuses invalid specs without writing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'genfleet-'));
  const ok = spawnSync(process.execPath, [GEN, '--input', EXAMPLE, '--out-dir', join(dir, 'out')], { encoding: 'utf8', cwd: ROOT });
  assert.equal(ok.status, 0, ok.stderr);
  assert.ok(existsSync(join(dir, 'out', 'compose.override.yml')));
  assert.ok(existsSync(join(dir, 'out', 'nginx.conf')));
  const bad = clone();
  bad.published.push({ machine: 'honeypot', bind: 'external', hostPort: 9091, containerPort: 9091, proto: 'tcp' });
  const badPath = join(dir, 'bad.json');
  writeFileSync(badPath, JSON.stringify(bad));
  const ko = spawnSync(process.execPath, [GEN, '--input', badPath, '--out-dir', join(dir, 'out2')], { encoding: 'utf8', cwd: ROOT });
  assert.equal(ko.status, 1);
  assert.ok(!existsSync(join(dir, 'out2', 'compose.override.yml')));
});

function runConsole(args, env = {}) {
  return spawnSync(process.execPath, [CONSOLE, ...args], {
    cwd: ROOT, encoding: 'utf8', timeout: 90000, env: { ...process.env, ...env },
  });
}

test('console: help and flag errors, unknown harness', () => {
  assert.equal(runConsole(['--help']).status, 0);
  assert.equal(runConsole(['--bogus']).status, 2);
  const missing = runConsole(['--harness']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /--harness needs a value/);
  assert.equal(runConsole(['--harness', 'nosuchharness']).status, 2);
  assert.equal(runConsole(['--rounds', 'abc']).status, 2);
});

test('console loop with stub harness: invalid spec then valid renders outputs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'genfleet-stub-'));
  const valid = {
    version: 1,
    machines: [{ name: 'honeypot', role: 'honeypot', protocols: 'all' }],
    published: [{ machine: 'honeypot', bind: 'external', hostPort: 6379, containerPort: 6379, proto: 'tcp' }],
    vhosts: [], streams: [],
  };
  const invalid = structuredClone(valid);
  invalid.published.push({ machine: 'honeypot', bind: 'external', hostPort: 6379, containerPort: 6380, proto: 'tcp' });
  const stubLines = [
    "import { readFileSync, writeFileSync, appendFileSync } from 'node:fs';",
    "const promptArg = process.argv.slice(2).join(' ');",
    "const pm = promptArg.match(/follow (\\S+?) exactly/);",
    "const promptText = pm ? readFileSync(pm[1], 'utf8') : promptArg;",
    "const out = ((promptText.match(/fleet JSON to (\\S+)/) || [])[1] || '').replace(/\\.$/, '');",
    "if (process.env.GW_STUB_LOG) appendFileSync(process.env.GW_STUB_LOG, 'x\\n');",
    `const VALID = ${JSON.stringify(valid)};`,
    `const INVALID = ${JSON.stringify(invalid)};`,
    "const second = promptText.includes('Round 2');",
    'writeFileSync(out, JSON.stringify(second ? VALID : INVALID, null, 2));',
    '',
  ];
  const stub = join(dir, 'stub-fleet.mjs');
  writeFileSync(stub, stubLines.join('\n'));
  const log = join(dir, 'stub.log');
  const outDir = join(dir, 'out');
  const res = runConsole([
    '--command', `node ${stub}`, '--rounds', '2', '--out-dir', outDir,
  ], { GW_STUB_LOG: log });
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
  const calls = readFileSync(log, 'utf8').split('\n').filter(Boolean).length;
  assert.equal(calls, 2);
  assert.ok(existsSync(join(outDir, 'fleet.json')));
  assert.ok(existsSync(join(outDir, 'compose.override.yml')));
  assert.match(readFileSync(join(outDir, 'compose.override.yml'), 'utf8'), /honeypot:/);
});
