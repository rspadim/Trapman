import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../tools/replay/replay.mjs', import.meta.url));
const run = (args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 20000 });

// 2027-01-01T12:00:00.000Z — event ts are epoch ms, as logged.
const T = Date.UTC(2027, 0, 1, 12, 0, 0);
const iso = (off) => new Date(T + off).toISOString();

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'replay-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Deliberately out of order: output must sort by ts. One blank line, and
  // the file ends in a torn (half-written) line with no newline.
  const a = [
    { ts: T + 3000, proto: 'ssh', ip: '203.0.113.9', sid: 'ab12cd34', method: 'AUTH', user: '[hidden:u1]', path: '/ssh/login', status: 401, host: 'ssh', techniques: ['password spraying'] },
    { ts: T + 6000, proto: 'dns', ip: '192.0.2.55', sid: 'bb22', event: 'query', host: 'dns' },
    { ts: T + 1000, proto: 'http', ip: '198.51.100.7', sid: 'aa11', method: 'GET', host: 'api.example', path: '/v1/users', status: 200, bytes: 123 },
    { ts: T + 2000, proto: 'ssh', ip: '203.0.113.9', sid: 'ab12cd34', method: 'AUTH', user: '[hidden:u1]', path: '/ssh/login', status: 200, host: 'ssh' },
    { ts: T + 4000, proto: 'http', ip: '198.51.100.7', sid: 'aa11', method: 'POST', host: 'api.example', path: '/v1/login', status: 401, auth: false },
    { ts: T + 5000, proto: 'http', ip: '192.0.2.55', sid: 'bb22', method: 'GET', path: '/missing', status: 404 },
  ];
  const fileA = join(dir, 'a.jsonl');
  await writeFile(fileA, `${a.map((e) => JSON.stringify(e)).join('\n')}\n\n{"ts":${T + 7000},"proto":"ssh","ip`);

  const b = [
    { ts: T + 1000, proto: 'http', ip: '198.51.100.7', sid: 'aa11', method: 'GET', host: 'api.example', path: '/v1/users', status: 200 },
    { ts: T + 9000, proto: 'http', ip: '203.0.113.9', sid: 'cc33', method: 'GET', host: 'api.example', path: '/v1/missing', status: 404 },
    { ts: T + 2000, proto: 'ssh', ip: '203.0.113.9', sid: 'ab12cd34', method: 'AUTH', user: '[hidden:u1]', path: '/ssh/login', status: 401, host: 'ssh' },
  ];
  const fileB = join(dir, 'b.jsonl');
  await writeFile(fileB, `${b.map((e) => JSON.stringify(e)).join('\n')}\n`);

  // Run markers as written by Telemetry.startRun: {ts, run:{id,name,from}}.
  const runFile = join(dir, 'runs.jsonl');
  const runLines = [
    JSON.stringify({ ts: T + 1000, proto: 'http', ip: '198.51.100.7', sid: 'aa11', method: 'GET', host: 'api.example', path: '/before', status: 200 }),
    JSON.stringify({ ts: T + 2500, run: { id: 'rxyz', name: 'Run X', from: T + 2500 } }),
    JSON.stringify({ ts: T + 3000, proto: 'http', ip: '198.51.100.7', sid: 'aa11', method: 'GET', host: 'api.example', path: '/after', status: 200 }),
  ];
  await writeFile(runFile, `${runLines.join('\n')}\n`);

  return { dir, fileA, fileB, runFile };
}

test('tcpdump mode: sorted lines, AUTH FAIL, missing fields as -, torn line skipped', async (t) => {
  const { fileA } = await fixture(t);
  const r = run([fileA]);
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trim().split('\n');
  assert.equal(lines.length, 6);
  assert.ok(lines[0].startsWith(`${iso(1000)} proto=http ip=198.51.100.7 sid=aa11 GET`), lines[0]);
  assert.ok(lines[0].includes('path=/v1/users status=200'), lines[0]);
  const fail = lines.find((l) => l.includes('AUTH FAIL'));
  assert.ok(fail, r.stdout);
  assert.ok(fail.startsWith(`${iso(3000)} proto=ssh ip=203.0.113.9 sid=ab12cd34 AUTH FAIL user=[hidden:u1] path=/ssh/login status=401`), fail);
  assert.ok(lines.some((l) => l.includes('AUTH OK') && l.includes(iso(2000))), r.stdout);
  const dns = lines.find((l) => l.includes('proto=dns'));
  assert.ok(dns.includes('user=- path=- status=-'), dns);
  assert.match(r.stderr, /skipped 1 bad line/);
});

test('tcpdump mode: proto/sid/ip/since filters and --limit trailer', async (t) => {
  const { fileA } = await fixture(t);

  let r = run([fileA, '--proto', 'ssh']);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim().split('\n').length, 2);
  assert.ok(r.stdout.trim().split('\n').every((l) => l.includes('proto=ssh')));

  r = run([fileA, '--proto', 'ssh', '--since', iso(2500)]);
  assert.equal(r.stdout.trim().split('\n').length, 1);
  assert.ok(r.stdout.includes('AUTH FAIL'));

  r = run([fileA, '--ip', '192.0.2.55']);
  assert.equal(r.stdout.trim().split('\n').length, 2);

  r = run([fileA, '--sid', 'aa11', '--limit', '1']);
  const lines = r.stdout.trim().split('\n');
  assert.equal(lines.length, 2);
  assert.equal(lines[1], '… 1 more');
});

test('summary mode: per-proto counts, top lists, span, hosts, techniques', async (t) => {
  const { fileA } = await fixture(t);
  const r = run([fileA, '--format', 'summary']);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Events: 6/);
  assert.match(r.stdout, new RegExp(`First: ${iso(1000).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.match(r.stdout, /Span: 0d 0h 0m 5s/);
  assert.match(r.stdout, /ssh\s+2\s+2\s+1/); // proto, events, auth attempts, auth-ok
  assert.match(r.stdout, /http\s+3\s+1\s+0/);
  assert.match(r.stdout, /dns\s+1\s+0\s+0/);
  assert.match(r.stdout, /203\.0\.113\.9\s+2/);
  assert.match(r.stdout, /ab12cd34\s+2/);
  assert.match(r.stdout, /\/ssh\/login\s+2/);
  assert.match(r.stdout, /Distinct hosts: 3/);
  assert.match(r.stdout, /Techniques:/);
  assert.match(r.stdout, /password spraying\s+1/);
});

test('svg mode: writes an animated chart file', async (t) => {
  const { dir, fileA } = await fixture(t);
  const out = join(dir, 'chart.svg');
  const r = run([fileA, '--format', 'svg', '--out', out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, '');
  const svg = await readFile(out, 'utf8');
  assert.ok(svg.includes('<svg'));
  assert.ok(svg.includes('<animate'));
  assert.ok(svg.includes('Cumulative distinct hosts'));
});

test('compare mode: side-by-side per-proto counts with delta and spans', async (t) => {
  const { fileA, fileB } = await fixture(t);
  const r = run(['--compare', fileA, fileB]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /http\s+3\s+2\s+-1/);
  assert.match(r.stdout, /ssh\s+2\s+1\s+-1/);
  assert.match(r.stdout, /dns\s+1\s+0\s+-1/);
  assert.match(r.stdout, /Events:\s+a=6 b=3 delta=-3/);
  assert.match(r.stdout, /Span a: 0d 0h 0m 5s/);
  assert.match(r.stdout, /Span b: 0d 0h 0m 8s/);
});

test('--run selects the run interval from marker lines', async (t) => {
  const { runFile } = await fixture(t);
  let r = run([runFile, '--run', 'rxyz']);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.stdout.includes('path=/after'));
  assert.ok(!r.stdout.includes('path=/before'));

  r = run([runFile, '--run', 'first']); // implicit run before any marker
  assert.ok(r.stdout.includes('path=/before'));
  assert.ok(!r.stdout.includes('path=/after'));
});

test('multiple input files merge into one sorted view', async (t) => {
  const { fileA, fileB } = await fixture(t);
  const r = run([fileA, fileB]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim().split('\n').length, 9);
});

test('missing file exits nonzero; no input exits 2; --help exits 0', async (t) => {
  const { dir } = await fixture(t);
  let r = run([join(dir, 'does-not-exist.jsonl')]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does-not-exist\.jsonl/);

  r = run([]);
  assert.equal(r.status, 2);

  r = run(['--proto', 'ssh']); // options but no input file
  assert.equal(r.status, 2);

  r = run(['--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage:/);
});
