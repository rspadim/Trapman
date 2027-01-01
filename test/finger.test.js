import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import finger from '../src/net/finger.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';

const SECRET = 'finger-test-secret-finger-test-secret-0123';
let cfg, world, events, close, port;

const lastEvent = (pred = () => true) => [...events].reverse().find((e) => e.proto === 'finger' && pred(e));

// Raw socket client: send one query, collect until the server closes.
function query(p, data, { raw = false, end = false, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = connect(p, '127.0.0.1');
    let out = '', settled = false;
    const to = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch { /* ignore */ }
      reject(new Error('timeout waiting for Finger response/close'));
    }, timeoutMs);
    sock.on('data', (d) => { out += d.toString('utf8'); });
    sock.on('error', () => { /* close follows */ });
    sock.on('close', () => {
      if (settled) return;
      settled = true;
      clearTimeout(to);
      resolve(out);
    });
    sock.on('connect', () => {
      sock.write(raw ? data : `${data}\r\n`);
      if (end) sock.end();
    });
  });
}

before(async () => {
  cfg = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_HOST: '127.0.0.1',
  });
  world = makeWorld(makeSeed(SECRET), cfg);
  events = [];
  close = await finger.start({
    cfg, world, seed: world.seed, port: 0, host: '127.0.0.1',
    emit: (ev) => events.push(ev),
  });
  port = close.port;
  assert.ok(Number.isInteger(port) && port > 0);
});

after(async () => { await close(); });

test('descriptor shape and ephemeral bind', () => {
  assert.equal(finger.name, 'finger');
  assert.equal(finger.defaultPort, 79);
  assert.equal(finger.transport, 'tcp');
  assert.equal(typeof finger.start, 'function');
  assert.equal(typeof close, 'function');
  assert.equal(close.port, port);
});

test('no banner on connect', async (t) => {
  const sock = connect(port, '127.0.0.1');
  t.after(() => { try { sock.destroy(); } catch { /* ignore */ } });
  let out = '';
  sock.on('data', (d) => { out += d.toString('utf8'); });
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(out, '');
});

test('known user (world.person login) gets planful output, then close', async () => {
  const person = world.person(7);
  const body = await query(port, person.login);
  assert.match(body, new RegExp(`Login: ${person.login}\\b`));
  assert.match(body, new RegExp(`Name: ${person.name}`));
  assert.match(body, new RegExp(`Directory: /home/${person.login}\\b`));
  assert.match(body, /Shell: \/bin\/sh/);
  assert.match(body, /Last login: .*on ttyS\d/);
  assert.match(body, /\.plan file for /);
  assert.match(body, /Project: \S+/);
  assert.ok(!body.includes('Home Phone:'), 'phone is /W-only');
  const ev = lastEvent((e) => e.queryUser === person.login);
  assert.ok(ev, 'QUERY event emitted');
  assert.equal(ev.proto, 'finger');
  assert.equal(ev.method, 'QUERY');
  assert.equal(ev.found, true);
  assert.equal(ev.matched, true);
  assert.equal(ev.verbose, false);
  assert.equal(ev.hostArg, '');
  assert.equal(ev.transport, 'tcp');
});

test('known user output is deterministic across calls', async () => {
  const person = world.person(7);
  const a = await query(port, person.login);
  const b = await query(port, person.login);
  assert.equal(a, b);
});

test('leading -l, /W suffix and @host are stripped; host logged, answered locally', async () => {
  const person = world.person(3);
  const body = await query(port, `-l ${person.login}/W@somewhere.example`);
  assert.match(body, new RegExp(`Login: ${person.login}\\b`));
  assert.match(body, /Home Phone: \+46 31 \d+ \d+/);
  const ev = lastEvent((e) => e.queryUser === person.login && e.verbose === true);
  assert.ok(ev, 'event for /W query');
  assert.equal(ev.hostArg, 'somewhere.example');
  assert.equal(ev.found, true);
});

test('lookup by name fragment', async () => {
  const person = world.person(11);
  const body = await query(port, person.name);
  assert.match(body, new RegExp(`Name: ${person.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  const ev = lastEvent((e) => e.queryUser === person.name);
  assert.ok(ev && ev.found === true);
});

test('unknown user gets a plausible negative', async () => {
  const body = await query(port, 'nosuchuser999');
  assert.match(body, /^User nosuchuser999 does not exist\.\r\n$/);
  const ev = lastEvent((e) => e.queryUser === 'nosuchuser999');
  assert.ok(ev);
  assert.equal(ev.found, false);
  assert.equal(ev.matched, false);
});

test('empty query lists users (capped at 20) under a System header', async () => {
  const body = await query(port, '');
  const lines = body.split('\r\n').filter(Boolean);
  assert.match(lines[0], /^System: \S+ \(Linux [^)]+\)  Uptime: \d+ days, \d+ hours,/);
  assert.match(lines[1], /^Login\s+Name\s+Tty\s+Idle$/);
  const rows = lines.slice(2);
  assert.ok(rows.length >= 1 && rows.length <= 20, `row count ${rows.length} within cap`);
  assert.ok(rows[0].startsWith(world.person(0).login), 'first row is the first pool person');
  for (const row of rows) assert.match(row, /^(\S+) (.+?) (ttyS\d)\s+(\S.*)$/);
});

test('empty query is deterministic too', async () => {
  assert.equal(await query(port, ''), await query(port, ''));
});

test('"@host" alone is a list query with the host logged', async () => {
  const body = await query(port, '@elsewhere.test');
  assert.match(body, /^System: /);
  const ev = lastEvent((e) => e.hostArg === 'elsewhere.test' && e.queryUser === '');
  assert.ok(ev);
  assert.equal(ev.kind, 'list');
});

test('LF-terminated query works', async () => {
  const person = world.person(5);
  const body = await query(port, `${person.login}\n`, { raw: true });
  assert.match(body, new RegExp(`Login: ${person.login}\\b`));
});

test('half-closed partial line (no CRLF) is answered', async () => {
  const person = world.person(5);
  const body = await query(port, person.login, { raw: true, end: true });
  assert.match(body, new RegExp(`Login: ${person.login}\\b`));
});

test('oversized query is capped, answered too-big and closed', async () => {
  const body = await query(port, 'x'.repeat(2000), { raw: true });
  assert.match(body, /^User x+ does not exist\.\r\n$/);
  const ev = lastEvent((e) => e.outcome === 'too-big');
  assert.ok(ev);
  assert.ok(ev.queryUser.length <= 256);
  assert.equal(ev.found, false);
});

test('fake world pool: people array + name-fragment lookup, no seed fns', async (t) => {
  const evs = [];
  const fakeWorld = {
    people: [
      { name: 'Ada Lovelace', login: 'ada', team: 'Platform' },
      { name: 'Alan Turing', login: 'alan', team: 'Research' },
    ],
  };
  const c = await finger.start({
    cfg: { delayMs: 0, domain: 'fallback.test', host: '127.0.0.1' },
    world: fakeWorld, port: 0, host: '127.0.0.1', emit: (e) => evs.push(e),
  });
  t.after(async () => { await c(); });
  assert.match(await query(c.port, 'ada@whatever.test'), /Login: ada\r\n/);
  assert.match(await query(c.port, 'turing'), /Login: alan\r\n/);
  assert.match(await query(c.port, 'LOVELACE'), /Name: Ada Lovelace/);
  const ev = [...evs].reverse().find((e) => e.queryUser === 'ada');
  assert.ok(ev && ev.found === true && ev.hostArg === 'whatever.test');
});

test('fallback samples when no world at all: list login can be queried back', async (t) => {
  const c = await finger.start({
    cfg: { delayMs: 0, domain: 'fallback.test', host: '127.0.0.1' },
    port: 0, host: '127.0.0.1', emit: () => {},
  });
  t.after(async () => { await c(); });
  const list = await query(c.port, '');
  const lines = list.split('\r\n').filter(Boolean);
  assert.ok(lines.length >= 3, 'fallback list has rows');
  const login = lines[2].split(/\s+/)[0];
  assert.match(await query(c.port, login), new RegExp(`Login: ${login}\\r\\n`));
});

test('rate limit: burst-1 bucket refuses the immediate second query', async (t) => {
  const evs = [];
  const c = await finger.start({
    cfg: { delayMs: 0, domain: 'example.test', host: '127.0.0.1', rate: 0.1, burst: 1 },
    world, seed: world.seed, port: 0, host: '127.0.0.1', emit: (e) => evs.push(e),
  });
  t.after(async () => { await c(); });
  const first = await query(c.port, world.person(2).login);
  assert.match(first, /Login: /);
  const second = await query(c.port, world.person(2).login);
  assert.equal(second, '');
  assert.ok(evs.some((e) => e.outcome === 'refused'));
});

test('tarpit is scaled by cfg.delayMs and goes through ctx.tarpit.after', async (t) => {
  let afterCalls = 0;
  const tarpit = {
    after: (ms, fn) => {
      afterCalls++;
      return new Promise((r) => setTimeout(() => { if (typeof fn === 'function') fn(); r(); }, ms));
    },
  };
  const c = await finger.start({
    cfg: { delayMs: 100, domain: 'example.test', host: '127.0.0.1', rate: 10000, burst: 100000 },
    world, seed: world.seed, port: 0, host: '127.0.0.1', tarpit, emit: () => {},
  });
  t.after(async () => { await c(); });
  const t0 = Date.now();
  const body = await query(c.port, world.person(4).login);
  const elapsed = Date.now() - t0;
  assert.match(body, /Login: /);
  assert.ok(elapsed >= 80, `tarpit delay applied (scaled 100/250 of 300-1000ms), got ${elapsed}ms`);
  assert.ok(afterCalls >= 1, 'ctx.tarpit.after was used');
});
