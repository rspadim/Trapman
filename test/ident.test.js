import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import ident from '../src/net/ident.js';

const SECRET = 'test-secret-test-secret-test-secret';
let world, events, close, port;

function makeCtx({ extraCfg = {}, extraCtx = {}, secret = SECRET } = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.test',
    TRAP_DELAY_MS: '0',
    TRAP_HOST: '127.0.0.1',
    TRAP_RATE: '10000',
    TRAP_BURST: '100000',
    ...extraCfg,
  });
  const w = makeWorld(makeSeed(secret), cfg);
  const evs = [];
  return {
    cfg, world: w, events: evs,
    ctx: {
      cfg, world: w, seed: makeSeed(secret), censor: makeCensor(w),
      emit: (e) => evs.push(e), port: 0, host: '127.0.0.1', ...extraCtx,
    },
  };
}

// Raw client: collect everything until the (one-shot) server closes.
function query(p, payload, { halfClose = false } = {}) {
  return new Promise((resolve, reject) => {
    const sock = connect(p, '127.0.0.1');
    let data = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('timeout waiting for ident reply')); }, 8000);
    sock.on('data', (d) => { data += d.toString('utf8'); });
    sock.once('error', (e) => {
      clearTimeout(timer);
      // A rate-limited drop destroys the socket unread: RST, no reply bytes.
      if (e.code === 'ECONNRESET' || e.code === 'EPIPE') resolve(data);
      else reject(e);
    });
    sock.once('close', () => { clearTimeout(timer); resolve(data); });
    sock.once('connect', () => {
      if (halfClose) sock.end(payload);
      else sock.write(payload);
    });
  });
}
const lastEvent = (pred, evs = events) => [...evs].reverse().find(pred);
async function waitEvent(pred, what = 'ident event', evs = events) {
  const deadline = Date.now() + 5000;
  for (;;) {
    const ev = lastEvent(pred, evs);
    if (ev) return ev;
    if (Date.now() > deadline) throw new Error(`timeout waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}
const userIdReply = (lp, rp) => new RegExp(`^${lp}, ${rp} : USERID : UNIX : ([a-z0-9._-]+)\\r\\n$`);
const errorReply = (lp, rp) => `${lp}, ${rp} : ERROR : INVALID-PORT\r\n`;

before(async () => {
  const m = makeCtx();
  world = m.world;
  events = m.events;
  close = await ident.start(m.ctx);
  port = close.port;
});
after(async () => { await close(); });

test('descriptor shape and ephemeral bind', () => {
  assert.equal(ident.name, 'ident');
  assert.equal(ident.defaultPort, 113);
  assert.equal(ident.transport, 'tcp');
  assert.equal(typeof ident.start, 'function');
  assert.equal(typeof close, 'function');
  assert.ok(Number.isInteger(port) && port > 0 && port !== 113);
});

test('well-formed pair gets a USERID reply and a QUERY event', async () => {
  const data = await query(port, '12345, 80\r\n');
  const m = userIdReply(12345, 80).exec(data);
  assert.ok(m, JSON.stringify(data));
  const ev = await waitEvent((e) => e.proto === 'ident' && e.lp === 12345 && e.rp === 80);
  assert.equal(ev.userId, m[1]);
  assert.equal(ev.login, m[1]);
  assert.equal(ev.user, m[1]);
  assert.equal(ev.ops, 'USERID');
  assert.equal(ev.identType, 'UNIX');
  assert.equal(ev.malformed, false);
  assert.equal(ev.outcome, 'ok');
  assert.equal(ev.matched, false);
  assert.equal(ev.ip, '127.0.0.1');
  assert.ok(world.person(1).login !== null); // same world pool sanity
});

test('spaces/tabs tolerated, leading zeros normalised, LF-only works', async () => {
  assert.match(await query(port, '  21\t,\t443 \r\n'), userIdReply(21, 443));
  assert.match(await query(port, '042,080\r\n'), userIdReply(42, 80));
  assert.match(await query(port, '22,5555\n'), userIdReply(22, 5555));
});

test('answer is stable per pair (and reversed pair echoes reversed)', async () => {
  const a = await query(port, '12345, 80\r\n');
  const b = await query(port, '12345, 80\r\n');
  assert.equal(a, b);
  // Deterministically the login the world pool assigns to this pair.
  const expected = world.person(world.int(9000, 'ident', 12345, 80)).login;
  assert.equal(a, `12345, 80 : USERID : UNIX : ${expected}\r\n`);
  assert.match(await query(port, '80, 12345\r\n'), userIdReply(80, 12345));
});

test('query without CRLF but with EOF (half-close) is answered', async () => {
  assert.match(await query(port, '22, 5556', { halfClose: true }), userIdReply(22, 5556));
});

test('garbage and ops-field variants get INVALID-PORT, echoed as 0, 0', async () => {
  const cases = [
    'garbage\r\n',
    '\r\n',
    '12345\r\n',
    '1,2,3\r\n',
    '-1, 80\r\n',
    '+1, 80\r\n',
    '12x, 34\r\n',
    '123, 456 : USERID : UNIX : bob\r\n',
    '123, 456 : OPS : OTHER : bob\r\n',
    '123, 456 : ERROR : NO-USER\r\n',
    ', \r\n',
  ];
  for (const payload of cases) {
    const data = await query(port, payload);
    assert.equal(data, errorReply(0, 0), JSON.stringify(payload));
    const ev = await waitEvent((e) => e.proto === 'ident' && e.malformed && e.errorKind === 'INVALID-PORT' && e.query === payload.replace(/\r\n$/, ''));
    assert.equal(ev.outcome, 'malformed');
    assert.equal(ev.userId, null);
    assert.equal(ev.ops, 'ERROR');
  }
  // Binary garbage is likewise refused, never echoed raw.
  assert.equal(await query(port, Buffer.from([0xff, 0x00, 0x61, 0x0d, 0x0a])), errorReply(0, 0));
});

test('out-of-range ports are INVALID-PORT; boundary ports are valid', async () => {
  assert.equal(await query(port, '0, 80\r\n'), errorReply(0, 80));
  assert.equal(await query(port, '80, 65536\r\n'), errorReply(80, 65536));
  assert.equal(await query(port, '70000, 80\r\n'), errorReply(70000, 80));
  assert.match(await query(port, '1, 65535\r\n'), userIdReply(1, 65535));
  const ev = await waitEvent((e) => e.proto === 'ident' && e.lp === null && e.errorKind === 'INVALID-PORT');
  assert.equal(ev.malformed, true);
});

test('matched/reversed are logged against the real socket pair', async () => {
  const ask = (payloadFn) => new Promise((resolve, reject) => {
    const sock = connect(port, '127.0.0.1');
    let data = '';
    let peer = 0;
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('timeout')); }, 8000);
    sock.on('data', (d) => { data += d.toString('utf8'); });
    sock.once('error', reject);
    sock.once('close', () => { clearTimeout(timer); resolve({ data, peer }); });
    sock.once('connect', () => { peer = sock.localPort; sock.write(payloadFn(peer)); });
  });
  const fwd = await ask((peer) => `${port}, ${peer}\r\n`);
  assert.match(fwd.data, userIdReply(port, fwd.peer));
  const evF = await waitEvent((e) => e.proto === 'ident' && e.matched === true);
  assert.equal(evF.lp, port);
  assert.equal(evF.rp, fwd.peer);

  const rev = await ask((peer) => `${peer}, ${port}\r\n`);
  assert.match(rev.data, userIdReply(rev.peer, port));
  const evR = await waitEvent((e) => e.proto === 'ident' && e.reversed === true && e.matched === false);
  assert.equal(evR.lp, rev.peer);
  assert.equal(evR.rp, port);
});

test('oversize line gets INVALID-PORT and the server survives', async () => {
  const big = `1,${'9'.repeat(2000)}\r\n`;
  assert.equal(await query(port, big), errorReply(0, 0));
  const ev = await waitEvent((e) => e.proto === 'ident' && e.malformed && e.query.length === 256);
  assert.equal(ev.lp, null);
  assert.match(await query(port, '123, 456\r\n'), userIdReply(123, 456));
});

test('one-shot: only the first line is answered, then EOF', async () => {
  const data = await query(port, '111, 222\r\n333, 444\r\n');
  assert.match(data, userIdReply(111, 222));
  assert.equal(data.split('\r\n').filter(Boolean).length, 1);
});

test('connect then EOF with no bytes: silent close, malformed event, server survives', async () => {
  const data = await query(port, '', { halfClose: true });
  assert.equal(data, '');
  const ev = await waitEvent((e) => e.proto === 'ident' && e.query === '' && e.outcome === 'malformed');
  assert.equal(ev.errorKind, 'INVALID-PORT');
  assert.equal(ev.bytesOut, 0);
  assert.match(await query(port, '123, 456\r\n'), userIdReply(123, 456));
});

test('same secret on a fresh listener returns the same login (restart stability)', async (t) => {
  const m = makeCtx();
  const c2 = await ident.start(m.ctx);
  t.after(async () => { await c2(); });
  assert.equal(await query(c2.port, '12345, 80\r\n'), await query(port, '12345, 80\r\n'));
});

test('per-IP rate limit drops excess queries without a reply', async (t) => {
  const m = makeCtx({ extraCfg: { TRAP_RATE: '0.1', TRAP_BURST: '1' } });
  const c2 = await ident.start(m.ctx);
  t.after(async () => { await c2(); });
  assert.match(await query(c2.port, '123, 456\r\n'), userIdReply(123, 456));
  assert.equal(await query(c2.port, '123, 456\r\n'), '');
  const ev = await waitEvent((e) => e.proto === 'ident' && e.outcome === 'refused', 'rate-limit event', m.events);
  assert.equal(ev.errorKind, 'RATE-LIMITED');
  assert.equal(ev.status, 429);
});

test('tarpit pause scales with cfg.delayMs', async (t) => {
  const m = makeCtx({ extraCfg: { TRAP_DELAY_MS: '300' } });
  const c2 = await ident.start(m.ctx);
  t.after(async () => { await c2(); });
  const t0 = Date.now();
  const data = await query(c2.port, '123, 456\r\n');
  const elapsed = Date.now() - t0;
  assert.match(data, userIdReply(123, 456));
  assert.ok(elapsed >= 200 && elapsed < 4000, `elapsed ${elapsed}ms`);
});

test('ctx.tarpit.delay is honoured when supplied', async (t) => {
  const calls = [];
  const m = makeCtx({
    extraCtx: {
      tarpit: {
        delay: (label) => { calls.push(label); return 120; },
      },
    },
  });
  const c2 = await ident.start(m.ctx);
  t.after(async () => { await c2(); });
  const t0 = Date.now();
  assert.match(await query(c2.port, '123, 456\r\n'), userIdReply(123, 456));
  assert.ok(Date.now() - t0 >= 100, 'tarpit delay applied');
  assert.deepEqual(calls, ['ident']);
});
