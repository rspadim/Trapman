import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import memcached from '../src/net/memcached.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'memcached-test-secret-memcached-test-secret-0123456789';
const BASE = 'example.test';

// Fake-ctx harness: real world from the fixed test secret, an events sink,
// ephemeral loopback bind. delayMs=0 keeps every test instant.
function makeCtx({ env = {}, ctxOverride = {} } = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_HOST: '127.0.0.1',
    ...env,
  });
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  const captures = [];
  const ctx = {
    cfg, world, seed: world.seed,
    censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    capture: (e) => captures.push(e),
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(String(ip).replace(/^::ffff:/, ''))),
    port: 0, host: '127.0.0.1',
    ...ctxOverride,
  };
  return { cfg, world, events, captures, ctx };
}

// Raw text client with a consumable receive buffer.
function connectClient(port) {
  return new Promise((resolveClient, rejectClient) => {
    const sock = connect(port, '127.0.0.1');
    let buf = '';
    const waiters = new Set();
    const notify = () => {
      for (const w of [...waiters]) {
        if (w.pred(buf)) { waiters.delete(w); clearTimeout(w.t); w.resolve(); }
      }
    };
    sock.on('data', (d) => { buf += d.toString('latin1'); notify(); });
    sock.once('error', rejectClient);
    sock.once('connect', () => {
      sock.off('error', rejectClient);
      sock.on('error', () => {});
      const waitFor = (pred, ms = 4000) => new Promise((res, rej) => {
        if (pred(buf)) return res();
        const w = { pred, resolve: res };
        w.t = setTimeout(() => { waiters.delete(w); rej(new Error(`timeout waiting; buffered=${JSON.stringify(buf)}`)); }, ms);
        waiters.add(w);
      });
      resolveClient({
        sock,
        send: (text) => sock.write(text),
        buffered: () => buf,
        takeUntil: async (marker) => {
          await waitFor((b) => b.includes(marker));
          const i = buf.indexOf(marker) + marker.length;
          const out = buf.slice(0, i);
          buf = buf.slice(i);
          return out;
        },
        waitClosed: () => new Promise((r) => sock.once('close', r)),
        destroy: () => { try { sock.destroy(); } catch { /* ignore */ } },
      });
    });
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let main;

before(async () => {
  main = makeCtx();
  main.close = await memcached.start(main.ctx);
  main.port = main.close.port;
  assert.ok(Number.isInteger(main.port) && main.port > 0, 'ephemeral port bound');
});
after(async () => { await main.close(); });

test('descriptor shape + handle attachments', () => {
  assert.equal(memcached.name, 'memcached');
  assert.equal(memcached.defaultPort, 11211);
  assert.equal(memcached.transport, 'tcp');
  assert.equal(typeof memcached.start, 'function');
  assert.equal(typeof main.close, 'function');
  assert.ok(main.close.server, 'server attached');
  assert.equal(typeof main.close.drain, 'function');
  assert.ok(Array.isArray(main.close.seededKeys) && main.close.seededKeys.length >= 4, 'seeded keys exposed');
});

test('version + stats agree; stats slabs/items minimal', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send('version\r\n');
  const v = await c.takeUntil('\r\n');
  assert.match(v, /^VERSION 1\.6\.\d+\r\n$/);
  const version = v.trim().split(' ')[1];

  c.send('stats\r\n');
  const stats = await c.takeUntil('END\r\n');
  assert.ok(stats.includes(`STAT version ${version}`), 'stats version matches version cmd');
  for (const k of ['STAT curr_items', 'STAT total_connections', 'STAT cmd_get', 'STAT bytes', 'STAT pid']) {
    assert.ok(stats.includes(k), `stats has ${k}`);
  }

  c.send('stats slabs\r\n');
  const slabs = await c.takeUntil('END\r\n');
  assert.match(slabs, /STAT 1:chunk_size \d+/);
  assert.match(slabs, /STAT 1:used_chunks \d+/);
  assert.ok(slabs.endsWith('END\r\n'));

  c.send('stats items\r\n');
  const items = await c.takeUntil('END\r\n');
  assert.match(items, /STAT items:1:number \d+/);
  assert.match(items, /STAT items:1:age \d+/);
});

test('seeded dataset: session + counter keys hit, unknown key misses', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  const sessionKey = main.close.seededKeys.find((k) => k.startsWith('session:'));
  assert.ok(sessionKey, 'seeded session key present');
  c.send(`get ${sessionKey}\r\n`);
  const hit = await c.takeUntil('END\r\n');
  assert.match(hit, new RegExp(`^VALUE ${sessionKey.replace(/[:]/g, '\\:')} 0 \\d+\\r\\n`));
  assert.ok(hit.includes('@'), 'session JSON carries an e-mail');
  const valueLen = Number(/^VALUE .*? 0 (\d+)\r\n/.exec(hit)[1]);
  const data = hit.split('\r\n')[1];
  assert.equal(Buffer.byteLength(data, 'latin1'), valueLen);

  const counterKey = main.close.seededKeys.find((k) => k.startsWith('counter:'));
  assert.ok(counterKey, 'seeded counter key present');

  c.send('get definitely-not-a-real-key-zzz\r\n');
  assert.equal(await c.takeUntil('END\r\n'), 'END\r\n', 'miss replies END only');
});

test('set/get/gets roundtrip, add/replace/cas semantics', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());

  c.send('set hk1 7 0 5\r\nhello\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'STORED\r\n');

  c.send('get hk1\r\n');
  assert.equal(await c.takeUntil('END\r\n'), 'VALUE hk1 7 5\r\nhello\r\nEND\r\n');

  c.send('add hk1 0 0 2\r\nno\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'NOT_STORED\r\n', 'add on existing key refused');

  c.send('replace hk-missing 0 0 2\r\nno\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'NOT_STORED\r\n', 'replace on missing key refused');

  c.send('gets hk1\r\n');
  const got = await c.takeUntil('END\r\n');
  const m = /^VALUE hk1 7 5 (\d+)\r\nhello\r\nEND\r\n$/.exec(got);
  assert.ok(m, `gets returns a cas token: ${JSON.stringify(got)}`);
  const cas = m[1];

  c.send(`cas hk1 7 0 5 ${Number(cas) + 1}\r\nworld\r\n`);
  assert.equal(await c.takeUntil('\r\n'), 'EXISTS\r\n', 'cas with stale token refused');

  c.send(`cas hk1 9 0 5 ${cas}\r\nworld\r\n`);
  assert.equal(await c.takeUntil('\r\n'), 'STORED\r\n', 'cas with current token stores');

  c.send('get hk1\r\n');
  assert.equal(await c.takeUntil('END\r\n'), 'VALUE hk1 9 5\r\nworld\r\nEND\r\n');
});

test('delete + incr/decr (incl. NOT_FOUND and non-numeric CLIENT_ERROR)', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());

  c.send('set cnt1 0 0 2\r\n41\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'STORED\r\n');
  c.send('incr cnt1 1\r\n');
  assert.equal(await c.takeUntil('\r\n'), '42\r\n');
  c.send('decr cnt1 2\r\n');
  assert.equal(await c.takeUntil('\r\n'), '40\r\n');
  c.send('incr missing-counter 1\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'NOT_FOUND\r\n');

  c.send('set word1 0 0 5\r\nhello\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'STORED\r\n');
  c.send('incr word1 1\r\n');
  assert.match(await c.takeUntil('\r\n'), /^CLIENT_ERROR /);

  c.send('delete cnt1\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'DELETED\r\n');
  c.send('delete cnt1\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'NOT_FOUND\r\n');
});

test('noreply suppresses the reply but still stores', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send('set quiet1 0 0 3 noreply\r\nabc\r\n');
  await sleep(300);
  assert.equal(c.buffered(), '', 'no reply bytes for noreply set');
  c.send('get quiet1\r\n');
  assert.equal(await c.takeUntil('END\r\n'), 'VALUE quiet1 0 3\r\nabc\r\nEND\r\n');
});

test('malformed input -> ERROR, connection stays usable; blank lines ignored', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());

  c.send('boguscommand\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'ERROR\r\n');

  c.send('set bad1 0 0 banana\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'ERROR\r\n', 'non-numeric byte count is malformed');

  c.send('\r\nversion\r\n');
  const reply = await c.takeUntil('\r\n');
  assert.match(reply, /^VERSION 1\.6\./, 'blank line produced no reply bytes before VERSION');
});

test('meta subset: mg miss EN, ms HD, mg hit VA', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send('mg no-such-meta-key\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'EN\r\n');
  c.send('ms meta1 4\r\nDATA\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'HD\r\n');
  c.send('mg meta1\r\n');
  assert.equal(await c.takeUntil('\r\nDATA\r\n') + '', 'VA 4\r\nDATA\r\n');
  c.send('mn\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'MN\r\n');
});

test('events carry cmd/key/result but never stored values', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  const at = main.events.length;
  c.send('set secretval1 0 0 17\r\nTOPSECRET-VALUE-X\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'STORED\r\n');
  c.send('get secretval1\r\n');
  await c.takeUntil('END\r\n');
  const fresh = main.events.slice(at).filter((e) => e.proto === 'memcached');
  assert.ok(fresh.length >= 2, 'per-command events emitted');
  assert.ok(fresh.some((e) => e.cmd === 'set' && e.key === 'secretval1' && e.result === 'stored'));
  assert.ok(fresh.some((e) => e.cmd === 'get' && e.result === 'hit'));
  assert.ok(!JSON.stringify(main.events).includes('TOPSECRET-VALUE-X'), 'stored value never reaches events');
  assert.ok(!JSON.stringify(main.captures).includes('TOPSECRET-VALUE-X'), 'stored value never reaches captures');
});

test('quit closes the connection', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send('quit\r\n');
  await Promise.race([
    c.waitClosed(),
    sleep(3000).then(() => { throw new Error('server did not close after quit'); }),
  ]);
});

test('flush_all clears the store (seeded keys miss afterwards)', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  const sessionKey = main.close.seededKeys.find((k) => k.startsWith('session:'));
  c.send('flush_all\r\n');
  assert.equal(await c.takeUntil('\r\n'), 'OK\r\n');
  c.send(`get ${sessionKey}\r\n`);
  assert.equal(await c.takeUntil('END\r\n'), 'END\r\n');
});

test('close is idempotent and drain exists', async () => {
  assert.equal(typeof main.close.drain, 'function');
  await main.close.drain(100);
  await main.close();
  await main.close();
});
