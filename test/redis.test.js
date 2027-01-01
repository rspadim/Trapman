// Raw-socket tests for src/net/redis.js with a minimal fake ctx harness
// (loopback port 0, in-memory events/captures arrays, real world + censor).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { existsSync, mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import redisListener, { redisListener as namedListener, WEAK_PASSWORDS } from '../src/net/redis.js';

const SECRET = 'test-secret-test-secret-test-secret';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function makeHarness(cfgOver = {}) {
  const cfg = loadConfig({
    TRAP_HOST: '127.0.0.1', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000',
    TRAP_MAX_ACTIVE: '100', TRAP_DOMAIN: 'tarnwick.localhost', TRAP_EPOCH: '2026-12-20',
  });
  Object.assign(cfg, {
    redisPort: 0, redisIdleMs: 30000, redisStallMs: 400, delayMs: 0,
    ...cfgOver,
  });
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  const captures = [];
  const ctx = {
    cfg, world, seed: world.seed, name: 'redis',
    emit: (ev) => events.push(ev),
    capture: (entry) => captures.push(entry),
    censor: makeCensor(world),
    listen: (server, port, host) => new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server.address().port));
    }),
  };
  const defaultPass = world.pick(WEAK_PASSWORDS, 'redis', 'default-pass');
  const appUser = `${world.pick(['app', 'svc', 'worker', 'sync'], 'redis', 'app-user')}${1 + world.int(3, 'redis', 'app-user-n')}`;
  const appPass = world.pick(WEAK_PASSWORDS, 'redis', 'app-pass');
  const sidLoopback = world.hex(8, 'sid', '127.0.0.1');
  const token = world.cred('db', sidLoopback);
  return { cfg, world, events, captures, ctx, defaultPass, appUser, appPass, sidLoopback, token };
}

async function boot(cfgOver = {}) {
  const h = makeHarness(cfgOver);
  const closeFn = await redisListener.start(h.ctx);
  assert.equal(typeof closeFn, 'function');
  assert.ok(Number.isInteger(closeFn.port) && closeFn.port > 0, 'ephemeral port bound');
  return { ...h, closeFn, port: closeFn.port };
}
async function withServer(fn, cfgOver = {}) {
  const h = await boot(cfgOver);
  try { return await fn(h); } finally { await h.closeFn(); }
}

// --- tiny RESP client -------------------------------------------------------
function encCmd(...args) {
  const parts = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) {
    const b = Buffer.isBuffer(a) ? a : Buffer.from(String(a));
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n'));
  }
  return Buffer.concat(parts);
}
function tryParseReply(buf) {
  if (!buf.length) return null;
  const type = String.fromCharCode(buf[0]);
  const lineEnd = buf.indexOf('\r\n');
  const readLine = (from) => {
    const e = buf.indexOf('\r\n', from);
    return e < 0 ? null : { line: buf.toString('latin1', from, e), next: e + 2 };
  };
  if (type === '+' || type === '-' || type === ':') {
    if (lineEnd < 0) return null;
    const v = buf.toString('latin1', 1, lineEnd);
    const kind = type === '+' ? 'simple' : type === '-' ? 'error' : 'int';
    return { reply: { type: kind, value: kind === 'int' ? Number(v) : v }, rest: buf.subarray(lineEnd + 2) };
  }
  if (type === '#') {
    if (buf.length < 3) return null;
    return { reply: { type: 'bool', value: buf[1] === 0x74 }, rest: buf.subarray(3) };
  }
  if (type === ',') {
    if (lineEnd < 0) return null;
    return { reply: { type: 'double', value: buf.toString('latin1', 1, lineEnd) }, rest: buf.subarray(lineEnd + 2) };
  }
  if (type === '_') {
    if (buf.length < 3) return null;
    return { reply: { type: 'null3', value: null }, rest: buf.subarray(3) };
  }
  if (type === '$') {
    const h = readLine(1);
    if (!h) return null;
    const len = Number(h.line);
    if (len === -1) return { reply: { type: 'bulk', value: null }, rest: buf.subarray(h.next) };
    if (buf.length < h.next + len + 2) return null;
    return { reply: { type: 'bulk', value: Buffer.from(buf.subarray(h.next, h.next + len)) }, rest: buf.subarray(h.next + len + 2) };
  }
  if (type === '*' || type === '~') {
    const h = readLine(1);
    if (!h) return null;
    const count = Number(h.line);
    if (count === -1) return { reply: { type: 'array', value: null }, rest: buf.subarray(h.next) };
    let rest = buf.subarray(h.next);
    const items = [];
    for (let i = 0; i < count; i++) {
      const one = tryParseReply(rest);
      if (!one) return null;
      items.push(one.reply);
      rest = one.rest;
    }
    return { reply: { type: type === '~' ? 'set' : 'array', value: items }, rest };
  }
  if (type === '%') {
    const h = readLine(1);
    if (!h) return null;
    const count = Number(h.line);
    let rest = buf.subarray(h.next);
    const pairs = [];
    for (let i = 0; i < count; i++) {
      const k = tryParseReply(rest); if (!k) return null; rest = k.rest;
      const v = tryParseReply(rest); if (!v) return null; rest = v.rest;
      pairs.push([k.reply, v.reply]);
    }
    const obj = {};
    for (const [k, v] of pairs) obj[k.value ? k.value.toString() : String(k.value)] = v;
    return { reply: { type: 'map', value: obj, pairs }, rest };
  }
  throw new Error(`unknown reply type ${type}`);
}

class Client {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.replies = [];
    this.waiters = [];
    this.raw = [];
    this.closed = new Promise((r) => socket.once('close', () => r()));
    socket.on('data', (d) => {
      this.raw.push(Buffer.from(d));
      this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : Buffer.from(d);
      for (;;) {
        let parsed;
        try { parsed = tryParseReply(this.buf); } catch { return; }
        if (!parsed) return;
        this.buf = parsed.rest;
        if (this.waiters.length) this.waiters.shift()(parsed.reply);
        else this.replies.push(parsed.reply);
      }
    });
    socket.on('error', () => {});
  }
  static connect(port) {
    return new Promise((resolve, reject) => {
      const socket = net.connect(port, '127.0.0.1', () => resolve(new Client(socket)));
      socket.once('error', reject);
    });
  }
  rawText() { return Buffer.concat(this.raw).toString('latin1'); }
  nextReply(timeoutMs = 5000) {
    if (this.replies.length) return Promise.resolve(this.replies.shift());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out waiting for a reply')), timeoutMs);
      const waiter = (r) => { clearTimeout(timer); resolve(r); };
      this.waiters.push(waiter);
    });
  }
  async cmd(...args) {
    this.socket.write(encCmd(...args));
    return this.nextReply();
  }
  async inline(line) {
    this.socket.write(`${line}\r\n`);
    return this.nextReply();
  }
  sendRaw(data) { this.socket.write(data); }
  waitClose(timeoutMs = 5000) {
    let timer = null;
    const timeout = new Promise((r) => { timer = setTimeout(() => r(false), timeoutMs); if (timer.unref) timer.unref(); });
    return Promise.race([this.closed.then(() => true), timeout]).finally(() => clearTimeout(timer));
  }
  async waitForReplyCount(n, timeoutMs = 3000) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (this.replies.length >= n) return true;
      await sleep(20);
    }
    return this.replies.length >= n;
  }
  close() { try { this.socket.destroy(); } catch { /* ignore */ } }
  end() { try { this.socket.end(); } catch { /* ignore */ } }
}
async function authedClient(port, token) {
  const c = await Client.connect(port);
  const r = await c.cmd('AUTH', token);
  assert.equal(r.type, 'simple', `token auth: ${r.type} ${r.value}`);
  return c;
}
const bulkStr = (r) => (r.value === null ? null : r.value.toString('latin1'));
async function poll(fn, timeoutMs = 3000) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    last = fn();
    if (last) return last;
    await sleep(25);
  }
  return last;
}

test('descriptor contract: default and named exports match', () => {
  assert.equal(redisListener, namedListener);
  assert.equal(redisListener.name, 'redis');
  assert.equal(redisListener.defaultPort, 6379);
  assert.equal(redisListener.transport, 'tcp');
  assert.equal(typeof redisListener.start, 'function');
  assert.equal(redisListener.port({ net: { ports: { redis: 0 } } }), 0);
  assert.equal(redisListener.port({}), 6379);
});

test('RESP2 byte-exact replies, NOAUTH gate, AUTH with decoy credentials', async () => {
  await withServer(async (h) => {
    // No banner: a fresh connection stays silent until spoken to.
    const silent = await Client.connect(h.port);
    await sleep(120);
    assert.equal(silent.rawText(), '', 'server must never speak first');
    const noauth = await silent.inline('PING');
    assert.equal(noauth.type, 'error');
    assert.equal(noauth.value, 'NOAUTH Authentication required.');
    silent.close();

    const c = await Client.connect(h.port);
    const wrong = await c.cmd('AUTH', 'planted-secret-123');
    assert.equal(wrong.type, 'error');
    assert.match(wrong.value, /^WRONGPASS /);
    const authEv = h.events.find((e) => e.kind === 'auth');
    assert.ok(authEv, 'auth event emitted');
    assert.equal(authEv.ok, false);
    assert.equal(authEv.status, 401);
    assert.equal(authEv.attempts, 1);
    assert.match(authEv.passMark, /^\[hidden:[0-9a-f]{10}\]$/);
    assert.equal(authEv.passMark, authEv.credMark);
    const blob = JSON.stringify([h.events, h.captures]);
    assert.ok(!blob.includes('planted-secret-123'), 'plaintext password must never be logged');

    const ok = await c.cmd('AUTH', h.defaultPass);
    assert.deepEqual(ok, { type: 'simple', value: 'OK' });
    const okEv = h.events.filter((e) => e.kind === 'auth').at(-1);
    assert.equal(okEv.ok, true);
    assert.equal(okEv.user, 'default');
    assert.equal((await c.cmd('PING')).value, 'PONG');
    const echo = await c.cmd('ECHO', 'hello');
    assert.equal(echo.type, 'bulk');
    assert.equal(bulkStr(echo), 'hello');
    const missing = await c.cmd('GET', 'no-such-key-xyz');
    assert.deepEqual(missing, { type: 'bulk', value: null });
    c.close();

    // ACL app user.
    const c2 = await Client.connect(h.port);
    assert.equal((await c2.cmd('AUTH', h.appUser, h.appPass)).value, 'OK');
    c2.close();

    // World token issued for the loopback sid (the HTTP-side credential).
    const c3 = await Client.connect(h.port);
    assert.equal((await c3.cmd('AUTH', h.token)).value, 'OK');
    const tokEv = h.events.filter((e) => e.kind === 'auth').at(-1);
    assert.equal(tokEv.issuer, h.sidLoopback);
    assert.ok(!JSON.stringify([h.events, h.captures]).includes(h.token), 'token password marked, not logged');
    c3.close();
  });
});

test('parser: pipelining, byte-at-a-time splits, inline quoting, empty lines', async () => {
  await withServer(async (h) => {
    const c = await Client.connect(h.port);
    // Three pipelined frames in one write, ordered replies.
    c.sendRaw(Buffer.concat([encCmd('AUTH', h.token), encCmd('PING'), encCmd('ECHO', 'third')]));
    assert.equal((await c.nextReply()).value, 'OK');
    assert.equal((await c.nextReply()).value, 'PONG');
    assert.equal(bulkStr(await c.nextReply()), 'third');

    // Inline quoting: double and single quotes with escapes.
    const set = await c.inline(`SET "a b" 'c\\'d'`);
    assert.equal(set.value, 'OK');
    assert.equal(bulkStr(await c.cmd('GET', 'a b')), "c'd");
    const set2 = await c.inline('SET k2 "x\\x41y"');
    assert.equal(set2.value, 'OK');
    assert.equal(bulkStr(await c.cmd('GET', 'k2')), 'xAy');

    // Empty lines are ignored: the next reply must be the PING one.
    c.sendRaw('\r\n\r\nPING\r\n');
    assert.equal((await c.nextReply()).value, 'PONG');
    c.close();

    // Split at (approximately) every byte.
    const slow = await Client.connect(h.port);
    const framed = Buffer.concat([encCmd('AUTH', h.token), encCmd('SET', 'splitk', 'splitv')]);
    for (const byte of framed) {
      slow.sendRaw(Buffer.from([byte]));
      await sleep(1);
    }
    assert.equal((await slow.nextReply()).value, 'OK');
    assert.equal((await slow.nextReply()).value, 'OK');
    assert.equal(bulkStr(await slow.cmd('GET', 'splitk')), 'splitv');
    slow.close();
  });
});

test('parser: protocol errors close the connection; partial frame at FIN is noted', async () => {
  await withServer(async (h) => {
    const big = await Client.connect(h.port);
    big.sendRaw('*1\r\n$999999\r\n');
    const err = await big.nextReply();
    assert.equal(err.type, 'error');
    assert.match(err.value, /^ERR Protocol error:/);
    assert.equal(await big.waitClose(3000), true, 'oversize bulk must close');

    const neg = await Client.connect(h.port);
    neg.sendRaw('*-1\r\n');
    const err2 = await neg.nextReply();
    assert.match(err2.value, /^ERR Protocol error:/);
    assert.equal(await neg.waitClose(3000), true);

    const nf = await Client.connect(h.port);
    nf.sendRaw('*2\r\n$3\r\nGET\r\n$5\r\nab');
    nf.end();
    const summary = await poll(() => h.events.find((e) => e.kind === 'conn' && e.malformed === 'partial-frame'));
    assert.ok(summary, 'partial-frame summary event expected');
    assert.ok(summary.errors.protocol >= 0);
  });
});

test('RESP3: HELLO map, HGETALL map, SMEMBERS set, null underscore', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    const rawStart = c.rawText().length;
    c.sendRaw(encCmd('HELLO', '3'));
    const hello = await c.nextReply();
    assert.equal(hello.type, 'map');
    assert.equal(bulkStr(hello.value.server), 'redis');
    assert.equal(hello.value.proto.type, 'int');
    assert.equal(hello.value.proto.value, 3);
    assert.equal(hello.value.modules.type, 'set');
    assert.ok(c.rawText().slice(rawStart).startsWith('%7\r\n'), 'RESP3 HELLO must be a map');

    const keys = bulkStrList(await c.cmd('KEYS', '*'));
    let hashKey = null, setKey = null, stringKey = null;
    for (const k of keys) {
      const t = (await c.cmd('TYPE', k)).value;
      if (t === 'hash' && !hashKey) hashKey = k;
      if (t === 'set' && !setKey) setKey = k;
      if (t === 'string' && !stringKey) stringKey = k;
      if (hashKey && setKey && stringKey) break;
    }
    assert.ok(hashKey && setKey && stringKey, 'dataset should offer all three types');
    const hgetall = await c.cmd('HGETALL', hashKey);
    assert.equal(hgetall.type, 'map', 'RESP3 HGETALL must be a map');
    assert.ok(Object.keys(hgetall.value).length >= 2);
    const smembers = await c.cmd('SMEMBERS', setKey);
    assert.equal(smembers.type, 'set', 'RESP3 SMEMBERS must be a set');
    assert.ok(smembers.value.length >= 1);
    const missing = await c.cmd('GET', 'missing-xyz');
    assert.equal(missing.type, 'null3');
    // Downgrade back to RESP2.
    const hello2 = await c.cmd('HELLO', '2');
    assert.equal(hello2.type, 'array');
    assert.equal(hello2.value.length, 14);
    assert.equal(bulkStr(hello2.value[0]), 'server');
    c.close();
  });
});
function bulkStrList(r) {
  assert.equal(r.type, 'array');
  return r.value.map((x) => bulkStr(x));
}

test('SELECT ranges, INFO and CONFIG shapes', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    assert.match((await c.cmd('SELECT', 'abc')).value, /not an integer/);
    assert.match((await c.cmd('SELECT', '99')).value, /DB index is out of range/);
    assert.equal((await c.cmd('SELECT', '1')).value, 'OK');
    const size1 = (await c.cmd('DBSIZE')).value;
    assert.equal((await c.cmd('SELECT', '0')).value, 'OK');
    const size0 = (await c.cmd('DBSIZE')).value;
    assert.ok(size0 >= 48 && size1 >= 8);

    const info = bulkStr(await c.cmd('INFO', 'server'));
    assert.match(info, /redis_version:7\.2\.\d/);
    assert.ok(info.includes(`tcp_port:${h.port}`));
    assert.match(bulkStr(await c.cmd('INFO', 'replication')), /master_replid:[0-9a-f]{40}/);
    assert.equal(bulkStr(await c.cmd('INFO', 'nosuchsection')), '');
    const infoAll = bulkStr(await c.cmd('INFO'));
    assert.ok(infoAll.includes('# Server') && infoAll.includes('# Keyspace'));
    assert.ok(infoAll.includes(`db0:keys=${size0},`));
    assert.ok(infoAll.includes(`db1:keys=${size1},`));
    assert.ok(bulkStr(await c.cmd('INFO', 'all')).includes('# Server'));

    const all = bulkStrList(await c.cmd('CONFIG', 'GET', '*'));
    const table = {};
    for (let i = 0; i < all.length; i += 2) table[all[i]] = all[i + 1];
    assert.equal(table.requirepass, h.defaultPass);
    assert.equal(table['protected-mode'], 'yes');
    assert.equal(table.databases, '16');
    const maxes = bulkStrList(await c.cmd('CONFIG', 'GET', 'max*'));
    assert.ok(maxes.includes('maxmemory'));
    assert.match((await c.cmd('CONFIG', 'SET', 'nosuchkey', 'v')).value, /Unsupported CONFIG parameter/);
    const basePairs = bulkStrList(await c.cmd('CONFIG', 'GET', 'dir'));
    assert.equal((await c.cmd('CONFIG', 'SET', 'dir', '/tmp/session-only')).value, 'OK');
    assert.equal(bulkStrList(await c.cmd('CONFIG', 'GET', 'dir'))[1], '/tmp/session-only');
    const c2 = await authedClient(h.port, h.token);
    assert.equal(bulkStrList(await c2.cmd('CONFIG', 'GET', 'dir'))[1], basePairs[1], 'CONFIG SET is session-local');
    c.close();
    c2.close();
  });
});

test('COMMAND COUNT/INFO/DOCS minimal shapes', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    const count = await c.cmd('COMMAND');
    assert.equal(count.type, 'array');
    assert.ok(count.value.length >= 45);
    assert.ok(count.value.every((d) => d.type === 'array' && d.value.length === 9));
    const names = count.value.map((d) => bulkStr(d.value[0]));
    for (const want of ['ping', 'auth', 'get', 'hgetall', 'keys', 'scan', 'slaveof', 'shutdown']) {
      assert.ok(names.includes(want), `COMMAND list misses ${want}`);
    }
    const cnt = await c.cmd('COMMAND', 'COUNT');
    assert.equal(cnt.value, count.value.length);
    const info = await c.cmd('COMMAND', 'INFO', 'get', 'nosuchcmd');
    assert.equal(info.value[0].type, 'array');
    assert.equal(bulkStr(info.value[0].value[0]), 'get');
    assert.equal(info.value[0].value[1].value, 2, 'GET arity');
    assert.deepEqual(info.value[1], { type: 'bulk', value: null });
    const docs = await c.cmd('COMMAND', 'DOCS', 'get');
    assert.equal(docs.type, 'array');
    assert.equal(bulkStr(docs.value[0]), 'get');
    assert.equal(docs.value[1].type, 'array', 'RESP2 DOCS value flattens the map');
    c.close();
  });
});

test('KEYS globs and SCAN pagination union equals KEYS', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    const all = bulkStrList(await c.cmd('KEYS', '*'));
    assert.ok(all.length >= 48);
    const cache = bulkStrList(await c.cmd('KEYS', 'cache:*'));
    assert.ok(cache.length >= 1 && cache.every((k) => k.startsWith('cache:')));
    const featured = bulkStrList(await c.cmd('KEYS', 'config:feature:*'));
    assert.ok(featured.every((k) => /^config:feature:[a-z0-9-]+$/.test(k)));
    const bracket = bulkStrList(await c.cmd('KEYS', 'cache:user:[0-9]*'));
    assert.ok(bracket.every((k) => /^cache:user:\d+$/.test(k)));

    assert.match((await c.cmd('SCAN', 'abc')).value, /invalid cursor/);
    const expected = new Set(bulkStrList(await c.cmd('KEYS', 'session:*')));
    const seen = [];
    let cursor = '0';
    let pages = 0;
    do {
      const page = await c.cmd('SCAN', cursor, 'MATCH', 'session:*', 'COUNT', '2');
      assert.equal(page.type, 'array');
      cursor = bulkStr(page.value[0]);
      for (const k of page.value[1].value) seen.push(bulkStr(k));
      pages++;
      assert.ok(pages < 100, 'SCAN must terminate');
    } while (cursor !== '0');
    assert.deepEqual(new Set(seen), expected);
    assert.ok(pages >= 2, 'small COUNT must paginate');
    c.close();
  });
});

test('reads: GET/HGETALL/LRANGE/SMEMBERS happy paths and WRONGTYPE', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    const keys = bulkStrList(await c.cmd('KEYS', '*'));
    const byType = {};
    for (const k of keys) {
      const t = (await c.cmd('TYPE', k)).value;
      if (!byType[t]) byType[t] = k;
      if (byType.string && byType.hash && byType.list && byType.set) break;
    }
    assert.ok(byType.string && byType.hash && byType.list && byType.set);
    assert.match((await c.cmd('GET', byType.hash)).value, /^WRONGTYPE/);
    assert.match((await c.cmd('HGETALL', byType.string)).value, /^WRONGTYPE/);
    const flat = bulkStrList(await c.cmd('HGETALL', byType.hash));
    assert.ok(flat.length >= 4 && flat.length % 2 === 0, 'RESP2 HGETALL is flat');
    const field = flat[0];
    const hv = await c.cmd('HGET', byType.hash, field);
    assert.equal(bulkStr(hv), flat[1]);
    const range = bulkStrList(await c.cmd('LRANGE', byType.list, '0', '-1'));
    assert.ok(range.length >= 1);
    assert.equal(bulkStr(await c.cmd('LINDEX', byType.list, '0')), range[0]);
    const members = bulkStrList(await c.cmd('SMEMBERS', byType.set));
    assert.ok(members.length >= 1);
    assert.equal((await c.cmd('SISMEMBER', byType.set, members[0])).value, 1);
    assert.equal((await c.cmd('SCARD', byType.set)).value, members.length);
    const mget = await c.cmd('MGET', byType.string, 'missing-xyz', byType.hash);
    assert.equal(mget.value[0].type, 'bulk');
    assert.deepEqual(mget.value[1], { type: 'bulk', value: null });
    assert.deepEqual(mget.value[2], { type: 'bulk', value: null });
    c.close();
  });
});

test('writes: SET options, ranges, counters, hash/list/set mutations', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    assert.equal((await c.cmd('SET', 'wk', 'v1')).value, 'OK');
    assert.deepEqual(await c.cmd('SET', 'wk', 'v2', 'NX'), { type: 'bulk', value: null });
    assert.equal(bulkStr(await c.cmd('SET', 'wk', 'v2', 'NX', 'GET')), 'v1');
    assert.equal(bulkStr(await c.cmd('GET', 'wk')), 'v1');
    assert.equal(bulkStr(await c.cmd('SET', 'wk', 'v2', 'XX', 'GET')), 'v1');
    assert.equal(bulkStr(await c.cmd('GET', 'wk')), 'v2');
    assert.match((await c.cmd('SET', 'wk', 'v', 'BOGUS')).value, /syntax error/);

    assert.equal((await c.cmd('SETRANGE', 'wk', '5', 'X')).value, 6);
    assert.equal(bulkStr(await c.cmd('GETRANGE', 'wk', '0', '-1')), 'v2\0\0\0X');
    assert.match((await c.cmd('SETRANGE', 'wk', '-1', 'X')).value, /offset is out of range/);
    assert.equal((await c.cmd('APPEND', 'wk', '!')).value, 7);

    assert.equal((await c.cmd('SET', 'num', '41')).value, 'OK');
    assert.equal((await c.cmd('INCR', 'num')).value, 42);
    assert.equal((await c.cmd('DECRBY', 'num', '2')).value, 40);
    assert.equal(bulkStr(await c.cmd('INCRBYFLOAT', 'num', '1.5')), '41.5');
    assert.equal((await c.cmd('SET', 'word', 'abc')).value, 'OK');
    assert.match((await c.cmd('INCR', 'word')).value, /not an integer/);

    assert.equal((await c.cmd('HSET', 'wh', 'f1', '10')).value, 1);
    assert.equal((await c.cmd('HINCRBY', 'wh', 'f1', '5')).value, 15);
    assert.equal((await c.cmd('HSET', 'wh', 'f1', '99')).value, 0, 'existing field adds none');
    assert.equal(bulkStr(await c.cmd('HGET', 'wh', 'f1')), '99');

    assert.equal((await c.cmd('RPUSH', 'wl', 'a')).value, 1);
    assert.equal((await c.cmd('LPUSH', 'wl', 'b', 'c')).value, 3);
    assert.deepEqual(bulkStrList(await c.cmd('LRANGE', 'wl', '0', '-1')), ['c', 'b', 'a']);
    assert.equal(bulkStr(await c.cmd('LPOP', 'wl')), 'c');
    assert.equal((await c.cmd('SADD', 'ws', 'm1', 'm2')).value, 2);
    assert.equal((await c.cmd('SADD', 'ws', 'm1')).value, 0);
    const popped = bulkStr(await c.cmd('SPOP', 'ws'));
    assert.ok(['m1', 'm2'].includes(popped));
    assert.equal((await c.cmd('SCARD', 'ws')).value, 1, 'SPOP removes the member from the shared store');
    c.close();
  });
});

test('MULTI/EXEC ordering and nested-MULTI errors', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    assert.match((await c.cmd('EXEC')).value, /EXEC without MULTI/);
    assert.equal((await c.cmd('MULTI')).value, 'OK');
    assert.match((await c.cmd('MULTI')).value, /MULTI calls can not be nested|EXEC without MULTI|QUEUED/);
    // Fresh transaction for the ordering check.
    assert.equal((await c.cmd('DISCARD')).value, 'OK');
    assert.equal((await c.cmd('MULTI')).value, 'OK');
    assert.equal((await c.cmd('SET', 'mk', 'mv')).value, 'QUEUED');
    assert.equal((await c.cmd('GET', 'mk')).value, 'QUEUED');
    const exec = await c.cmd('EXEC');
    assert.equal(exec.type, 'array');
    assert.equal(exec.value[0].value, 'OK');
    assert.equal(bulkStr(exec.value[1]), 'mv');
    c.close();
  });
});

test('shared dataset across sessions and after close; FLUSHDB flushes the shared store', async () => {
  await withServer(async (h) => {
    const a = await authedClient(h.port, h.token);
    await a.cmd('SELECT', '0');
    const baseKeys = bulkStrList(await a.cmd('KEYS', '*'));
    const firstString = baseKeys.find((k) => k.startsWith('session:'));
    assert.equal((await a.cmd('SET', 'shared-only-a', 'A')).value, 'OK');
    assert.equal((await a.cmd('SET', firstString, 'overridden')).value, 'OK');

    const b = await authedClient(h.port, h.token);
    assert.equal(bulkStr(await b.cmd('GET', 'shared-only-a')), 'A', 'writes are visible to other connections');
    assert.equal(bulkStr(await b.cmd('GET', firstString)), 'overridden', 'other session sees the shared write');
    b.close();
    a.close();

    const c2 = await authedClient(h.port, h.token);
    assert.equal(bulkStr(await c2.cmd('GET', firstString)), 'overridden', 'shared writes persist after the writer disconnects');
    assert.equal(bulkStr(await c2.cmd('GET', 'shared-only-a')), 'A');
    assert.equal((await c2.cmd('FLUSHDB')).value, 'OK');
    assert.equal((await c2.cmd('DBSIZE')).value, 0);
    assert.deepEqual(bulkStrList(await c2.cmd('KEYS', '*')), []);
    const c3 = await authedClient(h.port, h.token);
    assert.equal((await c3.cmd('DBSIZE')).value, 0, 'FLUSHDB flushes the shared store for all sessions');
    assert.deepEqual(await c3.cmd('GET', 'shared-only-a'), { type: 'bulk', value: null });
    c2.close();
    c3.close();
  });
});

test('shared store regression: SET k v on conn A, GET k on conn B returns v', async () => {
  await withServer(async (h) => {
    const a = await authedClient(h.port, h.token);
    assert.equal((await a.cmd('SET', 'shared-regression-k', 'shared-regression-v')).value, 'OK');
    const b = await authedClient(h.port, h.token);
    assert.equal(bulkStr(await b.cmd('GET', 'shared-regression-k')), 'shared-regression-v');
    assert.equal((await b.cmd('EXISTS', 'shared-regression-k')).value, 1);
    // Auth and selected DB stay per-connection.
    const unauth = await Client.connect(h.port);
    const gated = await unauth.cmd('GET', 'shared-regression-k');
    assert.equal(gated.type, 'error');
    assert.match(gated.value, /^NOAUTH /);
    unauth.close();
    assert.equal((await b.cmd('SELECT', '1')).value, 'OK');
    assert.deepEqual(await b.cmd('GET', 'shared-regression-k'), { type: 'bulk', value: null }, 'db1 is a separate database');
    assert.equal(bulkStr(await a.cmd('GET', 'shared-regression-k')), 'shared-regression-v', 'conn A remains on db0');
    a.close();
    b.close();
  });
});

test('dangerous: SLAVEOF logs the target, stalls, and never dials out', async () => {
  await withServer(async (h) => {
    let canaryConns = 0, canaryBytes = 0;
    const canary = net.createServer((sock) => {
      canaryConns++;
      sock.on('data', (d) => { canaryBytes += d.length; });
      sock.on('error', () => {});
    });
    await new Promise((r) => canary.listen(0, '127.0.0.1', r));
    const canaryPort = canary.address().port;
    try {
      const c = await authedClient(h.port, h.token);
      const r = await c.cmd('SLAVEOF', '127.0.0.1', String(canaryPort));
      assert.equal(r.value, 'OK');
      await sleep(350);
      assert.equal(canaryConns, 0, 'SLAVEOF target must never be contacted');
      assert.equal(canaryBytes, 0);
      const ev = h.events.find((e) => e.kind === 'dangerous' && e.cmd === 'slaveof');
      assert.ok(ev, 'dangerous event expected');
      assert.equal(ev.target.host, '127.0.0.1');
      assert.equal(ev.target.port, canaryPort);
      assert.equal(ev.path, '/redis/slaveof');
      // Stalled: later input is meaningless and the socket dies at the stall timeout.
      c.sendRaw(encCmd('PING'));
      await sleep(150);
      assert.equal(c.replies.length, 0, 'stalled session must not answer');
      assert.equal(await c.waitClose(3000), true, 'stall timeout must close the socket');
      assert.equal(canaryConns, 0);
      c.close();
    } finally {
      await new Promise((r) => canary.close(r));
    }
  });
});

test('dangerous: SYNC stays silent, SAVE/BGSAVE fake success with no files, SHUTDOWN kills one socket', async () => {
  await withServer(async (h) => {
    const dir = mkdtempSync(join(tmpdir(), 'redis-save-'));
    const before = process.cwd();
    const c = await authedClient(h.port, h.token);
    c.sendRaw(encCmd('SYNC'));
    await sleep(200);
    assert.equal(c.replies.length, 0, 'SYNC must send nothing');
    assert.equal(await c.waitClose(3000), true, 'SYNC stalls to the stall timeout');
    c.close();

    const c2 = await authedClient(h.port, h.token);
    process.chdir(dir);
    try {
      assert.equal((await c2.cmd('SAVE')).value, 'OK');
      assert.equal((await c2.cmd('BGSAVE')).value, 'Background saving started');
      const last = await c2.cmd('LASTSAVE');
      assert.equal(last.type, 'int');
      assert.ok(last.value > 0);
    } finally {
      process.chdir(before);
    }
    assert.deepEqual(readdirSync(dir), [], 'SAVE/BGSAVE must not write files');
    assert.equal(existsSync(join(dir, 'dump.rdb')), false);

    const evalR = await c2.cmd('EVAL', 'return 1', '0');
    assert.deepEqual(evalR, { type: 'bulk', value: null });
    assert.ok(h.events.some((e) => e.kind === 'dangerous' && e.cmd === 'eval'));

    c2.sendRaw(encCmd('SHUTDOWN'));
    assert.equal(await c2.waitClose(3000), true, 'SHUTDOWN closes only this socket');
    const c3 = await authedClient(h.port, h.token);
    assert.equal((await c3.cmd('PING')).value, 'PONG', 'listener survives a session SHUTDOWN');
    c3.close();
  });
});

test('unknown commands and arity errors are shaped like Redis', async () => {
  await withServer(async (h) => {
    const c = await authedClient(h.port, h.token);
    const unk = await c.cmd('NOSUCHCMD', 'one', 'two');
    assert.match(unk.value, /^ERR unknown command 'NOSUCHCMD', with args beginning with: 'one' 'two'$/);
    const unk2 = await c.cmd('XADD');
    assert.equal(unk2.value, "ERR unknown command 'XADD'");
    const arity = await c.cmd('GET');
    assert.equal(arity.value, "ERR wrong number of arguments for 'get' command");
    c.close();
  });
});

test('limits and events: idle timeout, empty-connect coalescing, mixed-session summary', async () => {
  await withServer(async (h) => {
    // Idle timeout destroys a silent socket; no command summary for 0 bytes.
    const idle = await Client.connect(h.port);
    assert.equal(await idle.waitClose(3000), true, 'idle socket must be destroyed');
    idle.close();

    // Bare connect-close: one summary at most within the coalesce window.
    for (let i = 0; i < 3; i++) {
      const e = await Client.connect(h.port);
      e.close();
      await sleep(30);
    }
    await sleep(150);
    const emptyEvents = h.events.filter((e) => e.kind === 'conn' && e.emptyConns !== undefined);
    assert.ok(emptyEvents.length >= 1, 'first empty connection is told');
    assert.ok(emptyEvents.length <= 1, `expected coalescing, got ${emptyEvents.length}`);

    // Mixed session summary.
    const c = await Client.connect(h.port);
    await c.cmd('AUTH', 'nope-nope');
    assert.equal((await c.cmd('AUTH', h.defaultPass)).value, 'OK');
    await c.cmd('SET', 'sumkey', 'sumval');
    await c.cmd('GET', 'sumkey');
    await c.cmd('TOTALLYUNKNOWN');
    await c.cmd('SELECT', '2');
    await c.cmd('KEYS', '*');
    c.end();
    const summary = await poll(() => h.events.find((e) => e.kind === 'conn' && e.commands && e.commands.sumkey !== undefined || (e.kind === 'conn' && e.cmds >= 7 && e.listenerPort === h.port && e.authAttempts >= 2)));
    assert.ok(summary, 'connection summary expected');
    assert.equal(summary.path, '/redis');
    assert.equal(summary.listenerPort, h.port);
    assert.equal(summary.authAttempts, 2);
    assert.equal(summary.authOk, 1);
    assert.equal(summary.authUser, 'default');
    assert.equal(summary.errors.unknown, 1);
    assert.equal(summary.errors.wrongpass, 1);
    assert.equal(summary.protoFinal, 2);
    assert.equal(summary.dbFinal, 2);
    assert.ok(summary.keys.includes('sumkey'));
    assert.ok(summary.bytesIn > 0 && summary.bytesOut > 0);
    assert.ok(summary.commands.get >= 1 && summary.commands.set >= 1);
  }, { redisIdleMs: 300 });
});

test('determinism: same secret rebuilds the same dataset, persona and password', async () => {
  async function snapshot() {
    const h = await boot();
    try {
      const c = await authedClient(h.port, h.token);
      const keys = bulkStrList(await c.cmd('KEYS', '*'));
      const sample = {};
      for (const k of keys.slice(0, 12)) {
        const t = (await c.cmd('TYPE', k)).value;
        if (t === 'string') sample[k] = bulkStr(await c.cmd('GET', k));
      }
      const info = bulkStr(await c.cmd('INFO', 'server'));
      const lines = info.split('\r\n').filter((l) => /^(redis_version|redis_build_id|os|gcc_version|process_id):/.test(l));
      const size = (await c.cmd('DBSIZE')).value;
      c.close();
      // The derived default password authenticates on the rebuilt world too.
      const c2 = await Client.connect(h.port);
      assert.equal((await c2.cmd('AUTH', h.defaultPass)).value, 'OK');
      c2.close();
      return { keys, sample, lines, size };
    } finally {
      await h.closeFn();
    }
  }
  const one = await snapshot();
  const two = await snapshot();
  assert.deepEqual(two.keys, one.keys);
  assert.deepEqual(two.sample, one.sample);
  assert.deepEqual(two.lines, one.lines);
  assert.equal(two.size, one.size);
});

test('fake ctx without tarpit/listen still starts (local fallbacks)', async () => {
  const cfg = loadConfig({ TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000' });
  Object.assign(cfg, { redisPort: 0, delayMs: 0, host: '127.0.0.1' });
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  const closeFn = await redisListener.start({ cfg, world, events });
  try {
    assert.ok(closeFn.port > 0);
    const c = await Client.connect(closeFn.port);
    const noauth = await c.inline('PING');
    assert.match(noauth.value, /^NOAUTH/);
    assert.equal((await c.cmd('AUTH', world.cred('db', world.hex(8, 'sid', '127.0.0.1')))).value, 'OK');
    assert.equal((await c.cmd('PING')).value, 'PONG');
    c.close();
    await sleep(60);
    assert.ok(events.some((e) => e.kind === 'auth'), 'array-shaped events sink works');
  } finally {
    await closeFn();
  }
});
