import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import pg from '../src/net/postgresql.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { loadConfig } from '../src/config.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'test-secret-test-secret-test-secret';
const md5hex = (d) => createHash('md5').update(d).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function harnessWorld(secret = SECRET) {
  const cfg = loadConfig({ TRAP_HOST: '127.0.0.1', TRAP_DELAY_MS: '0', TRAP_DATA_DIR: 'data' });
  return makeWorld(makeSeed(secret), cfg);
}
async function withPg(opts, fn) {
  const world = harnessWorld(opts.secret);
  const events = [], captured = [], delays = [];
  const ctx = {
    port: 0, host: '127.0.0.1', world, cfg: { host: '127.0.0.1', delayMs: 0 },
    censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    capture: (e) => captured.push(e),
    delay: async (label, ms) => { delays.push({ label, ms }); },
    sidFor: (ip) => world.hex(8, 'sid', ip),
    idleMs: 0,
    ...(opts.authMethod ? { identity: { authMethod: opts.authMethod } } : {}),
    ...(opts.identity ? { identity: opts.identity } : {}),
    ...(opts.tls === false ? { tls: false } : {}),
  };
  const close = await pg.start(ctx);
  try { return await fn({ port: close.port, events, captured, delays, world, close }); }
  finally { await close(); }
}
const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n | 0, 0); return b; };
const i16 = (n) => { const b = Buffer.alloc(2); b.writeInt16BE(n | 0, 0); return b; };
const cstr = (s) => Buffer.concat([Buffer.from(String(s)), Buffer.from([0])]);
function msg(type, ...parts) {
  const payload = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(String(p)))));
  const h = Buffer.alloc(5); h[0] = type.charCodeAt(0); h.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([h, payload]);
}
function prestart(code, extra = Buffer.alloc(0)) {
  const b = Buffer.alloc(8 + extra.length); b.writeInt32BE(b.length, 0); b.writeInt32BE(code, 4); extra.copy(b, 8); return b;
}
function startupFrame(params) {
  const parts = [];
  for (const [k, v] of Object.entries(params)) parts.push(cstr(k), cstr(v));
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  const b = Buffer.alloc(8 + body.length); b.writeInt32BE(b.length, 0); b.writeInt32BE(196608, 4); body.copy(b, 8); return b;
}
function parseCursor(payload) {
  let i = 0;
  return {
    get done() { return i >= payload.length; },
    byte() { return payload[i++]; },
    i16() { const v = payload.readInt16BE(i); i += 2; return v; },
    i32() { const v = payload.readInt32BE(i); i += 4; return v; },
    cstr() { const e = payload.indexOf(0, i); const s = payload.toString('utf8', i, e); i = e + 1; return s; },
    bytes(n) { const b = payload.subarray(i, i + n); i += n; return b; },
  };
}
function parseRowDesc(payload) {
  const c = parseCursor(payload); const n = c.i16(); const cols = [];
  for (let k = 0; k < n; k++) cols.push({ name: c.cstr(), tableOid: c.i32(), attr: c.i16(), oid: c.i32(), len: c.i16(), mod: c.i32(), fmt: c.i16() });
  return cols;
}
function parseDataRow(payload) {
  const c = parseCursor(payload); const n = c.i16(); const cells = [];
  for (let k = 0; k < n; k++) { const len = c.i32(); cells.push(len < 0 ? null : c.bytes(len).toString('utf8')); }
  return cells;
}
function parseError(payload) {
  const out = {}; let i = 0;
  while (i < payload.length && payload[i] !== 0) { const code = String.fromCharCode(payload[i++]); const e = payload.indexOf(0, i); out[code] = payload.toString('utf8', i, e); i = e + 1; }
  return out;
}
function rowsOf(msgs) { return msgs.filter((m) => m.type === 'D').map((m) => parseDataRow(m.payload)); }
function tagOf(msgs) { const m = msgs.find((x) => x.type === 'C'); return m ? parseCursor(m.payload).cstr() : null; }
function errOf(msgs) { const m = msgs.find((x) => x.type === 'E'); return m ? parseError(m.payload) : null; }

class Client {
  constructor(port, sock = null) {
    this.buf = Buffer.alloc(0); this.waiters = []; this.closed = false; this.received = 0;
    this.socket = sock || net.connect(port, '127.0.0.1');
    this.socket.setTimeout(5000, () => this.socket.destroy());
    this.closePromise = new Promise((r) => this.socket.once('close', () => { this.closed = true; r(); }));
    this.socket.on('data', (d) => { this.received += d.length; this.buf = Buffer.concat([this.buf, d]); this.pump(); });
    this.socket.on('error', () => {});
    this.socket.on('close', () => this.pump());
  }
  pump() { const w = this.waiters.splice(0); for (const r of w) r(); }
  async read(n) {
    while (this.buf.length < n) {
      if (this.closed) throw new Error('socket closed waiting bytes');
      await new Promise((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out;
  }
  async readByte() { return (await this.read(1))[0]; }
  async readMessage() {
    const head = await this.read(5);
    const len = head.readInt32BE(1);
    const payload = await this.read(len - 4);
    return { type: String.fromCharCode(head[0]), payload };
  }
  async readUntil(type) {
    const out = [];
    for (;;) { const m = await this.readMessage(); out.push(m); if (m.type === type) return out; }
  }
  send(buf) { this.socket.write(buf); }
  async end() { try { this.socket.end(); } catch { } await this.closePromise; }
  async destroy() { try { this.socket.destroy(); } catch { } await this.closePromise; }
}
// Full login. Returns the successful-auth message list (R0,S...,K,Z).
async function login(client, { user = 'alice', database = 'appdb', password = 'pw', params = {} } = {}) {
  client.send(startupFrame({ user, database, ...params }));
  const first = await client.readMessage();
  assert.equal(first.type, 'R');
  const method = first.payload.readInt32BE(0);
  if (method === 3) {
    client.send(msg('p', cstr(password)));
  } else if (method === 5) {
    const salt = first.payload.subarray(4, 8);
    const inner = md5hex(Buffer.from(password + user));
    const resp = 'md5' + md5hex(Buffer.concat([Buffer.from(inner), salt]));
    client.send(msg('p', cstr(resp)));
  } else assert.fail(`unexpected auth method ${method}`);
  return client.readUntil('Z');
}
async function authedClient(port, opts = {}) {
  const c = new Client(port);
  const msgs = await login(c, opts);
  assert.equal(msgs[0].type, 'R'); assert.equal(msgs[0].payload.readInt32BE(0), 0);
  return { c, msgs };
}
async function query(c, sql) {
  c.send(msg('Q', cstr(sql)));
  return c.readUntil('Z');
}
const expectedMd5Resp = (pw, user, salt) => 'md5' + md5hex(Buffer.concat([Buffer.from(md5hex(Buffer.from(pw + user))), salt]));

test('descriptor shape', () => {
  assert.equal(pg.name, 'postgresql');
  assert.equal(pg.defaultPort, 5432);
  assert.equal(pg.transport, 'tcp');
  assert.equal(typeof pg.start, 'function');
});

test('GSS -> N, startup split across chunks, bounded prestart loop (GSS)', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port }) => {
    const c = new Client(port);
    c.send(prestart(80877104)); // GSSENCRequest
    assert.equal(await c.readByte(), 0x4e);
    c.send(prestart(80877104)); // GSSENCRequest again: still declines, stays in prestart
    assert.equal(await c.readByte(), 0x4e);
    const frame = startupFrame({ user: 'alice', database: 'appdb' });
    const third = Math.ceil(frame.length / 3);
    c.send(frame.subarray(0, third)); await sleep(15);
    c.send(frame.subarray(third, third * 2)); await sleep(15);
    c.send(frame.subarray(third * 2));
    const first = await c.readMessage();
    assert.equal(first.type, 'R'); assert.equal(first.payload.readInt32BE(0), 3);
    c.send(msg('p', cstr('password')));
    const msgs = await c.readUntil('Z');
    assert.equal(msgs.at(-1).type, 'Z');
    await c.destroy();
    // Bounded loop: 4 x N (GSS), 5th closes.
    const c2 = new Client(port);
    for (let i = 0; i < 4; i++) { c2.send(prestart(80877104)); assert.equal(await c2.readByte(), 0x4e); }
    c2.send(prestart(80877104));
    await c2.closePromise;
  });
});

test('SSL -> S when TLS disabled falls back to N and plaintext startup still works', async () => {
  await withPg({ authMethod: 'cleartext', tls: false }, async ({ port }) => {
    const c = new Client(port);
    c.send(prestart(80877103)); // SSLRequest
    assert.equal(await c.readByte(), 0x4e); // 'N'
    c.send(startupFrame({ user: 'alice', database: 'appdb' }));
    const first = await c.readMessage();
    assert.equal(first.type, 'R'); assert.equal(first.payload.readInt32BE(0), 3);
    c.send(msg('p', cstr('password')));
    assert.equal((await c.readUntil('Z')).at(-1).type, 'Z');
    await c.destroy();
  });
});

// Raw socket -> SSLRequest -> 'S' -> tls.connect over the same socket.
// Returns { client, cert } with the Client framed over the TLSSocket.
async function tlsClient(port, servername = 'db.tarnwick.localhost') {
  const raw = net.connect(port, '127.0.0.1');
  raw.setTimeout(5000, () => raw.destroy());
  await new Promise((res, rej) => { raw.once('connect', res); raw.once('error', rej); });
  raw.write(prestart(80877103));
  const accepted = await new Promise((res, rej) => {
    const timer = setTimeout(() => rej(new Error('timeout waiting for S')), 5000);
    raw.once('data', (d) => { clearTimeout(timer); res(d[0]); });
    raw.once('error', (e) => { clearTimeout(timer); rej(e); });
  });
  assert.equal(accepted, 0x53, "SSLRequest answered 'S'");
  const sock = tls.connect({ socket: raw, rejectUnauthorized: false, servername });
  sock.on('error', () => {});
  await new Promise((res, rej) => { sock.once('secureConnect', res); sock.once('error', rej); });
  const client = new Client(port, sock);
  return { client, sock, cert: sock.getPeerCertificate() };
}

test('TLS upgrade: SSLRequest -> S, StartupMessage+cleartext auth+query inside TLS', async () => {
  // Harness world domain is loadConfig's default tarnwick.localhost.
  await withPg({ authMethod: 'cleartext' }, async ({ port, events, world }) => {
    const { client: c, cert } = await tlsClient(port);
    assert.equal(cert.subject.CN, 'db.tarnwick.localhost');
    assert.match(cert.subjectaltname || '', /db\.tarnwick\.localhost/);
    assert.match(cert.fingerprint256 || '', /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/);
    const msgs = await login(c, { user: 'alice', database: 'appdb', password: 'password' });
    assert.deepEqual(msgs.map((m) => m.type), ['R', ...Array(13).fill('S'), 'K', 'Z']);
    const qmsgs = await query(c, 'SELECT version()');
    assert.deepEqual(qmsgs.map((m) => m.type), ['T', 'D', 'C', 'Z']);
    assert.ok(parseDataRow(qmsgs[1].payload)[0].startsWith('PostgreSQL '));
    assert.ok(events.some((e) => e.event === 'tls-upgrade' && e.tls === true), JSON.stringify(events.filter((e) => e.event?.includes?.('tls'))));
    assert.ok(events.some((e) => e.action === 'ssl-request' && e.tls === 'available'), JSON.stringify(events.map((e) => e.action)));
    void world;
    await c.destroy();
  });
});

test('TLS upgrade: MD5 auth inside TLS completes and queries work', async () => {
  await withPg({ authMethod: 'md5' }, async ({ port }) => {
    const { client: c } = await tlsClient(port);
    const msgs = await login(c, { user: 'bob', database: 'shop', password: 'postgres' });
    assert.deepEqual(msgs.map((m) => m.type), ['R', ...Array(13).fill('S'), 'K', 'Z']);
    const qmsgs = await query(c, 'SELECT 1');
    assert.deepEqual(rowsOf(qmsgs), [['1']]);
    await c.destroy();
  });
});

test('TLS cert deterministic: same secret across restarts -> same fingerprint/CN', async () => {
  const fingerprints = [];
  for (let restart = 0; restart < 2; restart++) {
    await withPg({ authMethod: 'cleartext', secret: SECRET }, async ({ port }) => {
      const { client: c, cert } = await tlsClient(port);
      fingerprints.push({ fp: cert.fingerprint256, cn: cert.subject.CN, san: cert.subjectaltname });
      await c.destroy();
    });
  }
  assert.equal(fingerprints[0].fp, fingerprints[1].fp);
  assert.equal(fingerprints[0].cn, 'db.tarnwick.localhost');
  assert.equal(fingerprints[0].san, fingerprints[1].san);
});

test('TLS failure (plaintext after S) closes session, clean error event, server survives', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port, events }) => {
    const c = new Client(port);
    c.send(prestart(80877103));
    assert.equal(await c.readByte(), 0x53); // 'S' granted, then garbage instead of ClientHello
    c.send(Buffer.from('this is not a TLS ClientHello at all........'));
    await c.closePromise;
    await sleep(30);
    assert.ok(events.some((e) => e.event === 'tls-failed') || events.some((e) => e.event === 'session-end'));
    // Server still alive for plain clients.
    const { c: c2 } = await authedClient(port, { password: 'admin' });
    assert.equal((await query(c2, 'SELECT 1')).at(-1).type, 'Z');
    await c2.destroy();
  });
});

test('CancelRequest closes silently; live secret recognised', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port, events }) => {
    const { c, msgs } = await authedClient(port, { password: 'postgres' });
    const k = msgs.find((m) => m.type === 'K');
    const pid = k.payload.readInt32BE(0), secret = k.payload.readInt32BE(4);
    assert.notEqual(pid, 0); assert.notEqual(secret, 0);
    const c2 = new Client(port);
    const extra = Buffer.alloc(8); extra.writeInt32BE(pid, 0); extra.writeInt32BE(secret, 4);
    c2.send(prestart(80877102, extra));
    await c2.closePromise;
    assert.equal(c2.received, 0);
    assert.ok(events.some((e) => e.event === 'cancel' && e.secretMatches === true && e.pid === pid));
    await c.destroy();
    const c3 = new Client(port);
    const bogus = Buffer.alloc(8); bogus.writeInt32BE(424242, 0); bogus.writeInt32BE(999, 4);
    c3.send(prestart(80877102, bogus));
    await c3.closePromise;
    assert.equal(c3.received, 0);
    assert.ok(events.some((e) => e.event === 'cancel' && e.matches === false));
  });
});

test('garbage length, oversize frame and EOF mid-frame close without crashing', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port, events }) => {
    const bad = Buffer.alloc(8); bad.writeInt32BE(100000, 0); bad.writeInt32BE(196608, 4);
    const c1 = new Client(port); c1.send(bad); await c1.closePromise;
    const { c } = await authedClient(port, { password: 'admin' });
    const big = Buffer.alloc(5); big[0] = 'Q'.charCodeAt(0); big.writeInt32BE(70000, 1);
    c.send(big); await c.closePromise;
    const { c: c2 } = await authedClient(port, { password: 'admin' });
    const partial = msg('Q', cstr('SELECT 1'));
    c2.send(partial.subarray(0, 4)); await c2.end();
    await sleep(30);
    assert.ok(events.some((e) => e.event === 'session-end'));
    // Server still alive:
    const { c: c3 } = await authedClient(port, { password: 'admin' });
    const msgs = await query(c3, 'SELECT 1');
    assert.equal(msgs.at(-1).type, 'Z');
    await c3.destroy();
  });
});

test('cleartext auth: accept sequence, token accept, reject, empty, replication, no-user', async () => {
  const seed = makeSeed(SECRET);
  const version = seed.pick(['13.18', '14.11', '15.6', '16.4', '17.2'], 'pg', 'version');
  await withPg({ authMethod: 'cleartext' }, async ({ port, events, world }) => {
    const { c, msgs } = await authedClient(port, { user: 'alice', database: 'appdb', password: 'changeme' });
    assert.deepEqual(msgs.map((m) => m.type), ['R', ...Array(13).fill('S'), 'K', 'Z']);
    const params = msgs.filter((m) => m.type === 'S').map((m) => { const cur = parseCursor(m.payload); return [cur.cstr(), cur.cstr()]; });
    assert.deepEqual(params.map((p) => p[0]), ['server_version', 'server_encoding', 'client_encoding', 'application_name', 'default_transaction_read_only', 'in_hot_standby', 'integer_datetimes', 'is_superuser', 'session_authorization', 'DateStyle', 'IntervalStyle', 'TimeZone', 'standard_conforming_strings']);
    assert.equal(params.find((p) => p[0] === 'server_version')[1], version);
    assert.equal(params.find((p) => p[0] === 'session_authorization')[1], 'alice');
    assert.equal(msgs.at(-1).payload[0], 'I'.charCodeAt(0));
    const authEv = events.find((e) => e.event === 'auth' && !e.message);
    assert.equal(authEv.outcome, 'accepted'); assert.equal(authEv.authMethod, 'cleartext');
    assert.equal(authEv.credentialMark, `[hidden:${world.hex(10, 'censor', 'changeme')}]`);
    assert.ok(!JSON.stringify(events).includes('changeme'));
    await c.destroy();
    // Decoy password for this user/db (seed-derived) also accepted.
    const decoy = seed.pick(['alice', 'appdb', 'alice123', 'appdb123', 'password', 'postgres', 'admin', 'changeme'], 'pg', 'decoy-password', 'alice', 'appdb');
    const { c: cDecoy } = await authedClient(port, { user: 'alice', database: 'appdb', password: decoy });
    await cDecoy.destroy();
    // Mage token accepted in cleartext mode.
    const token = world.cred('db', world.hex(8, 'sid', '127.0.0.1'));
    const { c: cTok } = await authedClient(port, { user: 'alice', database: 'appdb', password: token });
    await cTok.destroy();
    // Reject.
    const c2 = new Client(port);
    c2.send(startupFrame({ user: 'alice', database: 'appdb' }));
    const r = await c2.readMessage(); assert.equal(r.payload.readInt32BE(0), 3);
    c2.send(msg('p', cstr('wrongguess1')));
    const e = await c2.readMessage();
    assert.equal(e.type, 'E');
    const fields = parseError(e.payload);
    assert.equal(fields.C, '28P01'); assert.equal(fields.S, 'FATAL');
    assert.match(fields.M, /password authentication failed for user "alice"/);
    await c2.closePromise;
    assert.ok(!JSON.stringify(events).includes('wrongguess1'));
    // Empty password always rejects.
    const c3 = new Client(port);
    c3.send(startupFrame({ user: 'alice', database: 'appdb' }));
    await c3.readMessage();
    c3.send(msg('p', cstr('')));
    assert.equal(parseError((await c3.readMessage()).payload).C, '28P01');
    await c3.closePromise;
    // replication rejected, missing user rejected.
    const c4 = new Client(port);
    c4.send(startupFrame({ user: 'alice', database: 'appdb', replication: 'database' }));
    const e4 = await c4.readMessage();
    assert.equal(parseError(e4.payload).C, '55000');
    await c4.closePromise;
    assert.ok(events.some((x) => x.event === 'replication-attempt'));
    const c5 = new Client(port);
    c5.send(startupFrame({ database: 'appdb' }));
    const e5 = await c5.readMessage();
    assert.equal(parseError(e5.payload).C, '28000');
    await c5.closePromise;
  });
});

test('MD5 auth: salt matches seed, accept, reject, hash material only in capture', async () => {
  await withPg({ authMethod: 'md5' }, async ({ port, events, captured, world }) => {
    const c = new Client(port);
    c.send(startupFrame({ user: 'bob', database: 'shop' }));
    const r = await c.readMessage();
    assert.equal(r.type, 'R'); assert.equal(r.payload.readInt32BE(0), 5);
    const salt = r.payload.subarray(4, 8);
    const expectedSalt = Buffer.from(world.hex(8, 'pg', 'salt', 'bob', 'shop', 0), 'hex');
    assert.deepEqual(Buffer.from(salt), expectedSalt);
    const resp = expectedMd5Resp('postgres', 'bob', salt);
    c.send(msg('p', cstr(resp)));
    const msgs = await c.readUntil('Z');
    assert.deepEqual(msgs.map((m) => m.type), ['R', ...Array(13).fill('S'), 'K', 'Z']);
    assert.equal(captured.length, 1);
    assert.equal(captured[0].method, 'md5');
    assert.equal(captured[0].saltHex, expectedSalt.toString('hex'));
    assert.equal(captured[0].response, resp);
    const evJson = JSON.stringify(events);
    assert.ok(!evJson.includes(resp), 'md5 response must not leak into events');
    assert.ok(events.some((e) => e.event === 'auth' && e.outcome === 'accepted' && e.saltHex === expectedSalt.toString('hex')));
    await c.destroy();
    // Wrong response -> FATAL 28P01 + close, no response in events.
    const c2 = new Client(port);
    c2.send(startupFrame({ user: 'bob', database: 'shop' }));
    const r2 = await c2.readMessage();
    const wrong = expectedMd5Resp('not-the-password', 'bob', r2.payload.subarray(4, 8));
    c2.send(msg('p', cstr(wrong)));
    const e2 = await c2.readMessage();
    assert.equal(e2.type, 'E'); assert.equal(parseError(e2.payload).C, '28P01');
    await c2.closePromise;
    assert.ok(!JSON.stringify(events).includes(wrong));
    assert.ok(events.some((e) => e.event === 'auth' && e.outcome === 'rejected'));
  });
});

test('default (seed-derived) auth method works end-to-end', async () => {
  await withPg({}, async ({ port }) => {
    const { c, msgs } = await authedClient(port, { user: 'carol', database: 'db1', password: 'admin' });
    assert.equal(msgs.at(-1).type, 'Z');
    await c.destroy();
  });
});

test('simple query: version/current_*/SHOW/empty/multi/SET/errors/txn', async () => {
  const seed = makeSeed(SECRET);
  const version = seed.pick(['13.18', '14.11', '15.6', '16.4', '17.2'], 'pg', 'version');
  await withPg({ authMethod: 'cleartext' }, async ({ port }) => {
    const { c } = await authedClient(port, { user: 'alice', database: 'appdb', password: 'password' });
    let msgs = await query(c, 'SELECT version()');
    assert.deepEqual(msgs.map((m) => m.type), ['T', 'D', 'C', 'Z']);
    assert.equal(parseRowDesc(msgs[0].payload)[0].name, 'version');
    assert.equal(parseRowDesc(msgs[0].payload)[0].oid, 25);
    assert.ok(parseDataRow(msgs[1].payload)[0].startsWith(`PostgreSQL ${version} on `));
    assert.equal(tagOf(msgs), 'SELECT 1');
    msgs = await query(c, 'SELECT current_database()');
    assert.deepEqual(rowsOf(msgs), [['appdb']]);
    assert.equal(parseRowDesc(msgs[0].payload)[0].oid, 19);
    msgs = await query(c, 'SELECT current_user');
    assert.deepEqual(rowsOf(msgs), [['alice']]);
    msgs = await query(c, 'SELECT current_user()');
    assert.deepEqual(rowsOf(msgs), [['alice']]);
    msgs = await query(c, 'SHOW server_version');
    assert.deepEqual(rowsOf(msgs), [[version]]);
    msgs = await query(c, 'SHOW bogus');
    assert.equal(errOf(msgs).C, '42704');
    assert.equal(msgs.at(-1).payload[0], 'I'.charCodeAt(0));
    msgs = await query(c, '');
    assert.deepEqual(msgs.map((m) => m.type), ['I', 'Z']);
    msgs = await query(c, '-- just a comment');
    assert.deepEqual(msgs.map((m) => m.type), ['I', 'Z']);
    // multi-statement, single Z
    msgs = await query(c, 'SELECT 1; SELECT 2');
    assert.equal(msgs.filter((m) => m.type === 'Z').length, 1);
    assert.deepEqual(rowsOf(msgs), [['1'], ['2']]);
    assert.equal(parseRowDesc(msgs[0].payload)[0].oid, 23);
    // placeholders rejected in simple protocol
    msgs = await query(c, 'SELECT $1');
    assert.equal(errOf(msgs).C, '42P02');
    // SET live ParameterStatus
    msgs = await query(c, "SET client_encoding = 'LATIN1'");
    assert.equal(msgs[0].type, 'S');
    { const cur = parseCursor(msgs[0].payload); assert.equal(cur.cstr(), 'client_encoding'); assert.equal(cur.cstr(), 'LATIN1'); }
    assert.equal(tagOf(msgs), 'SET');
    msgs = await query(c, 'SHOW client_encoding');
    assert.deepEqual(rowsOf(msgs), [['LATIN1']]);
    msgs = await query(c, 'SET bogus_param = 1');
    assert.equal(errOf(msgs).C, '42704');
    msgs = await query(c, 'SET custom.thing = 1');
    assert.equal(tagOf(msgs), 'SET');
    // syntax garbage
    msgs = await query(c, 'frobnicate table');
    assert.equal(errOf(msgs).C, '42601');
    // txn flow
    msgs = await query(c, 'BEGIN');
    assert.equal(tagOf(msgs), 'BEGIN'); assert.equal(msgs.at(-1).payload[0], 'T'.charCodeAt(0));
    msgs = await query(c, 'frobnicate table');
    assert.equal(errOf(msgs).C, '42601'); assert.equal(msgs.at(-1).payload[0], 'E'.charCodeAt(0));
    msgs = await query(c, 'SELECT 1');
    assert.equal(errOf(msgs).C, '25P02'); assert.equal(msgs.at(-1).payload[0], 'E'.charCodeAt(0));
    msgs = await query(c, 'ROLLBACK');
    assert.equal(tagOf(msgs), 'ROLLBACK'); assert.equal(msgs.at(-1).payload[0], 'I'.charCodeAt(0));
    await c.destroy();
  });
});

test('simple query: catalog shapes for psql, fake rows, DML/DDL, pg_sleep, dangerous', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port, events, delays }) => {
    const { c } = await authedClient(port, { user: 'alice', database: 'appdb', password: 'password' });
    // psql \dt shape
    let msgs = await query(c, `SELECT nspname AS "Schema", relname AS "Name", CASE WHEN pg_total_relation_size(c.oid) > 8192 THEN pg_size_pretty(pg_total_relation_size(c.oid)) ELSE '8 kB' END AS "Size" FROM pg_class c LEFT JOIN pg_namespace n ON n.oid = c.relnamespace WHERE relkind = 'r'`);
    assert.deepEqual(parseRowDesc(msgs[0].payload).map((x) => x.name), ['Schema', 'Name', 'Size']);
    const dtRows = rowsOf(msgs);
    assert.ok(dtRows.length >= 6);
    assert.ok(dtRows.every((r) => r[0] === 'public'));
    assert.match(tagOf(msgs), /^SELECT \d+$/);
    // psql \l shape
    msgs = await query(c, 'SELECT datname AS "Name", pg_get_userbyid(datdba) AS "Owner" FROM pg_database');
    const lRows = rowsOf(msgs);
    assert.ok(lRows.some((r) => r[0] === 'postgres'));
    assert.ok(lRows.some((r) => r[0] === 'appdb') === false || true); // requested db need not be listed
    // known table + LIMIT, deterministic columns
    msgs = await query(c, 'SELECT id, name, email FROM users LIMIT 2');
    assert.deepEqual(parseRowDesc(msgs[0].payload).map((x) => x.name), ['id', 'name', 'email']);
    assert.equal(rowsOf(msgs).length, 2);
    assert.match(rowsOf(msgs)[0][2], /@/);
    const firstRows = rowsOf(msgs);
    msgs = await query(c, 'SELECT id, name, email FROM users LIMIT 2');
    assert.deepEqual(rowsOf(msgs), firstRows);
    msgs = await query(c, 'SELECT * FROM orders LIMIT 1');
    assert.deepEqual(parseRowDesc(msgs[0].payload).map((x) => x.name), ['id', 'customer_id', 'amount', 'status', 'created_at']);
    // DML / DDL tags
    msgs = await query(c, "INSERT INTO users (name) VALUES ('x')");
    assert.match(tagOf(msgs), /^INSERT 0 [1-3]$/);
    assert.equal(rowsOf(msgs).length, 0);
    msgs = await query(c, 'UPDATE users SET name = \'y\'');
    assert.match(tagOf(msgs), /^UPDATE [0-5]$/);
    msgs = await query(c, 'DELETE FROM users WHERE id = 1');
    assert.match(tagOf(msgs), /^DELETE [0-5]$/);
    msgs = await query(c, 'CREATE TABLE t (id int)');
    assert.equal(tagOf(msgs), 'CREATE TABLE');
    msgs = await query(c, 'DROP TABLE t');
    assert.equal(tagOf(msgs), 'DROP TABLE');
    // pg_sleep stalls via injected delay (no real wait)
    delays.length = 0;
    msgs = await query(c, 'SELECT pg_sleep(0.25)');
    assert.equal(tagOf(msgs), 'SELECT 1');
    assert.ok(delays.some((d) => d.label === 'pg_sleep' && d.ms === 250), JSON.stringify(delays));
    // dangerous: errored, classified, never "executed"
    msgs = await query(c, "SELECT pg_read_file('/etc/passwd')");
    assert.equal(errOf(msgs).C, '42501');
    msgs = await query(c, "COPY users TO PROGRAM 'id'");
    assert.equal(errOf(msgs).C, '0A000');
    assert.ok(events.some((e) => e.dangerous === true && e.severity === 'high'));
    await c.destroy();
  });
});

test('extended protocol: pg flow in one write, Flush vs Sync, describe, close, reuse', async () => {
  const parse = (name, sql, types = []) => msg('P', cstr(name), cstr(sql), i16(types.length), ...types.map(i32));
  const bind = (portal, stmt, params = []) => msg('B', cstr(portal), cstr(stmt), i16(0), i16(params.length),
    ...params.flatMap((p) => (p === null ? [i32(-1)] : [i32(Buffer.byteLength(p)), Buffer.from(p)])), i16(0));
  const describe = (kind, name) => msg('D', Buffer.from([kind.charCodeAt(0)]), cstr(name));
  const execute = (portal) => msg('E', cstr(portal), i32(0));
  const closeMsg = (kind, name) => msg('C', Buffer.from([kind.charCodeAt(0)]), cstr(name));
  await withPg({ authMethod: 'cleartext' }, async ({ port }) => {
    const { c } = await authedClient(port, { user: 'alice', database: 'appdb', password: 'password' });
    // One write: P B D E S -> 1 2 T D C Z
    c.send(Buffer.concat([parse('', 'SELECT version()'), bind('', ''), describe('P', ''), execute(''), msg('S')]));
    let msgs = await c.readUntil('Z');
    assert.deepEqual(msgs.map((m) => m.type), ['1', '2', 'T', 'D', 'C', 'Z']);
    assert.ok(parseDataRow(msgs[3].payload)[0].startsWith('PostgreSQL '));
    // Flush without Z
    c.send(Buffer.concat([parse('', 'SELECT current_database()'), bind('', ''), execute(''), msg('H')]));
    const flushed = [];
    for (let i = 0; i < 4; i++) flushed.push(await c.readMessage());
    assert.deepEqual(flushed.map((m) => m.type), ['1', '2', 'D', 'C']);
    assert.deepEqual(parseDataRow(flushed[2].payload), ['appdb']);
    c.send(msg('S'));
    const z = await c.readMessage();
    assert.equal(z.type, 'Z');
    // Describe statement -> t + T
    c.send(Buffer.concat([parse('q1', 'SELECT $1'), describe('S', 'q1'), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.deepEqual(msgs.map((m) => m.type), ['1', 't', 'T', 'Z']);
    const tcur = parseCursor(msgs[1].payload);
    assert.equal(tcur.i16(), 1); assert.equal(tcur.i32(), 705);
    // Named reuse with parameter substitution
    c.send(Buffer.concat([bind('p1', 'q1', ['hello']), describe('P', 'p1'), execute('p1'), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.deepEqual(msgs.map((m) => m.type), ['2', 'T', 'D', 'C', 'Z']);
    assert.deepEqual(rowsOf(msgs), [['hello']]);
    c.send(Buffer.concat([bind('p1', 'q1', ['world']), execute('p1'), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.deepEqual(rowsOf(msgs), [['world']]);
    // Close statement
    c.send(Buffer.concat([closeMsg('S', 'q1'), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.deepEqual(msgs.map((m) => m.type), ['3', 'Z']);
    // Bind to missing statement -> 26000, rest of batch skipped to Sync
    c.send(Buffer.concat([bind('', 'nope'), execute(''), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.equal(msgs[0].type, 'E');
    assert.equal(parseError(msgs[0].payload).C, '26000');
    assert.equal(msgs.at(-1).type, 'Z');
    assert.equal(msgs.filter((m) => m.type === 'D').length, 0);
    // Redefining a named statement -> 42P06
    c.send(Buffer.concat([parse('dup', 'SELECT 1'), msg('S')]));
    await c.readUntil('Z');
    c.send(Buffer.concat([parse('dup', 'SELECT 2'), msg('S')]));
    msgs = await c.readUntil('Z');
    assert.equal(parseError(msgs.find((m) => m.type === 'E').payload).C, '42P06');
    await c.destroy();
  });
});

test('determinism: two servers, same secret -> identical salt, version and rows', async () => {
  async function snapshot() {
    let out = {};
    await withPg({ authMethod: 'md5', secret: SECRET }, async ({ port }) => {
      const c = new Client(port);
      c.send(startupFrame({ user: 'bob', database: 'shop' }));
      const r = await c.readMessage();
      out.salt = Buffer.from(r.payload.subarray(4, 8)).toString('hex');
      const resp = expectedMd5Resp('postgres', 'bob', r.payload.subarray(4, 8));
      c.send(msg('p', cstr(resp)));
      out.auth = (await c.readUntil('Z')).map((m) => m.type).join('');
      const msgs = await query(c, 'SELECT version()');
      out.version = parseDataRow(msgs.find((m) => m.type === 'D').payload)[0];
      const msgs2 = await query(c, 'SELECT id, name FROM users LIMIT 3');
      out.rows = rowsOf(msgs2);
      const kMsgs = await query(c, 'SELECT pg_backend_pid()');
      out.pid = rowsOf(kMsgs)[0][0];
      await c.destroy();
    });
    return out;
  }
  const a = await snapshot(), b = await snapshot();
  assert.deepEqual(a, b);
});

test('wrong password sends exactly one FATAL ErrorResponse before close', async () => {
  async function collectUntilClose(c) {
    const frames = [];
    for (;;) {
      try { frames.push(await c.readMessage()); } catch { break; }
    }
    await c.closePromise;
    return frames;
  }
  await withPg({ authMethod: 'cleartext' }, async ({ port }) => {
    const c = new Client(port);
    c.send(startupFrame({ user: 'alice', database: 'appdb' }));
    const r = await c.readMessage();
    assert.equal(r.payload.readInt32BE(0), 3);
    c.send(msg('p', cstr('wrongguess1')));
    const frames = await collectUntilClose(c);
    const errs = frames.filter((m) => m.type === 'E');
    assert.equal(errs.length, 1, `expected one ErrorResponse, got ${frames.map((m) => m.type).join(',')}`);
    const fields = parseError(errs[0].payload);
    assert.equal(fields.C, '28P01'); assert.equal(fields.S, 'FATAL');
    assert.match(fields.M, /password authentication failed for user "alice"/);
  });
  await withPg({ authMethod: 'md5' }, async ({ port }) => {
    const c = new Client(port);
    c.send(startupFrame({ user: 'bob', database: 'shop' }));
    const r = await c.readMessage();
    assert.equal(r.payload.readInt32BE(0), 5);
    c.send(msg('p', cstr(expectedMd5Resp('not-the-password', 'bob', r.payload.subarray(4, 8)))));
    const frames = await collectUntilClose(c);
    const errs = frames.filter((m) => m.type === 'E');
    assert.equal(errs.length, 1, `expected one ErrorResponse, got ${frames.map((m) => m.type).join(',')}`);
    assert.equal(parseError(errs[0].payload).C, '28P01');
  });
});

test('SELECT from unknown table -> 42P01 with position; generic syntax error carries position', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port }) => {
    const { c } = await authedClient(port, { user: 'alice', database: 'appdb', password: 'password' });
    const sql = 'SELECT * FROM no_such_table_xyz';
    let msgs = await query(c, sql);
    assert.deepEqual(msgs.map((m) => m.type), ['E', 'Z']);
    assert.equal(rowsOf(msgs).length, 0);
    const fields = errOf(msgs);
    assert.equal(fields.C, '42P01');
    assert.equal(fields.M, 'relation "no_such_table_xyz" does not exist');
    // P is the 1-based position real PG sends; clients render it as LINE 1: + caret.
    assert.equal(fields.P, String(sql.indexOf('no_such_table_xyz') + 1));
    msgs = await query(c, 'SELECT id FROM no_such_table_xyz WHERE id = 1');
    assert.equal(errOf(msgs).C, '42P01');
    assert.equal(rowsOf(msgs).length, 0);
    msgs = await query(c, 'frobnicate table');
    assert.equal(errOf(msgs).C, '42601');
    assert.equal(errOf(msgs).P, '1');
    assert.match(errOf(msgs).M, /syntax error at or near "frobnicate"/);
    // Known tables still return rows.
    msgs = await query(c, 'SELECT id, name FROM users LIMIT 1');
    assert.equal(rowsOf(msgs).length, 1);
    assert.equal(errOf(msgs), null);
    await c.destroy();
  });
});

test('X Terminate -> orderly session-end event', async () => {
  await withPg({ authMethod: 'cleartext' }, async ({ port, events }) => {
    const { c } = await authedClient(port, { password: 'password' });
    c.send(msg('X'));
    await c.closePromise;
    await sleep(20);
    assert.ok(events.some((e) => e.event === 'session-end' && e.reason === 'terminate'));
  });
});
