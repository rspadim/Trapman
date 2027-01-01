import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import listener from '../src/net/mysql.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';

const SECRET = 'mysql-test-secret-mysql-test-secret';
const NONCE = '00112233445566778899aabbccddeeff';
const VERSIONS = ['8.0.36', '8.0.37', '8.0.38', '8.0.39', '8.0.40', '8.0.41', '8.0.42', '8.0.43'];
const WEAK_POOL = ['password', 'admin123', 'letmein', 'changeme', 'qwerty123', 'P@ssw0rd', 'mysql123', 'secret99', 'toor1234', 'welcome1'];
const closers = [];
after(async () => {
  for (const c of closers.splice(0).reverse()) { try { await c(); } catch { /* ignore */ } }
});

const sha256 = (d) => createHash('sha256').update(d).digest();
const sha1 = (d) => createHash('sha1').update(d).digest();
function xorBuf(a, b) { const o = Buffer.alloc(a.length); for (let i = 0; i < a.length; i++) o[i] = a[i] ^ b[i]; return o; }
function cachingScramble(pw, salt) {
  const s1 = sha256(Buffer.from(pw, 'utf8'));
  return xorBuf(s1, sha256(Buffer.concat([sha256(s1), salt])));
}
function nativeScramble(pw, salt) {
  const s1 = sha1(Buffer.from(pw, 'utf8'));
  return xorBuf(s1, sha1(Buffer.concat([salt, sha1(s1)])));
}

const SCHEMAS = {
  'appdb.users': [
    { name: 'id', type: 'BIGINT UNSIGNED', nullable: 'NO', key: 'PRI', default: null, extra: 'auto_increment' },
    { name: 'username', type: 'VARCHAR(255)', nullable: 'NO', key: '', default: null, extra: '' },
    { name: 'email', type: 'VARCHAR(255)', nullable: 'YES', key: '', default: null, extra: '' },
    { name: 'created_at', type: 'DATETIME', nullable: 'NO', key: '', default: 'CURRENT_TIMESTAMP', extra: '' },
  ],
  'appdb.orders': [
    { name: 'id', type: 'BIGINT UNSIGNED', nullable: 'NO', key: 'PRI', default: null, extra: 'auto_increment' },
    { name: 'customer_id', type: 'BIGINT UNSIGNED', nullable: 'NO', key: '', default: null, extra: '' },
    { name: 'total', type: 'DECIMAL(10,2)', nullable: 'NO', key: '', default: null, extra: '' },
    { name: 'status', type: 'VARCHAR(32)', nullable: 'YES', key: '', default: null, extra: '' },
  ],
  'shopdb.products': [
    { name: 'id', type: 'BIGINT UNSIGNED', nullable: 'NO', key: 'PRI', default: null, extra: 'auto_increment' },
    { name: 'name', type: 'VARCHAR(255)', nullable: 'NO', key: '', default: null, extra: '' },
    { name: 'price', type: 'DECIMAL(10,2)', nullable: 'NO', key: '', default: null, extra: '' },
    { name: 'stock', type: 'INT', nullable: 'NO', key: '', default: null, extra: '' },
  ],
};
const ROWS = {
  'appdb.users': [[1, 'alice', 'alice@example.local', '2026-01-02 03:04:05'], [2, 'bob', 'bob@example.local', '2026-01-03 04:05:06'], [3, 'alina', 'alina@example.local', '2026-01-04 05:06:07']],
  'appdb.orders': [[1, 7, '19.99', 'completed'], [2, 7, '5.50', 'pending']],
  'shopdb.products': [[1, 'Widget', '9.99', 12], [2, 'Gadget', '3.25', 0]],
};
const ACCOUNTS = [
  { login: 'root', plugin: 'caching_sha2_password', password: 'rootpass123', grants: '*.*' },
  { login: 'alice', plugin: 'mysql_native_password', password: 'alicepw456', grants: 'appdb' },
  { login: 'bob', plugin: 'caching_sha2_password', password: 'bobpw789', grants: 'shopdb' },
];

function fakeCtx({ inject = true, ...over } = {}) {
  const events = [];
  const captures = [];
  const cfg = loadConfig({});
  const world = makeWorld(makeSeed(SECRET), cfg);
  if (inject) {
    world.mysqlVersion = () => '8.0.42';
    world.mysqlDatabases = () => ['appdb', 'shopdb'];
    world.mysqlTables = (db) => (db === 'appdb' ? ['users', 'orders'] : db === 'shopdb' ? ['products'] : []);
    world.mysqlSchema = (db, t) => (SCHEMAS[`${db}.${t}`] ? SCHEMAS[`${db}.${t}`].map((c) => ({ ...c })) : null);
    world.mysqlRows = (db, t) => (ROWS[`${db}.${t}`] ? ROWS[`${db}.${t}`].map((r) => r.slice()) : []);
    world.mysqlAccounts = () => ACCOUNTS.map((a) => ({ ...a }));
  }
  const ctx = {
    cfg, world, seed: world.seed, port: 0, host: '127.0.0.1',
    bootNonceHex: NONCE, tarpitMs: 0,
    emit: (ev) => events.push(ev),
    capture: (e) => captures.push(e),
    ...over,
  };
  return { ctx, events, captures, world, cfg };
}
async function startServer(t, opts) {
  const h = fakeCtx(opts);
  assert.equal(listener.name, 'mysql');
  assert.equal(listener.defaultPort, 3306);
  assert.equal(listener.transport, 'tcp');
  const close = await listener.start(h.ctx);
  assert.equal(typeof close, 'function');
  assert.ok(close.port > 0, 'ephemeral port bound');
  closers.push(close);
  if (t && typeof t.after === 'function') t.after(async () => { await close(); });
  return { ...h, close, port: close.port };
}

// --- raw wire client ---------------------------------------------------------
class RawClient {
  constructor(sock) {
    this.sock = sock;
    this.buf = Buffer.alloc(0);
    this.pkts = [];
    this.waiters = [];
    this.closed = false;
    this.closeWaiters = [];
    sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); });
    sock.on('close', () => {
      this.closed = true;
      for (const w of this.waiters.splice(0)) w.reject(new Error('closed'));
      for (const r of this.closeWaiters.splice(0)) r();
    });
    sock.on('error', () => {});
  }
  pump() {
    for (;;) {
      if (this.buf.length < 4) return;
      const len = this.buf.readUIntLE(0, 3);
      if (this.buf.length < 4 + len) return;
      const seq = this.buf[3];
      const payload = Buffer.from(this.buf.subarray(4, 4 + len));
      this.buf = this.buf.subarray(4 + len);
      const pkt = { seq, payload };
      if (this.waiters.length) this.waiters.shift().resolve(pkt);
      else this.pkts.push(pkt);
    }
  }
  readPacket(timeoutMs = 5000) {
    if (this.pkts.length) return Promise.resolve(this.pkts.shift());
    if (this.closed) return Promise.reject(new Error('closed (no packet)'));
    return new Promise((resolve, reject) => {
      const w = {
        resolve: (p) => { clearTimeout(timer); resolve(p); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      };
      const timer = setTimeout(() => {
        const i = this.waiters.indexOf(w);
        if (i >= 0) this.waiters.splice(i, 1);
        reject(new Error('packet timeout'));
      }, timeoutMs);
      this.waiters.push(w);
    });
  }
  send(payload, seq) {
    const head = Buffer.alloc(4);
    head.writeUIntLE(payload.length, 0, 3);
    head[3] = seq & 0xff;
    this.sock.write(Buffer.concat([head, payload]));
  }
  waitClose(timeoutMs = 3000) {
    if (this.closed) return Promise.resolve();
    return Promise.race([
      new Promise((r) => this.closeWaiters.push(r)),
      new Promise((_, rej) => setTimeout(() => rej(new Error('close timeout')), timeoutMs)),
    ]);
  }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
}
async function connectClient(port) {
  const sock = connect(port, '127.0.0.1');
  await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej); });
  const client = new RawClient(sock);
  const hs = await client.readPacket();
  return { client, hs, info: parseHandshake(hs, client) };
}
function parseHandshake(hs) {
  const p = hs.payload;
  assert.equal(hs.seq, 0);
  assert.equal(p[0], 0x0a);
  let pos = 1;
  const vEnd = p.indexOf(0, pos);
  const version = p.toString('utf8', pos, vEnd);
  pos = vEnd + 1;
  const threadId = p.readUInt32LE(pos); pos += 4;
  const salt1 = p.subarray(pos, pos + 8); pos += 8;
  const filler = p[pos]; pos += 1;
  const capsLow = p.readUInt16LE(pos); pos += 2;
  const charset = p[pos]; pos += 1;
  const status = p.readUInt16LE(pos); pos += 2;
  const capsHigh = p.readUInt16LE(pos); pos += 2;
  const authLen = p[pos]; pos += 1;
  const reserved = p.subarray(pos, pos + 10); pos += 10;
  const salt2 = p.subarray(pos, pos + 12); pos += 12;
  const salt2Term = p[pos]; pos += 1;
  const pEnd = p.indexOf(0, pos);
  const plugin = p.toString('utf8', pos, pEnd);
  return {
    version, threadId, salt: Buffer.concat([salt1, salt2]), filler,
    caps: ((capsHigh << 16) | capsLow) >>> 0, charset, status, authLen,
    reservedZero: reserved.every((b) => b === 0), salt2Term, plugin,
    consumed: pEnd + 1, totalLen: p.length,
  };
}
const CAP = { PROTOCOL_41: 0x200, SECURE_CONNECTION: 0x8000, CONNECT_WITH_DB: 0x8, PLUGIN_AUTH: 0x80000, CONNECT_ATTRS: 0x100000, LENENC: 0x200000, MULTI: 0x10000, SSL: 0x800 };
function lenencInt(n) {
  if (n < 251) return Buffer.from([n]);
  const b = Buffer.alloc(3); b[0] = 0xfc; b.writeUInt16LE(n, 1); return b;
}
function lenencStr(s) {
  const b = Buffer.from(String(s), 'utf8');
  return Buffer.concat([lenencInt(b.length), b]);
}
function buildAuthResponse({ user, scramble, plugin = 'caching_sha2_password', db = null, flags = 0, attrs = null }) {
  let f = CAP.PROTOCOL_41 | CAP.SECURE_CONNECTION | CAP.PLUGIN_AUTH | CAP.LENENC | flags;
  if (db !== null) f |= CAP.CONNECT_WITH_DB;
  if (attrs) f |= CAP.CONNECT_ATTRS;
  const head = Buffer.alloc(32);
  head.writeUInt32LE(f >>> 0, 0);
  head.writeUInt32LE(0x01000000, 4);
  head[8] = 0xff;
  const parts = [head, Buffer.from(`${user}\0`, 'utf8'), lenencInt(scramble.length), scramble];
  if (db !== null) parts.push(Buffer.from(`${db}\0`, 'utf8'));
  parts.push(Buffer.from(`${plugin}\0`, 'utf8'));
  if (attrs) {
    const pairs = Buffer.concat(Object.entries(attrs).flatMap(([k, v]) => [lenencStr(k), lenencStr(v)]));
    parts.push(lenencInt(pairs.length), pairs);
  }
  return Buffer.concat(parts);
}
function readLenencIntAt(p, i0) {
  const b = p[i0];
  if (b < 0xfb) return { value: b, next: i0 + 1 };
  if (b === 0xfc) return { value: p.readUInt16LE(i0 + 1), next: i0 + 3 };
  if (b === 0xfd) return { value: p.readUIntLE(i0 + 1, 3), next: i0 + 4 };
  if (b === 0xfe) return { value: Number(p.readBigUInt64LE(i0 + 1)), next: i0 + 9 };
  return { value: null, next: i0 + 1 };
}
function readLenencStrAt(p, i0) {
  const { value: len, next } = readLenencIntAt(p, i0);
  if (len === null) return { value: null, next };
  return { value: p.toString('utf8', next, next + len), next: next + len };
}
function parseOk(p) {
  let i = 1;
  const rd = () => { const r = readLenencIntAt(p, i); i = r.next; return r.value; };
  const affected = rd();
  const lastId = rd();
  return { affected, lastId, status: p.readUInt16LE(i), warnings: p.readUInt16LE(i + 2), first: p[0] };
}
function parseErr(p) {
  return { code: p.readUInt16LE(1), state: p.toString('ascii', 4, 9), message: p.toString('utf8', 9), first: p[0] };
}
const isEof = (p) => p.length === 5 && p[0] === 0xfe;
const eofStatus = (p) => p.readUInt16LE(3);
function parseColDef(p) {
  let i = 0;
  const s = () => { const r = readLenencStrAt(p, i); i = r.next; return r.value; };
  const catalog = s(), schema = s(), table = s(), orgTable = s(), name = s(), orgName = s();
  return {
    catalog, schema, table, orgTable, name, orgName,
    fixedLen: p[i], charset: p.readUInt16LE(i + 1), colLen: p.readUInt32LE(i + 3),
    type: p[i + 7], flags: p.readUInt16LE(i + 8), decimals: p[i + 10],
  };
}
function parseTextRow(p, colCount) {
  let i = 0;
  const row = [];
  for (let c = 0; c < colCount; c++) {
    if (p[i] === 0xfb) { row.push(null); i++; }
    else { const r = readLenencStrAt(p, i); row.push(r.value); i = r.next; }
  }
  return row;
}
async function readResultSet(client, { binary = false } = {}) {
  const first = await client.readPacket();
  if (first.payload[0] === 0xff) {
    throw new Error(`expected result set, got ERR ${first.payload.length >= 9 ? parseErr(first.payload).message : 'short packet'}`);
  }
  const colCount = readLenencIntAt(first.payload, 0).value;
  const cols = [];
  for (let i = 0; i < colCount; i++) cols.push(parseColDef((await client.readPacket()).payload));
  const eof1 = await client.readPacket();
  assert.ok(isEof(eof1.payload), 'EOF after column definitions');
  const rows = [];
  const rawRows = [];
  let endStatus = 0;
  for (;;) {
    const p = await client.readPacket();
    if (isEof(p.payload)) { endStatus = eofStatus(p.payload); break; }
    rawRows.push(p.payload);
    rows.push(binary ? p.payload : parseTextRow(p.payload, colCount));
  }
  return { cols, rows, rawRows, endStatus, firstSeq: first.seq };
}
async function authOk(port, { user = 'root', password = 'rootpass123', plugin = 'caching_sha2_password', db = null, flags = 0, attrs = null } = {}) {
  const { client, info } = await connectClient(port);
  const scramble = plugin === 'mysql_native_password' ? nativeScramble(password, info.salt) : cachingScramble(password, info.salt);
  client.send(buildAuthResponse({ user, scramble, plugin, db, flags, attrs }), 1);
  if (plugin === 'caching_sha2_password') {
    const md = await client.readPacket();
    assert.deepEqual([...md.payload], [0x01, 0x03]);
    assert.equal(md.seq, 2);
  }
  const okPkt = await client.readPacket();
  assert.equal(okPkt.payload[0], 0x00, 'expected OK after auth');
  return { client, info, ok: parseOk(okPkt.payload), okSeq: okPkt.seq };
}
async function queryText(client, sql) {
  client.send(Buffer.concat([Buffer.from([0x03]), Buffer.from(sql, 'utf8')]), 0);
}
async function queryResult(client, sql) {
  await queryText(client, sql);
  return readResultSet(client);
}
async function queryOk(client, sql) {
  await queryText(client, sql);
  const p = await client.readPacket();
  assert.equal(p.payload[0], 0x00, `expected OK for: ${sql}`);
  return parseOk(p.payload);
}
async function queryErr(client, sql) {
  await queryText(client, sql);
  const p = await client.readPacket();
  assert.equal(p.payload[0], 0xff, `expected ERR for: ${sql}`);
  return parseErr(p.payload);
}
async function ping(client) {
  client.send(Buffer.from([0x0e]), 0);
  const p = await client.readPacket();
  assert.equal(p.payload[0], 0x00);
  return parseOk(p.payload);
}

// --- TLS upgrade client ------------------------------------------------------
// Handshake (plain) -> 32-byte SSL Connection Request (seq 1, CLIENT_SSL)
// -> tls.connect over the same socket -> HandshakeResponse41 (seq 2) inside
// TLS -> server replies continue at seq 3.
function buildSslRequest(flags = CAP.PROTOCOL_41 | CAP.SSL | CAP.SECURE_CONNECTION | CAP.PLUGIN_AUTH | CAP.LENENC) {
  const b = Buffer.alloc(32);
  b.writeUInt32LE(flags >>> 0, 0);
  b.writeUInt32LE(0x01000000, 4);
  b[8] = 0xff;
  return b;
}
function writePacket(sock, payload, seq) {
  const head = Buffer.alloc(4);
  head.writeUIntLE(payload.length, 0, 3);
  head[3] = seq & 0xff;
  sock.write(Buffer.concat([head, payload]));
}
async function readOnePacket(sock) {
  let buf = Buffer.alloc(0);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error('packet timeout')); }, 5000);
    const cleanup = () => { clearTimeout(timer); sock.off('data', onData); sock.off('error', onErr); sock.off('close', onClose); };
    const onData = (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4) {
        const len = buf.readUIntLE(0, 3);
        if (buf.length >= 4 + len) {
          const pkt = { seq: buf[3], payload: Buffer.from(buf.subarray(4, 4 + len)) };
          cleanup();
          resolve(pkt);
        }
      }
    };
    const onErr = (e) => { cleanup(); reject(e); };
    const onClose = () => { cleanup(); reject(new Error('closed')); };
    sock.on('data', onData); sock.on('error', onErr); sock.on('close', onClose);
  });
}
async function connectTlsClient(port) {
  const sock = connect(port, '127.0.0.1');
  await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej); });
  const hs = await readOnePacket(sock);
  const info = parseHandshake(hs);
  assert.equal(info.caps & CAP.SSL, CAP.SSL, 'server advertises CLIENT_SSL');
  writePacket(sock, buildSslRequest(), 1);
  const tlsSock = tls.connect({ socket: sock, rejectUnauthorized: false, servername: 'db.tarnwick.localhost' });
  tlsSock.on('error', () => {});
  await new Promise((res, rej) => { tlsSock.once('secureConnect', res); tlsSock.once('error', rej); });
  const client = new RawClient(tlsSock);
  return { client, sock: tlsSock, info, cert: tlsSock.getPeerCertificate() };
}

// --- tests -------------------------------------------------------------------
test('handshake: version, salt, caps, thread id, plugin (injected world)', async (t) => {
  const { port, world } = await startServer(t);
  const { client, hs, info } = await connectClient(port);
  t.after(() => client.destroy());
  assert.equal(info.version, '8.0.42');
  assert.equal(info.plugin, 'caching_sha2_password');
  assert.equal(info.salt.length, 20);
  assert.ok(!info.salt.includes(0), 'salt has no zero byte');
  assert.equal(info.charset, 0xff);
  assert.equal(info.status, 0x0002);
  assert.equal(info.authLen, 21);
  assert.equal(info.filler, 0);
  assert.equal(info.salt2Term, 0);
  assert.ok(info.reservedZero);
  assert.equal(info.consumed, info.totalLen);
  assert.equal(info.caps, 0x003faa0d);
  assert.equal(info.caps & 0x0800, 0x0800, 'CLIENT_SSL advertised (deterministic cert built)');
  assert.equal(info.caps & 0x01000000, 0, 'no DEPRECATE_EOF');
  assert.equal(info.caps & 0x0020, 0, 'no COMPRESS');
  const seed = world.seed;
  assert.equal(info.threadId, 1000 + seed.int(80000, 'mysql-connid-base'));
  const expectedSalt = Buffer.from(seed.hex(40, 'mysql-salt', NONCE, 1), 'hex').map((b) => (b === 0 ? 0x21 : b));
  assert.deepEqual(info.salt, expectedSalt);
  void hs;
});

test('auth: caching fast-path ok, events carry HMAC mark not raw scramble, capture holds raw', async (t) => {
  const { port, events, captures } = await startServer(t);
  const { client, info } = await connectClient(port);
  const scramble = cachingScramble('rootpass123', info.salt);
  client.send(buildAuthResponse({
    user: 'root', scramble, db: 'appdb',
    attrs: { _client_name: 'rawtest/1.0', program_name: 'rawtest', _os: 'linux', custom_key: 'kept-in-capture-only' },
  }), 1);
  const md = await client.readPacket();
  assert.deepEqual([...md.payload], [0x01, 0x03]);
  assert.equal(md.seq, 2);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 3);
  assert.equal(okPkt.payload[0], 0x00);
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.ok(authEv);
  assert.equal(authEv.result, 'ok');
  assert.equal(authEv.user, 'root');
  assert.equal(authEv.plugin, 'caching_sha2_password');
  assert.equal(authEv.switchUsed, false);
  assert.equal(authEv.requestedDb, 'appdb');
  assert.equal(authEv.attrs._client_name, 'rawtest/1.0');
  assert.match(authEv.credMark, /^\[hidden:[0-9a-f]{10}\]$/);
  const eventsJson = JSON.stringify(events);
  assert.ok(!eventsJson.includes(scramble.toString('hex')), 'raw scramble never in events');
  const cap = captures.find((c) => c.kind === 'auth');
  assert.ok(cap);
  assert.equal(cap.authResponse, scramble.toString('hex'));
  assert.equal(cap.salt, info.salt.toString('hex'));
  assert.equal(cap.attrs.custom_key, 'kept-in-capture-only');
});

test('auth: caching denied -> ERR 1045 directly (28000, using password: YES), no AuthMoreData, close', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'root', scramble: cachingScramble('wrongpass', info.salt) }), 1);
  const errPkt = await client.readPacket();
  assert.equal(errPkt.payload[0], 0xff);
  const err = parseErr(errPkt.payload);
  assert.equal(err.code, 1045);
  assert.equal(err.state, '28000');
  assert.equal(err.message, "Access denied for user 'root'@'127.0.0.1' (using password: YES)");
  await client.waitClose();
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'denied');
  assert.equal(authEv.status, 401);
});

test('auth: native direct ok (20-byte scramble, OK without AuthMoreData)', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'alice', scramble: nativeScramble('alicepw456', info.salt), plugin: 'mysql_native_password' }), 1);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 2);
  assert.equal(okPkt.payload[0], 0x00);
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'ok');
  assert.equal(authEv.plugin, 'mysql_native_password');
  assert.equal(authEv.switchUsed, false);
});

test('auth: dummy_fallback_auth empty response switches to mysql_native_password', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'alice', scramble: Buffer.alloc(0), plugin: 'dummy_fallback_auth' }), 1);
  const sw = await client.readPacket();
  assert.equal(sw.payload[0], 0xfe);
  const nul = sw.payload.indexOf(0, 1);
  assert.equal(sw.payload.toString('utf8', 1, nul), 'mysql_native_password');
  client.send(nativeScramble('alicepw456', info.salt), 3);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.payload[0], 0x00);
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'ok');
  assert.equal(authEv.switchUsed, true);
});

test('auth: AuthSwitchRequest to mysql_native_password reuses handshake salt', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'alice', scramble: cachingScramble('alicepw456', info.salt), plugin: 'caching_sha2_password' }), 1);
  const sw = await client.readPacket();
  assert.equal(sw.seq, 2);
  assert.equal(sw.payload[0], 0xfe);
  const nul = sw.payload.indexOf(0, 1);
  assert.equal(sw.payload.toString('utf8', 1, nul), 'mysql_native_password');
  const saltInSwitch = sw.payload.subarray(nul + 1, nul + 1 + 20);
  assert.deepEqual(saltInSwitch, info.salt);
  assert.equal(sw.payload[nul + 1 + 20], 0);
  assert.equal(sw.payload.length, nul + 1 + 20 + 1);
  client.send(nativeScramble('alicepw456', info.salt), 3);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 4);
  assert.equal(okPkt.payload[0], 0x00);
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'ok');
  assert.equal(authEv.switchUsed, true);
  assert.equal(authEv.plugin, 'mysql_native_password');
});

test('auth: caching account sent native scramble -> switch to caching, fast path', async (t) => {
  const { port } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'bob', scramble: nativeScramble('bobpw789', info.salt), plugin: 'mysql_native_password' }), 1);
  const sw = await client.readPacket();
  assert.equal(sw.payload[0], 0xfe);
  const nul = sw.payload.indexOf(0, 1);
  assert.equal(sw.payload.toString('utf8', 1, nul), 'caching_sha2_password');
  client.send(cachingScramble('bobpw789', info.salt), 3);
  const md = await client.readPacket();
  assert.deepEqual([...md.payload], [0x01, 0x03]);
  assert.equal(md.seq, 4);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 5);
  assert.equal(okPkt.payload[0], 0x00);
  t.after(() => client.destroy());
});

test('auth: unknown user denied; empty password variants use NO and skip fast path', async (t) => {
  const { port, events } = await startServer(t);
  {
    const { client, info } = await connectClient(port);
    client.send(buildAuthResponse({ user: 'nosuch', scramble: cachingScramble('whatever', info.salt) }), 1);
    const err = parseErr((await client.readPacket()).payload);
    assert.equal(err.code, 1045);
    assert.match(err.message, /using password: YES/);
    await client.waitClose();
    client.destroy();
  }
  {
    const { client } = await connectClient(port);
    client.send(buildAuthResponse({ user: 'root', scramble: Buffer.alloc(0) }), 1);
    const first = await client.readPacket();
    assert.equal(first.payload[0], 0xff, 'empty password: ERR directly, no AuthMoreData');
    const err = parseErr(first.payload);
    assert.equal(err.code, 1045);
    assert.match(err.message, /using password: NO/);
    await client.waitClose();
    client.destroy();
  }
  {
    const { client } = await connectClient(port);
    client.send(buildAuthResponse({ user: 'alice', scramble: Buffer.alloc(0), plugin: 'mysql_native_password' }), 1);
    const err = parseErr((await client.readPacket()).payload);
    assert.equal(err.code, 1045);
    assert.match(err.message, /using password: NO/);
    await client.waitClose();
    client.destroy();
  }
  const authEvents = events.filter((e) => e.event === 'mysql.auth');
  assert.equal(authEvents.length, 3);
  assert.equal(authEvents[0].result, 'unknown-user');
  assert.equal(authEvents[1].result, 'empty-password');
  assert.equal(authEvents[2].result, 'empty-password');
  t.after(() => {});
});

test('auth: good credentials + unknown requested db -> ERR 1049 after fast path', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  client.send(buildAuthResponse({ user: 'root', scramble: cachingScramble('rootpass123', info.salt), db: 'nodb' }), 1);
  const md = await client.readPacket();
  assert.deepEqual([...md.payload], [0x01, 0x03]);
  const err = parseErr((await client.readPacket()).payload);
  assert.equal(err.code, 1049);
  assert.equal(err.state, 'HY000');
  assert.equal(err.message, "Unknown database 'nodb'");
  await client.waitClose();
  t.after(() => client.destroy());
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'ok');
  assert.equal(authEv.dbKnown, false);
});

test('commands: PING, INIT_DB known/unknown, QUIT no reply, wrong seq and empty payload close', async (t) => {
  const { port, events } = await startServer(t);
  const { client } = await authOk(port);
  t.after(() => client.destroy());
  await ping(client);
  client.send(Buffer.concat([Buffer.from([0x02]), Buffer.from('appdb\0')]), 0);
  assert.equal((await client.readPacket()).payload[0], 0x00);
  client.send(Buffer.concat([Buffer.from([0x02]), Buffer.from('nodb\0')]), 0);
  const initErr = parseErr((await client.readPacket()).payload);
  assert.equal(initErr.code, 1049);
  await ping(client);
  client.send(Buffer.from([0x01]), 0);
  await client.waitClose();
  assert.equal(client.pkts.length, 0, 'QUIT gets no reply');

  const second = await authOk(port);
  t.after(() => second.client.destroy());
  second.client.send(Buffer.from([0x0e]), 5);
  await second.client.waitClose();

  const third = await authOk(port);
  t.after(() => third.client.destroy());
  third.client.send(Buffer.alloc(0), 0);
  await third.client.waitClose();

  const protoDetails = events.filter((e) => e.event === 'mysql.protocol').map((e) => e.detail);
  assert.ok(protoDetails.some((d) => /bad-sequence/.test(d)), `bad-seq logged: ${protoDetails}`);
  assert.ok(protoDetails.some((d) => /empty-command/.test(d)), `empty logged: ${protoDetails}`);
  const actions = events.filter((e) => e.event === 'mysql.command').map((e) => e.action);
  assert.ok(actions.includes('ping'));
  assert.ok(actions.includes('init_db'));
  assert.ok(actions.includes('quit'));
});

test('COM_QUERY: vars, literals, SHOW, table selects, errors, writes, tx flags', async (t) => {
  const { port, events } = await startServer(t);
  const { client } = await authOk(port);
  t.after(() => client.destroy());

  let rs = await queryResult(client, 'SELECT @@version');
  assert.equal(rs.cols[0].name, '@@version');
  assert.equal(rs.cols[0].type, 253);
  assert.deepEqual(rs.rows, [['8.0.42']]);

  rs = await queryResult(client, 'SELECT VERSION()');
  assert.equal(rs.cols[0].name, 'VERSION()');
  assert.deepEqual(rs.rows, [['8.0.42']]);

  rs = await queryResult(client, 'SELECT 1');
  assert.equal(rs.cols[0].type, 8);
  assert.deepEqual(rs.rows, [['1']]);

  rs = await queryResult(client, 'SELECT 1+1');
  assert.deepEqual(rs.rows, [['2']]);

  rs = await queryResult(client, "SELECT 'hi'");
  assert.deepEqual(rs.rows, [['hi']]);

  rs = await queryResult(client, 'SELECT DATABASE()');
  assert.deepEqual(rs.rows, [[null]]);

  rs = await queryResult(client, 'SHOW DATABASES');
  assert.deepEqual(rs.rows.map((r) => r[0]), ['information_schema', 'appdb', 'shopdb', 'mysql', 'performance_schema', 'sys']);

  await queryOk(client, 'USE appdb');
  rs = await queryResult(client, 'SELECT DATABASE()');
  assert.deepEqual(rs.rows, [['appdb']]);

  rs = await queryResult(client, 'SHOW TABLES');
  assert.equal(rs.cols[0].name, 'Tables_in_appdb');
  assert.deepEqual(rs.rows, [['users'], ['orders']]);

  let err = await queryErr(client, 'SHOW TABLES FROM nodb');
  assert.equal(err.code, 1049);
  assert.equal(err.state, 'HY000');

  rs = await queryResult(client, 'SELECT * FROM users LIMIT 2');
  assert.deepEqual(rs.cols.map((c) => c.name), ['id', 'username', 'email', 'created_at']);
  assert.equal(rs.cols[0].type, 8);
  assert.equal(rs.rows.length, 2);
  assert.deepEqual(rs.rows[0], ['1', 'alice', 'alice@example.local', '2026-01-02 03:04:05']);

  rs = await queryResult(client, "SELECT username FROM users WHERE username = 'alice'");
  assert.deepEqual(rs.rows, [['alice']]);

  rs = await queryResult(client, 'SELECT COUNT(*) FROM users');
  assert.equal(rs.cols[0].type, 8);
  assert.deepEqual(rs.rows, [['3']]);

  err = await queryErr(client, 'SELECT * FROM nope');
  assert.equal(err.code, 1146);
  assert.equal(err.state, '42S02');
  assert.equal(err.message, "Table 'appdb.nope' doesn't exist");

  err = await queryErr(client, 'SELECT nose FROM users');
  assert.equal(err.code, 1054);
  assert.equal(err.state, '42S22');
  assert.match(err.message, /Unknown column 'nose' in 'field list'/);

  err = await queryErr(client, 'frobnicate now');
  assert.equal(err.code, 1064);
  assert.equal(err.state, '42000');
  assert.match(err.message, /You have an error in your SQL syntax/);
  assert.match(err.message, /at line 1$/);

  const ins1 = await queryOk(client, "INSERT INTO users (username, email) VALUES ('x', 'x@example.local')");
  assert.equal(ins1.affected, 1);
  const ins2 = await queryOk(client, "INSERT INTO users (username, email) VALUES ('x', 'x@example.local')");
  assert.equal(ins2.lastId, ins1.lastId, 'same INSERT sql -> same last-insert-id');

  rs = await queryResult(client, "SHOW VARIABLES LIKE 'version'");
  assert.deepEqual(rs.rows, [['version', '8.0.42']]);

  await queryOk(client, 'SET @@autocommit = 0');
  rs = await queryResult(client, 'SELECT @@autocommit');
  assert.deepEqual(rs.rows, [['0']]);
  await queryOk(client, 'SET @@autocommit = 1');

  const beginOk = await queryOk(client, 'BEGIN');
  assert.equal(beginOk.status & 0x0001, 0x0001, 'IN_TRANS after BEGIN');
  const commitOk = await queryOk(client, 'COMMIT');
  assert.equal(commitOk.status & 0x0001, 0);

  rs = await queryResult(client, 'DESCRIBE users');
  assert.equal(rs.rows.length, 4);
  assert.deepEqual(rs.rows[0], ['id', 'bigint unsigned', 'NO', 'PRI', null, 'auto_increment']);

  rs = await queryResult(client, 'SHOW CREATE TABLE users');
  assert.match(rs.rows[0][1], /ENGINE=InnoDB DEFAULT CHARSET=utf8mb4/);

  const templates = events.filter((e) => e.event === 'mysql.query').map((e) => e.template);
  assert.ok(templates.includes('select-table'));
  assert.ok(templates.includes('show-databases'));
  assert.ok(templates.includes('insert'));
});

test('COM_QUERY: multi-statement (flag set) chains MORE_RESULTS, stops at first error', async (t) => {
  const { port } = await startServer(t);
  const { client } = await authOk(port, { flags: CAP.MULTI });
  t.after(() => client.destroy());
  await queryText(client, 'SELECT 1; SELECT 2');
  const first = await readResultSet(client);
  assert.deepEqual(first.rows, [['1']]);
  assert.ok(first.endStatus & 0x0008, 'first result EOF carries MORE_RESULTS');
  const second = await readResultSet(client);
  assert.deepEqual(second.rows, [['2']]);
  assert.equal(second.endStatus & 0x0008, 0);

  await queryText(client, 'SELECT 1; garbage!!; SELECT 3');
  const okFirst = await readResultSet(client);
  assert.deepEqual(okFirst.rows, [['1']]);
  const err = parseErr((await client.readPacket()).payload);
  assert.equal(err.code, 1064);
  await ping(client);
});

test('prepared: PREPARE counts + defs, EXECUTE binary rows, unknown id 1243, FETCH 1235, CLOSE silent', async (t) => {
  const { port, events } = await startServer(t);
  const { client } = await authOk(port, { db: 'appdb' });
  t.after(() => client.destroy());

  const sql = 'SELECT id, username FROM users WHERE username = ?';
  client.send(Buffer.concat([Buffer.from([0x16]), Buffer.from(sql, 'utf8')]), 0);
  const prep = await client.readPacket();
  assert.equal(prep.seq, 1);
  assert.equal(prep.payload[0], 0x00);
  assert.equal(prep.payload.readUInt32LE(1), 1, 'stmt id counter from 1');
  assert.equal(prep.payload.readUInt16LE(5), 2, 'num columns');
  assert.equal(prep.payload.readUInt16LE(7), 1, 'num params');
  const paramDef = parseColDef((await client.readPacket()).payload);
  assert.equal(paramDef.name, '?');
  assert.equal(paramDef.type, 253);
  assert.ok(isEof((await client.readPacket()).payload), 'EOF after param defs');
  const colDefs = [parseColDef((await client.readPacket()).payload), parseColDef((await client.readPacket()).payload)];
  assert.deepEqual(colDefs.map((c) => c.name), ['id', 'username']);
  assert.ok(isEof((await client.readPacket()).payload), 'EOF after column defs');

  const execHead = Buffer.alloc(10);
  execHead[0] = 0x17;
  execHead.writeUInt32LE(1, 1);
  execHead[5] = 0;
  execHead.writeUInt32LE(1, 6);
  const execPayload = Buffer.concat([
    execHead,
    Buffer.from([0x00]),
    Buffer.from([0x01]),
    Buffer.from([253, 0]),
    lenencStr('alice'),
  ]);
  client.send(execPayload, 0);
  const rs = await readResultSet(client, { binary: true });
  assert.deepEqual(rs.cols.map((c) => c.name), ['id', 'username']);
  assert.equal(rs.rows.length, 1);
  const row = rs.rawRows[0];
  assert.equal(row[0], 0x00, 'binary row header');
  assert.equal(row[1], 0x00, 'null bitmap byte clear for 2 cols');
  assert.deepEqual(row.subarray(2, 10), Buffer.from([1, 0, 0, 0, 0, 0, 0, 0]), 'LONGLONG id=1');
  assert.deepEqual(row.subarray(10), lenencStr('alice'), 'lenenc username value');

  const unknownHead = Buffer.alloc(13);
  unknownHead[0] = 0x17;
  unknownHead.writeUInt32LE(99, 1);
  unknownHead.writeUInt32LE(1, 6);
  client.send(unknownHead, 0);
  const err1243 = parseErr((await client.readPacket()).payload);
  assert.equal(err1243.code, 1243);
  assert.equal(err1243.state, 'HY000');

  const fetchHead = Buffer.alloc(9);
  fetchHead[0] = 0x1c;
  fetchHead.writeUInt32LE(1, 1);
  fetchHead.writeUInt32LE(5, 5);
  client.send(fetchHead, 0);
  const err1235 = parseErr((await client.readPacket()).payload);
  assert.equal(err1235.code, 1235);

  const closeHead = Buffer.alloc(5);
  closeHead[0] = 0x19;
  closeHead.writeUInt32LE(1, 1);
  client.send(closeHead, 0);
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(client.pkts.length, 0, 'CLOSE gets no reply');
  await ping(client);

  const prepEv = events.find((e) => e.event === 'mysql.command' && e.action === 'stmt_prepare');
  assert.ok(prepEv);
  assert.match(prepEv.sql, /WHERE username = \?/);
  assert.equal(prepEv.numParams, 1);
  assert.equal(prepEv.numColumns, 2);
});

test('determinism: same secret + nonce -> same version/salt/thread/rows across restart (fallback world)', async (t) => {
  const seed = makeSeed(SECRET);
  const expectedVersion = seed.pick(VERSIONS, 'mysql-version');
  const rootPw = seed.pick(WEAK_POOL, 'mysql-pw', 'root');
  const rootPlugin = seed.chance(0.7, 'mysql-plugin', 'root') ? 'caching_sha2_password' : 'mysql_native_password';

  async function probe() {
    const { port, close } = await startServer(t, { inject: false });
    const { client, info } = await connectClient(port);
    assert.equal(info.version, expectedVersion);
    const scramble = rootPlugin === 'mysql_native_password' ? nativeScramble(rootPw, info.salt) : cachingScramble(rootPw, info.salt);
    client.send(buildAuthResponse({ user: 'root', scramble, plugin: rootPlugin }), 1);
    if (rootPlugin === 'caching_sha2_password') {
      const md = await client.readPacket();
      assert.deepEqual([...md.payload], [0x01, 0x03]);
    }
    const okPkt = await client.readPacket();
    assert.equal(okPkt.payload[0], 0x00, 'fallback root decoy password replicates');
    const dbs = await queryResult(client, 'SHOW DATABASES');
    const dbRows = dbs.rows.map((r) => r[0]);
    const appDb = dbRows.find((d) => !['information_schema', 'mysql', 'performance_schema', 'sys'].includes(d));
    assert.ok(appDb, 'fallback app db present');
    await queryOk(client, `USE ${appDb}`);
    const tables = await queryResult(client, 'SHOW TABLES');
    assert.ok(tables.rows.length >= 1, 'fallback tables present');
    const firstTable = tables.rows[0][0];
    const data = await queryResult(client, `SELECT * FROM ${firstTable} LIMIT 2`);
    client.destroy();
    await close();
    return { version: info.version, threadId: info.threadId, salt: info.salt.toString('hex'), dbRows, tableRow: data.rows };
  }
  const a = await probe();
  const b = await probe();
  assert.deepEqual(a, b);
});

test('limits: oversize header closes connection with protocol event', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info } = await connectClient(port);
  t.after(() => client.destroy());
  assert.ok(info.salt.length === 20);
  const head = Buffer.alloc(4);
  head.writeUIntLE(70000, 0, 3);
  head[3] = 1;
  client.sock.write(head);
  await client.waitClose();
  const proto = events.find((e) => e.event === 'mysql.protocol');
  assert.ok(proto);
  assert.match(proto.detail, /oversize/);
});

test('TLS upgrade: SSL request (seq 1) -> TLS -> caching login (seq 2) -> AuthMoreData seq 3, OK seq 4, query works', async (t) => {
  const { port, events } = await startServer(t);
  const { client, info, cert } = await connectTlsClient(port);
  t.after(() => client.destroy());
  assert.equal(cert.subject.CN, 'db.tarnwick.localhost');
  assert.match(cert.subjectaltname || '', /db\.tarnwick\.localhost/);
  assert.match(cert.fingerprint256 || '', /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/);
  client.send(buildAuthResponse({ user: 'root', scramble: cachingScramble('rootpass123', info.salt), flags: CAP.SSL, db: 'appdb' }), 2);
  const md = await client.readPacket();
  assert.deepEqual([...md.payload], [0x01, 0x03]);
  assert.equal(md.seq, 3, 'AuthMoreData continues sequence across TLS upgrade');
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 4);
  assert.equal(okPkt.payload[0], 0x00);
  const rs = await queryResult(client, 'SELECT @@version');
  assert.deepEqual(rs.rows, [['8.0.42']]);
  await ping(client);
  assert.ok(events.some((e) => e.event === 'mysql.tls' && e.status === 200 && e.tls === true), JSON.stringify(events.map((e) => e.event)));
  const authEv = events.find((e) => e.event === 'mysql.auth');
  assert.equal(authEv.result, 'ok');
});

test('TLS upgrade: native login (seq 2) -> OK seq 3 without AuthMoreData', async (t) => {
  const { port } = await startServer(t);
  const { client, info } = await connectTlsClient(port);
  t.after(() => client.destroy());
  client.send(buildAuthResponse({ user: 'alice', scramble: nativeScramble('alicepw456', info.salt), plugin: 'mysql_native_password', flags: CAP.SSL }), 2);
  const okPkt = await client.readPacket();
  assert.equal(okPkt.seq, 3);
  assert.equal(okPkt.payload[0], 0x00);
  await ping(client);
});

test('TLS cert deterministic: same secret+nonce across restarts -> same fingerprint/CN', async (t) => {
  const seen = [];
  for (let restart = 0; restart < 2; restart++) {
    const { port, close } = await startServer(t);
    const { client, cert } = await connectTlsClient(port);
    seen.push({ fp: cert.fingerprint256, cn: cert.subject.CN, san: cert.subjectaltname });
    client.destroy();
    await close();
  }
  assert.equal(seen[0].fp, seen[1].fp);
  assert.equal(seen[0].cn, 'db.tarnwick.localhost');
  assert.equal(seen[0].san, seen[1].san);
});

test('TLS failure: garbage instead of ClientHello closes connection, server survives for plain clients', async (t) => {
  const { port, events } = await startServer(t);
  const sock = connect(port, '127.0.0.1');
  await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej); });
  const hs = await readOnePacket(sock);
  parseHandshake(hs);
  writePacket(sock, buildSslRequest(), 1);
  sock.write(Buffer.from('this is not a TLS ClientHello at all........'));
  const closed = new Promise((r) => sock.once('close', r));
  await closed;
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(
    events.some((e) => e.event === 'mysql.tls' && e.status === 400) || events.some((e) => e.event === 'mysql.protocol' && /tls/.test(e.detail || '')),
    JSON.stringify(events.filter((e) => e.event === 'mysql.tls' || e.event === 'mysql.protocol')),
  );
  const { client } = await authOk(port);
  t.after(() => client.destroy());
  await ping(client);
});

test('closeFn: stops accepting new connections', async (t) => {
  const { port, close } = await startServer(t);
  const { client } = await authOk(port);
  await ping(client);
  client.destroy();
  await close();
  await assert.rejects(async () => {
    const sock = connect(port, '127.0.0.1');
    await new Promise((res, rej) => { sock.once('connect', res); sock.once('error', rej); });
    sock.destroy();
  });
});
