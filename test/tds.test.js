import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import tds from '../src/net/tds.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { loadConfig } from '../src/config.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'test-secret-test-secret-test-secret';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function harnessWorld(secret = SECRET) {
  const cfg = loadConfig({ TRAP_HOST: '127.0.0.1', TRAP_DELAY_MS: '0', TRAP_DATA_DIR: 'data' });
  return makeWorld(makeSeed(secret), cfg);
}
// Fake-ctx harness: loopback port 0, events as a plain array (no emit fn).
async function withTds(opts, fn) {
  const world = harnessWorld(opts.secret);
  const events = [], delays = [];
  const ctx = {
    port: 0, host: '127.0.0.1', world, cfg: { host: '127.0.0.1', delayMs: 0 },
    events,
    censor: makeCensor(world),
    delay: async (label, ms) => { delays.push({ label, ms }); },
    sidFor: (ip) => world.hex(8, 'sid', ip),
    idleMs: 0,
    ...(opts.identity ? { identity: opts.identity } : {}),
  };
  const close = await tds.start(ctx);
  try { return await fn({ port: close.port, events, delays, world, close }); }
  finally { await close(); }
}

// ---------- independent raw builders ----------
const swapNibbles = (b) => ((b & 0x0f) << 4) | ((b >> 4) & 0x0f);
function encodePassword(pw) {
  return Buffer.from(Buffer.from(String(pw), 'utf16le'), (b) => swapNibbles(b) ^ 0xa5);
}
function frame(type, payload, { spid = 0, eom = true, id = 1 } = {}) {
  const h = Buffer.alloc(8);
  h[0] = type; h[1] = eom ? 0x01 : 0x00;
  h.writeUInt16BE(payload.length + 8, 2);
  h.writeUInt16BE(spid, 4);
  h[6] = id;
  return Buffer.concat([h, payload]);
}
function buildPreLogin({ major = 15, minor = 0, build = 2000, sub = 5, encryption = 0, instance = '', mars = 0 } = {}) {
  const version = Buffer.alloc(6);
  version[0] = major; version[1] = minor;
  version.writeUInt16BE(build, 2); version.writeUInt16BE(sub, 4);
  const entries = [
    [0x00, version], [0x01, Buffer.from([encryption])],
    [0x02, Buffer.from(instance + '\u0000', 'latin1')],
    [0x03, (() => { const b = Buffer.alloc(4); b.writeUInt32BE(1234, 0); return b; })()],
    [0x04, Buffer.from([mars])],
  ];
  let offset = entries.length * 5 + 1;
  const heads = [], datas = [];
  for (const [token, data] of entries) {
    const h = Buffer.alloc(5);
    h[0] = token; h.writeUInt16BE(offset, 1); h.writeUInt16BE(data.length, 3);
    heads.push(h); datas.push(data); offset += data.length;
  }
  return frame(0x12, Buffer.concat([...heads, Buffer.from([0xff]), ...datas]));
}
const LOGIN_ORDER = ['hostName', 'userName', 'password', 'appName', 'serverName', 'unused', 'cltIntName', 'language', 'database'];
function buildLogin7({
  user = 'alice', password = 'pw', hostName = 'WS-1', appName = 'sqlcmd', serverName = 'srv',
  cltIntName = 'ODBC', language = '', database = '', packetSize = 4096,
  tdsVersion = 0x74000004, flags2 = 0x02, sspi = null, featureExt = null,
} = {}) {
  const strings = { hostName, userName: user, appName, serverName, unused: '', cltIntName, language, database };
  const dataBufs = LOGIN_ORDER.map((name) => (name === 'password' ? encodePassword(password) : Buffer.from(strings[name], 'utf16le')));
  const header = Buffer.alloc(94);
  let ib = 94;
  LOGIN_ORDER.forEach((name, i) => {
    const buf = dataBufs[i];
    header.writeUInt16LE(ib, 36 + i * 4);
    header.writeUInt16LE(buf.length / 2, 36 + i * 4 + 2);
    ib += buf.length;
  });
  header.writeUInt32LE(tdsVersion, 4);
  header.writeUInt32LE(packetSize, 8);
  header.writeUInt32LE(0x01020304, 12); // ClientProgVer
  header.writeUInt32LE(4321, 16); // ClientPID
  header.writeUInt32LE(7, 20); // ConnectionID
  header[25] = flags2;
  header.writeInt32LE(0, 28);
  header.writeUInt32LE(1033, 32);
  Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).copy(header, 72); // ClientID
  const parts = [header, ...dataBufs];
  if (sspi) {
    header.writeUInt16LE(ib, 78);
    header.writeUInt16LE(sspi.length, 80);
    parts.push(ssiBuf(sspi)); ib += sspi.length;
    function ssiBuf(b) { return b; }
  }
  if (featureExt) {
    const extParts = [];
    for (const [id, data] of featureExt) {
      const h = Buffer.alloc(5); h[0] = id; h.writeUInt32LE(data.length, 1);
      extParts.push(h, data);
    }
    extParts.push(Buffer.from([0xff]));
    parts.push(Buffer.concat(extParts));
    ib += extParts.reduce((a, b) => a + b.length, 0);
  }
  const body = Buffer.concat(parts);
  body.writeUInt32LE(body.length, 0);
  return frame(0x10, body);
}
function allHeaders() {
  const b = Buffer.alloc(8);
  b.writeUInt16LE(8, 0); b.writeUInt16LE(0, 2);
  return b;
}
function buildBatch(sql) { return frame(0x01, Buffer.concat([allHeaders(), Buffer.from(sql, 'utf16le')])); }
function buildAttention() { return frame(0x06, Buffer.alloc(0)); }
function rpcStringValue(s) {
  const b = Buffer.from(s, 'utf16le');
  const len = Buffer.alloc(2); len.writeUInt16LE(b.length, 0);
  return Buffer.concat([len, b]);
}
function buildRpc(proc, params = []) {
  const nameB = Buffer.from(proc, 'utf16le');
  const parts = [allHeaders(), (() => { const b = Buffer.alloc(2); b.writeUInt16LE(0xffff, 0); return b; })(),
    Buffer.from([nameB.length / 2]), nameB, Buffer.alloc(2)];
  for (const p of params) {
    const name = Buffer.from(p.name, 'utf16le');
    parts.push(Buffer.from([name.length / 2]), name, Buffer.from([0]), Buffer.alloc(4));
    if (p.type === 'NVARCHAR') {
      const ti = Buffer.alloc(8); ti[0] = 0xe7; ti.writeUInt16LE(4000, 1);
      Buffer.from([0x09, 0x04, 0x00, 0x00, 0x50]).copy(ti, 3);
      parts.push(ti, rpcStringValue(p.value));
    } else if (p.type === 'INTN') {
      parts.push(Buffer.from([0x26, 4, 4]), (() => { const b = Buffer.alloc(4); b.writeInt32LE(p.value | 0, 0); return b; })());
    } else if (p.type === 'INT4') {
      const b = Buffer.alloc(4); b.writeInt32LE(p.value | 0, 0);
      parts.push(Buffer.from([0x38]), b);
    }
  }
  return frame(0x03, Buffer.concat(parts));
}

// ---------- independent token parser ----------
function parseTokens(buf) {
  const tokens = [];
  let i = 0, cols = null;
  const u16 = () => { const v = buf.readUInt16LE(i); i += 2; return v; };
  const i32 = () => { const v = buf.readInt32LE(i); i += 4; return v; };
  const u32 = () => { const v = buf.readUInt32LE(i); i += 4; return v; };
  const bVarchar = () => { const n = buf[i++]; const s = buf.toString('utf16le', i, i + n * 2); i += n * 2; return s; };
  const usVarchar = () => { const n = u16(); const s = buf.toString('utf16le', i, i + n * 2); i += n * 2; return s; };
  const bVarbyte = () => { const n = buf[i]; i++; const b = buf.subarray(i, i + n); i += n; return b; };
  while (i < buf.length) {
    const t = buf[i++];
    if (t === 0xad) {
      const len = u16(); const start = i;
      const iface = buf[i++];
      const verB = Buffer.alloc(4); buf.copy(verB, 0, i, i + 4); i += 4;
      const progName = bVarchar();
      const progVer = [...buf.subarray(i, i + 4)]; i += 4;
      assert.equal(i - start, len, 'LOGINACK length');
      tokens.push({ kind: 'LOGINACK', interface: iface, tdsVersion: verB.readUInt32BE(0), tdsVersionBE: [...verB], progName, progVer });
    } else if (t === 0xe3) {
      const len = u16(); const start = i;
      const envType = buf[i++];
      let newValue, oldValue;
      if (envType === 7) { newValue = bVarbyte().toString('hex'); oldValue = bVarbyte().toString('hex'); }
      else { newValue = bVarchar(); oldValue = bVarchar(); }
      assert.equal(i - start, len, 'ENVCHANGE length');
      tokens.push({ kind: 'ENVCHANGE', envType, newValue, oldValue });
    } else if (t === 0xaa || t === 0xab) {
      const len = u16(); const start = i;
      const number = i32(); const state = buf[i++]; const cls = buf[i++];
      const msg = usVarchar(); const server = bVarchar(); const proc = bVarchar(); const line = i32();
      assert.equal(i - start, len, 'ERROR length');
      tokens.push({ kind: t === 0xaa ? 'ERROR' : 'INFO', number, state, cls, msg, server, proc, line });
    } else if (t === 0xfd || t === 0xfe || t === 0xff) {
      const status = u16(); const curCmd = u16(); const count = Number(buf.readBigInt64LE(i)); i += 8;
      tokens.push({ kind: { 0xfd: 'DONE', 0xfe: 'DONEPROC', 0xff: 'DONEINPROC' }[t], status, curCmd, count });
    } else if (t === 0x79) {
      tokens.push({ kind: 'RETURNSTATUS', value: i32() });
    } else if (t === 0x81) {
      const count = u16();
      cols = [];
      if (count !== 0xffff) {
        for (let c = 0; c < count; c++) {
          const userType = u32(); const flags = u16();
          const typeByte = buf[i++];
          let type, maxBytes = null;
          if (typeByte === 0x38) type = 'INT4';
          else if (typeByte === 0x26) { type = 'INTN'; i++; }
          else if (typeByte === 0xe7) { type = 'NVARCHAR'; maxBytes = u16(); i += 5; }
          else if (typeByte === 0xa7) { type = 'VARCHAR'; maxBytes = u16(); i += 5; }
          else assert.fail(`unsupported col type 0x${typeByte.toString(16)}`);
          const name = bVarchar();
          cols.push({ userType, flags, type, maxBytes, name });
        }
      }
      tokens.push({ kind: 'COLMETADATA', cols, count });
    } else if (t === 0xd1) {
      assert.ok(cols && cols.length, 'ROW without metadata');
      const values = cols.map((col) => {
        if (col.type === 'INT4') return i32();
        if (col.type === 'INTN') { const n = buf[i++]; const v = buf.readIntLE(i, n); i += n; return v; }
        const byteLen = u16();
        if (byteLen === 0xffff) return null;
        const s = buf.toString('utf16le', i, i + byteLen); i += byteLen; return s;
      });
      tokens.push({ kind: 'ROW', values });
    } else assert.fail(`unknown token 0x${t.toString(16)} at ${i - 1}`);
  }
  assert.equal(i, buf.length, 'token stream fully consumed');
  return tokens;
}
function parsePreLoginResponse(payload) {
  const options = [];
  let p = 0;
  for (;;) {
    assert.ok(p < payload.length, 'prelogin response terminated');
    const token = payload[p++];
    if (token === 0xff) break;
    const off = payload.readUInt16BE(p), len = payload.readUInt16BE(p + 2);
    p += 4;
    assert.ok(off + len <= payload.length, 'option in bounds');
    options.push({ token, offset: off, length: len, data: payload.subarray(off, off + len) });
  }
  return options;
}

// ---------- raw client ----------
class Client {
  constructor(port) {
    this.buf = Buffer.alloc(0); this.waiters = []; this.closed = false;
    this.socket = net.connect(port, '127.0.0.1');
    this.socket.setTimeout(5000, () => this.socket.destroy());
    this.closePromise = new Promise((r) => this.socket.once('close', () => { this.closed = true; r(); }));
    this._onData = (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); };
    this.socket.on('data', this._onData);
    this.socket.on('error', () => {});
    this.socket.on('close', () => this.pump());
  }
  // Wrap the live socket as a TLS client (validation off: self-signed cert),
  // then keep feeding decrypted bytes into the same TDS framing reader.
  async wrapTls() {
    const raw = this.socket;
    raw.off('data', this._onData);
    const tlsSock = tls.connect({ socket: raw, rejectUnauthorized: false });
    this.socket = tlsSock;
    tlsSock.on('error', () => {});
    tlsSock.on('close', () => this.pump());
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('client TLS handshake timeout')), 5000);
      tlsSock.once('secureConnect', () => { clearTimeout(timer); resolve(); });
      tlsSock.once('error', (e) => { clearTimeout(timer); reject(e); });
    });
    tlsSock.on('data', this._onData);
    return tlsSock;
  }
  pump() { const w = this.waiters.splice(0); for (const r of w) r(); }
  async read(n) {
    while (this.buf.length < n) {
      if (this.closed) throw new Error('socket closed waiting bytes');
      await new Promise((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out;
  }
  async readPacket() {
    const h = await this.read(8);
    const len = h.readUInt16BE(2);
    const payload = await this.read(len - 8);
    return { type: h[0], status: h[1], spid: h.readUInt16BE(4), packetId: h[6], payload };
  }
  async readMessageRaw() {
    const packets = [];
    let payload;
    for (;;) {
      const pkt = await this.readPacket();
      packets.push(pkt);
      payload = Buffer.concat(packets.map((p) => p.payload));
      if (pkt.status & 0x01) break;
    }
    return { packets, payload };
  }
  async readMessage() {
    const { packets, payload } = await this.readMessageRaw();
    return { packets, payload, tokens: parseTokens(payload) };
  }
  send(buf) { this.socket.write(buf); }
  async destroy() { try { this.socket.destroy(); } catch { } await this.closePromise; }
}
async function prelogin(c, opts = {}) {
  c.send(buildPreLogin(opts));
  const { packets, payload } = await c.readMessageRaw();
  return { packets, payload, options: parsePreLoginResponse(payload) };
}
async function tryLogin(port, loginOpts = {}) {
  const c = new Client(port);
  const pre = await prelogin(c);
  c.send(buildLogin7(loginOpts));
  const res = await c.readMessage();
  return { c, pre, res };
}
const CANDIDATES = Array.from({ length: 20 }, (_, i) => `Sup3rSecret!-${i}`);
async function findAccept(port, base = {}, candidates = CANDIDATES, pred = () => true) {
  for (const password of candidates) {
    const { c, pre, res } = await tryLogin(port, { ...base, password });
    if (res.tokens[0]?.kind === 'LOGINACK' && pred(password)) return { c, pre, res, password };
    await c.destroy();
  }
  assert.fail('no accepting password found in candidates');
}
async function findDeny(port, base = {}, candidates = CANDIDATES) {
  for (const password of candidates) {
    const { c, res } = await tryLogin(port, { ...base, password });
    if (res.tokens[0]?.kind === 'ERROR') { await c.closePromise; return { password, tokens: res.tokens }; }
    await c.destroy();
  }
  assert.fail('no denied password found in candidates');
}
async function query(c, sql) {
  c.send(buildBatch(sql));
  return c.readMessage();
}
const rowsOf = (tokens) => tokens.filter((t) => t.kind === 'ROW').map((t) => t.values);
const kindsOf = (tokens) => tokens.map((t) => t.kind);

// ---------- tests ----------
test('descriptor shape and closeFn contract', async () => {
  assert.equal(tds.name, 'tds');
  assert.equal(tds.defaultPort, 1433);
  assert.equal(tds.transport, 'tcp');
  assert.equal(typeof tds.start, 'function');
  const world = harnessWorld();
  const close = await tds.start({ port: 0, host: '127.0.0.1', world, cfg: { host: '127.0.0.1', delayMs: 0 }, events: [], idleMs: 0 });
  assert.equal(typeof close, 'function');
  assert.ok(close.port > 0);
  assert.ok(close.server);
  assert.equal(typeof close.drain, 'function');
  assert.equal(typeof close.close, 'function');
  await close.close();
  await close(); // idempotent
});

test('PreLogin OFF/NOT_SUP replies ENCRYPT_NOT_SUP, VERSION first, event captured', async () => {
  await withTds({}, async ({ port, events }) => {
    // Client bytes per spec §2: OFF=0x00, NOT_SUP=0x02. Both keep the plain
    // v1 path byte-identical (no cert option); ON/REQ are covered below.
    for (const req of [0x00, 0x02]) {
      const c = new Client(port);
      const { packets, options } = await prelogin(c, { encryption: req, instance: 'SQLEXPRESS', mars: 1 });
      assert.equal(packets.length, 1);
      assert.equal(packets[0].type, 0x04);
      assert.equal(packets[0].spid, 0);
      assert.equal(options[0].token, 0x00, 'VERSION first');
      assert.ok([14, 15, 16].includes(options[0].data[0]), 'seed-picked SQL major');
      assert.equal(options[0].data[1], 0);
      const enc = options.find((o) => o.token === 0x01);
      assert.equal(enc.data[0], 0x02, `ENCRYPT_NOT_SUP for client request 0x${req.toString(16)}`);
      assert.equal(options.find((o) => o.token === 0x08), undefined, 'no cert blob on the plain path');
      const inst = options.find((o) => o.token === 0x02);
      assert.equal(inst.length, 1); assert.equal(inst.data[0], 0x00);
      const thread = options.find((o) => o.token === 0x03);
      assert.equal(thread.length, 0);
      const mars = options.find((o) => o.token === 0x04);
      assert.equal(mars.data[0], 0x00);
      const ev = events.filter((e) => e.type === 'tds_prelogin').at(-1);
      assert.ok(ev);
      assert.equal(ev.version, '15.0.2000.5');
      assert.equal(ev.encryption, req);
      assert.equal(ev.negotiatedEncryption, 'notsup');
      assert.equal(ev.instance, 'SQLEXPRESS');
      assert.equal(ev.mars, 1);
      await c.destroy();
    }
  });
});

test('ON/REQ clients: ENCRYPT_ON + cert, Login7 and batch inside TLS', async () => {
  await withTds({}, async ({ port, events, world }) => {
    // World decoy credential is always accepted, so one handshake per request.
    const credPw = world.cred('db', '0123abcd');
    assert.ok(typeof credPw === 'string' && credPw.length > 4);
    let firstCert = null, firstFingerprint = null;
    for (const req of [0x03, 0x01]) { // REQ, then ON
      const c = new Client(port);
      const { packets, options } = await prelogin(c, { encryption: req });
      assert.equal(packets.length, 1);
      assert.equal(packets[0].type, 0x04);
      assert.equal(options[0].token, 0x00, 'VERSION first');
      const enc = options.find((o) => o.token === 0x01);
      assert.equal(enc.data[0], 0x01, `ENCRYPT_ON for client request 0x${req.toString(16)}`);
      const cert = options.find((o) => o.token === 0x08);
      assert.ok(cert && cert.length > 0, 'cert blob present in PreLogin');
      assert.equal(cert.data[0], 0x30, 'cert blob is DER (SEQUENCE)');
      const x509 = new X509Certificate(Buffer.from(cert.data));
      assert.match(x509.subject, /CN=/, 'cert CN from world host');
      if (!firstCert) { firstCert = Buffer.from(cert.data); firstFingerprint = x509.fingerprint256; }
      else {
        assert.ok(cert.data.equals(firstCert), 'same cert within one listener run');
        assert.equal(x509.fingerprint256, firstFingerprint);
      }
      const preEv = events.filter((e) => e.type === 'tds_prelogin').at(-1);
      assert.equal(preEv.encryption, req);
      assert.equal(preEv.negotiatedEncryption, 'on');
      await c.wrapTls();
      c.send(buildLogin7({ user: 'tlsalice', password: credPw, database: 'master' }));
      const res = await c.readMessage();
      assert.deepEqual(kindsOf(res.tokens), ['LOGINACK', 'ENVCHANGE', 'ENVCHANGE', 'ENVCHANGE', 'ENVCHANGE', 'DONE']);
      const loginEv = events.filter((e) => e.type === 'tds_login').at(-1);
      assert.ok(loginEv);
      assert.equal(loginEv.user, 'tlsalice');
      assert.equal(loginEv.result, 'accept');
      assert.equal(loginEv.negotiatedEncryption, 'on');
      assert.equal(loginEv.passwordLen, credPw.length);
      assert.equal(typeof loginEv.passwordMark, 'string');
      assert.ok(loginEv.passwordMark.length > 0);
      assert.ok(events.some((e) => e.type === 'tds_tls' && e.negotiatedEncryption === 'on'), 'tls handshake event');
      // Batch inside the same TLS session.
      const q = await query(c, 'SELECT 1');
      assert.deepEqual(rowsOf(q.tokens), [[1]]);
      await c.destroy();
    }
    // Same secret across restarts -> identical cert blob and fingerprint.
    await withTds({}, async ({ port: port2 }) => {
      const c2 = new Client(port2);
      const pre2 = await prelogin(c2, { encryption: 0x03 });
      const cert2 = pre2.options.find((o) => o.token === 0x08);
      assert.ok(cert2 && cert2.length > 0);
      assert.ok(cert2.data.equals(firstCert), 'cert deterministic across restarts');
      assert.equal(new X509Certificate(Buffer.from(cert2.data)).fingerprint256, firstFingerprint);
      await c2.destroy();
    });
  });
});

test('ON client sending garbage instead of ClientHello: close + event, listener alive', async () => {
  await withTds({}, async ({ port, events }) => {
    const c = new Client(port);
    const { options } = await prelogin(c, { encryption: 0x03 });
    assert.equal(options.find((o) => o.token === 0x01).data[0], 0x01, 'ENCRYPT_ON');
    const t0 = Date.now();
    c.send(Buffer.from('this is not a TLS ClientHello at all......'));
    await c.closePromise;
    assert.ok(Date.now() - t0 < 4000, 'closed promptly, no hang');
    assert.ok(
      events.some((e) => e.type === 'tds_malformed' && e.reason === 'tls_handshake_failed' && e.negotiatedEncryption === 'on'),
      'tls_handshake_failed event recorded',
    );
    assert.ok(!events.some((e) => e.type === 'tds_login'), 'no login captured from the garbage session');
    // Listener still alive on the plain path.
    const { c: c2 } = await findAccept(port, { user: 'alice' });
    await c2.destroy();
  });
});

test('fragmented PreLogin (two packets, EOM on second) assembled', async () => {
  await withTds({}, async ({ port }) => {
    const c = new Client(port);
    const full = buildPreLogin();
    const payload = full.subarray(8);
    const half = Math.floor(payload.length / 2);
    const p1 = frame(0x12, payload.subarray(0, half), { eom: false, id: 1 });
    const p2 = frame(0x12, payload.subarray(half), { eom: true, id: 2 });
    c.send(Buffer.concat([p1, p2]));
    const { packets, payload: respPayload } = await c.readMessageRaw();
    const options = parsePreLoginResponse(respPayload);
    assert.equal(packets.length, 1);
    assert.equal(options[0].token, 0x00);
    await c.destroy();
  });
});

test('accept: LOGINACK -> 4xENVCHANGE -> DONE with exact fields', async () => {
  await withTds({}, async ({ port }) => {
    const { c, res, password } = await findAccept(port, { user: 'alice', database: 'master', language: 'deutsch', packetSize: 4096 });
    assert.ok(password);
    assert.deepEqual(kindsOf(res.tokens), ['LOGINACK', 'ENVCHANGE', 'ENVCHANGE', 'ENVCHANGE', 'ENVCHANGE', 'DONE']);
    const ack = res.tokens[0];
    assert.equal(ack.interface, 1);
    assert.equal(ack.tdsVersion, 0x74000004);
    assert.deepEqual(ack.tdsVersionBE, [0x74, 0x00, 0x00, 0x04]);
    assert.equal(ack.progName, 'Microsoft SQL Server');
    const envs = res.tokens.filter((t) => t.kind === 'ENVCHANGE');
    assert.deepEqual(envs.map((e) => e.envType), [1, 2, 4, 7]);
    assert.equal(envs[0].newValue, 'master'); assert.equal(envs[0].oldValue, '');
    assert.equal(envs[1].newValue, 'deutsch'); assert.equal(envs[1].oldValue, '');
    assert.equal(envs[2].newValue, '4096'); assert.equal(envs[2].oldValue, '4096');
    assert.equal(envs[3].newValue, '0904000050'); assert.equal(envs[3].oldValue, '');
    const done = res.tokens.at(-1);
    assert.equal(done.status, 0x0000); assert.equal(done.count, 0);
    // SPID assigned from login response on.
    assert.ok(res.packets[0].spid >= 51);
    await c.destroy();
  });
});

test('login packetSize clamping and old-value rule', async () => {
  await withTds({}, async ({ port }) => {
    for (const [req, wantNew, wantOld] of [[100000, '32768', '100000'], [0, '4096', '512'], [100, '512', '100']]) {
      const { c, res } = await findAccept(port, { user: 'alice', packetSize: req });
      const env = res.tokens.find((t) => t.kind === 'ENVCHANGE' && t.envType === 4);
      assert.equal(env.newValue, wantNew, `req=${req}`);
      assert.equal(env.oldValue, wantOld, `req=${req}`);
      await c.destroy();
    }
  });
});

test('LOGINACK tdsVersion is BE min(client, 7.4)', async () => {
  await withTds({}, async ({ port }) => {
    const { c, res } = await findAccept(port, { user: 'alice', tdsVersion: 0x72090002 });
    assert.equal(res.tokens[0].tdsVersion, 0x72090002);
    assert.deepEqual(res.tokens[0].tdsVersionBE, [0x72, 0x09, 0x00, 0x02]);
    await c.destroy();
  });
});

test('unknown requested database lands silently on the default database', async () => {
  await withTds({}, async ({ port }) => {
    const { c, res } = await findAccept(port, { user: 'alice', database: 'nosuchdb42' });
    const env = res.tokens.find((t) => t.kind === 'ENVCHANGE' && t.envType === 1);
    assert.notEqual(env.newValue, 'nosuchdb42');
    const q = await query(c, 'SELECT DB_NAME()');
    const landed = rowsOf(q.tokens).at(0)[0];
    assert.equal(landed, env.newValue);
    const dbs = await query(c, 'SELECT name FROM sys.databases');
    const names = rowsOf(dbs.tokens).map((r) => r[0]);
    assert.ok(names.includes(landed), 'default DB is a listed database');
    assert.equal(names.length, 7);
    await c.destroy();
  });
});

test('login event captures fields, domain split, password mark only (never raw)', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c, password } = await findAccept(port, {
      user: 'CORP\\alice', appName: 'myapp', cltIntName: 'SqlClient', hostName: 'WS-9',
      database: 'master', language: 'french',
    });
    const ev = events.filter((e) => e.type === 'tds_login').at(-1); // last attempt = the accept
    assert.ok(ev);
    assert.equal(ev.user, 'alice');
    assert.equal(ev.domain, 'CORP');
    assert.equal(ev.rawUser, 'CORP\\alice');
    assert.equal(ev.app, 'myapp');
    assert.equal(ev.cltInt, 'SqlClient');
    assert.equal(ev.host, 'WS-9');
    assert.equal(ev.database, 'master');
    assert.equal(ev.language, 'french');
    assert.equal(ev.tdsVersion, 0x74000004);
    assert.equal(ev.packetSize, 4096);
    assert.equal(ev.authMode, 'sql');
    assert.equal(ev.result, 'accept');
    assert.equal(ev.passwordLen, password.length);
    assert.ok(ev.passwordMark.startsWith('[hidden:'));
    assert.ok(!JSON.stringify(events).includes(password), 'raw password never in events');
    const mark1 = ev.passwordMark;
    await c.destroy();
    // Same password -> same mark; different accepted password -> different mark.
    const again = await findAccept(port, { user: 'CORP\\alice' }, [password]);
    const ev2 = events.filter((e) => e.type === 'tds_login').at(-1);
    assert.equal(ev2.passwordMark, mark1);
    await again.c.destroy();
    const other = await findAccept(port, { user: 'CORP\\alice' }, CANDIDATES, (p) => p !== password);
    const ev3 = events.filter((e) => e.type === 'tds_login').at(-1);
    assert.notEqual(ev3.passwordMark, mark1);
    assert.ok(!JSON.stringify(events).includes(other.password));
    await other.c.destroy();
  });
});

test('seed deny set: ERROR 18456 + DONE ERROR + close, deterministic', async () => {
  await withTds({}, async ({ port, events }) => {
    const { password, tokens } = await findDeny(port, { user: 'brute' });
    assert.deepEqual(kindsOf(tokens), ['ERROR', 'DONE']);
    const err = tokens[0];
    assert.equal(err.number, 18456);
    assert.equal(err.state, 1);
    assert.equal(err.cls, 14);
    assert.ok(err.msg.includes("Login failed for user 'brute'."));
    assert.ok(err.msg.includes('(ClientConnectionId: '));
    assert.equal(tokens[1].status, 0x0002);
    // Repeat with the same credentials: still denied (pure seed decision).
    const again = await tryLogin(port, { user: 'brute', password });
    assert.equal(again.res.tokens[0].kind, 'ERROR');
    assert.equal(again.res.tokens[0].number, 18456);
    await again.c.closePromise;
    const ev = events.filter((e) => e.type === 'tds_login').at(-1);
    assert.equal(ev.result, 'deny');
  });
});

test('empty credentials and integrated auth are denied', async () => {
  await withTds({}, async ({ port, events }) => {
    const emptyPw = await tryLogin(port, { user: 'alice', password: '' });
    assert.equal(emptyPw.res.tokens[0].number, 18456);
    await emptyPw.c.closePromise;
    const emptyUser = await tryLogin(port, { user: '', password: 'whatever1' });
    assert.equal(emptyUser.res.tokens[0].number, 18456);
    await emptyUser.c.closePromise;
    const integ = await tryLogin(port, { user: 'alice', password: 'whatever1', flags2: 0x80 });
    assert.equal(integ.res.tokens[0].number, 18456);
    await integ.c.closePromise;
    const modes = events.filter((e) => e.type === 'tds_login').map((e) => e.authMode);
    assert.ok(modes.includes('integrated'));
  });
});

test('world decoy credential is always accepted', async () => {
  await withTds({}, async ({ port, world }) => {
    const credPw = world.cred('db', '0123abcd');
    assert.ok(typeof credPw === 'string' && credPw.length > 4);
    const { c, res } = await tryLogin(port, { user: 'decoyuser', password: credPw });
    assert.equal(res.tokens[0].kind, 'LOGINACK');
    await c.destroy();
  });
});

test('SELECT <int> -> INT4 column, one row, DONE FINAL', async () => {
  await withTds({}, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT 42');
    assert.deepEqual(kindsOf(q.tokens), ['COLMETADATA', 'ROW', 'DONE']);
    assert.equal(q.tokens[0].cols[0].type, 'INT4');
    assert.equal(q.tokens[0].cols[0].name, '');
    assert.deepEqual(rowsOf(q.tokens), [[42]]);
    assert.equal(q.tokens.at(-1).status, 0);
    assert.equal(q.tokens.at(-1).count, 0);
    const neg = await query(c, 'select -7;');
    assert.deepEqual(rowsOf(neg.tokens), [[-7]]);
    await c.destroy();
  });
});

test('@@VERSION: 5 rows, consistent with PreLogin + LOGINACK progver', async () => {
  await withTds({}, async ({ port }) => {
    const { c, pre, res } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT @@VERSION');
    assert.equal(q.tokens[0].cols[0].type, 'NVARCHAR');
    assert.equal(q.tokens[0].cols[0].name, '');
    const rows = rowsOf(q.tokens).map((r) => r[0]);
    assert.equal(rows.length, 5);
    assert.match(rows[0], /^Microsoft SQL Server \d{4} \(RTM\) - \d+\.\d+\.\d+\.\d+ \(X64\)/);
    const verOpt = pre.options.find((o) => o.token === 0x00);
    const maj = verOpt.data[0], min = verOpt.data[1];
    const build = verOpt.data.readUInt16BE(2), sub = verOpt.data.readUInt16BE(4);
    assert.ok(rows[0].includes(`${maj}.${min}.${build}.${sub} (X64)`), 'prelogin version matches @@VERSION');
    const ack = res.tokens[0];
    assert.equal(ack.progVer[0], maj);
    assert.equal(ack.progVer[1], min);
    assert.equal(ack.progVer[2] * 256 + ack.progVer[3], build);
    await c.destroy();
  });
});

test('@@SERVERNAME / DB_NAME() / SUSER_SNAME() / @@SPID', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice', database: 'master' });
    const srv = await query(c, 'SELECT @@SERVERNAME');
    const serverName = rowsOf(srv.tokens).at(0)[0];
    assert.match(serverName, /^[A-Z0-9]+[A-Z0-9-]*$/);
    // Same short host appears as ServerName in errors.
    const bad = await query(c, 'USE nosuchdb42');
    const err = bad.tokens.find((t) => t.kind === 'ERROR');
    assert.equal(err.server, serverName);
    const db = await query(c, 'SELECT DB_NAME()');
    assert.deepEqual(rowsOf(db.tokens), [['master']]);
    const usr = await query(c, 'SELECT SUSER_SNAME()');
    assert.deepEqual(rowsOf(usr.tokens), [['alice']]);
    const usr2 = await query(c, 'select system_user');
    assert.deepEqual(rowsOf(usr2.tokens), [['alice']]);
    const spidQ = await query(c, 'SELECT @@SPID');
    const spid = rowsOf(spidQ.tokens).at(0)[0];
    assert.equal(spidQ.tokens[0].cols[0].type, 'INT4');
    assert.equal(spid, spidQ.packets[0].spid);
    assert.ok(spid >= 51);
    const qev = events.filter((e) => e.type === 'tds_query');
    assert.ok(qev.length >= 5);
    assert.equal(qev[0].source, 'batch');
    await c.destroy();
  });
});

test('identity override seam (shortHost)', async () => {
  await withTds({ identity: { shortHost: 'SQLTEST01' } }, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT @@SERVERNAME');
    assert.deepEqual(rowsOf(q.tokens), [['SQLTEST01']]);
    await c.destroy();
  });
});

test('sys.databases lists base DBs + 3 seeded names', async () => {
  await withTds({}, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT name FROM sys.databases');
    assert.equal(q.tokens[0].cols[0].name, 'name');
    assert.equal(q.tokens[0].cols[0].type, 'NVARCHAR');
    const names = rowsOf(q.tokens).map((r) => r[0]);
    assert.deepEqual(names.slice(0, 4), ['master', 'tempdb', 'model', 'msdb']);
    assert.equal(names.length, 7);
    assert.equal(new Set(names).size, 7);
    const q2 = await query(c, 'select name from master..sysdatabases');
    assert.deepEqual(rowsOf(q2.tokens).map((r) => r[0]), names);
    await c.destroy();
  });
});

test('USE known switches DB; USE unknown -> ERROR 911, session survives', async () => {
  await withTds({}, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice', database: 'master' });
    const use = await query(c, 'USE tempdb');
    assert.deepEqual(kindsOf(use.tokens), ['ENVCHANGE', 'DONE']);
    assert.equal(use.tokens[0].envType, 1);
    assert.equal(use.tokens[0].newValue, 'tempdb');
    assert.equal(use.tokens[0].oldValue, 'master');
    assert.equal(use.tokens[1].status, 0x0010);
    assert.equal(use.tokens[1].count, -1);
    const db = await query(c, 'SELECT DB_NAME()');
    assert.deepEqual(rowsOf(db.tokens), [['tempdb']]);
    const bad = await query(c, 'USE nosuchdb42');
    assert.deepEqual(kindsOf(bad.tokens), ['ERROR', 'DONE']);
    assert.equal(bad.tokens[0].number, 911);
    assert.equal(bad.tokens[0].cls, 11);
    assert.ok(bad.tokens[0].msg.includes("Database 'nosuchdb42' does not exist"));
    assert.equal(bad.tokens[1].status, 0x0002);
    const alive = await query(c, 'SELECT 1');
    assert.deepEqual(rowsOf(alive.tokens), [[1]]);
    await c.destroy();
  });
});

test('SET -> DONE COUNT -1; INSERT -> DONE COUNT 1 (captured, not executed)', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    const set = await query(c, 'SET NOCOUNT ON');
    assert.deepEqual(kindsOf(set.tokens), ['DONE']);
    assert.equal(set.tokens[0].status, 0x0010);
    assert.equal(set.tokens[0].count, -1);
    const ins = await query(c, "INSERT INTO t VALUES (1, 'x')");
    assert.equal(ins.tokens[0].status, 0x0010);
    assert.equal(ins.tokens[0].count, 1);
    const upd = await query(c, 'UPDATE t SET a = 2');
    assert.equal(upd.tokens[0].count, 1);
    const answers = events.filter((e) => e.type === 'tds_query').map((e) => e.answer);
    assert.deepEqual(answers, ['set', 'dml', 'dml']);
    await c.destroy();
  });
});

test('dangerous shapes are errored, never executed, session survives', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    for (const sql of ['DROP TABLE users', "EXEC xp_cmdshell 'dir'", 'TRUNCATE TABLE t']) {
      const q = await query(c, sql);
      assert.deepEqual(kindsOf(q.tokens), ['ERROR', 'DONE'], sql);
      assert.equal(q.tokens[0].number, 50000, sql);
      assert.equal(q.tokens[1].status, 0x0002, sql);
    }
    const answers = events.filter((e) => e.type === 'tds_query').map((e) => e.answer);
    assert.deepEqual(answers, ['dangerous', 'dangerous', 'dangerous']);
    const alive = await query(c, 'SELECT 1');
    assert.deepEqual(rowsOf(alive.tokens), [[1]]);
    await c.destroy();
  });
});

test('unknown SELECT gets empty metadata + DONE FINAL', async () => {
  await withTds({}, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT * FROM some_unknown_table WHERE x = 1');
    assert.deepEqual(kindsOf(q.tokens), ['COLMETADATA', 'DONE']);
    assert.equal(q.tokens[0].count, 0xffff);
    assert.equal(q.tokens[0].cols.length, 0);
    assert.equal(q.tokens[1].status, 0);
    assert.equal(q.tokens[1].count, 0);
    await c.destroy();
  });
});

test('RPC sp_executesql runs §6 classifier, DONEINPROC+RETURNSTATUS+DONEPROC', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    c.send(buildRpc('sp_executesql', [{ name: '@stmt', type: 'NVARCHAR', value: 'SELECT 1' }]));
    const res = await c.readMessage();
    assert.deepEqual(kindsOf(res.tokens), ['COLMETADATA', 'ROW', 'DONEINPROC', 'RETURNSTATUS', 'DONEPROC']);
    assert.deepEqual(rowsOf(res.tokens), [[1]]);
    assert.equal(res.tokens[3].value, 0);
    assert.equal(res.tokens.at(-1).status, 0);
    const rpcEv = events.find((e) => e.type === 'tds_rpc');
    assert.equal(rpcEv.proc, 'sp_executesql');
    assert.equal(rpcEv.paramsTruncated[0].name, 'stmt');
    assert.equal(rpcEv.paramsTruncated[0].value, 'SELECT 1');
    const qEv = events.find((e) => e.type === 'tds_query');
    assert.equal(qEv.source, 'rpc:sp_executesql');
    assert.ok(qEv.sql.includes('SELECT 1'));
    // Dangerous inner statement via RPC: error path, DONEPROC still closes the RPC.
    c.send(buildRpc('sp_executesql', [{ name: '@stmt', type: 'NVARCHAR', value: 'DROP TABLE t' }]));
    const res2 = await c.readMessage();
    assert.deepEqual(kindsOf(res2.tokens), ['ERROR', 'DONEINPROC', 'RETURNSTATUS', 'DONEPROC']);
    assert.equal(res2.tokens[0].number, 50000);
    await c.destroy();
  });
});

test('RPC sp_prepexec with INTN handle param answered like sp_executesql', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    c.send(buildRpc('sp_prepexec', [
      { name: '@handle', type: 'INTN', value: 0 },
      { name: '@stmt', type: 'NVARCHAR', value: 'SELECT @@SPID' },
    ]));
    const res = await c.readMessage();
    assert.deepEqual(kindsOf(res.tokens), ['COLMETADATA', 'ROW', 'DONEINPROC', 'RETURNSTATUS', 'DONEPROC']);
    const spid = rowsOf(res.tokens).at(0)[0];
    assert.equal(spid, res.packets[0].spid);
    const qEv = events.find((e) => e.type === 'tds_query');
    assert.equal(qEv.source, 'rpc:sp_prepexec');
    await c.destroy();
  });
});

test('RPC metadata/unknown procs: empty metadata or bare RETURNSTATUS+DONEPROC', async () => {
  await withTds({}, async ({ port }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    c.send(buildRpc('sp_databases', []));
    const a = await c.readMessage();
    assert.deepEqual(kindsOf(a.tokens), ['COLMETADATA', 'RETURNSTATUS', 'DONEPROC']);
    assert.equal(a.tokens[0].count, 0xffff);
    c.send(buildRpc('sp_who', []));
    const b = await c.readMessage();
    assert.deepEqual(kindsOf(b.tokens), ['COLMETADATA', 'RETURNSTATUS', 'DONEPROC']);
    c.send(buildRpc('sp_something_else', [{ name: '@x', type: 'INT4', value: 3 }]));
    const d = await c.readMessage();
    assert.deepEqual(kindsOf(d.tokens), ['RETURNSTATUS', 'DONEPROC']);
    await c.destroy();
  });
});

test('Attention -> DONE ATTN + event', async () => {
  await withTds({}, async ({ port, events }) => {
    const { c } = await findAccept(port, { user: 'alice' });
    c.send(buildAttention());
    const res = await c.readMessage();
    assert.deepEqual(kindsOf(res.tokens), ['DONE']);
    assert.equal(res.tokens[0].status, 0x0020);
    assert.ok(events.some((e) => e.type === 'tds_attention'));
    const q = await query(c, 'SELECT 1');
    assert.deepEqual(rowsOf(q.tokens), [[1]]);
    await c.destroy();
  });
});

test('garbage and oversize framing kill the session, listener stays alive', async () => {
  await withTds({}, async ({ port }) => {
    const g = new Client(port);
    g.send(Buffer.alloc(64, 0xff));
    await g.closePromise;
    const o = new Client(port);
    const hdr = Buffer.alloc(8);
    hdr[0] = 0x12; hdr[1] = 0x01; hdr.writeUInt16BE(40000, 2);
    o.send(hdr);
    await o.closePromise;
    const { c } = await findAccept(port, { user: 'alice' });
    const q = await query(c, 'SELECT @@VERSION');
    assert.equal(rowsOf(q.tokens).length, 5);
    await c.destroy();
  });
});

test('malformed Login7 and unknown packet type close the session with events', async () => {
  await withTds({}, async ({ port, events }) => {
    const c1 = new Client(port);
    await prelogin(c1);
    c1.send(frame(0x10, Buffer.from([1, 2, 3, 4])));
    await c1.closePromise;
    assert.ok(events.some((e) => e.type === 'tds_malformed' && e.reason === 'malformed_login'));
    const c2 = new Client(port);
    c2.send(frame(0x77, Buffer.from([0x00])));
    await c2.closePromise;
    assert.ok(events.some((e) => e.type === 'tds_malformed' && e.reason === 'unknown_type'));
    const { c } = await findAccept(port, { user: 'alice' });
    await c.destroy();
  });
});

test('raw TLS ClientHello first bytes: logged tls_first and closed', async () => {
  await withTds({}, async ({ port, events }) => {
    const c = new Client(port);
    c.send(Buffer.from([0x16, 0x03, 0x01, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x2a, 0x03, 0x03]));
    await c.closePromise;
    const ev = events.find((e) => e.type === 'tds_prelogin' && e.kind === 'tls_first');
    assert.ok(ev, 'tls_first event');
  });
});

test('fragmented Login7 across two packets works', async () => {
  await withTds({}, async ({ port }) => {
    // Find an accepted password first (seed deny set may hit the first candidate).
    const probe = await findAccept(port, { user: 'fraguser' });
    const pw = probe.password;
    await probe.c.destroy();
    const c = new Client(port);
    await prelogin(c);
    const full = buildLogin7({ user: 'fraguser', password: pw });
    const payload = full.subarray(8);
    const half = Math.floor(payload.length / 2);
    c.send(frame(0x10, payload.subarray(0, half), { eom: false, id: 1 }));
    await sleep(20);
    c.send(frame(0x10, payload.subarray(half), { eom: true, id: 2 }));
    const res = await c.readMessage();
    assert.equal(res.tokens[0].kind, 'LOGINACK');
    await c.destroy();
  });
});

test('same secret -> identical PreLogin bytes and @@VERSION across restarts', async () => {
  async function snapshot() {
    const world = harnessWorld();
    const events = [];
    const close = await tds.start({
      port: 0, host: '127.0.0.1', world, cfg: { host: '127.0.0.1', delayMs: 0 },
      events, censor: makeCensor(world), delay: async () => {}, sidFor: (ip) => world.hex(8, 'sid', ip), idleMs: 0,
    });
    try {
      const c = new Client(close.port);
      const pre = await prelogin(c);
      await c.destroy();
      const { c: c2 } = await findAccept(close.port, { user: 'alice' });
      const q = await query(c2, 'SELECT @@VERSION');
      const rows = rowsOf(q.tokens).map((r) => r[0]);
      const dbs = await query(c2, 'SELECT name FROM sys.databases');
      const names = rowsOf(dbs.tokens).map((r) => r[0]);
      await c2.destroy();
      return { preloginPayload: pre.payload.toString('hex'), rows, names };
    } finally { await close(); }
  }
  const a = await snapshot();
  const b = await snapshot();
  assert.equal(a.preloginPayload, b.preloginPayload);
  assert.deepEqual(a.rows, b.rows);
  assert.deepEqual(a.names, b.names);
});

test('close() stops accepting and drain resolves', async () => {
  const world = harnessWorld();
  const events = [];
  const close = await tds.start({
    port: 0, host: '127.0.0.1', world, cfg: { host: '127.0.0.1', delayMs: 0 },
    events, censor: makeCensor(world), delay: async () => {}, sidFor: (ip) => world.hex(8, 'sid', ip), idleMs: 0,
  });
  const port = close.port;
  const { c } = await findAccept(port, { user: 'alice' });
  assert.ok(port > 0);
  await close.drain();
  await c.closePromise;
  const refused = await new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => { s.destroy(); resolve(false); });
    s.once('error', () => resolve(true));
  });
  assert.equal(refused, true);
});
