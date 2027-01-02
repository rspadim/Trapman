import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createRouter } from '../tools/mitm/sqlserver/router.mjs';

const PASSWORD = 'Example!S3cretPass';
const ROUTER_VERSION = [15, 0, 2000, 5];

// ---------- client builders (copied patterns from test/tds.test.js) ----------
const swapNibbles = (b) => ((b & 0x0f) << 4) | ((b >> 4) & 0x0f);
function encodePassword(pw) {
  // Manual per-byte loop (wire = swapNibbles(plain) ^ 0xA5, the inverse of
  // the router's decode). Buffer.from(buffer, mapFn) would silently ignore
  // mapFn — its 2nd argument is a byte offset — leaving the password plain.
  const plain = Buffer.from(String(pw), 'utf16le');
  const out = Buffer.alloc(plain.length);
  for (let i = 0; i < plain.length; i++) out[i] = swapNibbles(plain[i]) ^ 0xa5;
  return out;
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
  user = 'sa', password = 'pw', hostName = 'WS-1', appName = 'sqlcmd', serverName = 'srv',
  cltIntName = 'ODBC', language = '', database = '', packetSize = 4096,
  tdsVersion = 0x74000004, flags2 = 0x02, sspi = null,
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
  header.writeUInt32LE(0x01020304, 12);
  header.writeUInt32LE(4321, 16);
  header.writeUInt32LE(7, 20);
  header[25] = flags2;
  header.writeInt32LE(0, 28);
  header.writeUInt32LE(1033, 32);
  Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).copy(header, 72);
  const parts = [header, ...dataBufs];
  if (sspi) {
    const sspiBuf = Buffer.isBuffer(sspi) ? sspi : Buffer.from(sspi);
    header.writeUInt16LE(ib, 78);
    header.writeUInt16LE(sspiBuf.length, 80);
    parts.push(sspiBuf);
    ib += sspiBuf.length;
  }
  const body = Buffer.concat(parts);
  body.writeUInt32LE(body.length, 0);
  return frame(0x10, body); // TDS7 login packet type, as in test/tds.test.js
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
    options.push({ token, offset: off, length: len, data: payload.subarray(off, off + len) });
  }
  return options;
}
const versionOf = (options) => {
  const d = options.find((o) => o.token === 0x00).data;
  return [d[0], d[1], d.readUInt16BE(2), d.readUInt16BE(4)];
};
function buildPreLoginResponsePayload(ver) {
  const versionData = Buffer.alloc(6);
  versionData[0] = ver[0]; versionData[1] = ver[1];
  versionData.writeUInt16BE(ver[2], 2); versionData.writeUInt16BE(ver[3], 4);
  const entries = [
    [0x00, versionData], [0x01, Buffer.from([0x02])], [0x02, Buffer.from([0x00])],
    [0x03, Buffer.alloc(0)], [0x04, Buffer.from([0x00])],
  ];
  let offset = entries.length * 5 + 1;
  const heads = [], datas = [];
  for (const [token, data] of entries) {
    const h = Buffer.alloc(5);
    h[0] = token; h.writeUInt16BE(offset, 1); h.writeUInt16BE(data.length, 3);
    heads.push(h); datas.push(data); offset += data.length;
  }
  return Buffer.concat([...heads, Buffer.from([0xff]), ...datas]);
}

// ---------- fake backends ----------
function tryExtractMessage(buf) {
  if (buf.length < 8) return null;
  let off = 0, type = buf[0];
  const parts = [];
  for (;;) {
    if (buf.length - off < 8) return null;
    const len = buf.readUInt16BE(off + 2);
    if (len < 8) throw new Error('bad length');
    if (buf.length - off < len) return null;
    parts.push(buf.subarray(off + 8, off + len));
    const eom = buf[off + 1] & 0x01;
    off += len;
    if (eom) return { type, payload: Buffer.concat(parts), bytes: off };
  }
}
async function startFakeBackend({ marker, version }) {
  const connections = [];
  const sockets = new Set();
  const preloginResp = frame(0x04, buildPreLoginResponsePayload(version));
  const markerFrame = frame(0x04, Buffer.from(marker, 'utf8'));
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => {});
    const conn = { received: Buffer.alloc(0), buf: Buffer.alloc(0), messages: 0, responded: false };
    connections.push(conn);
    sock.on('data', (chunk) => {
      conn.received = Buffer.concat([conn.received, chunk]);
      conn.buf = Buffer.concat([conn.buf, chunk]);
      try {
        for (;;) {
          const msg = tryExtractMessage(conn.buf);
          if (!msg) break;
          conn.buf = conn.buf.subarray(msg.bytes);
          conn.messages++;
          if (conn.messages === 2 && !conn.responded) {
            conn.responded = true;
            // Fragmented canned Prelogin response, then the marker coalesced
            // with its tail — the router must strip exactly the first message.
            const half = Math.floor(preloginResp.length / 2);
            sock.write(preloginResp.subarray(0, half));
            setTimeout(() => {
              if (sock.destroyed) return;
              sock.write(Buffer.concat([preloginResp.subarray(half), markerFrame]));
            }, 15);
          }
        }
      } catch { /* ignore: test fakes only see well-framed router output */ }
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return {
    port: server.address().port,
    connections,
    async close() {
      for (const s of sockets) { try { s.destroy(); } catch { /* ignore */ } }
      await new Promise((r) => server.close(() => r()));
    },
  };
}

// ---------- raw client ----------
class Client {
  constructor(port) {
    this.buf = Buffer.alloc(0); this.waiters = []; this.closed = false;
    this.socket = net.connect(port, '127.0.0.1');
    this.socket.setTimeout(5000, () => this.socket.destroy());
    this.closePromise = new Promise((r) => this.socket.once('close', () => { this.closed = true; this.pump(); r(); }));
    this.socket.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); });
    this.socket.on('error', () => {});
  }
  pump() { const w = this.waiters.splice(0); for (const r of w) r(); }
  async read(n) {
    while (this.buf.length < n) {
      if (this.closed) throw new Error('socket closed waiting bytes');
      await new Promise((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out;
  }
  async readMessageRaw() {
    const packets = [];
    let payload;
    for (;;) {
      const h = await this.read(8);
      const len = h.readUInt16BE(2);
      const pktPayload = await this.read(len - 8);
      const pkt = { type: h[0], status: h[1], spid: h.readUInt16BE(4), packetId: h[6], payload: pktPayload };
      packets.push(pkt);
      payload = Buffer.concat(packets.map((p) => p.payload));
      if (pkt.status & 0x01) break;
    }
    return { packets, payload };
  }
  send(buf) { this.socket.write(buf); }
  async destroy() { try { this.socket.destroy(); } catch { /* ignore */ } await this.closePromise; }
}

async function withRouter(fn, routerOpts = {}) {
  const real = await startFakeBackend({ marker: 'REAL-BACKEND-MARKER', version: [16, 0, 1000, 6] });
  const decoy = await startFakeBackend({ marker: 'DECOY-BACKEND-MARKER', version: [14, 0, 1000, 169] });
  const logs = [];
  const router = createRouter({
    users: [{ user: 'sa', password: PASSWORD }],
    real: `127.0.0.1:${real.port}`,
    decoy: `127.0.0.1:${decoy.port}`,
    decisionTimeoutMs: 3000,
    logger: (line) => logs.push(String(line)),
    ...routerOpts,
  });
  await new Promise((resolve, reject) => {
    router.once('error', reject);
    router.listen(0, '127.0.0.1', resolve);
  });
  const port = router.address().port;
  try {
    return await fn({ port, logs, real, decoy });
  } finally {
    await new Promise((r) => router.close(() => r()));
    await real.close();
    await decoy.close();
  }
}

// ---------- tests ----------
test('(1) correct creds route to real; client sees router Prelogin then REAL marker', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const preBytes = buildPreLogin({ encryption: 0x00 });
    c.send(preBytes);
    const first = await c.readMessageRaw();
    assert.equal(first.packets.length, 1);
    assert.equal(first.packets[0].type, 0x04);
    const opts = parsePreLoginResponse(first.payload);
    assert.deepEqual(versionOf(opts), ROUTER_VERSION, 'router answered Prelogin itself, not a backend');
    assert.equal(opts.find((o) => o.token === 0x01).data[0], 0x02, 'ENCRYPTION=NOTSUP');
    assert.equal(opts.find((o) => o.token === 0x02).data[0], 0x00, 'INSTOPT default');
    assert.equal(opts.find((o) => o.token === 0x03).length, 0, 'THREADID empty');
    assert.equal(opts.find((o) => o.token === 0x04).data[0], 0x00, 'MARS off');

    const loginBytes = buildLogin7({ user: 'sa', password: PASSWORD });
    c.send(loginBytes);
    const second = await c.readMessageRaw();
    assert.equal(second.payload.toString('utf8'), 'REAL-BACKEND-MARKER',
      'next message after router Prelogin is the marker: backend Prelogin was stripped, exactly one Prelogin seen');
    assert.equal(real.connections.length, 1);
    assert.ok(real.connections[0].received.equals(Buffer.concat([preBytes, loginBytes])),
      'real backend received client Prelogin+Login7 verbatim');
    assert.equal(decoy.connections.length, 0, 'decoy untouched');
    assert.ok(logs.some((l) => l === 'route user=sa decision=real reason=match'), `log line present: ${logs.join(' | ')}`);
    assert.ok(!logs.join('\n').includes(PASSWORD), 'password never logged');
    await c.destroy();
  });
});

test('(2) wrong creds route to decoy; real backend untouched', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const preBytes = buildPreLogin({ encryption: 0x02 });
    c.send(preBytes);
    const first = await c.readMessageRaw();
    assert.deepEqual(versionOf(parsePreLoginResponse(first.payload)), ROUTER_VERSION);
    const loginBytes = buildLogin7({ user: 'sa', password: 'wrong-password' });
    c.send(loginBytes);
    const second = await c.readMessageRaw();
    assert.equal(second.payload.toString('utf8'), 'DECOY-BACKEND-MARKER');
    assert.equal(decoy.connections.length, 1);
    assert.ok(decoy.connections[0].received.equals(Buffer.concat([preBytes, loginBytes])));
    assert.equal(real.connections.length, 0, 'real backend untouched');
    assert.ok(logs.some((l) => l === 'route user=sa decision=decoy reason=no-match'), logs.join(' | '));
    assert.ok(!logs.join('\n').includes('wrong-password'), 'password never logged');
    await c.destroy();
  });
});

test('(3) SSPI login routes to decoy (unverifiable never earns real)', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    c.send(buildPreLogin({ encryption: 0x00 }));
    await c.readMessageRaw();
    c.send(buildLogin7({ user: 'integrated-user', password: '', sspi: Buffer.from([0x60, 0x2a, 0xaa, 0xbb, 0xcc]) }));
    const second = await c.readMessageRaw();
    assert.equal(second.payload.toString('utf8'), 'DECOY-BACKEND-MARKER');
    assert.equal(decoy.connections.length, 1);
    assert.equal(real.connections.length, 0);
    assert.ok(logs.some((l) => l.includes('decision=decoy') && l.includes('reason=sspi-unverifiable')), logs.join(' | '));
    await c.destroy();
  });
});

test('(4) garbage first bytes close the client; neither backend hit', async () => {
  await withRouter(async ({ port, real, decoy }) => {
    const c = new Client(port);
    // Header claiming packet length 4 (< 8): malformed framing garbage.
    c.send(Buffer.from([0xff, 0xff, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00]));
    await c.closePromise;
    // Plain-text garbage: wrong first packet type, rejected from the header.
    const c2 = new Client(port);
    c2.send(Buffer.from('GET / HTTP/1.1\r\n\r\n'));
    await c2.closePromise;
    assert.equal(real.connections.length, 0);
    assert.equal(decoy.connections.length, 0);
  });
});

test('(5) encryption-required Prelogin is closed and logged unsupported; neither backend hit', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    c.send(buildPreLogin({ encryption: 0x03 }));
    await c.closePromise;
    assert.equal(c.buf.length, 0, 'no Prelogin response sent to a REQ client');
    assert.ok(logs.some((l) => l.includes('unsupported') && l.includes('encryption-required')), logs.join(' | '));
    assert.equal(real.connections.length, 0);
    assert.equal(decoy.connections.length, 0);
  });
});

test('(6) idle timeout closes a spliced connection', async () => {
  await withRouter(async ({ port, logs, real }) => {
    const c = new Client(port);
    c.send(buildPreLogin({ encryption: 0x00 }));
    await c.readMessageRaw();
    c.send(buildLogin7({ user: 'sa', password: PASSWORD }));
    const second = await c.readMessageRaw();
    assert.equal(second.payload.toString('utf8'), 'REAL-BACKEND-MARKER');
    await c.closePromise; // router idle timer (150 ms) must close the splice
    assert.ok(logs.some((l) => l.includes('reason=idle-timeout')), logs.join(' | '));
    assert.equal(real.connections.length, 1);
  }, { idleTimeoutMs: 150 });
});
