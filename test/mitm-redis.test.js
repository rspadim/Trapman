import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createRouter } from '../tools/mitm/redis/router.mjs';

const USERS = [
  { user: 'default', password: 'example-redis-pw' },
  { user: 'appuser', password: 'example-app-pw' },
];

// ---------- RESP helpers ----------
const bulk = (s) => Buffer.from(String(s), 'utf8');
function encodeCommand(...args) {
  const parts = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) {
    const b = bulk(a);
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n'));
  }
  return Buffer.concat(parts);
}
const simple = (s) => Buffer.from(`+${s}\r\n`);
const bulkReply = (s) => {
  const b = bulk(s);
  return Buffer.concat([Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n')]);
};

// Minimal incremental RESP/inline command extractor for the fake backends.
function tryExtractCommand(buf) {
  if (buf.length === 0) return null;
  if (buf[0] === 0x2a) { // '*'
    let pos = 1; // skip '*': first readLine gets the bare array length
    const readLine = () => {
      const end = buf.indexOf(0x0a, pos);
      if (end < 0) return null;
      let lineEnd = end;
      if (lineEnd > pos && buf[lineEnd - 1] === 0x0d) lineEnd--;
      const line = buf.subarray(pos, lineEnd).toString('latin1');
      pos = end + 1;
      return line;
    };
    const head = readLine();
    if (head === null) return null;
    if (!/^\d+$/.test(head)) throw new Error('bad array header');
    const args = [];
    for (let i = 0; i < Number(head); i++) {
      const lenLine = readLine();
      if (lenLine === null) return null;
      if (!lenLine.startsWith('$')) throw new Error('bad bulk header');
      const len = Number(lenLine.slice(1));
      if (buf.length - pos < len + 2) return null;
      args.push(buf.subarray(pos, pos + len).toString('utf8'));
      pos += len + 2;
    }
    return { args, bytes: pos };
  }
  const end = buf.indexOf(0x0a);
  if (end < 0) return null;
  let lineEnd = end;
  if (lineEnd > 0 && buf[lineEnd - 1] === 0x0d) lineEnd--;
  const text = buf.subarray(0, lineEnd).toString('utf8');
  return { args: text.trim() === '' ? [] : text.trim().split(/\s+/), bytes: end + 1 };
}

// ---------- fake backends ----------
async function startFakeBackend({ name, marker }) {
  const connections = [];
  const sockets = new Set();
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => {});
    const conn = { received: Buffer.alloc(0), buf: Buffer.alloc(0) };
    connections.push(conn);
    sock.on('data', (chunk) => {
      conn.received = Buffer.concat([conn.received, chunk]);
      conn.buf = Buffer.concat([conn.buf, chunk]);
      try {
        for (;;) {
          const cmd = tryExtractCommand(conn.buf);
          if (!cmd) break;
          conn.buf = conn.buf.subarray(cmd.bytes);
          if (cmd.args.length === 0) continue;
          const nameUpper = cmd.args[0].toUpperCase();
          if (nameUpper === 'AUTH') sock.write(simple('OK'));
          else if (nameUpper === 'PING') sock.write(simple('PONG'));
          else if (nameUpper === 'INFO') sock.write(bulkReply(`# fake ${name}\r\nredis_version:${marker}\r\n`));
          else sock.write(bulkReply(marker));
        }
      } catch { /* fakes only see well-framed router output */ }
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
  async waitFor(text) {
    const needle = Buffer.from(text, 'utf8');
    while (!this.buf.includes(needle)) {
      if (this.closed) throw new Error(`socket closed waiting for ${JSON.stringify(text)}; got ${JSON.stringify(this.buf.toString('latin1'))}`);
      await new Promise((r) => this.waiters.push(r));
    }
    const idx = this.buf.indexOf(needle);
    const out = this.buf.subarray(0, idx + needle.length);
    this.buf = this.buf.subarray(idx + needle.length);
    return out;
  }
  send(buf) { this.socket.write(buf); }
  async destroy() { try { this.socket.destroy(); } catch { /* ignore */ } await this.closePromise; }
}

async function withRouter(fn, routerOpts = {}) {
  const real = await startFakeBackend({ name: 'real', marker: '7.4.2' });
  const decoy = await startFakeBackend({ name: 'decoy', marker: '7.2.4-hl' });
  const logs = [];
  const router = createRouter({
    users: USERS,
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
test('(1) AUTH appuser correct + PING pipelined in one write routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('AUTH', 'appuser', 'example-app-pw'),
      encodeCommand('PING'),
    ]);
    c.send(sent); // both commands in the same write
    await c.waitFor('+OK\r\n');
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1, 'real fake got the connection');
    assert.ok(real.connections[0].received.equals(sent), 'real fake received AUTH+PING verbatim');
    assert.equal(decoy.connections.length, 0, 'decoy untouched');
    assert.ok(logs.some((l) => l === 'route user=appuser decision=real reason=match'), logs.join(' | '));
    assert.ok(!logs.join('\n').includes('example-app-pw'), 'password never logged');
    await c.destroy();
  });
});

test('(2) AUTH wrong password routes to decoy', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('AUTH', 'appuser', 'wrong-password'),
      encodeCommand('PING'),
    ]);
    c.send(sent);
    await c.waitFor('+OK\r\n'); // decoy fake answers AUTH like a real server would replay
    await c.waitFor('+PONG\r\n');
    assert.equal(decoy.connections.length, 1);
    assert.ok(decoy.connections[0].received.equals(sent), 'decoy fake received bytes verbatim');
    assert.equal(real.connections.length, 0, 'real backend untouched');
    assert.ok(logs.some((l) => l === 'route user=appuser decision=decoy reason=no-match'), logs.join(' | '));
    assert.ok(!logs.join('\n').includes('wrong-password'), 'password never logged');
    await c.destroy();
  });
});

test('(3) AUTH default-form (single arg) correct routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('AUTH', 'example-redis-pw'),
      encodeCommand('PING'),
    ]);
    c.send(sent);
    await c.waitFor('+OK\r\n');
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.ok(real.connections[0].received.equals(sent));
    assert.equal(decoy.connections.length, 0);
    assert.ok(logs.some((l) => l === 'route user=default decision=real reason=match'), logs.join(' | '));
    await c.destroy();
  });
});

test('(4) non-AUTH first command (PING) routes to decoy', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = encodeCommand('PING');
    c.send(sent);
    await c.waitFor('+PONG\r\n');
    assert.equal(decoy.connections.length, 1);
    assert.ok(decoy.connections[0].received.equals(sent));
    assert.equal(real.connections.length, 0);
    assert.ok(logs.some((l) => l.includes('decision=decoy') && l.includes('reason=no-auth')), logs.join(' | '));
    await c.destroy();
  });
});

test('(5) garbage bytes close the client; neither backend hit', async () => {
  await withRouter(async ({ port, real, decoy }) => {
    const c = new Client(port);
    c.send(Buffer.concat([Buffer.from([0x00, 0xff, 0x01, 0x02]), Buffer.from('garbage\r\n')]));
    await c.closePromise;
    assert.equal(real.connections.length, 0);
    assert.equal(decoy.connections.length, 0);
  });
});

test('(7) RESP3 HELLO then correct AUTH routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([encodeCommand('HELLO', '3'), encodeCommand('AUTH', 'appuser', 'example-app-pw'), encodeCommand('PING')]);
    c.send(sent);
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.ok(real.connections[0].received.equals(sent), 'HELLO+AUTH+PING replayed verbatim to real');
    assert.equal(decoy.connections.length, 0);
    assert.ok(logs.some((l) => l === 'route user=appuser decision=real reason=match'), logs.join(' | '));
    await c.destroy();
  });
});

test('(6) inline AUTH correct routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.from('AUTH appuser example-app-pw\r\nPING\r\n', 'utf8');
    c.send(sent);
    await c.waitFor('+OK\r\n');
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.ok(real.connections[0].received.equals(sent), 'inline bytes replayed verbatim');
    assert.equal(decoy.connections.length, 0);
    assert.ok(logs.some((l) => l === 'route user=appuser decision=real reason=match'), logs.join(' | '));
    await c.destroy();
  });
});

test('(8) fragmented >4096-byte first command still decides (no scan deadlock)', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('AUTH', 'appuser', 'x'.repeat(5000)),
      encodeCommand('PING'),
    ]);
    for (let off = 0; off < sent.length; off += 97) {
      c.socket.write(sent.subarray(off, off + 97));
      await new Promise((r) => setTimeout(r, 2));
    }
    await c.waitFor('+PONG\r\n');
    assert.equal(decoy.connections.length, 1, 'wrong long password decided to decoy, not left hanging');
    assert.equal(real.connections.length, 0);
    assert.ok(logs.some((l) => l.includes('reason=no-match')), logs.join(' | ').slice(0, 200));
    await c.destroy();
  });
});

test('(9) HELLO AUTH with SETNAME trailer routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('HELLO', '3', 'AUTH', 'appuser', 'example-app-pw', 'SETNAME', 'myname'),
      encodeCommand('PING'),
    ]);
    c.send(sent);
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.equal(decoy.connections.length, 0);
    assert.ok(logs.some((l) => l === 'route user=appuser decision=real reason=match'), logs.join(' | '));
    await c.destroy();
  });
});

test('(10) HELLO SETNAME before AUTH routes to real', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      encodeCommand('HELLO', '3', 'SETNAME', 'myname', 'AUTH', 'appuser', 'example-app-pw'),
      encodeCommand('PING'),
    ]);
    c.send(sent);
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.equal(decoy.connections.length, 0);
    assert.ok(logs.some((l) => l === 'route user=appuser decision=real reason=match'), logs.join(' | '));
    await c.destroy();
  });
});

test('(11) blank-line flood before AUTH still routes (no quadratic hang)', async () => {
  await withRouter(async ({ port, logs, real, decoy }) => {
    const c = new Client(port);
    const sent = Buffer.concat([
      Buffer.alloc(5000, 0x0a),
      encodeCommand('AUTH', 'appuser', 'example-app-pw'),
      encodeCommand('PING'),
    ]);
    c.send(sent);
    await c.waitFor('+PONG\r\n');
    assert.equal(real.connections.length, 1);
    assert.equal(decoy.connections.length, 0);
    await c.destroy();
  });
});

test('(12) idle timeout closes a spliced connection', async () => {
  await withRouter(async ({ port, logs, real }) => {
    const c = new Client(port);
    c.send(encodeCommand('AUTH', 'appuser', 'example-app-pw'));
    await c.waitFor('+OK\r\n');
    await c.closePromise; // router idle timer (150 ms) must close the splice
    assert.ok(logs.some((l) => l.includes('reason=idle-timeout')), logs.join(' | '));
    assert.equal(real.connections.length, 1);
  }, { idleTimeoutMs: 150 });
});
