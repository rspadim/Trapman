import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { parseProxyHeader, installProxyProtocol } from '../src/proxyproto.js';
import telnet from '../src/net/telnet.js';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'proxyproto-test-secret-proxyproto';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const V2_SIG = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
function v2({ cmd = 0x21, fam = 0x11, src = [203, 0, 113, 9], dst = [198, 51, 100, 2], sport = 12345, dport = 23, rest = '' } = {}) {
  const addrLen = fam >> 4 === 2 ? 36 : 12;
  const body = Buffer.alloc(addrLen);
  Buffer.from(src).copy(body, 0);
  Buffer.from(dst).copy(body, src.length);
  body.writeUInt16BE(sport, src.length * 2);
  body.writeUInt16BE(dport, src.length * 2 + 2);
  const head = Buffer.from([...V2_SIG, cmd, fam, (addrLen >> 8) & 0xff, addrLen & 0xff]);
  return Buffer.concat([head, body, Buffer.from(rest)]);
}
const ipv4 = (a) => a;
const ipv6 = (groups) => {
  const b = Buffer.alloc(16);
  groups.forEach((g, i) => b.writeUInt16BE(g, i * 2));
  return [...b];
};

test('parse v1 TCP4 and TCP6, keeping the rest', () => {
  const r = parseProxyHeader(Buffer.from('PROXY TCP4 203.0.113.9 198.51.100.2 12345 23\r\nhello'));
  assert.deepEqual({ ...r, rest: r.rest.toString() }, {
    version: 1, srcIp: '203.0.113.9', srcPort: 12345, dstIp: '198.51.100.2', dstPort: 23, rest: 'hello',
  });
  const r6 = parseProxyHeader(Buffer.from('PROXY TCP6 2001:db8::1 ::1 443 22\r\n'));
  assert.equal(r6.srcIp, '2001:db8::1');
  assert.equal(r6.dstIp, '::1');
  assert.equal(r6.rest.length, 0);
});

test('parse v1 UNKNOWN carries no addresses', () => {
  const r = parseProxyHeader(Buffer.from('PROXY UNKNOWN\r\nrest'));
  assert.equal(r.version, 1);
  assert.equal(r.srcIp, null);
  assert.equal(r.srcPort, null);
  assert.equal(r.rest.toString(), 'rest');
});

test('incomplete headers return null', () => {
  for (const s of ['', 'P', 'PRO', 'PROXY ', 'PROXY TCP4 203.0.113.9', 'PROXY TCP6 2001:db8::1 ::1 1'])
    assert.equal(parseProxyHeader(Buffer.from(s)), null, JSON.stringify(s));
  const full = v2();
  assert.equal(parseProxyHeader(full.subarray(0, 5)), null);
  assert.equal(parseProxyHeader(full.subarray(0, 15)), null);
  assert.equal(parseProxyHeader(full.subarray(0, full.length - 1)), null);
});

test('garbage and malformed headers return false', () => {
  for (const s of [
    'HELLO\r\n', 'SSH-2.0-client\r\n', 'PROXY\r\n', 'PROXY FOO a b 1 2\r\n',
    'PROXY TCP4 999.0.0.1 198.51.100.2 1 2\r\n', 'PROXY TCP4 203.0.113.9 198.51.100.2 70000 2\r\n',
    'PROXY TCP4 ::1 198.51.100.2 1 2\r\n', 'PROXY  TCP4 203.0.113.9 198.51.100.2 1 2\r\n',
  ]) assert.equal(parseProxyHeader(Buffer.from(s)), false, JSON.stringify(s));
  // A v1 line longer than the 107-byte maximum is not a header.
  assert.equal(parseProxyHeader(Buffer.from(`PROXY TCP4 ${'1'.repeat(120)} 2 3 4\r\n`)), false);
  assert.equal(parseProxyHeader(Buffer.from([0x0d, 0x00, 0x01])), false);
  assert.equal(parseProxyHeader(null), false);
  assert.equal(parseProxyHeader(42), false);
});

test('parse v2 TCP4 and TCP6', () => {
  const r = parseProxyHeader(v2({ rest: 'ping' }));
  assert.deepEqual({ ...r, rest: r.rest.toString() }, {
    version: 2, srcIp: '203.0.113.9', srcPort: 12345, dstIp: '198.51.100.2', dstPort: 23, rest: 'ping',
  });
  const r6 = parseProxyHeader(v2({
    cmd: 0x21, fam: 0x21,
    src: ipv6([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]), dst: ipv6([0, 0, 0, 0, 0, 0, 0, 1]),
  }));
  assert.equal(r6.srcIp, '2001:db8::1');
  assert.equal(r6.dstIp, '::1');
  assert.equal(r6.srcPort, 12345);
});

test('parse v2 LOCAL and malformed bodies', () => {
  const local = parseProxyHeader(Buffer.concat([Buffer.from([...V2_SIG, 0x20, 0x00, 0, 0]), Buffer.from('x')]));
  assert.equal(local.version, 2);
  assert.equal(local.srcIp, null);
  assert.equal(local.rest.toString(), 'x');
  // Valid signature, wrong version nibble.
  assert.equal(parseProxyHeader(Buffer.from([...V2_SIG, 0x31, 0x11, 0, 12, ...ipv4([1, 2, 3, 4]), ...ipv4([5, 6, 7, 8]), 0, 1, 0, 2])), false);
  // AF_INET with a claimed length too short for the addresses.
  assert.equal(parseProxyHeader(Buffer.from([...V2_SIG, 0x21, 0x11, 0, 5, 1, 2, 3, 4, 5])), false);
});

// --- integration helpers ----------------------------------------------------

class Client {
  constructor(port) {
    this.sock = net.connect({ port, host: '127.0.0.1' });
    this.buf = Buffer.alloc(0);
    this.sock.on('data', (c) => { this.buf = Buffer.concat([this.buf, c]); });
    this.sock.on('error', () => {});
    this.closedP = new Promise((r) => this.sock.once('close', r));
  }
  mark() { return this.buf.length; }
  allText() { return this.buf.toString('latin1'); }
  async waitForText(needle, from = 0, timeout = 6000) {
    const end = Date.now() + timeout;
    for (;;) {
      const text = this.buf.subarray(from).toString('latin1');
      if (text.includes(needle)) return text;
      if (Date.now() >= end) throw new Error(`timeout waiting for ${JSON.stringify(needle)}; got ${JSON.stringify(text.slice(-300))}`);
      await sleep(5);
    }
  }
  send(data) { this.sock.write(data); }
  writeLine(s) { this.sock.write(`${s}\r\n`); }
  destroy() { try { this.sock.destroy(); } catch { /* gone */ } }
}

async function makeTelnetHarness(t, { timeoutMs = 60 } = {}) {
  const cfg = loadConfig({ TRAP_DOMAIN: 'example.local', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000' });
  const seed = makeSeed(SECRET);
  const world = makeWorld(seed, cfg);
  const events = [], clients = [];
  const ctx = { cfg, world, seed, censor: makeCensor(world), port: 0, host: '127.0.0.1', emit: (ev) => events.push(ev) };
  const original = net.createServer;
  const uninstall = installProxyProtocol(net, { timeoutMs });
  t.after(() => { uninstall(); });
  let close;
  try {
    close = await telnet.start(ctx); // telnet uses a named createServer import
  } finally {
    uninstall(); // like app.js: only startup is patched, the wrapper stays
  }
  assert.equal(net.createServer, original, 'uninstall restored net.createServer');
  t.after(async () => { for (const c of clients) c.destroy(); await close(); });
  return {
    events, close, port: close.port, machine: world.hostName('srv'),
    async connect() { const c = new Client(close.port); clients.push(c); return c; },
  };
}

async function loginAttempt(c, user, pass) {
  await c.waitForText(' login: ');
  let m = c.mark();
  c.writeLine(user);
  await c.waitForText('Password: ', m);
  m = c.mark();
  c.writeLine(pass);
  return c.waitForText('Login incorrect', m);
}

test('telnet behind a PROXY header: login works and the event ip is the claimed one', async (t) => {
  const h = await makeTelnetHarness(t);
  const c = await h.connect();
  c.send('PROXY TCP4 203.0.113.9 198.51.100.2 12345 23\r\n');
  await loginAttempt(c, 'proxyuser', 'wrongpass');
  assert.ok(c.allText().includes(`${h.machine} (Linux`), 'banner arrived after the header');
  const auth = h.events.find((e) => e.method === 'AUTH');
  assert.ok(auth, 'AUTH event emitted');
  assert.equal(auth.ip, '203.0.113.9');
  assert.equal(auth.user, 'proxyuser');
});

test('telnet: header and first line pipelined in one packet keep the leftover', async (t) => {
  const h = await makeTelnetHarness(t);
  const c = await h.connect();
  c.send('PROXY TCP4 203.0.113.10 198.51.100.2 40000 23\r\npipeuser\r\n');
  await c.waitForText('Password: ');
  assert.ok(c.allText().includes('pipeuser'), 'username echoed from the leftover bytes');
  c.writeLine('nope');
  await c.waitForText('Login incorrect');
  const auth = h.events.find((e) => e.method === 'AUTH');
  assert.equal(auth.ip, '203.0.113.10');
});

test('telnet direct client without a header still works (timeout path)', async (t) => {
  const h = await makeTelnetHarness(t);
  const c = await h.connect();
  const started = Date.now();
  await loginAttempt(c, 'directuser', 'wrongpass');
  assert.ok(Date.now() - started < 4000, 'banner was not stuck behind the full production timeout');
  const auth = h.events.find((e) => e.method === 'AUTH');
  assert.equal(auth.ip, '127.0.0.1');
});

test('both raw server styles are stripped before their handlers run (v1 handler-arg, v2 on-style, split header)', async (t) => {
  const seen = [];
  const handler = (label) => (socket) => {
    seen.push({ label, remote: socket.remoteAddress, port: socket.remotePort });
    socket.on('data', (c) => socket.write(`${label}:${socket.remoteAddress}:${c.toString()}`));
    socket.on('error', () => {});
  };
  const original = net.createServer;
  const uninstall = installProxyProtocol(net, 80);
  t.after(() => uninstall());
  const servers = [];
  const listen = (s) => new Promise((r) => { servers.push(s); s.listen(0, '127.0.0.1', () => r(s.address().port)); });
  t.after(async () => { for (const s of servers) await new Promise((r) => s.close(r)); });
  try {
    const portA = await listen(net.createServer(handler('arg')));
    const serverB = net.createServer();
    serverB.on('connection', handler('on'));
    const portB = await listen(serverB);

    const a = new Client(portA);
    a.send('PROXY TCP4 203.0.113.9 198.51.100.2 1111 22\r\nping-a');
    await a.waitForText('arg:203.0.113.9:ping-a');
    a.destroy();

    const b = new Client(portB);
    b.send(v2({ src: ipv4([198, 51, 100, 7]), sport: 2222, rest: 'ping-b' }));
    await b.waitForText('on:198.51.100.7:ping-b');
    b.destroy();

    assert.deepEqual(seen.map((s) => [s.label, s.remote, s.port]), [['arg', '203.0.113.9', 1111], ['on', '198.51.100.7', 2222]]);
  } finally {
    uninstall();
  }
  assert.equal(net.createServer, original);
  // After uninstall a fresh server is untouched: the header is plain data.
  const portC = await listen(net.createServer(handler('raw')));
  const c = new Client(portC);
  c.send('PROXY TCP4 203.0.113.9 198.51.100.2 1111 22\r\n');
  const text = await c.waitForText('raw:127.0.0.1:');
  assert.ok(text.includes('PROXY TCP4'), 'unstripped bytes reached the handler verbatim');
  c.destroy();
});

test('a header split across packets is reassembled before stripping', async (t) => {
  const uninstall = installProxyProtocol(net, { timeoutMs: 500 });
  t.after(() => uninstall());
  const server = net.createServer((socket) => {
    socket.on('data', (c) => socket.write(`${socket.remoteAddress}:${c.toString()}`));
    socket.on('error', () => {});
  });
  t.after(() => new Promise((r) => server.close(r)));
  const port = await new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
  const c = new Client(port);
  t.after(() => c.destroy());
  c.send('PROXY TCP4 203.0.113.9 198.51');
  await sleep(30);
  c.send('.100.2 1111 22\r\nsplit-data');
  await c.waitForText('203.0.113.9:split-data');
  c.destroy(); // before the server.close after-hook above can run
});

test('startApp wires HP_PROXY_PROTOCOL through to the telnet listener', async (t) => {
  const cfg = loadConfig({
    TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0',
    HP_PROTOCOLS: 'telnet', HP_TELNET_PORT: '0', HP_PROXY_PROTOCOL: '1',
  });
  assert.equal(cfg.net.proxyProtocol, true);
  const app = await startApp(cfg, SECRET, { persist: false });
  t.after(() => app.close());
  const c = new Client(app.netPorts.telnet);
  t.after(() => c.destroy());
  c.send('PROXY TCP4 203.0.113.9 198.51.100.2 12345 23\r\n');
  await loginAttempt(c, 'appuser', 'wrongpass');
  const end = Date.now() + 4000;
  let found = false;
  while (Date.now() < end && !found) {
    found = [...app.telemetry.sessions.values()].some((s) => s.ip === '203.0.113.9');
    if (!found) await sleep(10);
  }
  assert.ok(found, 'claimed source ip reached telemetry through startApp');
  c.destroy();
});

test('untrusted peer: header is stripped but the claimed IP is not honoured', async (t) => {
  const seen = [];
  const uninstall = installProxyProtocol(net, { timeoutMs: 80, trustedPeers: { has: () => false } });
  t.after(() => uninstall());
  const server = net.createServer((socket) => {
    seen.push(socket.remoteAddress);
    socket.on('data', (c) => socket.write(`${socket.remoteAddress}:${c.toString()}`));
    socket.on('error', () => {});
  });
  t.after(() => new Promise((r) => server.close(r)));
  const port = await new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
  const c = new Client(port);
  t.after(() => c.destroy());
  c.send('PROXY TCP4 203.0.113.9 198.51.100.2 1111 22\r\nping');
  const text = await c.waitForText(':ping');
  assert.ok(text.includes('127.0.0.1:ping'), `real peer kept, header stripped: ${JSON.stringify(text)}`);
  assert.deepEqual(seen, ['127.0.0.1']);
  c.destroy();
});
