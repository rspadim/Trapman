// Raw-socket tests for src/net/proxy-decoy.js (SOCKS4/4a, SOCKS5,
// HTTP CONNECT / absolute-form). Loopback only, ephemeral ports, delayMs 0
// except where a stall is the thing being measured.
//
// The load-bearing test is the loopback canary: a canary TCP server sits
// on 127.0.0.1:<ephemeral> (loopback egress is firewall-allowed, so only
// module discipline protects it), the decoy is asked — over SOCKS5,
// SOCKS4 and HTTP — to reach that exact address, and the canary must see
// zero connections and zero bytes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import proxyDecoy from '../src/net/proxy-decoy.js';

const SECRET = 'proxy-decoy-test-secret-0123456789abcdef';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const plainLocal = (ip) => String(ip || '').replace(/^::ffff:/, '');
function clientKeyLocal(ip) {
  const s = plainLocal(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// --- harness -----------------------------------------------------------------
function makeHarness({ delayMs = 0, challenge = null, tarpit = null } = {}) {
  const cfg = loadConfig({
    TRAP_HOST: '127.0.0.1', TRAP_DELAY_MS: String(delayMs), TRAP_RATE: '10000',
    TRAP_BURST: '100000', TRAP_MAX_ACTIVE: '100', TRAP_DOMAIN: 'tarnwick.localhost',
  });
  cfg.net = { ...cfg.net, drainMs: 50, idleMs: 5000, ports: { socks: 0, httpProxy: 0 } };
  cfg.delayMs = delayMs;
  cfg.host = '127.0.0.1';
  const world = makeWorld(makeSeed(SECRET), cfg);
  if (challenge !== null) world.chance = () => challenge;
  const events = [], captures = [];
  const ctx = {
    cfg, config: cfg, world, seed: world.seed, name: 'proxy-decoy',
    emit: (ev) => events.push(ev),
    capture: (entry) => captures.push(entry),
    censor: makeCensor(world),
    host: '127.0.0.1',
    sidFor: (ip) => world.hex(8, 'sid', clientKeyLocal(plainLocal(ip))),
    clientKey: clientKeyLocal, plainIp: plainLocal,
    listen: (server, port, host) => new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server.address().port));
    }),
    ...(tarpit ? { tarpit } : {}),
  };
  return { cfg, world, events, captures, ctx };
}
async function boot(opts) {
  const h = makeHarness(opts);
  const closeFn = await proxyDecoy.start(h.ctx);
  assert.equal(typeof closeFn, 'function');
  assert.ok(Number.isInteger(closeFn.port) && closeFn.port > 0);
  assert.equal(closeFn.port, closeFn.ports.socks);
  assert.ok(Number.isInteger(closeFn.ports.http) && closeFn.ports.http > 0);
  assert.notEqual(closeFn.ports.socks, closeFn.ports.http);
  assert.ok(closeFn.server && closeFn.server.listening);
  assert.equal(typeof closeFn.close, 'function');
  assert.equal(typeof closeFn.drain, 'function');
  return { ...h, closeFn, socks: closeFn.ports.socks, http: closeFn.ports.http };
}
async function withServer(fn, opts) {
  const h = await boot(opts);
  try { return await fn(h); } finally { await h.closeFn(); }
}
const lastEvent = (events, pred) => [...events].reverse().find(pred);
const markOf = (world, v) => `[hidden:${world.hex(10, 'censor', v)}]`;

// --- tiny raw client -----------------------------------------------------------
class Raw {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.closed = false;
    this.waiters = new Set();
    socket.on('data', (c) => { this.buf = Buffer.concat([this.buf, c]); this.wake(); });
    socket.on('error', () => {});
    socket.once('close', () => { this.closed = true; this.wake(); });
  }
  wake() { for (const w of [...this.waiters]) { this.waiters.delete(w); w(); } }
  waitMore(ms = 5000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.waiters.delete(done); reject(new Error(`timeout, buffered=${this.buf.length} bytes`)); }, ms);
      const done = () => { clearTimeout(timer); resolve(); };
      this.waiters.add(done);
    });
  }
  async readExactly(n) {
    while (this.buf.length < n) {
      if (this.closed) throw new Error(`closed after ${this.buf.length}/${n} bytes`);
      await this.waitMore();
    }
    const out = Buffer.from(this.buf.subarray(0, n));
    this.buf = this.buf.subarray(n);
    return out;
  }
  async readUntilClose() {
    while (!this.closed) await this.waitMore();
    const out = Buffer.from(this.buf);
    this.buf = Buffer.alloc(0);
    return out;
  }
  write(data) { this.socket.write(data); }
  end() { try { this.socket.end(); } catch { /* ignore */ } }
  destroy() { try { this.socket.destroy(); } catch { /* ignore */ } }
}
async function rawTo(port) {
  const socket = net.connect(port, '127.0.0.1');
  const raw = new Raw(socket);
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  return raw;
}
async function httpExchange(port, text) {
  const raw = await rawTo(port);
  try { raw.write(text); return (await raw.readUntilClose()).toString('latin1'); }
  finally { raw.destroy(); }
}
function httpHead(text) {
  const head = text.split('\r\n\r\n')[0];
  const lines = head.split('\r\n');
  const headers = {};
  for (const line of lines.slice(1)) {
    const i = line.indexOf(':');
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  return { statusLine: lines[0], headers };
}

// SOCKS5 builders ---------------------------------------------------------------
const portBE = (p) => Buffer.from([(p >> 8) & 255, p & 255]);
const reqIpv4 = (cmd, ip, port) => Buffer.concat([Buffer.from([5, cmd, 0, 1]), Buffer.from(ip.split('.').map(Number)), portBE(port)]);
const reqDomain = (cmd, host, port) => Buffer.concat([Buffer.from([5, cmd, 0, 3, Buffer.byteLength(host)]), Buffer.from(host), portBE(port)]);
function v6Bytes(groups) {
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(g, i * 2));
  return out;
}
const reqIpv6 = (cmd, groups, port) => Buffer.concat([Buffer.from([5, cmd, 0, 4]), v6Bytes(groups), portBE(port)]);
async function greet(raw, methods = [0]) {
  raw.write(Buffer.from([5, methods.length, ...methods]));
  return raw.readExactly(2);
}
async function socks4Bytes(cd, port, ip, userid, hostname) {
  const parts = [Buffer.from([4, cd]), portBE(port), Buffer.from(ip.split('.').map(Number)), Buffer.from(`${userid}\0`, 'latin1')];
  if (hostname !== undefined) parts.push(Buffer.from(`${hostname}\0`, 'latin1'));
  return Buffer.concat(parts);
}

// --- tests ---------------------------------------------------------------------
test('descriptor shape and listener ports', async () => {
  assert.equal(proxyDecoy.name, 'proxy-decoy');
  assert.equal(proxyDecoy.defaultPort, 1080);
  assert.equal(proxyDecoy.transport, 'tcp');
  assert.equal(typeof proxyDecoy.start, 'function');
  await withServer(async (h) => {
    assert.equal(h.closeFn.close, h.closeFn);
    assert.deepEqual(Object.keys(h.closeFn.ports).sort(), ['http', 'socks']);
    await h.closeFn.drain();
  });
});

test('never-success and egress discipline (static module scan)', () => {
  const src = readFileSync(new URL('../src/net/proxy-decoy.js', import.meta.url), 'utf8');
  for (const token of ['connect(', 'createConnection', 'createSocket', 'lookup', 'fetch', 'request(', 'net.connect', 'node:dns', 'node:dgram', 'http.request']) {
    assert.ok(!src.includes(token), `module must not contain ${token}`);
  }
});

test('SOCKS5 greeting variants: no-auth preferred, auth-only, gssapi-only, bad version', async () => {
  await withServer(async (h) => {
    let raw = await rawTo(h.socks);
    assert.deepEqual([...await greet(raw, [0])], [5, 0]);
    raw.destroy();

    raw = await rawTo(h.socks);
    assert.deepEqual([...await greet(raw, [0, 2])], [5, 0], 'open proxy picks no-auth when offered');
    raw.destroy();

    raw = await rawTo(h.socks);
    assert.deepEqual([...await greet(raw, [2])], [5, 2]);
    const user = Buffer.from('alice'), pass = Buffer.from('wonderland-pw');
    raw.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
    assert.deepEqual([...await raw.readExactly(2)], [1, 0], 'any user/pass subnegotiation is accepted');
    raw.destroy();

    raw = await rawTo(h.socks);
    assert.deepEqual([...await greet(raw, [1])], [5, 255], 'gssapi-only is refused');
    assert.equal((await raw.readUntilClose()).length, 0, 'then the socket closes');
    raw.destroy();

    raw = await rawTo(h.socks);
    raw.write(Buffer.from([6, 1, 0]));
    assert.equal((await raw.readUntilClose()).length, 0, 'bad version gets silence');
    raw.destroy();
    const bad = lastEvent(h.events, (e) => e.malformed === true);
    assert.ok(bad, 'bad version leaves a malformed event');
  });
});

test('SOCKS5 CONNECT ipv4: staged failure codes rotate 5 -> 4 -> 3, event is rich', async () => {
  await withServer(async (h) => {
    const target = [10, 0, 0, 5];
    const reps = [];
    for (let i = 0; i < 3; i++) {
      const raw = await rawTo(h.socks);
      await greet(raw, [0]);
      raw.write(reqIpv4(1, '10.0.0.5', 22));
      const reply = await raw.readExactly(10);
      reps.push(reply[1]);
      assert.deepEqual([...reply], [5, reply[1], 0, 1, 0, 0, 0, 0, 0, 0]);
      assert.notEqual(reply[1], 0, 'never a success REP');
      assert.equal((await raw.readUntilClose()).length, 0);
      raw.destroy();
      void target;
    }
    assert.deepEqual(reps, [5, 4, 3]);
    const evs = h.events.filter((e) => e.via === 'socks5' && e.targetHost === '10.0.0.5');
    assert.equal(evs.length, 3);
    assert.deepEqual(evs.map((e) => e.repeat), [0, 1, 2]);
    const [first] = evs;
    assert.equal(first.proto, 'proxy');
    assert.equal(first.listenerPort, h.socks);
    assert.equal(first.targetPort, 22);
    assert.equal(first.targetIp, '10.0.0.5');
    assert.equal(first.atyp, 'ipv4');
    assert.equal(first.cmd, 'connect');
    assert.equal(first.reply, 'rep:5');
    assert.equal(first.rep, 5);
    assert.equal(first.targetScope, 'private');
    assert.equal(first.targetClass, 'ssh');
    assert.equal(first.authOffered, false);
    assert.deepEqual(first.techniques, ['Open proxy probing']);
    assert.equal(typeof first.stageMs.greet, 'number');
    assert.equal(typeof first.stageMs.req, 'number');
    assert.equal(typeof first.stageMs.stall, 'number');
    assert.ok(first.bytesIn >= 13);
    assert.equal(first.sid, h.world.hex(8, 'sid', '127.0.0.1'));
    assert.equal(first.ip, '127.0.0.1');
  });
});

test('SOCKS5 address forms and target scopes are classified from strings only', async () => {
  await withServer(async (h) => {
    const cases = [
      { send: () => reqDomain(1, 'Example.TEST.', 443), host: 'Example.TEST.', port: 443, atyp: 'domain', scope: 'public', cls: 'web' },
      { send: () => reqIpv6(1, [0, 0, 0, 0, 0, 0, 0, 1], 6379), host: '::1', port: 6379, atyp: 'ipv6', scope: 'loopback', cls: 'redis' },
      { send: () => reqIpv6(1, [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 27017), host: '2001:db8::1', port: 27017, atyp: 'ipv6', scope: 'public', cls: 'mongo' },
      { send: () => reqDomain(1, 'db', 3306), host: 'db', port: 3306, atyp: 'domain', scope: 'private', cls: 'db' },
      { send: () => reqIpv4(1, '169.254.169.254', 80), host: '169.254.169.254', port: 80, atyp: 'ipv4', scope: 'linklocal', cls: 'web' },
      { send: () => reqIpv4(1, '127.0.0.1', 25), host: '127.0.0.1', port: 25, atyp: 'ipv4', scope: 'loopback', cls: 'smtp' },
      { send: () => reqDomain(1, 'files.internal', 445), host: 'files.internal', port: 445, atyp: 'domain', scope: 'private', cls: 'smb' },
      { send: () => reqDomain(1, 'localhost', 5432), host: 'localhost', port: 5432, atyp: 'domain', scope: 'loopback', cls: 'db' },
    ];
    for (const c of cases) {
      const raw = await rawTo(h.socks);
      await greet(raw, [0]);
      raw.write(c.send());
      const reply = await raw.readExactly(10);
      assert.equal(reply[1], 5, `${c.host} first try is refused`);
      await raw.readUntilClose();
      raw.destroy();
      const ev = lastEvent(h.events, (e) => e.targetHost === c.host);
      assert.ok(ev, `event for ${c.host}`);
      assert.equal(ev.targetPort, c.port);
      assert.equal(ev.atyp, c.atyp, c.host);
      assert.equal(ev.targetScope, c.scope, c.host);
      assert.equal(ev.targetClass, c.cls, c.host);
    }
  });
});

test('SOCKS5 BIND and UDP associate get REP=7 after logging', async () => {
  await withServer(async (h) => {
    let raw = await rawTo(h.socks);
    await greet(raw, [0]);
    raw.write(reqIpv4(2, '127.0.0.1', 1234));
    assert.deepEqual([...await raw.readExactly(10)], [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
    await raw.readUntilClose(); raw.destroy();
    let ev = lastEvent(h.events, (e) => e.cmd === 'bind');
    assert.ok(ev && ev.via === 'socks5' && ev.reply === 'rep:7');

    raw = await rawTo(h.socks);
    await greet(raw, [0]);
    raw.write(reqDomain(3, 'dns.example', 53));
    assert.deepEqual([...await raw.readExactly(10)], [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
    await raw.readUntilClose(); raw.destroy();
    ev = lastEvent(h.events, (e) => e.cmd === 'udp-associate');
    assert.ok(ev && ev.targetClass === 'dns' && ev.targetScope === 'public');
  });
});

test('SOCKS5 user/pass credentials are captured as marks only', async () => {
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    assert.deepEqual([...await greet(raw, [2])], [5, 2]);
    const user = Buffer.from('alice'), pass = Buffer.from('wonderland-pw');
    raw.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
    assert.deepEqual([...await raw.readExactly(2)], [1, 0]);
    raw.write(reqDomain(1, 'vault.example', 443));
    const reply = await raw.readExactly(10);
    assert.equal(reply[1], 5);
    await raw.readUntilClose(); raw.destroy();
    const ev = lastEvent(h.events, (e) => e.via === 'socks5-auth');
    assert.ok(ev);
    assert.equal(ev.authOffered, true);
    assert.equal(ev.authScheme, 'userpass');
    assert.equal(ev.user, 'alice');
    assert.equal(ev.passMark, markOf(h.world, 'wonderland-pw'));
    assert.equal(ev.credMark, markOf(h.world, 'wonderland-pw'));
    assert.ok(!JSON.stringify(ev).includes('wonderland-pw'), 'plaintext password must not reach the event');
    assert.ok(!JSON.stringify(h.captures).includes('wonderland-pw'), 'nor the capture entry');
    assert.equal(ev.targetHost, 'vault.example');
  });
});

test('SOCKS5 unknown ATYP is malformed-only, closed without a reply', async () => {
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    await greet(raw, [0]);
    raw.write(Buffer.from([5, 1, 0, 9, 1, 2, 3, 4, 0, 80]));
    assert.equal((await raw.readUntilClose()).length, 0);
    raw.destroy();
    assert.ok(lastEvent(h.events, (e) => e.malformed === true && e.malformedReason === 'unknown-atyp'));
  });
});

test('SOCKS4 and SOCKS4a: 91 then 92, userid and sentinel ip logged', async () => {
  await withServer(async (h) => {
    let raw = await rawTo(h.socks);
    raw.write(await socks4Bytes(1, 445, '192.168.1.9', 'bob'));
    assert.deepEqual([...await raw.readExactly(8)], [0, 91, 0, 0, 0, 0, 0, 0]);
    await raw.readUntilClose(); raw.destroy();
    let ev = lastEvent(h.events, (e) => e.via === 'socks4');
    assert.ok(ev);
    assert.equal(ev.targetHost, '192.168.1.9');
    assert.equal(ev.targetIp, '192.168.1.9');
    assert.equal(ev.targetScope, 'private');
    assert.equal(ev.targetClass, 'smb');
    assert.equal(ev.userid, 'bob');
    assert.equal(ev.reply, '91');
    assert.equal(ev.repeat, 0);

    raw = await rawTo(h.socks);
    raw.write(await socks4Bytes(1, 445, '192.168.1.9', 'bob'));
    assert.deepEqual([...await raw.readExactly(8)], [0, 92, 0, 0, 0, 0, 0, 0], 'repeat rotates to 92');
    await raw.readUntilClose(); raw.destroy();
    ev = lastEvent(h.events, (e) => e.via === 'socks4' && e.repeat === 1);
    assert.ok(ev && ev.reply === '92');

    raw = await rawTo(h.socks);
    raw.write(await socks4Bytes(1, 25, '0.0.0.1', 'carol', 'mail.internal'));
    assert.deepEqual([...await raw.readExactly(8)], [0, 91, 0, 0, 0, 0, 0, 0]);
    await raw.readUntilClose(); raw.destroy();
    ev = lastEvent(h.events, (e) => e.via === 'socks4a');
    assert.ok(ev);
    assert.equal(ev.targetHost, 'mail.internal');
    assert.equal(ev.targetIpRaw, '0.0.0.1');
    assert.equal(ev.targetScope, 'private');
    assert.equal(ev.targetClass, 'smtp');
    assert.equal(ev.userid, 'carol');

    raw = await rawTo(h.socks);
    raw.write(await socks4Bytes(2, 1080, '10.0.0.2', ''));
    assert.equal((await raw.readUntilClose()).length, 0, 'SOCKS4 BIND closes silently');
    raw.destroy();
    ev = lastEvent(h.events, (e) => e.via === 'socks4' && e.cmd === 'bind');
    assert.ok(ev, 'BIND is still logged');
  });
});

test('pipelined greeting+request+payload in one write is parsed and payload discarded', async () => {
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    const payload = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x2a, 1, 2, 3, 4, 5]);
    raw.write(Buffer.concat([Buffer.from([5, 1, 0]), reqDomain(1, 'pipe.example', 443), payload]));
    assert.deepEqual([...await raw.readExactly(2)], [5, 0]);
    const reply = await raw.readExactly(10);
    assert.equal(reply[1], 5);
    await raw.readUntilClose(); raw.destroy();
    const ev = lastEvent(h.events, (e) => e.targetHost === 'pipe.example');
    assert.ok(ev);
    assert.ok(ev.bytesIn >= 3 + 19 + payload.length, `payload bytes counted, got ${ev.bytesIn}`);
  });
});

test('HTTP CONNECT without auth challenge fails 502 with exact length; ipv6 authority works', async () => {
  await withServer(async (h) => {
    const text = await httpExchange(h.http,
      'CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nUser-Agent: decoy-test\r\nProxy-Connection: keep-alive\r\n\r\n');
    const { statusLine, headers } = httpHead(text);
    assert.match(statusLine, /^HTTP\/1\.1 502 Bad Gateway\r?$/);
    assert.ok(!text.startsWith('HTTP/1.1 200'), 'never an established tunnel');
    assert.equal(headers.connection, 'close');
    assert.equal(Number(headers['content-length']), Buffer.byteLength(text.split('\r\n\r\n')[1] || ''));
    assert.ok(headers.date, 'Date header present');
    assert.ok(!('via' in headers) && !('x-cache' in headers));
    const ev = lastEvent(h.events, (e) => e.via === 'http-connect' && e.targetHost === 'example.test');
    assert.ok(ev);
    assert.equal(ev.cmd, 'connect');
    assert.equal(ev.targetPort, 443);
    assert.equal(ev.atyp, 'domain');
    assert.equal(ev.reply, '502');
    assert.equal(ev.status, 502);
    assert.equal(ev.targetScope, 'public');
    assert.equal(ev.targetClass, 'web');
    assert.equal(ev.authOffered, false);
    assert.equal(ev.listenerPort, h.http);

    const text6 = await httpExchange(h.http, 'CONNECT [::1]:22 HTTP/1.1\r\nHost: [::1]:22\r\n\r\n');
    assert.match(httpHead(text6).statusLine, /^HTTP\/1\.1 502 /);
    const ev6 = lastEvent(h.events, (e) => e.via === 'http-connect' && e.targetHost === '::1');
    assert.ok(ev6 && ev6.atyp === 'ipv6' && ev6.targetScope === 'loopback' && ev6.targetClass === 'ssh');
  }, { challenge: false });
});

test('HTTP auth-challenge variant: 407, then Basic retry is captured and denied 403', async () => {
  await withServer(async (h) => {
    const first = await httpExchange(h.http, 'CONNECT secret.example:22 HTTP/1.1\r\nHost: secret.example:22\r\n\r\n');
    const head1 = httpHead(first);
    assert.match(head1.statusLine, /^HTTP\/1\.1 407 Proxy Authentication Required\r?$/);
    assert.equal(head1.headers['proxy-authenticate'], 'Basic realm="tarnwick.localhost"');
    assert.equal(head1.headers['proxy-connection'], 'close');
    assert.equal(head1.headers.connection, 'close');

    const basic = Buffer.from('dave:s3cr3t-proxy-pw').toString('base64');
    const second = await httpExchange(h.http,
      `CONNECT secret.example:22 HTTP/1.1\r\nHost: secret.example:22\r\nProxy-Authorization: Basic ${basic}\r\n\r\n`);
    const head2 = httpHead(second);
    assert.match(head2.statusLine, /^HTTP\/1\.1 403 Forbidden\r?$/);
    const evs = h.events.filter((e) => e.via === 'http-connect' && e.targetHost === 'secret.example');
    assert.equal(evs.length, 2);
    assert.equal(evs[0].reply, '407');
    assert.equal(evs[0].authOffered, false);
    assert.equal(evs[1].reply, '403');
    assert.equal(evs[1].authOffered, true);
    assert.equal(evs[1].authScheme, 'basic');
    assert.equal(evs[1].user, 'dave');
    assert.equal(evs[1].passMark, markOf(h.world, 's3cr3t-proxy-pw'));
    assert.equal(evs[1].credMark, markOf(h.world, 's3cr3t-proxy-pw'));
    assert.ok(!JSON.stringify(evs[1]).includes('s3cr3t-proxy-pw'));
    assert.ok(!JSON.stringify(h.captures).includes('s3cr3t-proxy-pw'));

    const digest = await httpExchange(h.http,
      'CONNECT other.example:443 HTTP/1.1\r\nHost: other.example:443\r\nProxy-Authorization: Digest username="erin", response="abc123"\r\n\r\n');
    assert.match(httpHead(digest).statusLine, /^HTTP\/1\.1 407 /);
    const evd = lastEvent(h.events, (e) => e.targetHost === 'other.example');
    assert.ok(evd && evd.authOffered === true && evd.authScheme === 'digest');
    assert.ok(!JSON.stringify(evd).includes('abc123'), 'digest material is marked, not logged raw');
  }, { challenge: true });
});

test('HTTP absolute-form is proxy probing (502), relative-form is a quiet 404', async () => {
  await withServer(async (h) => {
    const abs = await httpExchange(h.http, 'GET http://example.org/some/path?q=1 HTTP/1.1\r\nHost: example.org\r\n\r\n');
    assert.match(httpHead(abs).statusLine, /^HTTP\/1\.1 502 /);
    let ev = lastEvent(h.events, (e) => e.via === 'http-proxy' && e.targetHost === 'example.org');
    assert.ok(ev);
    assert.equal(ev.method, 'GET');
    assert.equal(ev.targetPort, 80);
    assert.equal(ev.path, '/some/path');
    assert.deepEqual(ev.techniques, ['Open proxy probing']);

    const absPriv = await httpExchange(h.http, 'POST https://10.1.2.3:8443/x HTTP/1.1\r\nHost: 10.1.2.3:8443\r\nContent-Length: 0\r\n\r\n');
    assert.match(httpHead(absPriv).statusLine, /^HTTP\/1\.1 502 /);
    ev = lastEvent(h.events, (e) => e.targetHost === '10.1.2.3');
    assert.ok(ev && ev.targetScope === 'private' && ev.targetPort === 8443);

    const rel = await httpExchange(h.http, 'GET / HTTP/1.1\r\nHost: www.example\r\n\r\n');
    assert.match(httpHead(rel).statusLine, /^HTTP\/1\.1 404 /);
    ev = lastEvent(h.events, (e) => e.status === 404);
    assert.ok(ev && ev.via === 'http-proxy');
    assert.ok(!ev.techniques || !ev.techniques.includes('Open proxy probing'));
  }, { challenge: false });
});

test('loopback canary: SOCKS and HTTP targets naming the canary receive nothing', async () => {
  let canaryConns = 0, canaryBytes = 0;
  const canary = net.createServer((socket) => {
    canaryConns++;
    socket.on('data', (c) => { canaryBytes += c.length; });
    socket.on('error', () => {});
  });
  await new Promise((resolve, reject) => { canary.once('error', reject); canary.listen(0, '127.0.0.1', resolve); });
  const canaryPort = canary.address().port;
  try {
    await withServer(async (h) => {
      // SOCKS5 by IPv4 literal.
      let raw = await rawTo(h.socks);
      await greet(raw, [0]);
      raw.write(reqIpv4(1, '127.0.0.1', canaryPort));
      let reply = await raw.readExactly(10);
      assert.equal(reply[1], 5, 'loopback SOCKS target is refused, not reached');
      await raw.readUntilClose(); raw.destroy();

      // SOCKS5 by domain name.
      raw = await rawTo(h.socks);
      await greet(raw, [0]);
      raw.write(reqDomain(1, 'localhost', canaryPort));
      reply = await raw.readExactly(10);
      assert.equal(reply[1], 5);
      await raw.readUntilClose(); raw.destroy();

      // SOCKS4.
      raw = await rawTo(h.socks);
      raw.write(await socks4Bytes(1, canaryPort, '127.0.0.1', 'probe'));
      const reply4 = await raw.readExactly(8);
      assert.ok(reply4[1] === 91 || reply4[1] === 92, `SOCKS4 canary reply ${reply4[1]} is a failure`);
      await raw.readUntilClose(); raw.destroy();

      // HTTP CONNECT (407 or 502 depending on the per-sid variant — never 200).
      const conn = await httpExchange(h.http, `CONNECT 127.0.0.1:${canaryPort} HTTP/1.1\r\nHost: 127.0.0.1:${canaryPort}\r\n\r\n`);
      assert.match(httpHead(conn).statusLine, /^HTTP\/1\.1 (407|502) /);

      // HTTP absolute-form GET.
      const abs = await httpExchange(h.http, `GET http://127.0.0.1:${canaryPort}/ HTTP/1.1\r\nHost: 127.0.0.1:${canaryPort}\r\n\r\n`);
      assert.match(httpHead(abs).statusLine, /^HTTP\/1\.1 (407|502) /);

      await sleep(75);
      assert.equal(canaryConns, 0, 'canary received no connections');
      assert.equal(canaryBytes, 0, 'canary received no bytes');
      const ev = lastEvent(h.events, (e) => e.targetHost === '127.0.0.1' && e.targetPort === canaryPort);
      assert.ok(ev && ev.targetScope === 'loopback', 'canary targeting is itself the intel');
    });
  } finally {
    canary.closeAllConnections?.();
    await new Promise((r) => canary.close(() => r()));
  }
});

test('truncated SOCKS greeting and HTTP header overflow are malformed-only', async () => {
  await withServer(async (h) => {
    let raw = await rawTo(h.socks);
    raw.write(Buffer.from([5, 2, 0])); // promises two methods, sends one
    raw.end();
    await sleep(100);
    raw.destroy();
    assert.ok(lastEvent(h.events, (e) => e.malformed === true), 'truncated greeting logged');

    raw = await rawTo(h.http);
    raw.socket.on('error', () => {});
    try { raw.write(`GET / HTTP/1.1\r\nX-Pad: ${'a'.repeat(20000)}`); } catch { /* server may close first */ }
    const out = await raw.readUntilClose().catch(() => Buffer.alloc(0));
    assert.equal(out.length, 0, 'header overflow gets no reply bytes');
    raw.destroy();
    assert.ok(lastEvent(h.events, (e) => e.malformed === true && e.malformedReason === 'header-overflow'));
  });
});

test('staged stall scales with cfg.delayMs (and is recorded in stageMs)', async () => {
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    await greet(raw, [0]);
    const t0 = Date.now();
    raw.write(reqIpv4(1, '8.8.8.8', 53));
    const reply = await raw.readExactly(10);
    const elapsed = Date.now() - t0;
    assert.equal(reply[1], 5);
    await raw.readUntilClose(); raw.destroy();
    assert.ok(elapsed >= 700, `first-try stall at delayMs=250 should be ~0.8s+, took ${elapsed}ms`);
    assert.ok(elapsed < 4000, `stall must stay bounded, took ${elapsed}ms`);
    const ev = lastEvent(h.events, (e) => e.targetHost === '8.8.8.8');
    assert.ok(ev);
    assert.ok(ev.stageMs.stall >= 800, `planned stall recorded, got ${ev.stageMs.stall}`);
    assert.ok(ev.stageMs.stall <= 2500);
    assert.equal(ev.targetClass, 'dns');
    assert.equal(ev.targetScope, 'public');
  }, { delayMs: 250 });
});

test('a ctx tarpit delay hook is used for the stall when provided', async () => {
  const calls = [];
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    await greet(raw, [0]);
    const t0 = Date.now();
    raw.write(reqIpv4(1, '8.8.4.4', 53));
    const reply = await raw.readExactly(10);
    assert.equal(reply[1], 5);
    await raw.readUntilClose(); raw.destroy();
    assert.ok(Date.now() - t0 < 1500, 'tarpit hook answered promptly');
    assert.ok(calls.length >= 1, 'tarpit delay hook was invoked');
  }, { delayMs: 250, tarpit: { delay: async (label) => { calls.push(label); } } });
});

test('SOCKS5 greeting+auth+request pipelined across writes still parses in order', async () => {
  await withServer(async (h) => {
    const raw = await rawTo(h.socks);
    raw.write(Buffer.from([5, 1, 2]));
    assert.deepEqual([...await raw.readExactly(2)], [5, 2]);
    const user = Buffer.from('bob'), pass = Buffer.from('builder');
    raw.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass, reqIpv4(1, '203.0.113.9', 6379)]));
    assert.deepEqual([...await raw.readExactly(2)], [1, 0]);
    const reply = await raw.readExactly(10);
    assert.equal(reply[1], 5);
    await raw.readUntilClose(); raw.destroy();
    const ev = lastEvent(h.events, (e) => e.via === 'socks5-auth' && e.targetHost === '203.0.113.9');
    assert.ok(ev && ev.user === 'bob' && ev.targetClass === 'redis');
    assert.ok(!JSON.stringify(ev).includes('builder'));
  });
});
