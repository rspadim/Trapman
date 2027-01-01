import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import telnet from '../src/net/telnet.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'telnet-test-secret-telnet-test-secret';
// Spray candidates, mirroring the module's weak-password pool. The good
// credential is found the way an attacker would: spraying the pool.
const CANDIDATES = [
  'password', 'password1', 'password123', 'admin123', 'letmein', 'changeme',
  'qwerty123', 'welcome1', 'telnet123', 'secret123', 'admin2024', '12345678',
];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what = 'condition', timeout = 4000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const v = fn();
    if (v) return v;
    await sleep(5);
  }
  throw new Error(`timeout waiting for ${what}`);
}
function countBytes(buf, needle) {
  let n = 0;
  for (let i = 0; i + needle.length <= buf.length; i++) {
    if (needle.every((b, j) => buf[i + j] === b)) { n++; i += needle.length - 1; }
  }
  return n;
}

class RawClient {
  constructor(port) {
    this.sock = connect({ port, host: '127.0.0.1' });
    this.buf = Buffer.alloc(0);
    this.closed = false;
    this.sock.on('data', (c) => { this.buf = Buffer.concat([this.buf, c]); });
    this.sock.on('error', () => {});
    this.closedP = new Promise((r) => this.sock.once('close', () => { this.closed = true; r(); }));
  }
  mark() { return this.buf.length; }
  since(m) { return this.buf.subarray(m); }
  allText() { return this.buf.toString('latin1'); }
  async waitFor(fn, { from = 0, timeout = 5000, what = 'data' } = {}) {
    const end = Date.now() + timeout;
    for (;;) {
      const slice = this.buf.subarray(from);
      if (fn(slice)) return slice;
      if (this.closed || Date.now() >= end) break;
      await sleep(5);
    }
    const slice = this.buf.subarray(from);
    if (fn(slice)) return slice;
    throw new Error(`timeout waiting for ${what}; got ${JSON.stringify(slice.toString('latin1').slice(-400))}`);
  }
  waitForText(needle, from = 0) {
    return this.waitFor((b) => b.toString('latin1').includes(needle), { from, what: JSON.stringify(needle) });
  }
  waitForBytes(bytes, from = 0) {
    const needle = Buffer.from(bytes);
    return this.waitFor((b) => b.includes(needle), { from, what: `bytes ${bytes.join(',')}` });
  }
  async waitClose(timeout = 5000) {
    let timer;
    try {
      await Promise.race([
        this.closedP,
        new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout waiting for socket close')), timeout); }),
      ]);
    } finally { clearTimeout(timer); }
  }
  send(data) { this.sock.write(data); }
  writeLine(s) { this.sock.write(`${s}\r\n`); }
  destroy() { try { this.sock.destroy(); } catch { /* gone */ } }
}

async function makeHarness(t, ctxExtra = {}, cfgEnv = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.local', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', ...cfgEnv,
  });
  const seed = makeSeed(SECRET);
  const world = makeWorld(seed, cfg);
  const events = [], clients = [];
  const ctx = {
    cfg, world, seed, censor: makeCensor(world),
    port: 0, host: '127.0.0.1',
    emit: (ev) => events.push(ev),
    ...ctxExtra,
  };
  const close = await telnet.start(ctx);
  t.after(async () => {
    for (const c of clients) c.destroy();
    await close();
  });
  return {
    cfg, seed, world, events, close, port: close.port,
    machine: world.hostName('srv'),
    async connect() {
      const c = new RawClient(close.port);
      clients.push(c);
      return c;
    },
  };
}

async function tryLogin(h, login, pass) {
  const c = await h.connect();
  await c.waitForText(' login: ');
  let m = c.mark();
  c.writeLine(login);
  await c.waitForText('Password: ', m);
  m = c.mark();
  c.writeLine(pass);
  const slice = await c.waitFor((b) => {
    const text = b.toString('latin1');
    return text.includes(`${login}@`) || text.includes('Login incorrect');
  }, { from: m, what: 'login outcome' });
  if (slice.toString('latin1').includes('Login incorrect')) {
    c.destroy();
    return { ok: false, client: c };
  }
  return { ok: true, client: c };
}

async function findGoodCred(h) {
  for (let n = 0; n < 20; n++) {
    const login = h.world.person(n).login;
    for (const pass of CANDIDATES) {
      const r = await tryLogin(h, login, pass);
      if (r.ok) return { ...r, login, pass };
    }
  }
  throw new Error('no seeded-good credential found in the spray pool');
}

const bannerLineOf = (client) => client.allText().split('\r\n').find((l) => l.includes('(Linux'));

test('descriptor shape matches the contract', () => {
  assert.equal(telnet.name, 'telnet');
  assert.equal(telnet.defaultPort, 23);
  assert.equal(telnet.transport, 'tcp');
  assert.equal(typeof telnet.start, 'function');
});

test('fixed IAC greeting, deterministic banner, login prompt', async (t) => {
  const h = await makeHarness(t);
  const c = await h.connect();
  const first = await c.waitFor((b) => b.length >= 12, { what: 'negotiation' });
  assert.deepEqual([...first.subarray(0, 12)], [255, 251, 1, 255, 251, 3, 255, 253, 0, 255, 253, 6]);
  await c.waitForText(`${h.machine} login: `);
  const banner = bannerLineOf(c);
  assert.match(banner, new RegExp(`^${h.machine.replace(/\./g, '\\.')} \\(Linux \\d+\\.\\d+\\.\\d+[^)]*\\) \\(ttyS0\\)$`));

  const c2 = await h.connect();
  await c2.waitForText(' login: ');
  assert.equal(bannerLineOf(c2), banner);
  c.destroy(); c2.destroy();
});

test('password echo is off (even pipelined), wrong pass is HMAC-marked', async (t) => {
  const h = await makeHarness(t);
  const c = await h.connect();
  await c.waitForText(' login: ');
  const m = c.mark();
  c.send('pipelineduser\r\nwrongpass\r\n'); // one packet: user and password together
  await c.waitForText('Login incorrect', m);
  const since = c.since(m);
  const text = since.toString('latin1');
  assert.ok(text.includes('pipelineduser'), 'username is echoed');
  assert.ok(!text.includes('wrongpass'), 'password is never echoed');
  const wontEcho = since.indexOf(Buffer.from([255, 252, 1]));
  const passwordAt = text.indexOf('Password: ');
  assert.ok(wontEcho >= 0 && wontEcho < passwordAt, 'WONT ECHO precedes the Password prompt');
  assert.ok(since.includes(Buffer.from([255, 251, 1])), 'WILL ECHO is restored after the attempt');

  const auth = h.events.find((e) => e.method === 'AUTH');
  assert.ok(auth, 'an AUTH event was emitted');
  assert.equal(auth.proto, 'telnet');
  assert.equal(auth.user, 'pipelineduser');
  assert.equal(auth.credOk, false);
  assert.equal(auth.status, 401);
  const expectedMark = `[hidden:${h.world.hex(10, 'censor', 'wrongpass')}]`;
  assert.equal(auth.pass, expectedMark);
  assert.equal(auth.credMark, expectedMark);
  assert.ok(!JSON.stringify(h.events).includes('wrongpass'), 'the raw password is nowhere in the events');
  c.destroy();
});

test('three failed logins close the connection', async (t) => {
  const h = await makeHarness(t);
  const c = await h.connect();
  await c.waitForText(' login: ');
  for (let i = 0; i < 3; i++) {
    const m = c.mark();
    c.writeLine('strikeuser');
    await c.waitForText('Password: ', m);
    const m2 = c.mark();
    c.writeLine('badpass');
    await c.waitForText('Login incorrect', m2);
  }
  await c.waitClose();
  const auths = h.events.filter((e) => e.method === 'AUTH' && e.user === 'strikeuser');
  assert.equal(auths.length, 3);
  assert.deepEqual(auths.map((e) => e.attempts), [1, 2, 3]);
  assert.ok(auths.every((e) => e.credOk === false));
  assert.equal(new Set(auths.map((e) => e.credMark)).size, 1);
  const summary = await until(() => h.events.find((e) => e.method === 'DISCONNECT'), 'disconnect summary');
  assert.equal(summary.outcome, 'denied');
  assert.deepEqual(summary.iacOpts.slice(0, 4), ['WILL ECHO', 'WILL SUPPRESS-GO-AHEAD', 'DO BINARY', 'DO TIMING-MARK']);
});

test('seeded-good credential reaches a fake shell with canned commands', async (t) => {
  const h = await makeHarness(t);
  const found = await findGoodCred(h);
  const { client: c, login, pass } = found;
  assert.ok(c.allText().includes(`${login}@srv:~$ `), 'the motd ends at a shell prompt');
  assert.ok(!JSON.stringify(h.events).includes(pass), 'the good password is not in the raw');
  const auth = h.events.find((e) => e.method === 'AUTH' && e.credOk);
  assert.equal(auth.user, login);
  assert.equal(auth.credMark, `[hidden:${h.world.hex(10, 'censor', pass)}]`);

  const run = async (cmd, expect) => {
    const m = c.mark();
    c.writeLine(cmd);
    const slice = await c.waitFor((b) => {
      const text = b.toString('latin1');
      return text.includes(expect) && (text.includes('~$ ') || text.includes('~/docs$ '));
    }, { from: m, what: `command ${cmd}` });
    return slice.toString('latin1');
  };

  assert.ok((await run('whoami', login)).includes(`\r\n${login}\r\n`));
  assert.ok((await run('hostname', '\r\nsrv\r\n')).includes('\r\nsrv\r\n'));
  const idOut = await run('id', 'uid=');
  assert.ok(idOut.includes(`(${login})`), 'id names the logged-in user');
  assert.ok((await run('pwd', `/home/${login}`)).includes(`/home/${login}`));
  assert.ok((await run('uname -a', 'Linux srv')).includes('Linux srv'));
  assert.ok((await run('help', 'whoami')).includes('Commands:'));
  assert.ok((await run('echo hello world', 'hello world')).includes('hello world'));
  assert.ok((await run('ls', 'notes.txt')).includes('notes.txt'));
  assert.ok((await run('cat notes.txt', `${login}:`)).includes(`${login}:`));
  await run('cd docs', '~/docs$');
  assert.ok((await run('pwd', `/home/${login}/docs`)).includes(`/home/${login}/docs`));
  await run('cd ..', ':~$');
  assert.ok((await run('unknowncmd123', 'sh: unknowncmd123: not found')).includes('not found'));
  assert.ok((await run('echo hi; whoami', 'not found')).includes('not found'));

  const m = c.mark();
  c.writeLine('exit');
  await c.waitForText('logout', m);
  await c.waitClose();

  const cmds = h.events.filter((e) => e.method === 'CMD');
  assert.equal(cmds.length, 15);
  assert.ok(cmds.some((e) => e.attemptedCmd === 'echo hi; whoami'), 'a metachar line is logged whole');
  assert.ok(cmds.some((e) => e.cmd === 'whoami'));
  const summary = await until(() => h.events.find((e) => e.method === 'DISCONNECT' && e.shellLines === 15), 'shell summary');
  assert.equal(summary.credOk, true);
  assert.equal(summary.outcome, 'ok');
});

test('same secret, same banner and same good credential after a restart', async (t) => {
  const h1 = await makeHarness(t);
  const found = await findGoodCred(h1);
  const banner1 = bannerLineOf(found.client);
  found.client.destroy();

  const h2 = await makeHarness(t);
  const r = await tryLogin(h2, found.login, found.pass);
  assert.equal(r.ok, true);
  assert.equal(bannerLineOf(r.client), banner1);
});

test('negotiation is answered once per option and NAWS gets no reply', async (t) => {
  const h = await makeHarness(t);
  const c = await h.connect();
  await c.waitForText(' login: ');

  let m = c.mark();
  c.send(Buffer.from([255, 251, 6])); // WILL TIMING-MARK -> refused once
  await c.waitForBytes([255, 252, 6], m);
  c.send(Buffer.from([255, 251, 6])); // again -> no second answer, no loop
  await sleep(150);
  assert.equal(countBytes(c.since(m), [255, 252, 6]), 1);

  m = c.mark();
  c.send(Buffer.from([255])); // IAC split across two TCP chunks
  await sleep(30);
  c.send(Buffer.from([251, 31])); // WILL WINDOW-SIZE -> DO WINDOW-SIZE
  await c.waitForBytes([255, 253, 31], m);

  m = c.mark();
  c.send(Buffer.from([255, 250, 31, 0, 80, 0, 24, 255, 240])); // SB NAWS ... SE
  await sleep(150);
  const since = c.since(m);
  assert.ok(!since.includes(Buffer.from([255, 250])), 'no subnegotiation is ever sent back');
  assert.equal(countBytes(since, [255, 253, 31]), 0, 'NAWS is not re-asked');

  m = c.mark();
  c.writeLine('iacuser'); // the session is still alive and at the login stage
  await c.waitForText('Password: ', m);
  c.destroy();
});

test('idle connections are timed out', async (t) => {
  const h = await makeHarness(t, { idleMs: 250 });
  const c = await h.connect();
  await c.waitForText(' login: ');
  await c.waitClose(4000);
  const summary = await until(() => h.events.find((e) => e.method === 'DISCONNECT'), 'disconnect summary');
  assert.equal(summary.outcome, 'timeout');
  assert.equal(summary.status, 408);
});

test('tarpit delays go through ctx.tarpit.after when provided', async (t) => {
  const delays = [];
  const h = await makeHarness(t, {
    tarpit: { after: (ms, fn) => { delays.push(ms); setTimeout(fn, 0); } },
  }, { TRAP_DELAY_MS: '250' });
  const c = await h.connect();
  await c.waitForText(' login: ');
  assert.ok(delays.some((d) => d >= 300 && d <= 900), `prompt delay within 300-900ms, got ${delays}`);

  let m = c.mark();
  c.writeLine('tarpituser');
  await c.waitForText('Password: ', m);
  m = c.mark();
  c.writeLine('wrongpass');
  await c.waitForText('Login incorrect', m);
  assert.ok(delays.some((d) => d >= 1500 && d <= 4000), `fail delay within 1500-4000ms, got ${delays}`);
  c.destroy();
});

test('start returns a close function bound to the ephemeral port', async (t) => {
  const h = await makeHarness(t);
  assert.equal(typeof h.close, 'function');
  assert.ok(Number.isInteger(h.port) && h.port > 0);
  assert.equal(h.close.port, h.port);
  const c = await h.connect();
  await c.waitForText(' login: ');
  await h.close(); // closes even with a client still attached
  await c.waitClose();
  await h.close(); // idempotent
});
