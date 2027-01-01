import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import pop3, { decoyPw } from '../src/net/pop3.js';

const SECRET = 'test-secret-test-secret-test-secret';
let ctx, world, events, close, port;

function readerFor(sock) {
  const r = { sock, lines: [], buf: '', waiters: [] };
  sock.on('data', (d) => {
    r.buf += d.toString('utf8');
    let i;
    while ((i = r.buf.indexOf('\n')) >= 0) {
      r.lines.push(r.buf.slice(0, i).replace(/\r$/, ''));
      r.buf = r.buf.slice(i + 1);
    }
    while (r.waiters.length && r.lines.length) r.waiters.shift()(r.lines.shift());
  });
  r.line = () => {
    if (r.lines.length) return Promise.resolve(r.lines.shift());
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('timeout waiting for POP3 line')), 8000);
      r.waiters.push((v) => { clearTimeout(to); resolve(v); });
    });
  };
  r.cmd = async (s) => { sock.write(`${s}\r\n`); return r.line(); };
  r.multi = async (s) => {
    const first = await r.cmd(s);
    if (!first.startsWith('+OK')) return { first, lines: [] };
    const lines = [];
    for (;;) { const l = await r.line(); if (l === '.') break; lines.push(l); }
    return { first, lines };
  };
  return r;
}
async function connectClient(p) {
  const sock = connect(p, '127.0.0.1');
  const c = readerFor(sock);
  c.closed = new Promise((r) => sock.once('close', r));
  c.destroy = () => { try { sock.destroy(); } catch { /* ignore */ } };
  c.greeting = await c.line();
  return c;
}
const eof = async (c) => {
  await Promise.race([c.closed, new Promise((_, rej) => setTimeout(() => rej(new Error('expected EOF')), 5000))]);
};
function validLogin(w = world, n = 7) {
  const login = w.member('mail', n, 'mail', 'user', n).login;
  return { login, pw: decoyPw(w, login), box: n };
}
async function loginAs(c, login, pw) {
  assert.match(await c.cmd(`USER ${login}`), /^\+OK/);
  return c.cmd(`PASS ${pw}`);
}
const lastEvent = (pred) => [...events].reverse().find(pred);
const unstuff = (lines) => Buffer.from(lines.map((l) => (l.startsWith('.') ? l.slice(1) : l)).join('\r\n') + '\r\n', 'utf8');

function makeCtx(extraCfg = {}) {
  const cfg = loadConfig({ TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1', TRAP_RATE: '10000', TRAP_BURST: '100000', ...extraCfg });
  const w = makeWorld(makeSeed(SECRET), cfg);
  const evs = [];
  return {
    cfg, world: w, events: evs,
    ctx: { cfg, world: w, censor: makeCensor(w), events: { emit: (e) => evs.push(e) }, port: 0, host: '127.0.0.1' },
  };
}

before(async () => {
  const m = makeCtx();
  world = m.world;
  events = m.events;
  ctx = m.ctx;
  close = await pop3.start(ctx);
  port = close.port;
});
after(async () => { await close(); });

test('descriptor shape and ephemeral bind', () => {
  assert.equal(pop3.name, 'pop3');
  assert.equal(pop3.defaultPort, 110);
  assert.equal(pop3.transport, 'tcp');
  assert.equal(typeof pop3.start, 'function');
  assert.equal(typeof close, 'function');
  assert.ok(Number.isInteger(port) && port > 0);
});

test('greeting is Dovecot-style with an APOP challenge on our host', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.match(c.greeting, /^\+OK \[<[0-9a-f]+@mail\.example\.test>\] Dovecot ready\.$/);
  const ev = lastEvent((e) => e.method === 'CONNECT' && e.proto === 'pop3');
  assert.ok(ev && ev.status === 200 && ev.host === 'mail' && ev.path === '/');
});

test('CAPA in auth state advertises only implemented capabilities', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  const { first, lines } = await c.multi('CAPA');
  assert.match(first, /^\+OK Capability list follows$/);
  for (const want of ['TOP', 'USER', 'SASL PLAIN LOGIN', 'EXPIRE NEVER', 'UIDL']) assert.ok(lines.includes(want), want);
  assert.ok(lines.some((l) => /^IMPLEMENTATION Dovecot \d+\.\d+\.\d+$/.test(l)));
  assert.ok(!lines.includes('STLS'), 'no TLS material supplied: STLS must not be advertised');
  assert.match(await c.cmd('STLS'), /^-ERR \[UNAVAILABLE\] TLS not available\.$/);
});

test('transaction commands before login and unknown commands are refused', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await c.cmd('STAT'), '-ERR Authentication failed.');
  assert.equal(await c.cmd('NOOP'), '-ERR Authentication failed.');
  assert.equal(await c.cmd('XYZZY'), '-ERR Unknown command.');
  assert.equal(await c.cmd('RETR 1'), '-ERR Authentication failed.');
});

test('bad PASS: uniform verdict text, hidden passMark, unknown login indistinguishable', async (t) => {
  const { login } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.match(await c.cmd(`USER ${login}`), /^\+OK/);
  assert.equal(await c.cmd('PASS wrongpass1'), '-ERR [AUTH] Authentication failed.');
  const ev = lastEvent((e) => e.method === 'PASS');
  assert.equal(ev.authOk, false);
  assert.equal(ev.user, login);
  assert.match(ev.passMark, /^\[hidden:[0-9a-f]+\]$/);
  assert.ok(!JSON.stringify(ev).includes('wrongpass1'), 'raw password must not appear in the event');
  assert.equal(ev.status, 500);

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  assert.equal(await c2.cmd('PASS whatever'), '-ERR [AUTH] Authentication failed.');
  assert.match(await c2.cmd('USER nosuchuser99'), /^\+OK/);
  assert.equal(await c2.cmd('PASS whatever'), '-ERR [AUTH] Authentication failed.');
});

test('three failed auth attempts close the session', async (t) => {
  const { login } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  for (let i = 0; i < 3; i++) {
    assert.match(await c.cmd(`USER ${login}`), /^\+OK/);
    assert.equal(await c.cmd(`PASS bad${i}`), '-ERR [AUTH] Authentication failed.');
  }
  await eof(c);
});

test('decoy password logs in; STAT equals sum of LIST; UIDL stable and unique', async (t) => {
  const { login, pw, box } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, pw), '+OK Logged in.');
  const loginEv = lastEvent((e) => e.method === 'PASS' && e.authOk);
  assert.equal(loginEv.path, `/mailbox/${box}`);
  assert.equal(loginEv.auth, undefined, 'decoy acceptance is not a token session link');

  const list = await c.multi('LIST');
  const entries = list.lines.map((l) => l.split(' ').map(Number));
  assert.ok(entries.length > 0);
  entries.forEach(([n, size], idx) => { assert.equal(n, idx + 1); assert.ok(size > 0); });
  const sum = entries.reduce((a, [, s]) => a + s, 0);
  assert.equal(await c.cmd('STAT'), `+OK ${entries.length} ${sum}`);
  assert.equal(await c.cmd('LIST 1'), `+OK 1 ${entries[0][1]}`);

  const uidl = await c.multi('UIDL');
  assert.equal(uidl.lines.length, entries.length);
  const ids = uidl.lines.map((l) => l.split(' ')[1]);
  assert.ok(ids.every((id) => /^[0-9a-f]{16}$/.test(id)));
  assert.equal(new Set(ids).size, ids.length);
  assert.match(await c.cmd('UIDL 1'), new RegExp(`^\\+OK 1 ${ids[0]}$`));
  const statEv = lastEvent((e) => e.method === 'STAT');
  assert.equal(statEv.path, `/mailbox/${box}`);

  // Same mailbox from a fresh login: identical numbering, sizes and UIDLs.
  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  assert.equal(await loginAs(c2, login, pw), '+OK Logged in.');
  assert.equal(await c2.cmd('STAT'), `+OK ${entries.length} ${sum}`);
  const uidl2 = await c2.multi('UIDL');
  assert.deepEqual(uidl2.lines, uidl.lines);
});

test('RETR and TOP: headers, dot-stuffing, octet counts, read events', async (t) => {
  const { login, pw } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, pw), '+OK Logged in.');

  const retr = await c.multi('RETR 1');
  const m = /^\+OK (\d+) octets$/.exec(retr.first);
  assert.ok(m, retr.first);
  const octets = Number(m[1]);
  for (const h of ['From: ', 'To: ', 'Subject: ', 'Date: ', 'Message-ID: <']) {
    assert.ok(retr.lines.some((l) => l.startsWith(h)), h);
  }
  assert.ok(retr.lines.some((l) => l.includes('@mail.example.test>')));
  assert.ok(retr.lines.every((l) => l !== '.'));
  assert.equal(unstuff(retr.lines).length, octets, 'unstuffed payload must match the claimed octet count');
  const ev = lastEvent((e) => e.method === 'RETR' && e.msg === 1);
  assert.equal(ev.status, 200);
  assert.equal(ev.path, '/msg/1');
  assert.equal(ev.octets, octets);
  assert.equal(ev.user, login);

  // Shared-store bodies carry no leading-dot lines; dot-stuffing is a pure
  // transport encoding, so every RETR must round-trip to its octet count.
  for (let n = 2; n <= 15; n++) {
    const r = await c.multi(`RETR ${n}`);
    assert.equal(unstuff(r.lines).length, Number(/^\+OK (\d+) octets$/.exec(r.first)[1]), `RETR ${n} octet count`);
  }

  const top0 = await c.multi('TOP 1 0');
  assert.ok(top0.lines.some((l) => l.startsWith('Subject: ')));
  assert.ok(!top0.lines.some((l) => l === 'Regards,'));
  const top1 = await c.multi('TOP 1 1');
  const blank = top1.lines.indexOf('');
  assert.ok(blank >= 0);
  assert.match(top1.lines[blank + 1], /^(Hello,|Good morning,|Hi .+,$)/);
  assert.equal(await c.cmd('RETR 999999'), '-ERR No such message');
});

test('DELE is session-local, RSET clears tombstones, QUIT does not commit', async (t) => {
  const { login, pw } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, pw), '+OK Logged in.');
  const before = (await c.cmd('STAT')).split(' ').map(Number); // ['+OK', count, sum] -> NaN, count, sum
  assert.match(await c.cmd('DELE 1'), /^\+OK message 1 deleted$/);
  const afterDel = (await c.cmd('STAT')).split(' ').map(Number);
  assert.equal(afterDel[1], before[1] - 1);
  assert.equal(await c.cmd('RETR 1'), '-ERR No such message');
  assert.equal(await c.cmd('LIST 1'), '-ERR No such message');
  assert.equal(await c.cmd('DELE 1'), '-ERR No such message');
  assert.equal(await c.cmd('RSET'), '+OK');
  assert.equal((await c.cmd('STAT')).split(' ')[1], String(before[1]));
  assert.match((await c.multi('RETR 1')).first, /^\+OK \d+ octets$/);
  assert.equal(await c.cmd('DELE 1'), '+OK message 1 deleted');
  assert.equal(await c.cmd('QUIT'), '+OK Goodbye.');
  await eof(c);

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  assert.equal(await loginAs(c2, login, pw), '+OK Logged in.');
  assert.equal((await c2.cmd('STAT')).split(' ')[1], String(before[1]), 'DELE must not persist across sessions');
});

test('NOOP and unknown command in transaction state', async (t) => {
  const { login, pw } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, pw), '+OK Logged in.');
  assert.equal(await c.cmd('NOOP'), '+OK');
  assert.equal(await c.cmd('FROBNICATE 3'), '-ERR Unknown command.');
  assert.equal(await c.cmd('QUIT'), '+OK Goodbye.');
  await eof(c);
});

test('APOP accepts the md5 of challenge+decoy and rejects a bad digest', async (t) => {
  const { login, pw } = validLogin();
  const c = await connectClient(port);
  t.after(() => c.destroy());
  const challenge = /(<[^>]+>)/.exec(c.greeting)[1];
  const digest = createHash('md5').update(challenge + pw).digest('hex');
  assert.equal(await c.cmd(`APOP ${login} ${digest}`), '+OK Logged in.');
  assert.match(await c.cmd('STAT'), /^\+OK \d+ \d+$/);
  const ev = lastEvent((e) => e.method === 'APOP' && e.authOk);
  assert.ok(ev && ev.user === login);
  assert.ok(!JSON.stringify(ev).includes(pw));

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  assert.equal(await c2.cmd(`APOP ${login} ${'0'.repeat(32)}`), '-ERR [AUTH] Authentication failed.');
});

test('AUTH PLAIN (initial and continuation) and AUTH LOGIN', async (t) => {
  const { login, pw } = validLogin();
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  const plain = `\0${login}\0${pw}`;

  const c1 = await connectClient(port);
  t.after(() => c1.destroy());
  assert.equal(await c1.cmd(`AUTH PLAIN ${b64(plain)}`), '+OK Logged in.');

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  assert.match(await c2.cmd('AUTH PLAIN'), /^334 /);
  assert.equal(await c2.cmd(b64(plain)), '+OK Logged in.');

  const c3 = await connectClient(port);
  t.after(() => c3.destroy());
  assert.equal(await c3.cmd('AUTH LOGIN'), '334 VXNlcm5hbWU6');
  assert.equal(await c3.cmd(b64(login)), '334 UGFzc3dvcmQ6');
  assert.equal(await c3.cmd(b64(pw)), '+OK Logged in.');
  assert.ok(lastEvent((e) => e.method === 'AUTH' && e.authOk && e.user === login));

  const c4 = await connectClient(port);
  t.after(() => c4.destroy());
  assert.equal(await c4.cmd(`AUTH PLAIN ${b64(`\0${login}\0nope`)}`), '-ERR [AUTH] Authentication failed.');
});

test('a world token authenticates and links the session via issuer', async (t) => {
  const { login } = validLogin();
  const token = world.cred('mail', '0123abcd');
  const c = await connectClient(port);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, token), '+OK Logged in.');
  const ev = lastEvent((e) => e.method === 'PASS' && e.authOk);
  assert.equal(ev.issuer, '0123abcd');
  assert.equal(ev.auth, true);
  assert.equal(ev.passMark, token, 'our own tokens stay readable in events');
  assert.match(await c.cmd('STAT'), /^\+OK \d+ \d+$/);
});

test('overlong line is refused and the session ends', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.sock.write(`${'X'.repeat(9000)}\r\n`);
  assert.equal(await c.line(), '-ERR Line too long');
  await eof(c);
});

test('compact world: mailbag-backed mailbox stays coherent', async (t) => {
  const m = makeCtx({ TRAP_COMPACT: '1' });
  const close2 = await pop3.start(m.ctx);
  t.after(async () => { await close2(); await close2(); });
  assert.ok(close2.port > 0);
  const p2 = close2.port;
  const { login, pw } = validLogin(m.world, 1);
  const c = await connectClient(p2);
  t.after(() => c.destroy());
  assert.equal(await loginAs(c, login, pw), '+OK Logged in.');
  const list = await c.multi('LIST');
  const entries = list.lines.map((l) => l.split(' ').map(Number));
  assert.ok(entries.length > 0, 'compact mailbox must not be empty');
  const sum = entries.reduce((a, [, s]) => a + s, 0);
  assert.equal(await c.cmd('STAT'), `+OK ${entries.length} ${sum}`);
  const retr = await c.multi('RETR 1');
  assert.match(retr.first, /^\+OK \d+ octets$/);
  assert.ok(retr.lines.some((l) => l.startsWith('Message-ID: <')));
  assert.equal(unstuff(retr.lines).length, Number(/^\+OK (\d+) octets$/.exec(retr.first)[1]));
  assert.equal(await c.cmd('QUIT'), '+OK Goodbye.');
});

test('STLS upgrades with caller-supplied material and resets auth state', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'pop3-stls-'));
  t.after(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ } });
  const keyPath = join(dir, 'key.pem'), certPath = join(dir, 'cert.pem');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '2', '-subj', '/CN=mail.example.test'], { stdio: 'ignore', timeout: 30000 });
  } catch {
    t.skip('openssl unavailable');
    return;
  }
  const m = makeCtx();
  const close2 = await pop3.start({ ...m.ctx, tlsMaterial: { key: readFileSync(keyPath, 'utf8'), cert: readFileSync(certPath, 'utf8') } });
  t.after(async () => { await close2(); });
  const { login, pw } = validLogin(m.world, 7);

  const sock = connect(close2.port, '127.0.0.1');
  t.after(() => { try { sock.destroy(); } catch { /* ignore */ } });
  const plain = readerFor(sock);
  assert.match(await plain.line(), /^\+OK /);
  const capa = await plain.multi('CAPA');
  assert.ok(capa.lines.includes('STLS'), 'STLS advertised when material is present');
  assert.match(await plain.cmd(`USER ${login}`), /^\+OK/);
  assert.match(await plain.cmd('STLS'), /^\+OK Begin TLS negotiation\./);
  sock.removeAllListeners('data');
  const tlsSock = tls.connect({ socket: sock, rejectUnauthorized: false, servername: 'mail.example.test' });
  t.after(() => { try { tlsSock.destroy(); } catch { /* ignore */ } });
  await Promise.race([
    new Promise((r) => tlsSock.once('secureConnect', r)),
    new Promise((_, rej) => setTimeout(() => rej(new Error('TLS handshake timeout')), 8000)),
  ]);
  const secure = readerFor(tlsSock);
  // State reset after STLS: the pre-TLS USER is forgotten.
  assert.equal(await secure.cmd(`PASS ${pw}`), '-ERR [AUTH] Authentication failed.');
  const capa2 = await secure.multi('CAPA');
  assert.ok(!capa2.lines.includes('STLS'));
  assert.ok(capa2.lines.some((l) => l.startsWith('IMPLEMENTATION Dovecot ')));
  assert.equal(await loginAs(secure, login, pw), '+OK Logged in.');
  assert.match(await secure.cmd('STAT'), /^\+OK \d+ \d+$/);
  const ev = [...m.events].reverse().find((e) => e.method === 'PASS' && e.authOk);
  assert.equal(ev.tls, 'starttls');
});

test('closeFn is idempotent and refuses new connections afterwards', async (t) => {
  const m = makeCtx({ TRAP_EPOCH: '2026-12-20' });
  const close2 = await pop3.start(m.ctx);
  const p2 = close2.port;
  await close2();
  await close2();
  const refused = await new Promise((resolve) => {
    const s = connect(p2, '127.0.0.1');
    s.once('connect', () => { s.destroy(); resolve(false); });
    s.once('error', () => resolve(true));
  });
  assert.equal(refused, true);
});
