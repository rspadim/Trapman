// SMTP listener tests: raw-socket client against a fake ctx harness
// (real world/config/censor, zero tarpit delay unless a spy is injected).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import smtp from '../src/net/smtp.js';

const SECRET = 'smtp-test-secret-0123456789abcdef';
const VERSIONS = ['3.7.10', '3.8.4', '3.9.3', '3.10.0'];
// Mirrors the derived-password policy in specs/mail.md section 1.2 and the
// WEAK list inside src/net/smtp.js.
const WEAK = ['password', 'welcome', 'letmein', 'qwerty', 'changeme', 'monkey', 'dragon', 'iloveyou', 'sunshine', 'master', 'shadow', 'superman'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const decoyPw = (world, login) =>
  world.pick(WEAK, 'mailpw-w', login) + world.pick(['', '1', '2024', '2025', '!'], 'mailpw-s', login);
const b64 = (s) => Buffer.from(s, 'latin1').toString('base64');

function waitEvent(emitter, event, ms = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout waiting for ${event}`)), ms);
    emitter.once(event, (a) => { clearTimeout(timer); resolve(a); });
  });
}

class RawClient {
  constructor(socket) {
    this.socket = socket;
    this.buf = '';
    this.queue = [];
    this.waiters = [];
    this.closed = false;
    this.onData = (chunk) => {
      this.buf += chunk.toString('latin1');
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        let line = this.buf.slice(0, i);
        if (line.endsWith('\r')) line = line.slice(0, -1);
        this.buf = this.buf.slice(i + 1);
        const w = this.waiters.shift();
        if (w) { clearTimeout(w.timer); w.resolve(line); } else this.queue.push(line);
      }
    };
    this.onGone = () => {
      this.closed = true;
      while (this.waiters.length) { const w = this.waiters.shift(); clearTimeout(w.timer); w.resolve(null); }
    };
    socket.on('data', this.onData);
    socket.on('end', this.onGone);
    socket.on('close', this.onGone);
    socket.on('error', this.onGone);
  }
  readLine(ms = 5000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.closed) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const w = { resolve, timer: setTimeout(() => {
        this.waiters = this.waiters.filter((x) => x !== w);
        reject(new Error('timeout waiting for a line'));
      }, ms) };
      this.waiters.push(w);
    });
  }
  async reply() {
    const first = await this.readLine();
    if (first === null) return null;
    const lines = [first];
    while (lines[lines.length - 1].length >= 4 && lines[lines.length - 1][3] === '-') {
      const next = await this.readLine();
      if (next === null) break;
      lines.push(next);
    }
    return { code: Number(lines[0].slice(0, 3)), lines };
  }
  sendLine(line) { this.socket.write(`${line}\r\n`); }
  sendRaw(data) { this.socket.write(data); }
  async cmd(line) { this.sendLine(line); return this.reply(); }
  waitClose(ms = 5000) {
    if (this.closed) return Promise.resolve();
    return waitEvent(this.socket, 'close', ms).then(() => {});
  }
  detach() {
    this.socket.off('data', this.onData);
    this.socket.off('end', this.onGone);
    this.socket.off('close', this.onGone);
    this.socket.off('error', this.onGone);
  }
  destroy() { try { this.socket.destroy(); } catch { /* gone */ } }
}

async function startHarness(t, opts = {}) {
  const cfg = loadConfig({ TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1', TRAP_MAX_ACTIVE: '50' });
  cfg.net = { drainMs: 50, ...(opts.maxBytes ? { maxMailBytes: opts.maxBytes } : {}) };
  const world = makeWorld(makeSeed(opts.secret || SECRET), cfg);
  const events = [], captures = [], delays = [];
  const ctx = {
    cfg, world, port: 0, host: '127.0.0.1',
    emit: (ev) => events.push(ev),
    capture: (entry) => captures.push(entry),
    censor: makeCensor(world),
    sidFor: (ip) => world.hex(8, 'sid', ip),
    tarpit: { delay: async (kind) => { delays.push(kind); await sleep(1); } },
  };
  if (opts.submit) ctx.submitPort = 0;
  if (opts.captureRecord) ctx.capture = { record: (entry) => captures.push(entry) };
  const closeFn = await smtp.start(ctx);
  const clients = new Set();
  t.after(async () => {
    for (const s of clients) { try { s.destroy(); } catch { /* gone */ } }
    await closeFn();
  });
  return {
    cfg, world, events, captures, delays, closeFn, clients,
    port: closeFn.port, submitPort: closeFn.submitPort,
    domain: cfg.domain, mailHost: `mail.${cfg.domain}`,
  };
}

async function connect(h, port = h.port) {
  const socket = net.connect(port, '127.0.0.1');
  socket.on('error', () => {});
  await waitEvent(socket, 'connect');
  h.clients.add(socket);
  socket.once('close', () => h.clients.delete(socket));
  const client = new RawClient(socket);
  const greeting = await client.reply();
  return { client, greeting };
}

async function waitForEvent(h, method, status) {
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const ev = [...h.events].reverse().find((e) => e.method === method && (status === undefined || e.status === status));
    if (ev) return ev;
    await sleep(5);
  }
  assert.fail(`no event ${method}/${status} in ${JSON.stringify(h.events.map((e) => [e.method, e.status]))}`);
}

async function starttls(h, client) {
  const rep = await client.cmd('STARTTLS');
  assert.equal(rep.code, 220, JSON.stringify(rep));
  client.detach();
  const tlsSock = tls.connect({ socket: client.socket, rejectUnauthorized: false, servername: h.mailHost, minVersion: 'TLSv1.2' });
  tlsSock.on('error', () => {});
  await waitEvent(tlsSock, 'secureConnect');
  h.clients.add(tlsSock);
  tlsSock.once('close', () => h.clients.delete(tlsSock));
  return { client: new RawClient(tlsSock), tlsSock, cert: tlsSock.getPeerCertificate(true) };
}

test('descriptor, Postfix greeting, EHLO extensions and HELO', async (t) => {
  assert.equal(smtp.name, 'smtp');
  assert.equal(smtp.defaultPort, 25);
  assert.equal(smtp.transport, 'tcp');
  assert.equal(typeof smtp.start, 'function');

  const h = await startHarness(t);
  const { client, greeting } = await connect(h);
  const version = h.world.pick(VERSIONS, 'smtp-version');
  const expected = `220 ${h.mailHost} ESMTP Postfix${h.world.chance(0.5, 'smtp-debian') ? ' (Debian/GNU/Linux)' : ''} ${version}`;
  assert.deepEqual(greeting.lines, [expected]);

  const ehlo = await client.cmd('EHLO tester.example');
  assert.equal(ehlo.code, 250);
  assert.ok(ehlo.lines.every((l) => l.startsWith('250')), JSON.stringify(ehlo));
  const joined = ehlo.lines.join('\r\n');
  assert.ok(joined.includes('250-PIPELINING'));
  assert.ok(joined.includes('250-SIZE 2097152'));
  assert.ok(joined.includes('250-STARTTLS'));
  assert.ok(joined.includes('250-ENHANCEDSTATUSCODES'));
  assert.ok(ehlo.lines.at(-1).startsWith('250 '), 'final EHLO line uses a space');
  assert.ok(ehlo.lines.at(-1).includes('DSN'));
  assert.ok(!joined.includes('AUTH'), 'AUTH must not be advertised pre-TLS');

  const helo = await client.cmd('HELO tester.example');
  assert.deepEqual(helo.lines, [`250 ${h.mailHost}`]);

  const quit = await client.cmd('QUIT');
  assert.equal(quit.code, 221);
  await client.waitClose();

  const ev = await waitForEvent(h, 'CONNECT', 220);
  assert.equal(ev.proto, 'smtp');
  assert.equal(ev.host, 'mail');
  assert.equal(ev.ip, '127.0.0.1');
  assert.equal(ev.sid, h.world.hex(8, 'sid', '127.0.0.1'));
  assert.equal(ev.tls, 'plain');
  assert.ok(ev.bytes > 0);
});

test('unauthenticated local delivery: relay refusal, DATA capture/redaction, events', async (t) => {
  const h = await startHarness(t, { captureRecord: true });
  const { client } = await connect(h);
  await client.cmd('EHLO tester.example');
  const mail = await client.cmd('MAIL FROM:<Alice@External.Example> SIZE=1000');
  assert.deepEqual(mail.lines, ['250 2.1.0 Ok']);

  const relay = await client.cmd('RCPT TO:<victim@elsewhere.example>');
  assert.equal(relay.code, 554);
  assert.match(relay.lines[0], /^554 5\.7\.1 Relay access denied$/);

  const local = await client.cmd(`RCPT TO:<bob@${h.domain}>`);
  assert.deepEqual(local.lines, ['250 2.1.5 Ok']);

  const data = await client.cmd('DATA');
  assert.equal(data.code, 354);
  client.sendRaw(
    'Subject: Hello there\r\n' +
    'From: Alice <Alice@External.Example>\r\n' +
    '\r\n' +
    '..dotline\r\n' +
    'Password: hunter2-secret\r\n' +
    'plain body\r\n' +
    '.\r\n',
  );
  const done = await client.reply();
  assert.equal(done.code, 250);
  assert.match(done.lines[0], /^250 2\.0\.0 Ok: queued as [0-9A-F]{12}$/);

  // Transaction resets after DATA.
  const again = await client.cmd('DATA');
  assert.equal(again.code, 503);

  await client.cmd('QUIT');

  const mailEv = await waitForEvent(h, 'MAIL', 250);
  assert.equal(mailEv.path, '/');
  assert.ok(mailEv.mailFrom.toLowerCase().includes('@external.example'));
  assert.ok(!/alice/i.test(mailEv.mailFrom), 'external sender localpart is censored');

  const relayEv = await waitForEvent(h, 'RCPT', 554);
  assert.ok(relayEv.rcpt.includes('@elsewhere.example'));
  assert.ok(!/victim/i.test(relayEv.rcpt));

  const dataEv = await waitForEvent(h, 'DATA', 250);
  assert.equal(dataEv.subject, 'Hello there');
  assert.match(dataEv.dataSha256, /^[0-9a-f]{64}$/);
  assert.ok(dataEv.dataBytes > 40);
  assert.equal(dataEv.rcpts.length, 1);
  assert.ok(dataEv.queueId);

  assert.equal(h.captures.length, 1);
  const cap = h.captures[0];
  assert.equal(cap.body.sha256, dataEv.dataSha256);
  assert.equal(cap.body.size, dataEv.dataBytes);
  assert.ok(cap.body.text.includes('\r\n.dotline\r\n') || cap.body.text.includes('.dotline'), 'dot-unstuffed');
  assert.ok(!cap.body.text.includes('..dotline'));
  assert.ok(cap.body.text.includes('[hidden:'), 'labelled secret is marked');

  const everything = JSON.stringify({ events: h.events, captures: h.captures });
  assert.ok(!everything.includes('hunter2-secret'), 'password never stored in plaintext');
  assert.ok(!/alice@external/i.test(everything));
});

test('AUTH PLAIN/LOGIN capture pre-TLS (503), decoy and token accepted after STARTTLS', async (t) => {
  const h = await startHarness(t);
  const person = h.world.person(7);
  const login = person.login;
  const decoy = decoyPw(h.world, login);
  const wrong = 'wrong-pw-123';
  const plain = (user, pass) => `AUTH PLAIN ${b64(`\0${user}\0${pass}`)}`;

  // Pre-TLS PLAIN: decoded and captured, then refused.
  {
    const { client } = await connect(h);
    await client.cmd('EHLO tester.example');
    const rep = await client.cmd(plain(login, wrong));
    assert.equal(rep.code, 503);
    assert.match(rep.lines[0], /^503 5\.5\.1 Error: authentication not available$/);
    await client.cmd('QUIT');
    const ev = await waitForEvent(h, 'AUTH', 503);
    assert.equal(ev.user, login);
    assert.equal(ev.passMark, `[hidden:${h.world.hex(10, 'censor', wrong)}]`);
    assert.equal(ev.credMark, ev.passMark);
    assert.equal(ev.authOk, false);
    assert.equal(ev.attempt, 1);
    assert.ok(!JSON.stringify(h.events).includes(wrong));
  }

  // Pre-TLS LOGIN prompts are the exact base64 of Username:/Password:.
  {
    const { client } = await connect(h);
    await client.cmd('EHLO tester.example');
    const first = await client.cmd('AUTH LOGIN');
    assert.deepEqual(first.lines, ['334 VXNlcm5hbWU6']);
    client.sendLine(b64(login));
    const second = await client.reply();
    assert.deepEqual(second.lines, ['334 UGFzc3dvcmQ6']);
    client.sendLine(b64(decoy));
    const verdict = await client.reply();
    assert.equal(verdict.code, 503, 'even the right decoy password is refused pre-TLS');
    await client.cmd('QUIT');
    const ev = await waitForEvent(h, 'AUTH', 503);
    assert.equal(ev.user, login);
    assert.equal(ev.passMark, `[hidden:${h.world.hex(10, 'censor', decoy)}]`);
    assert.ok(!JSON.stringify(h.events).includes(decoy));
  }

  // Post-TLS EHLO advertises AUTH; the decoy password (via email login) works.
  {
    const { client } = await connect(h);
    await client.cmd('EHLO tester.example');
    const { client: secure } = await starttls(h, client);
    const ehlo = await secure.cmd('EHLO tester.example');
    assert.ok(ehlo.lines.join('\r\n').includes('250-AUTH PLAIN LOGIN'));
    assert.ok(!ehlo.lines.join('\r\n').includes('250-STARTTLS'));
    const rep = await secure.cmd(plain(person.email, decoy));
    assert.equal(rep.code, 235, JSON.stringify(rep));
    const ev = await waitForEvent(h, 'AUTH', 235);
    assert.equal(ev.user, login, 'domain stripped from the login');
    assert.equal(ev.authOk, true);
    assert.equal(ev.tls, 'starttls');
    assert.equal(ev.path, '/mailbox/7');
    // Authenticated clients may (fictionally) relay to any recipient.
    assert.equal((await secure.cmd('MAIL FROM:<relay@external.example>')).code, 250);
    assert.equal((await secure.cmd('RCPT TO:<victim@elsewhere.example>')).code, 250);
    assert.equal((await secure.cmd('QUIT')).code, 221);
  }

  // A world token as the password links the issuer session.
  {
    const { client } = await connect(h);
    await client.cmd('EHLO tester.example');
    const { client: secure } = await starttls(h, client);
    await secure.cmd('EHLO tester.example');
    const issuer = 'a1b2c3d4';
    const token = h.world.cred('mail', issuer);
    const rep = await secure.cmd(plain(login, token));
    assert.equal(rep.code, 235, JSON.stringify(rep));
    const ev = await waitForEvent(h, 'AUTH', 235);
    assert.equal(ev.issuer, issuer);
    assert.equal(ev.auth, true);
    assert.equal(ev.passMark, token, 'own tokens stay readable per censor convention');
    await secure.cmd('QUIT');
  }

  // Wrong password post-TLS: same AUTH path (tarpit), 535.
  {
    const { client } = await connect(h);
    await client.cmd('EHLO tester.example');
    const { client: secure } = await starttls(h, client);
    await secure.cmd('EHLO tester.example');
    const rep = await secure.cmd(plain(login, wrong));
    assert.equal(rep.code, 535);
    await secure.cmd('QUIT');
    await waitForEvent(h, 'AUTH', 535);
  }

  assert.ok(h.delays.filter((d) => d === 'auth').length >= 4, 'uniform auth tarpit point hit for every verdict');
});

test('protocol negatives: syntax, VRFY/EXPN, SIZE, ordering, RSET, long lines, QUIT', async (t) => {
  const h = await startHarness(t);
  const { client } = await connect(h);
  await client.cmd('EHLO tester.example');

  assert.equal((await client.cmd(`RCPT TO:<bob@${h.domain}>`)).code, 503, 'RCPT before MAIL');
  assert.equal((await client.cmd('MAIL FROM:<a@external.example> SIZE=99999999')).code, 552, 'SIZE over advertised cap');
  assert.equal((await client.cmd('MAIL FROM:<a@external.example>')).code, 250);
  assert.equal((await client.cmd('DATA')).code, 503, 'DATA before RCPT');
  assert.equal((await client.cmd('RSET')).code, 250);
  assert.equal((await client.cmd('DATA')).code, 503, 'RSET cleared the transaction');
  assert.equal((await client.cmd('VRFY bob')).code, 502);
  assert.equal((await client.cmd('EXPN staff')).code, 502);
  assert.equal((await client.cmd('HELP')).code, 214);
  assert.equal((await client.cmd('FOOBAR x')).code, 500);
  assert.equal((await client.cmd('')).code, 500, 'empty line is a syntax error, session survives');

  const long = await client.cmd(`NOOP ${'x'.repeat(1500)}`);
  assert.equal(long.code, 500, 'command line over 1000 bytes refused');
  assert.equal((await client.cmd('NOOP')).code, 250, 'reader resynchronised after the long line');

  assert.equal((await client.cmd('QUIT')).code, 221);
  await client.waitClose();
});

test('DATA caps: enforced size cap matches advertisement, long DATA lines refused', async (t) => {
  const h = await startHarness(t, { maxBytes: 128 });
  const { client } = await connect(h);
  const ehlo = await client.cmd('EHLO tester.example');
  assert.ok(ehlo.lines.join('\r\n').includes('250-SIZE 128'));

  await client.cmd('MAIL FROM:<a@external.example>');
  await client.cmd(`RCPT TO:<bob@${h.domain}>`);
  assert.equal((await client.cmd('DATA')).code, 354);
  client.sendRaw(`${'x'.repeat(200)}\r\n.\r\n`);
  assert.equal((await client.reply()).code, 552, 'oversize DATA refused');

  // Transaction was reset: a fresh one can be started and also refused on
  // a >1000-byte DATA line.
  assert.equal((await client.cmd('MAIL FROM:<a@external.example>')).code, 250);
  await client.cmd(`RCPT TO:<bob@${h.domain}>`);
  assert.equal((await client.cmd('DATA')).code, 354);
  client.sendRaw(`${'y'.repeat(1200)}\r\nshort\r\n.\r\n`);
  assert.equal((await client.reply()).code, 552, 'over-long DATA line refused');
  await client.cmd('QUIT');

  assert.equal(h.captures.length, 0, 'refused DATA is not captured as mail');
  const evs = h.events.filter((e) => e.method === 'DATA');
  assert.equal(evs.filter((e) => e.status === 552).length, 2);
});

test('submission port (587): MAIL requires AUTH, then any recipient is accepted', async (t) => {
  const h = await startHarness(t, { submit: true });
  assert.ok(h.submitPort > 0 && h.submitPort !== h.port);

  const { client } = await connect(h, h.submitPort);
  await client.cmd('EHLO tester.example');
  const early = await client.cmd('MAIL FROM:<a@external.example>');
  assert.equal(early.code, 503);
  assert.match(early.lines[0], /authentication required/);

  const { client: secure } = await starttls(h, client);
  await secure.cmd('EHLO tester.example');
  const person = h.world.person(11);
  const rep = await secure.cmd(`AUTH PLAIN ${b64(`\0${person.login}\0${decoyPw(h.world, person.login)}`)}`);
  assert.equal(rep.code, 235);
  assert.equal((await secure.cmd('MAIL FROM:<a@external.example>')).code, 250);
  assert.equal((await secure.cmd('RCPT TO:<victim@elsewhere.example>')).code, 250, 'authenticated submission accepts external RCPT');
  assert.equal((await secure.cmd('DATA')).code, 354);
  secure.sendRaw('Subject: sub\r\n\r\nbody\r\n.\r\n');
  assert.equal((await secure.reply()).code, 250);
  assert.equal((await secure.cmd('QUIT')).code, 221);
});

test('STARTTLS: deterministic secret-derived cert, state reset, plaintext rejected', async (t) => {
  const fingerprintOf = async (client, h) => {
    await client.cmd('EHLO tester.example');
    const { client: secure, cert } = await starttls(h, client);
    await secure.cmd('QUIT');
    return { cert, fp: createHash('sha256').update(cert.raw).digest('hex') };
  };

  const h1 = await startHarness(t);
  const a = await connect(h1);
  const first = await fingerprintOf(a.client, h1);
  assert.equal(first.cert.subject.CN, h1.mailHost);
  assert.equal(first.cert.issuer.CN, h1.mailHost);
  assert.match(first.cert.subjectaltname, new RegExp(`DNS:${h1.mailHost.replaceAll('.', '\\.')}`));

  // Plaintext after the 220 ready reply is rejected (handshake dies).
  const plain = await connect(h1);
  await plain.client.cmd('EHLO tester.example');
  plain.client.sendLine('STARTTLS');
  assert.equal((await plain.client.reply()).code, 220);
  plain.client.sendLine('EHLO plain.example');
  await plain.client.waitClose(3000);
  const failedEv = await waitForEvent(h1, 'STARTTLS', 454);
  assert.equal(failedEv.tls, 'failed');

  // Same secret, fresh world/listener: the same certificate fingerprint.
  const h2 = await startHarness(t);
  const b = await connect(h2);
  const second = await fingerprintOf(b.client, h2);
  assert.equal(second.fp, first.fp, 'cert is a pure function of the world/secret');

  // State reset: a pre-TLS transaction is discarded; MAIL needs a fresh EHLO.
  const c = await connect(h2);
  await c.client.cmd('EHLO tester.example');
  await c.client.cmd('MAIL FROM:<a@external.example>');
  await c.client.cmd(`RCPT TO:<bob@${h2.domain}>`);
  const { client: secure } = await starttls(h2, c.client);
  assert.equal((await secure.cmd('MAIL FROM:<a@external.example>')).code, 503, 'fresh EHLO required after STARTTLS');
  await secure.cmd('EHLO tester.example');
  assert.equal((await secure.cmd(`RCPT TO:<bob@${h2.domain}>`)).code, 503, 'pre-TLS transaction discarded');
  assert.equal((await secure.cmd('QUIT')).code, 221);
});

test('three failed AUTH attempts close the connection', async (t) => {
  const h = await startHarness(t);
  const { client } = await connect(h);
  await client.cmd('EHLO tester.example');
  const { client: secure } = await starttls(h, client);
  await secure.cmd('EHLO tester.example');
  const person = h.world.person(3);
  for (let i = 1; i <= 3; i++) {
    const rep = await secure.cmd(`AUTH PLAIN ${b64(`\0${person.login}\0bad${i}`)}`);
    assert.equal(rep.code, 535);
  }
  await secure.waitClose();
  const attempts = h.events.filter((e) => e.method === 'AUTH').map((e) => e.attempt);
  assert.deepEqual(attempts, [1, 2, 3]);
});
