// Shared mailstore (src/mailstore.js): one rendering behind the HTTP mail
// archive and POP3/SMTP/IMAP. Byte-compare: same login, same client sid ->
// identical message bytes on every surface.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { makeServices } from '../src/services.js';
import { makeMailStore, decoyPw } from '../src/mailstore.js';
import pop3, { decoyPw as pop3DecoyPw } from '../src/net/pop3.js';
import imap, { decoyPw as imapDecoyPw } from '../src/net/imap.js';

const SECRET = 'test-secret-test-secret-test-secret';
const DOMAIN = 'example.test';
const IP = '127.0.0.1';

function makeWorldFor(extra = {}) {
  const cfg = loadConfig({ TRAP_DOMAIN: DOMAIN, TRAP_DELAY_MS: '0', TRAP_HOST: IP, TRAP_RATE: '10000', TRAP_BURST: '100000', ...extra });
  return { cfg, world: makeWorld(makeSeed(SECRET), cfg) };
}
function estateAsk(world, path, now) {
  const handle = makeServices(world);
  const u = new URL(path, 'http://x');
  const ctx = { host: world.resolve(`mail.${DOMAIN}`), path: u.pathname, q: u.searchParams, method: 'GET', sid: world.hex(8, 'sid', IP), auth: true, requestId: 'R1', now: now ?? world.epoch, reveals: [], body: '' };
  const r = handle(ctx);
  return { status: r.status, json: JSON.parse(r.body) };
}
const toCRLF = (lf) => `${String(lf).replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n').join('\r\n')}\r\n`;

// ---- minimal POP3 client ---------------------------------------------------
function pop3Reader(sock) {
  const r = { lines: [], buf: '', waiters: [] };
  sock.on('data', (d) => {
    r.buf += d.toString('utf8');
    let i;
    while ((i = r.buf.indexOf('\n')) >= 0) { r.lines.push(r.buf.slice(0, i).replace(/\r$/, '')); r.buf = r.buf.slice(i + 1); }
    while (r.waiters.length && r.lines.length) r.waiters.shift()(r.lines.shift());
  });
  r.line = () => {
    if (r.lines.length) return Promise.resolve(r.lines.shift());
    return new Promise((resolve, reject) => { const to = setTimeout(() => reject(new Error('pop3 timeout')), 8000); r.waiters.push((v) => { clearTimeout(to); resolve(v); }); });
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
const unstuff = (lines) => Buffer.from(lines.map((l) => (l.startsWith('.') ? l.slice(1) : l)).join('\r\n') + '\r\n', 'utf8').toString('utf8');

// ---- minimal IMAP client (raw buffer, literal-aware FETCH) -----------------
class ImapClient {
  constructor(sock) { this.sock = sock; this.buf = Buffer.alloc(0); this.waiters = []; this.tagSeq = 0; sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.wake(); }); }
  wake() { for (const r of this.waiters.splice(0)) r(); }
  async until(pred, ms = 8000) {
    const t0 = Date.now();
    for (;;) {
      const text = this.buf.toString('utf8');
      const hit = pred(text);
      if (hit) return hit;
      if (Date.now() - t0 > ms) throw new Error(`imap timeout; got: ${text.slice(0, 500)}`);
      await new Promise((r) => { this.waiters.push(r); setTimeout(r, 50); });
    }
  }
  async greeting() { const g = await this.until((t) => t.includes('\r\n') ? t.split('\r\n')[0] : null); this.buf = this.buf.subarray(g.length + 2); return g; }
  async cmd(line) {
    const tag = `a${++this.tagSeq}`;
    this.sock.write(`${tag} ${line}\r\n`);
    const hit = await this.until((t) => {
      const m = new RegExp(`(^|\\r\\n)${tag} `).exec(t);
      if (!m) return null;
      const lineStart = m.index + m[1].length;
      const j = t.indexOf('\r\n', lineStart);
      return j >= 0 ? { text: t.slice(0, j + 2), last: t.slice(lineStart, j) } : null;
    });
    this.buf = this.buf.subarray(Buffer.byteLength(hit.text, 'utf8'));
    return { tag, lines: hit.text.split('\r\n').filter(Boolean), last: hit.last, raw: hit.text };
  }
  async login(user, pw) { return this.cmd(`LOGIN "${user}" "${pw}"`); }
  async untilBuf(pred, ms = 8000) {
    const t0 = Date.now();
    for (;;) {
      const hit = pred(this.buf);
      if (hit) return hit;
      if (Date.now() - t0 > ms) throw new Error('imap buffer timeout');
      await new Promise((r) => { this.waiters.push(r); setTimeout(r, 50); });
    }
  }
  async fetchBody(seq) {
    const tag = `a${++this.tagSeq}`;
    this.sock.write(`${tag} FETCH ${seq} BODY[]\r\n`);
    // Work on raw bytes: the literal length is octets, payloads hold UTF-8.
    const { start, n } = await this.untilBuf((buf) => {
      const m = /BODY\[\] \{(\d+)\}\r\n/.exec(buf.toString('latin1'));
      if (!m) return null;
      const s = m.index + m[0].length, len = Number(m[1]);
      return buf.length >= s + len ? { start: s, n: len } : null;
    });
    const payload = this.buf.subarray(start, start + n).toString('utf8');
    const doneLen = await this.untilBuf((buf) => {
      const t = buf.toString('latin1');
      const m = new RegExp(`(^|\\r\\n)${tag} OK`).exec(t);
      if (!m) return null;
      const j = t.indexOf('\r\n', m.index + m[1].length);
      return j >= 0 ? j + 2 : null;
    });
    this.buf = this.buf.subarray(doneLen);
    return payload;
  }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

let world, store, sid, login7, pw7;
let pop3Close, imapClose, pop3Port, imapPort;

before(async () => {
  ({ world } = makeWorldFor());
  store = makeMailStore(world, {});
  sid = world.hex(8, 'sid', IP);
  login7 = world.member('mail', 7, 'mail', 'user', 7).login;
  pw7 = decoyPw(world, login7);
  const cfg = loadConfig({ TRAP_DOMAIN: DOMAIN, TRAP_DELAY_MS: '0', TRAP_HOST: IP, TRAP_RATE: '10000', TRAP_BURST: '100000' });
  const events = { emit: () => {} };
  const shared = { cfg: { ...cfg, delayMs: 0 }, world, censor: makeCensor(world), events, port: 0, host: IP, tarpit: { delay: async () => {} } };
  pop3Close = await pop3.start(shared);
  pop3Port = pop3Close.port;
  imapClose = await imap.start(shared);
  imapPort = imapClose.port;
  assert.ok(pop3Port > 0 && imapPort > 0);
});
after(async () => { await pop3Close?.(); await imapClose?.(); });

test('factory is tolerant of ctx shapes and seed-only worlds', () => {
  const { cfg } = makeWorldFor();
  const a = makeMailStore(world, { cfg });
  const b = makeMailStore({ world, cfg });
  const c = makeMailStore(world);
  for (const s of [a, b, c]) {
    const r = s.resolveLogin(login7);
    assert.equal(r.box, 7);
    assert.equal(s.count('mail', 7), 900);
  }
  assert.equal(a.getMessage(login7, 0).renderCRLF(), b.getMessage(login7, 0).renderCRLF());
  // Seed-only world: helpers are filled, rendering still works.
  const lite = makeMailStore(makeSeed(SECRET), { cfg: { domain: DOMAIN } });
  const who = lite.staff('mail', 3);
  const msgs = lite.listMessages(who.login);
  assert.ok(msgs.length > 0 && msgs[0].renderCRLF().includes('Subject: '));
});

test('resolveLogin: staff roster, email form, plain person number, unknown', () => {
  assert.equal(store.resolveLogin(login7).box, 7);
  assert.equal(store.resolveLogin(`${login7}@mail.${DOMAIN}`).box, 7, 'our-domain email form');
  assert.equal(store.resolveLogin(login7.toUpperCase()).box, 7, 'case-insensitive');
  // Plain person numbers (SMTP legacy surface): person(n) logins resolve too.
  const p7 = world.person(7);
  const viaNumber = store.resolveLogin(p7.login);
  assert.ok(viaNumber && viaNumber.person.login === p7.login);
  assert.equal(store.resolveLogin(`${p7.email}`).person.login, p7.login, 'person email form');
  assert.equal(store.resolveLogin('nosuchuser99999'), null);
  assert.equal(store.resolveLogin(''), null);
});

test('decoy passwords agree across store and protocol exports', () => {
  for (const login of [login7, world.member('mail', 1, 'mail', 'user', 1).login, 'someone9']) {
    assert.equal(pop3DecoyPw(world, login), decoyPw(world, login));
    assert.equal(imapDecoyPw(world, login), decoyPw(world, login));
    assert.equal(store.decoyPw(login), decoyPw(world, login));
  }
});

test('deterministic rendering: two stores, same bytes, size == octet length', () => {
  const other = makeMailStore(world, {});
  for (const idx of [0, 1, 10, 100]) {
    const a = store.getMessage(login7, idx, { sid });
    const b = other.getMessage(login7, idx, { sid });
    assert.equal(a.renderCRLF(), b.renderCRLF());
    assert.equal(a.rendered, a.renderCRLF());
    assert.equal(a.size, Buffer.byteLength(a.rendered, 'utf8'));
    assert.match(a.messageId, /^<[0-9a-f]{24}@mail\.example\.test>$/);
    assert.match(a.uidl, /^[0-9a-f]{16}$/);
    assert.equal(a.headers[0][0], 'From');
    assert.deepEqual(a.headers.map(([k]) => k), ['From', 'To', 'Subject', 'Date', 'Message-ID', 'MIME-Version', 'Content-Type']);
    assert.ok(a.rendered.startsWith('From: '));
    assert.ok(a.rendered.endsWith('\r\n') && !a.rendered.endsWith('\r\n\r\n'));
  }
  assert.equal(store.getMessage(login7, 999999), null);
  assert.equal(store.getMessage('nosuchuser99999', 0), null);
  assert.deepEqual(store.listMessages('nosuchuser99999'), []);
});

test('appendCapture: stable fake id, never enters the mailbox', () => {
  const before = store.count('mail', 7);
  const id1 = store.appendCapture({ from: 'a@x.test', rcpts: ['b@y.test'], subject: 'Hi', bodyText: 'hello\r\n' });
  const id2 = store.appendCapture({ from: 'a@x.test', rcpts: ['b@y.test'], subject: 'Hi', bodyText: 'hello\r\n' });
  const id3 = store.appendCapture({ from: 'a@x.test', rcpts: ['b@y.test'], subject: 'Hi', bodyText: 'different\r\n' });
  assert.match(id1, /^[0-9A-F]{12}$/);
  assert.equal(id1, id2, 'same content -> same stable id');
  assert.notEqual(id1, id3);
  assert.equal(store.count('mail', 7), before, 'counts unchanged (black-holed)');
  assert.equal(store.captures().at(-1).id, id3);
});

test('estate HTTP archive matches the store (plain, incl. honeytoken leads)', () => {
  const boxPage = estateAsk(world, '/api/mailboxes/7');
  assert.equal(boxPage.status, 200);
  assert.equal(boxPage.json.total, store.count('mail', 7));
  const head = store.head('mail', 7, 0);
  assert.deepEqual(boxPage.json.items[0], head);
  // Find a lead message (body carries a token) and compare byte-for-byte.
  let leadIdx = -1;
  for (let i = 0; i < 200 && leadIdx < 0; i++) if (store.bodyText('mail', 7, i, { sid }).includes('token ')) leadIdx = i;
  assert.ok(leadIdx >= 0, 'expected a lead message in the first 200');
  const viaHttp = estateAsk(world, `/api/messages/7-${leadIdx}`);
  assert.equal(viaHttp.json.body, store.bodyText('mail', 7, leadIdx, { sid }));
  assert.equal(viaHttp.json.subject, store.getMessage(login7, leadIdx, { sid }).subject);
});

test('POP3 RETR == IMAP BODY[] == store render (plain, same sid)', async (t) => {
  // POP3
  const psock = connect(pop3Port, IP);
  t.after(() => { try { psock.destroy(); } catch { /* ignore */ } });
  const pc = pop3Reader(psock);
  await pc.line();
  assert.equal(await pc.cmd(`USER ${login7}`), '+OK');
  assert.equal(await pc.cmd(`PASS ${pw7}`), '+OK Logged in.');
  const retr1 = await pc.multi('RETR 1');
  const pop3Payload = unstuff(retr1.lines);
  assert.equal(Buffer.byteLength(pop3Payload, 'utf8'), Number(/^\+OK (\d+) octets$/.exec(retr1.first)[1]));

  // IMAP
  const isock = connect(imapPort, IP);
  t.after(() => { try { isock.destroy(); } catch { /* ignore */ } });
  const ic = new ImapClient(isock);
  await ic.greeting();
  const lg = await ic.login(login7, pw7);
  assert.match(lg.last, / OK /);
  await ic.cmd('SELECT INBOX').catch(() => {});
  // FETCH needs SELECT done; cmd() above consumed through the tagged reply.
  const imapPayload = await ic.fetchBody(1);

  // Store (same sid as the wire clients: hex(8,'sid',127.0.0.1))
  const expected = store.getMessage(login7, 0, { sid }).renderCRLF();
  assert.equal(pop3Payload, expected, 'POP3 RETR bytes');
  assert.equal(imapPayload, expected, 'IMAP BODY[] bytes');

  // Lead message: token bytes identical across POP3, IMAP and HTTP archive.
  let leadIdx = -1;
  for (let i = 0; i < 200 && leadIdx < 0; i++) if (store.bodyText('mail', 7, i, { sid }).includes('token ')) leadIdx = i;
  assert.ok(leadIdx >= 0);
  const retrLead = await pc.multi(`RETR ${leadIdx + 1}`);
  assert.equal(unstuff(retrLead.lines), store.getMessage(login7, leadIdx, { sid }).renderCRLF());
  const imapLead = await ic.fetchBody(leadIdx + 1);
  assert.equal(imapLead, store.getMessage(login7, leadIdx, { sid }).renderCRLF());
  const viaHttp = estateAsk(world, `/api/messages/7-${leadIdx}`);
  assert.equal(toCRLF(viaHttp.json.body), store.getMessage(login7, leadIdx, { sid }).body, 'HTTP body (LF->CRLF) equals wire body');
  assert.equal(await pc.cmd('QUIT'), '+OK Goodbye.');
  await ic.cmd('LOGOUT').catch(() => {});
});

test('compact world: store count/heads match estate; POP3==IMAP==store bytes', async (t) => {
  const { cfg, world: cw } = makeWorldFor({ TRAP_COMPACT: '1' });
  const cstore = makeMailStore(cw, { cfg });
  const clogin = cw.member('mail', 1, 'mail', 'user', 1).login;
  const resolved = cstore.resolveLogin(clogin);
  assert.equal(resolved.box, 1);
  const now = cw.epoch;
  const boxPage = estateAsk(cw, '/api/mailboxes/1', now);
  assert.equal(boxPage.json.total, cstore.count('mail', 1, now));
  assert.deepEqual(boxPage.json.items[0], cstore.headOf('mail', 1, cstore.count('mail', 1, now) - 1, cstore.box('mail', 1, now).at(cstore.count('mail', 1, now) - 1)));

  const shared = { cfg: { ...cfg, delayMs: 0 }, world: cw, censor: makeCensor(cw), events: { emit: () => {} }, port: 0, host: IP, tarpit: { delay: async () => {} } };
  const cp = await pop3.start(shared);
  const ci = await imap.start(shared);
  t.after(async () => { await cp(); await ci(); });
  const cpw = decoyPw(cw, clogin);
  const psock = connect(cp.port, IP);
  t.after(() => { try { psock.destroy(); } catch { /* ignore */ } });
  const pc = pop3Reader(psock);
  await pc.line();
  assert.equal(await pc.cmd(`USER ${clogin}`), '+OK');
  assert.equal(await pc.cmd(`PASS ${cpw}`), '+OK Logged in.');
  const retr = await pc.multi('RETR 1');
  const isock = connect(ci.port, IP);
  t.after(() => { try { isock.destroy(); } catch { /* ignore */ } });
  const ic = new ImapClient(isock);
  await ic.greeting();
  assert.match((await ic.login(clogin, cpw)).last, / OK /);
  await ic.cmd('SELECT INBOX');
  const imapPayload = await ic.fetchBody(1);
  const expected = cstore.getMessage(clogin, 0, { sid: cw.hex(8, 'sid', IP), now: Math.max(Date.now(), cw.epoch) }).renderCRLF();
  assert.equal(unstuff(retr.lines), expected, 'compact POP3 RETR bytes (oldest message is now-independent)');
  assert.equal(imapPayload, expected, 'compact IMAP BODY[] bytes');
  assert.equal(await pc.cmd('QUIT'), '+OK Goodbye.');
  await ic.cmd('LOGOUT').catch(() => {});
});
