import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { createHash } from 'node:crypto';
import imap, { decoyPw } from '../src/net/imap.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'test-secret-test-secret-test-secret';
const DOMAIN = 'example.test';
let world, closeServer, port, events, delays, userLogin, decoy;

class Client {
  constructor(sock) { this.tagSeq = 0; this.lines = []; this.pos = 0; this.waiter = null; this.attach(sock); }
  attach(sock) {
    this.sock = sock;
    this._onData = (chunk) => {
      this.buf = (this.buf || '') + chunk.toString('utf8');
      for (;;) {
        const i = this.buf.indexOf('\n');
        if (i < 0) break;
        let line = this.buf.slice(0, i).replace(/\r$/, '');
        this.buf = this.buf.slice(i + 1);
        this.lines.push(line);
        if (this.waiter) { const w = this.waiter; this.waiter = null; w(); }
      }
    };
    sock.on('data', this._onData);
  }
  detach() { this.sock.removeListener('data', this._onData); }
  nextLine(timeout = 8000) {
    if (this.pos < this.lines.length) return Promise.resolve(this.lines[this.pos++]);
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => { this.waiter = null; reject(new Error('timed out waiting for a line; got: ' + this.lines.slice(this.pos).join(' | '))); }, timeout);
      this.waiter = () => { clearTimeout(to); resolve(this.lines[this.pos++]); };
    });
  }
  async untilTagged(tag) {
    const out = [];
    for (;;) {
      const line = await this.nextLine();
      out.push(line);
      if (line.startsWith(`${tag} `)) return out;
    }
  }
  send(data) { this.sock.write(data.endsWith('\n') ? data : data + '\r\n'); }
  async cmd(line) {
    const tag = `a${++this.tagSeq}`;
    this.send(`${tag} ${line}`);
    const lines = await this.untilTagged(tag);
    return { tag, lines, last: lines[lines.length - 1] };
  }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

async function connectClient(t) {
  const sock = connect(port, '127.0.0.1');
  const client = new Client(sock);
  t.after(() => client.destroy());
  const greeting = await client.nextLine();
  return { client, greeting };
}
async function login(client, u = userLogin, p = decoy) {
  const r = await client.cmd(`LOGIN "${u}" "${p}"`);
  assert.match(r.last, /^a\d+ OK \[CAPABILITY .*] Logged in\r?$| OK \[CAPABILITY .*] Logged in$/);
  return r;
}
const joined = (lines) => lines.join('\n');
// The server emits right after flushing the tagged reply, so poll briefly.
async function waitEvent(pred) {
  for (let i = 0; i < 250; i++) {
    const ev = events.find(pred);
    if (ev) return ev;
    await new Promise((r) => setTimeout(r, 10));
  }
  return undefined;
}
async function lastEvent(pred) {
  for (let i = 0; i < 250; i++) {
    const hits = events.filter(pred);
    if (hits.length) return hits.at(-1);
    await new Promise((r) => setTimeout(r, 10));
  }
  return undefined;
}

before(async () => {
  const realCfg = loadConfig({ TRAP_DOMAIN: DOMAIN, TRAP_DELAY_MS: '0', TRAP_PORT: '0', DASH_PORT: '0' });
  world = makeWorld(makeSeed(SECRET), realCfg);
  events = []; delays = [];
  const cfg = { ...realCfg, delayMs: 0, host: '127.0.0.1', net: { ports: { imap: 0 }, idleMs: 30000, drainMs: 1000 } };
  const ctx = {
    cfg, world, censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    tarpit: { delay: async (kind) => { delays.push(kind); } },
  };
  closeServer = await imap.start(ctx);
  port = closeServer.port;
  assert.ok(port > 0);
  userLogin = world.member('mail', 1, 'mail', 'user', 1).login;
  decoy = decoyPw(world, userLogin);
});
after(async () => { await closeServer(); });

test('descriptor, greeting and CAPABILITY agree; unknown/NOOP/ID/LOGOUT', async (t) => {
  assert.equal(imap.name, 'imap');
  assert.equal(imap.defaultPort, 143);
  assert.equal(imap.transport, 'tcp');
  const { client, greeting } = await connectClient(t);
  const m = /^\* OK \[CAPABILITY ([^\]]+)\] Dovecot ready\.$/.exec(greeting);
  assert.ok(m, greeting);
  const caps = m[1];
  for (const want of ['IMAP4rev1', 'STARTTLS', 'LOGINDISABLED', 'SASL-IR', 'AUTH=PLAIN', 'AUTH=LOGIN', 'IDLE', 'UIDPLUS', 'UNSELECT', 'ID']) assert.ok(caps.includes(want), want);

  const cap = await client.cmd('CAPABILITY');
  assert.equal(cap.lines[0], `* CAPABILITY ${caps}`);
  assert.match(cap.last, / OK Capability completed$/);

  const noop = await client.cmd('NOOP');
  assert.match(noop.last, / OK NOOP completed$/);

  const bad = await client.cmd('FROBNICATE x');
  assert.match(bad.last, / BAD Unknown command$/);

  const id = await client.cmd('ID');
  assert.match(joined(id.lines), /\* ID \("name" "Dovecot" "version" "[^"]+"\)/);
  assert.match(id.last, / OK /);

  const closed = new Promise((r) => client.sock.once('close', r));
  const out = await client.cmd('LOGOUT');
  assert.ok(joined(out.lines).includes('* BYE Logging out'));
  assert.match(out.last, / OK Logout completed$/);
  await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('socket stayed open')), 5000))]);
});

test('LOGIN: uniform tarpit delay, decoy accept, token accept, marks not plaintext', async (t) => {
  const wrong = 'WrongPass123!';
  let d0 = delays.filter((d) => d === 'auth').length;
  const c1 = (await connectClient(t)).client;
  const bad = await c1.cmd(`LOGIN "${userLogin}" "${wrong}"`);
  assert.match(bad.last, / NO \[AUTHENTICATIONFAILED\] Authentication failed$/);
  assert.equal(delays.filter((d) => d === 'auth').length, d0 + 1, 'delay on failure');

  d0 = delays.filter((d) => d === 'auth').length;
  await login(c1);
  assert.equal(delays.filter((d) => d === 'auth').length, d0 + 1, 'delay on success');

  const failEv = await waitEvent((e) => e.method === 'LOGIN' && e.extra?.authOk === false);
  const okEv = await lastEvent((e) => e.method === 'LOGIN' && e.extra?.authOk === true);
  assert.ok(failEv && okEv);
  assert.equal(failEv.status, 500);
  assert.equal(okEv.status, 200);
  assert.match(failEv.extra.passMark, /^\[hidden:[0-9a-f]+\]$/);
  assert.match(okEv.extra.passMark, /^\[hidden:[0-9a-f]+\]$/);
  const blob = JSON.stringify(events);
  assert.ok(!blob.includes(wrong), 'wrong password must not appear in events');
  assert.ok(!blob.includes(decoy), 'decoy password must not appear in events');
  assert.equal(okEv.extra.user, userLogin);
  assert.equal(okEv.extra.attempt, 2);
  c1.destroy();

  // World token minted for this client IP/session is also accepted.
  const token = world.cred('mail', world.hex(8, 'sid', '127.0.0.1'));
  const c2 = (await connectClient(t)).client;
  const tok = await c2.cmd(`LOGIN ${userLogin} ${token}`);
  assert.match(tok.last, / OK \[CAPABILITY .*] Logged in$/);
  const tokEv = await lastEvent((e) => e.method === 'LOGIN' && e.extra?.passMark === token);
  assert.equal(tokEv.extra.passMark, token, 'own tokens stay readable');
  assert.ok(tokEv.extra.issuer, 'issuer recorded for token logins');
  c2.destroy();
});

test('3 failed logins then BYE + close', async (t) => {
  const { client } = await connectClient(t);
  const closed = new Promise((r) => client.sock.once('close', r));
  for (let i = 0; i < 3; i++) {
    const r = await client.cmd(`LOGIN "${userLogin}" "nope${i}"`);
    assert.match(r.last, / NO \[AUTHENTICATIONFAILED\] Authentication failed$/);
  }
  await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('not closed after 3 failures')), 5000))]);
});

test('literal LOGIN and AUTHENTICATE PLAIN', async (t) => {
  const { client } = await connectClient(t);
  const tag = 'lit1';
  client.send(`${tag} LOGIN {${Buffer.byteLength(userLogin)}}\r\n`);
  const cont = await client.nextLine();
  assert.ok(cont.startsWith('+'), cont);
  client.send(`${userLogin} "${decoy}"`);
  const lines = await client.untilTagged(tag);
  assert.match(lines.at(-1), / OK \[CAPABILITY .*] Logged in$/);
  client.destroy();

  const c2 = (await connectClient(t)).client;
  const tag2 = 'p1';
  c2.send(`${tag2} AUTHENTICATE PLAIN`);
  const cont2 = await c2.nextLine();
  assert.ok(cont2.startsWith('+'), cont2);
  c2.send(Buffer.from(`\0${userLogin}\0${decoy}`, 'utf8').toString('base64'));
  const lines2 = await c2.untilTagged(tag2);
  assert.match(lines2.at(-1), / OK \[CAPABILITY .*] Logged in$/);
  const ev = await lastEvent((e) => e.method === 'AUTHENTICATE');
  assert.equal(ev.extra.authOk, true);
  c2.destroy();
});

test('LIST/LSUB/STATUS/SELECT block and EXAMINE read-only STORE', async (t) => {
  const { client } = await connectClient(t);
  await login(client);

  const list = await client.cmd('LIST "" "*"');
  const lt = joined(list.lines);
  assert.match(lt, /\* LIST \(\\HasNoChildren\) "\/" "INBOX"/);
  assert.match(lt, /\* LIST \(\\HasNoChildren\) "\/" "Sent"/);
  assert.match(lt, /\* LIST \(\\HasNoChildren\) "\/" "Trash"/);
  assert.match(list.last, / OK LIST completed$/);

  const lsub = await client.cmd('LSUB "" "*"');
  assert.match(joined(lsub.lines), /\* LSUB \(\\HasNoChildren\) "\/" "INBOX"/);

  const status = await client.cmd('STATUS INBOX (MESSAGES UNSEEN UIDNEXT UIDVALIDITY)');
  const st = joined(status.lines);
  assert.match(st, /\* STATUS INBOX \(MESSAGES \d+ UNSEEN \d+ UIDNEXT \d+ UIDVALIDITY \d+\)/);
  const statusCount = Number(/\* STATUS INBOX \(MESSAGES (\d+)/.exec(st)[1]);
  const statusNext = Number(/UIDNEXT (\d+)/.exec(st)[1]);
  assert.equal(statusNext, statusCount + 1);

  const sel = await client.cmd('SELECT INBOX');
  const s = joined(sel.lines);
  assert.match(s, /\* FLAGS \(\\Answered \\Flagged \\Deleted \\Seen \\Draft\)/);
  assert.match(s, /\* OK \[PERMANENTFLAGS \(\\Answered \\Flagged \\Deleted \\Seen \\Draft \\\*\)\]/);
  const exists = Number(/\* (\d+) EXISTS/.exec(s)[1]);
  assert.equal(exists, statusCount);
  const recent = Number(/\* (\d+) RECENT/.exec(s)[1]);
  assert.ok(recent >= 0 && recent <= exists);
  assert.match(s, /\* OK \[UIDVALIDITY \d{10}\] /);
  assert.match(s, /OK \[UIDNEXT \d+\]/);
  assert.match(sel.last, / OK \[READ-WRITE\] SELECT completed$/);

  const selEv = await lastEvent((e) => e.method === 'SELECT');
  assert.equal(selEv.extra.mailbox, 'INBOX');
  assert.match(selEv.path, /^\/mailbox\/\d+$/);

  const ex = await client.cmd('EXAMINE INBOX');
  assert.match(ex.last, / OK \[READ-ONLY\] EXAMINE completed$/);
  const store = await client.cmd('STORE 1 +FLAGS (\\Flagged)');
  assert.match(store.last, / NO \[READ-ONLY\] Mailbox is read-only$/);

  // UIDVALIDITY is stable across SELECTs.
  const sel2 = await client.cmd('SELECT INBOX');
  assert.equal(/\* OK \[UIDVALIDITY (\d+)\]/.exec(joined(sel2.lines))[1], /\* OK \[UIDVALIDITY (\d+)\]/.exec(s)[1]);
  client.destroy();
});

test('FETCH subset (PEEK \Seen difference), STORE flags, SEARCH keys', async (t) => {
  const { client } = await connectClient(t);
  await login(client);
  await client.cmd('SELECT INBOX');

  // Find a message that starts unseen, so the PEEK difference is observable.
  let idx = 1;
  for (let i = 1; i <= 30; i++) {
    const r = await client.cmd(`FETCH ${i} (FLAGS)`);
    if (!joined(r.lines).includes('\\Seen')) { idx = i; break; }
    idx = i;
  }

  const f1 = await client.cmd(`FETCH ${idx} (FLAGS RFC822.SIZE UID INTERNALDATE)`);
  const t1 = joined(f1.lines);
  assert.match(t1, new RegExp(`\\* ${idx} FETCH \\(FLAGS \\([^)]*\\) RFC822\\.SIZE \\d+ UID ${idx} INTERNALDATE "[^"]+"\\)`));

  const peek = await client.cmd(`FETCH ${idx} BODY.PEEK[HEADER]`);
  const pt = joined(peek.lines);
  assert.match(pt, /BODY\[HEADER\] \{\d+\}/);
  assert.match(pt, /^From: /m);
  assert.match(pt, /^Subject: /m);
  assert.ok(!pt.includes('\r\nRegards,'), 'headers only');

  const afterPeek = await client.cmd(`FETCH ${idx} (FLAGS)`);
  assert.ok(!joined(afterPeek.lines).includes('\\Seen'), 'PEEK must not set \\Seen');

  const legacy = await client.cmd(`FETCH ${idx} RFC822.HEADER`);
  const lt = joined(legacy.lines);
  assert.match(lt, /BODY\[HEADER\] \{\d+\}/);
  assert.match(lt, /^From: /m);
  assert.ok(!lt.includes('\r\nRegards,'), 'RFC822.HEADER is headers only');
  const afterLegacy = await client.cmd(`FETCH ${idx} (FLAGS)`);
  assert.ok(!joined(afterLegacy.lines).includes('\\Seen'), 'RFC822.HEADER must not set \\Seen');

  const body = await client.cmd(`FETCH ${idx} BODY[]`);
  assert.match(joined(body.lines), /BODY\[\] \{\d+\}/);
  assert.match(joined(body.lines), /Regards,/);

  const afterBody = await client.cmd(`FETCH ${idx} (FLAGS)`);
  assert.match(joined(afterBody.lines), /\\Seen/, 'BODY[] sets \\Seen');

  const fields = await client.cmd(`FETCH ${idx} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])`);
  const ft = joined(fields.lines);
  assert.match(ft, /BODY\[HEADER\.FIELDS \(FROM SUBJECT\)\] \{\d+\}/);
  assert.match(ft, /^From: /m);
  assert.ok(!/^To: /m.test(ft), 'only requested header fields');

  const envF = await client.cmd(`FETCH ${idx} (ENVELOPE)`);
  assert.match(joined(envF.lines), /ENVELOPE \("[^"]*" "[^"]*" \(\("[^"]*" NIL "[^"]*" "[^"]*"\)\)/);

  const store = await client.cmd(`STORE ${idx} +FLAGS (\\Flagged)`);
  assert.match(joined(store.lines), new RegExp(`\\* ${idx} FETCH \\(FLAGS \\([^)]*\\\\Flagged`));
  assert.match(store.last, / OK STORE completed$/);
  const unstore = await client.cmd(`STORE ${idx} -FLAGS (\\Flagged)`);
  assert.ok(!joined(unstore.lines).includes('\\Flagged'));

  const all = await client.cmd('SEARCH ALL');
  assert.match(joined(all.lines), /\* SEARCH \d+/);
  assert.ok((await lastEvent((e) => e.method === 'SEARCH' && e.extra?.search?.includes('ALL'))).extra.search.includes('ALL'));

  const hdr = await client.cmd(`FETCH ${idx} BODY.PEEK[HEADER]`);
  const htxt = joined(hdr.lines);
  const subject = /^Subject: (.*)$/m.exec(htxt)[1].replace(/^Re:\s*/, '');
  const word = subject.split(/\s+/).find((w) => /[A-Za-z]{4,}/.test(w));
  const bySubj = await client.cmd(`SEARCH SUBJECT ${word}`);
  assert.ok(new RegExp(`\\* SEARCH [^\\n]*\\b${idx}\\b`).test(joined(bySubj.lines)), `subject search for ${word} finds ${idx}`);

  const fromAddr = /<([^>]+)>/.exec(/^From: .*$/m.exec(htxt)[0])[1];
  const byFrom = await client.cmd(`SEARCH FROM ${fromAddr}`);
  assert.ok(new RegExp(`\\* SEARCH [^\\n]*\\b${idx}\\b`).test(joined(byFrom.lines)), 'from search finds sender');

  const seenSearch = await client.cmd('SEARCH SEEN');
  assert.match(joined(seenSearch.lines), /\* SEARCH( |$)/);
  const badSearch = await client.cmd('SEARCH BOGUSKEY x');
  assert.match(badSearch.last, / BAD Unknown SEARCH key/);

  const grp = await client.cmd(`SEARCH (SUBJECT ${word})`);
  assert.ok(new RegExp(`\\* SEARCH [^\\n]*\\b${idx}\\b`).test(joined(grp.lines)), 'parenthesised group search');
  const notSeen = await client.cmd('SEARCH NOT SEEN');
  assert.match(joined(notSeen.lines), /\* SEARCH( |$)/);
  assert.match(notSeen.last, / OK SEARCH completed$/);

  const uidFetch = await client.cmd(`UID FETCH ${idx} (UID FLAGS)`);
  assert.match(joined(uidFetch.lines), new RegExp(`\\* ${idx} FETCH \\(UID ${idx} FLAGS`));

  const badFetch = await client.cmd(`FETCH ${idx} (BODYSTRUCTURE)`);
  assert.match(badFetch.last, / BAD (Unsupported|Unknown) FETCH item/);
  client.destroy();
});

test('APPEND literal is captured (hash event) and never stored', async (t) => {
  const { client } = await connectClient(t);
  await login(client);
  const sel1 = await client.cmd('SELECT INBOX');
  const before = Number(/\* (\d+) EXISTS/.exec(joined(sel1.lines))[1]);

  const msg = 'Subject: Literal hello\r\nFrom: a@example.test\r\n\r\nliteral body\r\n';
  const n = Buffer.byteLength(msg);
  const tag = `a${client.tagSeq + 1}`;
  client.send(`${tag} APPEND INBOX {${n}}`);
  const cont = await client.nextLine();
  assert.ok(cont.startsWith('+'), cont);
  // The literal is exactly n octets; the command CRLF follows it.
  client.sock.write(msg + '\r\n');
  const lines = await client.untilTagged(tag);
  assert.match(lines.at(-1), / OK APPEND completed$/);

  const ev = await lastEvent((e) => e.method === 'APPEND');
  assert.equal(ev.extra.dataBytes, n);
  assert.equal(ev.extra.dataSha256, createHash('sha256').update(msg).digest('hex'));
  assert.equal(ev.extra.mailbox, 'INBOX');

  const sel2 = await client.cmd('SELECT INBOX');
  assert.equal(Number(/\* (\d+) EXISTS/.exec(joined(sel2.lines))[1]), before, 'appended mail is dropped, count unchanged');
  client.destroy();
});

test('IDLE holds until DONE, then the session continues', async (t) => {
  const { client } = await connectClient(t);
  await login(client);
  await client.cmd('SELECT INBOX');
  const tag = `a${client.tagSeq + 1}`;
  client.send(`${tag} IDLE`);
  const begun = await client.nextLine();
  assert.equal(begun, `${tag} OK Idling`);
  client.send('DONE');
  const done = await client.nextLine();
  assert.equal(done, `${tag} OK Idle completed`);
  const noop = await client.cmd('NOOP');
  assert.match(noop.last, / OK NOOP completed$/);
  const ev = await lastEvent((e) => e.method === 'IDLE');
  assert.equal(ev.status, 200);
  client.destroy();
});

test('STARTTLS upgrade: real handshake, state reset, post-TLS CAPABILITY', async (t) => {
  const { client, greeting } = await connectClient(t);
  assert.ok(greeting.includes('STARTTLS'), greeting);
  // STARTTLS is only offered pre-auth (RFC 3501); after the upgrade the
  // session is back in the not-authenticated state.
  const r = await client.cmd('STARTTLS');
  assert.match(r.last, / OK Begin TLS negotiation$/);
  client.detach();
  client.sock.pause();
  const tlsSock = tlsConnect({ socket: client.sock, rejectUnauthorized: false, servername: `mail.${DOMAIN}` });
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error('TLS handshake timed out')), 10000);
    tlsSock.once('secureConnect', () => { clearTimeout(to); resolve(); });
    tlsSock.once('error', (e) => { clearTimeout(to); reject(e); });
  });
  client.attach(tlsSock);
  client.buf = '';
  const cap = await client.cmd('CAPABILITY');
  assert.ok(!cap.lines[0].includes('STARTTLS'), `post-TLS caps drop STARTTLS: ${cap.lines[0]}`);
  assert.ok(!cap.lines[0].includes('LOGINDISABLED'), `post-TLS caps drop LOGINDISABLED: ${cap.lines[0]}`);
  assert.ok(cap.lines[0].includes('SASL-IR'), `post-TLS caps keep SASL-IR: ${cap.lines[0]}`);
  const list = await client.cmd('LIST "" "*"');
  assert.match(list.last, / NO Not authenticated$/, 'login forgotten after STARTTLS');
  await login(client);
  const list2 = await client.cmd('LIST "" "*"');
  assert.match(joined(list2.lines), /"INBOX"/);
  const ev = await lastEvent((e) => e.method === 'STARTTLS');
  assert.equal(ev.tls, 'starttls');
  client.destroy();
});

test('per-command literal ceiling: cumulative bytes and literal count fail closed pre-auth', async (t) => {
  const cfg = { ...loadConfig({ TRAP_DOMAIN: DOMAIN, TRAP_DELAY_MS: '0', TRAP_PORT: '0', DASH_PORT: '0' }), delayMs: 0, host: '127.0.0.1', mailMaxBytes: 300, net: { ports: { imap: 0 }, idleMs: 30000, drainMs: 1000 } };
  const close2 = await imap.start({ cfg, world, censor: makeCensor(world), emit: () => {}, tarpit: { delay: async () => {} } });
  t.after(async () => { await close2(); });
  const fresh = async () => {
    const client = new Client(connect(close2.port, '127.0.0.1'));
    t.after(() => client.destroy());
    assert.match(await client.nextLine(), /^\* OK/);
    return client;
  };
  // Two 200-byte literals in one command: each is under the 300 cap, but
  // the cumulative 400 exceeds it — refused before the second is read.
  const c1 = await fresh();
  c1.send(`a1 LOGIN {200+}\r\n${'x'.repeat(200)} {200+}\r\n`);
  let sawToobig = false;
  for (let i = 0; i < 20 && !sawToobig; i++) {
    const line = await c1.nextLine();
    sawToobig = /^a1 NO \[TOOBIG\]/.test(line);
  }
  assert.ok(sawToobig, 'cumulative literal bytes over the per-command ceiling are refused');
  c1.destroy();
  // 65 one-byte literals: the count ceiling trips even though bytes are tiny.
  const c2 = await fresh();
  c2.send(`a1 LOGIN {1+}\r\n${'x {1+}\r\n'.repeat(64)}x\r\n`);
  let sawToobig2 = false;
  for (let i = 0; i < 20 && !sawToobig2; i++) {
    const line = await c2.nextLine();
    sawToobig2 = /^a1 NO \[TOOBIG\]/.test(line);
  }
  assert.ok(sawToobig2, 'literal count over the per-command ceiling is refused');
  c2.destroy();
  // And the listener is unharmed: a fresh connection still serves commands.
  const c3 = await fresh();
  const cap = await c3.cmd('CAPABILITY');
  assert.match(cap.last, / OK Capability completed$/);
  c3.destroy();
});
