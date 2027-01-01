// NNTP listener tests: raw-socket client against a fake ctx harness
// (real world/config/censor, tarpit as a recording spy with no sleeping).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import nntp, { decoyPw } from '../src/net/nntp.js';

const SECRET = 'nntp-test-secret-0123456789abcdef';
const DOT_CODES = {
  ARTICLE: [220], HEAD: [221], BODY: [222], XOVER: [224], OVER: [224],
  LIST: [215], NEWSGROUPS: [231], NEWGROUPS: [231], HELP: [100], CAPABILITIES: [101],
};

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
      this.buf += chunk.toString('utf8');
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
    this.closedPromise = new Promise((r) => socket.once('close', r));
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
  async readReply(verb = '') {
    const first = await this.readLine();
    assert.ok(first !== null, 'server closed while a reply was expected');
    const code = Number(first.slice(0, 3));
    const lines = [];
    if ((DOT_CODES[verb] || []).includes(code)) {
      for (;;) {
        const line = await this.readLine();
        assert.ok(line !== null, 'server closed inside a multi-line reply');
        if (line === '.') break;
        lines.push(line);
      }
    }
    return { code, first, lines };
  }
  sendLine(line) { this.socket.write(`${line}\r\n`); }
  async cmd(line) {
    this.sendLine(line);
    return this.readReply(String(line).trim().split(/\s+/)[0].toUpperCase());
  }
  async sendArticle(lines) {
    for (const l of lines) this.sendLine(l);
    this.sendLine('.');
    return this.readReply('');
  }
  destroy() { try { this.socket.destroy(); } catch { /* gone */ } }
}

function makeCtx(extra = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_MAX_ACTIVE: '50',
  });
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [], captures = [], delays = [];
  const ctx = {
    cfg, world, port: 0, host: '127.0.0.1',
    emit: (ev) => events.push(ev),
    capture: (entry) => captures.push(entry),
    censor: makeCensor(world),
    sidFor: (ip) => world.hex(8, 'sid', ip),
    tarpit: { delay: async (kind) => { delays.push(kind); } },
    ...extra,
  };
  return { cfg, world, events, captures, delays, ctx };
}

let harness, closeFn, port;
before(async () => {
  harness = makeCtx();
  closeFn = await nntp.start(harness.ctx);
  port = closeFn.port;
});
after(async () => { await closeFn(); });

async function connectClient(t) {
  const socket = net.connect(port, '127.0.0.1');
  socket.on('error', () => {});
  await waitEvent(socket, 'connect');
  const client = new RawClient(socket);
  t.after(() => client.destroy());
  client.greeting = await client.readLine();
  return client;
}
const lastEvent = (pred) => [...harness.events].reverse().find(pred);
async function firstGroup(c) {
  const rep = await c.cmd('LIST ACTIVE');
  assert.equal(rep.code, 215, rep.first);
  assert.ok(rep.lines.length >= 5);
  return rep.lines.map((l) => {
    const [name, last, first, status] = l.split(/\s+/);
    return { name, last: Number(last), first: Number(first), status };
  });
}

test('descriptor shape and ephemeral bind', () => {
  assert.equal(nntp.name, 'nntp');
  assert.equal(nntp.defaultPort, 119);
  assert.equal(nntp.transport, 'tcp');
  assert.equal(typeof nntp.start, 'function');
  assert.equal(typeof closeFn, 'function');
  assert.ok(Number.isInteger(port) && port > 0);
});

test('greeting is 200 with posting allowed on srv.<domain>', async (t) => {
  const c = await connectClient(t);
  assert.match(c.greeting, /^200 srv\.example\.test InterNetNews \(INN 2\.6\.1\) ready \(posting allowed\)$/);
  const ev = lastEvent((e) => e.method === 'CONNECT' && e.proto === 'nntp');
  assert.ok(ev && ev.status === 200 && ev.host === 'nntp');
});

test('CAPABILITIES is a minimal honest subset; unknown capability -> 500', async (t) => {
  const c = await connectClient(t);
  const rep = await c.cmd('CAPABILITIES');
  assert.equal(rep.code, 101, rep.first);
  for (const want of ['VERSION 2', 'READER', 'AUTHINFO USER PASS', 'OVER MSGID', 'POST', 'IHAVE', 'LIST ACTIVE NEWSGROUPS', 'MODE-READER']) {
    assert.ok(rep.lines.includes(want), `missing capability: ${want}`);
  }
  for (const unwanted of ['HDR', 'XHDR', 'NEWNEWS', 'STREAM', 'XPAT', 'LISTGROUP']) {
    assert.ok(!rep.lines.some((l) => l.split(/\s+/)[0] === unwanted), `advertised ${unwanted} but it is not implemented`);
  }
  const one = await c.cmd('CAPABILITIES READER');
  assert.deepEqual(one.lines, ['READER']);
  const bogus = await c.cmd('CAPABILITIES BOGUS');
  assert.equal(bogus.code, 500);
});

test('MODE READER, DATE, HELP, unknown command -> 500, QUIT -> 205 and closes', async (t) => {
  const c = await connectClient(t);
  assert.equal((await c.cmd('MODE READER')).code, 200);
  assert.equal((await c.cmd('MODE FROB')).code, 501);
  const date = await c.cmd('DATE');
  assert.equal(date.code, 223);
  assert.match(date.first, /^223 \d{14}$/);
  const help = await c.cmd('HELP');
  assert.equal(help.code, 100);
  assert.ok(help.lines.some((l) => l.startsWith('GROUP')));
  assert.equal((await c.cmd('XYZZY nonsense')).code, 500);
  assert.equal((await c.cmd('QUIT')).code, 205);
  const quitTimer = setTimeout(() => {}, 3000);
  quitTimer.unref?.();
  await Promise.race([c.closedPromise, new Promise((_, rej) => {
    const t = setTimeout(() => rej(new Error('no close after QUIT')), 3000);
    t.unref?.();
  })]);
  clearTimeout(quitTimer);
});

test('LIST arithmetic matches GROUP; unknown group/article selection errors', async (t) => {
  const c = await connectClient(t);
  // No group selected yet.
  assert.equal((await c.cmd('ARTICLE 1')).code, 412);
  assert.equal((await c.cmd('XOVER 1-2')).code, 412);

  const listed = await firstGroup(c);
  for (const g of listed) {
    assert.ok(g.status === 'y', 'status y matches the posting-allowed greeting');
    assert.ok(g.last >= g.first);
  }
  // count = last-first+1 is checked against the 211 line itself.
  const rep = await c.cmd(`GROUP ${listed[0].name}`);
  assert.equal(rep.code, 211, rep.first);
  const [, count, first, last, gname] = rep.first.split(/\s+/);
  assert.equal(gname, listed[0].name);
  assert.equal(Number(count), Number(last) - Number(first) + 1);
  assert.equal(Number(first), listed[0].first);
  assert.equal(Number(last), listed[0].last);
  const ev = lastEvent((e) => e.method === 'GROUP' && e.group === listed[0].name);
  assert.ok(ev && ev.status === 211 && ev.count === Number(count));
  assert.equal((await c.cmd('GROUP no.such.group')).code, 411);
  assert.equal((await c.cmd('GROUP')).code, 501);
});

test('XOVER/OVER lines, ARTICLE/HEAD/BODY/STAT by number and message-id, deterministic', async (t) => {
  const c = await connectClient(t);
  const listed = await firstGroup(c);
  const g = listed[0];
  assert.equal((await c.cmd(`GROUP ${g.name}`)).code, 211);
  const lo = g.first, hi = g.first + 2;
  const over = await c.cmd(`XOVER ${lo}-${hi}`);
  assert.equal(over.code, 224, over.first);
  assert.equal(over.lines.length, 3);
  const fields = over.lines.map((l) => l.split('\t'));
  assert.deepEqual(fields.map((f) => Number(f[0])), [lo, lo + 1, lo + 2]);
  for (const f of fields) {
    assert.ok(f.length >= 9, `overview fields: ${f.length}`);
    assert.ok(f[1].length > 0);
    assert.match(f[2], /<[^>]+@[^>]+>/);
    assert.ok(!Number.isNaN(Date.parse(f[3])));
    assert.match(f[4], /^<[^<>]+@srv\.example\.test>$/);
    assert.equal(f[5], '');
    assert.match(f[6], /^\d+$/);
    assert.match(f[7], /^\d+$/);
    assert.ok(f[8].includes(`${g.name}:${f[0]}`));
  }
  const dates = fields.map((f) => Date.parse(f[3]));
  assert.ok(dates[0] < dates[1] && dates[1] < dates[2], 'article dates increase with number');
  // OVER is an alias and repeats byte-identical lines.
  const over2 = await c.cmd(`OVER ${lo}-${hi}`);
  assert.deepEqual(over2.lines, over.lines);

  const num = lo + 1;
  const msgid = fields[1][4];
  const art = await c.cmd(`ARTICLE ${num}`);
  assert.equal(art.code, 220, art.first);
  assert.equal(art.first, `220 ${num} ${msgid}`);
  const blank = art.lines.indexOf('');
  assert.ok(blank > 0, 'headers/body separator present');
  const headers = art.lines.slice(0, blank);
  const body = art.lines.slice(blank + 1);
  assert.ok(headers.some((l) => l === `Message-ID: ${msgid}`));
  assert.ok(headers.some((l) => l.startsWith('Subject: ')));
  assert.ok(headers.some((l) => l === `Newsgroups: ${g.name}`));
  assert.ok(body.length > 0);
  assert.ok(Buffer.byteLength(`${art.lines.join('\r\n')}\r\n`) > 0);

  const head = await c.cmd(`HEAD ${num}`);
  assert.equal(head.code, 221, head.first);
  assert.deepEqual(head.lines, headers);
  assert.ok(!head.lines.includes(''));
  const bodyRep = await c.cmd(`BODY ${num}`);
  assert.equal(bodyRep.code, 222, bodyRep.first);
  assert.deepEqual(bodyRep.lines, body);
  assert.ok(!bodyRep.lines.some((l) => l.startsWith('Subject:')));
  const stat = await c.cmd(`STAT ${num}`);
  assert.equal(stat.first, `223 ${num} ${msgid}`);

  // Message-id lookup switches the current group/article.
  const other = listed.find((x) => x.name !== g.name);
  assert.equal((await c.cmd(`GROUP ${other.name}`)).code, 211);
  const stat2 = await c.cmd(`STAT ${msgid}`);
  assert.equal(stat2.first, `223 ${num} ${msgid}`);
  const stat3 = await c.cmd('STAT');
  assert.equal(stat3.first, `223 ${num} ${msgid}`);
  const art2 = await c.cmd(`ARTICLE ${msgid}`);
  assert.equal(art2.code, 220);
  assert.deepEqual(art2.lines, art.lines);

  const ev = lastEvent((e) => e.method === 'ARTICLE' && e.articleNum === num);
  assert.ok(ev && ev.group === g.name && ev.msgid === msgid);

  // Range forms: open-ended and single.
  const open = await c.cmd(`XOVER ${g.last - 1}-`);
  assert.equal(open.lines.length, 2);
  const single = await c.cmd(`XOVER ${num}`);
  assert.deepEqual(single.lines, [over.lines[1]]);
});

test('article errors: 423 bad number, 430 unknown message-id, 501 bad syntax', async (t) => {
  const c = await connectClient(t);
  const listed = await firstGroup(c);
  assert.equal((await c.cmd(`GROUP ${listed[0].name}`)).code, 211);
  assert.equal((await c.cmd('ARTICLE 999999')).code, 423);
  assert.equal((await c.cmd('ARTICLE <nope@srv.example.test>')).code, 430);
  assert.equal((await c.cmd('ARTICLE banana')).code, 501);
  assert.equal((await c.cmd('STAT <missing')).code, 501);
});

test('AUTHINFO USER/PASS: 381 then decoy accept 281, marks only, tarpit on auth', async (t) => {
  const login = harness.world.person(7).login;
  const pw = decoyPw(harness.world, login);
  const c = await connectClient(t);
  const authBefore = harness.delays.filter((d) => d === 'auth').length;
  assert.equal((await c.cmd(`AUTHINFO USER ${login}`)).code, 381);
  const ok = await c.cmd(`AUTHINFO PASS ${pw}`);
  assert.equal(ok.code, 281, ok.first);
  assert.ok(harness.delays.filter((d) => d === 'auth').length > authBefore, 'tarpit delayed the auth verdict');
  let ev = lastEvent((e) => e.method === 'AUTH' && e.cmd === 'AUTHINFO PASS' && e.status === 281);
  assert.ok(ev && ev.credOk === true && ev.authOk === true && ev.user === login);
  assert.match(ev.passMark, /^\[hidden:[0-9a-f]+\]$/);
  assert.equal(ev.credMark, ev.passMark);
  assert.ok(!JSON.stringify(ev).includes(pw), 'raw password must not appear in the event');
  const cap = harness.captures.find((x) => x.method === 'AUTH' && x.status === 281);
  assert.ok(cap && !JSON.stringify(cap).includes(pw));

  // Decoy layer: an arbitrary password after a USER also opens the fake layer.
  const c2 = await connectClient(t);
  assert.equal((await c2.cmd('AUTHINFO USER somebody')).code, 381);
  assert.equal((await c2.cmd('AUTHINFO PASS whatever123')).code, 281);

  // PASS with no pending USER fails (481) after the same kind of delay.
  const before2 = harness.delays.filter((d) => d === 'auth').length;
  const c3 = await connectClient(t);
  assert.equal((await c3.cmd('AUTHINFO PASS whatever123')).code, 481);
  assert.ok(harness.delays.filter((d) => d === 'auth').length > before2);
  ev = lastEvent((e) => e.method === 'AUTH' && e.status === 481);
  assert.ok(ev && ev.credOk === false);
  assert.ok(!JSON.stringify(ev).includes('whatever123'));
  assert.equal((await c3.cmd('AUTHINFO USER')).code, 501);
  assert.equal((await c3.cmd('AUTHINFO FROB x')).code, 501);
});

test('POST is captured and discarded: 240 fake-id, dot-unstuffing, never stored', async (t) => {
  const c = await connectClient(t);
  const listed = await firstGroup(c);
  const gname = listed[0].name;
  assert.equal((await c.cmd('POST')).code, 340);
  const rep = await c.sendArticle([
    'From: Poster <poster@example.test>',
    `Newsgroups: ${gname}`,
    'Subject: Dot stuffing test',
    '',
    '..leading dot kept',
    'body-secret-line that must not be kept',
  ]);
  assert.equal(rep.code, 240, rep.first);
  assert.match(rep.first, /^240 Article posted <[^<>]+@srv\.example\.test>$/);
  const ev = lastEvent((e) => e.method === 'POST' && e.status === 240);
  assert.ok(ev);
  assert.equal(ev.subject, 'Dot stuffing test');
  assert.ok(ev.postedBytes > 100);
  assert.deepEqual(ev.groups, [gname]);
  assert.ok(!JSON.stringify(ev).includes('body-secret-line'), 'posted body is discarded, not retained');
  assert.ok(!JSON.stringify(ev).includes('leading dot kept'));
  // The fake message-id was never stored: looking it up finds nothing.
  const postedId = rep.first.split(/\s+/).pop();
  assert.equal((await c.cmd(`GROUP ${gname}`)).code, 211);
  assert.equal((await c.cmd(`ARTICLE ${postedId}`)).code, 430);
});

test('IHAVE is captured and discarded: 335 then 235', async (t) => {
  const c = await connectClient(t);
  const listed = await firstGroup(c);
  const rep335 = await c.cmd('IHAVE <offer@srv.example.test>');
  assert.equal(rep335.code, 335);
  const rep = await c.sendArticle([
    'From: Poster <poster@example.test>',
    `Newsgroups: ${listed[0].name}`,
    'Subject: Ihave transfer test',
    '',
    'transferred body line',
  ]);
  assert.equal(rep.code, 235, rep.first);
  const ev = lastEvent((e) => e.method === 'IHAVE' && e.status === 235);
  assert.ok(ev && ev.subject === 'Ihave transfer test' && ev.postedBytes > 50);
});

test('oversize POST is refused 441 after consuming to the dot', async (t) => {
  const small = makeCtx({ maxPostBytes: 48 });
  const closeSmall = await nntp.start(small.ctx);
  t.after(async () => { await closeSmall(); });
  const socket = net.connect(closeSmall.port, '127.0.0.1');
  socket.on('error', () => {});
  await waitEvent(socket, 'connect');
  const c = new RawClient(socket);
  t.after(() => c.destroy());
  assert.match(await c.readLine(), /^200 /);
  assert.equal((await c.cmd('POST')).code, 340);
  const rep = await c.sendArticle([
    'Subject: this subject alone pushes the posted article past the cap',
    '',
    'and a body line on top of that',
  ]);
  assert.equal(rep.code, 441, rep.first);
  const ev = [...small.events].reverse().find((e) => e.method === 'POST' && e.status === 441);
  assert.ok(ev && ev.outcome === 'too-big' && ev.postedBytes > 48);
  // The stream stayed in sync: a fresh command still answers.
  assert.equal((await c.cmd('DATE')).code, 223);
});
