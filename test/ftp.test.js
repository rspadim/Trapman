import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import ftp, { decoyPw } from '../src/net/ftp.js';
import { makeContentStore } from '../src/contentstore.js';

const SECRET = 'ftp-test-secret-ftp-test-secret-0123456789';
const STOR_CAP = 1024 * 1024;
let ctx, world, events, captures, close, port;

function makeCtx(extraCfg = {}, extraCtx = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1',
    TRAP_RATE: '10000', TRAP_BURST: '100000', ...extraCfg,
  });
  const w = makeWorld(makeSeed(SECRET), cfg);
  const evs = [], caps = [];
  return {
    cfg, world: w, events: evs, captures: caps,
    ctx: {
      cfg, config: cfg, world: w, seed: makeSeed(SECRET), censor: makeCensor(w),
      port: 0, host: '127.0.0.1', delayMs: 0, idleMs: 10000,
      emit: (e) => evs.push(e), events: { emit: (e) => evs.push(e) },
      capture: (e) => caps.push(e),
      ...extraCtx,
    },
  };
}

class Client {
  constructor(p) {
    this.sock = connect(p, '127.0.0.1');
    this.lines = [];
    this.waiters = [];
    this.buf = '';
    this.sock.on('data', (d) => {
      this.buf += d.toString('utf8');
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i).replace(/\r$/, '');
        this.buf = this.buf.slice(i + 1);
        if (this.waiters.length) this.waiters.shift()(line);
        else this.lines.push(line);
      }
    });
    this.sock.on('error', () => {});
    this.closed = new Promise((r) => this.sock.once('close', r));
  }
  line() {
    if (this.lines.length) return Promise.resolve(this.lines.shift());
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('timeout waiting for FTP line')), 8000); to.unref?.();
      this.waiters.push((v) => { clearTimeout(to); resolve(v); });
    });
  }
  async reply() {
    const first = await this.line();
    const m = /^(\d{3})([ -])/.exec(first);
    if (!m) return { code: 0, text: first, lines: [first] };
    const code = Number(m[1]);
    if (m[2] !== '-') return { code, text: first, lines: [first] };
    const lines = [first];
    for (;;) {
      const l = await this.line();
      lines.push(l);
      if (l.startsWith(`${m[1]} `)) break;
    }
    return { code, text: lines.join('\n'), lines };
  }
  async cmd(s) {
    this.sock.write(`${s}\r\n`);
    return this.reply();
  }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

async function connectClient(p = port) {
  const c = new Client(p);
  c.greeting = await c.reply();
  return c;
}
async function eof(c) {
  await Promise.race([c.closed, new Promise((_, rej) => { const to = setTimeout(() => rej(new Error('expected EOF')), 5000); to.unref?.(); })]);
}
function openData(host, p) {
  const sock = connect(p, host);
  const chunks = [];
  sock.on('data', (d) => chunks.push(d));
  sock.on('error', () => {});
  const closed = new Promise((r) => sock.once('close', r));
  return {
    sock, closed,
    text: async () => {
      await Promise.race([closed, new Promise((_, rej) => { const to = setTimeout(() => rej(new Error('timeout waiting for data EOF')), 8000); to.unref?.(); })]);
      return Buffer.concat(chunks).toString('utf8');
    },
    destroy: () => { try { sock.destroy(); } catch { /* ignore */ } },
  };
}
function parsePasv(reply) {
  const m = /\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)/.exec(reply.text);
  assert.ok(m, reply.text);
  return { host: m.slice(1, 5).join('.'), port: Number(m[5]) * 256 + Number(m[6]) };
}
async function pasvData(c) {
  const r = await c.cmd('PASV');
  assert.equal(r.code, 227, r.text);
  const { host, port: p } = parsePasv(r);
  assert.equal(host, '127.0.0.1');
  assert.ok(p > 0);
  return openData(host, p);
}
async function loginAnon(c) {
  assert.equal((await c.cmd('USER anonymous')).code, 331);
  const r = await c.cmd('PASS analyst@example.com');
  assert.equal(r.code, 230, r.text);
  return r;
}
const lastEvent = (pred) => [...events].reverse().find(pred);

before(async () => {
  const m = makeCtx();
  world = m.world; events = m.events; captures = m.captures; ctx = m.ctx;
  close = await ftp.start(ctx);
  port = close.port;
});
after(async () => { if (close) await close(); });

test('descriptor shape and ephemeral bind', () => {
  assert.equal(ftp.name, 'ftp');
  assert.equal(ftp.defaultPort, 21);
  assert.equal(ftp.transport, 'tcp');
  assert.equal(typeof ftp.start, 'function');
  assert.equal(typeof close, 'function');
  assert.ok(Number.isInteger(port) && port > 0);
  assert.equal(close.port, port);
  assert.ok(close.server && typeof close.server.listen === 'function');
  assert.equal(typeof close.drain, 'function');
});

test('greeting is vsFTPd-style on the world machine', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  assert.equal(c.greeting.code, 220);
  assert.equal(c.greeting.text, `220 ${world.hostName('srv')} FTP server (vsFTPd 3.0.3) ready.`);
  const ev = lastEvent((e) => e.method === 'CONNECT' && e.proto === 'ftp');
  assert.ok(ev && ev.status === 220 && ev.host === 'ftp' && ev.path === '/ftp/');
});

test('pre-auth surface: SYST, FEAT advertises only implemented features, AUTH TLS refused cleanly', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  const syst = await c.cmd('SYST');
  assert.equal(syst.code, 215);
  assert.match(syst.text, /^215 UNIX Type: L8$/);

  const feat = await c.cmd('FEAT');
  assert.equal(feat.code, 211);
  for (const want of [' MDTM', ' UTF8', ' SIZE', ' PASV', ' EPSV']) {
    assert.ok(feat.lines.includes(want), `FEAT should include ${want}: ${feat.text}`);
  }
  assert.ok(feat.lines.some((l) => l.startsWith(' MLST ')), feat.text);
  assert.ok(!feat.lines.some((l) => /AUTH|TVFS|EPRT/.test(l)), `FEAT must not advertise unimplemented features: ${feat.text}`);

  assert.equal((await c.cmd('OPTS UTF8 ON')).code, 200);
  assert.equal((await c.cmd('AUTH TLS')).code, 522);
  assert.equal((await c.cmd('PBSZ 0')).code, 522);
  assert.equal((await c.cmd('PROT P')).code, 522);
  assert.equal((await c.cmd('ACCT foo')).code, 530);
  assert.equal((await c.cmd('PWD')).code, 530);
  assert.equal((await c.cmd('LIST')).code, 530);
  assert.equal((await c.cmd('NOOP')).code, 200);
  assert.equal((await c.cmd('FROBNICATE 3')).code, 500);
});

test('anonymous login is accepted read-only and the password is only a censor mark', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  assert.equal((await c.cmd('USER anonymous')).code, 331);
  const userEv = lastEvent((e) => e.method === 'USER');
  assert.equal(userEv.user, 'anonymous');
  assert.equal(userEv.status, 331);
  assert.ok(!('pass' in userEv) && !('credMark' in userEv));

  const r = await c.cmd('PASS analyst@example.com');
  assert.equal(r.code, 230);
  const ev = lastEvent((e) => e.method === 'PASS');
  assert.equal(ev.credOk, true);
  assert.equal(ev.anon, true);
  assert.equal(ev.user, 'anonymous');
  assert.match(ev.credMark, /^\[hidden:[0-9a-f]+\]$/);
  assert.ok(!JSON.stringify(ev).includes('analyst@example.com'), 'raw PASS value must not appear in the event');

  const pwd = await c.cmd('PWD');
  assert.equal(pwd.code, 257);
  assert.match(pwd.text, /^257 "\/" is the current directory\.$/);
  assert.equal((await c.cmd('QUIT')).code, 221);
  await eof(c);
});

test('seeded decoy password logs a world person in', async (t) => {
  let found = null;
  for (let n = 0; n < 40 && !found; n++) {
    const login = world.person(n).login;
    const pw = decoyPw(world, login);
    const c = await connectClient();
    assert.equal((await c.cmd(`USER ${login}`)).code, 331);
    const r = await c.cmd(`PASS ${pw}`);
    if (r.code === 230) found = { c, login, pw };
    else c.destroy();
  }
  assert.ok(found, 'expected at least one seeded decoy login in the first 40 people');
  t.after(() => found.c.destroy());
  const ev = lastEvent((e) => e.method === 'PASS' && e.user === found.login);
  assert.equal(ev.credOk, true);
  assert.equal(ev.anon, false);
  assert.ok(!JSON.stringify(ev).includes(found.pw));
  assert.equal((await found.c.cmd('PWD')).code, 257);
});

test('bad passwords: uniform verdict, no enumeration oracle, 3 strikes then 421 and EOF', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  const login = world.person(5).login;
  for (let i = 0; i < 3; i++) {
    assert.equal((await c.cmd(`USER ${login}`)).code, 331);
    const r = await c.cmd(`PASS wrongpass${i}`);
    assert.equal(r.code, 530, r.text);
    assert.match(r.text, /^530 Login incorrect\.$/);
  }
  const ev421 = await c.reply();
  assert.equal(ev421.code, 421);
  await eof(c);
  const passEvs = events.filter((e) => e.method === 'PASS' && e.user === login);
  assert.equal(passEvs.at(-1).attempts, 3);
  assert.ok(!JSON.stringify(passEvs).includes('wrongpass0'), 'raw failed passwords must not be logged');

  const c2 = await connectClient();
  t.after(() => c2.destroy());
  assert.equal((await c2.cmd('USER nosuchuser99')).code, 331);
  const r2 = await c2.cmd('PASS whatever');
  assert.equal(r2.code, 530);
  assert.match(r2.text, /^530 Login incorrect\.$/, 'unknown user must be indistinguishable from a bad password');
});

test('a world token from another service authenticates and links via issuer', async (t) => {
  const token = world.cred('store', '0123abcd');
  const login = world.person(3).login;
  const c = await connectClient();
  t.after(() => c.destroy());
  assert.equal((await c.cmd(`USER ${login}`)).code, 331);
  assert.equal((await c.cmd(`PASS ${token}`)).code, 230);
  const ev = lastEvent((e) => e.method === 'PASS' && e.credOk);
  assert.equal(ev.issuer, '0123abcd');
  assert.equal(ev.auth, true);
  assert.equal(ev.credMark, token, 'our own tokens stay readable as marks');
});

test('TYPE/MODE/STRU and CWD/CDUP navigation over the fake tree', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('TYPE I')).code, 200);
  assert.equal((await c.cmd('TYPE A')).code, 200);
  assert.equal((await c.cmd('TYPE X')).code, 504);
  assert.equal((await c.cmd('TYPE I')).code, 200);
  assert.equal((await c.cmd('MODE S')).code, 200);
  assert.equal((await c.cmd('MODE X')).code, 504);
  assert.equal((await c.cmd('STRU F')).code, 200);

  assert.equal((await c.cmd('CWD docs')).code, 250);
  assert.match((await c.cmd('PWD')).text, /^257 "\/docs" is the current directory\.$/);
  assert.equal((await c.cmd('CWD nope')).code, 550);
  assert.equal((await c.cmd('CWD readme.txt')).code, 550);
  assert.equal((await c.cmd('CDUP')).code, 250);
  assert.match((await c.cmd('PWD')).text, /^257 "\/" is the current directory\.$/);
  assert.equal((await c.cmd('CWD /docs')).code, 250);
  assert.equal((await c.cmd('CWD ..')).code, 250);
});

test('PASV LIST/NLST/MLSD and SIZE/MDTM/RETR agree with each other', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('TYPE I')).code, 200);

  // LIST over a pre-connected data socket.
  let data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('LIST')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const listText = await data.text();
  const rows = listText.trim().split('\r\n');
  const readmeRow = rows.find((l) => l.endsWith(' readme.txt'));
  assert.ok(readmeRow, listText);
  assert.match(readmeRow, /^drwxr-xr-x |^-rw-r--r-- /);
  assert.ok(rows.some((l) => l.startsWith('drwx') && l.endsWith(' docs')), listText);
  const listSize = Number(readmeRow.trim().split(/\s+/)[4]);

  // SIZE / MDTM on the control channel.
  const sizeReply = await c.cmd('SIZE readme.txt');
  assert.equal(sizeReply.code, 213);
  assert.equal(Number(sizeReply.text.split(' ')[1]), listSize);
  const mdtmReply = await c.cmd('MDTM readme.txt');
  assert.equal(mdtmReply.code, 213);
  assert.match(mdtmReply.text, /^213 \d{14}$/);
  const mdtm = mdtmReply.text.split(' ')[1];
  assert.equal((await c.cmd('SIZE nope.txt')).code, 550);
  assert.equal((await c.cmd('MDTM nope.txt')).code, 550);

  // MLSD facts must carry the same size and modify time.
  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('MLSD')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const mlsdText = await data.text();
  const mlsdReadme = mlsdText.trim().split('\r\n').find((l) => l.endsWith(' readme.txt'));
  assert.ok(mlsdReadme, mlsdText);
  assert.match(mlsdReadme, /^Type=file;Size=\d+;Modify=\d{14};Perm=[^;]+; readme\.txt$/);
  assert.equal(Number(/Size=(\d+)/.exec(mlsdReadme)[1]), listSize);
  assert.equal(/Modify=(\d{14})/.exec(mlsdReadme)[1], mdtm);

  // NLST: bare names only.
  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('NLST')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const nlstNames = (await data.text()).trim().split('\r\n');
  assert.ok(nlstNames.includes('readme.txt') && nlstNames.includes('docs'), nlstNames.join(','));
  assert.ok(nlstNames.every((l) => !/\s/.test(l)), 'NLST lines are bare names');

  // RETR: exact bytes, coherent with SIZE in binary mode.
  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR readme.txt')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const retr = await data.text();
  assert.equal(Buffer.byteLength(retr), listSize);
  assert.ok(retr.includes('vsFTPd 3.0.3'));
  assert.ok(retr.includes(world.hostName('srv')));
  const retrEv = lastEvent((e) => e.method === 'RETR');
  assert.equal(retrEv.dataBytes, listSize);
  assert.equal(retrEv.status, 226);

  // MLST on the control channel mirrors the same facts.
  const mlst = await c.cmd('MLST readme.txt');
  assert.equal(mlst.code, 250);
  assert.ok(mlst.text.includes(`Size=${listSize}`), mlst.text);
  assert.ok(mlst.text.includes(`Modify=${mdtm}`), mlst.text);
});

test('RETR of the backup file carries a live world token (bait)', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  const data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR docs/backup-token.txt')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const text = await data.text();
  const words = text.split(/\s+/).map((w) => w.replace(/[^A-Za-z0-9_.-]/g, '')).filter(Boolean);
  assert.ok(words.some((w) => world.isToken(w)), `expected a world token in backup-token.txt:\n${text}`);
});

test('data socket may connect after LIST has answered 150', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  const r = await c.cmd('PASV');
  assert.equal(r.code, 227);
  const { host, port: p } = parsePasv(r);
  const listReplyP = c.cmd('LIST');
  assert.equal((await listReplyP).code, 150);
  const data = openData(host, p);
  t.after(() => data.destroy());
  assert.equal((await c.reply()).code, 226);
  assert.ok((await data.text()).includes('readme.txt'));
});

test('EPSV gives an extended passive port on the same listener mechanics', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  const r = await c.cmd('EPSV');
  assert.equal(r.code, 229, r.text);
  const m = /\|\|\|(\d+)\|/.exec(r.text);
  assert.ok(m, r.text);
  const data = openData('127.0.0.1', Number(m[1]));
  t.after(() => data.destroy());
  assert.equal((await c.cmd('NLST')).code, 150);
  assert.equal((await c.reply()).code, 226);
  assert.ok((await data.text()).split('\r\n').includes('readme.txt'));
});

test('LIST without PASV is 425, RETR of a missing file is 550 and closes the data socket', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('LIST')).code, 425);

  const data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR nope.txt')).code, 550);
  await Promise.race([data.closed, new Promise((_, rej) => { const to = setTimeout(() => rej(new Error('data socket should be closed by the 550')), 5000); to.unref?.(); })]);

  const data2 = await pasvData(c);
  t.after(() => data2.destroy());
  assert.equal((await c.cmd('LIST nope')).code, 550);
});

test('PORT/EPRT active mode is refused with 425 and the request is logged, never connected out', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  const r = await c.cmd('PORT 127,0,0,1,4,20');
  assert.equal(r.code, 425);
  const ev = lastEvent((e) => e.method === 'PORT');
  assert.equal(ev.status, 425);
  assert.equal(ev.portReq, '127,0,0,1,4,20');
  assert.equal((await c.cmd('EPRT |1|127.0.0.1|1020|')).code, 425);
  // A refused PORT does not poison the session: PASV still works.
  const data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('NLST')).code, 150);
  assert.equal((await c.reply()).code, 226);
  await data.text();
});

test('STOR/STOU sink uploads, count capped bytes and never write to the real filesystem', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('TYPE I')).code, 200);

  const name = 'ftp-sink-probe-upload.txt';
  let data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd(`STOR ${name}`)).code, 150);
  const payload = 'hello ftp sink\n';
  data.sock.end(payload);
  assert.equal((await c.reply()).code, 226);
  let ev = lastEvent((e) => e.method === 'STOR');
  assert.equal(ev.dataBytes, Buffer.byteLength(payload));
  assert.equal(existsSync(join(process.cwd(), name)), false, 'STOR must not create a real file');
  assert.equal(existsSync(join(process.cwd(), 'docs', name)), false);

  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('STOU ftp-sink-probe-unique.txt')).code, 150);
  data.sock.end('stou-bytes');
  assert.equal((await c.reply()).code, 226);
  ev = lastEvent((e) => e.method === 'STOU');
  assert.equal(ev.dataBytes, 10);

  // Over the 1 MB cap: only compressed-sized uploads are accepted — the
  // sink aborts with 552 instead of swallowing the expanded stream.
  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('STOR big.bin')).code, 150);
  data.sock.end(Buffer.alloc(STOR_CAP + 1234, 0x78));
  assert.equal((await c.reply()).code, 552);
  ev = lastEvent((e) => e.method === 'STOR' && e.arg === 'big.bin');
  assert.equal(ev.dataBytes, STOR_CAP);
  assert.equal(ev.dataOverflow, true);

  // Missing parent directory: refused before any data flows.
  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('STOR no/such/file.txt')).code, 550);
});

test('DELE/MKD/RMD/RNFR are read-only refusals', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  for (const cmd of ['DELE readme.txt', 'MKD newdir', 'RMD docs', 'RNFR readme.txt', 'RNTO other.txt']) {
    const r = await c.cmd(cmd);
    assert.equal(r.code, 550, `${cmd}: ${r.text}`);
    assert.match(r.text, /Permission denied\.$/);
  }
  // The tree is untouched afterwards.
  assert.equal((await c.cmd('SIZE readme.txt')).code, 213);
});

test('overlong control line is refused and the session ends', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  c.sock.write(`${'X'.repeat(9000)}\r\n`);
  const r = await c.reply();
  assert.equal(r.code, 500);
  assert.match(r.text, /Line too long/);
  await eof(c);
});

test('compact world: anonymous LIST and RETR stay coherent, bait token verifies', async (t) => {
  const m = makeCtx({ TRAP_COMPACT: '1' });
  const close2 = await ftp.start(m.ctx);
  t.after(async () => { await close2(); });
  assert.ok(close2.port > 0);
  const c = await connectClient(close2.port);
  t.after(() => c.destroy());
  await loginAnon(c);
  let data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('LIST')).code, 150);
  assert.equal((await c.reply()).code, 226);
  assert.ok((await data.text()).includes('readme.txt'));

  data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR docs/backup-token.txt')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const text = await data.text();
  const words = text.split(/\s+/).map((w) => w.replace(/[^A-Za-z0-9_.-]/g, '')).filter(Boolean);
  assert.ok(words.some((w) => m.world.isToken(w)), `compact bait token should verify:\n${text}`);
});

test('closeFn is idempotent, drain drops open sessions, and the port refuses afterwards', async (t) => {
  const m = makeCtx();
  const close2 = await ftp.start(m.ctx);
  const p2 = close2.port;
  const c = await connectClient(p2);
  t.after(() => c.destroy());
  await loginAnon(c);
  await close2.drain(50);
  await eof(c);
  await close2();
  await close2();
  const refused = await new Promise((resolve) => {
    const s = connect(p2, '127.0.0.1');
    s.once('connect', () => { s.destroy(); resolve(false); });
    s.once('error', () => resolve(true));
  });
  assert.equal(refused, true);
});

test('TRAP_CONTENTSTORE=1: RETR of a docs file is the store rendering for this sid', async (t) => {
  const m = makeCtx({ TRAP_CONTENTSTORE: '1' });
  const close2 = await ftp.start(m.ctx);
  t.after(async () => { await close2(); });
  const c = await connectClient(close2.port);
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('TYPE I')).code, 200);
  const store = makeContentStore(m.world, { cfg: m.cfg });
  const slug = store.docForPath('ftp', '/docs/backup-token.txt');
  // Mirror FTP sid derivation: no ctx.sidFor/clientKey, so
  // sid = world.hex(8, 'sid', clientKeyOf('127.0.0.1')).
  const sid = m.world.hex(8, 'sid', '127.0.0.1');
  const expected = store.render(slug, sid);
  const sizeReply = await c.cmd('SIZE docs/backup-token.txt');
  assert.equal(sizeReply.code, 213);
  assert.equal(Number(sizeReply.text.split(' ')[1]), Buffer.byteLength(expected, 'utf8'));
  const data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR docs/backup-token.txt')).code, 150);
  assert.equal((await c.reply()).code, 226);
  assert.equal(await data.text(), expected);
  // Root build-time files stay static when the flag is on.
  const data2 = await pasvData(c);
  t.after(() => data2.destroy());
  assert.equal((await c.cmd('RETR readme.txt')).code, 150);
  assert.equal((await c.reply()).code, 226);
  assert.ok((await data2.text()).includes('vsFTPd 3.0.3'));
  // Listings expose the whole catalogue by its canonical names, corpus
  // included, with sizes matching the rendered bytes for this sid.
  const listData = await pasvData(c);
  t.after(() => listData.destroy());
  assert.equal((await c.cmd('LIST /docs')).code, 150);
  assert.equal((await c.reply()).code, 226);
  const listing = await listData.text();
  for (const d of store.docs()) assert.ok(listing.includes(`${d.slug}.txt`), `LIST shows ${d.slug}.txt`);
  const mlst = await c.cmd('MLST /docs/grant-cycle-handover.txt');
  assert.equal(mlst.code, 250);
  const sizeM = /Size=(\d+)/.exec(mlst.lines.join('\n'));
  assert.ok(sizeM, 'MLST reports a size');
  assert.equal(Number(sizeM[1]), Buffer.byteLength(store.render('grant-cycle-handover', sid), 'utf8'));
});

test('restricted dirs deny CWD/RETR/LIST/SIZE/MLST with 550', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  assert.equal((await c.cmd('CWD /hr')).code, 550);
  assert.equal((await c.cmd('CWD /finance')).code, 550);
  assert.equal((await c.cmd('SIZE /hr/payroll-2024.txt')).code, 550);
  assert.equal((await c.cmd('MLST /finance/budget-2024.xlsx')).code, 550);
  const data = await pasvData(c);
  t.after(() => data.destroy());
  assert.equal((await c.cmd('RETR /hr/payroll-2024.txt')).code, 550);
  const data2 = await pasvData(c);
  t.after(() => data2.destroy());
  assert.equal((await c.cmd('LIST /finance')).code, 550);
});

test('flaky downloads abort mid-transfer on deterministic attempts, then succeed whole', async (t) => {
  const c = await connectClient();
  t.after(() => c.destroy());
  await loginAnon(c);
  let full = null;
  for (let attempt = 1; attempt <= 8; attempt++) {
    const expectFail = world.int(100, 'ftp', 'flaky', '/docs/notes.txt', attempt) % 100 < 35;
    const data = await pasvData(c);
    t.after(() => data.destroy());
    const r = await c.cmd('RETR /docs/notes.txt');
    const body = await data.text();
    if (expectFail) {
      assert.equal((await c.reply()).code, 451, `attempt ${attempt} should abort`);
      assert.ok(body.length > 0 && (!full || body.length < full.length), `attempt ${attempt} partial`);
    } else {
      assert.equal(r.code, 150, `attempt ${attempt}`);
      assert.equal((await c.reply()).code, 226, `attempt ${attempt}`);
      full = body;
    }
  }
  assert.ok(full && full.length > 0, 'eventually succeeds whole');
});
