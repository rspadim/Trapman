// SMB2/SMB1 listener tests: raw Buffer client against a fake ctx harness.
//
// NOTE (spec SS11): the crafted Type3 below computes its NetNTLMv2 proof with
// the implementation's own pure-JS MD4 helper (__internals). That is accepted
// for a unit test, and the helper is independently pinned here against
// RFC 1320 answers and the well-known NtHash("password") answer.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { createHmac } from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import smb, { __internals } from '../src/net/smb.js';
import { makeContentStore } from '../src/contentstore.js';

const SECRET = 'test-secret-test-secret-test-secret';
const cfg0 = loadConfig({ TRAP_DOMAIN: 'tarnwick.localhost', TRAP_DELAY_MS: '0', TRAP_EPOCH: '2026-12-20' });
const world = makeWorld(makeSeed(SECRET), cfg0);
const persona = __internals.personaOf(world);
const events = [];
const captures = [];

function ctxFor(extra = {}) {
  const { smb1, ...rest } = extra;
  return {
    cfg: {
      ...cfg0, delayMs: 0, host: '127.0.0.1', ...(smb1 !== undefined ? { smb1 } : {}),
      net: { ports: { smb: 0 }, idleMs: 60000, drainMs: 500 },
      ...rest,
    },
    world,
    events: { emit: (e) => events.push(e) },
    emit: (e) => events.push(e),
    capture: (e) => captures.push(e),
    censor: makeCensor(world),
    sidFor: (ip) => world.hex(8, 'sid', ip),
    clientKey: (ip) => String(ip).replace(/^::ffff:/, ''),
    tarpit: { delay: () => 0 },
    registerInflight: () => {},
  };
}

let closeFn;
let port;
before(async () => {
  closeFn = await smb.start(ctxFor());
  port = closeFn.port;
});
after(async () => { await closeFn(); });

// ------------------------------------------------------------------ framing
const nbFrame = (payload) => {
  const h = Buffer.alloc(4);
  h.writeUIntBE(payload.length, 1, 3);
  return Buffer.concat([h, payload]);
};
class Raw {
  constructor(p) {
    this.port = p;
    this.buf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.closed = false;
    this.socket = null;
  }
  static async open(p = port) {
    const c = new Raw(p);
    c.socket = connect(p, '127.0.0.1');
    c.socket.on('data', (d) => c._data(d));
    c.socket.on('error', () => {});
    c.socket.on('close', () => { c.closed = true; c._pump(); });
    await new Promise((resolve, reject) => {
      c.socket.once('connect', resolve);
      c.socket.once('error', reject);
    });
    return c;
  }
  _data(d) {
    this.buf = Buffer.concat([this.buf, d]);
    for (;;) {
      if (this.buf.length < 4) break;
      const len = this.buf.readUIntBE(1, 3);
      if (this.buf.length < 4 + len) break;
      this.queue.push(this.buf.subarray(4, 4 + len));
      this.buf = this.buf.subarray(4 + len);
    }
    this._pump();
  }
  _pump() {
    while (this.waiters.length && (this.queue.length || this.closed)) {
      const w = this.waiters.shift();
      clearTimeout(w.timer);
      w.resolve(this.queue.length ? this.queue.shift() : null);
    }
  }
  recv(timeoutMs = 4000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.closed) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const w = { resolve, timer: null };
      w.timer = setTimeout(() => {
        this.waiters = this.waiters.filter((x) => x !== w);
        reject(new Error('timed out waiting for SMB payload'));
      }, timeoutMs);
      w.timer.unref?.();
      this.waiters.push(w);
    });
  }
  async send(payload) { this.socket.write(nbFrame(payload)); }
  async request(payload) {
    await this.send(payload);
    const r = await this.recv();
    assert.ok(r, 'server closed instead of replying');
    return r;
  }
  async waitClosed(timeoutMs = 3000) {
    const t0 = Date.now();
    while (!this.closed && Date.now() - t0 < timeoutMs) await new Promise((r) => setTimeout(r, 20));
    return this.closed;
  }
  destroy() { try { this.socket?.destroy(); } catch { /* ignore */ } }
}

// ---------------------------------------------------------------- SMB2 wire
function hdr2(command, { mid = 1, session = 0n, tree = 0, flags = 0 } = {}) {
  const h = Buffer.alloc(64);
  h.write('\xFESMB', 0, 'latin1');
  h.writeUInt16LE(64, 4);
  h.writeUInt16LE(1, 6);
  h.writeUInt16LE(command, 12);
  h.writeUInt16LE(32, 14);
  h.writeUInt32LE(flags, 16);
  h.writeBigUInt64LE(BigInt(mid), 24);
  h.writeUInt32LE(tree, 36);
  h.writeBigUInt64LE(BigInt(session), 40);
  return h;
}
function msg2(command, body, opts) { return Buffer.concat([hdr2(command, opts), body]); }
function parseHdr2(payload, off = 0) {
  return {
    status: payload.readUInt32LE(off + 8) >>> 0,
    command: payload.readUInt16LE(off + 12),
    flags: payload.readUInt32LE(off + 16),
    next: payload.readUInt32LE(off + 20),
    mid: payload.readBigUInt64LE(off + 24),
    tree: payload.readUInt32LE(off + 36),
    session: payload.readBigUInt64LE(off + 40),
  };
}
function parseCompound(payload) {
  const out = [];
  let off = 0;
  for (;;) {
    const h = parseHdr2(payload, off);
    const end = h.next ? off + h.next : payload.length;
    out.push({ ...h, body: payload.subarray(off + 64, end), raw: payload.subarray(off, end) });
    if (!h.next) break;
    off += h.next;
  }
  return out;
}
const align8 = (n) => (n + 7) & ~7;

const CTX_PREAUTH = 0x0001, CTX_ENCRYPTION = 0x0002, CTX_COMPRESSION = 0x0003,
  CTX_NETNAME = 0x0005, CTX_SIGNING = 0x0008; // MS-SMB2 2.2.3.1 context ids (netname is 5, not 4)
function ctxData(type) {
  if (type === CTX_PREAUTH) {
    const d = Buffer.alloc(4 + 2 + 32);
    d.writeUInt16LE(1, 0); d.writeUInt16LE(32, 2); d.writeUInt16LE(1, 4);
    return d;
  }
  if (type === CTX_ENCRYPTION) {
    const d = Buffer.alloc(8);
    d.writeUInt16LE(3, 0);
    [2, 1, 3].forEach((c, i) => d.writeUInt16LE(c, 2 + i * 2)); // valid cipher ids only (0 is none/invalid)
    return d;
  }
  if (type === CTX_SIGNING) {
    const d = Buffer.alloc(4);
    d.writeUInt16LE(1, 0); d.writeUInt16LE(0, 2);
    return d;
  }
  if (type === CTX_COMPRESSION) {
    const d = Buffer.alloc(10);
    d.writeUInt16LE(1, 0); d.writeUInt16LE(0, 6); d.writeUInt16LE(1, 8);
    return d;
  }
  if (type === CTX_NETNAME) return Buffer.from('ATTACKER-PC', 'utf16le');
  return Buffer.alloc(0);
}
function negotiateBody({ dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311], contexts = [] } = {}) {
  // MS-SMB2 2.2.3: NegotiateContextOffset/Count live at body 28/32 (the
  // ClientStartTime slot), BEFORE the Dialects array at 36. The old builder
  // wrote them after the dialects, which no real client sends.
  const fixedLen = 36 + dialects.length * 2;
  const ctxStart = contexts.length ? align8(64 + fixedLen) : 0;
  const ctxParts = [];
  let rel = contexts.length ? ctxStart - 64 : fixedLen;
  if (contexts.length) {
    for (const type of contexts) {
      const data = ctxData(type);
      const h = Buffer.alloc(8);
      h.writeUInt16LE(type, 0); h.writeUInt16LE(data.length, 2);
      const entry = Buffer.concat([h, data]);
      const pad = align8(rel + entry.length) - (rel + entry.length);
      ctxParts.push(entry, Buffer.alloc(pad));
      rel += entry.length + pad;
    }
  }
  const body = Buffer.alloc(rel);
  body.writeUInt16LE(36, 0);
  body.writeUInt16LE(dialects.length, 2);
  body.writeUInt16LE(1, 4);
  dialects.forEach((d, i) => body.writeUInt16LE(d, 36 + i * 2));
  if (contexts.length) {
    body.writeUInt32LE(ctxStart, 28); // NegotiateContextOffset (header-relative)
    body.writeUInt16LE(contexts.length, 32); // NegotiateContextCount; Reserved2 at 34 stays 0
    let at = ctxStart - 64;
    for (const part of ctxParts) { part.copy(body, at); at += part.length; }
  }
  return body;
}
async function negotiate(c, opts = {}) {
  const mid = opts.mid ?? 1;
  const resp = await c.request(msg2(0x0000, negotiateBody(opts), { mid }));
  return { payload: resp, hdr: parseHdr2(resp), body: resp.subarray(64) };
}
function parseContexts(body) {
  const off = body.readUInt32LE(60);
  const count = body.readUInt16LE(6);
  const out = [];
  let p = off - 64;
  for (let i = 0; i < count; i++) {
    const type = body.readUInt16LE(p), len = body.readUInt16LE(p + 2);
    out.push({ type, data: body.subarray(p + 8, p + 8 + len) });
    p = align8(p + 8 + len);
  }
  return out;
}

// ------------------------------------------------------------------- NTLMSSP
const NF = {
  UNICODE: 0x00000001, OEM: 0x00000002, REQUEST_TARGET: 0x00000004, NTLM: 0x00000200,
  DOMAIN_SUPPLIED: 0x00001000, WORKSTATION_SUPPLIED: 0x00002000, ALWAYS_SIGN: 0x00008000,
  VERSION: 0x02000000, NTLM128: 0x20000000, KEY_EXCH: 0x40000000,
};
const TYPE1_FLAGS = NF.UNICODE | NF.OEM | NF.REQUEST_TARGET | NF.NTLM | NF.ALWAYS_SIGN |
  NF.VERSION | NF.NTLM128 | NF.KEY_EXCH | NF.DOMAIN_SUPPLIED | NF.WORKSTATION_SUPPLIED;
function type1Token(flags = TYPE1_FLAGS) {
  const b = Buffer.alloc(40);
  b.write('NTLMSSP\0', 0, 'latin1');
  b.writeUInt32LE(1, 8);
  b.writeUInt32LE(flags >>> 0, 12);
  b.writeUInt32LE(40, 20); // domain offset (len 0)
  b.writeUInt32LE(40, 28); // host offset (len 0)
  b[32] = 10; b[33] = 0;
  b.writeUInt16LE(19045, 34);
  b[39] = 15;
  return b;
}
function parseType2(token) {
  assert.equal(token.subarray(0, 8).toString('latin1'), 'NTLMSSP\0');
  assert.equal(token.readUInt32LE(8), 2);
  const tnOff = token.readUInt32LE(16), tnLen = token.readUInt16LE(12);
  const tiOff = token.readUInt32LE(44), tiLen = token.readUInt16LE(40);
  return {
    targetName: token.toString('utf16le', tnOff, tnOff + tnLen),
    flags: token.readUInt32LE(20),
    challenge: token.subarray(24, 32),
    targetInfo: token.subarray(tiOff, tiOff + tiLen),
    versionBuild: token.length >= 56 ? token.readUInt16LE(50) : 0,
  };
}
function parseAvs(data) {
  const avs = new Map();
  let p = 0;
  while (p + 4 <= data.length) {
    const id = data.readUInt16LE(p), len = data.readUInt16LE(p + 2);
    p += 4;
    if (id === 0) break;
    avs.set(id, data.subarray(p, p + len));
    p += len;
  }
  return avs;
}
function filetimeOfMs(ms) { return (BigInt(Math.trunc(ms)) + 11644473600000n) * 10000n; }
function type3Token({ user, domain, workstation = 'TESTWS', password, challenge, identity = 'stock' }) {
  const clientChallenge = Buffer.from('CLNTCHAL', 'latin1');
  const ts = Buffer.alloc(8);
  ts.writeBigUInt64LE(filetimeOfMs(world.epoch), 0);
  const av = (id, v) => {
    const vb = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf16le');
    const h = Buffer.alloc(4);
    h.writeUInt16LE(id, 0); h.writeUInt16LE(vb.length, 2);
    return Buffer.concat([h, vb]);
  };
  const head = Buffer.alloc(20);
  head[0] = 1; head[1] = 1;
  ts.copy(head, 4);
  clientChallenge.copy(head, 12);
  const blob = Buffer.concat([head,
    av(2, domain), av(1, workstation), av(4, world.base),
    av(3, persona.dnsComputer), av(6, ts), av(0, Buffer.alloc(0))]);
  const ntHash = __internals.ntHashOf(password);
  // Stock-client identity (ntv2_owf_gen): UTF16LE(upper(user)) || UTF16LE(domain
  // as sent), no colon separator. 'colon' variant keeps the old wrong form.
  const identityBytes = identity === 'colon'
    ? Buffer.from(`${user.toUpperCase()}:${domain}`, 'utf16le')
    : Buffer.concat([Buffer.from(user.toUpperCase(), 'utf16le'), Buffer.from(domain, 'utf16le')]);
  const respKey = createHmac('md5', ntHash).update(identityBytes).digest();
  const proof = createHmac('md5', respKey).update(Buffer.concat([challenge, blob])).digest();
  const ntResp = Buffer.concat([proof, blob]);
  const lmResp = ntResp;
  const domainB = Buffer.from(domain, 'utf16le');
  const userB = Buffer.from(user, 'utf16le');
  const wsB = Buffer.from(workstation, 'utf16le');
  const headerLen = 72;
  const parts = [lmResp, ntResp, domainB, userB, wsB];
  const offs = [];
  let cur = headerLen;
  for (const p of parts) { offs.push(cur); cur += p.length; }
  const b = Buffer.alloc(headerLen);
  b.write('NTLMSSP\0', 0, 'latin1');
  b.writeUInt32LE(3, 8);
  const field = (at, data, off) => {
    b.writeUInt16LE(data.length, at); b.writeUInt16LE(data.length, at + 2); b.writeUInt32LE(off, at + 4);
  };
  field(12, lmResp, offs[0]); field(20, ntResp, offs[1]);
  field(28, domainB, offs[2]); field(36, userB, offs[3]); field(44, wsB, offs[4]);
  b.writeUInt32LE(72, 56); // session key offset (len 0)
  b.writeUInt32LE((NF.UNICODE | NF.NTLM | NF.ALWAYS_SIGN | NF.VERSION | NF.NTLM128 | NF.KEY_EXCH) >>> 0, 60);
  b[64] = 10; b[65] = 0;
  b.writeUInt16LE(19045, 66);
  b[71] = 15;
  return Buffer.concat([b, ...parts]);
}
// SPNEGO building/parsing helpers for the test client.
const derLen = (n) => {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 255);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
const OID_SPNEGO = Buffer.from([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
function spnegoInit(token) {
  const inner = Buffer.concat([
    tlv(0xa0, tlv(0x30, OID_SPNEGO)),
    tlv(0xa2, tlv(0x04, token)),
  ]);
  return tlv(0x60, Buffer.concat([OID_SPNEGO, tlv(0xa0, tlv(0x30, inner))]));
}
function sessionSetupBody(secbuf) {
  const fixed = Buffer.alloc(24);
  fixed.writeUInt16LE(25, 0);
  fixed.writeUInt8(1, 3);
  fixed.writeUInt16LE(secbuf.length ? 88 : 0, 12);
  fixed.writeUInt16LE(secbuf.length, 14);
  return Buffer.concat([fixed, secbuf]);
}
function sessionSetupResp(payload) {
  const h = parseHdr2(payload);
  const body = payload.subarray(64);
  const off = body.readUInt16LE(4), len = body.readUInt16LE(6);
  const token = len ? body.subarray(off - 64, off - 64 + len) : Buffer.alloc(0);
  return { hdr: h, sessionFlags: body.readUInt16LE(2), token };
}
async function authFlow(c, { user, domain, password, workstation = 'TESTWS', spnego = false, mid0 = 10, identity = 'stock' }) {
  const wrap = (t) => (spnego ? spnegoInit(t) : t);
  const r1 = await c.request(msg2(0x0001, sessionSetupBody(wrap(type1Token())), { mid: mid0 }));
  const s1 = sessionSetupResp(r1);
  assert.equal(s1.hdr.status, 0xc0000016, 'Type1 must answer MORE_PROCESSING_REQUIRED');
  const at = s1.token.indexOf(Buffer.from('NTLMSSP\0'));
  assert.ok(at >= 0, 'Type2 token missing');
  const t2 = parseType2(s1.token.subarray(at));
  const t3 = type3Token({ user, domain, workstation, password, challenge: t2.challenge, identity });
  const r3 = await c.request(msg2(0x0001, sessionSetupBody(wrap(t3)), { mid: mid0 + 1, session: 0n }));
  const s3 = sessionSetupResp(r3);
  return { t2, s3, type3: t3 };
}
const verifiedLogin = world.person(3).login;
const DOMAIN = persona.domainShort;
const weakPw = __internals.weakPasswordFor(world, verifiedLogin);

// -------------------------------------------------------------- other bodies
function treeBody(path) {
  const pb = Buffer.from(path, 'utf16le');
  const fixed = Buffer.alloc(8);
  fixed.writeUInt16LE(9, 0);
  fixed.writeUInt16LE(72, 4);
  fixed.writeUInt16LE(pb.length, 6);
  return Buffer.concat([fixed, pb]);
}
function createBody(name, { disposition = 1, options = 0, desired = 0x80000000 } = {}) {
  const nb = Buffer.from(name, 'utf16le');
  const fixed = Buffer.alloc(56);
  fixed.writeUInt16LE(57, 0);
  fixed.writeUInt8(2, 3); // impersonation
  fixed.writeUInt32LE(desired >>> 0, 24);
  fixed.writeUInt32LE(0x80, 28);
  fixed.writeUInt32LE(7, 32);
  fixed.writeUInt32LE(disposition, 36);
  fixed.writeUInt32LE(options, 40);
  fixed.writeUInt16LE(120, 44);
  fixed.writeUInt16LE(nb.length, 46);
  return Buffer.concat([fixed, nb]);
}
function fileIdBuf(num) {
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(BigInt(num), 0);
  b.writeBigUInt64LE(BigInt(num), 8);
  return b;
}
function readBody(num, offset, len) {
  const b = Buffer.alloc(48);
  b.writeUInt16LE(49, 0);
  b.writeUInt32LE(len, 4);
  b.writeBigUInt64LE(BigInt(offset), 8);
  fileIdBuf(num).copy(b, 16);
  return b;
}
function writeBody(num, offset, data) {
  const b = Buffer.alloc(48);
  b.writeUInt16LE(49, 0);
  b.writeUInt16LE(112, 2);
  b.writeUInt32LE(data.length, 4);
  b.writeBigUInt64LE(BigInt(offset), 8);
  fileIdBuf(num).copy(b, 16);
  return Buffer.concat([b, data]);
}
function closeBody(num, flags = 1) {
  const b = Buffer.alloc(24);
  b.writeUInt16LE(24, 0);
  b.writeUInt16LE(flags, 2);
  fileIdBuf(num).copy(b, 8);
  return b;
}
function queryDirBody(num, { cls = 3, flags = 1, fileIndex = 0, pattern = '*', outLen = 8192 } = {}) {
  const pb = Buffer.from(pattern, 'utf16le');
  const b = Buffer.alloc(32);
  b.writeUInt16LE(33, 0);
  b.writeUInt8(cls, 2);
  b.writeUInt8(flags, 3);
  b.writeUInt32LE(fileIndex, 4);
  fileIdBuf(num).copy(b, 8);
  b.writeUInt16LE(96, 24);
  b.writeUInt16LE(pb.length, 26);
  b.writeUInt32LE(outLen, 28);
  return Buffer.concat([b, pb]);
}
function queryInfoBody(num, { cls = 4, outLen = 4096 } = {}) {
  const b = Buffer.alloc(40);
  b.writeUInt16LE(41, 0);
  b.writeUInt8(1, 2);
  b.writeUInt8(cls, 3);
  b.writeUInt32LE(outLen, 4);
  fileIdBuf(num).copy(b, 24);
  return b;
}
function parseDirEntries(data, cls) {
  const out = [];
  let p = 0;
  const headerLen = cls === 1 ? 64 : cls === 2 ? 68 : cls === 12 ? 12 : cls === 37 ? 104 : cls === 38 ? 76 : 94;
  while (p + headerLen <= data.length) {
    const next = data.readUInt32LE(p);
    const index = data.readUInt32LE(p + 4);
    const nameLenOff = cls === 12 ? p + 8 : p + 60;
    const nameLen = data.readUInt32LE(nameLenOff);
    const name = data.toString('utf16le', p + headerLen, p + headerLen + nameLen);
    const attrs = cls === 12 ? 0 : data.readUInt32LE(p + 56);
    out.push({
      name, index, attrs, next, isDir: (attrs & 0x10) !== 0,
      size: cls === 12 ? 0 : Number(data.readBigUInt64LE(p + 40)),
      fileId: cls === 37 ? data.readBigUInt64LE(p + 96) : cls === 38 ? data.readBigUInt64LE(p + 68) : 0n,
      shortNameLength: cls === 37 ? data.readUInt8(p + 68) : 0,
    });
    if (!next) break;
    p += next;
  }
  return out;
}
async function authedConn(login = verifiedLogin, password = weakPw, spnego = false) {
  const c = await Raw.open();
  await negotiate(c);
  const { s3 } = await authFlow(c, { user: login, domain: DOMAIN, password, spnego });
  assert.equal(s3.hdr.status, 0, 'auth must succeed');
  return { c, session: s3.hdr.session };
}
async function treeConnect(c, session, path, mid = 30) {
  const r = await c.request(msg2(0x0003, treeBody(path), { mid, session }));
  return { hdr: parseHdr2(r), body: r.subarray(64) };
}

// --------------------------------------------------------------------- tests
test('descriptor and pure-JS crypto anchors', () => {
  assert.equal(smb.name, 'smb');
  assert.equal(smb.defaultPort, 445);
  assert.equal(smb.transport, 'tcp');
  assert.equal(typeof smb.start, 'function');
  const hex = (b) => b.toString('hex');
  assert.equal(hex(__internals.md4('')), '31d6cfe0d16ae931b73c59d7e0c089c0');
  assert.equal(hex(__internals.md4('a')), 'bde52cb31de33e46245e05fbdbd6fb24');
  assert.equal(hex(__internals.ntHashOf('password')), '8846f7eaee8fb117ad06bdd830b7586c');
  assert.equal(hex(__internals.rc4(Buffer.from('Key'), Buffer.from('Plaintext'))), 'bbf316e8d940af0ad3');
});

test('negotiate 3.1.1: dialect, caps, guidance, context echo rules', async () => {
  const evAt = events.length;
  const c = await Raw.open();
  try {
    const { hdr, body } = await negotiate(c, {
      contexts: [CTX_PREAUTH, CTX_ENCRYPTION, CTX_SIGNING, CTX_COMPRESSION, CTX_NETNAME],
    });
    assert.equal(hdr.status, 0);
    assert.equal(body.readUInt16LE(0), 65);
    assert.equal(body.readUInt16LE(4), 0x0311);
    const secMode = body.readUInt16LE(2);
    assert.equal(secMode, 0, 'signing neither enabled nor required (responses unsigned by design)');
    const caps = body.readUInt32LE(24);
    assert.ok(caps & 0x0001, 'DFS');
    assert.ok(caps & 0x0002, 'LEASING');
    assert.ok(caps & 0x0004, 'LARGE_MTU / multi-credit');
    assert.ok(caps & 0x0040, 'ENCRYPTION capability');
    assert.equal(body.readUInt32LE(28), 65536);
    assert.equal(body.readUInt32LE(32), 65536);
    assert.equal(body.readUInt32LE(36), 65536);
    assert.deepEqual(body.subarray(8, 24), Buffer.from(world.hex(32, 'smb', 'guid'), 'hex'));
    assert.equal(body.readUInt32LE(40) && body.readBigUInt64LE(40), filetimeOfMs(world.epoch));
    const ctxs = parseContexts(body);
    assert.deepEqual(ctxs.map((x) => x.type), [CTX_PREAUTH, CTX_ENCRYPTION],
      'only offered+selectable contexts echoed; signing deliberately not echoed, netname/compression never selected');
    const pre = ctxs[0].data;
    assert.equal(pre.readUInt16LE(0), 1);
    assert.equal(pre.readUInt16LE(2), 32);
    assert.equal(pre.readUInt16LE(4), 1);
    assert.equal(pre.length, 4 + 2 + 32);
    const enc = ctxs[1].data;
    // Response carries the single negotiated cipher (count 1, DataLength 4);
    // a count-2 list is rejected by modern smbclient (verified live).
    assert.equal(enc.readUInt16LE(0), 1);
    assert.equal(enc.length, 4);
    assert.equal(enc.readUInt16LE(2), 2);
    const ev = events.slice(evAt).find((e) => e.event === 'smb.negotiate');
    assert.ok(ev);
    assert.equal(ev.netname, 'ATTACKER-PC');
    assert.ok(ev.contexts.includes(CTX_NETNAME));
    assert.equal(ev.max_read, 65536);
    // Echo still works on the negotiated connection.
    const echoBody = Buffer.alloc(4);
    echoBody.writeUInt16LE(4, 0);
    const er = await c.request(msg2(0x000d, echoBody, { mid: 9, session: 0n }));
    assert.equal(parseHdr2(er).status, 0);
    // NetBIOS keepalive is tolerated silently.
    c.socket.write(Buffer.from([0x85, 0, 0, 0]));
    const er2 = await c.request(msg2(0x000d, echoBody, { mid: 10, session: 0n }));
    assert.equal(parseHdr2(er2).status, 0);
  } finally { c.destroy(); }
});

test('negotiate 3.1.1 contexts parse strictly like a real client (regression: spec offset at 28/32)', async () => {
  const c = await Raw.open();
  try {
    // The request itself must use the MS-SMB2 2.2.3 layout: offset/count in
    // the ClientStartTime slot (28/32), dialects at 36, contexts 8-aligned
    // after padding. A real smbclient put offset=112,count=5 there; reading
    // after the dialects yielded count 0 and a context-less 3.1.1 reply.
    const offered = [CTX_PREAUTH, CTX_ENCRYPTION, CTX_SIGNING, CTX_NETNAME];
    const req = negotiateBody({ contexts: offered });
    assert.equal(req.readUInt32LE(28) % 8, 0);
    assert.equal(req.readUInt32LE(28), align8(64 + 36 + 5 * 2));
    assert.equal(req.readUInt16LE(32), offered.length);
    assert.equal(req.readUInt16LE(36), 0x0202);
    const { body } = await negotiate(c, { contexts: offered });
    assert.equal(body.readUInt16LE(4), 0x0311);
    const count = body.readUInt16LE(6);
    const off = body.readUInt32LE(60);
    assert.equal(count, 2, 'preauth+encryption echoed; signing deliberately not echoed, netname never selected');
    assert.ok(count > 0 && off >= 128 && off % 8 === 0, 'context list present and 8-aligned (header-relative)');
    // Walk contexts as a strict client: ContextType(2) DataLength(2)
    // Reserved(4)=0, then Data; next context at first 8-aligned offset,
    // inter-context padding zero, DataLength covering the declared lists.
    const seen = [];
    let pos = off;
    for (let i = 0; i < count; i++) {
      assert.equal(pos % 8, 0, `context ${i} 8-aligned`);
      const p = pos - 64;
      const type = body.readUInt16LE(p), len = body.readUInt16LE(p + 2);
      assert.equal(body.readUInt32LE(p + 4), 0, 'reserved zero');
      assert.ok(p + 8 + len <= body.length, 'data within body');
      const data = body.subarray(p + 8, p + 8 + len);
      seen.push({ type, data });
      if (type === CTX_PREAUTH) {
        const nAlg = data.readUInt16LE(0), saltLen = data.readUInt16LE(2);
        assert.equal(len, 4 + 2 * nAlg + saltLen, 'preauth DataLength = 4+2*count+saltLen');
        assert.equal(nAlg, 1); assert.equal(saltLen, 32); assert.equal(data.readUInt16LE(4), 1, 'SHA-512 offered');
      } else if (type === CTX_ENCRYPTION) {
        const nCipher = data.readUInt16LE(0);
        assert.equal(len, 2 + 2 * nCipher, 'encryption DataLength = 2+2*CipherCount');
        assert.equal(nCipher, 1, 'exactly one negotiated cipher (current smbclient rejects count>1)');
        const ciphers = Array.from({ length: nCipher }, (_, k) => data.readUInt16LE(2 + k * 2));
        assert.ok(ciphers.every((x) => x === 1 || x === 2), 'only supported non-zero ciphers');
        assert.ok(ciphers.every((x) => [2, 1, 3].includes(x)), 'ciphers subset of what client offered');
      } else if (type === CTX_SIGNING) {
        const nAlg = data.readUInt16LE(0);
        assert.equal(len, 2 + 2 * nAlg, 'signing DataLength = 2+2*SigningAlgorithmCount');
        assert.deepEqual(Array.from({ length: nAlg }, (_, k) => data.readUInt16LE(2 + k * 2)), [0]);
      } else {
        assert.fail(`unexpected context type 0x${type.toString(16)}`);
      }
      const next = align8(pos + 8 + len);
      if (i + 1 < count) {
        assert.ok(body.subarray(pos + 8 + len, next).every((b) => b === 0), 'inter-context padding zero');
      }
      pos = next;
    }
    assert.deepEqual(seen.map((x) => x.type), [CTX_PREAUTH, CTX_ENCRYPTION]);
  } finally { c.destroy(); }
});

test('negotiate fallbacks: 2.0.2 caps, wildcard, unsupported', async () => {
  const c = await Raw.open();
  try {
    const a = await negotiate(c, { dialects: [0x0202] });
    assert.equal(a.body.readUInt16LE(4), 0x0202);
    assert.equal(a.body.readUInt32LE(24), 0x00000001, 'DFS only below 2.1');
    assert.equal(a.body.readUInt16LE(6), 0);
    const b = await negotiate(c, { dialects: [0x02ff] });
    assert.equal(b.body.readUInt16LE(4), 0x0202, 'wildcard alone falls back to 2.0.2');
    const d = await negotiate(c, { dialects: [0x9999] });
    assert.equal(d.hdr.status, 0xc00000bb);
  } finally { c.destroy(); }
});

test('multi-protocol negotiate dispatches to embedded SMB2', async () => {
  const c = await Raw.open();
  try {
    const strings = Buffer.from(
      'PC NETWORK PROGRAM 1.0\0LANMAN1.0\0Windows for Workgroups 3.1a\0NT LM 0.12\0SMB 2.002\0SMB 2.???\0', 'latin1');
    const embedded = msg2(0x0000, negotiateBody({ dialects: [0x0302, 0x0311] }), { mid: 0 });
    const data = Buffer.concat([strings, embedded]);
    const pkt = Buffer.alloc(32 + 1 + 2 + data.length);
    pkt.write('\xFFSMB', 0, 'latin1');
    pkt[4] = 0x72;
    pkt[20] = 0;
    pkt.writeUInt16LE(data.length, 33);
    data.copy(pkt, 35);
    const resp = await c.request(pkt);
    assert.equal(resp.subarray(0, 4).toString('latin1'), '\xFESMB');
    assert.equal(parseHdr2(resp).status, 0);
    assert.equal(resp.readUInt16LE(64 + 4), 0x0311);
  } finally { c.destroy(); }
});

test('SMB1 only client is refused while SMB1 subset is off (default)', async () => {
  const c = await Raw.open();
  try {
    const data = Buffer.from('PC NETWORK PROGRAM 1.0\0NT LM 0.12\0', 'latin1');
    const pkt = Buffer.alloc(32 + 1 + 2 + data.length);
    pkt.write('\xFFSMB', 0, 'latin1');
    pkt[4] = 0x72;
    pkt.writeUInt16LE(data.length, 33);
    data.copy(pkt, 35);
    const resp = await c.request(pkt);
    assert.equal(resp.readInt16LE(33), -1, 'dialect index -1');
    assert.equal(resp.readUInt32LE(5) >>> 0, 0xc00000bb);
  } finally { c.destroy(); }
});

test('NTLMSSP Type1 -> Type2 (raw): persona AVs, challenge, version', async () => {
  const c = await Raw.open();
  try {
    await negotiate(c, { dialects: [0x0210] });
    const r1 = await c.request(msg2(0x0001, sessionSetupBody(type1Token()), { mid: 5 }));
    const s1 = sessionSetupResp(r1);
    assert.equal(s1.hdr.status, 0xc0000016);
    const t2 = parseType2(s1.token);
    assert.equal(t2.targetName, persona.hostShort);
    assert.equal(t2.challenge.length, 8);
    assert.ok(t2.flags & NF.UNICODE);
    assert.ok(t2.flags & NF.NTLM);
    assert.ok(t2.flags & NF.VERSION);
    assert.equal(t2.versionBuild, 7601);
    const avs = parseAvs(t2.targetInfo);
    assert.equal(avs.get(2).toString('utf16le'), persona.domainShort);
    assert.equal(avs.get(1).toString('utf16le'), persona.hostShort);
    assert.equal(avs.get(4).toString('utf16le'), world.base);
    assert.equal(avs.get(3).toString('utf16le'), persona.dnsComputer);
    assert.equal(avs.get(7).readUInt32LE(0), 2);
    assert.equal(avs.has(6), false, 'no timestamp AV (Samba-shaped target info)');
  } finally { c.destroy(); }
});

test('verified Type3 accepted; NetNTLMv2 to capture, mark only to events', async () => {
  const evAt = events.length;
  const capAt = captures.length;
  const c = await Raw.open();
  try {
    await negotiate(c);
    const { t2, s3 } = await authFlow(c, {
      user: verifiedLogin, domain: DOMAIN, password: weakPw, workstation: 'TESTWS',
    });
    assert.equal(s3.hdr.status, 0);
    assert.notEqual(s3.hdr.session, 0n);
    assert.equal(s3.sessionFlags & 0x0001, 0, 'not guest');
    assert.ok(t2.challenge.length === 8);
    // Capture channel holds crackable material that re-derives the proof.
    const cap = captures.slice(capAt).find((e) => e.kind === 'netntlmv2');
    assert.ok(cap, 'capture entry expected');
    const parts = cap.ntlmv2.split(':');
    assert.equal(parts[0], verifiedLogin);
    assert.equal(parts[1], '');
    assert.equal(parts[2], DOMAIN);
    const [, , , chalHex, proofHex, blobHex] = parts;
    const ntHash = __internals.ntHashOf(weakPw);
    const respKey = createHmac('md5', ntHash)
      .update(Buffer.concat([Buffer.from(verifiedLogin.toUpperCase(), 'utf16le'), Buffer.from(DOMAIN, 'utf16le')])).digest();
    const expect = createHmac('md5', respKey)
      .update(Buffer.concat([Buffer.from(chalHex, 'hex'), Buffer.from(blobHex, 'hex')])).digest('hex');
    assert.equal(expect, proofHex);
    // Events carry user/domain/workstation + a censor mark, never the proof.
    const ev = events.slice(evAt).find((e) => e.event === 'smb.session' && e.verdict === 'accept');
    assert.ok(ev);
    assert.equal(ev.user, verifiedLogin);
    assert.equal(ev.domain, DOMAIN);
    assert.equal(ev.workstation, 'TESTWS');
    assert.match(ev.credMark, /^\[hidden:[0-9a-f]{10}\]$/);
    const allEv = JSON.stringify(events.slice(evAt));
    assert.ok(!allEv.includes(proofHex), 'raw NTProof must not reach events');
    assert.ok(!allEv.includes(cap.ntlmv2), 'full NetNTLMv2 must not reach events');
  } finally { c.destroy(); }
});

test('SPNEGO-wrapped Type1/Type3 uses the same engine', async () => {
  const c = await Raw.open();
  try {
    await negotiate(c);
    const { s3 } = await authFlow(c, {
      user: verifiedLogin, domain: DOMAIN, password: weakPw, spnego: true,
    });
    assert.equal(s3.hdr.status, 0);
    const ev = [...events].reverse().find((e) => e.event === 'smb.session' && e.user === verifiedLogin);
    assert.equal(ev.security, 'spnego-ntlmv2');
  } finally { c.destroy(); }
});

test('wrong password and unknown user get LOGON_FAILURE', async () => {
  for (const [user, pw] of [[verifiedLogin, 'WrongPass9'], ['no.such.user', weakPw]]) {
    const c = await Raw.open();
    try {
      await negotiate(c);
      const { s3 } = await authFlow(c, { user, domain: DOMAIN, password: pw });
      assert.equal(s3.hdr.status, 0xc000006d, `${user} must fail`);
    } finally { c.destroy(); }
  }
});

test('stock-client identity (no colon, domain as sent) accepted; colon form rejected', async () => {
  // Regression (live smbclient): ResponseKeyNT identity is
  // UTF16LE(upper(user)) || UTF16LE(domain-as-sent) with NO colon separator,
  // and a stock client sends its own workgroup domain (WORKGROUP here), not
  // the persona domain. The old colon formula mirrored by the crafted client
  // passed unit tests but rejected every real client.
  {
    const c = await Raw.open();
    try {
      await negotiate(c);
      const { s3 } = await authFlow(c, { user: verifiedLogin, domain: 'WORKGROUP', password: weakPw });
      assert.equal(s3.hdr.status, 0, 'stock WORKGROUP domain must succeed');
    } finally { c.destroy(); }
  }
  {
    const c = await Raw.open();
    try {
      await negotiate(c);
      const { s3 } = await authFlow(c, { user: verifiedLogin, domain: 'WORKGROUP', password: weakPw, identity: 'colon' });
      assert.equal(s3.hdr.status, 0xc000006d, 'colon-form identity must fail');
    } finally { c.destroy(); }
  }
  // Samba sends Type3 as a raw SPNEGO NegTokenResp ([1] SEQUENCE), not
  // GSS-wrapped: the server must still answer with a NegTokenResp token,
  // otherwise the SPNEGO client fails the completed exchange.
  {
    const c = await Raw.open();
    try {
      await negotiate(c);
      const rawNegResp = (tok) => tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, tok))));
      const r1 = await c.request(msg2(0x0001, sessionSetupBody(spnegoInit(type1Token())), { mid: 10 }));
      const s1 = sessionSetupResp(r1);
      assert.equal(s1.hdr.status, 0xc0000016);
      const at = s1.token.indexOf(Buffer.from('NTLMSSP\0'));
      const t2 = parseType2(s1.token.subarray(at));
      const t3 = type3Token({ user: verifiedLogin, domain: 'WORKGROUP', password: weakPw, challenge: t2.challenge });
      const r3 = await c.request(msg2(0x0001, sessionSetupBody(rawNegResp(t3)), { mid: 11, session: 0n }));
      const s3 = sessionSetupResp(r3);
      assert.equal(s3.hdr.status, 0, 'raw NegTokenResp Type3 must succeed');
      assert.equal(s3.token[0], 0xa1, 'success response must be NegTokenResp-wrapped');
    } finally { c.destroy(); }
  }
});

test('guest session reaches IPC$ only', async () => {
  const c = await Raw.open();
  try {
    await negotiate(c);
    const r = await c.request(msg2(0x0001, sessionSetupBody(Buffer.alloc(0)), { mid: 7 }));
    const s = sessionSetupResp(r);
    assert.equal(s.hdr.status, 0);
    assert.ok(s.sessionFlags & 0x0001, 'IS_GUEST');
    const ipc = await treeConnect(c, s.hdr.session, `\\\\${persona.hostShort}\\IPC$`, 31);
    assert.equal(ipc.hdr.status, 0);
    assert.equal(ipc.body.readUInt8(2), 2, 'pipe share type');
    const share = __internals.shareNames(world)[0];
    const denied = await treeConnect(c, s.hdr.session, `\\\\${persona.hostShort}\\${share}`, 32);
    assert.equal(denied.hdr.status, 0xc0000022);
    const ev = [...events].reverse().find((e) => e.event === 'smb.session' && e.verdict === 'guest');
    assert.ok(ev);
  } finally { c.destroy(); }
});

test('share rules: unknown, disk maximal access, ADMIN$ admin gate', async () => {
  const share = __internals.shareNames(world)[0];
  let nonAdmin = null, admin = null;
  for (let i = 0; i < 128 && (!nonAdmin || !admin); i++) {
    const login = world.person(i).login;
    const isA = __internals.isAdminFor(world, login);
    if (isA && !admin) admin = login;
    if (!isA && !nonAdmin) nonAdmin = login;
  }
  assert.ok(nonAdmin && admin, 'pool must contain admin and non-admin logins');
  {
    const { c, session } = await authedConn(nonAdmin, __internals.weakPasswordFor(world, nonAdmin));
    try {
      const bad = await treeConnect(c, session, `\\\\${persona.hostShort}\\NOSUCHSHARE`, 40);
      assert.equal(bad.hdr.status, 0xc0000034);
      const ok = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 41);
      assert.equal(ok.hdr.status, 0);
      assert.equal(ok.body.readUInt8(2), 1, 'disk share type');
      const maxAccess = ok.body.readUInt32LE(12);
      assert.equal(maxAccess & (0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00010000 | 0x40000000 | 0x10000000), 0,
        'read-only maximal access');
      const adm = await treeConnect(c, session, `\\\\${persona.hostShort}\\ADMIN$`, 42);
      assert.equal(adm.hdr.status, 0xc0000022, 'ADMIN$ denied for non-admin');
    } finally { c.destroy(); }
  }
  {
    const { c, session } = await authedConn(admin, __internals.weakPasswordFor(world, admin));
    try {
      const adm = await treeConnect(c, session, `\\\\${persona.hostShort}\\ADMIN$`, 43);
      assert.equal(adm.hdr.status, 0, 'ADMIN$ allowed for seeded admin');
    } finally { c.destroy(); }
  }
});

test('CREATE/READ bait file, QUERY_INFO, WRITE denied, CLOSE semantics', async () => {
  const share = __internals.shareNames(world)[0];
  const sid = world.hex(8, 'sid', '127.0.0.1');
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 50);
    assert.equal(tree.hdr.status, 0);
    const treeId = tree.hdr.tree;
    assert.ok(treeId > 0);
    // Open the share root and list it.
    let r = await c.request(msg2(0x0005, createBody('', { options: 1, desired: 0x00120089 }), { mid: 51, session, tree: treeId }));
    let h = parseHdr2(r);
    assert.equal(h.status, 0, 'root create');
    const rootId = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x000e, queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*' }), { mid: 52, session, tree: treeId }));
    h = parseHdr2(r);
    assert.equal(h.status, 0);
    const qdBody = r.subarray(64);
    const entries = parseDirEntries(qdBody.subarray(qdBody.readUInt16LE(2) - 64), 3);
    assert.ok(entries.length >= 3);
    const txt = entries.find((e) => !e.isDir && e.name.toLowerCase().endsWith('.txt'));
    assert.ok(txt, 'a text bait file at the root');
    // READ on a directory handle is denied.
    r = await c.request(msg2(0x0008, readBody(rootId, 0, 64), { mid: 53, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022);
    // Open the bait file.
    r = await c.request(msg2(0x0005, createBody(txt.name, { disposition: 1 }), { mid: 54, session, tree: treeId }));
    h = parseHdr2(r);
    assert.equal(h.status, 0, 'create existing text file');
    const fileId = Number(r.readBigUInt64LE(64 + 64));
    assert.ok(fileId > 0);
    // Read it whole; bytes must equal the regenerated content.
    r = await c.request(msg2(0x0008, readBody(fileId, 0, 65536), { mid: 55, session, tree: treeId }));
    h = parseHdr2(r);
    assert.equal(h.status, 0);
    const rb = r.subarray(64);
    const dataOff = rb[2];
    const data = r.subarray(dataOff, dataOff + rb.readUInt32LE(4));
    const expected = Buffer.from(__internals.contentText(world, share, txt.name, sid), 'utf8');
    assert.deepEqual(data, expected);
    // Embedded cross-service honeytoken resolves back to this session sid.
    const words = data.toString('utf8').split(/[\s]+/).map((w) => w.replace(/[.,;:]+$/, ''));
    const tokenLabel = world.child('www', 'smb-file', share, txt.name);
    const token = words.find((w) => world.checkCred(tokenLabel, w) === sid);
    assert.ok(token, 'bait token must pass world.checkCred for this sid');
    // EOF on the next read past the end.
    r = await c.request(msg2(0x0008, readBody(fileId, data.length, 16), { mid: 56, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000011);
    // QUERY_INFO standard (5) reports EOF; class 99 unsupported; basic (4) sane.
    r = await c.request(msg2(0x0010, queryInfoBody(fileId, { cls: 5 }), { mid: 57, session, tree: treeId }));
    h = parseHdr2(r);
    assert.equal(h.status, 0);
    const qiBody = r.subarray(64);
    const qiData = r.subarray(qiBody.readUInt16LE(2), qiBody.readUInt16LE(2) + qiBody.readUInt32LE(4));
    assert.equal(Number(qiData.readBigUInt64LE(8)), data.length);
    assert.equal(qiData.readUInt8(21), 0, 'not a directory');
    r = await c.request(msg2(0x0010, queryInfoBody(fileId, { cls: 4 }), { mid: 58, session, tree: treeId }));
    h = parseHdr2(r);
    assert.equal(h.status, 0);
    const b4 = r.subarray(64);
    const d4 = r.subarray(b4.readUInt16LE(2), b4.readUInt16LE(2) + b4.readUInt32LE(4));
    assert.equal(d4.length, 40);
    assert.equal(d4.readUInt32LE(32), 0x80);
    assert.ok(d4.readBigUInt64LE(0) > 0n && d4.readBigUInt64LE(0) <= filetimeOfMs(world.epoch));
    r = await c.request(msg2(0x0010, queryInfoBody(fileId, { cls: 99 }), { mid: 59, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc00000bb);
    // Missing file and write-style dispositions.
    r = await c.request(msg2(0x0005, createBody('nope\\missing.txt', { disposition: 1 }), { mid: 60, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000034);
    r = await c.request(msg2(0x0005, createBody(txt.name, { disposition: 2 }), { mid: 61, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022);
    // WRITE is denied (read-only share).
    r = await c.request(msg2(0x0009, writeBody(fileId, 0, Buffer.from('evil')), { mid: 62, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022);
    // CLOSE: valid once, then invalid handle; read after close also invalid.
    r = await c.request(msg2(0x0006, closeBody(fileId), { mid: 63, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0);
    r = await c.request(msg2(0x0006, closeBody(fileId), { mid: 64, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000008);
    r = await c.request(msg2(0x0008, readBody(fileId, 0, 16), { mid: 65, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000008);
    const ev = [...events].reverse().find((e) => e.event === 'smb.read' && e.path === txt.name);
    assert.ok(ev);
    assert.equal(ev.share, share);
  } finally { c.destroy(); }
});

test('QUERY_DIRECTORY wildcard, paging/resume, and exhaustion', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 70);
    const treeId = tree.hdr.tree;
    let r = await c.request(msg2(0x0005, createBody('', { options: 1, desired: 0x00120089 }), { mid: 71, session, tree: treeId }));
    const rootId = Number(r.readBigUInt64LE(64 + 64));
    const listPage = async (body, mid) => {
      const rr = await c.request(msg2(0x000e, body, { mid, session, tree: treeId }));
      const hh = parseHdr2(rr);
      const qb = rr.subarray(64);
      const data = qb.readUInt32LE(4) ? rr.subarray(qb.readUInt16LE(2), qb.readUInt16LE(2) + qb.readUInt32LE(4)) : Buffer.alloc(0);
      return { hh, entries: data.length ? parseDirEntries(data, 3) : [] };
    };
    // One big page gives the full '*.txt' set.
    const big = await listPage(queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*.txt', outLen: 8192 }), 72);
    assert.equal(big.hh.status, 0);
    assert.ok(big.entries.length >= 2);
    assert.ok(big.entries.every((e) => e.name.toLowerCase().endsWith('.txt')));
    // Tiny pages must resume by FileIndex to the same set, then end.
    const seen = [];
    let page = await listPage(queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*.txt', outLen: 120 }), 73);
    assert.equal(page.hh.status, 0);
    seen.push(...page.entries);
    let guard = 0;
    while (page.entries.length && guard++ < 20) {
      const last = page.entries[page.entries.length - 1];
      page = await listPage(
        queryDirBody(rootId, { cls: 3, flags: 4, fileIndex: last.index + 1, pattern: '*.txt', outLen: 120 }), 74 + guard);
      if (page.hh.status === 0x80000006) break;
      assert.equal(page.hh.status, 0);
      seen.push(...page.entries);
    }
    assert.equal(page.hh.status, 0x80000006, 'exhaustion is STATUS_NO_MORE_FILES');
    assert.deepEqual(seen.map((e) => e.name), big.entries.map((e) => e.name));
    // A pattern matching nothing also ends with NO_MORE_FILES.
    const none = await listPage(queryDirBody(rootId, { cls: 3, flags: 1, pattern: 'ZZZ-*' }), 95);
    assert.equal(none.hh.status, 0x80000006);
  } finally { c.destroy(); }
});

test('compounded TreeConnect + Create (related operations)', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    // Discover a text file first with ordinary round-trips.
    const t0 = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 80);
    let r = await c.request(msg2(0x0005, createBody('', { options: 1, desired: 0x00120089 }),
      { mid: 81, session, tree: t0.hdr.tree }));
    const rootId = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x000e, queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*.txt' }),
      { mid: 82, session, tree: t0.hdr.tree }));
    const qb = r.subarray(64);
    const entries = parseDirEntries(r.subarray(qb.readUInt16LE(2), qb.readUInt16LE(2) + qb.readUInt32LE(4)), 3);
    const txt = entries.find((e) => !e.isDir);
    assert.ok(txt);
    // One frame: TreeConnect (tree placeholder) then Create marked related.
    const m1 = msg2(0x0003, treeBody(`\\\\${persona.hostShort}\\${share}`), { mid: 83, session, tree: 0 });
    m1.writeUInt32LE(align8(m1.length), 20);
    const m1p = Buffer.concat([m1, Buffer.alloc(align8(m1.length) - m1.length)]);
    const m2 = msg2(0x0005, createBody(txt.name, { disposition: 1 }),
      { mid: 84, session, tree: 0, flags: 0x00000004 });
    const resp = await c.request(Buffer.concat([m1p, m2]));
    const parts = parseCompound(resp);
    assert.equal(parts.length, 2);
    assert.ok(parts[0].next > 0 && parts[0].next % 8 === 0, 'first response chains to the second');
    assert.equal(parts[1].next, 0);
    assert.equal(parts[0].status, 0);
    assert.equal(parts[1].status, 0, 'related Create inherits the new tree');
    assert.ok(parts[0].tree > 0);
    assert.equal(parts[1].tree, parts[0].tree);
    const fid = Number(parts[1].body.readBigUInt64LE(64));
    r = await c.request(msg2(0x0008, readBody(fid, 0, 32), { mid: 85, session, tree: parts[0].tree }));
    assert.equal(parseHdr2(r).status, 0);
  } finally { c.destroy(); }
});

test('bad magic, oversize and truncated frames close; server survives', async () => {
  const expectSurvives = async () => {
    const c = await Raw.open();
    try {
      const { hdr } = await negotiate(c, { dialects: [0x0210] });
      assert.equal(hdr.status, 0);
    } finally { c.destroy(); }
  };
  {
    const c = await Raw.open();
    await c.send(Buffer.from('NOPE-NOT-SMB!', 'latin1'));
    assert.equal(await c.waitClosed(), true, 'bad magic closes');
  }
  {
    const c = await Raw.open();
    const head = Buffer.alloc(4);
    head.writeUIntBE(70000, 1, 3);
    c.socket.write(head);
    assert.equal(await c.waitClosed(), true, 'oversize frame closes');
  }
  {
    const c = await Raw.open();
    const head = Buffer.alloc(4);
    head.writeUIntBE(100, 1, 3);
    c.socket.write(Buffer.concat([head, Buffer.from('partial-data')]));
    c.socket.end();
    assert.equal(await c.waitClosed(), true, 'truncated then EOF closes');
  }
  await expectSurvives();
});

test('three failed auths close the connection', async () => {
  const c = await Raw.open();
  try {
    await negotiate(c);
    let lastStatus = 0;
    for (let i = 0; i < 3; i++) {
      const { s3 } = await authFlow(c, {
        user: verifiedLogin, domain: DOMAIN, password: `bad-${i}`, mid0: 20 + i * 2,
      });
      lastStatus = s3.hdr.status;
      assert.equal(lastStatus, 0xc000006d);
    }
    assert.equal(await c.waitClosed(), true, 'closed after the third failure');
    const disc = [...events].reverse().find((e) => e.event === 'smb.disconnect');
    assert.ok(disc);
  } finally { c.destroy(); }
});

test('SMB1 subset behind the flag: negotiate, auth, tree, create, read, echo', async () => {
  const close1 = await smb.start(ctxFor({ smb1: true }));
  const p1 = close1.port;
  const c = await Raw.open(p1);
  try {
    const smb1Pkt = (command, params, data, { uid = 0, tid = 0, mid = 7, flags2 = 0x8000 } = {}) => {
      const pkt = Buffer.alloc(32 + 1 + params.length + 2 + data.length);
      pkt.write('\xFFSMB', 0, 'latin1');
      pkt[4] = command;
      pkt.writeUInt16LE(flags2, 10);
      pkt.writeUInt16LE(tid, 12);
      pkt.writeUInt16LE(uid, 16);
      pkt.writeUInt16LE(mid, 18);
      pkt[32] = params.length / 2;
      params.copy(pkt, 33);
      pkt.writeUInt16LE(data.length, 33 + params.length);
      data.copy(pkt, 35 + params.length);
      return pkt;
    };
    const parseResp = (payload) => {
      const wc = payload[32];
      const params = payload.subarray(33, 33 + wc * 2);
      const bc = payload.readUInt16LE(33 + wc * 2);
      const data = payload.subarray(35 + wc * 2, 35 + wc * 2 + bc);
      return { status: payload.readUInt32LE(5) >>> 0, uid: payload.readUInt16LE(16), tid: payload.readUInt16LE(12), params, data };
    };
    // NEGOTIATE
    const strings = Buffer.from('PC NETWORK PROGRAM 1.0\0LANMAN1.0\0NT LM 0.12\0', 'latin1');
    let resp = await c.request(smb1Pkt(0x72, Buffer.alloc(0), strings, {}));
    let pr = parseResp(resp);
    assert.equal(pr.status, 0);
    assert.equal(pr.params.readUInt16LE(0), 2, 'NT LM 0.12 selected');
    // SESSION_SETUP_ANDX Type1 -> Type2
    const sessParams = (secLen) => {
      const p = Buffer.alloc(24);
      p.writeUInt8(0xff, 0);
      p.writeUInt16LE(0xff00, 4);
      p.writeUInt16LE(50, 6);
      p.writeUInt16LE(secLen, 14);
      p.writeUInt32LE(0x80000000, 20);
      return p;
    };
    const t1 = type1Token();
    resp = await c.request(smb1Pkt(0x73, sessParams(t1.length), t1));
    pr = parseResp(resp);
    assert.equal(pr.status, 0xc0000016);
    const at = pr.data.indexOf(Buffer.from('NTLMSSP\0'));
    assert.ok(at >= 0);
    const t2 = parseType2(pr.data.subarray(at));
    const uid = pr.uid;
    assert.notEqual(uid, 0);
    const t3 = type3Token({ user: verifiedLogin, domain: DOMAIN, password: weakPw, challenge: t2.challenge });
    resp = await c.request(smb1Pkt(0x73, sessParams(t3.length), t3, { uid }));
    pr = parseResp(resp);
    assert.equal(pr.status, 0, 'SMB1 verified auth');
    // TREE_CONNECT_ANDX
    const share = __internals.shareNames(world)[0];
    const tp = Buffer.alloc(8);
    tp.writeUInt8(0xff, 0);
    tp.writeUInt16LE(1, 4); // unicode path
    const tpath = Buffer.from(`\\\\${persona.hostShort}\\${share}\0`, 'utf16le');
    resp = await c.request(smb1Pkt(0x75, tp, tpath, { uid }));
    pr = parseResp(resp);
    assert.equal(pr.status, 0);
    const tid = pr.tid;
    assert.ok(tid > 0);
    // NT_CREATE_ANDX on README.txt
    const nameB = Buffer.from('README.txt', 'utf16le');
    const cp = Buffer.alloc(48);
    cp.writeUInt8(0xff, 0);
    cp.writeUInt16LE(nameB.length, 5);
    cp.writeUInt32LE(0x80000000, 15); // GENERIC_READ
    cp.writeUInt32LE(1, 35); // FILE_OPEN
    cp.writeUInt32LE(7, 31); // share access
    resp = await c.request(smb1Pkt(0xa2, cp, nameB, { uid, tid }));
    pr = parseResp(resp);
    assert.equal(pr.status, 0, 'NT_CREATE_ANDX');
    const fid = pr.params.readUInt16LE(4);
    assert.ok(fid > 0);
    // READ_ANDX
    const rp = Buffer.alloc(20);
    rp.writeUInt8(0xff, 0);
    rp.writeUInt16LE(fid, 4);
    rp.writeUInt32LE(0, 6);
    rp.writeUInt16LE(4096, 10);
    resp = await c.request(smb1Pkt(0x2e, rp, Buffer.alloc(0), { uid, tid }));
    pr = parseResp(resp);
    assert.equal(pr.status, 0);
    const tokenWord = pr.data.toString('utf8');
    assert.ok(tokenWord.includes('README.txt'));
    const sid = world.hex(8, 'sid', '127.0.0.1');
    const tokenLabel = world.child('www', 'smb-file', share, 'README.txt');
    assert.ok(pr.data.toString('utf8').split(/[\s]+/).some((w) => world.checkCred(tokenLabel, w.replace(/[.,;:]+$/, '')) === sid));
    // ECHO + CLOSE
    const ep = Buffer.alloc(2);
    ep.writeUInt16LE(3, 0);
    resp = await c.request(smb1Pkt(0x2b, ep, Buffer.alloc(0), { uid, tid }));
    assert.equal(parseResp(resp).status, 0);
    const clp = Buffer.alloc(6);
    clp.writeUInt16LE(fid, 0);
    resp = await c.request(smb1Pkt(0x04, clp, Buffer.alloc(0), { uid, tid }));
    assert.equal(parseResp(resp).status, 0);
  } finally {
    c.destroy();
    await close1();
  }
});

// ------------------------------------------------------- class 37 / 38 + pipes
// UUID string -> DCERPC wire order (first three fields little-endian).
function uuidWire(s) {
  const g = s.split('-');
  const rev = (hex) => {
    const bytes = [];
    for (let i = hex.length - 2; i >= 0; i -= 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
    return bytes;
  };
  const straight = (hex) => {
    const bytes = [];
    for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
    return bytes;
  };
  return Buffer.from([...rev(g[0]), ...rev(g[1]), ...rev(g[2]), ...straight(g[3]), ...straight(g[4])]);
}
const SRVSVC_UUID = '4b324fc8-1670-01d3-1278-5a47bf6ee4f2'; // srvsvc v3.0
const NDR_UUID = '8a885d04-1ceb-11c9-9fe8-08002b104860'; // NDR v2.0
function syntaxWire(uuid, major, minor) {
  const b = Buffer.alloc(20);
  uuidWire(uuid).copy(b, 0);
  b.writeUInt16LE(major, 16); b.writeUInt16LE(minor, 18);
  return b;
}
function rpcHeader(ptype, flags, fragLen, callId) {
  const h = Buffer.alloc(16);
  h[0] = 5; h[2] = ptype; h[3] = flags; h[4] = 0x10;
  h.writeUInt16LE(fragLen, 8); h.writeUInt32LE(callId >>> 0, 12);
  return h;
}
function dcerpcBindPdu({
  callId = 1, ctxId = 0, abstract = SRVSVC_UUID, absVer = [3, 0],
  transfers = [{ uuid: NDR_UUID, ver: [2, 0] }], maxXmit = 4280, maxRecv = 4280, assoc = 0,
  contexts = null,
} = {}) {
  const ctxs = contexts || [{ id: ctxId, abstract, absVer, transfers }];
  const body = Buffer.alloc(12 + ctxs.reduce((n, c) => n + 24 + c.transfers.length * 20, 0));
  body.writeUInt16LE(maxXmit, 0); body.writeUInt16LE(maxRecv, 2); body.writeUInt32LE(assoc, 4);
  body[8] = ctxs.length;
  let p = 12;
  for (const c of ctxs) {
    body.writeUInt16LE(c.id, p);
    body[p + 2] = c.transfers.length;
    syntaxWire(c.abstract || abstract, ...(c.absVer || absVer)).copy(body, p + 4);
    c.transfers.forEach((t, i) => syntaxWire(t.uuid, ...t.ver).copy(body, p + 24 + i * 20));
    p += 24 + c.transfers.length * 20;
  }
  const pdu = Buffer.concat([rpcHeader(0x0b, 0x03, 16 + body.length, callId), body]);
  assert.equal(pdu.length, pdu.readUInt16LE(8));
  return pdu;
}
function dcerpcRequestPdu({ callId = 2, ctxId = 0, opnum = 15, stub = Buffer.alloc(8) } = {}) {
  const body = Buffer.alloc(8 + stub.length);
  body.writeUInt16LE(ctxId, 4); body.writeUInt16LE(opnum, 6);
  stub.copy(body, 8);
  const pdu = Buffer.concat([rpcHeader(0x00, 0x03, 16 + body.length, callId), body]);
  assert.equal(pdu.length, pdu.readUInt16LE(8));
  return pdu;
}
function parseRpcHdr(buf, off = 0) {
  return {
    vers: buf[off], ptype: buf[off + 2], flags: buf[off + 3],
    fragLen: buf.readUInt16LE(off + 8), callId: buf.readUInt32LE(off + 12),
  };
}
function parseBindAck(data) {
  const h = parseRpcHdr(data);
  const results = [];
  const n = data[28];
  let p = 32;
  for (let i = 0; i < n; i++) {
    results.push({
      result: data.readUInt16LE(p), reason: data.readUInt16LE(p + 2),
      transfer: data.subarray(p + 4, p + 24),
    });
    p += 28;
  }
  return {
    ...h, maxXmit: data.readUInt16LE(16), maxRecv: data.readUInt16LE(18),
    assoc: data.readUInt32LE(20), secAddrLen: data.readUInt16LE(24), results,
  };
}
function parseFault(data) {
  const h = parseRpcHdr(data);
  return { ...h, ctxId: data.readUInt16LE(20), status: data.readUInt32LE(24) >>> 0 };
}
function readRespData(payload) {
  const body = payload.subarray(64);
  const dataOff = body[2];
  const count = body.readUInt32LE(4);
  return { hdr: parseHdr2(payload), count, remaining: body.readUInt32LE(8), data: payload.subarray(dataOff, dataOff + count) };
}
function ioctlBody(ctl, num, { input = Buffer.alloc(0), maxOut = 0 } = {}) {
  const fixed = Buffer.alloc(56);
  fixed.writeUInt16LE(57, 0);
  fixed.writeUInt32LE(ctl >>> 0, 4);
  fileIdBuf(num).copy(fixed, 8);
  if (input.length) fixed.writeUInt32LE(120, 24);
  fixed.writeUInt32LE(input.length, 28);
  fixed.writeUInt32LE(maxOut, 44);
  fixed.writeUInt32LE(1, 48); // SMB2_0_IOCTL_IS_FSCTL
  return Buffer.concat([fixed, input]);
}
function parseIoctlResp(payload) {
  const body = payload.subarray(64);
  if (body.length < 40) {
    return {
      hdr: parseHdr2(payload), ctl: 0, inputOff: 0, inputCount: 0, output: Buffer.alloc(0),
    };
  }
  const outOff = body.readUInt32LE(32), outCount = body.readUInt32LE(36);
  return {
    hdr: parseHdr2(payload), ctl: body.readUInt32LE(4) >>> 0,
    inputOff: body.readUInt32LE(24), inputCount: body.readUInt32LE(28),
    output: outCount ? payload.subarray(outOff, outOff + outCount) : Buffer.alloc(0),
  };
}
async function guestIpcPipe() {
  const c = await Raw.open();
  await negotiate(c);
  const r = await c.request(msg2(0x0001, sessionSetupBody(Buffer.alloc(0)), { mid: 7 }));
  const s = sessionSetupResp(r);
  assert.equal(s.hdr.status, 0);
  assert.ok(s.sessionFlags & 0x0001, 'guest flags');
  const tree = await treeConnect(c, s.hdr.session, `\\\\${persona.hostShort}\\IPC$`, 31);
  assert.equal(tree.hdr.status, 0);
  assert.equal(tree.body.readUInt8(2), 2, 'pipe share type');
  const cr = await c.request(msg2(0x0005, createBody('\\srvsvc', { disposition: 1, desired: 0xc0100089 }),
    { mid: 32, session: s.hdr.session, tree: tree.hdr.tree }));
  assert.equal(parseHdr2(cr).status, 0, 'open srvsvc pipe');
  const fileId = Number(cr.readBigUInt64LE(64 + 64));
  assert.ok(fileId > 0);
  return { c, session: s.hdr.session, treeId: tree.hdr.tree, fileId };
}

test('QUERY_DIRECTORY class 37 FileIdBoth + 38 FileIdFull: layout, ids, alignment, resume', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 110);
    const treeId = tree.hdr.tree;
    let r = await c.request(msg2(0x0005, createBody('', { options: 1, desired: 0x00120089 }), { mid: 111, session, tree: treeId }));
    const rootId = Number(r.readBigUInt64LE(64 + 64));
    const listPage = async (cls, body, mid) => {
      const rr = await c.request(msg2(0x000e, body, { mid, session, tree: treeId }));
      const hh = parseHdr2(rr);
      const qb = rr.subarray(64);
      const data = qb.readUInt32LE(4) ? rr.subarray(qb.readUInt16LE(2), qb.readUInt16LE(2) + qb.readUInt32LE(4)) : Buffer.alloc(0);
      return { hh, entries: data.length ? parseDirEntries(data, cls) : [], data };
    };
    // Same names as class 3; every class-37 entry has a stable distinct FileId,
    // zero ShortNameLength, EOF sizes, and 8-byte-aligned NextEntryOffsets.
    const big3 = await listPage(3, queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*' }), 112);
    assert.equal(big3.hh.status, 0);
    const big37 = await listPage(37, queryDirBody(rootId, { cls: 37, flags: 1, pattern: '*' }), 113);
    assert.equal(big37.hh.status, 0);
    assert.deepEqual(big37.entries.map((e) => e.name), big3.entries.map((e) => e.name));
    assert.ok(big37.entries.length >= 3);
    const ids = new Set();
    for (const e of big37.entries) {
      assert.notEqual(e.fileId, 0n, `FileId for ${e.name}`);
      assert.ok(!ids.has(e.fileId), 'FileIds distinct');
      ids.add(e.fileId);
      assert.equal(e.shortNameLength, 0);
      assert.equal(e.isDir, e.attrs & 0x10 ? true : false);
      if (!e.isDir) assert.ok(e.size > 0, `${e.name} EOF from EndOfFile@40`);
    }
    let off = 0;
    for (const e of big37.entries) {
      assert.equal(off % 8, 0, 'entries 8-byte aligned');
      if (e.next) assert.equal(e.next % 8, 0, 'NextEntryOffset aligned');
      off += e.next;
    }
    // Class 38 agrees on names and FileIds (same stable per-entry id).
    const big38 = await listPage(38, queryDirBody(rootId, { cls: 38, flags: 1, pattern: '*' }), 114);
    assert.equal(big38.hh.status, 0);
    assert.deepEqual(big38.entries.map((e) => [e.name, e.fileId]), big37.entries.map((e) => [e.name, e.fileId]));
    // Tiny pages resume by FileIndex (INDEX_SPECIFIED) to the same set, then end.
    const seen = [];
    let page = await listPage(37, queryDirBody(rootId, { cls: 37, flags: 1, pattern: '*', outLen: 160 }), 115);
    assert.equal(page.hh.status, 0);
    seen.push(...page.entries);
    let guard = 0;
    while (page.entries.length && guard++ < 30) {
      const last = page.entries[page.entries.length - 1];
      page = await listPage(37,
        queryDirBody(rootId, { cls: 37, flags: 4, fileIndex: last.index + 1, pattern: '*', outLen: 160 }), 116 + guard);
      if (page.hh.status === 0x80000006) break;
      assert.equal(page.hh.status, 0);
      seen.push(...page.entries);
    }
    assert.equal(page.hh.status, 0x80000006, 'exhaustion is STATUS_NO_MORE_FILES');
    assert.deepEqual(seen.map((e) => [e.name, e.fileId]), big37.entries.map((e) => [e.name, e.fileId]));
    // Sequential scan (no restart/index flags) also resumes, via server scanPos.
    const seq1 = await listPage(37, queryDirBody(rootId, { cls: 37, flags: 1, pattern: '*', outLen: 160 }), 150);
    const seq2 = await listPage(37, queryDirBody(rootId, { cls: 37, flags: 0, pattern: '*', outLen: 160 }), 151);
    assert.equal(seq1.hh.status, 0);
    assert.equal(seq2.hh.status, 0);
    assert.ok(seq1.entries[0].index < seq2.entries[0].index, 'scanPos resumes after first page');
    // Unknown class is NOT_SUPPORTED, not a crash.
    const bad = await listPage(99, queryDirBody(rootId, { cls: 99, flags: 1, pattern: '*' }), 152);
    assert.equal(bad.hh.status, 0xc00000bb);
  } finally { c.destroy(); }
});

test('IPC$ pipe: DCERPC bind -> BindAck, request -> Fault, split write, garbage, empty read', async () => {
  // Pure-helper sanity for a truncated PDU.
  const tiny = __internals.processDcerpcPdu(Buffer.from([5, 0, 0]));
  assert.equal(tiny[2], 0x03);
  assert.equal(tiny.readUInt32LE(24) >>> 0, 0x1c01000b);
  const { c, session, treeId, fileId } = await guestIpcPipe();
  const writePipe = async (data, mid) => {
    const r = await c.request(msg2(0x0009, writeBody(fileId, 0, data), { mid, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0, 'pipe write accepted');
    assert.equal(r.readUInt32LE(64 + 4), data.length, 'written count echoes input length');
  };
  const readPipe = async (len, mid) => {
    const r = await c.request(msg2(0x0008, readBody(fileId, 0, len), { mid, session, tree: treeId }));
    return readRespData(r);
  };
  try {
    // Nothing queued yet: EOF rather than a hang.
    let rr = await readPipe(65536, 33);
    assert.equal(rr.hdr.status, 0xc0000011, 'empty pipe read is END_OF_FILE');
    // Bind (srvsvc + NDR) -> BindAck, context accepted with echoed transfer syntax.
    await writePipe(dcerpcBindPdu({ callId: 1 }), 34);
    rr = await readPipe(65536, 35);
    assert.equal(rr.hdr.status, 0);
    const ack = parseBindAck(rr.data);
    assert.equal(ack.vers, 5);
    assert.equal(ack.ptype, 0x0c, 'BIND_ACK');
    assert.equal(ack.flags & 0x03, 0x03);
    assert.equal(ack.fragLen, rr.data.length);
    assert.equal(ack.callId, 1);
    assert.equal(ack.maxXmit, 4280);
    assert.equal(ack.maxRecv, 4280);
    assert.equal(ack.secAddrLen, 0);
    assert.equal(ack.results.length, 1);
    assert.equal(ack.results[0].result, 0, 'acceptance');
    assert.equal(ack.results[0].reason, 0);
    assert.deepEqual(ack.results[0].transfer, syntaxWire(NDR_UUID, 2, 0));
    // A request after bind -> Fault PDU (nca_s_unsupported_type), same call id/ctx.
    await writePipe(dcerpcRequestPdu({ callId: 2, ctxId: 0, opnum: 15 }), 36);
    rr = await readPipe(65536, 37);
    assert.equal(rr.hdr.status, 0);
    const fault = parseFault(rr.data);
    assert.equal(fault.ptype, 0x03, 'FAULT');
    assert.equal(fault.fragLen, 32);
    assert.equal(fault.callId, 2);
    assert.equal(fault.ctxId, 0);
    assert.equal(fault.status, 0x1c010017, 'nca_s_unsupported_type');
    // Bind split across two SMB writes: no reply until the fragment completes.
    const bind2 = dcerpcBindPdu({ callId: 3 });
    const half = Math.floor(bind2.length / 2);
    await writePipe(bind2.subarray(0, half), 38);
    rr = await readPipe(65536, 39);
    assert.equal(rr.hdr.status, 0xc0000011, 'partial fragment waits');
    await writePipe(bind2.subarray(half), 40);
    rr = await readPipe(65536, 41);
    assert.equal(rr.hdr.status, 0);
    assert.equal(parseBindAck(rr.data).callId, 3);
    // Bind without an NDR transfer syntax -> provider rejection, still a BindAck.
    await writePipe(dcerpcBindPdu({ callId: 4, transfers: [{ uuid: '71710533-b001-11d4-9d8d-000000000000', ver: [1, 0] }] }), 42);
    rr = await readPipe(65536, 43);
    const rej = parseBindAck(rr.data);
    assert.equal(rej.callId, 4);
    assert.equal(rej.results[0].result, 2, 'provider_rejection');
    assert.equal(rej.results[0].reason, 2, 'transfer syntaxes not supported');
    assert.ok(rej.results[0].transfer.every((b) => b === 0), 'rejected transfer syntax zeroed');
    // Garbage on the pipe -> proto-error Fault, buffer cleared, connection alive.
    const garbage = Buffer.alloc(20, 0x47);
    garbage.writeUInt32LE(0x11223344, 12);
    await writePipe(garbage, 44);
    rr = await readPipe(65536, 45);
    assert.equal(rr.hdr.status, 0);
    const gf = parseFault(rr.data);
    assert.equal(gf.callId, 0x11223344);
    assert.equal(gf.status, 0x1c01000b, 'nca_s_proto_error');
    // After garbage, a fresh bind still works (no desync).
    await writePipe(dcerpcBindPdu({ callId: 5 }), 46);
    rr = await readPipe(65536, 47);
    assert.equal(parseBindAck(rr.data).callId, 5);
    // Close, then read -> invalid handle.
    let r = await c.request(msg2(0x0006, closeBody(fileId), { mid: 48, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0);
    rr = await readPipe(16, 49);
    assert.equal(rr.hdr.status, 0xc0000008);
    const ev = [...events].reverse().find((e) => e.event === 'smb.pipe' && e.rpc === 'bind_ack');
    assert.ok(ev && ev.path === 'srvsvc', 'bind logged as smb.pipe');
  } finally { c.destroy(); }
});

test('IPC$ pipe IOCTL: TRANSCEIVE, PEEK (non-consuming), WAIT; disk pipe-ctl denied', async () => {
  const { c, session, treeId, fileId } = await guestIpcPipe();
  const ioctl = async (ctl, num, opts, mid, tree = treeId) => {
    const r = await c.request(msg2(0x000b, ioctlBody(ctl, num, opts), { mid, session, tree }));
    return parseIoctlResp(r);
  };
  try {
    // WAIT always succeeds on a pipe handle.
    let res = await ioctl(0x00110018, fileId, {}, 60);
    assert.equal(res.hdr.status, 0);
    assert.equal(res.ctl, 0x00110018);
    assert.equal(res.output.length, 0);
    // TRANSCEIVE: bind in, BindAck out, in one IOCTL round-trip.
    const bind = dcerpcBindPdu({ callId: 7 });
    res = await ioctl(0x0011c017, fileId, { input: bind, maxOut: 65536 }, 61);
    assert.equal(res.hdr.status, 0, 'transceive bind');
    assert.equal(res.ctl, 0x0011c017);
    assert.equal(res.inputCount, bind.length, 'input echoed in response');
    assert.equal(parseBindAck(res.output).callId, 7);
    // Queue a fault via WRITE, then PEEK it (twice: PEEK + small PEEK), then READ it.
    const w = await c.request(msg2(0x0009, writeBody(fileId, 0, dcerpcRequestPdu({ callId: 8, ctxId: 0, opnum: 15 })),
      { mid: 62, session, tree: treeId }));
    assert.equal(parseHdr2(w).status, 0);
    res = await ioctl(0x0011400c, fileId, { maxOut: 65536 }, 63);
    assert.equal(res.hdr.status, 0, 'peek');
    const peeked = Buffer.from(res.output);
    assert.equal(peeked.length, 32);
    assert.equal(parseFault(peeked).status, 0x1c010017);
    res = await ioctl(0x0011400c, fileId, { maxOut: 10 }, 64);
    assert.equal(res.output.length, 10, 'peek honours MaxOutputResponse');
    assert.deepEqual(res.output, peeked.subarray(0, 10));
    const rr = readRespData(await c.request(msg2(0x0008, readBody(fileId, 0, 65536), { mid: 65, session, tree: treeId })));
    assert.equal(rr.hdr.status, 0);
    assert.deepEqual(rr.data, peeked, 'PEEK did not consume the queued fault');
    // Unknown control code on a pipe -> NOT_SUPPORTED, connection survives.
    res = await ioctl(0x0bad0001, fileId, { maxOut: 64 }, 66);
    assert.equal(res.hdr.status, 0xc00000bb);
    // Pipe FSCTL on a disk file -> NOT_SUPPORTED.
    const share = __internals.shareNames(world)[0];
    const { c: c2, session: s2 } = await authedConn();
    try {
      const tree = await treeConnect(c2, s2, `\\\\${persona.hostShort}\\${share}`, 67);
      const cr = await c2.request(msg2(0x0005, createBody('README.txt', { disposition: 1 }),
        { mid: 68, session: s2, tree: tree.hdr.tree }));
      assert.equal(parseHdr2(cr).status, 0);
      const diskFid = Number(cr.readBigUInt64LE(64 + 64));
      const r2 = await c2.request(msg2(0x000b, ioctlBody(0x0011400c, diskFid, { maxOut: 64 }),
        { mid: 69, session: s2, tree: tree.hdr.tree }));
      assert.equal(parseHdr2(r2).status, 0xc00000bb, 'PIPE_PEEK on disk denied');
    } finally { c2.destroy(); }
  } finally { c.destroy(); }
});

test('oversized / multi-credit READ clamps to one MaxReadSize chunk; pipe reads chunk sequentially', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 120);
    const treeId = tree.hdr.tree;
    let r = await c.request(msg2(0x0005, createBody('', { options: 1, desired: 0x00120089 }), { mid: 121, session, tree: treeId }));
    const rootId = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x000e, queryDirBody(rootId, { cls: 3, flags: 1, pattern: '*' }), { mid: 122, session, tree: treeId }));
    const qb = r.subarray(64);
    const entries = parseDirEntries(r.subarray(qb.readUInt16LE(2), qb.readUInt16LE(2) + qb.readUInt32LE(4)), 3);
    const blob = entries.find((e) => /\.(zip|kdbx)$/i.test(e.name));
    assert.ok(blob, 'a blob decoy at the root');
    r = await c.request(msg2(0x0005, createBody(blob.name, { disposition: 1 }), { mid: 123, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0);
    const fid = Number(r.readBigUInt64LE(64 + 64));
    // QUERY_INFO standard (5) EOF is the file size the reads must agree with.
    r = await c.request(msg2(0x0010, queryInfoBody(fid, { cls: 5 }), { mid: 124, session, tree: treeId }));
    const qi = r.subarray(64);
    const qiData = r.subarray(qi.readUInt16LE(2), qi.readUInt16LE(2) + qi.readUInt32LE(4));
    const fileSize = Number(qiData.readBigUInt64LE(8));
    assert.ok(fileSize > 0 && fileSize <= 65536);
    // Absurd Length + CreditCharge=4 in one request: single clamped chunk, no crash.
    const big = msg2(0x0008, readBody(fid, 0, 0xffffffff), { mid: 125, session, tree: treeId });
    big.writeUInt16LE(4, 6);
    const rr = readRespData(await c.request(big));
    assert.equal(rr.hdr.status, 0);
    assert.equal(rr.data.length, Math.min(fileSize, 65536));
    assert.equal(rr.remaining, fileSize - rr.data.length);
    // CreditCharge=0xFFFF with a small length still reads normally.
    const small = msg2(0x0008, readBody(fid, 0, 10), { mid: 126, session, tree: treeId });
    small.writeUInt16LE(0xffff, 6);
    const sr = readRespData(await c.request(small));
    assert.equal(sr.hdr.status, 0);
    assert.equal(sr.data.length, 10);
    assert.deepEqual(sr.data, rr.data.subarray(0, 10));
    assert.ok([...events].reverse().find((e) => e.event === 'smb.read' && e.credit_charge === 0xffff));
    // CreditCharge=0 at EOF is a clean END_OF_FILE.
    const eof = msg2(0x0008, readBody(fid, fileSize, 16), { mid: 127, session, tree: treeId });
    eof.writeUInt16LE(0, 6);
    assert.equal(parseHdr2(await c.request(eof)).status, 0xc0000011);
  } finally { c.destroy(); }
  // Pipe side: queue >64 KiB of BindAcks, then drain in MaxReadSize chunks.
  const p = await guestIpcPipe();
  try {
    const contexts = Array.from({ length: 48 }, (_, i) => ({
      id: i * 2, abstract: SRVSVC_UUID, absVer: [3, 0],
      transfers: [{ uuid: NDR_UUID, ver: [2, 0] }],
    }));
    const bind = dcerpcBindPdu({ callId: 9, contexts });
    const ackLen = 32 + 48 * 28;
    const reps = 50;
    for (let i = 0; i < reps; i++) {
      const w = await p.c.request(msg2(0x0009, writeBody(p.fileId, 0, bind), { mid: 200 + i, session: p.session, tree: p.treeId }));
      assert.equal(parseHdr2(w).status, 0);
    }
    const total = reps * ackLen;
    assert.ok(total > 65536, 'queued pipe bytes exceed one read chunk');
    const first = readRespData(await p.c.request(
      msg2(0x0008, readBody(p.fileId, 0, 200000), { mid: 300, session: p.session, tree: p.treeId })));
    assert.equal(first.hdr.status, 0);
    assert.equal(first.data.length, 65536, 'first chunk clamped to MaxReadSize');
    assert.equal(first.remaining, total - 65536);
    const second = readRespData(await p.c.request(
      msg2(0x0008, readBody(p.fileId, 0, 200000), { mid: 301, session: p.session, tree: p.treeId })));
    assert.equal(second.hdr.status, 0);
    assert.equal(second.data.length, total - 65536);
    assert.equal(second.remaining, 0);
    const joined = Buffer.concat([first.data, second.data]);
    assert.equal(joined.length, total);
    assert.equal(parseBindAck(joined.subarray(0, ackLen)).callId, 9);
    assert.equal(parseBindAck(joined.subarray(total - ackLen)).callId, 9);
    const empty = await p.c.request(msg2(0x0008, readBody(p.fileId, 0, 16), { mid: 302, session: p.session, tree: p.treeId }));
    assert.equal(parseHdr2(empty).status, 0xc0000011, 'drained pipe reads EOF');
  } finally { p.c.destroy(); }
});

test('drain destroys idle sessions instead of waiting out drainMs', async () => {
  const h = await smb.start(ctxFor());
  const sock = connect(h.port, '127.0.0.1');
  await new Promise((r) => sock.once('connect', r));
  const began = Date.now();
  await h.drain();
  const ms = Date.now() - began;
  assert.ok(ms < 400, `drain took ${ms}ms with an idle session open`);
  assert.ok(sock.destroyed || (await new Promise((r) => { sock.once('close', () => r(true)); sock.once('error', () => r(true)); setTimeout(() => r(sock.destroyed), 1000); })));
  await h.close();
});

test('flaky archive reads to the bad sector then IO_DEVICE_ERROR; Archive listing fails on page 2', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 80);
    assert.equal(tree.hdr.status, 0);
    const treeId = tree.hdr.tree;
    let r = await c.request(msg2(0x0005, createBody('archive-2024.zip', { disposition: 1 }), { mid: 81, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0, 'flaky file still opens');
    const fileId = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x0008, readBody(fileId, 0, 1024), { mid: 82, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0, 'reads before the bad sector succeed');
    r = await c.request(msg2(0x0008, readBody(fileId, 4096, 1024), { mid: 83, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000185, 'read at the bad sector fails with IO_DEVICE_ERROR');
    r = await c.request(msg2(0x0005, createBody('Archive', { disposition: 1, options: 1 }), { mid: 84, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0);
    const dirId = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x000e, queryDirBody(dirId, { cls: 3, flags: 1 | 2, pattern: '*' }), { mid: 85, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0, 'first page lists');
    r = await c.request(msg2(0x000e, queryDirBody(dirId, { cls: 3, flags: 2, pattern: '*' }), { mid: 86, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000185, 'second page fails with IO_DEVICE_ERROR');
  } finally { c.destroy(); }
});

test('restricted dir and files deny CREATE with ACCESS_DENIED', async () => {
  const share = __internals.shareNames(world)[0];
  const { c, session } = await authedConn();
  try {
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 70);
    assert.equal(tree.hdr.status, 0);
    const treeId = tree.hdr.tree;
    let r = await c.request(msg2(0x0005, createBody('Restricted', { disposition: 1 }), { mid: 71, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022, 'restricted dir open denied');
    r = await c.request(msg2(0x0005, createBody('Restricted\\payroll-2024.txt', { disposition: 1 }), { mid: 72, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022, 'restricted file open denied');
    r = await c.request(msg2(0x0005, createBody('Restricted\\budget-2024.xlsx', { disposition: 1 }), { mid: 73, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0xc0000022, 'restricted excel open denied');
  } finally { c.destroy(); }
});

test('TRAP_CONTENTSTORE=1: text entries render from the shared content store', async () => {
  const close1 = await smb.start(ctxFor({ contentStore: true }));
  const c = await Raw.open(close1.port);
  try {
    await negotiate(c);
    const { s3 } = await authFlow(c, { user: verifiedLogin, domain: DOMAIN, password: weakPw });
    assert.equal(s3.hdr.status, 0);
    const session = s3.hdr.session;
    const share = __internals.shareNames(world)[0];
    const tree = await treeConnect(c, session, `\\\\${persona.hostShort}\\${share}`, 130);
    assert.equal(tree.hdr.status, 0);
    const treeId = tree.hdr.tree;
    const sid = world.hex(8, 'sid', '127.0.0.1');
    const store = makeContentStore(world, { cfg: cfg0 });
    // README.txt is a text entry in every share root.
    let r = await c.request(msg2(0x0005, createBody('README.txt', { disposition: 1 }), { mid: 131, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0, 'create README.txt');
    const fid = Number(r.readBigUInt64LE(64 + 64));
    r = await c.request(msg2(0x0008, readBody(fid, 0, 65536), { mid: 132, session, tree: treeId }));
    assert.equal(parseHdr2(r).status, 0);
    const rb = r.subarray(64);
    const data = r.subarray(rb[2], rb[2] + rb.readUInt32LE(4));
    const slug = store.docForPath(share, 'README.txt');
    const expected = Buffer.from(store.render(slug, sid), 'utf8');
    assert.deepEqual(data, expected, 'flag-on text bytes come from the store');
    // Token-bearing docs carry the token line shape in the same rendering.
    const tokenDoc = store.docs().find((d) => d.kind === 'token');
    if (tokenDoc) assert.match(store.render(tokenDoc.slug, sid), /^Access token: \S+$/m);
    // Flag off (default server above) still serves the legacy template.
    assert.notDeepEqual(Buffer.from(__internals.contentText(world, share, 'README.txt', sid), 'utf8'), expected);
  } finally {
    c.destroy();
    await close1();
  }
});
