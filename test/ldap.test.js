import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { readFileSync } from 'node:fs';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import ldap from '../src/net/ldap.js';

const SECRET = 'test-secret-test-secret-test-secret';
let ctx, world, events, close, port;
let BASE_DN, firstPeople = null;

const B = (s) => Buffer.from(String(s), 'utf8');
const lastEvent = (pred) => [...events].reverse().find(pred);

// ---------------------------------------------------------------------------
// Raw BER encode helpers (the client side builds LDAPMessage envelopes itself)
function encLen(n, forceBytes = 0) {
  if (!forceBytes && n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  while (bytes.length < forceBytes) bytes.unshift(0);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content, forceLenBytes = 0) {
  return Buffer.concat([Buffer.from([tag]), encLen(content.length, forceLenBytes), content]);
}
const seqT = (...parts) => tlv(0x30, Buffer.concat(parts));
const octetT = (v) => tlv(0x04, Buffer.isBuffer(v) ? v : B(v));
function intBytes(n) {
  let v = BigInt(n);
  if (v === 0n) return Buffer.from([0]);
  const bytes = [];
  for (let x = v; x > 0n; x >>= 8n) bytes.unshift(Number(x & 0xffn));
  if (bytes[0] & 0x80) bytes.unshift(0);
  return Buffer.from(bytes);
}
const intT = (n) => tlv(0x02, intBytes(n));
const enumT = (n) => tlv(0x0a, intBytes(n));
const boolT = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const appCons = (tag, ...parts) => tlv(0x60 | tag, Buffer.concat(parts));
const ctxPrim = (tag, v) => tlv(0x80 | tag, Buffer.isBuffer(v) ? v : B(v));
const ldapMsg = (id, opBuf) => seqT(intT(id), opBuf);

function bindMsg(id, { version = 3, dn = '', pw = '', sasl = null, forceLenBytes = 0 } = {}) {
  const auth = sasl
    ? tlv(0xa3, Buffer.concat([octetT(sasl.mechanism || 'PLAIN'), octetT(sasl.credentials || '')]))
    : ctxPrim(0, pw);
  const op = tlv(0x60, Buffer.concat([intT(version), octetT(dn), auth]), forceLenBytes);
  return ldapMsg(id, op);
}
const fPresent = (attr) => tlv(0x87, B(attr));
const fEq = (attr, val) => tlv(0xa3, Buffer.concat([octetT(attr), octetT(val)]));
const fGe = (attr, val) => tlv(0xa5, Buffer.concat([octetT(attr), octetT(val)]));
const fAnd = (...fs) => tlv(0xa0, Buffer.concat(fs));
const fOr = (...fs) => tlv(0xa1, Buffer.concat(fs));
const fNot = (f) => tlv(0xa2, f);
function fSubstring(attr, { initial = null, any = [], final = null } = {}) {
  const parts = [];
  if (initial !== null) parts.push(ctxPrim(0, initial));
  for (const a of any) parts.push(ctxPrim(1, a));
  if (final !== null) parts.push(ctxPrim(2, final));
  return tlv(0xa4, Buffer.concat([octetT(attr), seqT(...parts)]));
}
function searchMsg(id, { base, scope = 2, deref = 0, size = 0, time = 0, typesOnly = false, filter, attrs = [] }) {
  const op = appCons(3, octetT(base), enumT(scope), enumT(deref), intT(size), intT(time), boolT(typesOnly), filter, seqT(...attrs.map(octetT)));
  return ldapMsg(id, op);
}
const unbindMsg = (id) => ldapMsg(id, tlv(0x42, Buffer.alloc(0)));
const abandonMsg = (id, target) => ldapMsg(id, tlv(0x50, intBytes(target)));
const extendedMsg = (id, oid) => ldapMsg(id, appCons(23, ctxPrim(0, oid)));

// ---------------------------------------------------------------------------
// Raw BER decode (independent client-side parser)
function hdrAt(buf, off) {
  if (off >= buf.length) return null;
  const b0 = buf[off];
  let pos = off + 1, tagNum = b0 & 0x1f, first = b0;
  if (tagNum === 0x1f) {
    tagNum = 0;
    for (;;) {
      if (pos >= buf.length) return null;
      const c = buf[pos++];
      tagNum = tagNum * 128 + (c & 0x7f);
      if (!(c & 0x80)) break;
    }
  }
  if (pos >= buf.length) return null;
  const lb = buf[pos++];
  let len;
  if (lb < 0x80) len = lb;
  else if (lb === 0x80) throw new Error('indefinite length from server');
  else {
    const n = lb & 0x7f;
    if (pos + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
  }
  return { tagByte: first, cls: first >> 6, constructed: !!(first & 0x20), tagNum, len, headerLen: pos - off, total: (pos - off) + len };
}
function parseNode(buf, start, end) {
  const h = hdrAt(buf, start);
  assert.ok(h && start + h.total <= end, 'server sent truncated BER');
  const node = {
    tagByte: h.tagByte, cls: h.cls, constructed: h.constructed, tagNum: h.tagNum,
    children: [], contentStart: start + h.headerLen, end: start + h.total,
    value: buf.subarray(start + h.headerLen, start + h.total),
  };
  if (h.constructed) {
    let pos = node.contentStart;
    while (pos < node.end) {
      const child = parseNode(buf, pos, node.end);
      node.children.push(child);
      pos = child.end;
    }
  }
  return node;
}
const text = (node) => node.value.toString('utf8');
function nodeInt(node) {
  let r = 0n;
  for (const b of node.value) r = (r << 8n) | BigInt(b);
  return Number(r);
}

class LdapClient {
  constructor(sock) {
    this.sock = sock;
    this.buf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.closed = new Promise((r) => sock.once('close', r));
    sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); });
    sock.on('error', () => {});
  }
  pump() {
    for (;;) {
      if (this.buf.length < 2) return;
      const h = hdrAt(this.buf, 0);
      if (!h || this.buf.length < h.total) return;
      const node = parseNode(this.buf, 0, h.total);
      this.buf = this.buf.subarray(h.total);
      if (this.waiters.length) this.waiters.shift()(node);
      else this.queue.push(node);
    }
  }
  next(timeoutMs = 8000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('timeout waiting for LDAPMessage')), timeoutMs);
      this.waiters.push((v) => { clearTimeout(to); resolve(v); });
    });
  }
  send(buf) { this.sock.write(buf); }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
  async expectClose(timeoutMs = 5000) {
    await Promise.race([this.closed, new Promise((_, rej) => setTimeout(() => rej(new Error('expected server close')), timeoutMs))]);
  }
  decodeMsg(node) {
    assert.equal(node.tagByte, 0x30, 'LDAPMessage must be a SEQUENCE');
    const msgId = nodeInt(node.children[0]);
    const op = node.children[1];
    return { msgId, op };
  }
  async result(id) {
    const { msgId, op } = this.decodeMsg(await this.next());
    assert.equal(msgId, id);
    return { tag: op.tagNum, code: nodeInt(op.children[0]), matchedDn: text(op.children[1]), diag: text(op.children[2]) };
  }
  async search(id, opts) {
    this.send(searchMsg(id, opts));
    const entries = [];
    for (;;) {
      const { msgId, op } = this.decodeMsg(await this.next());
      assert.equal(msgId, id);
      if (op.tagNum === 4) {
        const dn = text(op.children[0]);
        const attrs = {};
        for (const a of op.children[1].children) {
          attrs[text(a.children[0])] = a.children[1].children.map(text);
        }
        entries.push({ dn, attrs });
      } else if (op.tagNum === 5) {
        return { entries, code: nodeInt(op.children[0]), matchedDn: text(op.children[1]), diag: text(op.children[2]) };
      } else {
        assert.fail(`unexpected search op tag ${op.tagNum}`);
      }
    }
  }
}
async function connectClient(p) {
  const sock = connect(p, '127.0.0.1');
  await new Promise((resolve, reject) => { sock.once('connect', resolve); sock.once('error', reject); });
  return new LdapClient(sock);
}
async function searchOnce(p, id, opts) {
  const c = await connectClient(p);
  try { return await c.search(id, opts); } finally { c.destroy(); }
}

function makeCtx() {
  const cfg = loadConfig({ TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1', TRAP_RATE: '10000', TRAP_BURST: '100000' });
  const w = makeWorld(makeSeed(SECRET), cfg);
  const evs = [];
  return {
    cfg, world: w, events: evs,
    ctx: { cfg, world: w, censor: makeCensor(w), events: { emit: (e) => evs.push(e) }, port: 0, host: '127.0.0.1' },
  };
}

before(async () => {
  const m = makeCtx();
  world = m.world; events = m.events; ctx = m.ctx;
  BASE_DN = 'dc=example,dc=test';
  close = await ldap.start(ctx);
  port = close.port;
});
after(async () => { await close(); });

test('descriptor shape and ephemeral bind', () => {
  assert.equal(ldap.name, 'ldap');
  assert.equal(ldap.defaultPort, 389);
  assert.equal(ldap.transport, 'tcp');
  assert.equal(typeof ldap.start, 'function');
  assert.equal(typeof close, 'function');
  assert.ok(Number.isInteger(port) && port > 0);
  assert.equal(close.port, port);
});

test('no outbound / fs tokens in the listener source', () => {
  const src = readFileSync(new URL('../src/net/ldap.js', import.meta.url), 'utf8');
  for (const tok of ['createConnection', 'net.connect', 'node:dgram', 'node:fs', 'fetch(', 'dns.']) {
    assert.ok(!src.includes(tok), `forbidden token ${tok}`);
  }
});

test('anonymous bind succeeds and emits bind event', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(bindMsg(1, { dn: '', pw: '' }));
  const r = await c.result(1);
  assert.equal(r.tag, 1);
  assert.equal(r.code, 0);
  const ev = lastEvent((e) => e.method === 'BIND');
  assert.equal(ev.anonymous, true);
  assert.equal(ev.authOk, true);
  assert.equal(ev.version, 3);
  assert.equal(ev.passMark, undefined);
});

test('named simple bind succeeds; password only as mark in event', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  const dn = 'uid=anna,ou=people,' + BASE_DN;
  c.send(bindMsg(7, { dn, pw: 's3cret-decoy-pw' }));
  const r = await c.result(7);
  assert.equal(r.code, 0);
  const ev = lastEvent((e) => e.method === 'BIND' && e.dn === dn);
  assert.ok(ev);
  assert.equal(ev.authOk, true);
  assert.equal(ev.user, dn);
  assert.match(ev.passMark, /^\[hidden:[0-9a-f]+\]$/);
  assert.equal(ev.credMark, ev.passMark);
  assert.ok(!JSON.stringify(ev).includes('s3cret-decoy-pw'), 'raw password must not appear in event');
});

test('SASL bind gets authMethodNotSupported (8) with mechanism logged', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(bindMsg(2, { dn: 'uid=x,' + BASE_DN, sasl: { mechanism: 'PLAIN', credentials: 'dXNlcjpwYXNz' } }));
  const r = await c.result(2);
  assert.equal(r.tag, 1);
  assert.equal(r.code, 8);
  const ev = lastEvent((e) => e.method === 'BIND' && e.authMethod === 'sasl');
  assert.equal(ev.authOk, false);
  assert.equal(ev.mechanism, 'PLAIN');
  assert.ok(!JSON.stringify(ev).includes('dXNlcjpwYXNz'), 'SASL credentials must not be logged raw');
});

test('rootDSE base search returns namingContexts and does not advertise StartTLS', async () => {
  const r = await searchOnce(port, 11, {
    base: '', scope: 0, filter: fPresent('objectClass'),
    attrs: ['namingContexts', 'supportedLDAPVersion', 'supportedExtension'],
  });
  assert.equal(r.code, 0);
  assert.equal(r.entries.length, 1);
  assert.equal(r.entries[0].dn, '');
  assert.deepEqual(r.entries[0].attrs.namingContexts, [BASE_DN]);
  assert.deepEqual(r.entries[0].attrs.supportedLDAPVersion, ['3']);
  assert.deepEqual(r.entries[0].attrs.supportedExtension, ['1.3.6.1.4.1.4203.1.11.3'], 'only WhoAmI is advertised');
  assert.ok(!r.entries[0].attrs.supportedExtension.includes('1.3.6.1.4.1.1466.20037'), 'StartTLS must not be advertised');
});

test('subtree search returns deterministic people with cn/mail/title/ou', async () => {
  const r = await searchOnce(port, 12, { base: BASE_DN, scope: 2, filter: fPresent('objectClass') });
  assert.equal(r.code, 0);
  assert.ok(r.entries.length > 5);
  const people = r.entries.filter((e) => e.dn.startsWith('uid='));
  assert.ok(people.length >= 6);
  for (const p of people) {
    assert.ok(p.dn.endsWith(`,ou=people,${BASE_DN}`), p.dn);
    for (const a of ['cn', 'mail', 'title', 'ou', 'uid']) assert.ok(p.attrs[a]?.length, `${a} on ${p.dn}`);
    assert.ok(p.attrs.objectClass.includes('inetOrgPerson'));
  }
  const ev = lastEvent((e) => e.method === 'SEARCH' && e.baseObject === BASE_DN);
  assert.equal(ev.entriesReturned, r.entries.length);
  assert.equal(ev.filter, '(objectClass=*)');
  assert.ok(Array.isArray(ev.attrs));
  firstPeople = people.map((p) => p.attrs.cn[0]).sort();
});

test('org and node entries are present under the base', async () => {
  const r = await searchOnce(port, 13, { base: BASE_DN, scope: 2, filter: fEq('objectClass', 'device') });
  assert.equal(r.code, 0);
  assert.ok(r.entries.length >= 3);
  assert.ok(r.entries.every((e) => e.dn.includes(',ou=nodes,')));
  for (const e of r.entries) assert.ok(e.attrs.cn?.[0] && e.attrs.ipHostNumber?.[0]);
  const ou = await searchOnce(port, 14, { base: `ou=people,${BASE_DN}`, scope: 0, filter: fPresent('ou') });
  assert.equal(ou.entries.length, 1);
  assert.deepEqual(ou.entries[0].attrs.objectClass, ['top', 'organizationalUnit']);
});

test('equality, substring and presence filters over the directory', async () => {
  const all = await searchOnce(port, 20, { base: BASE_DN, scope: 2, filter: fEq('objectClass', 'inetOrgPerson') });
  const person = all.entries[0].attrs;
  const uid = person.uid[0], cn = person.cn[0], mail = person.mail[0];

  const byEq = await searchOnce(port, 21, { base: BASE_DN, scope: 2, filter: fEq('uid', uid) });
  assert.equal(byEq.code, 0);
  assert.equal(byEq.entries.length, 1);
  assert.equal(byEq.entries[0].attrs.cn[0], cn);

  const bySub = await searchOnce(port, 22, { base: BASE_DN, scope: 2, filter: fSubstring('cn', { initial: cn.slice(0, 3) }) });
  assert.ok(bySub.entries.some((e) => e.attrs.uid?.[0] === uid));

  const byMailSub = await searchOnce(port, 23, { base: BASE_DN, scope: 2, filter: fSubstring('mail', { any: ['@example.test'] }) });
  assert.ok(byMailSub.entries.length >= 6);

  const byPresence = await searchOnce(port, 24, { base: BASE_DN, scope: 2, filter: fAnd(fEq('objectClass', 'person'), fPresent('title')) });
  assert.equal(byPresence.entries.length, all.entries.length);

  const orHit = await searchOnce(port, 25, { base: BASE_DN, scope: 2, filter: fOr(fEq('uid', 'nosuchuid99'), fEq('uid', uid)) });
  assert.equal(orHit.entries.length, 1);

  const notHit = await searchOnce(port, 26, { base: BASE_DN, scope: 2, filter: fAnd(fEq('objectClass', 'person'), fNot(fEq('uid', uid))) });
  assert.equal(notHit.entries.length, all.entries.length - 1);

  const geHit = await searchOnce(port, 27, { base: BASE_DN, scope: 2, filter: fGe('uid', uid) });
  assert.ok(geHit.entries.some((e) => e.attrs.uid[0] === uid));
  const ev = lastEvent((e) => e.method === 'SEARCH' && e.filter === `(uid>=${uid})`);
  assert.ok(ev, 'rendered >= filter in event');
});

test('scope base/one and attrs selection are honoured', async () => {
  const all = await searchOnce(port, 30, { base: BASE_DN, scope: 2, filter: fEq('objectClass', 'inetOrgPerson') });
  const target = all.entries[1];
  const baseHit = await searchOnce(port, 31, { base: target.dn, scope: 0, filter: fPresent('objectClass') });
  assert.equal(baseHit.entries.length, 1);
  assert.equal(baseHit.entries[0].dn, target.dn);

  const oneHit = await searchOnce(port, 32, { base: `ou=people,${BASE_DN}`, scope: 1, filter: fPresent('objectClass') });
  assert.equal(oneHit.entries.length, all.entries.length);
  assert.ok(oneHit.entries.every((e) => e.dn.startsWith('uid=')));

  const attrHit = await searchOnce(port, 33, {
    base: BASE_DN, scope: 2, filter: fEq('uid', target.attrs.uid[0]), attrs: ['cn', 'mail'],
  });
  assert.equal(attrHit.entries.length, 1);
  assert.deepEqual(Object.keys(attrHit.entries[0].attrs).sort(), ['cn', 'mail']);
});

test('sizeLimit caps entries with done=4; unknown base is noSuchObject (32)', async () => {
  const capped = await searchOnce(port, 40, { base: BASE_DN, scope: 2, size: 1, filter: fPresent('objectClass') });
  assert.equal(capped.entries.length, 1);
  assert.equal(capped.code, 4);

  const missing = await searchOnce(port, 41, { base: 'dc=nosuch,dc=test', scope: 2, filter: fPresent('objectClass') });
  assert.deepEqual(missing.entries, []);
  assert.equal(missing.code, 32);
});

test('Abandon is a no-op and the connection stays usable', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(abandonMsg(50, 999));
  c.send(bindMsg(51, { dn: '', pw: '' }));
  const r = await c.result(51);
  assert.equal(r.code, 0, 'bind after abandon must be the next message (no abandon reply)');
});

test('Unbind closes with no response', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(bindMsg(60, { dn: '', pw: '' }));
  assert.equal((await c.result(60)).code, 0);
  c.send(unbindMsg(61));
  await c.expectClose();
  assert.equal(c.queue.length, 0);
  const ev = lastEvent((e) => e.method === 'UNBIND');
  assert.ok(ev);
});

test('ExtendedRequest: unknown OID -> 52 and usable; StartTLS OID -> 52 then close', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(extendedMsg(70, '1.3.6.1.4.1.4203.1.11.2')); // whoami, unsupported here
  const r = await c.result(70);
  assert.equal(r.tag, 24);
  assert.equal(r.code, 52);
  c.send(bindMsg(71, { dn: '', pw: '' }));
  assert.equal((await c.result(71)).code, 0);

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  c2.send(extendedMsg(72, '1.3.6.1.4.1.1466.20037')); // StartTLS
  const r2 = await c2.result(72);
  assert.equal(r2.code, 52);
  await c2.expectClose();
});

test('ExtendedRequest WhoAmI -> success with authzId (anonymous empty, bound dn:)', async (t) => {
  const WHOAMI = '1.3.6.1.4.1.4203.1.11.16';
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(extendedMsg(73, WHOAMI));
  const r = await c.result(73);
  assert.equal(r.tag, 24);
  assert.equal(r.code, 0);
  c.send(bindMsg(74, { dn: `uid=someone,${BASE_DN}`, pw: 'whatever' }));
  assert.equal((await c.result(74)).code, 0);
  c.send(extendedMsg(75, WHOAMI));
  assert.equal((await c.result(75)).code, 0);
  const ev = events.filter((e) => e.method === 'EXTENDED').pop();
  assert.ok(ev && ev.whoami === true && ev.resultCode === 0, `whoami event: ${JSON.stringify(ev)}`);
  assert.equal(ev.authzId, `dn:uid=someone,${BASE_DN}`);
});

test('ModifyRequest gets unwillingToPerform paired response', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  c.send(ldapMsg(80, appCons(6, octetT(`uid=x,${BASE_DN}`))));
  const r = await c.result(80);
  assert.equal(r.tag, 7);
  assert.equal(r.code, 53);
});

test('split framing and pipelined messages are handled in order', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  const bind = bindMsg(90, { dn: '', pw: '' });
  c.send(bind.subarray(0, 3));
  await new Promise((r) => setTimeout(r, 30));
  c.send(bind.subarray(3));
  assert.equal((await c.result(90)).code, 0);

  const c2 = await connectClient(port);
  t.after(() => c2.destroy());
  c2.send(Buffer.concat([bindMsg(91, { dn: '', pw: '' }), searchMsg(92, { base: '', scope: 0, filter: fPresent('objectClass') })]));
  assert.equal((await c2.result(91)).code, 0);
  const { msgId, op } = c2.decodeMsg(await c2.next());
  assert.equal(msgId, 92);
  assert.equal(op.tagNum, 4);
});

test('long-form lengths (0x81 bind DN, 0x82 filter value) parse', async (t) => {
  const c = await connectClient(port);
  t.after(() => c.destroy());
  const longDn = `uid=${'a'.repeat(180)},${BASE_DN}`;
  c.send(bindMsg(100, { dn: longDn, pw: 'x' }));
  assert.equal((await c.result(100)).code, 0);
  const longVal = 'z'.repeat(300);
  const r = await c.search(101, { base: BASE_DN, scope: 2, filter: fEq('uid', longVal) });
  assert.equal(r.code, 0);
  assert.deepEqual(r.entries, []);
});

test('malformed BER closes the connection and emits an event', async (t) => {
  const cases = [
    Buffer.from('HELLO\r\n', 'latin1'),                       // not a SEQUENCE
    Buffer.from([0x30, 0x80, 0x02, 0x01, 0x01]),               // indefinite length
    Buffer.from([0x30, 0x83, 0x02, 0x00, 0x00]),               // declared length > 64 KB cap
  ];
  for (const payload of cases) {
    const c = await connectClient(port);
    t.after(() => c.destroy());
    c.send(payload);
    await c.expectClose();
  }
  const evs = events.filter((e) => e.method === 'MALFORMED');
  assert.ok(evs.length >= 3);
});

test('directory is deterministic for the same secret', async (t) => {
  const m = makeCtx();
  const close2 = await ldap.start(m.ctx);
  t.after(async () => { await close2(); });
  const r = await searchOnce(close2.port, 12, { base: BASE_DN, scope: 2, filter: fEq('objectClass', 'inetOrgPerson') });
  assert.equal(r.code, 0);
  const names = r.entries.map((e) => e.attrs.cn[0]).sort();
  assert.deepEqual(names, firstPeople);
});
