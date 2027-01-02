// MySQL 8.0.x honeypot listener (TCP 3306). Passive and deterministic: no SQL
// is ever executed, nothing connects outbound. Answers are derived from the
// secret-seeded world (world.mysql* when present, else a namespaced seed
// fallback built here). Contract: { name, defaultPort, transport, start(ctx)
// -> closeFn } where closeFn is callable and also carries .port/.close/.drain.
import { createServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import {
  createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  createVerify, randomBytes, randomUUID, timingSafeEqual, X509Certificate,
} from 'node:crypto';

const MAX_PACKET = 0xffffff;
const MAX_INBOUND = 65536;
const MYSQL_VERSIONS = ['8.0.36', '8.0.37', '8.0.38', '8.0.39', '8.0.40', '8.0.41', '8.0.42', '8.0.43'];
const SYSTEM_DBS = ['information_schema', 'mysql', 'performance_schema', 'sys'];
const STOCK_SQL_MODE = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';
const SUPER_MSG = 'Access denied; you need (at least one of) the SUPER privilege(s) for this operation';
const SECURE_FILE_MSG = 'The MySQL server is running with the --secure-file-priv option so you cannot execute this statement';
const NOT_SUPPORTED_MSG = 'This command is not supported in the prepared statement protocol yet';
const WEAK_POOL = ['password', 'admin123', 'letmein', 'changeme', 'qwerty123', 'P@ssw0rd', 'mysql123', 'secret99', 'toor1234', 'welcome1'];
// Server caps: LONG_PASSWORD|LONG_FLAG|CONNECT_WITH_DB|PROTOCOL_41|TRANSACTIONS|
// SECURE_CONNECTION|MULTI_STATEMENTS|MULTI_RESULTS|PS_MULTI_RESULTS|PLUGIN_AUTH|
// CONNECT_ATTRS|PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x003FA20D. COMPRESS,
// DEPRECATE_EOF, SESSION_TRACK deliberately off (spec sections 2 and 8).
// CLIENT_SSL (0x0800) is added only when a deterministic cert was built.
const SERVER_CAPS = 0x0001 | 0x0004 | 0x0008 | 0x0200 | 0x2000 | 0x8000 | 0x10000 | 0x20000 | 0x40000 | 0x80000 | 0x100000 | 0x200000;
const CLIENT_SSL = 0x0800;
const CLIENT_PROTOCOL_41 = 0x0200;
const CLIENT_CONNECT_WITH_DB = 0x0008;
const CLIENT_PLUGIN_AUTH = 0x80000;
const CLIENT_CONNECT_ATTRS = 0x100000;
const CLIENT_LENENC_DATA = 0x200000;
const CLIENT_MULTI_STATEMENTS = 0x10000;
const STATUS_IN_TX = 0x0001;
const STATUS_AUTOCOMMIT = 0x0002;
const STATUS_MORE_RESULTS = 0x0008;
const UNSUPPORTED = Symbol('unsupported-value');

const DB_POOL = ['appdb', 'shop', 'store', 'billing', 'analytics', 'crm', 'inventory', 'metrics', 'portal', 'sales', 'hr_data', 'orders_db'];
const TABLE_POOL = ['users', 'orders', 'products', 'sessions', 'audit_log', 'config', 'invoices', 'events', 'customers', 'payments', 'items', 'cart_items', 'shipments', 'tickets', 'employees', 'ledger_entries'];
const FIRST_POOL = ['Anna', 'Ben', 'Clara', 'David', 'Eva', 'Frank', 'Greta', 'Hans', 'Ingrid', 'Jonas', 'Klara', 'Lars'];
const LAST_POOL = ['Novak', 'Berg', 'Kowalski', 'Fischer', 'Larsen', 'Moreau', 'Petrov', 'Silva', 'Tanaka', 'Weber', 'Yilmaz', 'Zielinski'];
const STATUS_POOL = ['active', 'pending', 'completed', 'cancelled', 'new', 'shipped'];
const WORD_POOL = ['alpha', 'backup', 'central', 'delta', 'east', 'frontend', 'global', 'harbor', 'internal', 'legacy', 'mirror', 'north', 'primary', 'queue', 'replica', 'south'];
const TITLE_POOL = ['Quarterly review', 'Delivery confirmation', 'Account notice', 'Maintenance window', 'Invoice ready', 'Welcome aboard', 'Security alert', 'Storage usage report'];
const SENTENCE_POOL = ['Record synchronized from the upstream cache.', 'Operator note attached to this entry.', 'Imported during the nightly batch run.', 'Flagged for manual review by the on-call team.', 'No further detail was provided at intake.'];

function sleep(ms) {
  const v = Number(ms);
  if (!Number.isFinite(v) || v <= 0) return Promise.resolve();
  return new Promise((r) => setTimeout(r, Math.min(v, 60000)));
}
function clampMs(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v <= 0) return 0;
  return Math.min(v, 5000);
}
function positiveInt(v, def) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : def;
}
function formatDateTime(ms) {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '2026-12-20 00:00:00';
  return d.toISOString().slice(0, 19).replace('T', ' ');
}
function plainIpOf(ip) {
  return String(ip || '').replace(/^::ffff:/, '');
}
function clientKeyOf(ip) {
  const s = String(ip || '');
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// --- length-encoded integers / strings -------------------------------------
function lenencIntBuf(v) {
  let n = typeof v === 'bigint' ? v : BigInt(Math.trunc(Number(v)) || 0);
  if (n < 0n) n = 0n;
  if (n < 0xfbn) return Buffer.from([Number(n)]);
  if (n <= 0xffffn) { const b = Buffer.alloc(3); b[0] = 0xfc; b.writeUInt16LE(Number(n), 1); return b; }
  if (n <= 0xffffffn) {
    const b = Buffer.alloc(4); b[0] = 0xfd;
    b[1] = Number(n & 0xffn); b[2] = Number((n >> 8n) & 0xffn); b[3] = Number((n >> 16n) & 0xffn);
    return b;
  }
  const b = Buffer.alloc(9); b[0] = 0xfe; b.writeBigUInt64LE(n, 1); return b;
}
function lenencStrBuf(v) {
  const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8');
  return Buffer.concat([lenencIntBuf(b.length), b]);
}

class Reader {
  constructor(buf) { this.b = buf; this.pos = 0; }
  get remaining() { return this.b.length - this.pos; }
  need(n) { if (n < 0 || this.remaining < n) throw new RangeError('packet underflow'); }
  u8() { this.need(1); return this.b[this.pos++]; }
  bytes(n) { this.need(n); const v = Buffer.from(this.b.subarray(this.pos, this.pos + n)); this.pos += n; return v; }
  u16le() { this.need(2); const v = this.b.readUInt16LE(this.pos); this.pos += 2; return v; }
  u32le() { this.need(4); const v = this.b.readUInt32LE(this.pos); this.pos += 4; return v; }
  i8() { this.need(1); const v = this.b.readInt8(this.pos); this.pos += 1; return v; }
  i16le() { this.need(2); const v = this.b.readInt16LE(this.pos); this.pos += 2; return v; }
  i32le() { this.need(4); const v = this.b.readInt32LE(this.pos); this.pos += 4; return v; }
  f32le() { this.need(4); const v = this.b.readFloatLE(this.pos); this.pos += 4; return v; }
  f64le() { this.need(8); const v = this.b.readDoubleLE(this.pos); this.pos += 8; return v; }
  i64le() { this.need(8); const v = this.b.readBigInt64LE(this.pos); this.pos += 8; return v; }
  lenencInt() {
    const first = this.u8();
    if (first < 0xfb) return first;
    if (first === 0xfb) throw new RangeError('lenenc null in int context');
    if (first === 0xfc) return this.u16le();
    if (first === 0xfd) {
      this.need(3);
      const v = this.b[this.pos] | (this.b[this.pos + 1] << 8) | (this.b[this.pos + 2] << 16);
      this.pos += 3;
      return v;
    }
    this.need(8);
    const v = this.b.readBigUInt64LE(this.pos);
    this.pos += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('lenenc too large');
    return Number(v);
  }
  lenencStr() {
    const len = this.lenencInt();
    this.need(len);
    const s = this.b.toString('utf8', this.pos, this.pos + len);
    this.pos += len;
    return s;
  }
  nulStr(max = Infinity) {
    const start = this.pos;
    const end = this.b.indexOf(0, start);
    if (end < 0 || end - start > max) throw new RangeError('unterminated string');
    const s = this.b.toString('utf8', start, end);
    this.pos = end + 1;
    return s;
  }
}

// --- auth scrambles ---------------------------------------------------------
const sha256 = (d) => createHash('sha256').update(d).digest();
const sha1 = (d) => createHash('sha1').update(d).digest();
function xorBytes(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}
function cachingScramble(pwBuf, salt) {
  const s1 = sha256(pwBuf);
  return xorBytes(s1, sha256(Buffer.concat([sha256(s1), salt])));
}
function nativeScramble(pwBuf, salt) {
  const s1 = sha1(pwBuf);
  return xorBytes(s1, sha1(Buffer.concat([salt, sha1(s1)])));
}
function eqBuf(a, b) {
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}
function dummyScramble(plugin, salt) {
  const junk = Buffer.from('dummy-password-shape', 'utf8');
  if (plugin === 'mysql_native_password') nativeScramble(junk, salt);
  else cachingScramble(junk, salt);
}

// --- secret-derived TLS cert (DER X.509, self-contained copy) ----------------
// Pattern copied from src/net/smtp.js (integrator dedups later): a minimal
// X.509 v3 ECDSA P-256/SHA-256 self-signed cert built by hand. Deterministic:
// private scalar, serial and validity all derive from the secret/world epoch,
// so the fingerprint is identical across restarts for the same secret.
const certText = (v, n = 64) => String(v ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, n);
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const b = [];
  for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
const derSeq = (...parts) => tlv(0x30, Buffer.concat(parts));
const derSet = (...parts) => tlv(0x31, Buffer.concat(parts));
const derOctet = (b) => tlv(0x04, b);
const derBit = (b, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), b]));
const derBool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const derUtf8 = (s) => tlv(0x0c, Buffer.from(certText(s, 64), 'utf8'));
const derIntSmall = (n) => tlv(0x02, Buffer.from([n]));
function derIntFromBuffer(b) {
  let v = Buffer.from(b);
  while (v.length > 1 && v[0] === 0) v = v.subarray(1);
  if (!v.length || v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return tlv(0x02, v);
}
function derOid(dotted) {
  const p = dotted.split('.').map(Number), out = [40 * p[0] + p[1]];
  for (const n of p.slice(2)) {
    const enc = [n & 0x7f], v0 = n >> 7;
    for (let v = v0; v > 0; v >>= 7) enc.unshift(0x80 | (v & 0x7f));
    for (let i = 0; i < enc.length - 1; i++) enc[i] |= 0x80;
    if (enc.length > 1) enc[0] |= 0x80;
    out.push(...enc);
  }
  return tlv(0x06, Buffer.from(out));
}
function derTime(ms) {
  const d = new Date(ms), p = (n, w = 2) => String(n).padStart(w, '0');
  const y = d.getUTCFullYear();
  const body = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return y >= 1950 && y <= 2049
    ? tlv(0x17, Buffer.from(p(y % 100) + body, 'ascii'))
    : tlv(0x18, Buffer.from(p(y, 4) + body, 'ascii'));
}
const EC_OID = '1.2.840.10045.2.1', P256_OID = '1.2.840.10045.3.1.7', SIG_OID = '1.2.840.10045.4.3.2';
// RFC 6979 deterministic ECDSA (P-256/SHA-256): OpenSSL's signer randomises
// k, which would change the certificate fingerprint on every restart.
function modInv(a, m) {
  let [oldR, r] = [((a % m) + m) % m, m], [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return ((oldS % m) + m) % m;
}
function ecdsaSignDeterministic(privBytes, order, msgBytes) {
  const h1 = createHash('sha256').update(msgBytes).digest();
  const z = BigInt('0x' + h1.toString('hex')) % order;
  const hOct = Buffer.from(z.toString(16).padStart(64, '0'), 'hex');
  const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
  let V = Buffer.alloc(32, 1), K = Buffer.alloc(32, 0);
  K = hmac(K, Buffer.concat([V, Buffer.from([0]), privBytes, hOct]));
  V = hmac(K, V);
  K = hmac(K, Buffer.concat([V, Buffer.from([1]), privBytes, hOct]));
  V = hmac(K, V);
  const x = BigInt('0x' + Buffer.from(privBytes).toString('hex'));
  for (;;) {
    let T = Buffer.alloc(0);
    while (T.length < 32) { V = hmac(K, V); T = Buffer.concat([T, V]); }
    const kBuf = T.subarray(0, 32), k = BigInt('0x' + kBuf.toString('hex'));
    if (k >= 1n && k < order) {
      const ecdh = createECDH('prime256v1');
      ecdh.setPrivateKey(Buffer.from(kBuf));
      const point = ecdh.getPublicKey(null, 'uncompressed');
      const rBuf = point.subarray(1, 33), r = BigInt('0x' + rBuf.toString('hex')) % order;
      const s = (modInv(k, order) * ((z + r * x) % order)) % order;
      if (r !== 0n && s !== 0n) {
        const sBuf = Buffer.from(s.toString(16).padStart(64, '0'), 'hex');
        return derSeq(derIntFromBuffer(Buffer.from(rBuf)), derIntFromBuffer(sBuf));
      }
    }
    K = hmac(K, Buffer.concat([V, Buffer.from([0])]));
    V = hmac(K, V);
  }
}
function buildTlsMaterial(hexFn, host, company, epochMs, label) {
  try {
    const hex64 = String(hexFn(64, 'tls-key', label) || '');
    if (!/^[0-9a-f]{64}$/i.test(hex64)) return null;
    const order = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
    const d = BigInt('0x' + hex64) % (order - 1n) + 1n;
    const dBuf = Buffer.from(d.toString(16).padStart(64, '0'), 'hex');
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(dBuf);
    const pub = ecdh.getPublicKey(null, 'uncompressed'); // 0x04||X||Y
    if (pub.length !== 65 || pub[0] !== 4) return null;
    const b64url = (b) => Buffer.from(b).toString('base64url');
    const keyObj = createPrivateKey({
      key: { kty: 'EC', crv: 'P-256', x: b64url(pub.subarray(1, 33)), y: b64url(pub.subarray(33, 65)), d: b64url(dBuf) },
      format: 'jwk',
    });
    const keyPem = keyObj.export({ format: 'pem', type: 'pkcs8' });
    const ski = createHash('sha1').update(pub).digest();
    const algId = derSeq(derOid(SIG_OID)); // parameters absent for ECDSA
    const name = derSeq(
      derSet(derSeq(derOid('2.5.4.3'), derUtf8(host))),
      derSet(derSeq(derOid('2.5.4.10'), derUtf8(company || host))),
    );
    const spki = derSeq(derSeq(derOid(EC_OID), derOid(P256_OID)), derBit(pub));
    const serialHex = String(hexFn(32, 'tls-serial', label) || '');
    const serial = /^[0-9a-f]{32}$/i.test(serialHex) ? Buffer.from(serialHex, 'hex') : createHash('sha256').update(host).digest().subarray(0, 16);
    const ext = (oid, critical, value) => derSeq(derOid(oid), ...(critical ? [derBool(true)] : []), derOctet(value));
    const extensions = derSeq(
      ext('2.5.29.19', true, derSeq()),                                        // basicConstraints CA:false
      ext('2.5.29.15', true, derBit(Buffer.from([0x80]), 7)),                  // keyUsage digitalSignature
      ext('2.5.29.37', false, derSeq(derOid('1.3.6.1.5.5.7.3.1'))),           // extKeyUsage serverAuth
      ext('2.5.29.17', false, derSeq(tlv(0x82, Buffer.from(host, 'ascii')))), // SAN dNSName
      ext('2.5.29.14', false, derOctet(ski)),                                  // subjectKeyIdentifier
      ext('2.5.29.35', false, derSeq(tlv(0x80, ski))),                         // authorityKeyIdentifier
    );
    const DAY = 86400e3;
    const tbs = derSeq(
      tlv(0xa0, derIntSmall(2)), // [0] version v3
      derIntFromBuffer(serial),
      algId,
      name,
      derSeq(derTime(epochMs - 365 * DAY), derTime(epochMs + 730 * DAY)),
      name,
      spki,
      tlv(0xa3, extensions), // [3] extensions
    );
    const sig = ecdsaSignDeterministic(dBuf, order, tbs);
    const verifier = createVerify('SHA256');
    verifier.update(tbs);
    if (!verifier.verify(createPublicKey(keyObj), sig)) return null;
    const der = derSeq(tbs, algId, derBit(sig));
    const b64 = der.toString('base64');
    const certPem = `-----BEGIN CERTIFICATE-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
    const parsed = new X509Certificate(certPem); // validate our own DER before trusting it
    return { key: keyPem, cert: certPem, fingerprint256: parsed.fingerprint256 };
  } catch {
    return null;
  }
}
function waitForSecure(tlsSock, ms) {
  return new Promise((resolve, reject) => {
    let poll = null;
    const timer = setTimeout(() => done(reject, new Error('tls handshake timeout')), ms);
    const done = (fn, v) => {
      clearTimeout(timer);
      if (poll) clearInterval(poll);
      tlsSock.off('secureConnect', onOk); tlsSock.off('secure', onOk);
      tlsSock.off('error', onErr); tlsSock.off('close', onErr);
      fn(v);
    };
    const onOk = () => done(resolve);
    const onErr = (e) => done(reject, e instanceof Error ? e : new Error('tls handshake failed'));
    tlsSock.once('secureConnect', onOk);
    tlsSock.once('secure', onOk);
    tlsSock.once('error', onErr);
    tlsSock.once('close', onErr);
    // Some Node builds only surface the underlying connection; an
    // already-encrypted socket with a session means we are done.
    poll = setInterval(() => {
      if (tlsSock.destroyed) { clearInterval(poll); return; }
      try { if (tlsSock.encrypted && tlsSock.getSession?.()) done(resolve); } catch { /* keep waiting */ }
    }, 25);
    poll.unref?.();
  });
}

// --- packet builders --------------------------------------------------------
function statusFlags(session, more) {
  return STATUS_AUTOCOMMIT | (session.inTx ? STATUS_IN_TX : 0) | (more ? STATUS_MORE_RESULTS : 0);
}
function okPacket(session, affected = 0, lastId = 0, more = false) {
  const tail = Buffer.alloc(4);
  tail.writeUInt16LE(statusFlags(session, more), 0);
  return Buffer.concat([Buffer.from([0]), lenencIntBuf(affected), lenencIntBuf(lastId), tail]);
}
function eofPacket(session, more = false) {
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt16LE(statusFlags(session, more), 3);
  return b;
}
function errPacket(code, state, message) {
  const head = Buffer.alloc(4);
  head[0] = 0xff;
  head.writeUInt16LE(code, 1);
  head[3] = 0x23;
  return Buffer.concat([head, Buffer.from(String(state), 'ascii'), Buffer.from(String(message), 'utf8')]);
}
function colDefPacket(c) {
  const fixed = Buffer.alloc(13);
  fixed[0] = 0x0c;
  fixed.writeUInt16LE(c.charset, 1);
  fixed.writeUInt32LE(c.colLen >>> 0, 3);
  fixed[7] = c.type;
  fixed.writeUInt16LE(c.flags, 8);
  fixed[10] = c.decimals;
  return Buffer.concat([
    lenencStrBuf('def'), lenencStrBuf(c.schema || ''), lenencStrBuf(c.table || ''),
    lenencStrBuf(c.orgTable || ''), lenencStrBuf(c.name), lenencStrBuf(c.orgName ?? c.name), fixed,
  ]);
}
function cellText(cell) {
  if (cell === null || cell === undefined) return null;
  if (typeof cell === 'bigint') return cell.toString();
  if (typeof cell === 'number') return Object.is(cell, -0) ? '0' : String(cell);
  return String(cell);
}
function intLE(cell, bytes) {
  let v = BigInt(Math.trunc(Number(cell)) || 0);
  const out = Buffer.alloc(bytes);
  for (let i = 0; i < bytes; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}
function binaryDateTime(cell, dateOnly) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2}))?/.exec(String(cell ?? ''));
  if (!m) return Buffer.from([0]);
  const y = +m[1], mo = +m[2], d = +m[3];
  if (dateOnly || !m[4]) {
    const b = Buffer.alloc(5);
    b[0] = 4; b.writeUInt16LE(y, 1); b[3] = mo; b[4] = d;
    return b;
  }
  const b = Buffer.alloc(8);
  b[0] = 7; b.writeUInt16LE(y, 1); b[3] = mo; b[4] = d; b[5] = +m[4]; b[6] = +m[5]; b[7] = +m[6];
  return b;
}
function encodeBinaryValue(type, cell) {
  switch (type) {
    case 1: return intLE(cell, 1);
    case 2: return intLE(cell, 2);
    case 9: return intLE(cell, 3);
    case 3: return intLE(cell, 4);
    case 8: {
      const b = Buffer.alloc(8);
      try { b.writeBigInt64LE(BigInt(Math.trunc(Number(cell)) || 0)); } catch { /* zero */ }
      return b;
    }
    case 4: { const b = Buffer.alloc(4); b.writeFloatLE(Number(cell) || 0); return b; }
    case 5: { const b = Buffer.alloc(8); b.writeDoubleLE(Number(cell) || 0); return b; }
    case 10: return binaryDateTime(cell, true);
    case 7: case 12: return binaryDateTime(cell, false);
    default: return lenencStrBuf(cellText(cell) ?? '');
  }
}
function sendPayload(session, payload) {
  const sock = session.socket;
  if (!sock || sock.destroyed || session.dead) return;
  let off = 0;
  for (;;) {
    const take = Math.min(payload.length - off, MAX_PACKET);
    const head = Buffer.alloc(4);
    head.writeUIntLE(take, 0, 3);
    head[3] = session.outSeq;
    session.outSeq = (session.outSeq + 1) & 0xff;
    const packet = off === 0 && take === payload.length
      ? Buffer.concat([head, payload])
      : Buffer.concat([head, payload.subarray(off, off + take)]);
    try { sock.write(packet); } catch { session.dead = true; return; }
    off += take;
    if (take < MAX_PACKET) break;
    if (off >= payload.length) {
      const empty = Buffer.alloc(4);
      empty[3] = session.outSeq;
      session.outSeq = (session.outSeq + 1) & 0xff;
      try { sock.write(empty); } catch { session.dead = true; }
      break;
    }
  }
}
function sendTextResult(session, columns, rows, moreResults) {
  sendPayload(session, lenencIntBuf(columns.length));
  for (const c of columns) sendPayload(session, colDefPacket(c));
  sendPayload(session, eofPacket(session, false));
  for (const row of rows) {
    const parts = [];
    for (const cell of row) {
      const t = cellText(cell);
      parts.push(t === null ? Buffer.from([0xfb]) : lenencStrBuf(t));
    }
    sendPayload(session, Buffer.concat(parts));
  }
  sendPayload(session, eofPacket(session, moreResults));
}
function sendBinaryResult(session, columns, rows) {
  sendPayload(session, lenencIntBuf(columns.length));
  for (const c of columns) sendPayload(session, colDefPacket(c));
  sendPayload(session, eofPacket(session, false));
  const bmpLen = Math.floor((columns.length + 9) / 8);
  for (const row of rows) {
    const bmp = Buffer.alloc(bmpLen);
    const vals = [];
    columns.forEach((col, i) => {
      const cell = row[i] ?? null;
      if (cellText(cell) === null) bmp[(i + 2) >> 3] |= 1 << ((i + 2) & 7);
      else vals.push(encodeBinaryValue(col.type, cell));
    });
    sendPayload(session, Buffer.concat([Buffer.from([0]), bmp, ...vals]));
  }
  sendPayload(session, eofPacket(session, false));
}
function handshakePacket(version, threadId, salt, caps = SERVER_CAPS) {
  const tid = Buffer.alloc(4);
  tid.writeUInt32LE(threadId >>> 0, 0);
  const low = Buffer.alloc(2);
  low.writeUInt16LE(caps & 0xffff, 0);
  const st = Buffer.alloc(2);
  st.writeUInt16LE(STATUS_AUTOCOMMIT, 0);
  const high = Buffer.alloc(2);
  high.writeUInt16LE((caps >>> 16) & 0xffff, 0);
  return Buffer.concat([
    Buffer.from([0x0a]),
    Buffer.from(version, 'utf8'), Buffer.from([0]),
    tid,
    salt.subarray(0, 8),
    Buffer.from([0]),
    low,
    Buffer.from([0xff]),
    st,
    high,
    Buffer.from([21]),
    Buffer.alloc(10),
    salt.subarray(8, 20),
    Buffer.from([0]),
    Buffer.from('caching_sha2_password', 'utf8'), Buffer.from([0]),
  ]);
}
function parseHandshakeResponse(payload) {
  const r = new Reader(payload);
  const flags = r.u32le();
  r.u32le();
  const charset = r.u8();
  r.bytes(23);
  const username = r.nulStr(128);
  let authResponse;
  if (flags & CLIENT_LENENC_DATA) authResponse = r.bytes(r.lenencInt());
  else authResponse = r.bytes(r.u8());
  let db = null;
  if (flags & CLIENT_CONNECT_WITH_DB) db = r.nulStr(256);
  let pluginName = '';
  if (flags & CLIENT_PLUGIN_AUTH) pluginName = r.nulStr(128);
  const attrs = {};
  if (flags & CLIENT_CONNECT_ATTRS) {
    const total = r.lenencInt();
    if (r.pos + total > r.b.length) throw new RangeError('attrs overrun');
    const end = r.pos + total;
    let count = 0;
    while (r.pos < end) {
      const k = r.lenencStr();
      const v = r.lenencStr();
      if (r.pos > end || count >= 64) throw new RangeError('attrs malformed');
      attrs[k] = v;
      count++;
    }
  }
  return { flags, charset, username, authResponse, db, pluginName, attrs };
}

// --- SQL text scanning helpers (quote/comment aware) ------------------------
function skipQuoted(s, i) {
  const q = s[i];
  i += 1;
  while (i < s.length) {
    const c = s[i];
    if (c === '\\' && q !== '`') { i += 2; continue; }
    if (c === q) {
      if (s[i + 1] === q) { i += 2; continue; }
      return i + 1;
    }
    i += 1;
  }
  return s.length;
}
function stripComments(s) {
  let out = '';
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') { const e = skipQuoted(s, i); out += s.slice(i, e); i = e; continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; out += ' '; continue; }
    if (c === '-' && s[i + 1] === '-' && (i + 2 >= s.length || /\s/.test(s[i + 2]))) { const e = s.indexOf('\n', i + 2); i = e < 0 ? s.length : e; out += ' '; continue; }
    if (c === '#') { const e = s.indexOf('\n', i + 1); i = e < 0 ? s.length : e; out += ' '; continue; }
    out += c;
    i += 1;
  }
  return out;
}
function collapseWs(s) {
  let out = '';
  let i = 0;
  let pending = false;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') {
      if (pending && out) out += ' ';
      pending = false;
      const e = skipQuoted(s, i);
      out += s.slice(i, e);
      i = e;
      continue;
    }
    if (/\s/.test(c)) { pending = true; i += 1; continue; }
    if (pending && out) out += ' ';
    pending = false;
    out += c;
    i += 1;
  }
  return out;
}
function normalizeSql(raw) {
  let s = stripComments(String(raw)).trim();
  if (s.endsWith(';')) s = s.slice(0, -1).trimEnd();
  return collapseWs(s);
}
function splitStatements(raw) {
  const s = String(raw);
  const parts = [];
  let start = 0;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') { i = skipQuoted(s, i); continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; continue; }
    if (c === '-' && s[i + 1] === '-' && (i + 2 >= s.length || /\s/.test(s[i + 2]))) { const e = s.indexOf('\n', i + 2); i = e < 0 ? s.length : e; continue; }
    if (c === '#') { const e = s.indexOf('\n', i + 1); i = e < 0 ? s.length : e; continue; }
    if (c === ';') { parts.push(s.slice(start, i)); start = i + 1; }
    i += 1;
  }
  parts.push(s.slice(start));
  return parts.slice(0, 16);
}
function splitTopLevel(s, sep = ',') {
  const parts = [];
  let depth = 0;
  let start = 0;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') { i = skipQuoted(s, i); continue; }
    if (c === '(') depth++;
    else if (c === ')') depth = Math.max(0, depth - 1);
    else if (c === sep && depth === 0) { parts.push(s.slice(start, i)); start = i + 1; }
    i += 1;
  }
  parts.push(s.slice(start));
  return parts;
}
function findTopKeyword(s, kw, from = 0) {
  let depth = 0;
  let i = from;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') { i = skipQuoted(s, i); continue; }
    if (c === '(') depth++;
    else if (c === ')') depth = Math.max(0, depth - 1);
    else if (depth === 0 && (i === 0 || !/[\w$]/.test(s[i - 1])) && s.slice(i, i + kw.length).toUpperCase() === kw) {
      const after = s[i + kw.length];
      if (after === undefined || !/[\w$]/.test(after)) return i;
    }
    i += 1;
  }
  return -1;
}
function splitTopKeyword(s, kw) {
  const parts = [];
  let start = 0;
  let pos = 0;
  for (;;) {
    const idx = findTopKeyword(s, kw, pos);
    if (idx < 0) break;
    parts.push(s.slice(start, idx));
    start = idx + kw.length;
    pos = start;
  }
  parts.push(s.slice(start));
  return parts;
}
function countParams(s) {
  let n = 0;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"' || c === '`') { i = skipQuoted(s, i); continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; continue; }
    if (c === '-' && s[i + 1] === '-' && (i + 2 >= s.length || /\s/.test(s[i + 2]))) { const e = s.indexOf('\n', i + 2); i = e < 0 ? s.length : e; continue; }
    if (c === '#') { const e = s.indexOf('\n', i + 1); i = e < 0 ? s.length : e; continue; }
    if (c === '?') n++;
    i += 1;
  }
  return n;
}
function parseStringLiteral(tok) {
  const t = String(tok).trim();
  const q = t[0];
  if (q !== "'" && q !== '"') return null;
  let out = '';
  let i = 1;
  while (i < t.length) {
    const c = t[i];
    if (c === '\\' && i + 1 < t.length) {
      const n = t[i + 1];
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n === 'r' ? '\r' : n === '0' ? '\0' : n === 'Z' ? '\x1a' : n === 'b' ? '\b' : n;
      i += 2;
      continue;
    }
    if (c === q) {
      if (t[i + 1] === q) { out += q; i += 2; continue; }
      return { value: out, rest: t.slice(i + 1).trim() };
    }
    out += c;
    i += 1;
  }
  return null;
}
function readIdent(s, start = 0) {
  let i = start;
  while (i < s.length && /\s/.test(s[i])) i++;
  if (s[i] === '`') {
    let out = '';
    i++;
    while (i < s.length) {
      if (s[i] === '`') {
        if (s[i + 1] === '`') { out += '`'; i += 2; continue; }
        return { value: out, rest: s.slice(i + 1), end: i + 1 };
      }
      out += s[i];
      i++;
    }
    return null;
  }
  const m = /^[A-Za-z0-9_$]+/.exec(s.slice(i));
  if (!m) return null;
  return { value: m[0], rest: s.slice(i + m[0].length), end: i + m[0].length };
}
function unquoteIdentToken(tok) {
  const t = String(tok).trim();
  if (t.startsWith('`')) {
    const inner = t.endsWith('`') && t.length > 1 ? t.slice(1, -1) : t.slice(1);
    return inner.replace(/``/g, '`');
  }
  const m = /^[A-Za-z0-9_$]+/.exec(t);
  return m ? m[0] : t;
}
function parseTableRef(text) {
  const first = readIdent(String(text));
  if (!first) return null;
  let db = null;
  let table = first.value;
  let rest = first.rest.replace(/^\s+/, '');
  if (rest.startsWith('.')) {
    const second = readIdent(rest.slice(1));
    if (!second) return null;
    db = table;
    table = second.value;
    rest = second.rest;
  }
  return { db, table, rest: rest.trim() };
}
function parseQualifiedIdent(expr) {
  const t = String(expr).trim();
  const m = /^(?:(`(?:[^`]|``)+`)|([A-Za-z_][\w$]*))(?:\s*\.\s*(?:(`(?:[^`]|``)+`)|([A-Za-z_][\w$]*|\*)))?$/.exec(t);
  if (!m) return null;
  const unq = (x) => (x.startsWith('`') ? x.slice(1, -1).replace(/``/g, '`') : x);
  const first = m[1] || m[2];
  const second = m[3] || m[4];
  if (!second) return { qualifier: null, col: unq(first), colRaw: first };
  return { qualifier: unq(first), col: unq(second), colRaw: second };
}
function escapeRe(c) {
  return /[.*+?^${}()|[\]\\]/.test(c) ? '\\' + c : c;
}
function likeMatch(pattern, value) {
  const p = String(pattern).toLowerCase();
  const v = String(value).toLowerCase();
  let re = '^';
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '\\' && i + 1 < p.length) re += escapeRe(p[++i]);
    else if (c === '%') re += '[\\s\\S]*';
    else if (c === '_') re += '[\\s\\S]';
    else re += escapeRe(c);
  }
  return new RegExp(re + '$').test(v);
}
function parseValueToken(tok, E) {
  let t = String(tok).trim();
  if (t === '?') {
    const v = E.call.params[E.call.idx++];
    return v === undefined ? null : v;
  }
  const up = t.toUpperCase();
  if (up === 'NULL') return null;
  if (up === 'TRUE') return '1';
  if (up === 'FALSE') return '0';
  const intro = /^_[A-Za-z0-9]+\s*/.exec(t);
  if (intro && (t[intro[0].length] === "'" || t[intro[0].length] === '"')) t = t.slice(intro[0].length);
  const lit = parseStringLiteral(t);
  if (lit && lit.rest === '') return lit.value;
  if (/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(t)) return t;
  return UNSUPPORTED;
}
function parseFunctionCall(expr) {
  const m = /^([A-Za-z_][\w]*)\s*\(/.exec(expr);
  if (!m) return null;
  const open = m[0].length - 1;
  let depth = 0;
  let i = open;
  while (i < expr.length) {
    const c = expr[i];
    if (c === "'" || c === '"' || c === '`') { i = skipQuoted(expr, i); continue; }
    if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) {
        if (expr.slice(i + 1).trim() !== '') return null;
        return { name: m[1].toUpperCase(), args: expr.slice(open + 1, i) };
      }
    }
    i++;
  }
  return null;
}
function splitItemAlias(item) {
  const t = String(item).trim();
  const asIdx = findTopKeyword(t, 'AS');
  if (asIdx >= 0) {
    const aliasTok = t.slice(asIdx + 2).trim();
    const lit = parseStringLiteral(aliasTok);
    const alias = lit && lit.rest === '' ? lit.value : unquoteIdentToken(aliasTok);
    return { expr: t.slice(0, asIdx).trim(), alias: alias || null };
  }
  const m = /^(.+?)\s+(`(?:[^`]|``)+`|[A-Za-z_][\w$]*)$/.exec(t);
  if (m) {
    const left = m[1].trim();
    if (parseQualifiedIdent(left) || left === '*' || left.endsWith('.*')) {
      return { expr: left, alias: unquoteIdentToken(m[2]) };
    }
  }
  return { expr: t, alias: null };
}
function evalArithmetic(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (/\s/.test(c)) { i++; continue; }
    if (/[0-9.]/.test(c)) {
      const m = /^\d+(?:\.\d*)?|^\.\d+/.exec(expr.slice(i));
      if (!m) return null;
      tokens.push({ t: 'num', v: parseFloat(m[0]), floaty: m[0].includes('.') });
      i += m[0].length;
      continue;
    }
    if ('+-*/%()'.includes(c)) { tokens.push({ t: c }); i++; continue; }
    return null;
  }
  if (!tokens.length || !tokens.some((x) => '+-*/%'.includes(x.t))) return null;
  const DIVZERO = {};
  const BAD = {};
  let p = 0;
  let div = false;
  let floaty = false;
  const peek = () => tokens[p];
  function parseExpr() {
    let v = parseTerm();
    while (peek() && (peek().t === '+' || peek().t === '-')) {
      const op = tokens[p++].t;
      const r = parseTerm();
      v = op === '+' ? v + r : v - r;
    }
    return v;
  }
  function parseTerm() {
    let v = parseFactor();
    while (peek() && (peek().t === '*' || peek().t === '/' || peek().t === '%')) {
      const op = tokens[p++].t;
      const r = parseFactor();
      if (op === '*') v = v * r;
      else if (op === '/') { div = true; if (r === 0) throw DIVZERO; v = v / r; }
      else { if (r === 0) throw DIVZERO; v = v % r; }
    }
    return v;
  }
  function parseFactor() {
    const tk = peek();
    if (!tk) throw BAD;
    if (tk.t === '-') { p++; return -parseFactor(); }
    if (tk.t === '+') { p++; return parseFactor(); }
    if (tk.t === '(') {
      p++;
      const v = parseExpr();
      if (!peek() || peek().t !== ')') throw BAD;
      p++;
      return v;
    }
    if (tk.t === 'num') { p++; if (tk.floaty) floaty = true; return tk.v; }
    throw BAD;
  }
  try {
    const v = parseExpr();
    if (p !== tokens.length) return null;
    return { value: v, div, floaty };
  } catch (e) {
    if (e === DIVZERO) return { nullVal: true };
    return null;
  }
}
function extractClauses(after) {
  const clauses = {};
  const defs = [['where', 'WHERE'], ['group', 'GROUP'], ['order', 'ORDER'], ['having', 'HAVING'], ['limit', 'LIMIT'], ['procedure', 'PROCEDURE']];
  const found = [];
  for (const [key, kw] of defs) {
    const idx = findTopKeyword(after, kw);
    if (idx >= 0) found.push({ key, idx, len: kw.length });
  }
  found.sort((a, b) => a.idx - b.idx);
  found.forEach((f, i) => {
    const next = found[i + 1];
    clauses[f.key] = after.slice(f.idx + f.len, next ? next.idx : undefined).trim();
  });
  return clauses;
}
function parseUserHost(t) {
  const readPart = (x) => {
    if (!x) return null;
    if (x[0] === "'" || x[0] === '"') {
      const lit = parseStringLiteral(x);
      return lit ? { value: lit.value, rest: lit.rest } : null;
    }
    const r = readIdent(x);
    return r ? { value: r.value, rest: r.rest } : null;
  };
  const u = readPart(String(t).trim());
  if (!u) return null;
  const rest = u.rest.trim();
  if (!rest.startsWith('@')) return null;
  const h = readPart(rest.slice(1).trim());
  return h ? { user: u.value, host: h.value } : null;
}

// --- schema normalization ---------------------------------------------------
function normalizeSchemaCol(raw) {
  const name = String(raw?.name ?? raw?.column ?? 'col');
  const display = String(raw?.type ?? raw?.Type ?? 'VARCHAR(255)');
  const up = display.toUpperCase().replace(/\s+/g, ' ').trim();
  const unsigned = /\bUNSIGNED\b/.test(up);
  let kind = 'varchar', typeCode = 253, charset = 255, colLen = 1020, decimals = 0, length = 255;
  let m;
  if ((m = /^TINYINT(?:\((\d+)\))?/.exec(up))) { kind = 'tinyint'; typeCode = 1; charset = 63; colLen = unsigned ? 3 : 4; if (m[1]) length = +m[1]; }
  else if (/^SMALLINT/.test(up)) { kind = 'smallint'; typeCode = 2; charset = 63; colLen = unsigned ? 5 : 6; }
  else if (/^MEDIUMINT/.test(up)) { kind = 'mediumint'; typeCode = 9; charset = 63; colLen = unsigned ? 8 : 9; }
  else if (/^BIGINT/.test(up)) { kind = 'bigint'; typeCode = 8; charset = 63; colLen = unsigned ? 20 : 19; }
  else if (/^(INT|INTEGER)\b/.test(up)) { kind = 'int'; typeCode = 3; charset = 63; colLen = unsigned ? 10 : 11; }
  else if (/^YEAR\b/.test(up)) { kind = 'year'; typeCode = 2; charset = 63; colLen = 4; }
  else if (/^FLOAT\b/.test(up)) { kind = 'float'; typeCode = 4; charset = 63; colLen = 12; decimals = 31; }
  else if (/^DOUBLE\b/.test(up)) { kind = 'double'; typeCode = 5; charset = 63; colLen = 22; decimals = 31; }
  else if (/^(DECIMAL|NUMERIC)\b/.test(up)) {
    kind = 'decimal'; typeCode = 253; charset = 63;
    const mm = /\((\d+)(?:,(\d+))?\)/.exec(up);
    decimals = mm?.[2] ? +mm[2] : 0;
    colLen = (mm?.[1] ? +mm[1] : 10) + 2;
  }
  else if ((m = /^VARCHAR\((\d+)\)/.exec(up))) { kind = 'varchar'; length = +m[1]; colLen = length * 4; }
  else if ((m = /^CHAR\((\d+)\)/.exec(up))) { kind = 'char'; typeCode = 254; length = +m[1]; colLen = length * 4; }
  else if (/^(TEXT|TINYTEXT|MEDIUMTEXT|LONGTEXT)\b/.test(up)) { kind = 'text'; colLen = 65535; }
  else if (/^DATETIME/.test(up)) { kind = 'datetime'; typeCode = 12; charset = 63; colLen = 19; }
  else if (/^TIMESTAMP/.test(up)) { kind = 'timestamp'; typeCode = 7; charset = 63; colLen = 19; }
  else if (/^DATE\b/.test(up)) { kind = 'date'; typeCode = 10; charset = 63; colLen = 10; }
  else if (/^TIME\b/.test(up)) { kind = 'time'; typeCode = 11; charset = 63; colLen = 10; }
  else if (/BLOB/.test(up)) { kind = 'blob'; typeCode = 252; charset = 63; colLen = 65535; }
  else if (/^(ENUM|SET\()/.test(up)) { kind = 'enum'; typeCode = 254; colLen = 1020; }
  const nullableRaw = raw?.nullable ?? raw?.null;
  const nullable = nullableRaw === true || String(nullableRaw).toUpperCase() === 'YES';
  const key = String(raw?.key ?? raw?.Key ?? '');
  const defRaw = raw?.default === undefined ? (raw?.Default ?? null) : raw.default;
  const extra = String(raw?.extra ?? raw?.Extra ?? '');
  let flags = 0;
  if (unsigned) flags |= 32;
  if (!nullable) flags |= 1;
  if (key.toUpperCase() === 'PRI') flags |= 2;
  if (/auto_increment/i.test(extra)) flags |= 512;
  return {
    name, display: display.toLowerCase().replace(/\s+/g, ' ').trim(), kind, typeCode, charset,
    colLen, decimals, length, unsigned, nullable, key,
    def: defRaw === null || defRaw === undefined ? null : String(defRaw), extra, flags,
  };
}
function colDefForSchema(col, db, table) {
  return { name: col.name, orgName: col.name, schema: db, table, orgTable: table, type: col.typeCode, charset: col.charset, colLen: col.colLen, flags: col.flags, decimals: col.decimals };
}
function buildCreateTable(table, schema) {
  const lines = schema.map((c) => {
    let line = `  \`${c.name}\` ${c.display}`;
    if (!c.nullable) line += ' NOT NULL';
    if (/auto_increment/i.test(c.extra || '')) line += ' AUTO_INCREMENT';
    if (c.def !== null && c.def !== undefined) {
      const d = String(c.def);
      if (/^(CURRENT_TIMESTAMP|NULL|TRUE|FALSE)$/i.test(d) || /^[+-]?\d+(\.\d+)?$/.test(d)) line += ` DEFAULT ${d}`;
      else line += ` DEFAULT '${d.replace(/'/g, "\\'")}'`;
    }
    return line;
  });
  const pks = schema.filter((c) => String(c.key).toUpperCase() === 'PRI').map((c) => `\`${c.name}\``);
  if (pks.length) lines.push(`  PRIMARY KEY (${pks.join(', ')})`);
  return `CREATE TABLE \`${table}\` (\n${lines.join(',\n')}\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`;
}

// --- deterministic decoy world (fallback when world.mysql* is absent) -------
function buildApi(seed, world, shared) {
  const has = (name) => typeof world?.[name] === 'function';
  const version = has('mysqlVersion') ? String(world.mysqlVersion()) : seed.pick(MYSQL_VERSIONS, 'mysql-version');
  let hostname = `db-${seed.pick(['prod', 'eu1', 'us1', 'core'], 'mysql-host-role')}-01`;
  try { if (has('hostName')) hostname = String(world.hostName('db')); } catch { /* keep fallback */ }
  const epochMs = Number.isFinite(world?.epoch) ? world.epoch : Date.UTC(2026, 11, 20);
  let dbsCache = null;
  let accountsCache = null;
  const tablesCache = new Map();
  const schemaCache = new Map();
  const rowsCache = new Map();

  const personOf = (n) => {
    if (has('person')) {
      try {
        const p = world.person(n);
        if (p && p.login) return { name: String(p.name || p.login), login: String(p.login), email: String(p.email || `${p.login}@example.local`) };
      } catch { /* fall through */ }
    }
    const first = seed.pick(FIRST_POOL, 'mysql-fn', n);
    const last = seed.pick(LAST_POOL, 'mysql-ln', n);
    const login = `${first[0]}${last}${n}`.toLowerCase().replace(/[^a-z0-9]/g, '');
    return { name: `${first} ${last}`, login, email: `${first}.${last}${n}@example.local`.toLowerCase() };
  };
  function internalDatabases() {
    if (dbsCache) return dbsCache;
    const count = 2 + seed.int(3, 'mysql-db-count');
    const out = [];
    for (let i = 0; out.length < count && i < 32; i++) {
      const name = DB_POOL[seed.int(DB_POOL.length, 'mysql-db', i)];
      if (!out.includes(name)) out.push(name);
    }
    dbsCache = out;
    return out;
  }
  function databases() {
    if (has('mysqlDatabases')) {
      const v = world.mysqlDatabases();
      if (Array.isArray(v)) return v.map(String);
    }
    return internalDatabases();
  }
  function allDatabases() {
    const out = ['information_schema'];
    for (const d of databases()) if (!out.includes(d) && !SYSTEM_DBS.includes(d)) out.push(d);
    out.push('mysql', 'performance_schema', 'sys');
    return out;
  }
  function knownDb(db) {
    return SYSTEM_DBS.includes(db) || databases().includes(db);
  }
  function internalTables(db) {
    if (tablesCache.has(db)) return tablesCache.get(db);
    const out = [];
    if (databases().includes(db)) {
      const count = 2 + seed.int(3, 'mysql-table-count', db);
      for (let i = 0; out.length < count && i < 40; i++) {
        const t = TABLE_POOL[seed.int(TABLE_POOL.length, 'mysql-table', db, i)];
        if (!out.includes(t)) out.push(t);
      }
    }
    tablesCache.set(db, out);
    return out;
  }
  function tables(db) {
    if (has('mysqlTables')) {
      const v = world.mysqlTables(db);
      if (Array.isArray(v)) return v.map(String);
    }
    return internalTables(db);
  }
  function internalSchema(db, table) {
    const key = `${db}.${table}`;
    if (schemaCache.has(key)) return schemaCache.get(key);
    let cols = null;
    if (tables(db).includes(table)) {
      const C = (name, type, opt = {}) => ({ name, type, nullable: opt.nullable ?? true, key: opt.key || '', default: opt.default ?? null, extra: opt.extra || '' });
      const id = C('id', 'BIGINT UNSIGNED', { nullable: false, key: 'PRI', extra: 'auto_increment' });
      const created = C('created_at', 'DATETIME', { nullable: false, default: 'CURRENT_TIMESTAMP' });
      const status = C('status', 'VARCHAR(32)');
      const byName = {
        users: [id, C('username', 'VARCHAR(255)', { nullable: false }), C('email', 'VARCHAR(255)', { nullable: false }), status, created],
        customers: [id, C('name', 'VARCHAR(255)', { nullable: false }), C('email', 'VARCHAR(255)'), status, created],
        employees: [id, C('full_name', 'VARCHAR(255)', { nullable: false }), C('email', 'VARCHAR(255)'), C('department', 'VARCHAR(128)'), created],
        orders: [id, C('customer_id', 'BIGINT UNSIGNED', { nullable: false }), C('total', 'DECIMAL(10,2)', { nullable: false }), status, created],
        invoices: [id, C('order_id', 'BIGINT UNSIGNED'), C('amount', 'DECIMAL(10,2)', { nullable: false }), status, C('due_at', 'DATETIME'), created],
        payments: [id, C('invoice_id', 'BIGINT UNSIGNED'), C('amount', 'DECIMAL(10,2)', { nullable: false }), C('method', 'VARCHAR(32)'), created],
        ledger_entries: [id, C('account', 'VARCHAR(128)', { nullable: false }), C('amount', 'DECIMAL(12,2)', { nullable: false }), C('memo', 'TEXT'), created],
        products: [id, C('sku', 'VARCHAR(64)', { nullable: false }), C('name', 'VARCHAR(255)', { nullable: false }), C('price', 'DECIMAL(10,2)', { nullable: false }), C('stock', 'INT', { nullable: false })],
        items: [id, C('name', 'VARCHAR(255)', { nullable: false }), C('price', 'DECIMAL(10,2)'), C('stock', 'INT')],
        sessions: [id, C('user_id', 'BIGINT UNSIGNED', { nullable: false }), C('token', 'VARCHAR(255)', { nullable: false }), C('expires_at', 'DATETIME'), created],
        audit_log: [id, C('actor', 'VARCHAR(128)', { nullable: false }), C('action', 'VARCHAR(128)', { nullable: false }), C('details', 'TEXT'), created],
        events: [id, C('event_type', 'VARCHAR(128)', { nullable: false }), C('payload', 'TEXT'), created],
        config: [id, C('cfg_name', 'VARCHAR(128)', { nullable: false }), C('cfg_value', 'TEXT'), C('updated_at', 'DATETIME')],
        cart_items: [id, C('product_id', 'BIGINT UNSIGNED', { nullable: false }), C('quantity', 'INT', { nullable: false }), created],
        shipments: [id, C('order_id', 'BIGINT UNSIGNED'), C('carrier', 'VARCHAR(64)'), status, created],
        tickets: [id, C('subject', 'VARCHAR(255)', { nullable: false }), C('requester', 'VARCHAR(128)'), status, created],
      };
      cols = byName[table] || [id, C('name', 'VARCHAR(255)'), status, created];
      if (seed.chance(0.4, 'mysql-extra-col', db, table)) {
        cols.push(C(
          seed.pick(['notes', 'region', 'locale', 'reference'], 'mysql-extra-name', db, table),
          seed.pick(['TEXT', 'VARCHAR(64)'], 'mysql-extra-type', db, table),
        ));
      }
    }
    const norm = cols ? cols.map(normalizeSchemaCol) : null;
    schemaCache.set(key, norm);
    return norm;
  }
  function schema(db, table) {
    if (has('mysqlSchema')) {
      const v = world.mysqlSchema(db, table);
      if (Array.isArray(v)) return v.map(normalizeSchemaCol);
      if (v == null) return null;
    }
    return internalSchema(db, table);
  }
  function internalRows(db, table) {
    const key = `${db}.${table}`;
    if (rowsCache.has(key)) return rowsCache.get(key);
    const sch = schema(db, table);
    const rows = [];
    if (sch) {
      const count = 3 + seed.int(6, 'mysql-rowcount', db, table);
      const dt = (col, r) => {
        if (has('date')) {
          try {
            const clean = String(world.date(365, 'mysql-date', db, table, col, r)).replace('T', ' ').replace(/\.\d+Z?$/, '').replace(/Z$/, '');
            if (/^\d{4}-\d{2}-\d{2} /.test(clean)) return clean;
          } catch { /* fall through */ }
        }
        return formatDateTime(epochMs - seed.int(365 * 86400, 'mysql-dateoff', db, table, col, r) * 1000);
      };
      for (let r = 0; r < count; r++) {
        const p = personOf(seed.int(9000, 'mysql-rowperson', db, table, r));
        rows.push(sch.map((col) => {
          const n = col.name.toLowerCase();
          if (/auto_increment/i.test(col.extra || '')) return r + 1;
          if (col.kind === 'bigint' || col.kind === 'int' || col.kind === 'smallint' || col.kind === 'mediumint' || col.kind === 'year') {
            if (n.endsWith('_id')) return seed.int(9000, 'mysql-fk', db, table, n, r) + 1;
            if (n === 'stock' || n === 'quantity') return seed.int(1000, 'mysql-int', db, table, n, r);
            return seed.int(100000, 'mysql-int', db, table, n, r);
          }
          if (col.kind === 'tinyint') return seed.int(2, 'mysql-tiny', db, table, n, r);
          if (col.kind === 'decimal') return (seed.int(100000, 'mysql-dec', db, table, n, r) / 100).toFixed(2);
          if (col.kind === 'double' || col.kind === 'float') return Math.round((seed.int(100000, 'mysql-dec', db, table, n, r) / 100) * 100) / 100;
          if (col.kind === 'datetime' || col.kind === 'timestamp') return dt(n, r);
          if (col.kind === 'date') return dt(n, r).slice(0, 10);
          if (n === 'email' || n.endsWith('_email')) return p.email;
          if (n === 'username' || n === 'login' || n === 'actor') return p.login;
          if (n === 'name' || n === 'full_name' || n === 'requester') return p.name;
          if (n === 'sku') return `SKU-${seed.hex(6, 'mysql-sku', db, table, r).toUpperCase()}`;
          if (n === 'status' || n === 'state') return seed.pick(STATUS_POOL, 'mysql-status', db, table, n, r);
          if (n === 'token') return seed.hex(32, 'mysql-token', db, table, r);
          if (n === 'region') return seed.pick(['eu-west-1', 'us-east-1', 'ap-south-1', 'eu-north-1'], 'mysql-region', db, table, r);
          if (n === 'locale') return seed.pick(['en_US', 'en_GB', 'de_DE', 'fr_FR'], 'mysql-locale', db, table, r);
          if (n === 'reference') return seed.hex(10, 'mysql-ref', db, table, r).toUpperCase();
          if (col.kind === 'text') return seed.pick(SENTENCE_POOL, 'mysql-text', db, table, n, r);
          if (n.includes('title') || n.includes('subject')) return seed.pick(TITLE_POOL, 'mysql-title', db, table, n, r);
          return seed.pick(WORD_POOL, 'mysql-word', db, table, n, r);
        }));
      }
    }
    rowsCache.set(key, rows);
    return rows;
  }
  function rows(db, table) {
    if (has('mysqlRows')) {
      const v = world.mysqlRows(db, table);
      if (Array.isArray(v)) return v;
    }
    return internalRows(db, table);
  }
  function normalizeAccount(a) {
    const login = String(a?.login ?? a?.user ?? a?.username ?? '');
    const plugin = String(a?.plugin || 'caching_sha2_password');
    return {
      login,
      plugin: plugin === 'mysql_native_password' ? 'mysql_native_password' : 'caching_sha2_password',
      password: String(a?.password ?? a?.pw ?? ''),
      grants: a?.grants ?? a?.db ?? a?.database ?? null,
      root: login === 'root' || a?.grants === '*.*' || a?.root === true,
    };
  }
  function internalAccounts() {
    const dbs = databases();
    const mk = (login, isRoot) => ({
      login,
      plugin: seed.chance(0.7, 'mysql-plugin', login) ? 'caching_sha2_password' : 'mysql_native_password',
      password: seed.pick(WEAK_POOL, 'mysql-pw', login),
      grants: isRoot ? '*.*' : (dbs[seed.int(Math.max(1, dbs.length), 'mysql-acct-db', login)] || null),
      root: isRoot,
    });
    const list = [mk('root', true)];
    const seen = new Set(['root']);
    for (let i = 0; list.length < 4 && i < 16; i++) {
      const login = personOf(seed.int(9000, 'mysql-acct-person', i)).login.replace(/[^a-z0-9_]/g, '').slice(0, 32);
      if (!login || seen.has(login)) continue;
      seen.add(login);
      list.push(mk(login, false));
    }
    return list;
  }
  function accounts() {
    if (!accountsCache) {
      const list = has('mysqlAccounts') ? (world.mysqlAccounts() || []) : internalAccounts();
      accountsCache = new Map();
      for (const a of list) {
        const na = normalizeAccount(a);
        if (na.login) accountsCache.set(na.login, na);
      }
    }
    return accountsCache;
  }
  return {
    version, hostname, epochMs, databases, allDatabases, knownDb, tables, schema, rows, accounts,
    activeCount: () => shared.active,
    questionCount: () => shared.questions,
  };
}

// --- classifier -------------------------------------------------------------
class ApiErr extends Error {
  constructor(code, state, message) {
    super(message);
    this.code = code;
    this.state = state;
  }
}
function apiFail(code, state, message) {
  throw new ApiErr(code, state, message);
}
function syntaxFail(stmt, near) {
  const snippet = String(near ?? stmt ?? '').slice(0, 20);
  apiFail(1064, '42000', `You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${snippet}' at line 1`);
}
function systemVarValue(name, E) {
  const { session, api } = E;
  switch (name) {
    case 'version': return api.version;
    case 'version_comment': return 'MySQL Community Server - GPL';
    case 'hostname': return api.hostname;
    case 'port': return '3306';
    case 'character_set_database': case 'character_set_server': case 'character_set_client':
    case 'character_set_connection': case 'character_set_filesystem': return 'utf8mb4';
    case 'character_set_results': return session.namesCharset || 'utf8mb4';
    case 'collation_database': case 'collation_server': case 'collation_connection': return 'utf8mb4_0900_ai_ci';
    case 'autocommit': return session.autocommit ? '1' : '0';
    case 'sql_mode': return session.sqlMode ?? STOCK_SQL_MODE;
    case 'transaction_isolation': case 'tx_isolation': return session.txIsolation || 'REPEATABLE-READ';
    case 'max_connections': return '151';
    case 'lower_case_table_names': return '0';
    case 'default_storage_engine': return 'InnoDB';
    case 'license': return 'GPL';
    case 'protocol_version': return '10';
    case 'interactive_timeout': case 'wait_timeout': return '28800';
    case 'div_precision_increment': return '4';
    case 'version_compile_os': return 'x86_64';
    case 'sql_select_limit': return '18446744073709551615';
    default: return null;
  }
}
function classifyStatement(rawSql, E) {
  const normalized = normalizeSql(rawSql);
  try {
    return classifyNormalized(normalized, E);
  } catch (e) {
    if (e instanceof ApiErr) return { kind: 'error', code: e.code, state: e.state, message: e.message, template: 'other', rows: 0 };
    return {
      kind: 'error', code: 1064, state: '42000',
      message: `You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${normalized.slice(0, 20)}' at line 1`,
      template: 'other', rows: 0,
    };
  }
}
function classifyNormalized(s, E) {
  const { session } = E;
  const ok = (affected = 0, lastId = 0, template = 'other') => ({ kind: 'ok', affected, lastId, template, rows: affected });
  const result = (columns, rowsArr, template) => ({ kind: 'result', columns, rows: rowsArr, template, rowsCount: rowsArr.length });
  const varCol = (name, colLen = 1024) => ({ name, orgName: name, schema: '', table: '', orgTable: '', type: 253, charset: 255, colLen, flags: 0, decimals: 0 });

  function requireTable(ref) {
    const db = ref.db || session.db;
    if (!db) apiFail(1046, 'HY000', 'No database selected');
    const schema = E.api.schema(db, ref.table);
    if (!schema) apiFail(1146, '42S02', `Table '${db}.${ref.table}' doesn't exist`);
    return { db, table: ref.table, schema };
  }
  function describeResult(db, table, extra, mode) {
    if (!db) apiFail(1046, 'HY000', 'No database selected');
    const schema = E.api.schema(db, table);
    if (!schema) apiFail(1146, '42S02', `Table '${db}.${table}' doesn't exist`);
    let rowsArr = schema.map((c) => [c.name, c.display, c.nullable ? 'YES' : 'NO', c.key || '', c.def === null ? null : c.def, c.extra || '']);
    if (mode === 'like' && extra) rowsArr = rowsArr.filter((r) => likeMatch(extra, r[0]));
    if (mode === 'only') {
      const found = rowsArr.filter((r) => r[0].toLowerCase() === String(extra).toLowerCase());
      if (!found.length) apiFail(1054, '42S22', `Unknown column '${extra}' in 'field list'`);
      rowsArr = found;
    }
    return result([varCol('Field'), varCol('Type'), varCol('Null'), varCol('Key'), varCol('Default'), varCol('Extra')], rowsArr, 'describe');
  }
  function applyWhere(rowsArr, schema, whereStr) {
    if (!whereStr || !whereStr.trim()) return rowsArr;
    const conjuncts = splitTopKeyword(whereStr, 'AND').map((x) => x.trim()).filter(Boolean);
    const filters = [];
    for (const conj of conjuncts) {
      const m = /^(.+?)\s*(=|<>|!=|>=|<=|>|<)\s*(.+)$/s.exec(conj);
      if (!m || m[2] !== '=') return rowsArr;
      const lhs = m[1].trim();
      const parsed = parseQualifiedIdent(lhs);
      if (!parsed) return rowsArr;
      const colIdx = schema.findIndex((c) => c.name.toLowerCase() === parsed.col.toLowerCase());
      if (colIdx < 0) apiFail(1054, '42S22', `Unknown column '${lhs}' in 'where clause'`);
      const val = parseValueToken(m[3].trim(), E);
      if (val === UNSUPPORTED) return rowsArr;
      filters.push({ colIdx, value: val });
    }
    return rowsArr.filter((r) => filters.every((f) => {
      if (f.value === null) return false;
      const cell = cellText(r[f.colIdx]);
      return cell !== null && cell === f.value;
    }));
  }
  function applyLimit(rowsArr, limitStr) {
    if (limitStr == null || limitStr === '') return rowsArr;
    const takeParam = (tok) => {
      if (tok === '?') {
        const v = E.call.params[E.call.idx++];
        const n = parseInt(String(v ?? ''), 10);
        return Number.isFinite(n) ? n : 0;
      }
      return parseInt(tok, 10);
    };
    const m = /^(\d+|\?)(?:\s*,\s*(\d+|\?))?(?:\s+OFFSET\s+(\d+|\?))?/i.exec(limitStr.trim());
    if (!m) syntaxFail(s, limitStr.slice(0, 20));
    let offset = 0;
    let count;
    const a = takeParam(m[1]);
    if (m[2] !== undefined) { offset = a; count = takeParam(m[2]); }
    else if (m[3] !== undefined) { count = a; offset = takeParam(m[3]); }
    else count = a;
    offset = Math.max(0, offset);
    count = Math.max(0, count);
    return rowsArr.slice(offset, offset + count);
  }
  function evalFunction(fn, colName, strCol, numCol) {
    const args = fn.args.trim() === '' ? [] : splitTopLevel(fn.args).map((a) => a.trim());
    const dtCol = (type, colLen) => ({ name: colName, orgName: colName, schema: '', table: '', orgTable: '', type, charset: 63, colLen, flags: 0, decimals: 0 });
    switch (fn.name) {
      case 'VERSION': return strCol(E.api.version);
      case 'DATABASE': case 'SCHEMA': return strCol(session.db ?? null);
      case 'USER': case 'CURRENT_USER': case 'SESSION_USER': case 'SYSTEM_USER':
        return strCol(`${session.user || ''}@${E.peerIp}`);
      case 'NOW': case 'CURRENT_TIMESTAMP': case 'LOCALTIME': case 'LOCALTIMESTAMP': case 'UTC_TIMESTAMP':
        return { colDef: dtCol(12, 19), cell: E.nowString };
      case 'CURDATE': case 'CURRENT_DATE': case 'UTC_DATE':
        return { colDef: dtCol(10, 10), cell: E.nowString.slice(0, 10) };
      case 'CURTIME': case 'CURRENT_TIME': case 'UTC_TIME':
        return { colDef: dtCol(11, 10), cell: E.nowString.slice(11) };
      case 'COUNT': return numCol(1);
      case 'CONNECTION_ID': return numCol(session.threadId);
      case 'ROW_COUNT': case 'FOUND_ROWS': return numCol(session.lastAffected || 0);
      case 'SLEEP': case 'BENCHMARK': {
        const n = parseFloat(String(args[0] ?? '0'));
        const secs = Number.isFinite(n) ? Math.min(Math.max(n, 0), 5) : 0;
        return { ...numCol(0), delayMs: Math.round(secs * 1000) };
      }
      case 'RAND': return strCol(String(E.seed.int(1000000, 'mysql-rand', fn.args) / 1000000));
      case 'UUID': {
        const h = E.seed.hex(32, 'mysql-uuid', fn.args);
        return strCol(`${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`);
      }
      case 'FROM_UNIXTIME': {
        const n = parseInt(String(args[0] ?? ''), 10);
        if (!Number.isFinite(n)) return { colDef: strCol(null).colDef, cell: null };
        return strCol(formatDateTime(n * 1000));
      }
      case 'DATE': case 'TIME': {
        const v = parseValueToken(args[0] ?? '', E);
        if (typeof v !== 'string') return { colDef: strCol(null).colDef, cell: null };
        return strCol(fn.name === 'DATE' ? v.slice(0, 10) : v.slice(11) || v);
      }
      case 'UPPER': case 'LOWER': {
        const v = parseValueToken(args[0] ?? '', E);
        if (typeof v !== 'string') return { colDef: strCol(null).colDef, cell: null };
        return strCol(fn.name === 'UPPER' ? v.toUpperCase() : v.toLowerCase());
      }
      case 'LENGTH': case 'CHAR_LENGTH': {
        const v = parseValueToken(args[0] ?? '', E);
        if (v === null || v === UNSUPPORTED) return { colDef: numCol(0).colDef, cell: null };
        return numCol(fn.name === 'LENGTH' ? Buffer.byteLength(v, 'utf8') : v.length);
      }
      default: syntaxFail(s, fn.name);
    }
  }
  function evalNoFrom(rawItem) {
    let expr = String(rawItem).trim();
    let alias = null;
    const asIdx = findTopKeyword(expr, 'AS');
    if (asIdx >= 0) {
      const aliasTok = expr.slice(asIdx + 2).trim();
      const lit = parseStringLiteral(aliasTok);
      alias = (lit && lit.rest === '' ? lit.value : unquoteIdentToken(aliasTok)) || null;
      expr = expr.slice(0, asIdx).trim();
    } else {
      const m = /^(.+?)\s+(`(?:[^`]|``)+`|[A-Za-z_][\w$]*)$/.exec(expr);
      if (m) {
        const left = m[1].trim();
        if (left && !/[+\-*/%]$/.test(left) && !/\b(AND|OR|IN|LIKE|BETWEEN)\b/i.test(left)) {
          expr = left;
          alias = unquoteIdentToken(m[2]);
        }
      }
    }
    const colName = alias || expr;
    const strCol = (cell) => {
      const len = cell === null || cell === undefined ? 0 : String(cell).length;
      return { colDef: { name: colName, orgName: colName, schema: '', table: '', orgTable: '', type: 253, charset: 255, colLen: Math.max(4, len * 4 || 4), flags: 0, decimals: 0 }, cell: cell ?? null };
    };
    const numCol = (cell) => ({ colDef: { name: colName, orgName: colName, schema: '', table: '', orgTable: '', type: 8, charset: 63, colLen: 20, flags: 0, decimals: 0 }, cell });
    if (expr.startsWith('@@')) {
      const varName = expr.slice(2).trim().toLowerCase().replace(/^(session|global)\./, '');
      const v = systemVarValue(varName, E);
      if (v === null) syntaxFail(s, expr.slice(0, 20));
      return strCol(v);
    }
    if (expr.startsWith('@')) return { colDef: strCol(null).colDef, cell: null };
    if (expr === '?') {
      const v = E.call.params[E.call.idx++];
      return strCol(v === undefined ? null : String(v));
    }
    const fn = parseFunctionCall(expr);
    if (fn) return evalFunction(fn, colName, strCol, numCol);
    if (expr.includes('(')) syntaxFail(s, expr.slice(0, 20));
    const lit = parseStringLiteral(expr);
    if (lit && lit.rest === '') return strCol(lit.value);
    const upExpr = expr.toUpperCase();
    if (upExpr === 'NULL') return { colDef: strCol(null).colDef, cell: null };
    if (upExpr === 'TRUE') return numCol(1);
    if (upExpr === 'FALSE') return numCol(0);
    if (/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(expr)) {
      if (expr.includes('.')) return strCol(expr);
      return numCol(parseInt(expr, 10));
    }
    if (/^[A-Za-z_][\w$]*(\s*\.\s*[A-Za-z_][\w$]*|\s*\.\s*\*)?$/.test(expr) || expr.startsWith('`')) {
      apiFail(1054, '42S22', `Unknown column '${expr}' in 'field list'`);
    }
    const arith = evalArithmetic(expr);
    if (arith) {
      if (arith.nullVal) return { colDef: strCol(null).colDef, cell: null };
      if (arith.div) return strCol(Number(arith.value).toFixed(4));
      if (arith.floaty) return strCol(String(parseFloat(Number(arith.value).toFixed(6))));
      return numCol(Math.trunc(arith.value));
    }
    syntaxFail(s, expr.slice(0, 20));
  }
  function selectStmt() {
    const rest = s.replace(/^SELECT\s+/i, '');
    const fromIdx = findTopKeyword(rest, 'FROM');
    if (fromIdx < 0) {
      const list = rest.trim().replace(/^(DISTINCT|ALL)\s+/i, '');
      const items = splitTopLevel(list).map((x) => x.trim()).filter(Boolean);
      if (!items.length) syntaxFail(s, rest);
      const columns = [];
      const row = [];
      let delayMs = 0;
      for (const item of items) {
        const r = evalNoFrom(item);
        columns.push(r.colDef);
        row.push(r.cell);
        if (r.delayMs) delayMs = Math.max(delayMs, r.delayMs);
      }
      return { ...result(columns, [row], 'select-expr'), delayMs };
    }
    const selectList = rest.slice(0, fromIdx).trim().replace(/^(DISTINCT|ALL)\s+/i, '');
    const tail = rest.slice(fromIdx + 4).trim();
    if (!selectList) syntaxFail(s, rest);
    if (tail.startsWith('(')) syntaxFail(s, tail.slice(0, 20));
    const ref = parseTableRef(tail);
    if (!ref || !ref.table) syntaxFail(s, tail.slice(0, 20));
    const afterUpper = ref.rest.toUpperCase();
    if (/\b(JOIN|STRAIGHT_JOIN|UNION)\b/.test(afterUpper) || /^\s*(INNER|LEFT|RIGHT|CROSS|NATURAL)\b/.test(afterUpper)) {
      syntaxFail(s, ref.rest.slice(0, 20));
    }
    const { db, table, schema } = requireTable(ref);
    const clauses = extractClauses(ref.rest);
    if (clauses.group || clauses.having) syntaxFail(s, (clauses.group || clauses.having).slice(0, 20));
    const countMatch = /^COUNT\s*\(\s*(\*|\d+)\s*\)(?:\s+(?:AS\s+)?(`(?:[^`]|``)+`|[A-Za-z_][\w$]*))?$/i.exec(selectList);
    let columns;
    let indices = null;
    let countMode = false;
    if (countMatch) {
      countMode = true;
      const alias = countMatch[2] ? unquoteIdentToken(countMatch[2]) : null;
      const cname = alias || 'COUNT(*)';
      columns = [{ name: cname, orgName: cname, schema: '', table: '', orgTable: '', type: 8, charset: 63, colLen: 20, flags: 32, decimals: 0 }];
    } else {
      columns = [];
      indices = [];
      const items = splitTopLevel(selectList).map((x) => x.trim()).filter(Boolean);
      if (!items.length) syntaxFail(s, selectList);
      for (const item of items) {
        const { expr, alias } = splitItemAlias(item);
        if (expr === '*' || expr.endsWith('.*')) {
          for (const c of schema) {
            indices.push(schema.indexOf(c));
            columns.push(colDefForSchema(c, db, table));
          }
          continue;
        }
        const parsed = parseQualifiedIdent(expr);
        if (!parsed) syntaxFail(s, item.slice(0, 20));
        const found = schema.find((c) => c.name.toLowerCase() === parsed.col.toLowerCase());
        if (!found) apiFail(1054, '42S22', `Unknown column '${expr}' in 'field list'`);
        indices.push(schema.indexOf(found));
        columns.push({ ...colDefForSchema(found, db, table), name: alias || parsed.col });
      }
    }
    let rowsArr = E.api.rows(db, table).map((r) => r.slice());
    rowsArr = applyWhere(rowsArr, schema, clauses.where);
    let outRows;
    if (countMode) outRows = applyLimit([[rowsArr.length]], clauses.limit);
    else outRows = applyLimit(rowsArr.map((r) => indices.map((idx) => r[idx] ?? null)), clauses.limit);
    return result(columns, outRows, countMode ? 'select-count' : 'select-table');
  }
  function likePatternOf(arg) {
    const idx = findTopKeyword(arg, 'LIKE');
    if (idx < 0) return null;
    const lit = parseStringLiteral(arg.slice(idx + 4));
    return lit ? lit.value : null;
  }
  function parseShowColumnsArg(arg) {
    const m = /^(?:FROM|IN)\s+/i.exec(arg);
    if (!m) syntaxFail(s, arg.slice(0, 20));
    const ref = parseTableRef(arg.slice(m[0].length));
    if (!ref || !ref.table) syntaxFail(s, arg.slice(0, 20));
    let db = ref.db || null;
    let rest = ref.rest;
    const fm = /^(?:FROM|IN)\s+/i.exec(rest);
    if (fm) {
      const r = readIdent(rest.slice(fm[0].length));
      if (r) { db = r.value; rest = r.rest.trim(); }
    }
    return { db: db || session.db, table: ref.table, pattern: likePatternOf(rest) };
  }
  function showStmt() {
    let rest = s.replace(/^SHOW\s+/i, '');
    let full = false;
    let m = /^FULL\s+/i.exec(rest);
    if (m) { full = true; rest = rest.slice(m[0].length); }
    m = /^(GLOBAL|SESSION)\s+/i.exec(rest);
    if (m) rest = rest.slice(m[0].length);
    const km = /^([A-Za-z]+)\s*(.*)$/s.exec(rest);
    if (!km) syntaxFail(s, s.slice(0, 20));
    const kind = km[1].toUpperCase();
    const arg = km[2].trim();
    switch (kind) {
      case 'DATABASES': case 'SCHEMAS':
        return result([varCol('Database')], E.api.allDatabases().map((d) => [d]), 'show-databases');
      case 'TABLES': {
        let db = session.db;
        let a = arg;
        const mm = /^(?:FROM|IN)\s+/.exec(a);
        if (mm) {
          const r = readIdent(a.slice(mm[0].length));
          if (!r) syntaxFail(s, a.slice(0, 20));
          db = r.value;
          a = r.rest.trim();
        }
        const pattern = likePatternOf(a);
        if (!db) apiFail(1046, 'HY000', 'No database selected');
        if (!E.api.knownDb(db)) apiFail(1049, 'HY000', `Unknown database '${db}'`);
        let rowsArr = E.api.tables(db).map((t) => (full ? [t, 'BASE TABLE'] : [t]));
        if (pattern !== null) rowsArr = rowsArr.filter((r) => likeMatch(pattern, r[0]));
        const cols = full ? [varCol(`Tables_in_${db}`), varCol('Table_type')] : [varCol(`Tables_in_${db}`)];
        return result(cols, rowsArr, 'show-tables');
      }
      case 'COLUMNS': case 'FIELDS': {
        const parsed = parseShowColumnsArg(arg);
        return describeResult(parsed.db, parsed.table, parsed.pattern, parsed.pattern !== null ? 'like' : 'all');
      }
      case 'CREATE': {
        if (/^TABLE\b/i.test(arg)) {
          const ref = parseTableRef(arg.replace(/^TABLE\s+/i, ''));
          if (!ref) syntaxFail(s, arg.slice(0, 20));
          const { db, table, schema } = requireTable(ref);
          return result([varCol('Table'), varCol('Create Table', 65535)], [[table, buildCreateTable(table, schema)]], 'show-create-table');
          void db;
        }
        if (/^DATABASE\b/i.test(arg)) {
          const r = readIdent(arg.replace(/^DATABASE\s+/i, ''));
          if (!r) syntaxFail(s, arg.slice(0, 20));
          if (!E.api.knownDb(r.value)) apiFail(1049, 'HY000', `Unknown database '${r.value}'`);
          const ddl = `CREATE DATABASE \`${r.value}\` /*!40100 DEFAULT CHARACTER SET utf8mb4 */`;
          return result([varCol('Database'), varCol('Create Database', 65535)], [[r.value, ddl]], 'show-create-database');
        }
        syntaxFail(s, arg.slice(0, 20));
        break;
      }
      case 'VARIABLES': {
        const pattern = likePatternOf(arg);
        const all = [
          ['version', E.api.version], ['version_comment', 'MySQL Community Server - GPL'],
          ['hostname', E.api.hostname], ['port', '3306'],
          ['character_set_server', 'utf8mb4'], ['character_set_database', 'utf8mb4'],
          ['collation_server', 'utf8mb4_0900_ai_ci'], ['collation_database', 'utf8mb4_0900_ai_ci'],
          ['sql_mode', session.sqlMode ?? STOCK_SQL_MODE],
          ['autocommit', session.autocommit ? 'ON' : 'OFF'],
          ['transaction_isolation', session.txIsolation || 'REPEATABLE-READ'],
          ['max_connections', '151'], ['default_storage_engine', 'InnoDB'],
          ['license', 'GPL'], ['protocol_version', '10'], ['wait_timeout', '28800'],
        ];
        const rowsArr = (pattern === null ? all : all.filter(([n]) => likeMatch(pattern, n))).map(([n, v]) => [n, v]);
        return result([varCol('Variable_name'), varCol('Value')], rowsArr, 'show-variables');
      }
      case 'STATUS': {
        const pattern = likePatternOf(arg);
        const all = [
          ['Uptime', String(E.uptime)],
          ['Threads_connected', String(E.api.activeCount())],
          ['Questions', String(E.api.questionCount())],
          ['Slow_queries', '0'],
          ['Opened_tables', String(20 + E.seed.int(500, 'mysql-opened'))],
          ['Queries_per_second_avg', '0.0000'],
        ];
        const rowsArr = (pattern === null ? all : all.filter(([n]) => likeMatch(pattern, n))).map(([n, v]) => [n, v]);
        return result([varCol('Variable_name'), varCol('Value')], rowsArr, 'show-status');
      }
      case 'GRANTS': {
        let login = session.user;
        let host = null;
        const fm = /\bFOR\s+/i.exec(arg);
        if (fm) {
          const parsedFor = parseUserHost(arg.slice(fm.index + fm[0].length));
          if (parsedFor) { login = parsedFor.user; host = parsedFor.host; }
        }
        const acct = E.api.accounts().get(login);
        if (!acct) syntaxFail(s, arg.slice(0, 20));
        const hostPart = host || '%';
        let row;
        if (acct.root) {
          row = `GRANT ALL PRIVILEGES ON *.* TO \`${acct.login}\`@\`${hostPart}\` WITH GRANT OPTION`;
        } else {
          const gdb = acct.grants && E.api.knownDb(String(acct.grants)) ? String(acct.grants) : (E.api.databases()[0] || 'appdb');
          row = `GRANT SELECT, INSERT, UPDATE, DELETE ON \`${gdb}\`.* TO \`${acct.login}\`@\`${hostPart}\``;
        }
        return result([varCol(`Grants for ${acct.login}@${hostPart}`)], [[row]], 'show-grants');
      }
      case 'INDEX': case 'INDEXES': case 'KEYS': {
        const parsed = parseShowColumnsArg(arg);
        if (!parsed.db) apiFail(1046, 'HY000', 'No database selected');
        if (!E.api.schema(parsed.db, parsed.table)) apiFail(1146, '42S02', `Table '${parsed.db}.${parsed.table}' doesn't exist`);
        return result(
          [varCol('Table'), varCol('Non_unique'), varCol('Key_name'), varCol('Seq_in_index'), varCol('Column_name')],
          [], 'show-index',
        );
      }
      case 'OPEN':
        return result([varCol('Database'), varCol('Table'), varCol('In_use'), varCol('Name_locked')], [], 'show-open');
      case 'CHARACTER':
        return result(
          [varCol('Charset'), varCol('Description'), varCol('Default collation'), varCol('Maxlen')],
          [['utf8mb4', 'UTF-8 Unicode', 'utf8mb4_0900_ai_ci', '4'], ['utf8', 'UTF-8 Unicode', 'utf8mb3_general_ci', '3'], ['latin1', 'cp1252 West European', 'latin1_swedish_ci', '1']],
          'show-character-set',
        );
      case 'COLLATION': {
        const pattern = likePatternOf(arg);
        let rowsArr = [['utf8mb4_0900_ai_ci', 'utf8mb4', 255, 'Yes', 'Yes', 0]];
        if (pattern !== null) rowsArr = rowsArr.filter((r) => likeMatch(pattern, r[0]));
        return result(
          [varCol('Collation'), varCol('Charset'), varCol('Id'), varCol('Default'), varCol('Compiled'), varCol('Sortlen')],
          rowsArr, 'show-collation',
        );
      }
      default:
        syntaxFail(s, s.slice(0, 20));
    }
  }

  if (!s) return ok(0, 0, 'empty');
  const upper = s.toUpperCase();
  if (/\bINTO\s+(OUTFILE|DUMPFILE)\b/.test(upper)) apiFail(1290, 'HY000', SECURE_FILE_MSG);
  const fw = (/^([A-Za-z]+)/.exec(s)?.[1] || '').toUpperCase();
  switch (fw) {
    case 'SELECT': return selectStmt();
    case 'SHOW': return showStmt();
    case 'DESCRIBE': case 'DESC': {
      const rest = s.replace(/^(DESCRIBE|DESC)\s+/i, '');
      if (/^SELECT\b/i.test(rest)) syntaxFail(s, rest.slice(0, 20));
      const ref = parseTableRef(rest);
      if (!ref) syntaxFail(s, rest.slice(0, 20));
      let only = null;
      if (ref.rest) {
        const r = readIdent(ref.rest);
        if (r) only = r.value;
      }
      return describeResult(ref.db || session.db, ref.table, only, only ? 'only' : 'all');
    }
    case 'EXPLAIN': {
      const rest = s.replace(/^EXPLAIN\s+/i, '');
      if (/^SELECT\b/i.test(rest)) syntaxFail(s, rest.slice(0, 20));
      const ref = parseTableRef(rest);
      if (!ref) syntaxFail(s, rest.slice(0, 20));
      return describeResult(ref.db || session.db, ref.table, null, 'all');
    }
    case 'USE': {
      const r = readIdent(s.replace(/^USE\s+/i, ''));
      if (!r) syntaxFail(s, s.slice(0, 20));
      if (!E.api.knownDb(r.value)) apiFail(1049, 'HY000', `Unknown database '${r.value}'`);
      session.db = r.value;
      return ok(0, 0, 'use');
    }
    case 'SET': {
      let rest = s.replace(/^SET\s+/i, '').replace(/^(SESSION|GLOBAL|LOCAL)\s+/i, '');
      if (/^NAMES\b/i.test(rest)) {
        const after = rest.replace(/^NAMES\s+/i, '');
        const lit = parseStringLiteral(after);
        const id = readIdent(after);
        session.namesCharset = lit ? lit.value : (id ? id.value : session.namesCharset);
        return ok(0, 0, 'set');
      }
      if (/^CHARACTER\s+SET\b/i.test(rest)) {
        const id = readIdent(rest.replace(/^CHARACTER\s+SET\s+/i, ''));
        if (id) session.namesCharset = id.value;
        return ok(0, 0, 'set');
      }
      for (const partRaw of splitTopLevel(rest)) {
        const part = partRaw.trim();
        if (!part) continue;
        const mm = /^(@@[\w.]+|@?[\w.]+)\s*=\s*(.+)$/.exec(part);
        if (!mm) continue;
        let lhs = mm[1].toLowerCase();
        if (lhs.startsWith('@@')) lhs = lhs.slice(2);
        lhs = lhs.replace(/^(session|global)\./, '');
        const rhsRaw = mm[2].trim();
        const unq = parseStringLiteral(rhsRaw);
        const rhs = unq && unq.rest === '' ? unq.value : rhsRaw;
        if (lhs === 'autocommit') {
          const v = String(rhs).trim().toUpperCase();
          session.autocommit = (v === '0' || v === 'OFF' || v === 'FALSE' || v === '') ? 0 : 1;
        } else if (lhs === 'sql_mode') session.sqlMode = rhs;
        else if (lhs === 'transaction_isolation' || lhs === 'tx_isolation') session.txIsolation = rhs;
        else if (lhs === 'names') session.namesCharset = rhs;
      }
      return ok(0, 0, 'set');
    }
    case 'BEGIN':
      session.inTx = true;
      return ok(0, 0, 'tx-begin');
    case 'START': {
      if (/^START\s+TRANSACTION\b/i.test(s)) {
        session.inTx = true;
        return ok(0, 0, 'tx-begin');
      }
      syntaxFail(s, s.slice(0, 20));
      break;
    }
    case 'COMMIT':
      session.inTx = false;
      return ok(0, 0, 'tx-commit');
    case 'ROLLBACK':
      session.inTx = false;
      return ok(0, 0, 'tx-rollback');
    case 'INSERT': case 'REPLACE': {
      const m = /^(INSERT|REPLACE)\s+(IGNORE\s+|LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+)*(INTO\s+)?/i.exec(s);
      if (!m) syntaxFail(s, s.slice(0, 20));
      const ref = parseTableRef(s.slice(m[0].length));
      if (!ref) syntaxFail(s, s.slice(0, 20));
      const { schema } = requireTable(ref);
      const colList = /^\(([^)]*)\)/.exec(ref.rest);
      if (colList) {
        for (const cn of splitTopLevel(colList[1]).map((x) => x.trim()).filter(Boolean)) {
          const idn = readIdent(cn)?.value ?? cn;
          if (!schema.some((c) => c.name.toLowerCase() === idn.toLowerCase())) {
            apiFail(1054, '42S22', `Unknown column '${idn}' in 'field list'`);
          }
        }
      }
      const lastId = E.seed.int(100000, 'mysql-ins', s);
      session.lastAffected = 1;
      return ok(1, lastId, 'insert');
    }
    case 'UPDATE': {
      const m = /^UPDATE\s+(LOW_PRIORITY\s+|IGNORE\s+)*/i.exec(s);
      const ref = parseTableRef(s.slice(m[0].length));
      if (!ref) syntaxFail(s, s.slice(0, 20));
      const { db, table } = requireTable(ref);
      const rowcount = E.api.rows(db, table).length;
      const affected = E.seed.int(rowcount + 1, 'mysql-upd', s);
      session.lastAffected = affected;
      return ok(affected, 0, 'update');
    }
    case 'DELETE': {
      const ref = parseTableRef(s.replace(/^DELETE\s+FROM\s+/i, ''));
      if (!ref) syntaxFail(s, s.slice(0, 20));
      const { db, table } = requireTable(ref);
      const rowcount = E.api.rows(db, table).length;
      const affected = E.seed.int(rowcount + 1, 'mysql-del', s);
      session.lastAffected = affected;
      return ok(affected, 0, 'delete');
    }
    case 'CREATE': {
      let mm;
      if ((mm = /^CREATE\s+(?:TEMPORARY\s+)?TABLE\s+(IF\s+NOT\s+EXISTS\s+)?/i.exec(s))) {
        const ifNotExists = Boolean(mm[1]);
        const ref = parseTableRef(s.slice(mm[0].length));
        if (!ref) syntaxFail(s, s.slice(0, 20));
        const db = ref.db || session.db;
        if (!db) apiFail(1046, 'HY000', 'No database selected');
        if (!E.api.knownDb(db)) apiFail(1049, 'HY000', `Unknown database '${db}'`);
        if (E.api.schema(db, ref.table) && !ifNotExists) apiFail(1050, '42S01', `Table '${ref.table}' already exists`);
        return ok(0, 0, 'create-table');
      }
      if ((mm = /^CREATE\s+(DATABASE|SCHEMA)\s+(IF\s+NOT\s+EXISTS\s+)?/i.exec(s))) {
        const ifNotExists = Boolean(mm[2]);
        const r = readIdent(s.slice(mm[0].length));
        if (!r) syntaxFail(s, s.slice(0, 20));
        if (E.api.knownDb(r.value) && !ifNotExists) apiFail(1007, 'HY000', `Can't create database '${r.value}'; database exists`);
        return ok(0, 0, 'create-database');
      }
      if (/^CREATE\s+INDEX\b/i.test(s)) return ok(0, 0, 'create-index');
      syntaxFail(s, s.slice(0, 20));
      break;
    }
    case 'DROP': {
      if (/^DROP\s+TABLE\s+/i.test(s)) {
        const ifExists = /^DROP\s+TABLE\s+IF\s+EXISTS\s+/i.test(s);
        const ref = parseTableRef(s.replace(/^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?/i, ''));
        if (!ref) syntaxFail(s, s.slice(0, 20));
        const db = ref.db || session.db;
        if (!db) apiFail(1046, 'HY000', 'No database selected');
        if (!E.api.schema(db, ref.table)) {
          if (ifExists) return ok(0, 0, 'drop-table');
          apiFail(1051, '42S02', `Unknown table '${db}.${ref.table}'`);
        }
        return ok(0, 0, 'drop-table');
      }
      if (/^DROP\s+(DATABASE|SCHEMA)\s+/i.test(s)) {
        const ifExists = /^DROP\s+(DATABASE|SCHEMA)\s+IF\s+EXISTS\s+/i.test(s);
        const r = readIdent(s.replace(/^DROP\s+(DATABASE|SCHEMA)\s+(IF\s+EXISTS\s+)?/i, ''));
        if (!r) syntaxFail(s, s.slice(0, 20));
        if (!E.api.knownDb(r.value)) {
          if (ifExists) return ok(0, 0, 'drop-database');
          apiFail(1008, 'HY000', `Can't drop database '${r.value}'; database doesn't exist`);
        }
        return ok(0, 0, 'drop-database');
      }
      if (/^DROP\s+INDEX\b/i.test(s)) return ok(0, 0, 'drop-index');
      syntaxFail(s, s.slice(0, 20));
      break;
    }
    case 'TRUNCATE': {
      const ref = parseTableRef(s.replace(/^TRUNCATE\s+(TABLE\s+)?/i, ''));
      if (!ref) syntaxFail(s, s.slice(0, 20));
      requireTable(ref);
      return ok(0, 0, 'truncate');
    }
    case 'ALTER': {
      if (/^ALTER\s+TABLE\s+/i.test(s)) {
        const ref = parseTableRef(s.replace(/^ALTER\s+TABLE\s+/i, ''));
        if (!ref) syntaxFail(s, s.slice(0, 20));
        requireTable(ref);
        return ok(0, 0, 'alter-table');
      }
      return ok(0, 0, 'alter');
    }
    case 'FLUSH':
      return ok(0, 0, 'flush');
    case 'SHUTDOWN':
      apiFail(1227, '42000', SUPER_MSG);
      break;
    case 'GRANT': case 'REVOKE':
      apiFail(1227, '42000', SUPER_MSG);
      break;
    case 'KILL': {
      const idm = /(\d+)\s*$/.exec(s);
      const target = idm ? parseInt(idm[1], 10) : NaN;
      if (target === session.threadId) return ok(0, 0, 'kill');
      apiFail(1227, '42000', SUPER_MSG);
      break;
    }
    case 'ANALYZE': case 'OPTIMIZE': case 'CHECK': case 'REPAIR': {
      const ref = parseTableRef(s.replace(/^(ANALYZE|OPTIMIZE|CHECK|REPAIR)\s+(TABLE\s+)?/i, ''));
      if (!ref) syntaxFail(s, s.slice(0, 20));
      requireTable(ref);
      return ok(0, 0, 'maintain-table');
    }
    case 'LOCK': case 'UNLOCK':
      return ok(0, 0, 'lock');
    case 'LOAD':
      apiFail(1290, 'HY000', SECURE_FILE_MSG);
      break;
    default:
      syntaxFail(s, s.slice(0, 20));
  }
  // Unreachable in practice (every path returns or throws).
  syntaxFail(s, s.slice(0, 20));
}

// --- prepared-statement parameter decoding (best effort, logging + WHERE ?) --
function finishParams(out, stmt, session, upto) {
  for (let i = 0; i < upto && i < out.length; i++) {
    const ld = stmt.longData.get(i);
    if (ld && ld.length) out[i] = ld.toString('utf8');
  }
  return out;
}
function decodeExecuteParams(r, stmt, session) {
  const n = stmt.numParams;
  const out = new Array(n).fill(null);
  if (n === 0) return out;
  const bmpLen = Math.floor((n + 7) / 8);
  const bmp = r.bytes(bmpLen);
  const isNull = (i) => (bmp[i >> 3] >> (i & 7)) & 1;
  const newBind = r.u8();
  let types = stmt.paramTypes;
  if (newBind) {
    types = [];
    for (let i = 0; i < n; i++) {
      const t = r.u8();
      const u = r.u8();
      types.push({ t, u });
    }
    stmt.paramTypes = types;
  }
  if (!types || types.length !== n) types = Array.from({ length: n }, () => ({ t: 253, u: 0 }));
  for (let i = 0; i < n; i++) {
    if (isNull(i)) { out[i] = null; continue; }
    const { t } = types[i];
    switch (t) {
      case 1: out[i] = String(r.i8()); break;
      case 2: out[i] = String(r.i16le()); break;
      case 3: out[i] = String(r.i32le()); break;
      case 9: {
        r.need(3);
        const v = r.b[r.pos] | (r.b[r.pos + 1] << 8) | (r.b[r.pos + 2] << 16);
        r.pos += 3;
        out[i] = String(v);
        break;
      }
      case 8: out[i] = r.i64le().toString(); break;
      case 4: out[i] = String(r.f32le()); break;
      case 5: out[i] = String(r.f64le()); break;
      case 7: case 10: case 11: case 12: case 13: case 14: {
        const take = Math.min(r.remaining, 16);
        out[i] = take ? `<raw:${r.bytes(take).toString('hex')}>` : null;
        return finishParams(out, stmt, session, i + 1);
      }
      default: out[i] = r.lenencStr(); break;
    }
  }
  return finishParams(out, stmt, session, n);
}
function stmtUnknownMsg(id) {
  return `Unknown prepared statement handler (${id}) given to stmt execute`;
}
function firstNulString(buf) {
  const end = buf.indexOf(0);
  return buf.toString('utf8', 0, end < 0 ? buf.length : end);
}

// --- seed resolution --------------------------------------------------------
function makeLocalSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) {
      out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
    }
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  const pick = (list, ...key) => list[int(list.length, ...key)];
  const chance = (p, ...key) => int(1000000, ...key) < p * 1000000;
  return { hex, int, pick, chance };
}
function normalizeSeed(s) {
  const hex = s.hex.bind(s);
  const int = typeof s.int === 'function' ? s.int.bind(s) : (max, ...k) => parseInt(hex(12, ...k), 16) % max;
  const pick = typeof s.pick === 'function' ? s.pick.bind(s) : (list, ...k) => list[int(list.length, ...k)];
  const chance = typeof s.chance === 'function' ? s.chance.bind(s) : (p, ...k) => int(1000000, ...k) < p * 1000000;
  return { hex, int, pick, chance };
}
function resolveSeed(ctx, cfg) {
  if (ctx.seed && typeof ctx.seed.hex === 'function') return normalizeSeed(ctx.seed);
  if (ctx.world?.seed && typeof ctx.world.seed.hex === 'function') return normalizeSeed(ctx.world.seed);
  if (ctx.world && typeof ctx.world.hex === 'function' && typeof ctx.world.pick === 'function') return normalizeSeed(ctx.world);
  const secret = ctx.secret || cfg?.secret || 'mysql-fallback-secret';
  return makeLocalSeed(String(secret));
}
function resolveEmit(ctx) {
  if (typeof ctx.emit === 'function') return (ev) => ctx.emit(ev);
  if (typeof ctx.events?.emit === 'function') return (ev) => ctx.events.emit(ev);
  if (typeof ctx.events?.record === 'function') return (ev) => ctx.events.record(ev);
  if (typeof ctx.telemetry?.record === 'function') return (ev) => ctx.telemetry.record(ev);
  return () => {};
}
function resolveCapture(ctx) {
  if (typeof ctx.capture === 'function') return (e) => ctx.capture(e);
  if (ctx.capture && typeof ctx.capture.record === 'function') return (e) => ctx.capture.record(e);
  if (ctx.capturer && typeof ctx.capturer.record === 'function') return (e) => ctx.capturer.record(e);
  return null;
}
function resolvePort(ctx, cfg) {
  const cands = [
    ctx.port, ctx.listenPort,
    cfg?.net?.ports?.mysql, ctx.config?.net?.ports?.mysql,
    cfg?.mysqlPort, ctx.mysqlPort,
    ctx.env?.HP_MYSQL_PORT, ctx.env?.HP_PORT_MYSQL,
    process.env.HP_MYSQL_PORT, process.env.HP_PORT_MYSQL,
  ];
  for (const c of cands) {
    const n = Number(c);
    if (c !== undefined && c !== null && c !== '' && Number.isFinite(n) && n >= 0 && n <= 65535) return Math.floor(n);
  }
  return 3306;
}
function listenPromise(server, port, host) {
  return new Promise((resolve, reject) => {
    const onErr = (e) => { server.off('listening', onOk); reject(e); };
    const onOk = () => { server.off('error', onErr); resolve(); };
    server.once('error', onErr);
    server.once('listening', onOk);
    try { server.listen(port, host); } catch (e) {
      server.off('error', onErr);
      server.off('listening', onOk);
      reject(e);
    }
  });
}

// --- listener ---------------------------------------------------------------
async function start(ctx = {}) {
  const cfg = ctx.cfg || ctx.config || {};
  const cfgNet = cfg.net || ctx.config?.net || {};
  const world = ctx.world || {};
  const seed = resolveSeed(ctx, cfg);
  const shared = { active: 0, questions: 0 };
  const api = buildApi(seed, world, shared);
  const version = api.version;
  const nowStr = formatDateTime(api.epochMs);
  const uptime = 3600 + seed.int(800000, 'mysql-uptime');
  // TLS upgrade: deterministic self-signed cert from the secret, CN/SAN =
  // db.<domain>, validity anchored to the world epoch (api.epochMs).
  // ctx.tls === false (or cfg.tls === false) opts out: CLIENT_SSL is then not
  // advertised and a client asking for SSL is closed, never stalled.
  const tlsDisabled = ctx.tls === false || cfg.tls === false;
  const tlsDomainRaw = String(cfg.domain || world?.base || ctx.domain || 'localhost').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  const tlsDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(tlsDomainRaw) ? tlsDomainRaw : 'localhost';
  const tlsHost = tlsDomain === 'localhost' ? 'db.localhost' : `db.${tlsDomain}`;
  const tlsCompany = certText(cfg.company || world?.company || tlsDomain, 64);
  const tlsMaterial = tlsDisabled ? null : buildTlsMaterial(seed.hex, tlsHost, tlsCompany, api.epochMs, 'mysql');
  const secureContext = tlsMaterial
    ? (() => { try { return createSecureContext({ key: tlsMaterial.key, cert: tlsMaterial.cert, minVersion: 'TLSv1.2' }); } catch { return null; } })()
    : null;
  const tlsOk = !!secureContext;
  const serverCaps = tlsOk ? (SERVER_CAPS | CLIENT_SSL) : SERVER_CAPS;
  const tlsHandshakeMs = ctx.tlsHandshakeMs ?? cfgNet.tlsHandshakeMs ?? cfg.tlsHandshakeMs ?? 10000;
  const emitFn = resolveEmit(ctx);
  const captureFn = resolveCapture(ctx);
  const censor = ctx.censor || null;
  const idleMs = ctx.idleMs ?? cfgNet.idleMs ?? 60000;
  const drainMs = positiveInt(ctx.drainMs ?? cfgNet.drainMs, 5000);
  const maxConns = positiveInt(ctx.maxConnections ?? cfgNet.mysqlMaxConnections ?? cfgNet.maxConnections ?? cfg.maxActive, 300);
  const maxQueries = positiveInt(ctx.maxQueriesPerSession ?? ctx.maxQueries, 500);
  const requestedPort = resolvePort(ctx, cfg);
  const host = ctx.host || cfg.host || cfgNet.host || '127.0.0.1';
  let bootNonceHex = ctx.bootNonceHex || ctx.bootNonce || ctx.mysqlBootNonceHex || ctx.nonceHex || randomBytes(16).toString('hex');
  if (Buffer.isBuffer(bootNonceHex)) bootNonceHex = bootNonceHex.toString('hex');
  bootNonceHex = String(bootNonceHex);

  let connSeq = 0;
  let closed = false;
  let closePromise = null;
  const sockets = new Set();
  const inflight = new Set();
  const actualPortRef = { port: requestedPort };
  const bootTag = randomUUID().slice(0, 8); // telemetry conn keys must not repeat across restarts (threadIds are seeded)

  function track(p) {
    inflight.add(p);
    const done = () => inflight.delete(p);
    p.then(done, done);
    try { ctx.registerInflight?.(p); } catch { /* ignore */ }
    return p;
  }
  function safeEmit(ev) {
    try { emitFn(ev); } catch { /* telemetry must never crash the listener */ }
  }
  function safeCapture(entry) {
    if (!captureFn) return;
    try { captureFn(entry); } catch { /* ignore */ }
  }
  function censorText(v, cap = 512) {
    let s = String(v ?? '');
    let hasCensor = false;
    try {
      if (censor && typeof censor.text === 'function') { hasCensor = true; s = censor.text(s); }
    } catch {
      if (hasCensor) s = `[hidden:${seed.hex(10, 'censor', String(v ?? ''))}]`;
    }
    return String(s).replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, cap);
  }
  function credMarkOf(hexStr) {
    try { if (censor && typeof censor.mark === 'function') return censor.mark(hexStr); } catch { /* fallback below */ }
    return `[hidden:${seed.hex(10, 'censor', hexStr)}]`;
  }
  async function authTarpitSleep() {
    const tp = ctx.tarpit;
    try {
      if (typeof tp === 'function') {
        const r = tp('mysql-auth');
        if (typeof r === 'number') return sleep(clampMs(r));
        if (r && typeof r.then === 'function') await r;
        return;
      }
      if (tp && typeof tp.delay === 'function') {
        const r = tp.delay('mysql-auth');
        if (typeof r === 'number') return sleep(clampMs(r));
        if (r && typeof r.then === 'function') await r;
        return;
      }
      if (tp && typeof tp.delay === 'number') return sleep(clampMs(tp.delay));
    } catch { return; }
    if (typeof ctx.tarpitMs === 'number') return sleep(clampMs(ctx.tarpitMs));
    if (cfg.delayMs === 0) return;
    await sleep(400 + Math.random() * 600);
  }
  function makeSalt(seq) {
    const buf = Buffer.from(seed.hex(40, 'mysql-salt', bootNonceHex, seq).slice(0, 40), 'hex');
    const out = Buffer.alloc(20);
    for (let i = 0; i < 20; i++) {
      const b = buf[i] || 0;
      out[i] = b === 0 ? 0x21 : b;
    }
    return out;
  }
  function makeEnv(session, params) {
    return { api, seed, session, call: { params: params || [], idx: 0 }, peerIp: session.peerIp, uptime, nowString: nowStr };
  }

  const server = createServer((socket) => {
    try { onConnection(socket); } catch { try { socket.destroy(); } catch { /* ignore */ } }
  });
  server.on('error', () => {});

  function onConnection(rawSocket) {
    let socket = rawSocket;
    connSeq += 1;
    const mySeq = connSeq;
    const threadId = 1000 + seed.int(80000, 'mysql-connid-base') + mySeq - 1;
    const peerRaw = socket.remoteAddress || '';
    const peerIp = plainIpOf(peerRaw);
    let cKey = clientKeyOf(peerRaw);
    try { if (typeof ctx.clientKey === 'function') cKey = String(ctx.clientKey(peerRaw)); } catch { /* local */ }
    let sid = seed.hex(8, 'sid', cKey);
    try { if (typeof ctx.sidFor === 'function') sid = String(ctx.sidFor(peerRaw)); } catch { /* local */ }
    const session = {
      socket, user: '', db: null, autocommit: 1, sqlMode: null, txIsolation: null, namesCharset: null,
      inTx: false, clientFlags: 0, charset: 0, attrs: {}, salt: null, threadId, sid,
      clientKey: cKey, peerIp, stmts: new Map(), nextStmtId: 1, queryCount: 0, lastAffected: 0,
      buffer: Buffer.alloc(0), assembly: null, chain: Promise.resolve(), dead: false, closing: false,
      protocolLogged: false, outSeq: 0, longBytes: 0, firstScramble: null, credMark: null,
      state: 'auth-response', expectedSwitchSeq: -1, pendingAuth: null, requestedDb: null, dbKnown: true,
      tls: false, tlsUpgradePending: false,
    };
    const emitEv = (extra) => safeEmit({ ts: Date.now(), rid: randomUUID(), sid, ip: cKey, proto: 'mysql', host: 'mysql', conn: `mysql-${bootTag}-${threadId}`, connId: threadId, listenPort: actualPortRef.port || undefined, ...extra });
    const cleanup = () => {
      if (sockets.delete(socket)) shared.active = sockets.size;
      session.dead = true;
    };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
    if (sockets.size >= maxConns) {
      emitEv({ event: 'mysql.connect', method: 'CONNECT', path: '/mysql/connect', status: 1040, version, plugin: 'caching_sha2_password' });
      session.outSeq = 0;
      sendPayload(session, errPacket(1040, '08004', 'Too many connections'));
      try { socket.end(() => { try { socket.destroy(); } catch { /* ignore */ } }); } catch { try { socket.destroy(); } catch { /* ignore */ } }
      return;
    }
    sockets.add(socket);
    shared.active = sockets.size;
    try { socket.setNoDelay?.(true); } catch { /* ignore */ }
    const onIdleTimeout = () => { try { socket.destroy(); } catch { /* ignore */ } };
    if (idleMs > 0) { try { socket.setTimeout(idleMs, onIdleTimeout); } catch { /* ignore */ } }
    session.salt = makeSalt(mySeq);
    emitEv({ event: 'mysql.connect', method: 'CONNECT', path: '/mysql/connect', status: 200, version, plugin: 'caching_sha2_password', tls: tlsOk ? 'available' : 'unavailable', ssl: tlsOk });
    session.outSeq = 0;
    sendPayload(session, handshakePacket(version, threadId, session.salt, serverCaps));
    const onSockData = (chunk) => {
      if (session.dead || session.closing) return;
      try { onData(chunk); } catch { protocolClose('malformed-input'); }
    };
    socket.on('data', onSockData);

    function protocolClose(detail) {
      if (!session.protocolLogged) {
        session.protocolLogged = true;
        emitEv({
          event: 'mysql.protocol', method: 'CMD', path: '/mysql/protocol', status: 400,
          result: 'protocol-error', detail: String(detail).slice(0, 120), user: session.user || undefined,
        });
      }
      session.dead = true;
      try { socket.destroy(); } catch { /* ignore */ }
    }
    function closeSoon() {
      session.closing = true;
      try { socket.end(() => { try { socket.destroy(); } catch { /* ignore */ } }); }
      catch { try { socket.destroy(); } catch { /* ignore */ } }
    }
    function onData(chunk) {
      session.buffer = session.buffer.length ? Buffer.concat([session.buffer, chunk]) : Buffer.from(chunk);
      // While a TLS upgrade is in flight the raw bytes are a ClientHello, not
      // MySQL packets; they stay buffered until unshifted onto the raw socket.
      if (session.tlsUpgradePending) return;
      if (session.buffer.length > MAX_INBOUND) { protocolClose('oversize-input'); return; }
      for (;;) {
        if (session.buffer.length < 4) return;
        const len = session.buffer[0] | (session.buffer[1] << 8) | (session.buffer[2] << 16);
        const seq = session.buffer[3];
        if (len > MAX_INBOUND) { protocolClose('oversize-input'); return; }
        if (session.buffer.length < 4 + len) return;
        const payload = Buffer.from(session.buffer.subarray(4, 4 + len));
        session.buffer = session.buffer.subarray(4 + len);
        if (session.assembly) {
          const a = session.assembly;
          if (seq !== a.expected) { protocolClose(`bad-sequence:${seq}`); return; }
          a.parts.push(payload);
          if (payload.length < MAX_PACKET) {
            const full = Buffer.concat(a.parts);
            const fs = a.firstSeq;
            session.assembly = null;
            enqueue(full, fs);
          } else {
            a.expected = (seq + 1) & 0xff;
          }
        } else if (payload.length === MAX_PACKET) {
          session.assembly = { parts: [payload], expected: (seq + 1) & 0xff, firstSeq: seq };
        } else {
          enqueue(payload, seq);
          // SSL Connection Request (32 bytes, CLIENT_SSL set, seq 1): stop
          // parsing here -- any bytes already buffered are the ClientHello
          // and must not be read as a MySQL packet header.
          if (session.state === 'auth-response' && !session.tls && tlsOk && seq === 1
            && payload.length === 32 && (payload.readUInt32LE(0) & CLIENT_SSL)) {
            session.tlsUpgradePending = true;
            return;
          }
        }
        if (session.dead) return;
      }
    }
    function enqueue(payload, firstSeq) {
      const run = session.chain.then(() => dispatch(payload, firstSeq));
      session.chain = run.then(() => {}, () => {});
      track(run);
    }
    async function dispatch(payload, firstSeq) {
      if (session.dead || session.closing) return;
      try {
        if (session.state === 'auth-response') await handleHandshakeResponse(payload, firstSeq);
        else if (session.state === 'auth-switch') await handleSwitchResponse(payload, firstSeq);
        else if (session.state === 'command') await handleCommand(payload, firstSeq);
        else protocolClose('bad-state');
      } catch (e) {
        if (!session.dead && !session.closing) protocolClose(`malformed:${String(e?.message || e).slice(0, 80)}`);
      }
    }
    function emitAuth({ pluginUsed, switched, offeredLen, result, authOk }) {
      const attrsSubset = {};
      for (const k of ['_client_name', 'program_name', '_os', '_platform']) {
        if (session.attrs[k] !== undefined) attrsSubset[k] = censorText(session.attrs[k], 80);
      }
      emitEv({
        event: 'mysql.auth', method: 'AUTH', path: '/mysql/auth', status: authOk ? 200 : 401, auth: authOk,
        user: censorText(session.user, 80), credMark: session.credMark, action: 'password', result,
        plugin: pluginUsed, switchUsed: Boolean(switched), usingPassword: offeredLen > 0,
        requestedDb: session.requestedDb || null, dbKnown: session.dbKnown, attrs: attrsSubset,
      });
      safeCapture({
        ts: Date.now(), rid: randomUUID(), sid: session.sid, ip: session.peerIp, port: actualPortRef.port,
        conn: threadId, proto: 'mysql', kind: 'auth', user: session.user, plugin: pluginUsed,
        salt: session.salt.toString('hex'),
        authResponse: session.firstScramble ? session.firstScramble.toString('hex') : '',
        credMark: session.credMark, result, requestedDb: session.requestedDb || null, attrs: session.attrs,
      });
    }
    async function verifyAndFinish(info, account, pluginUsed, switched) {
      const offered = info.scramble;
      session.requestedDb = info.db || null;
      session.dbKnown = !info.db || api.knownDb(info.db);
      let authOk = false;
      let result;
      if (offered.length === 0) {
        authOk = Boolean(account && account.password === '');
        result = authOk ? 'ok' : 'empty-password';
      } else if (account && pluginUsed === 'caching_sha2_password' && offered.length === 32) {
        authOk = eqBuf(offered, cachingScramble(Buffer.from(account.password, 'utf8'), session.salt));
        result = authOk ? 'ok' : 'denied';
      } else if (account && pluginUsed === 'mysql_native_password' && offered.length === 20) {
        authOk = eqBuf(offered, nativeScramble(Buffer.from(account.password, 'utf8'), session.salt));
        result = authOk ? 'ok' : 'denied';
      } else {
        dummyScramble(pluginUsed, session.salt);
        authOk = false;
        result = account ? 'denied' : 'unknown-user';
      }
      if (!account && offered.length > 0) result = 'unknown-user';
      emitAuth({ pluginUsed, switched, offeredLen: offered.length, result, authOk });
      if (pluginUsed === 'caching_sha2_password' && offered.length > 0 && authOk) {
        sendPayload(session, Buffer.from([0x01, 0x03]));
      }
      await authTarpitSleep();
      if (session.dead || session.closing) return;
      if (!authOk) {
        sendPayload(session, errPacket(1045, '28000', `Access denied for user '${session.user}'@'${session.peerIp}' (using password: ${offered.length > 0 ? 'YES' : 'NO'})`));
        closeSoon();
        return;
      }
      if (!session.dbKnown) {
        sendPayload(session, errPacket(1049, 'HY000', `Unknown database '${session.requestedDb}'`));
        closeSoon();
        return;
      }
      session.db = session.requestedDb || null;
      session.state = 'command';
      sendPayload(session, okPacket(session, 0, 0, false));
    }
    function requestSwitch(target, info, account) {
      session.pendingAuth = { db: info.db, account, target };
      const packet = Buffer.concat([Buffer.from([0xfe]), Buffer.from(target, 'utf8'), Buffer.from([0]), session.salt, Buffer.from([0])]);
      sendPayload(session, packet);
      session.expectedSwitchSeq = session.outSeq;
      session.state = 'auth-switch';
    }
    async function initialAuth(info, account) {
      const len = info.scramble.length;
      const named = info.pluginName || '';
      if (len === 0) {
        // MariaDB clients that cannot do caching_sha2 send an empty response
        // with plugin dummy_fallback_auth and expect an AuthSwitchRequest.
        if (named === 'dummy_fallback_auth') { requestSwitch('mysql_native_password', info, account); return; }
        await verifyAndFinish(info, account, account?.plugin || 'caching_sha2_password', false); return;
      }
      if (account) {
        if (account.plugin === 'mysql_native_password') {
          if (len === 20 || named === 'mysql_native_password') { await verifyAndFinish(info, account, 'mysql_native_password', false); return; }
          if (len === 32) { requestSwitch('mysql_native_password', info, account); return; }
        } else {
          if (len === 32) { await verifyAndFinish(info, account, 'caching_sha2_password', false); return; }
          if (len === 20) { requestSwitch('caching_sha2_password', info, account); return; }
        }
      } else {
        if (len === 32) { await verifyAndFinish(info, null, 'caching_sha2_password', false); return; }
        if (len === 20) { requestSwitch('caching_sha2_password', info, null); return; }
      }
      await verifyAndFinish(info, account, account?.plugin || 'caching_sha2_password', false);
    }
    // Wrap the raw socket server-side in TLS after the client's SSL
    // Connection Request. Sequence counting continues across the upgrade:
    // the login packet inside TLS is seq 2 and server replies start at 3.
    async function upgradeTls() {
      const raw = socket;
      const leftover = session.buffer;
      session.buffer = Buffer.alloc(0);
      if (leftover.length && leftover[0] !== 0x16) {
        emitEv({ event: 'mysql.tls', method: 'CONNECT', path: '/mysql/tls', status: 400, tls: 'failed', result: 'plaintext-after-ssl-request' });
        session.tlsUpgradePending = false;
        protocolClose('tls-plaintext-after-ssl-request');
        return false;
      }
      try { socket.off('data', onSockData); } catch { /* ignore */ }
      try { socket.off('close', cleanup); } catch { /* ignore */ }
      try { socket.off('error', cleanup); } catch { /* ignore */ }
      try { socket.clearTimeout?.(); } catch { /* ignore */ }
      try { raw.pause(); } catch { /* ignore */ }
      sockets.delete(raw);
      shared.active = sockets.size;
      if (leftover.length) { try { raw.unshift(leftover); } catch { /* ignore */ } }
      let tlsSock = null;
      try {
        tlsSock = new TLSSocket(raw, { isServer: true, secureContext, requestCert: false });
        await waitForSecure(tlsSock, tlsHandshakeMs);
      } catch {
        try { tlsSock?.destroy(); } catch { /* ignore */ }
        emitEv({ event: 'mysql.tls', method: 'CONNECT', path: '/mysql/tls', status: 400, tls: 'failed', result: 'handshake-failed' });
        session.tlsUpgradePending = false;
        protocolClose('tls-handshake-failed');
        return false;
      }
      socket = tlsSock;
      session.socket = tlsSock;
      session.tls = true;
      session.tlsUpgradePending = false;
      sockets.add(tlsSock);
      shared.active = sockets.size;
      try { tlsSock.setNoDelay?.(true); } catch { /* ignore */ }
      if (idleMs > 0) { try { tlsSock.setTimeout(idleMs, onIdleTimeout); } catch { /* ignore */ } }
      tlsSock.on('data', onSockData);
      tlsSock.on('close', cleanup);
      tlsSock.on('error', cleanup);
      emitEv({
        event: 'mysql.tls', method: 'CONNECT', path: '/mysql/tls', status: 200,
        tls: true, ssl: true, fingerprint256: tlsMaterial?.fingerprint256 || undefined,
      });
      return true;
    }
    async function handleHandshakeResponse(payload, seq) {
      // SSL Connection Request: exactly 32 bytes (flags/maxpacket/charset/
      // reserved) with CLIENT_SSL, seq 1, before any TLS. A full
      // HandshakeResponse41 is longer and carries the username.
      if (!session.tls && seq === 1 && payload.length === 32 && (payload.readUInt32LE(0) & CLIENT_SSL)) {
        if (!secureContext) { protocolClose('ssl-not-available'); return; }
        await upgradeTls();
        return;
      }
      const expectedSeq = session.tls ? 2 : 1;
      if (seq !== expectedSeq) { protocolClose(`bad-sequence:${seq}`); return; }
      let parsed;
      try { parsed = parseHandshakeResponse(payload); } catch { protocolClose('malformed-handshake'); return; }
      if (!(parsed.flags & CLIENT_PROTOCOL_41)) { protocolClose('protocol-41-required'); return; }
      session.clientFlags = parsed.flags;
      session.charset = parsed.charset;
      session.user = parsed.username;
      session.attrs = parsed.attrs || {};
      session.outSeq = (seq + 1) & 0xff;
      session.firstScramble = parsed.authResponse;
      session.credMark = credMarkOf(parsed.authResponse.toString('hex'));
      const account = api.accounts().get(parsed.username) || null;
      await initialAuth({ scramble: parsed.authResponse, pluginName: parsed.pluginName, db: parsed.db }, account);
    }
    async function handleSwitchResponse(payload, seq) {
      if (seq !== session.expectedSwitchSeq) { protocolClose(`bad-sequence:${seq}`); return; }
      const pending = session.pendingAuth || {};
      const target = pending.target || 'caching_sha2_password';
      const want = target === 'mysql_native_password' ? 20 : 32;
      let scramble = payload;
      if (scramble.length === want + 1 && scramble[scramble.length - 1] === 0) scramble = scramble.subarray(0, want);
      session.outSeq = (seq + 1) & 0xff;
      await verifyAndFinish({ scramble: Buffer.from(scramble), db: pending.db }, pending.account || null, target, true);
    }
    function cmdEvent(action, extra = {}) {
      emitEv({ event: 'mysql.command', method: 'CMD', path: '/mysql/command', status: 200, action, user: censorText(session.user, 80), db: session.db, ...extra });
    }
    function sendClassifyResult(res, more, binary) {
      if (res.kind === 'error') { sendPayload(session, errPacket(res.code, res.state, res.message)); return; }
      if (res.kind === 'ok') { sendPayload(session, okPacket(session, res.affected || 0, res.lastId || 0, more)); return; }
      if (binary) sendBinaryResult(session, res.columns, res.rows);
      else sendTextResult(session, res.columns, res.rows, more);
    }
    async function handleQueryText(text) {
      const multi = Boolean(session.clientFlags & CLIENT_MULTI_STATEMENTS);
      let stmts = multi ? splitStatements(text) : [text];
      stmts = stmts.map((x) => normalizeSql(x)).filter((x) => x.length > 0);
      if (!stmts.length) stmts = [''];
      for (let i = 0; i < stmts.length; i++) {
        if (session.dead || session.closing) return;
        session.queryCount += 1;
        shared.questions += 1;
        if (session.queryCount > maxQueries) { protocolClose('query-limit'); return; }
        const res = classifyStatement(stmts[i], makeEnv(session, []));
        const rowsOut = res.kind === 'result' ? (res.rowsCount ?? res.rows?.length ?? 0) : res.kind === 'ok' ? res.affected : 0;
        emitEv({
          event: 'mysql.query', method: 'QUERY', path: '/mysql/query', status: res.kind === 'error' ? 400 : 200,
          user: censorText(session.user, 80), db: session.db, sql: censorText(stmts[i], 512),
          template: res.template || 'other', rows: rowsOut,
          ...(res.kind === 'error' ? { errorCode: res.code } : {}),
        });
        safeCapture({
          ts: Date.now(), rid: randomUUID(), sid: session.sid, ip: session.peerIp, port: actualPortRef.port,
          conn: threadId, proto: 'mysql', kind: 'query', user: session.user, db: session.db, sql: stmts[i].slice(0, 4096),
        });
        if (res.delayMs) await sleep(Math.min(Math.max(res.delayMs, 0), 5000));
        if (session.dead || session.closing) return;
        const more = i < stmts.length - 1 && res.kind !== 'error';
        sendClassifyResult(res, more, false);
        if (res.kind === 'error') return;
      }
    }
    async function handlePrepare(sqlText) {
      const normalized = normalizeSql(sqlText);
      const numParams = countParams(sqlText);
      let numColumns = 0;
      let previewCols = null;
      if (/^SELECT\b/i.test(normalized)) {
        try {
          const dry = classifyStatement(normalized, makeEnv(session, Array.from({ length: numParams }, () => '')));
          if (dry.kind === 'result') { numColumns = dry.columns.length; previewCols = dry.columns; }
        } catch { /* columns stay 0 */ }
      }
      const id = session.nextStmtId++;
      const stmt = { id, sql: normalized, numParams, numColumns, paramTypes: null, longData: new Map() };
      session.stmts.set(id, stmt);
      cmdEvent('stmt_prepare', { sql: censorText(normalized, 512), stmtId: id, numParams, numColumns });
      safeCapture({
        ts: Date.now(), rid: randomUUID(), sid: session.sid, ip: session.peerIp, port: actualPortRef.port,
        conn: threadId, proto: 'mysql', kind: 'command', action: 'stmt_prepare', user: session.user,
        db: session.db, sql: normalized.slice(0, 4096), stmtId: id,
      });
      const head = Buffer.alloc(12);
      head.writeUInt32LE(id >>> 0, 1);
      head.writeUInt16LE(numColumns, 5);
      head.writeUInt16LE(numParams, 7);
      head.writeUInt16LE(0, 10);
      sendPayload(session, head);
      if (numParams > 0) {
        for (let i = 0; i < numParams; i++) {
          sendPayload(session, colDefPacket({ name: '?', orgName: '', schema: '', table: '', orgTable: '', type: 253, charset: 63, colLen: 0, flags: 0, decimals: 0 }));
        }
        sendPayload(session, eofPacket(session, false));
      }
      if (numColumns > 0 && previewCols) {
        for (const c of previewCols) sendPayload(session, colDefPacket(c));
        sendPayload(session, eofPacket(session, false));
      }
    }
    async function handleExecute(payload) {
      const r = new Reader(payload);
      r.u8();
      const stmtId = r.u32le();
      r.u8();
      r.u32le();
      session.queryCount += 1;
      shared.questions += 1;
      if (session.queryCount > maxQueries) { protocolClose('query-limit'); return; }
      const stmt = session.stmts.get(stmtId);
      if (!stmt) {
        cmdEvent('stmt_execute', { stmtId, status: 400 });
        sendPayload(session, errPacket(1243, 'HY000', stmtUnknownMsg(stmtId)));
        return;
      }
      let params = [];
      try { params = decodeExecuteParams(r, stmt, session); } catch { params = []; }
      let res = classifyStatement(stmt.sql, makeEnv(session, params));
      if (res.kind === 'error' && res.code === 1064) res = { kind: 'ok', affected: 0, lastId: 0, template: 'stmt-complex', rows: 0 };
      const rowsOut = res.kind === 'result' ? (res.rowsCount ?? res.rows?.length ?? 0) : res.kind === 'ok' ? res.affected : 0;
      cmdEvent('stmt_execute', {
        sql: censorText(stmt.sql, 512), stmtId, rows: rowsOut,
        params: params.map((p) => (p === null ? null : censorText(String(p), 64))),
        ...(res.kind === 'error' ? { status: 400, errorCode: res.code } : {}),
      });
      if (res.delayMs) await sleep(Math.min(Math.max(res.delayMs, 0), 5000));
      if (session.dead || session.closing) return;
      sendClassifyResult(res, false, true);
    }
    function handleLongData(payload) {
      if (payload.length < 7) return;
      let stmtId;
      let paramId;
      try {
        stmtId = payload.readUInt32LE(1);
        paramId = payload.readUInt16LE(5);
      } catch { return; }
      const stmt = session.stmts.get(stmtId);
      if (!stmt) return;
      const cur = stmt.longData.get(paramId) || Buffer.alloc(0);
      const room = Math.max(0, 8192 - cur.length);
      const add = payload.subarray(7, 7 + room);
      if (add.length) {
        stmt.longData.set(paramId, Buffer.concat([cur, add]));
        session.longBytes += add.length;
      }
    }
    async function handleCommand(payload, seq) {
      if (payload.length === 0) { protocolClose('empty-command'); return; }
      if (seq !== 0) { protocolClose(`bad-sequence:${seq}`); return; }
      session.outSeq = 1;
      const cmd = payload[0];
      switch (cmd) {
        case 0x01: {
          cmdEvent('quit');
          session.closing = true;
          try { socket.end(() => { try { socket.destroy(); } catch { /* ignore */ } }); }
          catch { try { socket.destroy(); } catch { /* ignore */ } }
          return;
        }
        case 0x0e:
          cmdEvent('ping');
          sendPayload(session, okPacket(session, 0, 0, false));
          return;
        case 0x02: {
          const db = firstNulString(payload.subarray(1));
          cmdEvent('init_db', { db: censorText(db, 80) });
          if (!api.knownDb(db)) {
            sendPayload(session, errPacket(1049, 'HY000', `Unknown database '${db}'`));
            return;
          }
          session.db = db;
          sendPayload(session, okPacket(session, 0, 0, false));
          return;
        }
        case 0x03:
          await handleQueryText(payload.subarray(1).toString('utf8'));
          return;
        case 0x04: {
          const table = firstNulString(payload.subarray(1));
          cmdEvent('field_list', { table: censorText(table, 80) });
          sendPayload(session, errPacket(1235, 'HY000', NOT_SUPPORTED_MSG));
          return;
        }
        case 0x16:
          await handlePrepare(payload.subarray(1).toString('utf8'));
          return;
        case 0x17:
          await handleExecute(payload);
          return;
        case 0x18:
          handleLongData(payload);
          if (session.longBytes > MAX_INBOUND) protocolClose('oversize-input');
          return;
        case 0x19:
          if (payload.length >= 5) session.stmts.delete(payload.readUInt32LE(1));
          return;
        case 0x1a: {
          const id = payload.length >= 5 ? payload.readUInt32LE(1) : -1;
          cmdEvent('stmt_reset', { stmtId: id });
          const st = session.stmts.get(id);
          if (!st) {
            sendPayload(session, errPacket(1243, 'HY000', stmtUnknownMsg(id)));
            return;
          }
          st.longData.clear();
          sendPayload(session, okPacket(session, 0, 0, false));
          return;
        }
        case 0x1c: {
          const id = payload.length >= 5 ? payload.readUInt32LE(1) : -1;
          cmdEvent('stmt_fetch', { stmtId: id });
          sendPayload(session, errPacket(1235, 'HY000', NOT_SUPPORTED_MSG));
          return;
        }
        default:
          cmdEvent('unknown', { cmd });
          sendPayload(session, errPacket(1235, 'HY000', NOT_SUPPORTED_MSG));
          return;
      }
    }
  }

  if (typeof ctx.listen === 'function') {
    try {
      await ctx.listen(server, requestedPort, host);
    } catch (e) {
      if (server.listening) throw e;
      await listenPromise(server, requestedPort, host);
    }
  } else {
    await listenPromise(server, requestedPort, host);
  }
  const boundPort = server.address()?.port ?? requestedPort;
  actualPortRef.port = boundPort;

  async function drainListener() {
    if (inflight.size) await Promise.race([Promise.allSettled([...inflight]), sleep(drainMs)]);
    for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
  }
  function closeListener() {
    if (closePromise) return closePromise;
    closed = true;
    closePromise = (async () => {
      const serverClosed = new Promise((r) => {
        try { server.close(() => r()); } catch { r(); }
      });
      if (inflight.size) await Promise.race([Promise.allSettled([...inflight]), sleep(drainMs)]);
      for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
      await Promise.race([serverClosed, sleep(1000)]);
    })();
    return closePromise;
  }
  void closed;
  const closeFn = () => closeListener();
  closeFn.port = boundPort;
  closeFn.host = host;
  closeFn.close = closeFn;
  closeFn.drain = drainListener;
  closeFn.server = server;
  return closeFn;
}

const mysql = {
  name: 'mysql',
  defaultPort: 3306,
  transport: 'tcp',
  port: (cfg) => resolvePort({}, cfg || {}),
  start,
};
export default mysql;
export { mysql };
