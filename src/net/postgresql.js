// PostgreSQL wire-protocol honeypot listener (v3, passive and deterministic).
// Never connects out, never executes SQL: every answer is a pure function of
// the world secret plus the logged input.
import net from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import {
  createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  createVerify, timingSafeEqual, X509Certificate,
} from 'node:crypto';
import { makeSeed } from '../seed.js';

const SSL_CODE = 80877103, GSS_CODE = 80877104, CANCEL_CODE = 80877102, STARTUP_CODE = 196608;
const MAX_FRAME = 65536, MAX_STARTUP = 16384, MAX_PRESTART = 4, MAX_STATEMENTS = 20;
const MAX_SESSION_STATEMENTS = 500, MAX_PREPARED = 32, MAX_ROWS = 50;
const COMMON_PASSWORDS = ['postgres', 'password', 'admin', 'changeme', '123456', 'secret', 'root'];
const VERSIONS = ['13.18', '14.11', '15.6', '16.4', '17.2'];
const PLATFORMS = [
  'x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit',
  'x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, 64-bit',
  'aarch64-unknown-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit',
  'x86_64-pc-linux-gnu, compiled by gcc (Red Hat 13.2.1-4) 13.2.1, 64-bit',
];
const TIMEZONES = ['UTC', 'UTC', 'Europe/Warsaw', 'Europe/Berlin'];
const REPORT_GUCS = ['server_version', 'server_encoding', 'client_encoding', 'application_name',
  'default_transaction_read_only', 'in_hot_standby', 'integer_datetimes', 'is_superuser',
  'session_authorization', 'DateStyle', 'IntervalStyle', 'TimeZone', 'standard_conforming_strings'];
const SCHEMAS = {
  users: ['id', 'name', 'email', 'created_at'],
  customers: ['id', 'name', 'email', 'created_at'],
  orders: ['id', 'customer_id', 'amount', 'status', 'created_at'],
  products: ['id', 'name', 'price', 'sku'],
  invoices: ['id', 'amount', 'issued_at', 'status'],
  employees: ['id', 'name', 'email', 'department'],
  sessions: ['id', 'user_id', 'token', 'expires_at'],
  audit_log: ['id', 'action', 'actor', 'created_at'],
};
const KNOWN_TABLES = Object.keys(SCHEMAS);
const CATALOG_SOURCES = new Set(['pg_class', 'pg_attribute', 'pg_database', 'pg_roles', 'pg_user', 'pg_settings',
  'pg_namespace', 'pg_tables', 'pg_views', 'pg_indexes', 'pg_type', 'tables', 'columns', 'schemata', 'table_constraints']);
const VERBS = new Set(['select', 'with', 'values', 'table', 'insert', 'update', 'delete', 'merge', 'create', 'drop',
  'alter', 'truncate', 'grant', 'revoke', 'vacuum', 'begin', 'start', 'commit', 'rollback', 'end', 'savepoint',
  'release', 'set', 'reset', 'discard', 'listen', 'checkpoint', 'explain', 'lock', 'analyze', 'reindex', 'cluster',
  'comment', 'call', 'do', 'prepare', 'execute', 'deallocate', 'show', 'refresh', 'security']);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const md5hex = (data) => createHash('md5').update(data).digest('hex');
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
function clientKey(ip) {
  ip = plainIp(ip);
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
class FrameError extends Error { constructor(reason = 'framing-error') { super(reason); this.reason = reason; } }
class Cursor {
  constructor(buf) { this.b = buf; this.i = 0; }
  byte() { if (this.i >= this.b.length) throw new FrameError(); return this.b[this.i++]; }
  i16() { if (this.i + 2 > this.b.length) throw new FrameError(); const v = this.b.readInt16BE(this.i); this.i += 2; return v; }
  i32() { if (this.i + 4 > this.b.length) throw new FrameError(); const v = this.b.readInt32BE(this.i); this.i += 4; return v; }
  cstr() {
    const end = this.b.indexOf(0, this.i);
    if (end < 0) throw new FrameError();
    const s = this.b.toString('utf8', this.i, end); this.i = end + 1; return s;
  }
  bytes(n) {
    if (n < 0 || this.i + n > this.b.length) throw new FrameError();
    const out = this.b.subarray(this.i, this.i + n); this.i += n; return out;
  }
}
const i32buf = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n | 0, 0); return b; };
const i16buf = (n) => { const b = Buffer.alloc(2); b.writeInt16BE(n | 0, 0); return b; };
const cstr = (s) => Buffer.concat([Buffer.from(String(s), 'utf8'), Buffer.from([0])]);
function frame(type, ...parts) {
  const payload = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(String(p), 'utf8'))));
  const head = Buffer.alloc(5); head[0] = type.charCodeAt(0); head.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([head, payload]);
}
const typeLenOf = (oid) => (oid === 23 ? 4 : oid === 16 ? 1 : oid === 20 ? 8 : -1);
function rowDescMsg(cols) {
  return frame('T', i16buf(cols.length), ...cols.flatMap((c) => [
    cstr(c.name), i32buf(c.tableOid || 0), i16buf(0), i32buf(c.oid || 25), i16buf(typeLenOf(c.oid || 25)), i32buf(-1), i16buf(0),
  ]));
}
function dataRowMsg(cells) {
  return frame('D', i16buf(cells.length), ...cells.flatMap((v) => (v === null || v === undefined ? [i32buf(-1)] : [i32buf(Buffer.byteLength(String(v))), String(v).slice(0, 4096)])));
}
const tagMsg = (tag) => frame('C', cstr(tag));
function errorMsg(code, message, severity = 'ERROR', extra = {}) {
  const parts = [];
  for (const [k, v] of [['S', severity], ['V', severity], ['C', code], ['M', message], ['D', extra.detail], ['H', extra.hint], ['P', extra.position]]) {
    if (v !== undefined && v !== null) parts.push(Buffer.from([k.charCodeAt(0)]), cstr(v));
  }
  parts.push(Buffer.from([0]));
  return frame('E', ...parts);
}
const paramStatusMsg = (name, value) => frame('S', cstr(name), cstr(value));
const readyMsg = (status) => frame('Z', Buffer.from([status.charCodeAt(0)]));

// ---------- secret-derived TLS cert (DER X.509, self-contained copy) ----------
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

// ---------- SQL text helpers (matching only; original is logged, never run) ----------
function splitStatements(sql) {
  const out = []; let cur = '', i = 0;
  const dollar = (at) => /^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/.exec(sql.slice(at))?.[0];
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'") {
      let j = i + 1;
      while (j < sql.length) { if (sql[j] === "'") { if (sql[j + 1] === "'") { j += 2; continue; } j++; break; } j++; }
      cur += sql.slice(i, j); i = j; continue;
    }
    if (ch === '"') {
      let j = i + 1;
      while (j < sql.length) { if (sql[j] === '"') { if (sql[j + 1] === '"') { j += 2; continue; } j++; break; } j++; }
      cur += sql.slice(i, j); i = j; continue;
    }
    if (ch === '-' && sql[i + 1] === '-') { let j = sql.indexOf('\n', i); if (j < 0) j = sql.length; cur += sql.slice(i, j); i = j; continue; }
    if (ch === '/' && sql[i + 1] === '*') {
      let j = i + 2, depth = 1;
      while (j < sql.length && depth) { if (sql[j] === '/' && sql[j + 1] === '*') { depth++; j += 2; } else if (sql[j] === '*' && sql[j + 1] === '/') { depth--; j += 2; } else j++; }
      cur += sql.slice(i, j); i = j; continue;
    }
    const tag = ch === '$' ? dollar(i) : null;
    if (tag) {
      const end = sql.indexOf(tag, i + tag.length);
      const j = end < 0 ? sql.length : end + tag.length;
      cur += sql.slice(i, j); i = j; continue;
    }
    if (ch === ';') { cur += ch; out.push(cur); cur = ''; i++; continue; }
    cur += ch; i++;
  }
  if (cur) out.push(cur);
  return out;
}
function stripComments(sql) {
  let out = '', i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'") { let j = i + 1; while (j < sql.length) { if (sql[j] === "'") { if (sql[j + 1] === "'") { j += 2; continue; } j++; break; } j++; } out += sql.slice(i, j); i = j; continue; }
    if (ch === '"') { let j = i + 1; while (j < sql.length) { if (sql[j] === '"') { if (sql[j + 1] === '"') { j += 2; continue; } j++; break; } j++; } out += sql.slice(i, j); i = j; continue; }
    if (ch === '-' && sql[i + 1] === '-') { const j = sql.indexOf('\n', i); out += ' '; i = j < 0 ? sql.length : j; continue; }
    if (ch === '/' && sql[i + 1] === '*') { let j = i + 2, d = 1; while (j < sql.length && d) { if (sql[j] === '/' && sql[j + 1] === '*') { d++; j += 2; } else if (sql[j] === '*' && sql[j + 1] === '/') { d--; j += 2; } else j++; } out += ' '; i = j; continue; }
    out += ch; i++;
  }
  return out;
}
const normalize = (sql) => stripComments(String(sql)).replace(/\s+/g, ' ').trim();
function stripStrings(sql) { return sql.replace(/'(?:[^']|'')*'/g, "''"); }
function splitTopLevel(s, sep = ',') {
  const out = []; let cur = '', depth = 0, i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      while (j < s.length) { if (s[j] === ch) { if (s[j + 1] === ch) { j += 2; continue; } j++; break; } j++; }
      cur += s.slice(i, j); i = j; continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === sep && depth === 0) { out.push(cur); cur = ''; i++; continue; }
    cur += ch; i++;
  }
  out.push(cur);
  return out;
}
function findTopLevelWord(s, word, from = 0) {
  let depth = 0, i = from;
  while (i < s.length) {
    const ch = s[i];
    if (ch === "'" || ch === '"') { let j = i + 1; while (j < s.length) { if (s[j] === ch) { if (s[j + 1] === ch) { j += 2; continue; } j++; break; } j++; } i = j; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (depth === 0 && /[A-Za-z_]/.test(ch)) {
      let j = i; while (j < s.length && /[\w$]/.test(s[j])) j++;
      if (s.slice(i, j).toLowerCase() === word) return i;
      i = j; continue;
    }
    i++;
  }
  return -1;
}
const trimStmt = (s) => s.trim().replace(/;+$/, '').trim();
const unquote = (t) => { t = String(t).trim(); return t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1).replace(/""/g, '"') : t; };
function stripAlias(expr) {
  let e = String(expr).trim();
  e = e.replace(/\s+as\s+(?:"[^"]+"|[A-Za-z_][\w$]*)\s*$/i, '');
  e = e.replace(/\)\s+(?:"[^"]+"|[A-Za-z_][\w$]*)\s*$/, (m) => (/\)\s*$/.test(e.slice(0, e.length - m.length)) ? ')' : m));
  // `expr alias` where expr ends with ) or a reference and a bare trailing name follows.
  const m = /^(.+?)\s+(?:"([^"]+)"|([A-Za-z_][\w$]*))\s*$/.exec(e);
  if (m && (/\)$/.test(m[1].trim()) || /^[\w$.]+\*?$/.test(m[1].trim())) && !/\b(?:from|where|and|or)\b/i.test(m[3] || '')) e = m[1].trim();
  return e.trim();
}
function colNameForExpr(expr) {
  const e = String(expr).trim();
  let m = /\bas\s+(?:"([^"]+)"|([A-Za-z_][\w$]*))\s*$/i.exec(e);
  if (m) return m[1] || m[2];
  const core = stripAlias(e);
  if (/^[\w$]+(?:\.[\w$*]+)+$/.test(core)) return core.split('.').pop();
  if (/^[\w$*]+$/.test(core)) return core;
  m = /^([A-Za-z_][\w$]*)\s*\(/.exec(core);
  if (m) return m[1].toLowerCase();
  if (/^case\b/i.test(core)) return 'case';
  if (/^'(?:[^']|'')*'$/.test(core) || /^-?\d/.test(core)) return '?column?';
  m = /([A-Za-z_][\w$]*)\s*$/.exec(core);
  return m ? m[1] : '?column?';
}
const maxParam = (sql) => { let mx = 0; for (const m of stripStrings(sql).matchAll(/\$(\d+)/g)) mx = Math.max(mx, +m[1]); return mx; };
function formatTs(date, tz, dateOnly = false) {
  try {
    const parts = new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(date);
    const g = (t) => parts.find((p) => p.type === t)?.value || '00';
    const d = `${g('year')}-${g('month')}-${g('day')}`;
    return dateOnly ? d : `${d} ${g('hour')}:${g('minute')}:${g('second')}`;
  } catch { return date.toISOString().slice(0, dateOnly ? 10 : 19).replace('T', ' '); }
}

// ---------- world identity (derived once at start) ----------
function buildGucDefs(id) {
  const D = (name, value, extra = {}) => ({ name, lower: name.toLowerCase(), value, def: value, unit: '', category: 'Client Connection Defaults', short_desc: name, context: 'user', vartype: 'string', source: 'default', ...extra });
  return [
    D('server_version', id.serverVersion, { category: 'Version and Platform', short_desc: 'Server version', context: 'postmaster' }),
    D('server_version_num', String(id.versionNum), { category: 'Version and Platform', short_desc: 'Server version number', context: 'postmaster', vartype: 'integer' }),
    D('server_encoding', 'UTF8', { category: 'Client Connection Defaults' }),
    D('client_encoding', 'UTF8'),
    D('application_name', ''),
    D('default_transaction_read_only', 'off', { vartype: 'bool' }),
    D('default_transaction_isolation', 'read committed'),
    D('in_hot_standby', 'off', { vartype: 'bool', context: 'postmaster' }),
    D('integer_datetimes', 'on', { vartype: 'bool' }),
    D('is_superuser', 'off', { vartype: 'bool' }),
    D('session_authorization', ''),
    D('DateStyle', 'ISO, MDY'),
    D('IntervalStyle', 'postgres'),
    D('TimeZone', id.timeZone),
    D('standard_conforming_strings', 'on', { vartype: 'bool' }),
    D('search_path', '"$user", public'),
    D('port', '5432', { vartype: 'integer', context: 'postmaster', unit: '' }),
    D('max_connections', String(id.maxConnections), { vartype: 'integer', context: 'postmaster' }),
    D('shared_buffers', id.sharedBuffers, { category: 'Resource Usage / Memory', context: 'postmaster' }),
    D('work_mem', '4MB', { category: 'Resource Usage / Memory', unit: 'kB' }),
    D('statement_timeout', '0', { unit: 'ms' }),
    D('lock_timeout', '0', { unit: 'ms' }),
    D('client_min_messages', 'notice'),
    D('extra_float_digits', '1', { vartype: 'integer' }),
    D('row_security', 'on', { vartype: 'bool' }),
    D('role', 'none'),
  ];
}
const GUC_ALIASES = { transaction_isolation: 'default_transaction_isolation' };
function buildIdentity(W, overrides) {
  const seed = W;
  const serverVersion = overrides.serverVersion || seed.pick(VERSIONS, 'pg', 'version');
  const [maj, min] = String(serverVersion).split('.').map(Number);
  const systemName = (i) => {
    let v = null;
    try { v = W._system?.('db', i); } catch { v = null; }
    if (!v) v = seed.pick(['app', 'shop', 'core', 'billing', 'metrics', 'ops'], 'pg', 'db-name', i);
    return String(v).toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 63) || `app${i}`;
  };
  const databases = [...new Set(['postgres', 'template1', systemName(0), systemName(1)])];
  const loginFor = (i) => {
    try { const p = W._person?.(seed.int(9000, 'pg', 'catalog-person', i)); if (p?.login) return String(p.login); } catch { /* fallback below */ }
    return ['admin', 'app', 'operator', 'backup'][i % 4];
  };
  const users = [...new Set(['postgres', loginFor(0), loginFor(1), loginFor(2), loginFor(3)])].slice(0, 5);
  const want = 6 + seed.int(5, 'pg', 'table-count');
  const start = seed.int(KNOWN_TABLES.length, 'pg', 'table-start');
  const tables = [];
  for (let k = 0; tables.length < Math.max(4, want - 2) && k < KNOWN_TABLES.length * 2; k++) tables.push(KNOWN_TABLES[(start + k) % KNOWN_TABLES.length]);
  tables.push(`${systemName(2)}_events`, `${systemName(3)}_events`);
  const tableOids = new Map(); const used = new Set();
  for (const t of [...new Set(tables)]) {
    let oid = 16384 + seed.int(100000, 'pg', 'table-oid', t);
    while (used.has(oid)) oid++;
    used.add(oid); tableOids.set(t, oid);
  }
  const authMethod = ['md5', 'cleartext'].includes(overrides.authMethod) ? overrides.authMethod : seed.pick(['md5', 'md5', 'cleartext'], 'pg', 'auth-method');
  const platform = overrides.platform || seed.pick(PLATFORMS, 'pg', 'platform');
  const id = {
    serverVersion, versionNum: (maj || 0) * 10000 + (min || 0),
    versionString: `PostgreSQL ${serverVersion} on ${platform}`,
    authMethod, timeZone: overrides.timeZone || seed.pick(TIMEZONES, 'pg', 'tz'),
    pidBase: 1000 + seed.int(60000, 'pg', 'pid-base'),
    databases, users, tables: [...tableOids.keys()], tableOids,
    maxConnections: seed.pick([50, 100, 200], 'pg', 'max-connections'),
    sharedBuffers: seed.pick(['128MB', '256MB'], 'pg', 'shared-buffers'),
    startedAt: new Date(),
  };
  id.gucDefs = buildGucDefs(id);
  id.gucByLower = new Map(id.gucDefs.map((d) => [d.lower, d]));
  return id;
}
function fakeOidFor(id, W, table) {
  if (id.tableOids.has(table)) return id.tableOids.get(table);
  return 16384 + W.int(100000, 'pg', 'table-oid', table);
}
function initSessionGucs(id, startup) {
  const map = new Map(id.gucDefs.map((d) => [d.lower, { def: d, value: d.def }]));
  const set = (name, value) => { const e = map.get(String(name).toLowerCase()); if (e && value !== undefined && value !== '') e.value = String(value).slice(0, 200); };
  set('client_encoding', startup.client_encoding);
  set('application_name', startup.application_name || startup.fallback_application_name);
  set('session_authorization', startup.user);
  set('role', 'none');
  const ds = startup.DateStyle || startup.datestyle;
  if (ds) set('DateStyle', String(ds).includes(',') ? String(ds).trim() : `${String(ds).trim()}, MDY`);
  set('TimeZone', startup.TimeZone || startup.timezone);
  return map;
}
function gucValue(session, name) {
  const lower = String(name).toLowerCase();
  const target = GUC_ALIASES[lower] || lower;
  const e = session.gucs.get(target);
  return e ? e.value : null;
}
function gucKnown(session, name) {
  const lower = String(name).toLowerCase();
  return session.gucs.has(lower) || session.gucs.has(GUC_ALIASES[lower] || lower);
}

// ---------- query classifier ----------
function createClassifier(W, id) {
  const seed = W;
  const oidForFunc = (name) => ({ version: 25, current_database: 19, current_user: 19, session_user: 19, current_role: 19, current_schema: 19, current_setting: 25, now: 1114, pg_backend_pid: 23, count: 20, pg_sleep: 2278, pg_is_in_recovery: 16, current_date: 1082, transaction_timestamp: 1114, statement_timestamp: 1114, clock_timestamp: 1114 }[name] || 25);
  const nowTextFor = (session, dateOnly = false) => formatTs(session.startDate || id.startedAt, gucValue(session, 'TimeZone') || id.timeZone, dateOnly);
  function cellFor(col, table, idx, session) {
    const c = String(col || '').toLowerCase(), db = session.database || '';
    const key = ['pg', 'cell', db, table || '', c, idx];
    if (c === 'count') return String(1 + seed.int(1000, 'pg', 'count', db, table || '', idx));
    if (c === 'id' || c.endsWith('_id')) return String(1 + seed.int(90000, ...key));
    if (/(^|_)(at|date|time)$|created|updated|expires|issued/.test(c)) {
      let iso = null;
      try { iso = W._date?.(1 + seed.int(900, 'pg', 'cell-date', db, table || '', c, idx), 'pg', 'date', db, table || '', c, idx); } catch { iso = null; }
      if (!iso) iso = new Date(Date.now() - seed.int(86400000, ...key)).toISOString();
      return String(iso).replace('T', ' ').replace(/Z$/, '').replace(/\.000$/, '').replace(/\.\d+$/, '');
    }
    if (c === 'email') { const p = safePerson(W, seed.int(9000, 'pg', 'person', db, table || '', c, idx)); return p.email; }
    if (c === 'name' || c.endsWith('_name')) return safePerson(W, seed.int(9000, 'pg', 'person', db, table || '', idx)).name;
    if (c === 'username' || c === 'login' || c === 'user' || c.endsWith('_user')) return safePerson(W, seed.int(9000, 'pg', 'person', db, table || '', idx)).login;
    if (/amount|price|total|cost|balance/.test(c)) return (seed.int(1000000, ...key) / 100).toFixed(2);
    if (c === 'status' || c === 'state') return seed.pick(['active', 'pending', 'completed', 'open'], 'pg', 'status', db, table || '', idx);
    if (c === 'department' || c === 'team') return seed.pick(['operations', 'sales', 'support', 'finance', 'engineering'], 'pg', 'dept', db, table || '', idx);
    if (/sku|token|code|secret/.test(c)) return seed.hex(12, ...key);
    if (c.startsWith('is_') || c.startsWith('has_')) return seed.chance(0.5, 'pg', 'bool', db, table || '', c, idx) ? 't' : 'f';
    return seed.pick(['alpha', 'beta', 'gamma', 'delta', 'omega', 'record'], 'pg', 'word', db, table || '', c, idx);
  }
  function safePerson(W, n) {
    try { const p = W._person?.(n); if (p?.login) return { name: p.name || 'Alex Novak', login: p.login, email: p.email || `${p.login}@example.invalid` }; } catch { /* below */ }
    return { name: 'Alex Novak', login: `anovak${n % 100}`, email: `alex.novak${n % 100}@example.invalid` };
  }
  function exprCore(expr) { return stripAlias(expr).trim().replace(/\s*::\s*[A-Za-z_][\w]*(?:\[\])?\s*$/, ''); }
  function cellForExpr(expr, col, table, idx, session, params) {
    const core = exprCore(expr);
    const pm = /^\$(\d+)$/.exec(core);
    if (pm) { const v = params?.[+pm[1] - 1]; return v === undefined ? '' : v; }
    const sm = /^'((?:[^']|'')*)'$/.exec(core);
    if (sm) return sm[1].replace(/''/g, "'");
    if (/^-?\d+$/.test(core)) return core;
    if (/^null$/i.test(core)) return null;
    if (/^current_catalog$/i.test(core)) return session.database;
    if (/^(current_user|session_user|current_role)$/i.test(core)) return session.user;
    const fm = /^([A-Za-z_][\w]*)\s*\(/.exec(core);
    if (fm) {
      const fn = fm[1].toLowerCase();
      if (fn === 'version') return id.versionString;
      if (fn === 'current_database') return session.database;
      if (['current_user', 'session_user', 'current_role'].includes(fn)) return session.user;
      if (fn === 'current_schema') return 'public';
      if (fn === 'pg_backend_pid') return String(session.pid);
      if (fn === 'pg_is_in_recovery') return 'f';
      if (fn === 'count') return cellFor('count', table, idx, session);
      if (fn === 'now' || fn.endsWith('_timestamp')) return nowTextFor(session);
      if (fn === 'current_date') return nowTextFor(session, true);
    }
    return cellFor(col, table, idx, session);
  }
  function inferOid(expr, col) {
    const core = exprCore(expr);
    if (/^-?\d+$/.test(core)) return 23;
    if (/^'(?:[^']|'')*'$/.test(core) || /^\$\d+$/.test(core)) return 25;
    if (/^(current_user|session_user|current_role|current_catalog|current_schema)$/i.test(core)) return 19;
    const fm = /^([A-Za-z_][\w]*)\s*\(/.exec(core);
    if (fm) return oidForFunc(fm[1].toLowerCase());
    return 25;
  }
  function parseSelectList(norm) {
    let rest = norm.replace(/^select\s+/i, '');
    rest = rest.replace(/^(distinct|all)\s+/i, '');
    const fromAt = findTopLevelWord(rest, 'from');
    return fromAt < 0 ? rest.trim() : rest.slice(0, fromAt).trim();
  }
  function columnsForSelectList(listStr, tableOid) {
    if (listStr.trim() === '*') return null; // caller expands
    return splitTopLevel(listStr).filter((e) => e.trim()).map((e) => ({ name: colNameForExpr(e), oid: inferOid(e), tableOid: tableOid || 0, expr: e.trim() }));
  }
  function limitOf(norm, params) {
    const m = /\blimit\s+(\d+|\$\d+|all)\b/i.exec(norm);
    if (!m || m[1].toLowerCase() === 'all') return null;
    if (m[1][0] === '$') { const v = params?.[+m[1].slice(1) - 1]; const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; }
    return parseInt(m[1], 10);
  }
  function catalogCell(col, idx, source, session, rowNames) {
    const c = String(col).toLowerCase();
    if (c === 'count') return String(rowNames.length);
    if (c.endsWith('datname') || c === 'datname') return id.databases[idx % id.databases.length];
    if (c === 'schema' || c === 'nspname' || c === 'schemaname' || c === 'table_schema') return 'public';
    if (c === 'oid' || c.endsWith('_oid') || c === 'relfilenode') return String(fakeOidFor(id, seed, rowNames[idx % rowNames.length] || 'users') + idx);
    if (c === 'relkind' || c === 'type') return c === 'relkind' ? 'r' : 'table';
    if (c === 'owner' || c === 'tableowner' || c === 'rolowner' || c.endsWith('owner')) return session.user || 'postgres';
    if (c === 'rolname' || c === 'usename' || c === 'role') return id.users[idx % id.users.length];
    if (c === 'name' || c === 'relname' || c === 'tablename' || c === 'table_name') return rowNames[idx % rowNames.length] || '';
    if (/\bname\b/.test(c) || c.endsWith('name')) return rowNames[idx % rowNames.length] || '';
    if (c === 'size' || c.endsWith('size')) return '';
    if (c === 'haspassword' || c.endsWith('password')) return 't';
    if (c === 'usesuper' || c === 'rolsuper' || c.endsWith('super')) return 'f';
    if (/has|is|can/.test(c)) return 'f';
    return '';
  }
  function classify(rawSql, params, session, opts = {}) {
    const describe = !!opts.describe;
    const norm = trimStmt(normalize(rawSql));
    const lower = norm.toLowerCase();
    const err = (code, message, classification = 'error', dangerous = false, position = undefined) => ({ kind: 'error', error: { code, message, ...(position !== undefined && position !== null ? { position: String(position) } : {}) }, classification, dangerous, columns: [], rows: [], tag: '' });
    const rowsRes = (columns, rows, tag, classification) => ({ kind: 'rows', columns, rows, tag, classification });
    const tagRes = (tag, classification = 'tag') => ({ kind: 'tag', columns: [], rows: [], tag, classification });
    if (!norm || norm === ';') return { kind: 'empty', columns: [], rows: [], tag: '', classification: 'empty' };
    // Dangerous: never executed, answered as a non-superuser would be.
    if (/^copy\b/.test(lower) || /\bto\s+program\b/.test(lower) || /\bcreate\s+(?:or\s+replace\s+)?extension\b/.test(lower))
      return err('0A000', 'feature not supported', 'dangerous', true);
    if (/\b(pg_read_file|pg_read_binary_file|pg_ls_dir|pg_logdir_ls|dblink|lo_import|lo_export)\s*\(/.test(lower))
      return err('42501', 'permission denied', 'dangerous', true);
    if (/^\s*grant\b.*\bto\s+program\b/.test(lower)) return err('42501', 'permission denied', 'dangerous', true);
    // Single-expression function forms.
    let m;
    if ((m = /^select\s+version\s*\(\s*\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 25 }], [[id.versionString]], 'SELECT 1', 'version');
    if ((m = /^select\s+(current_database)\s*\(\s*\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 19 }], [[session.database]], 'SELECT 1', 'function');
    if ((m = /^select\s+(current_user|session_user|current_role|current_schema)\s*\(\s*\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm))) {
      const fn = m[1].toLowerCase();
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 19 }], [[fn === 'current_schema' ? 'public' : session.user]], 'SELECT 1', 'function');
    }
    if ((m = /^select\s+(pg_backend_pid|pg_is_in_recovery)\s*\(\s*\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm))) {
      const fn = m[1].toLowerCase();
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: oidForFunc(fn) }], [[fn === 'pg_backend_pid' ? String(session.pid) : 'f']], 'SELECT 1', 'function');
    }
    if ((m = /^select\s+(current_user|session_user|current_role|current_catalog)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm))) {
      const fn = m[1].toLowerCase();
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 19 }], [[fn === 'current_catalog' ? session.database : session.user]], 'SELECT 1', 'function');
    }
    if ((m = /^select\s+(now|transaction_timestamp|statement_timestamp|clock_timestamp)\s*\(\s*\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 1114 }], [[nowTextFor(session)]], 'SELECT 1', 'function');
    if ((m = /^select\s+(current_date)\s*(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 1082 }], [[nowTextFor(session, true)]], 'SELECT 1', 'function');
    if ((m = /^select\s+current_setting\s*\(\s*(?:'((?:[^']|'')*)'|\$(\d+))\s*(?:,\s*[^)]*)?\)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm))) {
      const name = m[1] !== undefined ? m[1].replace(/''/g, "'") : String(params?.[+m[2] - 1] ?? '');
      const v = gucValue(session, name);
      if (v === null) return err('42704', `unrecognized configuration parameter "${name}"`, 'guc');
      return rowsRes([{ name: 'current_setting', oid: 25 }], [[v]], 'SELECT 1', 'guc');
    }
    if ((m = /^select\s+pg_sleep\s*\(\s*(\d+(?:\.\d+)?|\$\d+)\s*\)/i.exec(norm))) {
      let secs = m[1][0] === '$' ? parseFloat(params?.[+m[1].slice(1) - 1]) : parseFloat(m[1]);
      if (!Number.isFinite(secs) || secs < 0) secs = 0;
      const r = rowsRes([{ name: 'pg_sleep', oid: 2278 }], [['']], 'SELECT 1', 'pg_sleep');
      r.sleepMs = Math.min(Math.round(secs * 1000), 5000);
      return r;
    }
    if ((m = /^select\s+(-?\d+)(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 23 }], [[m[1]]], 'SELECT 1', 'literal');
    if ((m = /^select\s+'((?:[^']|'')*)'(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm)))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 25 }], [[m[1].replace(/''/g, "'")]], 'SELECT 1', 'literal');
    if ((m = /^select\s+\$(\d+)(?:\s*::\s*[A-Za-z_][\w]*(?:\[\])?)?(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.exec(norm))) {
      const v = params?.[+m[1] - 1];
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 25 }], [[v === undefined ? '' : v]], 'SELECT 1', 'literal');
    }
    if (/^select\s+null(?:\s+(?:as\s+)?(?:"[^"]+"|[A-Za-z_][\w$]*))?$/i.test(norm))
      return rowsRes([{ name: colNameForExpr(norm.slice(6)), oid: 25 }], [[null]], 'SELECT 1', 'literal');
    // SHOW
    if ((m = /^show\s+(.+)$/i.exec(norm))) {
      const what = m[1].trim();
      if (/^all$/i.test(what)) {
        const cols = ['name', 'setting', 'unit', 'category', 'short_desc', 'context', 'vartype', 'source'].map((name) => ({ name, oid: 25 }));
        const rows = [];
        for (const d of id.gucDefs) {
          const e = session.gucs.get(d.lower);
          rows.push([d.name, gucValue(session, d.name) ?? d.def, d.unit, d.category, d.short_desc, d.context, d.vartype, 'default']);
        }
        return rowsRes(cols, rows, 'SHOW', 'guc');
      }
      const name = unquote(what.split(/\s+/)[0]);
      const v = gucValue(session, name);
      if (v === null) return err('42704', `unrecognized configuration parameter "${name}"`, 'guc');
      return rowsRes([{ name, oid: 25 }], [[v]], 'SHOW', 'guc');
    }
    const lead = (/^([A-Za-z_]+)/.exec(lower)?.[1] || '');
    // Catalog emulator (psql \d, \l, \dt arrive as pg_catalog queries).
    const catFrom = /\bfrom\s+(?:(?:pg_catalog|information_schema)\s*\.\s*)?"?([A-Za-z_][\w]*)"?/i.exec(norm);
    const isInfo = /information_schema/i.test(norm);
    if (catFrom && (CATALOG_SOURCES.has(catFrom[1].toLowerCase()) || isInfo)) {
      const source = catFrom[1].toLowerCase();
      let rowNames;
      if (source === 'pg_database') rowNames = [...id.databases];
      else if (source === 'pg_roles' || source === 'pg_user') rowNames = [...id.users];
      else if (source === 'pg_settings') rowNames = id.gucDefs.map((d) => d.name);
      else if (source === 'pg_namespace' || source === 'schemata') rowNames = ['pg_catalog', 'public', 'information_schema'];
      else if (source === 'pg_attribute') rowNames = id.tables.flatMap((t) => [t, t, t]);
      else if (source === 'columns') rowNames = id.tables.flatMap((t) => [t, t, t]);
      else rowNames = [...id.tables];
      const only = /(?:relname|tablename|table_name|datname|rolname)\s*=\s*'((?:[^']|'')*)'/i.exec(norm);
      if (only) {
        const wantName = only[1].replace(/''/g, "'");
        if (!rowNames.includes(wantName)) rowNames = [];
        else if (source !== 'pg_attribute' && source !== 'columns') rowNames = [wantName];
      }
      const listStr = parseSelectList(norm);
      let cols;
      if (listStr.trim() === '*') {
        const names = source === 'pg_settings' ? ['name', 'setting', 'unit', 'category', 'short_desc', 'context', 'vartype', 'source']
          : source === 'pg_database' ? ['datname', 'oid']
          : source === 'pg_roles' || source === 'pg_user' ? ['rolname', 'rolsuper']
          : ['nspname', 'relname'];
        cols = names.map((name) => ({ name, oid: 25 }));
      } else {
        cols = splitTopLevel(listStr).filter((e) => e.trim()).map((e) => ({ name: colNameForExpr(e), oid: inferOid(e, colNameForExpr(e)), expr: e.trim() }));
      }
      const lim = limitOf(norm, params);
      const n = Math.min(lim === null ? rowNames.length : lim, MAX_ROWS);
      const rows = [];
      for (let i = 0; i < n; i++) {
        rows.push(cols.map((c) => {
          if (source === 'pg_settings') {
            const d = id.gucDefs.find((x) => x.name.toLowerCase() === String(rowNames[i]).toLowerCase());
            const vals = { name: d?.name, setting: gucValue(session, rowNames[i]), unit: d?.unit, category: d?.category, short_desc: d?.short_desc, context: d?.context, vartype: d?.vartype, source: 'default' };
            return vals[c.name.toLowerCase()] ?? '';
          }
          if (c.name.toLowerCase() === 'count') return String(rowNames.length);
          return catalogCell(c.name, i, source, session, rowNames);
        }));
      }
      return rowsRes(cols.map(({ expr, ...c }) => c), rows, `SELECT ${rows.length}`, 'catalog');
    }
    //VALUES
    if (/^values\b/i.test(norm)) {
      const tuples = [...norm.matchAll(/\(([^()]*)\)/g)].map((x) => splitTopLevel(x[1]).map((v) => v.trim()));
      const width = tuples[0]?.length || 1;
      const cols = Array.from({ length: width }, (_, i) => ({ name: `column${i + 1}`, oid: 25 }));
      const rows = tuples.slice(0, MAX_ROWS).map((t, ri) => t.map((v, ci) => cellForExpr(v, cols[ci].name, '', ri, session, params)));
      return rowsRes(cols, rows, `SELECT ${rows.length}`, 'values');
    }
    // SELECT / WITH / TABLE
    if (/^(select|with|table)\b/i.test(norm)) {
      let table = null, tableOid = 0;
      const tm = /^table\s+(?:only\s+)?(?:"?([A-Za-z_][\w]*)"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm);
      const fm = /\bfrom\s+(?:only\s+)?(?:"?([A-Za-z_][\w]*)"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm);
      const tname = (tm?.[2] || fm?.[2] || '').toLowerCase();
      const known = id.tables.includes(tname) || SCHEMAS[tname];
      if (tname) { table = tname; tableOid = known ? fakeOidFor(id, seed, tname) : 0; }
      if (tname && !known && tname !== 'lateral') {
        const at = norm.toLowerCase().indexOf(tname, (tm || fm).index);
        const afterName = at >= 0 ? norm.slice(at + tname.length).trimStart() : '';
        if (!afterName.startsWith('(')) {
          return err('42P01', `relation "${tname}" does not exist`, 'error', false, at >= 0 ? at + 1 : undefined);
        }
      }
      let cols;
      if (tm) {
        const names = SCHEMAS[tname] || ['id', 'name', 'created_at'];
        cols = names.map((name) => ({ name, oid: 25, tableOid, expr: name }));
      } else {
        const listStr = parseSelectList(norm);
        if (listStr.trim() === '*') {
          const names = SCHEMAS[tname] || ['id', 'name', 'created_at'];
          cols = names.map((name) => ({ name, oid: 25, tableOid, expr: name }));
        } else {
          cols = columnsForSelectList(listStr, tableOid) || [];
          if (!cols.length) cols = [{ name: '?column?', oid: 25, expr: listStr }];
        }
      }
      let count;
      const lim = limitOf(norm, params);
      if (/count\s*\(/i.test(norm)) count = 1;
      else if (table && known) count = 1 + seed.int(4, 'pg', 'rowcount', session.database, table, lower);
      else count = 1;
      if (lim !== null) count = lim;
      count = Math.max(0, Math.min(count, MAX_ROWS));
      const rows = [];
      for (let i = 0; i < count; i++) rows.push(cols.map((c) => cellForExpr(c.expr || c.name, c.name, table || '', i, session, params)));
      return rowsRes(cols.map(({ expr, ...c }) => c), rows, `SELECT ${rows.length}`, 'select');
    }
    // DML
    if ((m = /^insert\s+into\s+(?:only\s+)?(?:"?[A-Za-z_][\w]*"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm))) {
      const n = 1 + seed.int(3, 'pg', 'insert', session.database, m[1].toLowerCase(), lower);
      return tagRes(`INSERT 0 ${n}`, 'dml');
    }
    if ((m = /^update\s+(?:only\s+)?(?:"?[A-Za-z_][\w]*"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm)))
      return tagRes(`UPDATE ${seed.int(6, 'pg', 'update', session.database, m[1].toLowerCase(), lower)}`, 'dml');
    if ((m = /^delete\s+from\s+(?:only\s+)?(?:"?[A-Za-z_][\w]*"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm)))
      return tagRes(`DELETE ${seed.int(6, 'pg', 'delete', session.database, m[1].toLowerCase(), lower)}`, 'dml');
    if (/^merge\b/i.test(norm)) return tagRes(`MERGE ${seed.int(6, 'pg', 'merge', session.database, lower)}`, 'dml');
    // Transactions (mutate session unless describing)
    if (/^(begin\b|start\s+transaction\b)/i.test(norm)) { if (!describe) session.txn = 'T'; return tagRes('BEGIN', 'txn'); }
    if (/^(commit|end)\b/i.test(norm)) {
      if (!describe) session.txn = 'I'; return tagRes('COMMIT', 'txn');
    }
    if (/^rollback\b(?!.*\bto\b)/i.test(norm)) { if (!describe) session.txn = 'I'; return tagRes('ROLLBACK', 'txn'); }
    if (/^rollback\s+to\b/i.test(norm)) return tagRes('ROLLBACK', 'txn');
    if (/^savepoint\b/i.test(norm)) {
      if (session.txn === 'I') return err('25001', 'SAVEPOINT can only be used in transaction blocks', 'txn');
      return tagRes('SAVEPOINT', 'txn');
    }
    if (/^release\b/i.test(norm)) {
      if (session.txn === 'I') return err('25001', 'RELEASE SAVEPOINT can only be used in transaction blocks', 'txn');
      return tagRes('RELEASE', 'txn');
    }
    // SET / RESET / DISCARD
    if (/^set\b/i.test(norm)) {
      const body = norm.replace(/^set\s+/i, '').replace(/^(session|local)\s+/i, '');
      let sm = /^time\s+zone\s+(.+)$/i.exec(body);
      let name, value;
      if (sm) { name = 'TimeZone'; value = sm[1]; }
      else {
        sm = /^(?:"([^"]+)"|([A-Za-z_][\w$]*(?:\.[\w$]+)?))\s*(?:=|\bto\b\s*|\s+)(.*)$/i.exec(body);
        if (!sm) return err('42601', 'syntax error', 'guc');
        name = sm[1] || sm[2]; value = sm[3] ?? '';
      }
      value = String(value).trim().replace(/;+$/, '').trim();
      if (/^default$/i.test(value)) {
        const target = (GUC_ALIASES[name.toLowerCase()] || name.toLowerCase());
        const e = session.gucs.get(target);
        if (!e && !name.includes('.')) return err('42704', `unrecognized configuration parameter "${name}"`, 'guc');
        if (e && !describe) e.value = e.def;
        const r = tagRes('SET', 'guc');
        if (e && REPORT_GUCS.some((x) => x.toLowerCase() === e.def.lower)) r.paramStatus = [{ name: e.def.name, value: e.value }];
        return r;
      }
      if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) value = value.slice(1, -1).replace(/''/g, "'");
      const dotted = name.includes('.');
      const target = (GUC_ALIASES[name.toLowerCase()] || name.toLowerCase());
      const e = session.gucs.get(target);
      if (!dotted && !e) return err('42704', `unrecognized configuration parameter "${name}"`, 'guc');
      if (e && !describe) e.value = value.slice(0, 200);
      if (dotted && !describe) session.gucs.set(name.toLowerCase(), { def: { name, lower: name.toLowerCase(), value, def: value, unit: '', category: 'Customized Options', short_desc: 'custom', context: 'user', vartype: 'string', source: 'default' }, value });
      const r = tagRes('SET', 'guc');
      if (e && REPORT_GUCS.some((x) => x.toLowerCase() === e.def.lower)) r.paramStatus = [{ name: e.def.name, value }];
      return r;
    }
    if (/^reset\b/i.test(norm)) {
      const what = norm.replace(/^reset\s+/i, '').trim();
      const r = tagRes('RESET', 'guc'); r.paramStatus = [];
      if (/^all$/i.test(what)) {
        if (!describe) { for (const e of session.gucs.values()) e.value = e.def.def; }
        r.paramStatus = REPORT_GUCS.map((n) => ({ name: n, value: gucValue(session, n) ?? '' }));
        return r;
      }
      const name = unquote(what.split(/\s+/)[0]);
      const target = (GUC_ALIASES[name.toLowerCase()] || name.toLowerCase());
      const e = session.gucs.get(target);
      if (!name.includes('.') && !e) return err('42704', `unrecognized configuration parameter "${name}"`, 'guc');
      if (e && !describe) e.value = e.def.def;
      if (e && REPORT_GUCS.some((x) => x.toLowerCase() === e.def.lower)) r.paramStatus = [{ name: e.def.name, value: e.def.def }];
      return r;
    }
    if (/^discard\b/i.test(norm)) {
      if (!describe) { for (const e of session.gucs.values()) e.value = e.def.def; session.statements?.clear(); session.portals?.clear(); }
      const r = tagRes('DISCARD ALL', 'guc');
      r.paramStatus = REPORT_GUCS.map((n) => ({ name: n, value: gucValue(session, n) ?? '' }));
      return r;
    }
    // DDL / admin tag-only (always succeeds in v1)
    if ((m = /^create\s+(?:or\s+replace\s+)?([A-Za-z_]+)/i.exec(norm))) return tagRes(`CREATE ${m[1].toUpperCase()}`, 'ddl');
    if ((m = /^drop\s+([A-Za-z_]+)/i.exec(norm))) return tagRes(`DROP ${m[1].toUpperCase()}`, 'ddl');
    if ((m = /^alter\s+([A-Za-z_]+)/i.exec(norm))) return tagRes(`ALTER ${m[1].toUpperCase()}`, 'ddl');
    if (/^truncate\b/i.test(norm)) return tagRes(/\btable\b/i.test(norm) ? 'TRUNCATE TABLE' : 'TRUNCATE TABLE', 'ddl');
    if (/^(grant|revoke)\b/i.test(norm)) return tagRes(lead.toUpperCase(), 'ddl');
    if (/^vacuum\b/i.test(norm)) return tagRes(/analyze/i.test(norm) ? 'VACUUM' : 'VACUUM', 'ddl');
    if (/^(analyze|reindex|cluster|refresh)\b/i.test(norm)) {
      const second = (/^[A-Za-z_]+\s+([A-Za-z_]+)/.exec(norm)?.[1] || '').toUpperCase();
      return tagRes(second && !/^(table|index|materialized)$/i.test(second) ? lead.toUpperCase() : `${lead.toUpperCase()}${second ? ' ' + second : ''}`, 'ddl');
    }
    if (/^comment\s+on\b/i.test(norm)) return tagRes('COMMENT', 'ddl');
    if (/^lock\b/i.test(norm)) return tagRes(/\btable\b/i.test(norm) ? 'LOCK TABLE' : 'LOCK', 'tag');
    if (/^listen\b/i.test(norm)) return tagRes('LISTEN', 'tag');
    if (/^checkpoint\b/i.test(norm)) return tagRes('CHECKPOINT', 'tag');
    if (/^explain\b/i.test(norm)) {
      const tm = /\b(?:from|on|table)\s+(?:only\s+)?(?:"?[A-Za-z_][\w]*"?\.)?"?([A-Za-z_][\w]*)"?/i.exec(norm);
      const on = tm?.[1]?.toLowerCase() || 'users';
      const cols = [{ name: 'QUERY PLAN', oid: 25 }];
      const rows = [[`Seq Scan on ${on}  (cost=0.00..35.50 rows=2550 width=64)`]];
      if (/analyze/i.test(norm)) rows.push(['Planning Time: 0.120 ms']);
      const r = rowsRes(cols, rows, `SELECT ${rows.length}`, 'explain');
      return r;
    }
    if (/^(call|do|prepare|deallocate)\b/i.test(norm)) return tagRes(lead.toUpperCase(), 'tag');
    if (/^execute\b/i.test(norm)) return rowsRes([{ name: '?column?', oid: 25 }], [], 'SELECT 0', 'tag');
    if (/^security\b/i.test(norm)) return tagRes(lead.toUpperCase(), 'tag');
    if (VERBS.has(lead)) return rowsRes([{ name: '?column?', oid: 25 }], [], 'SELECT 0', 'generic');
    const tok = (/^\S+/.exec(norm)?.[0] || '').slice(0, 40);
    return err('42601', `syntax error at or near "${tok}"`, 'error', false, 1);
  }
  return classify;
}

// ---------- listener ----------
const descriptor = {
  name: 'postgresql',
  defaultPort: 5432,
  transport: 'tcp',
  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || {};
    const worldRaw = ctx.world || {};
    const seedObj = ctx.seed || worldRaw.seed || (worldRaw.hex && worldRaw.int ? worldRaw : null) || makeSeed(ctx.secret || cfg.secret || 'postgresql-fallback-secret');
    let timingSame = seedObj.same;
    if (typeof timingSame !== 'function') timingSame = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
    const W = {
      hex: worldRaw.hex || seedObj.hex, int: worldRaw.int || seedObj.int, pick: worldRaw.pick || seedObj.pick,
      chance: worldRaw.chance || seedObj.chance, same: timingSame,
      _person: typeof worldRaw.person === 'function' ? worldRaw.person : null,
      _date: typeof worldRaw.date === 'function' ? worldRaw.date : null,
      _system: typeof worldRaw.system === 'function' ? worldRaw.system : null,
      isToken: typeof worldRaw.isToken === 'function' ? (v) => { try { return !!worldRaw.isToken(v); } catch { return false; } } : () => false,
    };
    const overrides = ctx.identity || ctx.pgIdentity || {};
    if (!overrides.authMethod && ctx.authMethod) overrides.authMethod = ctx.authMethod;
    const id = buildIdentity(W, overrides);
    const classify = createClassifier(W, id);
    // TLS upgrade (SSLRequest -> 'S'): deterministic self-signed cert from the
    // secret, CN/SAN = db.<domain>, validity anchored to the world epoch.
    // ctx.tls === false (or cfg.tls === false) opts out -> plain 'N' fallback.
    const tlsDisabled = ctx.tls === false || cfg.tls === false;
    const tlsEpochMs = (() => {
      for (const v of [worldRaw.epoch, cfg.epoch]) {
        if (typeof v === 'number' && Number.isFinite(v)) return v;
        const t = Date.parse(v ?? '');
        if (Number.isFinite(t)) return t;
      }
      return Date.now();
    })();
    const tlsDomainForCert = String(cfg.domain || worldRaw.base || ctx.domain || 'localhost').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
    const tlsDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(tlsDomainForCert) ? tlsDomainForCert : 'localhost';
    const tlsHost = tlsDomain === 'localhost' ? 'db.localhost' : `db.${tlsDomain}`;
    const tlsCompany = certText(cfg.company || worldRaw.company || tlsDomain, 64);
    const tlsMaterial = tlsDisabled ? null : buildTlsMaterial(W.hex, tlsHost, tlsCompany, tlsEpochMs, 'postgresql');
    const secureContext = tlsMaterial
      ? (() => { try { return createSecureContext({ key: tlsMaterial.key, cert: tlsMaterial.cert, minVersion: 'TLSv1.2' }); } catch { return null; } })()
      : null;
    const tlsOk = !!secureContext;
    const tlsHandshakeMs = ctx.tlsHandshakeMs ?? cfg.tlsHandshakeMs ?? 10000;
    const port = ctx.port ?? ctx.cfg?.net?.ports?.postgresql ?? ctx.config?.net?.ports?.postgresql ?? cfg.net?.ports?.postgresql ?? cfg.ports?.postgresql ?? descriptor.defaultPort;
    const host = ctx.host || cfg.host || '127.0.0.1';
    const idleMs = ctx.idleMs ?? cfg.net?.idleMs ?? cfg.idleMs ?? 60000;
    const maxConns = ctx.maxConnections ?? cfg.net?.maxConnections ?? cfg.maxActive ?? 300;
    const markOf = (v) => {
      try { if (typeof ctx.censor?.mark === 'function') return ctx.censor.mark(v); } catch { /* below */ }
      try { if (typeof ctx.mark === 'function') return ctx.mark(v); } catch { /* below */ }
      return `[hidden:${W.hex(10, 'censor', String(v))}]`;
    };
    const censorText = (s, login = false) => {
      let hasCensor = false;
      try {
        if (typeof ctx.censor?.text === 'function') { hasCensor = true; return ctx.censor.text(s, login); }
      } catch { if (hasCensor) return markOf(s); }
      return String(s);
    };
    function emitTo(ev) {
      try {
        if (typeof ctx.emit === 'function') return void ctx.emit(ev);
        if (typeof ctx.events?.emit === 'function') return void ctx.events.emit(ev);
        if (typeof ctx.events?.append === 'function') return void ctx.events.append(ev);
        if (typeof ctx.telemetry?.append === 'function') return void ctx.telemetry.append(ev);
        if (typeof ctx.telemetry?.record === 'function') return void ctx.telemetry.record(ev);
        if (typeof ctx.append === 'function') return void ctx.append(ev);
        if (typeof ctx.record === 'function') return void ctx.record(ev);
        if (Array.isArray(ctx.events)) return void ctx.events.push(ev);
        if (Array.isArray(ctx.telemetry)) return void ctx.telemetry.push(ev);
      } catch { /* telemetry must never break the listener */ }
    }
    function captureTo(entry) {
      try {
        if (typeof ctx.capture === 'function') return void ctx.capture(entry);
        if (Array.isArray(ctx.capture)) return void ctx.capture.push(entry);
        const c = ctx.capture;
        if (c && typeof c.append === 'function') return void c.append(entry);
        if (c && typeof c.write === 'function') return void c.write(entry);
        if (c && typeof c.record === 'function') return void c.record(entry);
        if (c && typeof c.add === 'function') return void c.add(entry);
      } catch { /* ignore */ }
    }
    async function delayFor(label, ms) {
      try {
        if (typeof ctx.delay === 'function') { const r = ctx.delay(label, ms); if (r && typeof r.then === 'function') await r; else if (typeof r === 'number' && r > 0) await sleep(r); return; }
        if (typeof ctx.tarpitDelay === 'function') { const r = ctx.tarpitDelay(label, ms); if (r && typeof r.then === 'function') await r; else if (typeof r === 'number' && r > 0) await sleep(r); return; }
        if (typeof ctx.sleep === 'function') { const r = ctx.sleep(ms); if (r && typeof r.then === 'function') await r; return; }
        const td = typeof ctx.tarpit === 'function' ? ctx.tarpit : ctx.tarpit?.delay;
        if (typeof td === 'function') { const r = td(label); if (r && typeof r.then === 'function') await r; else if (typeof r === 'number' && r > 0) await sleep(r); return; }
        const base = typeof ctx.delayMs === 'number' ? ctx.delayMs : (typeof cfg.delayMs === 'number' ? cfg.delayMs : 25);
        const wait = ms === undefined ? base : ms;
        if (wait > 0) await sleep(Math.min(wait, 5000));
      } catch { /* ignore */ }
    }
    const baseDelay = () => (typeof ctx.delayMs === 'number' ? ctx.delayMs : (typeof cfg.delayMs === 'number' ? cfg.delayMs : 25));
    const sessions = new Set();
    const liveBackends = new Map(); // pid -> secret
    let connCounter = 0, closing = false;
    const bootTag = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`; // conn keys must not reset-collide after restart/replay

    function baseEvent(session, extra = {}) {
      return { ts: Date.now(), proto: 'postgresql', sid: session.sid, ip: session.clientKey, host: 'postgresql', conn: `pg-${bootTag}-${session.counter}`, listenPort: session.listenPort || port, ...extra };
    }
    function finalize(session, reason) {
      if (session.finalized) return;
      session.finalized = true;
      if (session.pid) liveBackends.delete(session.pid);
      sessions.delete(session);
      emitTo(baseEvent(session, {
        event: 'session-end', action: 'session-end', type: 'session-end', reason,
        tls: !!session.tls,
        user: session.user ? censorText(session.user, true) : undefined, database: session.database || undefined,
        bytesIn: session.bytesIn, bytesOut: session.bytesOut, queries: session.queries,
        durationMs: Date.now() - session.startedAt,
      }));
    }
    function endSession(session, reason) {
      if (session.closed) { finalize(session, reason); return; }
      session.closed = true; session.endReason = reason;
      try { session.socket.destroy(); } catch { /* ignore */ }
      finalize(session, reason);
    }
    function writeBuf(session, buf) {
      if (session.closed || session.socket.destroyed) return false;
      session.bytesOut += buf.length;
      try { session.socket.write(buf); } catch { endSession(session, 'framing-error'); return false; }
      if (session.socket.writableLength > 1024 * 1024) endSession(session, 'oversize');
      return true;
    }
    function fatalError(session, code, message, reason = 'error') {
      if (session.fatalSent) return;
      session.fatalSent = true;
      const buf = errorMsg(code, message, 'FATAL');
      session.bytesOut += buf.length;
      session.closed = true; session.endReason = reason;
      try { session.socket.end(buf, () => { try { session.socket.destroy(); } catch { } }); } catch { try { session.socket.destroy(); } catch { } }
      finalize(session, reason);
    }
    function noteError(session) { if (session.txn === 'T') session.txn = 'E'; }
    // Wrap the raw socket server-side in TLS after answering 'S'. Leftover
    // buffered bytes, if any, must be a TLS ClientHello (0x16); plaintext
    // after the SSL acceptance is a protocol violation and fails the upgrade.
    async function upgradeSessionTls(session) {
      const raw = session.socket;
      const leftover = session.buf;
      session.buf = Buffer.alloc(0);
      if (leftover.length && leftover[0] !== 0x16) throw new Error('plaintext after SSL acceptance');
      if (raw.destroyed) throw new Error('socket destroyed before TLS upgrade');
      try { session._detachSocket?.(raw); } catch { /* ignore */ }
      try { raw.pause(); } catch { /* ignore */ }
      if (leftover.length) { try { raw.unshift(leftover); } catch { /* ignore */ } }
      const tlsSock = new TLSSocket(raw, { isServer: true, secureContext, requestCert: false });
      await waitForSecure(tlsSock, tlsHandshakeMs);
      session.socket = tlsSock;
      session.tls = true;
      try { session._attachSocket?.(tlsSock); } catch { /* ignore */ }
      return tlsSock;
    }
    function resultBuffers(result) {
      const parts = [];
      if (result.paramStatus) for (const p of result.paramStatus) parts.push(paramStatusMsg(p.name, p.value));
      if (result.kind === 'rows') {
        parts.push(rowDescMsg(result.columns));
        for (const row of result.rows) parts.push(dataRowMsg(row));
        parts.push(tagMsg(result.tag));
      } else if (result.kind === 'tag') parts.push(tagMsg(result.tag));
      else if (result.kind === 'error') parts.push(errorMsg(result.error.code, result.error.message, 'ERROR', { position: result.error.position }));
      return parts;
    }

    async function handleSimpleQuery(session, sqlText) {
      await delayFor('query', baseDelay());
      if (session.closed) return;
      const rawParts = splitStatements(sqlText);
      const truncated = rawParts.length > MAX_STATEMENTS;
      const parts = rawParts.slice(0, MAX_STATEMENTS);
      const logSql = trimStmt(stripComments(sqlText)).slice(0, 2000);
      const out = parts.length ? [] : [frame('I')]; let lastTag = '', lastClass = '', totalRows = 0, dangerous = false, stall = 0, failed = false;
      session.queries++;
      let executed = 0;
      for (const raw of parts) {
        if (session.closed) return;
        const norm = trimStmt(normalize(raw));
        if (!norm) { out.push(frame('I')); continue; }
        executed++;
        if (session.statementCount++ >= MAX_SESSION_STATEMENTS) { endSession(session, 'oversize'); return; }
        const isTxnCtl = /^(commit|rollback|end)\b/i.test(norm);
        if (session.txn === 'E' && !isTxnCtl) {
          out.push(errorMsg('25P02', 'current transaction is aborted, commands ignored until end of transaction block'));
          lastClass = 'error'; failed = true; break;
        }
        if (/\$\d+/.test(stripStrings(stripComments(raw)))) {
          const n = /\$(\d+)/.exec(stripStrings(raw))?.[1] || '1';
          out.push(errorMsg('42P02', `there is no parameter $${n}`));
          lastClass = 'error'; noteError(session); failed = true; break;
        }
        const result = classify(raw, null, session);
        if (result.dangerous) dangerous = true;
        lastClass = result.classification || '';
        if (result.sleepMs) stall += result.sleepMs;
        if (result.kind === 'error') {
          out.push(errorMsg(result.error.code, result.error.message, 'ERROR', { position: result.error.position }));
          noteError(session); failed = true; break;
        }
        if (result.kind === 'empty') { out.push(frame('I')); continue; }
        totalRows += result.rows?.length || 0;
        lastTag = result.tag || '';
        out.push(...resultBuffers(result));
      }
      if (stall > 0) await delayFor('pg_sleep', stall);
      if (session.closed) return;
      emitTo(baseEvent(session, {
        event: 'query', action: 'query', type: 'query', method: 'QUERY', path: '/postgresql/query',
        status: failed ? 400 : 200, mode: 'simple', sql: censorText(logSql).slice(0, 2000),
        statements: executed, classification: lastClass, rows: totalRows, tag: lastTag,
        ...(dangerous ? { dangerous: true, severity: 'high' } : {}),
        ...(truncated ? { truncated: true } : {}),
      }));
      out.push(readyMsg(session.txn));
      writeBuf(session, Buffer.concat(out));
    }

    function extendedError(session, code, message) {
      session.outbox.push(errorMsg(code, message));
      noteError(session);
      session.skipToSync = true;
    }
    async function flushOutbox(session, withReady) {
      if (session.pendingStall > 0) { const s = session.pendingStall; session.pendingStall = 0; await delayFor('pg_sleep', s); }
      else await delayFor('query', baseDelay());
      if (session.closed) { session.outbox = []; return; }
      if (withReady) session.outbox.push(readyMsg(session.txn));
      const buf = Buffer.concat(session.outbox);
      session.outbox = [];
      if (buf.length) writeBuf(session, buf);
    }
    async function handleExtended(session, type, payload) {
      const cur = new Cursor(payload);
      session.extendedBatch = true;
      if (type === 'P') {
        const nameC = cur.cstr(), sql = cur.cstr();
        const n = cur.i16(); const types = [];
        for (let i = 0; i < n; i++) types.push(cur.i32());
        if (nameC !== '' && session.statements.has(nameC)) { extendedError(session, '42P06', `prepared statement "${nameC}" already exists`); return; }
        if (nameC !== '' || !session.statements.has('')) {
          if (session.statements.size >= MAX_PREPARED && !session.statements.has(nameC)) { extendedError(session, '54000', 'too many prepared statements'); return; }
        }
        session.statements.set(nameC, { sql, paramTypes: types });
        session.outbox.push(frame('1'));
        return;
      }
      if (type === 'D') {
        const kind = String.fromCharCode(cur.byte()), nameC = cur.cstr();
        if (kind === 'S') {
          const stmt = session.statements.get(nameC);
          if (!stmt) { extendedError(session, '26000', `prepared statement "${nameC}" does not exist`); return; }
          const count = stmt.paramTypes.length || maxParam(stmt.sql);
          const oids = Array.from({ length: count }, (_, i) => stmt.paramTypes[i] || 705);
          session.outbox.push(frame('t', i16buf(count), ...oids.map(i32buf)));
          const params = Array.from({ length: count }, () => '');
          const savedTxn = session.txn;
          const result = classify(stmt.sql, params, session, { describe: true });
          session.txn = savedTxn;
          if (result.kind === 'error') { session.outbox.push(errorMsg(result.error.code, result.error.message, 'ERROR', { position: result.error.position })); noteError(session); session.skipToSync = true; return; }
          session.outbox.push(result.kind === 'rows' ? rowDescMsg(result.columns) : frame('n'));
          return;
        }
        const portal = session.portals.get(nameC);
        if (!portal) { extendedError(session, '34000', `portal "${nameC}" does not exist`); return; }
        const savedTxn = session.txn;
        const result = classify(portal.sql, portal.params, session, { describe: true });
        session.txn = savedTxn;
        if (result.kind === 'error') { session.outbox.push(errorMsg(result.error.code, result.error.message, 'ERROR', { position: result.error.position })); noteError(session); session.skipToSync = true; return; }
        session.outbox.push(result.kind === 'rows' ? rowDescMsg(result.columns) : frame('n'));
        return;
      }
      if (type === 'B') {
        const portalName = cur.cstr(), stmtName = cur.cstr();
        const nf = cur.i16(); const fmts = [];
        for (let i = 0; i < nf; i++) fmts.push(cur.i16());
        const np = cur.i16(); const rawParams = [];
        for (let i = 0; i < np; i++) {
          const len = cur.i32();
          if (len < 0) rawParams.push(null);
          else rawParams.push(cur.bytes(len));
        }
        const nr = cur.i16(); const rfmts = [];
        for (let i = 0; i < nr; i++) rfmts.push(cur.i16());
        const stmt = session.statements.get(stmtName);
        if (!stmt) { extendedError(session, '26000', `prepared statement "${stmtName}" does not exist`); return; }
        const params = rawParams.map((raw, i) => {
          if (raw === null) return null;
          const fmt = nf === 1 ? fmts[0] : (fmts[i] || 0);
          return fmt === 0 ? raw.toString('utf8') : null;
        });
        const binary = rawParams.map((raw, i) => raw !== null && (nf === 1 ? fmts[0] : (fmts[i] || 0)) !== 0);
        const binaryHex = rawParams.map((raw, i) => (binary[i] ? { len: raw.length, hexTrunc: raw.toString('hex').slice(0, 64) } : null));
        session.portals.set(portalName, { stmtName, sql: stmt.sql, params, binary, binaryHex, rawParams, resultFormats: rfmts });
        session.outbox.push(frame('2'));
        return;
      }
      if (type === 'E') {
        const portalName = cur.cstr(); cur.i32();
        const portal = session.portals.get(portalName);
        if (!portal) { extendedError(session, '34000', `portal "${portalName}" does not exist`); return; }
        if (session.statementCount++ >= MAX_SESSION_STATEMENTS) { endSession(session, 'oversize'); return; }
        session.queries++;
        const norm = trimStmt(normalize(portal.sql));
        const isTxnCtl = /^(commit|rollback|end)\b/i.test(norm);
        if (session.txn === 'E' && !isTxnCtl) {
          session.outbox.push(errorMsg('25P02', 'current transaction is aborted, commands ignored until end of transaction block'));
          session.skipToSync = true; return;
        }
        const result = classify(portal.sql, portal.params, session);
        if (result.sleepMs) session.pendingStall += result.sleepMs;
        emitTo(baseEvent(session, {
          event: 'query', action: 'query', type: 'query', method: 'QUERY', path: '/postgresql/query',
          status: result.kind === 'error' ? 400 : 200, mode: 'extended',
          sql: censorText(trimStmt(stripComments(portal.sql))).slice(0, 2000),
          statementName: portal.stmtName || undefined,
          params: portal.params.map((p, i) => (portal.binary?.[i] ? portal.binaryHex[i] : (p === null ? null : markOf(p)))),
          classification: result.classification || '', rows: result.rows?.length || 0, tag: result.tag || '',
          ...(result.dangerous ? { dangerous: true, severity: 'high' } : {}),
        }));
        if (result.kind === 'error') {
          session.outbox.push(errorMsg(result.error.code, result.error.message, 'ERROR', { position: result.error.position }));
          noteError(session); session.skipToSync = true; return;
        }
        if (result.paramStatus) for (const p of result.paramStatus) session.outbox.push(paramStatusMsg(p.name, p.value));
        if (result.kind === 'rows') {
          for (const row of result.rows) session.outbox.push(dataRowMsg(row));
          session.outbox.push(tagMsg(result.tag));
        } else if (result.kind === 'tag') session.outbox.push(tagMsg(result.tag));
        else if (result.kind === 'empty') session.outbox.push(frame('I'));
        return;
      }
      if (type === 'C') {
        const kind = String.fromCharCode(cur.byte()), nameC = cur.cstr();
        if (kind === 'S') {
          if (!session.statements.delete(nameC)) { extendedError(session, '26000', `prepared statement "${nameC}" does not exist`); return; }
        } else {
          if (!session.portals.delete(nameC)) { extendedError(session, '34000', `portal "${nameC}" does not exist`); return; }
        }
        session.outbox.push(frame('3'));
        return;
      }
    }

    async function finishAuthSuccess(session) {
      const parts = [frame('R', i32buf(0))];
      for (const name of REPORT_GUCS) parts.push(paramStatusMsg(name, gucValue(session, name) ?? ''));
      parts.push(frame('K', i32buf(session.pid), i32buf(session.backendSecret)));
      parts.push(readyMsg('I'));
      session.txn = 'I';
      liveBackends.set(session.pid, session.backendSecret);
      session.state = 'ready';
      writeBuf(session, Buffer.concat(parts));
    }
    function decoyCandidates(user, database) {
      const list = [...new Set([user, database, `${user}123`, `${database}123`, 'password', 'postgres', 'admin', 'changeme'])].filter(Boolean);
      let decoy = null;
      try { decoy = W.pick(list, 'pg', 'decoy-password', user, database); } catch { decoy = null; }
      return [...new Set([decoy, user, database, ...COMMON_PASSWORDS].filter((v) => v !== undefined && v !== null))];
    }
    async function handlePassword(session, payload) {
      const cur = new Cursor(payload);
      const presented = cur.cstr();
      await delayFor('auth', baseDelay() * 2);
      if (session.closed) return;
      let accepted = false, credentialMark = '';
      const candidates = decoyCandidates(session.user, session.database);
      if (id.authMethod === 'cleartext') {
        credentialMark = markOf(presented);
        accepted = !!presented && (candidates.includes(presented) || W.isToken(presented));
        emitTo(baseEvent(session, {
          event: 'auth', action: 'auth', type: 'auth', method: 'AUTH', path: '/postgresql/auth',
          status: accepted ? 200 : 401, auth: accepted, outcome: accepted ? 'accepted' : 'rejected',
          authMethod: 'cleartext', credentialMark, credMark: credentialMark,
        }));
      } else {
        credentialMark = markOf(presented);
        accepted = false;
        if (presented && presented.length === 35 && presented.startsWith('md5')) {
          for (const cand of candidates) {
            if (!cand) continue;
            const inner = md5hex(Buffer.from(String(cand) + session.user, 'utf8'));
            const expected = 'md5' + md5hex(Buffer.concat([Buffer.from(inner, 'utf8'), session.saltBuf]));
            if (W.same(expected, presented)) { accepted = true; break; }
          }
        }
        emitTo(baseEvent(session, {
          event: 'auth', action: 'auth', type: 'auth', method: 'AUTH', path: '/postgresql/auth',
          status: accepted ? 200 : 401, auth: accepted, outcome: accepted ? 'accepted' : 'rejected',
          authMethod: 'md5', credentialMark, credMark: credentialMark, saltHex: session.saltHex,
        }));
        // Capture file only: hash material, never plaintext, never in events.
        captureTo({ ts: Date.now(), proto: 'postgresql', sid: session.sid, ip: session.clientKey, method: 'md5', saltHex: session.saltHex, response: presented, user: session.user, database: session.database });
      }
      if (!accepted) {
        fatalError(session, '28P01', `password authentication failed for user "${session.user}"`, 'auth-failed');
        return;
      }
      await finishAuthSuccess(session);
    }

    async function handlePrestart(session, frameBuf, code) {
      session.preCount++;
      if (code === SSL_CODE || code === GSS_CODE) {
        const isSsl = code === SSL_CODE;
        if (isSsl) session.sslRequests++; else session.gssRequests++;
        if (session.preCount > MAX_PRESTART) { endSession(session, 'framing-error'); return; }
        emitTo(baseEvent(session, {
          event: 'session', action: isSsl ? 'ssl-request' : 'gss-request', type: 'session',
          kind: isSsl ? 'ssl-request' : 'gss-request', method: 'CONNECT', path: '/postgresql/connect',
          sslRequests: session.sslRequests, gssRequests: session.gssRequests,
          tls: isSsl ? (tlsOk ? 'available' : 'unavailable') : 'n/a',
        }));
        // GSSENCRequest always declines. SSL declines only when no cert could
        // be built (never stall a client that asked for TLS on a dead cert).
        if (!isSsl || !tlsOk) {
          writeBuf(session, Buffer.from([0x4e])); // 'N'
          return;
        }
        // Accept TLS: 'S', then wrap the socket; StartupMessage follows inside TLS.
        session.tlsRequested = true;
        if (!writeBuf(session, Buffer.from([0x53]))) return; // 'S'
        try {
          await upgradeSessionTls(session);
        } catch {
          emitTo(baseEvent(session, {
            event: 'tls-failed', action: 'tls-failed', type: 'tls-failed',
            sslRequests: session.sslRequests, tls: 'failed',
          }));
          endSession(session, 'tls-failed');
          return;
        }
        emitTo(baseEvent(session, {
          event: 'tls-upgrade', action: 'tls-upgrade', type: 'tls-upgrade',
          sslRequests: session.sslRequests, gssRequests: session.gssRequests,
          tls: true, ssl: true, fingerprint256: tlsMaterial?.fingerprint256 || undefined,
        }));
        return;
      }
      if (code === CANCEL_CODE) {
        if (frameBuf.length < 16) { endSession(session, 'framing-error'); return; }
        const pid = frameBuf.readInt32BE(8), secret = frameBuf.readInt32BE(12);
        const matches = liveBackends.get(pid) === secret;
        emitTo(baseEvent(session, {
          event: 'cancel', action: 'cancel', type: 'cancel', pid, secretMatches: matches, matches,
        }));
        endSession(session, 'cancel');
        return;
      }
      if (code !== STARTUP_CODE) { endSession(session, 'framing-error'); return; }
      // StartupMessage body: key\0value\0 ... \0
      const body = frameBuf.subarray(8);
      const params = {}; const order = [];
      let idx = 0, terminated = false;
      while (idx < body.length) {
        const kEnd = body.indexOf(0, idx);
        if (kEnd < 0) throw new FrameError('framing-error');
        const key = body.toString('utf8', idx, kEnd);
        idx = kEnd + 1;
        if (key === '') { terminated = true; break; }
        const vEnd = body.indexOf(0, idx);
        if (vEnd < 0) throw new FrameError('framing-error');
        params[key] = body.toString('utf8', idx, vEnd);
        order.push(key);
        idx = vEnd + 1;
      }
      if (!terminated || idx !== body.length) throw new FrameError('framing-error');
      const user = String(params.user || '').slice(0, 63);
      const database = String(params.database || user).slice(0, 63);
      const appName = String(params.application_name || params.fallback_application_name || '').slice(0, 63);
      session.startupParams = params;
      session.user = user; session.database = database;
      session.gucs = initSessionGucs(id, { ...params, user });
      const tz = gucValue(session, 'TimeZone') || id.timeZone;
      session.startDate = new Date();
      session.nowText = formatTs(session.startDate, tz);
      session.todayText = formatTs(session.startDate, tz, true);
      const knownKeys = new Set(['user', 'database', 'application_name', 'client_encoding', 'DateStyle', 'datestyle', 'TimeZone', 'timezone', 'fallback_application_name', 'replication', 'options']);
      const unknownKeys = order.filter((k) => !knownKeys.has(k) && !k.startsWith('_pq_'));
      emitTo(baseEvent(session, {
        event: 'session', action: 'session', type: 'session', method: 'CONNECT', path: '/postgresql/connect',
        sslRequests: session.sslRequests, gssRequests: session.gssRequests,
        applicationName: appName, clientEncoding: params.client_encoding || 'UTF8',
        user: user ? censorText(user, true) : undefined, database: database || undefined, unknownKeys: unknownKeys.length ? unknownKeys.slice(0, 20) : undefined,
      }));
      const replication = params.replication;
      if (replication !== undefined && !['', 'false', 'off', 'no', '0'].includes(String(replication).toLowerCase())) {
        emitTo(baseEvent(session, { event: 'replication-attempt', action: 'replication-attempt', type: 'replication-attempt' }));
        fatalError(session, '55000', 'replication is not supported', 'replication');
        return;
      }
      if (!user) { fatalError(session, '28000', 'no user name specified in startup packet', 'auth-failed'); return; }
      session.state = 'auth';
      if (id.authMethod === 'cleartext') {
        writeBuf(session, frame('R', i32buf(3)));
      } else {
        session.saltHex = W.hex(8, 'pg', 'salt', user, database, session.counter);
        session.saltBuf = Buffer.from(session.saltHex, 'hex');
        writeBuf(session, frame('R', i32buf(5), session.saltBuf));
      }
    }

    async function handleRegular(session, type, payload) {
      if (session.state === 'auth') {
        if (type !== 'p') { fatalError(session, '28000', 'invalid authentication message', 'framing-error'); return; }
        await handlePassword(session, payload);
        return;
      }
      if (type === 'X') { endSession(session, 'terminate'); return; }
      if (session.skipToSync && type !== 'S') return;
      if (type === 'Q') {
        if (session.extendedBatch) session.extendedBatch = false;
        const cur = new Cursor(payload);
        await handleSimpleQuery(session, cur.cstr());
        return;
      }
      if (type === 'S') {
        session.skipToSync = false; session.extendedBatch = false;
        await flushOutbox(session, true);
        return;
      }
      if (type === 'H') { await flushOutbox(session, false); return; }
      if (['P', 'D', 'B', 'E', 'C'].includes(type)) { await handleExtended(session, type, payload); return; }
      if (['F', 'd', 'c', 'f'].includes(type)) {
        emitTo(baseEvent(session, { event: 'unsupported', action: 'unsupported', type: 'unsupported', frontend: type }));
        session.extendedBatch = true;
        extendedError(session, '0A000', 'feature not supported');
        return;
      }
      // Unknown frontend byte: fatal-close unless inside an extended batch.
      emitTo(baseEvent(session, { event: 'framing-error', action: 'framing-error', type: 'framing-error', frontend: type }));
      if (session.extendedBatch) { extendedError(session, '0A000', 'feature not supported'); return; }
      endSession(session, 'framing-error');
    }

    async function pump(session) {
      while (!session.closed) {
        if (session.state === 'prestart') {
          if (session.buf.length < 8) return;
          const len = session.buf.readInt32BE(0), code = session.buf.readInt32BE(4);
          if (len < 8) { endSession(session, 'framing-error'); return; }
          if (len > MAX_STARTUP) { endSession(session, 'oversize'); return; }
          if (session.buf.length < len) return;
          const fr = session.buf.subarray(0, len); session.buf = session.buf.subarray(len);
          await handlePrestart(session, fr, code);
          continue;
        }
        if (session.buf.length < 5) return;
        const len = session.buf.readInt32BE(1);
        if (len < 4) { endSession(session, 'framing-error'); return; }
        if (len - 4 > MAX_FRAME) { endSession(session, 'oversize'); return; }
        if (session.buf.length < 1 + len) return;
        const type = String.fromCharCode(session.buf[0]);
        const payload = session.buf.subarray(5, 1 + len);
        session.buf = session.buf.subarray(1 + len);
        await handleRegular(session, type, payload);
      }
    }

    const server = net.createServer((socket) => {
      try { socket.setNoDelay(true); } catch { /* ignore */ }
      const remote = socket.remoteAddress || '';
      const ip = plainIp(remote), ckey = clientKey(remote);
      let sid = null;
      try {
        if (typeof ctx.sidFor === 'function') sid = ctx.sidFor(ip) || ctx.sidFor(ckey);
        else if (typeof ctx.sessionId === 'function') sid = ctx.sessionId(ip);
        else if (typeof ctx.nextSid === 'function') sid = ctx.nextSid(ip);
        else if (typeof ctx.sid === 'function') sid = ctx.sid(ip);
        else if (typeof ctx.sid === 'string') sid = ctx.sid;
      } catch { sid = null; }
      if (!sid) { try { sid = W.hex(8, 'sid', ckey); } catch { sid = '00000000'; } }
      const counter = connCounter++;
      const session = {
        socket, sid: String(sid), ip, clientKey: ckey,
        buf: Buffer.alloc(0), queue: Promise.resolve(), closed: false, finalized: false, fatalSent: false,
        state: 'prestart', preCount: 0, sslRequests: 0, gssRequests: 0,
        user: '', database: '', startupParams: {}, gucs: new Map(),
        pid: id.pidBase + counter, counter, listenPort: socket.localPort || port,
        backendSecret: 0, txn: 'I', statements: new Map(), portals: new Map(),
        outbox: [], skipToSync: false, extendedBatch: false, pendingStall: 0,
        queries: 0, statementCount: 0, bytesIn: 0, bytesOut: 0, startedAt: Date.now(),
        saltHex: null, saltBuf: null, nowText: '', todayText: '', startDate: null, endReason: null,
        tls: false, tlsRequested: false, _attachSocket: null, _detachSocket: null,
      };
      session.backendSecret = W.int(2147483647, 'pg', 'backend-secret', session.pid, counter) || 1;
      try { if (ctx.allow && ctx.allow(ip) === false) { socket.destroy(); return; } } catch { /* allow errors do not kill listener */ }
      if (sessions.size >= maxConns) { try { socket.destroy(); } catch { } return; }
      sessions.add(session);
      // Named handlers so the TLS upgrade can detach from the raw socket and
      // re-attach the identical handlers to the TLSSocket.
      const onTimeout = () => endSession(session, 'timeout');
      const onData = (chunk) => {
        session.bytesIn += chunk.length;
        session.buf = session.buf.length ? Buffer.concat([session.buf, chunk]) : chunk;
        session.queue = session.queue.then(() => pump(session)).catch((e) => {
          if (e instanceof FrameError) endSession(session, e.reason || 'framing-error');
          else endSession(session, 'framing-error');
        });
        try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(session.queue); } catch { /* ignore */ }
      };
      const onEnd = () => { if (!session.closed) { session.closed = true; finalize(session, 'eof'); } try { session.socket.destroy(); } catch { } };
      const onError = () => { if (!session.closed) { session.closed = true; finalize(session, session.endReason || 'eof'); } };
      const onClose = () => { if (!session.closed) { session.closed = true; } finalize(session, session.endReason || 'eof'); };
      const attachSocket = (sock) => {
        try { sock.setNoDelay(true); } catch { /* ignore */ }
        if (idleMs > 0) { try { sock.setTimeout(idleMs, onTimeout); } catch { /* ignore */ } }
        sock.on('timeout', onTimeout);
        sock.on('data', onData);
        sock.on('end', onEnd);
        sock.on('error', onError);
        sock.on('close', onClose);
      };
      const detachSocket = (sock) => {
        try { sock.off('data', onData); } catch { /* ignore */ }
        try { sock.off('end', onEnd); } catch { /* ignore */ }
        try { sock.off('error', onError); } catch { /* ignore */ }
        try { sock.off('close', onClose); } catch { /* ignore */ }
        try { sock.off('timeout', onTimeout); } catch { /* ignore */ }
        try { sock.clearTimeout?.(); } catch { /* ignore */ }
      };
      session._attachSocket = attachSocket;
      session._detachSocket = detachSocket;
      attachSocket(socket);
    });
    server.on('error', () => { /* listen errors surface via the listen promise below */ });
    const actualPort = await new Promise((resolve, reject) => {
      const onErr = (e) => { server.removeListener('listening', onOk); reject(e); };
      const onOk = () => { server.removeListener('error', onErr); resolve(server.address().port); };
      server.once('error', onErr);
      server.once('listening', onOk);
      server.listen(port, host);
    });
    const close = async () => {
      if (closing) return;
      closing = true;
      for (const s of [...sessions]) { s.closed = true; try { s.socket.destroy(); } catch { } finalize(s, s.endReason || 'server-close'); }
      sessions.clear();
      await new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
    };
    close.port = actualPort;
    close.address = () => server.address();
    close.server = server;
    return close;
  },
};

export default descriptor;
