// SQL Server (TDS) listener — passive honeypot, phase 3. See docs/specs/tds.md.
// Decisions: PreLogin replies ENCRYPT_NOT_SUP to OFF/NOT_SUP clients (plain
// path, byte-identical to v1), and ENCRYPT_ON plus a secret-derived X.509
// certificate blob to ON/REQ clients, whose TLS handshake then wraps the
// same socket (whole session inside TLS). Login7 is fully parsed (password
// only length + keyed mark, never raw in events), auth is deterministic
// accept-mostly with a seed deny-set, and SQL is NEVER executed — a small
// pattern classifier answers a few canned shapes, everything else gets an
// empty result / generic DONE. No outbound connections, no child processes.
import net from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import {
  createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  createVerify, X509Certificate,
} from 'node:crypto';
import { makeSeed } from '../seed.js';

// ---------- constants ----------
const COLLATION = Buffer.from([0x09, 0x04, 0x00, 0x00, 0x50]); // SQL_Latin1_General_CP1_CI_AS
const MAX_HEADER = 32768;
const MAX_MESSAGE = 64 * 1024;
const MAX_BUFFER = 96 * 1024;
const DEFAULT_PACKET = 4096;
const DONE_FINAL = 0x0000;
const DONE_ERROR = 0x0002;
const DONE_COUNT = 0x0010;
const DONE_ATTN = 0x0020;
// PreLogin ENCRYPTION values (spec §2): OFF=0x00 ON=0x01 NOT_SUP=0x02 REQ=0x03.
// (The task brief swapped 0x00/0x02; the spec and the v1 server reply —
// NOT_SUP=0x02 — are authoritative.)
const ENC_OFF = 0x00;
const ENC_ON = 0x01;
const ENC_NOT_SUP = 0x02;
const ENC_REQ = 0x03;
// Extra PreLogin-response option carrying the DER certificate when the
// negotiated encryption is ENCRYPT_ON. Real clients ignore unknown options
// and validate the same certificate again inside the TLS handshake; the
// blob lets raw clients (and .NET-style hostname checks) see it up front.
const CERT_TOKEN = 0x08;
const TLS_HANDSHAKE_MS = 10000;
const VERSION_TUPLES = [
  { year: '2019', ver: [15, 0, 2000, 5], date: 'Oct  7 2019 12:00:00', edition: 'Enterprise' },
  { year: '2017', ver: [14, 0, 1000, 169], date: 'Oct 29 2016 05:10:00', edition: 'Enterprise' },
  { year: '2022', ver: [16, 0, 1000, 6], date: 'Nov 10 2022 12:00:00', edition: 'Enterprise' },
];
const DB_POOL = ['appdb', 'sales', 'inventory', 'hrdb', 'support', 'billing', 'orders', 'analytics'];
const BASE_DATABASES = ['master', 'tempdb', 'model', 'msdb'];
const METADATA_PROCS = new Set([
  'sp_databases', 'sp_tables', 'sp_columns', 'sp_help', 'sp_helptext', 'sp_spaceused',
  'sp_foreignkeys', 'sp_primarykeys', 'sp_statistics', 'sp_pkeys', 'sp_fkeys',
  'sp_server_info', 'sp_databases', 'sp_helpdb', 'sp_who', 'sp_who2', 'sp_lock',
]);
// Dangerous shapes: answered with an ERROR token, never executed (§6 note).
const DANGEROUS = [
  /\bxp_cmdshell\b/, /\bxp_reg\w*\b/, /\bxp_dirtree\b/, /\bxp_availablemedia\b/,
  /\bsp_oacreate\b/, /\bsp_oagetproperty\b/, /\bsp_oamethod\b/,
  /\bopenrowset\b/, /\bopendatasource\b/, /\bbulk\s+insert\b/,
  /\bdrop\s+(table|database|schema|index|view|procedure|function|trigger|user|login)\b/,
  /\btruncate\s+table\b/, /\bbackup\s+(database|log)\b/, /\brestore\s+(database|log|filelistonly)\b/,
  /\bdbcc\b/, /\bshutdown\b/, /\bkill\s+\d+\b/,
];

class Malformed extends Error {
  constructor(reason) { super(reason); this.reason = reason; }
}

// ---------- small helpers ----------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const u16leBuf = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n & 0xffff, 0); return b; };
const u32leBuf = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; };
const i32leBuf = (n) => { const b = Buffer.alloc(4); b.writeInt32LE(n | 0, 0); return b; };
const swapNibbles = (b) => ((b & 0x0f) << 4) | ((b >> 4) & 0x0f);
const clampPacket = (req) => Math.min(32768, Math.max(512, req || DEFAULT_PACKET));
const trunc = (s, n) => (s.length > n ? s.slice(0, n) : s);
const cleanText = (s) => String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim();

function plainIp(ip) { return String(ip || '').replace(/^::ffff:/i, ''); }
function clientKey(ip) {
  const p = plainIp(ip);
  if (!p.includes(':')) return p;
  const head = p.split(':').filter(Boolean).slice(0, 4);
  return `${head.join(':')}::/64`;
}
function decodeUtf16(buf) {
  const b = buf.length % 2 ? buf.subarray(0, buf.length - 1) : buf;
  return b.toString('utf16le');
}

// ---------- secret-derived TLS material (pattern copied from net/smtp.js) ----------
// Minimal X.509 v3, ECDSA P-256 + SHA-256, self-signed. Deterministic across
// restarts for the same secret: private scalar, serial and validity window
// all derive from the world/seed, and the signature uses RFC 6979 so the
// certificate fingerprint is stable. Self-contained on purpose (no shared
// simtls module yet); only validation-off clients complete the handshake.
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
const derUtf8 = (s) => tlv(0x0c, Buffer.from(cleanText(s).slice(0, 64), 'utf8'));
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
  const z = BigInt('0x' + h1.toString('hex')) % order; // bits2octets(h1)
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
function buildTlsMaterial(world, host, company, epochMs) {
  try {
    if (!world || typeof world.hex !== 'function') return null;
    const hex64 = String(world.hex(64, 'tls-key', 'tds') || '');
    if (!/^[0-9a-f]{64}$/i.test(hex64)) return null;
    const order = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551'); // P-256 group order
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
    const serialHex = String(world.hex(32, 'tls-serial', 'tds') || '');
    const serial = /^[0-9a-f]{32}$/i.test(serialHex) ? Buffer.from(serialHex, 'hex') : createHash('sha256').update(host).digest().subarray(0, 16);
    const ext = (oid, critical, value) => derSeq(derOid(oid), ...(critical ? [derBool(true)] : []), derOctet(value));
    const exts = derSeq(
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
      tlv(0xa3, exts), // [3] extensions
    );
    const sig = ecdsaSignDeterministic(dBuf, order, tbs);
    const verifier = createVerify('SHA256');
    verifier.update(tbs);
    if (!verifier.verify(createPublicKey(keyObj), sig)) return null;
    const der = derSeq(tbs, algId, derBit(sig));
    const b64 = der.toString('base64');
    const certPem = `-----BEGIN CERTIFICATE-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
    const parsed = new X509Certificate(certPem); // validate our own DER before trusting it
    return { key: keyPem, cert: certPem, certDer: der, fingerprint256: parsed.fingerprint256 };
  } catch {
    return null;
  }
}
function safeDnsName(v) {
  const d = String(v || '').toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/:\d+$/, '').replace(/\.$/, '')
    .replace(/[^a-z0-9.-]/g, '-').replace(/\.{2,}/g, '.').replace(/^[.-]+|[.-]+$/g, '');
  return /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(d) ? d : null;
}
function tlsHostName(worldRaw, cfg, identity) {
  const candidates = [];
  try { if (typeof worldRaw?.hostName === 'function') candidates.push(worldRaw.hostName('db')); } catch { /* below */ }
  try { if (worldRaw?.base) candidates.push(`db.${worldRaw.base}`); } catch { /* below */ }
  if (cfg?.domain) candidates.push(`db.${cfg.domain}`);
  if (identity?.shortHost) candidates.push(`${identity.shortHost.toLowerCase()}.local`);
  for (const c of candidates) {
    const d = safeDnsName(c);
    if (d) return d;
  }
  return 'localhost';
}
function epochMsFrom(candidates) {
  for (const v of candidates) {
    if (typeof v === 'number' && Number.isFinite(v) && v > 0) return v;
    const t = Date.parse(v ?? '');
    if (Number.isFinite(t)) return t;
  }
  return Date.UTC(2026, 0, 1); // fixed fallback keeps the fingerprint deterministic
}
function waitForSecureConnect(sock, ms) {
  return new Promise((resolve, reject) => {
    let timer = null, poll = null;
    const done = (fn, v) => {
      if (timer) clearTimeout(timer);
      if (poll) clearInterval(poll);
      sock.off('secureConnect', onOk); sock.off('error', onErr); sock.off('close', onClose);
      fn(v);
    };
    const onOk = () => done(resolve);
    const onErr = (e) => done(reject, e instanceof Error ? e : new Error('tls handshake failed'));
    const onClose = () => done(reject, new Error('tls handshake failed'));
    timer = setTimeout(() => done(reject, new Error('tls handshake timeout')), ms);
    timer.unref?.();
    sock.once('secureConnect', onOk);
    sock.once('error', onErr);
    sock.once('close', onClose);
    // Same quirk as net/smtp.js upgradeTls: a TLSSocket wrapped around an
    // already-flowing socket may complete the handshake (encrypted, with a
    // session) without ever emitting 'secureConnect'.
    poll = setInterval(() => {
      if (sock.destroyed) { clearInterval(poll); return; }
      try {
        if (sock.encrypted && sock.getSession?.()) done(resolve);
      } catch { /* keep waiting for the event/timeout */ }
    }, 25);
    poll.unref?.();
  });
}

// ---------- token writers ----------
function bVarchar(s) {
  const str = String(s ?? '').slice(0, 255);
  return Buffer.concat([Buffer.from([str.length]), Buffer.from(str, 'utf16le')]);
}
function usVarchar(s) {
  const str = String(s ?? '').slice(0, 65535);
  return Buffer.concat([u16leBuf(str.length), Buffer.from(str, 'utf16le')]);
}
function bVarbyte(buf) {
  const b = Buffer.isBuffer(buf) ? buf.subarray(0, 255) : Buffer.alloc(0);
  return Buffer.concat([Buffer.from([b.length]), b]);
}
function errorToken(type, { number, state = 1, cls = 14, msg = '', server = '', proc = '', line = 1 }) {
  const body = Buffer.concat([
    i32leBuf(number), Buffer.from([state & 0xff, cls & 0xff]),
    usVarchar(msg), bVarchar(server), bVarchar(proc), i32leBuf(line),
  ]);
  return Buffer.concat([Buffer.from([type]), u16leBuf(body.length), body]);
}
function envChange(type, newVal, oldVal, isVarbyte = false) {
  const enc = (v) => (isVarbyte ? bVarbyte(v) : bVarchar(v));
  const body = Buffer.concat([Buffer.from([type]), enc(newVal), enc(oldVal)]);
  return Buffer.concat([Buffer.from([0xe3]), u16leBuf(body.length), body]);
}
function doneToken(type, status, curCmd, rowCount) {
  const b = Buffer.alloc(13);
  b[0] = type;
  b.writeUInt16LE(status & 0xffff, 1);
  b.writeUInt16LE(curCmd & 0xffff, 3);
  b.writeBigUInt64LE(BigInt.asUintN(64, BigInt(rowCount ?? 0)), 5);
  return b;
}
function returnStatus(n = 0) { return Buffer.concat([Buffer.from([0x79]), i32leBuf(n)]); }
function typeInfoBytes(col) {
  if (col.type === 'INT4') return Buffer.from([0x38]);
  if (col.type === 'INTN') return Buffer.from([0x26, 4]);
  if (col.type === 'VARCHAR') return Buffer.concat([Buffer.from([0xa7]), u16leBuf(col.maxBytes || 4000), COLLATION]);
  return Buffer.concat([Buffer.from([0xe7]), u16leBuf(col.maxBytes || 4000), COLLATION]);
}
function colMetadataToken(cols) {
  if (!cols || !cols.length) return Buffer.from([0x81, 0xff, 0xff]);
  const parts = [Buffer.from([0x81]), u16leBuf(cols.length)];
  for (const col of cols) {
    const userType = Buffer.alloc(4); // UserType = 0
    parts.push(userType, u16leBuf(0x0001), typeInfoBytes(col), bVarchar(col.name ?? ''));
  }
  return Buffer.concat(parts);
}
function encodeCell(col, v) {
  if (col.type === 'INT4') return i32leBuf(Number(v) | 0);
  if (col.type === 'INTN') return Buffer.concat([Buffer.from([4]), i32leBuf(Number(v) | 0)]);
  if (v === null || v === undefined) return u16leBuf(0xffff);
  const b = Buffer.from(String(v), 'utf16le');
  return Buffer.concat([u16leBuf(b.length), b]);
}
function rowToken(cols, values) {
  const parts = [Buffer.from([0xd1])];
  cols.forEach((col, i) => parts.push(encodeCell(col, values[i])));
  return Buffer.concat(parts);
}
function loginAckToken(identity, clientTdsVersion) {
  const ver = Math.min(clientTdsVersion >>> 0, 0x74000004);
  const verBuf = Buffer.alloc(4); verBuf.writeUInt32BE(ver, 0);
  const [maj, min, build] = identity.tuple.ver;
  const progVer = Buffer.from([maj & 0xff, min & 0xff, (build >> 8) & 0xff, build & 0xff]);
  const body = Buffer.concat([Buffer.from([1]), verBuf, bVarchar(identity.progName), progVer]);
  return Buffer.concat([Buffer.from([0xad]), u16leBuf(body.length), body]);
}

// ---------- packet framing (server -> client) ----------
function frameMessage(type, payload, spid, packetSize) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.alloc(0);
  const maxPayload = Math.max(1, (packetSize || DEFAULT_PACKET) - 8);
  const packets = [];
  let id = 1;
  let off = 0;
  do {
    const chunk = body.subarray(off, off + maxPayload);
    const isLast = off + chunk.length >= body.length;
    const h = Buffer.alloc(8);
    h[0] = type;
    h[1] = isLast ? 0x01 : 0x00;
    h.writeUInt16BE(chunk.length + 8, 2);
    h.writeUInt16BE(spid & 0xffff, 4);
    h[6] = id;
    h[7] = 0;
    packets.push(Buffer.concat([h, chunk]));
    id = id >= 255 ? 1 : id + 1;
    off += chunk.length;
  } while (off < body.length);
  return Buffer.concat(packets);
}

// ---------- payload parsers ----------
function parseAllHeaders(payload) {
  if (!payload || payload.length < 2) return 0;
  const total = payload.readUInt16LE(0);
  if (total < 2 || total > payload.length) return 0;
  if (payload.length >= 4 && payload.readUInt16LE(2) > 64) return 0; // implausible header count
  return total;
}
function batchText(payload) {
  const off = parseAllHeaders(payload);
  const text = decodeUtf16(payload.subarray(off));
  return text.replace(/\u0000+$/g, '');
}
function parsePreLogin(payload) {
  const out = { version: '', encryption: null, instance: '', mars: null, fedauthrequired: null, threadId: null };
  let p = 0;
  for (;;) {
    if (p >= payload.length) throw new Malformed('malformed_prelogin');
    const token = payload[p++];
    if (token === 0xff) break;
    if (p + 4 > payload.length) throw new Malformed('malformed_prelogin');
    const off = payload.readUInt16BE(p), len = payload.readUInt16BE(p + 2);
    p += 4;
    if (off > payload.length || off + len > payload.length) throw new Malformed('malformed_prelogin');
    const data = payload.subarray(off, off + len);
    if (token === 0x00 && len >= 6) {
      const build = data.readUInt16BE(2), sub = data.readUInt16BE(4);
      out.version = `${data[0]}.${data[1]}.${build}.${sub}`;
    } else if (token === 0x01 && len >= 1) out.encryption = data[0];
    else if (token === 0x02) out.instance = data.toString('latin1').replace(/\u0000+$/g, '');
    else if (token === 0x03 && len >= 4) out.threadId = data.readUInt32BE(0);
    else if (token === 0x04 && len >= 1) out.mars = data[0];
    else if (token === 0x06 && len >= 1) out.fedauthrequired = data[0];
  }
  return out;
}
function buildPreLoginResponse(identity, { encryptionByte = ENC_NOT_SUP, certDer = null } = {}) {
  const [maj, min, build, sub] = identity.tuple.ver;
  const versionData = Buffer.alloc(6);
  versionData[0] = maj; versionData[1] = min;
  versionData.writeUInt16BE(build, 2); versionData.writeUInt16BE(sub, 4);
  const entries = [
    [0x00, versionData],
    [0x01, Buffer.from([encryptionByte])], // NOT_SUP on the plain path; ON when TLS was negotiated
    [0x02, Buffer.from([0x00])], // INSTOPT: valid default instance
    [0x03, Buffer.alloc(0)], // THREADID: empty
    [0x04, Buffer.from([0x00])], // MARS off
    // Cert blob only on the TLS path; the plain path stays byte-identical to v1.
    ...(certDer && certDer.length ? [[CERT_TOKEN, certDer]] : []),
  ];
  let offset = entries.length * 5 + 1;
  const heads = [], datas = [];
  for (const [token, data] of entries) {
    const h = Buffer.alloc(5);
    h[0] = token; h.writeUInt16BE(offset, 1); h.writeUInt16BE(data.length, 3);
    heads.push(h); datas.push(data);
    offset += data.length;
  }
  return Buffer.concat([...heads, Buffer.from([0xff]), ...datas]);
}

const LOGIN_FIELDS = ['hostName', 'userName', 'password', 'appName', 'serverName', 'unused', 'cltIntName', 'language', 'database'];
function parseLogin7(payload) {
  if (!payload || payload.length < 94) throw new Malformed('malformed_login');
  const u32 = (o) => payload.readUInt32LE(o);
  const u16 = (o) => payload.readUInt16LE(o);
  const totalLength = u32(0);
  if (totalLength < 94 || totalLength > MAX_MESSAGE) throw new Malformed('malformed_login');
  const out = {
    totalLength,
    tdsVersion: u32(4),
    packetSize: u32(8),
    clientProgVer: u32(12),
    clientPid: u32(16),
    connectionId: u32(20),
    optionFlags1: payload[24], optionFlags2: payload[25],
    typeFlags: payload[26], optionFlags3: payload[27],
    clientTimeZone: payload.readInt32LE(28),
    clientLcid: u32(32),
    clientId: payload.subarray(72, 78).toString('hex'),
    featureExt: [],
  };
  const readField = (idx) => {
    const ib = u16(36 + idx * 4), cch = u16(36 + idx * 4 + 2);
    if (cch === 0) return { text: '', raw: Buffer.alloc(0), ib, cch };
    if (ib > payload.length || ib + cch * 2 > payload.length) throw new Malformed('malformed_login');
    return { text: decodeUtf16(payload.subarray(ib, ib + cch * 2)), raw: payload.subarray(ib, ib + cch * 2), ib, cch };
  };
  const fields = {};
  let dataEnd = 94;
  LOGIN_FIELDS.forEach((name, i) => {
    const f = readField(i);
    fields[name] = f;
    if (f.cch > 0) dataEnd = Math.max(dataEnd, f.ib + f.cch * 2);
  });
  // Password: per byte plain = swapNibbles(byte ^ 0xA5).
  const plain = Buffer.from(fields.password.raw, (b) => swapNibbles(b ^ 0xa5));
  out.hostName = fields.hostName.text;
  out.rawUser = fields.userName.text;
  out.password = decodeUtf16(plain);
  out.appName = fields.appName.text;
  out.serverName = fields.serverName.text;
  out.cltIntName = fields.cltIntName.text;
  out.language = fields.language.text;
  out.database = fields.database.text;
  // Domain split for the event; raw username is kept too.
  let user = out.rawUser, domain = '';
  if (user.includes('\\')) { const i = user.indexOf('\\'); domain = user.slice(0, i); user = user.slice(i + 1); }
  else if (user.includes('@')) { const at = user.indexOf('@'); domain = user.slice(at + 1); user = user.slice(0, at); }
  out.user = user; out.domain = domain;
  // SSPI / attachment / change-password spans: validate bounds, never log content.
  const cbSspiRaw = u16(80);
  const sspiLen = cbSspiRaw === 0xffff ? u32(90) : cbSspiRaw;
  out.sspiLen = sspiLen;
  out.ibSSPI = u16(78);
  if (sspiLen > 0) {
    if (out.ibSSPI > payload.length || out.ibSSPI + sspiLen > payload.length) throw new Malformed('malformed_login');
    dataEnd = Math.max(dataEnd, out.ibSSPI + Math.min(sspiLen, MAX_MESSAGE));
  }
  const ibChange = u16(86), cchChange = u16(88);
  if (cchChange > 0 && (ibChange > payload.length || ibChange + cchChange * 2 > payload.length)) throw new Malformed('malformed_login');
  out.changePasswordLen = cchChange;
  // FeatureExt (TDS 7.4): id byte + DWORD length + data, 0xFF end. Ids only.
  let pos = dataEnd;
  while (pos + 5 <= payload.length && payload[pos] !== 0xff) {
    const id = payload[pos], len = payload.readUInt32LE(pos + 1);
    if (len > MAX_MESSAGE || id < 1 || id > 32) break;
    out.featureExt.push(id);
    pos += 5 + len;
  }
  return out;
}

// RPC param TYPE_INFO reader; returns {kind, next} or null when unparseable.
function readTypeInfo(buf, pos) {
  if (pos >= buf.length) return null;
  const t = buf[pos++];
  if (t === 0x38) return { kind: 'INT4', typeByte: t, next: pos };
  if (t === 0x26) { if (pos >= buf.length) return null; return { kind: 'INTN', typeByte: t, maxLen: buf[pos], next: pos + 1 }; }
  if (t === 0x68) { if (pos >= buf.length) return null; return { kind: 'BITN', typeByte: t, maxLen: buf[pos], next: pos + 1 }; }
  if (t === 0x6a) { if (pos + 2 >= buf.length) return null; return { kind: 'DECIMALN', typeByte: t, next: pos + 3 }; }
  if (t === 0xe7 || t === 0xa7 || t === 0xaf || t === 0xef) {
    if (pos + 7 > buf.length) return null;
    const kind = { 0xe7: 'NVARCHAR', 0xa7: 'VARCHAR', 0xaf: 'CHAR', 0xef: 'NCHAR' }[t];
    return { kind, typeByte: t, next: pos + 7 }; // USHORT maxbytes + 5B collation
  }
  return null;
}
function readParamValue(buf, pos, kind) {
  const need = (n) => { if (pos + n > buf.length) throw new Malformed('rpc_param'); };
  if (kind === 'INT4') { need(4); return { value: buf.readInt32LE(pos), next: pos + 4 }; }
  if (kind === 'INTN' || kind === 'BITN' || kind === 'DECIMALN') {
    need(1); const len = buf[pos++];
    if (len === 0) return { value: null, next: pos };
    need(len);
    const raw = buf.subarray(pos, pos + len);
    let v;
    if (kind === 'DECIMALN') v = raw.toString('hex');
    else {
      let bi = 0n;
      for (let i = len - 1; i >= 0; i--) bi = (bi << 8n) | BigInt(raw[i]);
      if (raw[len - 1] & 0x80) bi -= 1n << BigInt(len * 8);
      v = Number(bi);
    }
    if (kind === 'BITN') v = raw[0] ? 1 : 0;
    return { value: v, next: pos + len };
  }
  // string kinds
  need(2);
  const byteLen = buf.readUInt16LE(pos); pos += 2;
  if (byteLen === 0xffff) return { value: null, next: pos };
  need(byteLen);
  const raw = buf.subarray(pos, pos + byteLen);
  const isUnicode = kind === 'NVARCHAR' || kind === 'NCHAR';
  let text = isUnicode ? decodeUtf16(raw) : raw.toString('utf8');
  if (!isUnicode && text.includes('\u0000')) {
    const asUtf16 = decodeUtf16(raw);
    if (!asUtf16.includes('\u0000')) text = asUtf16;
  }
  return { value: text, next: pos + byteLen };
}
function parseRpc(payload) {
  let pos = parseAllHeaders(payload);
  const out = { procId: null, procName: '', params: [], complete: false };
  if (pos + 4 > payload.length) return out;
  out.procId = payload.readUInt16LE(pos); pos += 2;
  if (out.procId === 0xffff) {
    if (pos >= payload.length) return out;
    const nameLen = payload[pos++];
    if (pos + nameLen * 2 > payload.length) return out;
    out.procName = cleanText(decodeUtf16(payload.subarray(pos, pos + nameLen * 2)));
    pos += nameLen * 2;
  } else {
    out.procName = `proc_${out.procId}`;
  }
  if (pos + 2 > payload.length) return out;
  pos += 2; // OptionFlags (NoMetaData bit ignored; we still send metadata)
  for (let guard = 0; guard < 32 && pos < payload.length; guard++) {
    const start = pos;
    try {
      const nameLen = payload[pos++];
      let name = '';
      if (nameLen > 0) {
        if (pos + nameLen * 2 > payload.length) break;
        name = decodeUtf16(payload.subarray(pos, pos + nameLen * 2)); pos += nameLen * 2;
      }
      if (pos + 6 > payload.length) break; // Status(1)+UserType(4)+at least type(1)
      pos += 1 + 4;
      const ti = readTypeInfo(payload, pos);
      if (!ti) break;
      pos = ti.next;
      const { value, next } = readParamValue(payload, pos, ti.kind);
      pos = next;
      out.params.push({ name: cleanText(name).replace(/^@/, ''), type: ti.kind, value: typeof value === 'string' ? trunc(value, 500) : value });
    } catch { pos = start; break; }
  }
  out.complete = pos >= payload.length;
  return out;
}

// ---------- identity (seed-derived, chosen once at start) ----------
function buildIdentity(W, worldRaw, overrides = {}) {
  const pick = (arr, ...k) => { try { return W.pick(arr, ...k); } catch { return arr[0]; } };
  let tuple = pick(VERSION_TUPLES, 'tds', 'identity', 'version');
  if (overrides.tuple) tuple = overrides.tuple;
  if (overrides.version && Array.isArray(overrides.version)) tuple = { ...tuple, ver: overrides.version };
  // Short host: domain-stripped upper-case of world.hostName('db'), padded
  // with a seeded suffix when it would be implausibly short (e.g. "DB").
  let shortHost = overrides.shortHost || overrides.serverName || '';
  if (!shortHost) {
    let raw = '';
    try { if (typeof worldRaw.hostName === 'function') raw = String(worldRaw.hostName('db')); } catch { raw = ''; }
    shortHost = raw.split('.')[0].toUpperCase().replace(/[^A-Z0-9-]/g, '');
    if (shortHost.length < 3) {
      let suffix = 10;
      try { suffix = 10 + (W.int(90, 'tds', 'host-suffix') % 90); } catch { suffix = 42; }
      shortHost = `${shortHost || 'SQL'}${suffix}`;
    }
  }
  let databases = Array.isArray(overrides.databases) && overrides.databases.length ? [...overrides.databases] : [...BASE_DATABASES];
  if (!overrides.databases) {
    const picked = [];
    for (let i = 0; picked.length < 3 && i < 40; i++) {
      let idx = 0;
      try { idx = W.int(DB_POOL.length, 'tds', 'db-pick', i) % DB_POOL.length; } catch { idx = i % DB_POOL.length; }
      if (!picked.includes(DB_POOL[idx])) picked.push(DB_POOL[idx]);
    }
    databases = [...BASE_DATABASES, ...picked];
  }
  let defaultDatabase = overrides.defaultDatabase || '';
  if (!defaultDatabase || !databases.includes(defaultDatabase)) {
    const extra = databases.slice(BASE_DATABASES.length);
    if (extra.length) {
      let idx = 0;
      try { idx = W.int(extra.length, 'tds', 'db-default') % extra.length; } catch { idx = 0; }
      defaultDatabase = extra[idx];
    } else defaultDatabase = databases[0];
  }
  const [maj, min, build, sub] = tuple.ver;
  return {
    tuple,
    versionString: `${maj}.${min}.${build}.${sub}`,
    progName: overrides.progName || 'Microsoft SQL Server',
    shortHost,
    databases,
    defaultDatabase,
  };
}
function knownDatabase(identity, name) {
  if (!name) return null;
  const want = String(name).toLowerCase();
  return identity.databases.find((d) => d.toLowerCase() === want) || null;
}
function versionRows(identity) {
  const { year, ver, date, edition } = identity.tuple;
  const v = ver.join('.');
  return [
    `Microsoft SQL Server ${year} (RTM) - ${v} (X64) `,
    `${date}`,
    'Copyright (c) Microsoft Corporation. All rights reserved.',
    `${edition} Edition (64-bit) on Windows Server (Build 17763: ) (Hypervisor)`,
    'Platform: Windows (X64)',
  ];
}

// ---------- SQL classifier (§6) — answers canned shapes, never executes ----------
function classifySql(sql, session, identity) {
  const done = (answer, pre, status, count, extra = {}) => ({ answer, pre, status, count, error: null, hasRows: false, ...extra });
  const err = (answer, number, cls, msg, state = 1) => ({
    answer, pre: Buffer.alloc(0), status: DONE_ERROR, count: 0, hasRows: false,
    error: { number, cls, state, msg },
  });
  const result = (answer, cols, rows) => {
    const parts = [colMetadataToken(cols)];
    for (const r of rows) parts.push(rowToken(cols, r));
    return done(answer, Buffer.concat(parts), DONE_FINAL, 0, { hasRows: rows.length > 0 });
  };
  const nvCol = (name = '') => ({ name, type: 'NVARCHAR', maxBytes: 4000 });
  const intCol = (name = '') => ({ name, type: 'INT4' });
  const raw = String(sql ?? '');
  const n = raw.toLowerCase().replace(/\s+/g, ' ').trim();
  const t = n.replace(/;+\s*$/, '').trim();
  if (!t) return done('generic', colMetadataToken([]), DONE_FINAL, 0);

  for (const re of DANGEROUS) {
    if (re.test(n)) return err('dangerous', 50000, 14, 'The statement was blocked by policy and was not executed.');
  }
  const isSelect = /^select\b/.test(t);
  if (isSelect && t.includes('@@version')) return result('version', [nvCol('')], versionRows(identity).map((v) => [v]));
  if (isSelect && t.includes('@@servername')) return result('servername', [nvCol('')], [[identity.shortHost]]);
  if (isSelect && /\bdb_name\s*\(\s*\)/.test(t)) return result('database', [nvCol('')], [[session.sessionDb]]);
  if (isSelect && (/\bsuser_sname\s*\(/.test(t) || /\bcurrent_user\b/.test(t) || /\bsystem_user\b/.test(t) || /\bsession_user\b/.test(t) || /\buser_name\s*\(/.test(t) || /^select\s+user\b/.test(t))) {
    return result('user', [nvCol('')], [[session.rawUser]]);
  }
  if (isSelect && t.includes('@@spid')) return result('spid', [intCol('')], [[session.spid]]);
  const lit = t.match(/^select\s+(-?\d+)\s*$/);
  if (lit) return result('literal', [intCol('')], [[Number.parseInt(lit[1], 10)]]);
  if (isSelect && /(sys\.databases|sys\.sysdatabases|master\.\.sysdatabases|\bsysdatabases\b)/.test(t)) {
    return result('databases', [nvCol('name')], identity.databases.map((d) => [d]));
  }
  const use = t.match(/^use\s+(\[[^\]]+\]|[a-z0-9_]+)\s*$/);
  if (use) {
    const dbRaw = use[1].replace(/^\[/, '').replace(/\]$/, '');
    const canonical = knownDatabase(identity, dbRaw);
    if (!canonical) {
      // Keep the as-typed name (original case) in the message.
      const orig = raw.trim().match(/^use\s+(\[[^\]]+\]|\S+)/i);
      const shown = orig ? orig[1].replace(/^\[/, '').replace(/\]$/, '').replace(/;$/, '') : dbRaw;
      return err('error', 911, 11, `Database '${shown}' does not exist. Make sure that the name is entered correctly.`);
    }
    const old = session.sessionDb;
    session.sessionDb = canonical;
    return done('use', envChange(1, canonical, old), DONE_COUNT, -1);
  }
  if (/^set\b/.test(t)) return done('set', Buffer.alloc(0), DONE_COUNT, -1);
  if (/^(insert|update|delete)\b/.test(t)) return done('dml', Buffer.alloc(0), DONE_COUNT, 1);
  return done('generic', colMetadataToken([]), DONE_FINAL, 0);
}

// ---------- listener ----------
const descriptor = {
  name: 'tds',
  defaultPort: 1433,
  transport: 'tcp',
  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || {};
    const worldRaw = ctx.world || {};
    const seedObj = ctx.seed || worldRaw.seed || (worldRaw.hex && worldRaw.int ? worldRaw : null)
      || makeSeed(ctx.secret || cfg.secret || 'tds-fallback-secret');
    let timingSame = seedObj.same;
    if (typeof timingSame !== 'function') timingSame = (a, b) => String(a) === String(b);
    const W = {
      hex: worldRaw.hex || seedObj.hex,
      int: worldRaw.int || seedObj.int,
      pick: worldRaw.pick || seedObj.pick,
      chance: worldRaw.chance || seedObj.chance || ((p, ...k) => { try { return (worldRaw.int || seedObj.int)(1000000, ...k) < p * 1000000; } catch { return false; } }),
      same: timingSame,
      checkCred: typeof worldRaw.checkCred === 'function' ? (v) => { try { return worldRaw.checkCred('db', v, Date.now()); } catch { return null; } } : null,
    };
    const overrides = ctx.identity || ctx.tdsIdentity || {};
    const identity = buildIdentity(W, worldRaw, overrides);
    const port = ctx.port ?? ctx.cfg?.net?.ports?.tds ?? ctx.config?.net?.ports?.tds ?? cfg.net?.ports?.tds ?? cfg.ports?.tds ?? descriptor.defaultPort;
    const host = ctx.host || cfg.host || '127.0.0.1';
    const idleMs = ctx.idleMs ?? cfg.net?.idleMs ?? cfg.idleMs ?? 60000;
    const firstPacketMs = ctx.firstPacketMs ?? 15000;
    const drainMs = ctx.drainMs ?? cfg.net?.drainMs ?? 5000;
    const maxConns = ctx.maxConnections ?? cfg.net?.maxConnections ?? cfg.maxActive ?? 300;
    const maxMessages = ctx.maxMessages ?? 200;
    const maxSessionMs = ctx.maxSessionMs ?? 5 * 60 * 1000;
    const tlsHandshakeMs = ctx.tlsHandshakeMs ?? cfg.net?.tlsHandshakeMs ?? cfg.tlsHandshakeMs ?? TLS_HANDSHAKE_MS;
    // Secret-derived TLS material, built once. A null secureContext only
    // affects ON/REQ clients (close + event at PreLogin); the plain
    // OFF/NOT_SUP path keeps working without a certificate.
    const tlsHost = tlsHostName(worldRaw, cfg, identity);
    const tlsCompany = cleanText(cfg.company || worldRaw.company || tlsHost).slice(0, 64);
    const tlsEpochMs = epochMsFrom([worldRaw.epoch, cfg.epoch, ctx.epoch]);
    const tlsMaterial = buildTlsMaterial({ hex: W.hex }, tlsHost, tlsCompany, tlsEpochMs);
    const secureContext = tlsMaterial
      ? (() => { try { return createSecureContext({ key: tlsMaterial.key, cert: tlsMaterial.cert, minVersion: 'TLSv1.2' }); } catch { return null; } })()
      : null;
    const tlsCertDer = secureContext ? tlsMaterial.certDer : null;

    const markOf = (v) => {
      try { if (typeof ctx.censor?.mark === 'function') return ctx.censor.mark(v); } catch { /* below */ }
      try { if (typeof ctx.mark === 'function') return ctx.mark(v); } catch { /* below */ }
      try { return `[hidden:${W.hex(10, 'censor', String(v))}]`; } catch { return '[hidden:tds]'; }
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
    const baseDelayMs = () => (typeof ctx.delayMs === 'number' ? ctx.delayMs : (typeof cfg.delayMs === 'number' ? cfg.delayMs : 25));
    async function delayFor(label) {
      try {
        if (typeof ctx.delay === 'function') { const r = ctx.delay(label, baseDelayMs()); if (r && typeof r.then === 'function') await r; return; }
        if (typeof ctx.tarpitDelay === 'function') { const r = ctx.tarpitDelay(label, baseDelayMs()); if (r && typeof r.then === 'function') await r; return; }
        if (typeof ctx.sleep === 'function') { const r = ctx.sleep(label, baseDelayMs()); if (r && typeof r.then === 'function') await r; return; }
        const td = typeof ctx.tarpit === 'function' ? ctx.tarpit : ctx.tarpit?.delay;
        if (typeof td === 'function') { const r = td(label); if (r && typeof r.then === 'function') await r; return; }
        const ms = baseDelayMs();
        if (ms > 0) await sleep(Math.min(ms, 1000));
      } catch { /* ignore */ }
    }

    const sessions = new Set();
    let connCounter = 0;
    const bootTag = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`; // conn keys must not reset-collide after restart/replay
    let closing = false;
    let closePromise = null;

    function baseEvent(session, kindName, extra = {}) {
      return {
        ts: Date.now(), proto: 'tds',
        kind: kindName, type: kindName, event: kindName,
        sid: session?.sid ?? null, ip: session?.clientKey ?? null, host: 'tds',
        conn: session ? `tds-${bootTag}-${session.counter}` : undefined,
        listenPort: session?.listenPort || port,
        negotiatedEncryption: session?.negotiatedEncryption ?? null,
        ...extra,
      };
    }
    function clearHandshakeTimer(session) {
      if (session?.handshakeTimer) { clearTimeout(session.handshakeTimer); session.handshakeTimer = null; }
    }
    function connGuid(session) {
      const h = (n, ...k) => { try { return String(W.hex(n, ...k)).padStart(n, '0'); } catch { return '0'.repeat(n); } };
      return `${h(8, 'tds', 'guid', session.counter)}-${h(4, 'tds', 'guid4', session.counter)}-${h(4, 'tds', 'guid5', session.counter)}-${h(4, 'tds', 'guid6', session.counter)}-${h(12, 'tds', 'guid7', session.counter)}`;
    }
    function finalize(session, reason) {
      if (session.finalized) return;
      session.finalized = true;
      emitTo(baseEvent(session, 'tds_disconnect', {
        bytes: session.bytesIn, messages: session.messages,
        durationMs: Math.max(0, Date.now() - session.startedAt), reason: reason || session.endReason || 'eof',
      }));
    }
    function armTimeout(session) {
      if (!session.socket || session.closed) return;
      const ms = idleMs === 0 ? 0 : (!session.firstSeen ? firstPacketMs : idleMs);
      try { session.socket.setTimeout(ms > 0 ? ms : 0, () => endSession(session, 'timeout')); } catch { /* ignore */ }
    }
    function endSession(session, reason) {
      clearHandshakeTimer(session);
      if (session.closed) { try { session.socket.destroy(); } catch { } return; }
      session.closed = true;
      session.endReason = reason || 'eof';
      finalize(session, session.endReason);
      try { session.socket.destroy(); } catch { /* ignore */ }
    }
    function malformed(session, reason) {
      emitTo(baseEvent(session, 'tds_malformed', { reason }));
      endSession(session, reason);
    }
    function send(session, type, payload) {
      if (session.closed || session.socket.destroyed) return false;
      const framed = frameMessage(type, payload, session.spid || 0, session.packetSize || DEFAULT_PACKET);
      session.bytesOut += framed.length;
      try { session.socket.write(framed); return true; } catch { return false; }
    }
    function sendAndClose(session, type, payload) {
      const framed = frameMessage(type, payload, session.spid || 0, session.packetSize || DEFAULT_PACKET);
      session.bytesOut += framed.length;
      session.closed = true;
      session.endReason = session.endReason || 'server-close';
      try {
        session.socket.end(framed, () => { try { session.socket.destroy(); } catch { } });
      } catch { try { session.socket.destroy(); } catch { } }
      finalize(session, 'auth-deny');
    }
    // TLS upgrade after an ENCRYPT_ON PreLogin reply. Any failure is a
    // close + event; the session is never downgraded to plaintext midway.
    function tlsHandshakeFailed(session) {
      clearHandshakeTimer(session);
      if (session.tlsFailed || session.closed) {
        try { session.tlsSocket?.destroy(); } catch { /* ignore */ }
        try { session.socket?.destroy(); } catch { /* ignore */ }
        return;
      }
      session.tlsFailed = true;
      session.tlsPending = false;
      session.tlsUpgrading = false;
      malformed(session, 'tls_handshake_failed');
      try { session.tlsSocket?.destroy(); } catch { /* ignore */ }
    }
    function armTlsHandshakeTimeout(session) {
      clearHandshakeTimer(session);
      if (!(tlsHandshakeMs > 0)) return;
      session.handshakeTimer = setTimeout(() => {
        session.handshakeTimer = null;
        if (!session.closed && session.tlsPending && !session.tlsActive) tlsHandshakeFailed(session);
      }, tlsHandshakeMs);
      session.handshakeTimer.unref?.();
    }
    async function startTlsUpgrade(session) {
      if (session.tlsUpgrading || session.tlsActive || session.closed) return;
      session.tlsUpgrading = true;
      clearHandshakeTimer(session); // the wait below carries its own timeout
      const raw = session.rawSocket || session.socket;
      let tlsSock = null;
      try {
        if (!secureContext) throw new Error('tls unavailable');
        // Detach the plaintext reader; the ClientHello bytes already read
        // into session.buf go back onto the raw socket for TLSSocket.
        try { raw.off('data', session.onRawData); } catch { /* ignore */ }
        try { raw.pause(); } catch { /* ignore */ }
        const leftover = session.buf;
        session.buf = Buffer.alloc(0);
        if (leftover.length) {
          if (leftover[0] !== 0x16 || (leftover.length >= 2 && leftover[1] !== 0x03)) throw new Error('not a ClientHello');
          try { raw.unshift(leftover); } catch { /* ignore */ }
        }
        tlsSock = new TLSSocket(raw, { isServer: true, secureContext, requestCert: false });
        session.tlsSocket = tlsSock;
        await waitForSecureConnect(tlsSock, tlsHandshakeMs > 0 ? tlsHandshakeMs : TLS_HANDSHAKE_MS);
        if (session.closed) { try { tlsSock.destroy(); } catch { /* ignore */ } return; }
        session.tlsActive = true;
        session.tlsPending = false;
        session.tlsUpgrading = false;
        session.socket = tlsSock;
        // Same session handlers, now speaking decrypted TDS framing.
        try {
          tlsSock.on('data', session.onRawData);
          tlsSock.on('end', session.onEnd);
          tlsSock.on('error', session.onError);
          tlsSock.on('close', session.onClose);
        } catch { /* ignore */ }
        armTimeout(session);
        try { tlsSock.resume(); } catch { /* ignore */ }
        let tlsVersion = null, cipher = null;
        try { tlsVersion = tlsSock.getProtocol(); } catch { /* ignore */ }
        try { cipher = tlsSock.getCipher?.()?.name || null; } catch { /* ignore */ }
        emitTo(baseEvent(session, 'tds_tls', {
          negotiatedEncryption: 'on', tlsVersion, cipher,
          certFingerprint: tlsMaterial?.fingerprint256 || null,
        }));
        pump(session);
      } catch {
        session.tlsUpgrading = false;
        try { tlsSock?.destroy(); } catch { /* ignore */ }
        tlsHandshakeFailed(session);
      }
    }

    function errTokenFor(info) {
      return errorToken(0xaa, {
        number: info.error.number, state: info.error.state, cls: info.error.cls,
        msg: info.error.msg, server: identity.shortHost,
      });
    }
    function answerTokens(info) {
      const parts = [info.pre];
      if (info.error) parts.push(errTokenFor(info));
      parts.push(doneToken(0xfd, info.status, 0, info.count));
      return Buffer.concat(parts);
    }

    async function handlePreLogin(session, payload) {
      let parsed;
      try { parsed = parsePreLogin(payload); } catch (e) { malformed(session, e.reason || 'malformed_prelogin'); return; }
      const requested = parsed.encryption;
      session.requestedEncryption = requested;
      const wantsTls = requested === ENC_ON || requested === ENC_REQ;
      if (wantsTls && (!secureContext || !tlsCertDer)) {
        // Never downgrade silently mid-exchange: no NOT_SUP reply, close.
        session.negotiatedEncryption = 'on';
        emitTo(baseEvent(session, 'tds_prelogin', {
          version: parsed.version, encryption: requested, requestedEncryption: requested,
          negotiatedEncryption: 'on', tlsError: 'cert_failed',
          instance: parsed.instance, mars: parsed.mars, fedauthrequired: parsed.fedauthrequired,
        }));
        malformed(session, 'tls_cert_failed');
        return;
      }
      session.negotiatedEncryption = wantsTls ? 'on' : 'notsup';
      emitTo(baseEvent(session, 'tds_prelogin', {
        version: parsed.version, encryption: requested, requestedEncryption: requested,
        negotiatedEncryption: session.negotiatedEncryption,
        instance: parsed.instance, mars: parsed.mars, fedauthrequired: parsed.fedauthrequired,
      }));
      if (wantsTls) {
        session.tlsPending = true;
        send(session, 0x04, buildPreLoginResponse(identity, { encryptionByte: ENC_ON, certDer: tlsCertDer }));
        armTlsHandshakeTimeout(session);
      } else {
        // OFF / NOT_SUP / absent: plaintext path, byte-identical to v1.
        send(session, 0x04, buildPreLoginResponse(identity));
      }
      // Resume parsing bytes pipelined behind this PreLogin (a ClientHello
      // on the TLS path, the next TDS packet on the plain path).
      pump(session);
    }

    async function handleLogin(session, payload) {
      let login;
      try { login = parseLogin7(payload); } catch (e) { malformed(session, e.reason || 'malformed_login'); return; }
      const sspi = login.sspiLen > 0;
      const integrated = !!(login.optionFlags2 & 0x80);
      const authMode = sspi ? 'sspi' : (integrated ? 'integrated' : 'sql');
      const password = login.password || '';
      const passwordMark = markOf(password);
      const requestedPacket = login.packetSize || 0;
      const effectivePacket = clampPacket(requestedPacket);
      const requestedDb = cleanText(login.database);
      const canonicalDb = knownDatabase(identity, requestedDb);
      session.sessionDb = canonicalDb || identity.defaultDatabase;
      session.requestedDatabase = requestedDb;
      session.language = cleanText(login.language) || 'us_english';
      session.rawUser = cleanText(login.rawUser);
      session.user = cleanText(login.user);
      session.domain = cleanText(login.domain);
      session.packetSize = DEFAULT_PACKET;
      session.spid = 51 + session.counter;

      let result = 'accept', denyReason = null;
      if (authMode !== 'sql') { result = 'deny'; denyReason = authMode; }
      else if (!login.rawUser || !password) { result = 'deny'; denyReason = 'empty_credentials'; }
      else if (W.checkCred && W.checkCred(password)) { result = 'accept'; }
      else {
        let denied = false;
        try { denied = !!W.chance(0.25, 'tds-deny', String(login.rawUser).toLowerCase(), passwordMark); } catch { denied = false; }
        if (denied) { result = 'deny'; denyReason = 'seed-deny'; }
      }
      const accepted = result === 'accept';
      emitTo(baseEvent(session, 'tds_login', {
        method: 'AUTH', path: '/tds/login', status: accepted ? 200 : 401, auth: accepted,
        user: censorText(session.user, true), rawUser: censorText(session.rawUser, true), domain: session.domain,
        credMark: passwordMark, passwordLen: password.length, passwordMark,
        app: cleanText(login.appName), cltInt: cleanText(login.cltIntName),
        host: cleanText(login.hostName), database: requestedDb,
        sessionDatabase: session.sessionDb, language: session.language,
        tdsVersion: login.tdsVersion, packetSize: requestedPacket,
        authMode, result, denyReason,
        clientPid: login.clientPid, clientProgVer: login.clientProgVer,
        optionFlags2: login.optionFlags2, sspiLen: login.sspiLen,
        featureExt: login.featureExt,
      }));
      captureTo({
        ts: Date.now(), rid: (() => { try { return W.hex(12, 'tds-rid', session.sid, session.counter); } catch { return session.sid; } })(),
        sid: session.sid, ip: session.clientKey, port, conn: session.counter, proto: 'tds', kind: 'tds_login',
        user: censorText(session.rawUser, true), credMark: passwordMark, authMode, result,
      });

      if (!accepted) {
        await delayFor('tds-login-deny');
        const msg = `Login failed for user '${session.rawUser || login.user}'. (ClientConnectionId: ${connGuid(session)})`;
        const payloadOut = Buffer.concat([
          errorToken(0xaa, { number: 18456, state: 1, cls: 14, msg, server: identity.shortHost, line: 1 }),
          doneToken(0xfd, DONE_ERROR, 0, 0),
        ]);
        sendAndClose(session, 0x04, payloadOut);
        return;
      }
      session.authed = true;
      session.packetSize = effectivePacket;
      await delayFor('tds-login');
      const tokens = Buffer.concat([
        loginAckToken(identity, login.tdsVersion),
        envChange(1, session.sessionDb, ''),
        envChange(2, session.language, ''),
        envChange(4, String(effectivePacket), String(requestedPacket || 512)),
        envChange(7, COLLATION, Buffer.alloc(0), true),
        doneToken(0xfd, DONE_FINAL, 0, 0),
      ]);
      send(session, 0x04, tokens);
    }

    function emitQuery(session, sqlText, source, info) {
      const sql500 = trunc(String(sqlText ?? ''), 500);
      emitTo(baseEvent(session, 'tds_query', {
        method: 'QUERY', path: '/tds/query',
        user: censorText(session.rawUser, true), database: session.sessionDb,
        sql: sql500, sqlTruncated500: sql500, source, answer: info.answer,
        ...(info.error ? { errorNumber: info.error.number } : {}),
      }));
      captureTo({
        ts: Date.now(), rid: (() => { try { return W.hex(12, 'tds-rid', session.sid, session.counter); } catch { return session.sid; } })(),
        sid: session.sid, ip: session.clientKey, port, conn: session.counter, proto: 'tds', kind: 'tds_query',
        user: censorText(session.rawUser, true), database: session.sessionDb,
        sql: censorText(sql500), source, answer: info.answer,
      });
    }

    async function handleBatch(session, payload) {
      const sqlText = batchText(payload);
      const info = classifySql(sqlText, session, identity);
      emitQuery(session, sqlText, 'batch', info);
      if (info.hasRows) await delayFor('tds-row');
      if (session.closed) return;
      send(session, 0x04, answerTokens(info));
    }

    async function handleRpc(session, payload) {
      const rpc = parseRpc(payload);
      const proc = rpc.procName || '';
      const procLower = proc.toLowerCase();
      const paramsTruncated = rpc.params.map((p) => ({
        name: p.name, type: p.type,
        value: typeof p.value === 'string' ? trunc(p.value, 200) : p.value,
      }));
      emitTo(baseEvent(session, 'tds_rpc', { proc, procId: rpc.procId, params: paramsTruncated, paramsTruncated }));

      const isExecFamily = procLower === 'sp_executesql' || procLower === 'sp_prepexec' || procLower === 'sp_prepexecoption' || procLower === 'sp_prepare' || procLower === 'sp_unprepare';
      let stmtParam = rpc.params.find((p) => typeof p.value === 'string' && (p.name.toLowerCase() === 'stmt' || p.name.toLowerCase() === 'statement' || p.name.toLowerCase().includes('stmt')));
      if (!stmtParam && isExecFamily) stmtParam = rpc.params.find((p) => typeof p.value === 'string');
      const doneProc = doneToken(0xfe, DONE_FINAL, 0, 0);
      const rs = returnStatus(0);

      if (isExecFamily && stmtParam) {
        const info = classifySql(stmtParam.value, session, identity);
        emitQuery(session, stmtParam.value, `rpc:${procLower}`, info);
        if (info.hasRows) await delayFor('tds-row');
        if (session.closed) return;
        const parts = [info.pre];
        if (info.error) {
          parts.push(errTokenFor(info), doneToken(0xff, DONE_ERROR, 0, 0));
        } else {
          parts.push(doneToken(0xff, info.status, 0, info.count));
        }
        parts.push(rs, doneProc);
        send(session, 0x04, Buffer.concat(parts));
        return;
      }
      if (session.closed) return;
      if (METADATA_PROCS.has(procLower) || procLower.startsWith('sp_help') || procLower.startsWith('sp_table') || procLower.startsWith('sp_column')) {
        send(session, 0x04, Buffer.concat([colMetadataToken([]), rs, doneProc]));
      } else {
        send(session, 0x04, Buffer.concat([rs, doneProc]));
      }
    }

    function unauthenticated(session) {
      const msg = `Login failed for user '${session.rawUser || ''}'. (ClientConnectionId: ${connGuid(session)})`;
      const payloadOut = Buffer.concat([
        errorToken(0xaa, { number: 18456, state: 1, cls: 14, msg, server: identity.shortHost }),
        doneToken(0xfd, DONE_ERROR, 0, 0),
      ]);
      emitTo(baseEvent(session, 'tds_malformed', { reason: 'query_before_login' }));
      sendAndClose(session, 0x04, payloadOut);
    }

    async function handleMessage(session, type, payload) {
      if (session.closed) return;
      session.messages++;
      if (session.messages > maxMessages || Date.now() - session.startedAt > maxSessionMs) { endSession(session, 'limit'); return; }
      // After an ENCRYPT_ON reply, plaintext TDS messages are a downgrade
      // attempt: close + event instead of capturing a plaintext login.
      if (session.negotiatedEncryption === 'on' && !session.tlsActive) {
        malformed(session, 'tls_expected');
        return;
      }
      if (type === 0x12) return handlePreLogin(session, payload);
      if (type === 0x10) return handleLogin(session, payload);
      if (type === 0x01) { if (!session.authed) return unauthenticated(session); return handleBatch(session, payload); }
      if (type === 0x03) { if (!session.authed) return unauthenticated(session); return handleRpc(session, payload); }
      if (type === 0x06) {
        emitTo(baseEvent(session, 'tds_attention', {}));
        send(session, 0x04, doneToken(0xfd, DONE_ATTN, 0, 0));
        return;
      }
      if (type === 0x07 || type === 0x0e || type === 0x11) {
        emitTo(baseEvent(session, 'tds_malformed', { reason: 'unsupported_type', packetType: type, len: payload.length }));
        await delayFor('tds-unsupported');
        endSession(session, 'unsupported_type');
        return;
      }
      emitTo(baseEvent(session, 'tds_malformed', { reason: 'unknown_type', packetType: type, len: payload.length }));
      endSession(session, 'unknown_type');
    }

    function pump(session) {
      while (!session.closed && !session.socket.destroyed) {
        const buf = session.buf;
        if (session.tlsUpgrading) return; // ClientHello is inside TLSSocket now
        if (session.tlsPending && !session.tlsActive) {
          if (buf.length === 0) return;
          if (buf[0] !== 0x16 || (buf.length >= 2 && buf[1] !== 0x03)) {
            tlsHandshakeFailed(session);
            return;
          }
          if (buf.length < 2) return; // fragmented ClientHello prefix; wait for more
          startTlsUpgrade(session).catch(() => tlsHandshakeFailed(session));
          return;
        }
        if (!session.firstSeen && buf.length >= 2 && buf[0] === 0x16 && buf[1] === 0x03) {
          emitTo(baseEvent(session, 'tds_prelogin', { kind: 'tls_first' }));
          emitTo(baseEvent(session, 'tds_malformed', { reason: 'tls_first' }));
          delayFor('tds-tls-first').then(() => endSession(session, 'tls_first')).catch(() => endSession(session, 'tls_first'));
          return;
        }
        if (buf.length < 8) {
          if (buf.length > MAX_BUFFER) malformed(session, 'oversize');
          return;
        }
        const type = buf[0], status = buf[1];
        const hdrLen = buf.readUInt16BE(2);
        if (hdrLen < 8 || hdrLen > MAX_HEADER) { malformed(session, 'bad_length'); return; }
        if (buf.length < hdrLen) {
          if (buf.length > MAX_BUFFER) malformed(session, 'oversize');
          return;
        }
        const packet = buf.subarray(0, hdrLen);
        session.buf = buf.subarray(hdrLen);
        session.firstSeen = true;
        armTimeout(session);
        if (status & 0x08) session.resets++;
        if (session.messageBytes === 0) session.messageType = type;
        session.messageParts.push(packet.subarray(8));
        session.messageBytes += packet.length - 8;
        if (session.messageBytes > MAX_MESSAGE) { malformed(session, 'oversize'); return; }
        if (!(status & 0x01)) continue; // EOM not set: keep assembling
        const payload = Buffer.concat(session.messageParts);
        const msgType = session.messageType;
        session.messageParts = [];
        session.messageBytes = 0;
        session.messageType = 0;
        session.queue = session.queue
          .then(() => handleMessage(session, msgType, payload))
          .catch(() => { if (!session.closed) endSession(session, 'error'); });
        try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(session.queue); } catch { /* ignore */ }
        // Pause after PreLogin: the handler decides plain vs TLS and
        // re-pumps, so pipelined bytes are never framed the wrong way.
        if (msgType === 0x12) return;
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
        socket, rawSocket: socket, tlsSocket: null,
        sid: String(sid), ip, clientKey: ckey, counter, listenPort: socket.localPort || port,
        buf: Buffer.alloc(0), messageParts: [], messageBytes: 0, messageType: 0,
        queue: Promise.resolve(), closed: false, finalized: false,
        firstSeen: false, authed: false,
        requestedEncryption: null, negotiatedEncryption: null,
        tlsPending: false, tlsActive: false, tlsFailed: false, tlsUpgrading: false,
        handshakeTimer: null, onRawData: null, onEnd: null, onError: null, onClose: null,
        rawUser: '', user: '', domain: '', sessionDb: identity.defaultDatabase,
        requestedDatabase: '', language: 'us_english',
        packetSize: DEFAULT_PACKET, spid: 0,
        bytesIn: 0, bytesOut: 0, messages: 0, resets: 0,
        startedAt: Date.now(), endReason: null,
      };
      try { if (ctx.allow && ctx.allow(ip) === false) { socket.destroy(); return; } } catch { /* allow errors do not kill listener */ }
      if (sessions.size >= maxConns) { try { socket.destroy(); } catch { } return; }
      sessions.add(session);
      armTimeout(session);
      // Named handlers so the TLS upgrade can detach the plaintext reader
      // from the raw socket and re-attach the same logic to the TLSSocket.
      session.onRawData = (chunk) => {
        session.bytesIn += chunk.length;
        session.buf = session.buf.length ? Buffer.concat([session.buf, chunk]) : chunk;
        if (session.buf.length > MAX_BUFFER) { malformed(session, 'oversize'); return; }
        try { pump(session); } catch { endSession(session, 'error'); }
      };
      session.onEnd = () => { if (!session.closed) { session.closed = true; finalize(session, 'eof'); } sessions.delete(session); clearHandshakeTimer(session); try { session.socket.destroy(); } catch { } };
      session.onError = () => { if (!session.closed) { session.closed = true; } finalize(session, session.endReason || 'eof'); };
      session.onClose = () => { sessions.delete(session); clearHandshakeTimer(session); if (!session.closed) session.closed = true; finalize(session, session.endReason || 'eof'); };
      socket.on('data', session.onRawData);
      socket.on('end', session.onEnd);
      socket.on('error', session.onError);
      socket.on('close', session.onClose);
    });
    server.on('error', () => { /* listen errors surface via the listen promise below */ });

    const actualPort = await new Promise((resolve, reject) => {
      const onErr = (e) => { server.removeListener('listening', onOk); reject(e); };
      const onOk = () => { server.removeListener('error', onErr); resolve(server.address().port); };
      server.once('error', onErr);
      server.once('listening', onOk);
      server.listen(port, host);
    });

    async function drain() {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        const queues = [...sessions].map((s) => s.queue.catch(() => {}));
        let timer = null;
        const deadline = new Promise((r) => { timer = setTimeout(r, Math.max(0, drainMs)); });
        await Promise.race([Promise.allSettled(queues), deadline]);
        if (timer) clearTimeout(timer);
        for (const s of [...sessions]) {
          s.closed = true;
          clearHandshakeTimer(s);
          try { s.socket.destroy(); } catch { }
          finalize(s, s.endReason || 'server-close');
        }
        sessions.clear();
        await new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
      })();
      return closePromise;
    }
    const close = async () => drain();
    close.port = actualPort;
    close.server = server;
    close.drain = drain;
    close.close = close;
    close.address = () => server.address();
    return close;
  },
};

export default descriptor;
