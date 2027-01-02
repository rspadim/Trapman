// SMB/Samba honeypot listener (phase 3, docs/specs/smb.md).
//
// Passive, deterministic Server 2022 persona on TCP/445: SMB2 dialects
// 2.0.2..3.1.1, SPNEGO/NTLMSSP session setup verified against seeded weak
// passwords (or guest), read-only decoy shares with bait files carrying
// cross-service honeytokens. No outbound traffic, no real filesystem access:
// every byte served is generated from the world view held in RAM.
//
// Deviations from the spec text, by decision in the task contract:
//  - SMB1 subset is OFF unless cfg.smb1 / HP_SMB1=1 (spec SS5 defaults it on;
//    the multi-protocol SMB2 path works regardless).
//  - NetNTLMv2 crackable material goes only to the capture channel; events
//    carry a keyed censor mark (spec SS8 emits it in smb.session instead).
//  - QUERY_DIRECTORY opcode is 0x000E and QUERY_INFO class ids are the real
//    NT ones (4/5/18/9); spec SS6 lists 0x14 / classes 0,1. Both spellings
//    are accepted (opcode 0x14 alias, class 0->basic, 1->standard).
//  - Signing verification for verified sessions is deferred (spec SS10 MVP);
//    we never require signing/encryption and always send zero signatures.
//  - QUERY_DIRECTORY classes 37 (FileIdBothDirectoryInfo, the class Windows
//    and Samba clients actually request) and 38 (FileIdFullDirectoryInfo)
//    are implemented alongside 1/2/3/12 with 8-byte entry alignment.
//  - IPC$ named pipes implement a minimal DCERPC layer: a Bind PDU gets a
//    BindAck (contexts accepted when NDR transfer syntax is offered) and
//    every other PDU (request/alter/shutdown/...) gets a Fault PDU, so RPC
//    clients fail at the RPC layer instead of hanging on a denied pipe
//    read/write. srvsvc/wkssvc/samr/... NDR stub operations are NOT
//    implemented: `smbclient -L //host` will negotiate/bind successfully
//    and then fail the NetrShareEnum* call with an RPC fault instead of
//    listing shares (no share enumeration over RPC is faked). SMB1 pipe
//    transceive is likewise deferred (SMB2 pipe path only). Pipe reads
//    ignore the file offset (sequential stream, chunked at MaxReadSize)
//    and an empty pipe returns STATUS_END_OF_FILE rather than blocking.
import net from 'node:net';
import { createCipheriv, createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { makeSeed } from '../seed.js';
import { wireguardKeys } from './wireguard.js';
import { zipBaitFor, excelBaitFor, buildNestedZipBait } from '../zipbait.js';
import { makeContentStore } from '../contentstore.js';

// ---------------------------------------------------------------- constants
const ST = {
  SUCCESS: 0x00000000,
  END_OF_FILE: 0xc0000011,
  NO_MORE_FILES: 0x80000006,
  MORE_PROCESSING: 0xc0000016,
  INVALID_HANDLE: 0xc0000008,
  OBJECT_NAME_NOT_FOUND: 0xc0000034,
  ACCESS_DENIED: 0xc0000022,
  IO_DEVICE_ERROR: 0xc0000185,
  LOGON_FAILURE: 0xc000006d,
  NOT_SUPPORTED: 0xc00000bb,
  INVALID_PARAMETER: 0xc000000d,
  NOT_IMPLEMENTED: 0xc0000002,
};
// FSCTL codes handled for named pipes (MS-SMB2 2.2.31 / MS-FSCC 2.3).
const FSCTL = {
  PIPE_PEEK: 0x0011400c,
  PIPE_WAIT: 0x00110018,
  PIPE_TRANSCEIVE: 0x0011c017,
};
// DCERPC connection-oriented PDU types (MS-RPCE) subset used on IPC$ pipes.
const RPC_PTYPE = { REQUEST: 0x00, RESPONSE: 0x02, FAULT: 0x03, BIND: 0x0b, BIND_ACK: 0x0c };
const RPC_FAULT = {
  PROTO_ERROR: 0x1c01000b, // nca_s_proto_error: malformed PDU / version
  UNSUPPORTED_TYPE: 0x1c010017, // nca_s_unsupported_type: operation not implemented here
};
const ST_NAME = new Map(Object.entries(ST).map(([k, v]) => [v, `STATUS_${k}`]));
const stName = (s) => ST_NAME.get(s) || `0x${(s >>> 0).toString(16).padStart(8, '0')}`;

// SMB2 command codes (MS-SMB2 2.2.1.2). QUERY_DIRECTORY is 0x000E.
const CMD = {
  NEGOTIATE: 0x0000, SESSION_SETUP: 0x0001, LOGOFF: 0x0002, TREE_CONNECT: 0x0003,
  TREE_DISCONNECT: 0x0004, CREATE: 0x0005, CLOSE: 0x0006, FLUSH: 0x0007, READ: 0x0008,
  WRITE: 0x0009, LOCK: 0x000a, IOCTL: 0x000b, CANCEL: 0x000c, ECHO: 0x000d,
  QUERY_DIRECTORY: 0x000e, CHANGE_NOTIFY: 0x000f, QUERY_INFO: 0x0010, SET_INFO: 0x0011,
  OPLOCK_BREAK: 0x0012,
};
const CMD_NAME = new Map(Object.entries(CMD).map(([k, v]) => [v, k]));
const DIALECTS = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
const MAX_FRAME = 64 * 1024;
const MAX_READ = 64 * 1024;
const FILETIME_EPOCH = 11644473600000n; // 1601 -> 1970 in ms

// NTLMSSP negotiate flags.
const NTLM = {
  UNICODE: 0x00000001, OEM: 0x00000002, REQUEST_TARGET: 0x00000004,
  NTLM: 0x00000200, ANONYMOUS: 0x00000800, DOMAIN_SUPPLIED: 0x00001000,
  WORKSTATION_SUPPLIED: 0x00002000, ALWAYS_SIGN: 0x00008000,
  TARGET_TYPE_DOMAIN: 0x00010000, TARGET_INFO: 0x00080000, VERSION: 0x02000000,
  NTLM_128: 0x20000000, KEY_EXCH: 0x40000000, NTLM_56: 0x80000000,
};
// Spec SS3 Type 2 flag mask. ALWAYS_SIGN is deliberately NOT echoed even
// when the client offers it: this persona never signs (see the signing
// note in hNegotiate), and advertising ALWAYS_SIGN would claim signing
// behaviour we do not implement (clients then sign requests at the NTLM
// layer). Clearing the bit only keeps the flags honest - a default
// SMB3.1.1 stock client still requires signed responses via its offered
// SigningCapabilities and refuses the authenticated session client-side
// (live-verified 2027-01-02; see docs/evidence/smb.md).
const TYPE2_MASK = NTLM.UNICODE | NTLM.REQUEST_TARGET | NTLM.NTLM |
  NTLM.NTLM_128 | NTLM.KEY_EXCH | NTLM.VERSION | NTLM.TARGET_TYPE_DOMAIN | NTLM.TARGET_INFO;

// ------------------------------------------------------------ small helpers
const sleep = (ms) => new Promise((r) => { const t = setTimeout(r, ms); t.unref?.(); });
const align8 = (n) => (n + 7) & ~7;
const utf16le = (s) => Buffer.from(String(s), 'utf16le');
const def16le = (b, o) => (o + 1 < b.length ? b.toString('utf16le', o, o + ((b.length - o) & ~1)) : '');
function read16leStr(buf, off, len) {
  if (off < 0 || len < 0 || off + len > buf.length) throw new RangeError('string field out of range');
  return buf.toString('utf16le', off, off + len);
}
function filetimeOf(ms) { return (BigInt(Math.trunc(ms)) + FILETIME_EPOCH) * 10000n; }
function fnmatch(pattern, name) {
  const p = String(pattern).toLowerCase(), n = String(name).toLowerCase();
  let pi = 0, ni = 0, star = -1, retry = 0;
  while (ni < n.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === n[ni])) { pi++; ni++; }
    else if (pi < p.length && p[pi] === '*') { star = pi++; retry = ni; }
    else if (star >= 0) { pi = star + 1; ni = ++retry; }
    else return false;
  }
  while (pi < p.length && p[pi] === '*') pi++;
  return pi === p.length;
}
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// ------------------------------------------------------------- crypto: MD4
// Pure-JS MD4 (RFC 1320): Node 24 removed MD4 from the OpenSSL provider.
function md4(input) {
  const msg = Buffer.isBuffer(input) ? input : Buffer.from(String(input));
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const buf = Buffer.alloc(msg.length + 1 + padLen + 8);
  msg.copy(buf);
  buf[msg.length] = 0x80;
  buf.writeBigUInt64LE(bitLen, buf.length - 8);
  const F = (x, y, z) => (x & y) | (~x & z);
  const G = (x, y, z) => (x & y) | (x & z) | (y & z);
  const H = (x, y, z) => x ^ y ^ z;
  const rol = (x, n) => ((x << n) | (x >>> (32 - n))) | 0;
  let a = 0x67452301 | 0, b = 0xefcdab89 | 0, c = 0x98badcfe | 0, d = 0x10325476 | 0;
  const X = new Array(16);
  const rounds = [
    { fn: F, add: 0, shifts: [3, 7, 11, 19], order: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] },
    { fn: G, add: 0x5a827999, shifts: [3, 5, 9, 13], order: [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15] },
    { fn: H, add: 0x6ed9eba1, shifts: [3, 9, 11, 15], order: [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15] },
  ];
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = buf.readInt32LE(off + i * 4);
    const s = [a, b, c, d];
    for (const r of rounds) {
      for (let t = 0; t < 16; t++) {
        const tgt = [0, 3, 2, 1][t % 4];
        const o1 = (tgt + 1) % 4, o2 = (tgt + 2) % 4, o3 = (tgt + 3) % 4;
        s[tgt] = rol((s[tgt] + r.fn(s[o1], s[o2], s[o3]) + X[r.order[t]] + r.add) | 0, r.shifts[t % 4]);
      }
    }
    a = (a + s[0]) | 0; b = (b + s[1]) | 0; c = (c + s[2]) | 0; d = (d + s[3]) | 0;
  }
  const out = Buffer.alloc(16);
  out.writeInt32LE(a, 0); out.writeInt32LE(b, 4); out.writeInt32LE(c, 8); out.writeInt32LE(d, 12);
  return out;
}
// Pure-JS RC4: also absent from Node 24/OpenSSL 3. Not used on the MVP auth
// path (KEY_EXCH session keys are never decrypted); kept as a helper and
// pinned by a known-answer test.
function rc4(key, data) {
  const k = Buffer.isBuffer(key) ? key : Buffer.from(String(key));
  const m = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
  const S = Array.from({ length: 256 }, (_, i) => i);
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + S[i] + k[i % k.length]) & 255;
    [S[i], S[j]] = [S[j], S[i]];
  }
  const out = Buffer.alloc(m.length);
  let ii = 0; j = 0;
  for (let n = 0; n < m.length; n++) {
    ii = (ii + 1) & 255;
    j = (j + S[ii]) & 255;
    [S[ii], S[j]] = [S[j], S[ii]];
    out[n] = m[n] ^ S[(S[ii] + S[j]) & 255];
  }
  return out;
}
const hmacMd5 = (key, data) => createHmac('md5', key).update(data).digest();
const sha512 = (data) => createHash('sha512').update(data).digest();
const ntHashOf = (password) => md4(utf16le(password));
// SMB2 message signing is intentionally not implemented (see the
// SecurityMode note in hNegotiate for the captured-vector search record).

// ------------------------------------------------------------ world adapter
// The listener only uses world through this narrow surface (spec SS3/SS5/SS6),
// so a minimal fake world in tests still works.
const FALLBACK_FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas'];
const FALLBACK_LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Petrov', 'Falk', 'Brandt'];
function makeAdapter(world, cfg = {}) {
  const seedLike = world && typeof world.hex === 'function' ? world
    : (world && world.seed && typeof world.seed.hex === 'function' ? world.seed : null);
  const local = seedLike ? null : makeSeed(String(cfg.secret || 'smb-fallback-secret'));
  const src = seedLike || local;
  const hex = (...a) => src.hex(...a);
  const int = (max, ...k) => src.int(max, ...k);
  const pick = (list, ...k) => src.pick(list, ...k);
  const chance = (p, ...k) => src.chance(p, ...k);
  const same = typeof src.same === 'function' ? (x, y) => src.same(x, y)
    : (x, y) => x.length === y.length && timingSafeEqual(Buffer.from(x), Buffer.from(y));
  const epoch = world && typeof world.epoch === 'number' ? world.epoch : Date.parse(cfg.epoch || '2026-12-20');
  const base = (world && world.base) || cfg.domain || 'example.local';
  const person = (n) => {
    if (world && typeof world.person === 'function') { try { return world.person(n); } catch { /* fall through */ } }
    const first = pick(FALLBACK_FIRST, 'first', n), last = pick(FALLBACK_LAST, 'last', n);
    return {
      name: `${first} ${last}`, login: `${first[0]}${last}${n}`.toLowerCase(),
      email: `${first}.${last}${n}@${base}`.toLowerCase(), team: 'ops',
    };
  };
  const date = (daysBack, ...k) => {
    if (world && typeof world.date === 'function') { try { return world.date(daysBack, ...k); } catch { /* fall through */ } }
    return new Date(epoch - int(Math.max(1, Math.floor(daysBack * 86400)), 'date', ...k) * 1000).toISOString().replace('.000', '');
  };
  const cred = (label, sid, ...k) => {
    if (world && typeof world.cred === 'function') { try { return world.cred(label, sid, ...k); } catch { /* fall through */ } }
    const prefix = cfg.tokenPrefix || 'twk';
    return `${prefix}_${sid}${hex(28, 'cred', label, sid)}`;
  };
  const url = (label, path = '') => {
    if (world && typeof world.url === 'function') { try { return world.url(label, path); } catch { /* fall through */ } }
    return `https://${label}.${base}${path}`;
  };
  const child = (label, ...k) => {
    if (world && typeof world.child === 'function') { try { return world.child(label, ...k); } catch { /* fall through */ } }
    return `${pick(['api', 'mail', 'vault', 'db', 'idp'], 'smb-child', label, ...k)}-ops-000000`;
  };
  return { hex, int, pick, chance, same, epoch, base, person, date, cred, url, child, raw: world || null };
}

// Seeded weak-password pool (spec SS3): word + 0..99, per login.
const WEAK_PASSWORDS = ['Password', 'Summer', 'Winter', 'Welcome', 'Letmein', 'Qwerty',
  'Admin', 'Secret', 'Dragon', 'Monkey', 'Sunshine', 'Football', 'Shadow', 'Master',
  'Hello123', 'ChangeMe', 'Company', 'Office', 'Spring', 'Autumn'];
function weakPasswordFor(W, login) {
  return `${W.pick(WEAK_PASSWORDS, 'smb', 'pw', login)}${W.int(100, 'smb', 'pwd', login)}`;
}
const isAdminFor = (W, login) => W.chance(0.25, 'smb', 'admin', login);
function usersPool(W) {
  const pool = new Map();
  for (let i = 0; i < 128; i++) {
    const p = W.person(i);
    const login = String(p.login || '').toLowerCase();
    if (!login || pool.has(login)) continue;
    pool.set(login, { login, person: p, weakPw: weakPasswordFor(W, login), isAdmin: isAdminFor(W, login) });
  }
  return pool;
}

// --------------------------------------------------------------- DER/SPNEGO
function derLenBytes(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 255);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const derTlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLenBytes(content.length), content]);
const OID_SPNEGO = Buffer.from([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
function gssWrap(inner) { return derTlv(0x60, Buffer.concat([OID_SPNEGO, inner])); }
const OID_NTLMSSP = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]);
function buildNegTokenResp(state, token) {
  const parts = [];
  if (state !== null && state !== undefined) parts.push(derTlv(0xa0, derTlv(0x0a, Buffer.from([state]))));
  // supportedMech [1]: Windows/Samba parsers expect it present alongside the
  // responseToken in challenge responses (smbclient rejects it as an
  // invalid SPNEGO token otherwise — verified against Samba 4.23).
  if (token && token.length) parts.push(derTlv(0xa1, OID_NTLMSSP));
  if (token && token.length) parts.push(derTlv(0xa2, derTlv(0x04, token)));
  // Raw NegTokenResp form ([1] EXPLICIT around the SEQUENCE), as Samba
  // sends it: smbclient's SPNEGO parser rejects the GSS 0x60-wrapped form
  // here with NT_STATUS_INVALID_PARAMETER (verified against Samba 4.23).
  return derTlv(0xa1, derTlv(0x30, Buffer.concat(parts)));
}
function derReadLen(buf, off) {
  if (off >= buf.length) throw new RangeError('der truncated');
  let n = buf[off++];
  if (n < 128) return { len: n, next: off };
  const count = n & 0x7f;
  if (count === 0 || count > 4 || off + count > buf.length) throw new RangeError('der length');
  let len = 0;
  for (let i = 0; i < count; i++) len = len * 256 + buf[off++];
  return { len, next: off };
}
function unwrapSpnego(buf) {
  // Returns the mechToken bytes, or null when the NegTokenInit carries none.
  try {
    if (!buf.length || buf[0] !== 0x60) throw new Error('not gss');
    let { next } = derReadLen(buf, 1);
    // skip OID
    if (buf[next] !== 0x06) throw new Error('oid');
    next = derReadLen(buf, next + 1).next;
    // skip oid value
    const oidLen = derReadLen(buf, next - 1).len;
    next += oidLen;
    // [0] explicit wrapping the SEQUENCE in some encoders; tolerate both.
    if (buf[next] === 0xa0) { const r = derReadLen(buf, next + 1); next = r.next; }
    if (buf[next] !== 0x30) throw new Error('seq');
    const seq = derReadLen(buf, next + 1);
    let p = seq.next;
    const end = Math.min(buf.length, seq.next + seq.len);
    while (p < end) {
      const tag = buf[p];
      const r = derReadLen(buf, p + 1);
      const contentEnd = Math.min(buf.length, r.next + r.len);
      if (tag === 0xa2) {
        // responseToken/mechToken [2] -> OCTET STRING inside
        let q = r.next;
        if (buf[q] === 0x04) {
          const o = derReadLen(buf, q + 1);
          return buf.subarray(o.next, Math.min(buf.length, o.next + o.len));
        }
        return buf.subarray(r.next, contentEnd);
      }
      p = r.next + r.len;
      if (r.len < 0) break;
    }
    return null;
  } catch {
    const at = buf.indexOf(Buffer.from('NTLMSSP\0'));
    return at >= 0 ? buf.subarray(at) : null;
  }
}
function classifySecurityBuffer(buf) {
  if (!buf || buf.length === 0) return { kind: 'empty', spnego: false, token: null };
  if (buf.subarray(0, 8).equals(Buffer.from('NTLMSSP\0'))) return { kind: 'ntlmssp', spnego: false, token: buf };
  if (buf[0] === 0x60) {
    const token = unwrapSpnego(buf);
    if (token && token.length >= 8 && token.subarray(0, 8).equals(Buffer.from('NTLMSSP\0'))) {
      return { kind: 'ntlmssp', spnego: true, token };
    }
    if (token && token.length) return { kind: 'unknown', spnego: true, token };
    return { kind: 'spnego-notoken', spnego: true, token: null };
  }
  // Raw SPNEGO NegTokenResp ([1] EXPLICIT SEQUENCE), as Samba sends for Type3:
  // still SPNEGO, so responses must be NegTokenResp-wrapped too.
  if (buf[0] === 0xa1) {
    const at = buf.indexOf(Buffer.from('NTLMSSP\0'));
    if (at >= 0) return { kind: 'ntlmssp', spnego: true, token: buf.subarray(at) };
    return { kind: 'spnego-notoken', spnego: true, token: null };
  }
  const at = buf.indexOf(Buffer.from('NTLMSSP\0'));
  if (at >= 0) return { kind: 'ntlmssp', spnego: buf[0] === 0x60, token: buf.subarray(at) };
  return { kind: 'unknown', spnego: false, token: buf };
}

// ------------------------------------------------------------------- NTLMSSP
function secField(buf, off) {
  const len = buf.readUInt16LE(off), max = buf.readUInt16LE(off + 2), offset = buf.readUInt32LE(off + 4);
  if (offset > buf.length || offset + len > buf.length) throw new RangeError('ntlm field out of range');
  return { len, max, offset, data: buf.subarray(offset, offset + len) };
}
const secText = (f) => (f && f.len ? f.data.toString('utf16le') : '');
function avList(items) {
  const parts = [];
  for (const [id, value] of items) {
    const v = Buffer.isBuffer(value) ? value : utf16le(value);
    const h = Buffer.alloc(4);
    h.writeUInt16LE(id, 0); h.writeUInt16LE(v.length, 2);
    parts.push(h, v);
  }
  return Buffer.concat(parts);
}
function parseAvs(data) {
  const avs = new Map();
  let p = 0;
  while (p + 4 <= data.length) {
    const id = data.readUInt16LE(p), len = data.readUInt16LE(p + 2);
    p += 4;
    if (id === 0) break;
    if (p + len > data.length) break;
    avs.set(id, data.subarray(p, p + len));
    p += len;
  }
  return avs;
}
function personaOf(W) {
  const hostShort = String(W.base.split('.')[0] || 'SERVER').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 15) || 'SERVER';
  const domainShort = String(W.base.split('.')[0] || 'DOMAIN').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 15) || 'DOMAIN';
  return {
    hostShort,
    domainShort,
    dnsDomain: W.base,
    dnsComputer: `${hostShort.toLowerCase()}.${W.base}`,
    guid: Buffer.from(W.hex(32, 'smb', 'guid'), 'hex'),
    epochFiletime: filetimeOf(W.epoch),
  };
}
function parseType1(buf) {
  if (buf.length < 16) throw new RangeError('type1 short');
  const flags = buf.readUInt32LE(12);
  let domain = '', host = '', version = null;
  if ((flags & NTLM.DOMAIN_SUPPLIED) && buf.length >= 24) { try { domain = secText(secField(buf, 16)); } catch { /* ignore */ } }
  if ((flags & NTLM.WORKSTATION_SUPPLIED) && buf.length >= 32) { try { host = secText(secField(buf, 24)); } catch { /* ignore */ } }
  if ((flags & NTLM.VERSION) && buf.length >= 40) version = buf.subarray(32, 40);
  return { flags, domain, host, version };
}
function buildType2(persona, challenge, clientFlags) {
  // Flag/AV/version shape mirrors a real Samba/Windows Type2 (captured
  // side-by-side): TARGET_TYPE_SERVER + IDENTIFY bits set (SIGN /
  // ALWAYS_SIGN deliberately clear - see the TYPE2_MASK note; this
  // persona never signs), target name is the server NetBIOS name, AV7
  // (flags) present, no timestamp AV, version 6.1.7601 rev 15.
  // smbclient's SPNEGO/NTLM parser rejects deviations from this shape
  // with NT_STATUS_INVALID_PARAMETER.
  const flags = (clientFlags & TYPE2_MASK) | NTLM.NTLM | NTLM.REQUEST_TARGET | NTLM.TARGET_INFO | 0x00000010 | 0x00020000 | 0x00800000;
  const targetName = utf16le(persona.hostShort);
  const avFlags = Buffer.alloc(8);
  avFlags.writeUInt32LE(2, 0);
  const info = avList([
    [2, persona.domainShort], [1, persona.hostShort],
    [4, persona.dnsDomain], [3, persona.dnsComputer],
    [7, avFlags], [0, Buffer.alloc(0)],
  ]);
  const withVersion = (flags & NTLM.VERSION) !== 0;
  const headerLen = withVersion ? 56 : 48;
  const out = Buffer.alloc(headerLen + targetName.length + info.length);
  out.write('NTLMSSP\0', 0, 'latin1');
  out.writeUInt32LE(2, 8);
  out.writeUInt16LE(targetName.length, 12); out.writeUInt16LE(targetName.length, 14);
  out.writeUInt32LE(headerLen, 16);
  out.writeUInt32LE(flags >>> 0, 20);
  challenge.copy(out, 24);
  // bytes 32..40: context, zero.
  const infoOff = headerLen + targetName.length;
  out.writeUInt16LE(info.length, 40); out.writeUInt16LE(info.length, 42);
  out.writeUInt32LE(infoOff, 44);
  if (withVersion) {
    out[48] = 6; out[49] = 1;
    out.writeUInt16LE(7601, 50);
    out[55] = 15; // NTLM revision W2K3
  }
  targetName.copy(out, headerLen);
  info.copy(out, infoOff);
  return out;
}
function parseType3(buf) {
  if (buf.length < 64) throw new RangeError('type3 short');
  const lm = secField(buf, 12);
  const nt = secField(buf, 20);
  const domainF = secField(buf, 28);
  const userF = secField(buf, 36);
  const wsF = secField(buf, 44);
  const sessKeyF = secField(buf, 52);
  const flags = buf.readUInt32LE(60);
  let version = null;
  if ((flags & NTLM.VERSION) && buf.length >= 72) version = buf.subarray(64, 72);
  return {
    lm: lm.data, nt: nt.data,
    domain: secText(domainF), user: secText(userF), workstation: secText(wsF),
    sessionKey: sessKeyF.data,
    flags, version,
  };
}
function netNtlmv2String(user, domain, serverChallenge, ntResponse) {
  const proof = ntResponse.subarray(0, 16).toString('hex');
  const blob = ntResponse.subarray(16).toString('hex');
  return `${user}::${domain}:${serverChallenge.toString('hex')}:${proof}:${blob}`;
}
function osString(version) {
  if (!version || version.length < 4) return '';
  return `Windows ${version[0]}.${version[1]} build ${version.readUInt16LE(2)}`;
}

// ------------------------------------------------------------- fake shares/FS
const DISK_NAMES = ['Files', 'Shared', 'Backup', 'Transfer', 'Docs', 'Data', 'Archive', 'Public', 'Projects', 'Scans'];
const SUBDIR_NAMES = ['Archive', 'Backups', 'Finance', 'HR', 'IT', 'Projects', 'Scans', 'Users', 'Legal', 'Ops'];
const TEXT_NAMES = ['README.txt', 'notes.txt', 'memo.txt', 'handbook.txt', 'plan.txt', 'report.txt', 'handoff.txt', 'internal-notes.txt'];
const BAIT_NAMES = ['credentials.txt', 'keys.txt'];
const BLOB_NAMES = ['backup.zip', 'vault.kdbx', 'archive-2024.zip', 'snapshot.kdbx', 'export.zip', 'full-backup.zip'];
const blobKind = (n) => (n === 'full-backup.zip' ? 'bomb' : n.endsWith('.zip') ? 'zip' : 'blob');
const PIPES = ['srvsvc', 'wkssvc', 'samr', 'lsarpc', 'netlogon'];
function shareNames(W) {
  const count = 3 + W.int(2, 'smb', 'share-count');
  const out = [];
  for (let i = 0; out.length < count && i < 40; i++) {
    const n = W.pick(DISK_NAMES, 'smb', 'share', i);
    if (!out.includes(n)) out.push(n);
  }
  for (const n of DISK_NAMES) { if (out.length >= count) break; if (!out.includes(n)) out.push(n); }
  return out;
}
function entryTimes(W, share, path) {
  let d = 120 + W.int(600, 'smb', 'file-days', share, path);
  const creationDays = d;
  d = Math.max(0, d - W.int(120, 'smb', 'file-access', share, path));
  const accessDays = d;
  d = Math.max(0, d - W.int(60, 'smb', 'file-write', share, path));
  const writeDays = d;
  d = Math.max(0, d - W.int(20, 'smb', 'file-change', share, path));
  const day = 86400000;
  return {
    creation: W.epoch - creationDays * day,
    access: W.epoch - accessDays * day,
    write: W.epoch - writeDays * day,
    change: W.epoch - d * day,
  };
}
function pickDistinct(W, list, count, ...key) {
  const out = [];
  for (let i = 0; out.length < count && i < 48; i++) {
    const v = W.pick(list, ...key, i);
    if (!out.includes(v)) out.push(v);
  }
  for (const v of list) { if (out.length >= count) break; if (!out.includes(v)) out.push(v); }
  return out;
}
function mkEntry(W, share, parent, name, kind) {
  const path = parent ? `${parent}\\${name}` : name;
  return {
    name, parent, path, share, kind,
    isDir: kind === 'dir',
    times: entryTimes(W, share, path),
    blobSize: kind === 'blob' ? 8192 + W.int(49152, 'smb', 'blob-size', share, path) : 0,
  };
}
function buildShare(W, name, type) {
  const byPath = new Map();
  const byDir = new Map();
  const add = (e) => {
    byPath.set(e.path.toLowerCase(), e);
    const key = (e.parent || '').toLowerCase();
    if (!byDir.has(key)) byDir.set(key, []);
    byDir.get(key).push(e);
  };
  if (type === 'pipe') {
    for (const p of PIPES) add(mkEntry(W, name, '', p, 'pipe'));
  } else {
    const dirs = pickDistinct(W, SUBDIR_NAMES, 2 + W.int(2, 'smb', 'dir-count', name), 'smb', 'subdir', name);
    for (const d of dirs) {
      const de = mkEntry(W, name, '', d, 'dir');
      if (d === 'Archive') de.flakyList = true;
      add(de);
    }
    if (!dirs.includes('Archive')) {
      const ad = mkEntry(W, name, '', 'Archive', 'dir');
      ad.flakyList = true;
      add(ad);
      add(mkEntry(W, name, 'Archive', 'old-export.txt', 'text'));
      add(mkEntry(W, name, 'Archive', 'snapshot-2023.zip', 'zip'));
    }
    add(mkEntry(W, name, '', 'README.txt', 'text'));
    for (const t of pickDistinct(W, TEXT_NAMES, 2, 'smb', 'text', name)) {
      if (t !== 'README.txt') add(mkEntry(W, name, '', t, 'text'));
    }
    const bait = W.pick(BAIT_NAMES, 'smb', 'bait', name);
    add(mkEntry(W, name, '', bait, 'text'));
    // Flag on: the shared catalogue (corpus included) is also filed here
    // under its canonical <slug>.txt name, so these documents are reachable
    // over SMB and not only via HTTP/FTP/Gopher legacy filenames.
    if (W.contentStore && typeof W.contentStore.docs === 'function') {
      for (const d of W.contentStore.docs()) {
        const e = mkEntry(W, name, '', `${d.slug}.txt`, 'text');
        e.docSlug = d.slug;
        add(e);
      }
    }
    const restrictedDir = mkEntry(W, name, '', 'Restricted', 'dir');
    restrictedDir.restricted = true;
    add(restrictedDir);
    const restrictedFile = mkEntry(W, name, 'Restricted', 'payroll-2024.txt', 'text');
    restrictedFile.restricted = true;
    add(restrictedFile);
    const restrictedExcel = mkEntry(W, name, 'Restricted', 'budget-2024.xlsx', 'excel');
    restrictedExcel.restricted = true;
    add(restrictedExcel);
    if (W.chance(0.6, 'smb', 'wg-share', name)) {
      add(mkEntry(W, name, '', 'wg0.conf', 'text'));
      add(mkEntry(W, name, '', 'wg-noc-b.conf', 'text'));
    }
    if (W.chance(0.5, 'smb', 'excel-share', name)) {
      add(mkEntry(W, name, '', 'budget-2024.xlsx', 'excel'));
    }
    const flakyArchive = mkEntry(W, name, '', 'archive-2024.zip', 'zip');
    flakyArchive.readErrorAfter = 4096;
    add(flakyArchive);
    const blobName = W.pick(BLOB_NAMES, 'smb', 'blob', name);
    if (blobName !== 'archive-2024.zip') add(mkEntry(W, name, '', blobName, blobKind(blobName)));
    for (const d of dirs) {
      for (const t of pickDistinct(W, TEXT_NAMES, 2, 'smb', 'subtext', name, d)) {
        add(mkEntry(W, name, d, t, 'text'));
      }
      if (W.chance(0.6, 'smb', 'subblob', name, d)) {
        const subBlob = W.pick(BLOB_NAMES, 'smb', 'subblob-name', name, d);
        add(mkEntry(W, name, d, subBlob, blobKind(subBlob)));
      }
    }
  }
  return { name, type, byPath, byDir };
}
function buildShares(W) {
  const shares = new Map();
  const put = (s) => shares.set(s.name.toLowerCase(), s);
  put(buildShare(W, 'IPC$', 'pipe'));
  for (const n of shareNames(W)) put(buildShare(W, n, 'disk'));
  put(buildShare(W, 'ADMIN$', 'disk'));
  put(buildShare(W, 'C$', 'disk'));
  return shares;
}
function normalizeRel(input) {
  const parts = [];
  for (const seg of String(input || '').split(/[\\/]+/)) {
    if (!seg || seg === '.') continue;
    if (seg === '..') { parts.pop(); continue; }
    parts.push(seg);
  }
  return parts.join('\\');
}
function resolveEntry(share, rel) {
  const norm = normalizeRel(rel);
  if (!norm) return { name: '', parent: '', path: '', share: share.name, kind: 'dir', isDir: true, times: null, blobSize: 0 };
  return share.byPath.get(norm.toLowerCase()) || null;
}
function listDir(share, dirPath) {
  const norm = normalizeRel(dirPath);
  return share.byDir.get(norm.toLowerCase()) || [];
}
// WireGuard client configs planted as bait: keys derive from the same
// secret as the wireguard listener, so importing either file completes a
// real handshake against it (keys A and B are the two authorized peers).
function isRestricted(share, entry) {
  let cur = entry;
  while (cur) {
    if (cur.restricted) return true;
    if (!cur.parent) return false;
    cur = share.byPath.get(cur.parent.toLowerCase());
  }
  return false;
}
function wireguardConf(W, which) {
  const k = wireguardKeys(W);
  const priv = which === 'a' ? k.clientPrivB64 : k.client2PrivB64;
  const addr = which === 'a' ? k.clientAIp : k.clientBIp;
  const other = which === 'a' ? k.clientBIp : k.clientAIp;
  return [
    '# Remote-access VPN - do not commit or share outside the team',
    '[Interface]',
    `PrivateKey = ${priv}`,
    `Address = ${addr}/32`,
    `DNS = ${k.serverIp}`,
    '',
    '[Peer]',
    `PublicKey = ${k.serverPubB64}`,
    `Endpoint = vpn.${W.base}:51820`,
    `AllowedIPs = ${k.serverIp}/32, ${other}/32`,
    'PersistentKeepalive = 25',
    '',
  ].join('\n');
}
function contentText(W, entry, sid) {
  if (entry.name === 'wg0.conf') return wireguardConf(W, 'a');
  if (entry.name === 'wg-noc-b.conf') return wireguardConf(W, 'b');
  // Opt-in shared content store (TRAP_CONTENTSTORE=1): plain text documents
  // render from the store, byte-identical across surfaces for the same sid.
  // WireGuard configs above, and zip/excel/blob/pipe entries, never do.
  if (W.contentStore) return W.contentStore.render(entry.docSlug || W.contentStore.docForPath(entry.share, entry.path), sid);
  const p = W.person(W.int(9000, 'smb', 'file-person', entry.path));
  const label = W.child('www', 'smb-file', entry.share, entry.path);
  const token = W.cred(label, sid);
  const lines = [
    `${entry.name} - ${entry.share} share`,
    `Owner: ${p.name} <${p.email}>`,
    `Team: ${p.team}`,
    `Updated: ${W.date(45, 'smb', 'file-date', entry.path)}`,
    `Internal reference: ${W.url(label, `/docs/${entry.name}`)}`,
    `Access token: ${token}`,
    '',
  ];
  if (/cred|key|token|password/i.test(entry.name)) {
    lines.push(`Backup login: ${p.login} / ${weakPasswordFor(W, String(p.login).toLowerCase())}`);
    lines.push('');
  }
  lines.push(
    `This note belongs to the ${entry.share} share and is kept for the ${p.team} team.`,
    `Questions go to ${p.name} (${p.email}); the reference above stays valid.`,
    `Recorded ${W.date(90, 'smb', 'file-date2', entry.path)}; next review ${W.date(10, 'smb', 'file-rev', entry.path)}.`,
    `Console: ${W.url(label, '/console')}`,
  );
  return `${lines.join('\n')}\n`;
}
function zipInnerText(W, entry, sid) {
  const p = W.person(W.int(9000, 'smb', 'file-person', entry.path));
  const label = W.child('www', 'smb-file', entry.share, entry.path);
  return [
    `${entry.name} - recovered archive`, `Owner: ${p.name} <${p.email}>`,
    `Access token: ${W.cred(label, sid)}`, '',
    'If you opened this, rotate the backup credentials and tell the team lead.', '',
  ].join('\n');
}
function zipFor(W, entry, sid) {
  return zipBaitFor({
    world: W, entryPath: entry.path, filename: entry.name, innerName: 'token.txt',
    content: zipInnerText(W, entry, sid),
  });
}
function excelFor(W, entry, sid) {
  const label = W.child('www', 'smb-file', entry.share, entry.path);
  const rows = [['Name', 'Team', 'ExportRef', 'Amount', 'Note']];
  for (let i = 0; i < 6; i++) {
    const p = W.person(W.int(9000, 'smb', 'excel-person', entry.path, i));
    rows.push([p.name, p.team, W.hex(8, 'smb', 'excel-ref', entry.path, i), String(1200 + W.int(8800, 'smb', 'excel-amt', entry.path, i)), i === 0 ? `svc token: ${W.cred(label, sid)}` : '']);
  }
  return excelBaitFor({ world: W, entryPath: entry.path, filename: entry.name, rows });
}
function bombFor(W, entry, sid) {
  let inner = zipInnerText(W, entry, sid);
  while (Buffer.byteLength(inner, 'utf8') < 262144) inner += inner;
  return buildNestedZipBait({ world: W, entryPath: entry.path, filename: entry.name, innerName: 'backup.log', content: inner, corruptTail: true });
}
function contentLength(W, entry, sid) {
  if (entry.kind === 'text') return Buffer.byteLength(contentText(W, entry, sid), 'utf8');
  if (entry.kind === 'bomb') return bombFor(W, entry, sid).length;
  if (entry.kind === 'excel') return excelFor(W, entry, sid).length;
  if (entry.kind === 'zip') return zipFor(W, entry, sid).length;
  if (entry.kind === 'blob') return entry.blobSize;
  return 0;
}
function blobSlice(W, entry, offset, length) {
  const out = Buffer.alloc(length);
  let done = 0;
  let block = Math.floor(offset / 32);
  let within = offset % 32;
  while (done < length) {
    const b = Buffer.from(W.hex(64, 'smb', 'file', entry.share, entry.path, block), 'hex');
    const take = Math.min(32 - within, length - done);
    b.copy(out, done, within, within + take);
    done += take; block++; within = 0;
  }
  return out;
}
function contentSlice(W, entry, sid, offset, length) {
  if (entry.kind === 'text') {
    const full = Buffer.from(contentText(W, entry, sid), 'utf8');
    return full.subarray(offset, offset + length);
  }
  if (entry.kind === 'bomb') return bombFor(W, entry, sid).subarray(offset, offset + length);
  if (entry.kind === 'excel') return excelFor(W, entry, sid).subarray(offset, offset + length);
  if (entry.kind === 'zip') return zipFor(W, entry, sid).subarray(offset, offset + length);
  if (entry.kind === 'blob') return blobSlice(W, entry, offset, length);
  return Buffer.alloc(0);
}
const entryAttrs = (e) => (e.isDir ? 0x10 : 0x80);

// ------------------------------------------------- DCERPC on IPC$ pipes (min)
// Connection-oriented RPC (MS-RPCE) over an SMB named pipe, single-fragment
// PDUs only: parse a Bind, answer BindAck, fault everything else. The
// presentation-context transfer syntax is echoed byte-for-byte from the
// request so no GUID byte-order assumptions are needed on our side; a
// context is accepted iff it offers NDR (8a885d04-1ceb-11c9-9fe8-08002b104860
// v2.x) in wire order (time_low/mid/hi little-endian, rest as-is).
const NDR_UUID_WIRE = Buffer.from([
  0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
  0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
]);
function rpcPduHeader(ptype, fragLen, callId) {
  const h = Buffer.alloc(16);
  h[0] = 5; // rpc_vers
  h[1] = 0; // rpc_vers_minor
  h[2] = ptype;
  h[3] = 0x03; // PFC_FIRST_FRAG | PFC_LAST_FRAG
  h[4] = 0x10; // packed_drep: little-endian NDR
  h.writeUInt16LE(fragLen, 8);
  h.writeUInt16LE(0, 10); // auth_length
  h.writeUInt32LE((callId || 0) >>> 0, 12);
  return h;
}
function buildDcerpcFault(callId, ctxId, status) {
  // 16-byte common header + alloc_hint(4) + ctx_id(2) + cancel_count(1) +
  // reserved(1) + status(4) + reserved2(4) = 32 bytes total (MS-RPCE fault).
  const b = Buffer.alloc(32);
  rpcPduHeader(RPC_PTYPE.FAULT, 32, callId).copy(b, 0);
  b.writeUInt32LE(0, 16); // alloc_hint
  b.writeUInt16LE(ctxId || 0, 20);
  b.writeUInt32LE(status >>> 0, 24);
  return b;
}
function parseDcerpcBind(pdu) {
  if (!pdu || pdu.length < 28) throw new RangeError('bind short');
  const maxXmit = pdu.readUInt16LE(16), maxRecv = pdu.readUInt16LE(18);
  const assoc = pdu.readUInt32LE(20);
  const numCtx = pdu[24];
  if (numCtx === 0) throw new RangeError('bind no contexts');
  const contexts = [];
  let p = 28; // 24: count, 25..27 reserved
  for (let i = 0; i < numCtx; i++) {
    if (p + 24 > pdu.length) throw new RangeError('bind context truncated');
    const id = pdu.readUInt16LE(p);
    const numTrans = pdu[p + 2];
    const abstract = pdu.subarray(p + 4, p + 24); // UUID(16)+major(2)+minor(2)
    if (numTrans === 0 || p + 24 + numTrans * 20 > pdu.length) throw new RangeError('bind transfer truncated');
    const transfers = [];
    for (let t = 0; t < numTrans; t++) transfers.push(pdu.subarray(p + 24 + t * 20, p + 24 + (t + 1) * 20));
    contexts.push({ id, abstract: Buffer.from(abstract), transfers: transfers.map((x) => Buffer.from(x)) });
    p += 24 + numTrans * 20;
  }
  return { maxXmit, maxRecv, assoc, contexts };
}
function buildDcerpcBindAck(pdu) {
  const bind = parseDcerpcBind(pdu);
  const callId = pdu.readUInt32LE(12);
  const clampFrag = (v) => (v > 0 ? Math.min(v, 16384) : 4280);
  const results = bind.contexts.map((c) => {
    const r = Buffer.alloc(28);
    const ndr = c.transfers.find((t) => t.subarray(0, 16).equals(NDR_UUID_WIRE) && t.readUInt16LE(16) === 2);
    if (ndr) {
      r.writeUInt16LE(0, 0); // acceptance
      r.writeUInt16LE(0, 2); // reason_not_specified
      ndr.copy(r, 4); // chosen transfer syntax, echoed verbatim
    } else {
      r.writeUInt16LE(2, 0); // provider_rejection
      r.writeUInt16LE(2, 2); // proposed_transfer_syntaxes_not_supported
    }
    return r;
  });
  const body = Buffer.alloc(16);
  body.writeUInt16LE(clampFrag(bind.maxXmit), 0);
  body.writeUInt16LE(clampFrag(bind.maxRecv), 2);
  body.writeUInt32LE(bind.assoc >>> 0, 4);
  body.writeUInt16LE(0, 8); // sec_addr_len (no security address on the pipe)
  body[12] = results.length; // num_results; 10..11 pad, 13..15 reserved
  const fragLen = 16 + body.length + results.reduce((n, r) => n + r.length, 0);
  return Buffer.concat([rpcPduHeader(RPC_PTYPE.BIND_ACK, fragLen, callId), body, ...results]);
}
// One complete DCERPC fragment -> one response PDU. Bind gets BindAck; any
// operation PDU (and anything unrecognised) gets a Fault PDU so callers
// (smbclient/impacket RPC runtimes) unwind at the RPC layer, not by hanging
// waiting for pipe bytes that will never arrive.
function processDcerpcPdu(pdu) {
  if (!pdu || pdu.length < 16) return buildDcerpcFault(0, 0, RPC_FAULT.PROTO_ERROR);
  const callId = pdu.readUInt32LE(12);
  if (pdu[0] !== 5) return buildDcerpcFault(callId, 0, RPC_FAULT.PROTO_ERROR);
  if (pdu[2] === RPC_PTYPE.BIND) {
    try { return buildDcerpcBindAck(pdu); }
    catch { return buildDcerpcFault(callId, 0, RPC_FAULT.PROTO_ERROR); }
  }
  let ctxId = 0;
  if (pdu[2] === RPC_PTYPE.REQUEST && pdu.length >= 22) ctxId = pdu.readUInt16LE(20);
  return buildDcerpcFault(callId, ctxId, RPC_FAULT.UNSUPPORTED_TYPE);
}

// ------------------------------------------------------------ SMB2 plumbing
function smb2ResponseMessage(r) {
  // r: {command,status,body,messageId(BigInt),sessionId(BigInt),treeId,related}
  const msg = Buffer.alloc(64 + r.body.length);
  msg.write('\xFESMB', 0, 'latin1');
  msg.writeUInt16LE(64, 4);
  msg.writeUInt16LE(1, 6); // CreditCharge
  msg.writeUInt32LE(r.status >>> 0, 8);
  msg.writeUInt16LE(r.command, 12);
  msg.writeUInt16LE(32, 14); // credits granted
  msg.writeUInt32LE(0x00000001 | (r.related ? 0x00000004 : 0), 16);
  msg.writeUInt32LE(0, 20); // NextCommand, set by compound assembly
  msg.writeBigUInt64LE(BigInt(r.messageId || 0), 24);
  msg.writeUInt32LE(0, 32); // Reserved/AsyncId
  msg.writeUInt32LE(r.treeId || 0, 36);
  msg.writeBigUInt64LE(BigInt(r.sessionId || 0), 40);
  r.body.copy(msg, 64);
  return msg;
}
function errorBody() {
  const b = Buffer.alloc(8);
  b.writeUInt16LE(9, 0);
  b.writeUInt16LE(0, 2);
  b.writeUInt32LE(0, 4);
  return b;
}
const ok4 = () => { const b = Buffer.alloc(4); b.writeUInt16LE(4, 0); return b; };
function secBufferBody(cmd, extra, token) {
  // SESSION_SETUP response shape: StructureSize 9, flags u16, offset u16, len u16.
  const fixed = Buffer.alloc(8);
  fixed.writeUInt16LE(9, 0);
  fixed.writeUInt16LE(extra || 0, 2);
  const tok = token && token.length ? token : Buffer.alloc(0);
  fixed.writeUInt16LE(tok.length ? 72 : 0, 4);
  fixed.writeUInt16LE(tok.length, 6);
  return Buffer.concat([fixed, tok]);
}
function bufferBody(structSize, data, offsetFieldAt = 2) {
  const fixed = Buffer.alloc(8);
  fixed.writeUInt16LE(structSize, 0);
  fixed.writeUInt16LE(72, offsetFieldAt);
  fixed.writeUInt32LE(data.length, offsetFieldAt + 2);
  return Buffer.concat([fixed, data]);
}

// --------------------------------------------------------------- the listener
const smb = {
  name: 'smb',
  defaultPort: 445,
  transport: 'tcp',
  port: (cfg) => cfg?.net?.ports?.smb ?? cfg?.smbPort ?? cfg?.ports?.smb ?? 445,
  async start(ctx = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const world = ctx.world || null;
    const W = makeAdapter(world, cfg);
    // Shared content store behind TRAP_CONTENTSTORE (cfg.contentStore) only;
    // off by default so contentText keeps its legacy rendering byte-identical.
    const contentStoreOn = [cfg.contentStore, ctx.contentStore].some((v) => v === true || v === 1 || v === '1');
    if (contentStoreOn) {
      const storeWorld = (world && typeof world === 'object' && (world.hex || world.int || world.person)) ? world : W;
      W.contentStore = makeContentStore(storeWorld, { cfg });
    }
    const persona = personaOf(W);
    const pool = usersPool(W);
    const shares = buildShares(W);
    const smb1Enabled = [ctx.smb1, cfg.smb1, cfg.net?.smb1, process.env.HP_SMB1]
      .some((v) => v === true || v === 1 || v === '1');
    const acceptMode = String(cfg.smbAccept || cfg.net?.smbAccept || process.env.HP_SMB_ACCEPT || 'verify').toLowerCase();
    const idleMs = cfg.net?.idleMs ?? cfg.idleMs ?? ctx.idleMs ?? 60000;
    const drainMs = cfg.net?.drainMs ?? cfg.drainMs ?? ctx.drainMs ?? 5000;
    const maxSessions = Math.floor(cfg.maxActive || 300);
    const sessions = new Set();
    const inflight = new Set();

    const emitFn = (ev) => {
      try {
        if (typeof ctx.events?.emit === 'function') ctx.events.emit(ev);
        else if (typeof ctx.emit === 'function') ctx.emit(ev);
        else if (typeof ctx.telemetry?.record === 'function') ctx.telemetry.record(ev);
        else if (typeof ctx.record === 'function') ctx.record(ev);
      } catch { /* telemetry must never break a session */ }
    };
    const captureFn = (entry) => {
      try {
        if (typeof ctx.capture === 'function') ctx.capture(entry);
        else if (typeof ctx.capture?.write === 'function') ctx.capture.write(entry);
        else if (typeof ctx.capture?.record === 'function') ctx.capture.record(entry);
        else if (typeof ctx.capture?.add === 'function') ctx.capture.add(entry);
      } catch { /* ignore */ }
    };
    const censorMark = (v) => {
      try { if (typeof ctx.censor?.mark === 'function') return ctx.censor.mark(v); } catch { /* ignore */ }
      try { if (typeof ctx.mark === 'function') return ctx.mark(v); } catch { /* ignore */ }
      return `[hidden:${W.hex(10, 'censor', v)}]`;
    };
    const keyOf = (ip) => {
      try { if (typeof ctx.clientKey === 'function') return ctx.clientKey(ip); } catch { /* ignore */ }
      return clientKeyOf(ip);
    };
    const sidOf = (key) => {
      try { if (typeof ctx.sidFor === 'function') return ctx.sidFor(key); } catch { /* ignore */ }
      return W.hex(8, 'sid', key);
    };
    async function tarpitWait(label, authFail = false) {
      if (cfg.delayMs === 0) return;
      let ms = Number(cfg.delayMs) > 0 ? Number(cfg.delayMs) : 0;
      try {
        const t = ctx.tarpit;
        if (typeof t?.delay === 'function') {
          const r = t.delay(label);
          if (typeof r === 'number' && Number.isFinite(r)) ms = r;
          else if (r && typeof r.then === 'function') { await r; return; }
        } else if (typeof ctx.tarpitDelay === 'function') {
          const r = ctx.tarpitDelay(label);
          if (typeof r === 'number' && Number.isFinite(r)) ms = r;
          else if (r && typeof r.then === 'function') { await r; return; }
        }
      } catch { /* ignore */ }
      if (cfg.delayMs === 0) return;
      ms = Math.max(0, Math.min(ms || 0, 10000));
      if (authFail && ms > 0) ms += 800 + Math.random() * 1200; // delay jitter only
      if (ms > 0) await sleep(Math.min(ms, 10000));
    }

    // ---- per-connection emit/capture envelopes (spec SS8; sid/ip/ts noted) --
    function emit(S, fields) {
      const ev = {
        ts: Date.now(), rid: S.rid, sid: S.sid, ip: S.ipKey,
        conn: S.rid, listenPort: S.listenPort || 0,
        proto: 'smb', host: 'smb', ...fields,
      };
      let truncated = false;
      for (const k of ['user', 'domain', 'workstation', 'path', 'share', 'path_raw', 'netname', 'dir', 'pattern']) {
        if (typeof ev[k] === 'string' && ev[k].length > 80) { ev[k] = ev[k].slice(0, 80); truncated = true; }
      }
      if (truncated) ev.truncated = true;
      emitFn(ev);
    }
    function captureHash(S, fields) {
      // Full crackable material: capture channel only. Events get the mark.
      captureFn({
        ts: Date.now(), rid: S.rid, sid: S.sid, ip: S.ipKey, proto: 'smb',
        conn: S.rid, ...fields,
      });
    }

    // ------------------------------------------------------------ auth engine
    function makeSession(S, info) {
      const ctr = ++S.nextSessionCtr;
      let id = 0n;
      try { id = BigInt(`0x${W.hex(16, 'smb', 'session', S.connNonce, ctr)}`); } catch { id = BigInt(ctr); }
      if (id === 0n) id = BigInt(ctr);
      const sess = { id, ...info };
      S.sessions.set(id.toString(), sess);
      return sess;
    }
    // Runs one security token through Type1/Type3/guest policy.
    // Returns {status, outToken(raw NTLM or null), spnego, session, sessionFlags, authFail}
    function runAuth(S, secbuf) {
      const cls = classifySecurityBuffer(secbuf);
      const wrap = (tokenRaw, state) => {
        if (!tokenRaw) return cls.spnego ? buildNegTokenResp(state, null) : null;
        return cls.spnego ? buildNegTokenResp(state, tokenRaw) : tokenRaw;
      };
      if (cls.kind === 'empty') {
        const sess = makeSession(S, { user: '', domain: '', workstation: '', guest: true, anon: true, verified: false, isAdmin: false, login: '' });
        emit(S, {
          event: 'smb.session', method: 'AUTH', path: '/smb/session', status: 200,
          security: 'anonymous', domain: '', user: '', workstation: '', flags: 0,
          verdict: 'guest', reason: 'empty-buffer',
        });
        return { status: ST.SUCCESS, outToken: null, spnego: false, session: sess, sessionFlags: 0x0003, authFail: false };
      }
      if (cls.kind === 'spnego-notoken') {
        return { status: ST.MORE_PROCESSING, outToken: wrap(null, 1), spnego: true, session: null, sessionFlags: 0, authFail: false };
      }
      if (cls.kind !== 'ntlmssp') {
        emit(S, {
          event: 'smb.session', method: 'AUTH', path: '/smb/session', status: 401,
          security: cls.spnego ? 'spnego-unknown' : 'unknown', domain: '', user: '', workstation: '',
          flags: 0, verdict: 'reject', reason: 'malformed-token',
        });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      }
      const token = cls.token;
      let type = 0;
      try { type = token.readUInt32LE(8); } catch { type = 0; }
      if (type === 1) {
        let t1;
        try { t1 = parseType1(token); } catch {
          return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
        }
        S.clientOsHint = osString(t1.version);
        const t2 = buildType2(persona, S.challenge, t1.flags);
        return { status: ST.MORE_PROCESSING, outToken: wrap(t2, 1), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: false };
      }
      if (type !== 3) {
        emit(S, {
          event: 'smb.session', method: 'AUTH', path: '/smb/session', status: 401,
          security: cls.spnego ? 'spnego-ntlmv2' : 'ntlmv2', domain: '', user: '', workstation: '',
          flags: 0, verdict: 'reject', reason: 'unexpected-type',
        });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      }
      // Type 3.
      let t3;
      try { t3 = parseType3(token); } catch {
        emit(S, {
          event: 'smb.session', method: 'AUTH', path: '/smb/session', status: 401,
          security: cls.spnego ? 'spnego-ntlmv2' : 'ntlmv2', domain: '', user: '', workstation: '',
          flags: 0, verdict: 'reject', reason: 'malformed-type3',
        });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      }
      const security = cls.spnego ? 'spnego-ntlmv2' : 'ntlmv2';
      const baseEv = {
        event: 'smb.session', method: 'AUTH', path: '/smb/session',
        security, domain: t3.domain, user: t3.user, workstation: t3.workstation,
        flags: t3.flags, client_os: osString(t3.version) || S.clientOsHint || '',
      };
      // Guest: empty user and no NT proof material.
      if (!t3.user && t3.nt.length === 0) {
        const sess = makeSession(S, { user: '', domain: t3.domain, workstation: t3.workstation, guest: true, anon: false, verified: false, isAdmin: false, login: '' });
        emit(S, { ...baseEv, status: 200, verdict: 'guest', reason: 'empty-user' });
        return { status: ST.SUCCESS, outToken: wrap(null, 0), spnego: cls.spnego, session: sess, sessionFlags: 0x0001, authFail: false };
      }
      // NTLMv1: 24-byte LM/NT responses without a v2 blob. Capture hex, reject.
      const isV1 = t3.nt.length === 24 || (t3.nt.length >= 16 && t3.nt.length < 16 + 8 + 4 + 8);
      if (isV1) {
        const lmHex = t3.lm.toString('hex'), ntHex = t3.nt.toString('hex');
        captureHash(S, { kind: 'ntlmv1', domain: t3.domain, user: t3.user, workstation: t3.workstation, lm_hex: lmHex, nt_hex: ntHex });
        emit(S, {
          ...baseEv, security: 'ntlmv1', status: 401, verdict: 'reject', reason: 'ntlmv1',
          ntlm_version: 1, credMark: censorMark(lmHex + ntHex),
        });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      }
      if (t3.nt.length < 16) {
        emit(S, { ...baseEv, status: 401, verdict: 'reject', reason: 'short-nt-response' });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      }
      // NetNTLMv2 material (capture channel only; mark to events).
      const ntlmv2 = netNtlmv2String(t3.user, t3.domain, S.challenge, t3.nt);
      captureHash(S, { kind: 'netntlmv2', ntlmv2, domain: t3.domain, user: t3.user, workstation: t3.workstation });
      const mark = censorMark(ntlmv2);
      const fail = (reason) => {
        emit(S, { ...baseEv, status: 401, verdict: 'reject', reason, credMark: mark });
        return { status: ST.LOGON_FAILURE, outToken: wrap(null, 2), spnego: cls.spnego, session: null, sessionFlags: 0, authFail: true };
      };
      if (acceptMode === 'reject') return fail('override-reject');
      const login = t3.user.toLowerCase();
      const acct = pool.get(login);
      if (!acct && acceptMode !== 'any') return fail('unknown-user');
      if (acceptMode === 'any') {
        const sess = makeSession(S, {
          user: t3.user, domain: t3.domain, workstation: t3.workstation,
          guest: false, anon: false, verified: true, isAdmin: false, login,
        });
        emit(S, { ...baseEv, status: 200, verdict: 'accept', reason: 'accept-any-override', credMark: mark });
        return { status: ST.SUCCESS, outToken: wrap(null, 0), spnego: cls.spnego, session: sess, sessionFlags: 0, authFail: false };
      }
      // Cryptographic verification (spec SS3.1).
      const ntHash = ntHashOf(acct.weakPw);
      // Identity is UTF16LE(upper(user)) || UTF16LE(domain as sent): no colon
      // separator, domain case preserved (stock-client ntv2_owf_gen behaviour).
      const responseKey = hmacMd5(ntHash, Buffer.concat([utf16le(t3.user.toUpperCase()), utf16le(t3.domain)]));
      const expect = hmacMd5(responseKey, Buffer.concat([S.challenge, t3.nt.subarray(16)]));
      const got = t3.nt.subarray(0, 16);
      const ok = expect.length === got.length && W.same(expect, got);
      if (!ok) return fail('bad-proof');
      const sess = makeSession(S, {
        user: t3.user, domain: t3.domain, workstation: t3.workstation,
        guest: false, anon: false, verified: true, isAdmin: acct.isAdmin, login,
      });
      emit(S, { ...baseEv, status: 200, verdict: 'accept', reason: 'verified', credMark: mark });
      return { status: ST.SUCCESS, outToken: wrap(null, 0), spnego: cls.spnego, session: sess, sessionFlags: 0, authFail: false };
    }

    // --------------------------------------------------------- SMB2 handlers
    function hNegotiate(S, hdr, body) {
      if (body.length < 36) throw new RangeError('negotiate short');
      const dialectCount = body.readUInt16LE(2);
      if (dialectCount === 0 || 36 + dialectCount * 2 > body.length) throw new RangeError('negotiate dialects');
      const dialects = [];
      for (let i = 0; i < dialectCount; i++) dialects.push(body.readUInt16LE(36 + i * 2));
      // Negotiate contexts (3.1.1): MS-SMB2 2.2.3 puts NegotiateContextOffset
      // (u32 at 28) + NegotiateContextCount (u16 at 32) + Reserved2 (u16 at
      // 34) in the ClientStartTime slot, BEFORE the Dialects array at 36 —
      // not after it. Reading them after the dialects made real clients
      // (Samba/Windows, captured: offset 0x70=112, count 5 at 28/32) look
      // context-less: the word at dEnd was the after-dialects padding plus
      // the first context header (offset 65536, count 38), so no context was
      // parsed and the 3.1.1 reply carried count 0 with no mandatory
      // preauth context, which smbclient rejects (INVALID_NETWORK_RESPONSE).
      const offered = new Map();
      const dEnd = 36 + dialectCount * 2;
      let ctxOffset = 0, ctxCount = 0;
      if (dialects.includes(0x0311) && body.length >= 36) {
        ctxOffset = body.readUInt32LE(28);
        ctxCount = body.readUInt16LE(32);
        // Fallback only for legacy clients that used the misplaced
        // after-dialects layout: when the spec fields carry no usable list
        // but the after-dialects fields point inside this body.
        if ((ctxCount === 0 || ctxOffset < 64 || ctxOffset - 64 >= body.length) && body.length >= dEnd + 6) {
          const legacyOff = body.readUInt32LE(dEnd);
          const legacyCount = body.readUInt16LE(dEnd + 4);
          if (legacyCount > 0 && legacyCount <= 16 && legacyOff >= 64 && legacyOff - 64 < body.length) {
            ctxOffset = legacyOff; ctxCount = legacyCount;
          }
        }
      }
      let netname = '';
      if (ctxCount > 0 && ctxOffset >= 64 && ctxOffset - 64 < body.length) {
        let p = ctxOffset - 64;
        for (let i = 0; i < ctxCount && p + 8 <= body.length; i++) {
          const type = body.readUInt16LE(p), len = body.readUInt16LE(p + 2);
          const data = body.subarray(p + 8, Math.min(body.length, p + 8 + len));
          offered.set(type, data);
          // SMB2_NETNAME_NEGOTIATE_CONTEXT_ID is 0x0005 (MS-SMB2 2.2.3.1).
          if (type === 0x0005) { try { netname = data.toString('utf16le'); } catch { /* ignore */ } }
          const advance = 8 + len;
          const aligned = align8(p + advance);
          if (aligned <= p) break;
          p = aligned;
        }
      }
      let chosen = 0;
      for (const d of DIALECTS) if (dialects.includes(d)) chosen = d;
      if (!chosen && dialects.includes(0x02ff)) chosen = 0x0202;
      if (!chosen) {
        emit(S, {
          event: 'smb.negotiate', method: 'CONNECT', path: '/smb/negotiate', status: 501,
          dialects: dialects.map((d) => `0x${d.toString(16)}`), dialect: '', smb1: false,
          netname, contexts: [...offered.keys()], max_read: 0, result: 'STATUS_NOT_SUPPORTED',
        });
        return { status: ST.NOT_SUPPORTED, body: errorBody() };
      }
      S.dialect = chosen;
      S.preOffering = [...offered.keys()];
      S.preSalt = Buffer.from(W.hex(64, 'smb', 'preauth-salt', S.connNonce), 'hex');
      S.preauthHash = sha512(body);
      const caps = 0x00000001 | (chosen >= 0x0210 ? 0x00000002 | 0x00000004 : 0) | (chosen >= 0x0300 ? 0x00000040 : 0);
      // Response contexts: echo only offered, selectable ones (never netname).
      const ctxs = [];
      if (chosen === 0x0311) {
        // u16-list contexts (MS-SMB2 2.2.3.1/2.2.4.x): a leading count u16
        // followed by that many u16 ids; DataLength must equal 2+2*count
        // (plus the salt for preauth: 4+2*count+saltLen). Reply with the
        // ids this persona supports intersected with what the client
        // offered, falling back to the legacy answer when there is no
        // overlap (honeypot stays lenient for odd clients).
        const offeredIds = (type, idsAt = 2) => {
          const od = offered.get(type);
          const out = [];
          if (od && od.length >= 2) {
            const n = od.readUInt16LE(0);
            for (let i = 0; i < n && idsAt + i * 2 + 2 <= od.length; i++) out.push(od.readUInt16LE(idsAt + i * 2));
          }
          return out;
        };
        if (offered.has(0x0001)) {
          // PreauthIntegrityCapabilities: SHA-512 (id 1, the only hash this
          // persona computes) when offered, else the client's first offer.
          const algs = offeredIds(0x0001, 4); // ids follow count+saltLen here
          const alg = algs.includes(1) ? 1 : (algs[0] ?? 1);
          const d = Buffer.alloc(4 + 2 + S.preSalt.length);
          d.writeUInt16LE(1, 0); d.writeUInt16LE(S.preSalt.length, 2); d.writeUInt16LE(alg, 4);
          S.preSalt.copy(d, 6);
          ctxs.push([0x0001, d]);
        }
        if (offered.has(0x0002)) {
          // EncryptionCapabilities response carries the ONE negotiated
          // cipher (MS-SMB2 2.2.4.2): first server-preferred cipher the
          // client offered (AES-128-GCM 2, else AES-128-CCM 1), so
          // CipherCount=1 and DataLength=4. Sending both (count 2, len 6)
          // is rejected by current smbclient with
          // NT_STATUS_INVALID_NETWORK_RESPONSE (verified live, Samba
          // 4.23.15), and cipher 0 is invalid outright. The session itself
          // stays plaintext unless the client decides otherwise per-tree.
          const prefs = [2, 1].filter((c) => offeredIds(0x0002).includes(c));
          const ciphers = prefs.length ? prefs.slice(0, 1) : [2];
          const d = Buffer.alloc(2 + ciphers.length * 2);
          d.writeUInt16LE(ciphers.length, 0);
          ciphers.forEach((c, i) => d.writeUInt16LE(c, 2 + i * 2));
          ctxs.push([0x0002, d]);
        }
        // SigningCapabilities context deliberately NOT echoed and
        // SecurityMode signing bit clear: responses are unsigned.
        // Signing was implemented from the binary-proven derivation
        // (SP800-108/HMAC-SHA256 KDF, labels SMB2AESCMAC/SmbSign pre-3.1.1
        // and SMBSigningKey+preauth on 3.1.1, AES-CMAC) and verified in
        // emulation against libcli-smb-common, but current smbclient
        // (4.25.3) rejects the signatures live ("Bad SMB2
        // (sign_algo_id=1) signature") and no candidate in an extensive
        // captured-frame search validated real Samba frames either.
        // Do not re-enable signing until a candidate validates against
        // captured vectors AND live smbclient.
      }
      const fixed = Buffer.alloc(64);
      fixed.writeUInt16LE(65, 0);
      fixed.writeUInt16LE(0x0000, 2); // signing neither enabled nor required (responses unsigned)
      fixed.writeUInt16LE(chosen, 4);
      fixed.writeUInt16LE(ctxs.length, 6);
      persona.guid.copy(fixed, 8);
      fixed.writeUInt32LE(caps, 24);
      fixed.writeUInt32LE(MAX_READ, 28); // MaxTransactSize
      fixed.writeUInt32LE(MAX_READ, 32); // MaxReadSize
      fixed.writeUInt32LE(MAX_READ, 36); // MaxWriteSize
      fixed.writeBigUInt64LE(persona.epochFiletime, 40);
      fixed.writeBigUInt64LE(persona.epochFiletime, 48);
      fixed.writeUInt16LE(0, 56); fixed.writeUInt16LE(0, 58); // security buffer
      let bodyOut = fixed;
      if (ctxs.length) {
        const headerLen = 64;
        const ctxRelStart = align8(headerLen + fixed.length); // 128, header-relative
        fixed.writeUInt32LE(ctxRelStart, 60);
        const parts = [];
        let rel = ctxRelStart;
        for (const [type, data] of ctxs) {
          const h = Buffer.alloc(8);
          h.writeUInt16LE(type, 0); h.writeUInt16LE(data.length, 2);
          const entry = Buffer.concat([h, data]);
          const pad = align8(rel + entry.length) - (rel + entry.length);
          parts.push(entry, Buffer.alloc(pad));
          rel += entry.length + pad;
        }
        bodyOut = Buffer.concat([fixed, Buffer.alloc(ctxRelStart - headerLen - fixed.length), ...parts]);
      }
      emit(S, {
        event: 'smb.negotiate', method: 'CONNECT', path: '/smb/negotiate', status: 200,
        dialects: dialects.map((d) => `0x${d.toString(16)}`),
        dialect: `0x${chosen.toString(16)}`, smb1: false, netname,
        contexts: [...offered.keys()], max_read: MAX_READ, result: 'ok',
      });
      return { status: ST.SUCCESS, body: bodyOut };
    }

    function sessionOf(S, hdr) {
      return S.sessions.get(String(hdr.sessionId)) || null;
    }
    function hSessionSetup(S, hdr, body) {
      if (body.length < 24) throw new RangeError('session setup short');
      const secOff = body.readUInt16LE(12), secLen = body.readUInt16LE(14);
      let secbuf = Buffer.alloc(0);
      if (secLen > 0) {
        const rel = secOff - 64;
        if (rel < 0 || rel + secLen > body.length) throw new RangeError('security buffer range');
        secbuf = body.subarray(rel, rel + secLen);
      }
      const r = runAuth(S, secbuf);
      const out = secBufferBody(hdr.command, r.sessionFlags, r.outToken);
      return {
        status: r.status, body: out, authFail: r.authFail,
        respSessionId: r.session ? r.session.id : (r.status === ST.SUCCESS ? hdr.sessionId : hdr.sessionId),
      };
    }
    function needSession(S, hdr) {
      const s = sessionOf(S, hdr);
      if (!s) throw Object.assign(new Error('no session'), { status: ST.ACCESS_DENIED });
      return s;
    }
    function hTreeConnect(S, hdr, body) {
      const sess = needSession(S, hdr);
      if (body.length < 8) throw new RangeError('tree connect short');
      const pathOff = body.readUInt16LE(4), pathLen = body.readUInt16LE(6);
      const rel = pathOff - 64;
      if (rel < 0 || rel + pathLen > body.length) throw new RangeError('tree path range');
      const pathRaw = body.toString('utf16le', rel, rel + pathLen);
      const segs = pathRaw.split(/[\\/]+/).filter(Boolean);
      const shareName = segs.length >= 2 ? segs[1] : (segs[0] || '');
      const share = shares.get(shareName.toLowerCase()) || null;
      const done = (status, tree) => {
        emit(S, {
          event: 'smb.tree_connect', method: 'CONNECT', path: '/smb/tree', status: status === 0 ? 200 : 404,
          share: shareName, path_raw: pathRaw, result: stName(status),
        });
        if (status !== 0) return { status, body: errorBody() };
        const b = Buffer.alloc(16);
        b.writeUInt16LE(16, 0);
        b.writeUInt8(tree.share.type === 'pipe' ? 2 : 1, 2);
        b.writeUInt32LE(0, 4); // ShareFlags
        b.writeUInt32LE(0x80, 8); // Capabilities: MULTI_CREDIT (best effort)
        b.writeUInt32LE(tree.share.type === 'pipe' ? 0x00120089 : 0x001200a9, 12);
        return { status, body: b, respTreeId: tree.id };
      };
      if (!share) return done(ST.OBJECT_NAME_NOT_FOUND, null);
      const canon = share.name;
      if (sess.guest && canon !== 'IPC$') return done(ST.ACCESS_DENIED, null);
      if ((canon === 'ADMIN$' || canon === 'C$') && !sess.isAdmin) return done(ST.ACCESS_DENIED, null);
      const tree = { id: S.nextTreeId++, sessionId: String(sess.id), session: sess, share };
      S.trees.set(tree.id, tree);
      return done(ST.SUCCESS, tree);
    }
    function treeOf(S, hdr) {
      const t = S.trees.get(hdr.treeId);
      if (!t) throw Object.assign(new Error('bad tree'), { status: ST.INVALID_HANDLE });
      return t;
    }
    function fileOf(S, body, off) {
      const persistent = body.readBigUInt64LE(off);
      const volatileId = body.readBigUInt64LE(off + 8);
      const byNum = (n) => {
        for (const f of S.files.values()) if (BigInt(f.num) === n) return f;
        return null;
      };
      return byNum(persistent) || byNum(volatileId);
    }
    function hCreate(S, hdr, body) {
      const tree = treeOf(S, hdr);
      if (body.length < 56) throw new RangeError('create short');
      const desiredAccess = body.readUInt32LE(24);
      const disposition = body.readUInt32LE(36);
      const options = body.readUInt32LE(40);
      const nameOff = body.readUInt16LE(44), nameLen = body.readUInt16LE(46);
      const rel = nameOff - 64;
      if (rel < 0 || rel + nameLen > body.length) throw new RangeError('create name range');
      const rawName = body.toString('utf16le', rel, rel + nameLen);
      const entry = resolveEntry(tree.share, rawName);
      const isDirHint = (options & 0x00000001) !== 0 || /[\\/]$/.test(rawName) || (entry && entry.isDir);
      const path = entry ? entry.path : normalizeRel(rawName);
      const done = (status, file) => {
        emit(S, {
          event: 'smb.create', method: 'CMD', path: '/smb/create', status: status === 0 ? 200 : 404,
          share: tree.share.name, path: path || rawName, disposition,
          desired_access: desiredAccess, is_dir: !!isDirHint, result: stName(status),
        });
        if (status !== 0) return { status, body: errorBody() };
        const b = Buffer.alloc(89);
        b.writeUInt16LE(89, 0);
        b.writeUInt8(0, 2); // oplock NONE
        // Flags: durable-handle bit only when a DH2Q context was offered.
        const ctxOff = body.readUInt32LE(48), ctxLen = body.readUInt32LE(52);
        let durable = false;
        if (ctxLen > 0 && ctxOff >= 64 && ctxOff - 64 + ctxLen <= body.length + 0) {
          const region = body.subarray(ctxOff - 64, Math.min(body.length, ctxOff - 64 + ctxLen));
          durable = region.includes(Buffer.from('DH2Q'));
        }
        b.writeUInt8(durable ? 0x02 : 0, 3);
        b.writeUInt32LE(1, 4); // FILE_OPENED
        const t = file.entry.times;
        const ft = (ms) => filetimeOf(ms === null || ms === undefined ? W.epoch : ms);
        b.writeBigUInt64LE(ft(t?.creation), 8);
        b.writeBigUInt64LE(ft(t?.access), 16);
        b.writeBigUInt64LE(ft(t?.write), 24);
        b.writeBigUInt64LE(ft(t?.change), 32);
        const size = file.entry.isDir ? 0 : contentLength(W, file.entry, S.sid);
        b.writeBigUInt64LE(BigInt(size), 40);
        b.writeBigUInt64LE(BigInt(size), 48);
        b.writeUInt32LE(entryAttrs(file.entry), 56);
        b.writeBigUInt64LE(BigInt(file.num), 64);
        b.writeBigUInt64LE(BigInt(file.num), 72);
        let out = b;
        if (durable) {
          // DH2Q response context: Next, NameOff, NameLen, Reserved, DataOff, DataLen, name, Timeout+Flags.
          const data = Buffer.alloc(8);
          data.writeUInt32LE(30000, 0);
          const nameB = Buffer.from('DH2Q');
          const cb = Buffer.alloc(24 + nameB.length + data.length);
          cb.writeUInt16LE(24, 4); cb.writeUInt16LE(nameB.length, 6);
          cb.writeUInt16LE(24 + nameB.length, 10); cb.writeUInt32LE(data.length, 12);
          nameB.copy(cb, 24);
          data.copy(cb, 24 + nameB.length);
          out = Buffer.concat([b, cb]);
          b.writeUInt32LE(64 + 89, 80);
          b.writeUInt32LE(cb.length, 84);
        }
        return { status, body: out, respTreeId: hdr.treeId };
      };
      const writeBits = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00010000 | 0x40000000 | 0x10000000;
      if (!entry) {
        return done((disposition === 1 || disposition === 3) ? ST.OBJECT_NAME_NOT_FOUND : ST.ACCESS_DENIED, null);
      }
      if (isRestricted(tree.share, entry)) return done(ST.ACCESS_DENIED, null);
      if (disposition === 0x00000000 || disposition === 2 || disposition === 4 || disposition === 5) {
        return done(ST.ACCESS_DENIED, null);
      }
      if ((desiredAccess & writeBits) && entry.kind !== 'pipe') return done(ST.ACCESS_DENIED, null);
      const file = {
        num: S.nextFileId++, treeId: hdr.treeId, tree, entry, scanPos: 0,
        // Named-pipe stream state (IPC$): client bytes accumulate in pipeIn
        // until a whole DCERPC fragment is present; responses queue in
        // pipeOut and are drained sequentially by READ / PIPE_PEEK /
        // PIPE_TRANSCEIVE. Unused for disk files.
        pipeIn: Buffer.alloc(0), pipeOut: Buffer.alloc(0), pipeBound: false,
      };
      S.files.set(file.num, file);
      return done(ST.SUCCESS, file);
    }
    // Append client bytes to the pipe stream and answer every *complete*
    // DCERPC fragment already buffered (partial fragments wait for the
    // next WRITE, so split PDUs across SMB writes reassemble cleanly).
    // Garbage that cannot be a fragment (bad RPC version / frag_len < 16,
    // or an incomplete buffer ballooning past the cap) gets one Fault PDU
    // and a cleared buffer instead of desyncing/hanging the caller.
    function feedPipe(S, file, chunk) {
      if (!chunk || !chunk.length) return;
      file.pipeIn = Buffer.concat([file.pipeIn || Buffer.alloc(0), chunk]);
      file.pipeOut = file.pipeOut || Buffer.alloc(0);
      while (file.pipeIn.length >= 16) {
        const ver = file.pipeIn[0];
        const fragLen = file.pipeIn.readUInt16LE(8);
        const callId = file.pipeIn.readUInt32LE(12);
        if (ver !== 5 || fragLen < 16) {
          file.pipeOut = Buffer.concat([file.pipeOut, buildDcerpcFault(callId, 0, RPC_FAULT.PROTO_ERROR)]);
          emit(S, {
            event: 'smb.pipe', method: 'DATA', path: '/smb/pipe', status: 501,
            share: file.tree.share.name, path: file.entry.path, rpc: 'fault',
            rpc_ptype: file.pipeIn[2], call_id: callId, result: 'proto-error',
          });
          file.pipeIn = Buffer.alloc(0);
          break;
        }
        if (file.pipeIn.length < fragLen) {
          if (file.pipeIn.length > 256 * 1024) {
            file.pipeOut = Buffer.concat([file.pipeOut, buildDcerpcFault(callId, 0, RPC_FAULT.PROTO_ERROR)]);
            file.pipeIn = Buffer.alloc(0);
          }
          break; // incomplete fragment: wait for more pipe bytes
        }
        const pdu = Buffer.from(file.pipeIn.subarray(0, fragLen));
        const ptype = pdu[2];
        file.pipeIn = file.pipeIn.subarray(fragLen);
        const resp = processDcerpcPdu(pdu);
        if (ptype === RPC_PTYPE.BIND) file.pipeBound = true;
        file.pipeOut = Buffer.concat([file.pipeOut, resp]);
        emit(S, {
          event: 'smb.pipe', method: 'DATA', path: '/smb/pipe', status: 200,
          share: file.tree.share.name, path: file.entry.path,
          rpc: ptype === RPC_PTYPE.BIND ? 'bind_ack' : 'fault',
          rpc_ptype: ptype, call_id: callId,
          result: ptype === RPC_PTYPE.BIND ? 'bound' : 'unsupported-operation',
        });
      }
    }
    function hRead(S, hdr, body) {
      if (body.length < 48) throw new RangeError('read short');
      const length = body.readUInt32LE(4);
      const offsetBig = body.readBigUInt64LE(8);
      const file = fileOf(S, body, 16);
      const filePath = file ? file.entry.path : '';
      // Multi-credit robustness: a client may ask for a huge Length and/or
      // a CreditCharge > 1 (even absurd values). One response never exceeds
      // the advertised MaxReadSize; disk clients resume by Offset, pipe
      // clients by sequential reads, and Remaining reports what is left.
      const credits = Number.isInteger(hdr.creditCharge) && hdr.creditCharge > 0 ? hdr.creditCharge : 1;
      const chunkCap = MAX_READ;
      const done = (status, data, extra = {}) => {
        emit(S, {
          event: 'smb.read', method: 'DATA', path: '/smb/read', status: status === 0 ? 200 : 404,
          share: file ? file.tree.share.name : '', path: filePath,
          offset: Number(offsetBig > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : offsetBig),
          length, bytes: data ? data.length : 0, credit_charge: credits, result: stName(status),
        });
        const datas = data || Buffer.alloc(0);
        const fixed = Buffer.alloc(16);
        fixed.writeUInt16LE(17, 0);
        fixed.writeUInt8(80, 2);
        fixed.writeUInt32LE(datas.length, 4);
        fixed.writeUInt32LE(extra.remaining || 0, 8);
        return { status, body: Buffer.concat([fixed, datas]) };
      };
      if (!file) return done(ST.INVALID_HANDLE, null);
      if (file.entry.isDir) return done(ST.ACCESS_DENIED, null);
      if (file.entry.kind === 'pipe') {
        // Sequential stream: the request Offset is ignored, queued RPC
        // response bytes drain in order. Nothing queued -> END_OF_FILE
        // (a real pipe would block; returning EOF fails the RPC call
        // cleanly instead of pinning the connection).
        const queued = (file.pipeOut || Buffer.alloc(0)).length;
        if (!queued) return done(ST.END_OF_FILE, Buffer.alloc(0), { remaining: 0 });
        const want = Math.min(length > 0 ? length : chunkCap, chunkCap, queued);
        const data = Buffer.from(file.pipeOut.subarray(0, want));
        file.pipeOut = file.pipeOut.subarray(want);
        return done(ST.SUCCESS, data, { remaining: file.pipeOut.length });
      }
      if (file.entry.readErrorAfter !== undefined && offsetBig >= BigInt(file.entry.readErrorAfter)) {
        return done(ST.IO_DEVICE_ERROR, null);
      }
      const size = contentLength(W, file.entry, S.sid);
      const offset = offsetBig > BigInt(size) ? size : Number(offsetBig);
      let len = Math.min(length, chunkCap, Math.max(0, size - offset));
      if (file.entry.readErrorAfter !== undefined) len = Math.min(len, Math.max(0, file.entry.readErrorAfter - offset));
      if (offset >= size) return done(ST.END_OF_FILE, Buffer.alloc(0), { remaining: 0 });
      const data = contentSlice(W, file.entry, S.sid, offset, len);
      return done(ST.SUCCESS, data, { remaining: size - offset - data.length });
    }
    function hWrite(S, hdr, body) {
      if (body.length < 48) throw new RangeError('write short');
      const length = body.readUInt32LE(4);
      const offsetBig = body.readBigUInt64LE(8);
      const dataOff = body.readUInt16LE(2);
      const file = fileOf(S, body, 16);
      const isPipe = !!file && file.entry.kind === 'pipe';
      const status = !file ? ST.INVALID_HANDLE : isPipe ? ST.SUCCESS : ST.ACCESS_DENIED;
      // Pipe writes carry DCERPC bytes (any offset); disk-share writes are
      // denied coherently with the read-only MaximalAccess from TreeConnect.
      let data = Buffer.alloc(0);
      if (isPipe) {
        const rel = dataOff - 64;
        if (rel >= 0 && rel <= body.length) {
          const take = length > 0 ? Math.min(length, body.length - rel) : body.length - rel;
          data = body.subarray(rel, rel + take);
        } else {
          data = body.subarray(48, Math.min(body.length, 48 + (length || 0)));
        }
        feedPipe(S, file, data);
      }
      emit(S, {
        event: 'smb.write', method: 'DATA', path: '/smb/write', status: status === 0 ? 200 : 403,
        share: file ? file.tree.share.name : '', path: file ? file.entry.path : '',
        offset: Number(offsetBig > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : offsetBig),
        length, bytes: isPipe ? data.length : 0, result: stName(status),
      });
      if (!file) return { status, body: errorBody() };
      if (!isPipe) return { status, body: errorBody() };
      const b = Buffer.alloc(16);
      b.writeUInt16LE(17, 0);
      b.writeUInt32LE(data.length, 4); // Count of bytes written
      return { status: ST.SUCCESS, body: b };
    }
    // SMB2 IOCTL response: 48-byte fixed part (StructureSize 49), then the
    // Buffer area (input echo + padding to 8-byte header-relative alignment
    // + output). Offsets are from the start of the SMB2 header, so Buffer
    // begins at 64+48=112. OutputOffset is 0 when there is no output.
    function ioctlResponseBody(ctl, file, inputEcho, output) {
      const fixedLen = 48;
      const inputOff = 64 + fixedLen;
      const inBuf = inputEcho || Buffer.alloc(0);
      const outBuf = output || Buffer.alloc(0);
      const aligned = align8(inputOff + inBuf.length);
      const pad = aligned - (inputOff + inBuf.length);
      const fixed = Buffer.alloc(fixedLen);
      fixed.writeUInt16LE(49, 0);
      fixed.writeUInt32LE(ctl >>> 0, 4);
      if (file) {
        fixed.writeBigUInt64LE(BigInt(file.num), 8);
        fixed.writeBigUInt64LE(BigInt(file.num), 16);
      }
      fixed.writeUInt32LE(inputOff, 24); // InputOffset (Buffer start)
      fixed.writeUInt32LE(inBuf.length, 28); // InputCount
      fixed.writeUInt32LE(outBuf.length ? aligned : 0, 32); // OutputOffset
      fixed.writeUInt32LE(outBuf.length, 36); // OutputCount
      return Buffer.concat([fixed, inBuf, Buffer.alloc(pad), outBuf]);
    }
    function hIoctl(S, hdr, body) {
      if (body.length < 8) throw new RangeError('ioctl short');
      const ctl = body.readUInt32LE(4);
      const file = body.length >= 24 ? fileOf(S, body, 8) : null;
      const isPipeCtl = ctl === FSCTL.PIPE_PEEK || ctl === FSCTL.PIPE_WAIT || ctl === FSCTL.PIPE_TRANSCEIVE;
      if (!isPipeCtl) return unsupported(S, hdr.opcode, ctl);
      if (!file) {
        emit(S, {
          event: 'smb.ioctl', method: 'IOCTL', path: '/smb/ioctl', status: 404,
          opcode: hdr.opcode, ctl, result: stName(ST.INVALID_HANDLE),
        });
        return { status: ST.INVALID_HANDLE, body: errorBody() };
      }
      if (file.entry.kind !== 'pipe') {
        emit(S, {
          event: 'smb.ioctl', method: 'IOCTL', path: '/smb/ioctl', status: 501,
          opcode: hdr.opcode, ctl, share: file.tree.share.name, path: file.entry.path,
          result: stName(ST.NOT_SUPPORTED),
        });
        return { status: ST.NOT_SUPPORTED, body: errorBody() };
      }
      const inputOff = body.length >= 28 ? body.readUInt32LE(24) : 0;
      const inputCount = body.length >= 32 ? body.readUInt32LE(28) : 0;
      const maxOut = body.length >= 48 ? body.readUInt32LE(44) : 0;
      let input = Buffer.alloc(0);
      if (inputCount > 0 && inputOff >= 64) {
        const rel = inputOff - 64;
        if (rel > body.length) return { status: ST.INVALID_PARAMETER, body: errorBody() };
        input = body.subarray(rel, Math.min(body.length, rel + inputCount));
      }
      let output = Buffer.alloc(0);
      let feed = null;
      if (ctl === FSCTL.PIPE_PEEK) {
        // Peek queued response bytes without consuming them; never blocks.
        const avail = (file.pipeOut || Buffer.alloc(0)).length;
        const n = maxOut > 0 ? Math.min(maxOut, avail) : 0;
        output = Buffer.from((file.pipeOut || Buffer.alloc(0)).subarray(0, n));
      } else if (ctl === FSCTL.PIPE_WAIT) {
        output = Buffer.alloc(0); // an instance is always immediately available
      } else { // PIPE_TRANSCEIVE: write the PDU, read the reply in one round-trip
        feedPipe(S, file, input);
        const avail = (file.pipeOut || Buffer.alloc(0)).length;
        const n = maxOut > 0 ? Math.min(maxOut, avail) : avail;
        output = Buffer.from((file.pipeOut || Buffer.alloc(0)).subarray(0, n));
        file.pipeOut = file.pipeOut.subarray(n);
        feed = input.length;
      }
      emit(S, {
        event: 'smb.ioctl', method: 'IOCTL', path: '/smb/ioctl', status: 200,
        opcode: hdr.opcode, ctl, share: file.tree.share.name, path: file.entry.path,
        bytes_in: feed === null ? input.length : feed, bytes_out: output.length, result: 'ok',
      });
      return { status: ST.SUCCESS, body: ioctlResponseBody(ctl, file, ctl === FSCTL.PIPE_TRANSCEIVE ? input : Buffer.alloc(0), output) };
    }
    function hClose(S, hdr, body) {
      if (body.length < 24) throw new RangeError('close short');
      const flags = body.readUInt16LE(2);
      const file = fileOf(S, body, 8);
      if (!file) return { status: ST.INVALID_HANDLE, body: errorBody() };
      S.files.delete(file.num);
      const b = Buffer.alloc(60);
      b.writeUInt16LE(60, 0);
      b.writeUInt16LE(flags & 1 ? 1 : 0, 2);
      const t = file.entry.times;
      const ft = (ms) => filetimeOf(ms === null || ms === undefined ? W.epoch : ms);
      b.writeBigUInt64LE(ft(t?.creation), 8);
      b.writeBigUInt64LE(ft(t?.access), 16);
      b.writeBigUInt64LE(ft(t?.write), 24);
      b.writeBigUInt64LE(ft(t?.change), 32);
      const size = file.entry.isDir ? 0 : contentLength(W, file.entry, S.sid);
      b.writeBigUInt64LE(BigInt(size), 40);
      b.writeBigUInt64LE(BigInt(size), 48);
      b.writeUInt32LE(entryAttrs(file.entry), 56);
      return { status: ST.SUCCESS, body: b };
    }
    // Stable 64-bit FileId per entry: seeded from share+path so it is the
    // same across connections/restarts with the same secret (like an NTFS
    // file reference number), and distinct per file. Resume still uses the
    // positional FileIndex, per this module's scan design.
    function fileIdForEntry(e) {
      try {
        const id = BigInt(`0x${W.hex(16, 'smb', 'fileid', e.share, e.path)}`);
        return id === 0n ? 1n : id;
      } catch { return 1n; }
    }
    function dirEntryBuffer(cls, e, idx, nextOffset, sid) {
      const nameB = utf16le(e.name);
      const t = e.times || { creation: W.epoch, access: W.epoch, write: W.epoch, change: W.epoch };
      const ft = (ms) => filetimeOf(ms);
      const size = e.isDir ? 0 : contentLength(W, e, sid);
      if (cls === 1) { // FILE_DIRECTORY_INFORMATION: header 64
        const b = Buffer.alloc(64 + nameB.length);
        b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4);
        b.writeBigUInt64LE(ft(t.creation), 8); b.writeBigUInt64LE(ft(t.access), 16);
        b.writeBigUInt64LE(ft(t.write), 24); b.writeBigUInt64LE(ft(t.change), 32);
        b.writeBigUInt64LE(BigInt(size), 40); b.writeBigUInt64LE(BigInt(size), 48);
        b.writeUInt32LE(entryAttrs(e), 56); b.writeUInt32LE(nameB.length, 60);
        nameB.copy(b, 64);
        return b;
      }
      if (cls === 2) { // FILE_FULL_DIRECTORY_INFORMATION: header 68
        const b = Buffer.alloc(68 + nameB.length);
        b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4);
        b.writeBigUInt64LE(ft(t.creation), 8); b.writeBigUInt64LE(ft(t.access), 16);
        b.writeBigUInt64LE(ft(t.write), 24); b.writeBigUInt64LE(ft(t.change), 32);
        b.writeBigUInt64LE(BigInt(size), 40); b.writeBigUInt64LE(BigInt(size), 48);
        b.writeUInt32LE(entryAttrs(e), 56); b.writeUInt32LE(nameB.length, 60);
        b.writeUInt32LE(0, 64); // EaSize
        nameB.copy(b, 68);
        return b;
      }
      if (cls === 12) { // FILE_NAMES_INFORMATION: header 12
        const b = Buffer.alloc(12 + nameB.length);
        b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4); b.writeUInt32LE(nameB.length, 8);
        nameB.copy(b, 12);
        return b;
      }
      if (cls === 38) { // FILE_ID_FULL_DIRECTORY_INFORMATION: header 76
        const b = Buffer.alloc(76 + nameB.length);
        b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4);
        b.writeBigUInt64LE(ft(t.creation), 8); b.writeBigUInt64LE(ft(t.access), 16);
        b.writeBigUInt64LE(ft(t.write), 24); b.writeBigUInt64LE(ft(t.change), 32);
        b.writeBigUInt64LE(BigInt(size), 40); b.writeBigUInt64LE(BigInt(size), 48);
        b.writeUInt32LE(entryAttrs(e), 56); b.writeUInt32LE(nameB.length, 60);
        b.writeUInt32LE(0, 64); // EaSize
        b.writeBigUInt64LE(fileIdForEntry(e), 68); // FileId
        nameB.copy(b, 76);
        return b;
      }
      if (cls === 37) { // FILE_ID_BOTH_DIRECTORY_INFORMATION: header 104
        // Same prefix as class 3 through EaSize@64, then ShortNameLength@68,
        // Reserved1@69, ShortName[12]@70..93 (zero here), Reserved2@94..95,
        // FileId@96..103, FileName@104 (MS-FSCC 2.4.22).
        const b = Buffer.alloc(104 + nameB.length);
        b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4);
        b.writeBigUInt64LE(ft(t.creation), 8); b.writeBigUInt64LE(ft(t.access), 16);
        b.writeBigUInt64LE(ft(t.write), 24); b.writeBigUInt64LE(ft(t.change), 32);
        b.writeBigUInt64LE(BigInt(size), 40); b.writeBigUInt64LE(BigInt(size), 48);
        b.writeUInt32LE(entryAttrs(e), 56); b.writeUInt32LE(nameB.length, 60);
        b.writeUInt32LE(0, 64); // EaSize
        b.writeUInt8(0, 68); // ShortNameLength (no 8.3 name faked)
        b.writeBigUInt64LE(fileIdForEntry(e), 96); // FileId
        nameB.copy(b, 104);
        return b;
      }
      // class 3 FILE_BOTH_DIRECTORY_INFORMATION: header 94
      const b = Buffer.alloc(94 + nameB.length);
      b.writeUInt32LE(nextOffset, 0); b.writeUInt32LE(idx, 4);
      b.writeBigUInt64LE(ft(t.creation), 8); b.writeBigUInt64LE(ft(t.access), 16);
      b.writeBigUInt64LE(ft(t.write), 24); b.writeBigUInt64LE(ft(t.change), 32);
      b.writeBigUInt64LE(BigInt(size), 40); b.writeBigUInt64LE(BigInt(size), 48);
      b.writeUInt32LE(entryAttrs(e), 56); b.writeUInt32LE(nameB.length, 60);
      b.writeUInt32LE(0, 64); // EaSize
      b.writeUInt8(0, 68); // ShortNameLength
      // 69 reserved, 70..93 short name (zero)
      nameB.copy(b, 94);
      return b;
    }
    function hQueryDirectory(S, hdr, body) {
      if (body.length < 32) throw new RangeError('query directory short');
      const cls = body.readUInt8(2);
      const qflags = body.readUInt8(3);
      const fileIndex = body.readUInt32LE(4);
      const file = fileOf(S, body, 8);
      const nameOff = body.readUInt16LE(24), nameLen = body.readUInt16LE(26);
      const outLen = body.readUInt32LE(28);
      let pattern = '*';
      if (nameLen > 0) {
        const rel = nameOff - 64;
        if (rel < 0 || rel + nameLen > body.length) throw new RangeError('qd name range');
        pattern = body.toString('utf16le', rel, rel + nameLen) || '*';
      }
      const supported = [1, 2, 3, 12, 37, 38].includes(cls);
      const done = (status, entriesBuf, count) => {
        emit(S, {
          event: 'smb.list', method: 'QUERY', path: '/smb/list', status: status === 0 ? 200 : 404,
          share: file ? file.tree.share.name : '', dir: file ? file.entry.path : '',
          pattern, class: cls, count, result: stName(status),
        });
        const fixed = Buffer.alloc(8);
        fixed.writeUInt16LE(9, 0);
        fixed.writeUInt16LE(entriesBuf && entriesBuf.length ? 72 : 0, 2);
        fixed.writeUInt32LE(entriesBuf ? entriesBuf.length : 0, 4);
        return { status, body: Buffer.concat([fixed, entriesBuf || Buffer.alloc(0)]) };
      };
      if (!file) return done(ST.INVALID_HANDLE, null, 0);
      if (!file.entry.isDir) return done(ST.ACCESS_DENIED, null, 0);
      if (isRestricted(file.tree.share, file.entry)) return done(ST.ACCESS_DENIED, null, 0);
      if (!supported) return done(ST.NOT_SUPPORTED, null, 0);
      let start = 0;
      if (qflags & 0x01) { start = 0; file.scanPos = 0; }
      else if (qflags & 0x04) start = fileIndex;
      else start = file.scanPos;
      if (file.entry.flakyList && start > 0) return done(ST.IO_DEVICE_ERROR, null, 0);
      const all = listDir(file.tree.share, file.entry.path).filter((e) => fnmatch(pattern, e.name));
      if (start >= all.length) { file.scanPos = all.length; return done(ST.NO_MORE_FILES, Buffer.alloc(0), 0); }
      const maxEntries = (qflags & 0x02) ? 1 : 64;
      const maxBytes = Math.min(outLen > 0 ? outLen : 8192, 8192);
      // Classes 37/38 entries are padded to an 8-byte boundary (MS-FSCC:
      // each element MUST be aligned when several are present; receivers
      // follow NextEntryOffset and ignore the zero padding). Older classes
      // keep this module's existing unpadded packing.
      const alignEntries = cls === 37 || cls === 38;
      const entryCost = (len) => (alignEntries ? align8(len) : len);
      const picked = [];
      let total = 0;
      for (let i = start; i < all.length && picked.length < maxEntries; i++) {
        const probe = dirEntryBuffer(cls, all[i], i, 0, S.sid);
        if (picked.length && total + entryCost(probe.length) > maxBytes) break;
        picked.push({ entry: all[i], index: i });
        total += entryCost(probe.length);
      }
      const parts = [];
      picked.forEach((p, j) => {
        const isLast = j + 1 === picked.length;
        const rawLen = dirEntryBuffer(cls, p.entry, p.index, 0, S.sid).length;
        const next = isLast ? 0 : entryCost(rawLen);
        parts.push(dirEntryBuffer(cls, p.entry, p.index, next, S.sid));
        if (!isLast && alignEntries && next > rawLen) parts.push(Buffer.alloc(next - rawLen));
      });
      const buf = Buffer.concat(parts);
      file.scanPos = start + picked.length;
      return done(ST.SUCCESS, buf, picked.length);
    }
    function infoBuffer(cls, entry, sid) {
      const t = entry.times || { creation: W.epoch, access: W.epoch, write: W.epoch, change: W.epoch };
      const ft = (ms) => filetimeOf(ms);
      const size = entry.isDir ? 0 : contentLength(W, entry, sid);
      const basic = () => {
        const b = Buffer.alloc(40);
        b.writeBigUInt64LE(ft(t.creation), 0); b.writeBigUInt64LE(ft(t.access), 8);
        b.writeBigUInt64LE(ft(t.write), 16); b.writeBigUInt64LE(ft(t.change), 24);
        b.writeUInt32LE(entryAttrs(entry), 32);
        return b;
      };
      const standard = () => {
        const b = Buffer.alloc(24);
        b.writeBigUInt64LE(BigInt(size), 0); b.writeBigUInt64LE(BigInt(size), 8);
        b.writeUInt32LE(1, 16);
        b.writeUInt8(entry.isDir ? 1 : 0, 21);
        return b;
      };
      if (cls === 4 || cls === 0) return basic(); // 0: spec SS6 alias
      if (cls === 5 || cls === 1) return standard(); // 1: spec SS6 alias
      if (cls === 9) {
        const nameB = utf16le(entry.path);
        const b = Buffer.alloc(4 + nameB.length);
        b.writeUInt32LE(nameB.length, 0);
        nameB.copy(b, 4);
        return b;
      }
      if (cls === 18) {
        const nameB = utf16le(entry.path);
        const tail = Buffer.alloc(8 + 4 + 4 + 8 + 4 + 4 + 4 + nameB.length);
        tail.writeBigUInt64LE(BigInt(1), 0); // index number
        tail.writeUInt32LE(0x001200a9, 16); // access flags (read)
        const nameOff = 32;
        tail.writeUInt32LE(nameB.length, nameOff);
        nameB.copy(tail, nameOff + 4);
        return Buffer.concat([basic(), standard(), tail]);
      }
      return null;
    }
    function hQueryInfo(S, hdr, body) {
      if (body.length < 40) throw new RangeError('query info short');
      const infoType = body.readUInt8(2);
      const cls = body.readUInt8(3);
      const outLen = body.readUInt32LE(4);
      const file = fileOf(S, body, 24);
      if (!file) return { status: ST.INVALID_HANDLE, body: errorBody() };
      if (infoType !== 1) return { status: ST.NOT_SUPPORTED, body: errorBody() };
      let data = infoBuffer(cls, file.entry, S.sid);
      if (!data) return { status: ST.NOT_SUPPORTED, body: errorBody() };
      if (outLen > 0 && data.length > outLen) data = data.subarray(0, outLen);
      return { status: ST.SUCCESS, body: bufferBody(9, data) };
    }
    function hSetInfo(S, hdr, body) {
      if (body.length < 32) throw new RangeError('set info short');
      const file = fileOf(S, body, 16);
      emit(S, {
        event: 'smb.unsupported', method: 'CMD', path: '/smb/setinfo', status: 403,
        opcode: CMD.SET_INFO, name: 'SET_INFO', result: stName(ST.ACCESS_DENIED),
        share: file ? file.tree.share.name : '', path: file ? file.entry.path : '',
      });
      return { status: ST.ACCESS_DENIED, body: errorBody() };
    }
    function unsupported(S, opcode, ctl) {
      emit(S, {
        event: 'smb.unsupported', method: 'CMD', path: '/smb/unsupported', status: 501,
        opcode, name: CMD_NAME.get(opcode) || 'UNKNOWN', ctl: ctl || 0,
      });
      return { status: ST.NOT_SUPPORTED, body: errorBody() };
    }
    function hLogoff(S, hdr) {
      const key = String(hdr.sessionId);
      const sess = S.sessions.get(key);
      if (sess) {
        for (const [tid, t] of [...S.trees]) {
          if (String(t.sessionId) === key) {
            for (const [num, f] of [...S.files]) if (f.treeId === tid) S.files.delete(num);
            S.trees.delete(tid);
          }
        }
        S.sessions.delete(key);
      }
      return { status: ST.SUCCESS, body: ok4() };
    }
    function hTreeDisconnect(S, hdr) {
      const tree = S.trees.get(hdr.treeId);
      if (tree) {
        for (const [num, f] of [...S.files]) if (f.treeId === hdr.treeId) S.files.delete(num);
        S.trees.delete(hdr.treeId);
      }
      return { status: ST.SUCCESS, body: ok4() };
    }
    function dispatchSmb2(S, hdr, body) {
      switch (hdr.opcode) {
        case CMD.NEGOTIATE: return hNegotiate(S, hdr, body);
        case CMD.SESSION_SETUP: return hSessionSetup(S, hdr, body);
        case CMD.LOGOFF: return hLogoff(S, hdr);
        case CMD.TREE_CONNECT: return hTreeConnect(S, hdr, body);
        case CMD.TREE_DISCONNECT: return hTreeDisconnect(S, hdr);
        case CMD.CREATE: return hCreate(S, hdr, body);
        case CMD.CLOSE: return hClose(S, hdr, body);
        case CMD.FLUSH: return { status: ST.SUCCESS, body: ok4() };
        case CMD.READ: return hRead(S, hdr, body);
        case CMD.WRITE: return hWrite(S, hdr, body);
        case CMD.LOCK: return { status: ST.SUCCESS, body: ok4() };
        case CMD.IOCTL: return hIoctl(S, hdr, body);
        case CMD.CANCEL: return { status: ST.SUCCESS, body: null, noResponse: true };
        case CMD.ECHO: return { status: ST.SUCCESS, body: ok4() };
        case CMD.QUERY_DIRECTORY: return hQueryDirectory(S, hdr, body);
        case CMD.CHANGE_NOTIFY: return unsupported(S, hdr.opcode, 0);
        case CMD.QUERY_INFO: return hQueryInfo(S, hdr, body);
        case CMD.SET_INFO: return hSetInfo(S, hdr, body);
        case CMD.OPLOCK_BREAK: return { status: ST.SUCCESS, body: null, noResponse: true };
        default: return unsupported(S, hdr.opcode, 0);
      }
    }
    async function processSmb2(S, payload) {
      const responses = [];
      const compound = { sessionId: null, treeId: null };
      let off = 0;
      let authFailed = false;
      while (off + 64 <= payload.length) {
        const chunk = payload.subarray(off);
        if (!chunk.subarray(0, 4).equals(Buffer.from('\xFESMB', 'latin1'))) throw new Error('bad smb2 magic');
        const next = chunk.readUInt32LE(20);
        const end = next ? next : chunk.length;
        if (next && (next % 8 !== 0 || next > chunk.length)) throw new Error('bad compound offset');
        const sub = chunk.subarray(0, end);
        const flags = sub.readUInt32LE(16);
        const rawOpcode = sub.readUInt16LE(12);
        const hdr = {
          opcode: rawOpcode,
          creditCharge: sub.readUInt16LE(6),
          flags,
          messageId: sub.readBigUInt64LE(24),
          treeId: sub.readUInt32LE(36),
          sessionId: sub.readBigUInt64LE(40),
          related: (flags & 0x0004) !== 0,
        };
        // Spec SS6 prints QUERY_DIRECTORY as 0x14; accept that alias too.
        if (hdr.opcode === 0x0014) hdr.opcode = CMD.QUERY_DIRECTORY;
        if (hdr.related) {
          if (compound.sessionId !== null) hdr.sessionId = compound.sessionId;
          if (compound.treeId !== null) hdr.treeId = compound.treeId;
        }
        S.commands++;
        if (S.commands > 500) S.closeAfter = 'command-limit';
        let r;
        try {
          if (hdr.opcode !== CMD.NEGOTIATE && hdr.opcode !== CMD.SESSION_SETUP &&
              hdr.opcode !== CMD.ECHO && !S.dialect) {
            r = { status: ST.NOT_SUPPORTED, body: errorBody() };
          } else {
            r = dispatchSmb2(S, hdr, sub.subarray(64));
          }
        } catch (e) {
          const status = e && Number.isInteger(e.status) ? e.status : ST.INVALID_PARAMETER;
          r = { status, body: errorBody() };
        }
        if (r.authFail) {
          authFailed = true;
          S.failedAuths++;
        }
        if (!r.noResponse) {
          const respSession = r.respSessionId !== undefined ? r.respSessionId : hdr.sessionId;
          const respTree = r.respTreeId !== undefined ? r.respTreeId : hdr.treeId;
          if (r.respSessionId !== undefined && r.respSessionId !== null && r.respSessionId !== 0n) {
            compound.sessionId = BigInt(r.respSessionId);
          }
          if (r.respTreeId !== undefined && r.respTreeId) compound.treeId = r.respTreeId;
          responses.push({
            msg: smb2ResponseMessage({
              command: rawOpcode, status: r.status, body: r.body || errorBody(),
              messageId: hdr.messageId,
              sessionId: r.status === ST.SUCCESS && hdr.opcode === CMD.NEGOTIATE ? 0n : respSession,
              treeId: respTree, related: hdr.related,
            }),
          });
        }
        if (!next) break;
        off += next;
      }
      if (!responses.length) return null;
      // Assemble the compound response: pad each message to 8, chain offsets.
      const parts = [];
      let total = 0;
      for (let i = 0; i < responses.length; i++) {
        const entry = responses[i];
        const m = entry.msg;
        const isLast = i + 1 === responses.length;
        if (!isLast) m.writeUInt32LE(m.length + (align8(m.length) - m.length), 20);
        const pad = align8(m.length) - m.length;
        parts.push(m, Buffer.alloc(pad));
        total += m.length + pad;
      }
      const out = Buffer.concat(parts).subarray(0, total);
      await tarpitWait(authFailed ? 'smb:auth-fail' : 'smb', authFailed);
      if (authFailed && S.failedAuths >= 3) S.closeAfter = 'auth-limit';
      return out;
    }

    // ------------------------------------------------------------ SMB1 subset
    // Only behind the config flag; the multi-protocol path above is separate.
    function smb1Header(S, req, status, wordCount, params, data) {
      const out = Buffer.alloc(32 + 1 + params.length + 2 + data.length);
      out.write('\xFFSMB', 0, 'latin1');
      out[4] = req.command;
      out.writeUInt32LE(status >>> 0, 5);
      out[9] = 0x80; // response flag
      out.writeUInt16LE(req.tid || 0, 12);
      out.writeUInt16LE(req.pid || 0, 14);
      out.writeUInt16LE(req.uid || 0, 16);
      out.writeUInt16LE(req.mid || 0, 18);
      out[32] = wordCount;
      params.copy(out, 33);
      const bcOff = 33 + params.length;
      out.writeUInt16LE(data.length, bcOff);
      data.copy(out, bcOff + 2);
      return out;
    }
    function smb1WordsToData(buf, paramsLen) {
      // buf after 32-byte header: WordCount byte, params, ByteCount u16, data.
      const bcOff = 1 + paramsLen;
      if (bcOff + 2 > buf.length) throw new RangeError('smb1 short');
      const bc = buf.readUInt16LE(bcOff);
      return buf.subarray(bcOff + 2, Math.min(buf.length, bcOff + 2 + bc));
    }
    function smb1String(data, unicode) {
      // Null-terminated single string at the start of data.
      if (unicode) {
        const end = [];
        for (let i = 0; i + 1 < data.length; i += 2) if (data.readUInt16LE(i) === 0) { end.push(i); break; }
        return data.toString('utf16le', 0, end[0] ?? data.length);
      }
      const z = data.indexOf(0);
      return data.toString('latin1', 0, z < 0 ? data.length : z);
    }
    function smb1Session(S, req) {
      const uid = req.uid;
      return S.smb1Sessions.get(uid) || (S.smb1Sessions.size === 1 ? [...S.smb1Sessions.values()][0] : null);
    }
    function processSmb1(S, payload) {
      const command = payload[4];
      const req = {
        command,
        tid: payload.readUInt16LE(12), pid: payload.readUInt16LE(14),
        uid: payload.readUInt16LE(16), mid: payload.readUInt16LE(18),
      };
      const unicode = (payload.readUInt16LE(10) & 0x8000) !== 0;
      const rest = payload.subarray(32);
      const wordCount = rest.length ? rest[0] : 0;
      const paramsLen = wordCount * 2;
      const done = (status, params, data, uidOverride) => {
        const r = { ...req };
        if (uidOverride !== undefined) r.uid = uidOverride;
        return smb1Header(S, r, status, params.length / 2, params, data || Buffer.alloc(0));
      };
      const err = (status) => done(status, Buffer.alloc(0), Buffer.alloc(0));
      if (command === 0x72) { // NEGOTIATE
        const data = smb1WordsToData(rest, 0);
        const strings = data.toString('latin1').split('\0').filter(Boolean);
        const idx = strings.indexOf('NT LM 0.12');
        emit(S, {
          event: 'smb.negotiate', method: 'CONNECT', path: '/smb/negotiate', status: idx >= 0 ? 200 : 501,
          dialects: strings, dialect: idx >= 0 ? 'NT LM 0.12' : '', smb1: true,
          netname: '', contexts: [], max_read: 65536,
        });
        if (idx < 0) {
          const p = Buffer.alloc(36);
          p.writeInt16LE(-1, 0);
          return done(ST.NOT_SUPPORTED, p, Buffer.alloc(0));
        }
        const p = Buffer.alloc(36);
        p.writeUInt16LE(idx, 0);
        p.writeUInt8(1, 2); // encrypted passwords
        p.writeUInt16LE(0xff00, 4); // MaxBufferSize (approx)
        p.writeUInt16LE(50, 6); // MaxMpxCount
        p.writeUInt16LE(2, 8); // MaxNumberVcs
        p.writeUInt32LE(65536, 10);
        p.writeUInt32LE(65536, 14);
        p.writeUInt32LE(65536, 18);
        p.writeUInt32LE(Math.floor(W.epoch / 1000) >>> 0, 22);
        p.writeInt16LE(0, 26);
        const dataOut = Buffer.concat([
          Buffer.from(`${persona.hostShort}\0`, 'latin1'),
          Buffer.from(`${persona.domainShort}\0`, 'latin1'),
        ]);
        return done(ST.SUCCESS, p, dataOut);
      }
      if (command === 0x73) { // SESSION_SETUP_ANDX
        try {
          const params = rest.subarray(1, 1 + paramsLen);
          const secLen = params.readUInt16LE(14);
          const data = smb1WordsToData(rest, paramsLen);
          const secbuf = secLen > 0 ? data.subarray(0, secLen) : Buffer.alloc(0);
          // Guest SMB1 clients send empty secbuf + strings; the shared engine
          // classifies an empty buffer as guest (spec SS3), matching SMB2.
          const r = runAuth(S, secbuf);
          let uid = req.uid;
          if (r.session) {
            uid = S.smb1Uid || ++S.nextSmb1Uid;
            S.smb1Uid = uid;
            S.smb1Sessions.set(uid, r.session);
          } else if (r.status === ST.MORE_PROCESSING) {
            uid = S.smb1Uid || ++S.nextSmb1Uid;
            S.smb1Uid = uid;
          }
          const p = Buffer.alloc(10);
          p.writeUInt8(0xff, 0); // AndXCommand: none
          p.writeUInt16LE(r.session && r.session.guest ? 1 : 0, 4); // Action: guest bit
          p.writeUInt32LE(0, 6); // SessionKey (never sent: no key exchange)
          const tok = r.outToken || Buffer.alloc(0);
          return done(r.status, p, tok, uid);
        } catch {
          return err(ST.INVALID_PARAMETER);
        }
      }
      if (command === 0x75) { // TREE_CONNECT_ANDX
        const sess = smb1Session(S, req);
        if (!sess) return err(ST.ACCESS_DENIED);
        try {
          const params = rest.subarray(1, 1 + paramsLen);
          const flags = params.readUInt16LE(4);
          const passLen = params.readUInt16LE(6);
          const data = smb1WordsToData(rest, paramsLen);
          const path = smb1String(data.subarray(passLen), (flags & 1) !== 0 || unicode);
          const segs = path.replace(/^[\\/]+/, '').split(/[\\/]+/).filter(Boolean);
          const shareName = segs.length >= 2 ? segs[1] : (segs[0] || '');
          const share = shares.get(shareName.toLowerCase()) || null;
          emit(S, {
            event: 'smb.tree_connect', method: 'CONNECT', path: '/smb/tree', status: share ? 200 : 404,
            share: shareName, path_raw: path, result: share ? 'ok' : stName(ST.OBJECT_NAME_NOT_FOUND),
          });
          if (!share) return err(ST.OBJECT_NAME_NOT_FOUND);
          if (sess.guest && share.name !== 'IPC$') return err(ST.ACCESS_DENIED);
          if ((share.name === 'ADMIN$' || share.name === 'C$') && !sess.isAdmin) return err(ST.ACCESS_DENIED);
          const tid = S.nextTreeId++;
          S.smb1Trees.set(tid, { share, session: sess });
          const p = Buffer.alloc(6);
          p.writeUInt8(0xff, 0);
          const service = Buffer.from(share.type === 'pipe' ? 'IPC\0' : 'A:\0', 'latin1');
          const res = { ...req, tid };
          return smb1Header(S, res, ST.SUCCESS, 3, p, service);
        } catch {
          return err(ST.INVALID_PARAMETER);
        }
      }
      if (command === 0xa2) { // NT_CREATE_ANDX
        const tree = S.smb1Trees.get(req.tid);
        if (!tree) return err(ST.INVALID_HANDLE);
        try {
          const params = rest.subarray(1, 1 + paramsLen);
          const nameLen = params.readUInt16LE(5);
          const disposition = params.readUInt32LE(35);
          const data = smb1WordsToData(rest, paramsLen);
          const name = data.toString(unicode ? 'utf16le' : 'latin1', 0, Math.min(data.length, nameLen)).replace(/\0.*$/, '');
          const entry = resolveEntry(tree.share, name);
          if (!entry) return err(ST.OBJECT_NAME_NOT_FOUND);
          if (disposition !== 1 && disposition !== 3) return err(ST.ACCESS_DENIED);
          const num = S.nextFileId++;
          S.files.set(num, { num, treeId: req.tid, tree: { share: tree.share }, entry, scanPos: 0 });
          S.smb1Files.add(num);
          const p = Buffer.alloc(72);
          p.writeUInt8(0xff, 0);
          p.writeUInt16LE(num, 4);
          p.writeUInt32LE(1, 6); // FILE_OPENED
          const t = entry.times;
          const ft = (ms) => filetimeOf(ms === null || ms === undefined ? W.epoch : ms);
          p.writeBigUInt64LE(ft(t?.creation), 10);
          p.writeBigUInt64LE(ft(t?.access), 18);
          p.writeBigUInt64LE(ft(t?.write), 26);
          p.writeBigUInt64LE(ft(t?.change), 34);
          p.writeUInt32LE(entryAttrs(entry), 42);
          const size = entry.isDir ? 0 : contentLength(W, entry, S.sid);
          p.writeBigUInt64LE(BigInt(size), 46);
          p.writeBigUInt64LE(BigInt(size), 54);
          emit(S, {
            event: 'smb.create', method: 'CMD', path: '/smb/create', status: 200,
            share: tree.share.name, path: entry.path, disposition,
            desired_access: params.readUInt32LE(15), is_dir: entry.isDir, result: 'ok',
          });
          return done(ST.SUCCESS, p, Buffer.alloc(0));
        } catch {
          return err(ST.INVALID_PARAMETER);
        }
      }
      if (command === 0x2e) { // READ_ANDX
        try {
          const params = rest.subarray(1, 1 + paramsLen);
          const fid = params.readUInt16LE(4);
          const offset = params.readUInt32LE(6);
          const maxCount = params.readUInt16LE(10);
          const file = S.files.get(fid);
          if (!file) return err(ST.INVALID_HANDLE);
          if (file.entry.isDir || file.entry.kind === 'pipe') return err(ST.ACCESS_DENIED);
          const size = contentLength(W, file.entry, S.sid);
          if (offset >= size) return err(ST.END_OF_FILE);
          const data = contentSlice(W, file.entry, S.sid, offset, Math.min(maxCount, MAX_READ, size - offset));
          emit(S, {
            event: 'smb.read', method: 'DATA', path: '/smb/read', status: 200,
            share: file.tree.share.name, path: file.entry.path, offset, length: maxCount, bytes: data.length, result: 'ok',
          });
          const p = Buffer.alloc(12);
          p.writeUInt8(0xff, 0);
          p.writeUInt16LE(data.length, 4);
          p.writeUInt16LE(32 + 1 + 12 + 2, 6); // DataOffset (header + WC + params + ByteCount)
          return done(ST.SUCCESS, p, data);
        } catch {
          return err(ST.INVALID_PARAMETER);
        }
      }
      if (command === 0x04) { // CLOSE
        try {
          const params = rest.subarray(1, 1 + paramsLen);
          const fid = params.readUInt16LE(0);
          if (!S.files.has(fid)) return err(ST.INVALID_HANDLE);
          S.files.delete(fid); S.smb1Files.delete(fid);
          return done(ST.SUCCESS, Buffer.alloc(0), Buffer.alloc(0));
        } catch {
          return err(ST.INVALID_PARAMETER);
        }
      }
      if (command === 0x2b) { // ECHO
        const p = Buffer.alloc(2);
        try { p.copy(rest, 1, 1, 3); } catch { /* ignore */ }
        return done(ST.SUCCESS, p, Buffer.alloc(0));
      }
      emit(S, {
        event: 'smb.unsupported', method: 'CMD', path: '/smb/unsupported', status: 501,
        opcode: command, name: `SMB1_0x${command.toString(16)}`, ctl: 0,
      });
      return err(ST.NOT_IMPLEMENTED);
    }

    // ------------------------------------------------------------- framing
    async function processPayload(S, payload) {
      if (payload.length >= 4 && payload[0] === 0xff && payload.toString('latin1', 1, 4) === 'SMB') {
        // Multi-protocol negotiate: an embedded SMB2 message wins (spec SS2).
        const at = payload.indexOf(Buffer.from('\xFESMB', 'latin1'), 4);
        if (at >= 0) {
          const out = await processSmb2(S, payload.subarray(at));
          return out;
        }
        if (!smb1Enabled) {
          if (payload[4] === 0x72) {
            const fake = { command: 0x72, tid: 0, pid: 0, uid: 0, mid: 0 };
            emit(S, {
              event: 'smb.negotiate', method: 'CONNECT', path: '/smb/negotiate', status: 501,
              dialects: [], dialect: '', smb1: true, netname: '', contexts: [], max_read: 0,
              result: 'STATUS_NOT_SUPPORTED',
            });
            const p = Buffer.alloc(36);
            p.writeInt16LE(-1, 0);
            return smb1Header(S, fake, ST.NOT_SUPPORTED, 18, p, Buffer.alloc(0));
          }
          return null;
        }
        S.commands++;
        return processSmb1(S, payload);
      }
      if (payload.length >= 4 && payload[0] === 0xfe && payload.toString('latin1', 1, 4) === 'SMB') {
        return processSmb2(S, payload);
      }
      S.closeAfter = 'bad-magic';
      return null;
    }
    function writeFrame(S, payload) {
      if (S.closed || !payload) return;
      const head = Buffer.alloc(4);
      head[0] = 0x00;
      head.writeUIntBE(payload.length, 1, 3);
      S.bytesOut += 4 + payload.length;
      try { S.socket.write(Buffer.concat([head, payload])); } catch { /* ignore */ }
    }
    function onConnection(socket) {
      if (sessions.size >= maxSessions) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const ip = plainIp(socket.remoteAddress || '');
      const ipKey = keyOf(ip);
      let perIp = 0;
      for (const s of sessions) if (s.ipKey === ipKey) perIp++;
      if (perIp >= 16) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const connNonce = randomBytes(16).toString('hex');
      let challenge;
      try { challenge = Buffer.from(W.hex(16, 'smb', 'challenge', connNonce), 'hex'); }
      catch { challenge = randomBytes(8); }
      const S = {
        socket, ip, ipKey, sid: sidOf(ipKey), rid: W.hex(12, 'smb', 'rid', connNonce, ipKey),
        connNonce, challenge, listenPort: socket.localPort || port,
        dialect: 0, sessions: new Map(), trees: new Map(), files: new Map(),
        smb1Sessions: new Map(), smb1Trees: new Map(), smb1Files: new Set(),
        nextSessionCtr: 0, nextTreeId: 1, nextFileId: 1, nextSmb1Uid: 0x0800,
        failedAuths: 0, commands: 0, bytesIn: 0, bytesOut: 0,
        startedAt: Date.now(), buffer: Buffer.alloc(0), queue: Promise.resolve(),
        closed: false, closeReason: '', closeAfter: '', clientOsHint: '',
        done: null, _doneResolve: null,
      };
      S.done = new Promise((r) => { S._doneResolve = r; });
      sessions.add(S);
      const cleanup = (reason) => {
        if (S.closed) return;
        S.closed = true;
        S.closeReason = S.closeReason || reason || 'closed';
        sessions.delete(S);
        emit(S, {
          event: 'smb.disconnect', method: 'DISCONNECT', path: '/smb/close', status: 0,
          reason: S.closeReason, commands: S.commands, bytes_in: S.bytesIn, bytes_out: S.bytesOut,
          duration_ms: Date.now() - S.startedAt,
        });
        S._doneResolve();
      };
      S.cleanup = cleanup;
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(S.done); } catch { /* ignore */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(S.done); } catch { /* ignore */ }
      if (idleMs > 0) socket.setTimeout(idleMs);
      socket.setNoDelay?.(true);
      socket.on('timeout', () => { S.closeReason = 'idle-timeout'; try { socket.destroy(); } catch { /* ignore */ } });
      socket.on('error', () => { S.closeReason = S.closeReason || 'socket-error'; try { socket.destroy(); } catch { /* ignore */ } });
      socket.on('end', () => { try { socket.end(); } catch { /* ignore */ } });
      socket.on('close', () => cleanup(S.closeReason || 'eof'));
      socket.on('data', (chunk) => {
        S.bytesIn += chunk.length;
        if (idleMs > 0) { try { socket.setTimeout(idleMs); } catch { /* ignore */ } }
        S.buffer = Buffer.concat([S.buffer, chunk]);
        const run = async () => {
          while (!S.closed) {
            if (S.buffer.length < 4) return;
            const type = S.buffer[0];
            const len = S.buffer.readUIntBE(1, 3);
            if (type === 0x85) { // NetBIOS keepalive: tolerate, no reply.
              if (S.buffer.length < 4 + len) return;
              S.buffer = S.buffer.subarray(4 + len);
              continue;
            }
            if (type !== 0x00) { S.closeReason = 'bad-session-type'; try { socket.destroy(); } catch { /* ignore */ } return; }
            if (len > MAX_FRAME) { S.closeReason = 'oversize-frame'; try { socket.destroy(); } catch { /* ignore */ } return; }
            if (S.buffer.length > MAX_FRAME + 4) { S.closeReason = 'oversize-buffer'; try { socket.destroy(); } catch { /* ignore */ } return; }
            if (S.buffer.length < 4 + len) return; // truncated so far: wait for more / eof
            const payload = S.buffer.subarray(4, 4 + len);
            S.buffer = S.buffer.subarray(4 + len);
            let out = null;
            try { out = await processPayload(S, payload); }
            catch { S.closeReason = 'internal-error'; try { socket.destroy(); } catch { /* ignore */ } return; }
            if (out) {
              await tarpitWait('smb:data');
              writeFrame(S, out);
            }
            if (S.closeAfter) {
              S.closeReason = S.closeReason || S.closeAfter;
              try { socket.end(); } catch { /* ignore */ }
              // Give the final frame a tick to flush before destroy on close.
              setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, 10).unref?.();
              return;
            }
          }
        };
        const p = S.queue.then(run, run);
        S.queue = p.catch(() => {});
        inflight.add(p);
        p.then(() => inflight.delete(p), () => inflight.delete(p));
        try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* ignore */ }
      });
    }

    const server = net.createServer(onConnection);
    let port = null;
    const candidates = [ctx.port, cfg.net?.ports?.smb, cfg.smbPort, cfg.ports?.smb, cfg.net?.smbPort, ctx.smbPort];
    for (const c of candidates) {
      const n = Number(c);
      if (c !== undefined && c !== null && c !== '' && Number.isFinite(n)) { port = n; break; }
    }
    if (port === null) {
      const envPort = parseInt(process.env.HP_SMB_PORT || '', 10);
      port = Number.isFinite(envPort) ? envPort : smb.defaultPort;
    }
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`smb: port must be 0..65535, got ${port}`);
    const host = ctx.host || cfg.host || cfg.net?.host || '127.0.0.1';
    let actualPort = port;
    if (typeof ctx.listen === 'function') {
      try {
        const r = await ctx.listen(server, port, host);
        if (typeof r === 'number') actualPort = r;
        else if (server.listening) actualPort = server.address()?.port ?? port;
      } catch (e) {
        if (!server.listening) throw e;
      }
      if (!server.listening) {
        actualPort = await new Promise((resolve, reject) => {
          server.once('error', reject);
          server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
        });
      } else if (actualPort === port && server.address()?.port) actualPort = server.address().port;
    } else {
      actualPort = await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
      });
    }
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      try { server.close(); } catch { /* ignore */ }
      const pending = [...sessions].map((s) => s.done);
      if (pending.length && drainMs > 0) {
        await Promise.race([
          Promise.allSettled(pending),
          sleep(drainMs),
        ]);
      }
      for (const s of [...sessions]) {
        try { s.socket.destroy(); } catch { /* ignore */ }
      }
      if (pending.length) await Promise.allSettled(pending).catch(() => {});
      try { server.closeAllConnections?.(); } catch { /* ignore */ }
      await new Promise((r) => {
        try { server.close(() => r()); } catch { r(); }
        setTimeout(r, 250).unref?.();
      });
    };
    close.port = actualPort;
    close.server = server;
    close.address = () => server.address();
    close.shares = [...shares.values()].map((s) => s.name);
    close.sessions = sessions;
    close.drain = async () => {
      // Sessions are long-lived and never finish on their own: destroy them
      // so done promises settle now instead of burning the full drainMs
      // here and again inside close() (measured 2x drainMs at shutdown).
      try { server.close(); } catch { /* ignore */ }
      for (const s of [...sessions]) {
        try { s.socket.destroy(); } catch { /* ignore */ }
      }
      const pending = [...inflight, ...[...sessions].map((s) => s.done)];
      if (!pending.length) return;
      await Promise.race([Promise.allSettled(pending), sleep(drainMs)]);
    };
    close.flush = async () => {};
    close.close = close;
    return close;
  },
};

export { smb };
// Shared helpers for the unit test (spec SS11 allows computing the crafted
// Type 3 with the same pure-JS helpers; MD4 is additionally pinned against
// RFC 1320 / well-known NtHash answers in the test).
export const __internals = {
  md4,
  rc4,
  ntHashOf,
  processDcerpcPdu,
  buildDcerpcFault,
  RPC_PTYPE,
  RPC_FAULT,
  FSCTL,
  weakPasswordFor: (world, login) => weakPasswordFor(makeAdapter(world, {}), login),
  isAdminFor: (world, login) => isAdminFor(makeAdapter(world, {}), login),
  shareNames: (world) => shareNames(makeAdapter(world, {})),
  personaOf: (world) => personaOf(makeAdapter(world, {})),
  contentText: (world, share, path, sid) => {
    const W = makeAdapter(world, {});
    const shares = buildShares(W);
    const e = resolveEntry(shares.get(String(share).toLowerCase()), path);
    return e ? contentText(W, e, sid) : '';
  },
};
export default smb;
