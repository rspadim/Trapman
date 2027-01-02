// WireGuard listener (UDP/51820): a passive Noise_IKpsk2 honeypot endpoint.
//
// Contract: default export { name:'wireguard', defaultPort:51820,
// transport:'udp', async start(ctx) -> closeFn } with .port/.server/.close/
// .drain/.flush/.stats attached to the returned (callable) close function.
// named export wireguardKeys(world) -> { serverPubB64, clientPrivB64,
// clientPubB64, client2PrivB64, client2PubB64, serverIp, clientAIp,
// clientBIp } is the coherence contract for the bait wg0.conf (see below).
// WG_SERVER_IP / WG_CLIENT_A_IP / WG_CLIENT_B_IP are also named exports.
//
// ctx (every field optional and guarded, mirroring sibling modules):
//   cfg | config            loadConfig() result; port knobs from
//                           cfg.net.ports.wireguard / cfg.wireguardPort /
//                           HP_WIREGUARD_PORT, host from cfg.host
//   world                   makeWorld() result (hex/int/base/...); REQUIRED
//                           unless ctx.seed/secret can stand in for it
//   emit(ev) | events.emit/record | telemetry.record | record(ev)
//   capture(entry) | capture.record(entry)
//   censor                  makeCensor(world) result (text()/mark())
//   tarpit                    { clientKey, plainIp, track(p) } or similar
//   clientKey(ip) | plainIp(ip) | sidFor(ip) | registerInflight(p)
//   port | host               explicit listen overrides (tests use port 0)
//   wireguardCookieBurst / wireguardCookieRate (tokens, tokens/second)
//   wireguardSessionIdleMs, wireguardMaxSessions, wireguardInnerDns
//   wireguardAmbient=false disables ambient peer pings;
//   wireguardAmbientFirstMs / wireguardAmbientMinMs / wireguardAmbientMaxMs
//     override the deterministic 20-40s ambient schedule (tests use ~1s)
//
// Construction follows the WireGuard protocol description exactly:
// https://www.wireguard.com/protocol/ (fetched for this module; section
// names are cited inline). BLAKE2s is RFC 7693; XChaCha20-Poly1305 is
// draft-arciszewski-xchacha-03 section 2, which the protocol page invokes
// as XAEAD(). Node exposes blake2s256 (unkeyed 32-byte / HMAC) only, with
// no keyed 16-byte output, so BLAKE2s is implemented in pure JS below and
// self-checked against Node at start-up. If blake2s256 is unavailable in
// the Node build we refuse to start rather than fake the hash chain.
//
// Determinism: the server static keypair and the two planted client
// keypairs are derived from the secret via world.hex (labels
// 'wireguard-server-key' / 'wireguard-client-key' /
// 'wireguard-client2-key'), X25519 clamped scalars imported as OKP JWK.
// Same world -> same keys across restarts, so the integrator can plant
// clientPrivB64 (+ client2PrivB64 for the "second user") and serverPubB64
// into bait wg0.conf files (e.g. on the SMB share) and real clients
// presenting either static key complete this handshake. Inner addressing
// is fixed: server/resolver 10.77.0.1, client A 10.77.0.2 (noc-a),
// client B 10.77.0.3 (noc-b). Ambient simulation (server-generated ICMP
// echo from the other peer, replies to pings of the other peer, DNS for
// noc-a/noc-b) sells "someone else uses this VPN"; see handleTransport.
// No PresharedKey may be present in that bait config: the spec's psk2 step
// below uses the all-zero preshared key ("when pre-shared key mode is not
// in use, the pre-shared key value used below is assumed to be an all-zero
// string of 32 bytes", protocol page, Key Exchange and Data Packets).
//
// Privacy/safety: no outbound sockets are ever created; replies go only to
// the sender of the current datagram. Inner payload bytes are never
// retained or logged -- only inner dst/src/proto/ports and byte counts.
// The client static public key is logged only as a censor mark.

import { createSocket } from 'node:dgram';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey,
  createPublicKey, diffieHellman, generateKeyPairSync, getCiphers, getHashes,
  randomBytes, randomUUID, timingSafeEqual,
} from 'node:crypto';
import { makeCensor } from '../capture.js';

const NAME = 'wireguard';
const DEFAULT_PORT = 51820;
// Fixed inner tunnel addressing (exported for the integrator's bait
// configs; also returned as fields on wireguardKeys()).
export const WG_SERVER_IP = '10.77.0.1';
export const WG_CLIENT_A_IP = '10.77.0.2';
export const WG_CLIENT_B_IP = '10.77.0.3';
const WG_SERVER_BUF = Buffer.from([10, 77, 0, 1]);
const WG_CLIENT_A_BUF = Buffer.from([10, 77, 0, 2]);
const WG_CLIENT_B_BUF = Buffer.from([10, 77, 0, 3]);

// WireGuard protocol page, "Primitives": construction constants.
const CONSTRUCTION = Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s', 'utf8'); // 37 bytes
const IDENTIFIER = Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com', 'utf8');        // 34 bytes
const LABEL_MAC1 = Buffer.from('mac1----', 'utf8');                                   // 8 bytes
const LABEL_COOKIE = Buffer.from('cookie--', 'utf8');                                 // 8 bytes
const ZERO32 = Buffer.alloc(32);
const ONE = Buffer.from([0x01]); // spec pseudocode "0x1" is this single byte; likewise 0x2/0x3
const TWO = Buffer.from([0x02]);
const THREE = Buffer.from([0x03]);

// Message sizes (protocol page: handshake layouts, test-vector page agrees).
const INITIATION_LEN = 148;  // 4 + 4 + 32 + 48 + 28 + 16 + 16
const RESPONSE_LEN = 92;     // 4 + 4 + 4 + 32 + 16 + 16 + 16
const COOKIE_LEN = 64;       // 4 + 4 + 24 + 32
const TRANSPORT_HDR = 16;    // 4 + 4 + 8
const TYPE_INITIATION = 1, TYPE_RESPONSE = 2, TYPE_COOKIE = 3, TYPE_TRANSPORT = 4;

// DoS mitigation (protocol page, "DoS Mitigation"): cookies expire after
// two minutes, keyed by a secret that changes every two minutes.
const COOKIE_BUCKET_MS = 120000;
// Timestamp validation window (ours, documented per task): the governing
// anti-replay rule is the per-client greatest-timestamp check from the
// spec; on top of it we reject absurd wall-clock values. A decoded TAI64N
// second further than 1h in the future, or more than 30 days in the past,
// is dropped. (Real clients send ~now, so this never bites them, while a
// replayed initiation captured months ago cannot resurrect after restart.)
const TS_FUTURE_SEC = 3600;
const TS_PAST_SEC = 30 * 86400;
// TAI64N base: 2^62 + 10 (libtai / wireguard-go tai64n package).
const TAI64_BASE = 4611686018427387914n;

const SESSION_IDLE_MS = 180000; // task: idle sessions removed (~180s)
const MAX_SESSIONS = 1024;
const REPLAY_WINDOW = 2048;     // protocol page, "Nonce Reuse & Replay": ~2000
const REPLAY_MASK = (1n << BigInt(REPLAY_WINDOW)) - 1n;
const BUCKET_CAP = 20000;
const SID_CACHE_CAP = 20000;
const TOP_CAP = 5000;
const MAX_PACKET = 65535;

// ---------------------------------------------------------------- utilities
const B = (s) => Buffer.from(String(s), 'utf8');
const cleanCtrl = (s, max = 128) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const cleanOneLine = (s, max = 128) => String(s ?? '').replace(/[\r\n]/g, '').slice(0, max);

export function plainIp(ip) {
  return String(ip || '').replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^::ffff:/i, '');
}
// An IPv6 client owns a whole /64, so that is the unit of a session (trap.js).
export function clientKey(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

function shaHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n && i < 1000; i++) {
    out += createHash('sha256').update(JSON.stringify([i, 'wireguard-fallback', ...key])).digest('hex');
  }
  return out.slice(0, n);
}
// Same construction as seed.js makeSeed (kept local for string secrets).
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) {
      out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
    }
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  return { hex, int, pick: (list, ...key) => list[int(list.length, ...key)], chance: (p, ...key) => int(1000000, ...key) < p * 1000000 };
}

function pickNum(candidates, def) {
  for (const v of candidates) {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  }
  return def;
}
function pickPort(candidates, def = DEFAULT_PORT) {
  for (const v of candidates) {
    const n = typeof v === 'function' ? NaN : (typeof v === 'string' && v.trim() !== '' ? Number(v) : v);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return def;
}
const call = (fn, ...args) => { try { return typeof fn === 'function' ? fn(...args) : undefined; } catch { return undefined; } };

// Resolve a hex(n,...key) function from a world / seed / secret-ish input.
function hexFnOf(source) {
  if (typeof source === 'string') return localSeed(source).hex;
  const cands = [source, source?.seed, source?.world, source?.world?.seed];
  for (const c of cands) {
    if (c && typeof c.hex === 'function') return c.hex.bind(c);
  }
  return null;
}
function intFnOf(source) {
  const cands = [source, source?.seed, source?.world, source?.world?.seed];
  for (const c of cands) {
    if (c && typeof c.int === 'function') return c.int.bind(c);
  }
  if (typeof source === 'string') return localSeed(source).int;
  return null;
}

// ------------------------------------------------------- crypto availability
// Fail loudly, never fake the chain: this Node build must offer
// blake2s256, chacha20-poly1305, X25519 and HMAC-SHA256 (secret seeding).
let cryptoChecked = false;
function assertCryptoAvailable() {
  if (cryptoChecked) return;
  const hashes = (() => { try { return getHashes(); } catch { return []; } })();
  if (!hashes.includes('blake2s256')) {
    throw new Error('wireguard: Node crypto has no blake2s256 (crypto.getHashes()); refusing to fake the Noise BLAKE2s hash chain');
  }
  let ciphers = [];
  try { ciphers = getCiphers(); } catch { /* handled below */ }
  if (!ciphers.includes('chacha20-poly1305')) {
    throw new Error('wireguard: Node crypto has no chacha20-poly1305 cipher; refusing to start');
  }
  // Self-check the pure-JS BLAKE2s below against OpenSSL (RFC 7693 "abc").
  const nodeDigest = createHash('blake2s256').update('abc').digest().toString('hex');
  if (blake2s(B('abc'), 32).toString('hex') !== nodeDigest) {
    throw new Error('wireguard: internal BLAKE2s disagrees with OpenSSL blake2s256; refusing to start');
  }
  // X25519 probe via JWK (createECDH has no x25519 curve name on Node).
  try {
    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    const shared = diffieHellman({ privateKey, publicKey });
    if (shared.length !== 32 || shared.equals(Buffer.alloc(32))) {
      throw new Error('wireguard: X25519 self-test produced a degenerate shared secret; refusing to start');
    }
  } catch (e) {
    if (e && /X25519|refusing/.test(String(e.message))) throw e;
    throw new Error(`wireguard: X25519 unavailable in this Node build (${e?.message || e}); refusing to start`);
  }
  cryptoChecked = true;
}

// ------------------------------------------------------------- BLAKE2s (pure)
// RFC 7693 sections 2.5-2.7 and 3: parameter block 0x01010000^(kk<<8)^nn,
// SIGMA schedule, G rotations (16,12,8,7) right, 10 rounds. Node's
// blake2s256 cannot do the keyed 16-byte MAC output the protocol needs
// (MAC() on the protocol page), hence this implementation. Validated
// against RFC 7693 Appendix B, Python hashlib.blake2s (keyed/16), and
// OpenSSL in the test-suite development (and the start-up self-check).
const B2_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
const B2_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const rotr32 = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

function blake2s(data, outLen = 32, key = null) {
  const msg = Buffer.isBuffer(data) ? data : Buffer.from(data ?? []);
  const keyBuf = key ? Buffer.from(key) : Buffer.alloc(0);
  if (keyBuf.length > 32 || outLen < 1 || outLen > 32) throw new Error('blake2s: bad parameter');
  // Block sequence with the RFC 3.3 byte counter t per block.
  const seq = [];
  const pushData = (base) => {
    if (!msg.length) {
      seq.push({ buf: Buffer.alloc(64), t: base, last: true });
      return;
    }
    for (let off = 0; off < msg.length; off += 64) {
      const chunk = msg.subarray(off, Math.min(off + 64, msg.length));
      const b = Buffer.alloc(64); chunk.copy(b);
      seq.push({ buf: b, t: base + off + chunk.length, last: off + 64 >= msg.length });
    }
  };
  if (keyBuf.length) {
    const kb = Buffer.alloc(64); keyBuf.copy(kb);
    if (!msg.length) seq.push({ buf: kb, t: 64, last: true });
    else {
      seq.push({ buf: kb, t: 64, last: false });
      pushData(64);
    }
  } else pushData(0);

  const h = new Uint32Array(B2_IV);
  h[0] = (h[0] ^ 0x01010000 ^ (keyBuf.length << 8) ^ outLen) >>> 0;
  for (const { buf, t, last } of seq) {
    const m = new Uint32Array(16);
    for (let i = 0; i < 16; i++) m[i] = buf.readUInt32LE(i * 4) >>> 0;
    const v = new Uint32Array(16);
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2_IV[i]; }
    v[12] ^= (t % 4294967296) >>> 0;
    v[13] ^= Math.floor(t / 4294967296) >>> 0;
    if (last) v[14] = (~v[14]) >>> 0;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr32(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = rotr32(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr32(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = rotr32(v[b] ^ v[c], 7);
    };
    for (let r = 0; r < 10; r++) {
      const s = B2_SIGMA[r];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]); G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]); G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]); G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i + 8]) >>> 0;
  }
  const full = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) full.writeUInt32LE(h[i] >>> 0, i * 4);
  return Buffer.from(full.subarray(0, outLen));
}
// Protocol page primitives: HASH / HMAC (32) / MAC (keyed, 16).
const hash32 = (data) => blake2s(data, 32);
function hmac32(key, data) {
  let k = Buffer.from(key ?? []);
  if (k.length > 64) k = hash32(k);
  const kb = Buffer.alloc(64); k.copy(kb);
  const ipad = Buffer.alloc(64), opad = Buffer.alloc(64);
  for (let i = 0; i < 64; i++) { ipad[i] = kb[i] ^ 0x36; opad[i] = kb[i] ^ 0x5c; }
  return hash32(Buffer.concat([opad, hash32(Buffer.concat([ipad, Buffer.from(data ?? [])]))]));
}
const mac16 = (key, data) => blake2s(data, 16, key);

// ------------------------------------------------------- ChaCha20-Poly1305 AEAD
// Protocol page: AEAD(key, counter, ...) nonce = 32 bits of zeros ||
// 64-bit little-endian counter (RFC 7539 AEAD). XAEAD() is XChaCha20-
// Poly1305 (draft-arciszewski-xchacha-03 section 2): HChaCha20 subkey
// from the first 16 nonce bytes, then ChaChaPoly with 4 zero bytes ||
// the remaining 8 nonce bytes. Node has no XChaCha cipher, hence HChaCha
// below -- ChaCha quarter-rounds rotate LEFT (16,12,8,7), RFC 8439.
const rotl32 = (x, n) => (((x << n) | (x >>> (32 - n)))) >>> 0;
function hchacha20(key, nonce16) {
  const st = new Uint32Array(16);
  const c = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]; // "expand 32-byte k"
  for (let i = 0; i < 4; i++) st[i] = c[i];
  for (let i = 0; i < 8; i++) st[4 + i] = key.readUInt32LE(i * 4) >>> 0;
  for (let i = 0; i < 4; i++) st[12 + i] = nonce16.readUInt32LE(i * 4) >>> 0;
  const qr = (a, b, cc, d) => {
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl32(st[d] ^ st[a], 16);
    st[cc] = (st[cc] + st[d]) >>> 0; st[b] = rotl32(st[b] ^ st[cc], 12);
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl32(st[d] ^ st[a], 8);
    st[cc] = (st[cc] + st[d]) >>> 0; st[b] = rotl32(st[b] ^ st[cc], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((idx, i) => out.writeUInt32LE(st[idx] >>> 0, i * 4));
  return out;
}
function counterNonce(counter) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64LE(BigInt(counter) & 0xffffffffffffffffn, 4);
  return nonce;
}
function aeadEncrypt(key, counter, plain, aad) {
  const cipher = createCipheriv('chacha20-poly1305', key, counterNonce(counter), { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad ?? []));
  const ct = Buffer.concat([cipher.update(Buffer.from(plain ?? [])), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}
function aeadDecrypt(key, counter, sealed, aad) {
  const s = Buffer.from(sealed ?? []);
  if (s.length < 16) return null;
  try {
    const decipher = createDecipheriv('chacha20-poly1305', key, counterNonce(counter), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(aad ?? []));
    decipher.setAuthTag(s.subarray(s.length - 16));
    return Buffer.concat([decipher.update(s.subarray(0, s.length - 16)), decipher.final()]);
  } catch { return null; }
}
function xaeadEncrypt(key, nonce24, plain, aad) {
  const sub = hchacha20(key, Buffer.from(nonce24).subarray(0, 16));
  const nonce12 = Buffer.concat([Buffer.alloc(4), Buffer.from(nonce24).subarray(16, 24)]);
  const cipher = createCipheriv('chacha20-poly1305', sub, nonce12, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad ?? []));
  const ct = Buffer.concat([cipher.update(Buffer.from(plain ?? [])), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}
// ------------------------------------------------------------------- X25519
const b64url = (b) => Buffer.from(b).toString('base64url');
// Clamped scalar, as used by Curve25519 private keys (RFC 7748 section 5):
// k[0] &= 248; k[31] &= 127 (63 in the clamped form WireGuard keys use, the
// high bit is cleared either way); k[31] |= 64.
function clampScalar(raw) {
  const b = Buffer.from(raw);
  b[0] &= 248; b[31] &= 63; b[31] |= 64;
  return b;
}
// X25519 public derivation (RFC 7748 section 5, Montgomery ladder).
// Node's JWK import for an OKP private key requires the "x" member even
// though OpenSSL recomputes it, so the correct public key is derived here
// in pure JS (BigInt ladder) and supplied -- never an empty/wrong "x".
const X25519_P = (1n << 255n) - 19n;
function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}
function x25519Ladder(privRaw, uRaw) {
  const kBytes = clampScalar(privRaw);
  const uBytes = Buffer.from(uRaw ?? []);
  let k = 0n;
  for (let i = 31; i >= 0; i--) k = (k << 8n) | BigInt(kBytes[i]);
  uBytes[31] &= 0x7f; // RFC 7748 decodeUCoordinate masks the top bit
  let u = 0n;
  for (let i = 31; i >= 0; i--) u = (u << 8n) | BigInt(uBytes[i] ?? 0);
  const p = X25519_P;
  const a24 = 121665n;
  let x1 = u % p, x2 = 1n, z2 = 0n, x3 = u % p, z3 = 1n, swap = 0;
  for (let t = 254; t >= 0; t--) {
    const kt = Number((k >> BigInt(t)) & 1n);
    swap ^= kt;
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;
    const A = (x2 + z2) % p, AA = (A * A) % p;
    const B = (x2 - z2 + p) % p, BB = (B * B) % p;
    const E = (AA - BB + p) % p;
    const C = (x3 + z3) % p, D = (x3 - z3 + p) % p;
    const DA = (D * A) % p, CB = (C * B) % p;
    const sum = (DA + CB) % p, diff = (DA - CB + p) % p;
    x3 = (sum * sum) % p;
    z3 = (x1 * diff * diff) % p;
    x2 = (AA * BB) % p;
    z2 = (E * ((AA + a24 * E) % p)) % p; // ladder step: z2 = E * (AA + a24*E)
  }
  if (swap) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  const result = z2 === 0n ? 0n : (x2 * modPow(z2, p - 2n, p)) % p;
  const out = Buffer.alloc(32);
  let v = result;
  for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}
function x25519PubFromPriv(rawPriv) {
  const base = Buffer.alloc(32); base[0] = 9; // RFC 7748 basepoint u=9
  return x25519Ladder(rawPriv, base);
}
function x25519KeyPairFromRaw(rawPriv) {
  const privRaw = clampScalar(rawPriv);
  const pubRaw = x25519PubFromPriv(privRaw);
  const privKey = createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: b64url(privRaw), x: b64url(pubRaw) }, format: 'jwk' });
  const pubKey = createPublicKey(privKey);
  const exported = Buffer.from(pubKey.export({ format: 'jwk' }).x, 'base64url');
  if (privRaw.length !== 32 || pubRaw.length !== 32 || !exported.equals(pubRaw)) {
    throw new Error('wireguard: bad X25519 key material');
  }
  return { privRaw, pubRaw, privKey, pubKey };
}
function x25519PublicKey(rawPub) {
  const b = Buffer.from(rawPub ?? []);
  if (b.length !== 32) return null;
  try {
    return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64url(b) }, format: 'jwk' });
  } catch { return null; }
}
function dh(privKeyObj, rawPeerPub) {
  const pub = x25519PublicKey(rawPeerPub);
  if (!pub) return null;
  try {
    const shared = diffieHellman({ privateKey: privKeyObj, publicKey: pub });
    // Low-order peer points yield an all-zero shared secret: refuse them.
    if (!shared || shared.length !== 32 || shared.equals(Buffer.alloc(32))) return null;
    return shared;
  } catch { return null; }
}
function randomKeyPair() {
  return x25519KeyPairFromRaw(randomBytes(32));
}

// Secret-derived keypair (the determinism contract). world.hex with the
// labels named in the task; 64 hex chars = the 32-byte scalar.
function deriveKeyPair(hexFn, label) {
  const hex64 = String(call(hexFn, 64, label) ?? '');
  if (!/^[0-9a-f]{64}$/i.test(hex64)) throw new Error(`wireguard: world.hex(64,'${label}') did not return 64 hex chars`);
  return x25519KeyPairFromRaw(Buffer.from(hex64, 'hex'));
}

// The coherence contract for the integrator's bait wg0.conf:
//   [Interface] PrivateKey = clientPrivB64 ... (client side)
//   [Peer]      PublicKey  = serverPubB64  ... (client side, plus Endpoint)
// The server static private key is re-derived identically inside start().
export function wireguardKeys(world) {
  assertCryptoAvailable();
  const hexFn = hexFnOf(world);
  if (!hexFn) throw new TypeError('wireguardKeys(world): world.hex(n,...key) is required');
  const server = deriveKeyPair(hexFn, 'wireguard-server-key');
  const client = deriveKeyPair(hexFn, 'wireguard-client-key');
  const client2 = deriveKeyPair(hexFn, 'wireguard-client2-key');
  return {
    serverPubB64: server.pubRaw.toString('base64'),
    clientPrivB64: client.privRaw.toString('base64'),
    clientPubB64: client.pubRaw.toString('base64'),
    client2PrivB64: client2.privRaw.toString('base64'),
    client2PubB64: client2.pubRaw.toString('base64'),
    serverIp: WG_SERVER_IP,
    clientAIp: WG_CLIENT_A_IP,
    clientBIp: WG_CLIENT_B_IP,
  };
}

// ------------------------------------------------------------------- TAI64N
// 12 bytes: 8-byte big-endian (TAI64_BASE + unixSeconds), 4-byte BE
// nanoseconds (libtai TAI64N; protocol page "TAI64N()"). Big-endian makes
// bytewise memcmp chronological, which the monotonic check relies on.
function tai64nDecode(buf) {
  const b = Buffer.from(buf ?? []);
  if (b.length !== 12) return null;
  const secBig = b.readBigUInt64BE(0) - TAI64_BASE;
  // Reject values that cannot be a JS-safe epoch second (absurd input).
  if (secBig < -62167219200n || secBig > 253402300799n) return { sec: null, nanos: b.readUInt32BE(8) };
  return { sec: Number(secBig), nanos: b.readUInt32BE(8) };
}

// ------------------------------------------------------------ IP text helpers
function ipv4ToBytes(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(plainIp(ip));
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) return null;
  return Buffer.from(octets);
}
function ipv6Groups(ip) {
  let s = String(ip || '').toLowerCase();
  if (s.includes('.')) { // embedded IPv4 tail, e.g. ::ffff:1.2.3.4
    const at = s.lastIndexOf(':');
    const v4 = ipv4ToBytes(s.slice(at + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16), lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, at + 1)}${hi}:${lo}`;
  }
  const [head, tail] = s.split('::');
  const a = head ? head.split(':') : [], b = tail === undefined ? null : (tail ? tail.split(':') : []);
  let groups;
  if (b === null) groups = a;
  else groups = [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}
function ipToBytes(ip) {
  const s = plainIp(ip);
  if (s.includes(':')) {
    const groups = ipv6Groups(s);
    if (!groups) return null;
    const out = Buffer.alloc(16);
    groups.forEach((g, i) => out.writeUInt16BE(g, i * 2));
    return out;
  }
  return ipv4ToBytes(s);
}
function ipv4Text(b) {
  return `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
}
function ipv6Text(b) {
  const groups = [];
  for (let i = 0; i < 8; i++) groups.push(b.readUInt16BE(i * 2));
  // IPv4-mapped ::ffff:a.b.c.d (and the 6to4-style ::a.b.c.d of loopback peers).
  const mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  const compat = groups.slice(0, 6).every((g) => g === 0) && (groups[6] !== 0 || groups[7] > 1);
  if (mapped || compat) {
    const v4 = `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`;
    return mapped ? `::ffff:${v4}` : `::${v4}`;
  }
  // Longest zero run (>= 2 groups) becomes "::".
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) { if (curStart < 0) { curStart = i; curLen = 1; } else curLen++; }
    else { if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; } curStart = -1; curLen = 0; }
  }
  if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
  const hex = (g) => g.toString(16);
  if (bestLen < 2) return groups.map(hex).join(':');
  const left = groups.slice(0, bestStart).map(hex).join(':');
  const right = groups.slice(bestStart + bestLen).map(hex).join(':');
  return `${left}::${right}`;
}
function ipChecksum(header) {
  let sum = 0;
  for (let i = 0; i + 1 < header.length; i += 2) sum += (header[i] << 8) | header[i + 1];
  if (header.length % 2) sum += header[header.length - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}

// ------------------------------------------------------------- inner packets
const PROTO_NAMES = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6', 47: 'GRE', 50: 'ESP' };
// Parse the decrypted inner IP packet. Returns null fields (not an error)
// for keepalives / unrecognised shapes: the packet is logged and dropped
// either way, because no tunnel endpoint exists behind this listener.
function parseInner(plain) {
  const out = {
    version: null, src: null, dst: null, srcBuf: null, dstBuf: null,
    protoNum: null, proto: null, srcPort: null, dstPort: null,
    icmpType: null, icmpCode: null, innerBytes: 0, payloadBytes: null,
    headerLen: 0, payloadOffset: plain.length, fragmented: false,
  };
  if (!plain.length) return out;
  const version = plain[0] >> 4;
  if (version === 4) {
    if (plain.length < 20) return out;
    const ihl = (plain[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > plain.length) return out;
    const total = plain.readUInt16BE(2);
    const end = total >= ihl && total <= plain.length ? total : plain.length;
    const fragField = plain.readUInt16BE(6);
    const fragOffset = fragField & 0x1fff;
    out.version = 4; out.headerLen = ihl;
    out.srcBuf = Buffer.from(plain.subarray(12, 16));
    out.dstBuf = Buffer.from(plain.subarray(16, 20));
    out.src = ipv4Text(out.srcBuf); out.dst = ipv4Text(out.dstBuf);
    out.protoNum = plain[9]; out.proto = PROTO_NAMES[out.protoNum] || `IP-${out.protoNum}`;
    out.innerBytes = end; out.payloadOffset = ihl; out.fragmented = fragOffset !== 0 || !!(fragField & 0x2000);
    out.payloadBytes = Math.max(0, end - ihl);
    if (!fragOffset && end - ihl >= 2 && (out.protoNum === 6 || out.protoNum === 17)) {
      out.srcPort = plain.readUInt16BE(ihl);
      if (end - ihl >= 4) out.dstPort = plain.readUInt16BE(ihl + 2);
    }
    if (out.protoNum === 1 && end - ihl >= 2) {
      out.icmpType = plain[ihl]; out.icmpCode = plain[ihl + 1];
    }
    return out;
  }
  if (version === 6) {
    if (plain.length < 40) return out;
    const plen = plain.readUInt16BE(4);
    const end = Math.min(plain.length, 40 + plen) || plain.length;
    out.version = 6; out.headerLen = 40;
    out.srcBuf = Buffer.from(plain.subarray(8, 24));
    out.dstBuf = Buffer.from(plain.subarray(24, 40));
    out.src = ipv6Text(out.srcBuf); out.dst = ipv6Text(out.dstBuf);
    let next = plain[6]; out.payloadOffset = 40;
    for (let hops = 0; hops < 8; hops++) {
      if ([0, 43, 60].includes(next)) {
        if (out.payloadOffset + 2 > end) break;
        const extLen = (plain[out.payloadOffset + 1] + 1) * 8;
        next = plain[out.payloadOffset]; out.payloadOffset += extLen;
        continue;
      }
      if (next === 44) { // Fragment: ports live only in the first fragment.
        out.fragmented = true;
        if (out.payloadOffset + 2 <= end) next = plain[out.payloadOffset];
        out.payloadOffset += 8;
        continue;
      }
      break;
    }
    out.protoNum = next; out.proto = PROTO_NAMES[next] || `IP-${next}`;
    out.innerBytes = end; out.payloadBytes = Math.max(0, end - out.payloadOffset);
    if (!out.fragmented && end - out.payloadOffset >= 2 && (next === 6 || next === 17)) {
      out.srcPort = plain.readUInt16BE(out.payloadOffset);
      if (end - out.payloadOffset >= 4) out.dstPort = plain.readUInt16BE(out.payloadOffset + 2);
    }
    if (next === 58 && end - out.payloadOffset >= 2) {
      out.icmpType = plain[out.payloadOffset]; out.icmpCode = plain[out.payloadOffset + 1];
    }
    return out;
  }
  return out;
}
// Trim the spec's zero padding (protocol page, Subsequent Messages:
// "encapsulated_packet || zero padding in order to make the length a
// multiple of 16") using the inner IP length fields where present.
function innerPacketBytes(plain) {
  if (!plain.length) return Buffer.alloc(0);
  const version = plain[0] >> 4;
  if (version === 4 && plain.length >= 20) {
    const ihl = (plain[0] & 0x0f) * 4, total = plain.readUInt16BE(2);
    if (ihl >= 20 && total >= ihl && total <= plain.length) return Buffer.from(plain.subarray(0, total));
  }
  if (version === 6 && plain.length >= 40) {
    const plen = plain.readUInt16BE(4);
    if (40 + plen <= plain.length) return Buffer.from(plain.subarray(0, 40 + plen));
  }
  return Buffer.from(plain);
}
function pad16(buf) {
  const rem = buf.length % 16;
  if (!rem) return Buffer.from(buf);
  return Buffer.concat([buf, Buffer.alloc(16 - rem)]);
}

// ---------------------------------------------------------------- inner DNS
// Minimal fake resolver on 10.77.0.1:53 inside the tunnel. A question for
// a name at/under the world base gets a fake A in 10.77.0.0/24 (noc-a /
// noc-b resolve to the two clients' inner IPs); anything else out of
// zone is NXDOMAIN. Only A/IN is answered with data; other in-zone
// types get an empty NOERROR (NODATA).
function parseDnsQuestion(buf) {
  if (buf.length < 12) return null;
  const id = buf.readUInt16BE(0), flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4), an = buf.readUInt16BE(6), ns = buf.readUInt16BE(8);
  if (((flags >> 15) & 1) !== 0 || qd !== 1 || an !== 0 || ns !== 0) return null;
  const opcode = (flags >> 11) & 0xf;
  if (opcode !== 0) return null;
  const labels = [];
  let pos = 12;
  for (;;) {
    if (pos >= buf.length) return null;
    const len = buf[pos];
    if (len === 0) { pos++; break; }
    if (len > 63 || (len & 0xc0) !== 0) return null; // no pointers/reserved in questions
    if (pos + 1 + len > buf.length) return null;
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('latin1'));
    pos += 1 + len;
    if (labels.join('.').length > 253) return null;
  }
  if (pos + 4 > buf.length) return null;
  return {
    id, flags, rd: !!(flags & 0x0100), opcode,
    name: labels.join('.').toLowerCase(),
    qtype: buf.readUInt16BE(pos), qclass: buf.readUInt16BE(pos + 2),
    question: Buffer.from(buf.subarray(12, pos + 4)),
  };
}
function buildDnsResponse(query, rcode, answerIpBuf) {
  const flags = 0x8000 | 0x0400 | (query.rd ? 0x0100 : 0) | (rcode & 0xf); // QR|AA|RD(echo), RA=0
  const head = Buffer.alloc(12);
  head.writeUInt16BE(query.id, 0); head.writeUInt16BE(flags, 2);
  head.writeUInt16BE(1, 4);
  head.writeUInt16BE(answerIpBuf ? 1 : 0, 6);
  const parts = [head, query.question];
  if (answerIpBuf) {
    const ans = Buffer.alloc(12);          // name ptr + type + class + ttl + rdlen
    ans.writeUInt16BE(0xc00c, 0);          // pointer to the question name
    ans.writeUInt16BE(1, 2);               // TYPE A
    ans.writeUInt16BE(1, 4);               // CLASS IN
    ans.writeUInt32BE(300, 6);             // TTL
    ans.writeUInt16BE(4, 10);              // RDLENGTH
    parts.push(ans, Buffer.from(answerIpBuf));
  }
  return Buffer.concat(parts);
}
function buildInnerIpPacket({ srcBuf, dstBuf, proto, payload, ipId }) {
  const total = 20 + payload.length;
  const ip = Buffer.alloc(20);
  ip[0] = 0x45; // version 4, IHL 5; TOS 0
  ip.writeUInt16BE(total, 2);
  ip.writeUInt16BE(ipId & 0xffff, 4);
  // flags/frag 0, TTL 64
  ip[8] = 64;
  ip[9] = proto;
  Buffer.from(srcBuf).copy(ip, 12);
  Buffer.from(dstBuf).copy(ip, 16);
  ip.writeUInt16BE(ipChecksum(ip), 10);
  return Buffer.concat([ip, payload]);
}
function buildInnerUdpPacket({ srcBuf, dstBuf, srcPort, dstPort, payload, ipId }) {
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(srcPort, 0); udp.writeUInt16BE(dstPort, 2);
  udp.writeUInt16BE(8 + payload.length, 4);
  // UDP checksum 0 == "no checksum" for IPv4 (RFC 768); the AEAD already
  // authenticates these bytes end to end.
  return buildInnerIpPacket({ srcBuf, dstBuf, proto: 17, payload: Buffer.concat([udp, payload]), ipId });
}
function buildInnerIcmpPacket({ srcBuf, dstBuf, type, code, identifier, sequence, data, ipId }) {
  const body = Buffer.from(data ?? []);
  const icmp = Buffer.alloc(8 + body.length);
  icmp[0] = type; icmp[1] = code;
  icmp.writeUInt16BE(identifier & 0xffff, 4);
  icmp.writeUInt16BE(sequence & 0xffff, 6);
  body.copy(icmp, 8);
  icmp.writeUInt16BE(ipChecksum(icmp), 2); // Internet checksum over the ICMP message
  return buildInnerIpPacket({ srcBuf, dstBuf, proto: 1, payload: icmp, ipId });
}

// --------------------------------------------------------------- Noise helpers
// MixKey: temp = HMAC(chaining_key, ikm); chaining_key = HMAC(temp, 0x1).
function mixKey(chainingKey, ikm) {
  const temp = hmac32(chainingKey, ikm);
  return { temp, chainingKey: hmac32(temp, ONE) };
}
// MixKey output for a single AEAD key: key = HMAC(temp, chaining_key||0x2).
function mixKeyOutput(temp, chainingKey) {
  return hmac32(temp, Buffer.concat([chainingKey, TWO]));
}
function timingEq(a, b) {
  const x = Buffer.from(a ?? []), y = Buffer.from(b ?? []);
  if (x.length !== y.length) return false;
  try { return timingSafeEqual(x, y); } catch { return false; }
}
function isZero(buf) { return Buffer.from(buf ?? []).every((v) => v === 0); }

// ------------------------------------------------------------------- listener
const wireguard = {
  name: NAME,
  defaultPort: DEFAULT_PORT,
  transport: 'udp',
  port: (cfg = {}) => pickPort([
    cfg?.net?.ports?.wireguard, cfg?.wireguardPort, cfg?.net?.ports?.wg,
    cfg?.HP_WIREGUARD_PORT, cfg?.hpWireguardPort, pickPort([process.env.HP_WIREGUARD_PORT]),
  ]),

  async start(ctx = {}) {
    const bootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts
    ctx = (ctx && typeof ctx === 'object') ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg : (ctx.config && typeof ctx.config === 'object') ? ctx.config : {};
    const W = (ctx.world && typeof ctx.world === 'object') ? ctx.world : null;
    if (!W && !ctx.seed && !ctx.secret && !cfg.secret) {
      throw new TypeError('wireguard.start(ctx): ctx.world is required');
    }
    assertCryptoAvailable();

    // Deterministic derivation: world/seed when present, local seed fallback.
    const hexFn = hexFnOf(W) || hexFnOf(ctx.seed) || hexFnOf(ctx.secret || cfg.secret);
    const intFn = intFnOf(W) || intFnOf(ctx.seed) || intFnOf(ctx.secret || cfg.secret);
    if (!hexFn) throw new TypeError('wireguard.start(ctx): ctx.world with hex() is required');
    const wHex = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      if (typeof v === 'string') {
        const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
        if (clean.length >= n) return clean.slice(0, n);
      }
      return shaHex(n, ...key);
    };
    const wInt = (max, ...key) => {
      const v = call(intFn, max, ...key);
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : parseInt(shaHex(12, 'wireguard-int', ...key), 16) % max;
    };
    const baseDomain = String(W?.base || cfg.domain || ctx.domain || 'example.test')
      .toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '') || 'example.test';
    const resolverBuf = WG_SERVER_BUF;

    // Server static keypair + the two planted peers (client A and client
    // B keypairs). Only those two static keys are authorised, exactly like
    // configured [Peer] entries in a real wg0.conf; see protocol page,
    // responder handling of encrypted_static ("does the above operations
    // in reverse" against its configured peer set). Any other static key
    // that passes MAC1/AEAD still gets a silent drop (unknown-peer).
    const serverKeys = deriveKeyPair(hexFn, 'wireguard-server-key');
    const clientAKeys = deriveKeyPair(hexFn, 'wireguard-client-key');
    const clientBKeys = deriveKeyPair(hexFn, 'wireguard-client2-key');
    const authorizedPeers = [
      { id: 'A', pubRaw: clientAKeys.pubRaw, innerIp: WG_CLIENT_A_IP, innerBuf: WG_CLIENT_A_BUF, hostLabel: 'noc-a' },
      { id: 'B', pubRaw: clientBKeys.pubRaw, innerIp: WG_CLIENT_B_IP, innerBuf: WG_CLIENT_B_BUF, hostLabel: 'noc-b' },
    ];
    const authorizedPeerFor = (staticPubI) => authorizedPeers.find((p) => timingEq(staticPubI, p.pubRaw)) || null;
    const otherPeerOf = (kind) => (kind === 'A' ? authorizedPeers[1] : authorizedPeers[0]);
    const mac1KeyForInitiation = hash32(Buffer.concat([LABEL_MAC1, serverKeys.pubRaw]));
    const cookieKey = hash32(Buffer.concat([LABEL_COOKIE, serverKeys.pubRaw]));
    let indexBase = 1;
    try { indexBase = (parseInt(wHex(8, 'wireguard-index-base'), 16) % 0x3fffffff) + 1; } catch { indexBase = 1; }
    if (!Number.isFinite(indexBase) || indexBase < 1) indexBase = 1;

    // ---- ctx emit / capture / censor (aliases tolerant, like siblings) -----
    const emitFn = (ev) => {
      try {
        const cands = [ctx.emit, ctx.events?.emit, ctx.events?.record, ctx.telemetry?.record, ctx.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(ctx.events)) ctx.events.push(ev);
      } catch { /* telemetry must never break a listener */ }
    };
    const captureFn = (entry) => {
      try {
        const c = ctx.captureEntry || ctx.capture || ctx.captures || null;
        if (typeof c === 'function') c(entry);
        else if (Array.isArray(c)) c.push(entry);
        else if (c && typeof c.record === 'function') c.record(entry);
        else if (c && typeof c.emit === 'function') c.emit(entry);
      } catch { /* ignore */ }
    };
    let censor = (ctx.censor && typeof ctx.censor === 'object') ? ctx.censor : null;
    if (!censor && W) { try { censor = makeCensor(W); } catch { censor = null; } }
    const censorText = (s, max = 128) => {
      let out = String(s);
      let hasCensor = false;
      try {
        if (censor && typeof censor.text === 'function') { hasCensor = true; out = String(censor.text(String(s))); }
      } catch {
        if (hasCensor) {
          try { out = `[hidden:${wHex(10, 'censor', String(s))}]`; } catch { out = '[hidden:wireguard]'; }
        }
      }
      return cleanCtrl(out, max);
    };
    // HMAC-style mark for the client static key: same value -> same mark,
    // raw key material never reaches an event (capture.js convention).
    const peerMarkFor = (pubRaw) => {
      const s = Buffer.from(pubRaw).toString('base64');
      try { if (censor && typeof censor.mark === 'function') return String(censor.mark(s)); } catch { /* fall through */ }
      return `[hidden:${wHex(10, 'censor', s)}]`;
    };
    const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
      : (typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKey);
    const plainIpFn = typeof ctx.plainIp === 'function' ? ctx.plainIp
      : (typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp);
    const keyOf = (ipPlain) => {
      const v = call(clientKeyFn, ipPlain);
      return (typeof v === 'string' && v) ? v : clientKey(ipPlain);
    };
    const plainOf = (ip) => {
      const v = call(plainIpFn, ip);
      return plainIp(typeof v === 'string' && v ? v : ip);
    };
    const sidCache = new Map();
    const sidForKey = (plain, key) => {
      let sid = sidCache.get(key);
      if (sid) return sid;
      const v = call(ctx.sidFor, plain) ?? call(ctx.tarpit?.sidFor, plain);
      sid = (typeof v === 'string' && v) ? v : wHex(8, 'sid', key);
      sid = cleanOneLine(sid, 64);
      if (sidCache.size >= SID_CACHE_CAP) sidCache.delete(sidCache.keys().next().value);
      sidCache.set(key, sid);
      return sid;
    };
    const isAllowlisted = (plain) => {
      try { if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(plain)) return true; } catch { /* ignore */ }
      try { if (typeof ctx.allow === 'function') return !!ctx.allow(plain); } catch { /* ignore */ }
      return false;
    };
    // ---- config knobs ---------------------------------------------------------
    const cookieBurst = Math.max(1, Math.trunc(pickNum([
      ctx.wireguardCookieBurst, ctx.cookieBurst, cfg.net?.wireguardCookieBurst, cfg.wireguardCookieBurst,
    ], 8)) || 8);
    const cookieRate = Math.max(0, pickNum([
      ctx.wireguardCookieRate, ctx.cookieRate, cfg.net?.wireguardCookieRate, cfg.wireguardCookieRate,
    ], 0.5));
    const sessionIdleMs = Math.max(1000, Math.trunc(pickNum([
      ctx.wireguardSessionIdleMs, ctx.sessionIdleMs, cfg.net?.wireguardSessionIdleMs,
    ], SESSION_IDLE_MS)) || SESSION_IDLE_MS);
    const maxSessions = Math.max(1, Math.trunc(pickNum([
      ctx.wireguardMaxSessions, cfg.net?.wireguardMaxSessions,
    ], MAX_SESSIONS)) || MAX_SESSIONS);
    const innerDnsOn = !(ctx.wireguardInnerDns === false || ctx.innerDns === false
      || cfg.net?.wireguardInnerDns === false || cfg.wireguardInnerDns === false);
    // Ambient peer pings: deterministic jitter in [min,max] (default
    // 20-40s, first ping also in that window unless overridden). Tests
    // override the first delay to ~0.6s and the period to a minute so the
    // first ambient packet is the only one that can arrive.
    const ambientOn = !(ctx.wireguardAmbient === false || ctx.ambient === false
      || cfg.net?.wireguardAmbient === false || cfg.wireguardAmbient === false);
    const ambientFirstMsCfg = pickNum([
      ctx.wireguardAmbientFirstMs, ctx.ambientFirstMs, cfg.net?.wireguardAmbientFirstMs,
    ], -1);
    const ambientMinMs = Math.max(0, pickNum([
      ctx.wireguardAmbientMinMs, ctx.ambientMinMs, cfg.net?.wireguardAmbientMinMs,
    ], 20000));
    let ambientMaxMs = Math.max(ambientMinMs, pickNum([
      ctx.wireguardAmbientMaxMs, ctx.ambientMaxMs, cfg.net?.wireguardAmbientMaxMs,
    ], 40000));
    if (!(ambientMaxMs >= ambientMinMs)) ambientMaxMs = ambientMinMs;
    const drainMsCfg = pickNum([cfg.net?.drainMs, cfg.drainMs, ctx.drainMs], 5000);
    const ctxPortFn = typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port;
    const portWant = pickPort([
      ctxPortFn, ctx.listenPort, ctx.wireguardPort,
      cfg.net?.ports?.wireguard, cfg.wireguardPort, cfg.net?.ports?.wg,
      cfg.HP_WIREGUARD_PORT, cfg.hpWireguardPort, process.env.HP_WIREGUARD_PORT,
    ]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    // ---- state ------------------------------------------------------------------
    let closing = false, closedFlag = false, actualPort = portWant;
    const sessions = new Map();       // responder index -> session
    const buckets = new Map();        // plainIp -> {level, at}
    const lastTimestamp = new Map();  // client static pub hex -> Buffer(12)
    const topDestinations = new Map();
    const counters = {
      initiations: 0, mac1Valid: 0, mac2Valid: 0, cookiesIssued: 0,
      handshakesCompleted: 0, transportPackets: 0, transportBytes: 0,
      transportDropped: 0, innerBytes: 0, dnsQueries: 0, dnsReplies: 0, dropped: 0,
      ambientPackets: 0, icmpEchoReplies: 0,
    };
    let nextIndex = indexBase;
    const inflight = new Set();
    function track(p) {
      inflight.add(p);
      const fin = () => inflight.delete(p);
      p.then(fin, fin);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* optional */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p); } catch { /* optional */ }
      return p;
    }
    async function drainInflight(ms) {
      const limit = (typeof ms === 'number' && ms >= 0) ? ms : drainMsCfg;
      if (!inflight.size || limit <= 0) return;
      let timer;
      await Promise.race([
        Promise.allSettled([...inflight]),
        new Promise((r) => { timer = setTimeout(r, limit); timer.unref?.(); }),
      ]);
      clearTimeout(timer);
    }

    // Per-IP token bucket for unauthenticated initiations (spec DoS gate):
    // a fresh source starts full and spends one token per initiation it
    // wants processed without a cookie; an empty bucket earns a cookie
    // reply instead. Valid-cookie initiations never touch the bucket.
    function bucketTake(key, now) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= BUCKET_CAP) buckets.delete(buckets.keys().next().value);
        b = { level: cookieBurst - 1, at: now };
        buckets.set(key, b);
        return cookieBurst > 0;
      }
      b.level = Math.min(cookieBurst, b.level + ((now - b.at) / 1000) * cookieRate);
      b.at = now;
      if (b.level < 1) return false;
      b.level--;
      return true;
    }

    function deleteSession(idx) {
      const s = sessions.get(idx);
      if (!s) return false;
      if (s.ambientTimer) { clearTimeout(s.ambientTimer); s.ambientTimer = null; }
      sessions.delete(idx);
      return true;
    }
    function sweepSessions(now) {
      for (const [idx, s] of sessions) {
        if (now - s.lastSeen > sessionIdleMs) deleteSession(idx);
      }
    }
    const sweepTimer = setInterval(() => { try { sweepSessions(Date.now()); } catch { /* ignore */ } }, 30000);
    sweepTimer.unref?.();

    function allocateIndex() {
      for (let tries = 0; tries < 0x100000; tries++) {
        const idx = nextIndex >>> 0;
        nextIndex = idx + 1;
        if (nextIndex === 0) nextIndex = 1;
        if (idx !== 0 && !sessions.has(idx)) return idx;
      }
      return null;
    }
    function noteDestination(dst, dstPort, proto, innerBytes) {
      if (!dst) return;
      const key = `${proto}:${dst}:${dstPort ?? ''}`;
      let e = topDestinations.get(key);
      if (!e) {
        if (topDestinations.size >= TOP_CAP) topDestinations.delete(topDestinations.keys().next().value);
        e = { dst, port: dstPort ?? null, proto, count: 0, bytes: 0 };
        topDestinations.set(key, e);
      }
      e.count++; e.bytes += innerBytes || 0;
    }
    function statsSnapshot() {
      return {
        ...counters,
        sessions: sessions.size,
        topInnerDestinations: [...topDestinations.values()]
          .sort((a, b) => b.count - a.count || b.bytes - a.bytes)
          .slice(0, 20)
          .map((e) => ({ ...e })),
      };
    }

    // Seal one inner packet as a responder transport message (protocol
    // page, Subsequent Messages): receiver index is the initiator's index,
    // counter is the next sending counter, AAD empty, plaintext padded to
    // a multiple of 16. Spends the counter only when actually sealing.
    function sealTransport(session, innerPkt) {
      const counter = session.sendCounter;
      const sealed = aeadEncrypt(session.sendKey, counter, pad16(innerPkt), Buffer.alloc(0));
      const out = Buffer.alloc(TRANSPORT_HDR + sealed.length);
      out[0] = TYPE_TRANSPORT;
      out.writeUInt32LE(session.initiatorIndex >>> 0, 4);
      out.writeBigUInt64LE(counter, 8);
      sealed.copy(out, TRANSPORT_HDR);
      session.sendCounter += 1n;
      return out;
    }
    // Authenticated-reply bound (see tryInnerDns note): refuse BEFORE
    // sealing so a refused reply never burns a sending counter.
    function sealTransportBounded(session, innerPkt, requestOuterLen) {
      const outerLen = TRANSPORT_HDR + pad16(innerPkt).length + 16;
      const bound = Math.min(2048, Math.max((requestOuterLen || 0) * 2, (requestOuterLen || 0) + 128));
      if (outerLen > bound) return null;
      return sealTransport(session, innerPkt);
    }

    // Ambient peer simulation: sparse server-generated ICMP echo requests
    // from the OTHER peer's inner IP to this session's inner IP, on a
    // deterministic-jitter schedule (default every 20-40s, first ping in
    // the same window unless wireguardAmbientFirstMs overrides it --
    // tests use ~0.6s). Only while the session is alive; the timer is
    // cleared by deleteSession()/close and never touches lastSeen, so an
    // idle session still expires on schedule. No payload is retained.
    function ambientDelayMs(session, first) {
      if (first && ambientFirstMsCfg >= 0) return ambientFirstMsCfg;
      const span = ambientMaxMs - ambientMinMs;
      const jitter = span > 0
        ? wInt(span + 1, 'wireguard-ambient-jitter', session.peerKind, session.index, session.ambientSeq)
        : 0;
      return ambientMinMs + jitter;
    }
    function scheduleAmbient(session) {
      if (!ambientOn || closing || closedFlag) return;
      if (sessions.get(session.index) !== session) return;
      if (session.ambientTimer) clearTimeout(session.ambientTimer);
      const delay = ambientDelayMs(session, session.ambientSeq === 0);
      session.ambientTimer = setTimeout(() => {
        session.ambientTimer = null;
        try { sendAmbientPing(session); } catch { try { scheduleAmbient(session); } catch { /* gone */ } }
      }, Math.max(0, Math.floor(delay)));
      session.ambientTimer.unref?.();
    }
    function sendAmbientPing(session) {
      if (!ambientOn || closing || closedFlag) return;
      if (sessions.get(session.index) !== session) return;
      const now = Date.now();
      if (now - session.lastSeen > sessionIdleMs) { deleteSession(session.index); return; }
      const other = otherPeerOf(session.peerKind);
      session.ambientSeq += 1;
      session.ambientCount += 1;
      const innerPkt = buildInnerIcmpPacket({
        srcBuf: other.innerBuf, dstBuf: session.peerInnerBuf,
        type: 8, code: 0, identifier: 0x5747, sequence: session.ambientSeq & 0xffff,
        data: Buffer.alloc(32), ipId: Number(session.sendCounter & 0xffffn),
      });
      const outer = sealTransport(session, innerPkt);
      counters.ambientPackets++;
      try { socket.send(outer, session.peerPort, session.peerAddress, () => {}); } catch { /* socket went away */ }
      const meta = {
        plainIp: session.outerIp, key: session.outerKey,
        srcPort: session.peerPort || 0, conn: session.conn,
      };
      const ev = emitEvent(meta, outer.length, {
        method: 'DATA', path: '/wireguard/ambient', status: 200, bytesIn: 0,
        extra: {
          action: 'ambient', outcome: 'ok', result: 'ok', ambient: true,
          ambientCount: session.ambientCount, ambientSeq: session.ambientSeq,
          msgType: TYPE_TRANSPORT, receiverIndex: session.index,
          initiatorIndex: session.initiatorIndex,
          peerKind: session.peerKind, otherPeer: other.id,
          innerSrc: other.innerIp, innerDst: session.peerInnerIp,
          innerProto: 'ICMP', innerProtoNum: 1, icmpType: 8, icmpCode: 0,
          innerSrcPort: null, innerDstPort: null, innerBytes: innerPkt.length,
        },
      });
      captureFn({
        ts: now, rid: ev?.rid || randomUUID(), sid: session.sid, ip: session.outerKey,
        srcIp: session.outerIp, port: session.peerPort || 0, conn: session.conn,
        proto: NAME, method: 'DATA', host: NAME, path: '/wireguard/ambient',
        status: 200, ambient: true, ambientCount: session.ambientCount,
        receiverIndex: session.index, initiatorIndex: session.initiatorIndex,
        innerSrc: other.innerIp, innerDst: session.peerInnerIp,
        innerProto: 'ICMP', icmpType: 8, icmpCode: 0,
        bytesIn: 0, bytesOut: outer.length,
      });
      scheduleAmbient(session);
    }

    // Cookie secret for a 2-minute bucket, derived from the world
    // (spec: "changing (every two minutes) server secret"). Accepting the
    // current and previous buckets implements the 2-minute expiry across
    // a bucket boundary without a stored secret table.
    const cookieSecretFor = (bucket) => Buffer.from(wHex(64, 'wireguard-cookie-secret', String(bucket)), 'hex');
    function expectedCookie(ipBytes, bucket) {
      return mac16(cookieSecretFor(bucket), ipBytes);
    }
    // Verification by recomputation (the kernel does the same): derive the
    // cookie for this source IP and compare MAC(cookie, prefix) with mac2.
    // The cookie plaintext itself is an initiator-side artefact.
    function cookieMac2Valid(mac2, msgPrefix, ipBytes) {
      const nowBucket = Math.floor(Date.now() / COOKIE_BUCKET_MS);
      for (const bucket of [nowBucket, nowBucket - 1]) {
        const cookie = expectedCookie(ipBytes, bucket);
        if (timingEq(mac16(cookie, msgPrefix), mac2)) return true;
      }
      return false;
    }
    function buildCookieReply(senderIndex, mac1Bytes, ipBytes) {
      const out = Buffer.alloc(COOKIE_LEN);
      out[0] = TYPE_COOKIE;
      out.writeUInt32LE(senderIndex >>> 0, 4);
      const nonce = randomBytes(24);
      nonce.copy(out, 8);
      const nowBucket = Math.floor(Date.now() / COOKIE_BUCKET_MS);
      const cookie = expectedCookie(ipBytes, nowBucket);
      // Spec Cookie Reply: XAEAD(HASH(LABEL_COOKIE || responder static
      // pub), nonce, cookie, last_received_msg.mac1).
      xaeadEncrypt(cookieKey, nonce, cookie, mac1Bytes).copy(out, 32);
      return out;
    }

    // ---------------------------------------------------------------- events
    function makeBase(meta, bytesIn) {
      return {
        ts: Date.now(), rid: randomUUID(), sid: sidForKey(meta.plainIp, meta.key),
        ip: meta.key, srcIp: meta.plainIp, proto: NAME, port: actualPort,
        transport: 'udp', conn: meta.conn, host: NAME, bytesIn,
      };
    }
    function emitEvent(meta, responseLen, fields) {
      if (closedFlag) return null;
      const ev = {
        ...makeBase(meta, fields.bytesIn ?? 0),
        method: fields.method, path: fields.path, status: fields.status,
        bytes: responseLen || 0, bytesOut: responseLen || 0,
        ...fields.extra,
      };
      emitFn(ev);
      return ev;
    }
    const dropFields = (action, reason, extra = {}) => ({
      action, outcome: 'dropped', result: 'dropped', dropped: true, dropReason: reason, ...extra,
    });

    // ------------------------------------------------------------ handshake
    // Returns a Buffer to send back, or null (silent drop).
    function handleInitiation(msg, meta, rinfo) {
      const now = Date.now();
      counters.initiations++;
      const senderIndex = msg.readUInt32LE(4);
      const baseExtra = { msgType: TYPE_INITIATION, senderIndex, mac1Valid: false, cookiePresented: false };
      // MAC1 first, before any DH work or state (protocol page DoS section:
      // "the server does not even respond at all to an unauthorized client").
      const mac1Want = mac16(mac1KeyForInitiation, msg.subarray(0, 116));
      if (!timingEq(mac1Want, msg.subarray(116, 132))) {
        counters.dropped++;
        emitEvent(meta, 0, {
          method: 'CONNECT', path: '/wireguard/handshake', status: 401, bytesIn: msg.length,
          extra: dropFields('handshake', 'mac1', baseExtra),
        });
        return null;
      }
      counters.mac1Valid++;
      baseExtra.mac1Valid = true;
      const mac1Bytes = Buffer.from(msg.subarray(116, 132));
      const mac2 = msg.subarray(132, 148);
      const mac2Zero = isZero(mac2);
      baseExtra.cookiePresented = !mac2Zero;
      const ipBytes = meta.ipBytes;
      let mac2Ok = false;
      if (!mac2Zero && ipBytes) mac2Ok = cookieMac2Valid(mac2, msg.subarray(0, 132), ipBytes);
      if (mac2Ok) counters.mac2Valid++;

      // Load gate (spec DoS): only a valid-IP cookie (mac2) proves the
      // sender owns its address, so under load we answer with a cookie
      // reply instead of spending DH cycles. Not under load, a zero mac2
      // is processed normally; a bogus non-zero mac2 is dropped silently,
      // and under load it earns the same cookie reply as a zero mac2.
      // NEVER larger than the 148-byte request: replies here are 92/64.
      // Allowlisted sources (TRAP_ALLOW) bypass the gate entirely.
      if (!mac2Ok && !meta.allowlisted) {
        if (!bucketTake(meta.plainIp, now)) {
          const reply = buildCookieReply(senderIndex, mac1Bytes, ipBytes);
          counters.cookiesIssued++;
          emitEvent(meta, reply.length, {
            method: 'CONNECT', path: '/wireguard/handshake', status: 429, bytesIn: msg.length,
            extra: {
              action: 'cookie', outcome: 'cookie', result: 'cookie',
              ...baseExtra, receiverIndex: senderIndex,
            },
          });
          return reply;
        }
        if (!mac2Zero) {
          counters.dropped++;
          emitEvent(meta, 0, {
            method: 'CONNECT', path: '/wireguard/handshake', status: 401, bytesIn: msg.length,
            extra: dropFields('handshake', 'mac2', baseExtra),
          });
          return null;
        }
        // mac2 zero + a bucket token spent: process normally below.
      }

      // ---- responder Noise_IKpsk2 (protocol page, First Message) ----
      let chainingKey = hash32(CONSTRUCTION);
      let hash = hash32(Buffer.concat([hash32(Buffer.concat([chainingKey, IDENTIFIER])), serverKeys.pubRaw]));
      const ephPubI = Buffer.from(msg.subarray(8, 40));
      const encStatic = Buffer.from(msg.subarray(40, 88));
      const encTimestamp = Buffer.from(msg.subarray(88, 116));
      hash = hash32(Buffer.concat([hash, ephPubI]));
      ({ chainingKey } = mixKey(chainingKey, ephPubI));
      const dropDecrypt = (reason) => {
        counters.dropped++;
        emitEvent(meta, 0, {
          method: 'CONNECT', path: '/wireguard/handshake', status: 400, bytesIn: msg.length,
          extra: dropFields('handshake', reason, baseExtra),
        });
        return null;
      };
      const shared1 = dh(serverKeys.privKey, ephPubI);
      if (!shared1) return dropDecrypt('dh-ephemeral');
      let step = mixKey(chainingKey, shared1);
      chainingKey = step.chainingKey;
      let key = mixKeyOutput(step.temp, chainingKey);
      const staticPubI = aeadDecrypt(key, 0, encStatic, hash);
      if (!staticPubI || staticPubI.length !== 32) return dropDecrypt('decrypt-static');
      hash = hash32(Buffer.concat([hash, encStatic]));
      const shared2 = dh(serverKeys.privKey, staticPubI);
      if (!shared2) return dropDecrypt('dh-static');
      step = mixKey(chainingKey, shared2);
      chainingKey = step.chainingKey;
      key = mixKeyOutput(step.temp, chainingKey);
      const tsBytes = aeadDecrypt(key, 0, encTimestamp, hash);
      if (!tsBytes || tsBytes.length !== 12) return dropDecrypt('decrypt-timestamp');
      hash = hash32(Buffer.concat([hash, encTimestamp]));

      // Only the two planted peers are configured; any other static key
      // that completed the AEAD checks is still not our peer (real wg
      // drops it silently). A = 10.77.0.2/noc-a, B = 10.77.0.3/noc-b.
      const peer = authorizedPeerFor(staticPubI);
      if (!peer) return dropDecrypt('unknown-peer');

      // Timestamp: monotonic per client (spec DoS) + absurd-window guard.
      const ts = tai64nDecode(tsBytes);
      const nowSec = Math.floor(now / 1000);
      if (!ts || ts.sec === null || ts.sec > nowSec + TS_FUTURE_SEC || ts.sec < nowSec - TS_PAST_SEC) {
        return dropDecrypt('timestamp-window');
      }
      const staticKeyHex = staticPubI.toString('hex');
      const prevTs = lastTimestamp.get(staticKeyHex);
      if (prevTs && Buffer.compare(Buffer.from(tsBytes), prevTs) <= 0) {
        return dropDecrypt('timestamp-replay');
      }

      // ---- responder ephemeral + HandshakeResponse (protocol page) ----
      if (sessions.size >= maxSessions) {
        sweepSessions(now);
        if (sessions.size >= maxSessions) return dropDecrypt('session-cap');
      }
      const ourIndex = allocateIndex();
      if (ourIndex === null) return dropDecrypt('index-exhausted');
      const ephR = randomKeyPair();
      hash = hash32(Buffer.concat([hash, ephR.pubRaw]));
      ({ chainingKey } = mixKey(chainingKey, ephR.pubRaw));
      const shared3 = dh(ephR.privKey, ephPubI);
      if (!shared3) { deleteSession(ourIndex); return dropDecrypt('dh-response-ephemeral'); }
      ({ chainingKey } = mixKey(chainingKey, shared3));
      const shared4 = dh(ephR.privKey, staticPubI);
      if (!shared4) return dropDecrypt('dh-response-static');
      ({ chainingKey } = mixKey(chainingKey, shared4));
      // psk2 step with the all-zero preshared key (see header note):
      // temp = HMAC(ck, psk); ck = HMAC(temp,0x1); temp2 = HMAC(temp, ck||0x2);
      // key = HMAC(temp, temp2||0x3); hash = HASH(hash || temp2).
      {
        const temp = hmac32(chainingKey, ZERO32);
        chainingKey = hmac32(temp, ONE);
        const temp2 = hmac32(temp, Buffer.concat([chainingKey, TWO]));
        key = hmac32(temp, Buffer.concat([temp2, THREE]));
        hash = hash32(Buffer.concat([hash, temp2]));
      }
      const encNothing = aeadEncrypt(key, 0, Buffer.alloc(0), hash);
      hash = hash32(Buffer.concat([hash, encNothing]));

      // Data keys (protocol page): temp1 = HMAC(ck, empty);
      // temp2 = HMAC(temp1,0x1) = responder receiving / initiator sending;
      // temp3 = HMAC(temp1, temp2||0x2) = responder sending.
      const temp1 = hmac32(chainingKey, Buffer.alloc(0));
      const recvKey = hmac32(temp1, ONE);
      const sendKey = hmac32(temp1, Buffer.concat([recvKey, TWO]));

      const out = Buffer.alloc(RESPONSE_LEN);
      out[0] = TYPE_RESPONSE;
      out.writeUInt32LE(ourIndex >>> 0, 4);
      out.writeUInt32LE(senderIndex >>> 0, 8);
      ephR.pubRaw.copy(out, 12);
      encNothing.copy(out, 44);
      // mac1 key for the response is over the INITIATOR static key.
      const respMac1Key = hash32(Buffer.concat([LABEL_MAC1, staticPubI]));
      mac16(respMac1Key, out.subarray(0, 60)).copy(out, 60);
      // mac2 stays zero: the responder presents no cookie (see header).
      out.subarray(76, 92).fill(0);

      lastTimestamp.set(staticKeyHex, Buffer.from(tsBytes));
      if (lastTimestamp.size >= BUCKET_CAP) lastTimestamp.delete(lastTimestamp.keys().next().value);
      deleteSession(ourIndex);
      const session = {
        index: ourIndex, initiatorIndex: senderIndex,
        clientStaticPub: Buffer.from(staticPubI),
        peerKind: peer.id, peerInnerIp: peer.innerIp, peerInnerBuf: peer.innerBuf,
        peerHostLabel: peer.hostLabel,
        recvKey, sendKey,
        sendCounter: 0n,
        replayHighest: -1n, replayBitmap: 0n,
        createdAt: now, lastSeen: now,
        peerAddress: rinfo.address, peerPort: rinfo.port,
        outerIp: meta.plainIp, outerKey: meta.key, conn: meta.conn,
        sid: sidForKey(meta.plainIp, meta.key), ipKey: meta.key,
        packets: 0, bytes: 0,
        ambientTimer: null, ambientSeq: 0, ambientCount: 0,
      };
      sessions.set(ourIndex, session);
      scheduleAmbient(session);
      counters.handshakesCompleted++;
      const clientMark = peerMarkFor(staticPubI);
      const ev = emitEvent(meta, out.length, {
        method: 'CONNECT', path: '/wireguard/handshake', status: 200, bytesIn: msg.length,
        extra: {
          action: 'handshake', outcome: 'ok', result: 'ok',
          ...baseExtra, receiverIndex: ourIndex,
          peerKind: peer.id, innerIp: peer.innerIp, otherInnerIp: otherPeerOf(peer.id).innerIp,
          clientMark, peerMark: clientMark,
        },
      });
      captureFn({
        ts: now, rid: ev?.rid || randomUUID(), sid: session.sid, ip: meta.key,
        srcIp: meta.plainIp, port: rinfo.port || 0, conn: meta.conn,
        proto: NAME, method: 'CONNECT', host: NAME, path: '/wireguard/handshake',
        status: 200, receiverIndex: ourIndex, initiatorIndex: senderIndex,
        peerKind: peer.id, innerIp: peer.innerIp,
        clientMark, bytesIn: msg.length, bytesOut: out.length,
      });
      return out;
    }

    // ------------------------------------------------------------- transport
    function handleTransport(msg, meta, rinfo) {
      const now = Date.now();
      const receiverIndex = msg.readUInt32LE(4);
      const counter = msg.readBigUInt64LE(8);
      const baseExtra = {
        msgType: TYPE_TRANSPORT, receiverIndex,
        counter: counter.toString(),
      };
      const session = sessions.get(receiverIndex);
      if (!session) {
        counters.transportDropped++; counters.dropped++;
        emitEvent(meta, 0, {
          method: 'DATA', path: '/wireguard/transport', status: 400, bytesIn: msg.length,
          extra: dropFields('transport', 'unknown-index', baseExtra),
        });
        return null;
      }
      baseExtra.initiatorIndex = session.initiatorIndex;
      baseExtra.peerKind = session.peerKind;
      baseExtra.peerInnerIp = session.peerInnerIp;
      // Expired-but-not-swept sessions are unreachable.
      if (now - session.lastSeen > sessionIdleMs) {
        deleteSession(receiverIndex);
        counters.transportDropped++; counters.dropped++;
        emitEvent(meta, 0, {
          method: 'DATA', path: '/wireguard/transport', status: 410, bytesIn: msg.length,
          extra: dropFields('transport', 'session-expired', baseExtra),
        });
        return null;
      }
      const plain = aeadDecrypt(session.recvKey, counter, msg.subarray(TRANSPORT_HDR), Buffer.alloc(0));
      if (!plain) {
        counters.transportDropped++; counters.dropped++;
        emitEvent(meta, 0, {
          method: 'DATA', path: '/wireguard/transport', status: 400, bytesIn: msg.length,
          extra: dropFields('transport', 'decrypt', baseExtra),
        });
        return null;
      }
      // Replay window AFTER authentication (protocol page, Nonce Reuse &
      // Replay: "checked after verifying the authentication tag").
      let replay = false;
      if (session.replayHighest < 0n) {
        session.replayHighest = counter; session.replayBitmap = 1n;
      } else if (counter > session.replayHighest) {
        const shift = counter - session.replayHighest;
        session.replayBitmap = shift >= BigInt(REPLAY_WINDOW) ? 1n : (((session.replayBitmap << shift) | 1n) & REPLAY_MASK);
        session.replayHighest = counter;
      } else {
        const diff = session.replayHighest - counter;
        if (diff >= BigInt(REPLAY_WINDOW)) replay = true;
        else {
          const bit = 1n << diff;
          if ((session.replayBitmap & bit) !== 0n) replay = true;
          else session.replayBitmap |= bit;
        }
      }
      if (replay) {
        counters.transportDropped++; counters.dropped++;
        emitEvent(meta, 0, {
          method: 'DATA', path: '/wireguard/transport', status: 409, bytesIn: msg.length,
          extra: dropFields('transport', 'replay', baseExtra),
        });
        return null;
      }
      session.lastSeen = now;
      session.peerAddress = rinfo.address; session.peerPort = rinfo.port;
      session.outerIp = meta.plainIp; session.outerKey = meta.key; session.conn = meta.conn;
      session.packets++; session.bytes += msg.length;
      counters.transportPackets++; counters.transportBytes += msg.length;

      const inner = parseInner(plain);
      const innerPkt = innerPacketBytes(plain);
      counters.innerBytes += inner.innerBytes || innerPkt.length;
      noteDestination(inner.dst, inner.dstPort, inner.proto, inner.innerBytes || innerPkt.length);

      // Authenticated inner services, in priority order: an ICMP echo
      // request addressed to the OTHER peer gets an echo reply fabricated
      // from that peer's IP (the "other user" answers ping); otherwise
      // the fake inner DNS resolver may answer. Everything else is log
      // and drop -- no tunnel endpoint exists behind this listener.
      let reply = null, dnsInfo = null, icmpInfo = null;
      try {
        const ping = tryPeerPing(session, inner, innerPkt, msg.length);
        if (ping) { reply = ping.reply; icmpInfo = ping.info; }
      } catch { reply = null; icmpInfo = null; }
      try {
        if (!reply && innerDnsOn) {
          const dns = tryInnerDns(session, inner, innerPkt, msg.length);
          if (dns) { reply = dns.reply; dnsInfo = dns.info; }
        }
      } catch { reply = null; dnsInfo = null; }

      const extra = {
        action: 'transport', outcome: 'ok', result: 'ok',
        ...baseExtra,
        innerSrc: inner.src, innerDst: inner.dst, innerDstIp: inner.dst,
        innerProto: inner.proto, innerProtoNum: inner.protoNum,
        innerSrcPort: inner.srcPort, innerDstPort: inner.dstPort,
        innerBytes: inner.innerBytes || innerPkt.length,
        icmpType: inner.icmpType, icmpCode: inner.icmpCode,
        fragmented: inner.fragmented || undefined,
        ...(icmpInfo ? { icmpEchoReply: true, peerPing: true, ...icmpInfo } : {}),
        ...(dnsInfo ? { dns: true, ...dnsInfo } : {}),
      };
      // innerDst field name some aggregators look for; keep both spellings.
      extra.dstIp = inner.dst;
      extra.srcIpInner = inner.src;
      const ev = emitEvent(meta, reply ? reply.length : 0, {
        method: 'DATA', path: '/wireguard/transport', status: 200, bytesIn: msg.length,
        extra,
      });
      captureFn({
        ts: now, rid: ev?.rid || randomUUID(), sid: session.sid, ip: meta.key,
        srcIp: meta.plainIp, port: rinfo.port || 0, conn: meta.conn,
        proto: NAME, method: 'DATA', host: NAME, path: '/wireguard/transport',
        status: 200, receiverIndex, initiatorIndex: session.initiatorIndex,
        counter: counter.toString(), innerSrc: inner.src, innerDst: inner.dst,
        innerProto: inner.proto, innerSrcPort: inner.srcPort, innerDstPort: inner.dstPort,
        innerBytes: inner.innerBytes || innerPkt.length,
        bytesIn: msg.length, bytesOut: reply ? reply.length : 0,
        peerKind: session.peerKind,
        ...(icmpInfo ? { icmpEchoReply: true, peerPing: true } : {}),
        ...(dnsInfo ? { dns: true, qname: dnsInfo.qname || null, qtype: dnsInfo.qtype || null, rcode: dnsInfo.rcode ?? null } : {}),
      });
      return reply;
    }

    // ICMP echo request to the other peer's inner IP -> echo reply from
    // that IP (identifier/sequence/payload echoed). Requests to any other
    // inner address (own IP, server IP, the wider /24) are logged/dropped.
    function tryPeerPing(session, inner, innerPkt, requestOuterLen) {
      if (!inner || inner.version !== 4 || inner.protoNum !== 1) return null;
      if (inner.icmpType !== 8) return null;
      const other = otherPeerOf(session.peerKind);
      if (!inner.dstBuf || !inner.dstBuf.equals(other.innerBuf)) return null;
      if (!inner.srcBuf) return null;
      const at = inner.headerLen;
      if (innerPkt.length < at + 8) return null;
      const identifier = innerPkt.readUInt16BE(at + 4);
      const sequence = innerPkt.readUInt16BE(at + 6);
      const data = Buffer.from(innerPkt.subarray(at + 8));
      const innerResp = buildInnerIcmpPacket({
        srcBuf: other.innerBuf, dstBuf: inner.srcBuf,
        type: 0, code: 0, identifier, sequence, data,
        ipId: Number(session.sendCounter & 0xffffn),
      });
      const out = sealTransportBounded(session, innerResp, requestOuterLen);
      if (!out) return null;
      counters.icmpEchoReplies++;
      return {
        reply: out,
        info: {
          icmpId: identifier, icmpSeq: sequence,
          answeredBy: other.innerIp, answeredByPeer: other.id,
        },
      };
    }

    // Fake inner DNS: only an authenticated UDP/53 packet to 10.77.0.1 can
    // earn a reply, encrypted under the session sending key with the next
    // counter and addressed to the initiator's index (protocol page,
    // Subsequent Messages, responder side). The reply goes only to the
    // sender of the triggering datagram. Anti-amplification note: the
    // never-larger-than-the-request cap governs the unauthenticated
    // handshake/cookie replies above (92/64 < 148); an authenticated
    // transport reply answering a DNS question is inherently a few bytes
    // larger than its query (the answer RR), so it is instead bounded
    // absolutely (<= 2x request, <= 2048 bytes) and only ever sent to a
    // peer that proved both static keys and the session AEAD tag.
    function tryInnerDns(session, inner, innerPkt, requestOuterLen) {
      if (!inner || inner.version !== 4 || inner.protoNum !== 17) return null;
      if (!inner.dstBuf || !inner.dstBuf.equals(resolverBuf)) return null;
      if (inner.dstPort !== 53 || !inner.srcPort) return null;
      const udpStart = inner.headerLen;
      if (innerPkt.length < udpStart + 8) return null;
      const udpLen = innerPkt.readUInt16BE(udpStart + 4);
      const dnsEnd = udpLen >= 8 && udpStart + udpLen <= innerPkt.length ? udpStart + udpLen : innerPkt.length;
      const dnsPayload = innerPkt.subarray(udpStart + 8, dnsEnd);
      const query = parseDnsQuestion(Buffer.from(dnsPayload));
      if (!query) return null;
      counters.dnsQueries++;
      const inZone = query.name === baseDomain || query.name.endsWith(`.${baseDomain}`);
      let rcode = 0, answerIp = null;
      if (query.qclass !== 1 && query.qclass !== 255) rcode = 5; // REFUSED
      else if (query.qtype === 1) { // A
        // The two tunnel users by name: noc-a -> client A (10.77.0.2),
        // noc-b -> client B (10.77.0.3), bare or under the world base.
        // From either session this resolves the OTHER user (and, harmlessly,
        // the asker's own name too -- it is a zone, not a directory of peers).
        if (query.name === 'noc-a' || query.name === `noc-a.${baseDomain}`) {
          answerIp = WG_CLIENT_A_BUF;
        } else if (query.name === 'noc-b' || query.name === `noc-b.${baseDomain}`) {
          answerIp = WG_CLIENT_B_BUF;
        } else if (inZone) {
          const octet = 2 + wInt(250, 'wireguard-dns-ip', query.name);
          answerIp = Buffer.from([10, 77, 0, octet]);
        } else rcode = 3; // NXDOMAIN
      } else if (inZone) {
        rcode = 0; // NODATA
      } else rcode = 3;
      const dnsResp = buildDnsResponse(query, rcode, answerIp);
      const innerResp = buildInnerUdpPacket({
        srcBuf: resolverBuf, dstBuf: inner.srcBuf,
        srcPort: 53, dstPort: inner.srcPort, payload: dnsResp,
        ipId: Number(session.sendCounter & 0xffffn),
      });
      // Authenticated-only bound (see comment above), checked before
      // sealing so a refused reply cannot burn a nonce.
      const out = sealTransportBounded(session, innerResp, requestOuterLen);
      if (!out) return null;
      counters.dnsReplies++;
      return {
        reply: out,
        info: {
          qname: censorText(query.name, 253), qtype: query.qtype, qclass: query.qclass,
          rcode, dnsAnswered: answerIp ? true : rcode !== 3,
          dnsAnswer: answerIp ? ipv4Text(answerIp) : null,
          innerDns: true,
        },
      };
    }

    // ---------------------------------------------------------------- socket
    const socket = createSocket(hostWant.includes(':') ? 'udp6' : 'udp4');
    socket.on('error', () => {});
    socket.on('message', (message, rinfo) => {
      if (closing) return;
      const task = (async () => {
        try {
          const buf = Buffer.from(message);
          const plain = plainOf(rinfo.address || '');
          const key = keyOf(plain);
          const meta = {
            plainIp: plain, key, srcPort: rinfo.port || 0,
            conn: `udp-${bootTag}-${rinfo.port || 0}`,
            ipBytes: ipToBytes(plain) || Buffer.from(plain), // cookie MAC input; text fallback keeps issue/verify consistent
            allowlisted: isAllowlisted(plain),
          };
          let reply = null;
          // Silent-drop discipline: anything malformed (wrong size/type,
          // bad reserved bytes, bad MAC1/MAC2, unknown index) gets NO
          // datagram back. Responses are never larger than the request
          // on the unauthenticated path (see handshake/cookie notes).
          const malformed = (reason, action, extra = {}) => {
            counters.dropped++;
            emitEvent(meta, 0, {
              method: action === 'transport' ? 'DATA' : 'CONNECT',
              path: action === 'transport' ? '/wireguard/transport' : '/wireguard/drop',
              status: 400, bytesIn: buf.length,
              extra: dropFields(action, reason, extra),
            });
            return null;
          };
          if (buf.length < 4) {
            malformed('too-short', 'handshake');
          } else if (buf[1] !== 0 || buf[2] !== 0 || buf[3] !== 0) {
            malformed('reserved', buf[0] === TYPE_TRANSPORT ? 'transport' : 'handshake',
              buf[0] === TYPE_TRANSPORT ? { receiverIndex: buf.length >= 8 ? buf.readUInt32LE(4) : null } : {});
          } else if (buf[0] === TYPE_INITIATION) {
            if (buf.length !== INITIATION_LEN) malformed('size', 'handshake', { msgType: TYPE_INITIATION });
            else reply = handleInitiation(buf, meta, rinfo);
          } else if (buf[0] === TYPE_TRANSPORT) {
            if (buf.length < TRANSPORT_HDR + 16 || buf.length > MAX_PACKET) {
              malformed('size', 'transport', { msgType: TYPE_TRANSPORT });
            } else reply = handleTransport(buf, meta, rinfo);
          } else {
            // Types 2 (response) and 3 (cookie reply) are server-to-client
            // messages; receiving them here earns silence.
            malformed('type', 'handshake', { msgType: buf[0] });
          }
          if (reply && !closedFlag) {
            // Authenticated DNS replies are bounded inside tryInnerDns by
            // construction (small fixed shapes); handshake/cookie replies
            // are fixed-size and smaller than any valid request.
            if (reply.length <= MAX_PACKET) {
              try { socket.send(reply, rinfo.port, rinfo.address, () => {}); } catch { /* socket went away */ }
            }
          }
        } catch {
          // A listener must never crash on hostile input.
        }
      })();
      track(task.then(() => {}, () => {}));
    });
    try {
      await new Promise((resolveBind, rejectBind) => {
        socket.once('error', rejectBind);
        try {
          socket.bind(portWant, hostWant, () => {
            socket.off('error', rejectBind);
            socket.on('error', () => {});
            const addr = socket.address();
            if (addr && typeof addr === 'object') actualPort = addr.port;
            resolveBind();
          });
        } catch (e) { socket.off('error', rejectBind); rejectBind(e); }
      });
    } catch (e) {
      clearInterval(sweepTimer);
      try { socket.close(); } catch { /* never ran */ }
      throw e;
    }

    let closePromise = null;
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        clearInterval(sweepTimer);
        for (const s of sessions.values()) {
          if (s.ambientTimer) { clearTimeout(s.ambientTimer); s.ambientTimer = null; }
        }
        await drainInflight(drainMsCfg);
        closedFlag = true;
        sessions.clear(); buckets.clear(); lastTimestamp.clear();
        await new Promise((r) => { try { socket.close(() => r()); } catch { r(); } });
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.server = socket;
    closeFn.close = closeFn;
    closeFn.drain = async (ms) => { await drainInflight(ms); await Promise.resolve(); };
    closeFn.flush = async () => {};
    closeFn.address = () => { try { return socket.address(); } catch { return null; } };
    closeFn.stats = () => statsSnapshot();
    closeFn.topInnerDestinations = () => statsSnapshot().topInnerDestinations;
    return closeFn;
  },
};

export { wireguard };
export default wireguard;
