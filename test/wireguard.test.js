import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey,
  createPublicKey, diffieHellman, getCiphers, getHashes, randomBytes,
} from 'node:crypto';
import wireguard, {
  wireguardKeys, WG_SERVER_IP, WG_CLIENT_A_IP, WG_CLIENT_B_IP,
} from '../src/net/wireguard.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'wireguard-test-secret-wireguard-test-secret-0123456789';
const BASE = 'example.test';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Fake-ctx harness: real world from the fixed test secret, ephemeral loopback.
function makeCtx({ secret = SECRET, ctxOverride = {} } = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_HOST: '127.0.0.1',
  });
  const world = makeWorld(makeSeed(secret), cfg);
  const events = [];
  const captures = [];
  const ctx = {
    cfg, world, seed: world.seed,
    censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    capture: (e) => captures.push(e),
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(String(ip).replace(/^::ffff:/, ''))),
    port: 0, host: '127.0.0.1',
    ...ctxOverride,
  };
  return { cfg, world, events, captures, ctx };
}
async function startServer(t, opts = {}) {
  const h = makeCtx(opts);
  const handle = await wireguard.start(h.ctx);
  t.after(async () => { await handle.close(); });
  return { ...h, handle, port: handle.port };
}

// ============================================================================
// Independent initiator implementation, written here from the WireGuard
// protocol page (https://www.wireguard.com/protocol/) and RFC 7693 /
// RFC 8439 / draft-arciszewski-xchacha-03. It deliberately does NOT import
// any crypto helper from src/net/wireguard.js: HASH/HMAC go through
// OpenSSL blake2s256, and the keyed 16-byte MAC / HChaCha20 needed for
// MAC1/MAC2 and cookie decryption are re-implemented below from the RFCs.
// ============================================================================
const CONSTRUCTION = Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s', 'utf8');
const IDENTIFIER = Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com', 'utf8');
const HASH = (data) => createHash('blake2s256').update(Buffer.from(data)).digest();
const HMAC = (key, data) => createHmac('blake2s256', Buffer.from(key)).update(Buffer.from(data)).digest();

// --- BLAKE2s (RFC 7693), one-shot, for the keyed 16-byte MAC() only.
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
const ror = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const rol = (x, n) => (((x << n) | (x >>> (32 - n)))) >>> 0;
function blake2sTest(data, outLen, key) {
  const msg = Buffer.from(data ?? []);
  const keyBuf = key ? Buffer.from(key) : Buffer.alloc(0);
  const blocks = []; // {buf, bytesProcessedIncludingKeyBlock, last}
  const addData = (base) => {
    if (!msg.length) { blocks.push({ buf: Buffer.alloc(64), t: base, last: true }); return; }
    for (let off = 0; off < msg.length; off += 64) {
      const chunk = msg.subarray(off, Math.min(off + 64, msg.length));
      const b = Buffer.alloc(64); chunk.copy(b);
      blocks.push({ buf: b, t: base + off + chunk.length, last: off + 64 >= msg.length });
    }
  };
  if (keyBuf.length) {
    const kb = Buffer.alloc(64); keyBuf.copy(kb);
    if (!msg.length) blocks.push({ buf: kb, t: 64, last: true });
    else { blocks.push({ buf: kb, t: 64, last: false }); addData(64); }
  } else addData(0);
  const h = new Uint32Array(B2_IV);
  h[0] = (h[0] ^ 0x01010000 ^ (keyBuf.length << 8) ^ outLen) >>> 0;
  for (const { buf, t, last } of blocks) {
    const v = new Uint32Array(16);
    const m = new Uint32Array(16);
    for (let i = 0; i < 16; i++) m[i] = buf.readUInt32LE(i * 4) >>> 0;
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2_IV[i]; }
    v[12] ^= t >>> 0;
    if (last) v[14] = (~v[14]) >>> 0;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = ror(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = ror(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = ror(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = ror(v[b] ^ v[c], 7);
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
const MAC = (key, data) => blake2sTest(data, 16, key);

// --- ChaCha20-Poly1305 AEAD + HChaCha20/XChaCha (RFC 8439, xchacha draft).
function hchacha20Test(key, nonce16) {
  const st = new Uint32Array(16);
  [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574].forEach((v, i) => { st[i] = v; });
  for (let i = 0; i < 8; i++) st[4 + i] = key.readUInt32LE(i * 4) >>> 0;
  for (let i = 0; i < 4; i++) st[12 + i] = nonce16.readUInt32LE(i * 4) >>> 0;
  const qr = (a, b, c, d) => {
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rol(st[d] ^ st[a], 16);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rol(st[b] ^ st[c], 12);
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rol(st[d] ^ st[a], 8);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rol(st[b] ^ st[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((idx, i) => out.writeUInt32LE(st[idx] >>> 0, i * 4));
  return out;
}
function aeadNonce(counter) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64LE(BigInt(counter), 4);
  return n;
}
function aeadEnc(key, counter, plain, aad) {
  const c = createCipheriv('chacha20-poly1305', key, aeadNonce(counter), { authTagLength: 16 });
  c.setAAD(Buffer.from(aad ?? []));
  return Buffer.concat([c.update(Buffer.from(plain ?? [])), c.final(), c.getAuthTag()]);
}
function aeadDec(key, counter, sealed, aad) {
  const s = Buffer.from(sealed);
  const d = createDecipheriv('chacha20-poly1305', key, aeadNonce(counter), { authTagLength: 16 });
  d.setAAD(Buffer.from(aad ?? []));
  d.setAuthTag(s.subarray(s.length - 16));
  return Buffer.concat([d.update(s.subarray(0, s.length - 16)), d.final()]);
}
function xaeadDec(key, nonce24, sealed, aad) {
  const sub = hchacha20Test(key, Buffer.from(nonce24).subarray(0, 16));
  const n12 = Buffer.concat([Buffer.alloc(4), Buffer.from(nonce24).subarray(16, 24)]);
  const s = Buffer.from(sealed);
  const d = createDecipheriv('chacha20-poly1305', sub, n12, { authTagLength: 16 });
  d.setAAD(Buffer.from(aad ?? []));
  d.setAuthTag(s.subarray(s.length - 16));
  return Buffer.concat([d.update(s.subarray(0, s.length - 16)), d.final()]);
}

// --- X25519 via raw JWK import (createECDH has no x25519 name on Node).
function clampTest(raw) {
  const b = Buffer.from(raw);
  b[0] &= 248; b[31] &= 63; b[31] |= 64;
  return b;
}
// RFC 7748 Montgomery ladder, test-side: Node's OKP private JWK import
// requires an "x" member, so the correct public key is derived here
// rather than passing an empty/ignored placeholder.
function modPowTest(base, exp, mod) {
  let result = 1n; let b = ((base % mod) + mod) % mod; let e = exp;
  while (e > 0n) { if ((e & 1n) === 1n) result = (result * b) % mod; e >>= 1n; b = (b * b) % mod; }
  return result;
}
function x25519Test(privRaw, uRaw) {
  const p = (1n << 255n) - 19n;
  const kBytes = clampTest(privRaw);
  const uBytes = Buffer.from(uRaw ?? []);
  uBytes[31] &= 0x7f;
  let k = 0n, u = 0n;
  for (let i = 31; i >= 0; i--) { k = (k << 8n) | BigInt(kBytes[i]); u = (u << 8n) | BigInt(uBytes[i] ?? 0); }
  let x1 = u % p, x2 = 1n, z2 = 0n, x3 = u % p, z3 = 1n, swap = 0;
  for (let t = 254; t >= 0; t--) {
    const kt = Number((k >> BigInt(t)) & 1n);
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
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
    z2 = (E * ((AA + 121665n * E) % p)) % p;
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  const result = z2 === 0n ? 0n : (x2 * modPowTest(z2, p - 2n, p)) % p;
  const out = Buffer.alloc(32);
  let v = result;
  for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}
function pubFromPriv(raw) {
  const base = Buffer.alloc(32); base[0] = 9;
  return x25519Test(raw, base);
}
function keyObjFromRawPriv(raw) {
  return createPrivateKey({
    key: { kty: 'OKP', crv: 'X25519', d: clampTest(raw).toString('base64url'), x: pubFromPriv(raw).toString('base64url') },
    format: 'jwk',
  });
}
function dhTest(privRaw, peerPubRaw) {
  const pub = createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(peerPubRaw).toString('base64url') }, format: 'jwk' });
  return diffieHellman({ privateKey: keyObjFromRawPriv(privRaw), publicKey: pub });
}
const mixKeyTest = (ck, ikm) => {
  const temp = HMAC(ck, ikm);
  return { temp, ck: HMAC(temp, Buffer.from([1])) };
};
const TAI64_BASE = 4611686018427387914n; // 0x400000000000000a, libtai
function tai64nTest(sec, nanos) {
  const out = Buffer.alloc(12);
  out.writeBigUInt64BE(TAI64_BASE + BigInt(sec), 0);
  out.writeUInt32BE(nanos >>> 0, 8);
  return out;
}

class WgClient {
  // Default: planted client A. Options allow client B (pass its raw keys
  // from wireguardKeys(world)) or a fresh unknown keypair (priv only).
  constructor(world, { clientPrivRaw = null, clientPubRaw = null, senderIndex = null } = {}) {
    const keys = wireguardKeys(world);
    this.keys = keys;
    this.clientPriv = clientPrivRaw ? Buffer.from(clientPrivRaw) : Buffer.from(keys.clientPrivB64, 'base64');
    this.clientPub = clientPubRaw ? Buffer.from(clientPubRaw) : pubFromPriv(this.clientPriv);
    this.serverPub = Buffer.from(keys.serverPubB64, 'base64');
    this.senderIndex = senderIndex === null ? 0x243f6a88 : senderIndex; // arbitrary fixed local index
    this.tsNanos = 0;
    this.nextCounter = 0n;
  }
  freshTimestamp() {
    const now = Date.now();
    let sec = Math.floor(now / 1000);
    let nanos = (now % 1000) * 1e6 + this.tsNanos;
    this.tsNanos += 1000003; // strictly increasing per packet built by this client
    if (nanos >= 1e9) { sec += Math.floor(nanos / 1e9); nanos %= 1e9; }
    return tai64nTest(sec, nanos);
  }
  // HandshakeInitiation (protocol page, First Message), 148 bytes.
  buildInitiation({ cookie = null, ephemeralPriv = null } = {}) {
    const ephPriv = ephemeralPriv ? Buffer.from(ephemeralPriv) : randomBytes(32);
    const ephPub = pubFromPriv(ephPriv);
    let ck = HASH(CONSTRUCTION);
    let h = HASH(Buffer.concat([HASH(Buffer.concat([ck, IDENTIFIER])), this.serverPub]));
    h = HASH(Buffer.concat([h, ephPub]));
    let step = mixKeyTest(ck, ephPub);
    ck = step.ck;
    step = mixKeyTest(ck, dhTest(ephPriv, this.serverPub));
    ck = step.ck;
    const key1 = HMAC(step.temp, Buffer.concat([ck, Buffer.from([2])]));
    const encStatic = aeadEnc(key1, 0, this.clientPub, h);
    h = HASH(Buffer.concat([h, encStatic]));
    step = mixKeyTest(ck, dhTest(this.clientPriv, this.serverPub));
    ck = step.ck;
    const key2 = HMAC(step.temp, Buffer.concat([ck, Buffer.from([2])]));
    const encTs = aeadEnc(key2, 0, this.freshTimestamp(), h);
    h = HASH(Buffer.concat([h, encTs]));
    const out = Buffer.alloc(148);
    out[0] = 1;
    out.writeUInt32LE(this.senderIndex >>> 0, 4);
    ephPub.copy(out, 8);
    encStatic.copy(out, 40);
    encTs.copy(out, 88);
    const mac1 = MAC(HASH(Buffer.concat([Buffer.from('mac1----', 'utf8'), this.serverPub])), out.subarray(0, 116));
    mac1.copy(out, 116);
    if (cookie) MAC(cookie, out.subarray(0, 132)).copy(out, 132);
    return { packet: Buffer.from(out), ephPriv, ck, h };
  }
  // HandshakeResponse (protocol page, Second Message), 92 bytes.
  parseResponse(msg, state) {
    assert.equal(msg.length, 92, 'response is 92 bytes');
    assert.equal(msg[0], 2, 'response type 2');
    assert.deepEqual([...msg.subarray(1, 4)], [0, 0, 0], 'reserved zero');
    const serverIndex = msg.readUInt32LE(4);
    const receiverIndex = msg.readUInt32LE(8);
    assert.equal(receiverIndex, this.senderIndex, 'receiver index echoes initiator sender index');
    const respEphPub = Buffer.from(msg.subarray(12, 44));
    let { ck } = state;
    let h = HASH(Buffer.concat([state.h, respEphPub]));
    let step = mixKeyTest(ck, respEphPub); ck = step.ck;
    step = mixKeyTest(ck, dhTest(state.ephPriv, respEphPub)); ck = step.ck;
    step = mixKeyTest(ck, dhTest(this.clientPriv, respEphPub)); ck = step.ck;
    // psk2 step, zero preshared key.
    const temp = HMAC(ck, Buffer.alloc(32));
    const ck2 = HMAC(temp, Buffer.from([1]));
    const temp2 = HMAC(temp, Buffer.concat([ck2, Buffer.from([2])]));
    const key = HMAC(temp, Buffer.concat([temp2, Buffer.from([3])]));
    h = HASH(Buffer.concat([h, temp2]));
    const encNothing = Buffer.from(msg.subarray(44, 60));
    const plain = aeadDec(key, 0, encNothing, h); // throws unless tag + AAD verify
    assert.equal(plain.length, 0, 'encrypted_nothing decrypts to empty');
    h = HASH(Buffer.concat([h, encNothing]));
    const mac1Want = MAC(HASH(Buffer.concat([Buffer.from('mac1----', 'utf8'), this.clientPub])), msg.subarray(0, 60));
    assert.ok(mac1Want.equals(msg.subarray(60, 76)), 'response MAC1 verifies');
    assert.ok(msg.subarray(76, 92).every((v) => v === 0), 'response MAC2 is zero');
    // Data keys (protocol page): initiator sending = temp2, receiving = temp3.
    const t1 = HMAC(ck2, Buffer.alloc(0));
    const sendKey = HMAC(t1, Buffer.from([1]));
    const recvKey = HMAC(t1, Buffer.concat([sendKey, Buffer.from([2])]));
    return { serverIndex, receiverIndex, respEphPub, sendKey, recvKey };
  }
  decryptTransport(msg, keys) {
    assert.equal(msg[0], 4, 'transport type 4');
    assert.deepEqual([...msg.subarray(1, 4)], [0, 0, 0]);
    const receiverIndex = msg.readUInt32LE(4);
    assert.equal(receiverIndex, this.senderIndex, 'transport addressed to initiator index');
    const counter = msg.readBigUInt64LE(8);
    const plain = aeadDec(keys.recvKey, counter, msg.subarray(16), Buffer.alloc(0));
    return { receiverIndex, counter, plain };
  }
  buildTransport(keys, innerPacket, { counter = null, pad = true } = {}) {
    const ctr = counter === null ? this.nextCounter++ : BigInt(counter);
    let plain = Buffer.from(innerPacket);
    if (pad && plain.length % 16) plain = Buffer.concat([plain, Buffer.alloc(16 - (plain.length % 16))]);
    const sealed = aeadEnc(keys.sendKey, ctr, plain, Buffer.alloc(0));
    const out = Buffer.alloc(16 + sealed.length);
    out[0] = 4;
    out.writeUInt32LE(keys.serverIndex >>> 0, 4);
    out.writeBigUInt64LE(ctr, 8);
    sealed.copy(out, 16);
    return Buffer.from(out);
  }
}

// Minimal UDP collector with sequential consumption.
class UdpPeer {
  constructor() {
    this.sock = createSocket('udp4');
    this.received = [];
    this.sock.on('message', (m) => this.received.push(Buffer.from(m)));
    this.cursor = 0;
  }
  async bind() { await new Promise((res) => this.sock.bind(0, '127.0.0.1', res)); }
  send(buf, port) { this.sock.send(buf, port, '127.0.0.1'); }
  async next(timeoutMs = 2000) {
    const deadline = Date.now() + timeoutMs;
    while (this.received.length <= this.cursor) {
      if (Date.now() > deadline) throw new Error('timed out waiting for a datagram');
      await sleep(5);
    }
    return this.received[this.cursor++];
  }
  async silence(ms = 350) {
    const before = this.received.length;
    await sleep(ms);
    assert.equal(this.received.length, before, 'expected silence (no datagram back)');
  }
  close() { try { this.sock.close(); } catch { /* already closed */ } }
}
async function startPeer(t) {
  const peer = new UdpPeer();
  await peer.bind();
  t.after(() => peer.close());
  return peer;
}
async function handshake(t, world, port, peer, opts = {}) {
  const client = opts.client || new WgClient(world);
  const built = client.buildInitiation(opts.build || {});
  peer.send(built.packet, port);
  const resp = await peer.next(2500);
  const keys = client.parseResponse(resp, built);
  return { client, built, resp, keys };
}

// Inner packet builders (test-side, checksums computed here).
function ipChecksumTest(header) {
  let sum = 0;
  for (let i = 0; i + 1 < header.length; i += 2) sum += (header[i] << 8) | header[i + 1];
  if (header.length % 2) sum += header[header.length - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}
const ipBytes = (s) => Buffer.from(s.split('.').map(Number));
function innerIpv4({ src, dst, proto, payload }) {
  const head = Buffer.alloc(20);
  head[0] = 0x45;
  head.writeUInt16BE(20 + payload.length, 2);
  head.writeUInt16BE(0x4242, 4);
  head[8] = 64; head[9] = proto;
  ipBytes(src).copy(head, 12); ipBytes(dst).copy(head, 16);
  head.writeUInt16BE(ipChecksumTest(head), 10);
  return Buffer.concat([head, payload]);
}
function innerUdp({ src, dst, sport, dport, payload }) {
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(sport, 0); udp.writeUInt16BE(dport, 2);
  udp.writeUInt16BE(8 + payload.length, 4);
  return innerIpv4({ src, dst, proto: 17, payload: Buffer.concat([udp, payload]) });
}
function innerTcpSyn({ src, dst, sport, dport }) {
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(sport, 0); tcp.writeUInt16BE(dport, 2);
  tcp.writeUInt32BE(0x11223344, 4); // seq
  tcp[12] = 5 << 4; tcp[13] = 0x02; // data offset 5, SYN
  tcp.writeUInt16BE(65535, 14); // window
  return innerIpv4({ src, dst, proto: 6, payload: tcp });
}
function innerIcmp({ src, dst, type, code = 0, id = 0x1234, seq = 7, data = Buffer.alloc(32, 0x61) }) {
  const icmp = Buffer.alloc(8 + data.length);
  icmp[0] = type; icmp[1] = code;
  icmp.writeUInt16BE(id, 4); icmp.writeUInt16BE(seq, 6);
  Buffer.from(data).copy(icmp, 8);
  icmp.writeUInt16BE(ipChecksumTest(icmp), 2);
  return innerIpv4({ src, dst, proto: 1, payload: icmp });
}
function parseInnerTest(plain) {
  const pkt = innerPacketBytesTest(plain);
  const text = (off) => [...pkt.subarray(off, off + 4)].join('.');
  const out = {
    pkt, src: text(12), dst: text(16), proto: pkt[9],
    icmp: null,
  };
  if (out.proto === 1 && pkt.length >= 28) {
    out.icmp = {
      type: pkt[20], code: pkt[21],
      id: pkt.readUInt16BE(24), seq: pkt.readUInt16BE(26),
      data: Buffer.from(pkt.subarray(28)),
      checksumValid: ipChecksumTest(pkt.subarray(20)) === 0,
    };
  }
  return out;
}
function dnsQuery(id, name) {
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id, 0); head.writeUInt16BE(0x0100, 2); // RD
  head.writeUInt16BE(1, 4);
  const labels = name.split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(1, 0); tail.writeUInt16BE(1, 2); // A, IN
  return Buffer.concat([head, ...labels, Buffer.from([0]), tail]);
}
function parseDnsResponse(buf) {
  const id = buf.readUInt16BE(0), flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4), an = buf.readUInt16BE(6);
  let pos = 12; const labels = [];
  for (;;) { const len = buf[pos]; if (len === 0) { pos++; break; } labels.push(buf.subarray(pos + 1, pos + 1 + len).toString()); pos += 1 + len; }
  const qtype = buf.readUInt16BE(pos), qclass = buf.readUInt16BE(pos + 2);
  pos += 4;
  let answer = null;
  if (an > 0) {
    assert.equal(buf[pos], 0xc0); assert.equal(buf[pos + 1], 0x0c);
    const type = buf.readUInt16BE(pos + 2), cls = buf.readUInt16BE(pos + 4);
    const ttl = buf.readUInt32BE(pos + 6), rdlen = buf.readUInt16BE(pos + 10);
    answer = { type, cls, ttl, rdata: Buffer.from(buf.subarray(pos + 12, pos + 12 + rdlen)) };
  }
  return { id, flags, qd, an, name: labels.join('.'), qtype, qclass, answer };
}

// ============================================================================
test('runtime crypto is available and test primitives match published vectors', () => {
  assert.ok(getHashes().includes('blake2s256'), 'blake2s256 hash present');
  assert.ok(getCiphers().includes('chacha20-poly1305'), 'chacha20-poly1305 present');
  // RFC 7693 Appendix B: BLAKE2s-256("abc").
  assert.equal(blake2sTest(Buffer.from('abc'), 32).toString('hex'),
    '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982');
  // Keyed BLAKE2s-128 (the MAC construction), zero 32-byte key over "abc".
  assert.equal(blake2sTest(Buffer.from('abc'), 16, Buffer.alloc(32)).toString('hex'),
    '25cbc82fd5b1e27b931777d77965336b');
  // HChaCha20, draft-arciszewski-xchacha-03 section 2.2.1.
  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const nonce16 = Buffer.from([0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27]);
  assert.equal(hchacha20Test(key, nonce16).toString('hex'),
    '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc');
  // X25519: test ladder public keys cross-checked against OpenSSL
  // agreement, plus the well-known Alice scalar -> public key mapping
  // (derived independently with a Python RFC 7748 ladder and OpenSSL).
  const alice = Buffer.from('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4', 'hex');
  assert.equal(pubFromPriv(alice).toString('hex'),
    '1c9fd88f45606d932a80c71824ae151d15d73e77de38e8e000852e614fae7019');
  const bob = Buffer.from('4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e79184ba0', 'hex');
  assert.equal(x25519Test(alice, pubFromPriv(bob)).toString('hex'),
    'ed5c1b81e04572ffe496804a813cd24a3a5d70a393ca80af48bf6b327342fa66');
  const a = randomBytes(32), b = randomBytes(32);
  assert.ok(dhTest(a, pubFromPriv(b)).equals(dhTest(b, pubFromPriv(a))));
});

test('dropping garbage and short packets silently', async (t) => {
  const { port, events } = await startServer(t);
  const peer = await startPeer(t);
  peer.send(Buffer.from('garbage'), port);
  peer.send(Buffer.from([1, 0, 0, 0, 1, 2, 3, 4, 5]), port); // short initiation shape
  peer.send(Buffer.alloc(200, 0xaa), port); // unknown type / bad reserved
  await peer.silence(350);
  assert.equal(events.filter((e) => e.action === 'handshake' && e.outcome === 'ok').length, 0);
});

test('valid initiation with the planted client key completes the handshake', async (t) => {
  const { world, port, events, handle } = await startServer(t);
  const peer = await startPeer(t);
  const { client, keys } = await handshake(t, world, port, peer);
  assert.notEqual(keys.serverIndex, 0);
  assert.equal(handle.stats().handshakesCompleted, 1);
  assert.equal(handle.stats().mac1Valid, 1);
  const ok = events.filter((e) => e.action === 'handshake' && e.outcome === 'ok');
  assert.equal(ok.length, 1);
  assert.equal(ok[0].receiverIndex, keys.serverIndex);
  assert.equal(ok[0].bytesOut, 92);
  assert.match(ok[0].clientMark, /^\[hidden:[0-9a-f]{10}\]$/);
  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes(client.keys.clientPrivB64), 'client private key never logged');
  assert.ok(!serialized.includes(client.keys.clientPubB64), 'client public key logged only as a mark');
});

test('transport packets are decrypted, logged by inner destination, and replays dropped', async (t) => {
  const { world, port, events, handle } = await startServer(t);
  const peer = await startPeer(t);
  const { client, keys } = await handshake(t, world, port, peer);

  const udpPkt = innerUdp({
    src: '10.77.0.2', dst: '10.77.0.30', sport: 54321, dport: 53,
    payload: Buffer.from('hello-inner'),
  });
  const wire0 = client.buildTransport(keys, udpPkt); // counter 0
  peer.send(wire0, port);
  await peer.silence(250); // 10.77.0.30 is not the resolver: log + drop, no reply

  const tcpPkt = innerTcpSyn({ src: '10.77.0.2', dst: '10.77.0.40', sport: 40000, dport: 445 });
  peer.send(client.buildTransport(keys, tcpPkt), port); // counter 1
  await sleep(200);

  const accepted = events.filter((e) => e.action === 'transport' && e.outcome === 'ok');
  assert.equal(accepted.length, 2);
  const udpEv = accepted[0];
  assert.equal(udpEv.innerDst, '10.77.0.30');
  assert.equal(udpEv.innerDstPort, 53);
  assert.equal(udpEv.innerProto, 'UDP');
  assert.equal(udpEv.innerSrc, '10.77.0.2');
  assert.equal(udpEv.innerSrcPort, 54321);
  const tcpEv = accepted[1];
  assert.equal(tcpEv.innerDst, '10.77.0.40');
  assert.equal(tcpEv.innerDstPort, 445);
  assert.equal(tcpEv.innerProto, 'TCP');
  // Payload bytes are never retained.
  assert.ok(!JSON.stringify(events).includes(udpEv.innerDst ? 'hello-inner' : ''));
  assert.equal(handle.stats().transportPackets, 2);
  assert.ok(handle.stats().topInnerDestinations.some((d) => d.dst === '10.77.0.30' && d.port === 53));

  // Replay the exact counter-0 datagram: authenticated, but already seen.
  peer.send(wire0, port);
  await sleep(250);
  assert.equal(events.filter((e) => e.action === 'transport' && e.outcome === 'ok').length, 2,
    'replay produces no second accepted transport event');
  assert.ok(events.some((e) => e.action === 'transport' && e.dropReason === 'replay'));
  assert.equal(handle.stats().transportPackets, 2);
});

test('bad MAC1 initiation gets silence', async (t) => {
  const { world, port, events, handle } = await startServer(t);
  const peer = await startPeer(t);
  const client = new WgClient(world);
  const built = client.buildInitiation();
  const bad = Buffer.from(built.packet);
  bad[116] ^= 0xff; // flip a MAC1 byte
  peer.send(bad, port);
  await peer.silence(350);
  assert.equal(handle.stats().handshakesCompleted, 0);
  assert.ok(events.some((e) => e.dropReason === 'mac1'));
});

test('cookie path: flood trips the bucket, cookie reply, then handshake with MAC2 completes', async (t) => {
  const { world, port, handle } = await startServer(t, {
    ctxOverride: { wireguardCookieBurst: 3, wireguardCookieRate: 0 },
  });
  const peer = await startPeer(t);
  const client = new WgClient(world);
  let cookieReply = null;
  let triggeringMac1 = null;
  let lastBuilt = null;
  for (let i = 0; i < 10 && !cookieReply; i++) {
    lastBuilt = client.buildInitiation();
    peer.send(lastBuilt.packet, port);
    const resp = await peer.next(2500);
    if (resp[0] === 3) { cookieReply = resp; triggeringMac1 = Buffer.from(lastBuilt.packet.subarray(116, 132)); }
    else if (resp[0] === 2) client.parseResponse(resp, lastBuilt); // processed under burst
    else assert.fail(`unexpected response type ${resp[0]}`);
  }
  assert.ok(cookieReply, 'a cookie reply was issued under flood');
  assert.equal(cookieReply.length, 64);
  assert.deepEqual([...cookieReply.subarray(1, 4)], [0, 0, 0]);
  assert.equal(cookieReply.readUInt32LE(4), client.senderIndex, 'cookie receiver index echoes initiator');
  assert.ok(handle.stats().cookiesIssued >= 1);
  assert.ok(cookieReply.length < 148, 'cookie reply is never larger than the request');

  // Decrypt the cookie exactly per spec: XAEAD(HASH("cookie--"||serverPub),
  // nonce, cookie, triggering mac1).
  const cookieKey = HASH(Buffer.concat([Buffer.from('cookie--', 'utf8'), client.serverPub]));
  const nonce = cookieReply.subarray(8, 32);
  const cookie = xaeadDec(cookieKey, nonce, cookieReply.subarray(32, 64), triggeringMac1);
  assert.equal(cookie.length, 16);

  // Fresh initiation carrying MAC2 over the cookie completes the handshake
  // even though the bucket is still empty (rate 0 in this test).
  const built2 = client.buildInitiation({ cookie });
  peer.send(built2.packet, port);
  const resp2 = await peer.next(2500);
  const keys = client.parseResponse(resp2, built2);
  assert.notEqual(keys.serverIndex, 0);
  assert.ok(handle.stats().mac2Valid >= 1);
  assert.ok(handle.stats().handshakesCompleted >= 2);
});

test('deterministic keys: same world, same keys; different secret, different keys', () => {
  const a = wireguardKeys(makeCtx().world);
  const b = wireguardKeys(makeCtx().world);
  assert.deepEqual(a, b);
  for (const v of [a.serverPubB64, a.clientPrivB64, a.clientPubB64, a.client2PrivB64, a.client2PubB64]) {
    assert.equal(Buffer.from(v, 'base64').length, 32);
    assert.match(v, /^[A-Za-z0-9+/]{43}=$/);
  }
  assert.notEqual(a.clientPubB64, a.client2PubB64);
  assert.notEqual(a.clientPrivB64, a.client2PrivB64);
  assert.equal(a.serverIp, WG_SERVER_IP);
  assert.equal(a.clientAIp, WG_CLIENT_A_IP);
  assert.equal(a.clientBIp, WG_CLIENT_B_IP);
  assert.deepEqual([a.serverIp, a.clientAIp, a.clientBIp], ['10.77.0.1', '10.77.0.2', '10.77.0.3']);
  const other = wireguardKeys(makeCtx({ secret: 'another-secret-another-secret-9876543210' }).world);
  assert.notEqual(other.serverPubB64, a.serverPubB64);
  assert.notEqual(other.clientPrivB64, a.clientPrivB64);
  assert.notEqual(other.clientPubB64, a.clientPubB64);
  assert.notEqual(other.client2PrivB64, a.client2PrivB64);
  assert.notEqual(other.client2PubB64, a.client2PubB64);
});

test('inner DNS: query to 10.77.0.1 inside the tunnel gets a fake A (and NXDOMAIN outside the base)', async (t) => {
  const { world, port, events } = await startServer(t);
  const peer = await startPeer(t);
  const { client, keys } = await handshake(t, world, port, peer);
  assert.equal(world.base, BASE);

  const qname = `www.${BASE}`;
  const query = dnsQuery(0x1234, qname);
  const wire = client.buildTransport(keys, innerUdp({
    src: '10.77.0.2', dst: '10.77.0.1', sport: 53123, dport: 53, payload: query,
  })); // counter 0
  peer.send(wire, port);
  const resp = await peer.next(2500);
  const dec = client.decryptTransport(resp, keys);
  assert.equal(dec.counter, 0n);
  const inner = innerPacketBytesTest(dec.plain);
  assert.equal(inner[12], 10); assert.equal(inner[13], 77); // src 10.77.0.1
  assert.equal(inner[16], 10); assert.equal(inner[17], 77); assert.equal(inner[19], 2); // dst 10.77.0.2
  assert.equal(inner[9], 17);
  assert.equal(inner.readUInt16BE(20), 53);
  assert.equal(inner.readUInt16BE(22), 53123);
  const dns = parseDnsResponse(inner.subarray(28));
  assert.equal(dns.id, 0x1234);
  assert.ok(dns.flags & 0x8000, 'QR set');
  assert.equal(dns.an, 1);
  assert.equal(dns.name, qname);
  assert.ok(dns.answer);
  assert.equal(dns.answer.type, 1);
  assert.equal(dns.answer.rdata[0], 10);
  assert.equal(dns.answer.rdata[1], 77);
  assert.equal(dns.answer.rdata[2], 0);
  assert.ok(dns.answer.rdata[3] >= 2 && dns.answer.rdata[3] <= 251, 'fake A is a usable 10.77.0.x host');
  const ev = events.find((e) => e.action === 'transport' && e.dns);
  assert.ok(ev);
  assert.equal(ev.qname, qname);
  assert.equal(ev.rcode, 0);
  assert.equal(ev.dnsAnswer, [...dns.answer.rdata].join('.'));

  // Outside the world base: NXDOMAIN, still inside the tunnel.
  const q2 = dnsQuery(0x2222, 'nope.other.test');
  peer.send(client.buildTransport(keys, innerUdp({
    src: '10.77.0.2', dst: '10.77.0.1', sport: 53124, dport: 53, payload: q2,
  })), port); // counter 1
  const resp2 = await peer.next(2500);
  const dec2 = client.decryptTransport(resp2, keys);
  assert.equal(dec2.counter, 1n);
  const dns2 = parseDnsResponse(innerPacketBytesTest(dec2.plain).subarray(28));
  assert.equal(dns2.id, 0x2222);
  assert.equal(dns2.an, 0);
  assert.equal(dns2.flags & 0xf, 3, 'NXDOMAIN rcode');

  // The other tunnel user by name: noc-b resolves to client B's inner IP.
  const q3 = dnsQuery(0x3333, `noc-b.${BASE}`);
  peer.send(client.buildTransport(keys, innerUdp({
    src: '10.77.0.2', dst: '10.77.0.1', sport: 53125, dport: 53, payload: q3,
  })), port); // counter 2
  const resp3 = await peer.next(2500);
  const dec3 = client.decryptTransport(resp3, keys);
  assert.equal(dec3.counter, 2n);
  const dns3 = parseDnsResponse(innerPacketBytesTest(dec3.plain).subarray(28));
  assert.equal(dns3.id, 0x3333);
  assert.equal(dns3.an, 1);
  assert.ok(dns3.answer);
  assert.deepEqual([...dns3.answer.rdata], [10, 77, 0, 3], 'noc-b -> 10.77.0.3 (client B)');
});
test('second authorized client B completes an independent concurrent session', async (t) => {
  const { world, port, events, handle } = await startServer(t);
  const peer = await startPeer(t);
  const planted = wireguardKeys(world);
  const clientA = new WgClient(world);
  const clientB = new WgClient(world, {
    clientPrivRaw: Buffer.from(planted.client2PrivB64, 'base64'),
    clientPubRaw: Buffer.from(planted.client2PubB64, 'base64'),
    senderIndex: 0x10b0b001,
  });
  const a = await handshake(t, world, port, peer, { client: clientA });
  const b = await handshake(t, world, port, peer, { client: clientB });
  assert.notEqual(a.keys.serverIndex, b.keys.serverIndex, 'independent responder indexes');
  assert.equal(handle.stats().sessions, 2);
  assert.equal(handle.stats().handshakesCompleted, 2);
  const hs = events.filter((e) => e.action === 'handshake' && e.outcome === 'ok');
  assert.equal(hs.length, 2);
  assert.deepEqual(hs.map((e) => e.peerKind), ['A', 'B']);
  assert.equal(hs[0].innerIp, WG_CLIENT_A_IP);
  assert.equal(hs[1].innerIp, WG_CLIENT_B_IP);
  assert.notEqual(hs[0].clientMark, hs[1].clientMark);
  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes(planted.client2PrivB64), 'client B private key never logged');
  assert.ok(!serialized.includes(planted.client2PubB64), 'client B public key logged only as a mark');

  // Independent transport streams on the two sessions (both at counter 0).
  peer.send(clientA.buildTransport(a.keys, innerUdp({
    src: WG_CLIENT_A_IP, dst: '10.77.0.50', sport: 41001, dport: 443, payload: Buffer.from('from-a'),
  })), port);
  peer.send(clientB.buildTransport(b.keys, innerUdp({
    src: WG_CLIENT_B_IP, dst: '10.77.0.51', sport: 41002, dport: 443, payload: Buffer.from('from-b'),
  })), port);
  await sleep(300);
  const accepted = events.filter((e) => e.action === 'transport' && e.outcome === 'ok');
  assert.equal(accepted.length, 2);
  const evA = accepted.find((e) => e.receiverIndex === a.keys.serverIndex);
  const evB = accepted.find((e) => e.receiverIndex === b.keys.serverIndex);
  assert.ok(evA && evB, 'each transport event is on its own session');
  assert.equal(evA.peerKind, 'A'); assert.equal(evA.innerDst, '10.77.0.50'); assert.equal(evA.innerSrc, WG_CLIENT_A_IP);
  assert.equal(evB.peerKind, 'B'); assert.equal(evB.innerDst, '10.77.0.51'); assert.equal(evB.innerSrc, WG_CLIENT_B_IP);
});

test('unknown static key with valid MAC1 gets silence', async (t) => {
  const { world, port, events, handle } = await startServer(t);
  const peer = await startPeer(t);
  const stranger = new WgClient(world, {
    clientPrivRaw: randomBytes(32), // fresh keypair: valid Noise, never planted
    senderIndex: 0x1badb001,
  });
  const built = stranger.buildInitiation();
  peer.send(built.packet, port);
  await peer.silence(350);
  assert.equal(handle.stats().handshakesCompleted, 0);
  assert.equal(handle.stats().sessions, 0);
  assert.equal(handle.stats().mac1Valid, 1, 'MAC1 was valid, so silence is the unknown-peer drop');
  const ev = events.find((e) => e.dropReason === 'unknown-peer');
  assert.ok(ev);
  assert.equal(ev.mac1Valid, true);
});

test('ambient ping: A receives an ICMP echo request from B shortly after handshake', async (t) => {
  const { world, port, events, handle } = await startServer(t, {
    ctxOverride: {
      wireguardAmbientFirstMs: 600, // test override; production default is 20-40s deterministic
      wireguardAmbientMinMs: 60000,
      wireguardAmbientMaxMs: 60000,
    },
  });
  const peer = await startPeer(t);
  const { client, keys } = await handshake(t, world, port, peer);
  const resp = await peer.next(3000);
  const dec = client.decryptTransport(resp, keys);
  assert.equal(dec.counter, 0n, 'ambient packet spends the first sending counter');
  const inner = parseInnerTest(dec.plain);
  assert.equal(inner.src, WG_CLIENT_B_IP, 'ambient ping comes from the other peer B');
  assert.equal(inner.dst, WG_CLIENT_A_IP, 'ambient ping is addressed to this session (A)');
  assert.equal(inner.proto, 1);
  assert.ok(inner.icmp);
  assert.equal(inner.icmp.type, 8);
  assert.equal(inner.icmp.code, 0);
  assert.ok(inner.icmp.seq >= 1);
  assert.equal(inner.icmp.checksumValid, true);
  const ev = events.find((e) => e.action === 'ambient');
  assert.ok(ev);
  assert.equal(ev.ambient, true);
  assert.equal(ev.innerSrc, WG_CLIENT_B_IP);
  assert.equal(handle.stats().ambientPackets, 1);
});

test('ICMP ping from A to B is answered with an echo reply from B', async (t) => {
  const { world, port, events, handle } = await startServer(t, {
    ctxOverride: { wireguardAmbientFirstMs: 60000 }, // keep ambient out of this exchange
  });
  const peer = await startPeer(t);
  const { client, keys } = await handshake(t, world, port, peer);
  const data = Buffer.alloc(32, 0x62);
  peer.send(client.buildTransport(keys, innerIcmp({
    src: WG_CLIENT_A_IP, dst: WG_CLIENT_B_IP, type: 8, id: 0x4242, seq: 9, data,
  })), port);
  const resp = await peer.next(2500);
  const dec = client.decryptTransport(resp, keys);
  assert.equal(dec.counter, 0n);
  const inner = parseInnerTest(dec.plain);
  assert.equal(inner.src, WG_CLIENT_B_IP, 'echo reply is fabricated from B');
  assert.equal(inner.dst, WG_CLIENT_A_IP);
  assert.equal(inner.proto, 1);
  assert.ok(inner.icmp);
  assert.equal(inner.icmp.type, 0, 'echo reply');
  assert.equal(inner.icmp.id, 0x4242);
  assert.equal(inner.icmp.seq, 9);
  assert.ok(inner.icmp.data.equals(data), 'payload echoed');
  assert.equal(inner.icmp.checksumValid, true);
  const ev = events.find((e) => e.action === 'transport' && e.icmpEchoReply);
  assert.ok(ev);
  assert.equal(ev.peerPing, true);
  assert.equal(ev.innerDst, WG_CLIENT_B_IP);
  assert.equal(handle.stats().icmpEchoReplies, 1);
});

function innerPacketBytesTest(plain) {
  if (!plain.length) return plain;
  if ((plain[0] >> 4) === 4) {
    const total = plain.readUInt16BE(2);
    if (total >= 20 && total <= plain.length) return plain.subarray(0, total);
  }
  return plain;
}
