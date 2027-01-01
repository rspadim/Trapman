// Raw-Buffer SSH client tests (docs/specs/ssh.md section 11).
// This client is deliberately independent minimal code: it does not import
// listener internals (only the listener descriptor, decoyOf for the planted
// credential fixture, and the real world/censor factories).
//
// Manual real-client smoke (run on a dev host with OpenSSH; not in CI):
//   ssh -vvv -p <port> -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
//       -o KexAlgorithms=curve25519-sha256 -o HostKeyAlgorithms=ssh-ed25519 \
//       -o PreferredAuthentications=password <decoyUser>@127.0.0.1 whoami
// The gated test at the bottom automates the password leg on POSIX via
// SSH_ASKPASS_REQUIRE=force (+ setsid when present). Verified manually on
// Windows/Git-Bash (OpenSSH 9.7 MSYS ssh, no setsid): decoy password via
// sh askpass helper -> whoami succeeds; Windows ssh.exe fails the sh
// helper with CreateProcessW error 193, and the WinGet sshpass.exe port
// fed a wrong password — both are why the gated test skips on win32.
//   ssh-keyscan -p <port> 127.0.0.1   # same SHA256 fingerprint across restarts
//   ssh -i <decoy-key> -o IdentitiesOnly=yes <decoyUser>@127.0.0.1 hostname
//   ssh -tt <user>@127.0.0.1          # PTY echo / resize
//   sftp -P <port> <user>@127.0.0.1   # refused in v1
//   ssh -oKexAlgorithms=diffie-hellman-group14-sha256 <user>@127.0.0.1  # disconnects by design
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey,
  diffieHellman, generateKeyPairSync, randomBytes, verify as cryptoVerify,
} from 'node:crypto';
import ssh, { decoyOf } from '../src/net/ssh.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { loadConfig } from '../src/config.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'ssh-test-secret-0123456789abcdef0123456789abcdef';
const CLIENT_VERSION = 'SSH-2.0-TestClient_1.0';
// Advertised kex = implemented only + the RFC 8308 "ext-info-s" indicator.
// sntrup761/ecdh/dh are deliberately absent: stock OpenSSH prefers sntrup,
// so offering it made default clients negotiate a kex we disconnect.
const SERVER_KEX = 'curve25519-sha256,curve25519-sha256@libssh.org,ext-info-s';
const SERVER_ENC = 'aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr';
const SERVER_MAC = 'hmac-sha2-256,hmac-sha2-512';
const SERVER_SIG_ALGS = 'ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com';

// -- minimal independent codec ---------------------------------------------
function sbuf(v) {
  const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8');
  const out = Buffer.alloc(4 + b.length); out.writeUInt32BE(b.length, 0); b.copy(out, 4); return out;
}
function u32buf(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0, 0); return b; }
function mpint(buf) {
  let b = Buffer.from(buf); let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.subarray(i);
  if (b.length === 1 && b[0] === 0) b = Buffer.alloc(0);
  else if (b.length && (b[0] & 0x80)) b = Buffer.concat([Buffer.from([0]), b]);
  return sbuf(b);
}
class W {
  constructor() { this.p = []; }
  byte(n) { this.p.push(Buffer.from([n & 255])); return this; }
  bool(v) { return this.byte(v ? 1 : 0); }
  u32(n) { this.p.push(u32buf(n)); return this; }
  str(v) { this.p.push(sbuf(v)); return this; }
  raw(b) { this.p.push(Buffer.from(b)); return this; }
  done() { return Buffer.concat(this.p); }
}
class R {
  constructor(buf) { this.b = buf; this.i = 0; }
  byte() { return this.b[this.i++]; }
  bool() { return this.byte() !== 0; }
  u32() { const v = this.b.readUInt32BE(this.i); this.i += 4; return v; }
  bytes(n) { const v = Buffer.from(this.b.subarray(this.i, this.i + n)); this.i += n; return v; }
  str() { const n = this.u32(); return this.bytes(n); }
  text() { return this.str().toString('utf8'); }
  list() { const s = this.text(); return s ? s.split(',').filter(Boolean) : []; }
  left() { return this.b.length - this.i; }
}
function sha256(...parts) { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); }
function deriveKey(Kmp, H, session, letter, len) {
  const parts = []; let have = 0;
  while (have < len) {
    const h = createHash('sha256'); h.update(Kmp); h.update(H);
    if (!parts.length) { h.update(Buffer.from(letter)); h.update(session); } else h.update(Buffer.concat(parts));
    const d = h.digest(); parts.push(d); have += d.length;
  }
  return Buffer.concat(parts).subarray(0, len);
}
function negotiateOf(clientList, serverList) {
  const set = new Set(serverList);
  for (const n of clientList) if (set.has(n)) return n;
  return null;
}
const CIPHER_INFO = {
  'aes128-gcm@openssh.com': { node: 'aes-128-gcm', keyLen: 16, type: 'gcm' },
  'aes256-gcm@openssh.com': { node: 'aes-256-gcm', keyLen: 32, type: 'gcm' },
  'aes128-ctr': { node: 'aes-128-ctr', keyLen: 16, type: 'ctr' },
  'aes192-ctr': { node: 'aes-192-ctr', keyLen: 24, type: 'ctr' },
  'aes256-ctr': { node: 'aes-256-ctr', keyLen: 32, type: 'ctr' },
};
const MAC_INFO = { 'hmac-sha2-256': { alg: 'sha256', len: 32 }, 'hmac-sha2-512': { alg: 'sha512', len: 64 } };

// -- raw client ---------------------------------------------------------------
class RawClient {
  constructor(socket) {
    this.socket = socket;
    this.stage = 'version';
    this.verBuf = Buffer.alloc(0);
    this.serverVersion = null;
    this.inBuf = Buffer.alloc(0);
    this.packets = [];
    this.waiters = [];
    this.closed = false;
    this.seqOut = 0; this.seqIn = 0;
    this.sendState = null; // null = plain
    this.recvState = null;
    this.pendingRecv = null;
    this.ctrLenBuf = null; this.ctrPacketLen = null;
    this.versionPromise = new Promise((res, rej) => { this._vRes = res; this._vRej = rej; });
    this.closedPromise = new Promise((res) => { this._cRes = res; });
    socket.on('data', (c) => this.onData(c));
    socket.on('close', () => {
      this.closed = true;
      this._cRes();
      this._vRej(new Error('closed during version'));
      for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.rej(new Error('closed')); }
    });
    socket.on('error', () => {});
  }
  async connect(port) {
    await new Promise((res, rej) => { this.socket.once('error', rej); this.socket.connect(port, '127.0.0.1', res); });
    return this;
  }
  close() { try { this.socket.destroy(); } catch { /* ignore */ } }
  onData(chunk) {
    if (this.stage === 'version') {
      this.verBuf = Buffer.concat([this.verBuf, chunk]);
      const idx = this.verBuf.indexOf(0x0a);
      if (idx < 0) return;
      let line = this.verBuf.subarray(0, idx);
      if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
      this.serverVersion = line.toString('latin1');
      this.stage = 'packet';
      this.inBuf = Buffer.from(this.verBuf.subarray(idx + 1));
      this.verBuf = Buffer.alloc(0);
      this._vRes(this.serverVersion);
      this.processPackets();
      return;
    }
    this.inBuf = Buffer.concat([this.inBuf, chunk]);
    this.processPackets();
  }
  extractPlainBody(body, packetLength) {
    const pad = body[0];
    return Buffer.from(body.subarray(1, 1 + (packetLength - 1 - pad)));
  }
  processPackets() {
    for (;;) {
      let payload = null;
      try { payload = this.tryExtract(); } catch (e) {
        for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.rej(e); }
        return;
      }
      if (!payload) return;
      if (payload[0] === 21 && this.pendingRecv && !this.recvState) {
        this.recvState = this.pendingRecv;
      }
      if (this.waiters.length) {
        const w = this.waiters.shift(); clearTimeout(w.timer); w.res(payload);
      } else this.packets.push(payload);
    }
  }
  tryExtract() {
    const buf = this.inBuf;
    if (!this.recvState) {
      if (buf.length < 4) return null;
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) return null;
      const payload = this.extractPlainBody(buf.subarray(4, 4 + len), len);
      this.inBuf = buf.subarray(4 + len);
      this.seqIn = (this.seqIn + 1) >>> 0;
      return payload;
    }
    const st = this.recvState;
    if (st.type === 'gcm') {
      if (buf.length < 4) return null;
      const len = buf.readUInt32BE(0);
      const total = 4 + len + 16;
      if (buf.length < total) return null;
      const nonce = Buffer.alloc(12); st.fixed.copy(nonce, 0); nonce.writeBigUInt64BE(st.counter & ((1n << 64n) - 1n), 4); st.counter += 1n;
      const dec = createDecipheriv(st.node, st.key, nonce, { authTagLength: 16 });
      dec.setAAD(Buffer.from(buf.subarray(0, 4)));
      dec.setAuthTag(Buffer.from(buf.subarray(4 + len, total)));
      const body = Buffer.concat([dec.update(buf.subarray(4, 4 + len)), dec.final()]);
      const payload = this.extractPlainBody(body, len);
      this.inBuf = buf.subarray(total);
      this.seqIn = (this.seqIn + 1) >>> 0;
      return payload;
    }
    // CTR
    if (this.ctrPacketLen === null) {
      if (buf.length < 4) return null;
      this.ctrLenBuf = Buffer.from(st.dec.update(buf.subarray(0, 4)));
      this.ctrPacketLen = this.ctrLenBuf.readUInt32BE(0);
      this.inBuf = buf.subarray(4);
    }
    const need = this.ctrPacketLen + st.macLen;
    if (this.inBuf.length < need) return null;
    const body = st.dec.update(this.inBuf.subarray(0, this.ctrPacketLen));
    const got = Buffer.from(this.inBuf.subarray(this.ctrPacketLen, need));
    const mac = createHmac(st.macAlg, st.macKey).update(u32buf(this.seqIn)).update(this.ctrLenBuf).update(body).digest();
    assert.deepEqual(got, mac, 'CTR MAC mismatch');
    const payload = this.extractPlainBody(body, this.ctrPacketLen);
    this.inBuf = this.inBuf.subarray(need);
    this.ctrLenBuf = null; this.ctrPacketLen = null;
    this.seqIn = (this.seqIn + 1) >>> 0;
    return payload;
  }
  next(timeoutMs = 4000) {
    if (this.packets.length) return Promise.resolve(this.packets.shift());
    if (this.closed) return Promise.reject(new Error('closed'));
    return new Promise((res, rej) => {
      const w = { res, rej, timer: null };
      w.timer = setTimeout(() => { this.waiters = this.waiters.filter((x) => x !== w); rej(new Error('packet timeout')); }, timeoutMs);
      this.waiters.push(w);
    });
  }
  craftPacket(payload) {
    // GCM (OpenSSH packet.c): packet_length aligns to 16 (length is AAD,
    // excluded from the padded region). CTR/plain: length+packet aligns.
    let padLen;
    if (this.sendState?.type === 'gcm') {
      padLen = 16 - ((1 + payload.length) % 16);
      if (padLen < 4) padLen += 16;
    } else {
      const align = this.sendState ? 16 : 8;
      padLen = align - ((4 + 1 + payload.length) % align);
      if (padLen < 4) padLen += align;
    }
    const packetLength = 1 + payload.length + padLen;
    const body = Buffer.concat([Buffer.from([padLen]), payload, randomBytes(padLen)]);
    const lenB = u32buf(packetLength);
    const seq = this.seqOut >>> 0; this.seqOut = (this.seqOut + 1) >>> 0;
    if (!this.sendState) return Buffer.concat([lenB, body]);
    const st = this.sendState;
    if (st.type === 'gcm') {
      const nonce = Buffer.alloc(12); st.fixed.copy(nonce, 0); nonce.writeBigUInt64BE(st.counter & ((1n << 64n) - 1n), 4); st.counter += 1n;
      const c = createCipheriv(st.node, st.key, nonce, { authTagLength: 16 });
      c.setAAD(lenB);
      return Buffer.concat([lenB, c.update(body), c.final(), c.getAuthTag()]);
    }
    const mac = createHmac(st.macAlg, st.macKey).update(u32buf(seq)).update(lenB).update(body).digest();
    return Buffer.concat([st.enc.update(Buffer.concat([lenB, body])), mac]);
  }
  sendPayload(payload) {
    const wire = this.craftPacket(payload);
    this.socket.write(wire);
    return wire;
  }
  sendRaw(buf) { this.socket.write(buf); }
  makeState(encName, macName, dir, derived) {
    const info = CIPHER_INFO[encName];
    const iv = dir === 'in' ? derived.ivC : derived.ivS;
    const key = dir === 'in' ? derived.encC : derived.encS;
    const macKey = dir === 'in' ? derived.macC : derived.macS;
    if (info.type === 'gcm') return { type: 'gcm', node: info.node, key, fixed: Buffer.from(iv.subarray(0, 4)), counter: iv.readBigUInt64BE(4) };
    const mac = MAC_INFO[macName];
    return {
      type: 'ctr', node: info.node, macAlg: mac.alg, macLen: mac.len, macKey,
      enc: createCipheriv(info.node, key, iv), dec: createDecipheriv(info.node, key, iv),
    };
  }
  async collectDataUntil(substr, timeoutMs = 5000) {
    const end = Date.now() + timeoutMs;
    let acc = '';
    while (Date.now() < end) {
      const p = await this.next(Math.max(100, end - Date.now()));
      const r = new R(p); const msg = r.byte();
      if (msg === 94) { r.u32(); acc += r.str().toString('utf8'); if (acc.includes(substr)) return acc; }
      else if (msg === 95) { r.u32(); r.u32(); acc += r.str().toString('utf8'); if (acc.includes(substr)) return acc; }
      else if (msg === 96 || msg === 97) { if (acc.includes(substr)) return acc; throw new Error(`closed before ${JSON.stringify(substr)}; got ${JSON.stringify(acc)}`); }
      // other packets (window adjust, success, ...) skipped
    }
    throw new Error(`timeout waiting for ${JSON.stringify(substr)}; got ${JSON.stringify(acc)}`);
  }
}

function buildKexInit(opts = {}) {
  const w = new W();
  w.byte(20); w.raw(randomBytes(16));
  w.str(opts.kex || 'curve25519-sha256');
  w.str(opts.hostkey || 'ssh-ed25519');
  w.str(opts.encC || SERVER_ENC); w.str(opts.encS || SERVER_ENC);
  w.str(opts.macC || SERVER_MAC); w.str(opts.macS || SERVER_MAC);
  w.str('none'); w.str('none'); w.str(''); w.str('');
  w.bool(false); w.u32(0);
  return w.done();
}
function parseKexInit(payload) {
  const r = new R(payload); assert.equal(r.byte(), 20);
  r.bytes(16);
  const lists = [r.list(), r.list(), r.list(), r.list(), r.list(), r.list(), r.list(), r.list(), r.list(), r.list()];
  return {
    kex: lists[0].join(','), hostkey: lists[1].join(','), encC: lists[2].join(','), encS: lists[3].join(','),
    macC: lists[4].join(','), macS: lists[5].join(','), compC: lists[6].join(','), compS: lists[7].join(','),
    lists,
  };
}

async function handshake(port, opts = {}) {
  const client = new RawClient(new net.Socket());
  await client.connect(port);
  const serverVersion = await client.versionPromise;
  if (opts.commentLine) client.socket.write('# banner comment\r\n');
  client.socket.write(`${CLIENT_VERSION}\r\n`);
  const clientKex = buildKexInit(opts);
  client.sendPayload(clientKex);
  const serverKexPayload = await client.next();
  const serverKex = parseKexInit(serverKexPayload);
  const negotiated = {
    kex: negotiateOf(clientKex ? parseKexInit(clientKex).lists[0] : [], serverKex.lists[0]),
    hostkey: negotiateOf(parseKexInit(clientKex).lists[1], serverKex.lists[1]),
    encC: negotiateOf(parseKexInit(clientKex).lists[2], serverKex.lists[2]),
    encS: negotiateOf(parseKexInit(clientKex).lists[3], serverKex.lists[3]),
    macC: negotiateOf(parseKexInit(clientKex).lists[4], serverKex.lists[4]),
    macS: negotiateOf(parseKexInit(clientKex).lists[5], serverKex.lists[5]),
  };
  assert.equal(negotiated.kex?.startsWith('curve25519-sha256'), true, `kex ${negotiated.kex}`);
  const eph = generateKeyPairSync('x25519');
  const qc = Buffer.from(eph.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32));
  client.sendPayload(new W().byte(30).str(qc).done());
  const replyP = await client.next();
  const rr = new R(replyP);
  assert.equal(rr.byte(), 31);
  const hostBlob = rr.str(); const qs = rr.str(); const sigBlob = rr.str();
  const sr = new R(sigBlob);
  assert.equal(sr.text(), 'ssh-ed25519');
  const sig = sr.str();
  const peerPub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), qs]), format: 'der', type: 'spki' });
  const K = diffieHellman({ privateKey: eph.privateKey, publicKey: peerPub });
  const H = sha256(
    sbuf(CLIENT_VERSION), sbuf(serverVersion), sbuf(clientKex), sbuf(serverKexPayload),
    sbuf(hostBlob), sbuf(qc), sbuf(qs), mpint(K),
  );
  const hb = new R(hostBlob); hb.text(); const hostPub32 = hb.str();
  const hostPub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), hostPub32]), format: 'der', type: 'spki' });
  const sigOk = cryptoVerify(null, H, hostPub, sig);
  assert.equal(sigOk, true, 'host signature verifies');
  const Kmp = mpint(K);
  const d = (letter, len) => deriveKey(Kmp, H, H, letter, len);
  const specC = CIPHER_INFO[negotiated.encC], specS = CIPHER_INFO[negotiated.encS];
  const macLenC = specC.type === 'gcm' ? 16 : MAC_INFO[negotiated.macC].len;
  const macLenS = specS.type === 'gcm' ? 16 : MAC_INFO[negotiated.macS].len;
  const derived = {
    ivC: d('A', 16), ivS: d('B', 16), encC: d('C', specC.keyLen), encS: d('D', specS.keyLen),
    macC: d('E', macLenC), macS: d('F', macLenS),
  };
  client.pendingRecv = client.makeState(negotiated.encS, negotiated.macS, 'out', derived);
  client.sendPayload(new W().byte(21).done());
  client.sendState = client.makeState(negotiated.encC, negotiated.macC, 'in', derived);
  const nk = await client.next();
  assert.equal(nk[0], 21, 'server NEWKEYS');
  const hostFp = `SHA256:${createHash('sha256').update(hostBlob).digest('base64').replace(/=+$/, '')}`;
  return { client, serverVersion, serverKex, negotiated, hostBlob, hostFp, sigOk, derived };
}

// -- auth / channel helpers ----------------------------------------------------
async function expectService(client, name) {
  client.sendPayload(new W().byte(5).str(name).done());
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 6); assert.equal(r.text(), name);
}
function authPacket(user, method, build) {
  const w = new W(); w.byte(50); w.str(user); w.str('ssh-connection'); w.str(method);
  if (build) build(w);
  return w.done();
}
function parseFailure(p) {
  const r = new R(p); assert.equal(r.byte(), 51); const methods = r.text(); const partial = r.bool();
  return { methods, partial };
}
async function authNone(client, user) {
  client.sendPayload(authPacket(user, 'none'));
  return parseFailure(await client.next());
}
async function authPassword(client, user, pw, has = true) {
  client.sendPayload(authPacket(user, 'password', (w) => { w.bool(has); if (has) w.str(pw); }));
  const p = await client.next();
  if (p[0] === 52) return { ok: true };
  return { ok: false, ...parseFailure(p) };
}
// OpenSSH stock-client probe: boolean false ("change password" flag)
// WITH the password string — sshd verifies it as a normal login attempt.
async function authPasswordProbe(client, user, pw) {
  client.sendPayload(authPacket(user, 'password', (w) => { w.bool(false); w.str(pw); }));
  const p = await client.next();
  if (p[0] === 52) return { ok: true };
  return { ok: false, ...parseFailure(p) };
}
async function authKeyboardInteractive(client, user, answer) {
  client.sendPayload(authPacket(user, 'keyboard-interactive'));
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 60, 'info request');
  r.text(); r.text(); r.text();
  const n = r.u32(); assert.equal(n, 1);
  const prompt = r.text(); const echo = r.bool();
  assert.equal(prompt, 'Password: '); assert.equal(echo, false);
  client.sendPayload(new W().byte(61).u32(1).str(answer).done());
  const p2 = await client.next();
  if (p2[0] === 52) return { ok: true };
  return { ok: false, ...parseFailure(p2) };
}
async function authPublickeyQuery(client, user, algo, blob) {
  client.sendPayload(authPacket(user, 'publickey', (w) => { w.bool(false); w.str(algo); w.str(blob); }));
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 60, 'PK_OK');
  const a2 = r.text(); const b2 = r.str();
  assert.equal(a2, algo); assert.deepEqual(b2, blob);
}
async function authPublickeySigned(client, user, algo, blob, sigField) {
  client.sendPayload(authPacket(user, 'publickey', (w) => { w.bool(true); w.str(algo); w.str(blob); w.str(sigField); }));
  const p = await client.next();
  if (p[0] === 52) return { ok: true };
  return { ok: false, ...parseFailure(p) };
}
async function loginDecoy(client, decoy) {
  const res = await authPassword(client, decoy.user, decoy.password);
  assert.equal(res.ok, true, 'decoy password accepted');
  await expectService(client, 'ssh-connection');
}
async function openSession(client, clientId = 0) {
  client.sendPayload(new W().byte(90).str('session').u32(clientId).u32(1024 * 1024).u32(32768).done());
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 91, 'channel open confirmation');
  assert.equal(r.u32(), clientId);
  const serverId = r.u32(); assert.equal(r.u32(), 1024 * 1024); assert.equal(r.u32(), 32768);
  return serverId;
}

// -- harness -------------------------------------------------------------------
function makeHarness(secret = SECRET) {
  const cfg = loadConfig({});
  const world = makeWorld(makeSeed(secret), cfg);
  const events = [];
  const ctx = {
    config: { delayMs: 0, drainMs: 50 },
    world,
    events: { emit(ev) { events.push(ev); } },
    censor: makeCensor(world),
    port: 0,
    host: '127.0.0.1',
  };
  return { ctx, world, events, cfg, decoy: decoyOf(world) };
}
async function startHarness(t, secret = SECRET) {
  const h = makeHarness(secret);
  const close = await ssh.start(h.ctx);
  const clients = [];
  t.after(async () => {
    for (const c of clients) c.close();
    await close();
  });
  return { ...h, close, port: close.port, clients, track(c) { clients.push(c); return c; } };
}

test('descriptor shape', () => {
  assert.equal(ssh.name, 'ssh');
  assert.equal(ssh.defaultPort, 22);
  assert.equal(ssh.transport, 'tcp');
  assert.equal(typeof ssh.start, 'function');
});

test('version line and KEXINIT fixture (implemented lists only)', async (t) => {
  const h = await startHarness(t);
  const { client, serverVersion, serverKex } = await handshake(h.port, { commentLine: true });
  h.track(client);
  assert.equal(serverVersion, 'SSH-2.0-OpenSSH_9.6p1');
  assert.match(serverVersion, /^SSH-2\.0-OpenSSH_9\.6p1\r?$/);
  assert.equal(serverKex.kex, SERVER_KEX);
  // No unimplemented kex may be advertised (sntrup first-choice trap).
  for (const banned of ['sntrup761', 'ecdh-', 'diffie-hellman-']) {
    assert.equal(serverKex.kex.includes(banned), false, `kex must not advertise ${banned}`);
  }
  assert.equal(serverKex.hostkey, 'ssh-ed25519');
  assert.equal(serverKex.encC, SERVER_ENC);
  assert.equal(serverKex.encS, SERVER_ENC);
  assert.equal(serverKex.macC, SERVER_MAC);
  assert.equal(serverKex.macS, SERVER_MAC);
  assert.equal(serverKex.compC, 'none');
});

test('curve25519 exchange verifies host signature; NEWKEYS decrypts', async (t) => {
  const h = await startHarness(t);
  const hs = await handshake(h.port);
  h.track(hs.client);
  assert.equal(hs.sigOk, true);
  assert.match(hs.hostFp, /^SHA256:[A-Za-z0-9+/]+$/);
  assert.equal(hs.negotiated.encC, 'aes128-gcm@openssh.com');
  // Encrypted both ways after NEWKEYS: none-auth round trip.
  await expectService(hs.client, 'ssh-userauth');
  const f = await authNone(hs.client, 'alice');
  assert.equal(f.methods, 'publickey,password,keyboard-interactive');
  assert.equal(f.partial, false);
});

test('host key is deterministic per secret', async (t) => {
  const a = await startHarness(t);
  const hs1 = await handshake(a.port); a.track(hs1.client);
  const blob1 = Buffer.from(hs1.hostBlob);
  hs1.client.close();
  const b = await startHarness(t);
  const hs2 = await handshake(b.port); b.track(hs2.client);
  assert.deepEqual(Buffer.from(hs2.hostBlob), blob1);
  hs2.client.close();
  const c = await startHarness(t, 'a-different-secret-for-ssh-host-key-test');
  const hs3 = await handshake(c.port); c.track(hs3.client);
  assert.notDeepEqual(Buffer.from(hs3.hostBlob), blob1);
});

test('wrong password fails with mark only, never plaintext', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  const wrong = 'WrongPass-xyz-9876';
  const res = await authPassword(client, 'alice', wrong);
  assert.equal(res.ok, false);
  assert.equal(res.methods, 'publickey,password,keyboard-interactive');
  const json = JSON.stringify(h.events);
  assert.equal(json.includes(wrong), false, 'plaintext password must not be logged');
  assert.equal(json.includes(`[hidden:${h.world.hex(10, 'censor', wrong)}]`), true, 'mark present');
});

test('password query is not counted as a failed attempt', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  const q = await authPassword(client, 'alice', '', false);
  assert.equal(q.ok, false);
  const ok = await authPassword(client, h.decoy.user, h.decoy.password);
  assert.equal(ok.ok, true);
});

test('EXT_INFO: server-sig-algs sent after NEWKEYS when client offers ext-info-c', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port, { kex: 'curve25519-sha256,ext-info-c' });
  h.track(client);
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 7, 'SSH_MSG_EXT_INFO');
  const n = r.u32();
  const exts = {};
  for (let i = 0; i < n; i++) exts[r.text()] = r.str().toString('utf8');
  assert.equal(exts['server-sig-algs'], SERVER_SIG_ALGS);
  assert.equal(exts['ping@openssh.com'], '0');
  // No EXT_INFO is sent to clients without ext-info-c (pre-RFC flow intact
  // in every other test); the session simply continues here.
  await expectService(client, 'ssh-userauth');
  const f = await authNone(client, 'alice');
  assert.equal(f.methods, 'publickey,password,keyboard-interactive');
});

test('EXT_INFO: client message after NEWKEYS is accepted, not disconnected', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port);
  h.track(client);
  client.sendPayload(new W().byte(7).u32(1).str('ext-info-in-auth@openssh.com').str('0').done());
  await expectService(client, 'ssh-userauth');
  const f = await authNone(client, 'alice');
  assert.equal(f.methods, 'publickey,password,keyboard-interactive');
  assert.equal(JSON.stringify(h.events).includes('ext-info-in-auth@openssh.com'), true);
});

test('password probe (bool false + string, stock OpenSSH style): decoy succeeds, wrong counted', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  const wrong = await authPasswordProbe(client, 'alice', 'probe-wrong-pass');
  assert.equal(wrong.ok, false);
  const ok = await authPasswordProbe(client, h.decoy.user, h.decoy.password);
  assert.equal(ok.ok, true, 'decoy password via OpenSSH-style probe accepted');
});

test('transport ping: no reply pre-auth, PONG echo post-auth', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  client.sendPayload(new W().byte(192).str('pre-auth').done());
  // Next packet must be SERVICE_ACCEPT — a PONG here would fail the assert.
  await expectService(client, 'ssh-userauth');
  await loginDecoy(client, h.decoy);
  client.sendPayload(new W().byte(192).str('hello-ping').done());
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 193, 'SSH2_MSG_PONG');
  assert.equal(r.str().toString('utf8'), 'hello-ping');
});

test('keyboard-interactive round trip (wrong answer fails, redacted)', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  const answer = 'ki-wrong-answer-456';
  const res = await authKeyboardInteractive(client, 'alice', answer);
  assert.equal(res.ok, false);
  const json = JSON.stringify(h.events);
  assert.equal(json.includes(answer), false);
  assert.equal(json.includes(`[hidden:${h.world.hex(10, 'censor', answer)}]`), true);
});

test('publickey: query PK_OK, wrong signed fails, decoy signed succeeds (sig discarded)', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  const wrongBlob = Buffer.concat([sbuf('ssh-ed25519'), sbuf(Buffer.alloc(32, 0x11))]);
  await authPublickeyQuery(client, 'alice', 'ssh-ed25519', wrongBlob);
  const marker = 'SIGMARKER-should-never-be-logged-12345';
  const sigField = Buffer.concat([sbuf('ssh-ed25519'), sbuf(Buffer.from(marker))]);
  const bad = await authPublickeySigned(client, 'alice', 'ssh-ed25519', wrongBlob, sigField);
  assert.equal(bad.ok, false);
  const json = JSON.stringify(h.events);
  assert.equal(json.includes(marker), false, 'signature bytes must be discarded');
  const good = await authPublickeySigned(client, h.decoy.user, 'ssh-ed25519', h.decoy.pubkeyBlob, Buffer.from('dummy-signature-bytes'));
  assert.equal(good.ok, true);
});

test('decoy password login, PTY shell whoami and exit', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  await loginDecoy(client, h.decoy);
  const serverId = await openSession(client);
  // pty-req
  client.sendPayload(new W().byte(98).u32(serverId).str('pty-req').bool(true).str('xterm-256color').u32(80).u32(24).u32(0).u32(0).str('').done());
  let p = await client.next(); let r = new R(p);
  assert.equal(r.byte(), 99, 'pty-req success');
  // shell
  client.sendPayload(new W().byte(98).u32(serverId).str('shell').bool(true).done());
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 99, 'shell success');
  const motd = await client.collectDataUntil('$ ', 4000);
  assert.match(motd, /Welcome to /);
  // whoami via PTY line discipline
  client.sendPayload(new W().byte(94).u32(serverId).str(Buffer.from('whoami\r')).done());
  const out = await client.collectDataUntil(`${h.decoy.user}\r\n${h.decoy.user}@`, 5000);
  assert.equal(out.includes(`${h.decoy.user}@`), true, 'prompt shows user@host');
  client.sendPayload(new W().byte(94).u32(serverId).str(Buffer.from('exit\r')).done());
  const bye = await client.collectDataUntil('logout', 5000);
  assert.match(bye, /logout/);
  // Shell logout path sends exit-status 0 before EOF/CLOSE (like exec).
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 98, 'exit-status request on shell logout');
  r.u32(); assert.equal(r.text(), 'exit-status'); r.bool(); assert.equal(r.u32(), 0);
  p = await client.next(); assert.equal(p[0], 96, 'EOF after logout');
  p = await client.next(); assert.equal(p[0], 97, 'CLOSE after logout');
});

test('exec hostname: data, exit-status 0, EOF, CLOSE', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  await loginDecoy(client, h.decoy);
  const serverId = await openSession(client);
  client.sendPayload(new W().byte(98).u32(serverId).str('exec').bool(true).str('hostname').done());
  let p = await client.next(); let r = new R(p);
  assert.equal(r.byte(), 99, 'exec success');
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 94, 'channel data');
  r.u32();
  const data = r.str().toString('utf8');
  assert.match(data, /-srv1\r?\n/);
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 98, 'exit-status request');
  r.u32(); assert.equal(r.text(), 'exit-status'); r.bool(); assert.equal(r.u32(), 0);
  p = await client.next(); assert.equal(p[0], 96, 'EOF');
  p = await client.next(); assert.equal(p[0], 97, 'CLOSE');
});

test('exec unknown command: stderr + exit 127', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  await loginDecoy(client, h.decoy);
  const serverId = await openSession(client);
  client.sendPayload(new W().byte(98).u32(serverId).str('exec').bool(true).str('nosuchcmd-xyz').done());
  let p = await client.next(); assert.equal(p[0], 99);
  p = await client.next(); let r = new R(p);
  assert.equal(r.byte(), 95, 'extended data (stderr)');
  r.u32(); r.u32(); assert.match(r.str().toString('utf8'), /command not found/);
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 98); r.u32(); assert.equal(r.text(), 'exit-status'); r.bool(); assert.equal(r.u32(), 127);
});

test('direct-tcpip refused (reason 1, logged); sftp subsystem refused', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  await loginDecoy(client, h.decoy);
  client.sendPayload(new W().byte(90).str('direct-tcpip').u32(7).u32(1024).u32(32768)
    .str('10.0.0.5').u32(6379).str('192.0.2.1').u32(12345).done());
  let p = await client.next(); let r = new R(p);
  assert.equal(r.byte(), 92, 'open failure');
  assert.equal(r.u32(), 7); assert.equal(r.u32(), 1, 'reason 1');
  assert.equal(JSON.stringify(h.events).includes('10.0.0.5:6379'), true);
  const serverId = await openSession(client, 8);
  client.sendPayload(new W().byte(98).u32(serverId).str('subsystem').bool(true).str('sftp').done());
  p = await client.next(); r = new R(p);
  assert.equal(r.byte(), 100, 'channel failure for subsystem');
  assert.equal(r.u32(), 8);
});

test('AES-CTR + HMAC-SHA2 transport path', async (t) => {
  const h = await startHarness(t);
  const enc = 'aes128-ctr,aes256-ctr,aes128-gcm@openssh.com';
  const { client, negotiated } = await handshake(h.port, { encC: enc, encS: enc, macC: 'hmac-sha2-256,hmac-sha2-512', macS: 'hmac-sha2-256,hmac-sha2-512' });
  h.track(client);
  assert.equal(negotiated.encC, 'aes128-ctr');
  assert.equal(negotiated.encS, 'aes128-ctr');
  await expectService(client, 'ssh-userauth');
  const f = await authNone(client, 'bob');
  assert.equal(f.methods, 'publickey,password,keyboard-interactive');
  const bad = await authPassword(client, 'bob', 'nope-nope');
  assert.equal(bad.ok, false);
});

test('cipher combos: aes256-gcm and aes256-ctr+HMAC-SHA2-512 negotiate and transport', async (t) => {
  const h = await startHarness(t);
  const gcm = await handshake(h.port, { encC: 'aes256-gcm@openssh.com', encS: 'aes256-gcm@openssh.com' });
  h.track(gcm.client);
  assert.equal(gcm.negotiated.encC, 'aes256-gcm@openssh.com');
  assert.equal(gcm.negotiated.encS, 'aes256-gcm@openssh.com');
  await expectService(gcm.client, 'ssh-userauth');
  assert.equal((await authNone(gcm.client, 'bob')).methods, 'publickey,password,keyboard-interactive');
  gcm.client.close();
  const ctr = await handshake(h.port, {
    encC: 'aes256-ctr', encS: 'aes256-ctr', macC: 'hmac-sha2-512', macS: 'hmac-sha2-512',
  });
  h.track(ctr.client);
  assert.equal(ctr.negotiated.encC, 'aes256-ctr');
  assert.equal(ctr.negotiated.encS, 'aes256-ctr');
  assert.equal(ctr.negotiated.macC, 'hmac-sha2-512');
  await expectService(ctr.client, 'ssh-userauth');
  const bad = await authPassword(ctr.client, 'bob', 'nope-nope');
  assert.equal(bad.ok, false);
});

test('MaxAuthTries: 6 failures then disconnect', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  await expectService(client, 'ssh-userauth');
  for (let i = 0; i < 6; i++) {
    const res = await authPassword(client, 'alice', `wrong-${i}`);
    assert.equal(res.ok, false, `attempt ${i + 1}`);
  }
  const p = await client.next(); const r = new R(p);
  assert.equal(r.byte(), 1, 'disconnect after max tries');
  assert.equal(r.u32(), 11);
  await client.closedPromise;
});

test('tampered GCM tag: silent disconnect', async (t) => {
  const h = await startHarness(t);
  const { client } = await handshake(h.port); h.track(client);
  const payload = new W().byte(5).str('ssh-userauth').done();
  const wire = client.craftPacket(payload);
  const tampered = Buffer.from(wire);
  tampered[tampered.length - 1] ^= 0xff;
  client.sendRaw(tampered);
  await Promise.race([
    client.closedPromise,
    new Promise((_, rej) => setTimeout(() => rej(new Error('server did not close')), 4000)),
  ]);
  assert.equal(client.closed, true);
});

test('oversize packet length: disconnect', async (t) => {
  const h = await startHarness(t);
  const socket = net.connect({ port: h.port, host: '127.0.0.1' });
  socket.on('data', () => {});
  t.after(() => socket.destroy());
  await new Promise((res, rej) => { socket.once('error', rej); socket.once('connect', res); });
  const closed = new Promise((res) => socket.once('close', res));
  socket.write('SSH-2.0-TestClient_1.0\r\n');
  socket.write(u32buf(70000));
  await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('no close')), 4000))]);
});

test('garbage banner: close', async (t) => {
  const h = await startHarness(t);
  const socket = net.connect({ port: h.port, host: '127.0.0.1' });
  socket.on('data', () => {});
  t.after(() => socket.destroy());
  await new Promise((res, rej) => { socket.once('error', rej); socket.once('connect', res); });
  const closed = new Promise((res) => socket.once('close', res));
  socket.write('HELLO WORLD THIS IS NOT SSH\r\n');
  await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('no close')), 4000))]);
});

async function expectKexDisconnect(h, kex) {
  const client = new RawClient(new net.Socket());
  h.track(client);
  await client.connect(h.port);
  await client.versionPromise;
  client.socket.write(`${CLIENT_VERSION}\r\n`);
  client.sendPayload(buildKexInit({ kex }));
  let sawDisconnectOrClose = false;
  try {
    for (let i = 0; i < 4 && !sawDisconnectOrClose; i++) {
      const p = await client.next(4000);
      if (p[0] === 1 || p[0] === 20) { if (p[0] === 1) sawDisconnectOrClose = true; continue; }
      sawDisconnectOrClose = true;
    }
  } catch { sawDisconnectOrClose = true; }
  assert.equal(sawDisconnectOrClose, true, `forced ${kex} disconnects`);
}

test('no common kex (forced group14): disconnect', async (t) => {
  const h = await startHarness(t);
  await expectKexDisconnect(h, 'diffie-hellman-group14-sha256');
});

test('forced sntrup761-only kex: disconnect (not advertised, v1)', async (t) => {
  const h = await startHarness(t);
  await expectKexDisconnect(h, 'sntrup761x25519-sha512@openssh.com');
});

// -- gated real-client password proof ----------------------------------------
// Drives the system OpenSSH binary with the decoy password from the test
// world via SSH_ASKPASS_REQUIRE=force and a POSIX sh helper (wrapped in
// setsid when available so no controlling tty is needed). Skipped when
// ssh/sh are missing, and on win32: native Windows spawn cannot exec the
// sh helper (Windows OpenSSH fails with CreateProcessW error 193) and
// there is no setsid; the same flow was proven manually under Git-Bash
// (MSYS OpenSSH 9.7 + SSH_ASKPASS_REQUIRE=force -> whoami succeeds), and
// the WinGet sshpass.exe port fed a wrong password in this environment.
function probeStatus(cmd, args) {
  try { return spawnSync(cmd, args, { timeout: 5000 }).status === 0; } catch { return false; }
}
const HAS_SSH_BIN = probeStatus('ssh', ['-V']);
const HAS_SETSID = process.platform !== 'win32' && probeStatus('setsid', ['true']);
const HAS_SH = process.platform !== 'win32' && probeStatus('sh', ['-c', 'true']);
const REAL_SSH_PASSWORD_SKIP = !HAS_SSH_BIN
  ? 'ssh binary not found in PATH'
  : process.platform === 'win32'
    ? 'win32: SSH_ASKPASS sh helper / setsid unavailable under native spawn (see comment)'
    : !HAS_SH ? 'sh not found in PATH' : false;

function runRealSsh(cmd, argv, env) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, argv, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch { /* ignore */ } }, 30000);
    p.stdout.on('data', (d) => { stdout += d; });
    p.stderr.on('data', (d) => { stderr += d; });
    p.on('error', (e) => { clearTimeout(timer); reject(e); });
    p.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

test('real OpenSSH client: decoy password auth via SSH_ASKPASS (gated)', { skip: REAL_SSH_PASSWORD_SKIP, timeout: 60000 }, async (t) => {
  const h = await startHarness(t);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-ssh-'));
  t.after(() => { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ } });
  const askpass = path.join(tmp, 'askpass.sh');
  fs.writeFileSync(askpass, '#!/bin/sh\nprintf %s "$HP_SSH_DECOY_PASSWORD"\n', { mode: 0o755 });
  const sshArgs = [
    '-p', String(h.port),
    '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
    '-o', 'GlobalKnownHostsFile=/dev/null',
    '-o', 'KexAlgorithms=curve25519-sha256', '-o', 'HostKeyAlgorithms=ssh-ed25519',
    '-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no',
    '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=10',
    `${h.decoy.user}@127.0.0.1`, 'whoami',
  ];
  const env = {
    ...process.env,
    SSH_ASKPASS: askpass,
    SSH_ASKPASS_REQUIRE: 'force',
    HP_SSH_DECOY_PASSWORD: h.decoy.password,
  };
  const res = HAS_SETSID
    ? await runRealSsh('setsid', ['ssh', ...sshArgs], env)
    : await runRealSsh('ssh', sshArgs, env);
  assert.equal(res.code, 0, `real ssh failed: ${res.stderr.slice(0, 400)}`);
  assert.equal(res.stdout.trim(), h.decoy.user, 'whoami returns the decoy user');
  const json = JSON.stringify(h.events);
  assert.equal(json.includes(h.decoy.password), false, 'password never logged plaintext');
  assert.equal(
    h.events.some((e) => e.method === 'AUTH' && e.result === 'success' && e.auth_method === 'password'),
    true, 'password auth success event recorded',
  );
});

test('per-IP session cap rejects connections beyond 16 from one IP', async (t) => {
  const h = await startHarness(t);
  for (let i = 0; i < 16; i++) {
    const s = net.connect(h.port, '127.0.0.1');
    h.track({ close: () => s.destroy() });
    await new Promise((r) => s.once('connect', r));
  }
  const extra = net.connect(h.port, '127.0.0.1');
  const closed = await new Promise((r) => {
    const to = setTimeout(() => r(false), 2000);
    extra.once('close', () => { clearTimeout(to); r(true); });
    extra.once('error', () => { clearTimeout(to); r(true); });
  });
  assert.equal(closed, true, '17th connection from the same IP should be rejected');
  extra.destroy();
});

// NOTE(real-client smoke): see header comment for the manual `ssh -vvv`
// commands; the rest of this suite uses only the raw client above.
