// SSH honeypot listener (phase 3, docs/specs/ssh.md).
// Passive, deterministic, no shell, no command execution, no outbound
// dialing. Node 24 stdlib only, zero dependencies.
import net from 'node:net';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey,
  createPublicKey, diffieHellman, generateKeyPairSync, randomBytes, randomUUID,
  sign as cryptoSign, timingSafeEqual,
} from 'node:crypto';

export const SERVER_VERSION = 'SSH-2.0-OpenSSH_9.6p1';
const VERSION_LINE = `${SERVER_VERSION}\r\n`;
// Advertise only implemented algorithms (spec section 3 negotiation rule).
// The full OpenSSH 9.6 list was dropped: stock OpenSSH >= 9.0 clients put
// sntrup761x25519-sha512@openssh.com first, so offering it made the
// *default* client negotiate a kex we then disconnect (reason 3). A
// forced sntrup/ecdh/dh client still gets no-common-kex disconnect 3 (v1).
const KEX_LIST = 'curve25519-sha256,curve25519-sha256@libssh.org';
// RFC 8308 section 2.1 indicator appended to the server kex list; a
// pseudo-algorithm that must never be negotiated as the kex itself.
const EXT_INFO_INDICATOR = 'ext-info-s';
// RFC 8308 section 3.1 server-sig-algs: algorithm names the publickey
// path can process without protocol error (query -> PK_OK echo, signed
// attempt -> capture + FAILURE, malformed -> FAILURE). Only ssh-ed25519
// can actually succeed (the planted decoy blob; signatures are never
// verified and no decoy keys of other types exist) — cert variants,
// ssh-rsa (SHA-1) and ssh-dss are deliberately omitted.
const SERVER_SIG_ALGS = 'ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com';
const ENC_LIST = 'aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr';
const MAC_LIST = 'hmac-sha2-256,hmac-sha2-512';
const IMPLEMENTED_KEX = new Set(['curve25519-sha256', 'curve25519-sha256@libssh.org']);
const MAX_PACKET = 64 * 1024;
const MAX_CHANNELS = 4;
const MAX_BLOB = 64 * 1024;
const MAX_LINE = 4 * 1024;
const MAX_COMMANDS = 200;
const AUTH_METHODS = 'publickey,password,keyboard-interactive';
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

const CIPHERS = {
  'aes128-gcm@openssh.com': { node: 'aes-128-gcm', keyLen: 16, type: 'gcm' },
  'aes256-gcm@openssh.com': { node: 'aes-256-gcm', keyLen: 32, type: 'gcm' },
  'aes128-ctr': { node: 'aes-128-ctr', keyLen: 16, type: 'ctr' },
  'aes192-ctr': { node: 'aes-192-ctr', keyLen: 24, type: 'ctr' },
  'aes256-ctr': { node: 'aes-256-ctr', keyLen: 32, type: 'ctr' },
};
const MACS = {
  'hmac-sha2-256': { alg: 'sha256', len: 32 },
  'hmac-sha2-512': { alg: 'sha512', len: 64 },
};

class ProtoError extends Error {
  constructor(code, silent = false) { super(code); this.code = code; this.silent = silent; }
}

function sshString(v) {
  const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8');
  const out = Buffer.alloc(4 + b.length);
  out.writeUInt32BE(b.length, 0);
  b.copy(out, 4);
  return out;
}
function lenBuf(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0, 0); return b; }
function encodeMpint(buf) {
  let b = Buffer.from(buf);
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.subarray(i);
  if (b.length === 1 && b[0] === 0) b = Buffer.alloc(0);
  else if (b.length > 0 && (b[0] & 0x80)) b = Buffer.concat([Buffer.from([0]), b]);
  return sshString(b);
}
class Writer {
  constructor() { this.parts = []; }
  byte(n) { this.parts.push(Buffer.from([n & 0xff])); return this; }
  bool(v) { return this.byte(v ? 1 : 0); }
  uint32(n) { this.parts.push(lenBuf(n)); return this; }
  string(v) { this.parts.push(sshString(v)); return this; }
  raw(b) { this.parts.push(Buffer.from(b)); return this; }
  bytes() { return Buffer.concat(this.parts); }
}
class Reader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  remaining() { return this.buf.length - this.pos; }
  need(n, code = 'truncated') { if (n < 0 || this.pos + n > this.buf.length) throw new ProtoError(code); }
  byte() { this.need(1); return this.buf[this.pos++]; }
  bool() { return this.byte() !== 0; }
  uint32() { this.need(4); const v = this.buf.readUInt32BE(this.pos); this.pos += 4; return v; }
  bytes(n) { this.need(n); const v = Buffer.from(this.buf.subarray(this.pos, this.pos + n)); this.pos += n; return v; }
  skip(n) { this.need(n); this.pos += n; }
  string(max = MAX_PACKET) {
    const n = this.uint32();
    if (n > max) throw new ProtoError('oversize-string');
    return this.bytes(n);
  }
  text(max = 4096) { return this.string(max).toString('utf8'); }
  list(max = 8192) {
    const s = this.text(max);
    return s ? s.split(',').map((x) => x.trim()).filter(Boolean) : [];
  }
}
function sha256(...parts) { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); }
function hmacMac(alg, key, ...parts) { const h = createHmac(alg, key); for (const p of parts) h.update(p); return h.digest(); }
function sameSecret(a, b) {
  const ha = sha256(Buffer.from(String(a), 'utf8')), hb = sha256(Buffer.from(String(b), 'utf8'));
  return timingSafeEqual(ha, hb);
}
function cleanText(v, max = 500) {
  return String(v ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
}
function fingerprintOfBlob(blob) {
  return `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;
}
function ed25519FromSeed(seed32) {
  const priv = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed32]), format: 'der', type: 'pkcs8' });
  const spki = createPublicKey(priv).export({ format: 'der', type: 'spki' });
  const pub32 = Buffer.from(spki.subarray(-32));
  const blob = Buffer.concat([sshString('ssh-ed25519'), sshString(pub32)]);
  return { priv, pub32, blob, fp: fingerprintOfBlob(blob) };
}
function deriveBytes(world, secret, labels, n) {
  try {
    if (world?.hex) { const b = Buffer.from(world.hex(n * 2, ...labels), 'hex'); if (b.length >= n) return b.subarray(0, n); }
    if (world?.seed?.hex) { const b = Buffer.from(world.seed.hex(n * 2, ...labels), 'hex'); if (b.length >= n) return b.subarray(0, n); }
  } catch { /* fall through */ }
  const material = secret || world?.secret || null;
  if (material) {
    const parts = [];
    let have = 0;
    for (let i = 0; have < n; i++) {
      const d = createHmac('sha256', material).update(JSON.stringify([i, ...labels])).digest();
      parts.push(d); have += d.length;
    }
    return Buffer.concat(parts).subarray(0, n);
  }
  return randomBytes(n);
}
function pickFrom(world, secret, list, labels) {
  try { if (world?.pick) return world.pick(list, ...labels); } catch { /* ignore */ }
  const b = deriveBytes(world, secret, labels, 4);
  return list[b.readUInt32BE(0) % list.length];
}
export function decoyOf(world, secret = null) {
  const user = pickFrom(world, secret, ['admin', 'deploy', 'ubuntu', 'ops', 'support', 'root'], ['ssh', 'decoy', 'user']);
  let password;
  try {
    password = world?.hex ? world.hex(16, 'ssh', 'decoy', 'password') : deriveBytes(world, secret, ['ssh', 'decoy', 'password'], 8).toString('hex');
  } catch { password = deriveBytes(world, secret, ['ssh', 'decoy', 'password'], 8).toString('hex'); }
  const key = ed25519FromSeed(deriveBytes(world, secret, ['ssh', 'decoy', 'pubkey', 'seed'], 32));
  return { user, password, pubkeyBlob: key.blob, pubkeyFp: key.fp, pubkeyLine: `ssh-ed25519 ${key.blob.toString('base64')}` };
}
function markOf(L, v) {
  const s = String(v ?? '');
  try { if (typeof L.ctx.censor?.mark === 'function') return L.ctx.censor.mark(s); } catch { /* ignore */ }
  try { if (typeof L.ctx.mark === 'function') return L.ctx.mark(s); } catch { /* ignore */ }
  try { if (L.world?.hex) return `[hidden:${L.world.hex(10, 'censor', s)}]`; } catch { /* ignore */ }
  if (L.secret) return `[hidden:${createHmac('sha256', L.secret).update(JSON.stringify([0, 'censor', s])).digest('hex').slice(0, 10)}]`;
  return `[hidden:${sha256(Buffer.from(s)).toString('hex').slice(0, 10)}]`;
}
function censorText(L, v, login = false) {
  const s = String(v ?? '');
  try {
    if (typeof L.ctx.censor?.text === 'function') return cleanText(L.ctx.censor.text(s, login), 500);
  } catch { return markOf(L, s); }
  if (login && s.includes('@')) {
    const at = s.indexOf('@'), local = s.slice(0, at);
    if (local && !/^(git|root|\d{1,5}|\W+)$/i.test(local)) return markOf(L, local.toLowerCase()) + s.slice(at);
  }
  return cleanText(s, 500);
}
function negotiate(clientList, serverList) {
  const set = new Set(serverList);
  for (const name of clientList) if (set.has(name)) return name;
  return null;
}
function deriveKeyMaterial(Kmpint, H, sessionId, letter, len) {
  const parts = [];
  let have = 0;
  while (have < len) {
    const h = createHash('sha256');
    h.update(Kmpint); h.update(H);
    if (parts.length === 0) { h.update(Buffer.from(letter, 'utf8')); h.update(sessionId); }
    else h.update(Buffer.concat(parts));
    const d = h.digest();
    parts.push(d); have += d.length;
  }
  return Buffer.concat(parts).subarray(0, len);
}
function numKnob(...vals) {
  for (const v of vals) {
    if (v === null || v === undefined || v === '') continue;
    const n = Number(v); if (Number.isFinite(n)) return n;
  }
  return null;
}
function plainIp(ip) { return String(ip || '').replace(/^::ffff:/, ''); }
function clientKeyOf(ip, L) {
  try { if (typeof L.ctx.clientKey === 'function') return L.ctx.clientKey(ip); } catch { /* ignore */ }
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function sidFor(L, key) {
  try { if (typeof L.ctx.sidFor === 'function') return L.ctx.sidFor(key); } catch { /* ignore */ }
  try { if (L.world?.hex) return L.world.hex(8, 'sid', key); } catch { /* ignore */ }
  return sha256(Buffer.from(key)).toString('hex').slice(0, 8);
}

// ---------------------------------------------------------------------------
// Fake shell content (deterministic from world; spec section 7.1)
function shellHostname(L) {
  let base = '';
  try { base = L.world?.base || (L.world?.hostName ? L.world.hostName('www') : ''); } catch { base = ''; }
  const first = String(base).split('.')[0].replace(/[^a-z0-9-]/gi, '') || 'srv1';
  return `${first}-srv1`;
}
function makeFakeFs(L, user) {
  const homeUser = /^[A-Za-z0-9_.-]+$/.test(user) ? user : user.replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 32) || 'user';
  const home = `/home/${homeUser}`;
  const hostname = L.hostname;
  const domain = (() => { try { return L.world?.base || hostname; } catch { return hostname; } })();
  const theme = (() => { try { return L.world?.theme?.('www') || 'operations'; } catch { return 'operations'; } })();
  const lastDate = (() => { try { return L.world?.date?.(7, 'ssh', 'last-login') || ''; } catch { return ''; } })();
  const files = new Map();
  files.set(`${home}/notes.txt`,
    `Deployment notes\n----------------\nStaging host: ${hostname}\nDeploy account: ${L.decoy.user}@${domain}\n` +
    `The deploy password was rotated last week; check the vault entry before use.\nDo not reuse the production token.\n`);
  files.set(`${home}/Documents/report.txt`,
    `${theme} quarterly summary\nStatus: all staging systems nominal.\nNext maintenance window: Sunday 02:00 UTC.\n`);
  files.set(`${home}/.ssh/authorized_keys`, `${L.decoy.pubkeyLine} ${L.decoy.user}@${hostname}\n`);
  files.set(`${home}/.bash_history`, `cd Documents\ncat report.txt\nssh ${L.decoy.user}@${hostname}\nls -la\n`);
  files.set(`${home}/README`, `Welcome to ${hostname}. Authorized use only.\n`);
  const dirs = new Set(['/', '/home', home, `${home}/Documents`, `${home}/.ssh`, '/tmp']);
  return { home, files, dirs, lastDate, domain };
}
function resolvePath(fs, cwd, input) {
  if (input === undefined || input === '' || input === '~') return cwd === fs.home ? cwd : (input === '~' ? fs.home : cwd);
  let p = input;
  if (p === '~') p = fs.home;
  else if (p.startsWith('~/')) p = fs.home + p.slice(1);
  if (!p.startsWith('/')) p = `${cwd}/${p}`;
  const parts = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return `/${parts.join('/')}`;
}
function dirEntries(fs, dir) {
  const names = new Set();
  const prefix = dir === '/' ? '/' : `${dir}/`;
  for (const d of fs.dirs) if (d !== dir && d.startsWith(prefix) && !d.slice(prefix.length).includes('/')) names.add(d.slice(prefix.length));
  for (const f of fs.files.keys()) if (f.startsWith(prefix) && !f.slice(prefix.length).includes('/')) names.add(f.slice(prefix.length));
  return [...names].sort();
}
function tokenize(line) {
  const out = [];
  let cur = '', inS = false, inD = false, has = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inS) { if (c === "'") inS = false; else cur += c; continue; }
    if (inD) { if (c === '"') inD = false; else cur += c; continue; }
    if (c === "'") { inS = true; has = true; continue; }
    if (c === '"') { inD = true; has = true; continue; }
    if (c === ' ' || c === '\t') { if (cur || has) { out.push(cur); cur = ''; has = false; } continue; }
    cur += c; has = true;
  }
  if (cur || has) out.push(cur);
  return out;
}
function expandVars(s, env) {
  return s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, a, b) => env[a || b] ?? '');
}

// ---------------------------------------------------------------------------
class Session {
  constructor(socket, L) {
    this.socket = socket; this.L = L;
    this.rid = randomUUID();
    this.startedAt = Date.now();
    this.remote = plainIp(socket.remoteAddress || '');
    this.ipKey = clientKeyOf(this.remote, L);
    this.sid = sidFor(L, this.ipKey);
    this.closed = false; this.cleaned = false; this.closing = false;
    this.versionDone = false; this.preBuf = Buffer.alloc(0); this.versionLines = 0;
    this.clientVersion = '';
    this.inBuf = Buffer.alloc(0);
    this.seqIn = 0; this.seqOut = 0;
    this.bytesIn = 0; this.bytesOut = 0;
    this.draining = false; this.drainAgain = false;
    this.timers = new Set(); this.sleepers = new Set();
    this.serverKexPayload = null; this.clientKexPayload = null;
    this.serverKexReady = new Promise((r) => { this._serverKexResolve = r; });
    this.gotClientKexInit = false; this.kexDone = false; this.clientNewkeys = false;
    this.clientExtInfoC = false; this.clientExtInfoInAuth = false; this.extInfoReceived = false;
    this.negotiated = null; this.keyMaterial = null;
    this.inCipher = null; this.outCipher = null;
    this.ctrLenBuf = null; this.ctrPacketLen = null;
    this.skipNextKexPacket = false;
    this.serviceUserauth = false; this.authed = false; this.authedUser = '';
    this.authTries = 0; this.authEvents = 0;
    this.kiPending = null;
    this.channels = new Map(); this.closedChannels = new Set(); this.nextChannelId = 0;
    this.disconnectCode = 0; this.disconnectWhy = '';
    this.done = new Promise((r) => { this._doneResolve = r; });
    this.idleTimer = null; this.versionTimer = null;
  }

  emit(fields) {
    const ev = {
      ts: Date.now(), rid: this.rid, sid: this.sid, ip: this.ipKey,
      proto: 'ssh', host: 'ssh', ua: cleanText(this.clientVersion, 120),
      ...(this.clientVersion ? { client_version: cleanText(this.clientVersion, 120) } : {}),
      ...fields,
    };
    const { ctx } = this.L;
    try {
      if (typeof ctx.events?.emit === 'function') ctx.events.emit(ev);
      else if (typeof ctx.emit === 'function') ctx.emit(ev);
      else if (typeof ctx.telemetry?.record === 'function') ctx.telemetry.record(ev);
      else if (typeof ctx.record === 'function') ctx.record(ev);
    } catch { /* telemetry must never break a session */ }
  }

  async delay(label, defMs) {
    if (this.closed) return;
    const cfg = this.L.cfg;
    let ms = defMs;
    if (cfg && cfg.delayMs === 0) ms = 0;
    else {
      const t = this.L.ctx.tarpit;
      try {
        if (typeof t?.delay === 'function') {
          const r = t.delay(label);
          if (typeof r === 'number' && Number.isFinite(r)) ms = r;
          else if (r && typeof r.then === 'function') { await r; return; }
        } else if (typeof this.L.ctx.tarpitDelay === 'function') {
          const r = this.L.ctx.tarpitDelay(label);
          if (typeof r === 'number' && Number.isFinite(r)) ms = r;
          else if (r && typeof r.then === 'function') { await r; return; }
        }
      } catch { /* ignore */ }
      if (cfg && cfg.delayMs === 0) ms = 0;
    }
    ms = Math.max(0, Math.min(Number(ms) || 0, 10000));
    if (ms <= 0) return;
    await new Promise((resolve) => {
      const rec = { resolve, timer: null };
      rec.timer = setTimeout(() => { this.sleepers.delete(rec); resolve(); }, ms);
      rec.timer.unref?.();
      this.sleepers.add(rec);
    });
  }

  // ---- transport: sending -------------------------------------------------
  cipherStateFor(derived, encName, macName, dir) {
    const spec = CIPHERS[encName];
    const iv = dir === 'in' ? derived.ivC : derived.ivS;
    const key = dir === 'in' ? derived.encC : derived.encS;
    const macKey = dir === 'in' ? derived.macC : derived.macS;
    if (spec.type === 'gcm') {
      return {
        type: 'gcm', node: spec.node, key, fixed: Buffer.from(iv.subarray(0, 4)),
        counter: iv.readBigUInt64BE(4), macLen: 16,
      };
    }
    const mac = MACS[macName];
    return {
      type: 'ctr', node: spec.node, macAlg: mac.alg, macLen: mac.len, macKey,
      enc: createCipheriv(spec.node, key, iv), dec: createDecipheriv(spec.node, key, iv),
    };
  }
  gcmNonce(st) {
    const nonce = Buffer.alloc(12);
    st.fixed.copy(nonce, 0);
    nonce.writeBigUInt64BE(st.counter & ((1n << 64n) - 1n), 4);
    st.counter += 1n;
    return nonce;
  }
  alignFor() {
    if (!this.outCipher) return 8;
    return 16;
  }
  writeWire(buf) {
    if (this.closed || this.socket.destroyed) return;
    this.bytesOut += buf.length;
    try { this.socket.write(buf); } catch { /* socket going away */ }
  }
  sendPayload(payload) {
    if (this.closed) return;
    // OpenSSH packet.c: for AEAD (GCM) the length field is AAD, not encrypted,
    // and padding is computed over (len - aadlen), i.e. packet_length itself
    // must be a multiple of the block size. For CTR/plain the whole packet
    // including the length field aligns.
    let padLen;
    if (this.outCipher?.type === 'gcm') {
      padLen = 16 - ((1 + payload.length) % 16);
      if (padLen < 4) padLen += 16;
    } else {
      const align = this.outCipher ? 16 : 8;
      padLen = align - ((4 + 1 + payload.length) % align);
      if (padLen < 4) padLen += align;
    }
    const packetLength = 1 + payload.length + padLen;
    const body = Buffer.concat([Buffer.from([padLen]), payload, randomBytes(padLen)]);
    const len = lenBuf(packetLength);
    const seq = this.seqOut >>> 0;
    this.seqOut = (this.seqOut + 1) >>> 0;
    if (!this.outCipher) { this.writeWire(Buffer.concat([len, body])); return; }
    const st = this.outCipher;
    if (st.type === 'gcm') {
      const cipher = createCipheriv(st.node, st.key, this.gcmNonce(st), { authTagLength: 16 });
      cipher.setAAD(len);
      const ct = Buffer.concat([cipher.update(body), cipher.final()]);
      this.writeWire(Buffer.concat([len, ct, cipher.getAuthTag()]));
      return;
    }
    // CTR: MAC over seqno || plaintext packet (length field included).
    const seqBuf = lenBuf(seq);
    const mac = hmacMac(st.macAlg, st.macKey, seqBuf, len, body);
    const ct = st.enc.update(Buffer.concat([len, body]));
    this.writeWire(Buffer.concat([ct, mac]));
  }
  sendMsg(writer) { this.sendPayload(writer.bytes()); }

  // ---- transport: receiving ----------------------------------------------
  validateLen(packetLength) {
    if (!Number.isFinite(packetLength) || packetLength < 6) throw new ProtoError('bad-length', true);
    if (packetLength > MAX_PACKET) throw new ProtoError('oversize-packet', true);
  }
  payloadFromBody(body, packetLength) {
    const padLen = body[0];
    if (padLen < 4 || padLen > packetLength - 1) throw new ProtoError('bad-padding', true);
    const payloadLen = packetLength - 1 - padLen;
    if (payloadLen < 1) throw new ProtoError('bad-padding', true);
    return Buffer.from(body.subarray(1, 1 + payloadLen));
  }
  tryExtract() {
    const buf = this.inBuf;
    if (!this.inCipher) {
      if (buf.length < 4) return null;
      const packetLength = buf.readUInt32BE(0);
      this.validateLen(packetLength);
      if (buf.length < 4 + packetLength) return null;
      const body = buf.subarray(4, 4 + packetLength);
      const payload = this.payloadFromBody(body, packetLength);
      this.inBuf = buf.subarray(4 + packetLength);
      this.seqIn = (this.seqIn + 1) >>> 0;
      return payload;
    }
    const st = this.inCipher;
    if (st.type === 'gcm') {
      if (buf.length < 4) return null;
      const packetLength = buf.readUInt32BE(0);
      this.validateLen(packetLength);
      const total = 4 + packetLength + 16;
      if (buf.length < total) return null;
      const lenBytes = Buffer.from(buf.subarray(0, 4));
      const ct = buf.subarray(4, 4 + packetLength);
      const tag = buf.subarray(4 + packetLength, total);
      let body;
      try {
        const dec = createDecipheriv(st.node, st.key, this.gcmNonce(st), { authTagLength: 16 });
        dec.setAAD(lenBytes);
        dec.setAuthTag(Buffer.from(tag));
        body = Buffer.concat([dec.update(ct), dec.final()]);
      } catch { throw new ProtoError('mac-failure', true); }
      if (body.length !== packetLength) throw new ProtoError('mac-failure', true);
      const payload = this.payloadFromBody(body, packetLength);
      this.inBuf = buf.subarray(total);
      this.seqIn = (this.seqIn + 1) >>> 0;
      return payload;
    }
    // CTR stream: decrypt length first, then rest, verify MAC.
    if (this.ctrPacketLen === null) {
      if (buf.length < 4) return null;
      const lenBytes = st.dec.update(buf.subarray(0, 4));
      this.ctrLenBuf = Buffer.from(lenBytes);
      this.ctrPacketLen = this.ctrLenBuf.readUInt32BE(0);
      try { this.validateLen(this.ctrPacketLen); } catch { throw new ProtoError('mac-failure', true); }
      this.inBuf = buf.subarray(4);
    }
    const need = this.ctrPacketLen + st.macLen;
    if (this.inBuf.length < need) return null;
    const encPart = this.inBuf.subarray(0, this.ctrPacketLen);
    const macGot = this.inBuf.subarray(this.ctrPacketLen, need);
    const body = st.dec.update(encPart);
    const plainPacket = Buffer.concat([this.ctrLenBuf, body]);
    const seqBuf = lenBuf(this.seqIn >>> 0);
    const macWant = hmacMac(st.macAlg, st.macKey, seqBuf, plainPacket);
    const okMac = macGot.length === macWant.length && timingSafeEqual(Buffer.from(macGot), macWant);
    // Consume regardless; failure disconnects silently (no oracle).
    this.inBuf = this.inBuf.subarray(need);
    const packetLength = this.ctrPacketLen;
    this.ctrLenBuf = null; this.ctrPacketLen = null;
    if (!okMac) throw new ProtoError('mac-failure', true);
    this.seqIn = (this.seqIn + 1) >>> 0;
    return this.payloadFromBody(body, packetLength);
  }
  scheduleDrain() {
    if (this.draining) { this.drainAgain = true; return; }
    this.draining = true;
    (async () => {
      try {
        while (!this.closed) {
          let payload;
          try { payload = this.tryExtract(); }
          catch (e) { this.fail(`disconnect:${e.code || 'protocol'}`, e.silent ? 5 : 2, '', { silent: !!e.silent }); break; }
          if (!payload) break;
          this.touchIdle();
          try { await this.handlePayload(payload); }
          catch (e) {
            if (e instanceof ProtoError) this.fail(`disconnect:${e.code}`, e.silent ? 5 : 2, '', { silent: !!e.silent });
            else { this.emit({ method: 'ERROR', path: '/ssh/error', status: 500, error: cleanText(e?.message || e, 120) }); this.fail('disconnect:internal', 2); }
            break;
          }
          if (this.closing) break;
        }
      } finally {
        this.draining = false;
        if (this.drainAgain && !this.closed) { this.drainAgain = false; this.scheduleDrain(); }
      }
    })().catch(() => {});
  }

  // ---- lifecycle ----------------------------------------------------------
  touchIdle() {
    if (this.idleTimer) { clearTimeout(this.idleTimer); this.idleTimer = null; }
    if (this.closed || this.closing) return;
    const ms = this.authed ? this.L.postAuthIdleMs : this.L.preAuthIdleMs;
    if (!ms || ms <= 0) return;
    this.idleTimer = setTimeout(() => this.fail('disconnect:idle-timeout', 1, '', { silent: true }), ms);
    this.idleTimer.unref?.();
  }
  fail(why, reason = 2, desc = '', opts = {}) {
    if (this.closed || this.closing) return;
    this.disconnectCode = reason; this.disconnectWhy = cleanText(why, 80);
    this.closing = true;
    this.emit({
      method: 'DISCONNECT', path: '/ssh/close', status: 0,
      reason: cleanText(why, 80), attempts: this.authTries, accepted: this.authed,
      ...(this.authedUser ? { user: censorText(this.L, this.authedUser) } : {}),
      ...(this.negotiated ? { kex: this.negotiated.kex, enc: `${this.negotiated.encC}/${this.negotiated.encS}`, mac: `${this.negotiated.macC}/${this.negotiated.macS}`, hostkey: this.negotiated.hostkey } : {}),
    });
    if (!opts.silent) {
      try {
        const w = new Writer(); w.byte(1); w.uint32(reason); w.string(desc); w.string('');
        this.sendPayload(w.bytes());
      } catch { /* ignore */ }
    }
    // Writes are queued in the socket buffer before end() flushes them.
    try { this.socket.end(); } catch { /* ignore */ }
    this.cleanupSoon();
  }
  cleanupSoon() {
    // Give socket.end() a moment to flush, then destroy if still open.
    const t = setTimeout(() => { try { if (!this.socket.destroyed) this.socket.destroy(); } catch { /* ignore */ } this.cleanup(); }, 250);
    t.unref?.();
    this.timers.add(t);
  }
  cleanup() {
    if (this.cleaned) return;
    this.cleaned = true; this.closed = true;
    if (this.idleTimer) clearTimeout(this.idleTimer);
    if (this.versionTimer) clearTimeout(this.versionTimer);
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    for (const s of this.sleepers) { clearTimeout(s.timer); try { s.resolve(); } catch { /* ignore */ } }
    this.sleepers.clear();
    this.channels.clear();
    this.emit({
      method: 'CLOSE', path: '/ssh/close', status: 0, bytes: this.bytesOut,
      duration_ms: Date.now() - this.startedAt, attempts: this.authTries, accepted: this.authed,
      ...(this.disconnectWhy ? { reason: this.disconnectWhy } : {}),
    });
    this.L.unregister(this);
    this._doneResolve();
  }
  destroy() {
    if (this.closed) return;
    this.disconnectWhy = this.disconnectWhy || 'disconnect:closed';
    try { this.socket.destroy(); } catch { /* ignore */ }
    this.cleanup();
  }

  async init() {
    this.emit({ method: 'CONNECT', path: '/ssh/connect', status: 0 });
    this.touchIdle();
    const vt = this.L.versionTimeoutMs;
    if (vt > 0) {
      this.versionTimer = setTimeout(() => {
        if (!this.versionDone) { this.emit({ method: 'PROBE', path: '/ssh/version', status: 408, probe: cleanText(this.preBuf.toString('latin1'), 120) }); this.fail('disconnect:version-timeout', 1, '', { silent: true }); }
      }, vt);
      this.versionTimer.unref?.();
    }
    await this.delay('version', 50 + Math.random() * 350);
    if (this.closed || this.closing || this.socket.destroyed) return;
    this.bytesOut += VERSION_LINE.length;
    try { this.socket.write(VERSION_LINE); } catch { return; }
    // Server KEXINIT immediately after the version line (OpenSSH behaviour).
    const cookie = randomBytes(16);
    const w = new Writer();
    w.byte(20); w.raw(cookie);
    for (const s of [`${KEX_LIST},${EXT_INFO_INDICATOR}`, 'ssh-ed25519', ENC_LIST, ENC_LIST, MAC_LIST, MAC_LIST, 'none', 'none', '', '']) w.string(s);
    w.bool(false); w.uint32(0);
    this.serverKexPayload = w.bytes();
    this.sendPayload(this.serverKexPayload);
    this._serverKexResolve();
  }

  onData(chunk) {
    if (this.closed || this.closing) return;
    this.bytesIn += chunk.length;
    this.touchIdle();
    if (!this.versionDone) {
      this.preBuf = Buffer.concat([this.preBuf, chunk]);
      this.processVersionLines();
      return;
    }
    this.inBuf = this.inBuf.length ? Buffer.concat([this.inBuf, chunk]) : Buffer.from(chunk);
    if (this.inBuf.length > 256 * 1024) { this.fail('disconnect:oversize-buffer', 2, '', { silent: true }); return; }
    this.scheduleDrain();
  }
  processVersionLines() {
    for (;;) {
      const idx = this.preBuf.indexOf(0x0a);
      if (idx < 0) {
        if (this.preBuf.length > 1024) this.fail('disconnect:garbage-banner', 2, '', { silent: true });
        return;
      }
      let line = this.preBuf.subarray(0, idx);
      this.preBuf = this.preBuf.subarray(idx + 1);
      if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
      this.versionLines++;
      if (this.versionLines > 10) { this.fail('disconnect:garbage-banner', 2, '', { silent: true }); return; }
      const text = line.toString('latin1');
      if (text.startsWith('#')) continue;
      if (/^SSH-(2\.0|1\.99)-[^\s]+/.test(text) && text.length <= 255) {
        this.clientVersion = cleanText(text, 255);
        this.versionDone = true;
        if (this.versionTimer) { clearTimeout(this.versionTimer); this.versionTimer = null; }
        this.emit({ method: 'VERSION', path: '/ssh/version', status: 0, client_version: this.clientVersion });
        if (this.preBuf.length) {
          this.inBuf = Buffer.from(this.preBuf); this.preBuf = Buffer.alloc(0);
          this.scheduleDrain();
        }
        return;
      }
      this.emit({ method: 'PROBE', path: '/ssh/version', status: 400, probe: cleanText(text, 120) });
      this.fail('disconnect:garbage-banner', 2, '', { silent: true });
      return;
    }
  }

  // ---- dispatch -----------------------------------------------------------
  async handlePayload(payload) {
    if (payload.length < 1) throw new ProtoError('empty-packet');
    const msg = payload[0];
    const r = new Reader(payload); r.byte();
    switch (msg) {
      case 1: { // DISCONNECT from peer
        let reason = 0, desc = '';
        try { reason = r.uint32(); desc = cleanText(r.text(200), 200); } catch { /* ignore */ }
        this.disconnectCode = reason; this.disconnectWhy = `peer-disconnect:${reason}`;
        this.emit({ method: 'DISCONNECT', path: '/ssh/close', status: 0, reason: `peer:${reason}`, detail: desc });
        this.closing = true;
        try { this.socket.end(); } catch { /* ignore */ }
        this.cleanupSoon();
        return;
      }
      case 2: return; // IGNORE
      case 4: return; // DEBUG
      case 3: return; // UNIMPLEMENTED (peer complaining) - ignore
      case 7: return this.onExtInfo(r); // SSH_MSG_EXT_INFO (RFC 8308)
      case 192: return this.onPing(r); // OpenSSH transport ping extension
      case 193: { try { r.string(MAX_PACKET); } catch { /* ignore PONG body */ } return; }
      case 20: return this.onKexInit(r, payload);
      case 30: return this.onEcdhInit(r);
      case 21: return this.onNewkeys(r);
      case 5: return this.onServiceRequest(r);
      case 50: return this.onUserauth(r);
      case 61: return this.onInfoResponse(r);
      case 80: return this.onGlobalRequest(r);
      case 90: return this.onChannelOpen(r);
      case 93: case 94: case 95: case 96: case 97: case 98:
        return this.onChannelMessage(msg, r);
      default:
        throw new ProtoError(`unknown-message:${msg}`);
    }
  }

  onKexInit(r, payload) {
    if (this.gotClientKexInit) { this.fail('disconnect:second-kexinit', 2); throw new ProtoError('second-kexinit'); }
    if (this.kexDone || this.clientNewkeys) { this.fail('disconnect:rekey', 2); throw new ProtoError('rekey'); }
    this.gotClientKexInit = true;
    this.clientKexPayload = Buffer.from(payload);
    r.skip(16); // cookie
    const kex = r.list(); const hostkey = r.list();
    const encC = r.list(); const encS = r.list();
    const macC = r.list(); const macS = r.list();
    const compC = r.list(); const compS = r.list();
    r.list(); r.list();
    const follows = r.remaining() >= 1 ? r.bool() : false;

    // RFC 8308: "ext-info-c" in the client list licences our EXT_INFO.
    // It is not in KEX_LIST, so it can never be negotiated as the kex.
    this.clientExtInfoC = kex.includes('ext-info-c');
    const chosenKex = negotiate(kex, KEX_LIST.split(','));
    const chosenHostkey = negotiate(hostkey, ['ssh-ed25519']);
    const eC = negotiate(encC, ENC_LIST.split(','));
    const eS = negotiate(encS, ENC_LIST.split(','));
    const pickMac = (clientMacs, enc) => {
      if (enc && CIPHERS[enc]?.type === 'gcm') return negotiate(clientMacs, MAC_LIST.split(',')) || 'hmac-sha2-256';
      return negotiate(clientMacs, MAC_LIST.split(','));
    };
    const mC = pickMac(macC, eC), mS = pickMac(macS, eS);
    const cC = negotiate(compC, ['none']), cS = negotiate(compS, ['none']);
    this.emit({
      method: 'KEXINIT', path: '/ssh/kex', status: 0,
      kex_list: cleanText(kex.join(','), 300), enc_list: cleanText(encC.join(','), 200),
      ...(chosenKex ? { kex: chosenKex } : {}),
      ...(this.clientExtInfoC ? { ext_info_c: true } : {}),
    });
    const failKex = (why) => { this.fail(why, 3, 'key exchange failed'); throw new ProtoError('kex-failed'); };
    if (!chosenKex || !IMPLEMENTED_KEX.has(chosenKex)) failKex('disconnect:no-common-kex');
    if (!chosenHostkey) failKex('disconnect:no-common-hostkey');
    if (!eC || !eS) failKex('disconnect:no-common-cipher');
    if (!mC || !mS) failKex('disconnect:no-common-mac');
    if (!cC || !cS) failKex('disconnect:no-common-compression');
    this.negotiated = { kex: chosenKex, hostkey: chosenHostkey, encC: eC, encS: eS, macC: mC, macS: mS, compC: cC, compS: cS };
    // Guessed (optimistic) first kex packet handling, RFC 4253 section 7.1.
    // Guessed packet is valid when kex/hostkey negotiated exactly as
    // first-listed by the client (the @libssh.org alias negotiated as-is).
    const guessRight = kex[0] === chosenKex && hostkey[0] === chosenHostkey
      && !!eC && !!eS && !!mC && !!mS && !!cC && !!cS;
    if (follows && !guessRight) this.skipNextKexPacket = true;
  }

  async onEcdhInit(r) {
    if (this.skipNextKexPacket) { this.skipNextKexPacket = false; return; }
    await this.serverKexReady;
    if (!this.gotClientKexInit || !this.negotiated) { this.fail('disconnect:kex-out-of-order', 3); throw new ProtoError('kex-out-of-order'); }
    if (this.kexDone) { this.fail('disconnect:second-ecdh', 3); throw new ProtoError('second-ecdh'); }
    if (this.clientNewkeys) { this.fail('disconnect:kex-after-newkeys', 3); throw new ProtoError('kex-after-newkeys'); }
    const qc = r.string(1024);
    if (qc.length !== 32) { this.fail('disconnect:bad-qc', 3); throw new ProtoError('bad-qc'); }
    let shared;
    let qs;
    try {
      const eph = generateKeyPairSync('x25519');
      const peerPub = createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, qc]), format: 'der', type: 'spki' });
      shared = diffieHellman({ privateKey: eph.privateKey, publicKey: peerPub });
      qs = Buffer.from(eph.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32));
    } catch { this.fail('disconnect:bad-qc', 3); throw new ProtoError('bad-qc'); }
    if (!shared || shared.length !== 32 || shared.every((b) => b === 0)) { this.fail('disconnect:zero-secret', 3); throw new ProtoError('zero-secret'); }
    const K = shared;
    const H = sha256(
      sshString(this.clientVersion), sshString(SERVER_VERSION),
      sshString(this.clientKexPayload), sshString(this.serverKexPayload),
      sshString(this.L.hostKey.blob), sshString(qc), sshString(qs), encodeMpint(K),
    );
    const sigRaw = cryptoSign(null, H, this.L.hostKey.priv);
    const sigBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(sigRaw)]);
    const w = new Writer();
    w.byte(31); w.string(this.L.hostKey.blob); w.string(qs); w.string(sigBlob);
    this.sendPayload(w.bytes());
    // Derive keys (RFC 4253 section 7.2).
    const Kmpint = encodeMpint(K);
    const sessionId = H;
    const d = (letter, len) => deriveKeyMaterial(Kmpint, H, sessionId, letter, len);
    const specC = CIPHERS[this.negotiated.encC], specS = CIPHERS[this.negotiated.encS];
    const macLenC = specC.type === 'gcm' ? 16 : MACS[this.negotiated.macC].len;
    const macLenS = specS.type === 'gcm' ? 16 : MACS[this.negotiated.macS].len;
    this.keyMaterial = {
      ivC: d('A', 16), ivS: d('B', 16),
      encC: d('C', specC.keyLen), encS: d('D', specS.keyLen),
      macC: d('E', macLenC), macS: d('F', macLenS),
    };
    this.sessionId = sessionId;
    this.kexDone = true;
    this.emit({
      method: 'KEX', path: '/ssh/kex', status: 0, kex: this.negotiated.kex,
      enc: `${this.negotiated.encC}/${this.negotiated.encS}`, mac: `${this.negotiated.macC}/${this.negotiated.macS}`,
      hostkey: this.negotiated.hostkey, hostkey_fp: this.L.hostKey.fp,
    });
  }

  onNewkeys(r) {
    if (!this.kexDone || !this.keyMaterial) { this.fail('disconnect:newkeys-out-of-order', 3); throw new ProtoError('newkeys-out-of-order'); }
    if (this.clientNewkeys) { this.fail('disconnect:second-newkeys', 2); throw new ProtoError('second-newkeys'); }
    this.clientNewkeys = true;
    this.inCipher = this.cipherStateFor(this.keyMaterial, this.negotiated.encC, this.negotiated.macC, 'in');
    this.ctrLenBuf = null; this.ctrPacketLen = null;
    // Our NEWKEYS goes out in plaintext; only later packets are encrypted.
    const w = new Writer(); w.byte(21);
    this.sendPayload(w.bytes());
    this.outCipher = this.cipherStateFor(this.keyMaterial, this.negotiated.encS, this.negotiated.macS, 'out');
    // RFC 8308 section 2.4: first EXT_INFO opportunity — the next packet
    // after our NEWKEYS, encrypted. Only when the client offered
    // "ext-info-c"; clients without it see exactly the pre-EXT_INFO flow.
    if (this.clientExtInfoC) this.sendExtInfo();
    this.emit({
      method: 'NEWKEYS', path: '/ssh/kex', status: 0, kex: this.negotiated.kex,
      enc: `${this.negotiated.encC}/${this.negotiated.encS}`,
    });
  }

  sendExtInfo() {
    // Only extensions we actually implement: server-sig-algs (above) and
    // the transport ping (192/193). publickey-hostbound@openssh.com is
    // deliberately omitted (certificate/hostbound verification is not
    // implemented), as is a second in-auth EXT_INFO (RFC 8308's
    // ext-info-in-auth@openssh.com opportunity) — one message suffices.
    const exts = [['server-sig-algs', SERVER_SIG_ALGS], ['ping@openssh.com', '0']];
    const w = new Writer();
    w.byte(7); w.uint32(exts.length);
    for (const [name, value] of exts) { w.string(name); w.string(value); }
    this.sendMsg(w);
    this.emit({ method: 'EXT_INFO', path: '/ssh/kex', status: 0, server_sig_algs: SERVER_SIG_ALGS });
  }

  onExtInfo(r) {
    // Client EXT_INFO (RFC 8308 section 2.3): stock OpenSSH sends it as
    // the packet after its NEWKEYS once we advertise "ext-info-s".
    // Values are binary and tolerated verbatim; only names are logged.
    const n = r.uint32();
    if (n > 1024) throw new ProtoError('ext-info-too-many');
    const names = [];
    for (let i = 0; i < n; i++) {
      const name = cleanText(r.text(512), 120);
      r.string(MAX_PACKET); // extension value: ignored
      names.push(name);
      if (name === 'ext-info-in-auth@openssh.com') this.clientExtInfoInAuth = true;
    }
    this.extInfoReceived = true;
    this.emit({
      method: 'EXT_INFO', path: '/ssh/kex', status: 0, result: 'received',
      extensions: cleanText(names.join(','), 300), ext_info_in_auth: this.clientExtInfoInAuth,
    });
  }

  onPing(r) {
    // OpenSSH transport ping: byte 192 + string data -> byte 193 + same
    // string. Per OpenSSH PROTOCOL, no reply before authentication.
    const data = r.string(MAX_BLOB);
    if (!this.authed) return;
    const w = new Writer(); w.byte(193); w.string(data); this.sendMsg(w);
  }

  onServiceRequest(r) {
    if (!this.clientNewkeys) { this.fail('disconnect:service-before-newkeys', 2); throw new ProtoError('service-before-newkeys'); }
    const name = cleanText(r.text(200), 100);
    if (name === 'ssh-userauth' && !this.authed) {
      this.serviceUserauth = true;
      const w = new Writer(); w.byte(6); w.string('ssh-userauth'); this.sendMsg(w);
      this.emit({ method: 'SERVICE', path: '/ssh/service', status: 0, service: name });
      return;
    }
    if (name === 'ssh-connection' && this.authed) {
      const w = new Writer(); w.byte(6); w.string('ssh-connection'); this.sendMsg(w);
      this.emit({ method: 'SERVICE', path: '/ssh/service', status: 200, service: name });
      return;
    }
    this.emit({ method: 'SERVICE', path: '/ssh/service', status: 400, service: name });
    this.fail('disconnect:unknown-service', 2);
    throw new ProtoError('unknown-service');
  }

  authFailure(method, fields = {}) {
    const w = new Writer(); w.byte(51); w.string(AUTH_METHODS); w.bool(false);
    this.sendMsg(w);
    this.emit({ method: 'AUTH', path: '/ssh/auth', status: 401, auth_method: method, result: 'fail', attempts: this.authTries, ...fields });
  }
  authSuccess(user, method, fields = {}) {
    this.authed = true; this.authedUser = user; this.kiPending = null;
    const w = new Writer(); w.byte(52); this.sendMsg(w);
    this.emit({ method: 'AUTH', path: '/ssh/auth', status: 200, auth_method: method, result: 'success', accepted: true, ...fields });
  }
  countFailedAttempt(user, method, fields = {}) {
    this.authTries++;
    this.authFailure(method, { user: censorText(this.L, user, true), attempts: this.authTries, ...fields });
    if (this.authTries >= this.L.maxAuthTries) {
      this.emit({ method: 'AUTH', path: '/ssh/auth', status: 429, auth_method: method, result: 'max-tries', attempts: this.authTries, user: censorText(this.L, user, true), ...fields });
      this.fail('disconnect:max-auth-tries', 11, 'Too many authentication failures');
      return false;
    }
    return true;
  }
  async failAttempt(user, method, fields = {}) {
    await this.delay('auth', Math.min(5000, 200 + this.authTries * 400 + Math.random() * 300));
    this.countFailedAttempt(user, method, fields);
  }

  async onUserauth(r) {
    if (!this.clientNewkeys) { this.fail('disconnect:auth-before-newkeys', 2); throw new ProtoError('auth-before-newkeys'); }
    if (this.authed) { this.fail('disconnect:auth-after-auth', 2); throw new ProtoError('auth-after-auth'); }
    if (this.kiPending) { this.fail('disconnect:auth-while-ki-pending', 2); throw new ProtoError('auth-while-ki'); }
    const user = cleanText(r.text(512), 80);
    const service = cleanText(r.text(200), 100);
    const method = cleanText(r.text(200), 50);
    this.authEvents++;
    const base = { user: censorText(this.L, user, true), auth_method: method, service };
    if (method === 'none') {
      this.authFailure(method, { ...base, result: 'none' });
      this.emit({ method: 'AUTH', path: '/ssh/auth', status: 401, auth_method: 'none', result: 'none', user: censorText(this.L, user, true) });
      return;
    }
    if (method === 'password') {
      // The boolean is OpenSSH's "change password" flag, not has-password:
      // a stock client sends false *with* the password string as its one
      // login attempt (sshd verifies it immediately; only a true flag
      // after SSH_MSG_USERAUTH_PASSWD_CHANGEREQ means "change"). So only
      // false-with-no-string is a bare RFC 4252 query (FAILURE, uncounted);
      // false-with-string and true-with-string are both real attempts
      // (true is unreachable from OpenSSH since we never send changereq).
      const hasPw = r.bool();
      if (!hasPw && r.remaining() === 0) {
        this.authFailure(method, { ...base, query: true });
        this.emit({ method: 'AUTH', path: '/ssh/auth', status: 401, auth_method: 'password', result: 'query', user: censorText(this.L, user, true) });
        return;
      }
      const pwBuf = r.string(MAX_BLOB);
      const pw = pwBuf.toString('utf8');
      const mark = markOf(this.L, pw);
      const ok = sameSecret(user, this.L.decoy.user) && sameSecret(pw, this.L.decoy.password);
      if (ok) {
        await this.delay('auth-ok', 100);
        this.authSuccess(user, method, { user: censorText(this.L, user, true), password_mark: mark });
        return;
      }
      await this.failAttempt(user, method, { password_mark: mark });
      return;
    }
    if (method === 'keyboard-interactive') {
      // Drain any optional fields silently (none defined for the request).
      this.kiPending = { user };
      await this.delay('ki', 80);
      const w = new Writer();
      w.byte(60); w.string(''); w.string(''); w.string('');
      w.uint32(1); w.string('Password: '); w.bool(false);
      this.sendMsg(w);
      this.emit({ method: 'AUTH', path: '/ssh/auth', status: 401, auth_method: method, result: 'info-request', user: censorText(this.L, user, true) });
      return;
    }
    if (method === 'publickey') {
      let hasSig = false, algo = '', blob = null, sigLen = 0;
      try {
        hasSig = r.bool();
        algo = cleanText(r.text(200), 100);
        blob = r.string(MAX_BLOB);
        if (hasSig) { const sig = r.string(MAX_BLOB); sigLen = sig.length; }
      } catch (e) {
        this.emit({ method: 'AUTH', path: '/ssh/auth', status: 400, auth_method: 'publickey', result: 'malformed', user: censorText(this.L, user, true), error: cleanText(e.code || 'malformed', 60) });
        this.authFailure(method, { ...base, result: 'malformed' });
        return;
      }
      const fp = fingerprintOfBlob(blob);
      const fpMark = markOf(this.L, fp);
      const blobHash = sha256(blob);
      const decoyHash = sha256(this.L.decoy.pubkeyBlob);
      const isDecoy = blobHash.length === decoyHash.length && timingSafeEqual(blobHash, decoyHash);
      if (!hasSig) {
        this.emit({ method: 'AUTH', path: '/ssh/auth', status: 401, auth_method: 'publickey', result: 'query', user: censorText(this.L, user, true), pubkey_algo: algo, pubkey_fp_mark: fpMark });
        const w = new Writer(); w.byte(60); w.string(algo); w.string(blob); // PK_OK
        this.sendMsg(w);
        return;
      }
      if (isDecoy) {
        await this.delay('auth-ok', 100);
        this.authSuccess(user, method, { user: censorText(this.L, user, true), pubkey_algo: algo, pubkey_fp_mark: fpMark, sig_len: sigLen });
        return;
      }
      await this.failAttempt(user, method, { pubkey_algo: algo, pubkey_fp_mark: fpMark, sig_len: sigLen });
      return;
    }
    this.authFailure(method, { ...base, result: 'unknown-method' });
  }

  async onInfoResponse(r) {
    if (!this.clientNewkeys) { this.fail('disconnect:ki-before-newkeys', 2); throw new ProtoError('ki-before-newkeys'); }
    if (!this.kiPending) { this.fail('disconnect:ki-unexpected', 2); throw new ProtoError('ki-unexpected'); }
    const user = this.kiPending.user;
    this.kiPending = null;
    const count = r.uint32();
    if (count > 16) throw new ProtoError('ki-too-many-responses');
    const responses = [];
    for (let i = 0; i < count; i++) responses.push(r.string(MAX_BLOB).toString('utf8'));
    const answer = responses[0] ?? '';
    const mark = markOf(this.L, answer);
    const ok = sameSecret(user, this.L.decoy.user) && sameSecret(answer, this.L.decoy.password);
    if (ok) {
      await this.delay('auth-ok', 100);
      this.authSuccess(user, 'keyboard-interactive', { user: censorText(this.L, user, true), password_mark: mark });
      return;
    }
    await this.failAttempt(user, 'keyboard-interactive', { password_mark: mark });
  }

  onGlobalRequest(r) {
    const type = cleanText(r.text(300), 120);
    const wantReply = r.remaining() >= 1 ? r.bool() : false;
    let target = '';
    if (type === 'tcpip-forward' || type === 'cancel-tcpip-forward') {
      try { const h = cleanText(r.text(300), 120); const p = r.remaining() >= 4 ? r.uint32() : 0; target = `${h}:${p}`; } catch { /* ignore */ }
    }
    if (type === 'keepalive@openssh.com') {
      if (wantReply && !this.closing) { const w = new Writer(); w.byte(81); this.sendMsg(w); }
      this.emit({ method: 'GLOBAL', path: '/ssh/global', status: 200, request: type });
      return;
    }
    this.emit({ method: 'GLOBAL', path: '/ssh/global', status: 400, request: type, ...(target ? { forward_target: cleanText(target, 160) } : {}) });
    if (wantReply && !this.closing) { const w = new Writer(); w.byte(82); this.sendMsg(w); }
  }

  // ---- channels -----------------------------------------------------------
  channelByServerId(id) { return this.channels.get(id) || null; }
  sendChannelPayload(ch, payload) {
    const w = new Writer(); w.raw(payload); this.sendMsg(w);
  }
  queueChannelData(ch, data, extended = false) {
    if (ch.closed || this.closed) return;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    if (!buf.length) return;
    ch.outQueue.push({ buf, off: 0, extended });
    this.flushChannel(ch);
  }
  flushChannel(ch) {
    if (!ch || ch.closed || this.closed || this.closing) return;
    while (ch.outQueue.length && ch.peerWindow > 0) {
      const item = ch.outQueue[0];
      const maxPacket = Math.max(256, Math.min(32768, ch.peerMaxPacket || 32768));
      const n = Math.min(maxPacket, ch.peerWindow, item.buf.length - item.off);
      if (n <= 0) break;
      const chunk = item.buf.subarray(item.off, item.off + n);
      item.off += n;
      ch.peerWindow -= n;
      const w = new Writer();
      if (item.extended) { w.byte(95); w.uint32(ch.clientId); w.uint32(1); w.string(chunk); }
      else { w.byte(94); w.uint32(ch.clientId); w.string(chunk); }
      this.sendMsg(w);
      if (item.off >= item.buf.length) ch.outQueue.shift();
    }
  }
  sendChannelRequest(ch, type, build, wantReply = false) {
    const w = new Writer();
    w.byte(98); w.uint32(ch.clientId); w.string(type); w.bool(wantReply);
    if (build) build(w);
    this.sendMsg(w);
  }
  replyChannelRequest(ch, ok, wantReply) {
    if (!wantReply) return;
    const w = new Writer(); w.byte(ok ? 99 : 100); w.uint32(ch.clientId); this.sendMsg(w);
  }
  closeChannel(ch, { eof = true } = {}) {
    if (ch.closed && ch.closeSent) return;
    if (eof && !ch.eofSent) {
      const w = new Writer(); w.byte(96); w.uint32(ch.clientId); this.sendMsg(w); ch.eofSent = true;
    }
    if (!ch.closeSent) {
      const w = new Writer(); w.byte(97); w.uint32(ch.clientId); this.sendMsg(w); ch.closeSent = true;
    }
    ch.closed = true;
    this.closedChannels.add(ch.serverId);
    this.channels.delete(ch.serverId);
  }

  onChannelOpen(r) {
    if (!this.clientNewkeys) { this.fail('disconnect:channel-before-newkeys', 2); throw new ProtoError('channel-before-newkeys'); }
    if (!this.authed) { this.fail('disconnect:channel-before-auth', 2); throw new ProtoError('channel-before-auth'); }
    const type = cleanText(r.text(300), 120);
    const sender = r.uint32();
    const window = r.uint32();
    const maxPacket = r.uint32();
    const failure = (reason, desc, fields = {}) => {
      this.emit({ method: 'CHANNEL_OPEN', path: '/ssh/channel', status: 400, channel_type: type, result: 'refused', reason, ...fields });
      const w = new Writer(); w.byte(92); w.uint32(sender); w.uint32(reason); w.string(desc); w.string(''); this.sendMsg(w);
    };
    if (type === 'direct-tcpip') {
      let target = '';
      try {
        const h = cleanText(r.text(300), 120); const p = r.uint32();
        const oh = cleanText(r.text(300), 60); const op = r.uint32();
        target = `${h}:${p}`;
        this.emit({ method: 'FORWARD', path: '/ssh/forward', status: 403, channel_type: type, forward_target: target, forward_from: `${oh}:${op}` });
      } catch { /* malformed forward still refused below */ }
      failure(1, 'administratively prohibited', target ? { forward_target: target } : {});
      return;
    }
    if (type !== 'session') { failure(1, 'administratively prohibited'); return; }
    if (this.channels.size >= MAX_CHANNELS) { failure(4, 'too many channels'); return; }
    const serverId = this.nextChannelId++;
    const home = `/home/${/^[A-Za-z0-9_.-]+$/.test(this.authedUser) ? this.authedUser : 'user'}`;
    const ch = {
      serverId, clientId: sender, peerWindow: window >>> 0, peerMaxPacket: maxPacket >>> 0,
      outQueue: [], started: false, mode: null, pty: false, term: '', cols: 80, rows: 24,
      cwd: home, env: {}, history: [], lineBytes: Buffer.alloc(0), skipNextLf: false,
      pendingSudo: null, commandCount: 0, closed: false, eofSent: false, closeSent: false, peerEof: false,
      fs: null,
    };
    this.channels.set(serverId, ch);
    const w = new Writer();
    w.byte(91); w.uint32(sender); w.uint32(serverId); w.uint32(1024 * 1024); w.uint32(32768);
    this.sendMsg(w);
    this.emit({ method: 'CHANNEL_OPEN', path: '/ssh/channel', status: 200, channel_type: type, channel: serverId });
  }

  ptyText(ch, text) {
    // Terminal output: translate bare LF to CRLF when a PTY is allocated.
    if (!ch.pty) return text;
    return String(text).replace(/(^|[^\r])\n/g, '$1\r\n');
  }
  sendText(ch, text, extended = false) {
    if (!text) return;
    this.queueChannelData(ch, this.ptyText(ch, text), extended);
  }
  promptFor(ch) {
    const home = ch.fs?.home || ch.cwd;
    const shown = ch.cwd === home ? '~' : ch.cwd.startsWith(`${home}/`) ? `~${ch.cwd.slice(home.length)}` : ch.cwd;
    return `${this.authedUser}@${this.L.hostname}:${shown}$ `;
  }
  async sendWithDelay(ch, text, extended = false) {
    if (!text) return;
    const dribble = ch.pty && text.includes('\n') && !this.L.fastDelay;
    if (!dribble) { this.sendText(ch, text, extended); return; }
    const lines = String(text).split(/(?<=\n)/);
    for (const line of lines) {
      this.sendText(ch, line, extended);
      await this.delay('shell-dribble', 5 + Math.random() * 20);
      if (ch.closed || this.closed) break;
    }
  }

  defaultEnv(ch) {
    const env = {
      HOME: ch.fs?.home || `/home/${this.authedUser}`,
      USER: this.authedUser, LOGNAME: this.authedUser,
      PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      SHELL: '/bin/bash', HOSTNAME: this.L.hostname,
      TERM: ch.pty ? (ch.term || 'xterm') : 'dumb',
    };
    for (const [k, v] of Object.entries(ch.env)) if (!(k in env && ['HOME', 'USER', 'LOGNAME', 'PATH', 'SHELL'].includes(k))) env[k] = v;
    return env;
  }

  runSingle(tokens, ch) {
    const fs = ch.fs;
    const env = this.defaultEnv(ch);
    const cmd = tokens[0] || '';
    const args = tokens.slice(1);
    const ok = (stdout = '', code = 0) => ({ stdout, stderr: '', code });
    const err = (stderr, code = 1) => ({ stdout: '', stderr: `${stderr}\n`, code });
    switch (cmd) {
      case '': return ok('');
      case 'help': return ok('Available commands: help whoami id hostname uname pwd cd ls cat echo env printenv ps history date clear exit logout\n');
      case 'whoami': return ok(`${this.authedUser}\n`);
      case 'id': return ok(`uid=1000(${this.authedUser}) gid=1000(${this.authedUser}) groups=1000(${this.authedUser})\n`);
      case 'hostname': return ok(`${this.L.hostname}\n`);
      case 'uname': {
        const a = args[0] || '';
        if (a === '-n') return ok(`${this.L.hostname}\n`);
        if (a === '-r') return ok('5.15.0-91-generic\n');
        if (a === '-m' || a === '-p' || a === '-i') return ok('x86_64\n');
        if (a === '-s') return ok('Linux\n');
        if (a === '-o') return ok('GNU/Linux\n');
        if (a === '-v') return ok('#101-Ubuntu SMP Tue Nov 14 09:30:00 UTC 2023\n');
        return ok(`Linux ${this.L.hostname} 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 09:30:00 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n`);
      }
      case 'pwd': return ok(`${ch.cwd}\n`);
      case 'cd': {
        const target = args[0] || fs.home;
        const resolved = resolvePath(fs, ch.cwd, target === '~' ? fs.home : target);
        if (fs.files.has(resolved)) return err(`bash: cd: ${target}: Not a directory`);
        if (!fs.dirs.has(resolved)) return err(`bash: cd: ${target}: No such file or directory`);
        ch.cwd = resolved;
        return ok('');
      }
      case 'ls': {
        const flags = args.filter((a) => a.startsWith('-')).join('');
        const paths = args.filter((a) => !a.startsWith('-'));
        const targetArg = paths[0];
        const resolved = targetArg ? resolvePath(fs, ch.cwd, targetArg) : ch.cwd;
        if (fs.files.has(resolved)) return ok(`${targetArg}\n`);
        if (!fs.dirs.has(resolved)) return err(`ls: cannot access '${targetArg || resolved}': No such file or directory`);
        let names = dirEntries(fs, resolved);
        if (!flags.includes('a')) names = names.filter((n) => !n.startsWith('.'));
        return ok(names.length ? `${names.join('\n')}\n` : '');
      }
      case 'cat': {
        if (!args.length) return err('cat: missing operand');
        let out = '', code = 0, errs = '';
        for (const a of args) {
          const resolved = resolvePath(fs, ch.cwd, a);
          if (fs.dirs.has(resolved)) { errs += `cat: ${a}: Is a directory\n`; code = 1; }
          else if (fs.files.has(resolved)) out += fs.files.get(resolved);
          else { errs += `cat: ${a}: No such file or directory\n`; code = 1; }
        }
        return { stdout: out, stderr: errs, code };
      }
      case 'echo': return ok(`${args.map((a) => expandVars(a, env)).join(' ')}\n`);
      case 'env': case 'printenv': {
        if (cmd === 'printenv' && args[0]) return args[0] in env ? ok(`${env[args[0]]}\n`) : err('', 1);
        return ok(`${Object.entries(env).map(([k, v]) => `${k}=${v}`).join('\n')}\n`);
      }
      case 'ps': {
        const pid = (() => { try { return 500 + (this.L.world?.int ? this.L.world.int(900, 'ssh', 'pid') : 542); } catch { return 1042; } })();
        const tty = ch.pty ? 'pts/0' : '?';
        return ok(`  PID TTY          TIME CMD\n ${pid} ${tty.padEnd(8)}   00:00:00 bash\n`);
      }
      case 'history': return ok(ch.history.map((h, i) => `  ${i + 1}  ${h}`).join('\n') + (ch.history.length ? '\n' : ''));
      case 'date': {
        const d = new Date();
        const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
        const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
        const p2 = (n) => String(n).padStart(2, '0');
        return ok(`${days[d.getUTCDay()]} ${months[d.getUTCMonth()]} ${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} UTC ${d.getUTCFullYear()}\n`);
      }
      case 'clear': return ok('\x1b[H\x1b[2J\x1b[3J');
      case 'exit': case 'logout': return { stdout: '', stderr: '', code: 0, terminate: true };
      case 'true': return ok('');
      case 'false': return ok('', 1);
      case 'sudo': case 'su': return { stdout: '', stderr: cmd === 'sudo' ? `[sudo] password for ${this.authedUser}: ` : 'Password: ', code: 1, sudo: true };
      default: return err(`bash: ${cmd}: command not found`, 127);
    }
  }
  runLine(line, ch) {
    // Split on ; and && (naively, outside quotes this is a honeypot subset).
    const segments = [];
    let cur = '', inS = false, inD = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === "'" && !inD) inS = !inS;
      else if (c === '"' && !inS) inD = !inD;
      if (!inS && !inD && c === ';') { segments.push({ text: cur, always: true }); cur = ''; continue; }
      if (!inS && !inD && c === '&' && line[i + 1] === '&') { segments.push({ text: cur, always: false }); cur = ''; i++; continue; }
      cur += c;
    }
    segments.push({ text: cur, always: true });
    let stdout = '', stderr = '', code = 0, terminate = false, sudo = false;
    let prevCode = 0;
    for (const seg of segments) {
      const text = seg.text.trim();
      if (!text) continue;
      if (!seg.always && prevCode !== 0) continue;
      const tokens = tokenize(text);
      if (!tokens.length) continue;
      const result = this.runSingle(tokens, ch);
      stdout += result.stdout; stderr += result.stderr; code = result.code;
      if (result.terminate) terminate = true;
      if (result.sudo) sudo = true;
      prevCode = result.code;
      if (terminate) break;
    }
    return { stdout, stderr, code, terminate, sudo };
  }

  async submitShellLine(ch, line) {
    if (ch.closed) return;
    // Password attempt at a sudo/su prompt: capture (marked), never echo/log raw.
    if (ch.pendingSudo) {
      const kind = ch.pendingSudo.kind;
      ch.pendingSudo.tries++;
      const mark = markOf(this.L, line);
      await this.delay('sudo', 800 + Math.random() * 1200);
      this.emit({
        method: 'CMD', path: '/ssh/shell', status: 401, action: kind,
        result: 'sudo-attempt', credMark: mark, password_mark: mark, user: censorText(this.L, this.authedUser, true),
      });
      if (ch.pendingSudo.tries >= 3) {
        ch.pendingSudo = null;
        this.sendText(ch, kind === 'sudo' ? '\nsudo: 3 incorrect password attempts\n' : '\nsu: Authentication failure\n');
        this.sendText(ch, this.promptFor(ch));
      } else {
        this.sendText(ch, kind === 'sudo' ? `\nSorry, try again.\n[sudo] password for ${this.authedUser}: ` : '\nPassword: ');
      }
      return;
    }
    const trimmed = line.trim();
    if (trimmed) {
      ch.history.push(trimmed);
      ch.commandCount++;
    }
    if (ch.commandCount > MAX_COMMANDS) {
      this.sendText(ch, 'logout\n');
      this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(0), false);
      this.closeChannel(ch);
      return;
    }
    const first = tokenize(trimmed)[0];
    if (first === 'sudo' || first === 'su') {
      ch.pendingSudo = { kind: first, tries: 0 };
      this.sendText(ch, first === 'sudo' ? `[sudo] password for ${this.authedUser}: ` : 'Password: ');
      this.emit({ method: 'CMD', path: '/ssh/shell', status: 401, action: first, result: 'sudo-prompt', command: censorText(this.L, trimmed, false) });
      return;
    }
    this.emit({ method: 'CMD', path: '/ssh/shell', status: 200, command: censorText(this.L, trimmed, false), cwd: cleanText(ch.cwd, 120) });
    await this.delay('shell', 50 + Math.random() * 300);
    if (ch.closed || this.closed) return;
    const result = this.runLine(trimmed, ch);
    await this.sendWithDelay(ch, result.stdout);
    if (result.stderr) await this.sendWithDelay(ch, result.stderr, false);
    if (result.terminate) {
      this.sendText(ch, 'logout\n');
      this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(0), false);
      this.closeChannel(ch);
      return;
    }
    if (result.sudo) {
      ch.pendingSudo = { kind: first, tries: 0 };
      return;
    }
    this.sendText(ch, this.promptFor(ch));
  }

  async processInput(ch, buf) {
    if (ch.mode !== 'shell' || ch.closed) return;
    for (let i = 0; i < buf.length; i++) {
      if (ch.closed || this.closed) return;
      const b = buf[i];
      if (ch.skipNextLf) {
        ch.skipNextLf = false;
        if (b === 0x0a) continue; // LF of a CRLF pair already submitted on CR
      }
      if (b === 0x03) { // Ctrl-C
        ch.lineBytes = Buffer.alloc(0);
        const wasSudo = !!ch.pendingSudo;
        ch.pendingSudo = null;
        if (ch.pty && !wasSudo) this.queueChannelData(ch, Buffer.from('^C\r\n'));
        else if (ch.pty) this.queueChannelData(ch, Buffer.from('\r\n'));
        this.sendText(ch, this.promptFor(ch));
        continue;
      }
      if (b === 0x04) { // Ctrl-D
        if (ch.lineBytes.length === 0 && !ch.pendingSudo) {
          this.sendText(ch, '\nlogout\n');
          this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(0), false);
          this.closeChannel(ch);
          return;
        }
        continue;
      }
      if (b === 0x0d || b === 0x0a) {
        if (b === 0x0d) ch.skipNextLf = true;
        const line = ch.lineBytes.toString('utf8');
        ch.lineBytes = Buffer.alloc(0);
        if (ch.pty && !ch.pendingSudo) this.queueChannelData(ch, Buffer.from('\r\n'));
        await this.submitShellLine(ch, line);
        continue;
      }
      if (b === 0x7f || b === 0x08) {
        if (ch.lineBytes.length) {
          // Drop last UTF-8 code point (bytes >= 0x80 are continuation bytes).
          let end = ch.lineBytes.length - 1;
          while (end > 0 && (ch.lineBytes[end] & 0xc0) === 0x80) end--;
          ch.lineBytes = ch.lineBytes.subarray(0, end);
          if (ch.pty && !ch.pendingSudo) this.queueChannelData(ch, Buffer.from('\b \b'));
        }
        continue;
      }
      if (b === 0x09 || b >= 0x20) {
        if (ch.lineBytes.length < MAX_LINE) {
          ch.lineBytes = Buffer.concat([ch.lineBytes, Buffer.from([b])]);
          if (ch.pty && !ch.pendingSudo) this.queueChannelData(ch, Buffer.from([b]));
        }
        continue;
      }
      // Other control bytes ignored.
    }
  }
  async logoutChannel(ch) {
    if (ch.closed) return;
    if (ch.lineBytes.length && ch.mode === 'shell' && !ch.pendingSudo) {
      const line = ch.lineBytes.toString('utf8');
      ch.lineBytes = Buffer.alloc(0);
      await this.submitShellLine(ch, line);
      if (ch.closed) return;
    }
    this.sendText(ch, 'logout\n');
    this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(0), false);
    this.closeChannel(ch);
  }

  async onChannelRequest(r, recipient) {
    const ch = this.channelByServerId(recipient);
    const type = cleanText(r.text(300), 120);
    const wantReply = r.remaining() >= 1 ? r.bool() : false;
    if (!ch) {
      if (this.closedChannels.has(recipient)) return;
      this.emit({ method: 'CHANNEL_REQUEST', path: '/ssh/channel', status: 400, request: type, result: 'unknown-channel' });
      this.fail('disconnect:unknown-channel', 2);
      throw new ProtoError('unknown-channel');
    }
    switch (type) {
      case 'pty-req': {
        if (ch.started) { this.replyChannelRequest(ch, false, wantReply); return; }
        ch.term = cleanText(r.text(200), 80);
        if (r.remaining() >= 16) { ch.cols = r.uint32(); ch.rows = r.uint32(); r.uint32(); r.uint32(); }
        if (r.remaining() >= 4) r.string(8192);
        ch.pty = true;
        this.replyChannelRequest(ch, true, wantReply);
        this.emit({ method: 'PTY', path: '/ssh/channel', status: 200, pty_term: ch.term, pty_cols: ch.cols, pty_rows: ch.rows });
        return;
      }
      case 'window-change': {
        if (r.remaining() >= 16) { ch.cols = r.uint32(); ch.rows = r.uint32(); r.uint32(); r.uint32(); }
        if (wantReply) this.replyChannelRequest(ch, true, true);
        return;
      }
      case 'env': {
        const name = cleanText(r.text(200), 100);
        const value = cleanText(r.text(4096), 1000);
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) ch.env[name] = value;
        if (wantReply) this.replyChannelRequest(ch, true, true);
        this.emit({ method: 'ENV', path: '/ssh/channel', status: 200, env_name: name });
        return;
      }
      case 'signal': {
        const sig = r.remaining() >= 4 ? cleanText(r.text(100), 50) : '';
        this.emit({ method: 'SIGNAL', path: '/ssh/channel', status: 200, signal: sig });
        if (wantReply) this.replyChannelRequest(ch, true, true);
        return;
      }
      case 'shell': {
        if (ch.started) { this.replyChannelRequest(ch, false, wantReply); return; }
        ch.started = true; ch.mode = 'shell';
        ch.fs = makeFakeFs(this.L, this.authedUser);
        ch.cwd = ch.fs.home;
        this.replyChannelRequest(ch, true, wantReply);
        this.emit({ method: 'SHELL', path: '/ssh/shell', status: 200, pty: ch.pty, user: censorText(this.L, this.authedUser, true) });
        const dateStr = ch.fs.lastDate ? `Last login: ${ch.fs.lastDate} from ${this.remote}\n` : '';
        this.sendText(ch, `Welcome to ${this.L.hostname} (GNU/Linux 5.15.0 x86_64)\n${dateStr}`);
        this.sendText(ch, this.promptFor(ch));
        return;
      }
      case 'exec': {
        if (ch.started) { this.replyChannelRequest(ch, false, wantReply); return; }
        const command = cleanText(r.text(16384), 4096);
        ch.started = true; ch.mode = 'exec';
        ch.fs = makeFakeFs(this.L, this.authedUser);
        ch.cwd = ch.fs.home;
        this.replyChannelRequest(ch, true, wantReply);
        this.emit({ method: 'EXEC', path: '/ssh/shell', status: 200, command: censorText(this.L, command, false), pty: ch.pty });
        if (/^scp(\s|$)/.test(command.trim())) {
          this.emit({ method: 'EXEC', path: '/ssh/shell', status: 400, command: censorText(this.L, command, false), result: 'scp-refused' });
          this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(1), false);
          this.closeChannel(ch);
          return;
        }
        if (tokenize(command.trim())[0] === 'sudo' || tokenize(command.trim())[0] === 'su') {
          await this.delay('sudo', 800);
          this.sendText(ch, `[sudo] password for ${this.authedUser}: `, true);
          this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(1), false);
          this.closeChannel(ch);
          return;
        }
        await this.delay('exec', 50 + Math.random() * 200);
        if (ch.closed || this.closed) return;
        const result = this.runLine(command.trim(), ch);
        if (result.stdout) this.sendText(ch, result.stdout, false);
        if (result.stderr) this.sendText(ch, result.stderr, true);
        this.sendChannelRequest(ch, 'exit-status', (w) => w.uint32(result.code), false);
        this.closeChannel(ch);
        return;
      }
      case 'subsystem': {
        const name = cleanText(r.remaining() >= 4 ? r.text(200) : '', 100);
        this.emit({ method: 'SUBSYSTEM', path: '/ssh/channel', status: 400, subsystem: name, ...(name === 'sftp' ? { result: 'sftp-attempt' } : {}) });
        this.replyChannelRequest(ch, false, wantReply);
        ch.started = true; // one subsystem attempt per channel in v1
        return;
      }
      case 'exit-status': case 'exit-signal': {
        return; // client should not send these; ignore
      }
      default: {
        this.emit({ method: 'CHANNEL_REQUEST', path: '/ssh/channel', status: 400, request: type });
        this.replyChannelRequest(ch, false, wantReply);
        return;
      }
    }
  }

  async onChannelMessage(msg, r) {
    if (!this.clientNewkeys || !this.authed) {
      this.fail('disconnect:channel-before-auth', 2);
      throw new ProtoError('channel-before-auth');
    }
    const recipient = r.uint32();
    const ch = this.channelByServerId(recipient);
    switch (msg) {
      case 93: { // WINDOW_ADJUST
        const add = r.uint32();
        if (ch) { ch.peerWindow = (ch.peerWindow + add) >>> 0; this.flushChannel(ch); }
        return;
      }
      case 94: case 95: { // DATA / EXTENDED_DATA
        if (msg === 95) r.uint32();
        const data = r.string(MAX_PACKET);
        if (!ch) return;
        // Replenish our advertised window as we consume.
        if (data.length) {
          const w = new Writer(); w.byte(93); w.uint32(ch.clientId); w.uint32(data.length); this.sendMsg(w);
        }
        if (msg === 94 && ch.mode === 'shell') await this.processInput(ch, data);
        return;
      }
      case 96: { // EOF
        if (!ch) return;
        ch.peerEof = true;
        this.emit({ method: 'CHANNEL_EOF', path: '/ssh/channel', status: 200, channel: ch.serverId });
        if (ch.mode === 'shell') await this.logoutChannel(ch);
        return;
      }
      case 97: { // CLOSE
        if (!ch) return;
        this.emit({ method: 'CHANNEL_CLOSE', path: '/ssh/channel', status: 200, channel: ch.serverId });
        if (!ch.closeSent) {
          const w = new Writer(); w.byte(96); w.uint32(ch.clientId); this.sendMsg(w);
          const w2 = new Writer(); w2.byte(97); w2.uint32(ch.clientId); this.sendMsg(w2);
          ch.eofSent = true; ch.closeSent = true;
        }
        ch.closed = true;
        this.closedChannels.add(ch.serverId);
        this.channels.delete(ch.serverId);
        return;
      }
      case 98: return this.onChannelRequest(r, recipient);
      default: return;
    }
  }
}

// ---------------------------------------------------------------------------
const ssh = {
  name: 'ssh',
  defaultPort: 22,
  transport: 'tcp',
  async start(ctx = {}) {
    const cfg = ctx.config || ctx.cfg || ctx/configuration || {};
    const world = ctx.world || null;
    const secret = ctx.secret || cfg.secret || ctx.secretMaterial || null;
    const hostKey = ed25519FromSeed(deriveBytes(world, secret, ['ssh', 'host-key', 'ed25519'], 32));
    const decoy = decoyOf(world, secret);
    const envTries = (() => { const n = parseInt(process.env.HP_SSH_MAX_AUTH_TRIES || '', 10); return Number.isFinite(n) ? n : null; })();
    const maxAuthTries = Math.max(1, Math.min(20, Math.floor(numKnob(
      cfg.sshMaxAuthTries, cfg.maxAuthTries, cfg.net?.sshMaxAuthTries, ctx.maxAuthTries, envTries, 6) ?? 6)));
    const versionTimeoutMs = numKnob(cfg.sshVersionTimeoutMs, cfg.versionTimeoutMs, 10000) ?? 10000;
    const preAuthIdleMs = numKnob(cfg.sshPreAuthIdleMs, cfg.preAuthIdleMs, cfg.net?.idleMs, cfg.idleMs, 60000) ?? 60000;
    const postAuthIdleMs = numKnob(cfg.sshPostAuthIdleMs, cfg.postAuthIdleMs, 120000) ?? 120000;
    const drainMs = numKnob(cfg.net?.drainMs, cfg.drainMs, ctx.drainMs, 5000) ?? 5000;
    const maxSessions = Math.floor(numKnob(cfg.sshMaxSessions, cfg.maxSessions, cfg.maxActive, 300) ?? 300);
    const maxPerIp = Math.max(1, Math.floor(numKnob(cfg.sshMaxPerIp, cfg.maxPerIp, 16) ?? 16));
    const L = {
      ctx, cfg, world, secret, hostKey, decoy,
      maxAuthTries, versionTimeoutMs, preAuthIdleMs, postAuthIdleMs,
      hostname: shellHostname({ world }),
      fastDelay: cfg.delayMs === 0,
      sessions: new Set(),
      unregister(sess) { this.sessions.delete(sess); },
    };

    const server = net.createServer((socket) => {
      socket.setNoDelay?.(true);
      if (L.sessions.size >= maxSessions) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const remoteIp = plainIp(socket.remoteAddress || '');
      let perIp = 0;
      for (const s of L.sessions) if (s.remote === remoteIp) perIp++;
      if (perIp >= maxPerIp) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const sess = new Session(socket, L);
      L.sessions.add(sess);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(sess.done); } catch { /* ignore */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(sess.done); } catch { /* ignore */ }
      socket.on('data', (chunk) => { try { sess.onData(chunk); } catch (e) { sess.emit({ method: 'ERROR', path: '/ssh/error', status: 500, error: cleanText(e?.message || e, 120) }); sess.destroy(); } });
      socket.on('end', () => { sess.destroy(); });
      socket.on('error', () => { sess.destroy(); });
      socket.on('close', () => { sess.cleanup(); });
      sess.init().catch(() => sess.destroy());
    });

    let port = null;
    const candidates = [ctx.port, cfg.net?.ports?.ssh, cfg.sshPort, cfg.ports?.ssh, cfg.net?.sshPort, ctx.sshPort];
    for (const c of candidates) { const n = Number(c); if (Number.isFinite(n) && c !== undefined && c !== null && c !== '') { port = n; break; } }
    if (port === null) {
      const envPort = parseInt(process.env.HP_SSH_PORT || '', 10);
      port = Number.isFinite(envPort) ? envPort : ssh.defaultPort;
    }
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
        // Registrar did not bind (unexpected shape): bind directly.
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
      const pending = [...L.sessions].map((s) => s.done);
      if (pending.length && drainMs > 0) {
        await Promise.race([
          Promise.allSettled(pending),
          new Promise((r) => { const t = setTimeout(r, drainMs); t.unref?.(); }),
        ]);
      }
      for (const s of [...L.sessions]) s.destroy();
      if (pending.length) await Promise.allSettled(pending).catch(() => {});
      try { server.closeAllConnections?.(); } catch { /* ignore */ }
      await new Promise((r) => { try { server.close(() => r()); } catch { r(); } setTimeout(r, 250).unref?.(); });
    };
    close.port = actualPort;
    close.server = server;
    close.address = () => server.address();
    close.decoy = decoy;
    close.hostFingerprint = hostKey.fp;
    close.hostKeyBlob = hostKey.blob;
    close.sessions = L.sessions;
    return close;
  },
};

export { ssh };
export default ssh;
