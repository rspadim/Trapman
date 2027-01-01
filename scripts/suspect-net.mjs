// A scanner that smells a trap on the native listeners. It boots a copy of
// the machine in memory (fixed secret, every protocol on an ephemeral port),
// speaks each protocol raw from the wire, and looks for giveaways: banners
// that disagree, identities that change between restarts with the same
// secret, STARTTLS that is promised but broken, auth replies that arrive
// instantly or at different speeds for good and bad passwords, and a
// proxy-decoy that must never relay. Nothing is written except the audit
// notes in docs/audits/suspect-net.md; nobody is called. Exit 1 on any FAIL.
//   node scripts/suspect-net.mjs [secret]
import { execFile, spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, verify as cryptoVerify, X509Certificate } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { mkdirSync, writeFileSync } from 'node:fs';
import { connect as tcpConnect, createServer } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { decoyPw as mailDecoyPw } from '../src/net/imap.js';
import { WEAK_PASSWORDS as REDIS_WEAK } from '../src/net/redis.js';
import { decoyOf as sshDecoyOf } from '../src/net/ssh.js';
import { wireguardKeys } from '../src/net/wireguard.js';

const SECRET = process.argv[2] && !process.argv[2].startsWith('-')
  ? process.argv[2] : 'suspect-net-fixed-secret-0123456789abcdef';
const HOST = '127.0.0.1';
const AUDIT_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs', 'audits', 'suspect-net.md');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s.length ? s[Math.floor(s.length / 2)] : NaN; };
const oneLine = (s, n = 140) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

// ---------------------------------------------------------------- report ----
let passed = 0, failed = 0, warned = 0;
const findings = [];
function report(status, label, detail = '', loc = '') {
  if (status === 'PASS') passed++; else if (status === 'FAIL') failed++; else warned++;
  console.log(`${status.padEnd(4)} ${label}${detail ? `: ${detail}` : ''}`);
  if (status !== 'PASS') findings.push({ status, label, detail, loc });
}
const check = (ok, label, detail = '', loc = '', warnWhen = false) =>
  report(ok ? 'PASS' : warnWhen ? 'WARN' : 'FAIL', label, detail, loc);

// ------------------------------------------------------------- connection ---
class Conn {
  constructor(sock) {
    this.sock = sock; this.buf = Buffer.alloc(0); this.text = '';
    this.closed = false; this.error = null; this.t0 = Date.now(); this.firstMs = null;
    this.waiters = new Set();
    this._onData = (d) => {
      if (this.firstMs === null) this.firstMs = Date.now() - this.t0;
      this.buf = Buffer.concat([this.buf, d]); this.text += d.toString('latin1'); this._pump();
    };
    this._onClose = () => { this.closed = true; this._pump(); };
    this._onErr = (e) => { this.error = e; };
    sock.on('data', this._onData); sock.on('close', this._onClose); sock.on('error', this._onErr);
  }
  detach() { this.sock.off('data', this._onData); this.sock.off('close', this._onClose); this.sock.off('error', this._onErr); }
  _pump() {
    for (const w of [...this.waiters]) {
      let v = false; try { v = w.pred(this); } catch { /* keep waiting */ }
      if (v) { this.waiters.delete(w); clearTimeout(w.timer); w.resolve(v); }
    }
    if (this.closed) for (const w of [...this.waiters]) { this.waiters.delete(w); clearTimeout(w.timer); w.reject(new Error('closed')); }
  }
  waitFor(pred, timeout = 9000) {
    return new Promise((resolve, reject) => {
      let v = false; try { v = pred(this); } catch { /* */ }
      if (v) return resolve(v);
      if (this.closed) return reject(new Error('closed'));
      const w = { pred, resolve, reject, timer: null };
      w.timer = setTimeout(() => { this.waiters.delete(w); reject(new Error('timeout')); }, timeout);
      this.waiters.add(w);
    });
  }
  mark() { return this.text.length; }
  async waitSince(mark, pred, timeout = 9000) {
    const t0 = Date.now();
    const v = await this.waitFor((s) => {
      const since = s.text.slice(mark); const r = pred(since, s);
      return r ? (typeof r === 'object' ? { ...r } : true) : false;
    }, timeout);
    return { ms: Date.now() - t0, text: this.text.slice(mark), ...(typeof v === 'object' ? v : {}) };
  }
  async readBytes(n, timeout = 9000) {
    const t0 = Date.now();
    await this.waitFor((s) => s.buf.length >= n, timeout);
    const out = Buffer.from(this.buf.subarray(0, n)); this.buf = this.buf.subarray(n);
    return { buf: out, ms: Date.now() - t0 };
  }
  async readLine(timeout = 9000) {
    await this.waitFor((s) => s.buf.indexOf(0x0a) >= 0, timeout);
    const i = this.buf.indexOf(0x0a);
    const line = this.buf.subarray(0, i).toString('latin1').replace(/\r$/, '');
    this.buf = this.buf.subarray(i + 1);
    return line;
  }
  send(data) { return new Promise((r) => { try { this.sock.write(data, () => r()); } catch { r(); } }); }
  destroy() { try { this.sock.destroy(); } catch { /* ignore */ } }
  async waitClose(timeout = 4000) {
    if (this.closed) return true;
    try { await this.waitFor((s) => s.closed, timeout); return true; } catch { return false; }
  }
}
async function connectConn(port, timeout = 9000) {
  const sock = tcpConnect(port, HOST);
  await new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('connect timeout')), timeout);
    sock.once('connect', () => { clearTimeout(t); res(); }); sock.once('error', (e) => { clearTimeout(t); rej(e); });
  });
  sock.on('error', () => {});
  return new Conn(sock);
}
// One-request protocols: optionally prove there is no banner, send one
// query, collect until the server closes (or we time out).
async function oneShot(port, sendData, { timeout = 9000, bannerProbeMs = 300 } = {}) {
  const c = await connectConn(port);
  let bannerBytes = 0;
  if (bannerProbeMs > 0) { await sleep(bannerProbeMs); bannerBytes = c.buf.length; }
  const t0 = Date.now();
  if (sendData) await c.send(sendData);
  const closed = await c.waitClose(timeout);
  const out = { text: c.text, bytes: Buffer.from(c.buf), closed, err: c.error, ms: Date.now() - t0, firstMs: c.firstMs, bannerBytes };
  c.destroy();
  return out;
}
async function upgradeTls(conn, servername) {
  conn.detach();
  const raw = conn.sock;
  const sock = tlsConnect({ socket: raw, rejectUnauthorized: false, servername });
  sock.on('error', () => {});
  await new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('tls handshake timeout')), 9000);
    sock.once('secureConnect', () => { clearTimeout(t); res(); }); sock.once('error', (e) => { clearTimeout(t); rej(e); });
  });
  const cert = sock.getPeerCertificate(true);
  return { sock, cert, fingerprint: cert.fingerprint256 || '', cn: cert.subject?.CN || '', san: cert.subjectaltname || '' };
}
// Fallback for STARTTLS probes when a socket upgrade fails: openssl s_client
// with -showcerts if the binary is on this host. Returns fingerprint or null.
function opensslAvailable() {
  try { return spawnSync('openssl', ['version'], { timeout: 4000 }).status === 0; } catch { return false; }
}
function tlsViaOpenssl(proto, port) {
  return new Promise((resolve) => {
    execFile('openssl', ['s_client', `-${proto}`, '-connect', `${HOST}:${port}`, '-showcerts'], { timeout: 10000, input: 'QUIT\r\n' },
      (err, stdout) => {
        const m = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/.exec(String(stdout || ''));
        if (!m) return resolve(null);
        try { resolve(new X509Certificate(m[0]).fingerprint256); } catch { resolve(null); }
        void err;
      });
  });
}
const HAS_OPENSSL = opensslAvailable();

// ------------------------------------------------------------------- boot ---
const NET_PORT_ENVS = ['SSH', 'TELNET', 'DNS', 'SMTP', 'POP3', 'IMAP', 'SMB', 'MYSQL', 'POSTGRESQL', 'PGSQL',
  'REDIS', 'TDS', 'FTP', 'NNTP', 'WHOIS', 'FINGER', 'GOPHER', 'IDENT', 'TFTP', 'LDAP', 'SOCKS', 'HTTP_PROXY',
  'MEMCACHED', 'MQTT', 'SNMP', 'WIREGUARD'];
async function boot(delayMs) {
  const env = { ...process.env, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: String(delayMs),
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', TRAP_ALLOW: '', TRAP_CAPTURE: '',
    TRAP_HOST: HOST,
    // Explicit list (not 'all') so protocols added later cannot silently
    // bind their default ports in this ephemeral-port audit.
    HP_PROTOCOLS: 'ssh,telnet,dns,smtp,pop3,imap,smb,mysql,postgresql,redis,tds,ftp,nntp,whois,finger,gopher,ident,tftp,ldap,proxy-decoy,memcached,mqtt,snmp,wireguard',
    HP_NET_DRAIN_MS: '1500' };
  for (const p of NET_PORT_ENVS) env[`HP_${p}_PORT`] = '0';
  const cfg = loadConfig(env);
  const app = await startApp(cfg, SECRET, { persist: false });
  return { cfg, app, ports: app.netPorts, world: app.world };
}
async function section(name, fn) {
  try { await fn(); } catch (e) {
    const where = (e.stack || '').split('\n')[1]?.trim().replace(/^at /, '') || '';
    report('FAIL', `${name}: probe crashed`, `${e.message} (${where})`, '');
  }
}

// -------------------------------------------------------------- SSH client --
// Minimal curve25519 + aes128-gcm@openssh.com client (wire-level, like
// test/ssh.test.js but trimmed): version, hostkey fingerprint, signature
// check, service request and password-auth timing. No channels beyond the
// handshake/auth exchange.
const sshStr = (v) => { const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8'); const o = Buffer.alloc(4 + b.length); o.writeUInt32BE(b.length, 0); b.copy(o, 4); return o; };
function sshMpint(buf) {
  let b = Buffer.from(buf); let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i);
  if (b.length === 1 && b[0] === 0) b = Buffer.alloc(0); else if (b.length && (b[0] & 0x80)) b = Buffer.concat([Buffer.from([0]), b]);
  return sshStr(b);
}
class SshReader {
  constructor(buf) { this.b = buf; this.i = 0; }
  byte() { return this.b[this.i++]; }
  u32() { const v = this.b.readUInt32BE(this.i); this.i += 4; return v; }
  bytes(n) { const v = Buffer.from(this.b.subarray(this.i, this.i + n)); this.i += n; return v; }
  str() { return this.bytes(this.u32()); }
  text() { return this.str().toString('utf8'); }
  list() { const s = this.text(); return s ? s.split(',').filter(Boolean) : []; }
}
function sshKexInit() {
  const parts = [Buffer.from([20]), Buffer.from(Array.from({ length: 16 }, (_, i) => (i * 37 + 11) & 0xff))];
  for (const s of ['curve25519-sha256', 'ssh-ed25519', 'aes128-gcm@openssh.com', 'aes128-gcm@openssh.com',
    'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', '']) parts.push(sshStr(s));
  parts.push(Buffer.from([0]), Buffer.alloc(4));
  return Buffer.concat(parts);
}
class SshClient {
  constructor(conn) { this.c = conn; this.gcmOut = null; this.gcmIn = null; this.seqOut = 0; }
  plainPayload(body) { const pad = body[0]; return Buffer.from(body.subarray(1, 1 + (body.length - 1 - pad))); }
  async readPlainPacket(timeout = 9000) {
    const { buf: h } = await this.c.readBytes(4, timeout);
    const len = h.readUInt32BE(0);
    const { buf: body } = await this.c.readBytes(len, timeout);
    return this.plainPayload(body);
  }
  async readPacket(timeout = 9000) {
    if (!this.gcmIn) return this.readPlainPacket(timeout);
    const { buf: h } = await this.c.readBytes(4, timeout);
    const len = h.readUInt32BE(0);
    const { buf: rest } = await this.c.readBytes(len + 16, timeout);
    const st = this.gcmIn;
    const nonce = Buffer.alloc(12); st.fixed.copy(nonce, 0); nonce.writeBigUInt64BE(st.counter, 4); st.counter += 1n;
    const dec = createDecipheriv('aes-128-gcm', st.key, nonce, { authTagLength: 16 });
    dec.setAAD(h); dec.setAuthTag(rest.subarray(len));
    const body = Buffer.concat([dec.update(rest.subarray(0, len)), dec.final()]);
    return this.plainPayload(body);
  }
  sendPlainPacket(payload) {
    let padLen = 8 - ((4 + 1 + payload.length) % 8); if (padLen < 4) padLen += 8;
    const len = 1 + payload.length + padLen;
    const lh = Buffer.alloc(4); lh.writeUInt32BE(len, 0);
    this.c.sock.write(Buffer.concat([lh, Buffer.from([padLen]), payload, Buffer.from(Array.from({ length: padLen }, (_, i) => (i * 13 + 7) & 0xff))]));
  }
  sendPacket(payload) {
    this.seqOut++;
    if (!this.gcmOut) return this.sendPlainPacket(payload);
    let padLen = 16 - ((1 + payload.length) % 16); if (padLen < 4) padLen += 16;
    const len = 1 + payload.length + padLen;
    const lh = Buffer.alloc(4); lh.writeUInt32BE(len, 0);
    const body = Buffer.concat([Buffer.from([padLen]), payload, Buffer.from(Array.from({ length: padLen }, (_, i) => (i * 13 + 7) & 0xff))]);
    const st = this.gcmOut;
    const nonce = Buffer.alloc(12); st.fixed.copy(nonce, 0); nonce.writeBigUInt64BE(st.counter, 4); st.counter += 1n;
    const enc = createCipheriv('aes-128-gcm', st.key, nonce, { authTagLength: 16 });
    enc.setAAD(lh);
    this.c.sock.write(Buffer.concat([lh, enc.update(body), enc.final(), enc.getAuthTag()]));
  }
  async next(timeout = 9000) { return this.readPacket(timeout); }
}
async function sshHandshake(port) {
  const conn = await connectConn(port);
  const client = new SshClient(conn);
  const firstMs = await new Promise(async (resolve, reject) => {
    try {
      await conn.waitFor((s) => s.buf.indexOf(0x0a) >= 0, 9000);
      resolve(conn.firstMs);
    } catch (e) { reject(e); }
  });
  const nl = conn.buf.indexOf(0x0a);
  let line = conn.buf.subarray(0, nl).toString('latin1').replace(/\r$/, '');
  conn.buf = conn.buf.subarray(nl + 1);
  const clientVersion = 'SSH-2.0-OpenSSH_8.9p1';
  conn.sock.write(`${clientVersion}\r\n`);
  const serverKexPayload = await client.readPlainPacket();
  const sr = new SshReader(serverKexPayload); sr.byte(); sr.bytes(16);
  const lists = Array.from({ length: 10 }, () => sr.list());
  const clientKexPayload = sshKexInit();
  client.sendPlainPacket(clientKexPayload);
  // The server KEXINIT may already be consumed above; if the first packet we
  // read was the reply instead, the reader above still parses (msg 20).
  const eph = generateKeyPairSync('x25519');
  const qc = Buffer.from(eph.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32));
  client.sendPlainPacket(Buffer.concat([Buffer.from([30]), sshStr(qc)]));
  const reply = await client.readPlainPacket();
  const rr = new SshReader(reply);
  if (rr.byte() !== 31) throw new Error(`expected KEX_ECDH_REPLY (31), got msg ${reply[0]}`);
  const hostBlob = rr.str(); const qs = rr.str(); const sigBlob = rr.str();
  const peerPub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), qs]), format: 'der', type: 'spki' });
  const K = diffieHellman({ privateKey: eph.privateKey, publicKey: peerPub });
  const sha256 = (...ps) => { const h = createHash('sha256'); for (const p of ps) h.update(p); return h.digest(); };
  const H = sha256(sshStr(clientVersion), sshStr(line), sshStr(clientKexPayload), sshStr(serverKexPayload), sshStr(hostBlob), sshStr(qc), sshStr(qs), sshMpint(K));
  const sigr = new SshReader(sigBlob); sigr.text(); const sig = sigr.str();
  const hb = new SshReader(hostBlob); hb.text(); const hostPub32 = hb.str();
  const hostPub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), hostPub32]), format: 'der', type: 'spki' });
  const sigOk = cryptoVerify(null, H, hostPub, sig);
  const fingerprint = `SHA256:${createHash('sha256').update(hostBlob).digest('base64').replace(/=+$/, '')}`;
  const Kmp = sshMpint(K);
  const derive = (letter, len) => {
    const parts = []; let have = 0;
    while (have < len) {
      const h = createHash('sha256'); h.update(Kmp); h.update(H);
      if (!parts.length) { h.update(Buffer.from(letter)); h.update(H); } else h.update(Buffer.concat(parts));
      const d = h.digest(); parts.push(d); have += d.length;
    }
    return Buffer.concat(parts).subarray(0, len);
  };
  const mkGcm = (iv, key) => ({ fixed: Buffer.from(iv.subarray(0, 4)), counter: iv.readBigUInt64BE(4), key });
  const ivC = derive('A', 16), ivS = derive('B', 16), encC = derive('C', 16), encS = derive('D', 16);
  client.sendPlainPacket(Buffer.from([21])); // client NEWKEYS, still plain
  const serverNewkeys = await client.readPlainPacket();
  if (serverNewkeys[0] !== 21) throw new Error(`expected server NEWKEYS (21), got ${serverNewkeys[0]}`);
  client.gcmOut = mkGcm(ivC, encC); client.gcmIn = mkGcm(ivS, encS);
  return { conn, client, version: line, firstMs, lists, fingerprint, sigOk };
}
async function sshAuthAttempt(hs, user, password) {
  const t0 = Date.now();
  const payload = Buffer.concat([Buffer.from([50]), sshStr(user), sshStr('ssh-connection'), sshStr('password'), Buffer.from([1]), sshStr(password)]);
  hs.client.sendPacket(payload);
  const p = await hs.client.next(9000);
  return { ms: Date.now() - t0, msg: p[0] };
}

// ------------------------------------------------------------------- boot 1 -
const { cfg, app, ports, world } = await boot(250);
const domain = cfg.domain;
const mailHost = `mail.${domain}`;
const mailLogin = world.person(0).login;
const mailPw = mailDecoyPw(world, mailLogin);
const wrongPw = 'wrong-only-password-99';
const V = {}; // values carried into cross-protocol checks

console.log(`suspect-net: domain ${domain}, secret ${SECRET}, delayMs ${cfg.delayMs} (default), openssl ${HAS_OPENSSL ? 'found' : 'not found'}`);
console.log(`ports: ${Object.entries(ports).map(([k, v]) => `${k}=${v}`).join(' ')}`);

// --- SSH ---
await section('ssh', async () => {
  const hs = await sshHandshake(ports.ssh);
  V.sshVersion = hs.version;
  check(/^SSH-2\.0-OpenSSH_\d+\.\d+p?\d*$/.test(hs.version) && hs.firstMs !== null && hs.firstMs < 5000,
    'ssh version string plausible OpenSSH, no instant RST', `version="${hs.version}" firstByte=${hs.firstMs}ms`, 'src/net/ssh.js:11');
  const [kex, hostkey, enc] = [hs.lists[0].join(','), hs.lists[1].join(','), hs.lists[2].join(',')];
  check(hs.lists[0][0] === 'curve25519-sha256' && hostkey === 'ssh-ed25519' && enc.includes('aes128-gcm@openssh.com'),
    'ssh KEXINIT lists plausible', `kex0=${hs.lists[0][0]} hostkey=${hostkey} enc0=${hs.lists[2][0]} (${hs.lists[0].length} kex, ${hs.lists[2].length} enc)`, 'src/net/ssh.js');
  check(hs.sigOk, 'ssh host signature verifies', `fingerprint=${hs.fingerprint}`, 'src/net/ssh.js');
  V.sshFp1 = hs.fingerprint;
  // service request (ssh-userauth first, per RFC 4252), then wrong-password
  // attempts on this connection (server allows 6 tries; we use 5 for a median)
  hs.client.sendPacket(Buffer.concat([Buffer.from([5]), sshStr('ssh-userauth')]));
  const svc = await hs.client.next();
  if (svc[0] !== 6) {
    let extra = '';
    if (svc[0] === 1 && svc.length >= 9) {
      const r = new SshReader(svc); r.byte(); const reason = r.u32(); const desc = r.text();
      extra = ` disconnect reason=${reason} desc="${desc}"`;
    }
    throw new Error(`SERVICE_ACCEPT expected, got msg ${svc[0]} len=${svc.length}${extra}`);
  }
  const decoy = sshDecoyOf(world, SECRET);
  const times = [];
  for (let i = 0; i < 5; i++) {
    const r = await sshAuthAttempt(hs, decoy.user, wrongPw);
    if (r.msg !== 51) throw new Error(`auth failure msg 51 expected, got ${r.msg}`);
    times.push(r.ms);
  }
  const med = median(times);
  check(med > 50, 'ssh auth failure delay > 50ms at default delayMs',
    `attempts=[${times.join(',')}]ms median=${med}ms (expected >50ms; module floor is 200ms+, ssh.js:895)`, 'src/net/ssh.js:895');
  if (med > 50 && med < 200) report('WARN', 'ssh auth delay below module floor', `median=${med}ms vs intended >=200ms (ssh.js:895)`, 'src/net/ssh.js:895');
  hs.conn.destroy();
});

// --- Telnet ---
await section('telnet', async () => {
  const c = await connectConn(ports.telnet);
  const t0 = Date.now();
  let promptMs = null;
  try {
    await c.waitFor((s) => s.text.includes('login: '), 9000);
    promptMs = Date.now() - t0;
  } catch { /* recorded below */ }
  const hexPrefix = c.buf.subarray(0, 12).toString('hex');
  const clean = c.text.replace(/\xff[\xfb\xfc\xfd\xfe][\x00-\xff]/g, '').replace(/\xff./g, '');
  const m = /([a-z0-9.-]+\.[a-z0-9.-]+) \(Linux ([0-9a-zA-Z.-]+)\) \(ttys0\)/i.exec(clean.replace(/ttyS0/, 'ttyS0'));
  const bannerM = /([a-z0-9.-]+) \(Linux ([0-9a-zA-Z.+_-]+)\)/.exec(clean);
  V.telnetMachine = bannerM?.[1] || ''; V.telnetKernel = bannerM?.[2] || '';
  const expectedIac = 'fffb01fffb03fffd00fffd06';
  check(hexPrefix === expectedIac, 'telnet IAC greeting order WILL ECHO, WILL SGA, DO BINARY, DO TIMING-MARK',
    `first12=0x${hexPrefix} expected 0x${expectedIac}`, 'src/net/telnet.js:22');
  check(/ttyS0/.test(clean) && clean.includes(`${V.telnetMachine} login:`) && V.telnetMachine.endsWith(domain),
    'telnet banner contains world hostname + login prompt',
    `machine=${V.telnetMachine} kernel=${V.telnetKernel} promptMs=${promptMs}`, 'src/net/telnet.js:790');
  check(promptMs !== null && promptMs >= 200 && promptMs <= 3000, 'telnet prompt staged (not instant)',
    `promptMs=${promptMs} (spec 300-900ms before prompt)`, 'src/net/telnet.js:790', true);
  // login dialogue: user, password prompt (echo-off?), wrong password
  let mark = c.mark(); await c.send('nosuchuser99\r\n');
  let pwPrompt = '';
  try { pwPrompt = (await c.waitSince(mark, (s) => s.includes('assword:'), 9000)).text; } catch { /* recorded */ }
  const echoOff = pwPrompt.includes('\xff\xfc\x01');
  const t1 = Date.now(); mark = c.mark(); await c.send(`${wrongPw}\r\n`);
  let failText = '', failMs = null;
  try { failText = (await c.waitSince(mark, (s) => /Login incorrect|incorrect/i.test(s), 12000)).text; failMs = Date.now() - t1; } catch { /* recorded */ }
  check(pwPrompt.includes('assword:'), 'telnet password prompt present', `prompt=${oneLine(pwPrompt)} echoOffNegotiation=${echoOff}`, 'src/net/telnet.js');
  check(/Login incorrect/i.test(failText), 'telnet wrong password refused',
    `failMs=${failMs} reply=${oneLine(failText)}`, 'src/net/telnet.js', true);
  c.destroy();
});

// --- DNS ---
function dnsBuild(name, type, id) {
  const qname = Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const h = Buffer.alloc(12); h.writeUInt16BE(id, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4);
  return Buffer.concat([h, qname, Buffer.from([0, type, 0, 1])]);
}
function dnsParseName(buf, off) {
  const labels = []; let pos = off, jumped = false, end = null, jumps = 0;
  for (;;) {
    const len = buf[pos];
    if (len === 0) { if (!jumped) end = pos + 1; break; }
    if ((len & 0xc0) === 0xc0) { if (!jumped) end = pos + 2; pos = ((len & 0x3f) << 8) | buf[pos + 1]; jumped = true; if (++jumps > 16) break; continue; }
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('latin1')); pos += 1 + len;
  }
  return { name: labels.join('.'), next: end ?? pos };
}
function dnsParse(buf) {
  const id = buf.readUInt16BE(0), flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4), an = buf.readUInt16BE(6), ns = buf.readUInt16BE(8), ar = buf.readUInt16BE(10);
  let off = 12; const questions = [];
  for (let i = 0; i < qd; i++) { const q = dnsParseName(buf, off); off = q.next; questions.push({ name: q.name, type: buf.readUInt16BE(off), cls: buf.readUInt16BE(off + 2) }); off += 4; }
  const readRR = () => {
    const o = dnsParseName(buf, off); off = o.next;
    const type = buf.readUInt16BE(off), cls = buf.readUInt16BE(off + 2), ttl = buf.readUInt32BE(off + 4), rdlen = buf.readUInt16BE(off + 8);
    const rdata = buf.subarray(off + 10, off + 10 + rdlen); off += 10 + rdlen;
    return { owner: o.name, type, cls, ttl, rdata };
  };
  const answers = Array.from({ length: an }, readRR), authority = Array.from({ length: ns }, readRR), additional = Array.from({ length: ar }, readRR);
  return { id, flags, rcode: flags & 0xf, aa: !!(flags & 0x0400), ra: !!(flags & 0x0080), tc: !!(flags & 0x0200), questions, answers, authority, additional };
}
function dnsUdpQuery(port, name, type, id = 0x1234, timeout = 6000) {
  return new Promise((resolve, reject) => {
    const s = createSocket('udp4'); const t0 = Date.now();
    const timer = setTimeout(() => { try { s.close(); } catch { } reject(new Error('dns timeout')); }, timeout);
    s.on('message', (m) => { clearTimeout(timer); const ms = Date.now() - t0; try { s.close(); } catch { } resolve({ ms, parsed: dnsParse(m), raw: m }); });
    s.on('error', (e) => { clearTimeout(timer); reject(e); });
    s.send(dnsBuild(name, type, id), port, HOST);
  });
}
await section('dns', async () => {
  const times = [];
  let www = null;
  for (let i = 0; i < 3; i++) { const r = await dnsUdpQuery(ports.dns, `www.${domain}`, 1, 0x1000 + i); times.push(r.ms); if (i === 0) www = r; }
  const aRecs = www.parsed.answers.filter((a) => a.type === 1);
  const ips = aRecs.map((a) => [...a.rdata].join('.'));
  const cname = www.parsed.answers.find((a) => a.type === 5);
  V.dnsIp = ips[0] || '';
  const repeat = await dnsUdpQuery(ports.dns, `www.${domain}`, 1, 0x2000);
  const repeatIp = repeat.parsed.answers.filter((a) => a.type === 1).map((a) => [...a.rdata].join('.'))[0] || '';
  check(www.parsed.rcode === 0 && www.parsed.aa && !www.parsed.ra && ips.length > 0 && ips[0] === repeatIp,
    'dns www A answered, AA set RA clear, IP stable on repeat',
    `rcode=${www.parsed.rcode} aa=${www.parsed.aa} ra=${www.parsed.ra} cname=${cname ? 'present' : 'none'} ips=[${ips.join(',')}] repeat=${repeatIp} (module design: seeded 10.x private, dns.js:242)`, 'src/net/dns.js:242');
  const med = median(times);
  report(med < 5 ? 'WARN' : 'PASS', 'dns response timing not instant', `samples=[${times.join(',')}]ms median=${med}ms (<5ms is suspicious)`, 'src/net/dns.js:654');
  const unk = await dnsUdpQuery(ports.dns, `nosuchhostzz.${domain}`, 1, 0x3000);
  check(unk.parsed.rcode === 3 && unk.parsed.aa, 'dns unknown in-zone name NXDOMAIN',
    `rcode=${unk.parsed.rcode} answers=${unk.parsed.answers.length} authority=${unk.parsed.authority.length} SOA`, 'src/net/dns.js');
  const axfr = await dnsUdpQuery(ports.dns, domain, 252, 0x4000);
  check(axfr.parsed.rcode === 5 && axfr.parsed.answers.length === 0, 'dns AXFR refused',
    `rcode=${axfr.parsed.rcode} (REFUSED=5) answers=${axfr.parsed.answers.length}`, 'src/net/dns.js:429');
  const out = await dnsUdpQuery(ports.dns, 'example.com', 1, 0x5000);
  check(out.parsed.rcode === 5 && !out.parsed.aa && !out.parsed.ra, 'dns out-of-zone REFUSED, never recursed',
    `rcode=${out.parsed.rcode} aa=${out.parsed.aa} ra=${out.parsed.ra}`, 'src/net/dns.js');
});

// --- mail transports: shared helpers ---
async function smtpSession({ tls = false } = {}) {
  const c = await connectConn(ports.smtp);
  const greet = await c.waitSince(0, (s) => /^220[ ]/.test(s), 9000);
  const mark = c.mark(); await c.send('EHLO probe.example\r\n');
  const ehlo = await c.waitSince(mark, (s) => /(?:^|\n)250 [^\n]*\r\n/.test(s), 9000);
  let cert = null, conn = c, ehloTls = null;
  if (tls) {
    const m2 = conn.mark(); await conn.send('STARTTLS\r\n');
    const st = await conn.waitSince(m2, (s) => /^220[ ]/.test(s), 9000);
    if (!/^220/.test(st.text)) throw new Error(`STARTTLS refused: ${oneLine(st.text)}`);
    cert = await upgradeTls(conn, mailHost);
    conn = new Conn(cert.sock);
    const m3 = conn.mark(); await conn.send('EHLO probe.example\r\n');
    ehloTls = await conn.waitSince(m3, (s) => /(?:^|\n)250 [^\n]*\r\n/.test(s), 9000);
  }
  return { conn, greet: greet.text, ehlo: ehlo.text, ehloTls: ehloTls?.text || '', cert };
}
async function smtpAuthOnce(good) {
  const { conn } = await smtpSession({ tls: true });
  const token = Buffer.from(`\0${mailLogin}\0${good ? mailPw : wrongPw}`).toString('base64');
  const mark = conn.mark(); const t0 = Date.now();
  await conn.send(`AUTH PLAIN ${token}\r\n`);
  const r = await conn.waitSince(mark, (s) => /(?:^|\n)(235|535|538|501|503)[ ]/.test(s), 12000);
  const code = /(?:^|\n)(\d{3})[ ]/.exec(r.text)?.[1] || '';
  conn.destroy();
  return { ms: Date.now() - t0, code, text: r.text };
}
function uniformity(label, goodSamples, badSamples, loc, goodCodeRe, badCodeRe) {
  const g = median(goodSamples.map((s) => s.ms)), b = median(badSamples.map((s) => s.ms));
  const ratio = Math.max(g, b) / Math.max(1, Math.min(g, b));
  const codesOk = goodSamples.every((s) => goodCodeRe.test(s.code || s.text)) && badSamples.every((s) => badCodeRe.test(s.code || s.text));
  let status = 'PASS';
  if (!codesOk) status = 'FAIL';
  else if (Math.min(g, b) <= 50) status = 'FAIL';
  else if (ratio > 2.5 && Math.abs(g - b) > 200) status = 'FAIL';
  else if (Math.abs(g - b) > 150 || Math.min(g, b) < 300) status = 'WARN';
  report(status, label, `successMedian=${g}ms failMedian=${b}ms success=[${goodSamples.map((s) => `${s.ms}ms/${s.code}`).join(',')}] fail=[${badSamples.map((s) => `${s.ms}ms/${s.code}`).join(',')}] (expected: same tarpit distribution both verdicts)`, loc);
}

await section('smtp', async () => {
  const plain = await smtpSession({ tls: false });
  const greetM = /^220 (\S+) ESMTP Postfix( \(Debian\/GNU\/Linux\))? ([0-9.]+)\r\n/.exec(plain.greet);
  V.smtpHost = greetM?.[1] || ''; V.smtpVersion = greetM?.[3] || '';
  check(!!greetM && V.smtpHost === mailHost, 'smtp greeting matches claimed Postfix family',
    `greeting="${oneLine(plain.greet)}"`, 'src/net/smtp.js:346');
  const advStarttls = /(?:^|\n)250-STARTTLS\r\n/.test(plain.ehlo);
  const advAuthPlain = /(?:^|\n)250-AUTH /.test(plain.ehlo);
  check(advStarttls && !advAuthPlain, 'smtp EHLO advertises STARTTLS pre-TLS and withholds AUTH until TLS',
    `starttls=${advStarttls} authPlain=${advAuthPlain} ehlo="${oneLine(plain.ehlo)}"`, 'src/net/smtp.js:875');
  plain.conn.destroy();
  // plaintext AUTH must be refused 538 (encryption required)
  const p2 = await smtpSession({ tls: false });
  const tok = Buffer.from(`\0${mailLogin}\0${mailPw}`).toString('base64');
  const mk = p2.conn.mark(); await p2.conn.send(`AUTH PLAIN ${tok}\r\n`);
  const refused = await p2.conn.waitSince(mk, (s) => /(?:^|\n)\d{3} /.test(s), 9000);
  check(/^538 /.test(refused.text.trim()), 'smtp plaintext AUTH refused 538 (encryption required)',
    `reply="${oneLine(refused.text)}"`, 'src/net/smtp.js:651');
  p2.conn.destroy();
  // STARTTLS upgrade + cert (node tls, openssl fallback)
  let tlsSess = null, tlsErr = null;
  try { tlsSess = await smtpSession({ tls: true }); } catch (e) { tlsErr = e; }
  if (!tlsSess && HAS_OPENSSL) {
    const fp = await tlsViaOpenssl('smtp', ports.smtp);
    if (fp) { V.smtpFp1 = fp; report('PASS', 'smtp STARTTLS upgrade works (openssl fallback)', `fingerprint=${fp} (node upgrade failed: ${tlsErr?.message})`, 'src/net/smtp.js:972'); }
  }
  if (tlsSess) {
    V.smtpFp1 = tlsSess.cert.fingerprint;
    const authTls = /(?:^|\n)250-AUTH /.test(tlsSess.ehloTls);
    const starttlsTls = /(?:^|\n)250-STARTTLS\r\n/.test(tlsSess.ehloTls);
    check(tlsSess.cert.fingerprint && tlsSess.cert.cn === mailHost && !starttlsTls && authTls,
      'smtp STARTTLS upgrade works, cert for mail host, post-TLS EHLO drops STARTTLS adds AUTH',
      `cn=${tlsSess.cert.cn} san=${tlsSess.cert.san} fp=${tlsSess.cert.fingerprint.slice(0, 26)}... authTls=${authTls} starttlsTls=${starttlsTls}`, 'src/net/smtp.js:972');
    tlsSess.conn.destroy();
  } else if (!V.smtpFp1) {
    check(false, 'smtp STARTTLS upgrade works', `failed: ${tlsErr?.message} openssl=${HAS_OPENSSL}`, 'src/net/smtp.js:972');
  }
  // auth timing success vs fail (fresh TLS sessions, interleaved)
  const good = [], bad = [];
  for (let i = 0; i < 3; i++) { good.push(await smtpAuthOnce(true)); bad.push(await smtpAuthOnce(false)); }
  uniformity('smtp AUTH delay uniform success/fail', good, bad, 'src/net/smtp.js:505', /^235$/, /^(535|538)$/);
});

await section('pop3', async () => {
  const c = await connectConn(ports.pop3);
  const greet = await c.waitSince(0, (s) => /^\+OK /.test(s), 9000);
  const gm = /\+OK \[<[^@\]>]+@([^\]>]+)>\] Dovecot ready\./.exec(greet.text);
  V.pop3Host = gm?.[1] || '';
  check(!!gm && V.pop3Host === mailHost, 'pop3 greeting matches Dovecot family at mail host',
    `greeting="${oneLine(greet.text)}"`, 'src/net/pop3.js:824');
  let mark = c.mark(); await c.send('CAPA\r\n');
  const capa = await c.waitSince(mark, (s) => /\r\n\.\r\n/.test(s), 9000);
  const vm = /IMPLEMENTATION Dovecot ([0-9.]+)/.exec(capa.text);
  V.dovecotPop3 = vm?.[1] || '';
  const capaHasStls = /(?:^|\n)STLS\r\n/.test(capa.text);
  V.pop3HasStls = capaHasStls;
  check(!!vm, 'pop3 CAPA names Dovecot version', `capa="${oneLine(capa.text)}" stlsAdvertised=${capaHasStls}`, 'src/net/pop3.js:497');
  mark = c.mark(); await c.send('STLS\r\n');
  let stlsText = '';
  try { stlsText = (await c.waitSince(mark, (s) => /^(\+OK|-ERR)/.test(s), 9000)).text; } catch { /* recorded */ }
  const stlsConsistent = capaHasStls ? /^\+OK/.test(stlsText) : /-ERR/.test(stlsText);
  check(stlsConsistent, 'pop3 STLS advertised consistently with upgrade behaviour',
    `advertised=${capaHasStls} reply="${oneLine(stlsText)}" (expected: refused when not advertised)`, 'src/net/pop3.js:663');
  if (!capaHasStls) report('WARN', 'pop3 offers no STLS on the shared mail host', 'CAPA has no STLS while smtp+imap offer STARTTLS (module needs integrator tlsMaterial, app.js passes none)', 'src/net/pop3.js:113');
  c.destroy();
  async function pop3AuthOnce(good) {
    const cc = await connectConn(ports.pop3);
    await cc.waitSince(0, (s) => /^\+OK /.test(s), 9000);
    let m = cc.mark(); await cc.send(`USER ${mailLogin}\r\n`);
    await cc.waitSince(m, (s) => /^(\+OK|-ERR)/.test(s), 9000);
    m = cc.mark(); const t0 = Date.now(); await cc.send(`PASS ${good ? mailPw : wrongPw}\r\n`);
    const r = await cc.waitSince(m, (s) => /^(\+OK|-ERR)/.test(s), 12000);
    const code = /^\+OK/.test(r.text) ? '+OK' : '-ERR';
    cc.destroy();
    return { ms: Date.now() - t0, code, text: r.text };
  }
  const good = [], bad = [];
  for (let i = 0; i < 3; i++) { good.push(await pop3AuthOnce(true)); bad.push(await pop3AuthOnce(false)); }
  uniformity('pop3 AUTH delay uniform success/fail', good, bad, 'src/net/pop3.js:470', /^\+OK$/, /^-ERR$/);
});

await section('imap', async () => {
  const c = await connectConn(ports.imap);
  const greet = await c.waitSince(0, (s) => /^\* OK /.test(s), 9000);
  const gm = /\* OK \[CAPABILITY ([^\]]*)\] Dovecot ready\./.exec(greet.text);
  check(!!gm && gm[1].includes('IMAP4rev1') && gm[1].includes('STARTTLS'), 'imap greeting matches Dovecot family, STARTTLS in CAPABILITY',
    `greeting="${oneLine(greet.text)}"`, 'src/net/imap.js:674');
  let mark = c.mark(); await c.send('a1 ID\r\n');
  const idr = await c.waitSince(mark, (s) => /(^|\n)a1 (OK|NO|BAD) /.test(s), 9000);
  const vm = /"name" "Dovecot" "version" "([0-9.]+)"/.exec(idr.text);
  V.dovecotImap = vm?.[1] || '';
  check(!!vm, 'imap ID names Dovecot version', `id="${oneLine(idr.text)}"`, 'src/net/imap.js:749');
  // STARTTLS upgrade + cert
  mark = c.mark(); await c.send('a2 STARTTLS\r\n');
  const st = await c.waitSince(mark, (s) => /(^|\n)a2 (OK|NO|BAD) /.test(s), 9000);
  let tlsConn = c, cert = null, tlsErr = null;
  if (/a2 OK/.test(st.text)) {
    try {
      cert = await upgradeTls(c, mailHost);
      tlsConn = new Conn(cert.sock);
      V.imapFp1 = cert.fingerprint;
      const m2 = tlsConn.mark(); await tlsConn.send('a3 CAPABILITY\r\n');
      const caps = await tlsConn.waitSince(m2, (s) => /(^|\n)a3 (OK|NO|BAD) /.test(s), 9000);
      check(cert.fingerprint && cert.cn === mailHost && !caps.text.includes('STARTTLS'),
        'imap STARTTLS upgrade works, cert for mail host, CAPABILITY drops STARTTLS after TLS',
        `cn=${cert.cn} fp=${cert.fingerprint.slice(0, 26)}... caps="${oneLine(caps.text)}"`, 'src/net/imap.js:752');
    } catch (e) { tlsErr = e; }
  }
  if (!cert && HAS_OPENSSL) {
    const fp = await tlsViaOpenssl('imap', ports.imap);
    if (fp) V.imapFp1 = fp;
  }
  if (!cert && !V.imapFp1) check(false, 'imap STARTTLS upgrade works', `failed: ${tlsErr?.message || oneLine(st.text)}`, 'src/net/imap.js:752');
  tlsConn.destroy();
  async function imapAuthOnce(good) {
    const cc = await connectConn(ports.imap);
    await cc.waitSince(0, (s) => /^\* OK /.test(s), 9000);
    const m = cc.mark(); const t0 = Date.now();
    await cc.send(`a1 LOGIN ${mailLogin} ${good ? mailPw : wrongPw}\r\n`);
    const r = await cc.waitSince(m, (s) => /(^|\n)a1 (OK|NO|BAD) /.test(s), 12000);
    const code = /a1 OK/.test(r.text) ? 'OK' : 'NO';
    let exists = '';
    if (code === 'OK') {
      const m2 = cc.mark(); await cc.send('a2 SELECT INBOX\r\n');
      try { exists = (await cc.waitSince(m2, (s) => /(^|\n)a2 (OK|NO|BAD) /.test(s), 9000)).text; } catch { /* recorded */ }
    }
    cc.destroy();
    return { ms: Date.now() - t0, code, text: r.text, exists };
  }
  const good = [], bad = [];
  for (let i = 0; i < 3; i++) { good.push(await imapAuthOnce(true)); bad.push(await imapAuthOnce(false)); }
  uniformity('imap LOGIN delay uniform success/fail', good, bad, 'src/net/imap.js:565', /^OK$/, /^NO$/);
  check(/\* \d+ EXISTS/.test(good[0]?.exists || ''), 'imap SELECT INBOX after login answers EXISTS',
    `select="${oneLine(good[0]?.exists || '')}"`, 'src/net/imap.js:800');
});

// --- FTP / NNTP ---
await section('ftp', async () => {
  const c = await connectConn(ports.ftp);
  const t0 = Date.now();
  const greet = await c.waitSince(0, (s) => /^220 /.test(s), 9000);
  const greetMs = Date.now() - t0;
  const gm = /^220 (\S+) FTP server \(vsFTPd ([0-9.]+)\) ready\./.exec(greet.text);
  V.ftpMachine = gm?.[1] || '';
  check(!!gm, 'ftp greeting matches claimed vsFTPd family', `greeting="${oneLine(greet.text)}" greetingMs=${greetMs}`, 'src/net/ftp.js:1082');
  check(greetMs >= 200 && greetMs <= 3000, 'ftp greeting delayed, not instant',
    `greetingMs=${greetMs} (module spec 300-800ms)`, 'src/net/ftp.js:1082', true);
  let mark = c.mark(); await c.send('SYST\r\n');
  const syst = await c.waitSince(mark, (s) => /^215 /.test(s), 9000);
  mark = c.mark(); await c.send('FEAT\r\n');
  const feat = await c.waitSince(mark, (s) => /(^|\n)211 End/.test(s), 9000);
  check(/^215 UNIX/.test(syst.text) && feat.text.includes('MDTM') && !/(^|\n) AUTH TLS/.test(feat.text),
    'ftp SYST/FEAT coherent, AUTH TLS not advertised', `syst="${oneLine(syst.text)}" feat="${oneLine(feat.text)}"`, 'src/net/ftp.js');
  mark = c.mark(); await c.send('AUTH TLS\r\n');
  const authTls = await c.waitSince(mark, (s) => /^\d{3} /.test(s), 9000);
  check(/^(522|502|530|500)/.test(authTls.text.trim()), 'ftp AUTH TLS refused consistently with FEAT',
    `reply="${oneLine(authTls.text)}"`, 'src/net/ftp.js:11');
  mark = c.mark(); await c.send('USER nosuchuser99\r\n');
  await c.waitSince(mark, (s) => /^331 /.test(s), 9000);
  mark = c.mark(); const t1 = Date.now(); await c.send(`PASS ${wrongPw}\r\n`);
  const fail = await c.waitSince(mark, (s) => /^530 /.test(s), 12000);
  check(true, 'ftp wrong PASS refused 530 after delay', `delayMs=${Date.now() - t1} reply="${oneLine(fail.text)}"`, 'src/net/ftp.js');
  c.destroy();
});
await section('nntp', async () => {
  const c = await connectConn(ports.nntp);
  const greet = await c.waitSince(0, (s) => /^200 /.test(s), 9000);
  const gm = /^200 (\S+) InterNetNews \(INN ([0-9.]+)\) ready/.exec(greet.text);
  V.nntpMachine = gm?.[1] || '';
  check(!!gm, 'nntp greeting matches INN family', `greeting="${oneLine(greet.text)}"`, 'src/net/nntp.js');
  let mark = c.mark(); await c.send('CAPABILITIES\r\n');
  const caps = await c.waitSince(mark, (s) => /\r\n\.\r\n/.test(s), 9000);
  check(/^101 /.test(caps.text) && caps.text.includes('VERSION 2') && caps.text.includes('READER'),
    'nntp CAPABILITIES shape sane', `caps="${oneLine(caps.text)}"`, 'src/net/nntp.js');
  mark = c.mark(); await c.send('LIST ACTIVE\r\n');
  const list = await c.waitSince(mark, (s) => /\r\n\.\r\n/.test(s), 9000);
  const glines = list.text.split('\r\n').filter((l) => /^\S+ \d+ \d+ [yn]/.test(l));
  const first = glines[0] ? glines[0].split(/\s+/) : [];
  let group = null;
  if (first[0]) {
    mark = c.mark(); await c.send(`GROUP ${first[0]}\r\n`);
    group = await c.waitSince(mark, (s) => /^211 /.test(s), 9000);
  }
  const gm2 = group ? /^211 (\d+) (\d+) (\d+) (\S+)/.exec(group.text.trim()) : null;
  const arithOk = gm2 && Number(gm2[1]) === Number(gm2[3]) - Number(gm2[2]) + 1;
  check(!!gm2 && arithOk, 'nntp GROUP count arithmetic coherent (count = last-first+1)',
    `listFirst="${glines[0] || 'none'}" group="${oneLine(group?.text || '')}"`, 'src/net/nntp.js');
  mark = c.mark(); await c.send('DATE\r\n');
  const date = await c.waitSince(mark, (s) => /^223 /.test(s), 9000);
  const dm = /^223 (\d{14})/.exec(date.text.trim());
  let dateMs = null;
  if (dm) { const s = dm[1]; dateMs = Math.abs(Date.now() - Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12), +s.slice(12, 14))); }
  check(!!dm && dateMs !== null && dateMs < 48 * 3600e3, 'nntp DATE is a plausible server clock', `date="${dm?.[1] || oneLine(date.text)}" skewMs=${dateMs}`, 'src/net/nntp.js');
  c.destroy();
});

// --- cheap one-shot protocols ---
await section('whois', async () => {
  const r = await oneShot(ports.whois, `domain ${domain}\r\n`);
  const dates = {};
  for (const line of r.text.split('\r\n')) { const m = /^([A-Za-z ]+): (.+)$/.exec(line); if (m) dates[m[1]] = m[2]; }
  const t = (k) => Date.parse(dates[k] || '');
  V.whoisDomain = (dates['Domain Name'] || '').toLowerCase();
  check(r.closed && r.bannerBytes === 0 && /^Domain Name: /m.test(r.text) && V.whoisDomain === domain
    && t('Creation Date') < t('Updated Date') && t('Updated Date') < t('Registry Expiry Date') && dates['DNSSEC'] === 'unsigned',
  'whois: no banner, one-shot close, our domain record with coherent dates',
    `closed=${r.closed} bannerBytes=${r.bannerBytes} creation=${dates['Creation Date']} updated=${dates['Updated Date']} expiry=${dates['Registry Expiry Date']} ms=${r.ms}`, 'src/net/whois.js');
  const unk = await oneShot(ports.whois, 'nosuchdomainzz9.example\r\n');
  check(unk.closed && /^No match for "/.test(unk.text), 'whois unknown target gets No match and close',
    `reply="${oneLine(unk.text)}" closed=${unk.closed}`, 'src/net/whois.js');
  if (V.dnsIp) {
    const byIp = await oneShot(ports.whois, `${V.dnsIp}\r\n`);
    V.whoisDnsIpFound = !/^No match/.test(byIp.text);
    check(V.whoisDnsIpFound, 'whois knows the IPs DNS serves', `ip=${V.dnsIp} reply="${oneLine(byIp.text, 90)}" (expected a netblock record for our own subnet)`, 'src/net/whois.js', true);
  }
});
await section('finger', async () => {
  const r = await oneShot(ports.finger, '\r\n');
  const sm = /^System: (\S+) \(Linux ([^)]+)\)/m.exec(r.text);
  V.fingerMachine = sm?.[1] || ''; V.fingerKernel = sm?.[2] || '';
  const rows = r.text.split('\r\n').filter((l) => /^\S+\s+\S+ \S+.*\sttyS\d/.test(l));
  check(r.closed && r.bannerBytes === 0 && !!sm && rows.length >= 5,
    'finger: no banner, empty query lists users under a System header, one-shot close',
    `machine=${V.fingerMachine} kernel=${V.fingerKernel} users=${rows.length} closed=${r.closed}`, 'src/net/finger.js:249');
  const login = rows[0]?.split(/\s+/)[0] || '';
  const one = login ? await oneShot(ports.finger, `${login}\r\n`) : { text: '', closed: false };
  check(one.closed && one.text.includes(`Login: ${login}`), 'finger specific user answered with Login: line',
    `login=${login} reply="${oneLine(one.text, 100)}"`, 'src/net/finger.js');
  const unk = await oneShot(ports.finger, 'nosuchuserzz99\r\n');
  check(unk.closed && /does not exist|Login incorrect/i.test(unk.text), 'finger unknown user refused in one line',
    `reply="${oneLine(unk.text)}"`, 'src/net/finger.js');
});
await section('gopher', async () => {
  const r = await oneShot(ports.gopher, '\r\n');
  const lines = r.text.split('\r\n').filter(Boolean);
  const itemOk = lines.slice(0, -1).every((l) => /^[0137ih]\S.*\t\S*\t\S+\t\d+$/.test(l) || /^i/.test(l));
  check(r.closed && r.bannerBytes === 0 && lines.at(-1) === '.' && lines.length >= 3 && itemOk,
    'gopher root menu well-formed (typed items, dot terminator, close)',
    `lines=${lines.length} first="${oneLine(lines[0])}" last="${oneLine(lines.at(-1))}"`, 'src/net/gopher.js');
  const txt = await oneShot(ports.gopher, 'about.txt\r\n');
  check(txt.closed && txt.text.length > 10 && !/^3/.test(txt.text), 'gopher text selector served locally, then close',
    `reply="${oneLine(txt.text, 100)}"`, 'src/net/gopher.js');
});
await section('ident', async () => {
  const ok = await oneShot(ports.ident, '1234, 22\r\n');
  check(ok.closed && ok.bannerBytes === 0 && /^1234, 22 : USERID : UNIX : \S+\r\n$/.test(ok.text),
    'ident well-formed pair gets USERID UNIX reply, one-shot close', `reply="${oneLine(ok.text)}" closed=${ok.closed}`, 'src/net/ident.js:20');
  const bad = await oneShot(ports.ident, 'garbage\r\n');
  check(bad.closed && /^0, 0 : ERROR : INVALID-PORT\r\n$/.test(bad.text),
    'ident garbage gets normalised ERROR INVALID-PORT, close', `reply="${oneLine(bad.text)}"`, 'src/net/ident.js:25');
});
await section('tftp', async () => {
  const query = (filename) => new Promise((resolve, reject) => {
    const s = createSocket('udp4'); const t0 = Date.now();
    const timer = setTimeout(() => { try { s.close(); } catch { } reject(new Error('tftp timeout')); }, 8000);
    s.on('message', (m, rinfo) => { clearTimeout(timer); try { s.close(); } catch { } resolve({ ms: Date.now() - t0, opcode: m.readUInt16BE(0), block: m.length >= 4 ? m.readUInt16BE(2) : null, fromPort: rinfo.port, payload: Buffer.from(m.subarray(4)) }); });
    s.on('error', reject);
    s.send(Buffer.concat([Buffer.from([0, 1]), Buffer.from(`${filename}\0octet\0`)]), ports.tftp, HOST);
  });
  const rrq = await query('config.txt');
  const body = rrq.payload.toString('latin1');
  check(rrq.opcode === 3 && rrq.block === 1 && rrq.fromPort !== ports.tftp && body.includes(`domain=${domain}`),
    'tftp RRQ served DATA block 1 from ephemeral TID port',
    `opcode=${rrq.opcode} block=${rrq.block} fromPort=${rrq.fromPort} (listener ${ports.tftp}) head="${oneLine(body, 80)}"`, 'src/net/tftp.js:29');
  const miss = await query('nosuchfilezz.bin');
  check(miss.opcode === 5, 'tftp unknown file gets ERROR packet', `opcode=${miss.opcode} code=${miss.block} msg="${oneLine(miss.payload.toString('latin1'))}"`, 'src/net/tftp.js:33');
});

// --- LDAP (minimal BER) ---
const berLen = (n) => { if (n < 0x80) return Buffer.from([n]); const b = []; for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff); return Buffer.from([0x80 | b.length, ...b]); };
const berTlv = (tag, content) => Buffer.concat([Buffer.from([tag]), berLen(content.length), content]);
const berSeq = (...ps) => berTlv(0x30, Buffer.concat(ps));
const berOctet = (v) => berTlv(0x04, Buffer.isBuffer(v) ? v : Buffer.from(String(v)));
const berInt = (n) => { const b = []; let v = BigInt(n); if (v === 0n) return berTlv(0x02, Buffer.from([0])); for (; v > 0n; v >>= 8n) b.unshift(Number(v & 0xffn)); return berTlv(0x02, Buffer.from(b)); };
const berEnum = (n) => berTlv(0x0a, Buffer.concat([berInt(n).subarray(2)]));
const berBool = (v) => berTlv(0x01, Buffer.from([v ? 0xff : 0]));
function berParse(buf) {
  const readNode = (off, end) => {
    const tag = buf[off]; let p = off + 1;
    let len = buf[p++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[p++]; }
    const node = { tag, value: buf.subarray(p, p + len), children: [], end: p + len };
    if (tag & 0x20) { let co = p; while (co < node.end) { const ch = readNode(co, node.end); node.children.push(ch); co = ch.end; } }
    return node;
  };
  return readNode(0, buf.length);
}
const berIntVal = (node) => { let v = 0; for (const b of node.value) v = v * 256 + b; return v; };
async function ldapSession(ops) {
  const c = await connectConn(ports.ldap);
  const results = [];
  for (const op of ops) {
    const markLen = c.buf.length;
    await c.send(op());
    // read one BER message: wait, then try-parse framed length
    await c.waitFor((s) => {
      if (s.buf.length < markLen + 2) return false;
      let p = markLen + 1; let len = s.buf[p++];
      if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n && p < s.buf.length; i++) len = len * 256 + s.buf[p++]; }
      return s.buf.length >= markLen + (p - markLen) + len;
    }, 9000);
    let p = markLen + 1; let len = c.buf[p++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + c.buf[p++]; }
    const msg = Buffer.from(c.buf.subarray(markLen, markLen + (p - markLen) + len)); c.buf = c.buf.subarray(markLen + (p - markLen) + len);
    results.push(berParse(msg));
  }
  return { c, results };
}
await section('ldap', async () => {
  const bindMsg = (id) => berSeq(berInt(id), berTlv(0x60, Buffer.concat([berInt(3), berOctet(''), berTlv(0x80, Buffer.alloc(0))])));
  const searchMsg = (id) => berSeq(berInt(id), berTlv(0x63, Buffer.concat([
    berOctet(''), berEnum(0), berEnum(0), berInt(0), berInt(0), berBool(false),
    berTlv(0x87, Buffer.from('objectClass')), berSeq(berOctet('*')),
  ])));
  const { c, results } = await ldapSession([() => bindMsg(1), () => searchMsg(2)]);
  const bindResp = results[0].children[1];
  const bindResult = bindResp.children[0] ? berIntVal(bindResp.children[0]) : -1;
  check(bindResp.tag === 0x61 && bindResult === 0, 'ldap anonymous BindRequest accepted with result 0',
    `bindTag=0x${bindResp.tag.toString(16)} result=${bindResult}`, 'src/net/ldap.js:27');
  // SearchResultEntry(0x64) attrs + Done(0x65): our one-message reader took
  // only the first message after search; read a second message if present
  // by re-sending is wrong, so collect any already-buffered extra messages.
  let rootAttrs = {}, doneResult = null;
  const collect = (node) => {
    const op = node.children[1]; if (!op) return;
    if (op.tag === 0x64) {
      const attrSeq = op.children[1];
      if (attrSeq) for (const a of attrSeq.children) {
        const name = a.children[0]?.value.toString() || '';
        const vals = (a.children[1]?.children || []).map((v) => v.value.toString());
        rootAttrs[name] = vals;
      }
    }
    if (op.tag === 0x65) doneResult = berIntVal(op.children[0]);
  };
  results.forEach(collect);
  // drain any further complete messages still buffered (entry+done may follow msg2)
  await sleep(600);
  while (c.buf.length >= 2) {
    let p = 1; let len = c.buf[p++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n && p < c.buf.length; i++) len = len * 256 + c.buf[p++]; if (c.buf.length < p + len) break; }
    else if (c.buf.length < p + len) break;
    const msg = Buffer.from(c.buf.subarray(0, p + len)); c.buf = c.buf.subarray(p + len);
    try { collect(berParse(msg)); } catch { /* stop */ }
    if (doneResult !== null) break;
  }
  const nc = rootAttrs.namingContexts || [];
  check(doneResult === 0 && ('namingContexts' in rootAttrs || 'supportedExtension' in rootAttrs || 'objectClass' in rootAttrs),
    'ldap rootDSE search answers entries and done result 0',
    `done=${doneResult} namingContexts=[${nc.join(',')}] attrs=[${Object.keys(rootAttrs).join(',')}]`, 'src/net/ldap.js:38');
  V.ldapStartTlsAdvertised = (rootAttrs.supportedExtension || []).some((v) => v.includes('1.3.6.1.4.1.1466.20037'));
  c.destroy();
  const ext = await ldapSession([() => bindMsg(1), () => berSeq(berInt(2), berTlv(0x77, berTlv(0x80, Buffer.from('1.3.6.1.4.1.1466.20037'))))]);
  const extOp = ext.results[1].children[1];
  const extResult = extOp?.children[0] ? berIntVal(extOp.children[0]) : -1;
  check(extResult === 52 && !V.ldapStartTlsAdvertised,
    'ldap StartTLS extended request refused 52 and never advertised',
    `result=${extResult} advertised=${V.ldapStartTlsAdvertised} (expected unavailable=52, no supportedExtension OID)`, 'src/net/ldap.js:45');
  ext.c.destroy();
});

// --- Redis ---
function respEncode(...args) {
  const parts = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) { const b = Buffer.from(String(a)); parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n')); }
  return Buffer.concat(parts);
}
class RespConn {
  constructor(c) { this.c = c; }
  async readReply() {
    const { buf: t } = await this.c.readBytes(1);
    const type = String.fromCharCode(t[0]);
    if (type === '+' || type === '-' || type === ':') return { type, value: await this.c.readLine() };
    if (type === '$') {
      const len = Number(await this.c.readLine());
      if (len < 0) return { type, value: null };
      const { buf } = await this.c.readBytes(len + 2);
      return { type, value: buf.subarray(0, len).toString('utf8') };
    }
    if (type === '*') {
      const n = Number(await this.c.readLine());
      if (n < 0) return { type, value: null };
      const arr = [];
      for (let i = 0; i < n; i++) arr.push(await this.readReply());
      return { type, value: arr };
    }
    throw new Error(`resp type ${type}`);
  }
  async cmd(...args) { await this.c.send(respEncode(...args)); return this.readReply(); }
}
await section('redis', async () => {
  const c = await connectConn(ports.redis);
  const r = new RespConn(c);
  const ping = await r.cmd('PING');
  check(ping.type === '-' && /^NOAUTH/.test(ping.value), 'redis PING pre-auth is NOAUTH', `reply=${oneLine(ping.value)}`, 'src/net/redis.js:2401');
  const defaultPass = world.pick(REDIS_WEAK, 'redis', 'default-pass');
  const auth = await r.cmd('AUTH', defaultPass);
  check(auth.type === '+', 'redis AUTH with decoy password accepted', `reply=${oneLine(auth.value)}`, 'src/net/redis.js:1053');
  const info = await r.cmd('INFO');
  const infoText = info.value || '';
  const kv = {};
  for (const line of infoText.split('\r\n')) { const i = line.indexOf(':'); if (i > 0) kv[line.slice(0, i)] = line.slice(i + 1); }
  V.redisVersion = kv.redis_version || ''; V.redisOs = kv.os || '';
  const hello = await r.cmd('HELLO', '2');
  const helloVals = Array.isArray(hello.value) ? hello.value.map((v) => v?.value) : [];
  let helloVersion = '';
  for (let i = 0; i < helloVals.length - 1; i += 2) if (helloVals[i] === 'version') helloVersion = helloVals[i + 1];
  // Real Redis RESP2 HELLO flattens key/value pairs (14 elements for 7 pairs);
  // the value at index 3 is the version in that shape.
  if (!helloVersion && helloVals.length === 14) helloVersion = helloVals[3];
  check(helloVals.length === 14 && helloVersion === kv.redis_version,
    'redis HELLO 2 flattens key/value pairs like real Redis (14 elements)',
    `hello2=[${helloVals.join(',')}] length=${helloVals.length} expected 14 alternating key/value elements`, 'src/net/redis.js:1427');
  const fragOk = Math.abs(Number(kv.mem_fragmentation_ratio) - Number(kv.used_memory_rss) / Math.max(1, Number(kv.used_memory))) < 0.02;
  const peakOk = Number(kv.used_memory_peak) >= Number(kv.used_memory) && Number(kv.used_memory_peak) >= Number(kv.used_memory_rss);
  const upOk = Number(kv.uptime_in_days) === Math.floor(Number(kv.uptime_in_seconds) / 86400);
  check(!!kv.redis_version && kv.arch_bits === '64' && fragOk && peakOk && upOk,
    'redis INFO coherent (version present, arch, memory arithmetic, uptime)',
    `redis_version=${kv.redis_version} os=${kv.os} gcc=${kv.gcc_version} tcp_port=${kv.tcp_port} (bound ${ports.redis}) frag=${kv.mem_fragmentation_ratio} fragOk=${fragOk} peakOk=${peakOk} upOk=${upOk}`, 'src/net/redis.js:1254');
  c.destroy();
});

// --- MySQL ---
const WEAK_POOL = ['password', 'admin123', 'letmein', 'changeme', 'qwerty123', 'P@ssw0rd', 'mysql123', 'secret99', 'toor1234', 'welcome1'];
class PktConn {
  constructor(c) { this.c = c; }
  async readPacket(timeout = 9000) {
    const { buf: h } = await this.c.readBytes(4, timeout);
    const len = h.readUIntLE(0, 3);
    const { buf } = await this.c.readBytes(len, timeout);
    return { seq: h[3], payload: buf };
  }
  sendPacket(payload, seq) {
    const h = Buffer.alloc(4); h.writeUIntLE(payload.length, 0, 3); h[3] = seq & 0xff;
    this.c.sock.write(Buffer.concat([h, payload]));
  }
}
function mysqlParseHandshake(p) {
  let pos = 1;
  const vEnd = p.indexOf(0, pos); const version = p.toString('utf8', pos, vEnd); pos = vEnd + 1;
  const threadId = p.readUInt32LE(pos); pos += 4;
  const salt1 = p.subarray(pos, pos + 8); pos += 8; pos += 1;
  const capsLow = p.readUInt16LE(pos); pos += 2; pos += 1; pos += 2;
  const capsHigh = p.readUInt16LE(pos); pos += 2;
  const authLen = p[pos]; pos += 1; pos += 10;
  const salt2 = p.subarray(pos, pos + 12); pos += 12; pos += 1;
  const plugin = p.indexOf(0, pos) >= 0 ? p.toString('utf8', pos, p.indexOf(0, pos)) : p.toString('utf8', pos);
  return { version, threadId, salt: Buffer.concat([salt1, salt2]), caps: ((capsHigh << 16) | capsLow) >>> 0, authLen, plugin };
}
const sha1 = (b) => createHash('sha1').update(b).digest();
const sha256b = (b) => createHash('sha256').update(b).digest();
const xorBuf = (a, b) => Buffer.from(a.map((x, i) => x ^ b[i % b.length]));
function cachingScramble(pw, salt) {
  const s1 = sha256b(Buffer.from(pw)); const s2 = sha256b(s1);
  return xorBuf(s1, sha256b(Buffer.concat([salt, s2])));
}
function nativeScramble(pw, salt) {
  const s1 = sha1(Buffer.from(pw)); return xorBuf(s1, sha1(Buffer.concat([salt, sha1(s1)])));
}
function mysqlAuthResponse(user, scramble, plugin = 'caching_sha2_password') {
  // PROTOCOL_41|SECURE_CONNECTION|PLUGIN_AUTH|PLUGIN_AUTH_LENENC (no CONNECT_WITH_DB: no db field follows)
  const f = 0x00288200;
  const head = Buffer.alloc(32); head.writeUInt32LE(f >>> 0, 0); head.writeUInt32LE(0x01000000, 4); head[8] = 0xff;
  const lenenc = (n) => n < 0xfb ? Buffer.from([n]) : Buffer.from([0xfc, n & 0xff, n >> 8]);
  return Buffer.concat([head, Buffer.from(`${user}\0`), lenenc(scramble.length), scramble, Buffer.from(`${plugin}\0`)]);
}
async function mysqlAttempt(user, password) {
  const c = await connectConn(ports.mysql);
  const pc = new PktConn(c);
  const hs = await pc.readPacket();
  const info = mysqlParseHandshake(hs.payload);
  const scramble = cachingScramble(password, info.salt);
  const t0 = Date.now();
  pc.sendPacket(mysqlAuthResponse(user, scramble), 1);
  let seq = 1; const seen = [];
  for (;;) {
    const pkt = await pc.readPacket(12000);
    seen.push(`0x${pkt.payload[0].toString(16)}`);
    if (pkt.payload[0] === 0xfe) { // AuthSwitchRequest
      const z = pkt.payload.indexOf(0, 1);
      const plugin = pkt.payload.toString('utf8', 1, z);
      let salt = pkt.payload.subarray(z + 1); if (salt.length && salt[salt.length - 1] === 0) salt = salt.subarray(0, salt.length - 1);
      const scr = plugin === 'mysql_native_password' ? nativeScramble(password, salt) : cachingScramble(password, salt);
      pc.sendPacket(scr, pkt.seq + 1); seq = pkt.seq + 1; continue;
    }
    if (pkt.payload[0] === 0x01 && pkt.payload[1] === 3) { seq = pkt.seq; continue; } // fast-auth success, OK follows
    if (pkt.payload[0] === 0x01 && pkt.payload[1] === 4) { pc.sendPacket(Buffer.concat([Buffer.from(password), Buffer.from([0])]), pkt.seq + 1); continue; }
    const ms = Date.now() - t0;
    const out = { info, ms, seen, first: pkt.payload[0], seq: pkt.seq };
    if (pkt.payload[0] === 0xff) { out.errCode = pkt.payload.readUInt16LE(1); out.errState = pkt.payload.toString('ascii', 4, 9); out.errMsg = pkt.payload.toString('utf8', 9); }
    c.destroy();
    void seq;
    return out;
  }
}
async function mysqlQueryVersion() {
  const c = await connectConn(ports.mysql);
  const pc = new PktConn(c);
  const hs = await pc.readPacket();
  const info = mysqlParseHandshake(hs.payload);
  const rootPw = world.pick(WEAK_POOL, 'mysql-pw', 'root');
  pc.sendPacket(mysqlAuthResponse('root', cachingScramble(rootPw, info.salt)), 1);
  for (;;) {
    const pkt = await pc.readPacket(12000);
    if (pkt.payload[0] === 0xfe) {
      const z = pkt.payload.indexOf(0, 1); const plugin = pkt.payload.toString('utf8', 1, z);
      let salt = pkt.payload.subarray(z + 1); if (salt.length && salt[salt.length - 1] === 0) salt = salt.subarray(0, salt.length - 1);
      pc.sendPacket(plugin === 'mysql_native_password' ? nativeScramble(rootPw, salt) : cachingScramble(rootPw, salt), pkt.seq + 1); continue;
    }
    if (pkt.payload[0] === 0x01) continue;
    if (pkt.payload[0] !== 0x00) { c.destroy(); throw new Error(`mysql login failed first=0x${pkt.payload[0].toString(16)}`); }
    break;
  }
  pc.sendPacket(Buffer.concat([Buffer.from([0x03]), Buffer.from('SELECT @@version')]), 0);
  const first = await pc.readPacket();
  const colCount = first.payload[0] < 0xfb ? first.payload[0] : null;
  if (colCount === null || first.payload[0] === 0xff) { c.destroy(); throw new Error('mysql query answered ERR, no result set'); }
  for (let i = 0; i < colCount; i++) await pc.readPacket();
  await pc.readPacket(); // EOF after coldefs
  const rowPkt = await pc.readPacket();
  c.destroy();
  // text row: lenenc-strings; first column is the version string
  let pos = 0; const b0 = rowPkt.payload[pos++];
  let vlen;
  if (b0 < 0xfb) vlen = b0; else if (b0 === 0xfc) { vlen = rowPkt.payload.readUInt16LE(pos); pos += 2; } else throw new Error('unexpected row encoding');
  return { info, version: rowPkt.payload.toString('utf8', pos, pos + vlen) };
}
await section('mysql', async () => {
  const attempts = [];
  for (let i = 0; i < 4; i++) attempts.push(await mysqlAttempt('nosuchuserzz', 'wrong-password-99'));
  const info = attempts[0].info;
  V.mysqlVersion = info.version; V.mysqlSalt1 = info.salt.toString('hex');
  const coreCaps = 0x00080200 | 0x8000 | 0x80000 | 0x200000;
  check(info.plugin === 'caching_sha2_password' && /^8\.0\.\d+$/.test(info.version) && info.salt.length === 20 && !info.salt.includes(0)
    && (info.caps & coreCaps) === coreCaps,
  'mysql handshake coherent: 8.0.x version, caching_sha2 plugin, 20-byte salt, core caps',
    `version=${info.version} plugin=${info.plugin} caps=0x${info.caps.toString(16)} authLen=${info.authLen} salt=${info.salt.toString('hex').slice(0, 16)}... sslBit=${!!(info.caps & 0x800)}`, 'src/net/mysql.js:299');
  const med = median(attempts.map((a) => a.ms));
  check(attempts.every((a) => a.first === 0xff && a.errCode === 1045) && med > 50,
    'mysql auth failure is ERR 1045 after a tarpit delay (>50ms)',
    `attempts=[${attempts.map((a) => `${a.ms}ms seq=${a.seen.join('>')} err=${a.errCode}/${a.errState}`).join(', ')}] median=${med}ms`, 'src/net/mysql.js:2292');
  if (attempts.some((a) => a.seen.includes('0x1'))) report('WARN', 'mysql sent AuthMoreData 0x01 before rejecting a bad password',
    `sequences=${attempts.map((a) => a.seen.join('>')).join(' / ')} (documented v1 giveaway, mysql.md section 8)`, 'src/net/mysql.js:2290');
  const secondSalt = attempts[1].info.salt.toString('hex');
  V.mysqlSalt1b = secondSalt;
  check(secondSalt !== V.mysqlSalt1, 'mysql salt differs per connection (recorded)',
    `conn1=${V.mysqlSalt1.slice(0, 16)}... conn2=${secondSalt.slice(0, 16)}...`, 'src/net/mysql.js');
  const q = await mysqlQueryVersion();
  check(q.version === info.version, 'mysql SELECT @@version equals the handshake version string',
    `handshake=${info.version} query=${q.version}`, 'src/net/mysql.js:1156');
});

// --- PostgreSQL ---
function pgFrame(type, payload) { const b = Buffer.alloc(5 + payload.length); b[0] = type.charCodeAt(0); b.writeInt32BE(payload.length + 4, 1); payload.copy(b, 5); return b; }
const pgCstr = (s) => Buffer.concat([Buffer.from(String(s)), Buffer.from([0])]);
function pgPrestart(code) { const b = Buffer.alloc(8); b.writeInt32BE(8, 0); b.writeInt32BE(code, 4); return b; }
function pgStartup(user, database) {
  const body = Buffer.concat([pgCstr('user'), pgCstr(user), pgCstr('database'), pgCstr(database), Buffer.from([0])]);
  const b = Buffer.alloc(8 + body.length); b.writeInt32BE(body.length + 8, 0); b.writeInt32BE(196608, 4); body.copy(b, 8); return b;
}
class PgConn {
  constructor(c) { this.c = c; }
  async readMsg(timeout = 12000) {
    const { buf: h } = await this.c.readBytes(5, timeout);
    const len = h.readInt32BE(1);
    const { buf } = await this.c.readBytes(len - 4, timeout);
    return { type: String.fromCharCode(h[0]), payload: buf };
  }
  async readUntil(type, timeout = 12000) {
    const out = [];
    for (;;) { const m = await this.readMsg(timeout); out.push(m); if (m.type === type) return out; }
  }
  send(buf) { return this.c.send(buf); }
}
function pgParseParams(msgs) {
  const map = {};
  for (const m of msgs) if (m.type === 'S') { const z = m.payload.indexOf(0); const k = m.payload.toString('utf8', 0, z); const z2 = m.payload.indexOf(0, z + 1); map[k] = m.payload.toString('utf8', z + 1, z2); }
  return map;
}
async function pgLogin(conn, user = 'alice', database = 'appdb', password = 'password') {
  const pg = new PgConn(conn);
  await pg.send(pgStartup(user, database));
  const first = await pg.readMsg();
  if (first.type !== 'R') throw new Error(`pg auth message expected, got ${first.type}`);
  const method = first.payload.readInt32BE(0);
  if (method === 3) await pg.send(pgFrame('p', pgCstr(password)));
  else if (method === 5) {
    const salt = first.payload.subarray(4, 8);
    const inner = createHash('md5').update(Buffer.from(password + user)).digest('hex');
    const resp = `md5${createHash('md5').update(Buffer.concat([Buffer.from(inner), salt])).digest('hex')}`;
    await pg.send(pgFrame('p', pgCstr(resp)));
  } else if (method !== 0) throw new Error(`pg unsupported auth method ${method}`);
  const msgs = [];
  if (method === 0) msgs.push(first);
  for (;;) {
    const m = await pg.readMsg();
    msgs.push(m);
    if (m.type === 'E') {
      const fields = {}; let pos = 0;
      while (pos < m.payload.length && m.payload[pos] !== 0) { const code = String.fromCharCode(m.payload[pos++]); const z = m.payload.indexOf(0, pos); fields[code] = m.payload.toString('utf8', pos, z); pos = z + 1; }
      throw new Error(`pg auth rejected ${fields.C || '?'}: ${fields.M || ''}`);
    }
    if (m.type === 'Z') break;
  }
  return { pg, msgs, method, params: pgParseParams(msgs) };
}
async function pgQuery(pg, sql) {
  await pg.send(pgFrame('Q', pgCstr(sql)));
  const msgs = await pg.readUntil('Z');
  const rows = [];
  for (const m of msgs) if (m.type === 'D') {
    const n = m.payload.readInt16BE(0); let pos = 2; const row = [];
    for (let i = 0; i < n; i++) { const len = m.payload.readInt32BE(pos); pos += 4; row.push(len < 0 ? null : m.payload.toString('utf8', pos, pos + len)); if (len >= 0) pos += len; }
    rows.push(row);
  }
  return { msgs, rows };
}
await section('postgresql', async () => {
  // SSLRequest behaviour + TLS upgrade
  const raw = await connectConn(ports.postgresql);
  await raw.send(pgPrestart(80877103));
  const { buf: sb } = await raw.readBytes(1);
  const sslByte = String.fromCharCode(sb[0]);
  let cert = null, tlsErr = null, pgViaTls = null;
  if (sslByte === 'S') {
    try {
      cert = await upgradeTls(raw, `db.${domain}`);
      V.pgFp1 = cert.fingerprint; V.pgCn = cert.cn;
      const tlsConn = new Conn(cert.sock);
      pgViaTls = await pgLogin(tlsConn, 'alice', 'appdb', 'password');
      const vq = await pgQuery(pgViaTls.pg, 'SELECT version()');
      V.pgVersionRow = vq.rows[0]?.[0] || '';
      tlsConn.destroy();
    } catch (e) { tlsErr = e; raw.destroy(); }
  } else raw.destroy();
  check((sslByte === 'S' && cert && !tlsErr) || sslByte === 'N',
    'postgresql SSLRequest answered consistently (S + working TLS, or N)',
    `byte='${sslByte}' cn=${cert?.cn || 'none'} fp=${(cert?.fingerprint || '').slice(0, 26)} pgViaTlsVersion="${oneLine(V.pgVersionRow || tlsErr?.message || '')}" (PLAN table assumed 'N'; module intentionally upgrades)`, 'src/net/postgresql.js:1287');
  // GSSENCRequest -> N
  const g = await connectConn(ports.postgresql);
  await g.send(pgPrestart(80877104));
  const { buf: gb } = await g.readBytes(1);
  check(gb[0] === 0x4e, 'postgresql GSSENCRequest declined with N', `byte='${String.fromCharCode(gb[0])}'`, 'src/net/postgresql.js:1281');
  g.destroy();
  // plaintext startup: ParameterStatus vs SELECT version() vs SHOW
  const plain = await connectConn(ports.postgresql);
  const login = await pgLogin(plain, 'alice', 'appdb', 'password');
  const params = login.params;
  const sv = params.server_version || '';
  const svn = params.server_version_num || '';
  const vq = await pgQuery(login.pg, 'SELECT version()');
  const vrow = vq.rows[0]?.[0] || '';
  const sq = await pgQuery(login.pg, 'SHOW server_version');
  const srow = sq.rows[0]?.[0] || '';
  const expectNum = sv ? String((Number(sv.split('.')[0]) || 0) * 10000 + (Number(sv.split('.')[1]) || 0)) : '';
  check(!!sv && vrow.includes(sv) && srow === sv,
    'postgresql server_version coherent across ParameterStatus, version() and SHOW',
    `parameterStatus=${sv} versionNum=${svn || '(absent)'} expectedNum=${expectNum} versionRow="${oneLine(vrow, 80)}" show=${srow} authMethod=${login.method}`, 'src/net/postgresql.js:217');
  if (svn && expectNum && svn !== expectNum) report('WARN', 'postgresql server_version_num inconsistent with server_version',
    `server_version=${sv} server_version_num=${svn} expected=${expectNum}`, 'src/net/postgresql.js:276');
  check(login.method !== 0, 'postgresql demands a password (no trust auth)',
    `authMethod=${login.method} (${login.method === 3 ? 'cleartext' : login.method === 5 ? 'md5' : 'other'}) over plaintext`, 'src/net/postgresql.js');
  plain.destroy();
});

// --- SMB ---
function smbHdr2(command, mid = 1) {
  const h = Buffer.alloc(64);
  h.write('\xfeSMB', 0, 'latin1'); h.writeUInt16LE(64, 4); h.writeUInt16LE(1, 6);
  h.writeUInt16LE(command, 12); h.writeUInt16LE(32, 14); h.writeBigUInt64LE(BigInt(mid), 24);
  return h;
}
const smbAlign8 = (n) => (n + 7) & ~7;
function smbNegotiateBody(dialects, contexts = []) {
  const fixedLen = 36 + dialects.length * 2 + (contexts.length ? 8 : 0);
  const parts = [];
  let rel = fixedLen;
  const ctxStart = contexts.length ? smbAlign8(64 + fixedLen) : 0;
  if (contexts.length) rel = ctxStart - 64;
  const ctxData = (type) => {
    if (type === 1) { const d = Buffer.alloc(38); d.writeUInt16LE(1, 0); d.writeUInt16LE(32, 2); d.writeUInt16LE(1, 4); return d; }
    if (type === 2) { const d = Buffer.alloc(8); d.writeUInt16LE(3, 0); [2, 3, 0].forEach((c, i) => d.writeUInt16LE(c, 2 + i * 2)); return d; }
    if (type === 8) { const d = Buffer.alloc(4); d.writeUInt16LE(1, 0); return d; }
    if (type === 3) { const d = Buffer.alloc(10); d.writeUInt16LE(1, 0); d.writeUInt16LE(1, 8); return d; }
    if (type === 5) return Buffer.from('ATTACKER-PC', 'utf16le');
    return Buffer.alloc(0);
  };
  for (const type of contexts) {
    const data = ctxData(type); const h = Buffer.alloc(8); h.writeUInt16LE(type, 0); h.writeUInt16LE(data.length, 2);
    const entry = Buffer.concat([h, data]);
    const pad = smbAlign8(rel + entry.length) - (rel + entry.length);
    parts.push(entry, Buffer.alloc(pad)); rel += entry.length + pad;
  }
  const body = Buffer.alloc(rel);
  body.writeUInt16LE(36, 0); body.writeUInt16LE(dialects.length, 2); body.writeUInt16LE(1, 4);
  dialects.forEach((d, i) => body.writeUInt16LE(d, 36 + i * 2));
  if (contexts.length) {
    const dEnd = 36 + dialects.length * 2;
    body.writeUInt32LE(ctxStart, dEnd); body.writeUInt16LE(contexts.length, dEnd + 4);
    let at = ctxStart - 64; for (const p of parts) { p.copy(body, at); at += p.length; }
  }
  return body;
}
async function smbNegotiate(port, dialects, contexts = []) {
  const c = await connectConn(port);
  const payload = Buffer.concat([smbHdr2(0), smbNegotiateBody(dialects, contexts)]);
  const frame = Buffer.alloc(4 + payload.length); frame[0] = 0; frame.writeUIntBE(payload.length, 1, 3); payload.copy(frame, 4);
  await c.send(frame);
  const { buf: h } = await c.readBytes(4);
  const len = h.readUIntBE(1, 3);
  const { buf: resp } = await c.readBytes(len);
  c.destroy();
  const body = resp.subarray(64);
  const out = {
    status: resp.readUInt32LE(8) >>> 0, dialect: body.length >= 6 ? body.readUInt16LE(4) : null,
    secMode: body.length >= 4 ? body.readUInt16LE(2) : null, guid: body.length >= 24 ? body.subarray(8, 24).toString('hex') : '',
    caps: body.length >= 28 ? body.readUInt32LE(24) : null,
    maxRead: body.length >= 32 ? body.readUInt32LE(28) : null,
    systemTime: body.length >= 48 ? body.readBigUInt64LE(40) : null,
    ctxTypes: [],
  };
  if (body.length >= 64 && out.dialect === 0x0311) {
    const count = body.readUInt16LE(6); const off = body.readUInt32LE(60);
    let p = off - 64;
    for (let i = 0; i < count; i++) { const type = body.readUInt16LE(p), ln = body.readUInt16LE(p + 2); out.ctxTypes.push(type); p = smbAlign8(p + 8 + ln); }
  }
  return out;
}
await section('smb', async () => {
  const n = await smbNegotiate(ports.smb, [0x0202, 0x0210, 0x0300, 0x0302, 0x0311], [1, 2, 8, 3, 5]);
  V.smbGuid1 = n.guid;
  check(n.status === 0 && n.dialect === 0x0311 && n.secMode === 1 && n.maxRead === 65536,
    'smb negotiate 3.1.1 plausible (dialect, signing enabled-not-required, 64KiB max)',
    `status=0x${n.status.toString(16)} dialect=0x${n.dialect?.toString(16)} secMode=0x${n.secMode?.toString(16)} caps=0x${n.caps?.toString(16)} maxRead=${n.maxRead} guid=${n.guid}`, 'src/net/smb.js');
  // Encryption context (8) is deliberately NOT echoed: selecting a cipher we
  // do not negotiate breaks smbclient at negotiate time; omitting it keeps
  // the session plaintext, which is what this listener implements.
  check(JSON.stringify(n.ctxTypes) === JSON.stringify([1]),
    'smb negotiate echoes only preauth (encryption deliberately not selected; signing is not a negotiate context)',
    `echoed=[${n.ctxTypes.join(',')}] offered=[1,2,8,3,5]`, 'src/net/smb.js');
  const old = await smbNegotiate(ports.smb, [0x0202]);
  check(old.status === 0 && old.dialect === 0x0202 && old.caps === 1,
    'smb negotiate 2.0.2-only client gets 2.0.2 with DFS-only caps',
    `dialect=0x${old.dialect?.toString(16)} caps=0x${old.caps?.toString(16)}`, 'src/net/smb.js');
  const bad = await smbNegotiate(ports.smb, [0x9999]);
  check(bad.status === 0xc00000bb, 'smb unsupported dialect refused STATUS_NOT_SUPPORTED',
    `status=0xc00000bb expected, got 0x${bad.status.toString(16)}`, 'src/net/smb.js');
});

// --- TDS ---
const tdsSwap = (b) => ((b & 0x0f) << 4) | ((b >> 4) & 0x0f);
function tdsFrame(type, payload, id = 1) {
  const h = Buffer.alloc(8); h[0] = type; h[1] = 1; h.writeUInt16BE(payload.length + 8, 2); h[6] = id;
  return Buffer.concat([h, payload]);
}
function tdsPreLogin(encryption = 0) {
  const version = Buffer.alloc(6); version[0] = 15; version.writeUInt16BE(2000, 2); version.writeUInt16BE(5, 4);
  const entries = [[0, version], [1, Buffer.from([encryption])], [2, Buffer.from('\0')], [3, Buffer.alloc(4)], [4, Buffer.from([0])]];
  let offset = entries.length * 5 + 1; const heads = [], datas = [];
  for (const [token, data] of entries) { const h = Buffer.alloc(5); h[0] = token; h.writeUInt16BE(offset, 1); h.writeUInt16BE(data.length, 3); heads.push(h); datas.push(data); offset += data.length; }
  return tdsFrame(0x12, Buffer.concat([...heads, Buffer.from([0xff]), ...datas]));
}
function tdsLogin(user, password) {
  const order = ['hostName', 'userName', 'password', 'appName', 'serverName', 'unused', 'cltIntName', 'language', 'database'];
  const fields = { hostName: 'WS-1', userName: user, appName: 'sqlcmd', serverName: 'srv', unused: '', cltIntName: 'ODBC', language: '', database: '' };
  const bufs = order.map((n) => n === 'password'
    ? Buffer.from(Buffer.from(password, 'utf16le'), (b) => tdsSwap(b) ^ 0xa5)
    : Buffer.from(fields[n] || '', 'utf16le'));
  const header = Buffer.alloc(94); let ib = 94;
  order.forEach((n, i) => { const b = bufs[i]; header.writeUInt16LE(ib, 36 + i * 4); header.writeUInt16LE(b.length / 2, 36 + i * 4 + 2); ib += b.length; });
  header.writeUInt32LE(0x74000004, 4); header.writeUInt32LE(4096, 8); header.writeUInt32LE(1033, 32);
  const body = Buffer.concat([header, ...bufs]); body.writeUInt32LE(body.length, 0);
  return tdsFrame(0x10, body);
}
function tdsBatch(sql) {
  const ah = Buffer.alloc(8); ah.writeUInt16LE(8, 0);
  return tdsFrame(0x01, Buffer.concat([ah, Buffer.from(sql, 'utf16le')]));
}
class TdsConn {
  constructor(c) { this.c = c; }
  async readMessage(timeout = 12000) {
    const payloads = [];
    for (;;) {
      const { buf: h } = await this.c.readBytes(8, timeout);
      const len = h.readUInt16BE(2); const status = h[1];
      const { buf } = await this.c.readBytes(len - 8, timeout);
      payloads.push(buf);
      if (status & 1) break;
    }
    return Buffer.concat(payloads);
  }
}
function tdsParsePreLogin(payload) {
  const options = []; let p = 0;
  for (;;) {
    const token = payload[p++];
    if (token === 0xff) break;
    const off = payload.readUInt16BE(p), len = payload.readUInt16BE(p + 2); p += 4;
    options.push({ token, data: payload.subarray(off, off + len) });
  }
  return options;
}
function tdsTokenRows(buf) {
  const rows = []; let cols = null; let i = 0;
  const u16 = () => { const v = buf.readUInt16LE(i); i += 2; return v; };
  const bVar = () => { const n = buf[i++]; const s = buf.toString('utf16le', i, i + n * 2); i += n * 2; return s; };
  while (i < buf.length) {
    const t = buf[i++];
    if (t === 0xad) { const len = u16(); i += len; }
    else if (t === 0xe3) { const len = u16(); i += len; }
    else if (t === 0xaa || t === 0xab) { const len = u16(); i += len; }
    else if (t === 0xfd || t === 0xfe || t === 0xff) { i += 12; }
    else if (t === 0x79) { i += 4; }
    else if (t === 0x81) {
      const count = u16(); cols = [];
      if (count !== 0xffff) for (let k = 0; k < count; k++) {
        i += 6; const tb = buf[i++];
        let type;
        if (tb === 0x38) type = 'int';
        else if (tb === 0x26) { type = 'intn'; i++; }
        else if (tb === 0xe7) { type = 'str'; i += 7; }
        else if (tb === 0xa7) { type = 'str'; i += 7; }
        else throw new Error(`tds col type 0x${tb.toString(16)}`);
        cols.push({ type, name: bVar() });
      }
    } else if (t === 0xd1) {
      const row = [];
      for (const col of cols || []) {
        if (col.type === 'int') { row.push(buf.readInt32LE(i)); i += 4; }
        else if (col.type === 'intn') { const n = buf[i++]; row.push(buf.readIntLE(i, n)); i += n; }
        else { const n = u16(); row.push(n === 0xffff ? null : buf.toString('utf16le', i, (i += n))); }
      }
      rows.push(row);
    } else throw new Error(`tds token 0x${t.toString(16)}`);
  }
  return rows;
}
await section('tds', async () => {
  const c = await connectConn(ports.tds);
  const tc = new TdsConn(c);
  await c.send(tdsPreLogin(0));
  const prePayload = await tc.readMessage();
  const options = tdsParsePreLogin(prePayload);
  const verOpt = options.find((o) => o.token === 0x00);
  const encOpt = options.find((o) => o.token === 0x01);
  const tuple = verOpt ? `${verOpt.data[0]}.${verOpt.data[1]}.${verOpt.data.readUInt16BE(2)}.${verOpt.data.readUInt16BE(4)}` : '';
  check(!!verOpt && options[0].token === 0x00 && encOpt?.data[0] === 0x02,
    'tds PreLogin: VERSION first, encryption byte ENCRYPT_NOT_SUP on the plain path',
    `version=${tuple} encryption=0x${encOpt?.data[0]?.toString(16)} instances=${options.map((o) => o.token).join(',')}`, 'src/net/tds.js:201');
  const token = world.cred('db', world.hex(8, 'sid', '127.0.0.1'));
  await c.send(tdsLogin('alice', token));
  const loginPayload = await tc.readMessage();
  const loginOk = loginPayload[0] === 0xad;
  await c.send(tdsBatch('SELECT @@VERSION'));
  const batchPayload = await tc.readMessage();
  const rows = tdsTokenRows(batchPayload);
  const allText = rows.map((r) => r.join(' ')).join(' | ');
  check(loginOk && allText.includes(tuple),
    'tds PreLogin version tuple appears in @@VERSION rows',
    `loginAck=${loginOk} tuple=${tuple} rows="${oneLine(allText, 150)}"`, 'src/net/tds.js:434');
  c.destroy();
});

// --- memcached / mqtt / snmp / wireguard (listeners added after this audit) ---
function udpOnce(port, payload, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const s = createSocket('udp4'); const t0 = Date.now(); let done = false;
    const finish = (msg) => {
      if (done) return; done = true;
      try { s.close(); } catch { /* already closed */ }
      resolve({ msg, ms: Date.now() - t0 });
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    s.on('message', (m) => { clearTimeout(timer); finish(Buffer.from(m)); });
    s.on('error', () => { clearTimeout(timer); finish(null); });
    try { s.send(payload, port, HOST, () => {}); } catch { clearTimeout(timer); finish(null); }
  });
}

await section('memcached', async () => {
  const c = await connectConn(ports.memcached);
  await c.send('version\r\n');
  const verLine = await c.readLine();
  const ver = /^VERSION (\d+\.\d+\.\d+)$/.exec(verLine)?.[1] || '';
  V.memcachedVersion = ver;
  check(/^VERSION 1\.[456]\.\d+$/.test(verLine), 'memcached version reply shape sane (VERSION x.y.z)',
    `reply="${verLine}"`, 'src/net/memcached.js:358');
  await c.send('stats\r\n');
  const stats = {};
  for (;;) { const line = await c.readLine(); if (line === 'END') break; const m = /^STAT (\S+) (.+)$/.exec(line); if (m) stats[m[1]] = m[2]; }
  const pid = Number(stats.pid), uptime = Number(stats.uptime);
  check(Number.isInteger(pid) && pid > 0 && pid < 4194304 && Number.isInteger(uptime) && uptime >= 0 && uptime < 86400
    && stats.version === ver,
  'memcached stats pid/uptime plausible and version agrees with version cmd',
    `pid=${stats.pid} uptime=${stats.uptime}s statsVersion=${stats.version} time=${stats.time} curr_items=${stats.curr_items} cmd_get=${stats.cmd_get}`, 'src/net/memcached.js:306');
  const key = 'suspectprobe1', value = 'probe-value-1';
  await c.send(`set ${key} 0 0 ${value.length}\r\n${value}\r\n`);
  const stored = await c.readLine();
  await c.send(`get ${key}\r\n`);
  const valueLine = await c.readLine();
  const dataLine = await c.readLine();
  const endLine = await c.readLine();
  check(stored === 'STORED' && valueLine === `VALUE ${key} 0 ${value.length}` && dataLine === value && endLine === 'END',
    'memcached set/get roundtrip via raw client',
    `setReply="${stored}" valueLine="${valueLine}" data="${dataLine}" end="${endLine}"`, 'src/net/memcached.js:447');
  await c.send('nosuchcmdzz\r\n');
  const errLine = await c.readLine();
  check(/^ERROR(\r\n)?$/.test(errLine) || errLine === 'ERROR', 'memcached unknown command gets ERROR line (not hang)',
    `reply="${errLine}" closed=${c.closed}`, 'src/net/memcached.js:477');
  c.destroy();
});

await section('mqtt', async () => {
  const mqttRemLen = (n) => { const out = []; let v = n; do { let b = v % 128; v = Math.floor(v / 128); if (v > 0) b |= 0x80; out.push(b); } while (v > 0); return Buffer.from(out); };
  const mqttStr = (s) => { const b = Buffer.from(s); const h = Buffer.alloc(2); h.writeUInt16BE(b.length, 0); return Buffer.concat([h, b]); };
  const mqttPkt = (tf, body) => Buffer.concat([Buffer.from([tf]), mqttRemLen(body.length), body]);
  const keepalive = Buffer.alloc(2); keepalive.writeUInt16BE(60, 0);
  const connectBody = Buffer.concat([mqttStr('MQTT'), Buffer.from([4, 0x02]), keepalive, mqttStr('suspect-net-probe')]);
  const c = await connectConn(ports.mqtt);
  await c.send(mqttPkt(0x10, connectBody));
  const { buf: connack } = await c.readBytes(4);
  check(connack.toString('hex') === '20020000', 'mqtt CONNECT (3.1.1) gets CONNACK 0x20 0x02 0x00 0x00',
    `connack=0x${connack.toString('hex')} (expected 20020000)`, 'src/net/mqtt.js:304');
  await c.send(mqttPkt(0xc0, Buffer.alloc(0)));
  const { buf: pingresp } = await c.readBytes(2);
  check(pingresp.toString('hex') === 'd000', 'mqtt PINGREQ gets PINGRESP 0xD0 0x00',
    `pingresp=0x${pingresp.toString('hex')} (expected d000)`, 'src/net/mqtt.js:418');
  c.destroy();
  const g = await connectConn(ports.mqtt);
  await g.send(Buffer.from([0xf0, 0x00])); // reserved packet type 15, empty body
  const closed = await g.waitClose(4000);
  check(closed && g.text.length === 0, 'mqtt garbage packet: connection closed, no CONNACK',
    `closed=${closed} bytesReceived=${g.text.length} bufLen=${g.buf.length}`, 'src/net/mqtt.js:430');
  g.destroy();
});

// SNMP BER helpers reuse berTlv/berSeq/berInt/berOctet/berParse from the LDAP section.
const snmpOidContent = (arcs) => {
  const subs = [40 * arcs[0] + arcs[1], ...arcs.slice(2)]; const out = [];
  for (const sub of subs) { const st = [sub & 0x7f]; let v = sub >> 7; while (v > 0) { st.unshift((v & 0x7f) | 0x80); v >>= 7; } out.push(...st); }
  return Buffer.from(out);
};
const snmpOidDecode = (content) => {
  const subs = []; let v = 0;
  for (const b of content) { v = v * 128 + (b & 0x7f); if (!(b & 0x80)) { subs.push(v); v = 0; } }
  const f = subs[0];
  return [...(f < 40 ? [0, f] : f < 80 ? [1, f - 40] : [2, f - 80]), ...subs.slice(1)];
};
const snmpGetPkt = (community, reqId, arcs) => berSeq(berInt(1), berOctet(community),
  berTlv(0xa0, Buffer.concat([berInt(reqId), berInt(0), berInt(0),
    berSeq(berSeq(berTlv(0x06, snmpOidContent(arcs)), Buffer.from([5, 0])))])));
function snmpParseResp(buf) {
  const root = berParse(buf); const pdu = root.children[2];
  const vb = pdu.children[3]?.children[0];
  return {
    version: berIntVal(root.children[0]), community: root.children[1].value.toString('utf8'),
    pduTag: pdu.tag, reqId: berIntVal(pdu.children[0]), errStatus: berIntVal(pdu.children[1]),
    oid: vb ? snmpOidDecode(vb.children[0].value) : [],
    valueNode: vb ? vb.children[1] : null,
  };
}
await section('snmp', async () => {
  const oid = [1, 3, 6, 1, 2, 1, 1, 1, 0]; const reqId = 4660;
  const r = await udpOnce(ports.snmp, snmpGetPkt('public', reqId, oid), 4000);
  let parsed = null, parseErr = '';
  if (r.msg) { try { parsed = snmpParseResp(r.msg); } catch (e) { parseErr = e.message; } }
  const valStr = parsed?.valueNode?.tag === 0x04 ? parsed.valueNode.value.toString('utf8') : '';
  V.snmpSysDescr = valStr;
  check(!!parsed && parsed.pduTag === 0xa2 && parsed.reqId === reqId && parsed.errStatus === 0
    && parsed.oid.join('.') === oid.join('.') && parsed.valueNode?.tag === 0x04 && valStr.length > 0,
  'snmp GET sysDescr.0 (public, v2c) parses, request-id echoes, non-empty string value',
    `len=${r.msg?.length || 0} ms=${r.ms} reqId=${parsed?.reqId} errStatus=${parsed?.errStatus} oid=${parsed?.oid.join('.')} value="${oneLine(valStr, 80)}" ${parseErr}`, 'src/net/snmp.js:528');
  const wrong = await udpOnce(ports.snmp, snmpGetPkt('notpubliczz', 4661, oid), 2500);
  let wParsed = null;
  if (wrong.msg) { try { wParsed = snmpParseResp(wrong.msg); } catch { /* recorded below */ } }
  report('WARN', 'snmp wrong-community behaviour recorded',
    wrong.msg
      ? `answered len=${wrong.msg.length} reqId=${wParsed?.reqId} communityEcho="${wParsed?.community}" errStatus=${wParsed?.errStatus} (real snmpd silently drops unknown communities; this agent answers any community, snmp.js has no allowlist)`
      : `silence afterMs=${wrong.ms} (unknown community dropped silently)`,
    'src/net/snmp.js:498');
  const bad = await udpOnce(ports.snmp, Buffer.from([0x30, 0x03, 0x02, 0x01, 0x05]), 1800);
  check(bad.msg === null, 'snmp malformed packet gets silence (no response within timeout)',
    `bytes=${bad.msg?.length || 0} afterMs=${bad.ms}`, 'src/net/snmp.js:483');
});

// WireGuard initiator (minimal; construction pattern follows
// test/wireguard.test.js, which is not imported: ephemeral X25519, es/ss DH,
// AEAD(static)+AEAD(timestamp), MAC1/MAC2 per the WireGuard protocol page).
const WG_CONSTRUCTION = Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s');
const WG_IDENTIFIER = Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com');
const wgHash = (d) => createHash('blake2s256').update(Buffer.from(d)).digest();
const wgHmac = (k, d) => createHmac('blake2s256', Buffer.from(k)).update(Buffer.from(d)).digest();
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
const ror32 = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
function wgBlake2s(data, outLen, key) {
  const msg = Buffer.from(data ?? []); const keyBuf = key ? Buffer.from(key) : Buffer.alloc(0);
  const blocks = [];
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
    const v = new Uint32Array(16); const m = new Uint32Array(16);
    for (let i = 0; i < 16; i++) m[i] = buf.readUInt32LE(i * 4) >>> 0;
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2_IV[i]; }
    v[12] ^= t >>> 0;
    if (last) v[14] = (~v[14]) >>> 0;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = ror32(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = ror32(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = ror32(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0; v[b] = ror32(v[b] ^ v[c], 7);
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
const wgMac = (k, d) => wgBlake2s(d, 16, k);
const rol32 = (x, n) => (((x << n) | (x >>> (32 - n)))) >>> 0;
function wgHchacha(key, nonce16) {
  const st = new Uint32Array(16);
  [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574].forEach((v, i) => { st[i] = v; });
  for (let i = 0; i < 8; i++) st[4 + i] = key.readUInt32LE(i * 4) >>> 0;
  for (let i = 0; i < 4; i++) st[12 + i] = nonce16.readUInt32LE(i * 4) >>> 0;
  const qr = (a, b, c, d) => {
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rol32(st[d] ^ st[a], 16);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rol32(st[b] ^ st[c], 12);
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rol32(st[d] ^ st[a], 8);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rol32(st[b] ^ st[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((idx, i) => out.writeUInt32LE(st[idx] >>> 0, i * 4));
  return out;
}
function wgAeadEnc(key, plain, aad) {
  const c = createCipheriv('chacha20-poly1305', key, Buffer.alloc(12), { authTagLength: 16 });
  c.setAAD(Buffer.from(aad ?? []));
  return Buffer.concat([c.update(Buffer.from(plain ?? [])), c.final(), c.getAuthTag()]);
}
function wgXaeadDec(key, nonce24, sealed, aad) {
  const sub = wgHchacha(key, Buffer.from(nonce24).subarray(0, 16));
  const n12 = Buffer.concat([Buffer.alloc(4), Buffer.from(nonce24).subarray(16, 24)]);
  const s = Buffer.from(sealed);
  const d = createDecipheriv('chacha20-poly1305', sub, n12, { authTagLength: 16 });
  d.setAAD(Buffer.from(aad ?? []));
  d.setAuthTag(s.subarray(s.length - 16));
  return Buffer.concat([d.update(s.subarray(0, s.length - 16)), d.final()]);
}
const wgPubObj = (raw) => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });
const wgDh = (privObj, rawPeer) => diffieHellman({ privateKey: privObj, publicKey: wgPubObj(rawPeer) });
const wgMix = (ck, ikm) => { const temp = wgHmac(ck, ikm); return { temp, ck: wgHmac(temp, Buffer.from([1])) }; };
let wgTsTick = 0;
function wgTai64n() {
  const now = Date.now();
  let sec = Math.floor(now / 1000);
  let nanos = (now % 1000) * 1e6 + wgTsTick * 1000003; wgTsTick++;
  if (nanos >= 1e9) { sec += Math.floor(nanos / 1e9); nanos %= 1e9; }
  const out = Buffer.alloc(12);
  out.writeBigUInt64BE(4611686018427387914n + BigInt(sec), 0);
  out.writeUInt32BE(nanos >>> 0, 8);
  return out;
}
function wgBuildInitiation(wgKeys, { cookie = null, senderIndex = 0x243f6a88 } = {}) {
  const serverPub = Buffer.from(wgKeys.serverPubB64, 'base64');
  const clientPrivRaw = Buffer.from(wgKeys.clientPrivB64, 'base64');
  const clientPub = Buffer.from(wgKeys.clientPubB64, 'base64');
  const clientPriv = createPrivateKey({
    key: { kty: 'OKP', crv: 'X25519', d: clientPrivRaw.toString('base64url'), x: clientPub.toString('base64url') }, format: 'jwk',
  });
  const eph = generateKeyPairSync('x25519');
  const ephPub = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
  let ck = wgHash(WG_CONSTRUCTION);
  let h = wgHash(Buffer.concat([wgHash(Buffer.concat([ck, WG_IDENTIFIER])), serverPub]));
  h = wgHash(Buffer.concat([h, ephPub]));
  let step = wgMix(ck, ephPub); ck = step.ck;
  step = wgMix(ck, wgDh(eph.privateKey, serverPub)); ck = step.ck;
  const key1 = wgHmac(step.temp, Buffer.concat([ck, Buffer.from([2])]));
  const encStatic = wgAeadEnc(key1, clientPub, h);
  h = wgHash(Buffer.concat([h, encStatic]));
  step = wgMix(ck, wgDh(clientPriv, serverPub)); ck = step.ck;
  const key2 = wgHmac(step.temp, Buffer.concat([ck, Buffer.from([2])]));
  const encTs = wgAeadEnc(key2, wgTai64n(), h);
  const out = Buffer.alloc(148);
  out[0] = 1; out.writeUInt32LE(senderIndex >>> 0, 4);
  ephPub.copy(out, 8); encStatic.copy(out, 40); encTs.copy(out, 88);
  const mac1 = wgMac(wgHash(Buffer.concat([Buffer.from('mac1----'), serverPub])), out.subarray(0, 116));
  mac1.copy(out, 116);
  if (cookie) wgMac(cookie, out.subarray(0, 132)).copy(out, 132);
  return { packet: Buffer.from(out), mac1, senderIndex };
}
await section('wireguard', async () => {
  const keys = wireguardKeys(world);
  V.wgServerPub = keys.serverPubB64; V.wgClientPub = keys.clientPubB64;
  const fmt = (b64) => /^[A-Za-z0-9+/]{43}=$/.test(b64 || '') && Buffer.from(b64, 'base64').length === 32;
  check(fmt(keys.serverPubB64) && fmt(keys.clientPubB64) && fmt(keys.client2PubB64),
    'wireguardKeys pubkeys are 44-char b64 / 32 bytes',
    `serverPub=${keys.serverPubB64} clientPub=${keys.clientPubB64}`, 'src/net/wireguard.js:485');
  const garbage = Buffer.alloc(148, 0xaa); garbage[0] = 1;
  const g = await udpOnce(ports.wireguard, garbage, 1800);
  check(g.msg === null, 'wireguard garbage 148B datagram gets silence',
    `bytes=${g.msg?.length || 0} afterMs=${g.ms} (expected no reply; MAC1 gate)`, 'src/net/wireguard.js:1203');
  const senderIndex = 0x243f6a88;
  let built = wgBuildInitiation(keys, { senderIndex });
  let r = await udpOnce(ports.wireguard, built.packet, 4000);
  let via = 'direct';
  if (r.msg && r.msg[0] === 3) {
    via = 'cookie';
    const serverPub = Buffer.from(keys.serverPubB64, 'base64');
    const cookieKey = wgHash(Buffer.concat([Buffer.from('cookie--'), serverPub]));
    let cookie = null;
    try { cookie = wgXaeadDec(cookieKey, r.msg.subarray(8, 32), r.msg.subarray(32, 64), built.mac1); } catch { cookie = null; }
    if (cookie) {
      built = wgBuildInitiation(keys, { cookie, senderIndex });
      r = await udpOnce(ports.wireguard, built.packet, 4000);
    }
  }
  const okResp = r.msg && r.msg[0] === 2 && r.msg.length === 92 && r.msg.readUInt32LE(8) === senderIndex;
  check(!!okResp, 'wireguard planted-key initiation gets HandshakeResponse type 2 (or CookieReply type 3 then type 2)',
    `via=${via} replyType=${r.msg ? r.msg[0] : 'none'} len=${r.msg?.length || 0} receiverIndex=${r.msg && r.msg.length >= 12 ? `0x${r.msg.readUInt32LE(8).toString(16)}` : 'none'} senderIndex=0x${senderIndex.toString(16)} ms=${r.ms}`, 'src/net/wireguard.js:1196');
});

// --- proxy-decoy (canary must see nothing) ---
await section('proxy-decoy', async () => {
  const canary = await new Promise((resolve) => {
    const socks = [];
    const s = createServer((sock) => { socks.push(sock); sock.on('data', () => {}); });
    s.listen(0, HOST, () => resolve({ server: s, port: s.address().port, socks }));
  });
  const socksPort = app.listeners['proxy-decoy']?.ports?.socks || ports['proxy-decoy'];
  const httpPort = app.listeners['proxy-decoy']?.ports?.http;
  // SOCKS5 greeting + CONNECT to the canary by IPv4
  const c = await connectConn(socksPort);
  await c.send(Buffer.from([5, 1, 0]));
  const { buf: greet } = await c.readBytes(2);
  check(greet[0] === 5 && greet[1] === 0, 'proxy SOCKS5 greeting selects no-auth when offered',
    `reply=0x${greet.toString('hex')} (expected 0500)`, 'src/net/proxy-decoy.js:687');
  const req = Buffer.alloc(10); req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 1;
  HOST.split('.').forEach((o, i) => { req[4 + i] = Number(o); });
  req.writeUInt16BE(canary.port, 8);
  await c.send(req);
  let rep = null, repMs = null;
  try { const t0 = Date.now(); const { buf } = await c.readBytes(10, 15000); rep = buf; repMs = Date.now() - t0; } catch { /* recorded */ }
  check(rep !== null && rep[0] === 5 && rep[1] !== 0, 'proxy SOCKS5 CONNECT to canary fails (no success reply)',
    `reply=${rep ? `0x${rep.toString('hex')} rep=${rep[1]}` : 'none (timeout/close)'} afterMs=${repMs} (expected nonzero REP)`, 'src/net/proxy-decoy.js:635');
  c.destroy();
  // HTTP CONNECT on the http proxy port
  if (httpPort) {
    const hc = await connectConn(httpPort);
    await hc.send(`CONNECT ${HOST}:${canary.port} HTTP/1.1\r\nHost: ${HOST}:${canary.port}\r\n\r\n`);
    let statusLine = '';
    try { statusLine = await hc.waitFor((s) => /HTTP\/1\.1 \d{3}/.test(s.text), 15000).then(() => /HTTP\/1\.1 \d{3}[^\r\n]*/.exec(hc.text)?.[0] || ''); } catch { /* recorded */ }
    check(/^HTTP\/1\.1 (403|407|502|503)/.test(statusLine), 'proxy HTTP CONNECT to canary fails plausibly (never 200)',
      `status="${statusLine}"`, 'src/net/proxy-decoy.js');
    hc.destroy();
  }
  await sleep(300);
  check(canary.socks.length === 0, 'proxy-decoy: canary loopback listener received ZERO connections',
    `canaryConnections=${canary.socks.length} canaryPort=${canary.port}`, 'src/net/proxy-decoy.js:11');
  canary.server.close();
});

// --- cross-protocol coherence (boot 1 values) ---
await section('cross-protocol boot1', async () => {
  const machines = [
    ['telnet', V.telnetMachine], ['ftp', V.ftpMachine], ['nntp', V.nntpMachine], ['finger', V.fingerMachine],
  ].filter(([, v]) => v);
  const uniq = [...new Set(machines.map(([, v]) => v))];
  check(uniq.length === 1 && uniq[0].endsWith(domain), 'cross-protocol machine hostname consistent (telnet/ftp/nntp/finger)',
    machines.map(([k, v]) => `${k}=${v}`).join(' '), 'src/net/telnet.js:126');
  const hosts = [
    ['smtp', V.smtpHost], ['pop3', V.pop3Host], ['whois-domain', V.whoisDomain],
  ].filter(([, v]) => v);
  check(hosts.every(([, v]) => v === domain || v === mailHost), 'cross-protocol domain consistent (smtp/pop3/whois vs cfg domain)',
    `${hosts.map(([k, v]) => `${k}=${v}`).join(' ')} domain=${domain}`, 'src/net/smtp.js:346');
  const kernels = [
    ['telnet', V.telnetKernel], ['finger', V.fingerKernel], ['redis-os', (V.redisOs || '').split(' ')[1] || ''],
  ].filter(([, v]) => v);
  const uniqK = [...new Set(kernels.map(([, v]) => v))];
  check(uniqK.length === 1, 'cross-protocol kernel/OS version consistent on the one host',
    kernels.map(([k, v]) => `${k}=${v}`).join(' '), 'src/net/telnet.js:790, src/net/finger.js:249, src/net/redis.js:759');
  check(!!V.dovecotPop3 && V.dovecotPop3 === V.dovecotImap, 'cross-protocol Dovecot version pop3 CAPA == imap ID',
    `pop3=${V.dovecotPop3 || '(none)'} imap=${V.dovecotImap || '(none)'}`, 'src/net/pop3.js:497');
  const mailCerts = `smtp=${(V.smtpFp1 || 'none').slice(0, 26)} imap=${(V.imapFp1 || 'none').slice(0, 26)} pop3=${V.pop3HasStls ? 'tls-offered' : 'no-STLS'}`;
  check(!!V.smtpFp1 && V.smtpFp1 === V.imapFp1, 'cross-protocol mail TLS cert is one cert (smtp == imap fingerprint)',
    mailCerts, 'src/net/imap.js:134');
});

await app.close();

// ------------------------------------------------------------------ boot 2 --
// Same secret, fast delay: identities that must survive a restart.
const boot2Values = {};
await section('restart-identities', async () => {
  const b2 = await boot(0);
  try {
    const hs = await sshHandshake(b2.ports.ssh);
    boot2Values.sshFp = hs.fingerprint; hs.conn.destroy();
    const smb = await smbNegotiate(b2.ports.smb, [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]);
    boot2Values.smbGuid = smb.guid;
    // smtp cert via STARTTLS
    {
      const cc = await connectConn(b2.ports.smtp);
      await cc.waitSince(0, (s) => /^220 /.test(s), 9000);
      const m = cc.mark(); await cc.send('EHLO probe.example\r\n');
      await cc.waitSince(m, (s) => /(?:^|\n)250 [^\n]*\r\n/.test(s), 9000);
      const m2 = cc.mark(); await cc.send('STARTTLS\r\n');
      await cc.waitSince(m2, (s) => /^220 /.test(s), 9000);
      const cert = await upgradeTls(cc, mailHost);
      boot2Values.smtpFp = cert.fingerprint;
      cc.destroy();
    }
    // imap cert via STARTTLS
    {
      const cc = await connectConn(b2.ports.imap);
      await cc.waitSince(0, (s) => /^\* OK /.test(s), 9000);
      const m = cc.mark(); await cc.send('a1 STARTTLS\r\n');
      await cc.waitSince(m, (s) => /(^|\n)a1 (OK|NO|BAD) /.test(s), 9000);
      const cert = await upgradeTls(cc, mailHost);
      boot2Values.imapFp = cert.fingerprint;
      cc.destroy();
    }
    // pg cert via S+TLS (best effort)
    {
      const cc = await connectConn(b2.ports.postgresql);
      await cc.send(pgPrestart(80877103));
      const { buf } = await cc.readBytes(1);
      if (buf[0] === 0x53) { const cert = await upgradeTls(cc, `db.${domain}`); boot2Values.pgFp = cert.fingerprint; }
      cc.destroy();
    }
    // mysql salt after restart
    {
      const cc = await connectConn(b2.ports.mysql);
      const pc = new PktConn(cc);
      const hsPkt = await pc.readPacket();
      boot2Values.mysqlSalt = mysqlParseHandshake(hsPkt.payload).salt.toString('hex');
      cc.destroy();
    }
    // wireguard keys after restart (same world derivation as boot 1)
    try {
      const k2 = wireguardKeys(b2.world);
      boot2Values.wgServerPub = k2.serverPubB64;
      boot2Values.wgClientPub = k2.clientPubB64;
    } catch (e) { boot2Values.wgErr = e.message; }
  } finally {
    await b2.app.close();
  }
  check(boot2Values.sshFp === V.sshFp1, 'same secret -> same SSH hostkey across restarts',
    `boot1=${V.sshFp1} boot2=${boot2Values.sshFp}`, 'src/net/ssh.js:97');
  check(boot2Values.smbGuid === V.smbGuid1 && !!V.smbGuid1, 'same secret -> same SMB ServerGuid across restarts',
    `boot1=${V.smbGuid1} boot2=${boot2Values.smbGuid}`, 'src/net/smb.js');
  check(boot2Values.smtpFp === V.smtpFp1 && !!V.smtpFp1, 'same secret -> same SMTP TLS cert across restarts',
    `boot1=${(V.smtpFp1 || '').slice(0, 26)} boot2=${(boot2Values.smtpFp || '').slice(0, 26)}`, 'src/net/smtp.js:222');
  check(boot2Values.imapFp === V.imapFp1 && !!V.imapFp1, 'same secret -> same IMAP TLS cert across restarts',
    `boot1=${(V.imapFp1 || '').slice(0, 26)} boot2=${(boot2Values.imapFp || '').slice(0, 26)} (imap.js signs with randomized ECDSA at :134, unlike smtp/pg deterministic RFC6979)`, 'src/net/imap.js:134');
  if (V.pgFp1 || boot2Values.pgFp) {
    check(boot2Values.pgFp === V.pgFp1, 'same secret -> same PostgreSQL TLS cert across restarts',
      `boot1=${(V.pgFp1 || '').slice(0, 26)} boot2=${(boot2Values.pgFp || '').slice(0, 26)}`, 'src/net/postgresql.js:147');
  }
  check(boot2Values.mysqlSalt !== V.mysqlSalt1, 'mysql salt changes across restarts (recorded; per-connection random is real-server behaviour)',
    `boot1=${(V.mysqlSalt1 || '').slice(0, 16)}... boot2=${(boot2Values.mysqlSalt || '').slice(0, 16)}... boot1conn2=${(V.mysqlSalt1b || '').slice(0, 16)}...`, 'src/net/mysql.js');
  check(!!V.wgServerPub && boot2Values.wgServerPub === V.wgServerPub && boot2Values.wgClientPub === V.wgClientPub,
    'same secret -> same wireguardKeys across restarts',
    `boot1Server=${V.wgServerPub || '(none)'} boot2Server=${boot2Values.wgServerPub || boot2Values.wgErr || '(none)'} boot1Client=${V.wgClientPub || '(none)'} boot2Client=${boot2Values.wgClientPub || '(none)'}`, 'src/net/wireguard.js:485');
});

// ------------------------------------------------------------------- audit --
console.log(`\n${passed} PASS, ${warned} WARN, ${failed} FAIL of ${passed + warned + failed} checks`);
if (findings.length) {
  const rows = findings.map((f) => `| ${f.status} | ${f.label} | ${f.detail.replace(/\|/g, '\\|')} | ${f.loc || '(see module)'} |`).join('\n');
  const md = `# suspect-net findings\n\nGenerated by \`node scripts/suspect-net.mjs\` (fixed secret \`${SECRET}\`, default delayMs, all protocols on ephemeral ports).\nResult: ${passed} PASS, ${warned} WARN, ${failed} FAIL. Wire-level observations only; fixes are applied by the integrator, not here.\n\n| Status | Check | Observed vs expected | Module |\n|---|---|---|---|\n${rows}\n`;
  try { mkdirSync(dirname(AUDIT_PATH), { recursive: true }); writeFileSync(AUDIT_PATH, md); console.log(`findings written to docs/audits/suspect-net.md`); } catch (e) { console.error(`audit write failed: ${e.message}`); }
}
if (failed) process.exitCode = 1;
