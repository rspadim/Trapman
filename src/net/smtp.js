// SMTP listener (ports 25 + optional 587): a passive Postfix-style honeypot.
//
// Contract: default export { name:'smtp', defaultPort:25, transport:'tcp',
// async start(ctx) -> closeFn }. closeFn is callable and also carries
// .port/.server/.submitPort/.close/.drain for integrators that expect a handle.
//
// ctx (all fields optional except world; REAL app ctx per architecture.md):
//   world                 makeWorld() result: hex/int/pick/chance/same/epoch,
//                         base/company/isToken/checkCred/person/member/heads/tokens
//   cfg                   loadConfig() result; ports are read from
//                         cfg.net.ports.smtp / cfg.net.ports.submit when present
//   emit(ev) | events.emit(ev) | telemetry.record(ev)
//   capture(entry) | capture.record(entry)
//   censor                makeCensor() result ({text,header,body,...}); a
//                         replacement is built from world when absent
//   sidFor(ip) | clientKey(ip) | plainIp(ip)   (trap.js keying; HTTP-compatible sid)
//   tarpit.delay(label) | delay(label)       (greeting/auth/data-term/data-line)
//   allow(key)            false = refuse the connection with 421
//   registerInflight(p) | tarpit.track(p), resolveLogin(user), mailstore:
//                         drain tracking / mailbox resolution when integrated
//   port / submitPort / host                 explicit listen overrides (tests)
//
// No relaying, ever: this module never opens an outbound connection and
// never resolves DNS. Accepted DATA is hashed, redacted (<=8 KB retained)
// and dropped. Secrets are stored only as [hidden:...] censor marks;
// world tokens stay readable, exactly as capture.js keeps them.
//
// STARTTLS (spec decision: real TLS, secret-derived cert): a minimal
// self-signed ECDSA P-256 X.509 certificate is built by hand below (DER,
// ~150 lines, zero dependencies) from a world-derived private scalar, then
// the connection is upgraded with tls.TLSSocket. If cert building fails the
// listener omits STARTTLS from EHLO entirely and falls back to advertising
// AUTH on the plaintext connection (degraded but coherent) -- it never
// advertises STARTTLS and then stalls. The cert helper lives in this file
// on purpose; the integrator dedups it into the shared simtls.js later.
import { createServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import {
  createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  createVerify, randomUUID, timingSafeEqual, X509Certificate,
} from 'node:crypto';
import { makeCensor } from '../capture.js';

const MAX_LINE = 1000;              // SMTP command/DATA line cap (bytes, excl. CRLF)
const HARD_LINE = 64 * 1024;        // session buffer ceiling before resync
const RETAIN = 8192;                // redacted DATA retained for capture
const DEFAULT_MAX_BYTES = 2097152;  // advertised SIZE == enforced cap
const MAX_COMMANDS = 500;
const MAX_AUTH = 3;
const MAX_HANDSHAKES = 32;
const HANDSHAKE_MS = 10000;
const VERSIONS = ['3.7.10', '3.8.4', '3.9.3', '3.10.0'];
const WEAK = ['password', 'welcome', 'letmein', 'qwerty', 'changeme', 'monkey', 'dragon', 'iloveyou', 'sunshine', 'master', 'shadow', 'superman'];
const SUFFIX = ['', '1', '2024', '2025', '!'];

// ---------------------------------------------------------------- utilities
const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const sha256hex = (data) => createHash('sha256').update(data).digest('hex');
const cleanStr = (v, n = 300) => String(v ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, n);

function plainIp(ip) {
  return String(ip || '').replace(/^::ffff:/i, '');
}

// IPv6 clients are keyed by /64, as in trap.js clientKey().
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

function safeDomain(v, fallback = 'localhost') {
  const d = String(v || '').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  return /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(d) ? d : fallback;
}

function portIn(candidates) {
  for (const v of candidates) {
    if (Number.isInteger(v) && v >= 0 && v <= 65535) return v;
  }
  return undefined;
}

function numIn(candidates, def) {
  for (const v of candidates) {
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
  }
  return def;
}

// ---------------------------------------------------------------- line reader
// One reader per socket phase (plaintext, then TLS). next() resolves to
// {line:Buffer, tooLong} or null at EOF. Lines over MAX_LINE are still
// delivered (flagged) up to HARD_LINE; beyond that one flagged marker is
// delivered and bytes are discarded to the next LF (resync). Backpressure:
// the socket pauses while >64 KB is queued unprocessed.
function makeLineReader(sock) {
  let buf = Buffer.alloc(0), queue = [], queuedBytes = 0, waiters = [];
  let ended = false, detached = false, discarding = false, paused = false;

  function deliver(item) {
    if (waiters.length) { waiters.shift()(item); return; }
    queue.push(item);
    queuedBytes += item.line.length + 2;
    if (queuedBytes > HARD_LINE && !paused && !detached) { paused = true; try { sock.pause(); } catch { /* gone */ } }
  }
  function pump() {
    for (;;) {
      const i = buf.indexOf(0x0a);
      if (discarding) {
        if (i < 0) { buf = Buffer.alloc(0); return; }
        buf = buf.subarray(i + 1); discarding = false; continue;
      }
      if (i >= 0) {
        let line = buf.subarray(0, i);
        if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, -1);
        buf = buf.subarray(i + 1);
        deliver({ line: Buffer.from(line), tooLong: line.length > MAX_LINE });
        continue;
      }
      if (buf.length > HARD_LINE) {
        deliver({ line: Buffer.alloc(0), tooLong: true });
        discarding = true; buf = Buffer.alloc(0);
        continue;
      }
      return;
    }
  }
  const onData = (chunk) => { buf = Buffer.concat([buf, chunk]); pump(); };
  const finish = () => {
    if (ended) return;
    ended = true;
    if (!discarding && buf.length) {
      let line = buf;
      if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, -1);
      queue.push({ line: Buffer.from(line), tooLong: line.length > MAX_LINE });
      queuedBytes += line.length + 2;
      buf = Buffer.alloc(0);
    }
    while (waiters.length) waiters.shift()(queue.length ? queue.shift() : null);
  };
  sock.on('data', onData);
  sock.on('end', finish);
  sock.on('close', finish);
  sock.on('error', finish);
  return {
    next() {
      if (queue.length) {
        const item = queue.shift();
        queuedBytes -= item.line.length + 2;
        if (paused && queuedBytes < HARD_LINE / 2 && !detached) { paused = false; try { sock.resume(); } catch { /* gone */ } }
        return Promise.resolve(item);
      }
      if (ended || detached) return Promise.resolve(null);
      return new Promise((r) => waiters.push(r));
    },
    // Stop reading as plaintext. Returns the partial line bytes received
    // after the last LF (e.g. a ClientHello that arrived early); complete
    // queued lines are pipelined plaintext and are discarded by the caller.
    detach() {
      detached = true;
      sock.off('data', onData); sock.off('end', finish);
      sock.off('close', finish); sock.off('error', finish);
      const partial = buf; buf = Buffer.alloc(0);
      const queued = queue.length;
      queue = []; queuedBytes = 0;
      while (waiters.length) waiters.shift()(null);
      return { partial, queued };
    },
  };
}

// ------------------------------------------------- secret-derived cert (DER)
// Minimal X.509 v3, ECDSA P-256 + SHA-256, self-signed. Deterministic:
// private scalar, serial and validity all derive from world/epoch.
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
const derUtf8 = (s) => tlv(0x0c, Buffer.from(cleanStr(s, 64), 'utf8'));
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
    const hex64 = String(world.hex(64, 'tls-key', 'mail') || '');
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
    const serialHex = String(world.hex(32, 'tls-serial', 'mail') || '');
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

// ------------------------------------------------------------------- listener
async function start(ctx) {
  if (!ctx || !ctx.world) throw new TypeError('smtp.start(ctx): ctx.world is required');
  const { world } = ctx;
  const cfg = ctx.cfg || {};
  const netCfg = cfg.net || {};

  const pick = (list, ...key) => { try { return world.pick ? world.pick(list, ...key) : list[0]; } catch { return list[0]; } };
  const chance = (p, ...key) => { try { return world.chance ? world.chance(p, ...key) : p >= 0.5; } catch { return p >= 0.5; } };
  const epochMs = (() => {
    for (const v of [world.epoch, cfg.epoch]) {
      if (typeof v === 'number' && Number.isFinite(v)) return v;
      const t = Date.parse(v ?? '');
      if (Number.isFinite(t)) return t;
    }
    return Date.now();
  })();

  const domain = safeDomain(cfg.domain || world.base || ctx.domain);
  const host = safeDomain(`mail.${domain}`);
  const company = cleanStr(cfg.company || world.company || domain, 64);
  const version = pick(VERSIONS, 'smtp-version');
  const debian = chance(0.5, 'smtp-debian');
  const greetingHost = `${host} ESMTP Postfix${debian ? ' (Debian/GNU/Linux)' : ''} ${version}`;

  const maxBytes = Math.max(1, Math.floor(numIn(
    [ctx.maxMailBytes, cfg.net?.maxMailBytes, cfg.mailMaxBytes, cfg.maxMailBytes, netCfg.maxBytes], DEFAULT_MAX_BYTES,
  )));
  const idleMs = numIn([ctx.idleMs, netCfg.idleMs, cfg.mailIdleMs, cfg.idleMs], 120000);
  const absoluteMs = numIn([ctx.absoluteMs, netCfg.absoluteMs], 600000);
  const drainMs = numIn([ctx.drainMs, netCfg.drainMs], 1000);
  const maxActive = Math.max(1, Math.floor(numIn([cfg.maxActive], 300)));
  const delayScale = (() => {
    const d = typeof cfg.delayMs === 'number' ? cfg.delayMs : 250;
    return Math.max(0, d) / 250;
  })();

  // Censor: prefer the integrator's hoisted one; build the capture.js one
  // from world otherwise (its [hidden:...] marks are what we must match).
  let censor = ctx.censor || ctx.world?.censor || null;
  if (!censor || typeof censor.text !== 'function') {
    try { censor = makeCensor(world); } catch { censor = null; }
  }
  const censorText = (v) => {
    const s = String(v ?? '');
    if (!s) return s;
    try { return (censor?.text ? censor.text(s) : s).slice(0, 300); } catch { return s.slice(0, 300); }
  };
  const isTokenSafe = (v) => { try { return !!(v && world.isToken && world.isToken(v)); } catch { return false; } };
  // Same mark construction as capture.js makeCensor (world.hex 'censor').
  const passMarkFor = (pw) => {
    const s = String(pw ?? '');
    if (s && isTokenSafe(s)) return s; // own tokens stay readable, per censor convention
    try { if (typeof censor?.mark === 'function') return censor.mark(s); } catch { /* fall through */ }
    try { if (typeof world.hex === 'function') return `[hidden:${world.hex(10, 'censor', s)}]`; } catch { /* fall through */ }
    return `[hidden:${sha256hex(s).slice(0, 10)}]`;
  };
  // Belt and braces over censor.body/text output: a labelled secret that no
  // heuristic recognised still never reaches an event or capture file.
  const redactLabelled = (text) => String(text).replace(
    /(password|passwd|pwd|secret)(\s*[:=]\s*)(\S+)/gi,
    (all, k, gap, v) => (v.startsWith('[hidden:') || isTokenSafe(v) ? all : `${k}${gap}${passMarkFor(v)}`),
  );
  const bodyForCapture = (retainedBuf, dataBytes, dataSha) => {
    const raw = retainedBuf.toString('latin1');
    let body = null;
    try { if (censor?.body) body = censor.body(raw); } catch { body = null; }
    if (!body) {
      const text = redactLabelled(raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '?').slice(0, RETAIN));
      return { size: dataBytes, sha256: dataSha, text, ...(dataBytes > RETAIN ? { cut: true } : {}) };
    }
    body.text = redactLabelled(String(body.text || ''));
    body.size = dataBytes;       // full message size, not the retained prefix
    body.sha256 = dataSha;       // hash of the full canonical DATA
    return body;
  };

  const emitFn = typeof ctx.emit === 'function' ? ctx.emit
    : typeof ctx.events?.emit === 'function' ? ctx.events.emit
    : typeof ctx.telemetry?.record === 'function' ? ctx.telemetry.record.bind(ctx.telemetry)
    : null;
  const emit = (ev) => { try { emitFn?.(ev); } catch { /* telemetry must not break a session */ } };
  const captureFn = typeof ctx.capture === 'function' ? ctx.capture
    : typeof ctx.capture?.record === 'function' ? ctx.capture.record.bind(ctx.capture)
    : typeof ctx.captureStore?.record === 'function' ? ctx.captureStore.record.bind(ctx.captureStore)
    : null;
  const capture = (entry) => { try { captureFn?.(entry); } catch { /* capture must not break a session */ } };
  const logErr = (...a) => { try { ctx.log?.error?.(...a); } catch { /* ignore */ } };

  const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
    : typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKeyOf;
  const plainIpFn = typeof ctx.plainIp === 'function' ? ctx.plainIp
    : typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp;
  const sidFor = (ipPlain, ipKey) => {
    try {
      const s = typeof ctx.sidFor === 'function' ? ctx.sidFor(ipPlain) : null;
      if (typeof s === 'string' && s) return s;
    } catch { /* fall through */ }
    try { return world.hex(8, 'sid', ipKey); } catch { return randomUUID().replaceAll('-', '').slice(0, 8); }
  };

  const tlsMaterial = buildTlsMaterial(world, host, company, epochMs);
  const secureContext = tlsMaterial
    ? (() => { try { return createSecureContext({ key: tlsMaterial.key, cert: tlsMaterial.cert, minVersion: 'TLSv1.2' }); } catch { return null; } })()
    : null;
  const tlsOk = !!secureContext;
  const loginMapCache = { map: null };

  function normalizeLogin(raw) {
    let s = String(raw ?? '').replace(/\0.*$/, '').trim().toLowerCase();
    const at = s.lastIndexOf('@');
    if (at > 0) {
      const d = safeDomain(s.slice(at + 1));
      if (d === domain || d === host || d.endsWith(`.${domain}`)) s = s.slice(0, at);
    }
    return s;
  }
  // {box} when the login names a mailbox of this world, else null. Prefers an
  // integrator mailstore; falls back to plain-mode person numbers and, in
  // compact mode, a lazily built login->box roster (spec 1.1/1.2).
  function resolveLogin(user) {
    for (const fn of [ctx.resolveLogin, ctx.mailstore?.resolveLogin, ctx.mailStore?.resolveLogin, world.resolveLogin]) {
      if (typeof fn !== 'function') continue;
      try {
        const r = fn(user);
        if (!r) continue;
        const box = r.box ?? r.n ?? r.person?.box ?? r.person?.n;
        return { box: box !== undefined ? box : user, person: r.person || r };
      } catch { /* try next */ }
    }
    try {
      const m = /(\d+)$/.exec(user);
      if (!world.compact && m && typeof world.person === 'function') {
        const n = Number(m[1]);
        const person = world.person(n);
        const email = String(person?.email || '').toLowerCase();
        if (person && (String(person.login || '').toLowerCase() === user || email === user || email.split('@')[0] === user)) {
          return { box: n, person };
        }
      }
      if (world.compact && world.vary && typeof world.vary.member === 'function') {
        if (!loginMapCache.map) {
          loginMapCache.map = new Map();
          let heads = 0;
          try { heads = Number(world.heads?.('mail')) || 0; } catch { heads = 0; }
          if (!heads || heads > 20000) heads = Math.min(Math.max(heads, 0), 20000);
          for (let i = 1; i <= heads; i++) {
            try {
              const p = world.vary.member('mail', i);
              if (!p) continue;
              const entry = { box: i, person: p };
              if (p.login) loginMapCache.map.set(String(p.login).toLowerCase(), entry);
              if (p.email) {
                loginMapCache.map.set(String(p.email).toLowerCase(), entry);
                loginMapCache.map.set(String(p.email).toLowerCase().split('@')[0], entry);
              }
            } catch { /* skip */ }
          }
        }
        return loginMapCache.map.get(user) || null;
      }
    } catch { /* unresolved */ }
    return null;
  }
  const decoyPw = (login) => pick(WEAK, 'mailpw-w', login) + pick(SUFFIX, 'mailpw-s', login);
  const sameStr = (a, b) => {
    const x = String(a ?? ''), y = String(b ?? '');
    try { if (typeof world.same === 'function') return world.same(x, y); } catch { /* fall through */ }
    return timingSafeEqual(createHash('sha256').update(x).digest(), createHash('sha256').update(y).digest());
  };
  const tokenIssuer = (pw) => {
    if (!isTokenSafe(pw)) return null;
    try { const r = world.checkCred?.('mail', pw, Date.now()); if (r) return r; } catch { /* */ }
    try { const r = world.tokens?.whose?.(pw); if (r) return r; } catch { /* */ }
    return null;
  };
  const isOursDomain = (d) => { const v = safeDomain(d, ''); return v === domain || v === host || (domain && v.endsWith(`.${domain}`)); };
  const addrDomain = (addr) => {
    const a = String(addr || ''), at = a.lastIndexOf('@');
    return at >= 0 ? a.slice(at + 1) : '';
  };

  // Tarpit: an integrator tarpit/delay wins; otherwise cfg.delayMs scales the
  // spec ranges (0.2-1.5s greeting, 0.8-2.5s auth, 0.5-2s DATA terminator).
  // delayMs=0 (tests) therefore means no waiting at all.
  async function tarpit(kind, ipPlain) {
    try { if (cfg.allow?.has?.(ipPlain)) return; } catch { /* no allow list */ }
    const custom = typeof ctx.tarpit?.delay === 'function' ? ctx.tarpit.delay
      : typeof ctx.tarpit === 'function' ? ctx.tarpit
      : typeof ctx.delay === 'function' ? ctx.delay : null;
    if (custom) {
      try {
        const r = await custom(kind);
        if (typeof r === 'number') await sleep(r);
      } catch { /* tarpit must not break a session */ }
      return;
    }
    if (!delayScale) return;
    const ranges = { greeting: [200, 1300], auth: [800, 1700], 'data-term': [500, 1500], 'data-line': [5, 30] };
    const [lo, hi] = ranges[kind] || [0, 0];
    await sleep((lo + Math.random() * (hi - lo)) * delayScale);
  }

  const sessions = new Set();
  const perClient = new Map();
  const rawSockets = new Set();
  let connCounter = 0;
  let handshakes = 0;

  function makeServer(isSubmission, requestedPort) {
    const server = createServer();
    server.on('error', (e) => logErr('smtp listen error:', e?.message || e));
    server.on('connection', (sock) => {
      rawSockets.add(sock);
      sock.once('close', () => rawSockets.delete(sock));
      try { sock.on('error', () => {}); } catch { /* */ }
      const done = handleConnection(sock, Boolean(isSubmission), requestedPort === 587);
      const rec = sessionsRec(done, () => sock);
      sessions.add(rec);
      done.finally(() => sessions.delete(rec)).catch(() => {});
      try { ctx.registerInflight?.(done); } catch { /* */ }
      try { ctx.tarpit?.track?.(done); } catch { /* */ }
    });
    return server;
  }
  function sessionsRec(done, getSock) {
    return { done, destroy() { try { getSock()?.destroy(); } catch { /* */ } } };
  }

  async function handleConnection(rawSock, isSubmissionPort, requestedIs587) {
    const isSubmission = isSubmissionPort || requestedIs587;
    const started = Date.now();
    const connId = `smtp-${++connCounter}`;
    const ipPlain = (() => { try { return plainIpFn(rawSock.remoteAddress || ''); } catch { return plainIp(rawSock.remoteAddress || ''); } })();
    const ipKey = (() => { try { return clientKeyFn(ipPlain); } catch { return clientKeyOf(ipPlain); } })();
    const sid = sidFor(ipPlain, ipKey);

    let sock = rawSock;
    let reader = makeLineReader(sock);
    let tlsActive = false;
    let tlsFailed = false;
    let greeted = false;
    let needEhloAfterTls = false;
    let authUser = null, authBox = null, issuerSid = null;
    let authAttempts = 0;
    let commands = 0;
    let authStage = null;      // {mech:'PLAIN'} | {mech:'LOGIN', step, user}
    let mailFrom = null;
    let rcpts = [];
    let inData = false;
    let dataHash = null, dataBytes = 0, dataTooLong = false, dataOverflow = false;
    let retained = [], retainedBytes = 0, subject = null, inHeaders = false;
    let trickleBudget = 0;
    let wantClose = false;
    let absoluteTimer = null;

    const armIdle = (s) => {
      try { if (idleMs > 0) s.setTimeout(idleMs, () => { try { s.destroy(); } catch { /* */ } }); } catch { /* */ }
    };
    armIdle(sock);
    if (absoluteMs > 0) {
      absoluteTimer = setTimeout(() => { try { sock?.destroy(); } catch { /* */ } }, absoluteMs);
      absoluteTimer.unref?.();
    }
    const perClientCount = (perClient.get(ipKey) || 0) + 1;
    perClient.set(ipKey, perClientCount);

    const pathNow = () => (authBox !== null && authBox !== undefined && authBox !== ''
      ? `/mailbox/${cleanStr(authBox, 40).replace(/[^\w.-]/g, '_')}` : '/');

    function emitEvent(method, status, bytes, extra = {}, rid = randomUUID()) {
      const ev = {
        ts: Date.now(), rid, sid, ip: ipKey, proto: 'smtp', host: 'mail',
        method, path: pathNow(), status, bytes, tls: tlsFailed ? 'failed' : tlsActive ? 'starttls' : 'plain',
        ...extra,
      };
      emit(ev);
      return ev;
    }
    async function writeOut(data) {
      const text = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
      if (!sock || sock.destroyed || sock.writableEnded) return 0;
      return new Promise((resolve) => {
        try { sock.write(text, () => resolve(text.length)); }
        catch { resolve(0); }
      });
    }
    // One reply: emit (with the byte count) then flush. `lines` may be one
    // string (CRLF added) or an array of lines.
    async function reply(lines, method, status, extra = {}, rid) {
      const arr = (Array.isArray(lines) ? lines : [lines]).map((l) => String(l).replace(/\r\n|\r|\n/g, ''));
      const payload = arr.map((l) => `${l}\r\n`).join('');
      const bytes = Buffer.byteLength(payload);
      const ev = emitEvent(method, status, bytes, extra, rid);
      await writeOut(payload);
      return { bytes, ev };
    }
    const resetTxn = () => { mailFrom = null; rcpts = []; };
    const censoredRcpts = () => rcpts.map((r) => censorText(r));

    function parsePath(rest, keyword) {
      const m = new RegExp(`^${keyword}:[ \\t]*(<([^>]*)>|([^ \\t]+))(?:[ \\t]+(.*))?$`, 'i').exec(String(rest || '').trim());
      if (!m) return null;
      return { addr: m[2] !== undefined ? m[2] : m[3], params: m[4] || '' };
    }

    async function authAttempt(userRaw, passRaw, mech, opts = {}) {
      const user = normalizeLogin(userRaw);
      const pass = String(passRaw ?? '');
      authAttempts++;
      const resolved = opts.forceFail ? null : resolveLogin(user);
      // The decoy password (and the logged user) belong to the resolved
      // account: the bare login and the mailbox address are the same login.
      const canonical = resolved?.person?.login ? normalizeLogin(resolved.person.login) : user;
      let issuer = null, ok = false;
      if (!opts.forceFail && resolved && pass) {
        issuer = tokenIssuer(pass);
        ok = sameStr(pass, decoyPw(canonical)) || !!issuer;
      }
      // Uniform delay on every verdict, success and failure alike; a
      // pre-TLS attempt is decoded and logged, then refused (538).
      await tarpit('auth', ipPlain);
      const mark = passMarkFor(opts.markSource !== undefined ? opts.markSource : pass);
      const base = {
        cmd: `AUTH ${mech}`, user: censorText(canonical), passMark: mark, credMark: mark,
        authOk: false, attempt: authAttempts, auth: false,
      };
      if (!tlsActive && tlsOk) {
        await reply('538 5.7.11 Encryption required for authentication', 'AUTH', 538,
          { ...base, result: 'fail', tls: 'plain' });
        if (authAttempts >= MAX_AUTH) wantClose = true;
        return { ok: false, status: 538 };
      }
      if (ok) {
        authUser = user; authBox = resolved.box; issuerSid = issuer;
        await reply('235 2.7.0 Authentication successful', 'AUTH', 235,
          { ...base, authOk: true, auth: !!issuer, ...(issuer ? { issuer } : {}), result: 'ok' });
        return { ok: true, status: 235 };
      }
      await reply('535 5.7.8 Error: authentication failed', 'AUTH', 535, { ...base, result: 'fail' });
      if (authAttempts >= MAX_AUTH) wantClose = true;
      return { ok: false, status: 535 };
    }
    function decodePlain(token) {
      const decoded = Buffer.from(String(token || ''), 'base64').toString('latin1');
      const parts = decoded.split('\0');
      if (parts.length < 3) return { user: parts[1] || '', pass: '', forceFail: true, markSource: decoded || String(token || '') };
      const [authzid, user, pass] = parts;
      const forceFail = !!authzid && authzid !== user;
      return { user, pass, forceFail, markSource: pass };
    }
    const decodeLoginPart = (token) => Buffer.from(String(token || ''), 'base64').toString('utf8').replace(/\0.*$/, '').trim();

    async function authContinuation(text) {
      const stage = authStage;
      authStage = null;
      if (text.trim() === '*') {
        await reply('501 5.7.0 Error: authentication aborted', 'AUTH', 501, { cmd: `AUTH ${stage.mech}`, authOk: false });
        return;
      }
      if (stage.mech === 'PLAIN') {
        if (text.length > MAX_LINE) { await authAttempt('', '', 'PLAIN', { forceFail: true, markSource: text }); return; }
        const d = decodePlain(text.trim());
        await authAttempt(d.user, d.pass, 'PLAIN', d);
        return;
      }
      // LOGIN
      if (stage.step === 'user') {
        authStage = { mech: 'LOGIN', step: 'pass', user: decodeLoginPart(text.trim()) };
        await writeOut('334 UGFzc3dvcmQ6\r\n'); // Password:
        return;
      }
      await authAttempt(stage.user, decodeLoginPart(text.trim()), 'LOGIN');
    }

    async function upgradeTls() {
      handshakes++;
      let tlsSock = null;
      try {
        const { partial, queued } = reader.detach();
        reader = null;
        try { sock.pause(); } catch { /* */ }
        // Pipelined plaintext (a complete line, or partial bytes that are
        // not a TLS record): Postfix closes rather than expecting a
        // ClientHello that will never properly arrive.
        if (queued > 0 || (partial?.length && partial[0] !== 0x16)) throw new Error('plaintext after STARTTLS');
        if (partial && partial.length) { try { sock.unshift(partial); } catch { /* */ } }
        tlsSock = new TLSSocket(sock, { isServer: true, secureContext, requestCert: false });
        await new Promise((resolve, reject) => {
          let poll = null;
          const timer = setTimeout(() => done(reject, new Error('handshake timeout')), HANDSHAKE_MS);
          const done = (fn, v) => {
            clearTimeout(timer);
            if (poll) clearInterval(poll);
            tlsSock.off('secureConnect', onOk); tlsSock.off('error', onErr); tlsSock.off('close', onErr);
            fn(v);
          };
          const onOk = () => done(resolve);
          const onErr = (e) => done(reject, e instanceof Error ? e : new Error('handshake failed'));
          tlsSock.once('secureConnect', onOk);
          tlsSock.once('error', onErr);
          tlsSock.once('close', onErr);
          // Some Node builds only surface the underlying connection; an
          // already-encrypted socket with a session means we are done.
          poll = setInterval(() => {
            if (tlsSock.destroyed) { clearInterval(poll); return; }
            try {
              if (tlsSock.encrypted && tlsSock.getSession?.()) done(resolve);
            } catch { /* keep waiting for the event/timeout */ }
          }, 25);
          poll.unref?.();
        });
        return tlsSock;
      } catch (e) {
        tlsFailed = true;
        try { tlsSock?.destroy(); } catch { /* */ }
        try { sock?.destroy(); } catch { /* */ }
        return null;
      } finally {
        handshakes--;
      }
    }

    async function finishData() {
      inData = false;
      await tarpit('data-term', ipPlain);
      const sha = dataHash.digest('hex');
      const total = dataBytes;
      const over = dataTooLong || dataOverflow || total > maxBytes;
      const dataRid = randomUUID();
      if (over) {
        await reply('552 5.3.4 Message size exceeds fixed limit', 'DATA', 552,
          { cmd: 'DATA', mailFrom: censorText(mailFrom || ''), rcpts: censoredRcpts(), dataBytes: total, dataSha256: sha, ...(subject ? { subject: censorText(subject) } : {}) },
          dataRid);
      } else {
        const queueId = sha256hex(`${sha}:${Math.floor(Date.now() / 60000)}`).slice(0, 12).toUpperCase();
        const envFrom = mailFrom || '', envRcpts = [...rcpts], subj = subject;
        capture({
          ts: Date.now(), rid: dataRid, sid, ip: ipKey, port: rawSock.remotePort || 0, conn: connId,
          proto: 'smtp', method: 'DATA', host: 'mail', path: pathNow(), status: 250,
          mailFrom: censorText(envFrom), rcpts: envRcpts.map((r) => censorText(r)),
          ...(subj ? { subject: censorText(subj) } : {}),
          dataBytes: total, dataSha256: sha, queueId,
          body: bodyForCapture(Buffer.concat(retained), total, sha),
        });
        await reply(`250 2.0.0 Ok: queued as ${queueId}`, 'DATA', 250,
          { cmd: 'DATA', mailFrom: censorText(envFrom), rcpts: envRcpts.map((r) => censorText(r)), dataBytes: total, dataSha256: sha, queueId, ...(subj ? { subject: censorText(subj) } : {}) },
          dataRid);
      }
      resetTxn();
      dataHash = null; retained = []; retainedBytes = 0; subject = null; inHeaders = false;
    }

    async function dataLine(item) {
      const line = item.line;
      if (!item.tooLong && line.length === 1 && line[0] === 0x2e) { await finishData(); return; } // '.'
      if (item.tooLong) {
        dataTooLong = true;
        if (line.length) dataBytes += line.length + 2; // discarded content still counts as received
        return;
      }
      let content = line;
      if (content.length && content[0] === 0x2e) content = content.subarray(1); // dot-unstuff
      dataBytes += content.length + 2;
      if (dataBytes > maxBytes) dataOverflow = true;
      dataHash.update(content); dataHash.update('\r\n'); // streamed hash covers refused DATA too
      if (retainedBytes < RETAIN && !dataOverflow) {
        const chunk = Buffer.concat([content, Buffer.from('\r\n')]);
        const take = chunk.subarray(0, RETAIN - retainedBytes);
        retained.push(Buffer.from(take)); retainedBytes += take.length;
      }
      if (inHeaders) {
        const text = content.toString('utf8');
        if (text === '') inHeaders = false;
        else if (/^[ \t]/.test(text) && subject !== null) subject = `${subject} ${text.trim()}`;
        else {
          const m = /^subject:[ \t]*(.*)$/i.exec(text);
          if (m && subject === null) subject = m[1].slice(0, 300);
        }
      }
      // Read-trickle: small per-line delay with a bounded total budget.
      if (trickleBudget > 0) {
        if (typeof ctx.tarpit?.delay === 'function') {
          try { const r = await ctx.tarpit.delay('data-line'); if (typeof r === 'number') await sleep(r); } catch { /* */ }
          trickleBudget -= 1;
        } else if (delayScale) {
          const wait = Math.min((5 + Math.random() * 25) * delayScale, trickleBudget);
          trickleBudget -= wait;
          await sleep(wait);
        } else trickleBudget = 0;
      }
    }

    try {
      // Connection caps (local; an integrator tarpit may layer its own).
      const full = sessions.size > maxActive || perClientCount > Math.max(4, Math.floor(maxActive / 5));
      let denied = false;
      try { if (typeof ctx.allow === 'function' && ctx.allow(ipKey) === false) denied = true; } catch { /* */ }
      if (full || denied) {
        await reply('421 4.7.0 Service not available, closing transmission channel', 'CONNECT', 421,
          { ua: greetingHost.slice(0, 200) });
        wantClose = true;
      } else {
        await tarpit('greeting', ipPlain);
        await reply(`220 ${greetingHost}`, 'CONNECT', 220, { ua: greetingHost.slice(0, 200) });
      }

      while (!wantClose) {
        const item = await reader.next();
        if (!item) break;
        const rawText = item.line.toString('latin1');

        if (authStage) { await authContinuation(rawText); continue; }
        if (inData) { await dataLine(item); continue; }

        commands++;
        if (commands > MAX_COMMANDS) {
          await reply('421 4.7.0 Service not available, closing transmission channel', 'CMD', 421, {});
          break;
        }
        const text = rawText.replace(/[ \t]+$/, '');
        const vm = /^([A-Za-z]+)(?:[ \t]+([\s\S]*))?$/.exec(text);
        if (!vm) {
          await reply('500 5.5.2 Error: bad syntax', 'CMD', 500, { cmd: text.slice(0, 20) });
          continue;
        }
        const verb = vm[1].toUpperCase();
        if (verb.length > 12) {
          await reply('500 5.5.2 Error: bad syntax', 'CMD', 500, { cmd: verb.slice(0, 20) });
          continue;
        }
        const rest = (vm[2] || '').trim();
        if (item.tooLong) {
          await reply('500 5.5.2 Error: line too long', verb, 500, { cmd: verb });
          continue;
        }

        switch (verb) {
          case 'EHLO':
          case 'HELO': {
            if (!rest) {
              await reply('501 5.5.2 Syntax: requires domain address', verb, 501, { cmd: verb });
              break;
            }
            greeted = true;
            const wasNeedEhlo = needEhloAfterTls;
            needEhloAfterTls = false;
            resetTxn();
            if (verb === 'HELO') {
              await reply(`250 ${host}`, 'HELO', 250, { cmd: 'HELO', helo: censorText(rest).slice(0, 80) });
            } else {
              const lines = [`250-${host}`, '250-PIPELINING', `250-SIZE ${maxBytes}`];
              if (tlsOk && !tlsActive) lines.push('250-STARTTLS');
              if (tlsActive || !tlsOk) lines.push('250-AUTH PLAIN LOGIN');
              lines.push('250-ENHANCEDSTATUSCODES', '250 DSN');
              await reply(lines, 'EHLO', 250, { cmd: 'EHLO', helo: censorText(rest).slice(0, 80), ...(wasNeedEhlo ? { afterTls: true } : {}) });
            }
            break;
          }
          case 'MAIL': {
            const parsed = parsePath(rest, 'FROM');
            if (!parsed) {
              await reply('501 5.1.7 Bad sender address syntax', 'MAIL', 501, { cmd: 'MAIL FROM' });
              break;
            }
            const from = parsed.addr.trim();
            if (isSubmission && !authUser) {
              await reply('503 5.5.1 Error: authentication required', 'MAIL', 503,
                { cmd: 'MAIL FROM', mailFrom: censorText(from), rcpts: [] });
              break;
            }
            if (needEhloAfterTls) {
              await reply('503 5.5.1 Error: send EHLO first', 'MAIL', 503,
                { cmd: 'MAIL FROM', mailFrom: censorText(from), rcpts: [] });
              break;
            }
            const sizeM = /\bSIZE=(\d+)\b/i.exec(parsed.params);
            if (sizeM && Number(sizeM[1]) > maxBytes) {
              await reply('552 5.3.4 Message size exceeds fixed limit', 'MAIL', 552,
                { cmd: 'MAIL FROM', mailFrom: censorText(from), rcpts: [] });
              break;
            }
            mailFrom = from; rcpts = [];
            await reply('250 2.1.0 Ok', 'MAIL', 250, { cmd: 'MAIL FROM', mailFrom: censorText(from), rcpts: [] });
            break;
          }
          case 'RCPT': {
            const parsed = parsePath(rest, 'TO');
            if (!parsed) {
              await reply('501 5.1.7 Bad recipient address syntax', 'RCPT', 501, { cmd: 'RCPT TO', rcpts: censoredRcpts() });
              break;
            }
            const to = parsed.addr.trim();
            if (mailFrom === null) {
              await reply('503 5.5.1 Error: need MAIL command', 'RCPT', 503,
                { cmd: 'RCPT TO', rcpt: censorText(to), rcpts: censoredRcpts() });
              break;
            }
            if (!to) {
              await reply('501 5.1.7 Bad recipient address syntax', 'RCPT', 501,
                { cmd: 'RCPT TO', rcpt: censorText(to), rcpts: censoredRcpts() });
              break;
            }
            if (!authUser && !isOursDomain(addrDomain(to))) {
              await reply('554 5.7.1 Relay access denied', 'RCPT', 554,
                { cmd: 'RCPT TO', mailFrom: censorText(mailFrom || ''), rcpt: censorText(to), rcpts: censoredRcpts() });
              break;
            }
            rcpts.push(to);
            await reply('250 2.1.5 Ok', 'RCPT', 250,
              { cmd: 'RCPT TO', mailFrom: censorText(mailFrom || ''), rcpt: censorText(to), rcpts: censoredRcpts() });
            break;
          }
          case 'DATA': {
            if (!rcpts.length) {
              await reply('503 5.5.1 Error: need RCPT command', 'DATA', 503,
                { cmd: 'DATA', mailFrom: censorText(mailFrom || ''), rcpts: censoredRcpts() });
              break;
            }
            inData = true;
            dataHash = createHash('sha256');
            dataBytes = 0; dataTooLong = false; dataOverflow = false;
            retained = []; retainedBytes = 0; subject = null; inHeaders = true;
            trickleBudget = ctx.tarpit?.delay ? 200 : Math.round(2000 * delayScale);
            await writeOut('354 End data with <CR><LF>.<CR><LF>\r\n');
            break;
          }
          case 'RSET':
            resetTxn();
            await reply('250 2.0.0 Ok', 'RSET', 250, { cmd: 'RSET', rcpts: [] });
            break;
          case 'NOOP':
            await reply('250 2.0.0 Ok', 'NOOP', 250, { cmd: 'NOOP' });
            break;
          case 'QUIT':
            await reply('221 2.0.0 Bye', 'QUIT', 221, { cmd: 'QUIT' });
            wantClose = true;
            break;
          case 'VRFY':
          case 'EXPN':
            await reply('502 5.5.2 Error: command not implemented', verb, 502, { cmd: verb });
            break;
          case 'HELP': {
            const cmds = ['EHLO', 'HELO', 'MAIL', 'RCPT', 'DATA', 'RSET', 'NOOP', 'QUIT'];
            if (tlsOk && !tlsActive) cmds.push('STARTTLS');
            if (tlsActive || !tlsOk) cmds.push('AUTH');
            await reply(['214-This is Postfix', `214-Commands: ${cmds.join(' ')}`, '214 End of HELP info'], 'HELP', 214, { cmd: 'HELP' });
            break;
          }
          case 'STARTTLS': {
            if (rest) { await reply('501 5.5.2 Syntax error', 'STARTTLS', 501, { cmd: 'STARTTLS' }); break; }
            if (tlsActive) { await reply('503 5.5.1 Error: TLS already active', 'STARTTLS', 503, { cmd: 'STARTTLS' }); break; }
            if (!tlsOk || !secureContext) {
              await reply('454 4.7.0 TLS not available due to temporary reason', 'STARTTLS', 454, { cmd: 'STARTTLS' });
              break;
            }
            if (handshakes >= MAX_HANDSHAKES) {
              await reply('454 4.7.0 TLS not available due to temporary reason', 'STARTTLS', 454, { cmd: 'STARTTLS' });
              break;
            }
            await reply('220 2.0.0 Ready to start TLS', 'STARTTLS', 220, { cmd: 'STARTTLS' });
            const upgraded = await upgradeTls();
            if (!upgraded) {
              emitEvent('STARTTLS', 454, 0, { cmd: 'STARTTLS', tls: 'failed' });
              wantClose = true;
              break;
            }
            sock = upgraded;
            reader = makeLineReader(sock);
            armIdle(sock);
            tlsActive = true;
            // RFC 3207: discard the mail transaction and any authentication;
            // a fresh EHLO is required before MAIL (AUTH is tolerated, as
            // real clients that skip the second EHLO must still finish).
            resetTxn();
            authUser = null; authBox = null; issuerSid = null; authStage = null;
            greeted = false; needEhloAfterTls = true;
            break;
          }
          case 'AUTH': {
            const parts = rest.split(/\s+/).filter(Boolean);
            const mech = (parts[0] || '').toUpperCase();
            if (authUser) {
              await reply('503 5.5.1 Error: already authenticated', 'AUTH', 503,
                { cmd: 'AUTH', user: censorText(authUser), authOk: false });
              break;
            }
            if (!mech) {
              await reply('501 5.5.2 Error: missing authentication mechanism', 'AUTH', 501, { cmd: 'AUTH', authOk: false });
              break;
            }
            if (mech === 'PLAIN') {
              const initial = parts[1];
              if (initial === undefined || initial === '=') {
                authStage = { mech: 'PLAIN' };
                await writeOut('334 \r\n');
              } else if (initial === '*') {
                await authAttempt('', '', 'PLAIN', { forceFail: true, markSource: '' });
              } else {
                const d = decodePlain(initial);
                await authAttempt(d.user, d.pass, 'PLAIN', d);
              }
            } else if (mech === 'LOGIN') {
              const initial = parts[1];
              if (initial === undefined || initial === '=') {
                authStage = { mech: 'LOGIN', step: 'user', user: '' };
                await writeOut('334 VXNlcm5hbWU6\r\n'); // Username:
              } else {
                authStage = { mech: 'LOGIN', step: 'pass', user: decodeLoginPart(initial) };
                await writeOut('334 UGFzc3dvcmQ6\r\n'); // Password:
              }
            } else {
              await reply('504 5.5.4 Error: authentication mechanism not supported', 'AUTH', 504,
                { cmd: `AUTH ${mech}`, authOk: false });
            }
            break;
          }
          default:
            await reply('500 5.5.2 Error: bad syntax', verb, 500, { cmd: verb });
        }
      }
    } catch (e) {
      logErr('smtp session error:', e?.message || e);
    } finally {
      if (absoluteTimer) clearTimeout(absoluteTimer);
      try { reader?.detach(); } catch { /* */ }
      try { if (sock && !sock.destroyed) sock.end(); } catch { /* */ }
      const n = (perClient.get(ipKey) || 1) - 1;
      if (n <= 0) perClient.delete(ipKey); else perClient.set(ipKey, n);
    }
  }

  const listen = (server, port, bindHost) => new Promise((resolve, reject) => {
    const onErr = (e) => { server.off('error', onErr); reject(e); };
    server.once('error', onErr);
    server.listen(port, bindHost, () => { server.off('error', onErr); resolve(server.address()); });
  });

  const bindHost = String(ctx.host || netCfg.host || cfg.host || '127.0.0.1');
  const mainPort = portIn([ctx.port, netCfg.ports?.smtp, cfg.ports?.smtp, cfg.smtpPort, netCfg.smtpPort]) ?? 25;
  const submitPortReq = portIn([
    ctx.submitPort, netCfg.ports?.submit, netCfg.ports?.submission,
    netCfg.ports?.smtpSubmit, netCfg.submitPort, cfg.smtpSubmitPort, cfg.submitPort,
  ]);

  const servers = [];
  const mainServer = makeServer(false, mainPort);
  const mainAddr = await listen(mainServer, mainPort, bindHost);
  servers.push(mainServer);

  let submitServer = null, submitAddr = null, submitError = null;
  if (submitPortReq !== undefined && (submitPortReq !== mainPort || mainPort === 0)) {
    submitServer = makeServer(true, submitPortReq);
    try {
      submitAddr = await listen(submitServer, submitPortReq, bindHost);
      servers.push(submitServer);
    } catch (e) {
      submitError = e; // main listener keeps serving; submission stays closed
      logErr('smtp submission listener failed:', e?.message || e);
      submitServer = null;
    }
  }

  let closePromise = null;
  const closeFn = async () => {
    if (closePromise) return closePromise;
    closePromise = (async () => {
      const closed = servers.map((s) => new Promise((r) => { try { s.close(() => r()); } catch { r(); } }));
      const deadline = Date.now() + Math.max(0, drainMs);
      while (sessions.size && Date.now() < deadline) await sleep(10);
      for (const rec of [...sessions]) rec.destroy();
      for (const s of [...rawSockets]) { try { s.destroy(); } catch { /* */ } }
      if (sessions.size) {
        await Promise.race([
          Promise.allSettled([...sessions].map((r) => r.done)),
          sleep(2000),
        ]);
      }
      await Promise.all(closed);
    })();
    return closePromise;
  };
  closeFn.port = mainAddr?.port;
  closeFn.server = mainServer;
  closeFn.servers = servers;
  closeFn.listeners = servers;
  closeFn.submitPort = submitAddr?.port ?? null;
  closeFn.submitServer = submitServer;
  closeFn.submitError = submitError;
  closeFn.close = closeFn;
  closeFn.address = () => mainServer.address();
  closeFn.drain = async (ms) => {
    const deadline = Date.now() + Math.max(0, ms ?? drainMs);
    while (sessions.size && Date.now() < deadline) await sleep(10);
    if (sessions.size) for (const rec of [...sessions]) rec.destroy();
  };
  closeFn.flush = async () => {};
  return closeFn;
}

const smtp = {
  name: 'smtp',
  defaultPort: 25,
  transport: 'tcp',
  start,
};

export default smtp;
export { smtp };
