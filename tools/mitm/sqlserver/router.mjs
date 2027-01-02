#!/usr/bin/env node
// TDS (MSSQL) login router: answers Prelogin itself (ENCRYPTION=NOTSUP),
// parses the following Login7 password, then splices the client verbatim to
// the real server (credential match) or to the decoy (no match, or
// SSPI — unverifiable here, so it never earns the real backend),
// dropping the backend's first message (its Prelogin response).
// Self-contained: Node stdlib only, no repo imports. Wire formats mirror
// src/net/tds.js (parsePreLogin / buildPreLoginResponse / parseLogin7) and
// the builders in test/tds.test.js. See README.md in this directory.
import net from 'node:net';
import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const PRELOGIN_REQ = 0x12; // client Prelogin packet
const PRELOGIN_RESP = 0x04; // server Prelogin response packet (src/net/tds.js)
const LOGIN7 = 0x10; // TDS7 login packet (what sqlcmd and src/net/tds.js use)
const LOGIN_LEGACY = 0x02; // pre-TDS7 login packet, also accepted as Login7
const ENC_REQ = 0x03;
const ENC_NOT_SUP = 0x02;
const MAX_PRE_DECISION_BYTES = 256 * 1024;
const MAX_QUEUED_BYTES = 64 * 1024 * 1024; // aggregate bytes buffered behind connecting conns
const DEFAULT_DECISION_TIMEOUT_MS = 15000;
// Honeypot-format Prelogin VERSION answered by this router itself.
const ROUTER_VERSION = [15, 0, 2000, 5];

const swapNibbles = (b) => ((b & 0x0f) << 4) | ((b >> 4) & 0x0f);
const decodeUtf16 = (buf) => (buf.length % 2 ? buf.subarray(0, buf.length - 1) : buf).toString('utf16le');

// Login names may arrive domain-qualified (DOMAIN\user or user@domain);
// the users list is keyed by the bare login name, as in src/net/tds.js.
function loginUserName(u) {
  const s = String(u ?? '');
  const bs = s.lastIndexOf('\\');
  if (bs >= 0) return s.slice(bs + 1);
  const at = s.indexOf('@');
  return at >= 0 ? s.slice(0, at) : s;
}

function cleanUserForLog(u) {
  return String(u ?? '').replace(/[\s\u0000-\u001f\u007f]/g, '_').slice(0, 128);
}

// Constant-time password compare (length mismatch leaks length only).
function safeEqual(a, b) {
  const ba = Buffer.from(String(a), 'utf8'), bb = Buffer.from(String(b), 'utf8');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

// NaN/negative timeouts from CLI garbage fall back to the default instead
// of silently disabling the slow-loris guard.
function saneTimeoutMs(raw, def) {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : def;
}
function saneMaxConnections(raw) {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : 512;
}

function parseHostPort(value, name) {
  if (value && typeof value === 'object') {
    const host = String(value.host ?? value.hostname ?? '');
    const port = Number(value.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError(`${name} needs a valid port`);
    return { host, port };
  }
  const s = String(value ?? '');
  let host = '', portStr = s;
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 0 && s[end + 1] === ':') { host = s.slice(1, end); portStr = s.slice(end + 2); }
  } else {
    const i = s.lastIndexOf(':');
    if (i >= 0) { host = s.slice(0, i); portStr = s.slice(i + 1); }
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError(`${name} must be host:port`);
  return { host, port };
}

function normalizeUsers(users) {
  const add = (user, password) => ({ user: String(user ?? ''), userLower: String(user ?? '').toLowerCase(), password: String(password ?? '') });
  if (Array.isArray(users)) {
    return users.filter((e) => e && typeof e === 'object')
      .map((e) => add(e.user ?? e.username ?? e.userName ?? e.name, e.password ?? e.pw));
  }
  if (users instanceof Map) return [...users.entries()].map(([u, p]) => add(u, p && typeof p === 'object' ? (p.password ?? '') : p));
  if (users && typeof users === 'object') {
    if (Array.isArray(users.users)) return normalizeUsers(users.users);
    if ('user' in users || 'password' in users) return [add(users.user ?? users.username, users.password)];
    return Object.entries(users).map(([u, p]) => add(u, p));
  }
  return [];
}

// Minimal copies of the parsers in src/net/tds.js (bounds-checked identically
// for the fields this router needs). Throws Error(reason) on malformed input.
function parsePreLogin(payload) {
  let encryption = null;
  let p = 0;
  for (;;) {
    if (p >= payload.length) throw new Error('malformed_prelogin');
    const token = payload[p++];
    if (token === 0xff) break;
    if (p + 4 > payload.length) throw new Error('malformed_prelogin');
    const off = payload.readUInt16BE(p), len = payload.readUInt16BE(p + 2);
    p += 4;
    if (off > payload.length || off + len > payload.length) throw new Error('malformed_prelogin');
    if (token === 0x01 && len >= 1) encryption = payload[off];
  }
  return { encryption };
}

function parseLogin7(payload) {
  if (!payload || payload.length < 94) throw new Error('malformed_login');
  const u16 = (o) => payload.readUInt16LE(o);
  const u32 = (o) => payload.readUInt32LE(o);
  const totalLength = u32(0);
  if (totalLength < 94 || totalLength > 64 * 1024 || totalLength > payload.length) throw new Error('malformed_login');
  const readField = (idx) => {
    const ib = u16(36 + idx * 4), cch = u16(36 + idx * 4 + 2);
    if (cch === 0) return Buffer.alloc(0);
    if (ib > totalLength || ib + cch * 2 > totalLength) throw new Error('malformed_login');
    return payload.subarray(ib, ib + cch * 2);
  };
  const user = decodeUtf16(readField(1)).replace(/\u0000+$/, '');
  // Password: per byte plain = swapNibbles(byte ^ 0xA5), then UTF-16LE.
  const rawPw = readField(2);
  const plain = Buffer.alloc(rawPw.length);
  for (let i = 0; i < rawPw.length; i++) plain[i] = swapNibbles(rawPw[i] ^ 0xa5);
  const password = decodeUtf16(plain);
  const cbSspiRaw = u16(80);
  let sspiLen = cbSspiRaw === 0xffff ? u32(90) : cbSspiRaw;
  const ibSSPI = u16(78);
  // A non-empty SSPI region within totalLength counts as SSPI even when
  // the length indirection says 0 — unverifiable must never slip through
  // on a parser differential.
  if (sspiLen === 0 && ibSSPI >= 94 && ibSSPI < totalLength) sspiLen = totalLength - ibSSPI;
  if (sspiLen > 0) {
    if (ibSSPI > totalLength || ibSSPI + sspiLen > totalLength) throw new Error('malformed_login');
  }
  return { user, password, sspiLen };
}

// Byte-identical shape to buildPreLoginResponse() in src/net/tds.js on the
// plain path: VERSION, ENCRYPTION=NOT_SUP, INSTOPT, THREADID (empty),
// MARS off, terminator.
function buildRouterPreLoginPayload() {
  const [maj, min, build, sub] = ROUTER_VERSION;
  const versionData = Buffer.alloc(6);
  versionData[0] = maj; versionData[1] = min;
  versionData.writeUInt16BE(build, 2); versionData.writeUInt16BE(sub, 4);
  const entries = [
    [0x00, versionData],
    [0x01, Buffer.from([ENC_NOT_SUP])],
    [0x02, Buffer.from([0x00])],
    [0x03, Buffer.alloc(0)],
    [0x04, Buffer.from([0x00])],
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

function frameMessage(type, payload, spid = 0, packetId = 1) {
  const h = Buffer.alloc(8);
  h[0] = type; h[1] = 0x01; // EOM: single-packet message
  h.writeUInt16BE(payload.length + 8, 2);
  h.writeUInt16BE(spid & 0xffff, 4);
  h[6] = packetId;
  h[7] = 0;
  return Buffer.concat([h, payload]);
}

// Extract one complete message (packets until EOM) from buf.
// Returns null when incomplete; throws Error('malformed_packet_length') on
// a packet length < 8 or inconsistent framing.
function tryExtractMessage(buf) {
  if (buf.length < 8) return null;
  let off = 0, type = null;
  const parts = [];
  for (;;) {
    if (buf.length - off < 8) return null;
    const len = buf.readUInt16BE(off + 2);
    if (len < 8) throw new Error('malformed_packet_length');
    if (buf.length - off < len) return null;
    const pktType = buf[off], status = buf[off + 1];
    if (type === null) type = pktType;
    else if (pktType !== type) throw new Error('malformed_packet_type');
    parts.push(buf.subarray(off + 8, off + len));
    off += len;
    if (status & 0x01) return { type, payload: Buffer.concat(parts), bytes: off };
  }
}

export function createRouter(opts = {}) {
  const users = normalizeUsers(opts.users ?? []);
  const real = parseHostPort(opts.real, 'real');
  const decoy = parseHostPort(opts.decoy, 'decoy');
  const decisionTimeoutMs = saneTimeoutMs(opts.decisionTimeoutMs ?? opts.timeoutMs ?? DEFAULT_DECISION_TIMEOUT_MS, DEFAULT_DECISION_TIMEOUT_MS);
  const backendTimeoutMs = saneTimeoutMs(opts.backendTimeoutMs ?? 10000, 10000);
  const idleTimeoutMs = saneTimeoutMs(opts.idleTimeoutMs ?? 120000, 120000);
  let queuedBytes = 0; // aggregate bytes buffered behind undecided backend connects
  const logger = opts.logger ?? opts.log ?? null;
  const log = (line) => {
    try {
      if (typeof opts.onLog === 'function') { opts.onLog(line); return; }
      if (typeof logger === 'function') { logger(line); return; }
      if (Array.isArray(logger)) { logger.push(line); return; }
      if (logger && typeof logger.log === 'function') { logger.log(line); return; }
      console.log(line);
    } catch { /* logging must never break routing */ }
  };

  const server = net.createServer((client) => {
    try { client.setNoDelay(true); } catch { /* ignore */ }
    let state = 'prelogin'; // prelogin -> login -> connecting -> spliced | done
    let parseChunks = [];
    let parseLen = 0;
    let rawChunks = [];
    let rawBytes = 0;
    let backend = null;
    let backendBuf = Buffer.alloc(0);
    let backendStripped = false;
    let timer = null;
    let idleTimer = null;
    let queueAccounted = false;
    const clearIdleTimer = () => { if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; } };
    const armIdleTimer = () => {
      clearIdleTimer();
      if (idleTimeoutMs > 0 && state === 'spliced') {
        idleTimer = setTimeout(() => { log('route decision=close reason=idle-timeout'); destroyAll(); }, idleTimeoutMs);
        idleTimer.unref?.();
      }
    };
    const releaseQueue = () => {
      if (queueAccounted) { queuedBytes = Math.max(0, queuedBytes - rawBytes); queueAccounted = false; }
    };

    const clearTimer = () => { if (timer) { clearTimeout(timer); timer = null; } };
    if (decisionTimeoutMs > 0) {
      timer = setTimeout(() => {
        if (state === 'prelogin' || state === 'login') {
          log('route decision=close reason=decision-timeout');
          destroyAll();
        }
      }, decisionTimeoutMs);
      timer.unref?.();
    }

    function destroyAll() {
      clearTimer();
      clearIdleTimer();
      releaseQueue();
      clearStripTimer();
      state = 'done';
      try { backend?.destroy(); } catch { /* ignore */ }
      try { client.destroy(); } catch { /* ignore */ }
    }
    function fail(reason, logLine) {
      if (state === 'done') return;
      if (logLine) log(logLine);
      else log(`route decision=close reason=${reason}`);
      destroyAll();
    }
    function writeTo(sock, peer, data) {
      if (!data.length || sock.destroyed) return;
      try {
        if (sock.write(data) === false) {
          sock.once('drain', () => { try { peer.resume(); } catch { /* ignore */ } });
          peer.pause();
        }
      } catch { destroyAll(); }
    }

    function handlePreLogin(msg) {
      if (msg.type !== PRELOGIN_REQ) return fail('malformed_prelogin', 'route decision=close reason=malformed_prelogin');
      let parsed;
      try { parsed = parsePreLogin(msg.payload); }
      catch (e) { return fail(e.message || 'malformed_prelogin'); }
      if (parsed.encryption === ENC_REQ) {
        // Documented limitation: no TLS termination, REQ clients are closed.
        return fail('encryption-required', 'route decision=close reason=encryption-required unsupported encryption=required');
      }
      try { client.write(frameMessage(PRELOGIN_RESP, buildRouterPreLoginPayload(), 0, 1)); }
      catch { return destroyAll(); }
      state = 'login';
    }

    function handleLogin(msg) {
      if (msg.type !== LOGIN7 && msg.type !== LOGIN_LEGACY) {
        return fail('malformed_login', 'route decision=close reason=malformed_login');
      }
      let login;
      try { login = parseLogin7(msg.payload); }
      catch (e) { return fail(e.message || 'malformed_login'); }

      let target, decision, reason;
      if (login.sspiLen > 0) {
        // Integrated/SSPI auth cannot be verified against the users list,
        // and the flag is attacker-controlled — unverifiable never earns
        // the real backend. Route to the decoy.
        target = decoy; decision = 'decoy'; reason = 'sspi-unverifiable';
      } else if (users.some((u) => u.userLower === loginUserName(login.user).toLowerCase() && safeEqual(u.password, login.password))) {
        target = real; decision = 'real'; reason = 'match';
      } else {
        target = decoy; decision = 'decoy'; reason = 'no-match';
      }
      // Never log the password.
      log(`route user=${cleanUserForLog(login.user)} decision=${decision} reason=${reason}`);
      clearTimer();
      state = 'connecting';
      if (queuedBytes + rawBytes > MAX_QUEUED_BYTES) { fail('oversize', 'route decision=close reason=oversize-queued'); return; }
      queuedBytes += rawBytes; queueAccounted = true;
      connectBackend(target);
    }

    // Chunked pre-decision buffer: joining only once a whole message is
    // present (found by walking 8-byte headers across chunks) keeps a
    // byte-at-a-time dribble linear instead of concat-per-chunk quadratic.
    const peekAt = (off, n) => {
      if (parseLen < off + n) return null;
      const c0 = parseChunks[0];
      if (off === 0 && c0 && n <= c0.length) return c0.subarray(0, n); // fast path: single-chunk prefix
      const parts = [];
      let skip = off, need = n;
      for (const c of parseChunks) {
        if (skip >= c.length) { skip -= c.length; continue; }
        const take = Math.min(need, c.length - skip);
        parts.push(c.subarray(skip, skip + take));
        need -= take; skip = 0;
        if (!need) break;
      }
      return Buffer.concat(parts);
    };
    // Cached walk state: packets already examined are never re-walked.
    // walk = { next: offset of next unexamined packet, type, msgEnd|null }
    let walk = null;
    function messageEnd() {
      if (!walk) walk = { next: 0, type: null, msgEnd: 0 };
      let off = walk.next;
      for (;;) {
        const h = peekAt(off, 8);
        if (!h) { walk.next = off; return 0; }
        const len = h.readUInt16BE(2);
        if (len < 8) throw new Error('malformed_packet_length');
        if (h[0] !== (walk.type ?? h[0])) throw new Error('malformed_packet_type');
        if (walk.type === null) walk.type = h[0];
        if (parseLen < off + len) { walk.next = off; return 0; }
        off += len;
        walk.next = off;
        if (h[1] & 0x01) { walk.msgEnd = off; return off; }
      }
    }
    function pumpParse() {
      while (state === 'prelogin' || state === 'login') {
        // Early header sanity: the first buffered byte is always a message's
        // first packet type. Reject a wrong type as soon as its header is
        // in, instead of waiting for a huge claimed length to arrive.
        if (parseLen >= 8) {
          const t = peekAt(0, 1)[0];
          if (state === 'prelogin' && t !== PRELOGIN_REQ) {
            fail('malformed_prelogin', 'route decision=close reason=malformed_prelogin');
            return;
          }
          if (state === 'login' && t !== LOGIN7 && t !== LOGIN_LEGACY) {
            fail('malformed_login', 'route decision=close reason=malformed_login');
            return;
          }
        }
        let end;
        try { end = messageEnd(); }
        catch (e) { fail(e.message || 'malformed_packet_length'); return; }
        if (!end) return;
        const joined = parseChunks.length === 1 ? parseChunks[0] : Buffer.concat(parseChunks, parseLen);
        let msg;
        try { msg = tryExtractMessage(joined); }
        catch (e) { fail(e.message || 'malformed_packet_length'); return; }
        if (!msg) return;
        const rest = joined.subarray(msg.bytes);
        parseChunks = rest.length ? [rest] : []; // view, not a copy
        parseLen = rest.length;
        walk = null;
        if (state === 'prelogin') handlePreLogin(msg);
        else handleLogin(msg);
      }
    }

    let stripTimer = null;
    function clearStripTimer() { if (stripTimer) { clearTimeout(stripTimer); stripTimer = null; } }
    function connectBackend(target) {
      backend = net.connect(target.port, target.host || undefined);
      try { backend.setNoDelay(true); } catch { /* ignore */ }
      // A backend that never answers its Prelogin response must not hold
      // the client socket (and its buffers) forever.
      if (backendTimeoutMs > 0) {
        stripTimer = setTimeout(() => fail('backend-timeout', 'route decision=close reason=backend-timeout'), backendTimeoutMs);
        stripTimer.unref?.();
      }
      backend.on('connect', () => {
        if (state !== 'connecting') { try { backend.destroy(); } catch { /* ignore */ } return; }
        const buffered = Buffer.concat(rawChunks);
        releaseQueue();
        rawChunks = [];
        rawBytes = 0;
        parseChunks = [];
        parseLen = 0;
        state = 'spliced';
        armIdleTimer();
        try { backend.write(buffered); } catch { destroyAll(); }
      });
      backend.on('data', (chunk) => {
        if (state === 'done' || client.destroyed) return;
        if (backendStripped) { armIdleTimer(); writeTo(client, backend, chunk); return; }
        if (backendBuf.length + chunk.length > 1024 * 1024) { fail('backend-buffer-overflow', 'route decision=close reason=backend-buffer-overflow'); return; }
        backendBuf = backendBuf.length ? Buffer.concat([backendBuf, chunk]) : chunk;
        let msg;
        try { msg = tryExtractMessage(backendBuf); }
        catch (e) { fail(e.message || 'malformed_packet_length', `route decision=close reason=backend-${e.message || 'malformed'}`); return; }
        if (!msg) return; // fragmented backend Prelogin response: keep buffering
        if (msg.type !== PRELOGIN_RESP) { fail('bad_backend_prelogin', 'route decision=close reason=backend-bad-prelogin-type'); return; }
        backendBuf = backendBuf.subarray(msg.bytes); // drop exactly this first message
        backendStripped = true;
        clearStripTimer();
        if (backendBuf.length) {
          const rest = backendBuf;
          backendBuf = Buffer.alloc(0);
          writeTo(client, backend, rest);
        }
      });
      backend.on('error', () => {
        if (state === 'connecting') log('route decision=close reason=backend-connect-failed');
        destroyAll();
      });
      backend.on('end', () => destroyAll());
      backend.on('close', () => { if (state === 'spliced' || state === 'connecting') destroyAll(); });
    }

    client.on('data', (chunk) => {
      if (state === 'done') return;
      if (state === 'spliced') { armIdleTimer(); writeTo(backend, client, chunk); return; }
      rawChunks.push(chunk);
      rawBytes += chunk.length;
      if (state === 'connecting') {
        if (queueAccounted) queuedBytes += chunk.length;
        if (rawBytes > 4 * 1024 * 1024 || queuedBytes > MAX_QUEUED_BYTES) fail('oversize', 'route decision=close reason=oversize-connecting');
        return; // buffered in rawChunks until connect
      }
      if (rawBytes > MAX_PRE_DECISION_BYTES) {
        fail('oversize', 'route decision=close reason=oversize');
        return;
      }
      parseChunks.push(chunk);
      parseLen += chunk.length;
      try { pumpParse(); } catch { destroyAll(); }
    });
    client.on('error', () => destroyAll());
    client.on('end', () => destroyAll());
    client.on('close', () => { clearTimer(); clearIdleTimer(); clearStripTimer(); try { backend?.destroy(); } catch { /* ignore */ } });
  });
  server.maxConnections = saneMaxConnections(opts.maxConnections);
  return server;
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    const key = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
    const value = eq >= 0 ? arg.slice(eq + 1) : argv[++i];
    if (value === undefined) throw new TypeError(`--${key} needs a value`);
    out[key] = value;
  }
  return out;
}

function loadUsers(file) {
  const parsed = JSON.parse(readFileSync(file, 'utf8'));
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.users)) return parsed.users;
  throw new TypeError('users file must be a JSON array of {user,password}');
}

function main(argv = process.argv.slice(2)) {
  let args;
  try { args = parseArgs(argv); } catch (e) { console.error(`sqlserver-router: ${e.message}`); process.exitCode = 1; return; }
  const listen = args.listen, real = args.real, decoy = args.decoy, usersFile = args.users;
  if (!listen || !real || !decoy || !usersFile) {
    console.error('usage: router.mjs --listen host:port --real host:port --decoy host:port --users users.json [--decision-timeout-ms N] [--backend-timeout-ms N] [--idle-timeout-ms N] [--max-connections N]');
    process.exitCode = 1;
    return;
  }
  let server;
  try {
    const listenAddr = parseHostPort(listen, 'listen');
    server = createRouter({
      users: loadUsers(usersFile),
      real,
      decoy,
      decisionTimeoutMs: args['decision-timeout-ms'] !== undefined ? Number(args['decision-timeout-ms']) : undefined,
      backendTimeoutMs: args['backend-timeout-ms'] !== undefined ? Number(args['backend-timeout-ms']) : undefined,
      idleTimeoutMs: args['idle-timeout-ms'] !== undefined ? Number(args['idle-timeout-ms']) : undefined,
      maxConnections: args['max-connections'] !== undefined ? Number(args['max-connections']) : undefined,
    });
    server.once('error', (e) => { console.error(`sqlserver-router: ${e.message}`); process.exitCode = 1; });
    server.listen(listenAddr.port, listenAddr.host || undefined, () => {
      console.log(`sqlserver-router listening ${listenAddr.host || '0.0.0.0'}:${listenAddr.port} real=${real} decoy=${decoy}`);
    });
  } catch (e) {
    console.error(`sqlserver-router: ${e.message}`);
    process.exitCode = 1;
  }
}

const isMain = (() => {
  try { return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href; }
  catch { return false; }
})();
if (isMain) main();

export default createRouter;
