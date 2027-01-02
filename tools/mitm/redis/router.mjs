#!/usr/bin/env node
// RESP (Redis) AUTH router: reads the client's initial RESP stream verbatim,
// decides on the first AUTH command (HELLO/CLIENT pre-auth chatter is
// skipped through), then splices the client to the real server
// (AUTH matches the users list) or to the decoy (no match, or a
// non-AUTH data command arrives first). No bytes are altered and nothing is terminated: the
// AUTH itself is replayed to whichever backend was chosen, so the backend
// still validates it. Pipelined commands in the same write as AUTH are part
// of the buffered replay. Self-contained: Node stdlib only, no repo imports.
// Mirrors the shape of tools/mitm/sqlserver/router.mjs. See README.md here.
import net from 'node:net';
import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const MAX_PRE_DECISION_BYTES = 256 * 1024;
const MAX_CONNECTING_BYTES = 4 * 1024 * 1024; // per conn, after the decision, until the backend connects
const MAX_QUEUED_BYTES = 64 * 1024 * 1024; // aggregate across all connecting conns
const DEFAULT_DECISION_TIMEOUT_MS = 10000;
const MAX_INLINE_BYTES = 64 * 1024;

function cleanUserForLog(u) {
  return String(u ?? '').replace(/[\s\u0000-\u001f\u007f]/g, '_').slice(0, 128);
}

// Constant-time password compare (length mismatch leaks length only).
function safeEqual(a, b) {
  const ba = Buffer.isBuffer(a) ? a : Buffer.from(String(a), 'utf8');
  const bb = Buffer.isBuffer(b) ? b : Buffer.from(String(b), 'utf8');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}
// NaN/negative timeouts from CLI garbage fall back instead of disabling guards.
function saneTimeoutMs(raw, def) {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : def;
}
function saneMaxConnections(raw) {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : 512;
}
const argStr = (b) => (b === null || b === undefined ? '' : b.toString('utf8'));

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
  // Redis usernames are case-sensitive; keep the user exactly as listed.
  // Passwords are kept as bytes too: AUTH args are compared byte-for-byte
  // against the raw wire bytes, never through a UTF-8 lossy round-trip.
  const add = (user, password) => ({
    user: String(user ?? ''), password: String(password ?? ''),
    pwBuf: Buffer.from(String(password ?? ''), 'utf8'),
  });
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

// ---- minimal RESP request parsing -----------------------------------------
// tryParseCommand(buf) -> { args: Buffer[], bytes } for one complete command,
// null when buf holds an incomplete command, throws Error('malformed_resp').
// Commands are RESP arrays of bulk strings, or inline lines ending at '\n'.
function readRespLine(buf, pos) {
  const end = buf.indexOf(0x0a, pos); // '\n'
  if (end < 0) return null;
  let lineEnd = end;
  if (lineEnd > pos && buf[lineEnd - 1] === 0x0d) lineEnd--; // strip '\r'
  return { line: buf.subarray(pos, lineEnd), bytes: end + 1 - pos };
}

function parseRespInt(line) {
  const s = line.toString('latin1');
  if (!/^-?\d+$/.test(s)) throw new Error('malformed_resp');
  return Number(s);
}

function splitInline(line) {
  // Inline tokeniser mirroring the listener's sdssplitargs (src/net/redis.js):
  // whitespace separates; single quotes honour \' and \\; double quotes
  // honour \n \r \t \a \b \\ \" and \xHH. Returns Buffers, or null on
  // unbalanced quotes.
  const args = [];
  let i = 0;
  const n = line.length;
  const hex2 = (a, b) => {
    const v = parseInt(a + b, 16);
    return Number.isNaN(v) ? null : v;
  };
  while (i < n) {
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (i >= n) break;
    let tok = '';
    let started = false;
    while (i < n && line[i] !== ' ' && line[i] !== '\t') {
      const c = line[i];
      if (!started && c === '"') {
        started = true;
        i++;
        let closed = false;
        while (i < n) {
          const d = line[i];
          if (d === '"') { closed = true; i++; break; }
          if (d === '\\' && i + 1 < n) {
            const e = line[i + 1];
            if (e === 'x' && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(line.slice(i + 2, i + 4))) {
              tok += String.fromCharCode(hex2(line[i + 2], line[i + 3]));
              i += 4;
              continue;
            }
            const map = { n: '\n', r: '\r', t: '\t', a: '\x07', b: '\b', '\\': '\\', '"': '"' };
            tok += (e in map ? map[e] : e);
            i += 2;
            continue;
          }
          tok += d; i++;
        }
        if (!closed) return null;
        continue;
      }
      if (!started && c === "'") {
        started = true;
        i++;
        let closed = false;
        while (i < n) {
          const d = line[i];
          if (d === "'") { closed = true; i++; break; }
          if (d === '\\' && i + 1 < n && (line[i + 1] === "'" || line[i + 1] === '\\')) {
            tok += line[i + 1];
            i += 2;
            continue;
          }
          tok += d; i++;
        }
        if (!closed) return null;
        continue;
      }
      started = true;
      tok += c;
      i++;
    }
    args.push(Buffer.from(tok, 'latin1'));
    if (args.length > 1024) return null;
  }
  return args;
}

function tryParseCommand(buf) {
  if (buf.length === 0) return null;
  const first = buf[0];
  if (first === 0x2a) { // '*': RESP array of bulk strings
    const head = readRespLine(buf, 1);
    if (!head) return null;
    const argc = parseRespInt(head.line);
    if (argc < 0 || argc > 1024) throw new Error('malformed_resp');
    let pos = 1 + head.bytes; // head.bytes is relative to the '*' at offset 0
    const args = [];
    for (let i = 0; i < argc; i++) {
      if (pos >= buf.length) return null;
      if (buf[pos] !== 0x24) throw new Error('malformed_resp'); // expect '$'
      const lenLine = readRespLine(buf, pos + 1);
      if (!lenLine) return null;
      const len = parseRespInt(lenLine.line);
      if (len < -1 || len > MAX_PRE_DECISION_BYTES) throw new Error('malformed_resp');
      pos += 1 + lenLine.bytes;
      if (len === -1) { args.push(null); continue; }
      if (buf.length - pos < len + 2) return null; // data + CRLF not all here yet
      if (buf[pos + len] !== 0x0d || buf[pos + len + 1] !== 0x0a) throw new Error('malformed_resp');
      args.push(Buffer.from(buf.subarray(pos, pos + len)));
      pos += len + 2;
    }
    return { args, bytes: pos };
  }
  if (first === 0x24 || first === 0x2b || first === 0x2d || first === 0x3a || first === 0x5f) {
    // A bare bulk/simple/error/int reply is not a client command.
    throw new Error('malformed_resp');
  }
  // Inline command: one line ending '\n'. Control bytes other than \t\r are
  // malformed â€” this closes binary garbage instead of buffering it forever.
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0x0a) break;
    if ((b < 0x20 && b !== 0x09 && b !== 0x0d) || b === 0x7f) throw new Error('malformed_resp');
    if (i > MAX_INLINE_BYTES) throw new Error('malformed_resp');
  }
  const line = readRespLine(buf, 0);
  if (!line) return null;
  const text = line.line.toString('latin1'); // raw bytes round-trip; passwords compare byte-exact
  if (text.trim() === '') return { args: [], bytes: line.bytes }; // blank inline line: skip
  const ia = splitInline(text);
  if (ia === null) throw new Error('malformed_resp');
  return { args: ia, bytes: line.bytes };
}

// Decide routing from the AUTH command (pre-auth HELLO/CLIENT chatter is
// skipped by the caller). Returns { target, decision, reason, user }.
function decideFirstCommand(first, users, real, decoy) {
  const cmd = first.args.length ? argStr(first.args[0]) : '';
  if (cmd.toUpperCase() !== 'AUTH') {
    return { target: decoy, decision: 'decoy', reason: 'no-auth', user: '' };
  }
  let user = 'default', passBuf = Buffer.alloc(0);
  if (first.args.length === 2) {
    passBuf = first.args[1] ?? Buffer.alloc(0);
  } else if (first.args.length === 3) {
    user = argStr(first.args[1]);
    passBuf = first.args[2] ?? Buffer.alloc(0);
  } else {
    // AUTH with wrong arity: let a backend answer the error â€” decoy side.
    if (first.args.length > 3) user = argStr(first.args[1]);
    return { target: decoy, decision: 'decoy', reason: 'no-match', user };
  }
  // Null bulks ($-1) are not empty passwords: they never match, decoy side
  // (the backend still revalidates whatever we forward).
  const nullArg = first.args.slice(1).some((a) => a === null);
  const matched = !nullArg && users.some((u) => u.user === user && safeEqual(u.pwBuf, passBuf));
  return matched
    ? { target: real, decision: 'real', reason: 'match', user }
    : { target: decoy, decision: 'decoy', reason: 'no-match', user };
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
    let state = 'deciding'; // deciding -> connecting -> spliced | done
    let parseChunks = [];
    let parseLen = 0;
    let rawChunks = [];
    let rawBytes = 0;
    let backend = null;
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
        if (state === 'deciding') {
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
      clearConnectTimer();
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

    // Incremental scan state: once the expected total length of the first
    // command is known, later chunks are only appended (no re-join/rescan).
    let scan = null; // { want: number|null }
    // Amortised scan buffer: a geometrically-grown allocation holding a
    // prefix copy of parseChunks (only newly arrived bytes are copied
    // per attempt - no full join, no per-chunk header walks). scanOff
    // advances past consumed commands without copying; compaction is
    // rare and geometric. The walker below operates on a view.
    let scanAlloc = Buffer.alloc(0), scanLen = 0, scanOff = 0, scanCovered = 0;
    let scanChunkIdx = 0, scanChunkOff = 0; // cursor: first not-fully-copied chunk + offset in it
    function extendScan() {
      if (scanCovered >= parseLen) return;
      const need = scanLen + (parseLen - scanCovered);
      if (need > scanAlloc.length) {
        const grown = Buffer.alloc(Math.max(8192, scanAlloc.length * 2, need));
        scanAlloc.copy(grown, 0, 0, scanLen);
        scanAlloc = grown;
      }
      // Start at the cursor, not at chunk 0: re-walking the whole chunk
      // array per LF chunk is quadratic under a 1-byte dribble even
      // though only the tail bytes are new.
      let w = scanLen;
      for (let i = scanChunkIdx; i < parseChunks.length; i++) {
        const c = parseChunks[i];
        const start = i === scanChunkIdx ? scanChunkOff : 0;
        if (start < c.length) {
          c.copy(scanAlloc, w, start);
          w += c.length - start;
        }
        scanChunkIdx = i;
        scanChunkOff = c.length;
      }
      scanLen = w;
      scanCovered = parseLen;
    }
    // Resumable header walk: `walk` remembers how many complete args
    // were already validated for the current first command, so retrying
    // on each new chunk costs O(1) amortised per arg instead of
    // re-walking every header per LF (quadratic in argc under dribble).
    // Reset on consume (view offsets change there). Positions are
    // relative to the current view (scanOff..scanLen).
    let walk = null; // { pos, idx, argc }
    function expectedCommandBytes(buf) {
      // Returns total bytes of the first command in buf if fully
      // buffered, else 0. Throws on malformed framing. Inline commands
      // return 0 here; the caller derives their length from the LF.
      if (!buf.length) return 0;
      if (buf[0] !== 0x2a) return 0; // inline: handled by the caller via LF search
      if (!walk) {
        const head = readRespLine(buf, 1);
        if (!head) return 0;
        const argc = parseRespInt(head.line);
        if (argc < 0 || argc > 1024) throw new Error('malformed_resp');
        walk = { pos: 1 + head.bytes, idx: 0, argc };
      }
      let pos = walk.pos;
      for (let i = walk.idx; i < walk.argc; i++) {
        // Persist progress before every return path below.
        const save = (p, idx) => { walk.pos = p; walk.idx = idx; };
        if (pos >= buf.length) { save(pos, i); return 0; }
        if (buf[pos] !== 0x24) throw new Error('malformed_resp');
        const lenLine = readRespLine(buf, pos + 1);
        if (!lenLine) { save(pos, i); return 0; }
        const len = parseRespInt(lenLine.line);
        if (len < -1 || len > MAX_PRE_DECISION_BYTES) throw new Error('malformed_resp');
        pos += 1 + lenLine.bytes;
        if (len === -1) { save(pos, i + 1); continue; }
        if (buf.length - pos < len + 2) { save(pos - (1 + lenLine.bytes), i); return 0; }
        if (buf[pos + len] !== 0x0d || buf[pos + len + 1] !== 0x0a) throw new Error('malformed_resp');
        pos += len + 2;
        save(pos, i + 1);
      }
      return pos;
    }
    function pumpParse() {
      while (state === 'deciding') {
        if (!scan) {
          extendScan();
          const view = scanAlloc.subarray(scanOff, scanLen);
          let want = 0;
          try { want = expectedCommandBytes(view); } catch (e) { fail(e.message || 'malformed_resp'); return; }
          if (!want && view.length && view[0] !== 0x2a) {
            const lf = view.indexOf(0x0a); // inline: first LF ends the command
            if (lf !== -1) want = lf + 1;
          }
          if (!want) return; // incomplete: extendScan copies only new bytes next time
          scan = { want };
        }
        if (parseLen < scan.want) return; // incomplete: append-only, cost O(new bytes) amortised by joins below
        const joined = parseChunks.length === 1 ? parseChunks[0] : Buffer.concat(parseChunks, parseLen);
        let first;
        try { first = tryParseCommand(joined); }
        catch (e) { fail(e.message || 'malformed_resp'); return; }
        if (!first) return; // incomplete command: wait for more bytes
        const rest = joined.subarray(first.bytes);
        parseChunks = rest.length ? [rest] : []; // view, not a copy: copying per skipped command is quadratic
        parseLen = rest.length;
        scan = null;
        walk = null; // view offsets move on consume; the walk restarts at the next command
        scanOff += first.bytes;
        scanCovered = rest.length;
        scanChunkIdx = 0;
        scanChunkOff = rest.length;
        if (scanOff >= 65536 && scanOff >= scanLen / 2) {
          scanAlloc.copyWithin(0, scanOff, scanLen);
          scanLen -= scanOff;
          scanOff = 0;
        }
        if (first.args.length === 0) continue; // blank inline line: skip, keep deciding
        const cmdName = argStr(first.args[0]).toUpperCase();
        // RESP3 clients send HELLO (and CLIENT SETINFO) before AUTH; those
        // carry no credentials, so keep buffering through them instead of
        // misrouting a correctly-authenticating client to the decoy.
        // HELLO can also carry its own AUTH: `HELLO 3 AUTH <user> <pass>`.
        let cmdToDecide = first;
        if (cmdName === 'CLIENT') continue;
        if (cmdName === 'HELLO') {
          // Mirror the listener option loop: optional version (skipped
          // unless it is AUTH/SETNAME), AUTH takes 1-2 args up to SETNAME,
          // SETNAME consumes its value.
          let hi = 1;
          if (hi < first.args.length) {
            const t0 = argStr(first.args[hi]).toUpperCase();
            if (t0 !== 'AUTH' && t0 !== 'SETNAME') hi++;
          }
          let helloAuth = null;
          while (hi < first.args.length) {
            const opt = argStr(first.args[hi]).toUpperCase();
            if (opt === 'AUTH') {
              const rest = [];
              let j = hi + 1;
              while (j < first.args.length && argStr(first.args[j]).toUpperCase() !== 'SETNAME') { rest.push(first.args[j]); j++; }
              if (rest.length >= 1 && rest.length <= 2) helloAuth = { args: [first.args[hi], ...rest] };
              hi = j;
            } else if (opt === 'SETNAME') hi += 2;
            else hi++;
          }
          if (!helloAuth) continue; // HELLO without usable AUTH: keep deciding
          cmdToDecide = helloAuth;
        }
        const d = decideFirstCommand(cmdToDecide, users, real, decoy);
        // Never log the password.
        log(`route user=${cleanUserForLog(d.user)} decision=${d.decision} reason=${d.reason}`);
        clearTimer();
        state = 'connecting';
        if (queuedBytes + rawBytes > MAX_QUEUED_BYTES) { fail('oversize', 'route decision=close reason=oversize-queued'); return; }
        queuedBytes += rawBytes; queueAccounted = true;
        connectBackend(d.target);
      }
    }

    let connectTimer = null;
    function clearConnectTimer() { if (connectTimer) { clearTimeout(connectTimer); connectTimer = null; } }
    function connectBackend(target) {
      backend = net.connect(target.port, target.host || undefined);
      try { backend.setNoDelay(true); } catch { /* ignore */ }
      if (backendTimeoutMs > 0) {
        connectTimer = setTimeout(() => fail('backend-connect-timeout', 'route decision=close reason=backend-connect-timeout'), backendTimeoutMs);
        connectTimer.unref?.();
      }
      backend.on('connect', () => {
        clearConnectTimer();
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
      backend.on('data', (chunk) => { armIdleTimer(); writeTo(client, backend, chunk); });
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
        if (rawBytes > MAX_CONNECTING_BYTES || queuedBytes > MAX_QUEUED_BYTES) {
          fail('oversize', 'route decision=close reason=oversize-connecting');
        }
        return; // buffered in rawChunks until connect
      }
      if (rawBytes > MAX_PRE_DECISION_BYTES) {
        fail('oversize', 'route decision=close reason=oversize');
        return;
      }
      parseChunks.push(chunk);
      parseLen += chunk.length;
      // A RESP command is complete only at a CRLF: parsing on chunks
      // without one is wasted join work (and the dribble-attack shape).
      if (chunk.includes(0x0a)) { try { pumpParse(); } catch { destroyAll(); } }
    });
    client.on('error', () => destroyAll());
    client.on('end', () => destroyAll());
    client.on('close', () => { clearTimer(); clearIdleTimer(); clearConnectTimer(); try { backend?.destroy(); } catch { /* ignore */ } });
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
  try { args = parseArgs(argv); } catch (e) { console.error(`redis-router: ${e.message}`); process.exitCode = 1; return; }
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
    server.once('error', (e) => { console.error(`redis-router: ${e.message}`); process.exitCode = 1; });
    server.listen(listenAddr.port, listenAddr.host || undefined, () => {
      console.log(`redis-router listening ${listenAddr.host || '0.0.0.0'}:${listenAddr.port} real=${real} decoy=${decoy}`);
    });
  } catch (e) {
    console.error(`redis-router: ${e.message}`);
    process.exitCode = 1;
  }
}

const isMain = (() => {
  try { return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href; }
  catch { return false; }
})();
if (isMain) main();

export default createRouter;
