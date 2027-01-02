// Ident listener (RFC 1413), passive and deterministic.
//
// Contract: default export { name:'ident', defaultPort:113, transport:'tcp',
// async start(ctx) -> closeFn }. closeFn is callable and also carries
// .port/.server/.close/.drain/.flush/.address() for handle-shaped callers.
//
// ctx (every field optional, all guarded): cfg|config (host, delayMs, rate,
// burst, maxActive, net.idleMs/drainMs/ports.ident, identPort), world
// (makeWorld: hex/int/pick/person/one...), seed (makeSeed, used when world
// is absent), emit(ev)|events.emit|events.record|telemetry.record|events[],
// capture(entry)|capture.record(entry)|captures[], censor, tarpit
// ({after(ms,fn), delay(label), allowance(key,now), track(p), sidFor}),
// sidFor(ip), clientKey(ip), plainIp(ip), allow(ip) (allowlist bypass only),
// registerInflight(p)|register(p), port|listenPort, host.
//
// Decision tree (documented choice, cheap-text.md section 8 + RFC 1413):
//   Query = WS* DIGITS WS* "," WS* DIGITS WS* (WS = space/tab, CRLF, LF or EOF
//   terminated, at most 1024 bytes before the LF). Leading zeros tolerated;
//   the reply echoes the numbers normalised (no leading zeros).
//   - Both ports in 1..65535  -> "<lp>, <rp> : USERID : UNIX : <login>\r\n".
//     login is a pure function of the ordered pair via the secret-derived
//     world/seed (stable per pair across restarts; NOT keyed by clientKey,
//     so any asker gets the same answer for the same pair). There is no
//     NO-USER branch: every well-formed in-range pair gets a USERID.
//   - Anything else           -> "<lp>, <rp> : ERROR : INVALID-PORT\r\n",
//     then close. lp/rp are the normalised digit tokens when the line holds
//     exactly two of them around one comma (even out of range, e.g. 0 or
//     70000), otherwise 0, 0. This covers empty lines, garbage, signs,
//     missing/extra commas, extra tokens, control/non-ASCII bytes, oversize
//     lines, and query-side ops-field variants ("... : USERID : OTHER : x",
//     "... : OPS : ...", "... : ERROR : ...") -- all are ERROR, never echoed
//     raw into the reply (cheap-text's "<q> : ERROR" echo is rejected to
//     avoid CRLF/raw echo and to keep the reply machine-parseable).
//     INVALID-PORT is the RFC 1413 name for the NO-PORT case.
//   - EOF with no bytes at all: silent close, one malformed event, no reply.
// One-shot: only the first line is answered, then the socket is ended.
// No outbound connections, no DNS/os lookups, no filesystem access.
import net from 'node:net';
import { createHash, randomUUID } from 'node:crypto';

const MAX_LINE = 1024;
const MAX_EVENT_QUERY = 256;
const FALLBACK_LOGINS = [
  'root', 'daemon', 'www-data', 'nobody', 'syslog', 'backup',
  'anna', 'erik', 'mira', 'jonas', 'lena', 'oskar', 'petra', 'support', 'ops', 'deploy',
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const B = (s) => Buffer.from(String(s), 'utf8');

export function plainIp(ip) {
  return String(ip || '').replace(/^::ffff:/i, '');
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

function pickNum(candidates, def) {
  for (const v of candidates) {
    const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
    if (Number.isFinite(n)) return n;
  }
  return def;
}
function pickPort(candidates) {
  for (const v of candidates) {
    const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return 113;
}
const canonPort = (tok) => {
  const c = String(tok).replace(/^0+(?=\d)/, '');
  return c.length <= 6 ? Number(c) : null;
};
function parseQuery(raw, tooBig = false) {
  const bad = { malformed: true, errorKind: 'INVALID-PORT', lp: null, rp: null, echoLp: 0, echoRp: 0 };
  if (tooBig || typeof raw !== 'string') return bad;
  const m = /^[ \t]*(\d+)[ \t]*,[ \t]*(\d+)[ \t]*$/.exec(raw);
  if (!m) return bad;
  const lp = canonPort(m[1]), rp = canonPort(m[2]);
  const echoLp = lp === null ? 0 : lp, echoRp = rp === null ? 0 : rp;
  if (lp === null || rp === null || lp < 1 || lp > 65535 || rp < 1 || rp > 65535) {
    return { ...bad, echoLp, echoRp };
  }
  return { malformed: false, errorKind: null, lp, rp, echoLp: lp, echoRp: rp };
}
const cleanQuery = (s, max = MAX_EVENT_QUERY) =>
  String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const cleanLogin = (v) => {
  let s = String(v ?? '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 32);
  s = s.replace(/^[._-]+/, '');
  return s;
};

const ident = {
  name: 'ident',
  defaultPort: 113,
  transport: 'tcp',

  async start(ctx = {}) {
    const connBootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = ctx.cfg || ctx.config || {};
    const W = ctx.world && typeof ctx.world === 'object' ? ctx.world : null;
    const secretish = String(ctx.secret ?? cfg.secret ?? '');

    // Deterministic int/pick over world, then seed, then a keyed hash.
    const hashInt = (max, ...key) =>
      createHash('sha256').update(JSON.stringify(['ident-fallback', secretish, ...key])).digest().readUInt32BE(0) % max;
    const sInt = (max, ...key) => {
      for (const src of [W, ctx.seed]) {
        if (typeof src?.int === 'function') {
          try {
            const v = src.int(max, ...key);
            if (Number.isFinite(v)) return Math.abs(Math.trunc(v)) % max;
          } catch { /* fall through */ }
        }
      }
      return hashInt(max, ...key);
    };
    const sPick = (list, ...key) => {
      for (const src of [W, ctx.seed]) {
        if (typeof src?.pick === 'function') {
          try { const v = src.pick(list, ...key); if (v !== undefined) return v; } catch { /* fall through */ }
        }
      }
      return list[sInt(list.length, ...key)];
    };
    const loginFor = (lp, rp) => {
      let login = null;
      try { if (typeof W?.person === 'function') login = W.person(sInt(9000, 'ident', lp, rp))?.login; } catch { /* try next */ }
      if (!login) { try { login = W?.one?.('ident', lp, rp)?.login; } catch { /* try next */ } }
      if (!login) { try { login = ctx.seed?.person?.(sInt(9000, 'ident', lp, rp))?.login; } catch { /* try next */ } }
      login = cleanLogin(login);
      if (!login) login = cleanLogin(sPick(FALLBACK_LOGINS, 'ident', 'login', lp, rp)) || 'user';
      return login;
    };

    const emitFn = (ev) => {
      try {
        const cands = [ctx.emit, ctx.events?.emit, ctx.events?.record, ctx.telemetry?.record, ctx.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(ctx.events)) ctx.events.push(ev);
      } catch { /* telemetry must never break a session */ }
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
    const censorText = (s) => {
      let out = String(s);
      let hasCensor = false;
      try {
        if (typeof ctx.censor?.text === 'function') { hasCensor = true; out = String(ctx.censor.text(out)); }
      } catch {
        if (hasCensor) {
          let hex10 = null;
          for (const src of [W, ctx.seed]) {
            if (typeof src?.hex === 'function') {
              try {
                const h = String(src.hex(10, 'censor', String(s))).toLowerCase().replace(/[^0-9a-f]/g, '').slice(0, 10);
                if (h.length === 10) { hex10 = h; break; }
              } catch { /* fall through */ }
            }
          }
          if (!hex10) hex10 = createHash('sha256').update(JSON.stringify(['ident-fallback', secretish, 'censor', String(s)])).digest('hex').slice(0, 10);
          out = `[hidden:${hex10}]`;
        }
      }
      return cleanQuery(out);
    };
    const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
      : typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKey;
    const plainIpFn = typeof ctx.plainIp === 'function' ? ctx.plainIp
      : typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp;
    const sidFor = (ipPlain, key) => {
      const fn = typeof ctx.sidFor === 'function' ? ctx.sidFor
        : typeof ctx.tarpit?.sidFor === 'function' ? ctx.tarpit.sidFor : null;
      if (fn) { try { const v = fn(ipPlain); if (v) return cleanQuery(v, 32); } catch { /* fall through */ } }
      for (const src of [W, ctx.seed]) {
        if (typeof src?.hex === 'function') {
          try { return String(src.hex(8, 'sid', key)); } catch { /* fall through */ }
        }
      }
      return hashInt(0xffffffff, 'sid', key).toString(16).padStart(8, '0');
    };
    const allowlisted = (ip) => {
      try {
        if (typeof ctx.allow === 'function' && ctx.allow(ip)) return true;
        if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(ip)) return true;
        if (Array.isArray(cfg.allow) && cfg.allow.includes(ip)) return true;
      } catch { /* ignore */ }
      return false;
    };
    const registerFn = (p) => {
      try {
        if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p);
        else if (typeof ctx.register === 'function') ctx.register(p);
        else if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p);
      } catch { /* ignore */ }
    };

    const delayMsCfg = pickNum([cfg.delayMs, ctx.delayMs], 250);
    const idleMsCfg = Math.min(60000, Math.max(250, Math.trunc(pickNum(
      [ctx.idleMs, cfg.identIdleMs, cfg.net?.idleMs, cfg.idleMs], 10000))));
    const drainMsCfg = Math.max(0, pickNum([ctx.drainMs, cfg.net?.drainMs, cfg.drainMs], 5000));
    const rateCfg = pickNum([cfg.rate], 25) || 25;
    const burstCfg = Math.max(1, Math.trunc(pickNum([cfg.burst], 80) || 80));
    const maxActiveCfg = Math.max(1, Math.trunc(pickNum([cfg.maxActive], 300) || 300));
    const perIpMax = Math.max(4, Math.min(32, Math.floor(maxActiveCfg / 5) || 32));
    const portWant = pickPort([
      ctx.port, ctx.listenPort, cfg.net?.ports?.ident, cfg.net?.identPort,
      cfg.identPort, cfg.ports?.ident, cfg.ident?.port, cfg.HP_IDENT_PORT, ctx.defaultPort,
    ]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    // Tarpit pause scaled by cfg.delayMs: at the default 250 ms this is the
    // spec's 0.2-0.6 s before the (only) reply. delayMs=0 means no pause.
    async function pause() {
      const ms = delayMsCfg > 0 ? Math.min(10000, Math.round(delayMsCfg * (0.8 + Math.random() * 1.6))) : 0;
      try {
        if (ms > 0 && typeof ctx.tarpit?.after === 'function') {
          await new Promise((resolve) => {
            let settled = false;
            const done = () => { if (!settled) { settled = true; resolve(); } };
            try { ctx.tarpit.after(ms, done); } catch { done(); }
          });
          return;
        }
        const fn = typeof ctx.tarpit === 'function' ? ctx.tarpit
          : ctx.tarpit?.delay || ctx.tarpit?.wait || ctx.delay || ctx.waitDelay || null;
        if (typeof fn === 'function') {
          const r = await fn.call(ctx.tarpit && typeof ctx.tarpit === 'object' ? ctx.tarpit : ctx, 'ident');
          if (typeof r === 'number' && r > 0) await sleep(Math.min(r, 10000));
          return; // a promise/void tarpit delay has already waited
        }
      } catch { /* fall through to the cfg-based sleep */ }
      if (ms > 0) await sleep(ms);
    }

    // Per-IP token bucket (cfg.rate/cfg.burst, same shape as trap.js).
    const buckets = new Map();
    function allowance(key, now) {
      if (typeof ctx.tarpit?.allowance === 'function') {
        try { return !!ctx.tarpit.allowance(`ident:${key}`, now); } catch { /* fall through */ }
      }
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        b = { tokens: burstCfg, last: now };
        buckets.set(key, b);
      }
      b.tokens = Math.min(burstCfg, b.tokens + ((now - b.last) / 1000) * rateCfg);
      b.last = now;
      if (b.tokens < 1) return false;
      b.tokens -= 1;
      return true;
    }

    const sockets = new Set();
    const inflight = new Set();
    const activeByKey = new Map();
    let activeTotal = 0;

    function handleConnection(socket) {
      const started = Date.now();
      const rid = randomUUID();
      const ipPlain = plainIpFn(socket.remoteAddress || '');
      let key = ipPlain;
      try { key = String(clientKeyFn(ipPlain) || ipPlain); } catch { /* keep plain ip */ }
      const sid = sidFor(String(ipPlain), key);
      const conn = `tcp-${connBootTag}-${socket.remotePort || 0}`;
      activeTotal += 1;
      activeByKey.set(key, (activeByKey.get(key) || 0) + 1);
      sockets.add(socket);

      let resolveDone;
      const donePromise = new Promise((r) => { resolveDone = r; });
      inflight.add(donePromise);
      registerFn(donePromise);

      let buf = Buffer.alloc(0);
      let bytesIn = 0;
      let done = false;        // terminal decision taken (reply sent / dropped)
      let lineHandled = false; // first line claimed by respond()
      let emitted = false;
      let cleaned = false;
      let countedInactive = false;
      let idleTimer = null;

      const emitOnce = (part) => {
        if (emitted) return;
        emitted = true;
        const ev = {
          ts: Date.now(), rid, sid, ip: key, plainIp: String(ipPlain),
          proto: 'ident', port: 0, transport: 'tcp', conn,
          method: 'QUERY', host: 'ident', path: '/ident',
          status: 200, bytes: 0, bytesIn, bytesOut: 0,
          lp: null, rp: null, query: '', user: null, userId: null, login: null,
          ops: null, identType: null, errorKind: null,
          matched: false, reversed: false, malformed: false,
          outcome: 'ok', durationMs: Math.max(0, Date.now() - started),
          ...part,
        };
        ev.port = actualPortRef.port;
        emitFn(ev);
        captureFn({
          ts: ev.ts, rid, sid, ip: key, port: ev.port, conn, proto: 'ident',
          lp: ev.lp, rp: ev.rp, query: censorText(ev.query),
          userId: ev.userId, errorKind: ev.errorKind, malformed: ev.malformed,
          outcome: ev.outcome, bytesIn: ev.bytesIn, bytesOut: ev.bytesOut,
        });
      };
      const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
        sockets.delete(socket);
        inflight.delete(donePromise);
        if (!countedInactive) {
          countedInactive = true;
          activeTotal = Math.max(0, activeTotal - 1);
          const n = (activeByKey.get(key) || 1) - 1;
          if (n <= 0) activeByKey.delete(key); else activeByKey.set(key, n);
        }
        resolveDone();
      };
      const armIdle = () => {
        if (idleTimer) clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
          idleTimer = null;
          if (done || lineHandled) return;
          done = true;
          const partial = buf.length > 0;
          emitOnce({
            outcome: 'timeout', status: 408,
            query: cleanQuery(buf.toString('latin1')),
            malformed: partial, errorKind: partial ? 'INVALID-PORT' : null,
            ops: partial ? 'ERROR' : null, bytesIn,
          });
          try { socket.destroy(); } catch { /* ignore */ }
        }, idleMsCfg);
        if (typeof idleTimer.unref === 'function') idleTimer.unref();
      };

      async function respond(raw, { tooBig = false, eventRaw = null } = {}) {
        if (done || lineHandled) return;
        lineHandled = true;
        if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
        const parsed = parseQuery(raw, tooBig);
        const login = parsed.malformed ? null : loginFor(parsed.lp, parsed.rp);
        const reply = parsed.malformed
          ? `${parsed.echoLp}, ${parsed.echoRp} : ERROR : INVALID-PORT\r\n`
          : `${parsed.lp}, ${parsed.rp} : USERID : UNIX : ${login}\r\n`;
        await pause();
        const canWrite = !socket.destroyed && !socket.writableEnded;
        const localPort = socket.localPort || 0;
        const remotePort = socket.remotePort || 0;
        const matched = !parsed.malformed && parsed.lp === localPort && parsed.rp === remotePort;
        const reversed = !parsed.malformed && parsed.lp === remotePort && parsed.rp === localPort;
        emitOnce({
          status: parsed.malformed ? 400 : 200,
          bytes: canWrite ? B(reply).length : 0,
          bytesIn, bytesOut: canWrite ? B(reply).length : 0,
          lp: parsed.lp, rp: parsed.rp,
          query: cleanQuery(eventRaw ? eventRaw.toString('latin1') : String(raw ?? '')),
          user: login, userId: login, login,
          ops: parsed.malformed ? 'ERROR' : 'USERID',
          identType: parsed.malformed ? null : 'UNIX',
          errorKind: parsed.errorKind,
          matched, reversed,
          malformed: parsed.malformed,
          outcome: parsed.malformed ? 'malformed' : 'ok',
        });
        done = true;
        if (canWrite) {
          try { socket.end(reply); } catch { try { socket.destroy(); } catch { /* ignore */ } }
        }
      }

      try { socket.setNoDelay(true); } catch { /* ignore */ }

      // Rate limit / concurrency caps: drop silently (no reply), one event.
      const refused = !allowlisted(String(ipPlain))
        && (!allowance(key, started) || activeTotal > maxActiveCfg
          || (activeByKey.get(key) || 0) > perIpMax);
      if (refused) {
        done = true;
        emitOnce({
          outcome: 'refused', status: 429, bytesIn: 0,
          errorKind: (activeByKey.get(key) || 0) > perIpMax || activeTotal > maxActiveCfg
            ? 'TOO-MANY-CONNECTIONS' : 'RATE-LIMITED',
        });
        try { socket.destroy(); } catch { /* ignore */ }
        // Still consume 'data'/'error' below so a destroyed socket is quiet.
      }

      socket.on('data', (chunk) => {
        bytesIn += chunk.length;
        if (done || lineHandled) return;
        armIdle();
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        const idx = buf.indexOf(0x0a);
        if (idx >= 0) {
          const lineBuf = buf.subarray(0, idx);
          buf = Buffer.alloc(0);
          if (lineBuf.length > MAX_LINE) {
            respond(null, { tooBig: true, eventRaw: Buffer.from(lineBuf.subarray(0, MAX_LINE)) });
          } else {
            respond(lineBuf.toString('utf8').replace(/\r$/, ''));
          }
          return;
        }
        if (buf.length > MAX_LINE) {
          const eventRaw = Buffer.from(buf.subarray(0, MAX_LINE));
          buf = Buffer.alloc(0);
          respond(null, { tooBig: true, eventRaw });
        }
      });
      socket.on('end', () => {
        if (done || lineHandled) return;
        if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
        if (buf.length === 0) {
          done = true;
          emitOnce({
            outcome: 'malformed', status: 400, query: '', bytesIn,
            malformed: true, errorKind: 'INVALID-PORT', ops: 'ERROR',
          });
          try { socket.end(); } catch { /* ignore */ }
          return;
        }
        const raw = buf;
        buf = Buffer.alloc(0);
        if (raw.length > MAX_LINE) {
          respond(null, { tooBig: true, eventRaw: Buffer.from(raw.subarray(0, MAX_LINE)) });
        } else {
          respond(raw.toString('utf8').replace(/\r$/, ''));
        }
      });
      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });
      socket.once('close', () => {
        if (!emitted && !lineHandled && !done) {
          done = true;
          const partial = buf.length > 0;
          emitOnce({
            outcome: 'closed', status: 400, bytesIn,
            query: cleanQuery(buf.toString('latin1')),
            malformed: partial, errorKind: partial ? 'INVALID-PORT' : null,
            ops: partial ? 'ERROR' : null,
          });
        }
        cleanup();
      });
      if (!done) armIdle();
    }

    const server = net.createServer({ allowHalfOpen: true }, handleConnection);
    const actualPortRef = { port: portWant };
    await new Promise((resolve, reject) => {
      const onError = (e) => reject(e);
      server.once('error', onError);
      server.listen(portWant, hostWant, () => {
        server.removeListener('error', onError);
        resolve();
      });
    });
    server.on('error', () => { /* post-listen errors never crash the host app */ });
    actualPortRef.port = server.address()?.port ?? portWant;

    let closePromise = null;
    const stopAccepting = () => {
      if (!closePromise) {
        closePromise = new Promise((r) => {
          try {
            if (!server.listening) r();
            else server.close(() => r());
          } catch { r(); }
        });
      }
      return closePromise;
    };
    const destroySockets = () => {
      for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
    };
    async function waitInflight(ms) {
      if (!inflight.size || !(ms > 0)) return;
      let timer = null;
      const timeout = new Promise((r) => {
        timer = setTimeout(r, ms);
        if (typeof timer.unref === 'function') timer.unref();
      });
      await Promise.race([Promise.allSettled([...inflight]), timeout]);
      if (timer) clearTimeout(timer);
    }
    const closeFn = async () => {
      stopAccepting();
      destroySockets();
      await closePromise;
    };
    closeFn.drain = async (msWant) => {
      stopAccepting();
      await waitInflight(pickNum([msWant], drainMsCfg));
      destroySockets();
      await closePromise;
    };
    closeFn.flush = async () => { /* events are emitted synchronously */ };
    closeFn.port = actualPortRef.port;
    closeFn.server = server;
    closeFn.close = closeFn;
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export { ident };
export default ident;
