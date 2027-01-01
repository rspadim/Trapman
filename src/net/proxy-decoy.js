// Open-proxy decoy (SOCKS4/4a, SOCKS5, HTTP CONNECT / absolute-form HTTP).
//
// Contract: default export { name:'proxy-decoy', defaultPort:1080,
// transport:'tcp', async start(ctx) -> closeFn }. start() binds TWO TCP
// listeners: SOCKS on the socks port (1080 by default, cfg.net.ports.socks
// or HP_SOCKS_PORT when present) and the HTTP proxy on its own port (3128
// by default, cfg.net.ports.httpProxy when present). The returned closeFn
// is callable and carries .port (socks), .ports {socks, http}, .server
// (the socks server), .servers, .close and .drain.
//
// Core policy: there is no tunnel and no success reply, ever. A named
// target is string data only — recorded, classified, stalled in staged
// deterministic delays scaled by cfg.delayMs, then failed plausibly
// (rotating SOCKS REP codes, HTTP 407/403/502). This module creates
// listener sockets only; it never opens a socket for a target named by
// a visitor, never sends UDP anywhere, and never resolves a name.
//
// Events: one telemetry-compatible superset line per negotiation (see
// docs/specs/proxy-decoy.md section 6), emitted at parse time — before
// any reply and before the stall — so a visitor that vanishes mid-stall
// still leaves the target, scope and credential marks behind. Passwords
// reach events only as keyed censor marks ([hidden:...] via world.hex
// with the 'censor' namespace, exactly as capture.js marks them).

import net from 'node:net';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { makeCensor } from '../capture.js';

const MAX_HEADER = 16 * 1024;
const MAX_SESSION_IN = 1024 * 1024;
const MAP_CAP = 10000;

export function plainIpOf(ip) {
  return String(ip || '').replace(/^::ffff:/i, '');
}

// One IPv6 client owns a whole /64, so that is the unit of a session.
export function clientKeyOf(ip) {
  const s = plainIpOf(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

function shaHexLocal(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHmac('sha256', 'proxy-decoy-fallback').update(JSON.stringify([i, 'proxy-fallback', ...key])).digest('hex');
  return out.slice(0, n);
}
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', String(secret)).update(JSON.stringify([i, ...key])).digest('hex');
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  return {
    hex, int,
    pick: (list, ...key) => list[int(list.length, ...key)],
    chance: (p, ...key) => int(1000000, ...key) < p * 1e6,
    same: (a, b) => String(a).length === String(b).length && timingSafeEqual(Buffer.from(String(a)), Buffer.from(String(b))),
  };
}
const fallbackSeed = localSeed('proxy-decoy-fallback');

function pickNum(candidates, def) {
  for (const v of candidates) {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  }
  return def;
}
function pickPortVal(v) {
  const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}
function firstPort(candidates) {
  for (const v of candidates) {
    const n = pickPortVal(v);
    if (n !== null) return n;
  }
  return null;
}
function envPort(name) {
  return pickPortVal(process.env[name]);
}

export function resolveProxyPorts(cfg = {}, ctx = {}) {
  const c = cfg && typeof cfg === 'object' ? cfg : {};
  const x = ctx && typeof ctx === 'object' ? ctx : {};
  const socks = firstPort([
    x.socksPort, x.ports?.socks, x.ports?.socks5, x.port, x.listenPort,
    c.net?.ports?.socks, c.net?.ports?.socks5, c.socksPort, c.socks5Port,
    c.proxySocksPort, c.net?.socksPort, c.net?.socks5Port,
    envPort('HP_SOCKS_PORT'), envPort('HP_SOCKS5_PORT'),
  ]) ?? 1080;
  let http = firstPort([
    x.httpProxyPort, x.httpPort, x.ports?.httpProxy, x.ports?.http,
    c.net?.ports?.httpProxy, c.net?.ports?.http_proxy, c.net?.ports?.proxy,
    c.net?.ports?.http, c.httpProxyPort, c.proxyPort, c.httpPort,
    c.net?.httpProxyPort, c.net?.proxyPort,
    envPort('HP_HTTP_PROXY_PORT'), envPort('HP_HTTPPROXY_PORT'),
    envPort('HP_PROXY_PORT'), envPort('HP_HTTP_PORT'),
  ]);
  if (http === null) {
    // A bare ephemeral shorthand ({port: 0}) asks for ephemeral binds;
    // that is the shape minimal test harnesses use. A named socks port
    // with no http setting still gets the native 3128 default.
    http = (pickPortVal(x.port) === 0 || pickPortVal(x.listenPort) === 0) ? 0 : 3128;
  }
  return { socks, http };
}

const cleanCtrl = (s, max = 255) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const sleep = (ms) => new Promise((r) => { const t = setTimeout(r, Math.max(0, ms)); t.unref?.(); });

function ipv4Text(buf, off = 0) {
  return `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`;
}
function ipv6Text(buf, off = 0) {
  const groups = [];
  for (let i = 0; i < 8; i++) groups.push(buf.readUInt16BE(off + i * 2));
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
      if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else { curStart = -1; curLen = 0; }
  }
  const hex = (g) => g.toString(16);
  if (bestLen < 2) return groups.map(hex).join(':');
  const left = groups.slice(0, bestStart).map(hex).join(':');
  const right = groups.slice(bestStart + bestLen).map(hex).join(':');
  return `${left}::${right}`;
}
function expandV6(text) {
  let s = String(text || '').toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const idx = s.lastIndexOf(':');
    if (idx < 0) return null;
    const v4 = s.slice(idx + 1).split('.');
    if (v4.length !== 4 || v4.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
    const hi = ((Number(v4[0]) << 8) | Number(v4[1])).toString(16);
    const lo = ((Number(v4[2]) << 8) | Number(v4[3])).toString(16);
    s = `${s.slice(0, idx + 1)}${hi}:${lo}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter((p) => p !== '') : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':').filter((p) => p !== '') : []) : [];
  if (halves.length === 1 && head.length !== 8) return null;
  if (head.length + tail.length > 8) return null;
  const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}
function scopeOfIp(ipRaw) {
  const ip = plainIpOf(String(ipRaw || '').replace(/^\[/, '').replace(/\]$/, '').split('%')[0]);
  const ver = net.isIP(ip);
  if (ver === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 127) return 'loopback';
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
    if (a === 169 && b === 254) return 'linklocal';
    if (a === 100 && b >= 64 && b <= 127) return 'private';
    if (a === 0 || a >= 224) return 'reserved';
    if (a === 198 && (b === 18 || b === 19)) return 'reserved';
    return 'public';
  }
  if (ver === 6) {
    const g = expandV6(ip);
    if (!g) return 'public';
    if (g.every((v) => v === 0)) return 'reserved';
    if (g.slice(0, 7).every((v) => v === 0) && g[7] === 1) return 'loopback';
    if (g[0] >= 0xfe80 && g[0] <= 0xfebf) return 'linklocal';
    if ((g[0] & 0xfe00) === 0xfc00) return 'private';
    if (g.slice(0, 5).every((v) => v === 0) && g[5] === 0xffff) {
      return scopeOfIp(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
    }
    if ((g[0] & 0xff00) === 0xff00) return 'reserved';
    return 'public';
  }
  return 'public';
}
function normalizeHostKey(host) {
  return String(host || '').replace(/^\[/, '').replace(/\]$/, '').split('%')[0].toLowerCase().replace(/\.+$/, '');
}
export function targetScopeOf(hostRaw, atyp) {
  const host = normalizeHostKey(hostRaw);
  if (!host) return null;
  if (net.isIP(host)) return scopeOfIp(host);
  if (atyp === 'ipv4' || atyp === 'ipv6') return scopeOfIp(host);
  if (host === 'localhost' || host.endsWith('.localhost')) return 'loopback';
  if (!host.includes('.')) return 'private';
  if (/\.(local|internal|lan|home|corp|intra|intranet)$/.test(host)) return 'private';
  return 'public';
}
const CLASS_BY_PORT = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'web',
  110: 'pop3', 143: 'imap', 389: 'ldap', 443: 'web', 445: 'smb',
  465: 'smtp', 587: 'smtp', 993: 'imap', 995: 'pop3', 1080: 'proxy',
  3128: 'proxy', 3306: 'db', 3389: 'rdp', 5432: 'db', 5900: 'vnc',
  6379: 'redis', 8080: 'web', 8443: 'web', 9200: 'elasticsearch',
  11211: 'memcached', 27017: 'mongo',
};
export function targetClassOf(port) {
  const n = Number(port);
  return Number.isInteger(n) && CLASS_BY_PORT[n] ? CLASS_BY_PORT[n] : 'unknown';
}
function atypOf(host) {
  const v = net.isIP(normalizeHostKey(host));
  return v === 4 ? 'ipv4' : v === 6 ? 'ipv6' : 'domain';
}
// Parses authority-form text (host:port, [v6]:port, bare host). String
// operations only; the port defaults when absent.
function parseAuthority(text, defPort) {
  const raw = String(text || '').trim();
  if (!raw || /\s/.test(raw)) return null;
  let host = '', portText = null, bracketed = false;
  if (raw.startsWith('[')) {
    const close = raw.indexOf(']');
    if (close < 0) return null;
    host = raw.slice(1, close);
    bracketed = true;
    const rest = raw.slice(close + 1);
    if (rest) {
      if (!rest.startsWith(':')) return null;
      portText = rest.slice(1);
    }
  } else if (net.isIP(raw) === 6) {
    host = raw;
  } else {
    const first = raw.indexOf(':'), last = raw.lastIndexOf(':');
    if (first !== last) return null;
    if (first >= 0) { host = raw.slice(0, first); portText = raw.slice(first + 1); }
    else host = raw;
  }
  if (!host) return null;
  if (net.isIP(host) !== 6 && /[\/?#@:[\]]/.test(host)) return null;
  let port = defPort;
  if (portText !== null && portText !== '') {
    if (!/^\d{1,5}$/.test(portText)) return null;
    port = Number(portText);
    if (port > 65535) return null;
  }
  return { host, port, atyp: bracketed && net.isIP(host) !== 6 ? atypOf(host) : atypOf(host) };
}

const descriptor = {
  name: 'proxy-decoy',
  defaultPort: 1080,
  httpDefaultPort: 3128,
  transport: 'tcp',
  port: (cfg = {}) => resolveProxyPorts(cfg, {}).socks,
  ports: (cfg = {}) => resolveProxyPorts(cfg, {}),

  async start(ctx = {}) {
    const x = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (x.cfg && typeof x.cfg === 'object') ? x.cfg
      : (x.config && typeof x.config === 'object' ? x.config : {});
    let W = (x.world && typeof x.world === 'object') ? x.world : null;
    if (W && typeof W.hex !== 'function' && x.seed && typeof x.seed === 'object') W = x.seed;

    // ---- seed/world helpers (ctx in either documented shape) -------------
    const seedSources = [
      W,
      typeof x.seed === 'string' ? localSeed(x.seed) : x.seed,
      W?.seed,
      (x.secret || cfg.secret) ? localSeed(x.secret || cfg.secret) : null,
      fallbackSeed,
    ].filter((s) => s && typeof s === 'object');
    const srcFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = srcFn('hex') || fallbackSeed.hex;
    const intFn = srcFn('int');
    const chanceFn = srcFn('chance');
    const wHex = (n, ...k) => { try { return String(hexFn(n, ...k)); } catch { return fallbackSeed.hex(n, ...k); } };
    const wInt = (max, ...k) => {
      try {
        if (intFn) { const v = Number(intFn(max, ...k)); if (Number.isFinite(v)) return Math.abs(Math.trunc(v)) % max; }
      } catch { /* fall through */ }
      return parseInt(wHex(12, ...k), 16) % max;
    };
    const wChance = (p, ...k) => {
      try {
        if (chanceFn) return !!chanceFn(p, ...k);
      } catch { /* fall through */ }
      return wInt(1000000, ...k) < p * 1000000;
    };
    const baseDomain = String(W?.base || cfg.domain || 'tarnwick.localhost').toLowerCase().replace(/:\d+$/, '').replace(/^\[/, '').replace(/\]$/, '');

    // ---- emit / capture / censor -----------------------------------------
    const emitFn = (ev) => {
      try {
        const cands = [x.emit, x.events?.emit, x.events?.record, x.telemetry?.record, x.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(x.events)) x.events.push(ev);
      } catch { /* telemetry must never break a session */ }
    };
    const captureFn = (entry) => {
      try {
        const c = x.captureEntry || x.capture || x.captures || null;
        if (typeof c === 'function') c(entry);
        else if (Array.isArray(c)) c.push(entry);
        else if (c && typeof c.record === 'function') c.record(entry);
        else if (c && typeof c.emit === 'function') c.emit(entry);
      } catch { /* ignore */ }
    };
    let censorObj = x.censor || null;
    if (typeof censorObj === 'function') censorObj = { text: censorObj };
    if ((!censorObj || typeof censorObj.text !== 'function') && W && typeof W.hex === 'function' && typeof W.isToken === 'function') {
      try { censorObj = makeCensor(W); } catch { censorObj = null; }
    }
    const censorText = (s, max = 128) => {
      let out;
      try { out = censorObj && typeof censorObj.text === 'function' ? String(censorObj.text(String(s))) : String(s); }
      catch { out = markSecret(String(s)); }
      return cleanCtrl(out, max);
    };
    const markSecret = (v) => {
      const s = String(v);
      try { if (censorObj && typeof censorObj.mark === 'function') return String(censorObj.mark(s)); } catch { /* next */ }
      try { return `[hidden:${wHex(10, 'censor', s)}]`; } catch { /* next */ }
      return `[hidden:${createHash('sha256').update(s).digest('hex').slice(0, 10)}]`;
    };
    const clientKeyFn = (typeof x.clientKey === 'function' ? x.clientKey
      : (typeof x.tarpit?.clientKey === 'function' ? x.tarpit.clientKey : clientKeyOf));
    const plainIpFn = (typeof x.plainIp === 'function' ? x.plainIp
      : (typeof x.tarpit?.plainIp === 'function' ? x.tarpit.plainIp : plainIpOf));
    const sidForFn = typeof x.sidFor === 'function' ? x.sidFor
      : (typeof x.tarpit?.sidFor === 'function' ? x.tarpit.sidFor : null);
    const allowFn = (ip) => {
      try {
        if (typeof x.allow === 'function') return !!x.allow(ip);
        if (typeof x.tarpit?.allow === 'function') return !!x.tarpit.allow(ip);
        if (cfg.allow && typeof cfg.allow.has === 'function') return !!cfg.allow.has(ip);
        if (Array.isArray(cfg.allow)) return cfg.allow.includes(ip);
        if (cfg.allow instanceof Set) return cfg.allow.has(ip);
      } catch { /* ignore */ }
      return false;
    };
    const sidForIp = (ipPlain, key) => {
      try { if (sidForFn) { const v = sidForFn(ipPlain); if (v) return String(v); } } catch { /* next */ }
      try { if (sidForFn) { const v = sidForFn(key); if (v) return String(v); } } catch { /* next */ }
      return wHex(8, 'sid', key);
    };

    // ---- knobs -------------------------------------------------------------
    const delayMsCfg = Math.max(0, pickNum([cfg.delayMs, x.delayMs], 250));
    const delayFactor = delayMsCfg === 0 ? 0 : Math.min(4, delayMsCfg / 250);
    const scaledMs = (ms) => Math.round(ms * delayFactor);
    const drainMsCfg = Math.max(0, pickNum([cfg.net?.drainMs, cfg.drainMs, x.drainMs], 5000));
    const greetTimeoutMs = Math.min(15000, Math.max(250, pickNum([cfg.proxyGreetTimeoutMs, cfg.greetTimeoutMs, cfg.net?.idleMs, x.idleMs], 15000)));
    const socksReqTimeoutMs = Math.min(30000, Math.max(250, pickNum([cfg.proxyReqTimeoutMs, cfg.reqTimeoutMs, cfg.net?.idleMs, x.idleMs], 30000)));
    const httpHeaderTimeoutMs = Math.min(10000, Math.max(250, pickNum([cfg.proxyHeaderTimeoutMs, cfg.headerTimeoutMs, cfg.net?.idleMs, x.idleMs], 10000)));
    const stallCapMs = Math.min(90000, Math.max(0, pickNum([
      cfg.proxyStallMs, cfg.net?.proxyStallMs, cfg.stallMs, x.stallMs,
      pickPortVal(process.env.HP_PROXY_STALL_MS) !== null ? Number(process.env.HP_PROXY_STALL_MS) : undefined,
    ], 90000)));
    const maxActiveCfg = Math.max(1, Math.trunc(pickNum([cfg.maxActive], 300) || 300));
    const perIpCap = Math.max(4, Math.floor(maxActiveCfg / 5));
    const personaRaw = String(
      cfg.proxyPersona || cfg.net?.proxyPersona || x.proxyPersona || process.env.HP_PROXY_PERSONA || 'generic',
    ).toLowerCase();
    const persona = personaRaw.startsWith('deleggate') ? 'deleggate' : 'generic';
    const serverHeader = persona === 'deleggate' ? 'DeleGate/9.9' : 'proxy';
    const hostWant = String(x.host || cfg.net?.host || cfg.host || '127.0.0.1');
    const want = resolveProxyPorts(cfg, x);

    // ---- shared state --------------------------------------------------------
    const sessions = new Set();
    const perIp = new Map();
    const repeats = new Map();
    const challenged = new Set();
    let closing = false, seq = 0;
    let socksActual = want.socks, httpActual = want.http;

    function bumpRepeat(sid, targetHost, targetPort) {
      if (!targetHost || targetPort === null || targetPort === undefined) return 0;
      const key = `${sid}|${normalizeHostKey(targetHost)}:${targetPort}`;
      const prev = repeats.get(key);
      if (prev === undefined) {
        if (repeats.size >= MAP_CAP) { const [old] = repeats.keys(); repeats.delete(old); }
        repeats.set(key, 1);
        return 0;
      }
      repeats.set(key, prev + 1);
      return prev;
    }
    function sidChallenged(sid) {
      try { return wChance(1 / 3, 'proxy', 'auth-challenge', sid); }
      catch { return wInt(3, 'proxy', 'auth-challenge', sid) === 0; }
    }
    function rememberChallenged(sid) {
      if (challenged.size >= MAP_CAP) { const [old] = challenged.keys(); challenged.delete(old); }
      challenged.add(sid);
    }
    function plannedStall(kind, repeat, authOffered, sid, targetKey) {
      if (delayFactor === 0) return 0;
      let base;
      if (kind === 'short') base = 150 + wInt(451, 'proxy', 'stall-short', sid, targetKey);
      else if (kind === 'bindudp') base = 500 + wInt(1001, 'proxy', 'stall-bindudp', sid, targetKey);
      else if (repeat > 0) base = 3000 + wInt(5001, 'proxy', 'stall-repeat', sid, targetKey, repeat);
      else base = 800 + wInt(1701, 'proxy', 'stall-first', sid, targetKey);
      if (authOffered && kind !== 'short' && kind !== 'bindudp') base += 1000 + wInt(3001, 'proxy', 'stall-auth', sid, targetKey);
      return Math.min(scaledMs(base), stallCapMs);
    }

    // Staged stall: a tarpit timer from ctx wins when offered (its
    // after(ms, fn) form carries the exact staged length, as in app.js);
    // a delay-style tarpit is trusted as-is; otherwise a local timer
    // waits the planned length. A closed socket ends the wait at once.
    async function waitStage(sess, ms, label) {
      if (!(ms > 0) || sess.closed) return;
      if (allowFn(sess.ipPlain)) return;
      const raceClose = async (p) => {
        await Promise.race([Promise.resolve(p).catch(() => {}), sess.closedPromise]);
      };
      const t = x.tarpit;
      try {
        if (t && typeof t.after === 'function') {
          const p = new Promise((resolve) => {
            let done = false;
            const finish = () => { if (!done) { done = true; resolve(); } };
            try {
              const r = t.after(ms, finish);
              if (r && typeof r.then === 'function') r.then(finish, finish);
              else if (r === undefined) { const tm = setTimeout(finish, ms); tm.unref?.(); }
            } catch { const tm = setTimeout(finish, ms); tm.unref?.(); }
          });
          await raceClose(p);
          return;
        }
      } catch { /* fall through to the next stall shape */ }
      try {
        const delayFn = typeof t === 'function' ? t
          : (typeof t?.delay === 'function' ? (lab) => t.delay(lab)
            : (typeof x.tarpitDelay === 'function' ? x.tarpitDelay
              : (typeof x.delay === 'function' ? (lab) => x.delay(lab) : null)));
        if (delayFn) {
          const r = delayFn(label);
          if (typeof r === 'number' && Number.isFinite(r)) {
            if (r > 0) await raceClose(sleep(Math.min(r, 90000)));
            return;
          }
          if (r && typeof r.then === 'function') { await raceClose(r); return; }
          if (r === undefined) return;
        }
      } catch { /* fall through to the local timer */ }
      await raceClose(sleep(ms));
    }

    // ---- event emission -------------------------------------------------
    function emitEvent(sess, f) {
      if (sess.emitted) return null;
      sess.emitted = true;
      const now = Date.now();
      const greetEnd = sess.greetDoneAt || now;
      const greetMs = Math.max(0, greetEnd - sess.startedAt);
      const reqMs = sess.reqDoneAt ? Math.max(0, sess.reqDoneAt - greetEnd) : 0;
      const stallMs = Math.max(0, Math.trunc(f.stallMs || 0));
      const auth = f.authInfo || { offered: false, scheme: 'none', user: '', pass: null, hasPass: false, markSource: '' };
      const userPlain = auth.user ? censorText(auth.user, 80) : '';
      const ev = {
        rid: sess.rid, ts: now, sid: sess.sid, ip: sess.ipKey,
        proto: 'proxy', host: 'proxy',
        method: f.method || 'CONNECT', path: cleanCtrl(f.path || '/proxy', 300),
        status: f.status !== undefined ? f.status : null,
        bytes: Math.max(0, Math.trunc(f.bytesOut || 0)),
        auth: !!f.authOk,
        ua: f.ua ? censorText(f.ua, 200) : '',
        listenerPort: sess.listenerPort, via: f.via,
        targetHost: f.targetHost !== undefined ? f.targetHost : null,
        targetPort: f.targetPort !== undefined ? f.targetPort : null,
        targetIp: f.targetIp !== undefined ? f.targetIp : null,
        atyp: f.atyp !== undefined ? f.atyp : null,
        cmd: f.cmd !== undefined ? f.cmd : null,
        reply: f.reply !== undefined ? f.reply : null,
        ...(f.rep !== undefined ? { rep: f.rep } : {}),
        authOffered: !!auth.offered,
        authScheme: auth.scheme || 'none',
        ...(userPlain ? { user: userPlain, userMark: markSecret(auth.user) } : {}),
        ...(auth.hasPass && auth.pass !== null && auth.pass !== undefined
          ? { passMark: markSecret(auth.pass), credMark: markSecret(auth.pass), passwordMark: markSecret(auth.pass) }
          : (auth.markSource ? { credMark: markSecret(auth.markSource), authMark: markSecret(auth.markSource) } : {})),
        ...(f.userid ? { userid: censorText(f.userid, 80) } : {}),
        ...(f.targetIpRaw ? { targetIpRaw: f.targetIpRaw } : {}),
        targetScope: f.targetScope !== undefined ? f.targetScope : null,
        targetClass: f.targetPort !== null && f.targetPort !== undefined ? targetClassOf(f.targetPort) : null,
        ...(f.targetPort !== null && f.targetPort !== undefined ? { targetService: targetClassOf(f.targetPort) } : {}),
        repeat: f.repeat || 0, attempt: (f.repeat || 0) + 1,
        stageMs: { greet: greetMs, req: reqMs, stall: stallMs },
        greetMs, reqMs, stallMs,
        bytesIn: sess.bytesIn,
        ...((f.scope && f.scope !== 'public') ? { internalTarget: true } : {}),
        ...(f.techniques && f.techniques.length ? { techniques: f.techniques } : {}),
        ...(f.malformed ? { malformed: true, malformedReason: cleanCtrl(f.malformedReason || 'malformed', 80) } : {}),
      };
      emitFn(ev);
      captureFn({
        ts: now, rid: sess.rid, sid: sess.sid, ip: sess.ipKey, port: sess.remotePort,
        conn: sess.connLabel, proto: 'proxy', via: ev.via, method: ev.method, path: ev.path,
        targetHost: ev.targetHost, targetPort: ev.targetPort, targetScope: ev.targetScope,
        targetClass: ev.targetClass, reply: ev.reply, status: ev.status,
        ...(userPlain ? { user: userPlain } : {}),
        ...(ev.credMark ? { credMark: ev.credMark } : {}),
        ...(ev.malformed ? { malformed: true } : {}),
      });
      return ev;
    }
    function targetFields(targetHost, targetPort, atyp, targetIp) {
      const scope = targetHost ? targetScopeOf(targetHost, atyp) : null;
      return { targetHost, targetPort, atyp, targetIp, targetScope: scope, scope };
    }

    // ---- socket helpers -----------------------------------------------------
    function clearTimer(sess) {
      if (sess.timer) { clearTimeout(sess.timer); sess.timer = null; }
    }
    function armTimer(sess, ms) {
      clearTimer(sess);
      const tm = setTimeout(() => {
        sess.timer = null;
        if (sess.closed) return;
        maybeEmitTruncated(sess, 'timeout');
        destroySocket(sess);
      }, ms);
      sess.timer = tm;
      tm.unref?.();
    }
    function destroySocket(sess) {
      try { sess.socket.destroy(); } catch { /* ignore */ }
    }
    function endSocket(sess) {
      sess.ending = true;
      clearTimer(sess);
      try { sess.socket.end(); } catch { destroySocket(sess); }
    }
    function writeBuf(sess, buf) {
      if (sess.closed || sess.ending) return false;
      const sock = sess.socket;
      if (!sock || sock.destroyed || !sock.writable) return false;
      sess.bytesOut += buf.length;
      try { sock.write(buf); return true; } catch { return false; }
    }
    function maybeEmitTruncated(sess, why) {
      if (sess.emitted || sess.bytesIn === 0) return;
      if (sess.kind === 'http') {
        if (sess.state !== 'headers' || sess.buf.length === 0) return;
        emitEvent(sess, {
          via: 'http-proxy', method: sess.httpMethod || 'GET', path: '/proxy',
          status: null, bytesOut: 0, malformed: true,
          malformedReason: why === 'timeout' ? 'header-timeout' : 'truncated-headers',
          stallMs: 0,
        });
        return;
      }
      if (sess.buf.length === 0) return;
      if (sess.state === 'req5' && sess.greetDoneAt && !sess.authPending && sess.buf.length === 0) return;
      const via = sess.subproto === 'socks4' || sess.subproto === 'socks4a' ? sess.subproto
        : (sess.authInfo && sess.authInfo.offered ? 'socks5-auth' : 'socks5');
      emitEvent(sess, {
        via, method: 'CONNECT', path: '/proxy', status: null, bytesOut: 0,
        malformed: true,
        malformedReason: why === 'timeout' ? 'timeout' : 'truncated',
        stallMs: 0,
      });
    }
    async function malformedFinish(sess, via, reason, method) {
      clearTimer(sess);
      sess.buf = Buffer.alloc(0);
      sess.discarding = true;
      const stall = plannedStall('short', 0, false, sess.sid, '');
      emitEvent(sess, {
        via, method: method || 'CONNECT', path: '/proxy', status: null, bytesOut: 0,
        malformed: true, malformedReason: reason, stallMs: stall,
      });
      await waitStage(sess, stall, 'malformed');
      endSocket(sess);
    }

    // ---- SOCKS ---------------------------------------------------------------
    const socksFailure = (rep) => Buffer.from([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

    async function finishSocks5(sess, cmdByte, targetHost, targetPort, atyp, targetIp) {
      sess.reqDoneAt = Date.now();
      clearTimer(sess);
      sess.discarding = true;
      sess.buf = Buffer.alloc(0);
      const cmd = cmdByte === 1 ? 'connect' : cmdByte === 2 ? 'bind' : cmdByte === 3 ? 'udp-associate' : null;
      const via = sess.authInfo.offered ? 'socks5-auth' : 'socks5';
      const tf = targetFields(targetHost, targetPort, atyp, targetIp);
      if (!cmd) {
        const stall = plannedStall('short', 0, sess.authInfo.offered, sess.sid, normalizeHostKey(targetHost));
        emitEvent(sess, {
          ...tf, via, method: 'CONNECT', path: '/proxy', status: null, bytesOut: 0,
          authInfo: sess.authInfo, malformed: true, malformedReason: 'unknown-command',
          repeat: 0, stallMs: stall, techniques: ['Open proxy probing'],
        });
        await waitStage(sess, stall, 'malformed');
        endSocket(sess);
        return;
      }
      const repeat = bumpRepeat(sess.sid, targetHost, targetPort);
      if (cmdByte !== 1) {
        const replyBuf = socksFailure(0x07);
        const stall = plannedStall('bindudp', repeat, sess.authInfo.offered, sess.sid, normalizeHostKey(targetHost));
        emitEvent(sess, {
          ...tf, via, method: cmd.toUpperCase(), path: '/proxy', cmd,
          status: 7, rep: 7, reply: 'rep:7', bytesOut: replyBuf.length,
          authInfo: sess.authInfo, authOk: sess.authInfo.offered,
          repeat, stallMs: stall, techniques: ['Open proxy probing'],
        });
        await waitStage(sess, stall, 'bindudp');
        if (!sess.closed) { writeBuf(sess, replyBuf); endSocket(sess); }
        return;
      }
      const rep = repeat === 0 ? 5 : repeat === 1 ? 4 : 3;
      const replyBuf = socksFailure(rep);
      const stall = plannedStall('first', repeat, sess.authInfo.offered, sess.sid, normalizeHostKey(targetHost));
      emitEvent(sess, {
        ...tf, via, method: 'CONNECT', path: '/proxy', cmd,
        status: rep, rep, reply: `rep:${rep}`, bytesOut: replyBuf.length,
        authInfo: sess.authInfo, authOk: sess.authInfo.offered,
        repeat, stallMs: stall, techniques: ['Open proxy probing'],
      });
      await waitStage(sess, stall, repeat > 0 ? 'repeat' : 'first');
      if (!sess.closed) { writeBuf(sess, replyBuf); endSocket(sess); }
    }

    async function finishSocks4(sess, cd, targetPort, dstIp, userid, hostname) {
      sess.reqDoneAt = Date.now();
      sess.greetDoneAt = sess.greetDoneAt || sess.reqDoneAt;
      clearTimer(sess);
      sess.discarding = true;
      sess.buf = Buffer.alloc(0);
      const is4a = hostname !== null && hostname !== undefined;
      const targetHost = is4a ? hostname : dstIp;
      const atyp = is4a ? atypOf(hostname) : 'ipv4';
      const targetIp = is4a ? null : dstIp;
      const via = is4a ? 'socks4a' : 'socks4';
      sess.subproto = via;
      const authInfo = userid
        ? { offered: true, scheme: 'userid', user: userid, pass: null, hasPass: false, markSource: '' }
        : { offered: false, scheme: 'none', user: '', pass: null, hasPass: false, markSource: '' };
      sess.authInfo = authInfo;
      const tf = targetFields(targetHost, targetPort, atyp, targetIp);
      if (cd !== 1) {
        const stall = plannedStall('bindudp', 0, authInfo.offered, sess.sid, normalizeHostKey(targetHost));
        emitEvent(sess, {
          ...tf, via, method: cd === 2 ? 'BIND' : 'CONNECT', path: '/proxy',
          cmd: cd === 2 ? 'bind' : null, status: null, reply: null, bytesOut: 0,
          authInfo, userid: userid || undefined, targetIpRaw: is4a ? dstIp : undefined,
          repeat: 0, stallMs: stall, techniques: ['Open proxy probing'],
        });
        await waitStage(sess, stall, 'bindudp');
        endSocket(sess);
        return;
      }
      const repeat = bumpRepeat(sess.sid, targetHost, targetPort);
      const status = repeat === 0 ? 91 : 92;
      const replyBuf = Buffer.from([0x00, status, 0, 0, 0, 0, 0, 0]);
      const stall = plannedStall('first', repeat, authInfo.offered, sess.sid, normalizeHostKey(targetHost));
      emitEvent(sess, {
        ...tf, via, method: 'CONNECT', path: '/proxy', cmd: 'connect',
        status, rep: status, reply: String(status), bytesOut: replyBuf.length,
        authInfo, userid: userid || undefined, targetIpRaw: is4a ? dstIp : undefined,
        repeat, stallMs: stall, techniques: ['Open proxy probing'],
      });
      await waitStage(sess, stall, repeat > 0 ? 'repeat' : 'first');
      if (!sess.closed) { writeBuf(sess, replyBuf); endSocket(sess); }
    }

    async function pumpSocks(sess) {
      for (;;) {
        if (sess.closed || sess.ending) return;
        if (sess.discarding) { sess.buf = Buffer.alloc(0); return; }
        if (sess.state === 'init') {
          if (sess.buf.length < 1) return;
          const first = sess.buf[0];
          if (first === 0x05) { sess.state = 'greet5'; sess.subproto = 'socks5'; continue; }
          if (first === 0x04) { sess.state = 'socks4'; sess.subproto = 'socks4'; continue; }
          await malformedFinish(sess, 'socks5', 'bad-version');
          return;
        }
        if (sess.state === 'greet5') {
          if (sess.buf.length < 2) return;
          const need = 2 + sess.buf[1];
          if (sess.buf.length < need) {
            if (sess.buf.length > MAX_HEADER) await malformedFinish(sess, 'socks5', 'greeting-overflow');
            return;
          }
          const methods = [...sess.buf.subarray(2, need)];
          sess.buf = Buffer.from(sess.buf.subarray(need));
          sess.greetDoneAt = Date.now();
          armTimer(sess, socksReqTimeoutMs);
          sess.methodsOffered = methods;
          if (methods.includes(0x00)) {
            sess.state = 'req5';
            writeBuf(sess, Buffer.from([0x05, 0x00]));
            continue;
          }
          if (methods.includes(0x02)) {
            sess.state = 'auth5';
            sess.authPending = true;
            writeBuf(sess, Buffer.from([0x05, 0x02]));
            continue;
          }
          const via = 'socks5';
          emitEvent(sess, {
            via, method: 'CONNECT', path: '/proxy', cmd: null,
            status: 255, rep: 255, reply: 'rep:255', bytesOut: 2, stallMs: 0,
          });
          writeBuf(sess, Buffer.from([0x05, 0xff]));
          endSocket(sess);
          return;
        }
        if (sess.state === 'auth5') {
          if (sess.buf.length < 3) return;
          if (sess.buf[0] !== 0x01) { await malformedFinish(sess, 'socks5-auth', 'bad-auth-version'); return; }
          const ulen = sess.buf[1];
          const plenIdx = 2 + ulen;
          if (sess.buf.length < plenIdx + 1) return;
          const plen = sess.buf[plenIdx];
          const total = plenIdx + 1 + plen;
          if (sess.buf.length < total) {
            if (sess.buf.length > MAX_HEADER) await malformedFinish(sess, 'socks5-auth', 'auth-overflow');
            return;
          }
          const user = cleanCtrl(sess.buf.subarray(2, 2 + ulen).toString('latin1'), 255);
          const pass = sess.buf.subarray(plenIdx + 1, total).toString('latin1');
          sess.buf = Buffer.from(sess.buf.subarray(total));
          sess.authPending = false;
          sess.authInfo = { offered: true, scheme: 'userpass', user, pass, hasPass: true, markSource: '' };
          writeBuf(sess, Buffer.from([0x01, 0x00]));
          sess.state = 'req5';
          continue;
        }
        if (sess.state === 'req5') {
          if (sess.buf.length < 4) return;
          if (sess.buf[0] !== 0x05) { await malformedFinish(sess, sess.authInfo.offered ? 'socks5-auth' : 'socks5', 'bad-request-version'); return; }
          const cmdByte = sess.buf[1];
          const atypByte = sess.buf[3];
          let need = 0, targetHost = null, atyp = null, targetIp = null;
          if (atypByte === 0x01) {
            need = 10;
            if (sess.buf.length < need) return;
            targetIp = ipv4Text(sess.buf, 4);
            targetHost = targetIp;
            atyp = 'ipv4';
          } else if (atypByte === 0x03) {
            if (sess.buf.length < 5) return;
            if (sess.buf[4] === 0) { await malformedFinish(sess, sess.authInfo.offered ? 'socks5-auth' : 'socks5', 'empty-domain'); return; }
            need = 5 + sess.buf[4] + 2;
            if (sess.buf.length < need) return;
            targetHost = cleanCtrl(sess.buf.subarray(5, 5 + sess.buf[4]).toString('latin1'), 255);
            atyp = 'domain';
          } else if (atypByte === 0x04) {
            need = 22;
            if (sess.buf.length < need) return;
            targetIp = ipv6Text(sess.buf, 4);
            targetHost = targetIp;
            atyp = 'ipv6';
          } else {
            await malformedFinish(sess, sess.authInfo.offered ? 'socks5-auth' : 'socks5', 'unknown-atyp');
            return;
          }
          const portOff = need - 2;
          const targetPort = sess.buf.readUInt16BE(portOff);
          if (sess.buf.length > MAX_HEADER && need > MAX_HEADER) {
            await malformedFinish(sess, 'socks5', 'request-overflow');
            return;
          }
          await finishSocks5(sess, cmdByte, targetHost, targetPort, atyp, targetIp);
          return;
        }
        if (sess.state === 'socks4') {
          if (sess.buf.length < 8) return;
          const cd = sess.buf[1];
          const targetPort = sess.buf.readUInt16BE(2);
          const dstIp = ipv4Text(sess.buf, 4);
          const uidEnd = sess.buf.indexOf(0, 8);
          if (uidEnd < 0) {
            if (sess.buf.length > MAX_HEADER) await malformedFinish(sess, 'socks4', 'userid-overflow');
            return;
          }
          const userid = cleanCtrl(sess.buf.subarray(8, uidEnd).toString('latin1'), 255);
          const is4a = sess.buf[4] === 0 && sess.buf[5] === 0 && sess.buf[6] === 0 && sess.buf[7] !== 0;
          let hostname = null;
          if (is4a) {
            const hostEnd = sess.buf.indexOf(0, uidEnd + 1);
            if (hostEnd < 0) {
              if (sess.buf.length > MAX_HEADER) await malformedFinish(sess, 'socks4a', 'hostname-overflow');
              return;
            }
            hostname = cleanCtrl(sess.buf.subarray(uidEnd + 1, hostEnd).toString('latin1'), 255);
            if (hostname === '') { await malformedFinish(sess, 'socks4a', 'empty-hostname'); return; }
          }
          await finishSocks4(sess, cd, targetPort, dstIp, userid, hostname);
          return;
        }
        return;
      }
    }

    // ---- HTTP proxy ------------------------------------------------------------
    function personaBody(code, reason) {
      const base = `${code} ${reason}\n`;
      return persona === 'deleggate' ? `${base}DeleGate/9.9\n` : base;
    }
    function httpReplyBuf(code, reason, extraHeaders) {
      const body = personaBody(code, reason);
      const lines = [
        `HTTP/1.1 ${code} ${reason}`,
        `Server: ${serverHeader}`,
        `Date: ${new Date().toUTCString()}`,
        'Content-Type: text/plain',
        `Content-Length: ${Buffer.byteLength(body)}`,
        ...(extraHeaders || []),
        'Connection: close',
        '',
        '',
      ];
      return Buffer.from(lines.join('\r\n') + body);
    }
    function parseProxyAuth(value) {
      const none = { offered: false, scheme: 'none', user: '', pass: null, hasPass: false, markSource: '' };
      if (!value) return none;
      const v = String(value).trim();
      const sp = v.indexOf(' ');
      const schemeRaw = sp < 0 ? v : v.slice(0, sp);
      const rest = sp < 0 ? '' : v.slice(sp).trim();
      const scheme = schemeRaw.toLowerCase();
      if (scheme === 'basic' && rest) {
        const decoded = Buffer.from(rest, 'base64').toString('utf8');
        const colon = decoded.indexOf(':');
        const user = colon >= 0 ? decoded.slice(0, colon) : decoded;
        const pass = colon >= 0 ? decoded.slice(colon + 1) : '';
        return { offered: true, scheme: 'basic', user: cleanCtrl(user, 255), pass, hasPass: true, markSource: '' };
      }
      const out = { offered: true, scheme: scheme || 'unknown', user: '', pass: null, hasPass: false, markSource: v };
      if (scheme === 'digest') {
        const m = /username\*?=(?:"([^"]*)"|([^,;\s]+))/i.exec(v);
        if (m) out.user = cleanCtrl(m[1] !== undefined ? m[1] : m[2], 255);
      }
      return out;
    }
    function parseAbsolute(target) {
      const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([\s\S]*)$/i.exec(String(target || ''));
      if (!m) return null;
      const scheme = m[1].toLowerCase();
      let authority = m[2], userinfo = null;
      const at = authority.lastIndexOf('@');
      if (at >= 0) { userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
      const defPort = scheme === 'https' ? 443 : scheme === 'wss' ? 443 : 80;
      const parsed = parseAuthority(authority, defPort);
      if (!parsed) return null;
      let urlAuth = null;
      if (userinfo) {
        const colon = userinfo.indexOf(':');
        const rawUser = colon >= 0 ? userinfo.slice(0, colon) : userinfo;
        const rawPass = colon >= 0 ? userinfo.slice(colon + 1) : null;
        const dec = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
        urlAuth = {
          offered: true, scheme: 'url-userinfo', user: cleanCtrl(dec(rawUser), 255),
          pass: rawPass === null ? null : dec(rawPass), hasPass: rawPass !== null, markSource: '',
        };
      }
      return { ...parsed, scheme, pathPart: m[3] || '/', urlAuth };
    }
    function findHeaderEnd(buf) {
      const a = buf.indexOf('\r\n\r\n');
      if (a >= 0) return a + 4;
      const b = buf.indexOf('\n\n');
      if (b >= 0) return b + 2;
      const c = buf.indexOf('\n\r\n');
      if (c >= 0) return c + 3;
      return -1;
    }

    async function finishHttp(sess, method, target, headers) {
      sess.reqDoneAt = Date.now();
      sess.greetDoneAt = sess.startedAt;
      clearTimer(sess);
      sess.discarding = true;
      sess.buf = Buffer.alloc(0);
      sess.httpMethod = method;
      const ua = headers['user-agent'] || '';
      let authInfo = parseProxyAuth(headers['proxy-authorization']);
      const isConnect = method === 'CONNECT';
      const absolute = parseAbsolute(target);
      const isAbsoluteForm = !!absolute && !target.startsWith('/');

      if (!isConnect && !isAbsoluteForm) {
        // Relative-form: a visitor who took this port for a web server.
        // Persona 404, kept quiet; no proxy technique is claimed.
        const hostHeader = String(headers.host || '');
        const parsedHost = hostHeader ? parseAuthority(hostHeader, 80) : null;
        const targetHost = parsedHost ? parsedHost.host : (hostHeader ? cleanCtrl(hostHeader, 255) : null);
        const targetPort = parsedHost ? parsedPortOf(parsedHost) : 80;
        const atyp = targetHost ? atypOf(targetHost) : null;
        const tf = targetFields(targetHost, targetPort, atyp, net.isIP(normalizeHostKey(targetHost || '')) ? normalizeHostKey(targetHost) : null);
        const repeat = bumpRepeat(sess.sid, targetHost, targetPort);
        sess.authInfo = authInfo;
        const replyBuf = httpReplyBuf(404, 'Not Found');
        const stall = plannedStall('short', repeat, false, sess.sid, normalizeHostKey(targetHost || ''));
        const pathPart = cleanCtrl(String(target || '/').split('?')[0], 300) || '/';
        emitEvent(sess, {
          ...tf, via: 'http-proxy', method, path: pathPart, cmd: method.toLowerCase(),
          status: 404, reply: '404', bytesOut: replyBuf.length, authInfo,
          ua, repeat, stallMs: stall,
        });
        await waitStage(sess, stall, 'short');
        if (!sess.closed) { writeBuf(sess, replyBuf); endSocket(sess); }
        return;
      }

      let parsed = null, via = 'http-proxy', cmd = method.toLowerCase(), pathPart = '/';
      if (isConnect) {
        via = 'http-connect';
        cmd = 'connect';
        const authorityText = absolute ? null : target;
        if (absolute) {
          parsed = absolute;
          pathPart = '/connect';
          if (!authInfo.offered && absolute.urlAuth) authInfo = absolute.urlAuth;
        } else {
          parsed = parseAuthority(authorityText, 443);
        }
        if (!parsed) {
          await malformedFinish(sess, 'http-connect', 'bad-authority', method);
          return;
        }
      } else {
        parsed = absolute;
        pathPart = cleanCtrl((parsed.pathPart || '/').split('?')[0], 300) || '/';
        if (!authInfo.offered && parsed.urlAuth) authInfo = parsed.urlAuth;
      }
      const { host: targetHost, port: targetPort, atyp } = parsed;
      const targetIp = atyp === 'domain' ? null : normalizeHostKey(targetHost);
      const tf = targetFields(targetHost, targetPort, atyp, targetIp);
      sess.authInfo = authInfo;
      const repeat = bumpRepeat(sess.sid, targetHost, targetPort);
      const challengedSid = sidChallenged(sess.sid);
      let code, reason, extra = [];
      if (authInfo.scheme === 'basic' || authInfo.scheme === 'url-userinfo') {
        if (challenged.has(sess.sid) || challengedSid) { code = 403; reason = 'Forbidden'; }
        else { code = 502; reason = 'Bad Gateway'; }
      } else if (authInfo.offered) {
        code = 407; reason = 'Proxy Authentication Required';
        extra = [`Proxy-Authenticate: Basic realm="${baseDomain}"`, 'Proxy-Connection: close'];
        rememberChallenged(sess.sid);
      } else if (challengedSid) {
        code = 407; reason = 'Proxy Authentication Required';
        extra = [`Proxy-Authenticate: Basic realm="${baseDomain}"`, 'Proxy-Connection: close'];
        rememberChallenged(sess.sid);
      } else {
        code = 502; reason = 'Bad Gateway';
      }
      const replyBuf = httpReplyBuf(code, reason, extra);
      const stall = plannedStall('first', repeat, authInfo.offered, sess.sid, normalizeHostKey(targetHost));
      emitEvent(sess, {
        ...tf, via, method, path: pathPart, cmd,
        status: code, reply: String(code), bytesOut: replyBuf.length,
        authInfo, ua, repeat, stallMs: stall,
        techniques: ['Open proxy probing'],
      });
      await waitStage(sess, stall, repeat > 0 ? 'repeat' : 'first');
      if (!sess.closed) { writeBuf(sess, replyBuf); endSocket(sess); }
    }
    function parsedPortOf(p) { return p && Number.isInteger(p.port) ? p.port : 80; }

    async function pumpHttp(sess) {
      if (sess.closed || sess.ending || sess.discarding) { if (sess.discarding) sess.buf = Buffer.alloc(0); return; }
      const end = findHeaderEnd(sess.buf);
      if (end < 0) {
        if (sess.buf.length > MAX_HEADER) {
          await malformedFinish(sess, 'http-proxy', 'header-overflow', sess.httpMethod || 'GET');
        }
        return;
      }
      const headText = sess.buf.subarray(0, end).toString('latin1');
      const lines = headText.split(/\r\n|\n/);
      const requestLine = (lines[0] || '').trim();
      const parts = requestLine.split(/\s+/).filter(Boolean);
      if (parts.length !== 3 || !/^HTTP\/\d+(?:\.\d+)?$/i.test(parts[2])) {
        await malformedFinish(sess, parts[0] === 'CONNECT' ? 'http-connect' : 'http-proxy', 'bad-request-line', parts[0] || 'GET');
        return;
      }
      const [methodRaw, target] = parts;
      const method = methodRaw.toUpperCase();
      sess.httpMethod = method;
      const headers = Object.create(null);
      for (const line of lines.slice(1)) {
        if (!line || line === '\r') continue;
        const colon = line.indexOf(':');
        if (colon <= 0) continue;
        const key = line.slice(0, colon).trim().toLowerCase();
        const value = line.slice(colon + 1).replace(/^[\t ]+/, '').replace(/\s+$/, '');
        if (key === 'proxy-authorization') { if (!(key in headers)) headers[key] = value; }
        else if (key in headers) headers[key] = `${headers[key]}, ${value}`;
        else headers[key] = value;
      }
      await finishHttp(sess, method, target, headers);
    }

    // ---- sessions ---------------------------------------------------------------
    function makeSession(socket, kind) {
      const ipPlain = String(plainIpFn(socket.remoteAddress || '') || '');
      let key = ipPlain;
      try { key = String(clientKeyFn(ipPlain)); } catch { key = clientKeyOf(ipPlain); }
      const now = Date.now();
      const sess = {
        kind, socket, ipPlain, ipKey: key,
        sid: sidForIp(ipPlain, key),
        rid: randomUUID(), connSeq: ++seq,
        startedAt: now, remotePort: socket.remotePort || 0,
        listenerPort: kind === 'socks' ? socksActual : httpActual,
        buf: Buffer.alloc(0), bytesIn: 0, bytesOut: 0,
        state: kind === 'socks' ? 'init' : 'headers',
        subproto: kind === 'socks' ? null : 'http-proxy',
        authPending: false,
        authInfo: { offered: false, scheme: 'none', user: '', pass: null, hasPass: false, markSource: '' },
        greetDoneAt: 0, reqDoneAt: 0, timer: null,
        emitted: false, closed: false, cleaned: false, ending: false, discarding: false,
        httpMethod: null, methodsOffered: null,
        chain: Promise.resolve(),
      };
      sess.connLabel = `${now.toString(36)}-${sess.connSeq}`;
      sess.donePromise = new Promise((r) => { sess.resolveDone = r; });
      sess.closedPromise = new Promise((r) => { sess.resolveClosed = r; });
      return sess;
    }
    function cleanup(sess) {
      if (sess.cleaned) return;
      sess.cleaned = true;
      sess.closed = true;
      clearTimer(sess);
      sess.resolveClosed();
      sessions.delete(sess);
      const n = (perIp.get(sess.ipKey) || 1) - 1;
      if (n > 0) perIp.set(sess.ipKey, n); else perIp.delete(sess.ipKey);
      sess.resolveDone();
    }
    function onSocket(socket, kind) {
      try { socket.setNoDelay?.(true); } catch { /* ignore */ }
      if (closing || sessions.size >= maxActiveCfg) { try { socket.destroy(); } catch { /* ignore */ } return; }
      const sess = makeSession(socket, kind);
      const per = perIp.get(sess.ipKey) || 0;
      if (per >= perIpCap && !allowFn(sess.ipPlain)) { try { socket.destroy(); } catch { /* ignore */ } return; }
      perIp.set(sess.ipKey, per + 1);
      sessions.add(sess);
      try { if (typeof x.registerInflight === 'function') x.registerInflight(sess.donePromise); } catch { /* ignore */ }
      try { if (typeof x.tarpit?.track === 'function') x.tarpit.track(sess.donePromise); } catch { /* ignore */ }
      armTimer(sess, kind === 'socks' ? greetTimeoutMs : httpHeaderTimeoutMs);
      socket.on('data', (chunk) => {
        sess.bytesIn += chunk.length;
        if (sess.bytesIn > MAX_SESSION_IN) { destroySocket(sess); return; }
        if (!sess.discarding && !sess.ending && !sess.closed) {
          sess.buf = sess.buf.length ? Buffer.concat([sess.buf, chunk]) : Buffer.from(chunk);
          if (sess.kind === 'http' && sess.buf.length > MAX_HEADER && findHeaderEnd(sess.buf) < 0) {
            // pumpHttp decides overflow; keep the bytes for its verdict.
          }
        }
        const work = sess.chain.then(() => (sess.kind === 'socks' ? pumpSocks(sess) : pumpHttp(sess))).catch(() => {});
        sess.chain = work;
      });
      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });
      socket.once('close', () => {
        maybeEmitTruncated(sess, 'close');
        cleanup(sess);
      });
    }

    const socksServer = net.createServer((socket) => onSocket(socket, 'socks'));
    const httpServer = net.createServer((socket) => onSocket(socket, 'http'));

    async function listenSelf(server, port) {
      return await new Promise((resolve, reject) => {
        const onErr = (e) => reject(e);
        server.once('error', onErr);
        server.listen(port, hostWant, () => {
          server.off('error', onErr);
          resolve(server.address() && server.address().port);
        });
      });
    }
    async function listenOne(server, port) {
      let actual = null;
      if (typeof x.listen === 'function') {
        try {
          const r = await x.listen(server, port, hostWant);
          if (typeof r === 'number') actual = r;
          else if (server.listening && server.address()) actual = server.address().port;
          else if (!server.listening) {
            for (let i = 0; i < 10 && !server.listening; i++) await sleep(10);
            if (server.listening && server.address()) actual = server.address().port;
            else actual = await listenSelf(server, port);
          }
        } catch (e) {
          if (server.listening && server.address()) actual = server.address().port;
          else if (!server.listening) actual = await listenSelf(server, port);
          else throw e;
        }
      } else {
        actual = await listenSelf(server, port);
      }
      if (typeof actual !== 'number' || !Number.isFinite(actual)) actual = server.address()?.port || port;
      try { server.on('error', () => {}); } catch { /* ignore */ }
      return actual;
    }

    try {
      socksActual = await listenOne(socksServer, want.socks);
    } catch (e) {
      try { socksServer.close(); } catch { /* ignore */ }
      throw e;
    }
    try {
      httpActual = await listenOne(httpServer, want.http);
    } catch (e) {
      closing = true;
      for (const s of [...sessions]) destroySocket(s);
      try { socksServer.close(); } catch { /* ignore */ }
      try { httpServer.close(); } catch { /* ignore */ }
      throw e;
    }

    async function raceTimeout(promises, ms) {
      let tm = null;
      const timeout = new Promise((r) => { tm = setTimeout(r, Math.max(0, ms)); });
      try { await Promise.race([Promise.allSettled(promises), timeout]); }
      finally { if (tm) clearTimeout(tm); }
    }
    async function drainSessions() {
      const pending = [...sessions].map((s) => s.donePromise);
      if (pending.length && drainMsCfg > 0) await raceTimeout(pending, drainMsCfg);
      for (const s of [...sessions]) destroySocket(s);
      const dones = [...sessions].map((s) => s.donePromise);
      if (dones.length) await raceTimeout(dones, 1000);
    }

    let closePromise = null;
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        try { socksServer.close(() => {}); } catch { /* ignore */ }
        try { httpServer.close(() => {}); } catch { /* ignore */ }
        await drainSessions();
        try { socksServer.close(() => {}); } catch { /* ignore */ }
        try { httpServer.close(() => {}); } catch { /* ignore */ }
      })();
      return closePromise;
    };
    closeFn.port = socksActual;
    closeFn.ports = { socks: socksActual, http: httpActual };
    closeFn.server = socksServer;
    closeFn.servers = { socks: socksServer, http: httpServer };
    closeFn.socksServer = socksServer;
    closeFn.httpServer = httpServer;
    closeFn.close = closeFn;
    closeFn.drain = async () => { await drainSessions(); };
    closeFn.flush = () => {};
    closeFn.address = () => socksServer.address();
    return closeFn;
  },
};

export const proxyDecoy = descriptor;
export const proxy = descriptor;
export default descriptor;
