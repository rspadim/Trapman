// SNMP honeypot listener (UDP, v1 + v2c, read-only fake MIB).
//
// Contract: default export { name:'snmp', defaultPort:161, transport:'udp',
// async start(ctx) -> closeFn } with .port/.server/.drain (and .close/.flush)
// attached to the returned close function; .server is the dgram socket.
//
// Self-contained per module: no shared helper file, no filesystem access, and
// no socket is ever created beyond the listening dgram socket (replies go
// back to the sender of the current datagram only). BER helpers live here.
//
// Anti-amplification: malformed datagrams are dropped silently, responses are
// capped (<= ~2x the request, 512..1400 bytes; oversize becomes tooBig), and a
// per-client token bucket drops excess packets without replying.
//
// ctx (every field optional and guarded, mirroring sibling modules):
//   cfg | config            loadConfig() result (host, delayMs, rate, burst,
//                           allow.has(ip)); port knobs from
//                           cfg.net.ports.snmp / cfg.snmpPort / HP_SNMP_PORT
//   world                   makeWorld() result (hex/int/pick/chance, base,
//                           epoch, hostName, person, city...)
//   seed                    makeSeed() result, or a secret string
//   emit(ev) | events.emit/record | telemetry.record | record(ev) | events[]
//   capture(entry) | capture.record/emit(entry) | captures[]
//   censor                  makeCensor(world) result (text()/mark())
//   tarpit                    { delay(label), allowance(key,now), track(p),
//                           clientKey, plainIp, sidFor } or a delay function
//   clientKey(ip) | plainIp(ip) | sidFor(ip) | allow(ip) | registerInflight(p)
//   port | listenPort | host  explicit listen overrides (tests use port 0)
import { createSocket } from 'node:dgram';
import { createHash, createHmac, randomUUID } from 'node:crypto';

const NAME = 'snmp';
const DEFAULT_PORT = 161;
const MAX_PACKET = 4096;
const MAX_VARBINDS = 100;
const BUCKET_CAP = 20000;
const SID_CACHE_CAP = 20000;

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const B = (s) => Buffer.from(String(s), 'utf8');
const cleanCtrl = (s, max = 128) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const cleanOneLine = (s, max = 128) => String(s ?? '').replace(/[\r\n]/g, '').slice(0, max);

function shaHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, 'snmp-fallback', ...key])).digest('hex');
  return out.slice(0, n);
}
function shaInt(max, ...key) {
  return parseInt(shaHex(12, ...key), 16) % max;
}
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
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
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
function pickPort(candidates) {
  for (const v of candidates) {
    const n = typeof v === 'function' ? NaN : (typeof v === 'string' && v.trim() !== '' ? Number(v) : v);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return DEFAULT_PORT;
}

// ---------------------------------------------------------------------------
// BER helpers (definite lengths only; indefinite form is malformed here).
class BerError extends Error {}

function berLength(len) {
  if (len < 128) return Buffer.from([len]);
  if (len < 256) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}
function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
}
// Minimal two's-complement content for a (small) signed integer: take the
// 8-byte form and trim redundant sign-extension bytes.
function intContent(value) {
  const buf = Buffer.alloc(8);
  buf.writeBigInt64BE(BigInt(Math.trunc(value)));
  let start = 0;
  while (start < buf.length - 1
    && ((buf[start] === 0x00 && (buf[start + 1] & 0x80) === 0)
      || (buf[start] === 0xff && (buf[start + 1] & 0x80) !== 0))) {
    start++;
  }
  return Buffer.from(buf.subarray(start));
}
function uintContent(value) {
  // Unsigned types (Counter/Gauge/TimeTicks) ride in INTEGER content bytes.
  let v = BigInt(value) & 0xffffffffn;
  if (v === 0n) return Buffer.from([0]);
  const bytes = [];
  while (v > 0n) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return Buffer.from(bytes);
}
function intTlv(value) { return tlv(0x02, intContent(value)); }
function uintTlv(tag, value) { return tlv(tag, uintContent(value)); }
function octetTlv(text) { return tlv(0x04, B(text)); }
const NULL_TLV = Buffer.from([0x05, 0x00]);

function oidSubids(arcs) {
  if (!arcs.length) return [0];
  const [a, b, ...rest] = arcs;
  return [40 * a + b, ...rest];
}
function oidContent(arcs) {
  const out = [];
  for (const sub of oidSubids(arcs)) {
    let v = sub >>> 0;
    const stack = [v & 0x7f];
    v >>= 7;
    while (v > 0) { stack.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...stack);
  }
  return Buffer.from(out);
}
function oidTlv(arcs) { return tlv(0x06, oidContent(arcs)); }
function decodeOid(content) {
  if (!content.length) throw new BerError('empty-oid');
  const subs = [];
  let v = 0, open = false;
  for (const byte of content) {
    v = (v * 128 + (byte & 0x7f)) >>> 0;
    open = true;
    if ((byte & 0x80) === 0) { subs.push(v); v = 0; open = false; }
  }
  if (open) throw new BerError('truncated-oid');
  const first = subs[0];
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...subs.slice(1)];
}
const oidText = (arcs) => arcs.join('.');
function oidCompare(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
}
const isPrefix = (prefix, arcs) => prefix.length <= arcs.length && prefix.every((v, i) => v === arcs[i]);

// Parse one TLV at pos (within end). Returns {tag, start, end, next}.
function parseTlv(buf, pos, end) {
  if (pos + 2 > end) throw new BerError('truncated');
  const tag = buf[pos];
  const first = buf[pos + 1];
  let headerLen = 2, len;
  if (first < 0x80) {
    len = first;
  } else if (first === 0x81) {
    if (pos + 3 > end) throw new BerError('truncated');
    len = buf[pos + 2];
    headerLen = 3;
  } else if (first === 0x82) {
    if (pos + 4 > end) throw new BerError('truncated');
    len = buf.readUInt16BE(pos + 2);
    headerLen = 4;
  } else {
    throw new BerError('length-form');
  }
  const start = pos + headerLen;
  const stop = start + len;
  if (stop > end) throw new BerError('truncated');
  return { tag, start, end: stop, next: stop };
}
function parseSignedInt(content) {
  if (!content.length || content.length > 8) throw new BerError('bad-integer');
  let v = 0n;
  for (const byte of content) v = (v << 8n) | BigInt(byte);
  if (content[0] & 0x80) v -= 1n << BigInt(content.length * 8);
  return Number(v);
}

// ---------------------------------------------------------------------------
const PDU_NAMES = {
  0xa0: 'get', 0xa1: 'getnext', 0xa2: 'response', 0xa3: 'set', 0xa4: 'trap-v1',
  0xa5: 'bulk', 0xa6: 'inform', 0xa7: 'trap-v2',
};
const ERR_NAMES = {
  0: 'ok', 1: 'tooBig', 2: 'noSuchName', 3: 'badValue', 4: 'readOnly', 5: 'genErr',
  6: 'noAccess', 17: 'notWritable',
};

const snmp = {
  name: NAME,
  defaultPort: DEFAULT_PORT,
  transport: 'udp',
  port: (cfg = {}) => pickPort([cfg?.net?.ports?.snmp, cfg?.snmpPort, cfg?.snmp?.port, cfg?.HP_SNMP_PORT, cfg?.hpSnmpPort, process.env.HP_SNMP_PORT]),

  async start(ctx = {}) {
    const bootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg : (ctx.config && typeof ctx.config === 'object') ? ctx.config : {};
    const W = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- deterministic derivation: world/seed, then a local hash fallback --
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      W.seed, W,
      (ctx.secret || cfg.secret) ? localSeed(String(ctx.secret || cfg.secret)) : null,
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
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
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : shaInt(max, ...key);
    };
    const wPick = (list, ...key) => {
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[wInt(list.length, ...key)];
    };
    const baseDomain = String(W.base || cfg.domain || ctx.domain || 'example.test').toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '') || 'example.test';
    const wHostName = (label) => {
      const v = call(W.hostName, label);
      return (typeof v === 'string' && v) ? v : (label === 'www' ? baseDomain : `${label}.${baseDomain}`);
    };
    // ---- ctx emit / capture / censor (aliases tolerant, like siblings) -----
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
    const censor = (ctx.censor && typeof ctx.censor === 'object') ? ctx.censor : null;
    const censorText = (s, max = 128) => {
      let out;
      try { out = censor && typeof censor.text === 'function' ? String(censor.text(String(s))) : String(s); } catch { out = passMark(String(s)); }
      return cleanCtrl(out, max);
    };
    const passMark = (v) => {
      const s = String(v);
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

    // ---- config knobs ---------------------------------------------------------
    const delayMsCfg = pickNum([cfg.delayMs, ctx.delayMs], 250);
    const delayFactor = delayMsCfg === 0 ? 0 : Math.min(4, Math.max(0.25, delayMsCfg / 250));
    const scaled = (ms) => (delayMsCfg === 0 ? 0 : Math.round(ms * delayFactor));
    async function tarpitWait(label, baseMs) {
      if (delayMsCfg === 0) return;
      try {
        const t = ctx.tarpit;
        const custom = (t && typeof t === 'object' && typeof t.delay === 'function') ? t.delay
          : (typeof t === 'function' ? t : (typeof ctx.delay === 'function' ? ctx.delay : null));
        if (custom) {
          const r = custom.call(t && typeof t === 'object' ? t : ctx, label);
          if (typeof r === 'number' && r > 0) { await sleep(Math.min(r, 5000)); return; }
          if (r && typeof r.then === 'function') { await r; return; }
          if (r !== undefined) return;
        }
      } catch { /* a broken tarpit must not break the answer */ }
      await sleep(scaled(baseMs));
    }
    const rateCfg = pickNum([cfg.rate], 25) || 25;
    const burstCfg = Math.max(1, Math.trunc(pickNum([cfg.burst], 80)) || 80);
    const drainMsCfg = pickNum([cfg.net?.drainMs, cfg.drainMs, ctx.drainMs], 5000);
    const ctxPortFn = typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port;
    const portWant = pickPort([ctxPortFn, ctx.listenPort, cfg.net?.ports?.snmp, cfg.snmpPort, cfg.snmp?.port, cfg.HP_SNMP_PORT, cfg.hpSnmpPort, process.env.HP_SNMP_PORT]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    // ---- per-client token bucket (allowlist first, then ctx, then local) -----
    const buckets = new Map();
    function bucketAllow(key, now) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= BUCKET_CAP) buckets.delete(buckets.keys().next().value);
        b = { level: burstCfg, at: now };
        buckets.set(key, b);
      }
      b.level = Math.min(burstCfg, b.level + ((now - b.at) / 1000) * rateCfg);
      b.at = now;
      if (b.level < 1) return false;
      b.level--;
      return true;
    }
    function allowedIp(ipPlain, key) {
      try {
        if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(ipPlain)) return true;
      } catch { /* fall through */ }
      try {
        if (typeof ctx.allow === 'function') return !!ctx.allow(ipPlain);
        if (typeof ctx.tarpit?.allowance === 'function') return ctx.tarpit.allowance(key, Date.now()) !== false;
        if (typeof ctx.tarpit?.allow === 'function') return !!ctx.tarpit.allow(ipPlain);
      } catch { /* fall through to the local bucket */ }
      return bucketAllow(key, Date.now());
    }

    // ---- fake MIB ----------------------------------------------------------------
    const bootAt = Date.now();
    const uptimeBaseTicks = (wInt(20, NAME, 'uptime-days') * 86400 + wInt(86400, NAME, 'uptime-sec')) * 100;
    const ticksNow = () => (uptimeBaseTicks + Math.max(0, Math.floor((Date.now() - bootAt) / 10))) >>> 0;
    const hostNameValue = cleanOneLine(wHostName('srv'), 120);
    const companyValue = cleanOneLine(W.company || cfg.company || 'Northwind Traders', 60) || 'Northwind Traders';
    const kernelValue = wPick(['6.1.0-21-generic', '6.5.0-28-generic', '6.8.0-31-generic'], NAME, 'kernel');
    const sysDescr = cleanOneLine(`Linux ${hostNameValue} ${kernelValue} x86_64`, 200);
    const enterprise = 20000 + wInt(70000, NAME, 'enterprise');
    const cityValue = (() => {
      const v = call(W.city, NAME, 'mib-city');
      return cleanOneLine(typeof v === 'string' && v ? v : wPick(['Rotterdam', 'Gdansk', 'Riga', 'Hamburg', 'Aarhus'], NAME, 'mib-city'), 60);
    })();
    const udpCounterBase = wInt(1000000, NAME, 'udp-base');
    const counterNow = () => (udpCounterBase + Math.floor((Date.now() - bootAt) / 1000)) >>> 0;

    const O = (...arcs) => arcs;
    const S = (arcs, text) => ({ oid: arcs, tag: 0x04, text: cleanOneLine(text, 255) });
    const MIB = [
      S(O(1, 3, 6, 1, 2, 1, 1, 1, 0), sysDescr),
      { oid: O(1, 3, 6, 1, 2, 1, 1, 2, 0), tag: 0x06, arcs: O(1, 3, 6, 1, 4, 1, enterprise, 1, 1) },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 3, 0), tag: 0x43, ticks: () => ticksNow() },
      S(O(1, 3, 6, 1, 2, 1, 1, 4, 0), `noc@${baseDomain}`),
      S(O(1, 3, 6, 1, 2, 1, 1, 5, 0), hostNameValue),
      S(O(1, 3, 6, 1, 2, 1, 1, 6, 0), cityValue),
      { oid: O(1, 3, 6, 1, 2, 1, 1, 7, 0), tag: 0x02, int: 72 },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 8, 0), tag: 0x43, ticks: () => Math.max(0, uptimeBaseTicks - 360000) >>> 0 },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 9, 1, 2, 1), tag: 0x06, arcs: O(1, 3, 6, 1, 2, 1, 1) },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 9, 1, 3, 1), tag: 0x43, ticks: () => ticksNow() },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 9, 1, 2, 2), tag: 0x06, arcs: O(1, 3, 6, 1, 2, 1, 2) },
      { oid: O(1, 3, 6, 1, 2, 1, 1, 9, 1, 3, 2), tag: 0x43, ticks: () => ticksNow() },
      { oid: O(1, 3, 6, 1, 2, 1, 2, 2, 0), tag: 0x02, int: 2 },
      { oid: O(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1), tag: 0x02, int: 1 },
      S(O(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1), 'eth0'),
      { oid: O(1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 1), tag: 0x42, uint: 1000000000 },
      { oid: O(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2), tag: 0x02, int: 2 },
      S(O(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2), 'lo'),
      { oid: O(1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 2), tag: 0x42, uint: 4294967295 },
      { oid: O(1, 3, 6, 1, 2, 1, 7, 1, 0), tag: 0x41, uint: () => counterNow() },
      { oid: O(1, 3, 6, 1, 2, 1, 7, 2, 0), tag: 0x41, uint: () => Math.max(0, (counterNow() >>> 3)) >>> 0 },
      { oid: O(1, 3, 6, 1, 2, 1, 7, 5, 0), tag: 0x41, uint: () => (counterNow() + wInt(1000, NAME, 'udp-out')) >>> 0 },
    ].sort((x, y) => oidCompare(x.oid, y.oid));
    const MIB_BY_KEY = new Map(MIB.map((e) => [oidText(e.oid), e]));

    function mibValueTlv(entry) {
      if (entry.tag === 0x04) return octetTlv(entry.text);
      if (entry.tag === 0x06) return oidTlv(entry.arcs);
      if (entry.tag === 0x02) return intTlv(entry.int);
      if (entry.tag === 0x43) return uintTlv(0x43, entry.ticks());
      if (entry.tag === 0x41 || entry.tag === 0x42) {
        return uintTlv(entry.tag, typeof entry.uint === 'function' ? entry.uint() : entry.uint);
      }
      return NULL_TLV;
    }
    function nextEntry(arcs) {
      for (const e of MIB) if (oidCompare(e.oid, arcs) > 0) return e;
      return null;
    }
    // v2c exception for a Get varbind: exact hit handled by the caller.
    function getException(arcs) {
      const key = oidText(arcs);
      if (MIB_BY_KEY.has(key)) return null;
      // Object exists (requested is a group/prefix, or its parent names an
      // existing object) but this instance does not.
      const parent = arcs.slice(0, -1);
      for (const e of MIB) {
        if (isPrefix(arcs, e.oid) || isPrefix(parent, e.oid) || oidCompare(parent, e.oid) === 0) return 0x81; // noSuchInstance
      }
      return 0x80; // noSuchObject
    }
    const exceptionTlv = (tag) => tlv(tag, Buffer.alloc(0));

    // ---- message processing ---------------------------------------------------------
    let actualPort = portWant;
    let closing = false;
    let closedFlag = false;
    const inflight = new Set();
    function track(p) {
      inflight.add(p);
      const fin = () => inflight.delete(p);
      p.then(fin, fin);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* optional */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p); } catch { /* optional */ }
      return p;
    }

    function buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus, errorIndex, varbindTlvs }) {
      const vbList = tlv(0x30, Buffer.concat(varbindTlvs));
      const pduBody = Buffer.concat([tlv(0x02, reqIdContent), intTlv(errorStatus), intTlv(errorIndex), vbList]);
      const pdu = tlv(0xa2, pduBody);
      return tlv(0x30, Buffer.concat([intTlv(versionRaw), tlv(0x04, communityRaw), pdu]));
    }
    const varbindTlv = (arcs, valueTlv) => tlv(0x30, Buffer.concat([oidTlv(arcs), valueTlv]));

    async function processMessage(buf, meta) {
      const started = Date.now();
      const base = {
        ts: started, rid: randomUUID(), sid: sidForKey(meta.plainIp, meta.key),
        ip: meta.key, srcIp: meta.plainIp, proto: NAME, port: actualPort,
        transport: 'udp', conn: meta.conn, method: 'QUERY', host: NAME, path: '/snmp/query',
        bytesIn: buf.length,
      };
      const finish = (response, fields) => {
        if (!closedFlag) {
          try {
            emitFn({
              ...base, ...fields,
              bytesOut: response ? response.length : 0, bytes: response ? response.length : 0,
              durationMs: Date.now() - started,
            });
          } catch { /* a broken sink must not break the listener */ }
          if (fields.outcome === 'ok' || fields.errorStatus === 0) {
            captureFn({
              ts: Date.now(), rid: base.rid, sid: base.sid, ip: meta.key, srcIp: meta.plainIp,
              port: meta.srcPort, conn: meta.conn, proto: NAME, cmd: fields.pdu || null,
              communityMark: fields.communityMark || null, oids: fields.oids || [],
              bytesIn: buf.length, bytesOut: response ? response.length : 0,
            });
          }
        }
        return response;
      };
      const malformed = (dropReason, extra = {}) => finish(null, {
        outcome: 'malformed', status: 400, result: 'malformed', dropped: true, dropReason,
        version: null, pdu: null, communityMark: null, oids: [], nVarbinds: 0,
        errorStatus: null, requestId: null, ...extra,
      });

      if (buf.length > MAX_PACKET) return malformed('too-big');
      let parsed;
      try {
        parsed = parseMessage(buf, meta);
      } catch (e) {
        if (e && e.code === 'unsupported-version') {
          return finish(null, {
            outcome: 'unsupported-version', status: 400, result: 'dropped', dropped: true,
            dropReason: 'unsupported-version', version: e.versionName || null, pdu: null,
            communityMark: null, oids: [], nVarbinds: 0, errorStatus: null, requestId: null,
          });
        }
        return malformed(e && e.message ? cleanOneLine(e.message, 64) : 'malformed');
      }

      const { versionRaw, isV2, communityRaw, community, pduTag, reqIdContent, requestId, varbinds } = parsed;
      const pduName = PDU_NAMES[pduTag] || `pdu-${pduTag.toString(16)}`;
      const common = {
        version: isV2 ? 'v2c' : 'v1', versionRaw,
        pdu: pduName, pduTag: `0x${pduTag.toString(16)}`,
        communityMark: passMark(community), communityLen: communityRaw.length,
        communityIsPublic: community === 'public',
        requestId, nVarbinds: varbinds.length,
        oids: varbinds.slice(0, 10).map((v) => oidText(v.arcs)),
      };

      if (pduTag === 0xa2 || pduTag === 0xa4 || pduTag === 0xa6 || pduTag === 0xa7) {
        return finish(null, {
          ...common, outcome: pduTag === 0xa2 ? 'ignored' : 'trap', status: 200,
          result: 'dropped', dropped: true, dropReason: pduTag === 0xa2 ? 'response-packet' : 'trap', errorStatus: null,
        });
      }
      if (!allowedIp(meta.plainIp, meta.key)) {
        return finish(null, {
          ...common, outcome: 'rate-limited', status: 429, result: 'dropped',
          dropped: true, dropReason: 'rate-limit', errorStatus: null,
        });
      }

      if (community !== 'public') {
        // Real snmpd silently drops unknown communities; answering them
        // finger-prints the honeypot. Only 'public' is recognized here.
        return finish(null, {
          ...common, outcome: 'wrong-community', status: 200, result: 'dropped',
          dropped: true, dropReason: 'wrong-community', errorStatus: null,
        });
      }

      await tarpitWait(NAME, 5);

      const echoVarbinds = () => varbinds.map((v) => varbindTlv(v.arcs, NULL_TLV));
      let response = null;
      let fields = null;

      if (pduTag === 0xa0 || pduTag === 0xa1) { // Get / GetNext
        if (pduTag === 0xa0) {
          if (!isV2) {
            const badIdx = varbinds.findIndex((v) => !MIB_BY_KEY.has(oidText(v.arcs)));
            if (badIdx >= 0) {
              response = buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus: 2, errorIndex: badIdx + 1, varbindTlvs: echoVarbinds() });
              fields = { ...common, outcome: 'noSuchName', status: 404, result: 'error', errorStatus: 2, errorIndex: badIdx + 1 };
            } else {
              response = buildResponse({
                versionRaw, communityRaw, reqIdContent, errorStatus: 0, errorIndex: 0,
                varbindTlvs: varbinds.map((v) => varbindTlv(v.arcs, mibValueTlv(MIB_BY_KEY.get(oidText(v.arcs))))),
              });
              fields = { ...common, outcome: 'ok', status: 200, result: 'ok', errorStatus: 0, errorIndex: 0 };
            }
          } else {
            response = buildResponse({
              versionRaw, communityRaw, reqIdContent, errorStatus: 0, errorIndex: 0,
              varbindTlvs: varbinds.map((v) => {
                const entry = MIB_BY_KEY.get(oidText(v.arcs));
                return entry ? varbindTlv(v.arcs, mibValueTlv(entry)) : varbindTlv(v.arcs, exceptionTlv(getException(v.arcs)));
              }),
            });
            const anyExc = varbinds.some((v) => !MIB_BY_KEY.has(oidText(v.arcs)));
            fields = {
              ...common, outcome: anyExc ? 'exception' : 'ok', status: anyExc ? 404 : 200,
              result: anyExc ? 'exception' : 'ok', errorStatus: 0, errorIndex: 0,
            };
          }
        } else { // GetNext: walk the sorted tree deterministically
          const nexts = varbinds.map((v) => nextEntry(v.arcs));
          const badIdx = nexts.findIndex((e) => !e);
          if (!isV2 && badIdx >= 0) {
            response = buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus: 2, errorIndex: badIdx + 1, varbindTlvs: echoVarbinds() });
            fields = { ...common, outcome: 'noSuchName', status: 404, result: 'error', errorStatus: 2, errorIndex: badIdx + 1 };
          } else {
            response = buildResponse({
              versionRaw, communityRaw, reqIdContent, errorStatus: 0, errorIndex: 0,
              varbindTlvs: varbinds.map((v, i) => {
                const e = nexts[i];
                return e ? varbindTlv(e.oid, mibValueTlv(e)) : varbindTlv(v.arcs, exceptionTlv(0x80));
              }),
            });
            fields = {
              ...common, outcome: badIdx >= 0 ? 'exception' : 'ok',
              status: badIdx >= 0 ? 404 : 200, result: badIdx >= 0 ? 'exception' : 'ok',
              errorStatus: 0, errorIndex: 0,
            };
          }
        }
      } else if (pduTag === 0xa5) { // GetBulk: not implemented in this agent
        response = buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus: 5, errorIndex: 0, varbindTlvs: echoVarbinds() });
        fields = { ...common, outcome: 'genErr', status: 500, result: 'error', errorStatus: 5, errorIndex: 0 };
      } else if (pduTag === 0xa3) { // Set: this agent is read-only
        const status = isV2 ? 17 : 4;
        response = buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus: status, errorIndex: varbinds.length ? 1 : 0, varbindTlvs: echoVarbinds() });
        fields = {
          ...common, outcome: ERR_NAMES[status] || 'error', status: isV2 ? 403 : 403,
          result: 'error', errorStatus: status, errorIndex: varbinds.length ? 1 : 0,
        };
      } else {
        return finish(null, {
          ...common, outcome: 'malformed', status: 400, result: 'malformed',
          dropped: true, dropReason: 'unknown-pdu', errorStatus: null,
        });
      }

      // Anti-amplification cap: never answer much larger than the question.
      const limit = Math.min(1400, Math.max(512, buf.length * 2));
      if (response && response.length > limit) {
        response = buildResponse({ versionRaw, communityRaw, reqIdContent, errorStatus: 1, errorIndex: 0, varbindTlvs: [] });
        fields = { ...fields, outcome: 'tooBig', status: 413, result: 'error', errorStatus: 1, errorIndex: 0 };
        if (response.length > limit) {
          return finish(null, { ...common, outcome: 'dropped', status: 413, result: 'dropped', dropped: true, dropReason: 'too-big-response', errorStatus: 1 });
        }
      }
      return finish(response, fields);
    }

    function parseMessage(buf, meta) {
      void meta;
      const top = parseTlv(buf, 0, buf.length);
      if (top.tag !== 0x30) throw new BerError('not-sequence');
      if (top.next !== buf.length) throw new BerError('trailing-bytes');
      let pos = top.start;
      const versionTlv = parseTlv(buf, pos, top.end); pos = versionTlv.next;
      if (versionTlv.tag !== 0x02) throw new BerError('bad-version');
      const versionRaw = parseSignedInt(buf.subarray(versionTlv.start, versionTlv.end));
      if (versionRaw !== 0 && versionRaw !== 1) {
        const e = new Error('unsupported-version');
        e.code = 'unsupported-version';
        e.versionName = `v${versionRaw + 1}`;
        throw e;
      }
      const isV2 = versionRaw === 1;
      const communityTlv = parseTlv(buf, pos, top.end); pos = communityTlv.next;
      if (communityTlv.tag !== 0x04) throw new BerError('bad-community');
      const communityRaw = Buffer.from(buf.subarray(communityTlv.start, communityTlv.end));
      if (communityRaw.length > 255) throw new BerError('community-too-long');
      const community = communityRaw.toString('utf8');
      const pdu = parseTlv(buf, pos, top.end); pos = pdu.next;
      if (pos !== top.end) throw new BerError('trailing-bytes');
      const pduTag = pdu.tag;
      if (!(pduTag >= 0xa0 && pduTag <= 0xa7)) throw new BerError('bad-pdu');
      if (pduTag === 0xa4) {
        // v1 Trap has a different header shape; we only count it as a trap.
        return { versionRaw, isV2, communityRaw, community, pduTag, reqIdContent: Buffer.from([0]), requestId: 0, varbinds: [] };
      }
      // request-id, error-status, error-index, varbind-list
      let p = pdu.start;
      const reqIdTlv = parseTlv(buf, p, pdu.end); p = reqIdTlv.next;
      if (reqIdTlv.tag !== 0x02) throw new BerError('bad-request-id');
      const reqIdContent = Buffer.from(buf.subarray(reqIdTlv.start, reqIdTlv.end));
      const requestId = parseSignedInt(reqIdContent);
      const errStatusTlv = parseTlv(buf, p, pdu.end); p = errStatusTlv.next;
      if (errStatusTlv.tag !== 0x02) throw new BerError('bad-error-status');
      const errIndexTlv = parseTlv(buf, p, pdu.end); p = errIndexTlv.next;
      if (errIndexTlv.tag !== 0x02) throw new BerError('bad-error-index');
      const vbListTlv = parseTlv(buf, p, pdu.end); p = vbListTlv.next;
      if (p !== pdu.end) throw new BerError('trailing-bytes');
      if (vbListTlv.tag !== 0x30) throw new BerError('bad-varbind-list');
      const varbinds = [];
      let q = vbListTlv.start;
      while (q < vbListTlv.end) {
        if (varbinds.length >= MAX_VARBINDS) throw new BerError('too-many-varbinds');
        const vb = parseTlv(buf, q, vbListTlv.end);
        if (vb.tag !== 0x30) throw new BerError('bad-varbind');
        const nameTlv = parseTlv(buf, vb.start, vb.end);
        if (nameTlv.tag !== 0x06) throw new BerError('bad-varbind-name');
        const arcs = decodeOid(buf.subarray(nameTlv.start, nameTlv.end));
        const valueTlv = parseTlv(buf, nameTlv.next, vb.end);
        if (valueTlv.next !== vb.end) throw new BerError('bad-varbind-value');
        varbinds.push({ arcs });
        q = vb.next;
      }
      if (q !== vbListTlv.end) throw new BerError('trailing-bytes');
      return { versionRaw, isV2, communityRaw, community, pduTag, reqIdContent, requestId, varbinds };
    }

    // ---- UDP socket ------------------------------------------------------------------
    const socket = createSocket(hostWant.includes(':') ? 'udp6' : 'udp4');
    socket.on('error', () => {});
    socket.on('message', (message, rinfo) => {
      if (closing) return;
      const plain = (() => { try { return String(plainIpFn(rinfo.address || '')); } catch { return plainIp(rinfo.address || ''); } })();
      const key = keyOf(plain);
      const meta = {
        plainIp: plain, key, srcPort: rinfo.port || 0,
        conn: `udp-${bootTag}-${rinfo.port || 0}`,
      };
      const task = (async () => {
        const response = await processMessage(message, meta);
        if (response && !closedFlag) {
          try { socket.send(response, rinfo.port, rinfo.address, () => {}); } catch { /* socket went away */ }
        }
      })();
      track(task.then(() => {}, () => {}));
    });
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

    async function drainSessions(deadlineMs) {
      const limit = (typeof deadlineMs === 'number' && deadlineMs >= 0) ? deadlineMs : drainMsCfg;
      if (inflight.size && limit > 0) {
        let timer;
        await Promise.race([
          Promise.allSettled([...inflight]),
          new Promise((r) => { timer = setTimeout(r, limit); timer.unref?.(); }),
        ]);
        clearTimeout(timer);
      }
    }
    let closePromise = null;
    const closeFn = () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        await drainSessions(drainMsCfg);
        closedFlag = true;
        await new Promise((r) => { try { socket.close(() => r()); } catch { r(); } });
        buckets.clear();
        sidCache.clear();
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.server = socket;
    closeFn.close = closeFn;
    closeFn.drain = async (ms) => { await drainSessions(ms); };
    closeFn.flush = () => {};
    closeFn.address = () => socket.address();
    return closeFn;
  },
};

export { snmp };
export default snmp;
