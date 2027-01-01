// Redis honeypot listener (RESP2/RESP3 + inline commands).
//
// Contract: default export { name:'redis', defaultPort:6379, transport:'tcp',
// async start(ctx) -> closeFn }. The returned closeFn is callable and also
// carries .port/.server/.close/.drain/.flush for callers that expect the
// handle object shape from docs/specs/architecture.md section 1.1.
//
// ctx is accepted in both documented shapes (architecture.md 1.3 and
// redis.md section 1); every field is optional and guarded:
//   cfg | config               loadConfig() result (host, delayMs, rate,
//                              burst, maxActive, allow.has(ip)); redis knobs
//                              are read from cfg.net.ports.redis /
//                              cfg.redisPort / cfg.redisMaxBulkBytes /
//                              cfg.redisIdleMs / cfg.redisStallMs and the
//                              HP_REDIS_* spellings when present
//   world                      makeWorld() result (hex/int/pick/chance/same,
//                              epoch, base, hostName, checkCred, person...)
//   seed                       makeSeed() result, used when world is absent
//   emit(ev) | events.emit | events.record | telemetry.record | events[]
//   capture(entry) | capture.record(entry) | captures[]
//   censor                     makeCensor(world) result (text/header/...);
//                              the [hidden:...] mark is recomputed with
//                              world.hex(10,'censor',v) when no mark() exists,
//                              exactly as in capture.js
//   tarpit                     { allowance(key,now), delay(label),
//                              enter/track, clientKey, plainIp, sidFor }
//   sidFor(ip) | clientKey(ip) | plainIp(ip) | allow(ip)
//   registerInflight(p)        drain tracking
//   listen(server,port,host)   app.js helper; a local listen is used when it
//                              is absent or refuses the signature
//   port | listenPort | host   explicit listen overrides (tests use port 0)
//
// Safety: the server socket is the only socket this module ever creates.
// Replication/shutdown targets are parsed and logged as intelligence, never
// contacted; there is no filesystem access; CONFIG dir/dbfilename values are
// fictional strings.
import net from 'node:net';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { makeCensor } from '../capture.js';

const WEAK = [
  'redis123', 'password', 'admin123', 'redis-pass', 'redis', 'admin',
  'letmein', 'changeme', 'secret123', 'password123', '123456', 'qwerty',
  'welcome', 'root', 'default', 'test', 'guest', 'passw0rd', 'P@ssw0rd',
  'redis2024', 'redispass', 'iloveyou', 'monkey', 'dragon',
];
export const WEAK_PASSWORDS = WEAK;

const MAX_ARGC = 1024;
const MAX_INLINE = 64 * 1024;
const MAX_HEADER = 32;
const PENDING_CAP = 256 * 1024;
const OVERLAY_MAX_KEYS = 1000;
const OVERLAY_MAX_BYTES = 1024 * 1024;
const SESSION_MAX_COMMANDS = 10000;
const SESSION_MAX_IN_BYTES = 1024 * 1024;
const SESSION_MAX_MS = 10 * 60 * 1000;
const PER_IP_MAX = 8;
const EMPTY_COALESCE_MS = 60000;

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const B = (s) => Buffer.from(String(s), 'utf8');
const str = (buf) => buf.toString('latin1');
const cleanOneLine = (s, max = 128) => String(s ?? '').replace(/[\r\n]/g, '').slice(0, max);
const cleanCtrl = (s, max = 128) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const sha256hex = (data) => createHash('sha256').update(String(data)).digest('hex');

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

function shaHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
}
function shaInt(max, ...key) {
  return parseInt(shaHex(12, ...key), 16) % max;
}

// ---------------------------------------------------------------------------
// RESP reply nodes + one encoder (RESP2 and RESP3 share the same nodes).
const okNode = () => ({ t: 'simple', v: 'OK' });
const simpleNode = (v) => ({ t: 'simple', v: cleanOneLine(v) });
const errNode = (v) => ({ t: 'error', v: cleanOneLine(v) });
const intNode = (v) => ({ t: 'int', v: String(v) });
const bulkNode = (v) => ({ t: 'bulk', v: v === null || v === undefined ? null : (Buffer.isBuffer(v) ? v : B(v)) });
const bulkNullNode = () => ({ t: 'bulk', v: null });
const arrNode = (items) => ({ t: 'arr', v: items || [] });
const arrNullNode = () => ({ t: 'arr', v: null });
const mapNode = (pairs) => ({ t: 'map', v: pairs });
const setNode = (items) => ({ t: 'set', v: items || [] });
const boolNode = (v) => ({ t: 'bool', v: !!v });
const doubleNode = (repr) => ({ t: 'double', v: String(repr) });
const pushNode = (items) => ({ t: 'push', v: items || [] });

function encodeNode(node, proto, out) {
  const p3 = proto === 3;
  switch (node.t) {
    case 'simple': out.push(B(`+${cleanOneLine(node.v)}\r\n`)); return;
    case 'error': out.push(B(`-${cleanOneLine(node.v)}\r\n`)); return;
    case 'int': out.push(B(`:${node.v}\r\n`)); return;
    case 'bulk': {
      if (node.v === null) { out.push(B(p3 ? '_\r\n' : '$-1\r\n')); return; }
      out.push(B(`$${node.v.length}\r\n`), node.v, B('\r\n')); return;
    }
    case 'bool': out.push(B(p3 ? (node.v ? '#t\r\n' : '#f\r\n') : (node.v ? ':1\r\n' : ':0\r\n'))); return;
    case 'double': {
      const repr = cleanOneLine(node.v, 64);
      if (p3) out.push(B(`,${repr}\r\n`));
      else { const b = B(repr); out.push(B(`$${b.length}\r\n`), b, B('\r\n')); }
      return;
    }
    case 'arr': {
      if (node.v === null) { out.push(B(p3 ? '_\r\n' : '*-1\r\n')); return; }
      out.push(B(`*${node.v.length}\r\n`));
      for (const it of node.v) encodeNode(it, proto, out);
      return;
    }
    case 'push': {
      out.push(B(`*${node.v.length}\r\n`));
      for (const it of node.v) encodeNode(it, proto, out);
      return;
    }
    case 'map': {
      if (p3) {
        out.push(B(`%${node.v.length}\r\n`));
        for (const [k, v] of node.v) { encodeNode(k, proto, out); encodeNode(v, proto, out); }
      } else {
        out.push(B(`*${node.v.length * 2}\r\n`));
        for (const [k, v] of node.v) { encodeNode(k, proto, out); encodeNode(v, proto, out); }
      }
      return;
    }
    case 'set': {
      if (p3) {
        out.push(B(`~${node.v.length}\r\n`));
        for (const it of node.v) encodeNode(it, proto, out);
      } else {
        out.push(B(`*${node.v.length}\r\n`));
        for (const it of node.v) encodeNode(it, proto, out);
      }
      return;
    }
    default: out.push(B('+OK\r\n'));
  }
}
function encodeReply(node, proto) {
  const out = [];
  encodeNode(node, proto, out);
  return Buffer.concat(out);
}

// ---------------------------------------------------------------------------
// Small shared helpers.
const WRONGTYPE = 'WRONGTYPE Operation against a key holding the wrong kind of value';
const OOM_MSG = "OOM command not allowed when used memory > 'maxmemory'.";
const errWrongType = () => errNode(WRONGTYPE);
const errSyntax = () => errNode('ERR syntax error');
const errInt = () => errNode('ERR value is not an integer or out of range');
const errOOM = () => errNode(OOM_MSG);
const errArity = (lower) => errNode(`ERR wrong number of arguments for '${cleanOneLine(lower)}' command`);

function parseStrictIntBig(buf) {
  const s = str(buf);
  if (!/^(0|-?[1-9]\d*)$/.test(s)) return null;
  try {
    const v = BigInt(s);
    if (v > 9223372036854775807n || v < -9223372036854775808n) return null;
    return v;
  } catch { return null; }
}
function parseIntNum(buf) {
  const v = parseStrictIntBig(buf);
  if (v === null) return null;
  const n = Number(v);
  return Number.isSafeInteger(n) ? n : null;
}
function parseFloatNum(buf) {
  const s = str(buf);
  if (!/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(s)) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}
function fmtFloat(n) {
  if (!Number.isFinite(n)) return null;
  const v = Object.is(n, -0) ? 0 : n;
  let s = String(v);
  if (/[eE]/.test(s)) {
    s = v.toFixed(17).replace(/0+$/, '').replace(/\.$/, '');
    if (s === '-0') s = '0';
  }
  return s;
}
function normRange(len, start, end) {
  let a = start, b = end;
  if (a < 0) a += len;
  if (b < 0) b += len;
  if (a < 0) a = 0;
  if (b < 0) b = len - 1;
  if (a >= len || a > b || b < 0) return null;
  if (b >= len) b = len - 1;
  return [a, b];
}
function humanBytes(n) {
  const units = ['B', 'K', 'M', 'G', 'T'];
  let v = Number(n) || 0, u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  if (u === 0) return `${Math.round(v)}B`;
  return `${v.toFixed(2).replace(/\.?0+$/, '')}${units[u]}`;
}
// Glob: * ? [class] [^class] \escape, byte-wise on latin1 strings.
function globMatch(pattern, value) {
  const p = String(pattern), s = String(value);
  const rec = (pi, si) => {
    while (pi < p.length) {
      const c = p[pi];
      if (c === '*') {
        let npi = pi + 1;
        while (npi < p.length && p[npi] === '*') npi++;
        if (npi === p.length) return true;
        for (let k = si; k <= s.length; k++) if (rec(npi, k)) return true;
        return false;
      }
      if (si >= s.length) return false;
      if (c === '?') { pi++; si++; continue; }
      if (c === '\\') {
        if (pi + 1 >= p.length) return false;
        if (p[pi + 1] !== s[si]) return false;
        pi += 2; si++; continue;
      }
      if (c === '[') {
        let j = pi + 1, neg = false;
        if (p[j] === '^') { neg = true; j++; }
        let matched = false, ch = s[si], first = true, closed = false;
        while (j < p.length) {
          if (p[j] === ']' && !first) { closed = true; break; }
          first = false;
          let lo = p[j];
          if (lo === '\\' && j + 1 < p.length) { lo = p[++j]; }
          if (p[j + 1] === '-' && j + 2 < p.length && p[j + 2] !== ']') {
            let hi = p[j + 2];
            if (hi === '\\' && j + 3 < p.length) hi = p[j + 3];
            if (ch >= lo && ch <= hi) matched = true;
            j += (hi !== p[j + 2] ? 4 : 3);
          } else {
            if (ch === lo) matched = true;
            j++;
          }
        }
        if (!closed) return false;
        if (matched === neg) return false;
        pi = j + 1; si++; continue;
      }
      if (c !== s[si]) return false;
      pi++; si++;
    }
    return si === s.length;
  };
  return rec(0, 0);
}

// sdssplitargs for inline commands. Input is one latin1 line (no CRLF).
// Returns an array of Buffers, or null on unbalanced quotes.
function splitInline(line) {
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
            if (e === 'x' && i + 3 < n + 1 && i + 3 <= n - 1 + 1 && i + 2 < n && i + 3 < n + 1) {
              const v = hex2(line[i + 2] || '', line[i + 3] || '');
              if (v !== null && /^[0-9a-fA-F]{2}$/.test(line.slice(i + 2, i + 4))) { tok += String.fromCharCode(v); i += 4; continue; }
              tok += 'x'; i += 2; continue;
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
    if (args.length > MAX_ARGC) return null;
  }
  return args;
}

// ---------------------------------------------------------------------------
// Incremental RESP parser. push(chunk) -> {frames: Buffer[][], error?: string}
export class RespParser {
  constructor({ maxBulk = 65536 } = {}) {
    this.maxBulk = maxBulk;
    this.buf = Buffer.alloc(0);
  }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
    const frames = [];
    let error = null;
    for (;;) {
      const r = this.tryOne();
      if (r.error) { error = r.error; break; }
      if (r.need) break;
      if (r.frame) frames.push(r.frame);
      if (r.consumed === 0) break;
    }
    if (!error && this.buf.length > Math.max(PENDING_CAP, this.maxBulk + 8192)) {
      error = 'pending buffer too large';
    }
    return error ? { frames, error } : { frames };
  }
  // Returns {need:true} | {error} | {consumed, frame|null}
  tryOne() {
    const buf = this.buf;
    if (!buf.length) return { need: true };
    if (buf[0] === 0x2a) return this.tryArray();
    return this.tryInline();
  }
  headerAt(from) {
    const buf = this.buf;
    const lf = buf.indexOf(0x0a, from);
    if (lf < 0) {
      if (buf.length - from > MAX_HEADER + 2) return { error: 'header too large' };
      return { need: true };
    }
    if (lf === from || buf[lf - 1] !== 0x0d) return { error: 'missing CRLF' };
    const line = buf.toString('latin1', from, lf - 1);
    if (line.length > MAX_HEADER) return { error: 'header too large' };
    return { lf, line };
  }
  tryArray() {
    const h = this.headerAt(1);
    if (h.need || h.error) return h;
    if (!/^-?\d+$/.test(h.line)) return { error: 'invalid multibulk length' };
    const argc = Number(h.line);
    if (!Number.isSafeInteger(argc) || argc < 1 || argc > MAX_ARGC) return { error: 'invalid multibulk length' };
    let pos = h.lf + 1;
    const args = [];
    for (let i = 0; i < argc; i++) {
      if (pos >= this.buf.length) return { need: true };
      const kind = this.buf[pos];
      if (kind === 0x2a) return { error: 'nested multibulk' };
      if (kind === 0x24) { // $
        const eh = this.headerAt(pos + 1);
        if (eh.need || eh.error) return eh;
        if (!/^-?\d+$/.test(eh.line)) return { error: 'invalid bulk length' };
        const len = Number(eh.line);
        if (!Number.isSafeInteger(len) || len < -1) return { error: 'invalid bulk length' };
        const start = eh.lf + 1;
        if (len === -1) { args.push(Buffer.alloc(0)); pos = start; continue; }
        if (len > this.maxBulk) return { error: 'invalid bulk length' };
        if (this.buf.length < start + len + 2) return { need: true };
        if (this.buf[start + len] !== 0x0d || this.buf[start + len + 1] !== 0x0a) return { error: 'missing CRLF' };
        args.push(Buffer.from(this.buf.subarray(start, start + len)));
        pos = start + len + 2;
        continue;
      }
      if (kind === 0x2b || kind === 0x3a) { // + or : raw argument
        const lf = this.buf.indexOf(0x0a, pos);
        if (lf < 0) return { need: true };
        if (lf === pos || this.buf[lf - 1] !== 0x0d) return { error: 'missing CRLF' };
        args.push(Buffer.from(this.buf.subarray(pos + 1, lf - 1)));
        pos = lf + 1;
        continue;
      }
      return { error: 'expected bulk string' };
    }
    this.buf = this.buf.subarray(pos);
    return { consumed: pos, frame: args };
  }
  tryInline() {
    const buf = this.buf;
    const lf = buf.indexOf(0x0a);
    if (lf < 0) {
      if (buf.length > MAX_INLINE) return { error: 'inline command too long' };
      return { need: true };
    }
    const end = lf > 0 && buf[lf - 1] === 0x0d ? lf - 1 : lf;
    if (end > MAX_INLINE) return { error: 'inline command too long' };
    const line = buf.toString('latin1', 0, end);
    const args = splitInline(line);
    this.buf = buf.subarray(lf + 1);
    if (args === null) return { error: 'unbalanced quotes in inline command' };
    if (args.length === 0) return { consumed: lf + 1, frame: null };
    return { consumed: lf + 1, frame: args };
  }
}

// ---------------------------------------------------------------------------
// Command metadata driving arity checks, COMMAND and COMMAND DOCS.
const META = [];
const META_BY = new Map();
function def(name, min, max, o = {}) {
  const m = {
    name, min, max,
    flags: o.flags || [],
    first: o.first ?? 0,
    last: o.last ?? 0,
    step: o.step ?? ((o.first ?? 0) ? 1 : 0),
    group: o.group || 'generic',
    since: o.since || '1.0.0',
    summary: o.summary || '',
    complexity: o.complexity || 'O(1)',
  };
  META.push(m);
  META_BY.set(name, m);
  return m;
}
const F = (group, flags) => ({ group, flags });
def('ping', 1, 2, { ...F('connection', ['fast']), summary: 'Ping the server.' });
def('echo', 2, 2, { ...F('connection', ['fast']), summary: 'Echo input.' });
def('auth', 2, 3, { ...F('connection', ['fast', 'no_monitor']), summary: 'Authenticate.' });
def('select', 2, 2, { ...F('connection', ['fast']), summary: 'Select a database.' });
def('quit', 1, 1, { ...F('connection', ['fast']), summary: 'Close the connection.' });
def('hello', 1, -1, { ...F('connection', ['fast', 'no_monitor']), summary: 'Handshake with the server.' });
def('reset', 1, 1, { ...F('connection', ['fast']), summary: 'Reset the connection.' });
def('client', 2, -1, { ...F('connection', ['admin', 'no_monitor']), summary: 'Manage client connections.' });
def('info', 1, 2, { ...F('server', ['loading', 'random', 'fast']), summary: 'Server information.' });
def('config', 2, -1, { ...F('server', ['admin', 'no_monitor']), summary: 'Server configuration.', since: '2.0.0' });
def('command', 1, -1, { ...F('server', ['loading', 'random', 'fast', 'no_monitor']), summary: 'Server command introspection.', since: '2.8.13' });
def('type', 2, 2, { ...F('generic', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Current key type.', since: '1.0.0' });
def('exists', 2, -1, { ...F('generic', ['readonly', 'fast', 'keyaccess']), first: 1, last: -1, summary: 'Check key existence.' });
def('touch', 2, -1, { ...F('generic', ['fast', 'keyaccess']), first: 1, last: -1, summary: 'Mark keys as recently used.' });
def('ttl', 2, 2, { ...F('generic', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Remaining time to live.' });
def('pttl', 2, 2, { ...F('generic', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Remaining time to live in ms.' });
def('get', 2, 2, { ...F('string', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Get a string value.' });
def('getdel', 2, 2, { ...F('string', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Get and delete.', since: '6.2.0' });
def('getex', 2, -1, { ...F('string', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Get and set expiry.', since: '6.2.0' });
def('mget', 2, -1, { ...F('string', ['readonly', 'fast', 'keyaccess']), first: 1, last: -1, summary: 'Get multiple strings.' });
def('strlen', 2, 2, { ...F('string', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'String length.' });
def('getrange', 4, 4, { ...F('string', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Substring of a string.' });
def('set', 3, -1, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: 1, summary: 'Set a string value.' });
def('setnx', 3, 3, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set if not exists.' });
def('setex', 4, 4, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: 1, summary: 'Set with expiry in seconds.' });
def('psetex', 4, 4, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: 1, summary: 'Set with expiry in ms.' });
def('mset', 3, -1, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: -1, summary: 'Set multiple strings.' });
def('msetnx', 3, -1, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: -1, summary: 'Set multiple if none exist.' });
def('setrange', 4, 4, { ...F('string', ['write', 'denyoom', 'keyaccess']), first: 1, last: 1, summary: 'Overwrite part of a string.' });
def('append', 3, 3, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Append to a string.' });
def('incr', 2, 2, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Increment an integer.' });
def('incrby', 3, 3, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Increment by an integer.' });
def('decr', 2, 2, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Decrement an integer.' });
def('decrby', 3, 3, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Decrement by an integer.' });
def('incrbyfloat', 3, 3, { ...F('string', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Increment by a float.' });
def('llen', 2, 2, { ...F('list', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'List length.' });
def('lindex', 3, 3, { ...F('list', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'List element by index.' });
def('lrange', 4, 4, { ...F('list', ['readonly', 'keyaccess']), first: 1, last: 1, summary: 'List range.', complexity: 'O(S+N)' });
def('lpush', 3, -1, { ...F('list', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Push to list head.' });
def('rpush', 3, -1, { ...F('list', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Push to list tail.' });
def('lpushx', 3, -1, { ...F('list', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Push if list exists.' });
def('rpushx', 3, -1, { ...F('list', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Push if list exists.' });
def('lpop', 2, 3, { ...F('list', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Pop from list head.' });
def('rpop', 2, 3, { ...F('list', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Pop from list tail.' });
def('lset', 4, 4, { ...F('list', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set list element.' });
def('ltrim', 4, 4, { ...F('list', ['write', 'keyaccess']), first: 1, last: 1, summary: 'Trim a list.', complexity: 'O(N)' });
def('lrem', 4, 4, { ...F('list', ['write', 'keyaccess']), first: 1, last: 1, summary: 'Remove list elements.' });
def('linsert', 5, 5, { ...F('list', ['write', 'denyoom', 'keyaccess']), first: 1, last: 1, summary: 'Insert relative to a pivot.' });
def('hget', 3, 3, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field value.' });
def('hmget', 3, -1, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field values.' });
def('hgetall', 2, 2, { ...F('hash', ['readonly', 'keyaccess']), first: 1, last: 1, summary: 'All hash fields.', complexity: 'O(N)' });
def('hkeys', 2, 2, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field names.', complexity: 'O(N)' });
def('hvals', 2, 2, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field values.', complexity: 'O(N)' });
def('hlen', 2, 2, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash length.' });
def('hexists', 3, 3, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field exists.' });
def('hstrlen', 3, 3, { ...F('hash', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Hash field length.' });
def('hset', 4, -1, { ...F('hash', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set hash fields.' });
def('hdel', 3, -1, { ...F('hash', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Delete hash fields.' });
def('hincrby', 4, 4, { ...F('hash', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Increment hash integer field.' });
def('hincrbyfloat', 4, 4, { ...F('hash', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Increment hash float field.' });
def('sadd', 3, -1, { ...F('set', ['write', 'denyoom', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Add set members.' });
def('srem', 3, -1, { ...F('set', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Remove set members.' });
def('sismember', 3, 3, { ...F('set', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set member check.' });
def('smembers', 2, 2, { ...F('set', ['readonly', 'keyaccess']), first: 1, last: 1, summary: 'Set members.', complexity: 'O(N)' });
def('scard', 2, 2, { ...F('set', ['readonly', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set cardinality.' });
def('smove', 4, 4, { ...F('set', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Move a set member.' });
def('spop', 2, 3, { ...F('set', ['write', 'random', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Pop random set members.' });
def('srandmember', 2, 3, { ...F('set', ['readonly', 'random', 'keyaccess']), first: 1, last: 1, summary: 'Random set members.', complexity: 'O(N)' });
def('sinter', 2, -1, { ...F('set', ['readonly', 'keyaccess']), first: 1, last: -1, summary: 'Set intersection.', complexity: 'O(N*M)' });
def('sunion', 2, -1, { ...F('set', ['readonly', 'keyaccess']), first: 1, last: -1, summary: 'Set union.', complexity: 'O(N)' });
def('sdiff', 2, -1, { ...F('set', ['readonly', 'keyaccess']), first: 1, last: -1, summary: 'Set difference.', complexity: 'O(N)' });
def('del', 2, -1, { ...F('generic', ['write', 'keyaccess']), first: 1, last: -1, summary: 'Delete keys.', complexity: 'O(N)' });
def('unlink', 2, -1, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: -1, summary: 'Delete keys asynchronously.', complexity: 'O(N)' });
def('rename', 3, 3, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Rename a key.' });
def('renamenx', 3, 3, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Rename if target absent.' });
def('copy', 3, -1, { ...F('generic', ['write', 'keyaccess']), first: 1, last: 1, summary: 'Copy a key.', since: '6.2.0' });
def('move', 3, 3, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Move a key to another database.' });
def('expire', 3, 4, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set key expiry (no-op here).' });
def('pexpire', 3, 4, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set key expiry in ms (no-op here).' });
def('expireat', 3, 4, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set key expiry time (no-op here).' });
def('pexpireat', 3, 4, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Set key expiry time in ms (no-op here).' });
def('persist', 2, 2, { ...F('generic', ['write', 'fast', 'keyaccess']), first: 1, last: 1, summary: 'Remove key expiry.' });
def('keys', 2, 2, { ...F('generic', ['readonly', 'keyspace', 'blocking']), first: 0, last: 0, step: 0, summary: 'All matching keys.', complexity: 'O(N)' });
def('scan', 2, -1, { ...F('generic', ['readonly', 'random', 'keyspace', 'blocking']), first: 0, last: 0, step: 0, summary: 'Incremental key scan.', complexity: 'O(N)' });
def('dbsize', 1, 1, { ...F('generic', ['readonly', 'fast', 'keyaccess']), first: 0, last: 0, step: 0, summary: 'Database size.' });
def('randomkey', 1, 1, { ...F('generic', ['readonly', 'random', 'fast', 'keyaccess']), first: 0, last: 0, step: 0, summary: 'Random key.' });
def('flushdb', 1, 2, { ...F('server', ['write', 'fast', 'no_monitor']), summary: 'Flush current database (session only).' });
def('flushall', 1, 2, { ...F('server', ['write', 'fast', 'no_monitor']), summary: 'Flush all databases (session only).' });
def('multi', 1, 1, { ...F('transaction', ['fast', 'no_monitor']), summary: 'Start a transaction.' });
def('exec', 1, 1, { ...F('transaction', ['write', 'fast', 'no_monitor']), summary: 'Execute a transaction.' });
def('discard', 1, 1, { ...F('transaction', ['fast', 'no_monitor']), summary: 'Discard a transaction.' });
def('watch', 2, -1, { ...F('transaction', ['fast', 'no_monitor', 'keyaccess']), first: 1, last: -1, summary: 'Watch keys (no-op here).' });
def('unwatch', 1, 1, { ...F('transaction', ['fast', 'no_monitor']), summary: 'Unwatch keys.' });
def('acl', 2, -1, { ...F('connection', ['admin', 'no_monitor']), summary: 'ACL introspection.', since: '6.0.0' });
def('slowlog', 2, -1, { ...F('server', ['admin', 'no_monitor']), summary: 'Slow log introspection.' });
def('memory', 2, -1, { ...F('server', ['admin', 'no_monitor']), summary: 'Memory introspection.', since: '4.0.0' });
def('cluster', 2, -1, { ...F('cluster', ['admin', 'no_monitor']), summary: 'Cluster introspection.' });
def('readonly', 1, 1, { ...F('connection', ['fast', 'no_monitor']), summary: 'Enable cluster read-only mode.' });
def('readwrite', 1, 1, { ...F('connection', ['fast', 'no_monitor']), summary: 'Disable cluster read-only mode.' });
def('save', 1, 1, { ...F('server', ['admin', 'no_monitor']), summary: 'Synchronous snapshot (fake).' });
def('bgsave', 1, 2, { ...F('server', ['admin', 'no_monitor']), summary: 'Background snapshot (fake).' });
def('lastsave', 1, 1, { ...F('server', ['admin', 'no_monitor', 'fast']), summary: 'Last snapshot time (fake).' });
def('debug', 2, -1, { ...F('server', ['admin', 'no_monitor']), summary: 'Debug commands.' });
def('eval', 3, -1, { ...F('scripting', ['write', 'noslow', 'no_monitor']), first: 3, last: 3, summary: 'Evaluate a script (always null here).' });
def('evalsha', 3, -1, { ...F('scripting', ['write', 'noslow', 'no_monitor']), first: 3, last: 3, summary: 'Evaluate a cached script (never cached here).' });
def('slaveof', 3, 3, { ...F('server', ['admin', 'dangerous', 'no_monitor']), summary: 'Replication target (logged, never contacted).' });
def('replicaof', 2, 3, { ...F('server', ['admin', 'dangerous', 'no_monitor']), summary: 'Replication target (logged, never contacted).' });
def('sync', 1, 1, { ...F('server', ['dangerous', 'no_monitor']), summary: 'Replication sync (stalls here).' });
def('psync', 3, 3, { ...F('server', ['dangerous', 'no_monitor']), summary: 'Partial resync (stalls here).' });
def('monitor', 1, 1, { ...F('server', ['admin', 'dangerous', 'no_monitor']), summary: 'Stream commands (stalls here).' });
def('shutdown', 1, -1, { ...F('server', ['admin', 'dangerous', 'loading', 'no_monitor']), summary: 'Shutdown (this connection only).' });

const SUBS = {
  client: [['setinfo', 4, 4, []], ['setname', 3, 3, []], ['getname', 2, 2, []], ['id', 2, 2, []], ['list', 2, 2, []], ['info', 2, 2, []], ['help', 2, 2, []]],
  config: [['get', 3, 3, []], ['set', 4, -1, []], ['resetstat', 2, 2, []], ['rewrite', 2, 2, []], ['help', 2, 2, []]],
  command: [['count', 2, 2, []], ['info', 2, -1, []], ['docs', 2, -1, []], ['help', 2, 2, []]],
  acl: [['whoami', 2, 2, []], ['list', 2, 2, []], ['help', 2, 2, []]],
  slowlog: [['get', 2, 3, []], ['len', 2, 2, []], ['reset', 2, 2, []], ['help', 2, 2, []]],
  memory: [['usage', 3, 4, []], ['stats', 2, 2, ['loading']], ['purge', 2, 2, []], ['help', 2, 2, []]],
  cluster: [['info', 2, 2, []], ['nodes', 2, 2, []], ['slots', 2, 2, []], ['help', 2, 2, []]],
  debug: [['sleep', 3, 3, ['admin']], ['help', 2, 2, ['admin']]],
};
function descriptorNode(m) {
  const arity = m.max === -1 || m.min !== m.max ? -m.min : m.min;
  const cats = m.acl || [`@${m.group}`, m.flags.includes('write') ? '@write' : '@read', ...(m.flags.includes('fast') ? ['@fast'] : [])];
  const subs = (SUBS[m.name] || []).map(([sn, smin, smax, sflags]) => {
    const sArity = smax === -1 || smin !== smax ? -smin : smin;
    return arrNode([
      bulkNode(sn), intNode(sArity), arrNode(sflags.map((f) => bulkNode(f))),
      intNode(0), intNode(0), intNode(0), arrNode([]), arrNode([]), arrNode([]),
    ]);
  });
  return arrNode([
    bulkNode(m.name), intNode(arity),
    arrNode(m.flags.map((f) => bulkNode(f))),
    intNode(m.first), intNode(m.last), intNode(m.step),
    arrNode(cats.map((c) => bulkNode(c))), arrNode([]), arrNode(subs),
  ]);
}
function docsNode(m) {
  return mapNode([
    [bulkNode('summary'), bulkNode(m.summary)],
    [bulkNode('since'), bulkNode(m.since)],
    [bulkNode('group'), bulkNode(m.group)],
    [bulkNode('complexity'), bulkNode(m.complexity)],
  ]);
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
    const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return 6379;
}

export const redisListener = {
  name: 'redis',
  defaultPort: 6379,
  transport: 'tcp',
  port: (cfg = {}) => pickPort([cfg?.net?.ports?.redis, cfg?.redisPort, cfg?.redis?.port, cfg?.HP_REDIS_PORT, cfg?.hpRedisPort]),
  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || {};
    // ---- ctx adaptation (both documented shapes; all guarded) -------------
    let W = ctx.world || ctx.W || null;
    if (!W && ctx.seed && typeof ctx.seed.hex === 'function') W = { ...ctx.seed };
    if (!W && typeof ctx.hex === 'function') W = { hex: ctx.hex, int: ctx.int, pick: ctx.pick, chance: ctx.chance, same: ctx.same };
    if (!W) W = {};
    const seedLike = typeof W.hex === 'function' ? W : {
      hex: (n, ...k) => shaHex(n, 'redis-fallback', ...k),
      int: (max, ...k) => shaInt(max, 'redis-fallback', ...k),
      pick: (list, ...k) => list[shaInt(list.length, 'redis-fallback', ...k) % list.length],
      chance: (p, ...k) => shaInt(1000000, 'redis-fallback', ...k) < p * 1000000,
      same: (a, b) => String(a).length === String(b).length && timingSafeEqual(Buffer.from(String(a)), Buffer.from(String(b))),
    };
    const wHex = (n, ...k) => { try { return String((typeof W.hex === 'function' ? W.hex : seedLike.hex)(n, ...k)); } catch { return seedLike.hex(n, ...k); } };
    const wInt = (max, ...k) => { try { const v = (typeof W.int === 'function' ? W.int : seedLike.int)(max, ...k); return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : seedLike.int(max, ...k); } catch { return seedLike.int(max, ...k); } };
    const wPick = (list, ...k) => { try { if (typeof W.pick === 'function') return W.pick(list, ...k); } catch { /* fall through */ } return list[wInt(list.length, ...k) % list.length]; };
    const wChance = (p, ...k) => { try { if (typeof W.chance === 'function') return !!W.chance(p, ...k); } catch { /* fall through */ } return wInt(1000000, ...k) < p * 1000000; };
    const wSame = (a, b) => {
      const x = String(a), y = String(b);
      try { if (typeof W.same === 'function') return !!W.same(x, y); } catch { /* fall through */ }
      return x.length === y.length && timingSafeEqual(Buffer.from(x), Buffer.from(y));
    };
    const epochMs = typeof W.epoch === 'number' && Number.isFinite(W.epoch) ? W.epoch : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
    const baseDomain = String(W.base || cfg.domain || 'tarnwick.localhost').toLowerCase().replace(/:\d+$/, '');
    const wHostName = (label) => { try { if (typeof W.hostName === 'function') return String(W.hostName(label)); } catch { /* fall through */ } return label === 'www' ? baseDomain : `${label}.${baseDomain}`; };
    const wDaysAgo = (days, ...k) => {
      try { if (typeof W.daysAgo === 'function') return String(W.daysAgo(days, ...k)); } catch { /* fall through */ }
      return new Date(epochMs - days * 86400e3 - wInt(86400, 'time', ...k) * 1000).toISOString().replace('.000', '');
    };
    const wDate = (daysBack, ...k) => {
      try { if (typeof W.date === 'function') return String(W.date(daysBack, ...k)); } catch { /* fall through */ }
      return new Date(epochMs - wInt(Math.max(1, Math.floor(daysBack * 86400)), 'date', ...k) * 1000).toISOString().replace('.000', '');
    };
    const wSystem = (...k) => {
      try { if (typeof W.system === 'function') return String(W.system(...k)); } catch { /* fall through */ }
      return `${wPick(['sync', 'gateway', 'worker', 'export', 'loader'], 'redis-sys', ...k)}-${wPick(['gateway', 'worker', 'bridge', 'relay', 'batch'], 'redis-part', ...k)}`;
    };
    const wSealId = (n, ...k) => {
      try { if (typeof W.sealId === 'function') return String(W.sealId(n, ...k)); } catch { /* fall through */ }
      return wHex(40, 'redis-seal', ...k);
    };
    const wBank = (last4) => {
      try { if (typeof W.bank === 'function') return String(W.bank(last4)); } catch { /* fall through */ }
      return `**** **** **** ${last4}`;
    };
    function personFor(db, i) {
      const n = wInt(9000, 'redis', 'person-n', db, i);
      let p = null;
      try { if (typeof W.person === 'function') p = W.person(n); } catch { p = null; }
      if (!p) { try { if (typeof W.one === 'function') p = W.one('redis', 'person', db, i); } catch { p = null; } }
      const login = p && p.login ? String(p.login) : `user${n}`;
      const name = p && p.name ? String(p.name) : `User ${n}`;
      const email = p && p.email ? String(p.email) : `${login}@${baseDomain}`;
      const team = p && p.team ? String(p.team) : wPick(['operations', 'platform', 'support', 'finance'], 'redis', 'team', db, i);
      return { name, login, email, team };
    }

    const emitFn = (ev) => {
      try {
        const cands = [ctx.emit, ctx.events?.emit, ctx.events?.record, ctx.telemetry?.record, ctx.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(ctx.events)) ctx.events.push(ev);
        else if (Array.isArray(ctx.captures) && ev.kind === undefined) ctx.captures.push(ev);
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
    let censor = ctx.censor || ctx.world?.censor || null;
    if (typeof censor === 'function') censor = { text: censor };
    if (!censor || typeof censor.text !== 'function') {
      try { censor = (typeof W.hex === 'function' && typeof W.isToken === 'function') ? makeCensor(W) : censor; } catch { censor = null; }
    }
    const censorText = (s, max = 128) => {
      let out;
      try { out = censor && typeof censor.text === 'function' ? String(censor.text(String(s))) : String(s); } catch { out = passMark(String(s)); }
      return cleanCtrl(out).slice(0, max);
    };
    const passMark = (v) => {
      const s = String(v);
      try { if (censor && typeof censor.mark === 'function') return String(censor.mark(s)); } catch { /* fall through */ }
      try { if (typeof W.hex === 'function') return `[hidden:${W.hex(10, 'censor', s)}]`; } catch { /* fall through */ }
      return `[hidden:${sha256hex(s).slice(0, 10)}]`;
    };
    const clientKeyFn = (typeof ctx.clientKey === 'function' ? ctx.clientKey : (typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKey));
    const plainIpFn = (typeof ctx.plainIp === 'function' ? ctx.plainIp : (typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp));
    const sidForFn = typeof ctx.sidFor === 'function' ? ctx.sidFor : (typeof ctx.tarpit?.sidFor === 'function' ? ctx.tarpit.sidFor : null);
    const allowFn = (ip) => {
      try {
        if (typeof ctx.allow === 'function') return !!ctx.allow(ip);
        if (typeof ctx.tarpit?.allow === 'function') return !!ctx.tarpit.allow(ip);
        if (cfg.allow && typeof cfg.allow.has === 'function') return !!cfg.allow.has(ip);
        if (Array.isArray(cfg.allow)) return cfg.allow.includes(ip);
        if (cfg.allow instanceof Set) return cfg.allow.has(ip);
      } catch { /* ignore */ }
      return false;
    };
    const tarpitDelayFn = typeof ctx.tarpit?.delay === 'function' ? ctx.tarpit.delay
      : typeof ctx.tarpit === 'function' ? ctx.tarpit
      : typeof ctx.delay === 'function' ? ctx.delay : null;
    const tarpitAllowanceFn = typeof ctx.tarpit?.allowance === 'function' ? ctx.tarpit.allowance : null;
    const registerFn = (p) => {
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* ignore */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p); } catch { /* ignore */ }
    };

    const delayMsCfg = pickNum([cfg.delayMs, ctx.delayMs], 250);
    const delayFactor = delayMsCfg === 0 ? 0 : Math.min(4, Math.max(0.25, delayMsCfg / 250));
    const scaled = (ms) => (delayMsCfg === 0 ? 0 : Math.round(ms * delayFactor));
    const idleMsCfg = pickNum([cfg.redisIdleMs, cfg.HP_REDIS_IDLE_MS, cfg.net?.idleMs, cfg.idleMs, ctx.idleMs], 120000);
    const stallMsCfg = pickNum([cfg.redisStallMs, cfg.HP_REDIS_STALL_MS, cfg.net?.stallMs, cfg.stallMs, ctx.stallMs], 30000);
    const maxBulkCfg = Math.min(1048576, Math.max(1024, Math.trunc(pickNum([cfg.redisMaxBulkBytes, cfg.maxBulkBytes, cfg.HP_REDIS_MAX_BULK_BYTES, cfg.redis?.maxBulkBytes], 65536))));
    const rateCfg = pickNum([cfg.rate], 25) || 25;
    const burstCfg = Math.max(1, pickNum([cfg.burst], 80) || 80);
    const maxActiveCfg = Math.max(1, Math.trunc(pickNum([cfg.maxActive], 300) || 300));
    const drainMsCfg = pickNum([cfg.net?.drainMs, cfg.drainMs, ctx.drainMs], 5000);
    const portWant = pickPort([ctx.port, ctx.listenPort, cfg.net?.ports?.redis, cfg.redisPort, cfg.redis?.port, cfg.HP_REDIS_PORT, cfg.hpRedisPort, ctx.defaultPort]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    // ---- persona -----------------------------------------------------------
    const PERSONA = {
      version: wPick(['7.2.4', '7.2.3', '7.0.15'], 'redis', 'version'),
      gcc: wPick(['12.2.0', '11.4.0', '13.2.0'], 'redis', 'gcc'),
      os: `Linux ${wPick(['4.15.0-20-generic', '5.4.0-42-generic', '5.15.0-91-generic', '6.1.0-18-amd64', '4.19.0-16-amd64'], 'kernel-persona')} x86_64`,
      buildId: wHex(16, 'redis', 'build-id'),
      pid: 1000 + wInt(60000, 'redis', 'pid'),
      replid: wHex(40, 'redis', 'replid'),
      lruClock: (Math.floor(epochMs / 1000) + wInt(100000, 'redis', 'lru')) % 1000000,
      frag: 1 + wInt(60, 'redis', 'frag') / 100,
      replOffsetBase: wInt(100000, 'redis', 'repl-offset'),
    };
    const defaultPass = String(wPick(WEAK, 'redis', 'default-pass'));
    const appUser = `${wPick(['app', 'svc', 'worker', 'sync'], 'redis', 'app-user')}${1 + wInt(3, 'redis', 'app-user-n')}`;
    const appPass = String(wPick(WEAK, 'redis', 'app-pass'));
    const personaBind = wPick(['0.0.0.0', '127.0.0.1 -::1'], 'redis', 'bind');
    const personaDir = wPick(['/var/lib/redis', '/data', '/var/lib/redis/data'], 'redis', 'dir');

    // ---- fake dataset (immutable base; per-session overlay copies) -------
    function entryBytes(entry) {
      if (!entry) return 0;
      if (entry.type === 'string') return entry.v.length;
      if (entry.type === 'hash') { let n = 0; for (const [k, v] of entry.v) n += Buffer.byteLength(k, 'latin1') + v.length; return n; }
      if (entry.type === 'list') { let n = 0; for (const v of entry.v) n += v.length; return n; }
      if (entry.type === 'set') { let n = 0; for (const m of entry.v) n += Buffer.byteLength(m, 'latin1'); return n; }
      return 0;
    }
    function cloneEntry(entry) {
      if (!entry) return null;
      if (entry.type === 'string') return { type: 'string', v: Buffer.from(entry.v) };
      if (entry.type === 'hash') { const m = new Map(); for (const [k, v] of entry.v) m.set(k, Buffer.from(v)); return { type: 'hash', v: m }; }
      if (entry.type === 'list') return { type: 'list', v: entry.v.map((x) => Buffer.from(x)) };
      if (entry.type === 'set') return { type: 'set', v: new Set(entry.v) };
      return { type: entry.type, v: entry.v };
    }
    const orderHash = (db, key, extra = '') => wHex(16, 'redis-order', db, key, extra);
    function sortByOrder(db, keys, keyOf = (k) => k) {
      return [...keys].sort((a, b) => {
        const ha = orderHash(db, keyOf(a)), hb = orderHash(db, keyOf(b));
        return ha < hb ? -1 : ha > hb ? 1 : (String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0);
      });
    }
    function buildDataset() {
      const dbs = Array.from({ length: 16 }, () => new Map());
      const sizes = [48 + wInt(49, 'redis', 'db0-size'), 8 + wInt(17, 'redis', 'db1-size'), wInt(13, 'redis', 'db2-size')];
      const loginWords = ['job', 'task', 'sync', 'export', 'audit', 'build', 'deploy', 'billing'];
      sizes.forEach((size, db) => {
        let sc = 0, hc = 0, lc = 0, tc = 0;
        for (let i = 0; i < size; i++) {
          const roll = wInt(100, 'redis', `db${db}`, i, 'type');
          const type = roll < 60 ? 'string' : roll < 75 ? 'hash' : roll < 90 ? 'list' : 'set';
          let key = null, entry = null;
          if (type === 'string') {
            const t = sc++;
            const tmpl = t % 6;
            if (tmpl === 0) {
              const p = personFor(db, i);
              key = `session:${p.login}:${wHex(8, 'redis', `db${db}`, i, 'seal')}`;
              entry = { type, v: B(JSON.stringify({ uid: wInt(100000, 'redis', 'uid', db, i), name: p.name, email: p.email, team: p.team })) };
            } else if (tmpl === 1) {
              const p = personFor(db, i);
              key = `cache:user:${wInt(100000, 'redis', 'cache-n', db, i)}`;
              entry = { type, v: B(JSON.stringify({ id: wInt(1000000, 'redis', 'cache-id', db, i), name: p.name, plan: wPick(['basic', 'pro', 'team'], 'redis', 'plan', db, i), active: wChance(0.8, 'redis', 'active', db, i) })) };
            } else if (tmpl === 2) {
              const sku = wHex(6, 'redis', 'sku', db, i).toUpperCase();
              key = `product:${sku}`;
              entry = { type, v: B(JSON.stringify({ sku, name: wPick(['crate', 'pallet', 'sensor', 'gateway', 'label'], 'redis', 'product', db, i), price: (wInt(100000, 'redis', 'price', db, i) / 100).toFixed(2), card: wBank(String(wInt(10000, 'redis', 'last4', db, i)).padStart(4, '0')) })) };
            } else if (tmpl === 3) {
              const featurePool = ['beta-ui', 'audit-log', 'sso', 'exports', 'billing'];
              const featureCycle = Math.floor(t / featurePool.length);
              const fname = `${featurePool[t % featurePool.length]}${featureCycle ? `-${featureCycle}` : ''}`;
              key = `config:feature:${fname}`;
              entry = { type, v: B(wChance(0.5, 'redis', 'feature-on', db, i) ? 'on' : 'off') };
            } else if (tmpl === 4) {
              key = `counter:${wSystem('redis', `db${db}`, i)}:hits`;
              entry = { type, v: B(String(wInt(1000000, 'redis', 'counter', db, i))) };
            } else {
              key = t < 6 ? 'deploy:notes' : `deploy:notes:${Math.floor(t / 6)}`;
              entry = { type, v: B(`Maintenance notes: mail schedule lives at ${wHostName('mail')}; database ${wHostName('db')}; see the team board.`) };
            }
          } else if (type === 'hash') {
            const t = hc++;
            if (t === 0) {
              key = 'config:services';
              const m = new Map();
              const labels = ['www', 'mail', 'db', 'api', 'sso', 'store', 'metrics', 'git'];
              const ports = ['443', '25', '5432', '8443', '389', '9000', '9091', '22'];
              labels.forEach((lab, j) => m.set(lab, B(ports[(j + wInt(8, 'redis', 'svc-rot', db)) % ports.length])));
              entry = { type, v: m };
            } else {
              const p = personFor(db, i);
              key = `user:${p.login}`;
              const m = new Map();
              m.set('name', B(p.name));
              m.set('email', B(p.email));
              m.set('team', B(p.team));
              m.set('status', B(wPick(['active', 'active', 'suspended'], 'redis', 'status', db, i)));
              m.set('created_at', B(wDaysAgo(30 + wInt(700, 'redis', 'created', db, i), 'redis', 'created', db, i)));
              m.set('last_seen', B(wDate(45, 'redis', 'seen', db, i)));
              entry = { type, v: m };
            }
          } else if (type === 'list') {
            const t = lc++;
            const count = 3 + wInt(6, 'redis', 'list-n', db, i);
            const items = [];
            for (let j = 0; j < count; j++) {
              items.push(B(JSON.stringify({ id: wSealId(j, 'redis', 'item', db, i, j), job: wPick(loginWords, 'redis', 'job', db, i, j), at: wDate(90, 'redis', 'item-date', db, i, j) })));
            }
            if (t % 3 === 2) {
              key = `audit:${wDaysAgo(120, 'redis', 'audit-month', db, i).slice(0, 7)}`;
              entry = { type, v: items.map((x, j) => B(JSON.stringify({ id: wSealId(j, 'redis', 'audit', db, i, j), event: wPick(['login', 'export', 'deploy', 'rotate'], 'redis', 'audit-ev', db, i, j), at: wDate(120, 'redis', 'audit-date', db, i, j) }))) };
            } else {
              key = `queue:${wSystem('redis', `db${db}`, i, 'q')}:jobs`;
              entry = { type, v: items };
            }
          } else {
            const t = tc++;
            const words = ['admin', 'operator', 'viewer', 'billing', 'support', 'auditor', 'deployer'];
            const tags = ['priority', 'eu', 'export', 'legacy', 'beta', 'fast'];
            const pool = t % 2 === 0 ? words : tags;
            const startAt = wInt(pool.length, 'redis', 'set-rot', db, i);
            const n = 2 + wInt(Math.max(1, pool.length - 1), 'redis', 'set-n', db, i);
            const members = new Set();
            for (let j = 0; j < n; j++) members.add(pool[(startAt + j) % pool.length]);
            key = t % 2 === 0
              ? `roles:${wPick(['operations', 'platform', 'support', 'finance'], 'redis', 'team-set', db, i)}`
              : `tags:product:${wInt(10000, 'redis', 'tag-n', db, i)}`;
            entry = { type, v: members };
          }
          let uniq = key, suffix = 2;
          while (dbs[db].has(uniq)) uniq = `${key}:${suffix++}`;
          dbs[db].set(uniq, entry);
        }
      });
      return dbs;
    }
    const BASE = buildDataset();
    let baseBytes = 0;
    for (const m of BASE) for (const [k, e] of m) baseBytes += Buffer.byteLength(k, 'latin1') + entryBytes(e);

    // ---- listener state ----------------------------------------------------
    const L = {
      startedAt: Date.now(),
      port: portWant,
      sessions: new Set(),
      perIp: new Map(),
      buckets: new Map(),
      totalConn: 0, totalReads: 0, totalWrites: 0, totalCommands: 0,
      rejected: 0, hits: 0, misses: 0, netIn: 0, netOut: 0,
      cmdCounts: new Map(), cmdFirstSeen: [],
      lastSaveSec: Math.floor(Date.now() / 1000), rdbChanges: 0,
      peakMemory: 0, replOffset: PERSONA.replOffsetBase,
      seq: 0, emptyBy: new Map(), opWindow: [],
    };
    function touchCmd(lower) {
      L.totalCommands++;
      if (!L.cmdCounts.has(lower)) L.cmdFirstSeen.push(lower);
      L.cmdCounts.set(lower, (L.cmdCounts.get(lower) || 0) + 1);
      const now = Date.now();
      L.opWindow.push(now);
      if (L.opWindow.length > 5000) L.opWindow = L.opWindow.filter((t) => now - t < 5000);
    }

    // ---- per-session helpers ------------------------------------------------
    function sessionUa(s) {
      const raw = [s.libName, s.libVer].filter(Boolean).join(' ') || s.clientName || '';
      return censorText(raw, 200);
    }
    function recordKey(s, k) {
      const name = String(k);
      s.keyCountTotal++;
      if (!s.keysSet.has(name)) {
        s.keysSet.add(name);
        if (s.keysSeen.length < 1000) s.keysSeen.push(name);
      }
    }
    function getEntry(s, db, key) {
      const ov = s.overlay.get(db);
      if (ov && ov.has(key)) return ov.get(key);
      if (s.flushed.has(db)) return null;
      return BASE[db].get(key) || null;
    }
    function effectiveKeys(s, db) {
      const out = new Set();
      if (!s.flushed.has(db)) for (const k of BASE[db].keys()) out.add(k);
      const ov = s.overlay.get(db);
      if (ov) for (const [k, v] of ov) { if (v === null) out.delete(k); else out.add(k); }
      return sortByOrder(db, out);
    }
    function overlayBytesNow(s) {
      let n = 0;
      for (const m of s.overlay.values()) for (const e of m.values()) if (e) n += entryBytes(e);
      return n;
    }
    function commitOverlay(s, db, key, entry) {
      let ov = s.overlay.get(db);
      const existed = ov && ov.has(key);
      const old = existed ? ov.get(key) : undefined;
      if (!existed && s.overlayKeyCount >= OVERLAY_MAX_KEYS) return false;
      const oldBytes = old ? entryBytes(old) : 0;
      const newBytes = entry ? entryBytes(entry) : 0;
      if (s.overlayBytes - oldBytes + newBytes > OVERLAY_MAX_BYTES) return false;
      if (!ov) { ov = new Map(); s.overlay.set(db, ov); }
      ov.set(key, entry);
      if (!existed) s.overlayKeyCount++;
      s.overlayBytes += newBytes - oldBytes;
      L.rdbChanges++;
      L.replOffset++;
      return true;
    }
    function writableClone(s, db, key, type, makeNew) {
      const cur = getEntry(s, db, key);
      if (cur) {
        if (type && cur.type !== type) return { error: errWrongType() };
        return { entry: cloneEntry(cur) };
      }
      return { entry: makeNew() };
    }
    function commitSetEntry(s, db, key, entry) {
      if (entry.type === 'set' && entry.v.size === 0) return commitOverlay(s, db, key, null);
      if (entry.type === 'hash' && entry.v.size === 0) return commitOverlay(s, db, key, null);
      if (entry.type === 'list' && entry.v.length === 0) return commitOverlay(s, db, key, null);
      return commitOverlay(s, db, key, entry);
    }
    async function pause(s, ms, label) {
      if (s && allowFn(s.ip)) return;
      if (tarpitDelayFn) {
        try {
          const r = await tarpitDelayFn(label || 'redis');
          if (typeof r === 'number') { if (r > 0) await sleep(Math.min(r, 10000)); return; }
          if (r && typeof r.then === 'function') { await r; return; }
        } catch { /* fall through to cfg delays */ }
      }
      const t = scaled(ms);
      if (t > 0) await sleep(t);
    }
    async function acquireRate(s) {
      if (allowFn(s.ip)) return;
      const key = `redis:${s.key}`;
      if (tarpitAllowanceFn) {
        for (let attempt = 0; attempt < 20; attempt++) {
          let ok = true;
          try { ok = !!tarpitAllowanceFn(key, Date.now()); } catch { return; }
          if (ok) return;
          await sleep(scaled(120));
        }
        return;
      }
      for (let attempt = 0; attempt < 20; attempt++) {
        const now = Date.now();
        let b = L.buckets.get(key);
        if (!b) {
          if (L.buckets.size >= 20000) L.buckets.delete(L.buckets.keys().next().value);
          b = { level: burstCfg, at: now };
          L.buckets.set(key, b);
        }
        b.level = Math.min(burstCfg, b.level + ((now - b.at) / 1000) * rateCfg);
        b.at = now;
        if (b.level >= 1) { b.level--; return; }
        const need = ((1 - b.level) / rateCfg) * 1000;
        await sleep(Math.min(scaled(need) || (delayMsCfg === 0 ? 0 : need), 5000));
        if (delayMsCfg === 0) return;
      }
    }
    function seededIndex(max, s, tag) {
      if (max <= 0) return -1;
      const c = s.randCounter++;
      return wInt(max, 'redis', 'rand', s.sid, c, tag);
    }
    function seededSample(arr, s, tag, n) {
      const copy = [...arr];
      const out = [];
      while (out.length < n && copy.length) {
        const idx = seededIndex(copy.length, s, tag);
        out.push(copy.splice(idx, 1)[0]);
      }
      return out;
    }
    function baseEvent(s, kind) {
      return {
        ts: Date.now(), rid: randomUUID(), sid: s.sid, ip: s.key,
        ua: sessionUa(s), method: 'REDIS', host: null, path: '/redis',
        status: 200, bytes: 0, proto: 'redis', kind,
      };
    }
    function emitCapture(s, rid, cmd, args, redactIdx) {
      const redact = redactIdx || new Set();
      const redacted = (args || []).slice(0, 16).map((a, idx) => {
        const raw = Buffer.isBuffer(a) ? str(a) : String(a);
        return redact.has(idx) ? passMark(raw) : censorText(raw, 512);
      });
      captureFn({
        ts: Date.now(), rid, sid: s.sid, ip: s.key, port: s.remotePort,
        conn: s.connId, proto: 'redis', cmd, args: redacted,
        bytesIn: s.bytesIn, ms: Date.now() - s.startedAt,
      });
    }

    // ---- AUTH ----------------------------------------------------------------
    async function attemptAuth(s, user, pass, captureArgs, redactIdx) {
      s.authAttempts++;
      const attempts = s.authAttempts;
      let ok = false, issuer = null;
      if (user === 'default' && wSame(pass, defaultPass)) ok = true;
      else if (user === appUser && wSame(pass, appPass)) ok = true;
      else if (user === 'default' || user === appUser) {
        try {
          if (typeof W.checkCred === 'function') {
            for (const label of ['db', 'redis']) {
              let got = null;
              try { got = W.checkCred(label, pass, Date.now()); } catch { got = null; }
              if (got) { issuer = String(got); ok = true; break; }
            }
          }
        } catch { /* deny */ }
      }
      const ev = {
        ...baseEvent(s, 'auth'),
        path: '/redis/auth', status: ok ? 200 : 401,
        user: censorText(user, 64), passMark: passMark(pass), credMark: passMark(pass),
        ok, auth: ok, result: ok ? 'ok' : 'fail', action: 'password',
        cmd: 'auth', attempts,
        ...(issuer ? { issuer } : {}),
      };
      const rid = ev.rid;
      emitFn(ev);
      emitCapture(s, rid, 'auth', captureArgs, redactIdx);
      if (ok) {
        s.authed = true;
        s.authUser = user;
        s.authOkCount++;
        s.consecAuthFail = 0;
        await pause(s, 100 + Math.random() * 300, 'auth-ok');
      } else {
        s.errors.wrongpass++;
        s.consecAuthFail++;
        const base = 800 + Math.random() * 1200;
        const esc = Math.min(5000, base + (s.consecAuthFail - 1) * 600);
        await pause(s, esc, 'auth-fail');
      }
      return { ok, issuer };
    }

    // ---- dangerous commands --------------------------------------------------
    function armStall(s) {
      s.stalled = true;
      if (s.stallTimer) clearTimeout(s.stallTimer);
      if (stallMsCfg > 0) {
        s.stallTimer = setTimeout(() => { try { s.socket.destroy(); } catch { /* ignore */ } }, stallMsCfg);
        if (s.stallTimer.unref) s.stallTimer.unref();
      }
    }
    function emitDangerous(s, lower, args, target, redactIdx) {
      const ev = {
        ...baseEvent(s, 'dangerous'),
        path: `/redis/${lower}`, status: 200, cmd: lower,
        action: 'dangerous', result: 'dangerous', target,
        auth: s.authed,
      };
      emitFn(ev);
      emitCapture(s, ev.rid, lower, args, redactIdx);
      s.dangerousList.push(lower);
      return ev;
    }
    async function dangerousIntercept(s, name, args, lower) {
      if (name === 'FLUSHDB' || name === 'FLUSHALL') {
        emitDangerous(s, lower, args, { param: args[1] ? censorText(str(args[1]), 128) : '' });
        return null;
      }
      if (name === 'CONFIG') {
        const sub = args[1] ? str(args[1]).toUpperCase() : '';
        if (sub === 'SET') {
          const redact = new Set();
          let target = null;
          for (let i = 2; i + 1 < args.length; i += 2) {
            const k = str(args[i]).toLowerCase();
            if (['dir', 'dbfilename', 'requirepass'].includes(k)) {
              if (k === 'requirepass') redact.add(i + 1);
              if (!target) target = { param: k, valueMark: k === 'requirepass' ? passMark(str(args[i + 1])) : censorText(str(args[i + 1]), 128) };
            }
          }
          if (target) emitDangerous(s, lower, args, target, redact);
        }
        return null;
      }
      if (name === 'SLAVEOF' || name === 'REPLICAOF') {
        const isNoOne = name === 'REPLICAOF' && args.length === 3 && str(args[1]).toUpperCase() === 'NO' && str(args[2]).toUpperCase() === 'ONE';
        if (!isNoOne && args.length !== 3) return { reply: errArity(lower) };
        let host = '', port = null;
        if (isNoOne) { host = ''; port = null; }
        else {
          host = censorText(str(args[1]), 128);
          const pn = parseIntNum(args[2]);
          port = pn !== null && pn >= 0 && pn <= 65535 ? pn : null;
        }
        emitDangerous(s, lower, args, isNoOne ? { param: 'NO ONE' } : { host, port });
        armStall(s);
        return { reply: okNode() };
      }
      if (name === 'SYNC' || name === 'PSYNC') {
        const need = name === 'SYNC' ? 1 : 3;
        if (args.length !== need && !(name === 'PSYNC' && args.length === 3)) {
          if (args.length !== need) return { reply: errArity(lower) };
        }
        emitDangerous(s, lower, args, { param: args[1] ? censorText(str(args[1]), 128) : '' });
        armStall(s);
        return { reply: null };
      }
      if (name === 'MONITOR') {
        emitDangerous(s, lower, args, {});
        armStall(s);
        return { reply: okNode() };
      }
      if (name === 'SHUTDOWN') {
        emitDangerous(s, lower, args, { param: args[1] ? censorText(str(args[1]), 128) : '' });
        const t = setTimeout(() => { try { s.socket.destroy(); } catch { /* ignore */ } }, 200);
        if (t.unref) t.unref();
        return { reply: null };
      }
      if (name === 'SAVE') {
        emitDangerous(s, lower, args, {});
        await pause(s, 2000 + Math.random() * 2000, 'save');
        L.lastSaveSec = Math.floor(Date.now() / 1000);
        L.rdbChanges = 0;
        return { reply: okNode() };
      }
      if (name === 'BGSAVE') {
        emitDangerous(s, lower, args, { param: args[1] ? censorText(str(args[1]), 128) : '' });
        L.lastSaveSec = Math.floor(Date.now() / 1000);
        L.rdbChanges = 0;
        return { reply: simpleNode('Background saving started') };
      }
      if (name === 'LASTSAVE') {
        emitDangerous(s, lower, args, {});
        return { reply: intNode(L.lastSaveSec) };
      }
      if (name === 'DEBUG') {
        const sub = args[1] ? str(args[1]).toUpperCase() : '';
        if (sub === 'SLEEP') {
          const sec = args[2] ? parseIntNum(args[2]) : null;
          emitDangerous(s, lower, args, { param: 'SLEEP', value: sec === null ? censorText(str(args[2] || ''), 128) : sec });
          if (sec === null || args.length !== 3) return { reply: errInt() };
          const clamped = Math.max(0, Math.min(10, sec));
          if (clamped > 0) await sleep(delayMsCfg === 0 ? 0 : clamped * 1000);
          return { reply: okNode() };
        }
        emitDangerous(s, lower, args, { param: censorText(str(args[1] || ''), 128) });
        return { reply: errNode('ERR DEBUG command not supported') };
      }
      if (name === 'EVAL') {
        const len = args[1] ? args[1].length : 0;
        emitDangerous(s, lower, args, { param: 'script', len });
        return { reply: bulkNullNode() };
      }
      if (name === 'EVALSHA') {
        emitDangerous(s, lower, args, { param: args[1] ? censorText(str(args[1]), 128) : '' });
        return { reply: errNode('NOSCRIPT No matching script. Please use EVAL.') };
      }
      return null;
    }

    // ---- INFO / CONFIG ---------------------------------------------------------
    function configTable(s) {
      const m = new Map([
        ['port', String(L.port)],
        ['bind', personaBind],
        ['protected-mode', 'yes'],
        ['requirepass', defaultPass],
        ['databases', '16'],
        ['dir', personaDir],
        ['dbfilename', 'dump.rdb'],
        ['save', '3600 1 300 100 60 10000'],
        ['appendonly', 'no'],
        ['appendfilename', 'appendonly.aof'],
        ['appenddirname', 'appendonlydir'],
        ['maxmemory', '0'],
        ['maxmemory-policy', 'noeviction'],
        ['timeout', '0'],
        ['tcp-keepalive', '300'],
        ['daemonize', 'no'],
        ['supervised', 'no'],
        ['loglevel', 'notice'],
        ['hash-max-listpack-entries', '512'],
        ['hash-max-listpack-value', '64'],
        ['list-max-listpack-size', '-2'],
        ['set-max-intset-entries', '512'],
        ['zset-max-listpack-entries', '128'],
        ['cluster-enabled', 'no'],
      ]);
      if (s?.configOverrides) for (const [k, v] of s.configOverrides) if (m.has(k)) m.set(k, v);
      return m;
    }
    function buildInfo(s, section) {
      const now = Date.now();
      const upSec = Math.max(0, Math.floor((now - L.startedAt) / 1000));
      let overlayAll = 0;
      for (const sess of L.sessions) overlayAll += sess.overlayBytes || 0;
      const used = 850000 + baseBytes + overlayAll + L.sessions.size * 1024;
      L.peakMemory = Math.max(L.peakMemory, used);
      const rss = Math.round(used * PERSONA.frag);
      const peak = Math.max(L.peakMemory, rss);
      const blocked = [...L.sessions].filter((x) => x.stalled).length;
      const opsNow = L.opWindow.filter((t) => now - t < 1000).length;
      const sections = {
        server: ['# Server',
          `redis_version:${PERSONA.version}`, 'redis_git_sha1:00000000', 'redis_git_dirty:0',
          `redis_build_id:${PERSONA.buildId}`, 'redis_mode:standalone', `os:${PERSONA.os}`,
          'arch_bits:64', 'monotonic_clock:POSIX clock_gettime', 'multiplexing_api:epoll',
          `gcc_version:${PERSONA.gcc}`, `process_id:${PERSONA.pid}`, 'process_supervised:no',
          `tcp_port:${L.port}`, `server_time_usec:${now * 1000}`, `server_time_ms:${now}`,
          `uptime_in_seconds:${upSec}`, `uptime_in_days:${Math.floor(upSec / 86400)}`,
          'hz:10', 'configured_hz:10', `lru_clock:${PERSONA.lruClock}`, 'io_threads_active:0'],
        clients: ['# Clients',
          `connected_clients:${L.sessions.size}`, `blocked_clients:${blocked}`,
          'tracked_clients:0', 'clients_in_timeout_table:0',
          `total_connections_received:${L.totalConn}`, `total_reads_processed:${L.totalReads}`,
          `total_writes_processed:${L.totalWrites}`],
        memory: ['# Memory',
          `used_memory:${used}`, `used_memory_human:${humanBytes(used)}`,
          `used_memory_rss:${rss}`, `used_memory_rss_human:${humanBytes(rss)}`,
          `used_memory_peak:${peak}`, `used_memory_peak_human:${humanBytes(peak)}`,
          `mem_fragmentation_ratio:${PERSONA.frag.toFixed(2)}`,
          'mem_allocator:jemalloc-5.3.0', 'maxmemory:0', 'maxmemory_policy:noeviction'],
        persistence: ['# Persistence',
          'loading:0', 'async_loading:0', `rdb_changes_since_last_save:${L.rdbChanges}`,
          'rdb_bgsave_in_progress:0', `rdb_last_save_time:${L.lastSaveSec}`,
          'rdb_last_bgsave_status:ok', 'rdb_last_bgsave_time_sec:-1',
          'aof_enabled:0', 'aof_rewrite_in_progress:0', 'aof_last_rewrite_time_sec:-1',
          'aof_current_size:0'],
        stats: ['# Stats',
          `total_commands_processed:${L.totalCommands}`, `instantaneous_ops_per_sec:${opsNow}`,
          `total_net_input_bytes:${L.netIn}`, `total_net_output_bytes:${L.netOut}`,
          'total_net_repl_input_bytes:0', 'total_net_repl_output_bytes:0',
          `instantaneous_input_kbps:${(L.netIn / Math.max(1024, upSec * 1024)).toFixed(2)}`,
          `instantaneous_output_kbps:${(L.netOut / Math.max(1024, upSec * 1024)).toFixed(2)}`,
          `keyspace_hits:${L.hits}`, `keyspace_misses:${L.misses}`,
          'expired_keys:0', 'expired_stale_perc:0.00', 'evicted_keys:0',
          'current_eviction_exceeded_time:0', 'total_eviction_exceeded_time:0',
          `rejected_connections:${L.rejected}`, 'sync_full:0', 'sync_partial_ok:0',
          'sync_partial_err:0', 'pubsub_channels:0', 'pubsub_patterns:0',
          'pubsubsub_channels:0', 'latest_fork_usec:0'],
        replication: ['# Replication',
          'role:master', 'connected_slaves:0', 'master_failover_state:no-failover',
          `master_replid:${PERSONA.replid}`, 'master_replid2:null',
          `master_repl_offset:${L.replOffset}`, 'second_repl_offset:-1',
          'repl_backlog_active:0', 'repl_backlog_size:1048576',
          'repl_backlog_first_byte_offset:0', 'repl_backlog_histlen:0'],
        cpu: ['# CPU',
          `used_cpu_sys:${(upSec * 0.01 + L.totalCommands * 0.000001).toFixed(6)}`,
          'used_cpu_sys_children:0.000000',
          `used_cpu_user:${(upSec * 0.008 + L.totalCommands * 0.0000007).toFixed(6)}`,
          'used_cpu_user_children:0.000000'],
        keyspace: (() => {
          const lines = ['# Keyspace'];
          for (let db = 0; db < 16; db++) {
            const n = effectiveKeys(s, db).length;
            if (n) lines.push(`db${db}:keys=${n},expires=0,avg_ttl=0`);
          }
          return lines;
        })(),
        modules: ['# Modules'],
        cluster: ['# Cluster', 'cluster_state:ok', 'cluster_slots_assigned:0', 'cluster_slots_ok:0', 'cluster_slots_pfail:0', 'cluster_slots_fail:0', 'cluster_known_nodes:1', 'cluster_size:0', 'cluster_current_epoch:0', 'cluster_my_epoch:0', 'cluster_stats_messages_sent:0', 'cluster_stats_messages_received:0'],
      };
      const cmdStats = () => {
        const lines = ['# Commandstats'];
        for (const name of L.cmdFirstSeen) {
          const calls = L.cmdCounts.get(name) || 0;
          const per = (0.5 + (wInt(200, 'redis', 'cmdstat', name) / 100)).toFixed(2);
          const usec = Math.round(calls * Number(per));
          lines.push(`cmdstat_${name}:calls=${calls},usec=${usec},usec_per_call=${per}`);
        }
        return lines;
      };
      let wanted;
      if (!section || section === 'default' || section === 'all') wanted = ['server', 'clients', 'memory', 'persistence', 'stats', 'replication', 'cpu', 'keyspace', 'modules'];
      else if (section === 'default') wanted = ['server', 'clients', 'memory', 'persistence', 'stats', 'replication', 'cpu', 'keyspace', 'modules'];
      else if (section === 'commandstats') wanted = ['commandstats'];
      else if (Object.hasOwn(sections, section)) wanted = [section];
      else return '';
      const lines = [];
      for (const w of wanted) {
        const secLines = w === 'commandstats' ? cmdStats() : sections[w];
        lines.push(...secLines, '');
      }
      if (lines.length && lines.at(-1) === '') lines.pop();
      return lines.join('\r\n') + '\r\n';
    }

    // ---- command handlers ------------------------------------------------------
    const handlers = {};
    const R = (node) => ({ reply: node });
    const noteHitMiss = (s, e) => { if (e) L.hits++; else L.misses++; };

    handlers.ping = (s, args) => R(args.length > 1 ? bulkNode(args[1]) : simpleNode('PONG'));
    handlers.echo = (s, args) => R(bulkNode(args[1]));
    handlers.select = (s, args) => {
      const n = parseIntNum(args[1]);
      if (n === null) return R(errInt());
      if (n < 0 || n > 15) return R(errNode('ERR DB index is out of range'));
      s.db = n;
      return R(okNode());
    };
    handlers.quit = () => ({ reply: okNode(), closeAfter: true });
    handlers.reset = (s) => {
      s.proto = 2;
      s.authed = false;
      s.authUser = null;
      s.consecAuthFail = 0;
      s.overlay.clear();
      s.overlayKeyCount = 0;
      s.overlayBytes = 0;
      s.flushed.clear();
      s.inMulti = false;
      s.multiQueue = [];
      s.db = 0;
      return { reply: okNode(), forceProto2: true };
    };
    handlers.auth = async (s, args) => {
      let user = 'default', pass = '', redactIdx = new Set([1]);
      if (args.length === 2) { pass = str(args[1]); }
      else { user = str(args[1]); pass = str(args[2]); redactIdx = new Set([2]); }
      const { ok } = await attemptAuth(s, user, pass, args, redactIdx);
      return R(ok ? okNode() : errNode('WRONGPASS invalid username-password pair or user is disabled.'));
    };
    handlers.hello = async (s, args) => {
      let idx = 1;
      let version = s.proto;
      if (idx < args.length) {
        const t = str(args[idx]);
        if (t.toUpperCase() !== 'AUTH' && t.toUpperCase() !== 'SETNAME') {
          if (t !== '2' && t !== '3') return R(errNode('ERR Unsupported protocol version'));
          version = Number(t);
          idx++;
        }
      }
      let pendingName = null;
      let hasName = false;
      while (idx < args.length) {
        const opt = str(args[idx]);
        const up = opt.toUpperCase();
        if (up === 'AUTH') {
          const rest = [];
          let j = idx + 1;
          while (j < args.length && str(args[j]).toUpperCase() !== 'SETNAME') { rest.push(j); j++; }
          if (rest.length < 1 || rest.length > 2) return R(errNode("ERR Syntax error in HELLO option 'AUTH'"));
          let user = 'default', pass = '', pIdx = rest[0];
          if (rest.length === 1) pass = str(args[rest[0]]);
          else { user = str(args[rest[0]]); pass = str(args[rest[1]]); pIdx = rest[1]; }
          const { ok } = await attemptAuth(s, user, pass, args, new Set([pIdx]));
          if (!ok) return R(errNode('WRONGPASS invalid username-password pair or user is disabled.'));
          idx = j;
        } else if (up === 'SETNAME') {
          if (idx + 1 >= args.length) return R(errNode("ERR Syntax error in HELLO option 'SETNAME'"));
          pendingName = str(args[idx + 1]);
          hasName = true;
          idx += 2;
          if (idx < args.length) return R(errNode(`ERR Syntax error in HELLO option '${cleanOneLine(str(args[idx]))}'`));
        } else {
          return R(errNode(`ERR Syntax error in HELLO option '${cleanOneLine(opt)}'`));
        }
      }
      if (hasName) s.clientName = cleanOneLine(pendingName, 128) || null;
      s.proto = version;
      const pairs = [
        [bulkNode('server'), bulkNode('redis')],
        [bulkNode('version'), bulkNode(PERSONA.version)],
        [bulkNode('proto'), intNode(version)],
        [bulkNode('id'), intNode(s.connId)],
        [bulkNode('mode'), bulkNode('standalone')],
        [bulkNode('role'), bulkNode('master')],
        [bulkNode('modules'), version === 3 ? setNode([]) : arrNode([])],
      ];
      return R(version === 3 ? mapNode(pairs) : arrNode(pairs.flat()));
    };
    const clientHelpText = [
      'CLIENT <subcommand> [arg ...]',
      'SETNAME <name> - Set the client name',
      'GETNAME - Get the client name',
      'SETINFO <key> <value> - Set client info',
      'ID - Current connection id',
      'LIST - List connected clients',
      'INFO - Info for this client',
      'HELP - Print this help',
    ].join('\n');
    function clientLine(s) {
      const now = Date.now();
      const age = Math.max(0, Math.floor((now - s.startedAt) / 1000));
      const idle = Math.max(0, Math.floor((now - s.lastActiveAt) / 1000));
      const last = s.lastCmdRaw || 'get';
      const flags = s.stalled ? 'N' : 'N';
      const parts = [
        `id=${s.connId}`,
        `addr=${s.ip}:${s.remotePort}`,
        `laddr=${s.localAddress || hostWant}:${s.localPort || L.port}`,
        `fd=${s.connId}`,
        `name=${cleanOneLine(s.clientName || '')}`,
        `age=${age}`, `idle=${idle}`, `flags=${flags}`,
        `db=${s.db}`, 'sub=0', 'psub=0', 'ssub=0',
        `multi=${s.inMulti ? s.multiQueue.length : -1}`, 'watch=0', 'qbuf=0',
        `qbuf-free=0`, `argv-mem=${s.lastFrameBytes || 0}`,
        `total-in=${s.bytesIn}`, `total-out=${s.bytesOut}`,
        `total-in-len=0`, 'events=r',
        `cmd=${cleanOneLine(last, 64)}`,
        `user=${cleanOneLine(s.authUser || 'default', 64)}`,
        `resp=${s.proto}`,
      ];
      if (s.libName) parts.push(`lib-name=${cleanOneLine(s.libName, 128)}`);
      if (s.libVer) parts.push(`lib-ver=${cleanOneLine(s.libVer, 128)}`);
      return parts.join(' ');
    }
    handlers.client = (s, args) => {
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      const unknown = () => { s.errors.unknown++; return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'CLIENT'. Try CLIENT HELP.")); };
      if (sub === 'SETNAME') {
        if (args.length !== 3) return unknown();
        s.clientName = cleanOneLine(str(args[2]), 128) || null;
        return R(okNode());
      }
      if (sub === 'SETINFO') {
        if (args.length !== 4) return unknown();
        const k = str(args[2]).toLowerCase();
        if (k === 'lib-name') s.libName = cleanOneLine(str(args[3]), 128);
        else if (k === 'lib-ver') s.libVer = cleanOneLine(str(args[3]), 128);
        return R(okNode());
      }
      if (sub === 'GETNAME') {
        if (args.length !== 2) return unknown();
        return R(s.clientName ? bulkNode(s.clientName) : bulkNullNode());
      }
      if (sub === 'ID') {
        if (args.length !== 2) return unknown();
        return R(intNode(s.connId));
      }
      if (sub === 'LIST') {
        if (args.length !== 2) return unknown();
        return R(bulkNode([...L.sessions].map(clientLine).join('\n')));
      }
      if (sub === 'INFO') {
        if (args.length !== 2) return unknown();
        return R(bulkNode(clientLine(s)));
      }
      if (sub === 'HELP') {
        if (args.length !== 2) return unknown();
        return R(bulkNode(clientHelpText));
      }
      return unknown();
    };
    handlers.info = async (s, args) => {
      await pause(s, 200 + Math.random() * 600, 'info');
      const section = args[1] ? str(args[1]).toLowerCase() : null;
      return R(bulkNode(buildInfo(s, section)));
    };
    handlers.config = async (s, args) => {
      await pause(s, 200 + Math.random() * 600, 'config');
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      const unknownSub = () => R(errNode("ERR Unknown subcommand or wrong number of arguments for 'CONFIG'. Try CONFIG HELP."));
      if (sub === 'GET') {
        if (args.length !== 3) return R(errArity('config'));
        const pat = str(args[2]);
        const table = configTable(s);
        const pairs = [];
        for (const [k, v] of table) if (globMatch(pat, k)) { pairs.push([bulkNode(k), bulkNode(v)]); }
        return R(s.proto === 3 ? mapNode(pairs) : arrNode(pairs.flatMap(([a, b]) => [a, b])));
      }
      if (sub === 'SET') {
        if (args.length < 4 || args.length % 2 !== 0) return R(errSyntax());
        const table = configTable(s);
        const entries = [];
        for (let i = 2; i < args.length; i += 2) {
          const k = str(args[i]);
          if (!table.has(k)) return R(errNode(`ERR Unsupported CONFIG parameter: ${cleanOneLine(k)}`));
          entries.push([k, str(args[i + 1])]);
        }
        for (const [k, v] of entries) s.configOverrides.set(k, v);
        return R(okNode());
      }
      if (sub === 'RESETSTAT') {
        if (args.length !== 2) return R(errArity('config'));
        return R(okNode());
      }
      if (sub === 'REWRITE') {
        if (args.length !== 2) return R(errArity('config'));
        return R(okNode());
      }
      if (sub === 'HELP') return R(bulkNode('CONFIG <subcommand> [arg ...]\nGET <pattern>\nSET <parameter> <value>\nRESETSTAT\nREWRITE\nHELP'));
      return unknownSub();
    };
    handlers.command = async (s, args) => {
      await pause(s, 200 + Math.random() * 600, 'command');
      if (args.length === 1) {
        const descs = META.map(descriptorNode);
        if (s.proto === 3) return R(mapNode(META.map((m) => [bulkNode(m.name), descriptorNode(m)])));
        return R(arrNode(descs));
      }
      const sub = str(args[1]).toUpperCase();
      if (sub === 'COUNT') {
        if (args.length !== 2) return R(errArity('command'));
        return R(intNode(META.length));
      }
      if (sub === 'INFO') {
        if (args.length < 3) return R(errArity('command'));
        const out = args.slice(2).map((a) => {
          const m = META_BY.get(str(a).toLowerCase());
          return m ? descriptorNode(m) : bulkNullNode();
        });
        return R(arrNode(out));
      }
      if (sub === 'DOCS') {
        let names = args.slice(2).map((a) => str(a).toLowerCase());
        if (!names.length) names = META.map((m) => m.name);
        const pairs = [];
        for (const n of names) { const m = META_BY.get(n); if (m) pairs.push([bulkNode(m.name), docsNode(m)]); }
        return R(s.proto === 3 ? mapNode(pairs) : arrNode(pairs.flatMap(([a, b]) => [a, b])));
      }
      if (sub === 'HELP') return R(bulkNode('COMMAND <subcommand> [arg ...]\nCOUNT\nINFO <command> [command ...]\nDOCS [command ...]\nHELP'));
      if (sub === 'RESET') return R(okNode());
      return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'COMMAND'. Try COMMAND HELP."));
    };
    handlers.acl = (s, args) => {
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      if (sub === 'WHOAMI') {
        if (args.length !== 2) return R(errArity('acl'));
        return R(bulkNode(s.authUser || 'default'));
      }
      if (sub === 'LIST') {
        if (args.length !== 2) return R(errArity('acl'));
        const user = s.authUser || 'default';
        const pass = user === appUser ? appPass : defaultPass;
        return R(arrNode([bulkNode(`user ${user} on >#${sha256hex(pass)} ~* &* +@all`)]));
      }
      if (sub === 'HELP') return R(bulkNode('ACL <subcommand> [arg ...]\nWHOAMI\nLIST\nHELP'));
      return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'ACL'. Try ACL HELP."));
    };
    handlers.slowlog = (s, args) => {
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      if (sub === 'GET') return R(arrNode([]));
      if (sub === 'LEN') return R(intNode(0));
      if (sub === 'RESET') return R(okNode());
      if (sub === 'HELP') return R(bulkNode('SLOWLOG <subcommand> [arg ...]\nGET [n]\nLEN\nRESET\nHELP'));
      return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'SLOWLOG'. Try SLOWLOG HELP."));
    };
    handlers.memory = (s, args) => {
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      if (sub === 'USAGE') {
        if (args.length < 3) return R(errArity('memory'));
        const key = str(args[2]);
        const e = getEntry(s, s.db, key);
        if (!e) return R(bulkNullNode());
        return R(intNode(64 + Buffer.byteLength(key, 'latin1') + entryBytes(e)));
      }
      if (sub === 'STATS') {
        const pairs = [
          [bulkNode('mem.used'), intNode(850000 + baseBytes)],
          [bulkNode('mem.allocator'), bulkNode('jemalloc-5.3.0')],
          [bulkNode('num.allocated.bytes'), intNode(1024)],
        ];
        return R(s.proto === 3 ? mapNode(pairs) : arrNode(pairs.flatMap(([a, b]) => [a, b])));
      }
      if (sub === 'PURGE') return R(okNode());
      if (sub === 'HELP') return R(bulkNode('MEMORY <subcommand> [arg ...]\nUSAGE <key>\nSTATS\nPURGE\nHELP'));
      return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'MEMORY'. Try MEMORY HELP."));
    };
    handlers.cluster = (s, args) => {
      const sub = args[1] ? str(args[1]).toUpperCase() : '';
      if (sub === 'INFO') {
        const lines = ['cluster_state:ok', 'cluster_slots_assigned:0', 'cluster_slots_ok:0', 'cluster_slots_pfail:0', 'cluster_slots_fail:0', 'cluster_known_nodes:1', 'cluster_size:0', 'cluster_current_epoch:0', 'cluster_my_epoch:0', 'cluster_stats_messages_sent:0', 'cluster_stats_messages_received:0'];
        return R(bulkNode(lines.join('\r\n') + '\r\n'));
      }
      if (sub === 'NODES') return R(bulkNode(`${PERSONA.replid.slice(0, 40)} 127.0.0.1:${L.port}@${L.port + 10000} myself,master - 0 0 1 connected\r\n`));
      if (sub === 'SLOTS') return R(arrNode([]));
      if (sub === 'HELP') return R(bulkNode('CLUSTER <subcommand> [arg ...]\nINFO\nNODES\nSLOTS\nHELP'));
      return R(errNode("ERR Unknown subcommand or wrong number of arguments for 'CLUSTER'. Try CLUSTER HELP."));
    };
    handlers.readonly = () => R(okNode());
    handlers.readwrite = () => R(okNode());
    handlers.save = () => R(okNode()); // intercepted: fake delay + timestamp
    handlers.bgsave = () => R(simpleNode('Background saving started')); // intercepted
    handlers.lastsave = () => R(intNode(L.lastSaveSec)); // intercepted
    handlers.debug = () => R(errNode('ERR DEBUG command not supported')); // intercepted
    handlers.eval = () => R(bulkNullNode()); // intercepted
    handlers.evalsha = () => R(errNode('NOSCRIPT No matching script. Please use EVAL.')); // intercepted
    handlers.slaveof = () => R(okNode()); // intercepted
    handlers.replicaof = () => R(okNode()); // intercepted
    handlers.sync = () => ({ reply: null }); // intercepted
    handlers.psync = () => ({ reply: null }); // intercepted
    handlers.monitor = () => R(okNode()); // intercepted
    handlers.shutdown = () => ({ reply: null }); // intercepted

    handlers.type = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      return R(simpleNode(e ? e.type : 'none'));
    };
    handlers.exists = (s, args) => {
      let n = 0;
      for (let i = 1; i < args.length; i++) { const e = getEntry(s, s.db, str(args[i])); noteHitMiss(s, !!e); if (e) n++; }
      return R(intNode(n));
    };
    handlers.touch = handlers.exists;
    handlers.ttl = (s, args) => { const e = getEntry(s, s.db, str(args[1])); noteHitMiss(s, !!e); return R(intNode(e ? -1 : -2)); };
    handlers.pttl = handlers.ttl;
    handlers.get = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(bulkNullNode());
      if (e.type !== 'string') return R(errWrongType());
      return R(bulkNode(e.v));
    };
    handlers.getdel = (s, args) => {
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      noteHitMiss(s, !!e);
      if (!e) return R(bulkNullNode());
      if (e.type !== 'string') return R(errWrongType());
      if (!commitOverlay(s, s.db, key, null)) return R(errOOM());
      return R(bulkNode(e.v));
    };
    handlers.getex = (s, args) => {
      let del = false;
      let i = 2;
      while (i < args.length) {
        const o = str(args[i]).toUpperCase();
        if (o === 'EX' || o === 'PX' || o === 'EXAT' || o === 'PXAT') {
          if (i + 1 >= args.length) return R(errSyntax());
          const n = parseIntNum(args[i + 1]);
          if (n === null) return R(errInt());
          if ((o === 'EX' || o === 'PX') && n < 0) return R(errNode("ERR invalid expire time in 'getex' command"));
          if (n === 0) del = true;
          i += 2;
        } else if (o === 'PERSIST') { i++; }
        else return R(errSyntax());
      }
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      noteHitMiss(s, !!e);
      if (!e) return R(bulkNullNode());
      if (e.type !== 'string') return R(errWrongType());
      if (del && !commitOverlay(s, s.db, key, null)) return R(errOOM());
      return R(bulkNode(e.v));
    };
    handlers.mget = (s, args) => {
      const out = [];
      for (let i = 1; i < args.length; i++) {
        const e = getEntry(s, s.db, str(args[i]));
        noteHitMiss(s, !!e);
        out.push(e && e.type === 'string' ? bulkNode(e.v) : bulkNullNode());
      }
      return R(arrNode(out));
    };
    handlers.strlen = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(intNode(0));
      if (e.type !== 'string') return R(errWrongType());
      return R(intNode(e.v.length));
    };
    handlers.getrange = (s, args) => {
      const start = parseIntNum(args[2]), end = parseIntNum(args[3]);
      if (start === null || end === null) return R(errInt());
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(bulkNode(Buffer.alloc(0)));
      if (e.type !== 'string') return R(errWrongType());
      const r = normRange(e.v.length, start, end);
      return R(bulkNode(r ? e.v.subarray(r[0], r[1] + 1) : Buffer.alloc(0)));
    };
    handlers.set = (s, args) => {
      const key = str(args[1]);
      let nx = false, xx = false, get = false;
      let i = 3;
      while (i < args.length) {
        const o = str(args[i]).toUpperCase();
        if (o === 'NX') { if (xx) return R(errSyntax()); nx = true; i++; }
        else if (o === 'XX') { if (nx) return R(errSyntax()); xx = true; i++; }
        else if (o === 'GET') { get = true; i++; }
        else if (o === 'KEEPTTL') { i++; }
        else if (o === 'EX' || o === 'PX' || o === 'EXAT' || o === 'PXAT') {
          if (i + 1 >= args.length) return R(errSyntax());
          const n = parseIntNum(args[i + 1]);
          if (n === null) return R(errInt());
          if ((o === 'EX' || o === 'PX') && n <= 0) return R(errNode("ERR invalid expire time in 'set' command"));
          i += 2;
        } else return R(errSyntax());
      }
      const old = getEntry(s, s.db, key);
      noteHitMiss(s, !!old);
      if (get && old && old.type !== 'string') return R(errWrongType());
      if (nx && old) return R(get ? bulkNode(old.v) : bulkNullNode());
      if (xx && !old) return R(bulkNullNode());
      if (!commitOverlay(s, s.db, key, { type: 'string', v: Buffer.from(args[2]) })) return R(errOOM());
      return R(get ? (old ? bulkNode(old.v) : bulkNullNode()) : okNode());
    };
    handlers.setnx = (s, args) => {
      const key = str(args[1]);
      const old = getEntry(s, s.db, key);
      if (old) return R(intNode(0));
      if (!commitOverlay(s, s.db, key, { type: 'string', v: Buffer.from(args[2]) })) return R(errOOM());
      return R(intNode(1));
    };
    handlers.setex = (s, args) => {
      const secs = parseIntNum(args[2]);
      if (secs === null) return R(errInt());
      if (secs <= 0) return R(errNode("ERR invalid expire time in 'setex' command"));
      if (!commitOverlay(s, s.db, str(args[1]), { type: 'string', v: Buffer.from(args[3]) })) return R(errOOM());
      return R(okNode());
    };
    handlers.psetex = (s, args) => {
      const ms = parseIntNum(args[2]);
      if (ms === null) return R(errInt());
      if (ms <= 0) return R(errNode("ERR invalid expire time in 'psetex' command"));
      if (!commitOverlay(s, s.db, str(args[1]), { type: 'string', v: Buffer.from(args[3]) })) return R(errOOM());
      return R(okNode());
    };
    handlers.mset = (s, args) => {
      if (args.length % 2 === 0) return R(errArity('mset'));
      const staged = [];
      for (let i = 1; i < args.length; i += 2) staged.push([str(args[i]), { type: 'string', v: Buffer.from(args[i + 1]) }]);
      for (const [k, e] of staged) if (!commitOverlay(s, s.db, k, e)) return R(errOOM());
      return R(okNode());
    };
    handlers.msetnx = (s, args) => {
      if (args.length % 2 === 0) return R(errArity('msetnx'));
      for (let i = 1; i < args.length; i += 2) if (getEntry(s, s.db, str(args[i]))) return R(intNode(0));
      for (let i = 1; i < args.length; i += 2) {
        if (!commitOverlay(s, s.db, str(args[i]), { type: 'string', v: Buffer.from(args[i + 1]) })) return R(errOOM());
      }
      return R(intNode(1));
    };
    handlers.setrange = (s, args) => {
      const off = parseIntNum(args[2]);
      if (off === null) return R(errInt());
      const val = args[3];
      if (off < 0 || off + val.length > maxBulkCfg) return R(errNode('ERR offset is out of range'));
      const key = str(args[1]);
      const w = writableClone(s, s.db, key, 'string', () => ({ type: 'string', v: Buffer.alloc(0) }));
      if (w.error) return R(w.error);
      const cur = w.entry.v;
      const need = Math.max(cur.length, off + val.length);
      if (need > maxBulkCfg) return R(errNode('ERR offset is out of range'));
      const buf = Buffer.alloc(need);
      cur.copy(buf, 0);
      val.copy(buf, off);
      w.entry.v = buf;
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(buf.length));
    };
    handlers.append = (s, args) => {
      const key = str(args[1]);
      const w = writableClone(s, s.db, key, 'string', () => ({ type: 'string', v: Buffer.alloc(0) }));
      if (w.error) return R(w.error);
      w.entry.v = Buffer.concat([w.entry.v, args[2]]);
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(w.entry.v.length));
    };
    function incrBy(s, args, deltaBig, isFloat, floatDelta) {
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      noteHitMiss(s, !!e);
      if (e && e.type !== 'string') return R(errWrongType());
      const curStr = e ? str(e.v) : '0';
      if (isFloat) {
        const cur = parseFloatNum(B(curStr));
        if (cur === null) return R(errNode('ERR value is not a valid float'));
        const out = fmtFloat(cur + floatDelta);
        if (out === null) return R(errNode('ERR increment would produce NaN or Infinity'));
        if (!commitOverlay(s, s.db, key, { type: 'string', v: B(out) })) return R(errOOM());
        return R(doubleNode(out));
      }
      const cur = parseStrictIntBig(e ? e.v : B('0'));
      if (cur === null) return R(errInt());
      const out = cur + deltaBig;
      if (out > 9223372036854775807n || out < -9223372036854775808n) return R(errNode('ERR increment or decrement would overflow'));
      if (!commitOverlay(s, s.db, key, { type: 'string', v: B(out.toString()) })) return R(errOOM());
      return R(intNode(out.toString()));
    }
    handlers.incr = (s, args) => incrBy(s, args, 1n, false);
    handlers.decr = (s, args) => incrBy(s, args, -1n, false);
    handlers.incrby = (s, args) => {
      const d = parseStrictIntBig(args[2]);
      if (d === null) return R(errInt());
      return incrBy(s, args, d, false);
    };
    handlers.decrby = (s, args) => {
      const d = parseStrictIntBig(args[2]);
      if (d === null) return R(errInt());
      return incrBy(s, args, -d, false);
    };
    handlers.incrbyfloat = (s, args) => {
      const d = parseFloatNum(args[2]);
      if (d === null) return R(errNode('ERR value is not a valid float'));
      return incrBy(s, args, 0n, true, d);
    };

    // lists
    handlers.llen = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(intNode(0));
      if (e.type !== 'list') return R(errWrongType());
      return R(intNode(e.v.length));
    };
    handlers.lindex = (s, args) => {
      const idx = parseIntNum(args[2]);
      if (idx === null) return R(errInt());
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(bulkNullNode());
      if (e.type !== 'list') return R(errWrongType());
      let i = idx < 0 ? e.v.length + idx : idx;
      return R(i >= 0 && i < e.v.length ? bulkNode(e.v[i]) : bulkNullNode());
    };
    handlers.lrange = (s, args) => {
      const start = parseIntNum(args[2]), end = parseIntNum(args[3]);
      if (start === null || end === null) return R(errInt());
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(arrNode([]));
      if (e.type !== 'list') return R(errWrongType());
      const r = normRange(e.v.length, start, end);
      return R(arrNode(r ? e.v.slice(r[0], r[1] + 1).map((x) => bulkNode(x)) : []));
    };
    function pushList(s, args, atHead, onlyExisting) {
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) {
        if (onlyExisting) return R(intNode(0));
        const entry = { type: 'list', v: [] };
        if (atHead) for (let i = 2; i < args.length; i++) entry.v.unshift(Buffer.from(args[i]));
        else for (let i = 2; i < args.length; i++) entry.v.push(Buffer.from(args[i]));
        if (!commitOverlay(s, s.db, key, entry)) return R(errOOM());
        return R(intNode(entry.v.length));
      }
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      if (atHead) for (let i = 2; i < args.length; i++) w.entry.v.unshift(Buffer.from(args[i]));
      else for (let i = 2; i < args.length; i++) w.entry.v.push(Buffer.from(args[i]));
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(w.entry.v.length));
    }
    handlers.lpush = (s, args) => pushList(s, args, true, false);
    handlers.rpush = (s, args) => pushList(s, args, false, false);
    handlers.lpushx = (s, args) => pushList(s, args, true, true);
    handlers.rpushx = (s, args) => pushList(s, args, false, true);
    function popList(s, args, atHead) {
      let count = null;
      if (args.length === 3) {
        count = parseIntNum(args[2]);
        if (count === null) return R(errInt());
        if (count < 0) return R(errNode('ERR value is out of range, must be positive'));
      }
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      noteHitMiss(s, !!cur);
      if (!cur) return R(count === null ? bulkNullNode() : arrNode([]));
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      if (count === null) {
        const v = atHead ? w.entry.v.shift() : w.entry.v.pop();
        if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
        return R(bulkNode(v));
      }
      const out = [];
      for (let i = 0; i < count; i++) {
        if (!w.entry.v.length) break;
        out.push(bulkNode(atHead ? w.entry.v.shift() : w.entry.v.pop()));
      }
      if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(arrNode(out));
    }
    handlers.lpop = (s, args) => popList(s, args, true);
    handlers.rpop = (s, args) => popList(s, args, false);
    handlers.lset = (s, args) => {
      const idx = parseIntNum(args[2]);
      if (idx === null) return R(errInt());
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(errNode('ERR index out of range'));
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      const i = idx < 0 ? w.entry.v.length + idx : idx;
      if (i < 0 || i >= w.entry.v.length) return R(errNode('ERR index out of range'));
      w.entry.v[i] = Buffer.from(args[3]);
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(okNode());
    };
    handlers.ltrim = (s, args) => {
      const start = parseIntNum(args[2]), end = parseIntNum(args[3]);
      if (start === null || end === null) return R(errInt());
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(okNode());
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      const r = normRange(w.entry.v.length, start, end);
      w.entry.v = r ? w.entry.v.slice(r[0], r[1] + 1) : [];
      if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(okNode());
    };
    handlers.lrem = (s, args) => {
      const count = parseIntNum(args[2]);
      if (count === null) return R(errInt());
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(intNode(0));
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      const val = args[3];
      let removed = 0;
      if (count >= 0) {
        const limit = count === 0 ? Infinity : count;
        w.entry.v = w.entry.v.filter((x) => {
          if (removed < limit && x.equals(val)) { removed++; return false; }
          return true;
        });
      } else {
        const limit = -count;
        const keep = [];
        let toRemove = limit;
        for (let i = w.entry.v.length - 1; i >= 0; i--) {
          if (toRemove > 0 && w.entry.v[i].equals(val)) { toRemove--; removed++; continue; }
          keep.unshift(w.entry.v[i]);
        }
        w.entry.v = keep;
      }
      if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(removed));
    };
    handlers.linsert = (s, args) => {
      const where = str(args[2]).toUpperCase();
      if (where !== 'BEFORE' && where !== 'AFTER') return R(errSyntax());
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(intNode(0));
      if (cur.type !== 'list') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'list');
      const pivotIdx = w.entry.v.findIndex((x) => x.equals(args[3]));
      if (pivotIdx < 0) return R(intNode(-1));
      w.entry.v.splice(where === 'BEFORE' ? pivotIdx : pivotIdx + 1, 0, Buffer.from(args[4]));
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(w.entry.v.length));
    };

    // hashes
    function hashEntryRead(s, args, fieldIdx) {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      return e;
    }
    handlers.hget = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(bulkNullNode());
      if (e.type !== 'hash') return R(errWrongType());
      const v = e.v.get(str(args[2]));
      return R(v ? bulkNode(v) : bulkNullNode());
    };
    handlers.hmget = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(arrNode(args.slice(2).map(() => bulkNullNode())));
      if (e.type !== 'hash') return R(errWrongType());
      return R(arrNode(args.slice(2).map((f) => { const v = e.v.get(str(f)); return v ? bulkNode(v) : bulkNullNode(); })));
    };
    handlers.hgetall = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(s.proto === 3 ? mapNode([]) : arrNode([]));
      if (e.type !== 'hash') return R(errWrongType());
      const pairs = [...e.v.entries()].map(([k, v]) => [bulkNode(k), bulkNode(v)]);
      return R(s.proto === 3 ? mapNode(pairs) : arrNode(pairs.flatMap(([a, b]) => [a, b])));
    };
    handlers.hkeys = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(arrNode([]));
      if (e.type !== 'hash') return R(errWrongType());
      return R(arrNode([...e.v.keys()].map((k) => bulkNode(k))));
    };
    handlers.hvals = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(arrNode([]));
      if (e.type !== 'hash') return R(errWrongType());
      return R(arrNode([...e.v.values()].map((v) => bulkNode(v))));
    };
    handlers.hlen = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(intNode(0));
      if (e.type !== 'hash') return R(errWrongType());
      return R(intNode(e.v.size));
    };
    handlers.hexists = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(intNode(0));
      if (e.type !== 'hash') return R(errWrongType());
      return R(intNode(e.v.has(str(args[2])) ? 1 : 0));
    };
    handlers.hstrlen = (s, args) => {
      const e = hashEntryRead(s, args);
      if (!e) return R(intNode(0));
      if (e.type !== 'hash') return R(errWrongType());
      const v = e.v.get(str(args[2]));
      return R(intNode(v ? v.length : 0));
    };
    handlers.hset = (s, args) => {
      if (args.length % 2 !== 0) return R(errArity('hset'));
      const key = str(args[1]);
      const w = writableClone(s, s.db, key, 'hash', () => ({ type: 'hash', v: new Map() }));
      if (w.error) return R(w.error);
      let added = 0;
      for (let i = 2; i < args.length; i += 2) {
        const f = str(args[i]);
        if (!w.entry.v.has(f)) added++;
        w.entry.v.set(f, Buffer.from(args[i + 1]));
      }
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(added));
    };
    handlers.hdel = (s, args) => {
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(intNode(0));
      if (cur.type !== 'hash') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'hash');
      let removed = 0;
      for (let i = 2; i < args.length; i++) if (w.entry.v.delete(str(args[i]))) removed++;
      if (removed && !commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(removed));
    };
    handlers.hincrby = (s, args) => {
      const d = parseStrictIntBig(args[3]);
      if (d === null) return R(errInt());
      const key = str(args[1]), field = str(args[2]);
      const w = writableClone(s, s.db, key, 'hash', () => ({ type: 'hash', v: new Map() }));
      if (w.error) return R(w.error);
      const curBuf = w.entry.v.get(field);
      const cur = curBuf ? parseStrictIntBig(curBuf) : 0n;
      if (cur === null) return R(errInt());
      const out = cur + d;
      if (out > 9223372036854775807n || out < -9223372036854775808n) return R(errNode('ERR increment or decrement would overflow'));
      w.entry.v.set(field, B(out.toString()));
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(out.toString()));
    };
    handlers.hincrbyfloat = (s, args) => {
      const d = parseFloatNum(args[3]);
      if (d === null) return R(errNode('ERR value is not a valid float'));
      const key = str(args[1]), field = str(args[2]);
      const w = writableClone(s, s.db, key, 'hash', () => ({ type: 'hash', v: new Map() }));
      if (w.error) return R(w.error);
      const curBuf = w.entry.v.get(field);
      const cur = curBuf ? parseFloatNum(curBuf) : 0;
      if (cur === null) return R(errNode('ERR value is not a valid float'));
      const out = fmtFloat(cur + d);
      if (out === null) return R(errNode('ERR increment would produce NaN or Infinity'));
      w.entry.v.set(field, B(out));
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(doubleNode(out));
    };

    // sets
    handlers.sadd = (s, args) => {
      const key = str(args[1]);
      const w = writableClone(s, s.db, key, 'set', () => ({ type: 'set', v: new Set() }));
      if (w.error) return R(w.error);
      let added = 0;
      for (let i = 2; i < args.length; i++) { const m = str(args[i]); if (!w.entry.v.has(m)) { w.entry.v.add(m); added++; } }
      if (!commitOverlay(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(added));
    };
    handlers.srem = (s, args) => {
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(intNode(0));
      if (cur.type !== 'set') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'set');
      let removed = 0;
      for (let i = 2; i < args.length; i++) if (w.entry.v.delete(str(args[i]))) removed++;
      if (removed && !commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(intNode(removed));
    };
    handlers.sismember = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(intNode(0));
      if (e.type !== 'set') return R(errWrongType());
      return R(intNode(e.v.has(str(args[2])) ? 1 : 0));
    };
    handlers.scard = (s, args) => {
      const e = getEntry(s, s.db, str(args[1]));
      noteHitMiss(s, !!e);
      if (!e) return R(intNode(0));
      if (e.type !== 'set') return R(errWrongType());
      return R(intNode(e.v.size));
    };
    function orderedMembers(s, db, key, members) {
      return [...members].sort((a, b) => {
        const ha = orderHash(db, key, a), hb = orderHash(db, key, b);
        return ha < hb ? -1 : ha > hb ? 1 : (a < b ? -1 : a > b ? 1 : 0);
      });
    }
    handlers.smembers = (s, args) => {
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      noteHitMiss(s, !!e);
      if (!e) return R(s.proto === 3 ? setNode([]) : arrNode([]));
      if (e.type !== 'set') return R(errWrongType());
      const nodes = orderedMembers(s, s.db, key, e.v).map((m) => bulkNode(m));
      return R(s.proto === 3 ? setNode(nodes) : arrNode(nodes));
    };
    handlers.smove = (s, args) => {
      const src = str(args[1]), dst = str(args[2]), member = str(args[3]);
      const se = getEntry(s, s.db, src);
      if (!se) return R(intNode(0));
      if (se.type !== 'set') return R(errWrongType());
      if (!se.v.has(member)) return R(intNode(0));
      if (src === dst) return R(intNode(1));
      const de = getEntry(s, s.db, dst);
      if (de && de.type !== 'set') return R(errWrongType());
      const sw = writableClone(s, s.db, src, 'set');
      sw.entry.v.delete(member);
      const dw = writableClone(s, s.db, dst, 'set', () => ({ type: 'set', v: new Set() }));
      dw.entry.v.add(member);
      if (!commitSetEntry(s, s.db, src, sw.entry)) return R(errOOM());
      if (!commitOverlay(s, s.db, dst, dw.entry)) return R(errOOM());
      return R(intNode(1));
    };
    handlers.spop = (s, args) => {
      let count = null;
      if (args.length === 3) {
        count = parseIntNum(args[2]);
        if (count === null) return R(errInt());
        if (count < 0) return R(errNode('ERR value is out of range, must be positive'));
      }
      const key = str(args[1]);
      const cur = getEntry(s, s.db, key);
      if (!cur) return R(count === null ? bulkNullNode() : arrNode([]));
      if (cur.type !== 'set') return R(errWrongType());
      const w = writableClone(s, s.db, key, 'set');
      const members = [...w.entry.v];
      if (count === null) {
        const picked = seededSample(members, s, 'spop', 1)[0];
        w.entry.v.delete(picked);
        if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
        return R(bulkNode(picked));
      }
      const picked = seededSample(members, s, 'spop', Math.min(count, members.length));
      for (const m of picked) w.entry.v.delete(m);
      if (!commitSetEntry(s, s.db, key, w.entry)) return R(errOOM());
      return R(arrNode(picked.map((m) => bulkNode(m))));
    };
    handlers.srandmember = (s, args) => {
      let count = null;
      if (args.length === 3) {
        count = parseIntNum(args[2]);
        if (count === null) return R(errInt());
      }
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      if (!e) return R(count === null ? bulkNullNode() : arrNode([]));
      if (e.type !== 'set') return R(errWrongType());
      const members = [...e.v];
      if (count === null) return R(bulkNode(seededSample(members, s, 'srand', 1)[0]));
      if (count === 0) return R(arrNode([]));
      if (count < 0) {
        const out = [];
        for (let i = 0; i < -count; i++) out.push(bulkNode(seededSample(members, s, 'srand', 1)[0]));
        return R(arrNode(out));
      }
      const picked = seededSample(members, s, 'srand', Math.min(count, members.length));
      return R(arrNode(picked.map((m) => bulkNode(m))));
    };
    function setOp(s, args, mode) {
      const collected = [];
      for (let i = 1; i < args.length; i++) {
        const e = getEntry(s, s.db, str(args[i]));
        if (e && e.type !== 'set') return R(errWrongType());
        collected.push(e ? new Set(e.v) : new Set());
      }
      let result;
      if (mode === 'inter') {
        result = collected.length ? new Set(collected[0]) : new Set();
        for (let i = 1; i < collected.length; i++) for (const m of [...result]) if (!collected[i].has(m)) result.delete(m);
      } else if (mode === 'union') {
        result = new Set();
        for (const c of collected) for (const m of c) result.add(m);
      } else {
        result = collected.length ? new Set(collected[0]) : new Set();
        for (let i = 1; i < collected.length; i++) for (const m of collected[i]) result.delete(m);
      }
      const firstKey = str(args[1]);
      const nodes = orderedMembers(s, s.db, firstKey, result).map((m) => bulkNode(m));
      return R(s.proto === 3 ? setNode(nodes) : arrNode(nodes));
    }
    handlers.sinter = (s, args) => setOp(s, args, 'inter');
    handlers.sunion = (s, args) => setOp(s, args, 'union');
    handlers.sdiff = (s, args) => setOp(s, args, 'diff');

    // generic writes / keyspace
    handlers.del = (s, args) => {
      let n = 0;
      for (let i = 1; i < args.length; i++) {
        const key = str(args[i]);
        if (getEntry(s, s.db, key)) { if (commitOverlay(s, s.db, key, null)) n++; }
      }
      return R(intNode(n));
    };
    handlers.unlink = handlers.del;
    handlers.rename = (s, args) => {
      const src = str(args[1]), dst = str(args[2]);
      const e = getEntry(s, s.db, src);
      if (!e) return R(errNode('ERR no such key'));
      if (src === dst) return R(okNode());
      const copy = cloneEntry(e);
      if (!commitOverlay(s, s.db, dst, copy)) return R(errOOM());
      if (!commitOverlay(s, s.db, src, null)) return R(errOOM());
      return R(okNode());
    };
    handlers.renamenx = (s, args) => {
      const src = str(args[1]), dst = str(args[2]);
      const e = getEntry(s, s.db, src);
      if (!e) return R(errNode('ERR no such key'));
      if (src === dst) return R(intNode(0));
      if (getEntry(s, s.db, dst)) return R(intNode(0));
      if (!commitOverlay(s, s.db, dst, cloneEntry(e))) return R(errOOM());
      if (!commitOverlay(s, s.db, src, null)) return R(errOOM());
      return R(intNode(1));
    };
    handlers.copy = (s, args) => {
      const src = str(args[1]), dst = str(args[2]);
      let replace = false, destDb = s.db;
      let i = 3;
      while (i < args.length) {
        const o = str(args[i]).toUpperCase();
        if (o === 'REPLACE') { replace = true; i++; }
        else if (o === 'DB') {
          if (i + 1 >= args.length) return R(errSyntax());
          const n = parseIntNum(args[i + 1]);
          if (n === null) return R(errInt());
          if (n < 0 || n > 15) return R(errNode('ERR DB index is out of range'));
          destDb = n; i += 2;
        } else return R(errSyntax());
      }
      const e = getEntry(s, s.db, src);
      if (!e) return R(errNode('ERR no such key'));
      if (getEntry(s, destDb, dst) && !replace) return R(intNode(0));
      if (!commitOverlay(s, destDb, dst, cloneEntry(e))) return R(errOOM());
      return R(intNode(1));
    };
    handlers.move = (s, args) => {
      const destDb = parseIntNum(args[2]);
      if (destDb === null) return R(errInt());
      if (destDb < 0 || destDb > 15) return R(errNode('ERR DB index is out of range'));
      if (destDb === s.db) return R(intNode(0));
      const key = str(args[1]);
      const e = getEntry(s, s.db, key);
      if (!e) return R(intNode(0));
      if (getEntry(s, destDb, key)) return R(intNode(0));
      if (!commitOverlay(s, destDb, key, cloneEntry(e))) return R(errOOM());
      if (!commitOverlay(s, s.db, key, null)) return R(errOOM());
      return R(intNode(1));
    };
    function expireNoop(s, args, lower) {
      if (parseIntNum(args[2]) === null) return R(errInt());
      const e = getEntry(s, s.db, str(args[1]));
      return R(intNode(e ? 1 : 0));
    }
    handlers.expire = (s, args) => expireNoop(s, args, 'expire');
    handlers.pexpire = (s, args) => expireNoop(s, args, 'pexpire');
    handlers.expireat = (s, args) => expireNoop(s, args, 'expireat');
    handlers.pexpireat = (s, args) => expireNoop(s, args, 'pexpireat');
    handlers.persist = () => R(intNode(0));
    handlers.flushdb = (s, args) => {
      if (args[1] && !['ASYNC', 'SYNC'].includes(str(args[1]).toUpperCase())) return R(errSyntax());
      s.flushed.add(s.db);
      const old = s.overlay.get(s.db);
      if (old) { for (const e of old.values()) if (e) s.overlayBytes -= entryBytes(e); s.overlayKeyCount -= old.size; s.overlay.delete(s.db); }
      L.rdbChanges++;
      return R(okNode());
    };
    handlers.flushall = (s, args) => {
      if (args[1] && !['ASYNC', 'SYNC'].includes(str(args[1]).toUpperCase())) return R(errSyntax());
      for (let db = 0; db < 16; db++) s.flushed.add(db);
      s.overlay.clear();
      s.overlayKeyCount = 0;
      s.overlayBytes = 0;
      L.rdbChanges++;
      return R(okNode());
    };
    handlers.keys = async (s, args) => {
      await pause(s, 500 + Math.random() * 1000, 'keys');
      const pat = str(args[1]);
      const matched = effectiveKeys(s, s.db).filter((k) => globMatch(pat, k));
      return R(arrNode(matched.map((k) => bulkNode(k))));
    };
    handlers.scan = (s, args) => {
      const cursorStr = str(args[1]);
      if (!/^\d+$/.test(cursorStr)) return R(errNode('ERR invalid cursor'));
      const cursor = Number(cursorStr);
      if (!Number.isSafeInteger(cursor)) return R(errNode('ERR invalid cursor'));
      let pattern = '*', count = 10, type = null;
      let i = 2;
      while (i < args.length) {
        const o = str(args[i]).toUpperCase();
        if (o === 'MATCH') { if (i + 1 >= args.length) return R(errSyntax()); pattern = str(args[i + 1]); i += 2; }
        else if (o === 'COUNT') {
          if (i + 1 >= args.length) return R(errSyntax());
          const n = parseIntNum(args[i + 1]);
          if (n === null) return R(errInt());
          count = Math.max(1, Math.min(1000, n)); i += 2;
        } else if (o === 'TYPE') {
          if (i + 1 >= args.length) return R(errSyntax());
          type = str(args[i + 1]).toLowerCase();
          if (!['string', 'hash', 'list', 'set'].includes(type)) return R(errSyntax());
          i += 2;
        } else return R(errSyntax());
      }
      let keys = effectiveKeys(s, s.db).filter((k) => globMatch(pattern, k));
      if (type) keys = keys.filter((k) => { const e = getEntry(s, s.db, k); return e && e.type === type; });
      let page = [];
      let next = 0;
      if (cursor < keys.length) {
        page = keys.slice(cursor, cursor + count);
        next = cursor + page.length >= keys.length ? 0 : cursor + page.length;
      }
      return R(arrNode([bulkNode(String(next)), arrNode(page.map((k) => bulkNode(k)))]));
    };
    handlers.dbsize = (s) => R(intNode(effectiveKeys(s, s.db).length));
    handlers.randomkey = (s) => {
      const keys = effectiveKeys(s, s.db);
      if (!keys.length) return R(bulkNullNode());
      return R(bulkNode(keys[seededIndex(keys.length, s, 'randomkey')]));
    };
    handlers.multi = (s) => {
      if (s.inMulti) return R(errNode('ERR MULTI calls can not be nested'));
      s.inMulti = true;
      s.multiQueue = [];
      return R(okNode());
    };
    handlers.discard = (s) => {
      if (!s.inMulti) return R(errNode('ERR DISCARD without MULTI'));
      s.inMulti = false;
      s.multiQueue = [];
      return R(okNode());
    };
    handlers.watch = (s) => {
      if (s.inMulti) return R(errNode('ERR WATCH inside MULTI is not allowed'));
      return R(okNode());
    };
    handlers.unwatch = () => R(okNode());

    const PREAUTH = new Set(['AUTH', 'HELLO', 'QUIT', 'RESET']);
    function isPreauth(name, args) {
      if (PREAUTH.has(name)) return true;
      if (name === 'CLIENT' && args[1]) {
        const sub = str(args[1]).toUpperCase();
        return sub === 'SETINFO' || sub === 'SETNAME';
      }
      return false;
    }
    function recordFrameKeys(s, args) {
      const name = str(args[0]).toUpperCase();
      const lower = name.toLowerCase();
      if (lower === 'scan' || lower === 'keys') return;
      if (lower === 'smove' || lower === 'rename' || lower === 'renamenx' || lower === 'copy') {
        if (args[1]) recordKey(s, str(args[1]));
        if (args[2]) recordKey(s, str(args[2]));
        return;
      }
      if (lower === 'mset' || lower === 'msetnx') {
        for (let i = 1; i < args.length; i += 2) recordKey(s, str(args[i]));
        return;
      }
      const m = META_BY.get(lower);
      if (!m || !m.first) return;
      if (m.last === -1) { for (let i = m.first; i < args.length; i += (m.step || 1)) recordKey(s, str(args[i])); }
      else if (args[m.first]) recordKey(s, str(args[m.first]));
    }

    async function runFrame(s, args, inExec) {
      const rawName = args.length ? str(args[0]) : '';
      const name = rawName.toUpperCase();
      const lower = rawName.toLowerCase();
      s.lastCmdRaw = lower;
      recordFrameKeys(s, args);
      if (!inExec && s.inMulti && name !== 'EXEC' && name !== 'DISCARD' && name !== 'MULTI') {
        s.multiQueue.push(args);
        return { reply: simpleNode('QUEUED') };
      }
      if (!s.authed && !isPreauth(name, args)) {
        s.errors.noauth++;
        return { reply: errNode('NOAUTH Authentication required.') };
      }
      if (!inExec && name === 'EXEC') {
        if (!s.inMulti) return { reply: errNode('ERR EXEC without MULTI') };
        const queued = s.multiQueue;
        s.inMulti = false;
        s.multiQueue = [];
        const out = [];
        for (const q of queued) {
          const r = await runFrame(s, q, true);
          if (r.reply) out.push(r.reply);
          if (r.closeAfter || s.stalled || s.closed) break;
        }
        return { reply: arrNode(out) };
      }
      const danger = await dangerousIntercept(s, name, args, lower);
      if (danger) return danger;
      const meta = META_BY.get(lower);
      if (!meta) {
        s.errors.unknown++;
        await pause(s, 100 + Math.random() * 400, 'unknown');
        const shown = cleanOneLine(rawName);
        const extra = args.slice(1, 4).map((a) => ` '${cleanOneLine(str(a))}'`).join('');
        const tail = extra ? `, with args beginning with:${extra}` : '';
        return { reply: errNode(`ERR unknown command '${shown}'${tail}`) };
      }
      if (args.length < meta.min || (meta.max !== -1 && args.length > meta.max)) {
        s.errors.arity++;
        return { reply: errArity(lower) };
      }
      const handler = handlers[lower];
      if (!handler) {
        s.errors.unknown++;
        return { reply: errNode(`ERR unknown command '${cleanOneLine(rawName)}'`) };
      }
      try {
        const r = await handler(s, args);
        if (r && typeof r === 'object' && 'reply' in r) return r;
        if (r && typeof r === 'object' && 't' in r) return { reply: r };
        return { reply: okNode() };
      } catch {
        return { reply: errNode('ERR internal error') };
      }
    }

    // ---- socket lifecycle -------------------------------------------------------
    const server = net.createServer();
    let actualPort = portWant;
    let closing = false;
    let closePromise = null;
    const emptyTimers = new Map();

    function armIdle(s) {
      if (s.idleTimer) clearTimeout(s.idleTimer);
      if (s.stalled || !(idleMsCfg > 0)) return;
      s.idleTimer = setTimeout(() => { try { s.socket.destroy(); } catch { /* ignore */ } }, idleMsCfg);
      if (s.idleTimer.unref) s.idleTimer.unref();
    }
    function flushEmptyPending(key) {
      const rec = L.emptyBy.get(key);
      if (!rec || rec.pending <= 0) return;
      const ev = {
        ...rec.base, ts: Date.now(), rid: randomUUID(), emptyConns: rec.pending,
      };
      rec.pending = 0;
      rec.lastEmit = Date.now();
      emitFn(ev);
    }
    function noteEmptyConnect(s) {
      const key = s.key;
      let rec = L.emptyBy.get(key);
      if (!rec) {
        rec = { lastEmit: 0, pending: 0, base: baseEvent(s, 'conn') };
        rec.base.path = '/redis';
        rec.base.status = 200;
        L.emptyBy.set(key, rec);
      }
      rec.base = baseEvent(s, 'conn');
      rec.base.path = '/redis';
      const now = Date.now();
      if (now - rec.lastEmit >= EMPTY_COALESCE_MS) {
        rec.lastEmit = now;
        rec.pending = 0;
        emitFn({ ...rec.base, emptyConns: 1 });
      } else {
        rec.pending++;
        if (!emptyTimers.has(key)) {
          const t = setTimeout(() => { emptyTimers.delete(key); flushEmptyPending(key); }, EMPTY_COALESCE_MS);
          if (t.unref) t.unref();
          emptyTimers.set(key, t);
        }
      }
    }
    function finalizeSession(s) {
      if (s.finalized) return;
      s.finalized = true;
      s.closed = true;
      if (s.idleTimer) clearTimeout(s.idleTimer);
      if (s.stallTimer) clearTimeout(s.stallTimer);
      if (s.absTimer) clearTimeout(s.absTimer);
      L.sessions.delete(s);
      const per = (L.perIp.get(s.key) || 1) - 1;
      if (per <= 0) L.perIp.delete(s.key); else L.perIp.set(s.key, per);
      if (s.parser && s.parser.buf.length && !s.malformed) s.malformed = 'partial-frame';
      if (s.bytesIn === 0) {
        noteEmptyConnect(s);
      } else {
        const now = Date.now();
        const commands = {};
        const sorted = [...L.cmdCounts.entries()]
          .filter(([n]) => s.commandsSeen.has(n))
          .sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : 1))
          .slice(0, 20);
        // Per-session counts are tracked separately below; fall back to the
        // session-local map when present.
        const perSession = s.commandCounts || new Map();
        const top = [...perSession.entries()].sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : 1)).slice(0, 20);
        for (const [k, v] of top) commands[k] = v;
        void sorted;
        const failures = Math.max(0, s.authAttempts - s.authOkCount);
        const techniques = [];
        if (failures >= 10) techniques.push('Redis AUTH bruteforce');
        if (s.dangerousList.some((d) => ['slaveof', 'replicaof', 'sync', 'psync'].includes(d))) techniques.push('Replication attempt');
        if ((perSession.get('keys') || 0) >= 3) techniques.push('KEYS enumeration');
        const ev = {
          ...baseEvent(s, 'conn'),
          path: '/redis', status: 200,
          listenerPort: L.port,
          durationMs: Math.max(0, now - s.startedAt),
          bytesIn: s.bytesIn, bytesOut: s.bytesOut, bytes: s.bytesOut,
          cmds: s.cmds, commands,
          keys: s.keysSeen.slice(0, 24).map((k) => censorText(k, 128)),
          keysTruncated: s.keyCountTotal > 24,
          authAttempts: s.authAttempts, authOk: s.authOkCount,
          authUser: s.authUser || null,
          protoFinal: s.proto, dbFinal: s.db,
          ...(s.clientName ? { clientName: censorText(s.clientName, 128) } : {}),
          errors: { ...s.errors },
          dangerous: [...s.dangerousList],
          ...(s.stalled ? { stalled: true } : {}),
          ...(s.malformed ? { malformed: cleanOneLine(s.malformed) } : {}),
          ...(techniques.length ? { techniques } : {}),
          auth: s.authOkCount > 0,
        };
        emitFn(ev);
        const cap = {
          ts: now, rid: ev.rid, sid: s.sid, ip: s.key, port: s.remotePort,
          conn: s.connId, proto: 'redis', cmd: 'close', args: [],
          bytesIn: s.bytesIn, ms: ev.durationMs,
          commands, durationMs: ev.durationMs,
          authAttempts: s.authAttempts, authOk: s.authOkCount,
        };
        captureFn(cap);
      }
      if (s.doneResolve) s.doneResolve();
    }

    server.on('connection', (socket) => {
      L.totalConn++;
      const ip = plainIpFn(socket.remoteAddress || '');
      let key;
      try { key = String(clientKeyFn(ip)); } catch { key = clientKey(ip); }
      const perIp = L.perIp.get(key) || 0;
      if (closing || L.sessions.size >= maxActiveCfg || perIp >= PER_IP_MAX) {
        L.rejected++;
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      let sid = null;
      try { if (sidForFn) sid = sidForFn(ip); } catch { sid = null; }
      if (!sid) { try { if (sidForFn) sid = sidForFn(key); } catch { sid = null; } }
      if (!sid) { try { sid = wHex(8, 'sid', key); } catch { sid = null; } }
      sid = String(sid || '00000000');
      const s = {
        socket, ip, key, sid,
        connId: ++L.seq,
        remotePort: socket.remotePort || 0,
        localAddress: socket.localAddress || hostWant,
        localPort: socket.localPort || L.port,
        startedAt: Date.now(), lastActiveAt: Date.now(),
        proto: 2, authed: false, authUser: null, issuer: null,
        db: 0, clientName: null, libName: '', libVer: '',
        overlay: new Map(), flushed: new Set(),
        overlayKeyCount: 0, overlayBytes: 0,
        configOverrides: new Map(),
        inMulti: false, multiQueue: [],
        parser: new RespParser({ maxBulk: maxBulkCfg }),
        chain: Promise.resolve(),
        bytesIn: 0, bytesOut: 0, cmds: 0,
        commandCounts: new Map(), commandsSeen: new Set(),
        keysSeen: [], keysSet: new Set(), keyCountTotal: 0,
        errors: { noauth: 0, wrongpass: 0, unknown: 0, arity: 0, protocol: 0 },
        dangerousList: [], authAttempts: 0, authOkCount: 0, consecAuthFail: 0,
        stalled: false, malformed: null, closed: false, finalized: false,
        lastCmdRaw: '', lastFrameBytes: 0,
        randCounter: 0,
        idleTimer: null, stallTimer: null, absTimer: null,
        donePromise: null, doneResolve: null,
        ending: false,
      };
      s.donePromise = new Promise((r) => { s.doneResolve = r; });
      L.sessions.add(s);
      L.perIp.set(key, perIp + 1);
      s.absTimer = setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, SESSION_MAX_MS);
      if (s.absTimer.unref) s.absTimer.unref();
      armIdle(s);

      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });
      socket.once('close', () => finalizeSession(s));
      socket.on('data', (chunk) => {
        if (s.closed || s.ending) return;
        s.bytesIn += chunk.length;
        L.netIn += chunk.length;
        s.lastActiveAt = Date.now();
        if (!s.stalled) armIdle(s);
        if (s.stalled) return;
        const work = s.chain.then(async () => {
          if (s.closed || s.stalled) return;
          let parsed;
          try { parsed = s.parser.push(chunk); } catch { parsed = { frames: [], error: 'protocol error' }; }
          const frames = parsed.frames || [];
          if (frames.length) {
            L.totalReads += frames.length;
            for (const f of frames) {
              s.cmds++;
              s.lastFrameBytes = f.reduce((n, a) => n + a.length + 8, 0);
              const nm = f.length ? str(f[0]).toLowerCase() : '';
              if (nm) {
                s.commandsSeen.add(nm);
                s.commandCounts.set(nm, (s.commandCounts.get(nm) || 0) + 1);
                touchCmd(cleanOneLine(nm, 64));
              }
              if (s.cmds > SESSION_MAX_COMMANDS || s.bytesIn > SESSION_MAX_IN_BYTES) s.ending = true;
            }
            await acquireRate(s);
            const onlyPingQuit = frames.every((f) => {
              const n = f.length ? str(f[0]).toUpperCase() : '';
              return n === 'PING' || n === 'QUIT';
            });
            if (onlyPingQuit) await pause(s, Math.random() * 20, 'ping');
            else await pause(s, 5 + Math.random() * delayMsCfg * 0.2, 'batch');
            for (const frame of frames) {
              if (s.closed || s.stalled) break;
              const result = await runFrame(s, frame, false);
              if (result && result.reply) {
                const buf = encodeReply(result.reply, result.forceProto2 ? 2 : s.proto);
                s.bytesOut += buf.length;
                L.netOut += buf.length;
                L.totalWrites++;
                if (result.closeAfter) {
                  s.ending = true;
                  try { socket.write(buf, () => { try { socket.end(); } catch { /* ignore */ } }); } catch { /* ignore */ }
                  break;
                }
                try { socket.write(buf); } catch { /* ignore */ }
              }
              if (s.ending) break;
              if (s.bytesIn > SESSION_MAX_IN_BYTES || s.cmds > SESSION_MAX_COMMANDS) { s.ending = true; break; }
            }
            if (s.ending && !s.closed) {
              try { socket.end(() => { try { socket.destroy(); } catch { /* ignore */ } }); } catch { /* ignore */ }
            }
          }
          if (parsed.error && !s.closed && !s.stalled) {
            s.errors.protocol++;
            if (!s.malformed) s.malformed = cleanOneLine(parsed.error, 128);
            await pause(s, 150, 'malformed');
            if (!s.closed) {
              const buf = encodeReply(errNode(`ERR Protocol error: ${cleanOneLine(parsed.error)}`), 2);
              s.bytesOut += buf.length;
              L.netOut += buf.length;
              L.totalWrites++;
              s.ending = true;
              try { socket.write(buf, () => { try { socket.destroy(); } catch { /* ignore */ } }); } catch { try { socket.destroy(); } catch { /* ignore */ } }
            }
          }
        }).catch(() => { /* keep the per-socket chain alive */ });
        s.chain = work;
        registerFn(work);
      });
    });
    server.on('error', () => { /* post-listen errors never crash the host app */ });

    function listenSelf(port, host) {
      return new Promise((resolve, reject) => {
        const onErr = (e) => reject(e);
        server.once('error', onErr);
        server.listen(port, host, () => {
          server.off('error', onErr);
          resolve(server.address() && server.address().port);
        });
      });
    }
    if (typeof ctx.listen === 'function') {
      try {
        const r = await ctx.listen(server, portWant, hostWant);
        if (typeof r === 'number') actualPort = r;
        else if (server.listening && server.address()) actualPort = server.address().port;
        else if (!server.listening) {
          // The helper may have started the listen asynchronously; give it a
          // brief chance, then fall back to a local listen.
          for (let i = 0; i < 10 && !server.listening; i++) await sleep(10);
          if (server.listening && server.address()) actualPort = server.address().port;
          else actualPort = await listenSelf(portWant, hostWant);
        }
      } catch (e) {
        if (server.listening && server.address()) actualPort = server.address().port;
        else if (!server.listening) actualPort = await listenSelf(portWant, hostWant);
        else throw e;
      }
    } else {
      actualPort = await listenSelf(portWant, hostWant);
    }
    if (typeof actualPort !== 'number' || !Number.isFinite(actualPort)) actualPort = server.address()?.port || portWant;
    L.port = actualPort;
    L.startedAt = Date.now();
    L.lastSaveSec = Math.floor(L.startedAt / 1000);

    async function raceTimeout(promises, ms) {
      let timer = null;
      const timeout = new Promise((r) => { timer = setTimeout(r, Math.max(0, ms)); });
      try { return await Promise.race([Promise.allSettled(promises), timeout]); }
      finally { if (timer) clearTimeout(timer); }
    }
    async function drainSessions() {
      const pending = [...L.sessions].map((x) => x.chain).filter(Boolean);
      if (pending.length && drainMsCfg > 0) await raceTimeout(pending, drainMsCfg);
      for (const s of [...L.sessions]) { try { s.socket.destroy(); } catch { /* ignore */ } }
      const dones = [...L.sessions].map((x) => x.donePromise).filter(Boolean);
      if (dones.length) await raceTimeout(dones, 1000);
    }
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        for (const t of emptyTimers.values()) clearTimeout(t);
        emptyTimers.clear();
        for (const k of [...L.emptyBy.keys()]) flushEmptyPending(k);
        try { server.close(() => {}); } catch { /* ignore */ }
        await drainSessions();
        try { server.close(() => {}); } catch { /* ignore */ }
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.server = server;
    closeFn.close = closeFn;
    closeFn.drain = async () => { await drainSessions(); };
    closeFn.flush = () => { for (const k of [...L.emptyBy.keys()]) flushEmptyPending(k); };
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export { redisListener as redis };
export default redisListener;
