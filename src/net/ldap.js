// LDAP honeypot listener (389/tcp): minimal passive BER/LDAP subset.
//
// Contract: default export { name:'ldap', defaultPort:389, transport:'tcp',
// async start(ctx) -> closeFn } with closeFn.port attached (also .server,
// .close, .drain, .flush for integrators expecting the handle shape).
//
// ctx (every field optional; both shapes from docs/specs/architecture.md
// and the cheap-text/PLAN convention are adapted):
//   cfg | config            loadConfig() result (delayMs, host, net.ports.ldap)
//   world                   makeWorld() result: hex/int/pick, base, company,
//                           person(n)->{name,login,email,team}, hostName
//   seed                    makeSeed() result, used when world is absent
//   emit(ev)                | events.emit/record | telemetry.record | events[]
//   capture(entry)          | capture.record/emit | captures[]
//   censor                  makeCensor() result; marks are recomputed with
//                           world.hex(10,'censor',v) when mark() is absent
//   sidFor(ip) | clientKey(ip) | plainIp(ip) | allow(ip)
//   tarpit.delay(label) | tarpit.track(p) | registerInflight(p)
//   port / listenPort / host  explicit listen overrides (tests use port 0)
//
// Subset implemented (RFC 4511 wire subset, ldapsearch-compatible):
//   - BER TLV: short/long lengths (long up to 4 bytes), constructed tags,
//     depth cap, 64 KB/message cap; indefinite length and bad framing are
//     malformed -> event + close. TCP split/coalesce framing supported.
//   - BindRequest: version + DN captured; simple auth password is kept only
//     as a keyed censor mark (never in events/capture, never logged raw).
//     Policy per proxy-decoy.md infra: simple binds are decoy-accepted
//     (anonymous and named alike) with a uniform delay independent of DN,
//     password emptiness or outcome, so there is no timing oracle. SASL and
//     other auth choices get authMethodNotSupported (8) after the same delay.
//   - SearchRequest: base/scope/sizeLimit/typesOnly/filter/attrs parsed.
//     Filter subset actually evaluated: and/or/not, equality, approxMatch,
//     presence, substrings (initial/any/final), >=, <=, extensibleMatch
//     (dnAttrs ignored). Unknown filter forms match nothing. Scope is
//     enforced over the fake directory; a nonexistent base -> noSuchObject
//     (32) with the nearest existing matchedDN. sizeLimit caps entries and
//     then done=4. Otherwise SearchResultDone is success (0).
//   - Directory is deterministic from the world: rootDSE (""), the dc= base
//     entry, ou=people/ou=groups/ou=nodes, one inetOrgPerson per world
//     person (uid/cn/mail/title/ou), one group per team, one device node per
//     well-known host label. Requested attributes are honoured ('*' = all,
//     '+' = operational/rootDSE attrs, otherwise only those present).
//   - Unbind closes with no response. Abandon is a true no-op. Modify/Add/
//     Del/ModDN/Compare get unwillingToPerform (53) paired responses.
//   - ExtendedRequest: WhoAmI (RFC 4532) is answered success with the bound
//     DN as authzId (empty for anonymous), so stock ldapwhoami works.
//     Everything else (incl. StartTLS OID 1.3.6.1.4.1.1466.20037) gets
//     unavailable (52). No STARTTLS in v1: it is never advertised in the
//     rootDSE supportedExtension, and a StartTLS demand additionally closes
//     the connection after the error response (no TLS upgrade exists).
//
// Safety: this module opens only its listening socket. No outbound
// connections, no DNS, no filesystem access, no STARTTLS.
import { createServer } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import { makeCensor } from '../capture.js';

const MAX_PACKET = 64 * 1024;
const MAX_DEPTH = 24;
const MAX_BUFFER = 256 * 1024;
const DEFAULT_PORT = 389;
const STARTTLS_OID = '1.3.6.1.4.1.1466.20037';

const sleepCap = 10000;
const B = (s) => Buffer.from(String(s), 'utf8');
const clean = (v, n = 500) => String(v ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, n);
const shaHex = (n, ...key) => {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
};
const shaInt = (max, ...key) => (max > 0 ? parseInt(shaHex(12, ...key), 16) % max : 0);

function plainIp(ip) { return String(ip || '').replace(/^::ffff:/i, ''); }
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function numIn(cands, def) {
  for (const v of cands) if (typeof v === 'number' && Number.isFinite(v)) return v;
  return def;
}
function portIn(cands) {
  for (const v of cands) {
    const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return DEFAULT_PORT;
}

// ---------------------------------------------------------------------------
// BER encoding
class BerError extends Error {
  constructor(code) { super(code); this.code = code; }
}
function berLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) { return Buffer.concat([Buffer.from([tag & 0xff]), berLen(content.length), content]); }
const seqOf = (...parts) => tlv(0x30, Buffer.concat(parts));
const setOf = (...parts) => tlv(0x31, Buffer.concat(parts));
const octetStr = (v) => tlv(0x04, Buffer.isBuffer(v) ? v : B(v));
function intContent(n) {
  let v = BigInt(Math.trunc(Number(n) || 0));
  if (v === 0n) return Buffer.from([0]);
  const neg = v < 0n;
  if (neg) v = -v;
  const bytes = [];
  for (let x = v; x > 0n; x >>= 8n) bytes.unshift(Number(x & 0xffn));
  // Minimal signed encoding for the non-negative values emitted here.
  if (!neg && (bytes[0] & 0x80)) bytes.unshift(0);
  if (neg) { // two's complement - only for tiny emitted negatives (none today)
    let c = 0;
    for (let i = bytes.length - 1; i >= 0; i--) { bytes[i] = (~bytes[i] + c) & 0xff; c = bytes[i] === 0xff ? 1 : 0; }
    if (!(bytes[0] & 0x80)) bytes.unshift(0xff);
  }
  return Buffer.from(bytes);
}
const intTLV = (n) => tlv(0x02, intContent(n));
const enumTLV = (n) => tlv(0x0a, intContent(n));
const boolTLV = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const appCons = (tag, ...parts) => tlv(0x60 | tag, Buffer.concat(parts));
function ldapResult(tag, code, matchedDn = '', diag = '') {
  return appCons(tag, enumTLV(code), octetStr(matchedDn), octetStr(diag));
}

// ---------------------------------------------------------------------------
// BER decoding: headerAt -> {need} | header, parseNodeTree for a whole buffer.
function headerAt(buf, off) {
  if (off >= buf.length) return { need: true };
  const b0 = buf[off];
  if (b0 === 0x00) throw new BerError('bad-tag'); // EOC / reserved
  const cls = b0 >> 6, constructed = !!(b0 & 0x20);
  let tagNum = b0 & 0x1f, pos = off + 1;
  if (tagNum === 0x1f) { // multi-byte tag number, base-128, capped
    tagNum = 0;
    for (let i = 0; i < 5; i++) {
      if (pos >= buf.length) return { need: true };
      const c = buf[pos++];
      tagNum = tagNum * 128 + (c & 0x7f);
      if (tagNum > 100000) throw new BerError('bad-tag');
      if (!(c & 0x80)) break;
      if (i === 4) throw new BerError('bad-tag');
    }
  }
  if (pos >= buf.length) return { need: true };
  const lb = buf[pos++];
  let len;
  if (lb === 0x80) throw new BerError('indefinite-length');
  else if (lb < 0x80) len = lb;
  else {
    const n = lb & 0x7f;
    if (n === 0) throw new BerError('indefinite-length');
    if (n > 4) throw new BerError('length-too-large');
    if (pos + n > buf.length) return { need: true };
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
    if (len > MAX_PACKET) throw new BerError('oversize-length');
  }
  return { cls, constructed, tagNum, tagByte: b0, len, headerLen: pos - off, contentStart: pos, total: (pos - off) + len };
}
function parseNodeTree(buf, start, end, depth) {
  if (depth > MAX_DEPTH) throw new BerError('depth-exceeded');
  const h = headerAt(buf.subarray(start, end), 0);
  if (h.need) throw new BerError('truncated');
  const nodeEnd = start + h.total;
  if (nodeEnd > end) throw new BerError('truncated');
  const node = {
    tagByte: h.tagByte, cls: h.cls, constructed: h.constructed, tagNum: h.tagNum,
    start, contentStart: start + h.headerLen, end: nodeEnd,
    value: () => buf.subarray(start + h.headerLen, nodeEnd),
    children: null,
  };
  if (node.constructed) {
    node.children = [];
    let pos = node.contentStart;
    while (pos < nodeEnd) {
      const child = parseNodeTree(buf, pos, nodeEnd, depth + 1);
      node.children.push(child);
      pos = child.end;
    }
    if (pos !== nodeEnd) throw new BerError('truncated');
  }
  return node;
}
function tryParseMessage(buf) {
  if (!buf.length) return null;
  if (buf[0] !== 0x30) throw new BerError('bad-outer-tag'); // LDAPMessage is a SEQUENCE
  const h = headerAt(buf, 0);
  if (h.need) return null;
  if (buf.length < h.total) return null;
  return { node: parseNodeTree(buf, 0, h.total, 0), total: h.total };
}
const nodeText = (node) => clean(node.value().toString('utf8'), 8192);
function nodeInt(node) {
  const v = node.value();
  if (!v.length || v.length > 8) throw new BerError('bad-integer');
  let r = 0n;
  for (const b of v) r = (r << 8n) | BigInt(b);
  if (v[0] & 0x80) r -= 1n << BigInt(v.length * 8);
  const n = Number(r);
  if (!Number.isFinite(n)) throw new BerError('bad-integer');
  return n;
}
const nodeBool = (node) => node.value().some((b) => b !== 0);

// ---------------------------------------------------------------------------
// DN helpers (normalisation only; escapes kept verbatim, trimmed + lowered)
function splitRdns(dn) {
  const out = [];
  let cur = '', esc = false;
  for (const ch of String(dn)) {
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\') { cur += ch; esc = true; continue; }
    if (ch === ',') { out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  out.push(cur);
  return out;
}
function normDn(dn) {
  const s = String(dn ?? '').trim();
  if (!s) return '';
  return splitRdns(s).map((rdn) => {
    const eq = rdn.indexOf('=');
    if (eq < 0) return rdn.trim().toLowerCase();
    return `${rdn.slice(0, eq).trim().toLowerCase()}=${rdn.slice(eq + 1).trim().toLowerCase()}`;
  }).join(',');
}
function parentOfNorm(ndn) {
  if (!ndn) return null;
  const parts = splitRdns(ndn);
  return parts.length > 1 ? parts.slice(1).join(',') : '';
}
const isSelfOrDesc = (ndn, nbase) => nbase === '' || ndn === nbase || ndn.endsWith(`,${nbase}`);

// ---------------------------------------------------------------------------
// Filter: parse a BER node into a plain object, render for events, evaluate.
function parseFilter(node) {
  if (node.cls !== 2) throw new BerError('bad-filter'); // context-specific
  const kids = node.children || [];
  const attrVal = () => {
    if (kids.length < 2) throw new BerError('bad-filter');
    return { attr: nodeText(kids[0]), value: nodeText(kids[1]) };
  };
  switch (node.tagNum) {
    case 0: return { type: 'and', subs: kids.map(parseFilter) };
    case 1: return { type: 'or', subs: kids.map(parseFilter) };
    case 2:
      if (!kids.length) throw new BerError('bad-filter');
      return { type: 'not', sub: parseFilter(kids[0]) };
    case 3: return { type: 'eq', ...attrVal() };
    case 5: return { type: 'ge', ...attrVal() };
    case 6: return { type: 'le', ...attrVal() };
    case 8: return { type: 'approx', ...attrVal() };
    case 7: return { type: 'present', attr: nodeText(node) };
    case 4: {
      if (kids.length < 2) throw new BerError('bad-filter');
      const attr = nodeText(kids[0]);
      const parts = kids[1].children || [];
      const f = { type: 'substring', attr, initial: null, any: [], final: null };
      for (const p of parts) {
        if (p.tagNum === 0) f.initial = nodeText(p);
        else if (p.tagNum === 1) f.any.push(nodeText(p));
        else if (p.tagNum === 2) f.final = nodeText(p);
      }
      return f;
    }
    case 9: {
      const f = { type: 'extensible', attr: '', value: '', matchingRule: '' };
      for (const c of kids) {
        if (c.tagNum === 1) f.matchingRule = nodeText(c);
        else if (c.tagNum === 2) f.attr = nodeText(c);
        else if (c.tagNum === 3) f.value = nodeText(c);
        // tag 4 (dnAttrs boolean) is ignored: documented above.
      }
      return f;
    }
    default: return { type: 'unsupported', tag: node.tagNum };
  }
}
const escFilterVal = (v) => String(v).replace(/[\x00()\\*]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
function renderFilter(f) {
  let s = '';
  switch (f.type) {
    case 'and': s = `(&${f.subs.map(renderFilter).join('')})`; break;
    case 'or': s = `(|${f.subs.map(renderFilter).join('')})`; break;
    case 'not': s = `(!${renderFilter(f.sub)})`; break;
    case 'eq': s = `(${f.attr}=${escFilterVal(f.value)})`; break;
    case 'approx': s = `(${f.attr}~=${escFilterVal(f.value)})`; break;
    case 'ge': s = `(${f.attr}>=${escFilterVal(f.value)})`; break;
    case 'le': s = `(${f.attr}<=${escFilterVal(f.value)})`; break;
    case 'present': s = `(${f.attr}=*)`; break;
    case 'substring': {
      const pat = `${f.initial ?? ''}*${f.any.join('*')}${f.any.length ? '*' : ''}${f.final ?? ''}`;
      s = `(${f.attr}=${escFilterVal(pat)})`;
      break;
    }
    case 'extensible': s = f.attr ? `(${f.attr}=${escFilterVal(f.value)})` : `(*=${escFilterVal(f.value)})`; break;
    default: s = '(unknown)';
  }
  return s.slice(0, 500);
}
function matchSubstring(value, f) {
  const s = String(value).toLowerCase();
  let pos = 0;
  if (f.initial) {
    const ini = f.initial.toLowerCase();
    if (!s.startsWith(ini)) return false;
    pos = ini.length;
  }
  for (const part of f.any) {
    const p = part.toLowerCase();
    const idx = s.indexOf(p, pos);
    if (idx < 0) return false;
    pos = idx + p.length;
  }
  if (f.final) {
    const fin = f.final.toLowerCase();
    if (!s.endsWith(fin)) return false;
    if (s.length - fin.length < pos) return false;
  }
  return true;
}
function evalFilter(f, entry) {
  const get = (attr) => entry.attrMap.get(String(attr).trim().toLowerCase());
  const valsEq = (attr, value) => {
    const a = get(attr);
    return !!a && a.values.some((v) => String(v).toLowerCase() === String(value).toLowerCase());
  };
  switch (f.type) {
    case 'and': return f.subs.every((x) => evalFilter(x, entry));
    case 'or': return f.subs.some((x) => evalFilter(x, entry));
    case 'not': return !evalFilter(f.sub, entry);
    case 'eq': case 'approx': return valsEq(f.attr, f.value);
    case 'present': { const a = get(f.attr); return !!a && a.values.length > 0; }
    case 'substring': { const a = get(f.attr); return !!a && a.values.some((v) => matchSubstring(v, f)); }
    case 'ge': { const a = get(f.attr); return !!a && a.values.some((v) => String(v).toLowerCase() >= String(f.value).toLowerCase()); }
    case 'le': { const a = get(f.attr); return !!a && a.values.some((v) => String(v).toLowerCase() <= String(f.value).toLowerCase()); }
    case 'extensible':
      if (f.attr) return valsEq(f.attr, f.value);
      return entry.attrs.some((a) => a.values.some((v) => String(v).toLowerCase() === String(f.value).toLowerCase()));
    default: return false;
  }
}

// ---------------------------------------------------------------------------
// Deterministic fake directory, derived only from the world.
function buildDirectory(env) {
  const { wInt, wPick, world, baseDN, domain, companyName } = env;
  const org = clean(companyName, 120) || 'Example Org';
  const dcFirst = String(domain).split('.')[0] || 'example';
  const entries = [];
  const add = (dn, attrs) => {
    const list = attrs.map(([type, values, operational]) => ({
      type: String(type), values: (Array.isArray(values) ? values : [values]).map((v) => clean(v, 500)),
      operational: !!operational,
    }));
    const attrMap = new Map(list.map((a) => [a.type.toLowerCase(), a]));
    entries.push({ dn, normDn: normDn(dn), attrs: list, attrMap });
  };
  add('', [
    ['namingContexts', [baseDN], true],
    ['defaultNamingContext', [baseDN], true],
    ['supportedLDAPVersion', ['3'], true],
    ['supportedFeatures', ['1.3.6.1.4.1.4203.1.5.1'], true],
    ['supportedExtension', ['1.3.6.1.4.1.4203.1.11.3'], true], // WhoAmI only (StartTLS deliberately not advertised)
    ['objectClass', ['top'], true],
  ]);
  add(baseDN, [
    ['objectClass', ['top', 'dcObject', 'organization']],
    ['dc', [dcFirst]],
    ['o', [org]],
  ]);
  for (const ou of ['people', 'groups', 'nodes']) {
    add(`ou=${ou},${baseDN}`, [['objectClass', ['top', 'organizationalUnit']], ['ou', [ou]]]);
  }
  // People: world.person(seed) when available, else world.one, else synthetic.
  const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
  const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];
  const TITLES = ['Systems Administrator', 'Mail Administrator', 'Support Engineer', 'Operations Lead', 'Software Developer', 'Account Manager', 'Infrastructure Engineer'];
  const teamsSeen = [];
  const people = [];
  const usedLogins = new Set();
  const count = 6 + wInt(5, 'ldap-people-count');
  for (let i = 0; i < count; i++) {
    let p = null;
    try { if (typeof world?.person === 'function') p = world.person(wInt(9000, 'ldap-person-n', i)); } catch { p = null; }
    if (!p || !p.login) { try { if (typeof world?.one === 'function') p = world.one('ldap', 'person', i); } catch { p = null; } }
    let name, login, email, team;
    if (p && p.login) {
      name = clean(p.name || p.login, 120); login = clean(p.login, 80).toLowerCase();
      email = clean(p.email || `${login}@${domain}`, 160); team = clean(p.team || 'operations', 80);
    } else {
      const fn = wPick(FIRST, 'ldap-first', i), ln = wPick(LAST, 'ldap-last', i);
      name = `${fn} ${ln}`; login = `${fn[0]}${ln}${i}`.toLowerCase(); email = `${login}@${domain}`;
      team = clean(wPick(['operations', 'platform', 'support', 'finance'], 'ldap-team', i), 80);
    }
    if (usedLogins.has(login)) login = `${login}${i}`;
    usedLogins.add(login);
    if (!teamsSeen.includes(team)) teamsSeen.push(team);
    const title = clean(wPick(TITLES, 'ldap-title', login), 120);
    const parts = name.split(/\s+/).filter(Boolean);
    const dn = `uid=${login},ou=people,${baseDN}`;
    people.push({ dn, login, team });
    add(dn, [
      ['objectClass', ['top', 'person', 'organizationalPerson', 'inetOrgPerson']],
      ['cn', [name]], ['sn', [parts[parts.length - 1] || name]], ['givenName', [parts[0] || name]],
      ['uid', [login]], ['mail', [email]], ['title', [title]], ['ou', [team]], ['department', [team]],
    ]);
  }
  for (const team of teamsSeen) {
    const members = people.filter((p) => p.team === team).map((p) => p.dn);
    add(`cn=${team},ou=groups,${baseDN}`, [
      ['objectClass', ['top', 'groupOfNames']], ['cn', [team]], ...(members.length ? [['member', members]] : []),
    ]);
  }
  for (const label of ['www', 'mail', 'sso', 'api', 'git', 'vpn', 'db']) {
    let host = `${label}.${domain}`;
    try { if (typeof world?.hostName === 'function') host = clean(world.hostName(label), 160); } catch { /* keep */ }
    host = host.replace(/:\d+$/, '');
    const a = 10, b = wInt(256, 'ldap-node-b', label), c = wInt(256, 'ldap-node-c', label), d = 1 + wInt(254, 'ldap-node-d', label);
    add(`cn=${host},ou=nodes,${baseDN}`, [
      ['objectClass', ['top', 'device']], ['cn', [host]], ['ou', ['nodes']],
      ['description', [`${label} node`]], ['ipHostNumber', [`${a}.${b}.${c}.${d}`]],
    ]);
  }
  return entries;
}

// ---------------------------------------------------------------------------
const ldap = {
  name: 'ldap',
  defaultPort: DEFAULT_PORT,
  transport: 'tcp',
  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || {};
    let W = ctx.world || ctx.W || null;
    if (!W && ctx.seed && typeof ctx.seed.hex === 'function') W = ctx.seed;
    if (!W && typeof ctx.hex === 'function') W = { hex: ctx.hex, int: ctx.int, pick: ctx.pick, chance: ctx.chance, same: ctx.same };
    if (!W) W = {};
    const wHex = (n, ...k) => {
      try { if (typeof W.hex === 'function') return String(W.hex(n, ...k)); } catch { /* fall through */ }
      return shaHex(n, 'ldap-fallback', ...k);
    };
    const wInt = (max, ...k) => {
      if (!(max > 0)) return 0;
      try {
        if (typeof W.int === 'function') { const v = W.int(max, ...k); if (Number.isFinite(v)) return Math.abs(Math.trunc(v)) % max; }
      } catch { /* fall through */ }
      return shaInt(max, 'ldap-fallback', ...k);
    };
    const wPick = (list, ...k) => {
      try { if (typeof W.pick === 'function') { const v = W.pick(list, ...k); if (list.includes(v)) return v; } } catch { /* fall through */ }
      return list[wInt(list.length, ...k) % list.length];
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
        const c = ctx.captureEntry || ctx.capture || null;
        if (typeof c === 'function') c(entry);
        else if (Array.isArray(c)) c.push(entry);
        else if (c && typeof c.record === 'function') c.record(entry);
        else if (c && typeof c.emit === 'function') c.emit(entry);
      } catch { /* ignore */ }
    };
    let censor = ctx.censor || ctx.world?.censor || null;
    if (typeof censor === 'function') censor = { text: censor };
    if (!censor || (typeof censor.text !== 'function' && typeof censor.mark !== 'function')) {
      try { censor = (typeof W.hex === 'function' && typeof W.isToken === 'function') ? makeCensor(W) : censor; } catch { censor = null; }
    }
    const markOf = (v) => {
      const s = String(v);
      try { if (typeof censor?.mark === 'function') return String(censor.mark(s)); } catch { /* fall through */ }
      try { if (typeof ctx.mark === 'function') return String(ctx.mark(s)); } catch { /* fall through */ }
      try { if (typeof W.hex === 'function') return `[hidden:${W.hex(10, 'censor', s)}]`; } catch { /* fall through */ }
      return `[hidden:${shaHex(10, 'censor', s)}]`;
    };
    const censorText = (s, n = 500) => {
      let out = String(s ?? '');
      // Fail closed: a configured censor that throws must not leak raw text.
      try { if (typeof censor?.text === 'function') out = String(censor.text(out)); } catch { return clean(markOf(out), n); }
      return clean(out, n);
    };
    const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
      : typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKeyOf;
    const plainIpFn = typeof ctx.plainIp === 'function' ? ctx.plainIp
      : typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp;
    const sidForFn = typeof ctx.sidFor === 'function' ? ctx.sidFor
      : typeof ctx.tarpit?.sidFor === 'function' ? ctx.tarpit.sidFor : null;
    const sidFor = (key) => {
      try { if (sidForFn) return String(sidForFn(key)); } catch { /* fall through */ }
      try { if (typeof W.hex === 'function') return W.hex(8, 'sid', key); } catch { /* fall through */ }
      return shaHex(8, 'sid', key);
    };
    // Gate only on an explicit ctx/tarpit refusal. cfg.allow.has(ip) is a
    // trusted-IP bypass list in trap.js, never a deny list: an empty list
    // must not refuse everyone.
    const deniedFn = (ip) => {
      try {
        if (typeof ctx.allow === 'function' && ctx.allow(ip) === false) return true;
        if (typeof ctx.tarpit?.allow === 'function' && ctx.tarpit.allow(ip) === false) return true;
      } catch { /* ignore */ }
      return false;
    };
    const tarpitDelayFn = typeof ctx.tarpit?.delay === 'function' ? ctx.tarpit.delay
      : typeof ctx.tarpit === 'function' ? ctx.tarpit
      : typeof ctx.delay === 'function' ? ctx.delay
      : typeof ctx.tarpitDelay === 'function' ? ctx.tarpitDelay : null;
    const registerFn = (p) => {
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* ignore */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p); } catch { /* ignore */ }
    };

    const delayMsCfg = numIn([cfg.delayMs, ctx.delayMs], 250);
    const delayFactor = delayMsCfg === 0 ? 0 : Math.min(4, Math.max(0.25, delayMsCfg / 250));
    const idleMs = numIn([cfg.ldapIdleMs, cfg.net?.idleMs, cfg.idleMs, ctx.idleMs], 60000);
    const drainMs = numIn([cfg.net?.drainMs, cfg.drainMs, ctx.drainMs], 5000);
    const maxActive = Math.max(1, Math.trunc(numIn([cfg.maxActive, ctx.maxActive], 300) || 300));
    const portWant = portIn([ctx.port, ctx.listenPort, cfg.net?.ports?.ldap, cfg.ldapPort, cfg.HP_LDAP_PORT, cfg.hpLdapPort]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    const domain = (() => {
      const raw = String(W.base || cfg.domain || 'example.test').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
      return /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(raw) ? raw : 'example.test';
    })();
    const baseDN = domain.split('.').map((l) => `dc=${l}`).join(',');
    const companyName = typeof cfg.company === 'string' && cfg.company ? cfg.company
      : typeof W.company === 'string' && W.company ? W.company : 'Example Org';
    const directory = buildDirectory({ wInt, wPick, world: W, baseDN, domain, companyName });
    const byNormDn = new Map(directory.map((e) => [e.normDn, e]));
    const matchedDnFor = (nbase) => {
      let cur = nbase;
      while (cur) {
        const hit = byNormDn.get(cur);
        if (hit) return hit.dn;
        cur = parentOfNorm(cur);
      }
      return '';
    };

    const sessions = new Set();
    const perKey = new Map();
    let boundPort = portWant;
    let closingServer = false;

    async function delayFor(s, label, defMs) {
      if (s.closed) return;
      if (delayMsCfg === 0) return;
      let ms = Math.round((Number(defMs) || 0) * delayFactor);
      try {
        if (tarpitDelayFn) {
          const r = tarpitDelayFn(label);
          if (typeof r === 'number' && Number.isFinite(r)) ms = r;
          else if (r && typeof r.then === 'function') { await r; return; }
        }
      } catch { /* fall back to scaled default */ }
      ms = Math.max(0, Math.min(Number(ms) || 0, sleepCap));
      if (ms <= 0 || s.closed) return;
      await new Promise((resolve) => {
        const rec = { resolve, timer: null };
        rec.timer = setTimeout(() => { s.sleepers.delete(rec); resolve(); }, ms);
        rec.timer.unref?.();
        s.sleepers.add(rec);
      });
    }
    function emit(s, fields) {
      const ev = {
        ts: Date.now(), rid: s.rid, sid: s.sid, ip: s.ipKey, conn: s.rid,
        proto: 'ldap', host: 'ldap', port: boundPort, transport: 'tcp',
        ...fields,
      };
      emitFn(ev);
      return ev;
    }
    function capture(s, fields) {
      // Structured fields only: never raw BER (a BindRequest carries a password).
      captureFn({ ts: evTs(), rid: s.rid, sid: s.sid, ip: s.ipKey, port: boundPort, conn: s.connId, proto: 'ldap', ...fields });
    }
    const evTs = () => Date.now();

    function cleanup(s) {
      if (s.cleaned) return;
      s.cleaned = true; s.closed = true;
      if (s.idleTimer) clearTimeout(s.idleTimer);
      for (const r of s.sleepers) { clearTimeout(r.timer); try { r.resolve(); } catch { /* ignore */ } }
      s.sleepers.clear();
      sessions.delete(s);
      const n = (perKey.get(s.ipKey) || 1) - 1;
      if (n > 0) perKey.set(s.ipKey, n); else perKey.delete(s.ipKey);
      s._doneResolve();
    }
    function touchIdle(s) {
      if (s.idleTimer) clearTimeout(s.idleTimer);
      if (!idleMs || idleMs <= 0 || s.closed || s.closing) return;
      s.idleTimer = setTimeout(() => {
        if (s.closed || s.closing) return;
        emit(s, { method: 'CLOSE', path: '/ldap/close', status: 408, reason: 'idle-timeout', result: 'fail' });
        terminate(s, true);
      }, idleMs);
      s.idleTimer.unref?.();
    }
    function terminate(s, destroy = false) {
      if (s.closed || s.closing) return;
      s.closing = true;
      if (s.idleTimer) clearTimeout(s.idleTimer);
      try { if (destroy) s.socket.destroy(); else s.socket.end(); } catch { /* ignore */ }
      const t = setTimeout(() => { try { if (!s.socket.destroyed) s.socket.destroy(); } catch { /* ignore */ } cleanup(s); }, 250);
      t.unref?.();
      s.timers.add(t);
    }
    function malformed(s, code) {
      if (s.closed || s.closing) return;
      const fields = {
        method: 'MALFORMED', path: '/ldap/malformed', status: 400,
        result: 'malformed', error: clean(code || 'malformed-ber', 80),
        bytesIn: s.bytesIn,
      };
      emit(s, fields);
      capture(s, fields);
      terminate(s, true);
    }
    function writeBuf(s, buf) {
      if (s.closed || s.closing || s.socket.destroyed) return;
      s.bytesOut += buf.length;
      try { s.socket.write(buf); } catch { /* socket going away */ }
    }
    function sendOp(s, msgId, opBuf) {
      writeBuf(s, seqOf(intTLV(msgId), opBuf));
    }

    function selectAttrs(entry, requested, typesOnly) {
      const req = requested.map((a) => String(a));
      const lowers = new Set(req.map((a) => a.toLowerCase()));
      const wantAll = req.length === 0 || lowers.has('*');
      const wantPlus = lowers.has('+');
      return entry.attrs.filter((a) => {
        if (wantAll) return true;
        if (lowers.has(a.type.toLowerCase())) return true;
        if (wantPlus && a.operational) return true;
        return false;
      }).map((a) => ({ type: a.type, values: typesOnly ? [] : a.values }));
    }
    function entryMessage(entry, requested, typesOnly) {
      const attrs = selectAttrs(entry, requested, typesOnly);
      return appCons(4, octetStr(entry.dn), seqOf(...attrs.map((a) => seqOf(octetStr(a.type), setOf(...a.values.map(octetStr))))));
    }

    async function handleBind(s, msgId, op) {
      const kids = op.children || [];
      if (kids.length < 3) throw new BerError('bad-bind-request');
      if (kids[0].cls !== 0 || kids[0].tagNum !== 2) throw new BerError('bad-bind-request');
      const version = nodeInt(kids[0]);
      const dn = clean(nodeText(kids[1]), 500);
      const auth = kids[2];
      let authMethod = 'unsupported', mechanism = '', password = null, resultCode, diag = '', authOk = false;
      if (auth.cls === 2 && auth.tagNum === 0) { // simple [0] OCTET STRING
        authMethod = 'simple';
        password = auth.value().toString('utf8');
        if (version < 1 || version > 3) { resultCode = 2; diag = 'protocol version not supported'; }
        else { resultCode = 0; authOk = true; }
      } else if (auth.cls === 2 && auth.tagNum === 3) { // sasl [3] SaslCredentials
        authMethod = 'sasl';
        const ck = auth.children || [];
        if (ck.length) mechanism = clean(nodeText(ck[0]), 120);
        resultCode = 8; diag = 'SASL authentication not supported';
      } else {
        resultCode = 8; diag = 'authentication method not supported';
      }
      const mark = password ? markOf(password) : null;
      const anonymous = authMethod === 'simple' && !dn && !password;
      const fields = {
        method: 'BIND', path: '/ldap/bind', status: authOk ? 200 : 401,
        version, dn, user: dn, bindDn: dn, authMethod,
        ...(mechanism ? { mechanism } : {}),
        anonymous, authOk, result: authOk ? 'success' : 'fail', resultCode,
        ...(mark ? { passMark: mark, credMark: mark } : {}),
      };
      emit(s, fields);
      capture(s, { method: 'BIND', dn, authMethod, anonymous, authOk, resultCode, ...(mark ? { passMark: mark } : {}) });
      await delayFor(s, 'bind', 120); // uniform: same for anonymous/named/SASL/bad password
      if (s.closed || s.closing) return;
      s.boundDn = dn; s.authed = authOk;
      sendOp(s, msgId, ldapResult(1, resultCode, '', diag));
    }

    async function handleSearch(s, msgId, op) {
      const kids = op.children || [];
      if (kids.length < 8) throw new BerError('bad-search-request');
      const baseObject = clean(nodeText(kids[0]), 500);
      let scope = kids[1].cls === 0 && kids[1].tagNum === 10 ? nodeInt(kids[1]) : 2;
      if (![0, 1, 2].includes(scope)) scope = 2; // unknown scope: wildcard-subtree decision
      const sizeLimit = kids[3].tagNum === 2 ? nodeInt(kids[3]) : 0;
      const typesOnly = kids[5].tagNum === 1 ? nodeBool(kids[5]) : false;
      const filter = parseFilter(kids[6]);
      const attrKids = kids[7].children || [];
      const requested = attrKids.map((a) => clean(nodeText(a), 120)).filter(Boolean).slice(0, 100);
      const nbase = normDn(baseObject);

      let candidates;
      if (scope === 0) candidates = directory.filter((e) => e.normDn === nbase);
      else if (scope === 1) candidates = directory.filter((e) => parentOfNorm(e.normDn) === nbase);
      else candidates = directory.filter((e) => isSelfOrDesc(e.normDn, nbase));

      const baseMissing = nbase !== '' && !byNormDn.has(nbase) && candidates.length === 0;
      const matched = baseMissing ? [] : candidates.filter((e) => evalFilter(filter, e));
      let resultCode = 0, diag = '';
      let returned = matched;
      if (baseMissing) { resultCode = 32; diag = 'No such object'; returned = []; }
      else if (sizeLimit > 0 && matched.length > sizeLimit) {
        returned = matched.slice(0, sizeLimit);
        resultCode = 4; diag = 'Size limit exceeded';
      }
      const fields = {
        method: 'SEARCH', path: '/ldap/search',
        status: resultCode === 0 ? 200 : resultCode === 32 ? 404 : 500,
        baseObject, base: baseObject, scope, sizeLimit, typesOnly,
        filter: renderFilter(filter), filterType: filter.type,
        attrs: requested, attributes: requested,
        entriesReturned: returned.length, result: resultCode === 0 ? 'success' : 'fail', resultCode,
        ...(s.boundDn ? { bindDn: s.boundDn } : {}),
      };
      emit(s, fields);
      capture(s, { method: 'SEARCH', base: baseObject, scope, filter: fields.filter, attrs: requested, entriesReturned: returned.length, resultCode });
      await delayFor(s, 'search', 80);
      if (s.closed || s.closing) return;
      for (const e of returned) {
        if (s.closed || s.closing) return;
        sendOp(s, msgId, entryMessage(e, requested, typesOnly));
      }
      sendOp(s, msgId, ldapResult(5, resultCode, resultCode === 32 ? matchedDnFor(nbase) : '', diag));
    }

    function handleExtended(s, msgId, op) {
      const kids = op.children || [];
      let requestName = '';
      for (const c of kids) if (c.cls === 2 && c.tagNum === 0) requestName = clean(nodeText(c), 200);
      const isStartTls = requestName === STARTTLS_OID;
      // WhoAmI (RFC 4532): stock ldapwhoami does exactly this one extended
      // operation - answer success with the bound DN as authzId (empty for
      // anonymous). Every other extended op stays 52.
      const isWhoAmI = requestName === '1.3.6.1.4.1.4203.1.11.16' || requestName === '1.3.6.1.4.1.4203.1.11.3';
      if (isWhoAmI) {
        const authzId = s.authed && s.boundDn ? `dn:${s.boundDn}` : '';
        const fields = {
          method: 'EXTENDED', path: '/ldap/extended', status: 200,
          requestName, oid: requestName, resultCode: 0, result: 'success', whoami: true,
          ...(authzId ? { authzId } : {}),
        };
        emit(s, fields);
        capture(s, fields);
        sendOp(s, msgId, appCons(24, enumTLV(0), octetStr(''), octetStr(''),
          tlv(0x8a, B(requestName)), tlv(0x8b, B(authzId))));
        return;
      }
      const fields = {
        method: 'EXTENDED', path: '/ldap/extended', status: 500,
        requestName, oid: requestName, resultCode: 52, result: 'fail',
        ...(isStartTls ? { startTls: true } : {}),
      };
      emit(s, fields);
      capture(s, fields);
      sendOp(s, msgId, ldapResult(24, 52, '', 'extensions not available'));
      if (isStartTls) terminate(s, false); // no TLS upgrade in v1; close plausibly
    }

    const PAIRED = new Map([[6, 'MODIFY'], [8, 'ADD'], [10, 'DELETE'], [12, 'MODDN'], [14, 'COMPARE']]);
    async function handleMessage(s, root) {
      const kids = root.children || [];
      if (kids.length < 2) throw new BerError('bad-ldap-message');
      const idNode = kids[0];
      if (idNode.cls !== 0 || idNode.tagNum !== 2) throw new BerError('bad-message-id');
      const msgId = nodeInt(idNode);
      if (msgId < 0 || msgId > 2147483647) throw new BerError('bad-message-id');
      const op = kids[1];
      if (op.cls !== 1) throw new BerError('bad-protocol-op'); // application class
      // controls (kids[2], context [0]) are accepted and ignored.
      switch (op.tagNum) {
        case 0: return handleBind(s, msgId, op);
        case 2: { // UnbindRequest: no response, close.
          emit(s, { method: 'UNBIND', path: '/ldap/unbind', status: 200, result: 'success' });
          terminate(s, false);
          return;
        }
        case 3: return handleSearch(s, msgId, op);
        case 16: return; // AbandonRequest: no-op, no response, no event.
        case 23: return handleExtended(s, msgId, op);
        default: {
          if (PAIRED.has(op.tagNum)) {
            const name = PAIRED.get(op.tagNum);
            emit(s, { method: name, path: `/ldap/${name.toLowerCase()}`, status: 501, result: 'fail', resultCode: 53 });
            sendOp(s, msgId, ldapResult(op.tagNum + 1, 53, '', 'operation not supported'));
            return;
          }
          throw new BerError('unknown-protocol-op');
        }
      }
    }

    async function processQueue(s) {
      if (s.processing) return;
      s.processing = true;
      try {
        while (!s.closed && !s.closing) {
          let parsed;
          try { parsed = tryParseMessage(s.buf); }
          catch (e) { malformed(s, e.code || 'malformed-ber'); break; }
          if (!parsed) break;
          s.buf = s.buf.subarray(parsed.total);
          touchIdle(s);
          try { await handleMessage(s, parsed.node); }
          catch (e) {
            if (e instanceof BerError) malformed(s, e.code);
            else malformed(s, 'internal');
            break;
          }
        }
      } finally {
        s.processing = false;
        if (!s.closed && !s.closing && s.buf.length) { /* more may have arrived */ }
      }
    }

    const server = createServer((socket) => {
      let remote = '';
      try { remote = plainIp(socket.remoteAddress || ''); } catch { remote = ''; }
      let ipKey = remote;
      try { ipKey = clean(String(clientKeyFn(remote) || remote), 120); } catch { ipKey = clientKeyOf(remote); }
      if (closingServer || sessions.size >= maxActive || (perKey.get(ipKey) || 0) >= 16) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const s = {
        socket, rid: randomUUID(), connId: socket.remotePort || 0,
        sid: sidFor(ipKey), ipKey, remote,
        buf: Buffer.alloc(0), processing: false,
        bytesIn: 0, bytesOut: 0, closed: false, closing: false, cleaned: false,
        sleepers: new Set(), timers: new Set(), idleTimer: null,
        boundDn: '', authed: false,
        _doneResolve: null, done: null,
      };
      s.done = new Promise((r) => { s._doneResolve = r; });
      sessions.add(s);
      perKey.set(ipKey, (perKey.get(ipKey) || 0) + 1);
      registerFn(s.done);
      if (deniedFn(remote) || deniedFn(ipKey)) {
        emit(s, { method: 'CONNECT', path: '/ldap/connect', status: 403, result: 'refused' });
        try { socket.destroy(); } catch { /* ignore */ }
        cleanup(s);
        return;
      }
      emit(s, { method: 'CONNECT', path: '/ldap/connect', status: 200, result: 'success' });
      touchIdle(s);
      socket.on('data', (chunk) => {
        if (s.closed || s.closing) return;
        s.bytesIn += chunk.length;
        s.buf = s.buf.length ? Buffer.concat([s.buf, chunk]) : Buffer.from(chunk);
        touchIdle(s);
        if (s.buf.length > MAX_BUFFER) { malformed(s, 'oversize-buffer'); return; }
        processQueue(s).catch(() => malformed(s, 'internal'));
      });
      socket.on('error', () => { /* close follows; never crash on a client reset */ });
      socket.on('close', () => {
        for (const t of s.timers) clearTimeout(t);
        cleanup(s);
      });
    });
    server.on('error', () => { /* listen errors surface via the listen promise below */ });

    await new Promise((resolve, reject) => {
      const onErr = (e) => { server.off('listening', onOk); reject(e); };
      const onOk = () => { server.off('error', onErr); resolve(); };
      server.once('error', onErr);
      server.once('listening', onOk);
      try { server.listen(portWant, hostWant); } catch (e) { server.off('error', onErr); server.off('listening', onOk); reject(e); }
    });
    try { const addr = server.address(); if (addr && typeof addr === 'object') boundPort = addr.port; } catch { /* keep */ }

    let closePromise = null;
    async function drain() {
      const deadline = Date.now() + Math.max(0, drainMs);
      while (sessions.size && Date.now() < deadline) {
        await Promise.race([Promise.allSettled([...sessions].map((x) => x.done)), new Promise((r) => setTimeout(r, 25))]);
      }
    }
    async function closeAll() {
      if (closePromise) return closePromise;
      closingServer = true;
      closePromise = (async () => {
        try { server.close(); } catch { /* ignore */ }
        for (const s of [...sessions]) terminate(s, true);
        await drain();
        for (const s of [...sessions]) cleanup(s);
      })();
      return closePromise;
    }
    closeAll.port = boundPort;
    closeAll.server = server;
    closeAll.close = closeAll;
    closeAll.drain = drain;
    closeAll.flush = async () => {};
    return closeAll;
  },
};

export default ldap;
