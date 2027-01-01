// Whois listener (43/TCP): one-request, passive, deterministic.
//
// Contract: export default { name:'whois', defaultPort:43, transport:'tcp',
// async start(ctx) -> closeFn } with .port (actual bound port) attached to
// the returned close function (.close/.drain/.server are attached too, the
// handle shape src/app.js expects).
//
// No banner: the client sends a single query line, we answer with a
// registry-style text record derived only from ctx.world/ctx.seed, then
// close. Nothing is ever looked up anywhere else -- this module creates no
// outbound socket; only the listening server below exists. Unknown targets
// get a plausible `No match for "...".` and nothing more (no referrals
// pointing off-host).
//
// ctx (all optional, all guarded; see docs/specs/architecture.md §1.3 and
// cheap-text.md §0/§5):
//   cfg | config            loadConfig() result (host, delayMs, rate, burst,
//                           allow.has(ip), company, epoch, domain)
//   world                   makeWorld() result (base, company, epoch, hex/
//                           int/pick/chance, resolve, hostName, person,
//                           city, date...)
//   seed                    makeSeed() result, or a secret string
//   emit(ev) | events.emit/record | telemetry.record | record(ev) | events[]
//   censor                  makeCensor(world) result (text()); rebuilt from
//                           the world when it carries hex+isToken
//   tarpit                  { after(ms,fn), delay(label), allowance(key),
//                           track(p), clientKey, plainIp } or a delay fn
//   clientKey(ip) | plainIp(ip) | sidFor(ip) | allow(ip) | registerInflight(p)
//   port | listenPort | host  explicit listen overrides (tests use port 0;
//                           cfg.net.ports.whois is honoured when present)
import { createServer, isIP } from 'node:net';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { makeCensor } from '../capture.js';

const MAX_QUERY_BYTES = 256; // cheap-text §5: read <= 256 B query line
const SCAN_PERSONS = 2048; // fallback person scan bound (logins without digits)
const BUCKET_CAP = 20000; // same map cap as the HTTP trap bucket

// Fictional registrars only -- a real brand name would be a giveaway and a
// trademark problem. None of these is a real company.
const REGISTRARS = [
  'Northwind Domains Ltd.', 'Harborlight Registry Services',
  'Aster Domain Registrar', 'Kitepoint Registrars Oy',
  'Bluefin Domain Services Ltd.', 'Saltmarsh Registrations AS',
];
const NETWORDS = ['NORTHWIND', 'HARBORLIGHT', 'ASTER', 'KITEPOINT', 'BLUEFIN', 'SALTMARSH'];
const COUNTRIES = ['FI', 'SE', 'DE', 'NL', 'LV', 'EE', 'DK', 'PL'];
const STREETS = ['Harbor Street', 'Station Road', 'Mill Lane', 'North Quay', 'Canal Street', 'Old Town Square'];
const CITIES_FALLBACK = ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku', 'Aarhus', 'Antwerp'];
const FIRST_FALLBACK = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas'];
const LAST_FALLBACK = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss'];

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const oneLine = (v, max = 120) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

function plainIpOf(ip) {
  return String(ip || '').replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^::ffff:/i, '');
}
// Same /64 unit as src/trap.js clientKey: one IPv6 client is one session.
function clientKeyOf(ip) {
  const s = plainIpOf(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function hashBuf(...key) {
  return createHash('sha256').update(JSON.stringify(key)).digest();
}
// Stable stand-ins used only when neither world nor seed carries functions
// (minimal fake ctx). The keys are namespaced so they never collide with
// world derivations; the dns-net fallback below uses the DNS module's own
// fallback key so the seeded /16 agrees even then.
function fallbackInt(max, ...key) {
  return hashBuf('whois-fallback-int', max, ...key).readUInt32BE(0) % max;
}
function fallbackHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += hashBuf(i, 'whois-fallback-hex', ...key).toString('hex');
  return out.slice(0, n);
}
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  return { hex, int, pick: (list, ...key) => list[int(list.length, ...key)], chance: (p, ...key) => int(1e6, ...key) < p * 1e6 };
}
function parseIPv4(v) {
  const parts = String(v).split('.');
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}
const sanitizeText = (s) => String(s)
  .replace(/[\t]/g, ' ')
  .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '?')
  .replace(/\s+/g, ' ')
  .trim()
  .slice(0, MAX_QUERY_BYTES);

const whois = {
  name: 'whois',
  defaultPort: 43,
  transport: 'tcp',

  async start(ctx = {}, opts = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const options = typeof opts === 'number' ? { port: opts } : (opts && typeof opts === 'object' ? opts : {});
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object') ? ctx.config : {};
    const world = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- seed/world helpers (first source that provides each function) ----
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      world.seed, world,
      (ctx.secret || cfg.secret) ? localSeed(String(ctx.secret || cfg.secret)) : null,
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const intVal = (max, ...key) => {
      const v = call(intFn, max, ...key);
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : fallbackInt(max, ...key);
    };
    const hexVal = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      if (typeof v === 'string') {
        const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
        if (clean.length >= n) return clean.slice(0, n);
      }
      return fallbackHex(n, ...key);
    };
    const pickVal = (list, ...key) => {
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[intVal(list.length, ...key)];
    };

    // ---- persona: base domain, company, epoch --------------------------------
    const cleanDomain = (v) => (typeof v === 'string'
      ? v.trim().toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '') : '');
    const base = cleanDomain(world.base || world.domain || cfg.domain || ctx.domain) || 'example.test';
    const company = oneLine(
      (typeof world.company === 'string' && world.company) ? world.company
        : (typeof cfg.company === 'string' && cfg.company) ? cfg.company
          : 'Northwind Traders', 60) || 'Northwind Traders';
    const epochMs = Number.isFinite(world.epoch) ? world.epoch
      : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
    const iso = (ms) => new Date(ms).toISOString().replace(/\.000Z$/, 'Z');

    // The seeded DNS /16 (src/net/dns.js: 10.<16+int(208,'dns-ip-net',base)>.*).
    // Re-deriving it with the DNS module's own keys keeps whois netblocks
    // coherent with the A records DNS hands out for the same secret.
    const dnsNetOctet = (() => {
      const v = call(intFn, 208, 'dns-ip-net', base);
      if (Number.isFinite(v)) return 16 + (Math.abs(Math.trunc(v)) % 208);
      return 16 + (hashBuf('dns-fallback-int', 208, 'dns-ip-net', base).readUInt32BE(0) % 208);
    })();

    // ---- people ---------------------------------------------------------------
    const normalizePerson = (p, n) => {
      if (!p || typeof p !== 'object') return null;
      const login = oneLine(p.login, 80).toLowerCase().replace(/\s+/g, '');
      if (!login) return null;
      return {
        name: oneLine(p.name, 80) || login,
        login,
        email: oneLine(p.email, 120) || `${login}@${base}`,
        team: oneLine(p.team, 60) || 'operations',
        n: Number.isFinite(n) ? n : undefined,
      };
    };
    const synthPerson = (n) => {
      const first = pickVal(FIRST_FALLBACK, 'whois', 'synth-first', n);
      const last = pickVal(LAST_FALLBACK, 'whois', 'synth-last', n);
      return normalizePerson({
        name: `${first} ${last}`,
        login: `${first[0]}${last}${n}`.toLowerCase(),
        email: `${first}.${last}${n}@${base}`.toLowerCase(),
        team: pickVal(['operations', 'platform', 'support', 'finance'], 'whois', 'synth-team', n),
      }, n);
    };
    const personByNumber = (n) => {
      if (!Number.isFinite(n)) return null;
      const p = call(world.person, n);
      if (p && typeof p === 'object') return normalizePerson(p, n);
      if (typeof world.person === 'function') return null; // world said no
      return synthPerson(n);
    };
    // Fallback scan for handles without a trailing number (and full names).
    // Built once, lazily; world logins carry their index as a suffix
    // (world.js person: `${first[0]}${last}${n}`), so most lookups below
    // are O(1) through personByNumber and never reach the scan.
    let scanMap = null;
    const scanPeople = () => {
      if (scanMap) return scanMap;
      scanMap = new Map();
      for (let n = 0; n < SCAN_PERSONS; n++) {
        let p = null;
        try { p = personByNumber(n); } catch { p = null; }
        if (!p) continue;
        for (const k of [p.login, p.email.toLowerCase(), p.name.toLowerCase()]) {
          if (k && !scanMap.has(k)) scanMap.set(k, p);
        }
      }
      return scanMap;
    };
    const handleOf = (p) => String(p.login || '').toUpperCase().replace(/[^A-Z0-9-]/g, '') || 'UNKNOWN';
    function findPerson(target) {
      const t = String(target || '').trim().toLowerCase();
      if (!t) return null;
      const local = t.includes('@') ? t.split('@')[0] : t;
      const candidates = [...new Set([t, local, t.split('-')[0], local.split('-')[0]].filter(Boolean))];
      for (const cand of candidates) {
        const m = /^(.*?)(\d+)$/.exec(cand);
        if (m) {
          const p = personByNumber(Number(m[2]));
          if (p && (p.login === cand || p.email.toLowerCase() === t || p.login === local)) return p;
        }
      }
      const scan = scanPeople();
      for (const cand of candidates) { const hit = scan.get(cand); if (hit) return hit; }
      return scan.get(t) || null;
    }

    const cityAt = (...key) => {
      const v = call(world.city, ...key);
      return (typeof v === 'string' && oneLine(v, 60)) ? oneLine(v, 60) : pickVal(CITIES_FALLBACK, 'whois', 'city', ...key);
    };
    const streetAt = (...key) => `${1 + intVal(240, 'whois', 'street-n', ...key)} ${pickVal(STREETS, 'whois', 'street', ...key)}`;
    const postalAt = (...key) => String(intVal(100000, 'whois', 'postal', ...key)).padStart(5, '0');
    const countryAt = (...key) => pickVal(COUNTRIES, 'whois', 'country', ...key);
    const phoneAt = (...key) => `+358-555-${String(intVal(10000, 'whois', 'phone', ...key)).padStart(4, '0')}`;
    const personForSlot = (...key) => personByNumber(intVal(9000, 'whois', 'person-n', ...key)) || synthPerson(0);

    // ---- records ---------------------------------------------------------------
    function domainDates(name) {
      const ageDays = 300 + intVal(3000, 'whois', 'create-age-days', name);
      const creationMs = epochMs - ageDays * 86400000 - intVal(86400, 'whois', 'create-time', name) * 1000;
      const updAgeDays = ageDays > 1 ? intVal(ageDays, 'whois', 'update-age-days', name) : 0;
      const updatedMs = epochMs - updAgeDays * 86400000 - intVal(86400, 'whois', 'update-time', name, updAgeDays) * 1000;
      const expiryMs = epochMs + (30 + intVal(700, 'whois', 'expiry-days', name)) * 86400000
        + intVal(86400, 'whois', 'expiry-time', name) * 1000;
      return { creation: iso(creationMs), updated: iso(updatedMs), expiry: iso(expiryMs) };
    }
    function domainRecord(name) {
      const dates = domainDates(name);
      const tld = (base.split('.').pop() || 'test').toUpperCase();
      const domainId = `${hexVal(16, 'whois', 'domain-id', name).toUpperCase()}-${tld}`;
      const registrar = pickVal(REGISTRARS, 'whois', 'registrar', base);
      const reg = personForSlot('domain', name, 'registrant');
      const tech = personForSlot('domain', name, 'tech');
      const admin = personForSlot('domain', name, 'admin');
      const upper = name.toUpperCase(), upperBase = base.toUpperCase();
      return [
        `Domain Name: ${upper}`,
        `Registry Domain ID: ${domainId}`,
        `Registrar: ${registrar}`,
        `Updated Date: ${dates.updated}`,
        `Creation Date: ${dates.creation}`,
        `Registry Expiry Date: ${dates.expiry}`,
        `Registrar Registration Expiration Date: ${dates.expiry}`,
        `Name Server: NS1.${upperBase}`,
        `Name Server: NS2.${upperBase}`,
        'DNSSEC: unsigned',
        `Registrant Organization: ${company}`,
        `Registrant Name: ${reg.name}`,
        `Registrant Street: ${streetAt('whois', 'domain', name, 'street')}`,
        `Registrant City: ${cityAt('whois', 'domain', name, 'city')}`,
        `Registrant Postal Code: ${postalAt('whois', 'domain', name, 'postal')}`,
        `Registrant Country: ${countryAt('whois', 'domain', name, 'country')}`,
        `Registrant Phone: ${phoneAt('whois', 'domain', name, 'phone')}`,
        `Registrant Email: ${reg.email}`,
        `Tech Contact Name: ${tech.name}`,
        `Tech Contact Email: ${tech.email}`,
        `Admin Contact Name: ${admin.name}`,
        `Admin Contact Email: ${admin.email}`,
        `Abuse Contact: abuse@${base}`,
        `>>> Last update of WHOIS database: ${iso(epochMs)} <<<`,
      ];
    }
    function ipRecord(info) {
      const { cidr, rangeStart, rangeEnd, siteKey } = info;
      const city = cityAt('whois', 'ip', siteKey, 'city');
      const cityCode = city.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 3) || 'NET';
      const netName = `${pickVal(NETWORDS, 'whois', 'netname-word', cidr)}-${cityCode}-${1 + intVal(90, 'whois', 'netname-n', cidr)}`;
      const netHandle = hexVal(8, 'whois', 'net-handle', cidr).toUpperCase();
      const orgId = hexVal(6, 'whois', 'org-id', cidr).toUpperCase();
      const dates = domainDates(cidr);
      const tech = personForSlot('ip', cidr, 'tech');
      const admin = personForSlot('ip', cidr, 'admin');
      return [
        `NetRange: ${rangeStart} - ${rangeEnd}`,
        `CIDR: ${cidr}`,
        `NetName: ${netName}`,
        `NetHandle: ${netHandle}`,
        `Organization: ${company}`,
        `OrgId: ${orgId}`,
        `Address: ${streetAt('whois', 'ip', cidr, 'street')}`,
        `City: ${city}`,
        `Postal Code: ${postalAt('whois', 'ip', cidr, 'postal')}`,
        `Country Code: ${countryAt('whois', 'ip', cidr, 'country')}`,
        `RegDate: ${dates.creation}`,
        `Updated: ${dates.updated}`,
        `Tech Contact: ${tech.name} (${handleOf(tech)})`,
        `Admin Contact: ${admin.name} (${handleOf(admin)})`,
        `Abuse Contact: abuse@${base}`,
      ];
    }
    function personRecord(p) {
      return [
        `person: ${p.name}`,
        `address: ${company}`,
        `address: ${streetAt('whois', 'person', p.login, 'street')}`,
        `address: ${cityAt('whois', 'person', p.login, 'city')} ${postalAt('whois', 'person', p.login, 'postal')} ${countryAt('whois', 'person', p.login, 'country')}`,
        `phone: ${phoneAt('whois', 'person', p.login, 'phone')}`,
        `e-mail: ${p.email}`,
        `nic-hdl: ${handleOf(p)}`,
        'source: WHOIS',
      ];
    }
    const notFoundRecord = (target) => [`No match for "${oneLine(String(target || '').replace(/"/g, "'"), MAX_QUERY_BYTES)}".`];

    // Our seeded DNS subnet: 10.<dnsNetOctet>/16 (v4) and fd00::/16 (v6,
    // the first hextet the DNS module mints). Anything else is not ours.
    function ourIp(target) {
      const v4 = parseIPv4(target);
      if (v4) {
        if (v4[0] === 10 && v4[1] === dnsNetOctet) {
          return {
            cidr: `10.${dnsNetOctet}.0.0/16`,
            rangeStart: `10.${dnsNetOctet}.0.0`,
            rangeEnd: `10.${dnsNetOctet}.255.255`,
            siteKey: `10.${dnsNetOctet}.${v4[2]}`,
          };
        }
        return null;
      }
      if (isIP(target) === 6 && /^fd00:/i.test(target)) {
        const second = /^fd00:([0-9a-f]{1,4}):/i.exec(target)?.[1] || '0';
        return {
          cidr: 'fd00::/16',
          rangeStart: 'fd00::',
          rangeEnd: 'fd00:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
          siteKey: `fd00:${second.toLowerCase()}`,
        };
      }
      return null;
    }
    const looksLikeIPv4 = (t) => /^[\d.]+$/.test(t) && t.includes('.');

    // cheap-text §5: "Our domain/subname" gets a record -- the registered
    // domain is `base`, so any name under it answers with a domain record
    // (the way thin registries answer subdomain queries with the parent
    // registration's shape). Anything outside the base is not ours.
    function domainExists(name) {
      return name === base || name.endsWith(`.${base}`);
    }

    function parseQuery(raw) {
      const tokens = String(raw || '').trim().split(/\s+/).filter(Boolean);
      const flags = [];
      let i = 0;
      while (i < tokens.length && tokens[i].startsWith('-') && tokens[i].length > 1) {
        flags.push(tokens[i].slice(0, 80));
        i++;
      }
      const rest = tokens.slice(i);
      let typeWord = null, target = rest[0] || '', lookupTarget = target;
      if (rest.length > 1 && /^(domain|nameserver|name-server|ns|server|host|hostname|org|organization|network|ip|person|handle)$/i.test(rest[0])) {
        typeWord = rest[0].toLowerCase();
        target = rest[1] || '';
        lookupTarget = typeWord === 'person' && rest.length > 2 ? rest.slice(1).join(' ') : target;
      } else if (rest.length === 2 && /^[A-Za-z]+$/.test(rest[0]) && /^[A-Za-z]+$/.test(rest[1])) {
        lookupTarget = `${rest[0]} ${rest[1]}`; // bare full name, e.g. "Anna Berg"
      }
      target = target.replace(/^\.+/, '').replace(/\.$/, '');
      lookupTarget = lookupTarget.replace(/^\.+/, '').replace(/\.$/, '');
      return { flags, typeWord, target, lookupTarget };
    }

    function lookup(parsed) {
      const { target, lookupTarget, typeWord } = parsed;
      const lower = target.toLowerCase();
      if (!target) return { kind: 'unknown', found: false, lines: notFoundRecord(target) };
      if (isIP(target) || looksLikeIPv4(target)) {
        const info = ourIp(target);
        return info
          ? { kind: 'ip', found: true, lines: ipRecord(info) }
          : { kind: 'ip', found: false, lines: notFoundRecord(target) };
      }
      if (target.includes('@')) {
        const p = findPerson(lookupTarget || target);
        if (p) return { kind: 'person', found: true, lines: personRecord(p) };
        const dom = lower.split('@').pop() || '';
        const kind = (dom === base || dom.endsWith(`.${base}`)) ? 'person' : 'unknown';
        return { kind, found: false, lines: notFoundRecord(target) };
      }
      if (typeWord === 'person' || typeWord === 'handle') {
        const p = findPerson(lookupTarget);
        return p
          ? { kind: 'person', found: true, lines: personRecord(p) }
          : { kind: 'person', found: false, lines: notFoundRecord(target) };
      }
      const forcedDomain = ['domain', 'nameserver', 'name-server', 'ns', 'server', 'host', 'hostname'].includes(typeWord);
      if (target.includes('.') || forcedDomain) {
        return domainExists(lower)
          ? { kind: 'domain', found: true, lines: domainRecord(lower) }
          : { kind: 'domain', found: false, lines: notFoundRecord(target) };
      }
      // Bare single token: a person handle/login (world logins carry the
      // index suffix, so findPerson is O(1) for real handles).
      const p = findPerson(lookupTarget);
      if (p) return { kind: 'person', found: true, lines: personRecord(p) };
      const kind = /^[a-z0-9][a-z0-9_-]*$/i.test(target) ? 'person' : 'unknown';
      return { kind, found: false, lines: notFoundRecord(target) };
    }

    // ---- emit / censor / identity ---------------------------------------------
    const emitFn = (ev) => {
      try {
        const cands = [ctx.emit, ctx.events?.emit, ctx.events?.record, ctx.telemetry?.record, ctx.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(ctx.events)) ctx.events.push(ev);
      } catch { /* telemetry must never break a session */ }
    };
    let censor = (ctx.censor && typeof ctx.censor === 'object') ? ctx.censor : null;
    if (!censor || typeof censor.text !== 'function') {
      try { censor = (typeof world.hex === 'function' && typeof world.isToken === 'function') ? makeCensor(world) : null; }
      catch { censor = null; }
    }
    const sanitizeForEvent = (s) => {
      const clean = sanitizeText(s);
      try {
        if (censor && typeof censor.text === 'function') return sanitizeText(censor.text(clean));
      } catch { return `[hidden:${typeof world.hex === 'function' ? world.hex(10, 'censor', clean) : 'whois'}]`; }
      return clean;
    };
    const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
      : (typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKeyOf);
    const keyOf = (ipPlain) => {
      const v = call(clientKeyFn, ipPlain);
      return (typeof v === 'string' && v) ? v : clientKeyOf(ipPlain);
    };
    const sidOf = (ipPlain, key) => {
      const v = call(ctx.sidFor, ipPlain);
      if (typeof v === 'string' && v) return v;
      const h = hexVal(8, 'sid', key);
      return h.length >= 8 ? h.slice(0, 8) : randomUUID().slice(0, 8);
    };
    const isAllowlisted = (ipPlain) => {
      try {
        const a = cfg.allow;
        if (!a) return false;
        if (typeof a.has === 'function') return !!a.has(ipPlain);
        if (Array.isArray(a)) return a.includes(ipPlain);
        if (a instanceof Set) return a.has(ipPlain);
      } catch { /* no usable allow list */ }
      return false;
    };

    // ---- per-IP rate limit ------------------------------------------------------
    // Precedence: allowlist > ctx.allow / tarpit.allowance (when supplied) >
    // local token bucket from cfg.rate/cfg.burst (the trap knobs).
    const pickNumber = (candidates, def) => {
      for (const c of candidates) if (typeof c === 'number' && Number.isFinite(c)) return c;
      return def;
    };
    const rateCfg = pickNumber([ctx.rate, cfg.rate], 25);
    const burstCfg = Math.max(1, Math.trunc(pickNumber([ctx.burst, cfg.burst], 80)) || 80);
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
      if (isAllowlisted(ipPlain)) return true;
      try {
        if (typeof ctx.allow === 'function') return ctx.allow(ipPlain) !== false;
        if (typeof ctx.tarpit?.allowance === 'function') return ctx.tarpit.allowance(key, Date.now()) !== false;
        if (typeof ctx.tarpit?.allow === 'function') return ctx.tarpit.allow(key) !== false;
      } catch { /* fall through to the local bucket */ }
      return bucketAllow(key, Date.now());
    }

    // ---- tarpit delay -------------------------------------------------------------
    // Before the response, scaled by cfg.delayMs: the spec range 0.5-2 s at
    // the default 250 ms knob, proportionally less for smaller knobs, capped
    // at 5 s. delayMs === 0 disables it entirely (tests stay fast). An
    // integrator tarpit wins when it can time the wait itself (after/delay).
    const delayMsCfg = pickNumber([cfg.delayMs, ctx.delayMs], 250);
    const delayScale = delayMsCfg === 0 ? 0 : Math.min(2, Math.max(0, delayMsCfg / 250));
    async function tarpitWait() {
      if (!delayScale) return;
      const ms = Math.min(5000, Math.round((500 + Math.random() * 1500) * delayScale));
      if (!(ms > 0)) return;
      const t = ctx.tarpit;
      try {
        if (t && typeof t === 'object' && typeof t.after === 'function') {
          await new Promise((resolveWait) => {
            let done = false;
            const fin = () => { if (!done) { done = true; clearTimeout(fallback); resolveWait(); } };
            const fallback = setTimeout(fin, ms);
            fallback.unref?.();
            try {
              const r = t.after(ms, fin); // app.js tarpit accepts (ms, fn) and (fn, ms)
              if (r && typeof r.then === 'function') r.then(fin, fin);
            } catch { fin(); }
          });
          return;
        }
        const custom = (t && typeof t === 'object' && typeof t.delay === 'function') ? t.delay
          : (typeof t === 'function' ? t : (typeof ctx.delay === 'function' ? ctx.delay : null));
        if (custom) {
          const r = await custom.call(t && typeof t === 'object' ? t : ctx, 'whois');
          if (typeof r === 'number' && r > 0) { await sleep(Math.min(r, 5000)); return; }
          if (r !== undefined) return; // promise/value already waited
          await sleep(ms); // delay hook waited nothing: apply the cfg-scaled wait
          return;
        }
      } catch { /* a broken tarpit must not break the answer */ }
      await sleep(ms);
    }
    const dripMsOf = () => (delayScale ? Math.round(2 + Math.random() * 8 * delayScale) : 0);

    // ---- port / host / limits ------------------------------------------------------
    const pickPort = (candidates) => {
      for (const c of candidates) if (Number.isInteger(c) && c >= 0 && c <= 65535) return c;
      return 43;
    };
    const ctxPortFn = typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port;
    const bindPort = pickPort([
      options.port, ctxPortFn, ctx.listenPort,
      cfg.net?.ports?.whois, cfg.ports?.whois, cfg.whoisPort, cfg.hpWhoisPort, cfg.HP_WHOIS_PORT,
    ]);
    const bindHost = String(options.host || ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');
    const idleMs = (() => {
      const v = pickNumber([ctx.idleMs, options.idleMs, cfg.net?.idleMs, cfg.idleMs], 10000);
      return v > 0 ? v : 10000;
    })();
    const drainMsDefault = (() => {
      const v = pickNumber([ctx.drainMs, cfg.net?.drainMs], 5000);
      return v >= 0 ? v : 5000;
    })();
    const maxActive = (() => {
      const v = Math.trunc(pickNumber([cfg.maxActive], 300));
      return v > 0 ? v : 300;
    })();

    let actualPort = bindPort;
    let connCounter = 0;
    const sockets = new Set(), inflight = new Set();

    function handleConnection(socket) {
      const ipPlain = plainIpOf(socket.remoteAddress || '');
      const key = keyOf(ipPlain);
      const sid = sidOf(ipPlain, key);
      const rid = randomUUID();
      const conn = `${Date.now().toString(36)}-${++connCounter}`;
      const startedAt = Date.now();
      let bytesIn = 0, bytesOut = 0;
      let buf = Buffer.alloc(0);
      let processed = false, emitted = false, closed = false, truncated = false;
      let idleTimer = null, finishDone;
      const done = new Promise((r) => { finishDone = r; });
      sockets.add(socket);
      inflight.add(done);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(done); } catch { /* optional */ }
      try { if (ctx.tarpit && typeof ctx.tarpit === 'object' && typeof ctx.tarpit.track === 'function') ctx.tarpit.track(done); } catch { /* optional */ }

      const clearIdle = () => { if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; } };
      const baseEvent = (extra) => ({
        ts: startedAt, rid, sid, ip: key, srcIp: ipPlain,
        proto: 'whois', port: actualPort, transport: 'tcp', conn,
        method: 'QUERY', host: 'whois', path: '/whois/query',
        ...extra,
      });
      const emitOnce = (extra) => {
        if (emitted) return;
        emitted = true;
        emitFn(baseEvent({
          durationMs: Date.now() - startedAt, bytesIn, bytesOut, ...extra,
        }));
      };
      const armIdle = () => {
        clearIdle();
        if (processed || closed) return;
        idleTimer = setTimeout(() => {
          if (processed || closed) return;
          emitOnce({
            status: 408, outcome: 'timeout', kind: 'unknown',
            found: false, matched: false, query: sanitizeForEvent(buf.toString('latin1')),
            ...(truncated ? { truncated: true } : {}),
          });
          try { socket.destroy(); } catch { /* gone */ }
        }, idleMs);
        idleTimer.unref?.();
      };

      async function processQuery(lineBuf, wasTruncated) {
        if (processed) return;
        processed = true;
        truncated = wasTruncated;
        clearIdle();
        const rawLine = lineBuf.toString('latin1').replace(/\r$/, '');
        const parsed = parseQuery(sanitizeText(rawLine));
        let result;
        try {
          result = lookup(parsed);
        } catch {
          result = { kind: 'unknown', found: false, lines: notFoundRecord(parsed.target) };
        }
        const empty = !rawLine.trim();
        await tarpitWait();
        const lines = result.lines;
        const dripMs = dripMsOf();
        try {
          for (let li = 0; li < lines.length; li++) {
            if (socket.destroyed || !socket.writable) break;
            const text = `${lines[li]}\r\n`;
            bytesOut += Buffer.byteLength(text);
            socket.write(text);
            if (li < lines.length - 1 && dripMs > 0) await sleep(dripMs);
          }
        } catch { /* peer went away mid-answer */ }
        emitOnce({
          status: empty ? 400 : result.found ? 200 : 404,
          outcome: empty ? 'malformed' : truncated ? 'too-big' : result.found ? 'ok' : 'not-found',
          kind: result.kind, found: result.found, matched: result.found,
          query: sanitizeForEvent(rawLine),
          ...(parsed.target ? { target: sanitizeText(parsed.target) } : {}),
          ...(parsed.flags.length ? { flags: parsed.flags } : {}),
          ...(truncated ? { truncated: true } : {}),
        });
        try { if (!socket.destroyed && socket.writable) socket.end(); } catch { /* gone */ }
      }

      socket.setNoDelay?.(true);
      socket.on('data', (chunk) => {
        if (processed || closed) return;
        bytesIn += chunk.length;
        armIdle();
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        const lf = buf.indexOf(0x0a);
        if (lf >= 0) {
          let line = buf.subarray(0, lf);
          const over = line.length > MAX_QUERY_BYTES;
          if (over) line = line.subarray(0, MAX_QUERY_BYTES);
          buf = Buffer.alloc(0);
          void processQuery(line, over);
        } else if (buf.length > MAX_QUERY_BYTES) {
          const line = buf.subarray(0, MAX_QUERY_BYTES);
          buf = Buffer.alloc(0);
          void processQuery(line, true);
        }
      });
      socket.on('end', () => {
        if (processed || closed) return;
        const line = buf.length > MAX_QUERY_BYTES ? buf.subarray(0, MAX_QUERY_BYTES) : buf;
        const over = buf.length > MAX_QUERY_BYTES;
        buf = Buffer.alloc(0);
        void processQuery(line, over);
      });
      socket.on('error', () => { /* the close handler settles the session */ });
      socket.on('close', () => {
        closed = true;
        clearIdle();
        sockets.delete(socket);
        inflight.delete(done);
        finishDone();
      });
      armIdle();

      if (!allowedIp(ipPlain, key)) {
        emitOnce({
          status: 429, outcome: 'refused', dropReason: 'rate-limit', kind: 'unknown',
          found: false, matched: false, query: '',
        });
        try { socket.destroy(); } catch { /* gone */ }
      }
    }

    // allowHalfOpen: a client may half-close after its line (nc, whois(1)
    // pipes); the answer must still be writable, then we end our side.
    const server = createServer({ allowHalfOpen: true }, (socket) => {
      try { handleConnection(socket); } catch { try { socket.destroy(); } catch { /* gone */ } }
    });
    server.maxConnections = Math.max(64, maxActive * 4);
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(bindPort, bindHost, () => {
        server.off('error', rejectListen);
        server.on('error', () => {});
        const addr = server.address();
        if (addr && typeof addr === 'object') actualPort = addr.port;
        resolveListen();
      });
    });

    async function drain(deadlineMs) {
      const limit = (typeof deadlineMs === 'number' && deadlineMs >= 0) ? deadlineMs : drainMsDefault;
      let timer;
      const timeout = new Promise((r) => { timer = setTimeout(r, limit); });
      await Promise.race([Promise.allSettled([...inflight]), timeout]);
      clearTimeout(timer);
      if (sockets.size) {
        for (const s of [...sockets]) { try { s.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...inflight]);
      }
    }
    let closePromise = null;
    const close = () => {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        const serverClosed = new Promise((r) => {
          try { server.close(() => r()); } catch { r(); }
        });
        for (const s of [...sockets]) { try { s.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...inflight]);
        await serverClosed;
      })();
      return closePromise;
    };
    close.port = actualPort;
    close.close = close;
    close.drain = drain;
    close.flush = () => {};
    close.server = server;
    close.address = () => server.address();
    return close;
  },
};

export { whois };
export default whois;
