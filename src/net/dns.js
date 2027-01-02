// Authoritative-only DNS listener (UDP + TCP).
//
// The zone is never stored: it is derived on every query from the secret-seeded
// world (domain, per-label addresses, SOA serial) plus the small static host
// list below.  Nothing is ever fetched from anywhere else and no name is ever
// chased outside the zone -- out-of-zone questions are REFUSED.  We answer
// from the wire packet alone: header, one question, and a minimal EDNS OPT.
import { createSocket } from 'node:dgram';
import { createServer as createTcpServer } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';

const TYPE = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33,
  OPT: 41, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, NULL: 10, CAA: 257,
  HTTPS: 65, SVCB: 64, IXFR: 251, AXFR: 252, ANY: 255,
};
const TYPE_NAMES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 10: 'NULL', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 41: 'OPT', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 251: 'IXFR', 252: 'AXFR', 255: 'ANY', 257: 'CAA' };
const CLASS_NAMES = { 1: 'IN', 3: 'CH', 4: 'HS', 254: 'NONE', 255: 'ANY' };
const RCODE_NAMES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];
const typeName = (t) => TYPE_NAMES[t] || `TYPE${t}`;
const className = (c) => CLASS_NAMES[c] || `CLASS${c}`;

const TTL_ZONE = 3600;
const TTL_HOST = 300;
const MAX_MESSAGE = 4096;

// Static shape of the host, mirroring the alias table the HTTP maze uses.
const CANONICAL_HOSTS = ['www', 'api', 'git', 'ci', 'store', 'metrics', 'config', 'netbox', 'sso', 'mail', 'pay', 'vpn', 'db'];
const INFRA_HOSTS = ['ns1', 'ns2', 'srv'];
const HOST_ALIASES = {
  '': 'portal', www: 'portal', portal: 'portal',
  api: 'api', git: 'git', gitlab: 'git', ci: 'ci', jenkins: 'ci', build: 'ci',
  store: 'store', s3: 'store', backup: 'store', files: 'store',
  metrics: 'metrics', grafana: 'metrics', config: 'config', consul: 'config',
  netbox: 'net', inventory: 'net', sso: 'idp', idp: 'idp', auth: 'idp', ldap: 'idp', mail: 'mail', webmail: 'mail',
  pay: 'pay', payments: 'pay', banking: 'pay', vpn: 'vpn', remote: 'vpn', db: 'db', sql: 'db',
};
const CANONICAL_OF_ROLE = { portal: 'www', api: 'api', git: 'git', ci: 'ci', store: 'store', metrics: 'metrics', config: 'config', net: 'netbox', idp: 'sso', mail: 'mail', pay: 'pay', vpn: 'vpn', db: 'db' };
const REVERSE_HOSTS = [...CANONICAL_HOSTS, ...INFRA_HOSTS];

const codedError = (code) => Object.assign(new Error(code), { code });
const isFiniteNumber = (v) => typeof v === 'number' && Number.isFinite(v);
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

// Same /64 unit and address spelling as the HTTP trap.
function plainIp(ip) {
  return String(ip || '').replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^::ffff:/, '');
}
function clientKeyOf(ip) {
  const text = plainIp(ip);
  if (!text.includes(':')) return text;
  const [head, tail] = text.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function capText(value, max) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '?').slice(0, max);
}
function hashDigest(...key) {
  return createHash('sha256').update(JSON.stringify(key)).digest();
}

function encodeName(name) {
  const labels = String(name || '').replace(/\.$/, '').split('.').filter(Boolean);
  const parts = labels.map((label) => {
    const buf = Buffer.from(label, 'latin1');
    if (buf.length > 63) throw codedError('label-too-long');
    return Buffer.concat([Buffer.from([buf.length]), buf]);
  });
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

// Strict name decoding.  Pointers are refused in questions (allowPointer=false);
// in trailing sections a bounded, loop-checked pointer is followed.
function decodeName(buf, start, allowPointer) {
  const labels = [];
  let pos = start, next = null, jumps = 0, total = 0;
  for (;;) {
    if (pos >= buf.length) throw codedError('truncated');
    const len = buf[pos];
    if (len === 0) { if (next === null) next = pos + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      if (!allowPointer) throw codedError('pointer');
      if (pos + 1 >= buf.length) throw codedError('truncated');
      const target = ((len & 0x3f) << 8) | buf[pos + 1];
      if (target >= buf.length) throw codedError('truncated');
      if (next === null) next = pos + 2;
      if (++jumps > 16) throw codedError('pointer-loop');
      pos = target;
      continue;
    }
    if ((len & 0xc0) !== 0) throw codedError('reserved');
    if (pos + 1 + len > buf.length) throw codedError('truncated');
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('latin1'));
    total += len + 1;
    if (total > 255) throw codedError('too-long');
    pos += 1 + len;
  }
  return { labels, name: labels.join('.'), nextOffset: next };
}

function parseQuestion(buf) {
  const name = decodeName(buf, 12, false);
  if (name.nextOffset + 4 > buf.length) throw codedError('truncated');
  const labels = name.labels;
  const offsets = [];
  let at = 12;
  for (const label of labels) { offsets.push(at); at += 1 + Buffer.from(label, 'latin1').length; }
  return {
    labels,
    offsets,
    name: name.name,
    qtype: buf.readUInt16BE(name.nextOffset),
    qclass: buf.readUInt16BE(name.nextOffset + 2),
    echo: Buffer.from(buf.subarray(12, name.nextOffset + 4)),
  };
}

function parseTrailing(buf, offset, arcount) {
  let pos = offset, edns = null;
  for (let i = 0; i < arcount; i++) {
    const named = decodeName(buf, pos, true);
    pos = named.nextOffset;
    if (pos + 10 > buf.length) throw codedError('truncated');
    const type = buf.readUInt16BE(pos), klass = buf.readUInt16BE(pos + 2);
    const ttl = buf.readUInt32BE(pos + 4), rdlen = buf.readUInt16BE(pos + 8);
    pos += 10;
    if (pos + rdlen > buf.length) throw codedError('truncated');
    if (type === TYPE.OPT && !edns) {
      edns = { size: klass, version: (ttl >>> 16) & 0xff, flags: ttl & 0xffff, doBit: !!(ttl & 0x8000) };
    }
    pos += rdlen;
  }
  return edns;
}

function shannonEntropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const ch of text) counts.set(ch, (counts.get(ch) || 0) + 1);
  let bits = 0;
  for (const n of counts.values()) { const p = n / text.length; bits -= p * Math.log2(p); }
  return bits;
}

function txtRdata(strings) {
  const parts = [];
  for (const value of strings) {
    let buf = Buffer.from(String(value), 'latin1');
    if (!buf.length) buf = Buffer.from([0]);
    while (buf.length > 255) { parts.push(Buffer.from([255]), buf.subarray(0, 255)); buf = buf.subarray(255); }
    parts.push(Buffer.from([buf.length]), buf);
  }
  return Buffer.concat(parts);
}

const dns = {
  name: 'dns',
  defaultPort: 53,
  transport: 'both',

  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || ctx.conf || {};
    const world = ctx.world || cfg.world || {};
    const seedObj = ctx.seed || world.seed || cfg.seed || null;
    const bootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts

    // Event sink: ctx.emit (preferred), then events/telemetry shaped shells.
    const emitFn = typeof ctx.emit === 'function' ? (ev) => ctx.emit(ev)
      : typeof ctx.events?.emit === 'function' ? (ev) => ctx.events.emit(ev)
        : typeof ctx.events?.record === 'function' ? (ev) => ctx.events.record(ev)
          : typeof ctx.telemetry?.record === 'function' ? (ev) => ctx.telemetry.record(ev)
            : typeof ctx.record === 'function' ? (ev) => ctx.record(ev)
              : () => {};
    const clientKeyFn = typeof ctx.clientKey === 'function' ? (ip) => ctx.clientKey(ip)
      : typeof ctx.tarpit?.clientKey === 'function' ? (ip) => ctx.tarpit.clientKey(ip)
        : clientKeyOf;

    // Deterministic derivation: world/seed when present, stable hash fallback.
    const primaryInt = world.int || seedObj?.int || null;
    const primaryHex = world.hex || seedObj?.hex || null;
    const deriveInt = (max, ...key) => {
      try {
        const v = primaryInt ? Number(primaryInt(max, ...key)) : NaN;
        if (Number.isFinite(v)) return ((Math.floor(v) % max) + max) % max;
      } catch { /* fall through to the hash derivation */ }
      return hashDigest('dns-fallback-int', max, ...key).readUInt32BE(0) % max;
    };
    const deriveHex = (n, ...key) => {
      try {
        const v = primaryHex ? primaryHex(n, ...key) : null;
        if (typeof v === 'string') {
          const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
          if (clean.length >= n) return clean.slice(0, n);
        }
      } catch { /* fall through */ }
      let out = '';
      for (let i = 0; out.length < n; i++) out += hashDigest('dns-fallback-hex', ...key, i).toString('hex');
      return out.slice(0, n);
    };

    const cleanDomain = (v) => (typeof v === 'string'
      ? v.trim().toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '')
      : '');
    const base = cleanDomain(world.base || world.domain || cfg.domain || ctx.domain || cfg.base) || 'example.test';
    const portal = cleanDomain(cfg.portal || ctx.portal || '') || null;
    const apexQueryLength = 12 + encodeName(base).length + 4;
    // UDP drop policy for tiny questions (see processMessage): below this many
    // bytes a UDP question cannot plausibly name a host of this zone, and any
    // useful answer would only amplify a spoofed sender.  The threshold adapts
    // down for very short zone names so the apex question itself is never tiny.
    const tinyThreshold = Math.max(17, Math.min(24, apexQueryLength - 4));

    const serialForZone = () => {
      let ymd = '20260101';
      const src = cfg.epoch ?? world.epoch ?? ctx.epoch;
      const fromDate = (d) => {
        if (Number.isFinite(d?.getTime?.())) {
          ymd = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}`;
        }
      };
      if (typeof src === 'string') {
        const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(src);
        if (m) ymd = m[1] + m[2] + m[3]; else fromDate(new Date(src));
      } else if (isFiniteNumber(src)) fromDate(new Date(src > 1e11 ? src : src * 1000));
      else if (src instanceof Date) fromDate(src);
      return Number(`${ymd}${String(1 + deriveInt(99, 'dns-soa-serial', base)).padStart(2, '0')}`) >>> 0;
    };
    const zoneSerial = serialForZone();
    const networkOctet = 16 + deriveInt(208, 'dns-ip-net', base);

    // Per-label addresses: stable for a given name, private ranges only.
    const ipCache = new Map();
    const ipFor = (ipLabel) => {
      const key = String(ipLabel || 'www').toLowerCase();
      let hit = ipCache.get(key);
      if (!hit) {
        // 10.<net>.<host>.<node>: one seeded /16 per zone, seeded host/node
        // octets, never the 0/255 network-edge shapes.
        const a = Buffer.from([10, networkOctet, 16 + deriveInt(208, 'dns-ip-a3', key), 2 + deriveInt(250, 'dns-ip-a4', key)]);
        const aaaa = Buffer.alloc(16);
        aaaa.writeUInt16BE(0xfd00, 0);
        for (let i = 1; i < 8; i++) aaaa.writeUInt16BE(deriveInt(65536, 'dns-ip6', key, i), i * 2);
        hit = { a, aaaa };
        ipCache.set(key, hit);
      }
      return hit;
    };

    const spfText = 'v=spf1 mx -all';
    const dmarcText = `v=DMARC1; p=none; rua=mailto:hostmaster@${base}`;
    const verifyText = `site-verification=${deriveHex(16, 'dns-txt-verify', base)}`;
    const soaRdata = (() => {
      const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; };
      return Buffer.concat([
        encodeName(`ns1.${base}`), encodeName(`hostmaster.${base}`),
        u32(zoneSerial), u32(7200), u32(3600), u32(1209600), u32(3600),
      ]);
    })();

    const hostNameFor = (label) => {
      try {
        if (typeof world.hostName === 'function') {
          const v = cleanDomain(world.hostName(label));
          if (v && (v === base || v.endsWith(`.${base}`))) return v;
        }
      } catch { /* use the plain form below */ }
      return label ? `${label}.${base}` : base;
    };

    const tryWorldResolve = (qname) => {
      if (typeof world.resolve !== 'function') return null;
      try {
        const out = world.resolve(qname);
        if (!out) return null;
        if (typeof out === 'string') return { label: out };
        if (typeof out === 'object') return out;
      } catch { /* treated as not accepted */ }
      return null;
    };

    // Zone membership for an in-zone qname.  `info` drives every later choice:
    // kind apex|host|dmarc|spf|srv, ipLabel for address derivation, and an
    // optional CNAME alias (isAlias) with its target kind/ip label.
    const resolveZoneName = (qname) => {
      if (qname === base) return { exists: true, kind: 'apex', ipLabel: 'www' };
      if (!qname.endsWith(`.${base}`)) return { exists: false };
      const label = qname.slice(0, -base.length - 1);
      if (label === '_http._tcp') return { exists: true, kind: 'srv' };
      if (label === '_dmarc') return { exists: true, kind: 'dmarc' };
      if (label === '_spf') return { exists: true, kind: 'spf' };
      if (label.includes('.')) {
        // Only a world that accepted this very name (its own label for it)
        // makes a multi-label name exist; aliases are all single-label.
        const accepted = tryWorldResolve(qname);
        if (typeof accepted?.label === 'string') {
          const canonical = accepted.label.toLowerCase();
          const fq = canonical === base || canonical.endsWith(`.${base}`) ? canonical : `${canonical}.${base}`;
          if (fq === qname) return { exists: true, kind: 'host', ipLabel: label };
        }
        return { exists: false };
      }
      if (portal && label === portal) {
        return { exists: true, kind: 'host', ipLabel: 'www', isAlias: true, aliasTarget: hostNameFor('www'), targetKind: 'www', targetIpLabel: 'www' };
      }
      if (INFRA_HOSTS.includes(label)) return { exists: true, kind: 'host', ipLabel: label };
      if (label === 'www' && !portal) {
        // No separate portal name configured: www is an alias of the apex.
        return { exists: true, kind: 'host', ipLabel: 'www', isAlias: true, aliasTarget: base, targetKind: 'apex', targetIpLabel: 'www' };
      }
      if (Object.hasOwn(HOST_ALIASES, label)) {
        const canonical = CANONICAL_OF_ROLE[HOST_ALIASES[label]] || label;
        const isAlias = canonical !== label;
        return {
          exists: true, kind: 'host', ipLabel: canonical, isAlias,
          aliasTarget: isAlias ? `${canonical}.${base}` : undefined,
          targetKind: 'host', targetIpLabel: canonical,
        };
      }
      // Remaining names only exist when the world accepted them under their
      // own label (validated role-env labels, opened labels).  Aliases and
      // the portal name are handled above, so a bare truthy answer from a
      // minimal world stub is never enough to invent a host.
      const accepted = tryWorldResolve(qname);
      if (typeof accepted?.label === 'string') {
        const canonical = accepted.label.toLowerCase();
        const fq = canonical === base || canonical.endsWith(`.${base}`) ? canonical : `${canonical}.${base}`;
        const ownLabel = fq === base ? '' : fq.slice(0, -base.length - 1);
        if (ownLabel === label) return { exists: true, kind: 'host', ipLabel: label };
      }
      // Validated role-env labels, when the world can mint/check them itself.
      const m = /^([a-z]+)-([a-z0-9]+)-([0-9a-f]{3})([0-9a-f]{3})$/.exec(label);
      if (m && typeof world.makeLabel === 'function') {
        try {
          if (world.makeLabel(m[1], m[2], m[3]) === label) return { exists: true, kind: 'host', ipLabel: label };
        } catch { /* not a validated label */ }
      }
      return { exists: false };
    };

    const isReverseName = (qname) => qname === 'in-addr.arpa' || qname.endsWith('.in-addr.arpa')
      || qname === 'ip6.arpa' || qname.endsWith('.ip6.arpa');
    const reverseIpBuffer = (qname) => {
      const labels = qname ? qname.split('.') : [];
      if (qname.endsWith('.in-addr.arpa') || qname === 'in-addr.arpa') {
        const prefix = labels.slice(0, -2);
        if (prefix.length !== 4 || !prefix.every((l) => /^\d{1,3}$/.test(l))) return null;
        const octets = [...prefix].reverse().map(Number);
        if (octets.some((n) => n > 255)) return null;
        return { version: 4, buf: Buffer.from(octets) };
      }
      const prefix = labels.slice(0, -2);
      if (prefix.length !== 32 || !prefix.every((l) => /^[0-9a-f]$/.test(l))) return null;
      const nibbles = [...prefix].reverse().join('');
      const buf = Buffer.alloc(16);
      for (let i = 0; i < 16; i++) buf[i] = parseInt(nibbles.slice(i * 2, i * 2 + 2), 16);
      return { version: 6, buf };
    };
    const findReverseHost = (parsed) => {
      if (!parsed) return null;
      for (const label of REVERSE_HOSTS) {
        const ips = ipFor(label);
        if ((parsed.version === 4 && ips.a.equals(parsed.buf)) || (parsed.version === 6 && ips.aaaa.equals(parsed.buf))) return label;
      }
      return null;
    };

    // Record builders.  Owners stay as dotted names; compression is applied
    // only at encode time against the question section.
    const rr = (owner, type, ttl, rdata) => ({ owner, type, ttl, rdata });
    const aRR = (owner, ipLabel) => rr(owner, TYPE.A, TTL_HOST, ipFor(ipLabel).a);
    const aaaaRR = (owner, ipLabel) => rr(owner, TYPE.AAAA, TTL_HOST, ipFor(ipLabel).aaaa);
    const nsRR = (owner, nsLabel) => rr(owner, TYPE.NS, TTL_ZONE, encodeName(`${nsLabel}.${base}`));
    const soaRR = () => rr(base, TYPE.SOA, TTL_ZONE, soaRdata);
    const mxRR = () => {
      const pref = Buffer.alloc(2); pref.writeUInt16BE(10);
      return rr(base, TYPE.MX, TTL_ZONE, Buffer.concat([pref, encodeName(`mail.${base}`)]));
    };
    const txtRR = (owner, ttl, text) => rr(owner, TYPE.TXT, ttl, txtRdata([text]));
    const srvRR = (owner) => {
      const head = Buffer.alloc(6);
      head.writeUInt16BE(0, 0); head.writeUInt16BE(5, 2); head.writeUInt16BE(80, 4);
      return rr(owner, TYPE.SRV, TTL_HOST, Buffer.concat([head, encodeName(hostNameFor('www'))]));
    };
    const glueFor = (labels) => labels.flatMap((label) => [aRR(`${label}.${base}`, label), aaaaRR(`${label}.${base}`, label)]);

    const allDirectRecords = (info, owner) => {
      const answers = [], additional = [];
      if (info.kind === 'apex') {
        answers.push(aRR(owner, 'www'), aaaaRR(owner, 'www'), nsRR(owner, 'ns1'), nsRR(owner, 'ns2'), soaRR(), mxRR(), txtRR(owner, TTL_ZONE, spfText), txtRR(owner, TTL_ZONE, verifyText));
        additional.push(...glueFor(['ns1', 'ns2', 'mail']));
      } else if (info.kind === 'dmarc') {
        answers.push(txtRR(owner, TTL_ZONE, dmarcText));
      } else if (info.kind === 'spf') {
        answers.push(txtRR(owner, TTL_ZONE, spfText));
      } else if (info.kind === 'srv') {
        answers.push(srvRR(owner));
        additional.push(aRR(hostNameFor('www'), 'www'), aaaaRR(hostNameFor('www'), 'www'));
      } else {
        answers.push(aRR(owner, info.ipLabel), aaaaRR(owner, info.ipLabel));
      }
      return { answers, additional };
    };

    const directForType = (info, owner, qtype) => {
      const answers = [], additional = [];
      const isApex = info.kind === 'apex';
      const isHost = isApex || info.kind === 'host';
      if (qtype === TYPE.A && isHost) answers.push(aRR(owner, info.ipLabel));
      else if (qtype === TYPE.AAAA && isHost) answers.push(aaaaRR(owner, info.ipLabel));
      else if (qtype === TYPE.NS && isApex) { answers.push(nsRR(owner, 'ns1'), nsRR(owner, 'ns2')); additional.push(...glueFor(['ns1', 'ns2'])); }
      else if (qtype === TYPE.SOA && isApex) answers.push(soaRR());
      else if (qtype === TYPE.MX && isApex) { answers.push(mxRR()); additional.push(...glueFor(['mail'])); }
      else if (qtype === TYPE.TXT && isApex) answers.push(txtRR(owner, TTL_ZONE, spfText), txtRR(owner, TTL_ZONE, verifyText));
      else if (qtype === TYPE.TXT && info.kind === 'dmarc') answers.push(txtRR(owner, TTL_ZONE, dmarcText));
      else if (qtype === TYPE.TXT && info.kind === 'spf') answers.push(txtRR(owner, TTL_ZONE, spfText));
      else if (qtype === TYPE.SRV && info.kind === 'srv') {
        answers.push(srvRR(owner));
        additional.push(aRR(hostNameFor('www'), 'www'), aaaaRR(hostNameFor('www'), 'www'));
      }
      return { answers, additional };
    };

    // Query plan: rcode, AA flag and the three sections (before truncation).
    const planQuery = (qname, qtype, qclass, transport) => {
      const inZone = qname === base || qname.endsWith(`.${base}`);
      const empty = { answers: [], authority: [], additional: [] };
      if (qtype === TYPE.AXFR || qtype === TYPE.IXFR) {
        return {
          ...empty, rcode: 5, aa: inZone || isReverseName(qname), outcome: 'refused',
          axfr: qtype === TYPE.AXFR, ixfr: qtype === TYPE.IXFR,
        };
      }
      if (qclass !== 1 && qclass !== 255) return { ...empty, rcode: 5, aa: false, outcome: 'refused' };

      if (isReverseName(qname)) {
        const hostLabel = findReverseHost(reverseIpBuffer(qname));
        if (!hostLabel) return { ...empty, authority: [soaRR()], rcode: 3, aa: true, outcome: 'nxdomain' };
        if (qtype === TYPE.ANY && transport === 'udp') return { ...empty, rcode: 0, aa: true, outcome: 'truncated', forceTruncated: true };
        if (qtype === TYPE.PTR || qtype === TYPE.ANY) {
          return { ...empty, answers: [rr(qname, TYPE.PTR, TTL_HOST, encodeName(hostNameFor(hostLabel)))], rcode: 0, aa: true, outcome: 'ok' };
        }
        return { ...empty, authority: [soaRR()], rcode: 0, aa: true, outcome: 'nodata' };
      }

      if (!inZone) return { ...empty, rcode: 5, aa: false, outcome: 'refused' };

      const info = resolveZoneName(qname);
      if (!info.exists) return { ...empty, authority: [soaRR()], rcode: 3, aa: true, outcome: 'nxdomain' };

      if (qtype === TYPE.ANY) {
        if (transport === 'udp') return { ...empty, rcode: 0, aa: true, outcome: 'truncated', forceTruncated: true };
        if (info.isAlias) {
          const targetInfo = { kind: info.targetKind === 'www' ? 'host' : info.targetKind, ipLabel: info.targetIpLabel };
          const all = allDirectRecords(targetInfo, info.aliasTarget);
          return {
            ...empty, answers: [rr(qname, TYPE.CNAME, TTL_HOST, encodeName(info.aliasTarget)), ...all.answers],
            additional: all.additional, rcode: 0, aa: true, outcome: 'ok',
          };
        }
        const all = allDirectRecords(info, qname);
        return { ...empty, ...all, rcode: 0, aa: true, outcome: 'ok' };
      }

      if (info.isAlias) {
        const answers = [rr(qname, TYPE.CNAME, TTL_HOST, encodeName(info.aliasTarget))];
        if (qtype === TYPE.A) answers.push(aRR(info.aliasTarget, info.targetIpLabel));
        else if (qtype === TYPE.AAAA) answers.push(aaaaRR(info.aliasTarget, info.targetIpLabel));
        return { ...empty, answers, rcode: 0, aa: true, outcome: 'ok' };
      }

      const direct = directForType(info, qname, qtype);
      if (!direct.answers.length) return { ...empty, authority: [soaRR()], rcode: 0, aa: true, outcome: 'nodata' };
      return { ...empty, ...direct, rcode: 0, aa: true, outcome: 'ok' };
    };

    // ---- response encoding (compression only in owner names) ----
    const encodeRR = (record, question) => {
      const ownerLabels = record.owner ? String(record.owner).split('.') : [];
      let ownerBuf = null;
      if (ownerLabels.length && ownerLabels.length <= question.labels.length) {
        const suffix = question.labels.slice(question.labels.length - ownerLabels.length).map((l) => l.toLowerCase()).join('.');
        if (suffix === ownerLabels.join('.').toLowerCase()) {
          const at = question.offsets[question.labels.length - ownerLabels.length];
          ownerBuf = Buffer.from([0xc0 | (at >> 8), at & 0xff]);
        }
      }
      if (!ownerBuf) ownerBuf = ownerLabels.length ? encodeName(record.owner) : Buffer.from([0]);
      const head = Buffer.alloc(10);
      head.writeUInt16BE(record.type, 0);
      head.writeUInt16BE(1, 2);
      head.writeUInt32BE(record.ttl >>> 0, 4);
      head.writeUInt16BE(record.rdata.length, 8);
      return Buffer.concat([ownerBuf, head, record.rdata]);
    };

    const assemble = ({ id, opcode, aa, truncated, rd, cd, rcode, echo, answers, authority, additional, opt }) => {
      const flags = 0x8000 | ((opcode & 0xf) << 11) | (aa ? 0x0400 : 0) | (truncated ? 0x0200 : 0)
        | (rd ? 0x0100 : 0) | (cd ? 0x0010 : 0) | (rcode & 0xf);
      const head = Buffer.alloc(12);
      head.writeUInt16BE(id & 0xffff, 0);
      head.writeUInt16BE(flags, 2);
      head.writeUInt16BE(echo ? 1 : 0, 4);
      head.writeUInt16BE(answers.length, 6);
      head.writeUInt16BE(authority.length, 8);
      head.writeUInt16BE(additional.length + (opt ? 1 : 0), 10);
      return Buffer.concat([head, echo || Buffer.alloc(0), ...answers, ...authority, ...additional, ...(opt ? [opt] : [])]);
    };

    const optBufferFor = (edns, extRcode = 0) => {
      if (!edns) return null;
      const buf = Buffer.alloc(11);
      buf.writeUInt16BE(TYPE.OPT, 1);
      buf.writeUInt16BE(clamp(Math.max(1232, edns.size || 1232), 1232, 4096), 3);
      // TTL: extended rcode in the top byte, version 0, DO cleared (no DNSSEC).
      buf.writeUInt32BE(((extRcode & 0xff) << 24) >>> 0, 5);
      return buf;
    };

    const buildForPlan = (plan, question, header, edns, meta, requestLength) => {
      const echo = question?.echo || null;
      const opt = optBufferFor(edns, plan.extRcode || 0);
      let limit;
      if (meta.transport === 'tcp') limit = MAX_MESSAGE;
      else if (edns) limit = clamp(edns.size || 512, 512, MAX_MESSAGE);
      else limit = 512;
      limit = Math.max(limit, 12 + (echo?.length || 0) + (opt ? opt.length : 0));

      const encoded = {
        answers: plan.answers.map((r) => encodeRR(r, question)),
        authority: plan.authority.map((r) => encodeRR(r, question)),
        additional: plan.additional.map((r) => encodeRR(r, question)),
      };
      const base = { id: header.id, opcode: header.opcode, aa: plan.aa, rd: header.rd, cd: header.cd, rcode: plan.rcode, echo };
      if (!plan.forceTruncated) {
        const full = assemble({ ...base, truncated: false, ...encoded, opt });
        if (full.length <= limit) {
          return { buf: full, truncated: false, counts: { an: encoded.answers.length, ns: encoded.authority.length, ar: encoded.additional.length + (opt ? 1 : 0) } };
        }
      }
      // Truncated answer: keep whole records that fit, answers first.
      const reserve = opt ? opt.length : 0;
      let used = 12 + (echo?.length || 0);
      const picked = { answers: [], authority: [], additional: [] };
      for (const section of ['answers', 'authority', 'additional']) {
        for (const buf of encoded[section]) {
          if (used + buf.length + reserve <= limit) { picked[section].push(buf); used += buf.length; }
        }
      }
      const finalOpt = opt && used + opt.length <= limit ? opt : null;
      const buf = assemble({ ...base, truncated: true, ...picked, opt: finalOpt });
      return { buf, truncated: true, counts: { an: picked.answers.length, ns: picked.authority.length, ar: picked.additional.length + (finalOpt ? 1 : 0) } };
    };

    const simpleResponse = (header, rcode, echoQuestion) => assemble({
      id: header.id, opcode: header.opcode, aa: false, truncated: false, rd: header.rd, cd: header.cd,
      rcode, echo: echoQuestion || null, answers: [], authority: [], additional: [], opt: null,
    });

    // ---- per-client state ----
    const pickNumber = (...values) => {
      for (const v of values) if (isFiniteNumber(v) && v > 0) return v;
      return null;
    };
    const udpRate = pickNumber(cfg.dnsRate, cfg.net?.dnsRate, cfg.net?.rate, cfg.rate) ?? 20;
    const udpBurst = pickNumber(cfg.dnsBurst, cfg.net?.dnsBurst, cfg.net?.burst, cfg.burst) ?? 40;
    const buckets = new Map();
    const udpAllow = (key, now) => {
      let bucket = buckets.get(key);
      if (!bucket) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        bucket = { level: udpBurst, at: now, dropped: 0 };
        buckets.set(key, bucket);
      }
      bucket.level = Math.min(udpBurst, bucket.level + ((now - bucket.at) / 1000) * udpRate);
      bucket.at = now;
      if (bucket.level < 1) { bucket.dropped++; return false; }
      bucket.level--;
      return true;
    };

    const tunnelByKey = new Map();
    const tunnelHintsFor = (key, qname, qtype, now) => {
      let entry = tunnelByKey.get(key);
      if (!entry || now - entry.start >= 60000) {
        if (!entry && tunnelByKey.size >= 20000) tunnelByKey.delete(tunnelByKey.keys().next().value);
        entry = { start: now, count: 0, names: new Set(), repeats: new Map() };
        tunnelByKey.set(key, entry);
      }
      entry.count++;
      if (entry.names.size < 5000) entry.names.add(qname);
      const repeatKey = `${qname}/${qtype}`;
      const repeats = (entry.repeats.get(repeatKey) || 0) + 1;
      if (entry.repeats.size < 5000) entry.repeats.set(repeatKey, repeats);

      const labels = qname ? qname.split('.') : [];
      const hints = [];
      if (labels.some((l) => l.length >= 20)) hints.push('long-label');
      if (qname.length >= 80) hints.push('long-name');
      if (labels.length >= 10) hints.push('many-labels');
      const encodedLabel = labels.find((l) => l.length >= 16 && /^[a-z0-9_-]+$/i.test(l)
        && (shannonEntropy(l) >= 4 || /^[0-9a-f]{20,}$/i.test(l)));
      if (encodedLabel) hints.push(shannonEntropy(encodedLabel) >= 4 ? 'high-entropy-label' : 'encoded-label');
      const longQueryType = qtype === TYPE.TXT || qtype === TYPE.NULL || qtype >= 65280;
      if (longQueryType && qname.length >= 52) hints.push(`${typeName(qtype).toLowerCase()}-long-query`);
      if (entry.names.size > 100) hints.push('many-unique-qnames');
      if (entry.count > 100) hints.push('many-queries');
      if (repeats > 20) hints.push('repeated-query');
      return hints;
    };

    const sidCache = new Map();
    const sidForKey = (plain, key) => {
      let sid = sidCache.get(key);
      if (sid) return sid;
      try {
        if (typeof ctx.sidFor === 'function') sid = String(ctx.sidFor(plain));
      } catch { sid = null; }
      if (!sid) {
        try { sid = typeof world.hex === 'function' ? String(world.hex(8, 'sid', key)) : ''; } catch { sid = ''; }
      }
      if (!sid) sid = deriveHex(8, 'sid', key);
      sid = capText(sid, 64);
      if (sidCache.size >= 20000) sidCache.delete(sidCache.keys().next().value);
      sidCache.set(key, sid);
      return sid;
    };

    let closing = false;
    let closed = false;
    const inflight = new Set();
    const track = (promise) => {
      inflight.add(promise);
      const done = () => inflight.delete(promise);
      promise.then(done, done);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(promise); } catch { /* tracking is best-effort */ }
      return promise;
    };
    const waitInflight = async (timeoutMs) => {
      while (inflight.size) {
        const settled = Promise.allSettled([...inflight]);
        if (!(timeoutMs > 0)) { await settled; break; }
        const winner = await Promise.race([
          settled.then(() => 'settled'),
          new Promise((doneFlush) => { const t = setTimeout(() => doneFlush('timeout'), timeoutMs); t.unref?.(); }),
        ]);
        if (winner === 'timeout') break;
        timeoutMs = 0;
      }
    };

    const sleep = (ms) => new Promise((doneFlush) => { const t = setTimeout(doneFlush, ms); t.unref?.(); });
    const delayForPlan = (plan) => {
      let baseMs = pickNumber(cfg.delayMs, ctx.delayMs);
      try {
        if (typeof ctx.tarpit?.delay === 'function') {
          const v = Number(ctx.tarpit.delay('dns'));
          if (Number.isFinite(v) && v > 0) baseMs = v;
        }
      } catch { /* internal jitter below still applies */ }
      if (!baseMs || baseMs <= 0) return 0;
      const factor = plan.forceTruncated || plan.rcode === 3 || plan.rcode === 5 ? 1 : plan.outcome === 'nodata' ? 0.5 : 0.25;
      return Math.random() * Math.min(baseMs, 1000) * factor;
    };

    const makeBaseEvent = (meta, started, bytesIn) => ({
      ts: started,
      rid: randomUUID(),
      sid: sidForKey(meta.plainIp, meta.key),
      ip: meta.key,
      srcIp: meta.plainIp,
      proto: 'dns',
      port: meta.localPort || 0,
      transport: meta.transport,
      conn: meta.conn,
      method: 'QUERY',
      host: 'dns',
      path: '/dns/query',
      bytesIn,
    });

    // One message in, at most one response buffer out.  Emits exactly one
    // event per message (including drops) so tests and logs stay aligned.
    const processMessage = async (buf, meta) => {
      const started = Date.now();
      const baseEvent = makeBaseEvent(meta, started, buf.length);
      const finish = (response, fields) => {
        if (!closed) {
          try {
            emitFn({
              ...baseEvent,
              ...fields,
              bytes: response ? response.length : 0,
              bytesOut: response ? response.length : 0,
            });
          } catch { /* a broken sink must not break the listener */ }
        }
        return response;
      };
      const dropFields = (hints) => ({
        ...(hints ? { tunnelHints: hints, hints, tunnel: hints.length > 0, tunnelScore: hints.length } : {}),
      });

      if (buf.length < 12) {
        return finish(null, { outcome: 'malformed', dropped: true, dropReason: 'short-packet', qname: null, qtype: null, qclass: null, rcode: null, status: null, nAnswers: 0, truncated: false });
      }
      const header = {
        id: buf.readUInt16BE(0),
        flags: buf.readUInt16BE(2),
        qd: buf.readUInt16BE(4),
        an: buf.readUInt16BE(6),
        ns: buf.readUInt16BE(8),
        ar: buf.readUInt16BE(10),
      };
      header.qr = !!(header.flags & 0x8000);
      header.opcode = (header.flags >> 11) & 0xf;
      header.rd = !!(header.flags & 0x0100);
      header.tc = !!(header.flags & 0x0200);
      header.ad = !!(header.flags & 0x0020);
      header.cd = !!(header.flags & 0x0010);
      const headerFields = {
        dnsId: header.id, opcode: header.opcode, rd: header.rd, cd: header.cd, ad: header.ad, tcIn: header.tc,
        flags: { rd: header.rd, cd: header.cd, ad: header.ad, tc: header.tc },
      };

      if (header.qr) {
        return finish(null, { ...headerFields, outcome: 'malformed', dropped: true, dropReason: 'response-packet', qname: null, qtype: null, qclass: null, rcode: null, status: null, nAnswers: 0, truncated: false });
      }
      if (header.qd !== 1) {
        const response = simpleResponse(header, 1, null);
        return finish(response, { ...headerFields, outcome: 'formerr', qname: null, qtype: null, qclass: null, rcode: 1, status: 1, nAnswers: 0, nAuthority: 0, nAdditional: 0, truncated: false, ednsSize: null });
      }

      let question;
      try {
        question = parseQuestion(buf);
      } catch (error) {
        if (error.code === 'pointer') {
          const response = simpleResponse(header, 1, null);
          return finish(response, { ...headerFields, outcome: 'formerr', malformed: true, qname: null, qtype: null, qclass: null, rcode: 1, status: 1, nAnswers: 0, nAuthority: 0, nAdditional: 0, truncated: false, ednsSize: null });
        }
        return finish(null, { ...headerFields, outcome: 'malformed', dropped: true, dropReason: error.code || 'malformed', qname: null, qtype: null, qclass: null, rcode: null, status: null, nAnswers: 0, truncated: false });
      }

      const qname = question.name.toLowerCase();
      const labels = question.labels.map((l) => l.toLowerCase());
      // Re-key question labels/offsets in lower case for suffix compression.
      question.labels = labels;
      const loggedQname = capText(qname || '.', 255);
      baseEvent.host = qname === base ? 'www'
        : labels.length && /^[a-z0-9_-]+$/.test(labels[0]) ? capText(labels[0], 63) : 'dns';
      const questionFields = {
        ...headerFields,
        qname: loggedQname,
        query: loggedQname,
        qtype: question.qtype,
        qtypeName: typeName(question.qtype),
        qclass: question.qclass,
        qclassName: className(question.qclass),
        ednsSize: null,
      };
      const logEdns = () => {
        try { return header.an === 0 && header.ns === 0 ? parseTrailing(buf, question.echo.length + 12, header.ar) : null; }
        catch { return null; }
      };

      if (meta.transport === 'udp' && buf.length > MAX_MESSAGE) {
        return finish(null, { ...questionFields, outcome: 'malformed', dropped: true, dropReason: 'too-big', rcode: null, status: null, nAnswers: 0, truncated: false });
      }
      if (meta.transport === 'udp' && buf.length < tinyThreshold) {
        const hints = tunnelHintsFor(meta.key, qname, question.qtype, started);
        const edns = logEdns();
        return finish(null, {
          ...questionFields, ednsSize: edns ? edns.size : null,
          outcome: 'dropped', dropped: true, dropReason: 'tiny-query',
          rcode: null, status: null, nAnswers: 0, truncated: false, ...dropFields(hints),
        });
      }
      if (meta.transport === 'udp' && !udpAllow(meta.key, started)) {
        const hints = tunnelHintsFor(meta.key, qname, question.qtype, started);
        const edns = logEdns();
        return finish(null, {
          ...questionFields, ednsSize: edns ? edns.size : null,
          outcome: 'rate-limited', dropped: true, dropReason: 'rate-limit',
          rcode: null, status: null, nAnswers: 0, truncated: false, ...dropFields(hints),
        });
      }

      const hints = tunnelHintsFor(meta.key, qname, question.qtype, started);

      if (header.an !== 0 || header.ns !== 0) {
        const response = simpleResponse(header, 1, question.echo);
        // Echoed-question formerr keeps AA/RD semantics of a plain header reply.
        return finish(response, { ...questionFields, outcome: 'formerr', rcode: 1, status: 1, nAnswers: 0, nAuthority: 0, nAdditional: 0, truncated: false, ...dropFields(hints) });
      }

      let edns = null;
      try {
        edns = parseTrailing(buf, 12 + question.echo.length, header.ar);
      } catch {
        const response = simpleResponse(header, 1, question.echo);
        return finish(response, { ...questionFields, outcome: 'formerr', malformed: true, rcode: 1, status: 1, nAnswers: 0, nAuthority: 0, nAdditional: 0, truncated: false, ...dropFields(hints) });
      }
      questionFields.ednsSize = edns ? edns.size : null;

      let plan;
      if (edns && edns.version > 0) {
        // RFC 6891: a higher EDNS version than we speak gets BADVERS (extended
        // rcode 16) with our OPT at version 0, like BIND.
        const inZone = qname === base || qname.endsWith(`.${base}`) || isReverseName(qname);
        plan = { answers: [], authority: [], additional: [], rcode: 0, extRcode: 1, aa: inZone, outcome: 'badvers' };
      } else if (header.opcode !== 0) {
        const inZone = qname === base || qname.endsWith(`.${base}`) || isReverseName(qname);
        plan = { answers: [], authority: [], additional: [], rcode: 4, aa: inZone, outcome: 'notimp' };
      } else {
        plan = planQuery(qname, question.qtype, question.qclass, meta.transport);
      }

      // Telemetry host: the real maze label for names that exist (aliases
      // under their canonical label), otherwise the protocol name.
      if (plan.rcode === 0 && (qname === base || qname.endsWith(`.${base}`))) {
        const info = resolveZoneName(qname);
        baseEvent.host = !info.exists ? 'dns'
          : info.kind === 'apex' ? 'www'
            : info.kind === 'host' ? capText(String(info.isAlias ? info.targetIpLabel : info.ipLabel), 63) || 'dns'
              : 'dns';
      } else if (plan.rcode === 0 && isReverseName(qname)) {
        const hostLabel = findReverseHost(reverseIpBuffer(qname));
        baseEvent.host = hostLabel ? capText(hostLabel, 63) : 'dns';
      } else {
        baseEvent.host = 'dns';
      }

      const wait = delayForPlan(plan);
      if (wait > 0.5) await sleep(wait);

      const built = buildForPlan(plan, question, header, edns, meta, buf.length);
      const outcome = built.truncated && !plan.forceTruncated && plan.rcode === 0 && plan.outcome === 'ok' ? 'truncated' : plan.outcome;
      const effectiveRcode = plan.extRcode ? ((plan.extRcode << 4) | (plan.rcode & 0xf)) : plan.rcode;
      return finish(built.buf, {
        ...questionFields,
        ednsVersion: edns ? edns.version : null,
        doBit: edns ? edns.doBit : false,
        rcode: effectiveRcode,
        rcodeName: effectiveRcode === 16 ? 'BADVERS' : RCODE_NAMES[plan.rcode] || `RCODE${plan.rcode}`,
        status: effectiveRcode,
        outcome,
        aa: !!plan.aa,
        ra: false,
        truncated: built.truncated,
        nAnswers: built.counts.an,
        nAuthority: built.counts.ns,
        nAdditional: built.counts.ar,
        ...(plan.axfr ? { axfr: true } : {}),
        ...(plan.ixfr ? { ixfr: true, axfr: true } : {}),
        ...dropFields(hints),
      });
    };

    // ---- ports / binding ----
    const portNumber = (value) => {
      try {
        const v = typeof value === 'function' ? value(cfg) : value;
        const n = Number(v);
        return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
      } catch { return null; }
    };
    const requestedPort = (() => {
      const candidates = [
        ctx.port, ctx.dnsPort, ctx.ports?.dns, cfg.net?.ports?.dns, cfg.ports?.dns,
        cfg.dnsPort, cfg.portDns, cfg.dns?.port, ctx.net?.ports?.dns,
        /^\d{1,5}$/.test(process.env.HP_DNS_PORT || '') ? Number(process.env.HP_DNS_PORT) : null,
      ];
      for (const c of candidates) { const n = portNumber(c); if (n !== null) return n; }
      return dns.defaultPort;
    })();
    const bindHost = [ctx.host, cfg.host, ctx.bind, cfg.bind, ctx.listenHost]
      .find((v) => typeof v === 'string' && v.trim()) || '127.0.0.1';

    let tcpPort = 0;
    let udpPort = 0;
    let connectionSeq = 0;
    const tcpSockets = new Set();

    const tcpServer = createTcpServer({ allowHalfOpen: true });
    tcpServer.maxConnections = isFiniteNumber(cfg.maxActive) && cfg.maxActive > 0 ? Math.max(16, cfg.maxActive * 4) : 1024;
    tcpServer.on('error', () => {});
    tcpServer.on('connection', (socket) => {
      tcpSockets.add(socket);
      const conn = `tcp-${bootTag}-${++connectionSeq}`;
      const meta = () => ({
        transport: 'tcp',
        plainIp: plainIp(socket.remoteAddress || ''),
        key: (() => { try { return String(clientKeyFn(plainIp(socket.remoteAddress || ''))); } catch { return plainIp(socket.remoteAddress || ''); } })(),
        srcPort: socket.remotePort || 0,
        conn,
        localPort: socket.localPort || tcpPort,
      });
      const idleMs = pickNumber(cfg.net?.idleMs, cfg.idleMs, ctx.idleMs) ?? 30000;
      socket.setTimeout(clamp(idleMs, 1000, 3600000), () => socket.destroy());
      let buffer = Buffer.alloc(0);
      let chain = Promise.resolve();
      let overflow = false;
      let incompleteReported = false;
      const reportIncomplete = () => {
        if (incompleteReported || !buffer.length) return;
        incompleteReported = true;
        const started = Date.now();
        if (!closed) {
          try {
            emitFn({
              ...makeBaseEvent(meta(), started, buffer.length),
              outcome: 'malformed', dropped: true, dropReason: 'incomplete-tcp-message',
              qname: null, qtype: null, qclass: null, rcode: null, status: null, nAnswers: 0, truncated: false, bytes: 0, bytesOut: 0,
            });
          } catch { /* ignore */ }
        }
      };
      socket.on('data', (chunk) => {
        if (closing || overflow) return;
        buffer = Buffer.concat([buffer, chunk]);
        while (buffer.length >= 2) {
          const len = buffer.readUInt16BE(0);
          if (len === 0) {
            buffer = buffer.subarray(2);
            const empty = Buffer.alloc(0);
            const m = meta();
            chain = chain.then(() => processMessage(empty, m)).then(() => {}, () => {});
            track(chain);
            continue;
          }
          if (len > MAX_MESSAGE) {
            overflow = true;
            const started = Date.now();
            if (!closed) {
              try {
                emitFn({
                  ...makeBaseEvent(meta(), started, 2),
                  outcome: 'malformed', dropped: true, dropReason: 'too-big',
                  qname: null, qtype: null, qclass: null, rcode: null, status: null, nAnswers: 0, truncated: false, bytes: 0, bytesOut: 0,
                });
              } catch { /* ignore */ }
            }
            buffer = Buffer.alloc(0);
            socket.destroy();
            break;
          }
          if (buffer.length < 2 + len) break;
          const message = Buffer.from(buffer.subarray(2, 2 + len));
          buffer = buffer.subarray(2 + len);
          const m = meta();
          const task = chain.then(async () => {
            const response = await processMessage(message, m);
            if (response && !socket.destroyed && socket.writable) {
              const out = Buffer.alloc(2 + response.length);
              out.writeUInt16BE(response.length, 0);
              response.copy(out, 2);
              socket.write(out);
            }
          });
          chain = task.then(() => {}, () => {});
          track(task.then(() => {}, () => {}));
        }
      });
      socket.on('end', () => {
        reportIncomplete();
        chain.then(() => { if (!socket.destroyed) socket.end(); });
      });
      socket.on('error', () => {});
      socket.on('close', () => tcpSockets.delete(socket));
    });

    let udpSocket = null;
    const makeUdpSocket = () => {
      const socket = createSocket(bindHost.includes(':') ? 'udp6' : 'udp4');
      socket.on('error', () => {});
      socket.on('message', (message, rinfo) => {
        if (closing) return;
        const plain = plainIp(rinfo.address || '');
        let key = plain;
        try { key = String(clientKeyFn(plain)); } catch { /* keep the plain address */ }
        const meta = {
          transport: 'udp', plainIp: plain, key,
          srcPort: rinfo.port || 0, conn: `udp-${bootTag}-${rinfo.port || 0}`,
          localPort: udpPort || socket.address()?.port || 0,
        };
        const task = (async () => {
          const response = await processMessage(message, meta);
          if (response && !closed) {
            try { socket.send(response, rinfo.port, rinfo.address, () => {}); } catch { /* socket went away */ }
          }
        })();
        track(task.then(() => {}, () => {}));
      });
      return socket;
    };

    const listenTcp = (port) => new Promise((doneBind, rejectBind) => {
      const onError = (error) => rejectBind(error);
      tcpServer.once('error', onError);
      try {
        tcpServer.listen(port, bindHost, () => {
          tcpServer.off('error', onError);
          tcpPort = tcpServer.address()?.port || port;
          doneBind();
        });
      } catch (error) { tcpServer.off('error', onError); rejectBind(error); }
    });
    const bindUdp = (socket, port) => new Promise((doneBind, rejectBind) => {
      const onError = (error) => rejectBind(error);
      socket.once('error', onError);
      try {
        socket.bind(port, bindHost, () => {
          socket.off('error', onError);
          udpPort = socket.address()?.port || port;
          doneBind();
        });
      } catch (error) { socket.off('error', onError); rejectBind(error); }
    });

    try {
      await listenTcp(requestedPort);
      udpSocket = makeUdpSocket();
      if (requestedPort === 0) {
        try {
          await bindUdp(udpSocket, tcpPort);
        } catch {
          try { udpSocket.close(); } catch { /* already closed */ }
          udpSocket = makeUdpSocket();
          await bindUdp(udpSocket, 0);
        }
      } else {
        await bindUdp(udpSocket, requestedPort);
      }
    } catch (error) {
      try { if (udpSocket) udpSocket.close(); } catch { /* ignore */ }
      try { tcpServer.close(); } catch { /* ignore */ }
      for (const s of tcpSockets) s.destroy();
      throw error;
    }

    const drainMsDefault = clamp(pickNumber(cfg.net?.drainMs, ctx.drainMs) ?? 5000, 0, 60000);
    let closePromise = null;
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        const tcpClosed = new Promise((doneClose) => {
          try { tcpServer.close(() => doneClose()); } catch { doneClose(); }
        });
        await waitInflight(drainMsDefault);
        closed = true;
        for (const s of [...tcpSockets]) s.destroy();
        const udpClosed = new Promise((doneClose) => {
          try { if (udpSocket) udpSocket.close(() => doneClose()); else doneClose(); }
          catch { doneClose(); }
        });
        await Promise.allSettled([tcpClosed, udpClosed]);
        buckets.clear();
        tunnelByKey.clear();
        sidCache.clear();
        tcpSockets.clear();
      })();
      return closePromise;
    };
    closeFn.close = closeFn;
    closeFn.drain = async (ms) => { await waitInflight(isFiniteNumber(ms) ? clamp(ms, 0, 60000) : drainMsDefault); };
    closeFn.flush = () => {};
    closeFn.port = udpPort;
    closeFn.udpPort = udpPort;
    closeFn.tcpPort = tcpPort;
    closeFn.ports = { dns: udpPort, udp: udpPort, tcp: tcpPort };
    return closeFn;
  },
};

export default dns;
export { dns };
