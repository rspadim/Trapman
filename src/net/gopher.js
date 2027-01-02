// Gopher listener (RFC 1436, docs/specs/cheap-text.md section 7): one
// request per connection, menus and files rendered deterministically from
// ctx.world/seed. No outbound connections and no filesystem access:
// selectors only ever resolve against the generated tree below, and every
// client is answered locally, then the socket is closed.
import net from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import { makeSeed } from '../seed.js';
import { makeContentStore } from '../contentstore.js';

const MAX_LINE_BYTES = 1024; // serveOnce first-line cap (cheap-text section 0)
const MAX_SELECTOR_CHARS = 255; // RFC 1436 selector limit
const MAX_BUFFER_BYTES = 2048;
const MAX_MENU_ITEMS = 100;
const MAX_FILE_LINES = 60;
const HOST_ROLES = ['www', 'api', 'git', 'ci', 'store', 'metrics', 'config', 'mail', 'sso', 'vpn', 'db', 'pay'];
const HOST_ENVS = ['stg', 'dev', 'ops', 'eu1', 'legacy'];
const DEFAULT_SITES = [
  ['gdn', 'Gdansk'], ['mma', 'Malmo'], ['ham', 'Hamburg'], ['rtm', 'Rotterdam'],
  ['rix', 'Riga'], ['tku', 'Turku'], ['aar', 'Aarhus'], ['anr', 'Antwerp'],
  ['bio', 'Bilbao'], ['trs', 'Trieste'], ['got', 'Gothenburg'], ['hel', 'Helsinki'],
];
const DOCS = [
  { file: 'index.txt', title: 'Document index' },
  { file: 'readme.txt', title: 'Reading this archive' },
  { file: 'notices.txt', title: 'Office notices' },
  { file: 'handbook.txt', title: 'Staff handbook excerpt' },
  { file: 'honeytoken.txt', title: 'Internal memo - distribution list only' },
];
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss'];

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/i, '');
// An IPv6 client owns a whole /64, so that is the unit of a session (trap.js).
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function hashHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
}
const hashInt = (max, ...key) => parseInt(hashHex(12, ...key), 16) % max;
const cleanField = (v, max = 180) => String(v ?? '')
  .replace(/[\t\r\n\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
// The maze HTTP port the menus point at, when cfg resolves one; else 8088.
function resolveHttpPort(cfg) {
  for (const cand of [cfg?.publicPort, cfg?.port, cfg?.httpPort, cfg?.net?.ports?.http]) {
    const n = Number(cand);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) return n;
  }
  return 8088;
}

export const gopher = {
  name: 'gopher',
  defaultPort: 70,
  transport: 'tcp',

  async start(ctx = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const world = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- seed / world helpers (first source that provides each function) ----
    const seedSources = [
      typeof ctx.seed === 'string' ? makeSeed(ctx.seed) : ctx.seed,
      world.seed,
      (typeof world.hex === 'function' || typeof world.int === 'function') ? world : null,
      makeSeed(String(ctx.secret || cfg.secret || 'gopher-fallback-secret')),
    ].filter((s) => s && typeof s === 'object');
    const call = (fn, ...args) => { try { return typeof fn === 'function' ? fn(...args) : undefined; } catch { return undefined; } };
    const firstFn = (name) => { for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s); return null; };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick');
    const hexVal = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      return typeof v === 'string' && v.length >= n ? v.slice(0, n) : hashHex(n, ...key);
    };
    const intVal = (max, ...key) => {
      const v = call(intFn, max, ...key);
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : hashInt(max, ...key);
    };
    const pickVal = (list, ...key) => {
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[intVal(list.length, ...key)];
    };

    const base = cleanField(world.base || cfg.domain || ctx.domain || 'tarnwick.localhost', 120)
      .toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '') || 'tarnwick.localhost';
    const company = cleanField(cfg.company || world.company || 'Tarnwick Freight', 60) || 'Tarnwick Freight';
    const epoch = typeof world.epoch === 'number' && Number.isFinite(world.epoch)
      ? world.epoch : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
    const httpPort = resolveHttpPort(cfg);
    const scheme = ['http', 'https'].includes(cfg.scheme) ? cfg.scheme : 'http';
    const hostNameOf = (label) => {
      const v = cleanField(call(world.hostName, label), 160).replace(/:\d+$/, '');
      if (v) return v;
      return label ? `${label}.${base}` : base;
    };
    const dateStr = (...key) => {
      let v = call(world.daysAgo, 30, ...key);
      if (typeof v !== 'string') v = call(world.date, 365, ...key);
      if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v)) return v.slice(0, 10);
      return new Date(epoch - 30 * 86400e3).toISOString().slice(0, 10);
    };
    function personAt(...key) {
      let p = call(world.one, 'gopher', ...key);
      if (!p || !p.login) p = call(world.person, intVal(9000, 'gopher-person', ...key));
      if (!p || !p.login) {
        const first = pickVal(FIRST, 'gopher-first', ...key), last = pickVal(LAST, 'gopher-last', ...key);
        const n = intVal(9000, 'gopher-person-n', ...key);
        p = { name: `${first} ${last}`, login: `${first[0]}${last}${n}`.toLowerCase(), email: `${first}.${last}${n}@${base}`.toLowerCase(), team: 'Operations' };
      }
      const team = cleanField(p.team || 'Operations', 60);
      return {
        name: cleanField(p.name || p.login, 80),
        login: cleanField(p.login, 80),
        email: cleanField(p.email || `${p.login}@${base}`, 120),
        team: team || 'Operations',
      };
    }

    // Shared content store behind TRAP_CONTENTSTORE (cfg.contentStore) only;
    // off by default so the docs/ files below keep their legacy lines.
    const contentStoreOn = [cfg.contentStore, ctx.contentStore].some((v) => v === true || v === 1 || v === '1');
    const contentStore = contentStoreOn
      ? makeContentStore((world && (world.hex || world.int)) ? world : {
        hex: hexVal, int: intVal, pick: pickVal, epoch, base,
        person: (n) => personAt('contentstore', n),
        date: (daysBack, ...k) => new Date(epoch - intVal(Math.max(1, Math.floor(daysBack * 86400)), 'contentstore', 'date', ...k) * 1000).toISOString().replace('.000', ''),
      }, { cfg })
      : null;

    // ---- deterministic tree: sites, hosts, docs, files ----------------------
    function sitesList() {
      let raw = call(world.sites);
      const out = [], seen = new Set();
      const add = (code, name) => {
        const c = cleanField(String(code || ''), 20).toLowerCase();
        if (!/^[a-z0-9-]+$/.test(c) || seen.has(c)) return;
        seen.add(c);
        out.push([c, cleanField(name || c, 60) || c.toUpperCase()]);
      };
      if (Array.isArray(raw)) {
        for (const e of raw) {
          if (Array.isArray(e)) add(e[0], e[1]);
          else if (typeof e === 'string') { const [c, ...rest] = e.split(/\s+/); add(c, rest.join(' ')); }
          else if (e && typeof e === 'object') add(e.code || e[0], e.name || e.city);
          if (out.length >= 24) break;
        }
      }
      if (!out.length) for (const [c, n] of DEFAULT_SITES) add(c, n);
      return out;
    }
    const SITES = sitesList();
    const siteByCode = new Map(SITES.map(([c, n]) => [c, n]));
    const hostCache = new Map();
    function hostsFor(namespace, count) {
      const cacheKey = `${namespace}:${count}`;
      if (hostCache.has(cacheKey)) return hostCache.get(cacheKey);
      const out = [], seen = new Set();
      for (let i = 0; out.length < count && i < count * 4 + 4; i++) {
        const role = pickVal(HOST_ROLES, 'gopher', 'host-role', namespace, i);
        const env = pickVal(HOST_ENVS, 'gopher', 'host-env', namespace, i);
        let label = cleanField(call(world.makeLabel, role, env, hexVal(3, 'gopher', 'host-nonce', namespace, i)), 80).toLowerCase();
        if (!label) label = `${role}-${env}-${hexVal(3, 'gopher', 'host-nonce', namespace, i)}`;
        if (seen.has(label)) continue;
        seen.add(label);
        out.push({ label, host: hostNameOf(label), role, env });
      }
      hostCache.set(cacheKey, out);
      return out;
    }
    const webEntry = (host) => {
      const suffix = (scheme === 'http' && httpPort === 80) || (scheme === 'https' && httpPort === 443) ? '' : `:${httpPort}`;
      return `${scheme}://${host}${suffix}/`;
    };
    const info = (display) => ({ t: 'i', display, selector: '' });
    const item = (t, display, selector) => ({ t, display, selector });

    function rootMenu() {
      return [
        info(`Welcome to the ${company} gopher server`),
        info(`Public web entry: ${webEntry(base)}`),
        item('1', 'Company sites', 'sites'),
        item('1', 'Documents', 'docs'),
        item('3', 'HR records (restricted)', 'restricted'),
        item('1', 'Host directory', 'hosts'),
        item('7', 'Search the archive', 'search'),
        item('0', 'About this server', 'about.txt'),
        item('0', 'Contacts', 'contacts.txt'),
      ];
    }
    function sitesMenu() {
      return [info(`${company} sites`), ...SITES.map(([code, name]) => item('1', `${code.toUpperCase()} - ${name}`, `sites/${code}`))];
    }
    function siteMenu(code) {
      const name = siteByCode.get(code);
      return [
        info(`${name} site (${code.toUpperCase()})`),
        item('0', `About the ${name} site`, `sites/${code}/about.txt`),
        item('1', `Hosts at ${name}`, `sites/${code}/hosts`),
        item('1', 'Company sites', 'sites'),
      ];
    }
    function siteHostsMenu(code) {
      const hosts = hostsFor(`site-${code}`, 3);
      return [
        info(`Hosts at the ${siteByCode.get(code)} site`),
        ...hosts.map((h, i) => item('1', h.host, `sites/${code}/hosts/${i}`)),
        item('1', `${siteByCode.get(code)} site`, `sites/${code}`),
      ];
    }
    function rootHostsMenu() {
      const hosts = hostsFor('root', 6);
      return [
        info(`Hosts of ${base}`),
        ...hosts.map((h, i) => item('1', h.host, `hosts/${i}`)),
      ];
    }
    function hostMenu(prefix, host, parentSelector, parentDisplay) {
      return [
        info(host.host),
        info(`Role ${host.role} - environment ${host.env}`),
        item('0', `About ${host.host}`, `${prefix}/about.txt`),
        item('1', parentDisplay, parentSelector),
      ];
    }
    function docsMenu() {
      if (!contentStore) {
        return [
          info(`${company} documents`),
          ...DOCS.map((d) => item('0', d.title, `docs/${d.file}`)),
        ];
      }
      // Flag on: legacy docs/ selectors keep their paths but take store
      // titles, and slugs not covered by a legacy file are listed directly.
      // Two legacy files can map to the same slug (index/notices): list the
      // document once, under its first selector, like the append loop below.
      const seen = new Set();
      const items = [];
      for (const d of DOCS) {
        const slug = contentStore.docForPath('gopher', `docs/${d.file}`);
        if (seen.has(slug)) continue;
        seen.add(slug);
        items.push(item('0', contentStore.titleOf(slug) || d.title, `docs/${d.file}`));
      }
      for (const d of contentStore.docs()) {
        if (seen.has(d.slug)) continue;
        items.push(item('0', d.title, `docs/${d.slug}.txt`));
      }
      return [info(`${company} documents`), ...items];
    }
    function searchMenu(query) {
      const q = cleanField(query, 120);
      return [
        info(`Search results for "${q || '(no terms)'}"`),
        info('Stub index: live searching is not performed on this archive.'),
        item('1', 'Documents', 'docs'),
        item('1', 'Company sites', 'sites'),
        item('0', 'About this server', 'about.txt'),
        item('7', 'Search again', 'search'),
      ];
    }

    function fileLines(canonical, sid = '') {
      const seg = canonical.split('/');
      const contact = personAt('contact', 0);
      // Flag on: docs/ text files render from the shared content store with
      // this session's sid (byte-identical to FTP/SMB for the same slug).
      // A docs/<slug>.txt selector names its document directly.
      if (contentStore && canonical.startsWith('docs/')) {
        const stem = canonical.slice('docs/'.length).replace(/\.txt$/i, '');
        const slug = contentStore.hasDoc(stem) ? stem : contentStore.docForPath('gopher', canonical);
        return contentStore.render(slug, sid).replace(/\n$/, '').split('\n');
      }
      if (canonical === 'about.txt') {
        return [
          `About ${company}`,
          '',
          `This gopher server is the public archive of ${company}.`,
          `It is kept on ${base}, alongside the web entry at ${webEntry(base)}.`,
          '',
          'Start with the root menu: company sites, documents and the',
          'host directory are listed there. The archive index is a stub;',
          'search requests are logged but never run against a live index.',
          '',
          `Archive compiled ${dateStr('gopher', 'about')}.`,
          `Questions: see contacts.txt (${contact.email}).`,
        ];
      }
      if (canonical === 'contacts.txt') {
        const people = [0, 1, 2].map((i) => personAt('contact', i));
        return [
          'Contacts',
          '',
          company,
          `General archive questions: ${people[0].email}`,
          '',
          ...people.map((p) => `${p.name} <${p.email}> - ${p.team}`),
          '',
          `Office hours are listed in docs/notices.txt.`,
        ];
      }
      if (canonical === 'docs/index.txt') {
        return [
          'Document index',
          '',
          ...DOCS.map((d) => `${d.file} - ${d.title}`),
          '',
          'Select a document from the Documents menu to read it.',
        ];
      }
      if (canonical === 'docs/readme.txt') {
        return [
          'Reading this archive',
          '',
          'Directories are offered as type 1, plain text as type 0,',
          'and the archive search as type 7. A search request carries',
          'its terms after a tab, as in RFC 1436.',
          '',
          'Nothing here is a live service: menus are regenerated from',
          'the same seed on every visit, so they never change between calls.',
        ];
      }
      if (canonical === 'docs/notices.txt') {
        return [
          'Office notices',
          '',
          `Archive room opens weekday mornings (${dateStr('gopher', 'notice', 0)}).`,
          `Subsystem maintenance window this month (${dateStr('gopher', 'notice', 1)}).`,
          'Paper requests go through the general archive mailbox.',
          'See contacts.txt for the current duty contact.',
        ];
      }
      if (canonical === 'docs/handbook.txt') {
        const ref = (i) => hexVal(8, 'gopher', 'handbook-ref', i).toUpperCase();
        return [
          'Staff handbook excerpt',
          '',
          `BP-${ref(0)}  Answer archive questions from the published menus only.`,
          `BP-${ref(1)}  Do not hand out host lists beyond the directory shown here.`,
          `BP-${ref(2)}  Direct callers to the duty contact in contacts.txt.`,
          `BP-${ref(3)}  The web entry and this archive are the same service.`,
          '',
          'Excerpt compiled for the public archive; internal copies differ.',
        ];
      }
      if (canonical === 'docs/honeytoken.txt') {
        const ref = hexVal(16, 'gopher', 'honeytoken-ref').toUpperCase();
        return [
          'INTERNAL MEMO - DO NOT DISTRIBUTE',
          '',
          `From: ${contact.name} (${contact.team})`,
          `Subject: Archive reference ${ref}`,
          '',
          `Reference code ${ref} is for the ${company} archive room only.`,
          'If this memo was not handed to you in person, please treat',
          'it as misdirected and tell the duty contact in contacts.txt.',
          '',
          `Written ${dateStr('gopher', 'honeytoken')}. Keep with the archive index.`,
        ];
      }
      if (seg.length === 3 && seg[0] === 'sites' && seg[2] === 'about.txt' && siteByCode.has(seg[1])) {
        const code = seg[1], name = siteByCode.get(code);
        const city = cleanField(call(world.city, code, 'gopher'), 60) || name;
        const person = personAt('site', code, 0);
        return [
          `${name} site (${code.toUpperCase()})`,
          '',
          `The ${name} site serves the ${city} routes of ${company}.`,
          `Regional contact: ${person.name} <${person.email}>`,
          '',
          'Hosts at this site are listed in its hosts directory.',
          `Site note dated ${dateStr('gopher', 'site', code)}.`,
        ];
      }
      const hostFile = (host, where) => {
        const system = cleanField(call(world.system, host.label, 'gopher'), 80) || 'sync-gateway';
        return [
          `Host: ${host.host}`,
          `Role: ${host.role}   Environment: ${host.env}`,
          `System: ${system}`,
          '',
          `This host belongs to the ${where} directory of ${base}.`,
          `Web entry for the company: ${webEntry(base)}`,
          `Host note dated ${dateStr('gopher', 'host', host.label)}.`,
        ];
      };
      if (seg.length === 3 && seg[0] === 'hosts' && seg[2] === 'about.txt' && /^\d+$/.test(seg[1])) {
        const host = hostsFor('root', 6)[Number(seg[1])];
        if (host) return hostFile(host, 'host directory');
      }
      if (seg.length === 5 && seg[0] === 'sites' && seg[2] === 'hosts' && seg[4] === 'about.txt' && siteByCode.has(seg[1]) && /^\d+$/.test(seg[3])) {
        const host = hostsFor(`site-${seg[1]}`, 3)[Number(seg[3])];
        if (host) return hostFile(host, `${siteByCode.get(seg[1])} site`);
      }
      return null;
    }

    const menuResult = (items) => ({ kind: 'menu', itemType: '1', found: true, status: 200, outcome: 'ok', items });
    const errorResult = (message, outcome = 'not-found', status = 404) => ({ kind: 'error', itemType: '3', found: false, status, outcome, message });

    function resolveSelector(canonical, sid = '') {
      if (canonical === '') return menuResult(rootMenu());
      if (canonical === 'search') return { kind: 'search', itemType: '7', found: true, status: 200, outcome: 'ok', items: searchMenu('') };
      if (canonical === 'sites') return menuResult(sitesMenu());
      if (canonical === 'docs') return menuResult(docsMenu());
      if (canonical === 'hosts') return menuResult(rootHostsMenu());
      const seg = canonical.split('/');
      if (seg.length === 2 && seg[0] === 'sites' && siteByCode.has(seg[1])) return menuResult(siteMenu(seg[1]));
      if (seg.length === 3 && seg[0] === 'sites' && seg[2] === 'hosts' && siteByCode.has(seg[1])) return menuResult(siteHostsMenu(seg[1]));
      if (seg.length === 4 && seg[0] === 'sites' && seg[2] === 'hosts' && siteByCode.has(seg[1]) && /^\d+$/.test(seg[3])) {
        const hosts = hostsFor(`site-${seg[1]}`, 3), i = Number(seg[3]);
        if (hosts[i]) return menuResult(hostMenu(`sites/${seg[1]}/hosts/${i}`, hosts[i], `sites/${seg[1]}/hosts`, `Hosts at ${siteByCode.get(seg[1])}`));
      }
      if (seg.length === 2 && seg[0] === 'hosts' && /^\d+$/.test(seg[1])) {
        const hosts = hostsFor('root', 6), i = Number(seg[1]);
        if (hosts[i]) return menuResult(hostMenu(`hosts/${i}`, hosts[i], 'hosts', 'Host directory'));
      }
      const lines = fileLines(canonical, sid);
      if (lines) return { kind: 'file', itemType: '0', found: true, status: 200, outcome: 'ok', lines };
      return errorResult('Error: that selector is not available on this server.');
    }

    // ---- request parsing (RFC 1436: selector CRLF; selector TAB search) -----
    function normalizeSelector(raw) {
      let s = String(raw ?? '').replace(/\\/g, '/').replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
      s = s.replace(/^\/+/, '');
      if (s === '') return '';
      if (/^[017]$/.test(s)) return s === '7' ? 'search' : '';
      const m = /^([0-7])\/(.*)$/.exec(s);
      if (m) {
        if (m[1] === '7') return 'search';
        s = m[2].replace(/^\/+/, '');
        if (s === '') return '';
      }
      const seg = s.split('/').map((p) => p.trim().toLowerCase()).filter((p) => p !== '' && p !== '.');
      if (seg.some((p) => p === '..')) return null;
      return seg.join('/');
    }
    function parseLine(rawLine) {
      const parts = String(rawLine).split('\t');
      const selectorRaw = parts[0] ?? '';
      let query = '', hostArg = '', portArg = '';
      if (parts.length >= 2) {
        const second = parts[1].trim(), third = (parts[2] ?? '').trim();
        const legacy = parts.length >= 3 && /^\d{1,5}$/.test(third)
          && /^[a-z0-9.-]+$/i.test(second) && (second.includes('.') || second.toLowerCase() === base || second.toLowerCase() === 'localhost');
        if (legacy) { hostArg = second; portArg = third; }
        else query = parts.slice(1).join(' ').trim();
      }
      return { selectorRaw, query, hostArg, portArg };
    }
    function render(result) {
      if (result.kind === 'error') return `3${cleanField(result.message, 160)}\t\t${base}\t${httpPort}\r\n`;
      if (result.kind === 'file') {
        return result.lines.slice(0, MAX_FILE_LINES).map((l) => `${cleanField(l, 240)}\r\n`).join('');
      }
      const lines = result.items.slice(0, MAX_MENU_ITEMS)
        .map((it) => `${it.t}${cleanField(it.display, 180)}\t${cleanField(it.selector, 240)}\t${base}\t${httpPort}`);
      lines.push('.');
      return `${lines.join('\r\n')}\r\n`;
    }

    // ---- ctx helpers (all optional, all guarded) ----------------------------
    const cfgDelayMs = Number(cfg.delayMs ?? ctx.delayMs ?? 250);
    const scaledDelay = () => {
      if (!Number.isFinite(cfgDelayMs) || cfgDelayMs <= 0) return 0;
      return Math.min(10000, Math.round(cfgDelayMs * (1.2 + Math.random() * 2)));
    };
    async function tarpitWait() {
      try {
        const t = ctx.tarpit;
        if (t && typeof t.delay === 'function') {
          const ms = await t.delay('gopher');
          if (typeof ms === 'number' && ms > 0) await sleep(Math.min(ms, 10000));
          return;
        }
        if (t && typeof t.after === 'function') {
          const ms = scaledDelay();
          if (ms > 0) await t.after(ms);
          return;
        }
      } catch { /* fall through to the cfg-scaled delay */ }
      const ms = scaledDelay();
      if (ms > 0) await sleep(ms);
    }
    const emitFn = (ev) => {
      try {
        const fn = ctx.events?.emit || ctx.events?.record || ctx.emit || ctx.telemetry?.record;
        if (typeof fn === 'function') fn(ev);
      } catch { /* telemetry must never break a session */ }
    };
    const buckets = new Map();
    function bucketAllow(key) {
      const rate = Number(cfg.rate ?? 25) || 25, burst = Math.max(1, Number(cfg.burst ?? 80) || 80);
      const now = Date.now();
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        b = { tokens: burst, last: now };
        buckets.set(key, b);
      }
      b.tokens = Math.min(burst, b.tokens + ((now - b.last) / 1000) * rate);
      b.last = now;
      if (b.tokens >= 1) { b.tokens -= 1; return true; }
      return false;
    }
    function allowedIp(ipPlain, key) {
      try { if (cfg.allow?.has?.(ipPlain)) return true; } catch { /* keep checking */ }
      try { if (typeof ctx.allow === 'function' && ctx.allow(ipPlain) === false) return false; } catch { /* ignore */ }
      try { if (typeof ctx.tarpit?.allowance === 'function') return ctx.tarpit.allowance(key, Date.now()) !== false; } catch { /* ignore */ }
      return bucketAllow(key);
    }
    const portWant = ctx.port ?? ctx.listenPort ?? cfg.net?.ports?.gopher ?? cfg.gopherPort ?? cfg.net?.gopherPort ?? 70;
    const hostWant = ctx.host || cfg.net?.host || cfg.host || '127.0.0.1';
    const idleRaw = ctx.idleMs ?? cfg.net?.idleMs ?? cfg.idleMs ?? 10000;
    const idleMs = Number.isFinite(Number(idleRaw)) && Number(idleRaw) > 0 ? Number(idleRaw) : 0;

    // ---- one-request sessions -------------------------------------------------
    const sockets = new Set();
    function handleConnection(socket) {
      const remote = socket.remoteAddress || '';
      const ipPlain = plainIp(remote);
      let keyIp = clientKeyOf(remote);
      try { if (typeof ctx.clientKey === 'function') keyIp = String(ctx.clientKey(remote)); } catch { /* keep local */ }
      if (!allowedIp(ipPlain, keyIp)) { try { socket.destroy(); } catch { /* ignore */ } return; }
      let sid = '';
      try { sid = typeof ctx.sidFor === 'function' ? String(ctx.sidFor(keyIp)) : hexVal(8, 'sid', keyIp); }
      catch { sid = hashHex(8, 'sid', keyIp); }

      const connId = `gopher-${randomUUID().slice(0, 12)}`; // per-connection stats key (sid alone is sticky per IP)
      let buf = Buffer.alloc(0), handled = false, closed = false, idleTimer = null;
      let doneResolve = () => {};
      const donePromise = new Promise((r) => { doneResolve = r; });
      try { ctx.registerInflight?.(donePromise); } catch { /* ignore */ }
      try { ctx.tarpit?.track?.(donePromise); } catch { /* ignore */ }
      sockets.add(socket);

      function finish() {
        if (closed) return;
        closed = true;
        if (idleTimer) clearTimeout(idleTimer);
        sockets.delete(socket);
        doneResolve();
      }
      function armIdle() {
        if (idleTimer) clearTimeout(idleTimer);
        if (idleMs > 0) {
          idleTimer = setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, idleMs);
          if (typeof idleTimer.unref === 'function') idleTimer.unref();
        }
      }
      armIdle();
      socket.on('data', onData);
      socket.on('end', onEnd);
      socket.once('close', finish);
      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });

      function emitEvent(fields, bytesOut, bytesIn) {
        const ev = {
          ts: Date.now(), rid: randomUUID(), sid, ip: keyIp, proto: 'gopher', host: 'gopher', conn: connId,
          method: 'QUERY', path: fields.path, status: fields.status, bytes: bytesOut, bytesIn,
          selector: fields.selector, searchQuery: fields.searchQuery,
          itemType: fields.itemType, found: fields.found, outcome: fields.outcome,
        };
        if (fields.hostArg) ev.hostArg = fields.hostArg;
        if (fields.portArg) ev.portArg = fields.portArg;
        emitFn(ev);
      }

      async function respond(payload, fields, bytesIn) {
        await tarpitWait();
        const payloadLines = payload.endsWith('\r\n') ? payload.slice(0, -2).split('\r\n') : payload.split('\r\n');
        const dripMs = Number.isFinite(cfgDelayMs) && cfgDelayMs > 0 ? Math.min(50, Math.max(5, cfgDelayMs * 0.08)) : 0;
        let bytesOut = 0;
        for (const line of payloadLines) {
          if (closed || socket.destroyed) break;
          const chunk = `${line}\r\n`;
          bytesOut += Buffer.byteLength(chunk);
          await new Promise((resolve) => { try { socket.write(chunk, () => resolve()); } catch { resolve(); } });
          if (dripMs > 0) await sleep(dripMs);
        }
        if (!closed) emitEvent(fields, bytesOut, bytesIn);
        try { socket.end(); } catch { /* ignore */ }
      }

      function serveLine(rawLine, bytesIn) {
        if (handled) return;
        handled = true;
        if (idleTimer) clearTimeout(idleTimer);
        const parsed = parseLine(rawLine);
        let result;
        if (parsed.selectorRaw.length > MAX_SELECTOR_CHARS) {
          result = errorResult('Error: selector too long.', 'too-big', 413);
        } else {
          const normalized = normalizeSelector(parsed.selectorRaw);
          const isSearch = normalized !== null
            && (normalized === 'search' || normalized === '')
            && (parsed.query !== '' || normalized === 'search');
          if (normalized === null) result = errorResult('Error: that selector is not available on this server.');
          else if (isSearch) result = { kind: 'search', itemType: '7', found: true, status: 200, outcome: 'ok', items: searchMenu(parsed.query) };
          else result = resolveSelector(normalized, sid);
        }
        const canonical = normalizeSelector(parsed.selectorRaw) || '';
        const fields = {
          path: `/${cleanField(canonical || (result.kind === 'search' ? 'search' : ''), 200)}`,
          status: result.status,
          selector: cleanField(parsed.selectorRaw, MAX_SELECTOR_CHARS),
          searchQuery: cleanField(parsed.query, 200),
          itemType: result.itemType,
          found: result.found,
          outcome: result.outcome,
          hostArg: cleanField(parsed.hostArg, 120) || undefined,
          portArg: cleanField(parsed.portArg, 20) || undefined,
        };
        void respond(render(result), fields, bytesIn).catch(() => { try { socket.end(); } catch { /* ignore */ } });
      }

      function serveTooBig(bytesIn) {
        if (handled) return;
        handled = true;
        if (idleTimer) clearTimeout(idleTimer);
        const result = errorResult('Error: request line too long.', 'too-big', 413);
        const fields = {
          path: '/', status: result.status,
          selector: cleanField(buf.toString('utf8'), MAX_SELECTOR_CHARS),
          searchQuery: '', itemType: result.itemType, found: result.found, outcome: result.outcome,
        };
        void respond(render(result), fields, bytesIn).catch(() => { try { socket.end(); } catch { /* ignore */ } });
      }

      function onData(chunk) {
        if (handled || closed) return;
        armIdle();
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        const idx = buf.indexOf(0x0a);
        if (idx < 0) {
          if (buf.length > MAX_BUFFER_BYTES) serveTooBig(buf.length);
          return;
        }
        const lineBytes = buf.subarray(0, idx);
        const bytesIn = idx + 1;
        if (lineBytes.length > MAX_LINE_BYTES) { serveTooBig(bytesIn); return; }
        const line = lineBytes.toString('utf8').replace(/\r$/, '');
        buf = Buffer.alloc(0);
        serveLine(line, bytesIn);
      }

      function onEnd() {
        if (handled || closed) return;
        if (buf.length === 0) { try { socket.end(); } catch { /* ignore */ } return; } // connected and went away: nothing to log
        if (buf.length > MAX_LINE_BYTES) { serveTooBig(buf.length); return; }
        const bytesIn = buf.length;
        const line = buf.toString('utf8').replace(/\r$/, '');
        buf = Buffer.alloc(0);
        serveLine(line, bytesIn);
      }
    }

    const server = net.createServer({ allowHalfOpen: true }, handleConnection);
    await new Promise((resolve, reject) => {
      const onError = (e) => reject(e);
      server.once('error', onError);
      server.listen(portWant, hostWant, () => { server.removeListener('error', onError); resolve(); });
    });
    server.on('error', () => { /* post-listen errors never crash the host app */ });
    const actualPort = server.address()?.port ?? portWant;
    let listenerClosed = false;
    const closeFn = async () => {
      if (listenerClosed) return;
      listenerClosed = true;
      for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
      await new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
    };
    closeFn.port = actualPort;
    closeFn.server = server;
    closeFn.close = closeFn;
    closeFn.drain = closeFn;
    closeFn.flush = async () => {};
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export default gopher;
