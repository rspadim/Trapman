// NNTP listener (119/TCP): passive, deterministic INN-style reader.
// Articles and groups are rendered on demand from ctx.world only; POST and
// IHAVE are accepted into a sink (headers parsed, body counted and hashed
// with createHash, then discarded -- never stored, relayed or fetched).
// No outbound connections are made and this module writes no files.
import { createServer } from 'node:net';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { makeSeed } from '../seed.js';
import { makeCensor } from '../capture.js';

const LINE_CAP = 8192, BUFFER_CAP = 64 * 1024, MAX_COMMANDS = 500, MAX_AUTH_ATTEMPTS = 3;
const DEFAULT_MAX_POST = 1024 * 1024;
const WEAK = ['password', 'letmein', 'admin', 'welcome', 'qwerty', 'changeme', 'secret', 'monkey', 'sunshine', 'iloveyou', 'dragon', 'football'];
const SUFFIXES = ['', '1', '2024', '2025', '!'];
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];
const CITIES = ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku', 'Bilbao', 'Trieste'];
const SYSTEMS = ['sync-gateway', 'gateway-worker', 'export-bridge', 'relay-batch', 'worker-loader'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// Local article samples (letters-style subjects; {sys}/{town}/{who} filled
// from the world). Bodies stay a few lines, far under the 8 KB cap.
const TOPICS = [
  {
    subjects: ['Weekend shift access', 'New starter needs access', 'Login does not work since Monday'],
    lines: [
      'The weekend shift in {town} cannot get into {sys}; the old accounts were switched off before the new ones worked.',
      '{who} has switched the old accounts on again until Monday, and {sys} is answering again.',
      'Please tell {who} which account still asks for a code, and it will be sorted today.',
    ],
  },
  {
    subjects: ['Payout batch on hold', 'Settlement differs from the bank', 'Fee report for this month'],
    lines: [
      'The payout batch for {town} is on hold because the second approver left in the autumn.',
      '{who} can approve in {sys} up to the old limit, and the two large ones are being checked by hand.',
      'The amounts are right, so please confirm once the batch has gone through {sys}.',
    ],
  },
  {
    subjects: ['Old server still running', 'Backup job failed overnight', 'Maintenance window this weekend'],
    lines: [
      'The old server in {town} is still running {sys}, and nobody has booked the maintenance yet.',
      '{who} has put a note on the shared folder with the export from {sys} and the times of the outage.',
      'Please keep the old sync path in place until {who} confirms the new one in {town}.',
    ],
  },
  {
    subjects: ['Monthly announcement', 'Office move next month', 'New starter welcome'],
    lines: [
      'This month {sys} moves to the new rack in {town}, and {who} will send the timetable to the group.',
      'Please read the note from {who} before Friday, especially the part about {sys} downtime.',
      'Questions go to {who} in {town}; please keep replies in this thread so everyone sees them.',
    ],
  },
  {
    subjects: ['Question about the shared folder', 'Meeting notes from Tuesday', 'Travel receipts for October'],
    lines: [
      '{who} left the notes in the shared folder, and the copy in {town} is the one from Tuesday.',
      'The folder on {sys} still holds last year\'s list, so please use the new export from {who}.',
      'If anything is missing, ask {who}; the receipts were filed under the {town} trip.',
    ],
  },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pad2 = (n) => String(n).padStart(2, '0');
function plainIp(ip) { return String(ip || '').replace(/^::ffff:/, ''); }
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
const cleanHeader = (v) => String(v ?? '').replace(/[\r\n\t]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '?').replace(/\s+/g, ' ').trim();
const cleanToken = (v) => cleanHeader(v).replace(/[\s<>"]+/g, '');
function rfcDate(ms) {
  const d = new Date(ms);
  return `${DAYS[d.getUTCDay()]}, ${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}
function hashInt(max, ...key) {
  return createHash('sha256').update(JSON.stringify(key)).digest().readUInt32BE(0) % Math.max(1, max);
}
// The derived decoy password for a login (mail.md 1.2): a seeded weak word
// plus suffix. Exported for tests/integrators; never stored or logged clear.
export function decoyPw(world, login) {
  let name = String(login || '').trim().toLowerCase();
  const at = name.lastIndexOf('@');
  if (at > 0) name = name.slice(0, at);
  const pickFrom = (list, ...key) => {
    try { if (world && typeof world.pick === 'function') return world.pick(list, ...key); } catch { /* fall through */ }
    try { if (world && typeof world.int === 'function') return list[world.int(list.length, ...key) % list.length]; } catch { /* fall through */ }
    return list[hashInt(list.length, ...key)];
  };
  return pickFrom(WEAK, 'mailpw-w', name) + pickFrom(SUFFIXES, 'mailpw-s', name);
}
function wildmatToRegExp(pattern) {
  let out = '^';
  for (const ch of String(pattern)) {
    if (ch === '*') out += '.*';
    else if (ch === '?') out += '.';
    else out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`${out}$`, 'i');
}
function isMsgidArg(token) {
  const t = String(token || '').trim();
  if (t.startsWith('<')) return /^<[^<>\s]+>$/.test(t);
  if (t.endsWith('>') || /\s/.test(t)) return false;
  return /^[^<>\s]+@[^<>\s]+$/.test(t);
}
function normalizeMsgid(token) {
  const t = String(token || '').trim();
  return t.startsWith('<') ? t : `<${t}>`;
}

const nntp = {
  name: 'nntp',
  defaultPort: 119,
  transport: 'tcp',

  async start(ctx = {}, opts = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const options = typeof opts === 'number' ? { port: opts } : (opts && typeof opts === 'object' ? opts : {});
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const netCfg = cfg.net || {};
    const world = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- seed helpers: first source providing each function ----
    const seedSources = [
      typeof ctx.seed === 'string' ? makeSeed(ctx.seed) : ctx.seed,
      world.seed, world,
      (ctx.secret || cfg.secret) ? makeSeed(String(ctx.secret || cfg.secret)) : null,
      makeSeed('nntp-fallback-secret'),
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick'),
      chanceFn = firstFn('chance'), sameFn = firstFn('same');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const hexVal = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      if (typeof v === 'string' && v.length >= n) return v.slice(0, n);
      let out = '';
      for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
      return out.slice(0, n);
    };
    const intVal = (max, ...key) => {
      const v = call(intFn, max, ...key);
      if (Number.isFinite(v)) return Math.abs(Math.trunc(v)) % max;
      return parseInt(hexVal(12, ...key), 16) % max;
    };
    const pickVal = (list, ...key) => {
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[intVal(list.length, ...key) % list.length];
    };
    const chanceVal = (p, ...key) => {
      const v = call(chanceFn, p, ...key);
      return typeof v === 'boolean' ? v : intVal(1000000, ...key) < p * 1000000;
    };
    const sameVal = (a, b) => {
      const r = call(sameFn, String(a), String(b));
      if (typeof r === 'boolean') return r;
      const da = createHash('sha256').update(String(a)).digest(), db = createHash('sha256').update(String(b)).digest();
      return timingSafeEqual(da, db);
    };

    const domainRaw = String(world.base || cfg.domain || ctx.domain || 'tarnwick.localhost')
      .toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
    const base = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domainRaw) ? domainRaw : 'tarnwick.localhost';
    const lite = base.split('.')[0].replace(/[^a-z0-9-]/g, '') || 'tarnwick';
    let hostName = `srv.${base}`;
    try {
      const h = cleanToken(world.hostName?.('srv'));
      if (h) hostName = h.toLowerCase();
    } catch { /* keep default */ }
    const company = cleanHeader(cfg.company || world.company || base).slice(0, 80) || base;
    const epochMs = (() => {
      if (typeof world.epoch === 'number' && Number.isFinite(world.epoch)) return world.epoch;
      const t = Date.parse(cfg.epoch || '');
      return Number.isFinite(t) ? t : Date.UTC(2026, 11, 20);
    })();

    // ---- ctx helpers (all optional, all guarded) ----
    const emitFn = (typeof ctx.emit === 'function' ? ctx.emit
      : typeof ctx.events?.emit === 'function' ? ctx.events.emit
      : typeof ctx.telemetry?.record === 'function' ? ctx.telemetry.record.bind(ctx.telemetry) : null);
    const emit = (ev) => { try { emitFn?.(ev); } catch { /* telemetry must never break a session */ } };
    const captureFn = (typeof ctx.capture === 'function' ? ctx.capture
      : typeof ctx.capture?.record === 'function' ? ctx.capture.record.bind(ctx.capture)
      : typeof ctx.captureStore?.record === 'function' ? ctx.captureStore.record.bind(ctx.captureStore) : null);
    const capture = (entry) => { try { captureFn?.(entry); } catch { /* ignore */ } };

    let censor = ctx.censor && typeof ctx.censor === 'object' ? ctx.censor : null;
    if (!censor) {
      try {
        censor = makeCensor({
          hex: hexVal,
          isToken: (v) => { try { return typeof world.isToken === 'function' ? !!world.isToken(v) : false; } catch { return false; } },
          base,
        });
      } catch { censor = null; }
    }
    const censorText = (s) => {
      const v = String(s ?? '');
      try { if (censor && typeof censor.text === 'function') return String(censor.text(v)).slice(0, 300); } catch { return markSecret(v).slice(0, 300); }
      return v.replace(/(password|passwd|pwd|secret)(\s*[:=]\s*)(\S+)/gi,
        (all, k, gap) => `${k}${gap}[hidden]`)
        .replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 300);
    };
    const isTokenSafe = (v) => { try { return !!(v && typeof world.isToken === 'function' && world.isToken(v)); } catch { return false; } };
    const markSecret = (v) => {
      const s = String(v ?? '');
      if (s && isTokenSafe(s)) return s; // own tokens stay readable, per censor convention
      try { if (typeof censor?.mark === 'function') { const m = censor.mark(s); if (m) return m; } } catch { /* fall through */ }
      return `[hidden:${hexVal(10, 'censor', s)}]`;
    };

    async function pause(kind) {
      try {
        const t = ctx.tarpit;
        let fn = null, self = null;
        if (typeof t?.delay === 'function') { fn = t.delay; self = t; }
        else if (typeof t === 'function') { fn = t; self = ctx; }
        else if (typeof ctx.delay === 'function') { fn = ctx.delay; self = ctx; }
        else if (typeof ctx.waitDelay === 'function') { fn = ctx.waitDelay; self = ctx; }
        if (fn) {
          const ms = await fn.call(self, kind);
          if (typeof ms === 'number' && ms > 0) await sleep(Math.min(ms, 10000));
          return;
        }
        if (typeof t?.after === 'function') {
          const baseMs = Number(cfg.delayMs ?? ctx.delayMs ?? 250);
          if (!(baseMs > 0)) return;
          const scale = baseMs / 250;
          const ranges = { greeting: [200, 500], auth: [1000, 2500], post: [200, 500] };
          const [lo, hi] = ranges[kind] || [0, 0];
          if (hi > lo) await t.after((lo + Math.random() * (hi - lo)) * scale, () => {});
          return;
        }
      } catch { /* fall through to the cfg-based delay */ }
      const baseMs = Number(cfg.delayMs ?? ctx.delayMs ?? 250);
      if (!(baseMs > 0)) return;
      const scale = baseMs / 250;
      const ranges = { greeting: [200, 500], auth: [1000, 2500], post: [200, 500] };
      const [lo, hi] = ranges[kind] || [0, 0];
      if (hi > lo) await sleep((lo + Math.random() * (hi - lo)) * scale);
    }

    const maxPostBytes = Math.max(1, Math.floor((() => {
      for (const v of [options.maxPostBytes, ctx.maxPostBytes, netCfg.maxPostBytes, cfg.maxPostBytes, netCfg.maxBytes]) {
        if (typeof v === 'number' && Number.isFinite(v) && v > 0) return v;
      }
      return DEFAULT_MAX_POST;
    })()));
    const idleMs = ctx.idleMs ?? netCfg.idleMs ?? cfg.idleMs ?? 120000;
    const absoluteMs = ctx.absoluteMs ?? netCfg.absoluteMs ?? 600000;
    const drainMsDefault = ctx.drainMs ?? netCfg.drainMs ?? 1000;
    const maxActive = Math.max(1, Math.floor(Number(cfg.maxActive) || 300));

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

    // ---- groups: seeded, deterministic counts with first = 1 ----
    function titleFor(name) {
      if (name === `${lite}.support`) return `${company} support`;
      if (name === `${lite}.announce`) return `${company} announcements`;
      if (name === `${lite}.misc`) return `${company} general discussion`;
      const known = {
        'comp.lang.misc': 'Language and compiler miscellany',
        'comp.os.misc': 'Operating systems miscellany',
        'misc.misc': 'Miscellaneous discussion',
        'misc.jobs': 'Jobs and employment discussion',
        'news.announce.newusers': 'Announcements for new users',
      };
      return known[name] || pickVal(['Discussion group', 'General discussion', 'News and discussion'], 'nntp-title', name);
    }
    const groupNames = [
      `${lite}.support`, `${lite}.announce`, `${lite}.misc`,
      'comp.lang.misc', 'comp.os.misc', 'misc.misc', 'misc.jobs', 'news.announce.newusers',
    ];
    const groups = groupNames.map((name) => {
      const count = 24 + intVal(160, 'nntp-count', name);
      return { name, first: 1, last: count, count, status: 'y', title: titleFor(name) };
    });
    const groupByName = new Map(groups.map((g) => [g.name, g]));

    // ---- people / article rendering ----
    function normalizePerson(p, fallbackKey) {
      const n = intVal(9000, 'nntp-person-n', ...fallbackKey);
      let name = cleanHeader(p?.name || '');
      let login = cleanToken(String(p?.login || '').toLowerCase().split('@')[0]).slice(0, 80);
      let email = cleanHeader(p?.email || '').replace(/[\s<>"]+/g, '').toLowerCase();
      if (!name && !login && !email) {
        name = `${pickVal(FIRST, 'nntp-first', ...fallbackKey)} ${pickVal(LAST, 'nntp-last', ...fallbackKey)}`;
      }
      if (!login) login = email ? email.split('@')[0] : name.toLowerCase().replace(/[^a-z0-9]+/g, '');
      if (!login) login = `user${n}`;
      if (!email || !email.includes('@')) email = `${login}@${base}`;
      if (!name) name = login;
      return { name: name.slice(0, 80), login, email, team: cleanHeader(p?.team || '') };
    }
    function personFor(groupName, num, tag = 'from') {
      const key = ['nntp', tag, groupName, num];
      try { const p = world.one?.(...key); if (p && typeof p === 'object') return normalizePerson(p, key); } catch { /* fall through */ }
      try { const p = world.person?.(intVal(9000, ...key)); if (p && typeof p === 'object') return normalizePerson(p, key); } catch { /* fall through */ }
      try { const p = world.member?.(groupName, intVal(9000, ...key), ...key); if (p && typeof p === 'object') return normalizePerson(p, key); } catch { /* fall through */ }
      return normalizePerson(null, key);
    }
    function cityFor(groupName, num) {
      try { const v = cleanHeader(world.city?.('nntp', groupName, num)); if (v) return v; } catch { /* fall through */ }
      return pickVal(CITIES, 'nntp-city', groupName, num);
    }
    function systemFor(groupName, num) {
      try { const v = cleanToken(world.system?.('nntp', groupName, num)); if (v) return v; } catch { /* fall through */ }
      return pickVal(SYSTEMS, 'nntp-system', groupName, num);
    }
    const fillLine = (text, map) => String(text).replace(/\{(\w+)\}/g, (all, k) => map[k] ?? all);
    function topicFor(group) {
      if (group.name.endsWith('.announce') || group.name.startsWith('news.')) return TOPICS[3];
      if (group.name.endsWith('.support')) return TOPICS[0];
      return pickVal(TOPICS, 'nntp-topic', group.name);
    }
    function msgidFor(group, num) {
      return `<${hexVal(20, 'nntp-msgid', group.name, num)}@${hostName}>`;
    }
    function articleDateMs(group, num) {
      const interval = 2 + intVal(2, 'nntp-interval', group.name); // 2-3 days keeps dates increasing
      const age = (group.last - num) * interval;
      try {
        const iso = world.daysAgo?.(age, 'nntp-date', group.name, num);
        const t = Date.parse(iso ?? '');
        if (Number.isFinite(t)) return t;
      } catch { /* fall through */ }
      try {
        const iso = world.date?.(age + 1, 'nntp-date', group.name, num);
        const t = Date.parse(iso ?? '');
        if (Number.isFinite(t)) return t;
      } catch { /* fall through */ }
      return epochMs - age * 86400000 - intVal(86400, 'nntp-time', group.name, num) * 1000;
    }
    function renderArticle(group, num) {
      const topic = topicFor(group);
      let subject = pickVal(topic.subjects, 'nntp-subject', group.name, num);
      if (num > group.first && chanceVal(0.3, 'nntp-re', group.name, num)) subject = `Re: ${subject}`;
      subject = cleanHeader(subject).slice(0, 200);
      const fromP = personFor(group.name, num, 'from');
      const whoP = personFor(group.name, num, 'who');
      const fromText = fromP.name && fromP.email ? `${fromP.name} <${fromP.email}>` : (fromP.email || fromP.name);
      const fill = {
        sys: systemFor(group.name, num),
        town: cityFor(group.name, num),
        who: whoP.name && whoP.name !== fromP.name ? whoP.name : fromP.name,
      };
      const bodyLines = topic.lines.map((l) => cleanHeader(fillLine(l, fill)).slice(0, 500));
      const dateMs = articleDateMs(group, num);
      const msgid = msgidFor(group, num);
      const headers = [
        `From: ${fromText}`,
        `Newsgroups: ${group.name}`,
        `Subject: ${subject}`,
        `Date: ${rfcDate(dateMs)}`,
        `Message-ID: ${msgid}`,
        `Organization: ${company}`,
        `Lines: ${bodyLines.length + 2}`,
        `Xref: ${hostName} ${group.name}:${num}`,
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset="utf-8"',
      ];
      const allLines = [...headers, '', ...bodyLines, '-- ', fromP.name];
      return {
        group, num, subject, from: fromText, author: fromP.name, dateMs, msgid, headers, bodyLines,
        lines: bodyLines.length + 2,
        bytes: Buffer.byteLength(`${allLines.join('\r\n')}\r\n`),
        allLines,
      };
    }
    function overviewLine(group, num) {
      const a = renderArticle(group, num);
      return [num, a.subject, a.from, rfcDate(a.dateMs), a.msgid, '', a.bytes, a.lines, `${hostName} ${group.name}:${num}`].join('\t');
    }
    let msgidIndex = null;
    function findByMsgid(token) {
      const key = normalizeMsgid(token).toLowerCase();
      if (!msgidIndex) {
        msgidIndex = new Map();
        for (const g of groups) for (let n = g.first; n <= g.last; n++) msgidIndex.set(msgidFor(g, n).toLowerCase(), { g, n });
      }
      return msgidIndex.get(key) || null;
    }
    function parseRange(arg, group, currentNum) {
      const t = String(arg || '').trim();
      if (!t) return { start: currentNum, end: currentNum };
      if (/^\d+$/.test(t)) { const n = Number(t); return { start: n, end: n }; }
      let m = /^(\d+)-(\d*)$/.exec(t);
      if (m) return { start: Number(m[1]), end: m[2] === '' ? group.last : Number(m[2]) };
      m = /^-(\d+)$/.exec(t);
      if (m) return { start: group.first, end: Number(m[1]) };
      return null;
    }
    function normalizeLogin(raw) {
      let s = String(raw || '').trim().toLowerCase().replace(/^<+/, '').replace(/>+$/, '');
      const at = s.lastIndexOf('@');
      if (at > 0) {
        const d = s.slice(at + 1).replace(/:\d+$/, '');
        if (d === base || d.endsWith(`.${base}`) || d === hostName) s = s.slice(0, at);
      }
      return s.slice(0, 200);
    }
    function tokenIssuer(pw) {
      if (!pw || !isTokenSafe(pw)) return null;
      for (const fn of [
        () => world.checkCred?.('nntp', pw),
        () => world.checkCred?.('mail', pw),
        () => world.tokens?.whose?.(pw),
      ]) {
        try { const r = fn(); if (r) return String(r); } catch { /* try next */ }
      }
      return null;
    }

    // ---- server + sessions ----
    const sockets = new Set(), sessionDones = new Set(), perClient = new Map();
    function handleConnection(socket) {
      const remote = socket.remoteAddress || '';
      const ipPlain = (() => { try { return typeof ctx.plainIp === 'function' ? String(ctx.plainIp(remote)) : plainIp(remote); } catch { return plainIp(remote); } })();
      let keyIp = clientKeyOf(remote);
      try { if (typeof ctx.clientKey === 'function') keyIp = String(ctx.clientKey(remote)); } catch { /* keep local */ }
      if (typeof ctx.allow === 'function') {
        let allowed = true;
        try { allowed = ctx.allow(ipPlain); } catch { allowed = true; }
        if (allowed === false) { try { socket.destroy(); } catch { /* ignore */ } return; }
      } else if (!bucketAllow(keyIp)) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      const perClientCount = (perClient.get(keyIp) || 0) + 1;
      perClient.set(keyIp, perClientCount);
      if (sessionDones.size >= maxActive || perClientCount > Math.max(4, Math.floor(maxActive / 5))) {
        perClient.set(keyIp, perClientCount - 1);
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      let sid = '';
      try { sid = typeof ctx.sidFor === 'function' ? String(ctx.sidFor(keyIp)) : hexVal(8, 'sid', keyIp); }
      catch { sid = hexVal(8, 'sid', keyIp); }
      if (!sid) sid = hexVal(8, 'sid', keyIp);
      const connId = `nntp-${randomUUID().slice(0, 12)}`; // stats dedupe even if a pipelined command emits before the delayed greeting

      let buf = Buffer.alloc(0), closed = false, ending = false;
      let currentGroup = null, currentNum = 0;
      let pendingUser = null, authUser = null, authenticated = false, authAttempts = 0;
      let posting = null, cmdCount = 0;
      let idleTimer = null, absTimer = null, doneResolve = null;
      const donePromise = new Promise((r) => { doneResolve = r; });
      sessionDones.add(donePromise);
      sockets.add(socket);
      try { ctx.registerInflight?.(donePromise); } catch { /* ignore */ }
      try { ctx.tarpit?.track?.(donePromise); } catch { /* ignore */ }
      function finish() {
        if (closed) return;
        closed = true;
        if (idleTimer) clearTimeout(idleTimer);
        if (absTimer) clearTimeout(absTimer);
        sockets.delete(socket);
        sessionDones.delete(donePromise);
        const n = (perClient.get(keyIp) || 1) - 1;
        if (n <= 0) perClient.delete(keyIp); else perClient.set(keyIp, n);
        doneResolve();
      }
      function armIdle() {
        if (idleTimer) clearTimeout(idleTimer);
        if (idleMs > 0) idleTimer = setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, idleMs);
        if (idleTimer?.unref) idleTimer.unref();
      }
      if (absoluteMs > 0) {
        absTimer = setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, absoluteMs);
        if (absTimer?.unref) absTimer.unref();
      }
      armIdle();
      function write(data) {
        if (closed || socket.destroyed) return 0;
        const b = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
        try { socket.write(b); } catch { return 0; }
        return b.length;
      }
      const dotStuff = (lines) => lines.map((l) => (String(l).startsWith('.') ? `.${l}` : String(l)));
      function pathNow() {
        if (pendingUser || authUser) return '/auth';
        return currentGroup ? `/group/${currentGroup.name}` : '/';
      }
      function emitEvent(fields, bytes = 0) {
        const ev = {
          ts: Date.now(), rid: randomUUID(), sid, ip: keyIp, proto: 'nntp', host: 'nntp', conn: connId,
          method: fields.method, path: fields.path || pathNow(), status: fields.status, bytes,
          cmd: fields.cmd || fields.method,
        };
        if (fields.user) ev.user = fields.user;
        if (fields.extra) for (const [k, v] of Object.entries(fields.extra)) if (v !== undefined) ev[k] = v;
        emit(ev);
        return ev;
      }
      function reply(text, fields) {
        const bytes = write(text);
        const ev = fields.noEmit ? null : emitEvent(fields, bytes);
        if (ev && fields.capture) {
          capture({
            ts: ev.ts, rid: ev.rid, sid: ev.sid, ip: ev.ip, proto: 'nntp', host: 'nntp',
            method: ev.method, path: ev.path, status: ev.status, cmd: ev.cmd,
            ...(fields.user ? { user: fields.user } : {}), ...fields.capture,
          });
        }
        return ev;
      }
      const multiReply = (first, lines, fields) => reply(
        `${first}\r\n${lines.length ? `${dotStuff(lines).join('\r\n')}\r\n` : ''}.\r\n`, fields);
      const errReply = (code, text, method, extra, evFields = {}) => reply(`${code} ${text}\r\n`, {
        method, cmd: method, status: code, path: evFields.path || pathNow(),
        ...(evFields.user ? { user: evFields.user } : {}),
        extra,
      });

      async function finishAuth(passRaw) {
        authAttempts++;
        const user = pendingUser || '';
        const pw = String(passRaw ?? '');
        const issuer = tokenIssuer(pw);
        // Decoy accept: any non-empty password after AUTHINFO USER opens only
        // the fake layer (481 when there is no pending user or no password).
        // The delay is uniform on success and failure alike (tarpit on auth).
        const ok = !!(user && pw);
        let via = null;
        if (ok) via = issuer ? 'token' : (sameVal(pw, decoyPw({ pick: pickVal }, user)) ? 'decoy' : 'decoy-any');
        await pause('auth');
        const mark = markSecret(pw);
        const extra = {
          passMark: mark, credMark: mark, credOk: ok, authOk: ok, attempt: authAttempts,
          ...(via ? { via } : {}), ...(ok && issuer ? { issuer } : {}),
        };
        if (ok) {
          authenticated = true;
          authUser = user;
          pendingUser = null;
          reply('281 Authentication accepted\r\n', {
            method: 'AUTH', cmd: 'AUTHINFO PASS', status: 281, path: '/auth', user: censorText(user), extra, capture: extra,
          });
        } else {
          reply('481 Authentication failed\r\n', {
            method: 'AUTH', cmd: 'AUTHINFO PASS', status: 481, path: '/auth',
            ...(user ? { user: censorText(user) } : {}), extra, capture: extra,
          });
          if (authAttempts >= MAX_AUTH_ATTEMPTS) { ending = true; try { socket.end(); } catch { /* ignore */ } }
        }
      }

      function startPosting(mode, msgid = null) {
        posting = {
          mode, msgid, bytes: 0, tooBig: false, hash: createHash('sha256'),
          subject: null, from: null, groupsRaw: null, inHeaders: true, lastKey: null,
        };
      }
      function postingLine(line) {
        // Dot-unstuffing: the '.' terminator is handled by the caller.
        const content = line.startsWith('.') ? line.slice(1) : line;
        const b = Buffer.from(content, 'utf8');
        posting.bytes += b.length + 2;
        posting.hash.update(b);
        posting.hash.update('\r\n');
        if (posting.bytes > maxPostBytes) posting.tooBig = true;
        if (!posting.inHeaders) return; // body lines are discarded, never retained
        if (content === '') { posting.inHeaders = false; posting.lastKey = null; return; }
        if (/^[ \t]/.test(content) && posting.lastKey) {
          const add = content.trim();
          if (add) {
            if (posting.lastKey === 'subject' && posting.subject !== null) posting.subject = `${posting.subject} ${add}`.slice(0, 300);
            else if (posting.lastKey === 'from' && posting.from !== null) posting.from = `${posting.from} ${add}`.slice(0, 200);
            else if (posting.lastKey === 'newsgroups' && posting.groupsRaw !== null) posting.groupsRaw = `${posting.groupsRaw} ${add}`.slice(0, 300);
          }
          return;
        }
        const m = /^([A-Za-z][A-Za-z0-9-]*):[ \t]?(.*)$/.exec(content);
        if (!m) { posting.lastKey = null; return; }
        const key = m[1].toLowerCase(), val = m[2].trim();
        posting.lastKey = key;
        if (key === 'subject' && posting.subject === null) posting.subject = val.slice(0, 300);
        else if (key === 'from' && posting.from === null) posting.from = val.slice(0, 200);
        else if (key === 'newsgroups' && posting.groupsRaw === null) posting.groupsRaw = val.slice(0, 300);
      }
      function finishPosting() {
        const p = posting;
        posting = null;
        const sha = p.hash.digest('hex');
        const fakeMsgid = `<${sha.slice(0, 20)}@${hostName}>`;
        const postedGroups = p.groupsRaw
          ? p.groupsRaw.split(',').map((s) => s.trim().toLowerCase()).filter((s) => /^[a-z0-9][a-z0-9._-]*$/.test(s)).slice(0, 5).map((s) => s.slice(0, 64))
          : [];
        const extra = {
          postedBytes: p.bytes, sha256: sha, outcome: p.tooBig ? 'too-big' : 'ok',
          ...(p.subject ? { subject: censorText(p.subject).slice(0, 200) } : {}),
          ...(p.from ? { from: censorText(p.from).slice(0, 120) } : {}),
          ...(postedGroups.length ? { groups: postedGroups, group: postedGroups[0] } : {}),
          msgid: fakeMsgid, messageId: fakeMsgid,
        };
        const cap = { ...extra };
        if (p.tooBig) {
          reply('441 Posting failed: article too large\r\n', {
            method: p.mode, cmd: p.mode, status: 441, path: '/post', extra, capture: cap,
          });
        } else if (p.mode === 'POST') {
          reply(`240 Article posted ${fakeMsgid}\r\n`, {
            method: 'POST', cmd: 'POST', status: 240, path: '/post', extra, capture: cap,
          });
        } else {
          reply('235 Article transferred ok\r\n', {
            method: 'IHAVE', cmd: 'IHAVE', status: 235, path: '/post', extra, capture: cap,
          });
        }
      }

      function articleCommand(verb, arg) {
        const token = String(arg || '').trim().split(/\s+/).filter(Boolean)[0] || '';
        let group = currentGroup, num = currentNum, ref = token || String(currentNum);
        const fail = (code, text) => errReply(code, text, verb, {
          group: group?.name, articleRef: ref,
          ...(Number.isFinite(num) && num ? { articleNum: num, num } : {}),
        }, { path: group ? `/group/${group.name}` : '/' });
        if (token) {
          if (/^\d+$/.test(token)) {
            if (!group) return fail(412, 'No newsgroup selected');
            num = Number(token);
            if (num < group.first || num > group.last) return fail(423, 'No such article number in this group');
          } else if (isMsgidArg(token)) {
            const found = findByMsgid(token);
            if (!found) return fail(430, 'No such article found');
            group = found.g; num = found.n; ref = normalizeMsgid(token);
          } else {
            return fail(501, 'Syntax error in article command');
          }
        } else if (!group) {
          return fail(412, 'No newsgroup selected');
        }
        currentGroup = group;
        currentNum = num;
        const art = renderArticle(group, num);
        const extra = {
          group: group.name, articleRef: ref, articleNum: num, num,
          msgid: art.msgid, messageId: art.msgid,
        };
        const path = `/group/${group.name}/${num}`;
        if (verb === 'STAT') {
          reply(`223 ${num} ${art.msgid}\r\n`, { method: 'STAT', cmd: 'STAT', status: 223, path, extra });
        } else if (verb === 'HEAD') {
          multiReply(`221 ${num} ${art.msgid}`, art.headers, { method: 'HEAD', cmd: 'HEAD', status: 221, path, extra });
        } else if (verb === 'BODY') {
          multiReply(`222 ${num} ${art.msgid}`, [...art.bodyLines, '-- ', art.author], { method: 'BODY', cmd: 'BODY', status: 222, path, extra });
        } else {
          multiReply(`220 ${num} ${art.msgid}`, art.allLines, { method: 'ARTICLE', cmd: 'ARTICLE', status: 220, path, extra });
        }
      }

      async function handleLine(rawLine) {
        await greetingPromise;
        if (ending || closed) return;
        if (posting) {
          if (rawLine === '.') finishPosting();
          else postingLine(rawLine);
          return;
        }
        const line = rawLine.trimEnd();
        if (!line.trim()) return;
        cmdCount++;
        if (cmdCount > MAX_COMMANDS) {
          reply('421 Service not available, closing transmission channel\r\n', { method: 'CMD', cmd: 'CMD', status: 421 });
          ending = true;
          try { socket.end(); } catch { /* ignore */ }
          return;
        }
        armIdle();
        if (line.length > LINE_CAP) {
          errReply(500, 'Line too long', 'UNKNOWN', { cmd: 'UNKNOWN' });
          return;
        }
        const trimmed = line.trimStart();
        const sp = trimmed.search(/\s/);
        const verb = (sp < 0 ? trimmed : trimmed.slice(0, sp)).toUpperCase();
        const rest = sp < 0 ? '' : trimmed.slice(sp + 1).trimStart();
        const arg = rest.trim();
        const cmdName = verb.slice(0, 20) || 'UNKNOWN';

        switch (verb) {
          case 'CAPABILITIES': {
            const kw = arg.split(/\s+/).filter(Boolean)[0]?.toUpperCase() || '';
            const caps = [
              ['VERSION', 'VERSION 2'],
              ['READER', 'READER'],
              ['AUTHINFO', 'AUTHINFO USER PASS'],
              ['OVER', 'OVER MSGID'],
              ['POST', 'POST'],
              ['IHAVE', 'IHAVE'],
              ['LIST', 'LIST ACTIVE NEWSGROUPS'],
              ['MODE-READER', 'MODE-READER'],
            ];
            if (kw && !caps.some(([k]) => k === kw)) {
              errReply(500, 'Unknown capability', 'CAPABILITIES', { cmd: 'CAPABILITIES' });
              return;
            }
            const lines = kw ? caps.filter(([k]) => k === kw).map(([, v]) => v) : caps.map(([, v]) => v);
            multiReply('101 Capability list follows:', lines, { method: 'CAPABILITIES', cmd: 'CAPABILITIES', status: 101 });
            return;
          }
          case 'MODE': {
            const sub = arg.split(/\s+/).filter(Boolean)[0]?.toUpperCase() || '';
            if (sub === 'READER') {
              reply('200 Reader mode (posting allowed)\r\n', { method: 'MODE READER', cmd: 'MODE READER', status: 200 });
            } else {
              errReply(501, 'Syntax error in MODE command', 'MODE', { cmd: 'MODE' });
            }
            return;
          }
          case 'DATE': {
            const d = new Date();
            const stamp = `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}`;
            reply(`223 ${stamp}\r\n`, { method: 'DATE', cmd: 'DATE', status: 223 });
            return;
          }
          case 'GROUP': {
            const name = arg.split(/\s+/).filter(Boolean)[0]?.toLowerCase() || '';
            if (!name) { errReply(501, 'Syntax error in GROUP command', 'GROUP', { cmd: 'GROUP' }); return; }
            const g = groupByName.get(name);
            if (!g) { errReply(411, 'No such group', 'GROUP', { cmd: 'GROUP', group: cleanToken(name).slice(0, 100) }); return; }
            currentGroup = g;
            currentNum = g.first;
            reply(`211 ${g.count} ${g.first} ${g.last} ${g.name}\r\n`, {
              method: 'GROUP', cmd: 'GROUP', status: 211, path: `/group/${g.name}`,
              extra: { group: g.name, count: g.count, first: g.first, last: g.last },
            });
            return;
          }
          case 'LIST': {
            const parts = arg.split(/\s+/).filter(Boolean);
            const kw = (parts[0] || 'ACTIVE').toUpperCase();
            const pattern = parts[1] || '';
            let selected = groups;
            try { if (pattern) selected = groups.filter((g) => wildmatToRegExp(pattern).test(g.name)); } catch { selected = groups; }
            if (kw === 'ACTIVE') {
              multiReply('215 List of newsgroups follows', selected.map((g) => `${g.name} ${g.last} ${g.first} ${g.status}`),
                { method: 'LIST', cmd: 'LIST ACTIVE', status: 215, extra: { articles: selected.length } });
            } else if (kw === 'NEWSGROUPS') {
              multiReply('215 List of newsgroups follows', selected.map((g) => `${g.name}\t${g.title}`),
                { method: 'LIST', cmd: 'LIST NEWSGROUPS', status: 215, extra: { articles: selected.length } });
            } else if (kw === 'DISTRIBUTIONS') {
              multiReply('215 List of distributions follows', [], { method: 'LIST', cmd: 'LIST DISTRIBUTIONS', status: 215 });
            } else {
              errReply(501, 'Syntax error in LIST command', 'LIST', { cmd: 'LIST' });
            }
            return;
          }
          case 'NEWSGROUPS': {
            const parts = arg.split(/\s+/).filter(Boolean);
            let selected = groups;
            // A date/time pair (old form) or a single wildmat pattern.
            if (parts.length === 1 && !/^\d{8}$/.test(parts[0])) {
              try { selected = groups.filter((g) => wildmatToRegExp(parts[0]).test(g.name)); } catch { selected = groups; }
            }
            if (parts.length > 2 || (parts.length >= 1 && /^\d+$/.test(parts[0]) && !/^\d{8}$/.test(parts[0]))) {
              errReply(501, 'Syntax error in NEWSGROUPS command', 'NEWSGROUPS', { cmd: 'NEWSGROUPS' });
              return;
            }
            multiReply('231 List of newsgroups follows', selected.map((g) => `${g.name}\t${g.title}`),
              { method: 'NEWSGROUPS', cmd: 'NEWSGROUPS', status: 231, extra: { articles: selected.length } });
            return;
          }
          case 'NEWGROUPS': {
            const parts = arg.split(/\s+/).filter(Boolean);
            const dparts = parts.length >= 2 ? /^(\d{4})(\d{2})(\d{2})$/.exec(parts[0]) : null;
            const tparts = parts.length >= 2 ? /^(\d{2})(\d{2})(\d{2})$/.exec(parts[1]) : null;
            if (!dparts || !tparts
              || +dparts[2] < 1 || +dparts[2] > 12 || +dparts[3] < 1 || +dparts[3] > 31
              || +tparts[1] > 23 || +tparts[2] > 59 || +tparts[3] > 60) {
              errReply(501, 'Syntax error in NEWGROUPS command', 'NEWGROUPS', { cmd: 'NEWGROUPS' });
              return;
            }
            const atMs = Date.UTC(+dparts[1], +dparts[2] - 1, +dparts[3], +tparts[1], +tparts[2], +tparts[3]);
            const selected = atMs <= epochMs ? groups : [];
            multiReply('231 List of new groups follows', selected.map((g) => `${g.name}\t${g.title}`),
              { method: 'NEWGROUPS', cmd: 'NEWGROUPS', status: 231, extra: { articles: selected.length } });
            return;
          }
          case 'XOVER':
          case 'OVER': {
            if (!currentGroup) { errReply(412, 'No newsgroup selected', verb, { cmd: verb }); return; }
            const rangeArg = arg.split(/\s+/).filter(Boolean)[0] || '';
            const parsed = parseRange(rangeArg, currentGroup, currentNum);
            if (!parsed) { errReply(501, 'Syntax error in XOVER command', verb, { cmd: verb, group: currentGroup.name }); return; }
            const start = Math.max(currentGroup.first, parsed.start);
            const end = Math.min(currentGroup.last, parsed.end);
            const lines = [];
            for (let n = start; n <= end; n++) lines.push(overviewLine(currentGroup, n));
            multiReply('224 Overview follows', lines, {
              method: verb, cmd: verb, status: 224, path: `/group/${currentGroup.name}`,
              extra: { group: currentGroup.name, range: rangeArg || String(currentNum), articles: lines.length },
            });
            return;
          }
          case 'ARTICLE':
          case 'HEAD':
          case 'BODY':
          case 'STAT': {
            articleCommand(verb, arg);
            return;
          }
          case 'POST': {
            if (arg) { errReply(501, 'Syntax error in POST command', 'POST', { cmd: 'POST' }); return; }
            startPosting('POST');
            reply('340 Send article to be posted. End with <CR-LF>.<CR-LF>\r\n', { method: 'POST', cmd: 'POST', status: 340, path: '/post' });
            return;
          }
          case 'IHAVE': {
            const token = arg.split(/\s+/).filter(Boolean)[0] || '';
            if (!token || !isMsgidArg(token)) { errReply(501, 'Syntax error in IHAVE command', 'IHAVE', { cmd: 'IHAVE' }); return; }
            startPosting('IHAVE', normalizeMsgid(token));
            reply('335 Send article to be posted\r\n', { method: 'IHAVE', cmd: 'IHAVE', status: 335, path: '/post', extra: { articleRef: normalizeMsgid(token) } });
            return;
          }
          case 'AUTHINFO': {
            const subEnd = rest.search(/\s/);
            const sub = (subEnd < 0 ? rest : rest.slice(0, subEnd)).toUpperCase();
            const subRest = subEnd < 0 ? '' : rest.slice(subEnd + 1).trimStart();
            if (sub === 'USER') {
              const rawUser = subRest.split(/\s+/).filter(Boolean)[0] || '';
              if (!rawUser) { errReply(501, 'Syntax error in AUTHINFO command', 'AUTH', { cmd: 'AUTHINFO USER' }); return; }
              pendingUser = normalizeLogin(rawUser);
              authenticated = false;
              authUser = null;
              reply('381 Password required\r\n', {
                method: 'AUTH', cmd: 'AUTHINFO USER', status: 381, path: '/auth', user: censorText(pendingUser),
              });
            } else if (sub === 'PASS') {
              await finishAuth(subRest.trimEnd());
            } else {
              errReply(501, 'Syntax error in AUTHINFO command', 'AUTH', { cmd: 'AUTHINFO' });
            }
            return;
          }
          case 'HELP': {
            multiReply('100 Help text follows', [
              'CAPABILITIES',
              'MODE READER',
              'DATE',
              'GROUP <group>',
              'LIST [ACTIVE|NEWSGROUPS]',
              'XOVER|OVER [<range>]',
              'ARTICLE|HEAD|BODY|STAT [<article>|<message-id>]',
              'POST',
              'IHAVE <message-id>',
              'AUTHINFO USER <user>',
              'AUTHINFO PASS <password>',
              'QUIT',
            ], { method: 'HELP', cmd: 'HELP', status: 100 });
            return;
          }
          case 'QUIT': {
            reply(`205 ${hostName} closing connection\r\n`, { method: 'QUIT', cmd: 'QUIT', status: 205 });
            ending = true;
            try { socket.end(); } catch { /* ignore */ }
            return;
          }
          default: {
            errReply(500, 'Command not recognized', cmdName, { cmd: cmdName });
          }
        }
      }

      let chain = Promise.resolve();
      async function processBuffer() {
        while (!ending && !closed) {
          const idx = buf.indexOf(0x0a);
          if (idx < 0) {
            if (buf.length > BUFFER_CAP) {
              ending = true;
              try { socket.destroy(); } catch { /* ignore */ }
            }
            return;
          }
          const raw = buf.subarray(0, idx);
          buf = buf.subarray(idx + 1);
          const line = raw.toString('utf8').replace(/\r$/, '');
          await handleLine(line);
        }
      }
      function onData(chunk) {
        if (ending || closed) return;
        armIdle();
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        if (buf.length > BUFFER_CAP) {
          // No newline within the ceiling: drop the connection rather than
          // buffering without bound (POST oversize is handled per-line).
          const hasLf = buf.indexOf(0x0a) >= 0;
          if (!hasLf) { ending = true; try { socket.destroy(); } catch { /* ignore */ } return; }
        }
        chain = chain.then(processBuffer).catch(() => { /* keep chain alive */ });
      }
      socket.on('data', onData);
      socket.once('close', finish);
      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });

      const greetingPromise = (async () => {
        await pause('greeting');
        if (!closed && !ending) {
          const text = `200 ${hostName} InterNetNews (INN 2.6.1) ready (posting allowed)\r\n`;
          emitEvent({ method: 'CONNECT', cmd: 'CONNECT', status: 200, path: '/', extra: { ua: text.trim().slice(0, 200) } }, write(text));
        }
      })();
    }

    const portCandidates = [
      options.port,
      typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port,
      netCfg.ports?.nntp, cfg.netPorts?.nntp, cfg.ports?.nntp, cfg.nntpPort, cfg.portNNTP,
    ];
    let portWant = 119;
    for (const v of portCandidates) {
      if (Number.isInteger(v) && v >= 0 && v <= 65535) { portWant = v; break; }
    }
    const hostWant = String(options.host || ctx.host || netCfg.host || cfg.host || '127.0.0.1');
    const server = createServer((s) => { try { handleConnection(s); } catch { try { s.destroy(); } catch { /* ignore */ } } });
    server.maxConnections = Math.max(64, maxActive * 4);
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(portWant, hostWant, () => {
        server.off('error', reject);
        resolve();
      });
    });
    server.on('error', () => { /* post-listen errors never crash the host app */ });
    const addr = server.address();
    const actualPort = addr && typeof addr === 'object' ? addr.port : portWant;

    async function drain(ms) {
      const limit = typeof ms === 'number' && ms >= 0 ? ms : drainMsDefault;
      const deadline = Date.now() + limit;
      while (sessionDones.size && Date.now() < deadline) await sleep(10);
      if (sessionDones.size) {
        for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
        let timer;
        await Promise.race([
          Promise.allSettled([...sessionDones]),
          new Promise((r) => { timer = setTimeout(r, 2000); timer.unref?.(); }),
        ]);
        clearTimeout(timer);
      }
    }
    let closePromise = null;
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        const serverClosed = new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
        await drain(0);
        await serverClosed;
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.server = server;
    closeFn.close = closeFn;
    closeFn.drain = drain;
    closeFn.flush = async () => {};
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export default nntp;
export { nntp };
