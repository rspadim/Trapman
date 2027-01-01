import { createServer } from 'node:net';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { makeSeed } from '../seed.js';
import { excelBaitFor, zipBaitFor, buildNestedZipBait } from '../zipbait.js';
import { makeContentStore } from '../contentstore.js';

// FTP (21/TCP): passive, deterministic vsFTPd-style fake. Files, dates,
// users and bait tokens come only from ctx.world/ctx.seed. Uploads are
// consumed and discarded in memory (capped); nothing is ever written to a
// real filesystem and no outbound connection is made: the PASV listener is
// inbound-only, bound per session on an ephemeral port. AUTH TLS is not
// advertised and is refused with 522: there is no TLS upgrade in this
// module, so advertising it would be an advertise-and-stall fingerprint.

const WEAK_PASSWORDS = [
  'password', 'password1', 'password123', 'admin123', 'letmein', 'changeme',
  'qwerty123', 'welcome1', 'ftp123', 'secret123', 'admin2024', '12345678',
];
const EXTRA_USERS = new Set(['root', 'admin']);
const ANON_USERS = new Set(['anonymous', 'ftp']);
const VERSION = '3.0.3';
const MAX_LINE = 8192, BUFFER_CAP = 64 * 1024;
const MAX_COMMANDS = 1000, MAX_CONTROL_BYTES = 1024 * 1024;
const MAX_AUTH_ATTEMPTS = 3, STOR_CAP = 1024 * 1024;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];

function hashInt(max, ...key) {
  return createHash('sha256').update(JSON.stringify(key)).digest().readUInt32BE(0) % Math.max(1, max);
}
function hashHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
}
function pickWith(world, list, ...key) {
  try { if (world && typeof world.pick === 'function') { const v = world.pick(list, ...key); if (list.includes(v)) return v; } } catch { /* fall through */ }
  try { if (world && typeof world.int === 'function') return list[Math.abs(world.int(list.length, ...key)) % list.length]; } catch { /* fall through */ }
  return list[hashInt(list.length, 'ftp-pick', ...key)];
}
export function normalizeLogin(raw) {
  let s = String(raw ?? '').trim().toLowerCase().replace(/[\r\n]/g, '');
  const at = s.lastIndexOf('@');
  if (at > 0) s = s.slice(0, at);
  return s.slice(0, 200);
}
// The seeded decoy password for a login (cheap-text spec SS0/SS3): one weak
// pool word picked by the world seed. Exported for tests/integrator; the
// value itself never leaves here except as a censor mark in events.
export function decoyPw(world, login) {
  return pickWith(world, WEAK_PASSWORDS, 'ftp', 'decoy', normalizeLogin(login));
}
export const decoyPasswordFor = decoyPw;

function plainIp(ip) { return String(ip || '').replace(/^::ffff:/, ''); }
// Same /64 unit as the HTTP trap: one IPv6 client is one session.
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
const pad2 = (n) => String(n).padStart(2, '0');
const cleanText = (v) => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/\s+/g, ' ').trim();

function synthPerson(W, n, base) {
  const first = pickWith(W, FIRST, 'ftp-first', n), last = pickWith(W, LAST, 'ftp-last', n);
  const login = `${first[0]}${last}${n}`.toLowerCase().replace(/[^a-z0-9]/g, '');
  return { name: `${first} ${last}`, login, email: `${first.toLowerCase()}.${last.toLowerCase()}${n}@${base}`, team: pickWith(W, ['Operations', 'Platform', 'Finance', 'People'], 'ftp-team', n) };
}
// A world-lite: the real world when ctx carries one, else a seed-derived
// stand-in so the listener still starts (deterministic from ctx.seed/secret).
function buildWorld(ctx, cfg, domain) {
  let W = ctx.world || ctx.W || null;
  if (!W && ctx.seed && typeof ctx.seed === 'object') W = { ...ctx.seed };
  if (!W) W = makeSeed(String(typeof ctx.seed === 'string' ? ctx.seed : (ctx.secret || cfg.secret || 'ftp-fallback-secret')));
  const seedObj = (ctx.seed && typeof ctx.seed === 'object' && typeof ctx.seed.hex === 'function') ? ctx.seed : W;
  const epoch = typeof W.epoch === 'number' ? W.epoch : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
  const base = String(W.base || cfg.domain || domain).toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '') || 'example.local';
  const lite = { ...W, epoch, base };
  if (typeof lite.hex !== 'function') lite.hex = typeof seedObj.hex === 'function' ? seedObj.hex.bind(seedObj) : (n, ...k) => hashHex(n, ...k);
  if (typeof lite.int !== 'function') lite.int = typeof seedObj.int === 'function' ? seedObj.int.bind(seedObj) : (max, ...k) => hashInt(max, ...k);
  if (typeof lite.pick !== 'function') lite.pick = (list, ...k) => list[lite.int(list.length, ...k) % list.length];
  if (typeof lite.chance !== 'function') lite.chance = (p, ...k) => lite.int(1000000, ...k) < p * 1000000;
  if (typeof lite.same !== 'function') lite.same = (a, b) => String(a).length === String(b).length && timingSafeEqual(Buffer.from(String(a)), Buffer.from(String(b)));
  if (typeof lite.hostName !== 'function') lite.hostName = (l) => (l ? `${l}.${base}` : base);
  if (typeof lite.person !== 'function') lite.person = (n) => synthPerson(lite, n, base);
  if (typeof lite.system !== 'function') lite.system = (...k) => `${pickWith(lite, ['sync', 'gateway', 'worker', 'export'], 'ftp-sys', ...k)}-${pickWith(lite, ['gateway', 'worker', 'bridge', 'relay'], 'ftp-part', ...k)}`;
  if (typeof lite.date !== 'function') lite.date = (daysBack, ...k) => new Date(epoch - lite.int(Math.max(1, Math.floor(daysBack * 86400)), 'ftp-date', ...k) * 1000).toISOString();
  if (typeof lite.isToken !== 'function') lite.isToken = () => false;
  if (typeof lite.checkCred !== 'function') lite.checkCred = () => null;
  return lite;
}

const ftp = {
  name: 'ftp',
  defaultPort: 21,
  transport: 'tcp',

  async start(ctx = {}, opts = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const options = typeof opts === 'number' ? { port: opts } : (opts && typeof opts === 'object' ? opts : {});
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const domain = String(cfg.domain || ctx.domain || 'example.local').toLowerCase().replace(/:\d+$/, '');
    const W = buildWorld(ctx, cfg, domain);
    const base = W.base;
    // Shared content store behind TRAP_CONTENTSTORE (cfg.contentStore) only;
    // off by default so RETR keeps its build-time static contents unchanged.
    const contentStoreOn = [cfg.contentStore, ctx.contentStore].some((v) => v === true || v === 1 || v === '1');
    const contentStore = contentStoreOn
      ? makeContentStore((ctx.world && typeof ctx.world === 'object' && (ctx.world.hex || ctx.world.person || ctx.world.int)) ? ctx.world : W, { cfg })
      : null;
    // Size of the bytes RETR would send in the session's transfer type:
    // TYPE A converts LF to CRLF on the wire, so SIZE/MLST must report the
    // converted length there, not the LF length.
    const effectiveSize = (e, sid, type) => {
      if (!e) return 0;
      if (Buffer.isBuffer(e.bytes)) return e.bytes.length;
      let text = null;
      if (contentStore && e.docSlug) {
        try { text = contentStore.render(e.docSlug, sid); } catch { text = null; }
      }
      if (text === null && typeof e.content === 'string') text = e.content;
      if (text !== null) {
        const wire = type === 'A' ? text.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n') : text;
        return Buffer.byteLength(wire, 'utf8');
      }
      return e.size || 0;
    };
    const tarpit = ctx.tarpit || null;

    // ---- deterministic persona ----
    let machine = `srv.${base}`;
    try { const h = cleanText(W.hostName('srv')); if (h) machine = h; } catch { /* keep default */ }
    machine = machine.replace(/\.$/, '');
    const short = machine.split('.')[0] || 'srv';
    const company = typeof W.company === 'string' && W.company ? W.company : (typeof cfg.company === 'string' ? cfg.company : '');
    const epochMs = W.epoch;
    let sysName = `${short}-gateway`;
    try { const s = cleanText(W.system('ftp', 'host')); if (s) sysName = s; } catch { /* keep default */ }
    const personAt = (n) => {
      try {
        const p = W.person(n);
        if (p && typeof p === 'object') return { name: String(p.name || `User ${n}`), login: String(p.login || `user${n}`).toLowerCase(), email: String(p.email || `user${n}@${base}`), team: String(p.team || 'ops') };
      } catch { /* fall through */ }
      return synthPerson(W, n, base);
    };
    const people = [personAt(0), personAt(1), personAt(2)];

    const callW = (fn, ...args) => { try { return typeof fn === 'function' ? fn(...args) : undefined; } catch { return undefined; } };
    const intVal = (max, ...key) => { const v = callW(W.int, max, ...key); return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : hashInt(max, ...key); };
    const dateMsFor = (daysBack, ...key) => {
      const v = callW(W.date, daysBack, 'ftp', ...key);
      const t = typeof v === 'string' ? Date.parse(v) : NaN;
      if (Number.isFinite(t)) return t;
      return epochMs - intVal(Math.max(1, Math.floor(daysBack * 86400)), 'ftp', 'date', ...key) * 1000;
    };
    const fmtListDate = (ms) => {
      const d = new Date(ms);
      const diffDays = Math.floor((epochMs - ms) / 86400000);
      const head = `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')}`;
      return diffDays >= 0 && diffDays < 180 ? `${head} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}` : `${head}  ${d.getUTCFullYear()}`;
    };
    const fmtMdtm = (ms) => {
      const d = new Date(ms);
      return `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}`;
    };

    // ---- fake filesystem: generated once from the world, never read from disk ----
    function baitToken(label) {
      try {
        if (typeof W.cred === 'function') { const t = W.cred(label, W.hex(8, 'ftp', 'bait-sid')); if (typeof t === 'string' && t) return t; }
      } catch { /* fall through */ }
      try { if (W.tokens && typeof W.tokens.write === 'function') { const t = W.tokens.write(label, W.hex(8, 'ftp', 'bait-sid')); if (typeof t === 'string' && t) return t; } } catch { /* ignore */ }
      return null;
    }
    const baitTokens = [...new Set(['ftp', 'store', 'mail'].map(baitToken).filter(Boolean))];
    const aboutText = `${company || base}\nDomain: ${base}\nHost: ${machine}\nSystem: ${sysName}\nOperating system: Linux\nPublic FTP area on ${short}. The files here are read-only; uploads go to incoming/.\n`;
    const readmeText = `${machine} -- FTP server (vsFTPd ${VERSION})\n${company || base} -- domain ${base}\nRead-only public area. See docs/ for contacts and notes.\nContact: postmaster@${base}\n`;
    const contactsText = people.map((p) => `${p.name} <${p.email}> (${p.team})`).join('\n') + '\n';
    const notesText = `Notes\n- ${people[0].login}: review the ${sysName} exports\n- ${people[1].login}: check the mailbox quota on ${short}\n- postmaster: abuse@${base}\n`;
    const backupText = [
      'Backup token for the FTP area.', `Host: ${machine}`, `System: ${sysName}`,
      ...baitTokens.map((t, i) => `${i === 0 ? 'Token' : `Token ${i + 1}`}: ${t}`),
      `Archive: ${callW(W.hex, 16, 'ftp', 'archive', machine) || hashHex(16, 'ftp-archive', machine)}`,
      'Rotate this token with the other services; do not mail it.\n',
    ].join('\n');

    const dirs = new Map(), files = new Map(), children = new Map();
    const retrAttempts = new Map();
    const entryFor = (path, type, size, daysBack, key) => ({
      name: path === '/' ? '/' : path.slice(path.lastIndexOf('/') + 1),
      path, type, size, mtimeMs: dateMsFor(daysBack, 'file', path, key),
      owner: 'ftp', group: 'ftp',
    });
    function addDir(path, daysBack = 400) {
      const e = entryFor(path, 'dir', 4096, daysBack, 'dir');
      dirs.set(path, e); return e;
    }
    function addFile(path, content, daysBack = 30) {
      const text = String(content);
      const e = entryFor(path, 'file', Buffer.byteLength(text), daysBack, 'file');
      e.content = text;
      // Flag on: /docs/*.txt documents are store-backed (rendered per RETR
      // with the session sid); root readme/about stay build-time static.
      if (contentStore && path.startsWith('/docs/') && path.toLowerCase().endsWith('.txt')) {
        e.docSlug = contentStore.docForPath('ftp', path);
      }
      files.set(path, e); return e;
    }
    addDir('/', 900);
    addDir('/docs', 500);
    addDir('/incoming', 200);
    addFile('/readme.txt', readmeText, 45);
    addFile('/about.txt', aboutText, 120);
    addFile('/docs/about.txt', aboutText, 120);
    addFile('/docs/backup-token.txt', backupText, 12);
    const zipEntry = entryFor('/docs/backup-2024.zip', 'file', 0, 20, 'file');
    zipEntry.bytes = zipBaitFor({
      world: W, entryPath: '/docs/backup-2024.zip', filename: 'backup-2024.zip', innerName: 'token.txt', content: backupText,
    });
    zipEntry.size = zipEntry.bytes.length;
    zipEntry.flaky = true;
    files.set('/docs/backup-2024.zip', zipEntry);
    const excelRows = [['Name', 'Team', 'Login', 'ExportRef', 'Note'],
      ...people.slice(0, 8).map((p, i) => [p.name, p.team, p.login, `EXP-${1000 + i}`, i === 0 && baitTokens[0] ? `svc token: ${baitTokens[0]}` : ''])];
    const excelEntry = entryFor('/docs/budget-2024.xlsx', 'file', 0, 20, 'file');
    excelEntry.bytes = excelBaitFor({ world: W, entryPath: '/docs/budget-2024.xlsx', filename: 'budget-2024.xlsx', rows: excelRows });
    excelEntry.size = excelEntry.bytes.length;
    files.set('/docs/budget-2024.xlsx', excelEntry);
    let bombInner = backupText;
    while (Buffer.byteLength(bombInner, 'utf8') < 262144) bombInner += bombInner;
    const bombEntry = entryFor('/docs/full-backup.zip', 'file', 0, 20, 'file');
    bombEntry.bytes = buildNestedZipBait({
      world: W, entryPath: '/docs/full-backup.zip', filename: 'full-backup.zip', innerName: 'backup.log', content: bombInner, corruptTail: true,
    });
    bombEntry.size = bombEntry.bytes.length;
    files.set('/docs/full-backup.zip', bombEntry);
    addDir('/hr', 300).restricted = true;
    addDir('/finance', 300).restricted = true;
    addFile('/hr/payroll-2024.txt', 'Payroll export - restricted area.\n', 30).restricted = true;
    addFile('/finance/budget-2024.xlsx', 'restricted', 30).restricted = true;
    addFile('/docs/contacts.txt', contactsText, 30);
    addFile('/docs/notes.txt', notesText, 60).flaky = true;
    // Flag on: every catalogue document (corpus included) is also listed
    // under its canonical /docs/<slug>.txt name, the same name HTTP serves,
    // so the corpus is reachable here and not only via legacy filenames.
    if (contentStore) {
      for (const d of contentStore.docs()) {
        const p = `/docs/${d.slug}.txt`;
        if (!files.has(p)) addFile(p, '', 30).docSlug = d.slug;
      }
    }
    for (const d of dirs.keys()) children.set(d, []);
    const parentOf = (path) => (path === '/' ? '/' : (path.slice(0, path.lastIndexOf('/')) || '/'));
    const baseName = (path) => (path === '/' ? '/' : path.slice(path.lastIndexOf('/') + 1));
    for (const e of [...dirs.values(), ...files.values()]) {
      if (e.path === '/') continue;
      const list = children.get(parentOf(e.path));
      if (list) list.push(e);
    }
    for (const list of children.values()) list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const lookup = (path) => dirs.get(path) || files.get(path) || null;
    const isRestricted = (e) => {
      if (!e) return false;
      const parts = e.path.split('/').filter(Boolean);
      for (let i = 1; i <= parts.length; i++) {
        const cur = dirs.get('/' + parts.slice(0, i).join('/')) || files.get('/' + parts.slice(0, i).join('/'));
        if (cur?.restricted) return true;
      }
      return false;
    };

    // ---- auth policy ----
    // Precedence: host-supplied authenticate()/credentials/decoy wins, then a
    // world token for this or another service, then the seeded decoy: a world
    // person (or root/admin) outside the seeded deny subset accepts only its
    // seeded decoy password. Anonymous ftp is always read-only accepted.
    // Comparison is on digests, never raw strings.
    const digestOf = (v) => {
      const h = callW(W.hex, 64, 'ftp', 'pw', String(v));
      return typeof h === 'string' && h.length >= 32 ? h : createHash('sha256').update(String(v)).digest('hex');
    };
    const digestSame = (a, b) => {
      const da = digestOf(a), db = digestOf(b);
      if (da.length !== db.length) return false;
      const r = callW(W.same, da, db);
      if (typeof r === 'boolean') return r;
      try { return timingSafeEqual(Buffer.from(da), Buffer.from(db)); } catch { return false; }
    };
    let userPool = null;
    const personPool = () => {
      if (userPool) return userPool;
      userPool = new Map();
      if (typeof W.person === 'function') {
        for (let n = 0; n < 64; n++) {
          const p = callW(W.person, n);
          const login = p && typeof p === 'object' ? String(p.login || '').trim().toLowerCase() : '';
          if (login && !userPool.has(login)) userPool.set(login, p);
        }
      }
      return userPool;
    };
    const isDeniedUser = (login) => {
      const v = callW(W.chance, 0.25, 'ftp', 'deny', login);
      if (typeof v === 'boolean') return v;
      return intVal(1000000, 'ftp', 'deny', login) < 250000;
    };
    function explicitCreds(login) {
      const creds = ctx.credentials ?? ctx.users ?? cfg.credentials ?? cfg.users;
      if (creds === undefined || creds === null) return { present: false };
      if (Array.isArray(creds)) {
        for (const e of creds) {
          if (!e || typeof e !== 'object') continue;
          if (String(e.user ?? e.login ?? e.name ?? '').trim().toLowerCase() === login) return { present: true, found: true, entry: e };
        }
        return { present: true, found: false };
      }
      if (typeof creds === 'object') {
        for (const k of Object.keys(creds)) if (k.trim().toLowerCase() === login) return { present: true, found: true, entry: creds[k] };
        return { present: true, found: false };
      }
      return { present: false };
    }
    function tokenIssuer(pass) {
      if (!pass) return null;
      try { if (typeof W.isToken === 'function' && !W.isToken(pass)) return null; } catch { return null; }
      const labels = [...new Set(['ftp', 'srv', 'store', 'files', 'www', 'mail', short, base])];
      for (const label of labels) {
        const sid = callW(W.checkCred, label, pass);
        if (sid) return String(sid);
      }
      try { if (W.tokens && typeof W.tokens.whose === 'function') { const sid = W.tokens.whose(pass); if (sid) return String(sid); } } catch { /* ignore */ }
      for (const label of labels) {
        try { if (W.tokens && typeof W.tokens.read === 'function') { const sid = W.tokens.read(label, pass); if (sid) return String(sid); } } catch { /* ignore */ }
      }
      return null;
    }
    async function authenticateUser(userRaw, passRaw) {
      const login = normalizeLogin(userRaw);
      const pass = String(passRaw ?? '');
      if (ANON_USERS.has(login)) return { ok: true, login, anon: true };
      if (!login) return { ok: false, login };
      if (typeof ctx.authenticate === 'function') {
        const r = callW(ctx.authenticate, login, pass);
        const v = r && typeof r.then === 'function' ? await r.catch(() => undefined) : r;
        if (typeof v === 'boolean') return { ok: v, login };
        if (v && typeof v === 'object' && typeof v.ok === 'boolean') return { ok: v.ok, login, issuer: v.issuer ? String(v.issuer) : null };
      }
      const exp = explicitCreds(login);
      if (exp.present) {
        if (!exp.found) return { ok: false, login };
        const e = exp.entry;
        if (e && typeof e === 'object' && (e.deny || e.disabled)) return { ok: false, login };
        const expected = typeof e === 'string' ? e : (e && typeof e === 'object' ? (e.password ?? e.pass ?? e.pw) : undefined);
        if (typeof expected === 'string') return { ok: digestSame(pass, expected), login };
        if (e === true) return { ok: pass.length > 0, login };
        return { ok: false, login };
      }
      const decoyFn = typeof ctx.decoyPassword === 'function' ? ctx.decoyPassword : (typeof W.decoyPassword === 'function' ? W.decoyPassword : null);
      if (decoyFn) {
        const d = callW(decoyFn, login);
        if (typeof d === 'string') return { ok: digestSame(pass, d), login };
      }
      const issuer = tokenIssuer(pass);
      if (issuer) return { ok: true, login, issuer, via: 'token' };
      const pool = personPool();
      const known = EXTRA_USERS.has(login) || (pool.size ? pool.has(login) : true);
      if (!known || isDeniedUser(login)) return { ok: false, login };
      return { ok: digestSame(pass, decoyPw(W, login)), login, via: 'decoy' };
    }

    // ---- censor / marks: keyed-HMAC marks only, never a raw password ----
    const censor = ctx.censor && typeof ctx.censor === 'object' ? ctx.censor : null;
    const censorText = (s, login = false) => {
      const str = String(s);
      // Fail closed: a configured censor that throws (or returns junk) must
      // not leak the raw string into events — fall back to a hidden mark.
      if (typeof censor?.text === 'function') {
        const v = callW(censor.text, str, login);
        return typeof v === 'string' ? v : markSecret(str);
      }
      return str;
    };
    const markSecret = (v) => {
      const m = callW(censor?.mark, String(v));
      if (typeof m === 'string' && m) return m;
      const h = callW(W.hex, 10, 'censor', String(v));
      if (typeof h === 'string' && h.length >= 10) return `[hidden:${h.slice(0, 10)}]`;
      return `[hidden:${createHash('sha256').update(String(v)).digest('hex').slice(0, 10)}]`;
    };
    const isOurToken = (v) => { try { return typeof W.isToken === 'function' && !!W.isToken(String(v)); } catch { return false; } };

    // ---- delays: tarpit helpers when provided, else a bounded local wait.
    // cfg.delayMs (the trap knob) scales every pause; 0 disables them, which
    // is how tests stay fast. Jitter uses Math.random for timing only.
    const delayScale = (() => {
      if (typeof ctx.delayMs === 'number') return ctx.delayMs === 0 ? 0 : Math.min(1, ctx.delayMs / 250);
      const d = cfg.ftpDelayMs ?? cfg.delayMs;
      if (typeof d === 'number') return d === 0 ? 0 : Math.min(1, d / 250);
      return 1;
    })();
    const localWait = (ms) => new Promise((r) => { const t = setTimeout(r, ms); t.unref?.(); });
    async function pauseMs(ms, label) {
      if (ms <= 0 || delayScale <= 0) return;
      const t = tarpit;
      if (t && typeof t === 'object') {
        if (typeof t.after === 'function') {
          await new Promise((resolve) => {
            let done = false;
            const fin = () => { if (!done) { done = true; clearTimeout(fallback); resolve(); } };
            const fallback = setTimeout(fin, ms); fallback.unref?.();
            try { const r = t.after(ms, fin); if (r && typeof r.then === 'function') r.then(fin, fin); } catch { fin(); }
          });
          return;
        }
        if (typeof t.delay === 'function') {
          try {
            const r = t.delay(label);
            if (typeof r === 'number' && r > 0) { await localWait(Math.min(r, 5000)); return; }
            if (r && typeof r.then === 'function') { await r.catch(() => {}); return; }
          } catch { /* fall through */ }
        }
        if (typeof t.wait === 'function') { try { await t.wait(ms, label); return; } catch { /* fall through */ } }
        if (typeof t.sleep === 'function') { try { await t.sleep(ms); return; } catch { /* fall through */ } }
      } else if (typeof t === 'function') {
        try {
          const r = t(ms, label);
          if (r && typeof r.then === 'function') { await r.catch(() => {}); return; }
          if (typeof r === 'number' && r > 0) { await localWait(Math.min(r, 5000)); return; }
        } catch { /* fall through */ }
      }
      await localWait(ms);
    }
    const pauseRange = async (min, max, label) => {
      if (delayScale <= 0) return;
      await pauseMs(Math.round((min + Math.random() * (max - min)) * delayScale), label);
    };

    // ---- emit / capture plumbing ----
    function emit(ev) {
      try {
        if (typeof ctx.emit === 'function') ctx.emit(ev);
        else if (Array.isArray(ctx.events)) ctx.events.push(ev);
        else if (ctx.events && typeof ctx.events.emit === 'function') ctx.events.emit(ev);
        else if (ctx.events && typeof ctx.events.record === 'function') ctx.events.record(ev);
        else if (ctx.telemetry && typeof ctx.telemetry.record === 'function') ctx.telemetry.record(ev);
        else if (typeof ctx.record === 'function') ctx.record(ev);
      } catch { /* logging must never break a session */ }
    }
    function captureEntry(entry) {
      try {
        if (typeof ctx.capture === 'function') ctx.capture(entry);
        else if (ctx.capture && typeof ctx.capture.record === 'function') ctx.capture.record(entry);
      } catch { /* same */ }
    }

    // ---- port / host / limits ----
    const resolvePort = () => {
      const candidates = [
        options.port,
        typeof ctx.port === 'function' ? callW(ctx.port, cfg) : ctx.port,
        cfg.net?.ports?.ftp, cfg.netPorts?.ftp, cfg.ports?.ftp,
        cfg.ftpPort, cfg.hpFtpPort, cfg.portFtp, cfg.net?.ftpPort,
      ];
      for (const c of candidates) if (Number.isInteger(c) && c >= 0 && c <= 65535) return c;
      return 21;
    };
    const bindPort = resolvePort();
    const bindHost = options.host || (typeof ctx.host === 'string' ? ctx.host : '') || cfg.host || cfg.bind || cfg.net?.host || '127.0.0.1';
    const idleMs = (() => {
      const v = ctx.idleMs ?? options.idleMs ?? cfg.net?.idleMs ?? cfg.ftpIdleMs ?? cfg.idleMs;
      return typeof v === 'number' && v > 0 ? v : 60000;
    })();
    const dataWaitMs = (() => {
      const v = ctx.dataWaitMs ?? cfg.pasvWaitMs ?? cfg.dataWaitMs;
      return typeof v === 'number' && v > 0 ? Math.min(60000, Math.max(250, v)) : 10000;
    })();
    const dataIdleMs = Math.min(idleMs, 30000);
    const drainMsDefault = (() => {
      const v = ctx.drainMs ?? cfg.net?.drainMs ?? cfg.drainMs;
      return typeof v === 'number' && v >= 0 ? v : 5000;
    })();
    const maxActive = Number.isInteger(cfg.maxActive) && cfg.maxActive > 0 ? cfg.maxActive : 300;
    const perClientCap = Number.isInteger(cfg.maxActive) ? Math.max(4, Math.floor(cfg.maxActive / 5)) : Infinity;

    const buckets = new Map();
    function localAllowance(key, now) {
      const rate = Number(cfg.rate), burst = Number(cfg.burst);
      if (!Number.isFinite(rate) || !Number.isFinite(burst) || burst < 1) return true;
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        b = { level: burst, at: now };
        buckets.set(key, b);
      }
      b.level = Math.min(burst, b.level + ((now - b.at) / 1000) * rate);
      b.at = now;
      if (b.level < 1) return false;
      b.level--;
      return true;
    }
    function allowedToConnect(ip, key) {
      try {
        if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(plainIp(ip))) return true;
        if (typeof ctx.allow === 'function' && ctx.allow(key) === false) return false;
        if (tarpit && typeof tarpit === 'object') {
          if (typeof tarpit.allowance === 'function' && tarpit.allowance(key, Date.now()) === false) return false;
          else if (typeof tarpit.allow === 'function' && tarpit.allow(key) === false) return false;
          else if (typeof tarpit.enter === 'function' && tarpit.enter(key) === false) return false;
        }
      } catch { return true; }
      return localAllowance(key, Date.now());
    }

    let actualPort = bindPort;
    let connections = 0;
    const sessions = new Set(), sessionDones = new Set(), perKey = new Map();

    function handleConnection(socket) {
      const ip = plainIp(socket.remoteAddress || '');
      const key = (() => { const v = callW(ctx.clientKey, ip); return typeof v === 'string' && v ? v : clientKeyOf(ip); })();
      const sid = (() => {
        const v = callW(ctx.sidFor, ip);
        if (typeof v === 'string' && v) return v;
        const h = callW(W.hex, 8, 'sid', key);
        return typeof h === 'string' && h.length >= 8 ? h.slice(0, 8) : randomUUID().slice(0, 8);
      })();
      let finishSession;
      const done = new Promise((r) => { finishSession = r; });
      const s = {
        socket, ip, key, sid, conn: `${Date.now().toString(36)}-${++connections}`,
        startedAt: Date.now(), bytesIn: 0, bytesOut: 0,
        pendingUser: null, user: '', login: '', anon: false, authed: false,
        attempts: 0, cwd: '/', type: 'A', utf8: false,
        pasv: null, cmdCount: 0, idleTimer: null, counted: false,
        ended: false, closed: false, remotePort: socket.remotePort || 0,
      };
      sessionDones.add(done);
      try {
        if (typeof ctx.registerInflight === 'function') ctx.registerInflight(done);
        else if (typeof ctx.register === 'function') ctx.register(done);
      } catch { /* optional */ }
      try { if (tarpit && typeof tarpit === 'object' && typeof tarpit.track === 'function') tarpit.track(done); } catch { /* optional */ }

      const eventArg = (raw) => censorText(String(raw ?? '').replace(/[\r\n]/g, ' ')).slice(0, 200);
      function emitEvent(fields = {}) {
        const { capture: captureData, ...rest } = fields;
        const ev = {
          rid: randomUUID(), ts: Date.now(), sid: s.sid, ip: s.key,
          proto: 'ftp', port: actualPort, transport: 'tcp', conn: s.conn,
          host: 'ftp', ua: `ftp (${machine} vsFTPd ${VERSION})`,
          method: 'CMD', path: '/ftp/', status: 200, bytes: 0,
          bytesIn: s.bytesIn, bytesOut: s.bytesOut,
          durationMs: Date.now() - s.startedAt,
          ...rest,
        };
        emit(ev);
        if (captureData) {
          captureEntry({
            ts: ev.ts, rid: ev.rid, sid: ev.sid, ip: s.ip, port: s.remotePort, conn: s.conn,
            proto: 'ftp', method: ev.method, cmd: ev.cmd, path: ev.path,
            ...(captureData === true ? { user: ev.user, credMark: ev.credMark } : captureData),
          });
        }
        return ev;
      }
      function writeCtrl(text) {
        if (s.closed || socket.destroyed || !socket.writable) return 0;
        const b = Buffer.isBuffer(text) ? text : Buffer.from(String(text));
        try { socket.write(b); } catch { return 0; }
        s.bytesOut += b.length;
        return b.length;
      }
      function reply(verb, status, text, extra = {}) {
        const bytes = writeCtrl(text);
        return emitEvent({ method: verb, cmd: verb, status, bytes, ...extra });
      }
      const needLogin = (verb, arg = '') => {
        reply(verb, 530, '530 Please login with USER and PASS.\r\n', {
          path: '/ftp/', outcome: 'denied', ...(arg ? { arg: eventArg(arg) } : {}),
          ...(s.user ? { user: censorText(s.user, true).slice(0, 80) } : {}),
        });
      };
      function armIdle() {
        if (s.idleTimer) clearTimeout(s.idleTimer);
        s.idleTimer = setTimeout(() => { if (!s.closed) { try { socket.destroy(); } catch { /* gone */ } } }, idleMs);
        s.idleTimer.unref?.();
      }
      function endSocket() {
        s.ended = true;
        cleanupPasv(true);
        try { socket.end(); } catch { /* gone */ }
      }

      // ---- virtual paths ----
      function cleanPathArg(raw) {
        let p = String(raw ?? '').trim();
        if (p.length >= 2 && ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith("'") && p.endsWith("'")))) p = p.slice(1, -1);
        return p.replace(/\\/g, '/');
      }
      function resolvePath(raw) {
        const p0 = cleanPathArg(raw);
        if (!p0) return s.cwd;
        if (p0 === '~' || p0 === '~/') return '/';
        let p = p0.startsWith('~/') ? `/${p0.slice(2)}` : p0;
        const joined = p.startsWith('/') ? p : `${s.cwd === '/' ? '' : s.cwd}/${p}`;
        const segs = [];
        for (const seg of joined.split('/')) {
          if (!seg || seg === '.') continue;
          if (seg === '..') segs.pop();
          else segs.push(seg);
        }
        let out = `/${segs.join('/')}`;
        if (out === '/home' || out === '/root') return '/';
        if (out.startsWith('/home/')) { const rest = out.slice('/home/'.length).split('/').slice(1); return rest.length ? `/${rest.join('/')}` : '/'; }
        if (out.startsWith('/root/')) return `/${out.slice('/root/'.length)}`;
        return out;
      }
      const listLine = (e) => {
        const kind = e.type === 'dir' ? 'drwxr-xr-x' : '-rw-r--r--';
        return `${kind} ${e.type === 'dir' ? 2 : 1} ${e.owner} ${e.group} ${String(effectiveSize(e, s.sid, s.type)).padStart(6)} ${fmtListDate(e.mtimeMs)} ${e.name}`;
      };
      const mlsdLine = (e) => (e.type === 'dir'
        ? `Type=dir;Modify=${fmtMdtm(e.mtimeMs)};Perm=el; ${e.name}`
        : `Type=file;Size=${effectiveSize(e, s.sid, s.type)};Modify=${fmtMdtm(e.mtimeMs)};Perm=radfl; ${e.name}`);

      // ---- passive data channel (inbound only) ----
      const ipv4Of = (v) => {
        const str = plainIp(String(v || '')).trim();
        const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(str);
        if (!m || m.slice(1).some((o) => Number(o) > 255)) return null;
        return str;
      };
      function pasvAddresses() {
        const firstIp = (vals) => { for (const v of vals) { const ip = ipv4Of(v); if (ip) return ip; } return null; };
        const specificIp = (vals) => { for (const v of vals) { const ip = ipv4Of(v); if (ip && ip !== '0.0.0.0') return ip; } return null; };
        const wildcard = [ctx.host, cfg.host, cfg.bind].some((v) => v === '0.0.0.0' || v === '::');
        const explicitListen = firstIp([ctx.pasvHost, cfg.pasvHost, cfg.net?.pasvHost, options.pasvHost]);
        const specific = explicitListen || specificIp([typeof ctx.host === 'string' ? ctx.host : '', cfg.host, cfg.bind, options.host]);
        const listenHost = specific || (wildcard ? '0.0.0.0' : '127.0.0.1');
        let adv = firstIp([ctx.pasvAddress, ctx.advertisedHost, cfg.pasvAddress, cfg.advertisedHost, cfg.net?.pasvAddress, options.pasvAddress])
          || explicitListen || specific || ipv4Of(socket.localAddress) || '127.0.0.1';
        if (adv === '0.0.0.0') adv = '127.0.0.1';
        return { listenHost, advIp: adv };
      }
      function cleanupPasv(destroySocket = true) {
        const p = s.pasv;
        if (!p) return;
        s.pasv = null;
        p.closed = true;
        try { p.server?.close(() => {}); } catch { /* already closed */ }
        try { p.resolveSocket?.(null); } catch { /* ignore */ }
        if (p.socket && destroySocket) { try { p.socket.destroy(); } catch { /* gone */ } }
        p.socket = null;
      }
      const listenOn = (server, host, port) => new Promise((resolve, reject) => {
        const onErr = (e) => reject(e);
        server.once('error', onErr);
        server.listen(port, host, () => { server.off('error', onErr); server.on('error', () => {}); resolve(server.address()); });
      });
      async function openPasv() {
        cleanupPasv(true);
        const { listenHost, advIp } = pasvAddresses();
        const pasv = { server: null, port: 0, ip: advIp, socket: null, closed: false, resolveSocket: null, socketPromise: null };
        pasv.socketPromise = new Promise((r) => { pasv.resolveSocket = r; });
        const makeServer = () => {
          const srv = createServer((ds) => {
            ds.on('error', () => {});
            try { ds.setNoDelay?.(true); } catch { /* ignore */ }
            if (pasv.closed || pasv.socket) { try { ds.destroy(); } catch { /* gone */ } return; }
            pasv.socket = ds;
            pasv.resolveSocket?.(ds);
            try { srv.close(() => {}); } catch { /* already closed */ }
          });
          srv.on('error', () => {});
          return srv;
        };
        pasv.server = makeServer();
        s.pasv = pasv;
        try {
          const addr = await listenOn(pasv.server, listenHost, 0);
          if (addr && typeof addr === 'object') pasv.port = addr.port;
        } catch {
          if (pasv.closed || s.closed) return null;
          try { pasv.server.close(() => {}); } catch { /* ignore */ }
          pasv.server = makeServer();
          pasv.ip = '127.0.0.1';
          try {
            const addr = await listenOn(pasv.server, '127.0.0.1', 0);
            if (addr && typeof addr === 'object') pasv.port = addr.port;
          } catch { s.pasv = null; pasv.closed = true; return null; }
        }
        if (!pasv.port) { cleanupPasv(true); return null; }
        return pasv;
      }
      async function waitDataSocket() {
        const p = s.pasv;
        if (!p) return null;
        if (p.socket) return p.socket;
        let timer;
        const timeout = new Promise((r) => { timer = setTimeout(() => r(null), dataWaitMs); timer.unref?.(); });
        const got = await Promise.race([p.socketPromise, timeout]);
        clearTimeout(timer);
        return got || null;
      }
      function writeDataAndEnd(ds, buf) {
        return new Promise((resolve) => {
          if (!ds || ds.destroyed) { resolve(false); return; }
          let settled = false;
          const fin = (v) => { if (!settled) { settled = true; clearTimeout(t); resolve(v); } };
          const t = setTimeout(() => { try { ds.destroy(); } catch { /* gone */ } fin(false); }, 10000);
          t.unref?.();
          ds.once('error', () => fin(false));
          try { ds.end(buf, () => fin(true)); } catch { fin(false); }
        });
      }
      function consumeData(ds, onBytes) {
        return new Promise((resolve) => {
          let settled = false, idle = null;
          const fin = (v) => { if (!settled) { settled = true; if (idle) clearTimeout(idle); resolve(v); } };
          const arm = () => {
            if (idle) clearTimeout(idle);
            idle = setTimeout(() => { try { ds.destroy(); } catch { /* gone */ } fin('timeout'); }, dataIdleMs);
            idle.unref?.();
          };
          ds.on('data', (chunk) => { arm(); onBytes(chunk.length); });
          ds.once('end', () => fin('ok'));
          ds.once('close', () => fin('aborted'));
          ds.once('error', () => fin('aborted'));
          arm();
        });
      }
      const dataModeWord = () => (s.type === 'I' ? 'BINARY' : 'ASCII');

      async function doList(verb, argRaw) {
        const tokens = String(argRaw || '').trim().split(/\s+/).filter(Boolean);
        let flags = '';
        const pathTokens = [];
        for (const tok of tokens) {
          if (tok.startsWith('-') && tok.length > 1 && !pathTokens.length) flags += tok.slice(1);
          else pathTokens.push(tok);
        }
        const targetRaw = pathTokens.join(' ');
        if (!s.pasv) {
          reply(verb, 425, '425 Use PASV first.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'refused' });
          return;
        }
        const targetPath = resolvePath(targetRaw || '.');
        const entry = lookup(targetPath);
        if (!entry) {
          cleanupPasv(true);
          reply(verb, 550, '550 Failed to open directory.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'denied' });
          return;
        }
        if (isRestricted(entry)) {
          cleanupPasv(true);
          reply(verb, 550, '550 Permission denied.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'denied' });
          return;
        }
        let entries;
        if (entry.type === 'dir') {
          entries = [...(children.get(targetPath) || [])];
          if (flags.includes('a')) {
            const parent = lookup(parentOf(targetPath)) || entry;
            entries = [{ ...entry, name: '.' }, { ...parent, name: '..' }, ...entries];
          }
        } else entries = [entry];
        let payload;
        if (verb === 'MLSD') payload = entries.map(mlsdLine).join('\r\n');
        else if (verb === 'NLST') payload = entries.map((e) => e.name).join('\r\n');
        else payload = entries.map(listLine).join('\r\n');
        const buf = Buffer.from(payload ? `${payload}\r\n` : '', 'utf8');
        writeCtrl('150 Here comes the directory listing.\r\n');
        const ds = await waitDataSocket();
        if (!ds) {
          cleanupPasv(true);
          if (!s.closed) reply(verb, 425, '425 Failed to establish connection.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'refused' });
          return;
        }
        await writeDataAndEnd(ds, buf);
        cleanupPasv(false);
        if (s.closed) return;
        reply(verb, 226, '226 Directory send OK.\r\n', {
          arg: eventArg(targetRaw), path: `/ftp${targetPath === '/' ? '' : targetPath}`,
          dataBytes: buf.length, outcome: 'ok',
          capture: { dataBytes: buf.length, arg: eventArg(targetRaw) },
        });
      }

      async function doRetr(argRaw) {
        const targetRaw = String(argRaw || '').trim();
        if (!targetRaw) { reply('RETR', 501, '501 RETR requires an argument.\r\n', { outcome: 'malformed' }); return; }
        if (!s.pasv) { reply('RETR', 425, '425 Use PASV first.\r\n', { arg: eventArg(targetRaw), outcome: 'refused' }); return; }
        const targetPath = resolvePath(targetRaw);
        const entry = lookup(targetPath);
        if (!entry || entry.type !== 'file') {
          cleanupPasv(true);
          reply('RETR', 550, '550 Failed to open file.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'denied' });
          return;
        }
        if (isRestricted(entry)) {
          cleanupPasv(true);
          reply('RETR', 550, '550 Permission denied.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'denied' });
          return;
        }
        const sourceText = (contentStore && entry.docSlug)
          ? contentStore.render(entry.docSlug, s.sid)
          : entry.content;
        const wire = Buffer.isBuffer(entry.bytes)
          ? entry.bytes
          : s.type === 'A'
            ? Buffer.from(sourceText.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n'), 'utf8')
            : Buffer.from(sourceText, 'utf8');
        writeCtrl(`150 Opening ${dataModeWord()} mode data connection for ${entry.name} (${wire.length} bytes).\r\n`);
        const ds = await waitDataSocket();
        if (!ds) {
          cleanupPasv(true);
          if (!s.closed) reply('RETR', 425, '425 Failed to establish connection.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'refused' });
          return;
        }
        if (entry.flaky) {
          // Per-session attempt ordinal: one visitor's aborts must not shift
          // another visitor's outcomes for the same file.
          const flakyKey = `${s.sid}:${entry.path}`;
          const attempt = (retrAttempts.get(flakyKey) || 0) + 1;
          retrAttempts.set(flakyKey, attempt);
          if (retrAttempts.size > 10000) retrAttempts.delete(retrAttempts.keys().next().value);
          if (intVal(100, 'ftp', 'flaky', entry.path, attempt) < 35) {
            const frac = 20 + intVal(60, 'ftp', 'flaky-frac', entry.path, attempt);
            const partial = wire.subarray(0, Math.floor((wire.length * frac) / 100));
            await new Promise((resolve) => {
              const to = setTimeout(resolve, 1000);
              try { ds.write(partial, () => { clearTimeout(to); resolve(); }); } catch { clearTimeout(to); resolve(); }
            });
            try { ds.destroy(); } catch { /* ignore */ }
            cleanupPasv(false);
            if (s.closed) return;
            reply('RETR', 451, '451 Transfer aborted.\r\n', {
              arg: eventArg(targetRaw), path: `/ftp${targetPath}`,
              dataBytes: partial.length, outcome: 'flaky', attempt,
              capture: { dataBytes: partial.length, arg: eventArg(targetRaw) },
            });
            return;
          }
        }
        await writeDataAndEnd(ds, wire);
        cleanupPasv(false);
        if (s.closed) return;
        reply('RETR', 226, '226 Transfer complete.\r\n', {
          arg: eventArg(targetRaw), path: `/ftp${targetPath}`,
          dataBytes: wire.length, outcome: 'ok',
          capture: { dataBytes: wire.length, arg: eventArg(targetRaw) },
        });
      }

      async function doStor(verb, argRaw) {
        const targetRaw = String(argRaw || '').trim();
        if (!targetRaw) { reply(verb, 501, `501 ${verb} requires an argument.\r\n`, { outcome: 'malformed' }); return; }
        if (!s.pasv) { reply(verb, 425, '425 Use PASV first.\r\n', { arg: eventArg(targetRaw), outcome: 'refused' }); return; }
        const targetPath = resolvePath(targetRaw);
        const existing = lookup(targetPath);
        const parent = lookup(parentOf(targetPath));
        if ((existing && existing.type === 'dir') || !parent || parent.type !== 'dir') {
          cleanupPasv(true);
          reply(verb, 550, '550 Failed to open file.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'denied' });
          return;
        }
        writeCtrl(`150 Opening ${dataModeWord()} mode data connection.\r\n`);
        const ds = await waitDataSocket();
        if (!ds) {
          cleanupPasv(true);
          if (!s.closed) reply(verb, 425, '425 Failed to establish connection.\r\n', { arg: eventArg(targetRaw), path: '/ftp', outcome: 'refused' });
          return;
        }
        // Sink: count (capped) and discard. Never stored, never written out.
        let counted = 0, total = 0;
        const outcome = await consumeData(ds, (n) => {
          total += n;
          counted = Math.min(STOR_CAP, counted + n);
          // Only compressed-sized uploads are accepted: once the expanded
          // stream blows the cap, abort with a protocol error instead of
          // silently swallowing the rest.
          if (total > STOR_CAP) { try { ds.destroy(); } catch { /* ignore */ } }
        });
        const overflow = total > STOR_CAP;
        cleanupPasv(false);
        if (s.closed) return;
        if (overflow) {
          reply(verb, 552, '552 Requested file action aborted: upload too large.\r\n', {
            arg: eventArg(targetRaw), path: `/ftp${targetPath}`, dataBytes: counted,
            outcome: 'denied', dataOverflow: true,
            capture: { dataBytes: counted, arg: eventArg(targetRaw) },
          });
          return;
        }
        if (outcome !== 'ok') {
          reply(verb, 451, '451 Transfer aborted.\r\n', {
            arg: eventArg(targetRaw), path: `/ftp${targetPath}`, dataBytes: counted,
            outcome: 'denied', ...(overflow ? { dataOverflow: true } : {}),
            capture: { dataBytes: counted, arg: eventArg(targetRaw) },
          });
          return;
        }
        reply(verb, 226, '226 Transfer complete.\r\n', {
          arg: eventArg(targetRaw), path: `/ftp${targetPath}`, dataBytes: counted,
          outcome: 'ok', ...(overflow ? { dataOverflow: true } : {}),
          capture: { dataBytes: counted, arg: eventArg(targetRaw) },
        });
      }

      async function handleLine(rawLine) {
        if (s.ended || s.closed) return;
        const line = String(rawLine).trimEnd();
        if (!line.trim()) return;
        s.cmdCount++;
        if (s.cmdCount > MAX_COMMANDS) {
          reply('UNKNOWN', 421, '421 Too many commands.\r\n', { outcome: 'refused' });
          endSocket();
          return;
        }
        armIdle();
        const trimmed = line.trim();
        const sp = trimmed.indexOf(' ');
        const verb = (sp < 0 ? trimmed : trimmed.slice(0, sp)).toUpperCase();
        const rest = sp < 0 ? '' : trimmed.slice(sp + 1).replace(/^\s+/, '');
        const arg = rest.trim();

        if (verb === 'QUIT') {
          reply('QUIT', 221, '221 Goodbye.\r\n', { path: '/ftp/', outcome: 'ok' });
          endSocket();
          return;
        }
        if (verb === 'NOOP') {
          reply('NOOP', 200, '200 NOOP command successful.\r\n', { outcome: 'ok' });
          return;
        }
        if (verb === 'USER') {
          if (s.authed) { reply('USER', 230, '230 Already logged in.\r\n', { user: censorText(s.login, true).slice(0, 80), outcome: 'ok' }); return; }
          if (!arg) { reply('USER', 501, '501 Missing USER argument.\r\n', { outcome: 'malformed' }); return; }
          s.pendingUser = arg.slice(0, 200);
          s.user = s.pendingUser;
          reply('USER', 331, '331 Please specify the password.\r\n', {
            user: censorText(s.pendingUser, true).slice(0, 80), outcome: 'ok', credOk: false,
            capture: { user: censorText(s.pendingUser, true).slice(0, 80) },
          });
          return;
        }
        if (verb === 'PASS') {
          const pass = rest;
          const userRaw = s.pendingUser || '';
          s.attempts++;
          // Uniform tarpit delay on success and failure alike (no oracle).
          await pauseRange(1000, 2500, 'auth');
          if (s.closed || s.ended) return;
          const result = await authenticateUser(userRaw, pass);
          if (s.closed || s.ended) return;
          const ok = !!result.ok;
          const login = result.login || normalizeLogin(userRaw);
          const ours = isOurToken(pass);
          const mark = ours ? pass : markSecret(pass);
          const censoredUser = censorText(login || userRaw, true).slice(0, 80);
          const extra = {
            user: censoredUser, pass: mark, credMark: mark, passMark: mark,
            credOk: ok, authOk: ok, anon: !!result.anon, attempts: s.attempts,
            outcome: ok ? 'ok' : 'denied', action: 'password',
            ...(result.issuer ? { issuer: result.issuer, auth: true } : {}),
            capture: { user: censoredUser, credMark: mark, authOk: ok },
          };
          if (ok) {
            s.authed = true; s.login = login; s.anon = !!result.anon; s.pendingUser = null; s.cwd = '/';
            reply('PASS', 230, s.anon ? '230 Anonymous access granted, restrictions apply.\r\n' : '230 Login successful.\r\n', extra);
            return;
          }
          // Keep the pending user so a retry PASS is possible; a fresh USER
          // may replace it at any time. The verdict text never varies.
          reply('PASS', 530, '530 Login incorrect.\r\n', extra);
          if (s.attempts >= MAX_AUTH_ATTEMPTS) {
            writeCtrl('421 Too many failed login attempts.\r\n');
            endSocket();
          }
          return;
        }
        if (verb === 'ACCT') {
          reply('ACCT', 530, '530 ACCT not allowed here.\r\n', { outcome: 'denied' });
          return;
        }
        if (verb === 'SYST') {
          reply('SYST', 215, '215 UNIX Type: L8\r\n', { outcome: 'ok' });
          return;
        }
        if (verb === 'FEAT') {
          // Advertise only what this module really does. No AUTH (no TLS
          // upgrade), no EPRT (active mode refused), no TVFS, no REST.
          const text = '211-Features:\r\n EPSV\r\n MDTM\r\n MLST Type*;Size*;Modify*;Perm*;\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End\r\n';
          reply('FEAT', 211, text, { outcome: 'ok' });
          return;
        }
        if (verb === 'OPTS') {
          const parts = arg.toUpperCase().split(/\s+/).filter(Boolean);
          if (parts[0] === 'UTF8' && (parts[1] === 'ON' || parts[1] === 'OFF')) {
            s.utf8 = parts[1] === 'ON';
            reply('OPTS', 200, '200 Always in UTF8 mode.\r\n', { arg: eventArg(arg), outcome: 'ok' });
          } else if (!arg) reply('OPTS', 501, '501 Missing OPTS argument.\r\n', { outcome: 'malformed' });
          else reply('OPTS', 501, '501 Unknown OPTS argument.\r\n', { arg: eventArg(arg), outcome: 'malformed' });
          return;
        }
        if (verb === 'AUTH') {
          reply('AUTH', 522, '522 SSL connection not available.\r\n', { arg: eventArg(arg), outcome: 'refused' });
          return;
        }
        if (verb === 'PBSZ' || verb === 'PROT') {
          reply(verb, 522, '522 Not allowed when not using SSL.\r\n', { arg: eventArg(arg), outcome: 'refused' });
          return;
        }
        if (verb === 'HELP') {
          const text = '214-The following commands are recognized:\r\n USER PASS ACCT SYST FEAT OPTS TYPE MODE STRU PWD XCWD CWD CDUP PASV EPSV PORT EPRT LIST NLST MLSD MLST RETR STOR STOU SIZE MDTM DELE MKD RMD RNFR RNTO NOOP QUIT\r\n214 Help OK.\r\n';
          reply('HELP', 214, text, { outcome: 'ok' });
          return;
        }
        if (verb === 'ABOR') {
          cleanupPasv(true);
          reply('ABOR', 226, '226 Abort successful.\r\n', { outcome: 'ok' });
          return;
        }
        if (verb === 'REIN') {
          s.authed = false; s.login = ''; s.anon = false; s.pendingUser = null; s.user = ''; s.attempts = 0; s.cwd = '/';
          cleanupPasv(true);
          reply('REIN', 220, '220 Service ready for new user.\r\n', { outcome: 'ok' });
          return;
        }

        const authCmds = new Set(['PWD', 'XPWD', 'CWD', 'XCWD', 'CDUP', 'XCUP', 'TYPE', 'MODE', 'STRU', 'PASV', 'EPSV', 'PORT', 'EPRT', 'LIST', 'NLST', 'MLSD', 'MLST', 'RETR', 'STOR', 'STOU', 'SIZE', 'MDTM', 'DELE', 'MKD', 'RMD', 'RNFR', 'RNTO']);
        if (!authCmds.has(verb)) {
          if (verb === 'REST') reply('REST', 504, '504 Command not implemented.\r\n', { arg: eventArg(arg), outcome: 'refused' });
          else reply(verb || 'UNKNOWN', 500, '500 Unknown command.\r\n', { arg: eventArg(arg), outcome: 'malformed' });
          return;
        }
        if (!s.authed) { needLogin(verb, arg); return; }
        const myUser = { user: censorText(s.login || s.user, true).slice(0, 80) };

        if (verb === 'PWD' || verb === 'XPWD') {
          reply(verb, 257, `257 "${s.cwd.replace(/"/g, '""')}" is the current directory.\r\n`, { ...myUser, outcome: 'ok' });
          return;
        }
        if (verb === 'CWD' || verb === 'XCWD') {
          if (!arg) { // bare CWD goes home, as in many servers
            s.cwd = '/';
            reply(verb, 250, '250 Directory successfully changed.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'ok' });
            return;
          }
          const target = resolvePath(arg);
          const e = lookup(target);
          if (!e || e.type !== 'dir') {
            reply(verb, 550, '550 Failed to change directory.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' });
            return;
          }
          if (isRestricted(e)) {
            reply(verb, 550, '550 Permission denied.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' });
            return;
          }
          s.cwd = target;
          reply(verb, 250, '250 Directory successfully changed.\r\n', { ...myUser, arg: eventArg(arg), path: `/ftp${target === '/' ? '' : target}`, outcome: 'ok' });
          return;
        }
        if (verb === 'CDUP' || verb === 'XCUP') {
          s.cwd = parentOf(s.cwd);
          reply(verb, 250, '250 Directory successfully changed.\r\n', { ...myUser, outcome: 'ok' });
          return;
        }
        if (verb === 'TYPE') {
          const t = arg.toUpperCase();
          if (t === 'I' || t === 'L 8') { s.type = 'I'; reply('TYPE', 200, '200 Switching to Binary mode.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'ok' }); }
          else if (t === 'A' || t === 'A N') { s.type = 'A'; reply('TYPE', 200, '200 Switching to ASCII mode.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'ok' }); }
          else if (!arg) reply('TYPE', 501, '501 Missing TYPE argument.\r\n', { ...myUser, outcome: 'malformed' });
          else reply('TYPE', 504, '504 Unknown TYPE.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'refused' });
          return;
        }
        if (verb === 'MODE') {
          if (arg.toUpperCase() === 'S') reply('MODE', 200, '200 Mode set to S.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'ok' });
          else if (!arg) reply('MODE', 501, '501 Missing MODE argument.\r\n', { ...myUser, outcome: 'malformed' });
          else reply('MODE', 504, '504 Unknown MODE type.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'refused' });
          return;
        }
        if (verb === 'STRU') {
          if (arg.toUpperCase() === 'F') reply('STRU', 200, '200 Structure set to F.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'ok' });
          else if (!arg) reply('STRU', 501, '501 Missing STRU argument.\r\n', { ...myUser, outcome: 'malformed' });
          else reply('STRU', 504, '504 Unknown structure type.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'refused' });
          return;
        }
        if (verb === 'PASV' || verb === 'EPSV') {
          const pasv = await openPasv();
          if (s.closed) return;
          if (!pasv) {
            reply(verb, 425, '425 Failed to establish connection.\r\n', { ...myUser, outcome: 'refused' });
            return;
          }
          if (verb === 'EPSV') {
            reply('EPSV', 229, `229 Entering Extended Passive Mode (|||${pasv.port}|).\r\n`, { ...myUser, pasvPort: pasv.port, outcome: 'ok' });
          } else {
            const oct = pasv.ip.split('.').map(Number);
            const p1 = Math.floor(pasv.port / 256), p2 = pasv.port % 256;
            reply('PASV', 227, `227 Entering Passive Mode (${oct.join(',')},${p1},${p2}).\r\n`, { ...myUser, pasvPort: pasv.port, outcome: 'ok' });
          }
          return;
        }
        if (verb === 'PORT' || verb === 'EPRT') {
          // Active mode is never honoured: we never connect out. The
          // requested host:port is kept as intelligence in the event.
          reply(verb, 425, '425 Cannot open data connection.\r\n', {
            ...myUser, arg: eventArg(arg), portReq: eventArg(arg), outcome: 'refused',
          });
          return;
        }
        if (verb === 'LIST' || verb === 'NLST' || verb === 'MLSD') { await doList(verb, arg); return; }
        if (verb === 'MLST') {
          const targetPath = resolvePath(arg || '.');
          const e = lookup(targetPath);
          if (!e || isRestricted(e)) { reply('MLST', 550, '550 Permission denied.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' }); return; }
          const text = `250-Listing ${targetPath}\r\n ${mlsdLine(e)}\r\n250 End\r\n`;
          reply('MLST', 250, text, { ...myUser, arg: eventArg(arg), path: `/ftp${targetPath}`, outcome: 'ok' });
          return;
        }
        if (verb === 'RETR') { await doRetr(arg); return; }
        if (verb === 'STOR' || verb === 'STOU') { await doStor(verb, arg); return; }
        if (verb === 'SIZE') {
          if (!arg) { reply('SIZE', 501, '501 SIZE requires an argument.\r\n', { ...myUser, outcome: 'malformed' }); return; }
          const e = lookup(resolvePath(arg));
          if (!e || e.type !== 'file' || isRestricted(e)) reply('SIZE', 550, '550 Could not get file size.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' });
          else reply('SIZE', 213, `213 ${effectiveSize(e, s.sid, s.type)}\r\n`, { ...myUser, arg: eventArg(arg), path: `/ftp${e.path}`, outcome: 'ok' });
          return;
        }
        if (verb === 'MDTM') {
          if (!arg) { reply('MDTM', 501, '501 MDTM requires an argument.\r\n', { ...myUser, outcome: 'malformed' }); return; }
          const e = lookup(resolvePath(arg));
          if (!e || isRestricted(e)) reply('MDTM', 550, '550 Could not get modification time.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' });
          else reply('MDTM', 213, `213 ${fmtMdtm(e.mtimeMs)}\r\n`, { ...myUser, arg: eventArg(arg), path: `/ftp${e.path}`, outcome: 'ok' });
          return;
        }
        if (verb === 'DELE' || verb === 'MKD' || verb === 'RMD' || verb === 'RNFR' || verb === 'RNTO') {
          // Read-only server story (spec SS3): plausible refusal, never a
          // real mutation.
          reply(verb, 550, '550 Permission denied.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'denied' });
          return;
        }
        reply(verb || 'UNKNOWN', 500, '500 Unknown command.\r\n', { ...myUser, arg: eventArg(arg), outcome: 'malformed' });
      }

      let buf = Buffer.alloc(0), processing = false, chain = Promise.resolve();
      function lineTooLong() {
        reply('UNKNOWN', 500, '500 Line too long.\r\n', { outcome: 'too-big' });
        endSocket();
      }
      async function processBuffer() {
        if (processing) return;
        processing = true;
        try {
          while (!s.ended && !s.closed) {
            const idx = buf.indexOf(0x0a);
            if (idx < 0) {
              if (buf.length > BUFFER_CAP) lineTooLong();
              break;
            }
            const raw = buf.subarray(0, idx);
            buf = buf.subarray(idx + 1);
            if (raw.length > MAX_LINE) { lineTooLong(); break; }
            const line = raw.toString('utf8').replace(/\r$/, '');
            try { await handleLine(line); } catch {
              try { socket.destroy(); } catch { /* gone */ }
              break;
            }
          }
        } finally { processing = false; }
      }
      socket.setNoDelay?.(true);
      socket.on('data', (chunk) => {
        if (s.closed || s.ended) return;
        s.bytesIn += chunk.length;
        armIdle();
        if (s.bytesIn > MAX_CONTROL_BYTES) { try { socket.destroy(); } catch { /* gone */ } return; }
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        if (buf.length > BUFFER_CAP * 2) { lineTooLong(); return; }
        chain = chain.then(processBuffer).catch(() => {});
      });
      socket.on('end', () => {
        if (s.closed || s.ended) return;
        if (buf.length) { buf = Buffer.concat([buf, Buffer.from('\n')]); chain = chain.then(processBuffer).catch(() => {}); }
      });
      socket.on('error', () => { /* the close handler cleans up */ });
      socket.on('close', () => {
        s.closed = true;
        if (s.idleTimer) clearTimeout(s.idleTimer);
        cleanupPasv(true);
        sessions.delete(s);
        sessionDones.delete(done);
        if (s.counted) {
          const n = (perKey.get(s.key) || 0) - 1;
          if (n > 0) perKey.set(s.key, n); else perKey.delete(s.key);
        }
        finishSession();
      });

      sessions.add(s);
      armIdle();
      if (!allowedToConnect(ip, key)) { try { socket.destroy(); } catch { /* gone */ } return; }
      if (sessions.size > maxActive || ((perKey.get(key) || 0) >= perClientCap && perClientCap !== Infinity)) {
        try { socket.destroy(); } catch { /* gone */ }
        return;
      }
      s.counted = true;
      perKey.set(key, (perKey.get(key) || 0) + 1);

      (async () => {
        await pauseRange(300, 800, 'greeting');
        if (s.closed || s.ended || socket.destroyed) return;
        const banner = `220 ${machine} FTP server (vsFTPd ${VERSION}) ready.\r\n`;
        const bytes = writeCtrl(banner);
        emitEvent({ method: 'CONNECT', cmd: 'CONNECT', status: 220, bytes, path: '/ftp/', outcome: 'ok' });
      })();
    }

    const server = createServer((socket) => {
      try { handleConnection(socket); } catch { try { socket.destroy(); } catch { /* gone */ } }
    });
    server.maxConnections = Math.max(64, maxActive * 4);
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(bindPort, bindHost, () => {
        server.off('error', reject);
        server.on('error', () => {});
        const addr = server.address();
        if (addr && typeof addr === 'object') actualPort = addr.port;
        resolve();
      });
    });

    async function drain(deadlineMs) {
      const limit = typeof deadlineMs === 'number' && deadlineMs >= 0 ? deadlineMs : drainMsDefault;
      let timer;
      const timeout = new Promise((r) => { timer = setTimeout(r, limit); timer.unref?.(); });
      await Promise.race([Promise.allSettled([...sessionDones]), timeout]);
      clearTimeout(timer);
      if (sessions.size) {
        for (const sess of [...sessions]) { try { sess.socket.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
      }
    }
    let closePromise = null;
    const close = () => {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        const serverClosed = new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
        for (const sess of [...sessions]) { try { sess.socket.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
        await serverClosed;
      })();
      return closePromise;
    };
    // Contract: start(ctx) -> closeFn, with .port/.server/.drain attached
    // (also usable as a listener handle by a future app.js).
    close.port = actualPort;
    close.server = server;
    close.drain = drain;
    close.close = close;
    close.flush = () => {};
    close.address = () => server.address();
    return close;
  },
};

export { ftp };
export default ftp;
