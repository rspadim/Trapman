// POP3 listener (docs/specs/mail.md §3): Dovecot-style, deterministic mailbox
// rendered on demand from the world secret. Self-contained: no shared
// mailstore/simtls module exists yet, so mailbox rendering and the STLS
// upgrade helper live here and are duplicated/replaced by the integrator.
// No outbound connections, no mail storage: DELE tombstones are session-local
// (documented giveaway, mail.md §6).
import net from 'node:net';
import tls from 'node:tls';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { AFFAIRS } from '../letters.js';
import { makeMailbag } from '../mailbag.js';
import { makeSeed } from '../seed.js';

const TOPIC_KEYS = Object.keys(AFFAIRS);
const WEAK = ['password', 'letmein', 'admin', 'welcome', 'qwerty', 'changeme', 'secret', 'monkey', 'sunshine', 'iloveyou', 'dragon', 'football'];
const SUFFIXES = ['', '1', '2024', '2025', '!'];
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const LINE_CAP = 8192, BUFFER_CAP = 64 * 1024, MAX_COMMANDS = 500, MAX_ATTEMPTS = 3, RENDER_CACHE = 5000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pad2 = (n) => String(n).padStart(2, '0');

function intFromKey(max, ...key) {
  return createHash('sha256').update(JSON.stringify(key)).digest().readUInt32BE(0) % max;
}
function hexFromKey(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
}
function pickWith(W, list, ...key) {
  if (W && typeof W.pick === 'function') { try { return W.pick(list, ...key); } catch { /* fall through */ } }
  if (W && typeof W.int === 'function') { try { return list[W.int(list.length, ...key) % list.length]; } catch { /* fall through */ } }
  return list[intFromKey(list.length, ...key)];
}
// The derived decoy password for a login (mail.md §1.2). Exported for the
// integrator/tests; never stored anywhere.
export function decoyPw(world, login) {
  const name = String(login || '').toLowerCase();
  return pickWith(world, WEAK, 'mailpw-w', name) + pickWith(world, SUFFIXES, 'mailpw-s', name);
}
function plainIp(ip) { return String(ip || '').replace(/^::ffff:/, ''); }
// IPv6 clients are identified by their /64, as in trap.js clientKey.
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function synthPerson(W, n, base) {
  const first = pickWith(W, FIRST, 'pop3-first', n), last = pickWith(W, LAST, 'pop3-last', n);
  const login = `${first[0]}${last}${n}`.toLowerCase().replace(/[^a-z0-9]/g, '');
  return { name: `${first} ${last}`, login, email: `${first.toLowerCase()}.${last.toLowerCase()}${n}@${base}`, team: pickWith(W, ['Operations', 'Platform', 'Finance', 'People'], 'pop3-team', n) };
}
// A world-lite: the real world when ctx carries one, else a seed-derived
// stand-in so the listener still starts (deterministic from ctx.seed/secret).
function buildWorld(ctx, cfg, domain) {
  let W = ctx.world || ctx.W || null;
  if (!W && ctx.seed && typeof ctx.seed.hex === 'function') W = { ...ctx.seed };
  if (!W) W = makeSeed(String(ctx.secret || cfg.secret || 'pop3-fallback-secret'));
  const epoch = typeof W.epoch === 'number' ? W.epoch : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
  const base = String(W.base || cfg.domain || domain).toLowerCase().replace(/:\d+$/, '');
  const lite = { ...W, epoch, base };
  if (typeof lite.hex !== 'function') lite.hex = (n, ...k) => hexFromKey(n, ...k);
  if (typeof lite.int !== 'function') lite.int = (max, ...k) => intFromKey(max, ...k);
  if (typeof lite.pick !== 'function') lite.pick = (list, ...k) => list[lite.int(list.length, ...k) % list.length];
  if (typeof lite.chance !== 'function') lite.chance = (p, ...k) => lite.int(1e6, ...k) < p * 1e6;
  if (typeof lite.same !== 'function') lite.same = (a, b) => String(a).length === String(b).length && timingSafeEqual(Buffer.from(String(a)), Buffer.from(String(b)));
  if (typeof lite.isToken !== 'function') lite.isToken = () => false;
  if (typeof lite.checkCred !== 'function') lite.checkCred = () => null;
  if (typeof lite.hostName !== 'function') lite.hostName = (l) => (l ? `${l}.${base}` : base);
  if (typeof lite.person !== 'function') lite.person = (n) => synthPerson(lite, n, base);
  if (typeof lite.member !== 'function') lite.member = (label, n) => lite.person(n);
  if (typeof lite.one !== 'function') lite.one = (...k) => lite.person(lite.int(9000, ...k));
  if (typeof lite.heads !== 'function') lite.heads = (label, usual) => usual ?? 4180;
  if (typeof lite.size !== 'function') lite.size = (usual) => usual;
  if (typeof lite.nth !== 'function') lite.nth = (i) => new Date(epoch - Math.floor((i + 1) * 0.8 * 86400e3)).toISOString();
  if (typeof lite.city !== 'function') lite.city = (...k) => pickWith(lite, ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku'], 'pop3-city', ...k);
  if (typeof lite.system !== 'function') lite.system = (...k) => `${pickWith(lite, ['sync', 'gateway', 'worker', 'export'], 'pop3-sys', ...k)}-${pickWith(lite, ['gateway', 'worker', 'bridge', 'relay'], 'pop3-part', ...k)}`;
  return lite;
}
function rfcDate(ms) {
  const d = new Date(ms);
  return `${DAYS[d.getUTCDay()]}, ${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}
const cleanHeader = (v) => String(v ?? '').replace(/[\r\n"<>]+/g, ' ').replace(/\s+/g, ' ').trim();
function dotStuff(rendered) {
  const body = rendered.endsWith('\r\n') ? rendered.slice(0, -2) : rendered;
  return body.split('\r\n').map((l) => (l.startsWith('.') ? `.${l}` : l)).join('\r\n') + '\r\n';
}
function topPortion(rendered, m) {
  const idx = rendered.indexOf('\r\n\r\n');
  if (idx < 0) return rendered;
  const head = rendered.slice(0, idx + 4);
  if (m <= 0) return head;
  const body = rendered.slice(idx + 4).replace(/\r\n$/, '');
  const lines = body ? body.split('\r\n').slice(0, m) : [];
  return head + (lines.length ? `${lines.join('\r\n')}\r\n` : '');
}
const fillLine = (text, map) => String(text).replace(/\{(\w+)\}/g, (all, k) => (map[k] ?? all));

export const pop3 = {
  name: 'pop3',
  defaultPort: 110,
  transport: 'tcp',
  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || {};
    const domain = String(cfg.domain || ctx.domain || 'tarnwick.localhost').toLowerCase().replace(/:\d+$/, '');
    const W = buildWorld(ctx, cfg, domain);
    const base = W.base;
    let hostName = `mail.${domain}`;
    try { hostName = cleanHeader(W.hostName('mail')) || hostName; } catch { /* keep default */ }
    const version = pickWith(W, ['2.3.21', '2.4.1'], 'dovecot-version');
    // STLS material only if the caller supplies it (integrator's simtls later);
    // without it STLS is not advertised in CAPA (mail.md §1.3 degraded mode).
    const tlsMaterial = (() => {
      for (const c of [ctx.tlsMaterial, ctx.tls, ctx.simtls, ctx.mailTls]) {
        if (c && c.key && c.cert) return c;
      }
      return null;
    })();
    const portWant = ctx.port ?? ctx.defaultPort ?? cfg.net?.ports?.pop3 ?? cfg.net?.pop3Port ?? cfg.pop3Port ?? cfg.portPOP3 ?? 110;
    const hostWant = ctx.host || cfg.net?.host || cfg.host || '127.0.0.1';
    const idleMs = ctx.idleMs ?? cfg.net?.idleMs ?? cfg.idleMs ?? cfg.netIdleMs ?? 120000;
    const absoluteMs = ctx.absoluteMs ?? cfg.net?.absoluteMs ?? 600000;

    // ---- ctx helpers (all optional, all guarded) ---------------------------
    const emitFn = (ev) => {
      try {
        const fn = ctx.events?.emit || ctx.emit || ctx.telemetry?.record;
        if (typeof fn === 'function') fn(ev);
      } catch { /* telemetry must never break a session */ }
    };
    const captureFn = (entry) => {
      try {
        const c = ctx.capture;
        if (typeof c === 'function') c(entry);
        else if (c && typeof c.record === 'function') c.record(entry);
      } catch { /* ignore */ }
    };
    const censorText = (s) => {
      try { if (ctx.censor && typeof ctx.censor.text === 'function') return String(ctx.censor.text(s)).slice(0, 300); } catch { /* ignore */ }
      return String(s).slice(0, 300);
    };
    // Same mark makeCensor produces (capture.js): [hidden:<hex(10,'censor',v)>].
    const markSecret = (v) => {
      try { if (ctx.censor && typeof ctx.censor.mark === 'function') return ctx.censor.mark(v); } catch { /* ignore */ }
      try { return `[hidden:${W.hex(10, 'censor', v)}]`; } catch { return '[hidden]'; }
    };
    async function pause(kind) {
      try {
        const t = ctx.tarpit;
        const fn = t?.delay || t?.wait || ctx.delay || ctx.waitDelay;
        if (typeof fn === 'function') {
          const ms = await fn.call(t || ctx, kind);
          if (typeof ms === 'number' && ms > 0) await sleep(Math.min(ms, 10000));
          return;
        }
      } catch { /* fall through to cfg-based delay */ }
      const baseMs = Number(cfg.delayMs ?? ctx.delayMs ?? 250);
      if (!(baseMs > 0)) return;
      const [lo, hi] = kind === 'auth' ? [0.8, 2.5] : kind === 'greeting' ? [0.2, 1.5] : [0, 1];
      await sleep(baseMs * lo + Math.random() * baseMs * (hi - lo));
    }
    const buckets = new Map(), noopCounts = new Map();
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

    // ---- login resolution + mailbox rendering ------------------------------
    function normalizeLogin(raw) {
      let s = String(raw || '').trim().toLowerCase().replace(/^<+/, '').replace(/>+$/, '');
      if (s.includes('@')) {
        const [local, ...rest] = s.split('@');
        const d = rest.join('@').replace(/:\d+$/, '');
        if (d === domain || d.endsWith(`.${domain}`) || d === base || d.endsWith(`.${base}`)) s = local;
      }
      return s.slice(0, 200);
    }
    function memberFor(n) {
      try { const p = W.member('mail', n, 'mail', 'user', n); if (p && p.login) return p; } catch { /* ignore */ }
      try { const p = W.person(n); if (p && p.login) return p; } catch { /* ignore */ }
      return synthPerson(W, n, base);
    }
    function personLite(...key) {
      try { const p = W.one(...key); if (p && typeof p === 'object') return p; } catch { /* ignore */ }
      try { return W.person(W.int(9000, ...key)); } catch { /* ignore */ }
      return synthPerson(W, W.int(9000, ...key), base);
    }
    let loginMap = null;
    function resolveLogin(rawLogin) {
      const login = normalizeLogin(rawLogin);
      if (!login) return null;
      const store = ctx.mailstore || ctx.mailStore;
      if (store && typeof store.resolveLogin === 'function') {
        try {
          const r = store.resolveLogin(login) || store.resolveLogin(String(rawLogin));
          if (r) {
            const boxN = Number(r.box ?? r.mailbox ?? r.id ?? r.n);
            if (Number.isFinite(boxN) && boxN >= 1) return { box: boxN, person: r.person || memberFor(boxN), login };
          }
        } catch { /* fall through to local resolution */ }
      }
      if (!loginMap) {
        loginMap = new Map();
        let total = 4180;
        try { total = W.heads('mail', 4180); } catch { /* keep default */ }
        total = Math.max(1, Math.min(20000, (total | 0) || 4180));
        for (let n = 1; n <= total; n++) {
          try {
            const p = memberFor(n);
            if (p && p.login) {
              const key = String(p.login).toLowerCase();
              if (!loginMap.has(key)) loginMap.set(key, { box: n, person: p });
            }
          } catch { /* skip */ }
        }
      }
      const hit = loginMap.get(login);
      if (hit) return { ...hit, login };
      const m = /(\d+)$/.exec(login);
      if (m) {
        try {
          const p = W.person(Number(m[1]));
          if (p && String(p.login).toLowerCase() === login) return { box: Number(m[1]), person: p, login };
        } catch { /* ignore */ }
      }
      return null;
    }
    const renderCache = new Map();
    function renderedAt(boxN, i, make) {
      const key = `${boxN}:${i}`;
      const hit = renderCache.get(key);
      if (hit !== undefined) { renderCache.delete(key); renderCache.set(key, hit); return hit; }
      const value = make(i);
      renderCache.set(key, value);
      if (renderCache.size > RENDER_CACHE) renderCache.delete(renderCache.keys().next().value);
      return value;
    }
    function canonical({ boxN, i, dateMs, fromP, toP, subject, body }) {
      const fmt = (p) => {
        const email = cleanHeader(p?.email || '');
        const name = cleanHeader(p?.name || '');
        return name && email ? `${name} <${email}>` : (email || name);
      };
      const headers = [
        `From: ${fmt(fromP)}`,
        `To: ${fmt(toP)}`,
        `Subject: ${cleanHeader(subject)}`,
        `Date: ${rfcDate(Number.isFinite(dateMs) ? dateMs : W.epoch)}`,
        `Message-ID: <${W.hex(24, 'msgid', boxN, i)}@${hostName}>`,
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset="utf-8"',
      ].join('\r\n');
      const bodyCrlf = String(body).replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n').join('\r\n');
      return `${headers}\r\n\r\n${bodyCrlf}\r\n`;
    }
    function fillFor(keyArr, fromP, toP) {
      let who = '';
      try { who = personLite('mail', 'cc', ...keyArr)?.name || ''; } catch { /* ignore */ }
      if (!who || who === fromP?.name || who === toP?.name) who = fromP?.name || toP?.name || '';
      let sys = 'sync-gateway', town = 'Gdansk';
      try { sys = W.system('mail', ...keyArr); } catch { /* ignore */ }
      try { town = W.city('mail', ...keyArr); } catch { /* ignore */ }
      return { sys, town, who };
    }
    function greetingLine(toP, boxN, i) {
      const first = String(toP?.name || '').split(' ')[0];
      return pickWith(W, ['Hello,', 'Good morning,', `Hi ${first},`], 'pop3-hi', boxN, i);
    }
    function renderPlain(resolved, i) {
      const boxN = resolved.box;
      const topic = TOPIC_KEYS[(boxN + i) % TOPIC_KEYS.length];
      const affair = pickWith(W, AFFAIRS[topic], 'affair', 'pop3', boxN, i);
      const k = i % 5;
      const subject = `${k ? 'Re: ' : ''}${affair.subject}`;
      const fromP = personLite('mail', 'from', boxN, i);
      const toP = resolved.person;
      let dateMs = W.epoch - Math.floor((i + 1) * 0.8 * 86400e3);
      try { const parsed = Date.parse(W.nth(i, 0.8, 'mail', 'mail', boxN)); if (Number.isFinite(parsed)) dateMs = parsed; } catch { /* keep fallback */ }
      const fill = fillFor(['pop3', boxN, i], fromP, toP);
      const text = fillLine(affair.lines[k] ?? affair.lines[0] ?? '', fill);
      let body = `${greetingLine(toP, boxN, i)}\n\n${text}\n`;
      const variant = W.int(3, 'pop3-tpl', boxN, i);
      if (variant === 0) body += `\nThe old sync path is still there:\n.${'/'}sync/gateway\n`;
      else if (variant === 1) body += `\nI have put the details in the shared folder.\n`;
      body += `\nRegards,\n${fromP.name}\n${fromP.team}, ${fill.town}\n`;
      return canonical({ boxN, i, dateMs, fromP, toP, subject, body });
    }
    let bag = null;
    function renderCompact(resolved, bagBox, i) {
      let item = null;
      try { item = bagBox.at(i); } catch { item = null; }
      if (!item || !item.t) return renderPlain(resolved, i);
      const boxN = resolved.box;
      const { at, k, t } = item;
      const fromP = memberFor(t.pair[k % 2]);
      const toP = memberFor(t.pair[1 - (k % 2)]);
      const key = ['mail', 'talk', ...t.key];
      const topic = pickWith(W, TOPIC_KEYS, ...key);
      const affair = pickWith(W, AFFAIRS[topic], 'affair', ...key);
      const subject = `${k ? 'Re: ' : ''}${affair.subject}`;
      const fill = fillFor(key, fromP, toP);
      const text = fillLine(affair.lines[k] ?? affair.lines[0] ?? '', fill);
      const body = `${greetingLine(toP, boxN, i)}\n\n${text}\n\nRegards,\n${fromP.name}\n${fromP.team}, ${fill.town}\n`;
      const dateMs = typeof at === 'number' ? at : Date.parse(at);
      return canonical({ boxN, i, dateMs, fromP, toP, subject, body });
    }
    function openBox(resolved, now) {
      const boxN = resolved.box;
      if (W.vary) {
        try {
          if (!bag) bag = makeMailbag(W);
          const bagBox = bag('mail', boxN, now);
          return {
            count: bagBox.length,
            at: (i) => renderedAt(boxN, i, (idx) => renderCompact(resolved, bagBox, idx)),
            uidl: (i) => W.hex(16, 'uidl', boxN, i),
          };
        } catch { /* fall through to plain rendering */ }
      }
      let count = 900;
      try { count = W.size(900, 260, 'mail', 'box', boxN); } catch { /* keep default */ }
      count = Math.max(0, count | 0);
      return {
        count,
        at: (i) => renderedAt(boxN, i, (idx) => renderPlain(resolved, idx)),
        uidl: (i) => W.hex(16, 'uidl', boxN, i),
      };
    }
    function tokenIssuer(password) {
      if (!password) return null;
      try {
        if (!W.isToken(password)) return null;
      } catch { return null; }
      try {
        const r = W.checkCred('mail', password);
        if (r) return String(r);
      } catch { /* ignore */ }
      try {
        if (typeof W.checkCred !== 'function' && W.tokens && typeof W.tokens.whose === 'function') {
          const sid = W.tokens.whose(password);
          if (sid) return String(sid);
        }
      } catch { /* ignore */ }
      return null;
    }
    function authenticate(loginRaw, password) {
      const login = normalizeLogin(loginRaw);
      const resolved = login ? resolveLogin(login) : null;
      const issuer = tokenIssuer(password);
      let ok = false, via = null;
      if (resolved && password) {
        const decoy = decoyPw(W, login);
        let same = false;
        try { same = W.same(password, decoy); } catch { same = password === decoy; }
        if (same) { ok = true; via = 'decoy'; }
        else if (issuer) { ok = true; via = 'token'; }
      }
      return { ok, login, resolved, issuer: ok && via === 'token' ? issuer : null, via, password: String(password ?? '') };
    }

    // ---- server + sessions ---------------------------------------------------
    const sockets = new Set();
    function handleConnection(socket) {
      const remote = socket.remoteAddress || '';
      const ip = plainIp(remote);
      let keyIp = clientKeyOf(remote);
      try { if (typeof ctx.clientKey === 'function') keyIp = String(ctx.clientKey(remote)); } catch { /* keep local */ }
      if (typeof ctx.allow === 'function') {
        let allowed = true;
        try { allowed = ctx.allow(ip); } catch { allowed = true; }
        if (allowed === false) { try { socket.destroy(); } catch { /* ignore */ } return; }
      } else if (!bucketAllow(keyIp)) {
        try { socket.destroy(); } catch { /* ignore */ }
        return;
      }
      let sid = '';
      try { sid = typeof ctx.sidFor === 'function' ? String(ctx.sidFor(keyIp)) : W.hex(8, 'sid', keyIp); }
      catch { sid = hexFromKey(8, 'sid', keyIp); }

      // APOP challenge in the greeting (RFC 1939), random per session.
      const challenge = `<${randomBytes(16).toString('hex')}@${hostName}>`;
      let cur = socket, closed = false, ending = false;
      let buf = Buffer.alloc(0);
      let state = 'AUTH', pendingUser = null, account = null, boxObj = null;
      let deleted = new Set(), attempts = 0, cmdCount = 0, tlsUsed = false, sasl = null;
      let idleTimer = null, absTimer = null, doneResolve = null;
      const donePromise = new Promise((r) => { doneResolve = r; });
      try { ctx.registerInflight?.(donePromise); } catch { /* ignore */ }
      try { ctx.tarpit?.track?.(donePromise); } catch { /* ignore */ }
      sockets.add(socket);

      function finish() {
        if (closed) return;
        closed = true;
        if (idleTimer) clearTimeout(idleTimer);
        if (absTimer) clearTimeout(absTimer);
        sockets.delete(socket);
        sockets.delete(cur);
        doneResolve();
      }
      function armIdle() {
        if (idleTimer) clearTimeout(idleTimer);
        if (idleMs > 0) idleTimer = setTimeout(() => { try { cur.destroy(); } catch { /* ignore */ } }, idleMs);
        if (idleTimer && typeof idleTimer.unref === 'function') idleTimer.unref();
      }
      if (absoluteMs > 0) {
        absTimer = setTimeout(() => { try { cur.destroy(); } catch { /* ignore */ } }, absoluteMs);
        if (typeof absTimer.unref === 'function') absTimer.unref();
      }
      armIdle();
      function write(data) {
        if (closed || !cur || cur.destroyed) return 0;
        const b = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
        try { cur.write(b); } catch { return 0; }
        return b.length;
      }
      function currentPath() { return account ? `/mailbox/${account.box}` : '/'; }
      function emitEvent(fields, bytes) {
        const ev = {
          ts: Date.now(), rid: randomUUID(), sid, ip: keyIp, proto: 'pop3', host: 'mail',
          method: fields.method, path: fields.path || currentPath(), status: fields.status,
          bytes, cmd: fields.cmd || fields.method, tls: fields.tlsOverride || (tlsUsed ? 'starttls' : 'plain'),
        };
        const evUser = fields.user || account?.login;
        if (evUser) ev.user = censorText(evUser);
        if (fields.extra) {
          for (const [k, v] of Object.entries(fields.extra)) if (v !== undefined) ev[k] = v;
        }
        emitFn(ev);
        return ev;
      }
      function reply(method, text, opts = {}) {
        const bytes = write(text);
        let ev = null;
        if (!opts.noEmit) {
          ev = emitEvent({
            method, cmd: opts.cmd, path: opts.path,
            status: opts.status ?? (text.startsWith('+OK') ? 200 : 500),
            user: opts.user, extra: opts.event,
          }, bytes);
        }
        if (ev && opts.captureData) {
          captureFn({
            ts: ev.ts, rid: ev.rid, sid: ev.sid, ip: ev.ip, proto: 'pop3', host: 'mail',
            method: ev.method, path: ev.path, user: ev.user, ...opts.captureData,
          });
        }
        return ev;
      }
      const errNotValid = (m) => reply(m, '-ERR Command not valid in this state.\r\n');
      const errNoSuch = (m, cmd) => reply(m, '-ERR No such message\r\n', { cmd });
      const errInvalid = (m, cmd) => reply(m, '-ERR Invalid argument.\r\n', { cmd });

      async function finishAuth(result, method) {
        attempts++;
        await pause('auth'); // uniform delay: identical on success and failure
        let ours = false;
        try { ours = !!W.isToken(result.password); } catch { ours = false; }
        const passMark = ours ? result.password : markSecret(result.password);
        const extra = { authOk: result.ok, passMark, attempt: attempts };
        if (result.ok && result.via === 'token') { extra.auth = true; extra.issuer = result.issuer; }
        sasl = null;
        if (result.ok && result.resolved) {
          account = { login: result.login, box: result.resolved.box, person: result.resolved.person, issuer: result.issuer || undefined, via: result.via };
          boxObj = openBox(result.resolved, Math.max(Date.now(), W.epoch || 0));
          deleted = new Set();
          state = 'TRANSACTION';
          pendingUser = null;
          reply(method, '+OK Logged in.\r\n', { user: result.login, path: `/mailbox/${account.box}`, event: extra, captureData: extra });
        } else {
          reply(method, '-ERR [AUTH] Authentication failed.\r\n', { user: result.login || undefined, event: extra, captureData: extra });
          if (attempts >= MAX_ATTEMPTS) { ending = true; try { cur.end(); } catch { /* ignore */ } }
        }
      }
      function capaLines() {
        if (state === 'AUTH') {
          const lines = ['TOP', 'USER', 'SASL PLAIN LOGIN', 'EXPIRE NEVER'];
          if (tlsMaterial && !tlsUsed) lines.push('STLS');
          lines.push('UIDL', `IMPLEMENTATION Dovecot ${version}`);
          return lines;
        }
        return ['TOP', 'EXPIRE NEVER', 'UIDL', `IMPLEMENTATION Dovecot ${version}`];
      }
      async function upgradeSocket() {
        const old = cur;
        old.removeListener('data', onData);
        buf = Buffer.alloc(0); // pipelined plaintext is discarded, never processed over TLS
        await new Promise((resolve, reject) => {
          let settled = false;
          let tlsSock = null;
          const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            try { tlsSock?.destroy(); } catch { /* ignore */ }
            reject(new Error('TLS handshake timeout'));
          }, 10000);
          if (typeof timer.unref === 'function') timer.unref();
          const onSecure = () => { if (settled) return; settled = true; clearTimeout(timer); resolve(); };
          const onErr = (e) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(e instanceof Error ? e : new Error('TLS handshake failed'));
          };
          try {
            tlsSock = new tls.TLSSocket(old, { isServer: true, key: tlsMaterial.key, cert: tlsMaterial.cert, minVersion: 'TLSv1.2' });
          } catch (e) {
            clearTimeout(timer);
            reject(e);
            return;
          }
          cur = tlsSock;
          sockets.add(tlsSock);
          tlsSock.on('data', onData);
          tlsSock.once('close', finish);
          tlsSock.on('error', (e) => { onErr(e); try { tlsSock.destroy(); } catch { /* ignore */ } });
          tlsSock.once('secure', onSecure);
          armIdle();
        });
        tlsUsed = true;
        state = 'AUTH';
        pendingUser = null;
        sasl = null;
        attempts = 0;
        account = null;
        boxObj = null;
        deleted = new Set();
      }
      async function handleSaslLine(line) {
        if (line.trim() === '*') {
          sasl = null;
          reply('AUTH', '-ERR [AUTH] Authentication failed.\r\n', { cmd: 'AUTH' });
          return;
        }
        const decode = (s) => Buffer.from(String(s).trim(), 'base64').toString('utf8');
        if (sasl.type === 'plain') {
          const parts = decode(line).split('\0');
          const user = parts[1] ?? '', pass = parts[2] ?? '';
          const authzidOk = parts.length >= 3 && (parts[0] === '' || parts[0] === user);
          const result = authzidOk ? authenticate(user, pass) : { ok: false, login: normalizeLogin(user), resolved: null, issuer: null, via: null, password: pass };
          await finishAuth(result, 'AUTH');
          return;
        }
        if (sasl.type === 'login-user') {
          const user = decode(line);
          sasl = { type: 'login-pass', user };
          reply('AUTH', '334 UGFzc3dvcmQ6\r\n', { cmd: 'AUTH LOGIN', status: 200, user: normalizeLogin(user) || undefined });
          return;
        }
        if (sasl.type === 'login-pass') {
          const user = sasl.user;
          await finishAuth(authenticate(user, decode(line)), 'AUTH');
        }
      }
      const sizeAt = (n) => Buffer.byteLength(boxObj.at(n - 1));
      const seqOk = (n) => Number.isInteger(n) && n >= 1 && n <= boxObj.count && !deleted.has(n);
      const parseSeq = (rest) => {
        const t = String(rest || '').trim();
        return /^\d+$/.test(t) ? Number(t) : null;
      };

      async function handleLine(rawLine) {
        await greetingPromise;
        if (ending || closed) return;
        if (sasl) { await handleSaslLine(rawLine); return; }
        const line = rawLine.trimEnd();
        if (!line.trim()) return;
        cmdCount++;
        if (cmdCount > MAX_COMMANDS) { ending = true; try { cur.destroy(); } catch { /* ignore */ } return; }
        armIdle();
        const sp = line.indexOf(' ');
        const verb = (sp < 0 ? line : line.slice(0, sp)).toUpperCase();
        const rest = sp < 0 ? '' : line.slice(sp + 1);
        const arg = rest.trim();

        if (verb === 'QUIT') {
          reply('QUIT', '+OK Goodbye.\r\n');
          ending = true;
          try { cur.end(); } catch { /* ignore */ }
          return;
        }
        if (verb === 'CAPA') {
          const payload = `+OK Capability list follows\r\n${capaLines().join('\r\n')}\r\n.\r\n`;
          reply('CAPA', payload);
          return;
        }
        if (state === 'AUTH') {
          if (verb === 'USER') {
            if (!arg) { errInvalid('USER'); return; }
            pendingUser = normalizeLogin(arg.split(/\s+/)[0]);
            reply('USER', '+OK\r\n', { user: pendingUser || undefined });
            return;
          }
          if (verb === 'PASS') {
            if (!pendingUser) {
              await finishAuth({ ok: false, login: '', resolved: null, issuer: null, via: null, password: rest }, 'PASS');
              return;
            }
            await finishAuth(authenticate(pendingUser, rest), 'PASS');
            return;
          }
          if (verb === 'APOP') {
            const parts = arg.split(/\s+/).filter(Boolean);
            if (parts.length < 2) { errInvalid('APOP'); return; }
            const [userArg, digestRaw] = parts;
            const login = normalizeLogin(userArg);
            const resolved = login ? resolveLogin(login) : null;
            const digest = String(digestRaw).toLowerCase();
            let ok = false;
            if (resolved) {
              const expected = createHash('md5').update(challenge + decoyPw(W, login)).digest('hex');
              ok = digest.length === expected.length && timingSafeEqual(Buffer.from(digest), Buffer.from(expected));
            }
            await finishAuth({ ok, login, resolved, issuer: null, via: ok ? 'apop' : null, password: digest }, 'APOP');
            return;
          }
          if (verb === 'AUTH') {
            const parts = arg.split(/\s+/).filter(Boolean);
            if (!parts.length) { errInvalid('AUTH'); return; }
            const mech = parts[0].toUpperCase();
            const initial = parts[1] && parts[1] !== '=' ? parts[1] : null;
            if (mech === 'PLAIN') {
              if (initial !== null) {
                sasl = { type: 'plain' };
                await handleSaslLine(initial);
              } else {
                sasl = { type: 'plain' };
                reply('AUTH', '334 \r\n', { cmd: 'AUTH PLAIN', status: 200 });
              }
              return;
            }
            if (mech === 'LOGIN') {
              if (initial !== null) {
                sasl = { type: 'login-pass', user: Buffer.from(initial, 'base64').toString('utf8') };
                reply('AUTH', '334 UGFzc3dvcmQ6\r\n', { cmd: 'AUTH LOGIN', status: 200 });
              } else {
                sasl = { type: 'login-user' };
                reply('AUTH', '334 VXNlcm5hbWU6\r\n', { cmd: 'AUTH LOGIN', status: 200 });
              }
              return;
            }
            reply('AUTH', '-ERR Unsupported authentication mechanism.\r\n', { cmd: 'AUTH' });
            return;
          }
          if (verb === 'STLS') {
            if (tlsUsed) { errNotValid('STLS'); return; }
            if (!tlsMaterial) {
              reply('STLS', '-ERR [UNAVAILABLE] TLS not available.\r\n');
              return;
            }
            const text = '+OK Begin TLS negotiation.\r\n';
            await new Promise((r) => { try { cur.write(text, r); } catch { r(); } });
            emitEvent({ method: 'STLS', cmd: 'STLS', path: '/', status: 200, tlsOverride: 'starttls' }, Buffer.byteLength(text));
            try { await upgradeSocket(); } catch { try { cur.destroy(); } catch { /* ignore */ } }
            return;
          }
          const txCmds = new Set(['STAT', 'LIST', 'UIDL', 'RETR', 'TOP', 'DELE', 'NOOP', 'RSET']);
          if (txCmds.has(verb)) {
            reply(verb, '-ERR Authentication failed.\r\n', { cmd: verb });
            return;
          }
          reply(verb || 'UNKNOWN', '-ERR Unknown command.\r\n', { cmd: verb || 'UNKNOWN' });
          return;
        }

        // TRANSACTION state
        if (verb === 'USER' || verb === 'PASS' || verb === 'APOP' || verb === 'AUTH' || verb === 'STLS') {
          errNotValid(verb);
          return;
        }
        if (verb === 'STAT') {
          let count = 0, sum = 0;
          for (let n = 1; n <= boxObj.count; n++) {
            if (deleted.has(n)) continue;
            count++;
            sum += sizeAt(n);
          }
          reply('STAT', `+OK ${count} ${sum}\r\n`);
          return;
        }
        if (verb === 'LIST') {
          if (!arg) {
            let count = 0, sum = 0;
            const lines = [];
            for (let n = 1; n <= boxObj.count; n++) {
              if (deleted.has(n)) continue;
              const s = sizeAt(n);
              count++;
              sum += s;
              lines.push(`${n} ${s}`);
            }
            reply('LIST', `+OK ${count} messages (${sum} octets)\r\n${lines.length ? `${lines.join('\r\n')}\r\n` : ''}.\r\n`, { cmd: 'LIST' });
            return;
          }
          const n = parseSeq(arg);
          if (n === null) { errInvalid('LIST', 'LIST'); return; }
          if (!seqOk(n)) { errNoSuch('LIST', `LIST ${n}`); return; }
          reply('LIST', `+OK ${n} ${sizeAt(n)}\r\n`, { cmd: `LIST ${n}` });
          return;
        }
        if (verb === 'UIDL') {
          if (!arg) {
            const lines = [];
            for (let n = 1; n <= boxObj.count; n++) {
              if (deleted.has(n)) continue;
              lines.push(`${n} ${boxObj.uidl(n - 1)}`);
            }
            reply('UIDL', `+OK ${lines.length} messages\r\n${lines.length ? `${lines.join('\r\n')}\r\n` : ''}.\r\n`, { cmd: 'UIDL' });
            return;
          }
          const n = parseSeq(arg);
          if (n === null) { errInvalid('UIDL', 'UIDL'); return; }
          if (!seqOk(n)) { errNoSuch('UIDL', `UIDL ${n}`); return; }
          reply('UIDL', `+OK ${n} ${boxObj.uidl(n - 1)}\r\n`, { cmd: `UIDL ${n}` });
          return;
        }
        if (verb === 'RETR') {
          const n = parseSeq(arg);
          if (n === null) { errInvalid('RETR', 'RETR'); return; }
          if (!seqOk(n)) { errNoSuch('RETR', `RETR ${n}`); return; }
          const rendered = boxObj.at(n - 1);
          const octets = Buffer.byteLength(rendered);
          reply('RETR', `+OK ${octets} octets\r\n${dotStuff(rendered)}.\r\n`, { cmd: `RETR ${n}`, path: `/msg/${n}`, event: { msg: n, octets } });
          return;
        }
        if (verb === 'TOP') {
          const parts = arg.split(/\s+/).filter(Boolean);
          const n = parts.length ? parseSeq(parts[0]) : null;
          if (n === null) { errInvalid('TOP', 'TOP'); return; }
          let m = 0;
          if (parts.length > 1) {
            if (!/^\d+$/.test(parts[1])) { errInvalid('TOP', `TOP ${n}`); return; }
            m = Number(parts[1]);
          }
          if (!seqOk(n)) { errNoSuch('TOP', `TOP ${n}`); return; }
          const portion = topPortion(boxObj.at(n - 1), m);
          const octets = Buffer.byteLength(portion);
          reply('TOP', `+OK ${octets} octets\r\n${dotStuff(portion)}.\r\n`, { cmd: `TOP ${n} ${m}`, path: `/msg/${n}`, event: { msg: n, octets } });
          return;
        }
        if (verb === 'DELE') {
          const n = parseSeq(arg);
          if (n === null) { errInvalid('DELE', 'DELE'); return; }
          if (!seqOk(n)) { errNoSuch('DELE', `DELE ${n}`); return; }
          deleted.add(n); // session-local tombstone; QUIT commits nothing
          reply('DELE', `+OK message ${n} deleted\r\n`, { cmd: `DELE ${n}`, path: `/msg/${n}`, event: { msg: n } });
          return;
        }
        if (verb === 'NOOP') {
          const bucketKey = `${keyIp}:${Math.floor(Date.now() / 60000)}`;
          const seen = noopCounts.get(bucketKey) || 0;
          noopCounts.set(bucketKey, seen + 1);
          reply('NOOP', '+OK\r\n', { noEmit: seen >= 20 });
          return;
        }
        if (verb === 'RSET') {
          deleted.clear();
          reply('RSET', '+OK\r\n');
          return;
        }
        reply(verb || 'UNKNOWN', '-ERR Unknown command.\r\n', { cmd: verb || 'UNKNOWN' });
      }

      let chain = Promise.resolve();
      async function processBuffer() {
        while (!ending && !closed) {
          const idx = buf.indexOf(0x0a);
          if (idx < 0) {
            if (buf.length > LINE_CAP) {
              ending = true;
              reply('UNKNOWN', '-ERR Line too long\r\n', { cmd: 'UNKNOWN' });
              try { cur.end(); } catch { /* ignore */ }
            }
            return;
          }
          const raw = buf.subarray(0, idx);
          buf = buf.subarray(idx + 1);
          if (raw.length > LINE_CAP) {
            ending = true;
            reply('UNKNOWN', '-ERR Line too long\r\n', { cmd: 'UNKNOWN' });
            try { cur.end(); } catch { /* ignore */ }
            return;
          }
          const line = raw.toString('utf8').replace(/\r$/, '');
          await handleLine(line);
        }
      }
      function onData(chunk) {
        if (ending || closed) return;
        armIdle();
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        if (buf.length > BUFFER_CAP) {
          ending = true;
          try { cur.destroy(); } catch { /* ignore */ }
          return;
        }
        chain = chain.then(processBuffer).catch(() => { /* keep chain alive */ });
      }
      socket.on('data', onData);
      socket.once('close', finish);
      socket.on('error', () => { try { socket.destroy(); } catch { /* ignore */ } });

      const greetingPromise = (async () => {
        await pause('greeting');
        if (!closed && !ending) {
          const greeting = `+OK [${challenge}] Dovecot ready.\r\n`;
          emitEvent({ method: 'CONNECT', cmd: 'CONNECT', path: '/', status: 200 }, write(greeting));
        }
      })();
    }

    const server = net.createServer(handleConnection);
    await new Promise((resolve, reject) => {
      const onError = (e) => reject(e);
      server.once('error', onError);
      server.listen(portWant, hostWant, () => {
        server.removeListener('error', onError);
        resolve();
      });
    });
    server.on('error', () => { /* post-listen errors never crash the host app */ });
    const actualPort = server.address().port;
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
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export default pop3;
