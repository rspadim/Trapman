// The one mail store behind the HTTP archive (estate.js) and the POP3/SMTP/
// IMAP listeners (docs/specs/mail.md §1.1). Mailboxes are pure functions of
// the world secret, rendered on demand: plain mode from the estate topic
// templates, compact mode (TRAP_COMPACT=1) from mailbag threads + letters.
// Extracted verbatim from estate.js so every surface renders byte-identical
// messages; the HTTP handlers keep routing/auth/pagination and only delegate
// rendering here.
//
// Factory: makeMailStore(world, { cfg }) — also tolerant of a ctx-shaped
// first argument ({ world, cfg/config }) and of seed-only worlds (missing
// helpers are filled with deterministic fallbacks, never mutating the
// caller's world). Submitted mail (SMTP DATA, IMAP APPEND) is black-holed:
// appendCapture() only keeps a bounded in-memory log and returns a stable
// fake queue id; it never enters a mailbox (counts unchanged).
import { createHash, timingSafeEqual } from 'node:crypto';
import { AFFAIRS } from './letters.js';
import { makeMailbag } from './mailbag.js';

export const MAIL_LABEL = 'mail';
export const PLAIN_MAILBOXES = 4180, PLAIN_MESSAGES = 900;
// The decoy-password word list (mail.md §1.2). One list for the whole trio:
// a login accepted on one surface is accepted on the others.
const WEAK = ['password', 'welcome', 'letmein', 'qwerty', 'changeme', 'monkey', 'dragon', 'iloveyou', 'sunshine', 'master', 'shadow', 'superman'];
const WEAK_SUFFIX = ['', '1', '2024', '2025', '!'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const RENDER_CACHE = 5000, CAPTURE_KEEP = 200;
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];

// ---- tolerant world helpers (only fill gaps; real worlds pass through) ----
function hashHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, ...key])).digest('hex');
  return out.slice(0, n);
}
function hashInt(max, ...key) { return parseInt(hashHex(12, ...key), 16) % Math.max(1, max); }
function pickVal(W, list, ...key) {
  if (W && typeof W.pick === 'function') { try { return W.pick(list, ...key); } catch { /* fall through */ } }
  if (W && typeof W.int === 'function') { try { return list[W.int(list.length, ...key) % list.length]; } catch { /* fall through */ } }
  return list[hashInt(list.length, ...key)];
}
// The derived decoy password for a login (mail.md §1.2): a secret-derived
// weak word plus a derived suffix. Case-sensitive exact match only; the
// value is never stored. Domain part (if any) is stripped before deriving.
export function decoyPw(world, login) {
  let name = String(login ?? '').trim().toLowerCase();
  const at = name.lastIndexOf('@');
  if (at >= 0) name = name.slice(0, at);
  return pickVal(world, WEAK, 'mailpw-w', name) + pickVal(world, WEAK_SUFFIX, 'mailpw-s', name);
}

export function makeMailStore(worldOrCtx, maybeOpts = {}) {
  let world = worldOrCtx, cfg = {};
  if (worldOrCtx && typeof worldOrCtx === 'object' && !worldOrCtx.int && !worldOrCtx.hex && !worldOrCtx.pick
    && (worldOrCtx.world || worldOrCtx.cfg || worldOrCtx.config)) {
    world = worldOrCtx.world;
    cfg = worldOrCtx.cfg || worldOrCtx.config || {};
  }
  if (maybeOpts && typeof maybeOpts === 'object') {
    if (maybeOpts.cfg || maybeOpts.config) cfg = maybeOpts.cfg || maybeOpts.config;
    else if (maybeOpts.world && !world) world = maybeOpts.world;
    else cfg = { ...cfg, ...maybeOpts };
  }
  if (!world || typeof world !== 'object') throw new TypeError('makeMailStore(world): world is required');
  const W = { ...world };
  const base = String(W.base || cfg.domain || 'localhost').toLowerCase().replace(/:\d+$/, '');
  if (typeof W.hex !== 'function') W.hex = (n, ...k) => hashHex(n, ...k);
  if (typeof W.int !== 'function') W.int = (max, ...k) => hashInt(max, ...k);
  if (typeof W.pick !== 'function') W.pick = (list, ...k) => list[W.int(list.length, ...k) % list.length];
  if (typeof W.chance !== 'function') W.chance = (p, ...k) => W.int(1e6, ...k) < p * 1e6;
  if (typeof W.same !== 'function') W.same = (a, b) => String(a).length === String(b).length && timingSafeEqual(Buffer.from(String(a)), Buffer.from(String(b)));
  if (typeof W.epoch !== 'number' || !Number.isFinite(W.epoch)) W.epoch = Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20);
  if (!W.profile) W.profile = {
    teams: ['Operations'], people: 'People', peopleStory: 'the contracts are signed.',
    daily: { words: ['meeting', 'lunch', 'holiday', 'truck'], subject: ['Cut-off times next week', 'Forklift inspection', 'Parking during the works'] },
    dailyStory: (town, who, sys) => [`the cut-off in ${town} moves next week. Please tell the drivers.`, `${who} is looking for them in the archive of ${sys}.`],
  };
  if (typeof W.hostName !== 'function') W.hostName = (l) => (l ? `${l}.${base}` : base);
  if (typeof W.person !== 'function') W.person = (n) => {
    const first = pickVal(W, FIRST, 'first', n), last = pickVal(W, LAST, 'last', n);
    return { name: `${first} ${last}`, login: `${first[0]}${last}${n}`.toLowerCase(), email: `${first}.${last}${n}@${base}`.toLowerCase(), team: 'Operations' };
  };
  if (typeof W.member !== 'function') W.member = (label, n) => W.person(n);
  if (typeof W.one !== 'function') W.one = (...k) => W.person(W.int(9000, ...k));
  if (typeof W.heads !== 'function') W.heads = (label, usual) => usual ?? PLAIN_MAILBOXES;
  if (typeof W.size !== 'function') W.size = (usual) => usual;
  if (typeof W.nth !== 'function') W.nth = (i) => new Date(W.epoch - Math.floor((i + 1) * 0.8 * 86400e3)).toISOString();
  if (typeof W.city !== 'function') W.city = (...k) => pickVal(W, ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku'], 'city', ...k);
  if (typeof W.system !== 'function') W.system = (...k) => `${pickVal(W, ['sync', 'gateway', 'worker', 'export'], 'sys', ...k)}-${pickVal(W, ['gateway', 'worker', 'bridge', 'relay'], 'part', ...k)}`;

  const { int, pick, chance } = W, P = W.profile, V = W.vary;
  const TOPICS = [
    { key: 'access', words: ['password', 'token', 'credential', 'credentials', 'login', 'secret', 'access'], subject: ['Access for the weekend shift', 'Token for the read replica', 'Login does not work since Monday'] },
    { key: 'payments', words: ['payment', 'payout', 'invoice', 'iban', 'card', 'cards', 'bank'], subject: ['Payout batch on hold', 'Card settlement differs again', 'Second approver needed today'] },
    { key: 'wallet', words: ['wallet', 'crypto', 'bitcoin', 'btc', 'key', 'seed', 'treasury'], subject: ['Treasury wallet: share rotation', 'Cold wallet move, step 3', 'Who holds the second share?'] },
    { key: 'people', words: ['payroll', 'salary', 'hr', 'contract', 'bonus'], subject: ['Salary run, corrections', P.people, 'Bonus list, please check'] },
    { key: 'systems', words: ['server', 'vpn', 'backup', 'admin', 'root', 'ssh', 'database', 'domain'], subject: ['Old server still running', 'Backup restored to the wrong place', 'VPN profile for the new site'] },
    { key: 'ordinary', ...P.daily },
  ];
  const person = (...key) => W.one(...key);
  const staff = (label, n) => W.member(label, n, label, 'user', n);
  const nowOf = (now) => Math.max(now ?? Date.now(), W.epoch);
  const cleanHeader = (v) => String(v ?? '').replace(/[\r\n"<>]+/g, ' ').replace(/\s+/g, ' ').trim();
  const pad2 = (n) => String(n).padStart(2, '0');
  function rfcDate(ms) {
    const d = new Date(ms);
    return `${DAYS[d.getUTCDay()]}, ${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
  }
  function mailHost(label = MAIL_LABEL) {
    try { const h = cleanHeader(W.hostName(label)); if (h) return h; } catch { /* fall through */ }
    return `mail.${base}`;
  }

  // ---- login resolution -----------------------------------------------------
  // Strip @<our domain> (incl. compact place subdomains), lowercase.
  function normalizeLogin(raw, label = MAIL_LABEL) {
    let s = String(raw ?? '').replace(/\0.*$/, '').trim().toLowerCase().replace(/^<+/, '').replace(/>+$/, '');
    const at = s.indexOf('@');
    if (at >= 0) {
      const d = s.slice(at + 1).replace(/:\d+$/, '').replace(/\.$/, '');
      if (d === base || d.endsWith(`.${base}`) || d === mailHost(label)) s = s.slice(0, at);
    }
    return s.slice(0, 200);
  }
  const loginMaps = new Map();
  function loginMapFor(label) {
    let map = loginMaps.get(label);
    if (map) return map;
    if (loginMaps.size >= 20) loginMaps.clear();
    map = new Map();
    let total = PLAIN_MAILBOXES;
    try { total = W.heads(label, PLAIN_MAILBOXES); } catch { /* keep default */ }
    total = Math.max(1, Math.min(20000, (total | 0) || PLAIN_MAILBOXES));
    for (let n = 1; n <= total; n++) {
      try {
        const p = staff(label, n);
        if (!p) continue;
        const entry = { box: n, person: p };
        for (const key of [p.login, p.email, p.email ? String(p.email).toLowerCase().split('@')[0] : null]) {
          if (!key) continue;
          const k = normalizeLogin(key, label) || String(key).toLowerCase();
          if (k && !map.has(k)) map.set(k, entry);
        }
      } catch { /* skip */ }
    }
    loginMaps.set(label, map);
    return map;
  }
  // -> { box, person, login (canonical), label } | null. Roster first (the
  // estate directory login for that box), then the plain-mode person number.
  function resolveLogin(raw, label = MAIL_LABEL) {
    const login = normalizeLogin(raw, label);
    if (!login) return null;
    const hit = loginMapFor(label).get(login);
    if (hit) return { box: hit.box, person: hit.person, login: normalizeLogin(hit.person.login, label), label };
    if (!V) {
      const m = /(\d+)$/.exec(login);
      if (m && typeof W.person === 'function') {
        try {
          const p = W.person(Number(m[1]));
          if (p) {
            const email = String(p.email || '').toLowerCase();
            if (String(p.login || '').toLowerCase() === login || email === String(raw ?? '').trim().toLowerCase().replace(/^<+/, '').replace(/>+$/, '') || email.split('@')[0] === login) {
              return { box: Number(m[1]), person: p, login: normalizeLogin(p.login, label), label };
            }
          }
        } catch { /* unresolved */ }
      }
    }
    return null;
  }

  // ---- counts and threads ---------------------------------------------------
  const countOverride = Number(cfg.imapMessageCount ?? cfg.mailMessageCount);
  function count(label, box, now) {
    if (Number.isFinite(countOverride)) return Math.max(0, Math.floor(countOverride));
    if (V) return bagBox(label, box, now).length;
    try { return Math.max(0, W.size(PLAIN_MESSAGES, 260, label, 'box', box) | 0); } catch { return PLAIN_MESSAGES; }
  }
  const bag = V && makeMailbag(W);
  function bagBox(label, box, now) { return bag(label, box, nowOf(now)); }
  // Somebody who is spoken of, and is neither of the two who write.
  const about = new Map();
  const third = (label, pair, key) => { const two = pair.map((n) => staff(label, n).name); for (let i = 0; ; i++) { const p = person(label, 'cc', ...key, ...(i ? [i] : [])); if (i > 8 || !two.includes(p.name)) return p; } };
  function affairOf(label, t) {
    const key = [label, 'talk', ...t.key], id = key.join(' ');
    let a = about.get(id);
    if (!a) {
      if (about.size >= 10000) about.clear();
      const topic = pick(TOPICS, ...key), tongue = V.between(label, t.pair);
      about.set(id, a = { key, topic, tongue, affair: pick((tongue?.AFFAIRS ?? AFFAIRS)[topic.key], 'affair', ...key), who: tongue ? third(label, t.pair, key) : person(label, 'cc', ...key), sys: W.system(label, ...key), town: tongue ? pick(tongue.towns, 'city', label, ...key) : W.city(label, ...key) });
    }
    return a;
  }
  const subjectOf = (label, t, k) => { const a = affairOf(label, t); return `${k ? a.tongue?.reply ?? 'Re: ' : ''}${a.affair.subject}`; };

  // ---- honeytoken leads -----------------------------------------------------
  // The estate mints leads through services.known() (which also records the
  // reveal); the net listeners mint the same token for the same client sid
  // (world.hex(8,'sid',clientKey(ip)) on every surface) without a reveal.
  function leadForSid(sid, label = MAIL_LABEL) {
    if (!(typeof W.childWide === 'function' && typeof W.cred === 'function' && typeof W.url === 'function' && typeof W.hostName === 'function')) return () => null;
    return (slot) => {
      try {
        const to = W.childWide(label, ...slot);
        return { label: to, holds: W.themes?.[W.theme(to)]?.title ?? '', url: W.url(to), host: W.hostName(to), token: W.cred(to, sid, label, ...slot) };
      } catch { return null; }
    };
  }
  const leadFnOf = (opts, label) => opts.leadFor || (opts.sid !== undefined && opts.sid !== null ? leadForSid(opts.sid, label) : null);

  // ---- plain rendering (estate mailHead/mailBody, verbatim) -----------------
  const topicOf = (box, i) => TOPICS[(box + i) % TOPICS.length];
  function head(label, box, i) {
    if (V) { const item = bagBox(label, box).at(i); return item ? headOf(label, box, i, item) : null; }
    const t = topicOf(box, i);
    return { id: `${box}-${i}`, date: W.nth(i, 0.8, label, 'mail', box), from: person(label, 'from', box, i).email, to: staff(label, box).email, subject: pick(t.subject, label, 'subj', box, i), href: `/api/messages/${box}-${i}` };
  }
  function headOf(label, box, i, { at, k, t }) {
    return { id: `${box}-${i + 1}`, date: new Date(at).toISOString().replace('.000', ''), from: staff(label, t.pair[k % 2]).email, to: staff(label, t.pair[1 - (k % 2)]).email, subject: subjectOf(label, t, k), href: `/api/messages/${box}-${i + 1}` };
  }
  function bodyPlain(label, box, i, opts = {}) {
    const t = topicOf(box, i), say = (name, options) => pick(options, label, name, box, i), who = person(label, 'cc', box, i), sys = W.system(label, 'mail', box, i), town = W.city(label, 'mc', box, i);
    const open = [`Hello,`, `Hi ${staff(label, box).name.split(' ')[0]},`, `Good morning,`][int(3, label, 'hi', box, i)];
    const other = 1 + int(W.heads(label, PLAIN_MAILBOXES), label, 'rb', box, i), back = `${other}-${int(W.size(PLAIN_MESSAGES, 260, label, 'box', other), label, 'ri', box, i)}`;
    const story = {
      access: [`the colleagues in ${town} cannot get into ${sys} since the change on the weekend. The old account was switched off before the new one worked, so for two days nobody has looked at the queue.`, `${sys} asks for a new token every morning now. ${who.name} found out that the job still uses the entry from the spring, and that three other jobs share it.`],
      payments: [`the payout batch for ${town} is on hold again. The amounts are right, but the second approver left in the autumn and the rule was never changed, so it waits for somebody who does not work here any more.`, `the settlement for ${town} is off by the same amount as last month. ${who.name} thinks the cards from the old terminal are counted twice, once here and once in ${sys}.`],
      wallet: [`we moved the first part of the treasury wallet as agreed. The second share was rotated on the same evening, which means that the copy in ${sys} is already old. Please do not use it, it only locks the record again.`, `${who.name} asked who holds the second share now that the office in ${town} is closed. According to the list it is still there, according to the audit it was read last week.`],
      people: [`please look at the corrections for the salary run before Thursday. Eleven people in ${town} got the old night rate. The list is in ${sys}, the export I sent first was missing the last page.`, `${P.peopleStory} ${who.name} put the scans into ${sys} because the usual folder was full, so please do not share that address further.`],
      systems: [`the old server in ${town} is still running and still gets the nightly copy. Nobody wants to switch it off, because ${sys} reads from it when the main one is slow.`, `the restore went to the wrong place. Instead of the test system it landed on a machine that the partners can reach. ${who.name} has closed it, but the copy from the night before is still there.`],
      ordinary: P.dailyStory(town, who.name, sys),
    }[t.key];
    const middle = say('mid', [`I went through it with ${who.name} yesterday. We compared the last four weeks, and the pattern is always the same: it starts after the nightly run, it is worst between two and four, and by the time the first shift looks at it everything seems normal again.`, `I know that this was discussed in the spring and that we wanted to wait for the new system. That has been postponed twice, and in the meantime more and more depends on the workaround. If ${who.name} is ill for a week nobody else knows how it works.`, `Before you ask: yes, there is a ticket, and yes, it was closed. The reason given was that it could not be reproduced. I have attached nothing this time, because the attachments were the reason why the last message was held back.`]);
    const leads = t.key !== 'ordinary' && (box + 3 * i) % 4 === int(4, label, 'ml');
    let end;
    const leadFn = leadFnOf(opts, label);
    const c = leads && leadFn ? leadFn(['mail', box, i]) : null;
    if (c && c.token) end = say('end', [`Until this is sorted out you can look for yourself: ${c.url} , token ${c.token} . It only reads. Please delete this message afterwards.`, `The current state is on ${c.host} (${c.holds}). I made a token for you so that you do not have to ask again: ${c.token} .`]);
    else end = say('end', [`The details are in my earlier message, number ${back}. Please read that one first.`, `${who.name} wrote it all down in message ${back}, including where it runs now.`]);
    return `${open}\n\n${say('story', story)}\n\n${middle}\n\n${end}\n\nRegards,\n${person(label, 'from', box, i).name}\n${person(label, 'from', box, i).team}, ${town}\n`;
  }
  // Compact letter (estate letter()): message k of a thread, the same in
  // whichever mailbox it is read. opts.plain suppresses the honeytoken lead.
  function letterText(label, t, k, opts = {}) {
    const a = affairOf(label, t), [from, to] = [t.pair[k % 2], t.pair[1 - (k % 2)]].map((n) => staff(label, n));
    const text = a.affair.lines[k];
    const slot = ['mail', ...t.key, k];
    const leadFn = leadFnOf(opts, label);
    const c = k % 2 === 0 && a.topic.key !== 'ordinary' && chance(0.3, label, 'ml', ...t.key, k) && !opts.plain && leadFn ? (leadFn(slot) || {}) : {};
    const before = k > 1 && new Date(t.times[k - 2]);
    return V.mail(label, [...t.key, k].join('-'), { plain: !!opts.plain, text, tongue: a.tongue, first: to.name.split(' ')[0], from: from.name, team: from.team, home: V.townOf(label, from.login), who: a.who.name, town: a.town, sys: a.sys, ticket: V.ticket(label, t.times[0], ...a.key), back: before ? `${before.getUTCDate()} ${before.toLocaleString(a.tongue?.locale ?? 'en', { month: 'long', timeZone: 'UTC' })}` : null, ...c });
  }
  function bodyText(label, box, i, opts = {}) {
    if (V) {
      const item = opts.item || bagBox(label, box, opts.now).at(i);
      return item ? letterText(label, item.t, item.k, opts) : null;
    }
    return bodyPlain(label, box, i, opts);
  }

  // ---- canonical wire rendering (one place: POP3 RETR == IMAP BODY[]) -------
  const fmtPerson = (p) => {
    const email = cleanHeader(p?.email || ''), name = cleanHeader(p?.name || '');
    return name && email ? `${name} <${email}>` : (email || name);
  };
  const cache = new Map();
  function messageAt(label, box, idx, opts = {}) {
    const nowKey = V ? nowOf(opts.now) : 0;
    const sidKey = opts.sid !== undefined && opts.sid !== null ? String(opts.sid) : (opts.leadFor ? null : '');
    const plainKey = opts.plain ? 'p' : '';
    const cacheable = sidKey !== null && !opts.item;
    const key = `${label} ${box} ${idx} ${nowKey} ${sidKey} ${plainKey}`;
    if (cacheable) {
      const hit = cache.get(key);
      if (hit) { cache.delete(key); cache.set(key, hit); return hit; }
    }
    let dateMs, fromP, toP, subject, bodyLF, item = null;
    if (V) {
      item = opts.item || bagBox(label, box, opts.now).at(idx);
      if (!item) return null;
      fromP = staff(label, item.t.pair[item.k % 2]);
      toP = staff(label, item.t.pair[1 - (item.k % 2)]);
      subject = subjectOf(label, item.t, item.k);
      bodyLF = letterText(label, item.t, item.k, opts);
      dateMs = typeof item.at === 'number' ? item.at : Date.parse(item.at);
    } else {
      if (idx < 0 || idx >= count(label, box, opts.now)) return null;
      const h = head(label, box, idx);
      fromP = person(label, 'from', box, idx);
      toP = staff(label, box);
      subject = h.subject;
      dateMs = Date.parse(h.date);
      bodyLF = bodyPlain(label, box, idx, opts);
    }
    if (!Number.isFinite(dateMs)) dateMs = W.epoch;
    const host = mailHost(label);
    const messageId = `<${W.hex(24, 'msgid', box, idx)}@${host}>`;
    const headers = [
      ['From', fmtPerson(fromP)],
      ['To', fmtPerson(toP)],
      ['Subject', cleanHeader(subject)],
      ['Date', rfcDate(dateMs)],
      ['Message-ID', messageId],
      ['MIME-Version', '1.0'],
      ['Content-Type', 'text/plain; charset="utf-8"'],
    ];
    const headerText = headers.map(([k, v]) => `${k}: ${v}`).join('\r\n');
    const lf = `${headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${bodyLF}`;
    const rendered = `${lf.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n').join('\r\n')}\r\n`;
    const sep = rendered.indexOf('\r\n\r\n');
    const msg = {
      label, box, idx, seq: idx + 1, item,
      uidl: W.hex(16, 'uidl', box, idx),
      id: V ? `${box}-${idx + 1}` : `${box}-${idx}`,
      date: new Date(dateMs), dateMs, dateText: rfcDate(dateMs),
      dateIso: V ? new Date(dateMs).toISOString().replace('.000', '') : W.nth(idx, 0.8, label, 'mail', box),
      from: fromP, to: toP, subject: cleanHeader(subject),
      bodyLF, body: sep >= 0 ? rendered.slice(sep + 4) : rendered,
      headers, headerText, rendered, messageId,
      size: Buffer.byteLength(rendered, 'utf8'),
      renderCRLF: () => rendered,
    };
    if (cacheable) {
      cache.set(key, msg);
      if (cache.size > RENDER_CACHE) cache.delete(cache.keys().next().value);
    }
    return msg;
  }
  function resolveBoxArg(arg, label) {
    if (arg && typeof arg === 'object' && Number.isFinite(arg.box)) return { box: arg.box, label: arg.label || label || MAIL_LABEL, person: arg.person || null };
    if (typeof arg === 'number') return { box: arg, label: label || MAIL_LABEL, person: null };
    return resolveLogin(arg, label || MAIL_LABEL);
  }
  function listMessages(login, opts = {}) {
    const r = resolveBoxArg(login, opts.label);
    if (!r) return [];
    const n = count(r.label, r.box, opts.now), out = [];
    for (let i = 0; i < n; i++) { const m = messageAt(r.label, r.box, i, opts); if (m) out.push(m); }
    return out;
  }
  function getMessage(login, idx, opts = {}) {
    const r = resolveBoxArg(login, opts.label);
    if (!r || !Number.isInteger(idx) || idx < 0) return null;
    return messageAt(r.label, r.box, idx, opts);
  }

  // ---- submitted mail: captured in memory only, never spooled ---------------
  const captured = [];
  function appendCapture({ from = '', rcpts = [], subject = '', bodyText = '' } = {}) {
    const body = String(bodyText ?? '').slice(0, 8192);
    const sha256 = createHash('sha256').update(JSON.stringify([String(from), [...rcpts].map(String), String(subject), body])).digest('hex');
    const id = sha256.slice(0, 12).toUpperCase();
    captured.push({ id, from: String(from), rcpts: [...rcpts].map(String), subject: subject ? String(subject) : undefined, bodyText: body, size: Buffer.byteLength(body, 'utf8'), sha256 });
    if (captured.length > CAPTURE_KEEP) captured.splice(0, captured.length - CAPTURE_KEEP);
    return id;
  }

  return {
    resolveLogin, normalizeLogin, decoyPw: (login) => decoyPw(W, login),
    count, head, headOf, bodyPlain, letterText, bodyText, subjectOf, affairOf,
    box: bagBox, messageAt, listMessages, getMessage,
    appendCapture, captures: () => [...captured],
    uidl: (box, idx) => W.hex(16, 'uidl', box, idx),
    mailHost, leadForSid,
    person, staff, topics: TOPICS,
    int, pick, chance, hex: W.hex, epoch: W.epoch, vary: V,
  };
}
export const createMailStore = makeMailStore;
export default makeMailStore;
