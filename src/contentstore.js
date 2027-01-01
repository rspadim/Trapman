// The shared content store: one catalogue of documents behind SMB, FTP,
// Gopher (and, later, the HTTP estate). Documents are pure functions of the
// world secret, rendered on demand, so the same (world, slug, sid) yields
// byte-identical text on every surface when TRAP_CONTENTSTORE=1. With the
// flag off no listener constructs a store and rendering is unchanged.
//
// Factory: makeContentStore(world, { cfg, corpus }) — also tolerant of a
// ctx-shaped first argument ({ world, cfg/config, corpus? }) and of
// seed-only worlds (missing helpers are filled with deterministic fallbacks,
// never mutating the caller's world). All derivation goes through the world
// helpers with 'contentstore' namespace keys; no Math.random.
//
// Corpus (phase-4 slot-in, docs/specs/architecture.md §5): corpus === null
// pins the built-in catalogue only; an object supplies { letters, baitDocs }
// entries (tests); omitted (undefined) sync-loads
// src/content/world-corpus.json relative to this module and silently falls
// back to built-in only on any read/parse/shape failure — never throws.
// Corpus docs win slug collisions with the built-in catalogue; a path that
// names a slug directly (<slug>.txt) resolves to it on every surface, while
// legacy surface filenames keep their keyword mapping in docForPath.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const DOC_DEFS = [
  { slug: 'handover-notes', title: 'Handover notes', kind: 'notes' },
  { slug: 'backup-instructions', title: 'Backup instructions', kind: 'token' },
  { slug: 'exports-guide', title: 'Exports guide', kind: 'guide' },
  { slug: 'contacts', title: 'Contacts', kind: 'contacts' },
  { slug: 'wg-access', title: 'WireGuard access', kind: 'access' },
  { slug: 'roster-notes', title: 'Roster notes', kind: 'notes' },
  { slug: 'finance-memo', title: 'Finance memo', kind: 'token' },
  { slug: 'archive-index', title: 'Archive index', kind: 'index' },
];
const DOC_MAP = new Map(DOC_DEFS.map((d) => [d.slug, d]));
const TOKEN_KINDS = new Set(['token', 'access']);
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat'];
const FALLBACK_TEAMS = ['Operations', 'Platform', 'Finance', 'People'];
const SLOT_WORDS = ['harbour', 'ledger', 'summit', 'garden', 'meadow', 'signal', 'harvest', 'marble', 'cobalt', 'willow', 'orbit', 'velvet'];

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
const cleanLine = (v) => String(v ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();

// ---- corpus loading/normalization (tolerant: bad shape -> built-in only) ----
function corpusSlug(id) {
  return String(id ?? '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}
function normalizeCorpus(raw) {
  const out = new Map();
  try {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
    const add = (list, kind, titleKeys) => {
      if (!Array.isArray(list)) return;
      for (const item of list) {
        try {
          if (!item || typeof item !== 'object') continue;
          const slug = corpusSlug(item.id);
          if (!slug || typeof item.body !== 'string' || !item.body.trim()) continue;
          let title = '';
          for (const k of titleKeys) {
            if (typeof item[k] === 'string' && item[k].trim()) { title = item[k].trim(); break; }
          }
          out.set(slug, { slug, title: title || slug, kind, body: item.body });
        } catch { /* skip malformed entry */ }
      }
    };
    add(raw.letters, 'letter', ['subject', 'title']);
    add(raw.baitDocs, 'bait', ['title', 'subject']);
  } catch { /* return whatever was collected */ }
  return out;
}
function loadDefaultCorpus() {
  try {
    const parsed = JSON.parse(readFileSync(new URL('./content/world-corpus.json', import.meta.url), 'utf8'));
    return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : null;
  } catch { return null; }
}

export function makeContentStore(worldOrCtx, maybeOpts = {}) {
  let world = worldOrCtx, cfg = {};
  let corpusArg, hasCorpusArg = false;
  if (worldOrCtx && typeof worldOrCtx === 'object' && !worldOrCtx.int && !worldOrCtx.hex && !worldOrCtx.pick && !worldOrCtx.person
    && (worldOrCtx.world || worldOrCtx.cfg || worldOrCtx.config || worldOrCtx.seed)) {
    world = worldOrCtx.world || worldOrCtx.seed;
    cfg = worldOrCtx.cfg || worldOrCtx.config || {};
    if (Object.prototype.hasOwnProperty.call(worldOrCtx, 'corpus')) { corpusArg = worldOrCtx.corpus; hasCorpusArg = true; }
  }
  if (maybeOpts && typeof maybeOpts === 'object') {
    if (Object.prototype.hasOwnProperty.call(maybeOpts, 'corpus')) { corpusArg = maybeOpts.corpus; hasCorpusArg = true; }
    if (maybeOpts.cfg || maybeOpts.config) cfg = maybeOpts.cfg || maybeOpts.config;
    else if (maybeOpts.world && !world) world = maybeOpts.world;
    else { const { corpus: _corpusOmitted, ...restOpts } = maybeOpts; cfg = { ...cfg, ...restOpts }; }
  }
  if (!world || typeof world !== 'object') world = {};
  const W = { ...world };
  // A seed-only world ({ seed } or a bare makeSeed result) still derives from
  // the secret: adopt its helpers before falling back to plain hashing.
  const seedObj = (W.seed && typeof W.seed === 'object') ? W.seed : null;
  if (seedObj) {
    if (typeof W.hex !== 'function' && typeof seedObj.hex === 'function') W.hex = seedObj.hex;
    if (typeof W.int !== 'function' && typeof seedObj.int === 'function') W.int = seedObj.int;
    if (typeof W.pick !== 'function' && typeof seedObj.pick === 'function') W.pick = seedObj.pick;
    if (typeof W.chance !== 'function' && typeof seedObj.chance === 'function') W.chance = seedObj.chance;
    if (typeof W.same !== 'function' && typeof seedObj.same === 'function') W.same = seedObj.same;
  }
  const base = String(W.base || cfg.domain || 'localhost').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '') || 'localhost';
  const tokenPrefix = String(cfg.tokenPrefix || W.tokenPrefix || 'twk');
  if (typeof W.hex !== 'function') W.hex = (n, ...k) => hashHex(n, ...k);
  if (typeof W.int !== 'function') W.int = (max, ...k) => hashInt(max, ...k);
  if (typeof W.pick !== 'function') W.pick = (list, ...k) => list[W.int(list.length, ...k) % list.length];
  if (typeof W.chance !== 'function') W.chance = (p, ...k) => W.int(1e6, ...k) < p * 1e6;
  if (typeof W.epoch !== 'number' || !Number.isFinite(W.epoch)) W.epoch = Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20);
  const teams = (W.profile && Array.isArray(W.profile.teams) && W.profile.teams.length) ? W.profile.teams : FALLBACK_TEAMS;
  const fallbackPerson = (n) => {
    const first = pickVal(W, FIRST, 'contentstore', 'first', n), last = pickVal(W, LAST, 'contentstore', 'last', n);
    return {
      name: `${first} ${last}`,
      login: `${first[0]}${last}${n}`.toLowerCase().replace(/[^a-z0-9]/g, ''),
      email: `${first}.${last}${n}@${base}`.toLowerCase(),
      team: String(pickVal(W, teams, 'contentstore', 'team', n)),
    };
  };
  if (typeof W.person !== 'function') W.person = (n) => fallbackPerson(n);
  if (typeof W.date !== 'function') W.date = (daysBack, ...k) => new Date(W.epoch - W.int(Math.max(1, Math.floor(daysBack * 86400)), 'contentstore', 'date', ...k) * 1000).toISOString().replace('.000', '');
  if (typeof W.cred !== 'function') W.cred = (label, sid, ...k) => `${tokenPrefix}_${sid ?? ''}${W.hex(28, 'cred', label, sid ?? '', ...k)}`;
  if (typeof W.child !== 'function') W.child = (label, ...k) => `contentstore-${W.hex(6, 'contentstore', 'child', label, ...k)}`;
  if (typeof W.system !== 'function') W.system = (...k) => `${pickVal(W, ['sync', 'gateway', 'worker', 'export'], 'contentstore', 'sys', ...k)}-${pickVal(W, ['gateway', 'worker', 'bridge', 'relay'], 'contentstore', 'sys-part', ...k)}`;
  if (typeof W.hostName !== 'function') W.hostName = (l) => (l ? `${l}.${base}` : base);

  // ---- catalogue ------------------------------------------------------------
  // Built-in catalogue plus corpus docs; a corpus slug replaces the built-in
  // entry in place (corpus wins), new corpus slugs append in corpus order.
  const corpusDocs = normalizeCorpus(hasCorpusArg ? corpusArg : loadDefaultCorpus());
  const mergedDocs = DOC_DEFS.map((d) => ({ slug: d.slug, title: d.title, kind: d.kind }));
  const mergedPos = new Map(mergedDocs.map((d, i) => [d.slug, i]));
  for (const entry of corpusDocs.values()) {
    const pub = { slug: entry.slug, title: entry.title, kind: entry.kind };
    if (mergedPos.has(entry.slug)) mergedDocs[mergedPos.get(entry.slug)] = pub;
    else { mergedPos.set(entry.slug, mergedDocs.length); mergedDocs.push(pub); }
  }
  const mergedMap = new Map(mergedDocs.map((d) => [d.slug, d]));
  // Titles are listing metadata (no session yet): fill any {{slot}} with the
  // empty-sid derivation so a menu never shows a raw template placeholder.
  // render() fills with the real sid, so a rendered title line can differ
  // from the menu title only in slot values, never in leftover braces.
  function docs() { return mergedDocs.map((d) => ({ slug: d.slug, title: fillText(d.title, d.slug, ''), kind: d.kind })); }
  function hasDoc(slug) { return mergedMap.has(String(slug ?? '').trim().toLowerCase()); }
  function titleOf(slug) { const d = mergedMap.get(String(slug ?? '').trim().toLowerCase()); return d ? fillText(d.title, d.slug, '') : null; }

  // Deterministic slug for a share path on any surface. Filename keywords
  // map to the obvious document (so backup-token.txt is the backup doc
  // everywhere); anything else picks by world.int with a 'contentstore'
  // namespace key over the normalized share+path, stable for a given world.
  function docForPath(share, path) {
    const s = String(share ?? '').trim().toLowerCase();
    const p = String(path ?? '').trim().replace(/\\/g, '/').replace(/^\/+/, '').toLowerCase();
    // A path that literally names a document (<slug>.txt) is that document
    // on every surface, corpus docs included; legacy filenames below keep
    // their keyword mapping for the built-in shares.
    const stem = p.split('/').pop().replace(/\.txt$/, '');
    if (mergedMap.has(stem)) return stem;
    const hay = `${s}/${p}`;
    if (/(^|[^a-z0-9])wg([^a-z0-9]|$)/.test(hay) || hay.includes('wireguard')) return 'wg-access';
    if (hay.includes('backup')) return 'backup-instructions';
    if (hay.includes('contact')) return 'contacts';
    if (hay.includes('roster')) return 'roster-notes';
    if (hay.includes('export')) return 'exports-guide';
    if (hay.includes('handover') || hay.includes('handoff')) return 'handover-notes';
    if (hay.includes('finance') || hay.includes('budget') || hay.includes('payroll') || hay.includes('invoice')) return 'finance-memo';
    if (/cred|password|secret/.test(hay)) return 'finance-memo';
    if (hay.includes('memo')) return 'finance-memo';
    if (hay.includes('token') || hay.includes('honeytoken')) return 'backup-instructions';
    if (hay.includes('index')) return 'archive-index';
    if (hay.includes('readme')) return 'handover-notes';
    if (hay.includes('handbook')) return 'roster-notes';
    if (hay.includes('notice')) return 'archive-index';
    if (hay.includes('note')) return 'handover-notes';
    const idx = Math.abs(W.int(DOC_DEFS.length, 'contentstore', 'path', s, p)) % DOC_DEFS.length;
    return DOC_DEFS[idx].slug;
  }

  // ---- rendering --------------------------------------------------------------
  function safePerson(n) {
    try {
      const p = W.person(n);
      if (p && typeof p === 'object' && (p.name || p.email || p.login)) {
        const name = cleanLine(p.name || p.login || `User ${n}`) || `User ${n}`;
        const email = cleanLine(p.email || `${fallbackPerson(n).login}@${base}`) || `${name.toLowerCase().replace(/[^a-z0-9]+/g, '.')}@${base}`;
        return { name, login: cleanLine(p.login || ''), email, team: cleanLine(p.team || 'Operations') || 'Operations' };
      }
    } catch { /* fall through to the synthesized person */ }
    return fallbackPerson(n);
  }
  function safeDate(daysBack, ...key) {
    try { const v = W.date(daysBack, 'contentstore', ...key); if (typeof v === 'string' && v) return v; } catch { /* fall through */ }
    return new Date(W.epoch - W.int(Math.max(1, Math.floor(daysBack * 86400)), 'contentstore', 'date', ...key) * 1000).toISOString().replace('.000', '');
  }
  function safeSystem(slug) {
    try { const v = cleanLine(W.system('contentstore', slug)); if (v) return v; } catch { /* fall through */ }
    return `${pickVal(W, ['sync', 'gateway', 'worker', 'export'], 'contentstore', 'sys', slug)}-${pickVal(W, ['gateway', 'worker', 'bridge', 'relay'], 'contentstore', 'sys-part', slug)}`;
  }
  function tokenFor(slug, sid) {
    let label = 'www';
    try { const c = W.child('www', 'contentstore', slug); if (c) label = String(c); } catch { /* keep default */ }
    try { const t = W.cred(label, sid); if (t) return String(t); } catch { /* fall through */ }
    return `${tokenPrefix}_${sid ?? ''}${W.hex(28, 'cred', label, sid ?? '')}`;
  }
  // ---- corpus slot filling --------------------------------------------------
  // Deterministic per (slotName, slug, sid) through the world helpers.
  // Person-ish slots derive one world.person by int and take a field; host is
  // checked before person fields so `hostname` is not read as a name.
  function fillSlot(slotName, slug, sid) {
    const slot = String(slotName ?? '').trim().toLowerCase();
    const sidKey = sid ?? '';
    const personFor = () => safePerson(W.int(9000, 'contentstore', 'slot-person', slug, slot, sidKey));
    try {
      if (slot.includes('email')) return personFor().email;
      if (slot.includes('team')) return personFor().team;
      if (slot.includes('host')) {
        try { const h = cleanLine(W.hostName('srv')); if (h) return h; } catch { /* fall through */ }
        return `${slug}.${base}`;
      }
      if (slot.includes('login')) { const p = personFor(); return p.login || p.email.split('@')[0] || p.name; }
      if (slot.includes('name')) return personFor().name;
      if (/(^|_)(date|datetime|deadline|day)($|_)/.test(slot)) return safeDate(180, 'slot', slug, slot, sidKey);
      if (slot.includes('year')) return String(2019 + (Math.abs(W.int(8, 'contentstore', 'slot-year', slug, slot, sidKey)) % 8));
      if (slot.includes('word')) return String(pickVal(W, SLOT_WORDS, 'contentstore', 'slot-word', slug, slot, sidKey));
      if (/(?:^|_)(?:id|ref|reference|code|hex|uuid|token|hash|key)(?:$|_)/.test(slot) || slot.includes('batch')) {
        return String(W.hex(8, 'contentstore', 'slot', slug, slot, sidKey));
      }
      return String(W.hex(8, 'contentstore', 'slot', slug, slot, sidKey));
    } catch {
      return hashHex(8, 'contentstore', 'slot', slug, slot, sidKey);
    }
  }
  function fillText(text, slug, sid) {
    return String(text ?? '').replace(/\{\{\s*([A-Za-z][A-Za-z0-9_]*)\s*\}\}/g, (_m, name) => fillSlot(name, slug, sid));
  }
  function renderCorpus(entry, sid) {
    const slug = entry.slug;
    const owner = safePerson(W.int(9000, 'contentstore', 'person', slug));
    const body = fillText(entry.body, slug, sid).replace(/\n+$/, '');
    const lines = [
      fillText(entry.title, slug, sid),
      `Owner: ${owner.name} <${owner.email}>`,
      `Team: ${owner.team}`,
      `Updated: ${safeDate(45, 'updated', slug)}`,
      '',
      body,
    ];
    // Bait docs always carry the per-session token; letters carry it too
    // unless their body already has an access-token line.
    if (entry.kind === 'bait' || !/Access token:/.test(entry.body)) {
      lines.push('', `Access token: ${tokenFor(slug, sid)}`);
    }
    return `${lines.join('\n')}\n`;
  }
  function bodyLines(def, owner, contact, sys) {
    switch (def.kind) {
      case 'token':
        if (def.slug === 'backup-instructions') return [
          `Run the nightly copy from ${sys} before the evening cut-off, then check the ${sys} log.`,
          `If the copy fails, tell ${owner.name} the same day; do not reuse an older archive.`,
        ];
        return [
          `The ${sys} run is checked against the control total before it is released.`,
          `Corrections after release go in a new memo; do not edit this one.`,
        ];
      case 'access':
        return [
          `The ${sys} profile for remote access is issued per person; the token below names this session only.`,
          `Endpoint and peer keys are in the wg0.conf file on the file share.`,
        ];
      case 'guide':
        return [
          `Exports from ${sys} are written as CSV with a header row; amounts are in whole units.`,
          `The first data row is a control total, not a customer record.`,
        ];
      case 'contacts':
        return [
          `${contact.name} <${contact.email}> is the duty contact for this document.`,
          `For ${sys} questions, write to ${owner.email} and keep the subject line unchanged.`,
        ];
      case 'index':
        return [
          `This index lists the shared documents held on ${sys}.`,
          `Select a document by its slug; the slug is stable between visits.`,
        ];
      default:
        return [
          `Handover for the next shift: the open items from ${sys} are listed in the archive index.`,
          `${owner.name} keeps the running list; ask ${contact.name} if anything is missing from ${sys}.`,
        ];
    }
  }
  function renderComputed(slug, sid) {
    const key0 = String(slug ?? '').trim().toLowerCase();
    const corpusEntry = corpusDocs.get(key0);
    if (corpusEntry) return renderCorpus(corpusEntry, sid);
    const def = DOC_MAP.get(key0)
      || DOC_DEFS[Math.abs(W.int(DOC_DEFS.length, 'contentstore', 'unknown', key0)) % DOC_DEFS.length];
    const overridden = corpusDocs.get(def.slug);
    if (overridden) return renderCorpus(overridden, sid);
    const owner = safePerson(W.int(9000, 'contentstore', 'person', def.slug));
    const contact = safePerson(W.int(9000, 'contentstore', 'contact', def.slug));
    const sys = safeSystem(def.slug);
    const lines = [
      def.title,
      `Document: ${def.slug}`,
      `Owner: ${owner.name} <${owner.email}>`,
      `Team: ${owner.team}`,
      `Updated: ${safeDate(45, 'updated', def.slug)}`,
      '',
      ...bodyLines(def, owner, contact, sys),
    ];
    if (TOKEN_KINDS.has(def.kind)) {
      lines.push('', `Access token: ${tokenFor(def.slug, sid)}`);
    }
    lines.push(
      '',
      `Recorded ${safeDate(90, 'record', def.slug)}; last reviewed ${safeDate(10, 'review', def.slug)}.`,
      `Questions go to ${contact.name} (${contact.email}), ${contact.team}.`,
      'Keep this copy with the team archive; printed copies go out of date quickly.',
    );
    return `${lines.join('\n')}\n`;
  }

  // Render cache: documents are pure functions of (slug, sid) for a fixed
  // world, and listings (FTP LIST/SIZE, SMB lengths) re-render the same
  // (slug, sid) constantly. Bounded FIFO; cleared wholesale past the cap.
  const RENDER_CACHE_MAX = 1024;
  const renderCache = new Map();
  function render(slug, sid) {
    const key = `${String(slug ?? '').trim().toLowerCase()}\0${sid ?? ''}`;
    const hit = renderCache.get(key);
    if (hit !== undefined) return hit;
    const out = renderComputed(slug, sid);
    if (renderCache.size >= RENDER_CACHE_MAX) renderCache.clear();
    renderCache.set(key, out);
    return out;
  }

  return { docs, docForPath, render, hasDoc, titleOf };
}

export const createContentStore = makeContentStore;
export default makeContentStore;
