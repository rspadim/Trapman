// Bounded per-protocol counters for the dashboard (architecture §3).
// Fed from the app.js emit wrapper, never from protocols directly, and
// rebuilt at boot by replaying the event log through observeReplay (see
// Telemetry onReplay in app.js), so the counts survive a restart within
// the same caps as a live run. snapshot().since is the boot time, moved
// back to the earliest observed protocol event when one predates it (a
// replayed log event). Event
// field names vary between net modules, so reads are tolerant: several
// spellings are accepted for user, credential mark, action and auth result.
// Secrets are never read here: only the one-way marks (credMark/passMark)
// that modules already emit, which correlate equal passwords without
// revealing them. Everything is capped like telemetry Stats, so a flood
// of distinct sids, users or marks cannot grow memory without bound.

const MAX_TOP = 50, MAX_SIDS = 5000, MAX_PROTOS = 64, MAX_LISTENERS = 64;
const AUTH_METHODS = new Set(['AUTH', 'LOGIN', 'LOGON', 'PASS', 'PASSWORD', 'BIND']);
const NON_AUTH_METHODS = new Set(['CONNECT', 'CMD', 'COMMAND', 'QUERY', 'DATA', 'CLOSE', 'DISCONNECT']);
const OK_WORDS = new Set(['ok', 'success', 'successful', 'succeeded', 'accepted', 'granted', 'authenticated', 'authorized', 'pass', 'passed', 'true', 'yes']);
const FAIL_WORDS = new Set(['fail', 'failed', 'failure', 'denied', 'deny', 'rejected', 'reject', 'invalid', 'wrong', 'unauthorized', 'error', 'refused', 'blocked', 'no']);

// One short, single-line string from a possibly non-string event field.
const str = (v, n) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(/\s+/g, ' ').trim().slice(0, n) : '');

// Count one key, keeping at most `cap` entries: a new key past the cap
// evicts the smallest count (the oldest such entry on a tie).
function bump(map, key, cap) {
  if (!key) return;
  const n = map.get(key);
  if (n !== undefined) { map.set(key, n + 1); return; }
  map.set(key, 1);
  if (map.size > cap) {
    let smallKey = null, smallVal = Infinity;
    for (const [k, v] of map) if (v < smallVal) { smallKey = k; smallVal = v; }
    map.delete(smallKey);
  }
}

// Add to a capped set, dropping the oldest segment when full. Returns
// true only when the value was newly added.
function addBounded(set, key, cap) {
  if (!key) return false;
  if (set.has(key)) { set.delete(key); set.add(key); return false; } // LRU refresh: a live conn must not age out first
  if (set.size >= cap) {
    let drop = Math.max(1, Math.floor(cap / 10));
    for (const k of set) { set.delete(k); if (--drop <= 0) break; }
  }
  set.add(key);
  return true;
}

const blank = () => ({
  connections: 0, authAttempts: 0, authOk: 0, first: null, last: null,
  sids: new Set(), conns: new Set(), users: new Map(), credMarks: new Map(), actions: new Map(),
  ports: new Map(), // listen port -> sub-counters (same protocol on two ports stays distinguishable)
});

export function makeNetStats({ since, maxTop = MAX_TOP, maxSids = MAX_SIDS, maxProtos = MAX_PROTOS } = {}) {
  const capTop = Number.isSafeInteger(maxTop) && maxTop > 0 ? maxTop : MAX_TOP;
  const capSids = Number.isSafeInteger(maxSids) && maxSids > 0 ? maxSids : MAX_SIDS;
  const capProtos = Number.isSafeInteger(maxProtos) && maxProtos > 0 ? maxProtos : MAX_PROTOS;
  const boot = Number.isFinite(Number(since)) && Number(since) > 0 ? Number(since) : Date.now();
  let replaySince = null; // earliest ts seen via a replayed (log) event
  let earliest = null; // earliest valid event ts seen at all
  const pros = new Map(); // proto -> counters; kept ordered by last use
  let listeners = [];

  const protoFor = (name) => {
    let p = pros.get(name);
    if (p) { pros.delete(name); pros.set(name, p); return p; } // re-insert: least recent first
    if (pros.size >= capProtos) pros.delete(pros.keys().next().value);
    pros.set(name, p = blank());
    return p;
  };

  function observe(ev, opts) {
    if (!ev || typeof ev !== 'object' || typeof ev.proto !== 'string') return;
    const name = ev.proto.trim().toLowerCase().slice(0, 32);
    if (!name) return;
    const p = protoFor(name);
    const tRaw = Number(ev.ts);
    // Ignore absurd timestamps (a bogus ts=1 must not drag "since" to
    // 1970). Real boots floor at 1e11 (~1973); synthetic small boots in
    // tests keep their scale.
    const tsFloor = boot > 1e11 ? 1e11 : 0;
    const validTs = Number.isFinite(tRaw) && tRaw > tsFloor && tRaw <= Math.max(boot, Date.now()) + 86400000 ? tRaw : null;
    // Span timestamps: a present-but-invalid ts must not be silently
    // re-dated to now (it would corrupt first/last); an absent ts keeps
    // the legacy now behaviour for emitters that never set one.
    const tsPresent = ev.ts !== undefined; // null/'' are present-but-invalid: span untouched
    const ts = validTs ?? (tsPresent ? null : Date.now());
    const replay = opts === true || (opts && typeof opts === 'object' && opts.replay === true);
    if (validTs !== null) earliest = earliest === null ? validTs : Math.min(earliest, validTs);
    if (replay && validTs !== null) replaySince = replaySince === null ? validTs : Math.min(replaySince, validTs);
    if (ts !== null) {
      p.first = p.first === null ? ts : Math.min(p.first, ts);
      p.last = p.last === null ? ts : Math.max(p.last, ts);
    }
    const sidNew = addBounded(p.sids, str(ev.sid, 64), capSids);

    // A connection is a CONNECT-like event, or the first event carrying a
    // given explicit connection id (conn/connId/connectionId).
    const method = str(ev.method, 32).toUpperCase();
    const kind = str(ev.kind ?? ev.event ?? ev.type, 64).toLowerCase();
    // Explicit conn ids only (conn/connId/connectionId): rid is a
    // per-event id for many listeners (random per event), so using it
    // here would count every event as a new connection. Listeners emit
    // a stable conn (or connId) per connection; the rest fall back to
    // CONNECT-shaped events and first sight of a sid (pre-dedupe
    // semantics). Empty-string conn must not block the sid fallback.
    const rawConn = [ev.conn, ev.connId, ev.connectionId].find(
      (v) => (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v)));
    const connKey = str(rawConn ?? '', 128);
    let countedConn = false;
    const isConnect = method === 'CONNECT' || /(^|[^a-z])connect([^a-z]|$)/.test(kind);
    if (connKey) {
      // One connection per stable conn id, however many CONNECT-shaped
      // events it emits (PG pre-start + session, SMB negotiate + tree).
      if (addBounded(p.conns, connKey, capSids)) { p.connections++; countedConn = true; }
    } else if (isConnect || sidNew) {
      p.connections++; countedConn = true;
    }
    // Redis empty-connect coalescing: one emitted event summarises
    // emptyConns bare connects - count the coalesced remainder too.
    const emptyExtra = Number.isInteger(Number(ev.emptyConns)) && Number(ev.emptyConns) > 1 && countedConn
      ? Number(ev.emptyConns) - 1 : 0;
    if (emptyExtra) p.connections += emptyExtra;
    // Per-port sub-counters when the event carries its listen port: the
    // same protocol published on two ports (real leg vs decoy leg, or a
    // high-port demo mapping) must stay distinguishable in the dashboard.
    const portNum = Number(ev.listenPort ?? ev.listenerPort ?? ev.port);
    let sub = null;
    if (Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535) {
      sub = p.ports.get(portNum);
      if (!sub) {
        if (p.ports.size >= 16) p.ports.delete(p.ports.keys().next().value);
        sub = { connections: 0, authAttempts: 0, authOk: 0, first: null, last: null };
        p.ports.set(portNum, sub);
      }
      p.ports.delete(portNum); p.ports.set(portNum, sub); // LRU: most-recent last
      if (ts !== null) {
        sub.first = sub.first === null ? ts : Math.min(sub.first, ts);
        sub.last = sub.last === null ? ts : Math.max(sub.last, ts);
      }
      if (countedConn) sub.connections += 1 + emptyExtra;
    }

    // Auth attempt: an authOk boolean counts on its own (a numeric
    // authOk is a session summary count, e.g. Redis close, not an attempt),
    // as do auth-shaped method/action/kind/path, or a credOk boolean when
    // the verb is not plainly something else (a shell CMD with credOk:true
    // is not a login).
    const actionWord = str(ev.action, 120).toLowerCase();
    const pathWord = str(ev.path, 200).toLowerCase();
    const resultWord = str(ev.result ?? ev.outcome, 64).toLowerCase();
    const authContext = AUTH_METHODS.has(method) || method.includes('AUTH')
      || /(^|[^a-z])(auth|login|logon|password|passwd|bind)([^a-z]|$)/.test(actionWord)
      || /(^|[^a-z])auth([^a-z]|$)/.test(kind)
      || /\/(auth|login|logon|bind)(\/|$)/.test(pathWord)
      || (typeof ev.authMethod === 'string' && ev.authMethod.trim() !== '');
    const authOkBool = typeof ev.authOk === 'boolean', credOkBool = typeof ev.credOk === 'boolean', authBool = typeof ev.auth === 'boolean';
    const nonAuth = NON_AUTH_METHODS.has(method);
    const attempt = authOkBool || authContext || (credOkBool && !nonAuth) || (authBool && !nonAuth && resultWord !== '');
    if (attempt) {
      p.authAttempts++;
      if (sub) sub.authAttempts++;
      let ok = null;
      if (authOkBool) ok = ev.authOk;
      else if (credOkBool && !nonAuth) ok = ev.credOk;
      else if (authBool) ok = ev.auth;
      else if (OK_WORDS.has(resultWord)) ok = true;
      else if (FAIL_WORDS.has(resultWord)) ok = false;
      else if (authContext && Number.isFinite(Number(ev.status))) {
        const s = Number(ev.status);
        ok = s >= 200 && s < 300 ? true : s === 401 || s === 403 || s === 407 ? false : null;
      }
      if (ok) { p.authOk++; if (sub) sub.authOk++; }
    }

    bump(p.users, str(ev.user, 80) || str(ev.username, 80) || str(ev.login, 80), capTop);
    bump(p.credMarks, str(ev.credMark, 128) || str(ev.passMark, 128) || str(ev.passwordMark, 128), capTop);
    bump(p.actions, str(ev.action, 120) || str(ev.cmd, 120) || str(ev.command, 120) || str(ev.query, 120), capTop);
  }

  function setListeners(list) {
    if (!Array.isArray(list)) { listeners = []; return; }
    listeners = list.filter((x) => x && typeof x === 'object').slice(0, MAX_LISTENERS).map((x) => {
      const em = x.error instanceof Error ? x.error.message : x.error;
      const port = Number(x.port);
      return {
        name: str(x.name, 32) || '?',
        port: Number.isFinite(port) ? Math.trunc(port) : 0,
        up: Boolean(x.up),
        error: em == null ? null : str(em, 120) || null,
      };
    });
  }

  const top = (m) => [...m.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([name, count]) => ({ name, count }));

  function observeReplay(ev) { observe(ev, { replay: true }); }

  function snapshot() {
    return {
      since: Math.min(boot, earliest ?? boot, replaySince ?? boot),
      protocols: Object.fromEntries([...pros.entries()].map(([name, p]) => [name, {
        connections: p.connections, authAttempts: p.authAttempts, authOk: p.authOk,
        uniqSids: p.sids.size, first: p.first, last: p.last,
        ports: Object.fromEntries([...p.ports.entries()].sort((a, b) => a[0] - b[0])
          .map(([port, s]) => [String(port), { connections: s.connections, authAttempts: s.authAttempts, authOk: s.authOk, first: s.first, last: s.last }])),
        topUsers: top(p.users), topCredMarks: top(p.credMarks), topActions: top(p.actions),
      }])),
      listeners: listeners.map((x) => ({ ...x })),
    };
  }

  return { observe, observeReplay, setListeners, snapshot };
}
