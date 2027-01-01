// Finger listener (79/TCP, RFC 1288 subset): passive and deterministic.
// One-shot protocol -- no banner, read one CRLF-terminated query, answer
// locally from the world person pool, then close. The host part of a
// "<user>@<host>" query is logged and ignored: nothing is ever forwarded,
// and there are no outbound connections, no os/user lookups and no file
// reads in this module. All content derives only from ctx.world/ctx.seed
// (the secret-seeded world), so the same secret gives the same bytes.
import { createServer } from 'node:net';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

const QUERY_CAP = 256; // bytes of query kept; longer input is truncated
const PERSON_SCAN = 512; // world.person(i) probes when building the pool
const LIST_CAP = 20;
const VERSIONS = ['4.15.0-20-generic', '5.4.0-42-generic', '5.15.0-91-generic', '6.1.0-18-amd64', '4.19.0-16-amd64'];
const FIRST = ['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas', 'Ines', 'Viktor', 'Sofia', 'Marek', 'Hanna', 'Leo', 'Nadia', 'Felix', 'Klara', 'Milan', 'Sara', 'Jon'];
const LAST = ['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss', 'Dahl', 'Petrov', 'Rossi', 'Falk', 'Brandt', 'Nyberg', 'Keller', 'Horvat', 'Strand', 'Vogel', 'Ek', 'Marin'];
const TEAMS = ['Operations', 'Platform', 'Finance', 'People', 'Support'];
const CITIES = ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku', 'Aarhus', 'Antwerp', 'Bilbao', 'Trieste'];
const SYS_A = ['sync', 'gateway', 'worker', 'export', 'bridge', 'loader', 'relay', 'batch'];
const SYS_B = ['gateway', 'worker', 'export', 'bridge', 'loader', 'relay', 'batch', 'proxy'];
const PROJECTS = ['Atlas', 'Beacon', 'Cobalt', 'Drift', 'Ember', 'Harbor', 'Juniper', 'Kestrel', 'Lantern', 'Meridian', 'Northloop', 'Osprey'];
const BUILDINGS = ['Building A', 'Building B', 'Building C', 'The Old Depot', 'North Wing'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const clean = (v, max = 80) => String(v ?? '')
  .replace(/[\u0000-\u001f\u007f]/g, ' ')
  .replace(/\s+/g, ' ')
  .trim()
  .slice(0, max);
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');

// Same /64 unit as the HTTP trap: one IPv6 client is one clientKey.
function clientKeyOf(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// Pure HMAC-SHA256 seed mirroring src/seed.js. Only a last resort, when ctx
// carries a secret string but no seed/world functions; never used for timing.
function localSeed(secret) {
  const key = String(secret);
  const hex = (n, ...k) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', key).update(JSON.stringify([i, ...k])).digest('hex');
    return out.slice(0, n);
  };
  const int = (max, ...k) => parseInt(hex(12, ...k), 16) % max;
  return {
    hex, int,
    pick: (list, ...k) => list[int(list.length, ...k)],
    chance: (p, ...k) => int(1e6, ...k) < p * 1e6,
    same: (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); },
  };
}
const hashInt = (max, ...key) => parseInt(createHash('sha256').update(JSON.stringify(['finger-int', max, ...key])).digest('hex').slice(0, 12), 16) % max;
const sleep = (ms) => new Promise((r) => { const t = setTimeout(r, ms); t.unref?.(); });

const finger = {
  name: 'finger',
  defaultPort: 79,
  transport: 'tcp',

  async start(ctx = {}, opts = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const options = typeof opts === 'number' ? { port: opts } : (opts && typeof opts === 'object' ? opts : {});
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const world = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};
    const tarpit = ctx.tarpit || null;

    // ---- seed helpers: first source that provides each function ----
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      world.seed, world,
      (ctx.secret || cfg.secret) ? localSeed(ctx.secret || cfg.secret) : null,
      localSeed('finger-fallback'),
    ].filter((s) => s && (typeof s === 'object' || typeof s === 'function'));
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const intVal = (max, ...key) => {
      const v = call(intFn, max, ...key);
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : hashInt(max, ...key);
    };
    const pickVal = (list, ...key) => {
      if (!list.length) return '';
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[intVal(list.length, ...key)];
    };

    // ---- persona (one legacy Unix host, derived from the world only) ----
    const base = clean(String(world.base || cfg.domain || ctx.domain || 'example.local').replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase(), 80) || 'example.local';
    const machineRaw = clean(call(typeof world.hostName === 'function' ? world.hostName.bind(world) : null, 'srv'), 120);
    const machine = (machineRaw || `srv.${base}`).replace(/\.$/, '');
    const version = pickVal(VERSIONS, 'banner', 'finger');
    const epochMs = Number.isFinite(world.epoch) ? world.epoch
      : (Date.parse(cfg.epoch || '') || Date.UTC(2026, 11, 20));
    const pad2 = (n) => String(n).padStart(2, '0');
    const fmtDate = (v) => {
      const ms = typeof v === 'number' ? v : Date.parse(String(v || ''));
      const d = new Date(Number.isFinite(ms) ? ms : epochMs);
      return `${DAYS[d.getUTCDay()]} ${MONTHS[d.getUTCMonth()]} ${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} UTC ${d.getUTCFullYear()}`;
    };
    const dateFor = (login, kind) => {
      const days = 1 + intVal(120, 'finger', kind, login);
      const v = call(typeof world.date === 'function' ? world.date.bind(world) : null, days, 'finger', kind, login);
      if (typeof v === 'string' && !Number.isNaN(Date.parse(v))) return v;
      if (Number.isFinite(Date.parse(String(v || '')))) return String(v);
      const secs = intVal(Math.max(1, days * 86400), 'finger', 'date-local', kind, login);
      return new Date(epochMs - secs * 1000).toISOString();
    };
    const cityFor = (login) => {
      const v = clean(call(typeof world.city === 'function' ? world.city.bind(world) : null, 'finger', login), 40);
      return v || pickVal(CITIES, 'finger', 'city', login);
    };
    const systemFor = (login) => {
      const v = clean(call(typeof world.system === 'function' ? world.system.bind(world) : null, 'finger', login), 60);
      return v || `${pickVal(SYS_A, 'finger', 'sys-a', login)}-${pickVal(SYS_B, 'finger', 'sys-b', login)}`;
    };

    // ---- person pool: world.person(i) surface, else local fallback ----
    function normalizePerson(raw, idx) {
      if (!raw) return null;
      const obj = typeof raw === 'string' ? { name: raw } : raw;
      if (typeof obj !== 'object') return null;
      let name = clean(obj.name || obj.fullName || [obj.first, obj.last].filter(Boolean).join(' '), 80);
      let login = clean(obj.login || obj.user || obj.username || obj.id, 80).toLowerCase().replace(/[^a-z0-9._-]/g, '');
      if (!name && login) name = login;
      if (!name) name = `User ${idx}`;
      if (!login) {
        const parts = name.toLowerCase().split(/[^a-z]+/).filter(Boolean);
        login = parts.length > 1 ? `${parts[0][0]}${parts.slice(1).join('')}${idx}` : `${parts[0] || 'user'}${idx}`;
      }
      if (!login) return null;
      return {
        name, login,
        email: clean(obj.email || `${login}@${base}`, 100),
        team: clean(obj.team || obj.dept || obj.department || '', 40),
      };
    }
    function synthPerson(i) {
      const first = pickVal(FIRST, 'finger', 'fallback-first', i);
      const last = pickVal(LAST, 'finger', 'fallback-last', i);
      const login = `${first[0]}${last}${i}`.toLowerCase().replace(/[^a-z0-9]/g, '');
      return {
        name: `${first} ${last}`, login, email: `${login}@${base}`,
        team: pickVal(TEAMS, 'finger', 'fallback-team', i),
      };
    }
    let poolCache = null;
    function personPool() {
      if (poolCache) return poolCache;
      const pool = [], seen = new Set();
      const add = (raw, idx) => {
        const p = normalizePerson(raw, idx);
        if (p && !seen.has(p.login)) { seen.add(p.login); pool.push(p); }
      };
      for (const src of [world.people, world.users, ctx.people, ctx.users]) {
        if (Array.isArray(src)) src.forEach((p, i) => add(p, i));
      }
      const personFn = typeof world.person === 'function' ? world.person.bind(world)
        : (typeof ctx.person === 'function' ? ctx.person : null);
      if (personFn) {
        let misses = 0;
        for (let i = 0; i < PERSON_SCAN; i++) {
          const p = call(personFn, i);
          if (p === undefined || p === null || p === false) { if (++misses >= 32) break; continue; }
          misses = 0;
          add(p, i);
        }
      } else if (typeof world.member === 'function') {
        for (let i = 0; i < 128 && pool.length === 0; i++) add(call(world.member.bind(world), 'finger', i, 'finger', 'user', i), i);
      } else if (typeof world.one === 'function') {
        for (let i = 0; i < 128 && pool.length === 0; i++) add(call(world.one.bind(world), 'finger', 'user', i), i);
      }
      if (!pool.length) for (let i = 0; i < 24; i++) add(synthPerson(i), i);
      poolCache = pool;
      return pool;
    }
    // Lookup by login or name fragment, case-insensitive; exact login wins.
    function findPerson(query) {
      const q = clean(query, QUERY_CAP).toLowerCase();
      if (!q) return null;
      const qFlat = q.replace(/[^a-z0-9]/g, '');
      let best = null, bestScore = -1;
      for (const p of personPool()) {
        const login = p.login.toLowerCase(), name = p.name.toLowerCase();
        let score = -1;
        if (login === q) score = 1000;
        else if (login.startsWith(q)) score = 800 - Math.min(100, login.length - q.length);
        else if (name === q) score = 750;
        else if (login.includes(q)) score = 650;
        else if (name.split(/[^a-z0-9]+/).filter(Boolean).some((t) => t.startsWith(q))) score = 550;
        else if (qFlat.length > 1 && name.replace(/[^a-z0-9]/g, '').includes(qFlat)) score = 500;
        else if (name.includes(q)) score = 450;
        if (score > bestScore) { bestScore = score; best = p; }
      }
      return bestScore >= 0 ? best : null;
    }

    // ---- deterministic per-person detail (seeded by login, never by call) ----
    const idleFor = (login) => {
      const mins = intVal(4320, 'finger', 'idle', login);
      if (mins < 60) return `${mins}m`;
      const h = Math.floor(mins / 60), m = mins % 60;
      return h >= 24 ? `${Math.floor(h / 24)}d ${h % 24}h` : (m ? `${h}h ${m}m` : `${h}h`);
    };
    const phoneFor = (login) => `+46 31 ${100 + intVal(900, 'finger', 'phone-a', login)} ${10 + intVal(90, 'finger', 'phone-b', login)}`;
    function userLines(p, verbose) {
      const team = p.team || pickVal(TEAMS, 'finger', 'team', p.login);
      const city = cityFor(p.login);
      const sys = systemFor(p.login);
      const project = `${pickVal(PROJECTS, 'finger', 'project', p.login)}-${pickVal(SYS_A, 'finger', 'project-x', p.login)}`;
      const planPool = [
        `Working on ${sys} with ${team}.`,
        `Looking after the ${city} services and the shared exports.`,
        `Busy with ${project} most weeks; the rest is maintenance.`,
        `In the office on weekdays, on ${machine} the rest of the time.`,
        `Mail queues and '${sys}' jobs usually come first.`,
        `Keeping ${project} running from ${city}.`,
      ];
      const a = intVal(planPool.length, 'finger', 'plan-a', p.login);
      const b = (a + 1 + intVal(planPool.length - 1, 'finger', 'plan-b', p.login)) % planPool.length;
      const lines = [
        `Login: ${p.login}`,
        `Name: ${p.name}`,
        `Directory: /home/${p.login}`,
        `Shell: /bin/sh`,
        `Last login: ${fmtDate(dateFor(p.login, 'last'))} on ttyS${intVal(4, 'finger', 'tty', p.login)}`,
        `Office: ${pickVal(BUILDINGS, 'finger', 'office-b', p.login)} Room ${100 + intVal(400, 'finger', 'office-r', p.login)}, ${city}`,
      ];
      if (verbose) lines.push(`Home Phone: ${phoneFor(p.login)}`);
      lines.push('', `.plan file for ${p.login}:`, planPool[a], planPool[b], `Project: ${project} (${team}, ${city})`);
      return lines;
    }
    function listLines() {
      const people = personPool().slice(0, LIST_CAP);
      const upDays = 3 + intVal(180, 'finger', 'uptime-days');
      const upHours = intVal(24, 'finger', 'uptime-hours');
      const lines = [
        `System: ${machine} (Linux ${version})  Uptime: ${upDays} days, ${upHours} hours, ${people.length} user${people.length === 1 ? '' : 's'} logged on`,
      ];
      if (!people.length) return lines;
      const w = Math.max(8, ...people.map((p) => p.login.length));
      lines.push(`${'Login'.padEnd(w)} Name${' '.repeat(Math.max(1, 17))}Tty${' '.repeat(5)}Idle`);
      for (const p of people) {
        const tty = `ttyS${intVal(4, 'finger', 'tty', p.login)}`;
        lines.push(`${p.login.padEnd(w)} ${p.name.padEnd(20)} ${tty.padEnd(8)} ${idleFor(p.login)}`);
      }
      return lines;
    }

    // ---- query parsing: "", <user>, <user>/W, <user>@<host>, leading -l ----
    function parseQuery(rawLine) {
      let s = clean(String(rawLine ?? '').slice(0, QUERY_CAP), QUERY_CAP);
      let longFlag = false, verbose = false;
      const tokens = s.split(/\s+/).filter(Boolean);
      while (tokens.length && /^-[A-Za-z]+$/.test(tokens[0])) {
        if (/l/i.test(tokens[0])) longFlag = true;
        tokens.shift();
      }
      for (let i = tokens.length - 1; i >= 0; i--) {
        if (tokens[i] === '/W' || tokens[i] === '/w') { verbose = true; tokens.splice(i, 1); }
      }
      s = tokens.join(' ');
      if (/^-l/i.test(s) && s.length > 2 && !/\s/.test(s.slice(2, 3))) { longFlag = true; s = s.slice(2); }
      while (/\/W$/i.test(s)) { verbose = true; s = s.slice(0, -2).trim(); }
      let hostArg = '';
      const at = s.lastIndexOf('@');
      if (at >= 0) {
        hostArg = clean(s.slice(at + 1), 253);
        s = s.slice(0, at).trim();
      }
      while (/\/W$/i.test(hostArg)) { verbose = true; hostArg = hostArg.slice(0, -2).trim(); }
      while (/\/W$/i.test(s)) { verbose = true; s = s.slice(0, -2).trim(); }
      if (/^\/W(\s|$)/i.test(s)) { verbose = true; s = s.replace(/^\/W\s*/i, ''); }
      const queryUser = clean(s, QUERY_CAP);
      return {
        queryUser,
        hostArg,
        verbose,
        longFlag,
        kind: (!queryUser || queryUser === '*') ? 'list' : 'user',
      };
    }

    // ---- delays: tarpit helpers when provided, else a bounded local wait.
    // Scaled by cfg.delayMs (250 ms is the reference): 0 disables, larger
    // values grow toward the spec's 0.3-1 s first-byte delay but never past
    // it, so a huge TRAP_DELAY_MS cannot turn Finger into a multi-minute
    // tarpit. Jitter uses Math.random for timing only, never for content.
    const rawDelay = options.delayMs ?? cfg.delayMs ?? ctx.delayMs;
    const delayScale = rawDelay === 0 ? 0
      : (typeof rawDelay === 'number' && Number.isFinite(rawDelay) && rawDelay > 0 ? Math.min(1, rawDelay / 250) : 1);
    async function pauseMs(ms, label) {
      if (!(ms > 0) || delayScale <= 0) return;
      const t = tarpit;
      if (t && typeof t === 'object' && typeof t.after === 'function') {
        await new Promise((resolve) => {
          let done = false;
          const fin = () => { if (!done) { done = true; clearTimeout(fallback); resolve(); } };
          const fallback = setTimeout(fin, ms); fallback.unref?.();
          try {
            const r = t.after(ms, fin);
            if (r && typeof r.then === 'function') r.then(fin, fin);
          } catch { fin(); }
        });
        return;
      }
      const delayFn = t && typeof t === 'object' && typeof t.delay === 'function' ? t.delay.bind(t)
        : (typeof t === 'function' ? t : (typeof ctx.delay === 'function' ? ctx.delay : null));
      if (delayFn) {
        const r = call(delayFn, label);
        if (typeof r === 'number') { if (r > 0) await sleep(Math.min(r, 5000)); return; }
        if (r && typeof r.then === 'function') { await r.catch(() => {}); return; }
        // undefined return: fall through to the local wait below
      }
      await sleep(ms);
    }
    const pauseRange = async (min, max, label) => {
      if (delayScale <= 0) return;
      await pauseMs(Math.round((min + Math.random() * (max - min)) * delayScale), label);
    };

    // ---- emit / sid / client key plumbing ----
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
    const keyFor = (ip) => {
      const v = call(typeof ctx.clientKey === 'function' ? ctx.clientKey : null, ip);
      return typeof v === 'string' && v ? v : clientKeyOf(ip);
    };
    const sidFor = (ip, key) => {
      const v = call(typeof ctx.sidFor === 'function' ? ctx.sidFor : null, ip);
      if (typeof v === 'string' && v) return v;
      const h = call(hexFn, 8, 'sid', key);
      return typeof h === 'string' && h.length >= 8 ? h.slice(0, 8) : randomUUID().slice(0, 8);
    };

    // ---- port / host / limits ----
    const resolvePort = () => {
      const candidates = [
        options.port,
        typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port,
        cfg.net?.ports?.finger, cfg.netPorts?.finger, cfg.ports?.finger,
        cfg.fingerPort, cfg.portFinger, ctx.fingerPort,
      ];
      for (const c of candidates) if (Number.isInteger(c) && c >= 0 && c <= 65535) return c;
      return 79;
    };
    let actualPort = resolvePort();
    const bindHost = options.host || ctx.host || cfg.host || cfg.bind || cfg.net?.host || '127.0.0.1';
    const idleMs = (() => {
      const v = options.idleMs ?? ctx.idleMs ?? cfg.net?.idleMs ?? cfg.idleMs;
      return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 15000;
    })();
    const drainMsDefault = (() => {
      const v = ctx.drainMs ?? cfg.net?.drainMs ?? cfg.drainMs;
      return typeof v === 'number' && v >= 0 ? v : 5000;
    })();
    const maxActive = Number.isInteger(cfg.maxActive) && cfg.maxActive > 0 ? cfg.maxActive : 300;

    // Per-clientKey token bucket (cfg.rate/cfg.burst), only when the real
    // cfg carries those numbers; cfg.allow.bypass addresses skip it.
    const buckets = new Map();
    function bucketAllow(key, ip) {
      try { if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(plainIp(ip))) return true; } catch { /* no bypass list */ }
      try { if (typeof ctx.allow === 'function' && ctx.allow(ip) === false) return false; } catch { /* keep going */ }
      const t = tarpit;
      if (t && typeof t === 'object') {
        try {
          if (typeof t.allowance === 'function' && t.allowance(key, Date.now()) === false) return false;
          else if (typeof t.allow === 'function' && t.allow(key) === false) return false;
        } catch { /* keep going */ }
      }
      const rate = Number(cfg.rate), burst = Number(cfg.burst);
      if (!Number.isFinite(rate) || !Number.isFinite(burst) || burst < 1) return true;
      const now = Date.now();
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

    let connections = 0;
    const sockets = new Set(), sessions = new Set(), sessionDones = new Set();

    function handleConnection(socket) {
      const ip = plainIp(socket.remoteAddress || '');
      const key = keyFor(ip);
      const sid = sidFor(ip, key);
      const startedAt = Date.now();
      const rid = randomUUID();
      const conn = `${startedAt.toString(36)}-${++connections}`;
      let finishSession;
      const done = new Promise((r) => { finishSession = r; });
      const s = {
        ip, key, sid, rid, conn, startedAt,
        buf: Buffer.alloc(0), bytesIn: 0, bytesOut: 0,
        responded: false, emitted: false, closed: false, idleTimer: null,
      };
      sockets.add(socket);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(done); } catch { /* optional */ }
      try { if (tarpit && typeof tarpit === 'object' && typeof tarpit.track === 'function') tarpit.track(done); } catch { /* optional */ }

      const baseEvent = (extra) => ({
        ts: Date.now(), rid, sid, ip: key, proto: 'finger', port: actualPort,
        transport: 'tcp', conn, host: 'finger',
        durationMs: Date.now() - startedAt, bytesIn: s.bytesIn, bytesOut: s.bytesOut,
        ...extra,
      });
      const emitOnce = (extra) => {
        if (s.emitted) return;
        s.emitted = true;
        emit(baseEvent(extra));
      };
      const armIdle = () => {
        if (s.idleTimer) clearTimeout(s.idleTimer);
        s.idleTimer = setTimeout(() => {
          if (s.closed || s.responded) return;
          const parsed = parseQuery(s.buf.toString('utf8'));
          emitOnce({
            method: 'QUERY', path: '/finger/query', status: 408, outcome: 'timeout',
            query: clean(s.buf.toString('utf8'), QUERY_CAP), queryUser: parsed.queryUser,
            user: parsed.queryUser || undefined, hostArg: parsed.hostArg,
            verbose: parsed.verbose, found: false, matched: false,
          });
          try { socket.destroy(); } catch { /* gone */ }
        }, idleMs);
        s.idleTimer.unref?.();
      };
      function write(data) {
        if (s.closed || socket.destroyed || !socket.writable) return 0;
        const b = Buffer.byteLength(data);
        try { socket.write(data); s.bytesOut += b; } catch { return 0; }
        return b;
      }

      async function respond(rawLine, { tooBig = false } = {}) {
        if (s.responded || s.closed) return;
        s.responded = true;
        if (s.idleTimer) { clearTimeout(s.idleTimer); s.idleTimer = null; }
        const parsed = parseQuery(rawLine);
        let lines, found, outcome, status;
        if (parsed.kind === 'list') {
          lines = listLines();
          found = personPool().length > 0;
          outcome = 'ok'; status = 200;
        } else {
          const p = findPerson(parsed.queryUser);
          if (p) {
            lines = userLines(p, parsed.verbose);
            found = true; outcome = 'ok'; status = 200;
          } else {
            lines = [`User ${parsed.queryUser} does not exist.`];
            found = false; outcome = 'not-found'; status = 404;
          }
        }
        if (tooBig) { outcome = 'too-big'; status = 413; }
        await pauseRange(300, 1000, 'finger-query');
        for (let i = 0; i < lines.length; i++) {
          if (s.closed || socket.destroyed) break;
          write(`${lines[i]}\r\n`);
          if (i < lines.length - 1) await pauseRange(5, 25, 'finger-drip');
        }
        emitOnce({
          method: 'QUERY', path: '/finger/query', status, outcome,
          query: clean(String(rawLine ?? ''), QUERY_CAP),
          queryUser: parsed.queryUser,
          user: parsed.queryUser || undefined,
          matchedUser: found && parsed.kind === 'user' ? parsed.queryUser : undefined,
          hostArg: parsed.hostArg, verbose: parsed.verbose, wide: parsed.verbose,
          longFlag: parsed.longFlag, kind: parsed.kind,
          found, matched: found,
        });
        try { socket.end(); } catch { /* gone */ }
      }

      try { socket.setNoDelay?.(true); } catch { /* ignore */ }
      socket.on('data', (chunk) => {
        if (s.closed || s.responded) return;
        s.bytesIn += chunk.length;
        armIdle();
        s.buf = s.buf.length ? Buffer.concat([s.buf, chunk]) : Buffer.from(chunk);
        const nl = s.buf.indexOf(0x0a);
        if (nl >= 0) {
          const line = s.buf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
          void respond(line).catch(() => { try { socket.destroy(); } catch { /* gone */ } });
          return;
        }
        if (s.buf.length > QUERY_CAP) {
          const line = s.buf.subarray(0, QUERY_CAP).toString('utf8');
          void respond(line, { tooBig: true }).catch(() => { try { socket.destroy(); } catch { /* gone */ } });
        }
      });
      socket.on('end', () => {
        // Half-close: a partial line (or an empty one) is the query.
        if (s.closed || s.responded) return;
        const line = s.buf.toString('utf8').replace(/\r$/, '');
        void respond(line).catch(() => { try { socket.destroy(); } catch { /* gone */ } });
      });
      socket.on('error', () => { /* the close handler settles the session */ });
      socket.on('close', () => {
        s.closed = true;
        if (s.idleTimer) clearTimeout(s.idleTimer);
        sockets.delete(socket);
        sessions.delete(s);
        sessionDones.delete(done);
        finishSession();
      });

      if (!bucketAllow(key, ip) || sessions.size >= maxActive) {
        emitOnce({
          method: 'QUERY', path: '/finger/query', status: 429, outcome: 'refused',
          query: '', queryUser: '', hostArg: '', verbose: false, found: false, matched: false,
        });
        try { socket.destroy(); } catch { /* gone */ }
        return;
      }
      sessions.add(s);
      sessionDones.add(done);
      try { ctx.tarpit?.track?.(done); } catch { /* optional (already tried above) */ }
      armIdle();
    }

    // allowHalfOpen: a client may half-close after a partial-line query and
    // still expect the answer; with it false Node would end our writable
    // side on their FIN before the async reply could be written.
    const server = createServer({ allowHalfOpen: true }, (socket) => {
      try { handleConnection(socket); } catch { try { socket.destroy(); } catch { /* gone */ } }
    });
    server.maxConnections = Math.max(64, maxActive * 4);
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(actualPort, bindHost, () => {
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
      if (sockets.size) {
        for (const sk of [...sockets]) { try { sk.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
      }
    }
    let closePromise = null;
    const closeFn = () => {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        const serverClosed = new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
        for (const sk of [...sockets]) { try { sk.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
        await serverClosed;
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.close = closeFn;
    closeFn.drain = drain;
    closeFn.flush = () => {};
    closeFn.server = server;
    closeFn.address = () => server.address();
    return closeFn;
  },
};

export { finger };
export default finger;
