import { createServer } from 'node:net';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

// Telnet (23/TCP): a passive, deterministic fake of a legacy Linux telnetd.
// One machine persona (banner, users, files) is derived only from ctx.world /
// ctx.seed. Passwords are compared as digests and emitted only as keyed-HMAC
// censor marks; typed shell lines are canned answers, never executed.
// No outbound connections are made: this module only listens and writes back
// to sockets that connected to it.

const IAC = 255, SE = 240, NOP = 241, DM = 242, BRK = 243, IP = 244, AYT = 246,
  EC = 247, EL = 248, GA = 249, SB = 250, WILL = 251, WONT = 252, DO = 253, DONT = 254;
const OPT_BINARY = 0, OPT_ECHO = 1, OPT_SGA = 3, OPT_TIMING_MARK = 6,
  OPT_TTYPE = 24, OPT_NAWS = 31, OPT_TSPEED = 32, OPT_RFLOW = 33,
  OPT_LINEMODE = 34, OPT_XDISP = 35, OPT_ENVIRON = 36;
const OPT_NAMES = {
  0: 'BINARY', 1: 'ECHO', 2: 'RECONNECTION', 3: 'SUPPRESS-GO-AHEAD', 5: 'STATUS',
  6: 'TIMING-MARK', 24: 'TERMINAL-TYPE', 25: 'END-OF-RECORD', 31: 'WINDOW-SIZE',
  32: 'TERMINAL-SPEED', 33: 'REMOTE-FLOW-CONTROL', 34: 'LINEMODE',
  35: 'X-DISPLAY', 36: 'ENVIRON',
};
// Options the server is willing to perform itself, and options it is willing
// to accept from the client. TIMING-MARK is deliberately refused even though
// the greeting asks for it: a client that accepts is answered WONT, a client
// that refuses is simply left refused. Answering each distinct request once
// (state tracked per option) keeps negotiation loops impossible.
const US_YES = new Set([OPT_BINARY, OPT_ECHO, OPT_SGA]);
const WANT_THEM = new Set([OPT_BINARY, OPT_TTYPE, OPT_NAWS, OPT_TSPEED, OPT_RFLOW, OPT_LINEMODE, OPT_XDISP, OPT_ENVIRON]);
const NEG_NAMES = { [WILL]: 'WILL', [WONT]: 'WONT', [DO]: 'DO', [DONT]: 'DONT' };

const WEAK_PASSWORDS = [
  'password', 'password1', 'password123', 'admin123', 'letmein', 'changeme',
  'qwerty123', 'welcome1', 'telnet123', 'secret123', 'admin2024', '12345678',
];
const VERSIONS = ['4.15.0-20-generic', '5.4.0-42-generic', '5.15.0-91-generic', '6.1.0-18-amd64', '4.19.0-16-amd64'];
const EXTRA_USERS = new Set(['root', 'admin']); // classic telnet targets, on top of the world people
const MAX_LINE = 4096, MAX_SESSION_BYTES = 1024 * 1024, MAX_AUTH_ATTEMPTS = 3;

function plainIp(ip) { return String(ip || '').replace(/^::ffff:/, ''); }
// Same /64 unit as the HTTP trap: one IPv6 client is one session.
function clientKey(ip) {
  const s = String(ip || '');
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// Pure HMAC-SHA256 seed, mirroring src/seed.js. Only used when ctx carries a
// secret string but no seed/world functions; never used for timing jitter.
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  return {
    hex, int,
    pick: (list, ...key) => list[int(list.length, ...key)],
    chance: (p, ...key) => int(1e6, ...key) < p * 1e6,
    same: (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b)),
  };
}

export default {
  name: 'telnet',
  defaultPort: 23,
  transport: 'tcp',

  async start(ctx = {}, opts = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const options = typeof opts === 'number' ? { port: opts } : (opts && typeof opts === 'object' ? opts : {});
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg
      : (ctx.config && typeof ctx.config === 'object' ? ctx.config : {});
    const world = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};
    const tarpit = ctx.tarpit || null;

    // ---- seed / world helpers (first source that provides each function) ----
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      world.seed, world,
      (ctx.secret || cfg.secret) ? localSeed(ctx.secret || cfg.secret) : null,
      localSeed('telnet-fallback'),
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick'),
      chanceFn = firstFn('chance'), sameFn = firstFn('same');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const pickVal = (list, ...key) => { const v = call(pickFn, list, ...key); return list.includes(v) ? v : list[0]; };
    const intVal = (max, ...key) => { const v = call(intFn, max, ...key); return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : 0; };
    const chanceVal = (p, ...key) => { const v = call(chanceFn, p, ...key); return typeof v === 'boolean' ? v : intVal(100000, ...key) < p * 100000; };
    const digestOf = (v) => {
      const h = call(hexFn, 64, 'telnet', 'pw', String(v));
      return typeof h === 'string' && h.length >= 32 ? h : createHash('sha256').update(String(v)).digest('hex');
    };
    const digestSame = (a, b) => {
      const da = digestOf(a), db = digestOf(b);
      if (sameFn) { const r = call(sameFn, da, db); if (typeof r === 'boolean') return r; }
      return da.length === db.length && timingSafeEqual(Buffer.from(da), Buffer.from(db));
    };

    // ---- censor / marks: keyed-HMAC marks only, never a raw password ----
    const censor = ctx.censor && typeof ctx.censor === 'object' ? ctx.censor : null;
    const censorText = (s, login = false) => {
      const str = String(s);
      if (typeof censor?.text !== 'function') return str;
      const v = call(censor.text, str, login);
      return typeof v === 'string' ? v : markSecret(str);
    };
    const markSecret = (v) => {
      const m = call(censor?.mark, String(v));
      if (typeof m === 'string' && m) return m;
      const h = call(hexFn, 10, 'censor', String(v));
      if (typeof h === 'string' && h.length >= 10) return `[hidden:${h.slice(0, 10)}]`;
      return `[hidden:${createHash('sha256').update(String(v)).digest('hex').slice(0, 10)}]`;
    };

    // ---- deterministic persona ----
    const base = String(world.base || cfg.domain || 'example.local').replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase() || 'example.local';
    const machineRaw = call(world.hostName, 'srv');
    const machine = (typeof machineRaw === 'string' && machineRaw.trim() ? machineRaw.trim() : `srv.${base}`).replace(/\.$/, '');
    const short = machine.split('.')[0] || 'srv';
    const version = pickVal(VERSIONS, 'kernel-persona');
    const company = typeof world.company === 'string' && world.company ? world.company
      : (typeof cfg.company === 'string' ? cfg.company : '');
    const epochMs = Number.isFinite(world.epoch) ? world.epoch
      : (Date.parse(cfg.epoch || '') || Date.parse('2026-12-20'));
    const dateISO = (daysBack, ...key) => {
      const v = call(world.date, daysBack, ...key);
      if (typeof v === 'string' && !Number.isNaN(Date.parse(v))) return v;
      const secs = intVal(Math.max(1, Math.floor(daysBack * 86400)), 'telnet-date', ...key);
      return new Date(epochMs - secs * 1000).toISOString();
    };
    const fmtGetty = (iso) => {
      const d = new Date(iso);
      const t = Number.isNaN(d.getTime()) ? new Date(epochMs) : d;
      const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
      const mons = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      const p2 = (n) => String(n).padStart(2, '0');
      return `${days[t.getUTCDay()]} ${mons[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2, ' ')} ${p2(t.getUTCHours())}:${p2(t.getUTCMinutes())}:${p2(t.getUTCSeconds())} UTC ${t.getUTCFullYear()}`;
    };
    const personAt = (n) => {
      const p = call(world.person, n);
      if (p && typeof p === 'object') return {
        name: String(p.name || `User ${n}`),
        login: String(p.login || `user${n}`).toLowerCase(),
        email: String(p.email || `user${n}@${base}`),
        team: String(p.team || 'ops'),
      };
      return { name: `User ${n}`, login: `user${n}`, email: `user${n}@${base}`, team: 'ops' };
    };
    const people = [personAt(0), personAt(1), personAt(2)];
    const sysName = (() => { const v = call(world.system, 'telnet', 'host'); return typeof v === 'string' && v ? v : `${short}-gateway`; })();

    // Fake home catalogue, generated once from the world (never read from disk).
    const aboutText = `${company || base}\nDomain: ${base}\nHost: ${machine}\nOperating system: Linux ${version}\n`;
    const contactsText = people.map((p) => `${p.name} <${p.email}> (${p.team})`).join('\n') + '\n';
    const readmeText = `${machine} -- telnet service. Linux ${version} (ttyS0).\nMail and home directories live on this host.\n`;
    const notesText = `Notes\n- ${people[0].login}: review the ${sysName} exports\n- ${people[1].login}: check the mailbox quota on ${short}\n- postmaster: abuse@${base}\n`;
    const todoText = `TODO\n- rotate the ${short} backup token\n- renew the ${sysName} certificate\n`;
    const CATALOG = new Map([
      ['about.txt', aboutText], ['contacts.txt', contactsText], ['readme.txt', readmeText],
      ['notes.txt', notesText], ['todo.txt', todoText],
      ['docs/about.txt', aboutText], ['docs/contacts.txt', contactsText], ['docs/readme.txt', readmeText],
      ['/etc/hostname', `${short}\n`],
      ['/etc/hosts', `127.0.0.1 localhost\n127.0.1.1 ${machine} ${short}\n`],
      [`/etc/${short}-banner`, aboutText],
    ]);
    const HOME_ENTRIES = ['docs', 'mail', 'notes.txt', 'readme.txt', 'todo.txt'];
    const DOC_ENTRIES = ['about.txt', 'contacts.txt', 'readme.txt'];

    // ---- auth policy ----
    // Precedence: a host-supplied authenticate()/credentials/decoy wins.
    // Otherwise the seeded policy: a world person (or root/admin) whose login
    // is not in the seeded deny subset accepts only its seeded decoy password
    // from the weak pool. Comparison is on HMAC digests, never raw strings.
    let userPool = null;
    const personPool = () => {
      if (userPool) return userPool;
      userPool = new Map();
      if (typeof world.person === 'function') {
        for (let n = 0; n < 64; n++) {
          const p = call(world.person, n);
          const login = p && typeof p === 'object' ? String(p.login || '').trim().toLowerCase() : '';
          if (login && !userPool.has(login)) userPool.set(login, p);
        }
      }
      return userPool;
    };
    const decoyFor = (login) => pickVal(WEAK_PASSWORDS, 'telnet', 'decoy', login);
    const isDeniedUser = (login) => chanceVal(0.25, 'telnet', 'deny', login);
    function explicitCreds(login) {
      const creds = ctx.credentials ?? ctx.users ?? cfg.credentials ?? cfg.users;
      if (creds === undefined || creds === null) return { present: false };
      if (Array.isArray(creds)) {
        for (const e of creds) {
          if (!e || typeof e !== 'object') continue;
          const u = String(e.user ?? e.login ?? e.name ?? '').trim().toLowerCase();
          if (u === login) return { present: true, found: true, entry: e };
        }
        return { present: true, found: false };
      }
      if (typeof creds === 'object') {
        for (const k of Object.keys(creds)) if (k.trim().toLowerCase() === login) return { present: true, found: true, entry: creds[k] };
        return { present: true, found: false };
      }
      return { present: false };
    }
    async function checkCredentials(userRaw, passRaw) {
      const login = String(userRaw || '').trim().toLowerCase();
      const pass = String(passRaw ?? '');
      if (!login) return { ok: false, login };
      if (typeof ctx.authenticate === 'function') {
        const r = call(ctx.authenticate, login, pass);
        const v = r && typeof r.then === 'function' ? await r.catch(() => undefined) : r;
        if (typeof v === 'boolean') return { ok: v, login };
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
      const decoyFn = typeof ctx.decoyPassword === 'function' ? ctx.decoyPassword
        : (typeof world.decoyPassword === 'function' ? world.decoyPassword : null);
      if (decoyFn) {
        const d = call(decoyFn, login);
        if (typeof d === 'string') return { ok: digestSame(pass, d), login };
      }
      const pool = personPool();
      const known = EXTRA_USERS.has(login) || (pool.size ? pool.has(login) : true);
      if (!known || isDeniedUser(login)) return { ok: false, login };
      return { ok: digestSame(pass, decoyFor(login)), login };
    }

    // ---- delays: ctx tarpit helpers when provided, else a bounded local wait.
    // cfg.delayMs (the trap knob) scales every pause; 0 disables them, which
    // is how tests stay fast. Jitter uses Math.random for timing only.
    const delayScale = (() => {
      if (typeof ctx.delayMs === 'number') return ctx.delayMs === 0 ? 0 : Math.min(1, ctx.delayMs / 250);
      const d = cfg.telnetDelayMs ?? cfg.delayMs;
      if (typeof d === 'number') return d === 0 ? 0 : Math.min(1, d / 250);
      return 1;
    })();
    const localWait = (ms) => new Promise((r) => { const t = setTimeout(r, ms); t.unref?.(); });
    async function pauseMs(ms, label) {
      if (ms <= 0) return;
      const t = tarpit;
      if (t) {
        if (typeof t === 'object' && typeof t.after === 'function') {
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
        if (typeof t === 'object' && typeof t.delay === 'function') {
          const r = call(t.delay, label);
          if (typeof r === 'number' && r > 0) { await localWait(Math.min(r, 5000)); return; }
          if (r && typeof r.then === 'function') { await r.catch(() => {}); return; }
        }
        if (typeof t === 'object' && typeof t.wait === 'function') { try { await t.wait(ms, label); return; } catch { /* fall through */ } }
        if (typeof t === 'object' && typeof t.sleep === 'function') { try { await t.sleep(ms); return; } catch { /* fall through */ } }
        if (typeof t === 'function') {
          const r = call(t, ms, label);
          if (r && typeof r.then === 'function') { await r.catch(() => {}); return; }
          if (typeof r === 'number' && r > 0) { await localWait(Math.min(r, 5000)); return; }
        }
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
        typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port,
        cfg.net?.ports?.telnet, cfg.netPorts?.telnet, cfg.ports?.telnet,
        cfg.telnetPort, cfg.hpTelnetPort, cfg.portTelnet,
      ];
      for (const c of candidates) if (Number.isInteger(c) && c >= 0 && c <= 65535) return c;
      return 23;
    };
    const bindPort = resolvePort();
    const bindHost = options.host || ctx.host || cfg.host || cfg.bind || cfg.net?.host || '127.0.0.1';
    const idleMs = (() => {
      const v = ctx.idleMs ?? options.idleMs ?? cfg.net?.idleMs ?? cfg.telnetIdleMs ?? cfg.idleMs;
      return typeof v === 'number' && v > 0 ? v : 60000;
    })();
    const drainMsDefault = (() => {
      const v = ctx.drainMs ?? cfg.net?.drainMs ?? cfg.drainMs;
      return typeof v === 'number' && v >= 0 ? v : 5000;
    })();
    const maxActive = Number.isInteger(cfg.maxActive) && cfg.maxActive > 0 ? cfg.maxActive : 300;
    const perClientCap = Number.isInteger(cfg.maxActive) ? Math.max(4, Math.floor(cfg.maxActive / 5)) : Infinity;

    // Local token bucket, only when the real cfg carries rate/burst numbers.
    const buckets = new Map();
    function localAllowance(key, now) {
      const rate = Number(cfg.rate), burst = Number(cfg.burst);
      if (!Number.isFinite(rate) || !Number.isFinite(burst) || burst < 1) return true;
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        b = { level: burst, at: now }; buckets.set(key, b);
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

    const baseEvent = (s, extra) => ({
      rid: s.rid, ts: Date.now(), sid: s.sid, ip: s.key,
      proto: 'telnet', port: actualPort, transport: 'tcp', conn: s.conn,
      host: 'telnet', ua: `telnet (${machine} Linux ${version})`,
      durationMs: Date.now() - s.startedAt, bytesIn: s.bytesIn, bytesOut: s.bytesOut,
      ...extra,
    });
    const statusFor = (outcome) => ({ ok: 200, denied: 401, timeout: 408, 'too-big': 413, refused: 429, malformed: 400 }[outcome] ?? 200);

    function handleConnection(socket) {
      const ip = plainIp(socket.remoteAddress || '');
      const key = (() => { const v = call(ctx.clientKey, ip); return typeof v === 'string' && v ? v : clientKey(ip); })();
      const sid = (() => {
        const v = call(ctx.sidFor, ip);
        if (typeof v === 'string' && v) return v;
        const h = call(hexFn, 8, 'sid', key);
        return typeof h === 'string' && h.length >= 8 ? h.slice(0, 8) : randomUUID().slice(0, 8);
      })();
      let finishSession;
      const done = new Promise((r) => { finishSession = r; });
      const s = {
        socket, ip, key, sid, rid: randomUUID(), conn: `${Date.now().toString(36)}-${++connections}`,
        startedAt: Date.now(), bytesIn: 0, bytesOut: 0,
        stage: 'login', inputStage: 'login', greeted: false, pumping: false, stopped: false, closed: false,
        queue: [], lineBuf: [], lineLen: 0, lineOverflow: false, pendingCR: false,
        parserState: 'data', negCmd: 0, sbOpt: -1, sbData: [], window: null,
        us: new Map([[OPT_ECHO, 'yes'], [OPT_SGA, 'yes']]),
        them: new Map([[OPT_BINARY, 'yes'], [OPT_TIMING_MARK, 'yes']]),
        echoSent: true,
        // The greeting negotiation is part of what the session negotiated.
        iacOpts: ['WILL ECHO', 'WILL SUPPRESS-GO-AHEAD', 'DO BINARY', 'DO TIMING-MARK'],
        iacSeen: new Set(['WILL ECHO', 'WILL SUPPRESS-GO-AHEAD', 'DO BINARY', 'DO TIMING-MARK']),
        user: '', login: '', attempts: 0, everOk: false, lastOk: false, lastMark: null,
        shellLines: 0, history: [], cwd: 'home', closeReason: null, summaryEmitted: false,
        idleTimer: null, counted: false, remotePort: socket.remotePort || 0,
      };
      sessionDones.add(done);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(done); } catch { /* optional */ }
      try { if (tarpit && typeof tarpit === 'object' && typeof tarpit.track === 'function') tarpit.track(done); } catch { /* optional */ }

      const write = (data) => {
        if (socket.destroyed || !socket.writable) return;
        try { s.bytesOut += Buffer.byteLength(data); socket.write(data); } catch { /* peer went away */ }
      };
      const optName = (o) => OPT_NAMES[o] || String(o);
      const recordOpt = (label) => {
        if (!s.iacSeen.has(label)) { s.iacSeen.add(label); if (s.iacOpts.length < 32) s.iacOpts.push(label); }
      };
      const sendNeg = (cmd, opt) => write(Buffer.from([IAC, cmd, opt]));
      const echoEffective = () => s.echoSent && s.inputStage !== 'password';

      const armIdle = () => {
        if (s.idleTimer) clearTimeout(s.idleTimer);
        s.idleTimer = setTimeout(() => {
          if (!s.closed) { s.closeReason = 'timeout'; try { socket.destroy(); } catch { /* gone */ } }
        }, idleMs);
        s.idleTimer.unref?.();
      };

      function emitSummary() {
        if (s.summaryEmitted) return;
        s.summaryEmitted = true;
        const outcome = s.closeReason || (s.attempts >= MAX_AUTH_ATTEMPTS && !s.everOk ? 'denied' : 'ok');
        emit(baseEvent(s, {
          method: 'DISCONNECT', path: '/telnet/close', status: statusFor(outcome), auth: s.everOk,
          outcome, durationMs: Date.now() - s.startedAt,
          ...(s.user ? { user: censorText(s.user, true).slice(0, 80) } : {}),
          ...(s.lastMark ? { pass: s.lastMark, credMark: s.lastMark } : {}),
          credOk: s.everOk, iacOpts: [...s.iacOpts], shellLines: s.shellLines,
        }));
      }

      // ---- telnet byte parser: state survives arbitrary TCP chunk splits ----
      const echoByte = (b) => {
        if (!echoEffective()) return;
        if (b === IAC) write(Buffer.from([IAC, IAC]));
        else if (b >= 128) write(Buffer.from([b]));
        else write(String.fromCharCode(b));
      };
      const backspace = () => {
        if (s.lineLen > 0) { s.lineBuf.pop(); s.lineLen--; if (echoEffective()) write('\b \b'); }
      };
      const clearLine = () => { s.lineBuf = []; s.lineLen = 0; s.lineOverflow = false; };
      function completeLine() {
        const wasEcho = echoEffective();
        const line = s.lineBuf.join('');
        clearLine();
        s.queue.push(line);
        // Predictive stage for echo purposes: bytes of the next line must
        // already be treated as password input (no echo) even when the
        // client pipelined "user\rpass\r" in one packet. The authoritative
        // stage is set again when the line is consumed.
        s.inputStage = s.inputStage === 'login' ? 'password' : s.inputStage === 'password' ? 'login' : 'shell';
        if (wasEcho) write('\r\n');
      }
      function handleNegotiation(cmd, opt) {
        recordOpt(`${NEG_NAMES[cmd] || cmd} ${optName(opt)}`);
        if (cmd === WILL) {
          if (!WANT_THEM.has(opt)) {
            if (s.them.get(opt) !== 'no') { s.them.set(opt, 'no'); sendNeg(WONT, opt); }
          } else if (s.them.get(opt) !== 'yes') {
            s.them.set(opt, 'yes'); sendNeg(DO, opt);
          }
        } else if (cmd === WONT) {
          s.them.set(opt, 'no'); // never re-ask: no negotiation loops
        } else if (cmd === DO) {
          if (US_YES.has(opt)) {
            if (s.us.get(opt) !== 'yes') {
              s.us.set(opt, 'yes'); sendNeg(WILL, opt);
              if (opt === OPT_ECHO && s.stage !== 'password') s.echoSent = true;
            }
          } else if (s.us.get(opt) !== 'no') {
            s.us.set(opt, 'no'); sendNeg(WONT, opt);
          }
        } else if (cmd === DONT) {
          s.us.set(opt, 'no');
          if (opt === OPT_ECHO) s.echoSent = false;
        }
      }
      function handleSingleIac(b) {
        if (b === EC) backspace();
        else if (b === EL || b === IP) clearLine();
        // NOP/DM/BRK/AYT/GA: acknowledged silently; no reply is sent.
      }
      function finishSubnegotiation() {
        if (s.sbOpt === OPT_NAWS && s.sbData.length >= 4) {
          s.window = { w: (s.sbData[0] << 8) | s.sbData[1], h: (s.sbData[2] << 8) | s.sbData[3] };
        }
        // NAWS/TTYTYPE/ENVIRON/LINEMODE payloads are logged via iacOpts only.
        // Nothing is ever sent back over subnegotiation: no echo, no loops.
        s.sbOpt = -1; s.sbData = [];
      }
      function parseBytes(chunk) {
        for (const b of chunk) {
          if (s.parserState === 'iac') {
            s.parserState = 'data';
            if (b === IAC) { // escaped literal 255 in the data stream
              if (s.lineLen < MAX_LINE) { s.lineBuf.push(String.fromCharCode(b)); s.lineLen++; echoByte(b); }
              continue;
            }
            if (b >= WILL && b <= DONT) { s.negCmd = b; s.parserState = 'neg'; continue; }
            if (b === SB) { s.parserState = 'sb'; s.sbOpt = -1; s.sbData = []; continue; }
            handleSingleIac(b);
            continue;
          }
          if (s.parserState === 'neg') {
            s.parserState = 'data';
            handleNegotiation(s.negCmd, b);
            continue;
          }
          if (s.parserState === 'sb') {
            if (s.sbOpt < 0) { s.sbOpt = b; recordOpt(`SB ${optName(b)}`); }
            else if (b === IAC) s.parserState = 'sb_iac';
            else if (s.sbData.length < 1024) s.sbData.push(b);
            continue;
          }
          if (s.parserState === 'sb_iac') {
            if (b === SE) { s.parserState = 'data'; finishSubnegotiation(); }
            else if (b === IAC) { if (s.sbData.length < 1024) s.sbData.push(IAC); s.parserState = 'sb'; }
            else { s.parserState = 'iac'; if (b >= WILL && b <= DONT) { s.negCmd = b; s.parserState = 'neg'; } else if (b === SB) { s.parserState = 'sb'; s.sbOpt = -1; s.sbData = []; } else handleSingleIac(b); }
            continue;
          }
          // data state
          if (s.pendingCR) {
            s.pendingCR = false;
            if (b === 10 || b === 0) { completeLine(); continue; }
            if (b === 13) { completeLine(); s.pendingCR = true; continue; }
            if (b === IAC) { completeLine(); s.parserState = 'iac'; continue; }
            completeLine();
            // fall through: b starts the next line
          }
          if (b === IAC) { s.parserState = 'iac'; continue; }
          if (b === 13) { s.pendingCR = true; continue; }
          if (b === 10) { completeLine(); continue; }
          if (b === 8 || b === 127) { backspace(); continue; }
          if (b === 9) {
            if (s.lineLen < MAX_LINE) { s.lineBuf.push('\t'); s.lineLen++; if (echoEffective()) write('\t'); }
            continue;
          }
          if (b < 32) continue; // other control bytes are dropped
          if (s.lineLen < MAX_LINE) {
            s.lineBuf.push(String.fromCharCode(b)); s.lineLen++; echoByte(b);
          } else {
            s.lineOverflow = true; // keep the first MAX_LINE bytes, drop the rest of the line
          }
        }
      }

      // ---- shell ----
      const homePath = () => (s.login === 'root' ? '/root' : `/home/${s.login}`);
      const cwdPath = () => (s.cwd === 'home' ? homePath() : `${homePath()}/${s.cwd}`);
      const cwdLabel = () => (s.cwd === 'home' ? '~' : `~/${s.cwd}`);
      const prompt = () => `${s.login}@${short}:${cwdLabel()}${s.login === 'root' ? '#' : '$'} `;
      const crlf = (text) => String(text).replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
      const writeLines = (text) => {
        if (!text) return;
        const t = crlf(text);
        write(t.endsWith('\r\n') ? t : `${t}\r\n`);
      };
      function normalizePath(arg) {
        let p = String(arg || '').trim().replace(/\s+/g, '');
        if (p.startsWith('./')) p = p.slice(2);
        if (p === '~') return '';
        if (p.startsWith('~/')) p = p.slice(2);
        if (p.startsWith('/home/')) {
          const rest = p.slice('/home/'.length).split('/');
          p = rest.slice(1).join('/');
        } else if (p.startsWith('/root/')) {
          p = p.slice('/root/'.length);
        }
        return p.replace(/\/+$/, '');
      }
      function fileText(arg) {
        const raw = String(arg || '').trim();
        const unquoted = raw.length >= 2 && ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) ? raw.slice(1, -1) : raw;
        if (unquoted.startsWith('/')) return CATALOG.get(unquoted) ?? null;
        const p = normalizePath(unquoted);
        if (!p) return null;
        return CATALOG.get(p) ?? CATALOG.get(`docs/${p}`) ?? (s.cwd === 'docs' ? CATALOG.get(`docs/${p}`) : null) ?? null;
      }
      function lsText(args) {
        const flags = args.filter((a) => a.startsWith('-')).join('');
        const target = normalizePath(args.find((a) => !a.startsWith('-')) || '');
        let entries = null;
        if (!target || target === '.' || target === homePath()) entries = HOME_ENTRIES;
        else if (target === 'docs') entries = DOC_ENTRIES;
        else if (target === 'mail') entries = [];
        else if (target === '/etc' || unquotedEtc(target)) entries = ['hostname', 'hosts'];
        else if (fileText(target) !== null) entries = [target.split('/').pop()];
        else return `ls: cannot access '${args.find((a) => !a.startsWith('-'))}': No such file or directory`;
        if (!/a/.test(flags)) entries = entries.filter((e) => !e.startsWith('.'));
        if (/l/.test(flags)) {
          const rows = entries.map((name) => {
            const dir = !name.includes('.');
            const size = dir ? 4096 : intVal(900, 'telnet', 'size', name) + 40;
            const date = dateISO(30, 'telnet', 'ls', name).slice(0, 10);
            const kind = dir ? 'drwxr-xr-x' : '-rw-r--r--';
            return `${kind} 1 ${s.login} users ${String(size).padStart(6)} ${date} ${name}`;
          });
          const extra = /a/.test(flags) ? [`drwx------ 4 ${s.login} users 4096 ${dateISO(30, 'telnet', 'ls', '.').slice(0, 10)} .`, `drwxr-xr-x 3 root root 4096 ${dateISO(60, 'telnet', 'ls', '..').slice(0, 10)} ..`] : [];
          return [`total ${4 + entries.length}`, ...extra, ...rows].join('\n');
        }
        return entries.join('  ');
      }
      function unquotedEtc(t) { return t === 'etc'; }
      function shellRespond(line) {
        const tokens = line.split(/\s+/).filter(Boolean);
        const cmd = (tokens[0] || '').toLowerCase();
        const args = tokens.slice(1);
        const argText = args.join(' ');
        switch (cmd) {
          case 'help': case '?':
            return "Commands: help whoami hostname id pwd ls cat echo cd date uptime ps env tty history clear uname exit\nNo pipes, redirection or job control on this shell.";
          case 'whoami': return s.login;
          case 'hostname': return args.includes('-f') ? machine : short;
          case 'id': {
            const uid = s.login === 'root' ? 0 : 1000 + intVal(400, 'telnet', 'uid', s.login);
            return `uid=${uid}(${s.login}) gid=${uid}(${s.login}) groups=${uid}(${s.login})`;
          }
          case 'pwd': return cwdPath();
          case 'uname': {
            const flags = args.join('');
            if (/a/.test(flags)) return `Linux ${short} ${version} #${1 + intVal(40, 'telnet', 'build', sid)} SMP PREEMPT_DYNAMIC x86_64 GNU/Linux`;
            if (/n/.test(flags)) return short;
            if (/r/.test(flags)) return version;
            if (/m/.test(flags)) return 'x86_64';
            if (/s|o/.test(flags) && !/a/.test(flags)) return 'Linux';
            return 'Linux';
          }
          case 'date': return fmtGetty(dateISO(2, 'telnet', 'date', sid));
          case 'uptime': {
            const days = 2 + intVal(60, 'telnet', 'updays', sid);
            const load = (intVal(100, 'telnet', 'load', sid) / 100).toFixed(2);
            return ` ${fmtGetty(dateISO(2, 'telnet', 'date', sid)).slice(11, 19)} up ${days} days,  1 user,  load average: ${load}, 0.0${intVal(10, 'telnet', 'load2', sid)}, 0.00`;
          }
          case 'ls': return lsText(args);
          case 'cat': {
            if (!args.length) return 'cat: missing operand';
            const text = fileText(argText);
            return text === null ? `cat: ${argText}: No such file or directory` : text.replace(/\n$/, '');
          }
          case 'echo': {
            const vals = { USER: s.login, LOGNAME: s.login, HOSTNAME: short, HOME: homePath(), PWD: cwdPath(), SHELL: '/bin/sh', TERM: 'vt100' };
            let out = args.map((a) => (a.length >= 2 && ((a.startsWith('"') && a.endsWith('"')) || (a.startsWith("'") && a.endsWith("'"))) ? a.slice(1, -1) : a)).join(' ');
            for (const [k, v] of Object.entries(vals)) out = out.replaceAll(`\$\{${k}\}`, v).replaceAll(`$${k}`, v);
            return out;
          }
          case 'cd': {
            const target = args[0] ? normalizePath(args[0]) : '';
            if (!target || target === '.' || target === homePath() || target === '~') { s.cwd = 'home'; return ''; }
            if (target === '..') { s.cwd = 'home'; return ''; }
            if (target === 'docs') { s.cwd = 'docs'; return ''; }
            if (target === 'mail') { s.cwd = 'mail'; return ''; }
            return `sh: cd: ${args[0]}: No such file or directory`;
          }
          case 'env': case 'printenv':
            return [`HOME=${homePath()}`, `LOGNAME=${s.login}`, `USER=${s.login}`, `SHELL=/bin/sh`, `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `HOSTNAME=${short}`, `TERM=vt100`, `PWD=${cwdPath()}`].join('\n');
          case 'tty': return '/dev/ttyS0';
          case 'history': return s.history.map((h, i) => `${String(i + 1).padStart(5)}  ${h}`).join('\n');
          case 'ps': {
            const sshdPid = 400 + intVal(2000, 'telnet', 'sshdpid', sid);
            return [
              'USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND',
              'root         1  0.0  0.1 169560  8320 ?        Ss   Jan01   0:03 /sbin/init',
              `root      ${sshdPid}  0.0  0.2  41144  9184 ?        Ss   Jan01   0:00 sshd: ${short} [listener]`,
              `${s.login}     ${sshdPid + 7}  0.0  0.1  41000  3100 pts/0    Ss+  Jan01   0:00 -sh`,
            ].join('\n');
          }
          case 'clear': return '\x1b[H\x1b[2J';
          case 'true': case ':': return '';
          case 'exit': case 'logout': return { exit: true };
          default: return `sh: ${tokens[0]}: not found`;
        }
      }

      async function handleShellLine(rawLine) {
        const line = rawLine.trim();
        if (!line) { write(prompt()); return; }
        s.shellLines++;
        s.history.push(line);
        if (s.history.length > 50) s.history.shift();
        const safeCmd = censorText(line).slice(0, 200);
        const emitCmd = () => {
          emit(baseEvent(s, {
            method: 'CMD', path: '/telnet/shell', status: 200, auth: true,
            user: censorText(s.login, true).slice(0, 80),
            cmd: safeCmd, attemptedCmd: safeCmd, shellLines: s.shellLines, credOk: true,
          }));
          captureEntry({ ts: Date.now(), rid: s.rid, sid: s.sid, ip: s.ip, port: s.remotePort, conn: s.conn, proto: 'telnet', method: 'CMD', user: censorText(s.login, true).slice(0, 80), cmd: safeCmd });
        };
        if (/[;|`><&]|\$\(/.test(line)) {
          await pauseRange(50, 250, 'cmd');
          writeLines(`sh: ${line.slice(0, 60)}: not found`);
          write(prompt());
          emitCmd();
          return;
        }
        const response = shellRespond(line);
        await pauseRange(50, 250, 'cmd');
        if (s.closed || s.stopped) return;
        if (response && typeof response === 'object' && response.exit) {
          writeLines('logout');
          emitCmd();
          s.stopped = true;
          s.closeReason = 'ok';
          try { socket.end(); } catch { /* gone */ }
          return;
        }
        if (response === '\x1b[H\x1b[2J') write(response);
        else writeLines(response);
        write(prompt());
        emitCmd();
      }

      async function handleLine(rawLine) {
        if (s.stopped) return;
        if (s.stage === 'login') {
          const user = rawLine.trim();
          if (!user) { s.inputStage = 'login'; write(`${machine} login: `); return; }
          s.user = user.slice(0, 80);
          s.stage = 'password'; s.inputStage = 'password';
          if (s.echoSent) { sendNeg(WONT, OPT_ECHO); s.echoSent = false; }
          write('Password: ');
          return;
        }
        if (s.stage === 'password') {
          const pass = rawLine;
          // Echo comes back on before any result is printed.
          if (s.us.get(OPT_ECHO) !== 'no' && !s.echoSent) { sendNeg(WILL, OPT_ECHO); s.echoSent = true; }
          write('\r\n');
          s.attempts++;
          const { ok, login } = await checkCredentials(s.user, pass);
          s.login = login || s.user.toLowerCase();
          s.lastOk = ok;
          if (ok) s.everOk = true;
          const mark = markSecret(pass);
          s.lastMark = mark;
          const censoredUser = censorText(s.user, true).slice(0, 80);
          emit(baseEvent(s, {
            method: 'AUTH', path: '/telnet/login', status: ok ? 200 : 401, auth: ok,
            user: censoredUser, pass: mark, credMark: mark, credOk: ok,
            action: 'password', result: ok ? 'ok' : 'fail', outcome: ok ? 'ok' : 'denied',
            attempts: s.attempts, iacOpts: [...s.iacOpts],
          }));
          captureEntry({ ts: Date.now(), rid: s.rid, sid: s.sid, ip: s.ip, port: s.remotePort, conn: s.conn, proto: 'telnet', method: 'AUTH', user: censoredUser, credMark: mark, action: 'password', result: ok ? 'ok' : 'fail' });
          if (ok) {
            s.stage = 'shell'; s.inputStage = 'shell';
            await pauseRange(100, 300, 'auth-ok');
            if (s.closed || s.stopped) return;
            const motd = [
              `Last login: ${fmtGetty(dateISO(3, 'telnet', 'last-login', sid))} from ${s.ip || 'unknown'} on ttyS0`,
              company ? `Welcome to ${machine} (${company})` : `Welcome to ${machine}`,
              'This is a private system. Authorized access only.',
            ];
            for (const motdLine of motd) {
              await pauseRange(20, 70, 'motd');
              if (s.closed || s.stopped) return;
              writeLines(motdLine);
            }
            write(prompt());
            return;
          }
          s.stage = 'login'; s.inputStage = 'login';
          await pauseRange(1500, 4000, 'auth-fail');
          if (s.closed || s.stopped) return;
          writeLines('Login incorrect');
          if (s.attempts >= MAX_AUTH_ATTEMPTS) {
            s.closeReason = 'denied';
            s.stopped = true;
            try { socket.end(); } catch { /* gone */ }
            return;
          }
          write(`${machine} login: `);
          return;
        }
        // shell stage
        await handleShellLine(rawLine);
      }

      async function pump() {
        if (s.pumping) return;
        s.pumping = true;
        try {
          if (!s.greeted) {
            s.greeted = true;
            await pauseRange(300, 900, 'prompt');
            if (s.closed || s.stopped) return;
            write(`\r\n${machine} (Linux ${version}) (ttyS0)\r\n\r\n${machine} login: `);
          }
          while (s.queue.length && !s.closed && !s.stopped) {
            const line = s.queue.shift();
            try {
              await handleLine(line);
            } catch {
              s.closeReason = 'malformed';
              try { socket.destroy(); } catch { /* gone */ }
              break;
            }
          }
        } finally {
          s.pumping = false;
        }
      }

      socket.setNoDelay?.(true);
      socket.on('data', (chunk) => {
        if (s.closed || s.stopped) return;
        s.bytesIn += chunk.length;
        armIdle();
        if (s.bytesIn > MAX_SESSION_BYTES) {
          s.closeReason = 'too-big';
          try { socket.destroy(); } catch { /* gone */ }
          return;
        }
        parseBytes(chunk);
        void pump();
      });
      socket.on('end', () => {
        if (s.closed || s.stopped) return;
        if (s.pendingCR) { s.pendingCR = false; completeLine(); }
        else if (s.lineLen > 0) completeLine();
        void pump();
      });
      socket.on('error', () => { /* the close handler emits the summary */ });
      socket.on('close', () => {
        s.closed = true;
        if (s.idleTimer) clearTimeout(s.idleTimer);
        emitSummary();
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

      const refuseNow = (reason) => {
        s.closeReason = reason;
        try { socket.destroy(); } catch { /* gone */ }
      };
      if (!allowedToConnect(ip, key)) { refuseNow('refused'); return; }
      if (sessions.size > maxActive || (perKey.get(key) || 0) >= perClientCap && perClientCap !== Infinity) {
        refuseNow('refused');
        return;
      }
      s.counted = true;
      perKey.set(key, (perKey.get(key) || 0) + 1);

      // Fixed, era-plausible greeting negotiation, in this order.
      write(Buffer.from([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, DO, OPT_BINARY, IAC, DO, OPT_TIMING_MARK]));
      void pump();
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
        for (const s of [...sessions]) { try { s.socket.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
      }
    }
    let closePromise = null;
    const close = () => {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        const serverClosed = new Promise((r) => {
          try { server.close(() => r()); } catch { r(); }
        });
        for (const s of [...sessions]) { try { s.socket.destroy(); } catch { /* gone */ } }
        await Promise.allSettled([...sessionDones]);
        await serverClosed;
      })();
      return closePromise;
    };
    // The contract is "start(ctx) -> closeFn"; the extra properties also let
    // a future app.js treat the return value as a listener handle.
    close.port = actualPort;
    close.close = close;
    close.drain = drain;
    close.flush = () => {};
    close.server = server;
    close.address = () => server.address();
    return close;
  },
};
