// Memcached honeypot listener (text protocol + minimal meta subset).
//
// Contract: default export { name:'memcached', defaultPort:11211,
// transport:'tcp', async start(ctx) -> closeFn } with .port/.server/.drain
// (and .close/.flush/.seededKeys) attached to the returned close function.
//
// Self-contained per module: no shared helper file, no filesystem access, and
// the only socket created is the listening server (never outbound). All
// content derives from ctx.world/ctx.seed when present, with a local hashed
// fallback otherwise. Values clients store live only in a bounded in-memory
// map and are never written to events or capture entries (lengths only).
//
// ctx (every field optional and guarded, mirroring sibling modules):
//   cfg | config            loadConfig() result (host, delayMs, rate, burst,
//                           maxActive, allow.has(ip)); port knobs from
//                           cfg.net.ports.memcached / cfg.memcachedPort /
//                           HP_MEMCACHED_PORT
//   world                   makeWorld() result (hex/int/pick/chance, base,
//                           epoch, hostName, person, system...)
//   seed                    makeSeed() result, or a secret string
//   emit(ev) | events.emit/record | telemetry.record | record(ev) | events[]
//   capture(entry) | capture.record/emit(entry) | captures[]
//   censor                  makeCensor(world) result (text()/mark())
//   tarpit                    { delay(label), allowance(key,now), track(p),
//                           clientKey, plainIp, sidFor } or a delay function
//   clientKey(ip) | plainIp(ip) | sidFor(ip) | allow(ip) | registerInflight(p)
//   port | listenPort | host  explicit listen overrides (tests use port 0)
import { createServer } from 'node:net';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

const NAME = 'memcached';
const DEFAULT_PORT = 11211;
const MAX_LINE = 64 * 1024;
const MAX_KEY_BYTES = 250;
const MAX_ITEM_BYTES = 1024 * 1024;
const MAX_KEYS = 1000;
const MAX_COMMANDS = 10000;
const BUCKET_CAP = 20000;

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const B = (s) => Buffer.from(String(s), 'utf8');
const cleanCtrl = (s, max = 128) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const cleanOneLine = (s, max = 128) => String(s ?? '').replace(/[\r\n]/g, '').slice(0, max);
const shaHexOf = (data) => createHash('sha256').update(String(data)).digest('hex');

function shaHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, 'memcached-fallback', ...key])).digest('hex');
  return out.slice(0, n);
}
function shaInt(max, ...key) {
  return parseInt(shaHex(12, ...key), 16) % max;
}
export function plainIp(ip) {
  return String(ip || '').replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^::ffff:/i, '');
}
// An IPv6 client owns a whole /64, so that is the unit of a session (trap.js).
export function clientKey(ip) {
  const s = plainIp(ip);
  if (!s.includes(':')) return s;
  const [head, tail] = s.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
function localSeed(secret) {
  const hex = (n, ...key) => {
    let out = '';
    for (let i = 0; out.length < n; i++) out += createHmac('sha256', secret).update(JSON.stringify([i, ...key])).digest('hex');
    return out.slice(0, n);
  };
  const int = (max, ...key) => parseInt(hex(12, ...key), 16) % max;
  return { hex, int, pick: (list, ...key) => list[int(list.length, ...key)], chance: (p, ...key) => int(1000000, ...key) < p * 1000000 };
}
function pickNum(candidates, def) {
  for (const v of candidates) {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  }
  return def;
}
function pickPort(candidates) {
  for (const v of candidates) {
    const n = typeof v === 'function' ? NaN : (typeof v === 'string' && v.trim() !== '' ? Number(v) : v);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  return DEFAULT_PORT;
}
const parseUint = (s) => (/^\d+$/.test(String(s ?? '')) ? Number(s) : null);

const memcached = {
  name: NAME,
  defaultPort: DEFAULT_PORT,
  transport: 'tcp',
  port: (cfg = {}) => pickPort([cfg?.net?.ports?.memcached, cfg?.memcachedPort, cfg?.memcached?.port, cfg?.HP_MEMCACHED_PORT, cfg?.hpMemcachedPort, process.env.HP_MEMCACHED_PORT]),

  async start(ctx = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg : (ctx.config && typeof ctx.config === 'object') ? ctx.config : {};
    const W = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- deterministic derivation: world/seed, then a local hash fallback --
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      W.seed, W,
      (ctx.secret || cfg.secret) ? localSeed(String(ctx.secret || cfg.secret)) : null,
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex'), intFn = firstFn('int'), pickFn = firstFn('pick'), chanceFn = firstFn('chance');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const wHex = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      if (typeof v === 'string') {
        const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
        if (clean.length >= n) return clean.slice(0, n);
      }
      return shaHex(n, ...key);
    };
    const wInt = (max, ...key) => {
      const v = call(intFn, max, ...key);
      return Number.isFinite(v) ? Math.abs(Math.trunc(v)) % max : shaInt(max, ...key);
    };
    const wPick = (list, ...key) => {
      const v = call(pickFn, list, ...key);
      return list.includes(v) ? v : list[wInt(list.length, ...key)];
    };
    const wChance = (p, ...key) => {
      const v = call(chanceFn, p, ...key);
      return typeof v === 'boolean' ? v : wInt(1000000, ...key) < p * 1000000;
    };
    const baseDomain = String(W.base || cfg.domain || ctx.domain || 'example.test').toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '') || 'example.test';
    const wHostName = (label) => {
      const v = call(W.hostName, label);
      return (typeof v === 'string' && v) ? v : (label === 'www' ? baseDomain : `${label}.${baseDomain}`);
    };

    function personFor(i, ...key) {
      let p = null;
      try { if (typeof W.person === 'function') p = W.person(i); } catch { p = null; }
      if (!p) { try { if (typeof W.one === 'function') p = W.one(NAME, 'person', ...key); } catch { p = null; } }
      if (p && typeof p === 'object' && p.login) {
        return {
          name: cleanOneLine(p.name || p.login, 80),
          login: cleanOneLine(p.login, 80).toLowerCase().replace(/\s+/g, ''),
          email: cleanOneLine(p.email || `${p.login}@${baseDomain}`, 120),
          team: cleanOneLine(p.team || 'operations', 60),
        };
      }
      const first = wPick(['Anna', 'Erik', 'Mira', 'Jonas', 'Lena', 'Oskar', 'Petra', 'Tomas'], NAME, 'fn', i, ...key);
      const last = wPick(['Berg', 'Novak', 'Lindqvist', 'Haas', 'Moreau', 'Kovac', 'Sandell', 'Weiss'], NAME, 'ln', i, ...key);
      const login = `${first[0]}${last}${i}`.toLowerCase();
      return { name: `${first} ${last}`, login, email: `${login}@${baseDomain}`, team: wPick(['operations', 'platform', 'support', 'finance'], NAME, 'team', i, ...key) };
    }

    // ---- ctx emit / capture / censor (aliases tolerant, like siblings) -----
    const emitFn = (ev) => {
      try {
        const cands = [ctx.emit, ctx.events?.emit, ctx.events?.record, ctx.telemetry?.record, ctx.record];
        for (const fn of cands) if (typeof fn === 'function') { fn(ev); return; }
        if (Array.isArray(ctx.events)) ctx.events.push(ev);
      } catch { /* telemetry must never break a session */ }
    };
    const captureFn = (entry) => {
      try {
        const c = ctx.captureEntry || ctx.capture || ctx.captures || null;
        if (typeof c === 'function') c(entry);
        else if (Array.isArray(c)) c.push(entry);
        else if (c && typeof c.record === 'function') c.record(entry);
        else if (c && typeof c.emit === 'function') c.emit(entry);
      } catch { /* ignore */ }
    };
    let censor = (ctx.censor && typeof ctx.censor === 'object') ? ctx.censor : null;
    const censorText = (s, max = 128) => {
      let out;
      try { out = censor && typeof censor.text === 'function' ? String(censor.text(String(s))) : String(s); } catch { out = passMark(String(s)); }
      return cleanCtrl(out, max);
    };
    const passMark = (v) => {
      const s = String(v);
      try { if (censor && typeof censor.mark === 'function') return String(censor.mark(s)); } catch { /* fall through */ }
      return `[hidden:${wHex(10, 'censor', s)}]`;
    };
    const clientKeyFn = typeof ctx.clientKey === 'function' ? ctx.clientKey
      : (typeof ctx.tarpit?.clientKey === 'function' ? ctx.tarpit.clientKey : clientKey);
    const plainIpFn = typeof ctx.plainIp === 'function' ? ctx.plainIp
      : (typeof ctx.tarpit?.plainIp === 'function' ? ctx.tarpit.plainIp : plainIp);
    const keyOf = (ipPlain) => {
      const v = call(clientKeyFn, ipPlain);
      return (typeof v === 'string' && v) ? v : clientKey(ipPlain);
    };
    const sidOf = (ipPlain, key) => {
      const v = call(ctx.sidFor, ipPlain) ?? call(ctx.tarpit?.sidFor, ipPlain);
      if (typeof v === 'string' && v) return v;
      return wHex(8, 'sid', key);
    };

    // ---- config knobs ---------------------------------------------------------
    const delayMsCfg = pickNum([cfg.delayMs, ctx.delayMs], 250);
    const delayFactor = delayMsCfg === 0 ? 0 : Math.min(4, Math.max(0.25, delayMsCfg / 250));
    const scaled = (ms) => (delayMsCfg === 0 ? 0 : Math.round(ms * delayFactor));
    async function tarpitWait(label, baseMs) {
      if (delayMsCfg === 0) return;
      try {
        const t = ctx.tarpit;
        const custom = (t && typeof t === 'object' && typeof t.delay === 'function') ? t.delay
          : (typeof t === 'function' ? t : (typeof ctx.delay === 'function' ? ctx.delay : null));
        if (custom) {
          const r = custom.call(t && typeof t === 'object' ? t : ctx, label);
          if (typeof r === 'number' && r > 0) { await sleep(Math.min(r, 5000)); return; }
          if (r && typeof r.then === 'function') { await r; return; }
          if (r !== undefined) return;
        }
      } catch { /* a broken tarpit must not break the answer */ }
      await sleep(scaled(baseMs));
    }
    const rateCfg = pickNum([cfg.rate], 25) || 25;
    const burstCfg = Math.max(1, Math.trunc(pickNum([cfg.burst], 80)) || 80);
    const maxActiveCfg = Math.max(1, Math.trunc(pickNum([cfg.maxActive], 300)) || 300);
    const idleMsCfg = pickNum([cfg.net?.idleMs, cfg.idleMs, ctx.idleMs], 60000) || 60000;
    const drainMsCfg = pickNum([cfg.net?.drainMs, cfg.drainMs, ctx.drainMs], 5000);
    const maxItemCfg = Math.min(MAX_ITEM_BYTES, Math.max(1024, Math.trunc(pickNum([cfg.memcachedMaxItemBytes, cfg.memcached?.maxItemBytes], MAX_ITEM_BYTES)) || MAX_ITEM_BYTES));
    const ctxPortFn = typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port;
    const portWant = pickPort([ctxPortFn, ctx.listenPort, cfg.net?.ports?.memcached, cfg.memcachedPort, cfg.memcached?.port, cfg.HP_MEMCACHED_PORT, cfg.hpMemcachedPort, process.env.HP_MEMCACHED_PORT]);
    const hostWant = String(ctx.host || cfg.net?.host || cfg.host || '127.0.0.1');

    // ---- per-client token bucket (allowlist first, then ctx, then local) -----
    const buckets = new Map();
    function bucketAllow(key, now) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= BUCKET_CAP) buckets.delete(buckets.keys().next().value);
        b = { level: burstCfg, at: now };
        buckets.set(key, b);
      }
      b.level = Math.min(burstCfg, b.level + ((now - b.at) / 1000) * rateCfg);
      b.at = now;
      if (b.level < 1) return false;
      b.level--;
      return true;
    }
    function allowedIp(ipPlain, key) {
      try {
        if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(ipPlain)) return true;
      } catch { /* fall through */ }
      try {
        if (typeof ctx.allow === 'function') return !!ctx.allow(ipPlain);
        if (typeof ctx.tarpit?.allowance === 'function') return ctx.tarpit.allowance(key, Date.now()) !== false;
        if (typeof ctx.tarpit?.allow === 'function') return !!ctx.tarpit.allow(ipPlain);
      } catch { /* fall through to the local bucket */ }
      return bucketAllow(key, Date.now());
    }

    // ---- persona + seeded fake dataset (global, bounded) ---------------------
    const VERSION = `1.6.${21 + wInt(9, NAME, 'patch')}`;
    const pid = 1000 + wInt(60000, NAME, 'pid');
    const startedAtBoot = Date.now();
    const store = new Map(); // key -> {flags, cas, data, expiresAt}
    let casNext = 1 + wInt(1000000000, NAME, 'cas-base');
    const stats = {
      cmdGet: 0, cmdSet: 0, cmdDelete: 0, cmdIncr: 0, cmdDecr: 0, cmdFlush: 0,
      getHits: 0, getMisses: 0, deletes: 0, evictions: 0, connections: 0,
    };
    function putEntry(key, entry) {
      if (!store.has(key) && store.size >= MAX_KEYS) {
        store.delete(store.keys().next().value);
        stats.evictions++;
      }
      entry.cas = casNext++;
      store.set(key, entry);
    }
    function liveEntry(key) {
      const e = store.get(key);
      if (!e) return null;
      if (e.expiresAt && e.expiresAt <= Date.now()) { store.delete(key); return null; }
      return e;
    }
    function expiryFor(exptime) {
      if (!exptime) return 0;
      const at = exptime > 2592000 ? exptime * 1000 : Date.now() + exptime * 1000;
      return at;
    }
    function seedDataset() {
      const seeded = [];
      const put = (key, text) => { putEntry(key, { flags: 0, data: B(text), expiresAt: 0 }); seeded.push(key); };
      const p0 = personFor(wInt(9000, NAME, 'person-n', 0), 'seed0');
      put(`session:${p0.login}:${wHex(8, NAME, 'seal', 0)}`,
        JSON.stringify({ uid: wInt(100000, NAME, 'uid', 0), name: p0.name, email: p0.email, team: p0.team }));
      const p1 = personFor(wInt(9000, NAME, 'person-n', 1), 'seed1');
      put(`cache:user:${wInt(100000, NAME, 'cache-n', 1)}`,
        JSON.stringify({ id: wInt(1000000, NAME, 'cache-id', 1), name: p1.name, plan: wPick(['basic', 'pro', 'team'], NAME, 'plan', 1), active: wChance(0.8, NAME, 'active', 1) }));
      const sku = wHex(6, NAME, 'sku', 2).toUpperCase();
      put(`product:${sku}`,
        JSON.stringify({ sku, name: wPick(['crate', 'pallet', 'sensor', 'gateway', 'label'], NAME, 'product', 2), price: (wInt(100000, NAME, 'price', 2) / 100).toFixed(2) }));
      put(`counter:${cleanOneLine(call(W.system, NAME, 'counter-sys') || wPick(['sync', 'gateway', 'worker', 'export'], NAME, 'counter-sys'), 40)}:hits`,
        String(wInt(1000000, NAME, 'counter', 3)));
      put('deploy:notes', `Maintenance notes: mail schedule lives at ${wHostName('mail')}; database ${wHostName('db')}; see the team board.`);
      put('config:feature:beta-ui', wChance(0.5, NAME, 'feature-on') ? 'on' : 'off');
      return seeded;
    }
    const seededKeys = seedDataset();

    // ---- stats replies ---------------------------------------------------------
    function statsLines() {
      const uptime = Math.max(0, Math.floor((Date.now() - startedAtBoot) / 1000));
      let bytesUsed = 0;
      for (const e of store.values()) bytesUsed += e.data.length + 96;
      const lines = [
        ['pid', pid], ['pointer_size', 64], ['rusage_user', '0.123456'], ['rusage_system', '0.234567'],
        ['uptime', uptime], ['time', Math.floor(Date.now() / 1000)], ['version', VERSION],
        ['libevent', '2.1.12-stable'], ['accepting_conns', 1],
        ['curr_connections', Math.max(1, sockets.size)], ['total_connections', stats.connections],
        ['curr_items', store.size], ['total_items', stats.cmdSet + seededKeys.length],
        ['bytes', bytesUsed], ['cmd_get', stats.cmdGet], ['cmd_set', stats.cmdSet],
        ['cmd_flush', stats.cmdFlush], ['cmd_delete', stats.cmdDelete],
        ['cmd_incr', stats.cmdIncr], ['cmd_decr', stats.cmdDecr],
        ['get_hits', stats.getHits], ['get_misses', stats.getMisses],
        ['delete_hits', stats.deletes], ['evictions', stats.evictions],
        ['limit_maxbytes', 67108864], ['threads', 4],
      ];
      return lines.map(([k, v]) => `STAT ${k} ${v}\r\n`).join('') + 'END\r\n';
    }
    function slabsLines() {
      const out = [
        'STAT 1:chunk_size 96', 'STAT 1:chunks_per_page 21845', 'STAT 1:total_pages 1',
        'STAT 1:total_chunks 21845', `STAT 1:used_chunks ${store.size}`,
        `STAT 1:free_chunks ${Math.max(0, 21845 - store.size)}`,
        `STAT 1:get_hits ${stats.getHits}`, `STAT 1:cmd_set ${stats.cmdSet}`,
        'STAT 1:delete_hits 0', 'STAT 1:incr_hits 0', 'STAT 1:decr_hits 0', 'STAT 1:cas_hits 0',
        'STAT active_slabs 1', 'STAT total_malloced 1048576',
      ];
      return out.map((l) => `${l}\r\n`).join('') + 'END\r\n';
    }
    function itemsLines() {
      const uptime = Math.max(0, Math.floor((Date.now() - startedAtBoot) / 1000));
      return `STAT items:1:number ${store.size}\r\nSTAT items:1:age ${uptime}\r\nSTAT items:1:evicted ${stats.evictions}\r\nSTAT items:1:evicted_nonzero 0\r\nSTAT items:1:outofmemory 0\r\nEND\r\n`;
    }

    // ---- command dispatch ---------------------------------------------------------
    // Returns {reply: Buffer|string|null, close?, fields} for one complete
    // command. Storage commands return {pending} instead and finish in
    // finishStorage() once the data block arrives.
    const STORAGE = new Set(['set', 'add', 'replace', 'cas', 'append', 'prepend']);
    function validKey(key) {
      return typeof key === 'string' && key.length > 0 && Buffer.byteLength(key, 'latin1') <= MAX_KEY_BYTES && !/[\x00-\x20\x7f]/.test(key);
    }
    function evictIfExpired(key) { return liveEntry(key); }

    function dispatch(s, tokens) {
      const rawCmd = tokens[0] || '';
      const cmd = rawCmd.toLowerCase();
      const keyTok = tokens[1] || null;
      const base = { cmd: cleanOneLine(rawCmd, 32).toLowerCase(), key: keyTok ? censorText(keyTok, MAX_KEY_BYTES) : null };
      const done = (reply, fields = {}, extra = {}) => ({ reply, fields: { ...base, ...fields }, ...extra });

      if (cmd === 'version') {
        if (tokens.length !== 1) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        return done(`VERSION ${VERSION}\r\n`, { result: 'ok', status: 200, outcome: 'ok' });
      }
      if (cmd === 'quit') {
        if (tokens.length !== 1) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        return done(null, { result: 'quit', status: 200, outcome: 'quit' }, { close: true });
      }
      if (cmd === 'stats') {
        const sub = tokens[1] ? tokens[1].toLowerCase() : null;
        if (tokens.length === 1) return done(statsLines(), { result: 'ok', status: 200, outcome: 'ok', stats: 'all' });
        if (tokens.length === 2 && sub === 'slabs') return done(slabsLines(), { result: 'ok', status: 200, outcome: 'ok', stats: 'slabs' });
        if (tokens.length === 2 && sub === 'items') return done(itemsLines(), { result: 'ok', status: 200, outcome: 'ok', stats: 'items' });
        return done('SERVER_ERROR no such command\r\n', { result: 'error', status: 500, outcome: 'malformed', stats: sub ? cleanOneLine(sub, 32) : null });
      }
      if (cmd === 'flush_all') {
        let delay = 0;
        let noreply = false;
        let ok = true;
        for (let i = 1; i < tokens.length; i++) {
          if (tokens[i] === 'noreply') noreply = true;
          else if (parseUint(tokens[i]) !== null && i === 1) delay = Number(tokens[i]);
          else ok = false;
        }
        if (!ok) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        store.clear();
        stats.cmdFlush++;
        return done(noreply ? null : 'OK\r\n', { result: 'ok', status: 200, outcome: 'ok', delay });
      }
      if (cmd === 'get' || cmd === 'gets') {
        if (tokens.length < 2 || tokens.slice(1).some((k) => !validKey(k))) {
          return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        }
        stats.cmdGet++;
        const withCas = cmd === 'gets';
        const parts = [];
        let hits = 0;
        for (const key of tokens.slice(1)) {
          const e = evictIfExpired(key);
          if (e) {
            hits++;
            parts.push(B(`VALUE ${key} ${e.flags} ${e.data.length}${withCas ? ` ${e.cas}` : ''}\r\n`), e.data, B('\r\n'));
          }
        }
        stats.getHits += hits;
        stats.getMisses += (tokens.length - 1) - hits;
        parts.push(B('END\r\n'));
        return done(Buffer.concat(parts), {
          result: hits ? 'hit' : 'miss', status: hits ? 200 : 404,
          outcome: hits ? 'ok' : 'miss', hits, misses: (tokens.length - 1) - hits,
          keys: tokens.slice(1, 9).map((k) => censorText(k, MAX_KEY_BYTES)),
        });
      }
      if (cmd === 'delete') {
        let noreply = false;
        const args = tokens.slice(1);
        if (args.length === 2 && args[1] === 'noreply') { noreply = true; args.pop(); }
        if (args.length !== 1 || !validKey(args[0])) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        stats.cmdDelete++;
        const existed = !!evictIfExpired(args[0]);
        if (existed) { store.delete(args[0]); stats.deletes++; }
        return done(noreply ? null : (existed ? 'DELETED\r\n' : 'NOT_FOUND\r\n'), {
          result: existed ? 'deleted' : 'miss', status: existed ? 200 : 404, outcome: existed ? 'ok' : 'miss',
        });
      }
      if (cmd === 'incr' || cmd === 'decr') {
        let noreply = false;
        const args = tokens.slice(1);
        if (args.length === 3 && args[2] === 'noreply') { noreply = true; args.pop(); }
        const delta = args.length === 2 ? parseUint(args[1]) : null;
        if (args.length !== 2 || !validKey(args[0]) || delta === null) {
          return done('CLIENT_ERROR bad command line format\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        }
        if (cmd === 'incr') stats.cmdIncr++; else stats.cmdDecr++;
        const e = evictIfExpired(args[0]);
        if (!e) return done(noreply ? null : 'NOT_FOUND\r\n', { result: 'miss', status: 404, outcome: 'miss' });
        const curText = e.data.toString('latin1');
        if (!/^\d+$/.test(curText)) {
          return done(noreply ? null : 'CLIENT_ERROR cannot increment or decrement non-numeric value\r\n',
            { result: 'error', status: 400, outcome: 'malformed' });
        }
        const MOD = 1n << 64n;
        let cur = BigInt(curText);
        cur = cmd === 'incr' ? (cur + BigInt(delta)) % MOD : (cur > BigInt(delta) ? cur - BigInt(delta) : 0n);
        store.set(args[0], { ...e, data: B(cur.toString()), cas: casNext++ });
        return done(noreply ? null : `${cur.toString()}\r\n`, {
          result: 'ok', status: 200, outcome: 'ok', valueLen: Buffer.byteLength(cur.toString()),
        });
      }
      if (STORAGE.has(cmd)) {
        // set/add/replace/append/prepend: <key> <flags> <exptime> <bytes> [noreply]
        // cas: <key> <flags> <exptime> <bytes> <cas> [noreply]
        const need = cmd === 'cas' ? 6 : 5;
        let noreply = false;
        const args = tokens.slice();
        if (args.length === need + 1 && args[args.length - 1] === 'noreply') { noreply = true; args.pop(); }
        const flags = args.length >= need ? parseUint(args[2]) : null;
        const exptime = args.length >= need ? parseUint(args[3]) : null;
        const bytelen = args.length >= need ? parseUint(args[4]) : null;
        const casTok = cmd === 'cas' && args.length >= need ? parseUint(args[5]) : null;
        const headerOk = args.length === need && validKey(args[1] || '')
          && flags !== null && flags <= 65535 && exptime !== null && bytelen !== null
          && (cmd !== 'cas' || casTok !== null);
        if (!headerOk) {
          const discard = bytelen !== null && bytelen <= maxItemCfg;
          return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' },
            discard ? { pending: { cmd, key: args[1] || '', flags: 0, exptime: 0, bytelen, noreply: true, casTok: null, discard: true } } : {});
        }
        if (bytelen > maxItemCfg) {
          return done('SERVER_ERROR object too large for caching\r\n',
            { result: 'error', status: 500, outcome: 'too-large' }, { close: true });
        }
        return done(null, { result: 'pending', status: 0, outcome: 'pending', bytes: bytelen },
          { pending: { cmd, key: args[1], flags, exptime, bytelen, noreply, casTok } });
      }
      // Minimal meta subset: mg/ms/md/mn.
      if (cmd === 'mg' || cmd === 'ms' || cmd === 'md' || cmd === 'mn') {
        return dispatchMeta(s, tokens, cmd, base, done);
      }
      return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
    }

    function dispatchMeta(s, tokens, cmd, base, done) {
      if (cmd === 'mn') {
        return done('MN\r\n', { ...base, result: 'ok', status: 200, outcome: 'ok' });
      }
      if (cmd === 'mg') {
        const key = tokens[1] || '';
        if (tokens.length < 2 || !validKey(key)) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        stats.cmdGet++;
        const e = evictIfExpired(key);
        if (!e) { stats.getMisses++; return done('EN\r\n', { result: 'miss', status: 404, outcome: 'miss' }); }
        stats.getHits++;
        return done(Buffer.concat([B(`VA ${e.data.length}\r\n`), e.data, B('\r\n')]),
          { result: 'hit', status: 200, outcome: 'ok', hits: 1, misses: 0 });
      }
      if (cmd === 'md') {
        const key = tokens[1] || '';
        if (tokens.length < 2 || !validKey(key)) return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' });
        stats.cmdDelete++;
        const existed = !!evictIfExpired(key);
        if (existed) { store.delete(key); stats.deletes++; }
        return done(existed ? 'HD\r\n' : 'EN\r\n', {
          result: existed ? 'deleted' : 'miss', status: existed ? 200 : 404, outcome: existed ? 'ok' : 'miss',
        });
      }
      // ms <key> <len> [..]\r\n<data>  (meta store, data block follows)
      const key = tokens[1] || '';
      const bytelen = tokens.length >= 3 ? parseUint(tokens[2]) : null;
      if (tokens.length < 3 || !validKey(key) || bytelen === null) {
        const discard = bytelen !== null && bytelen <= maxItemCfg;
        return done('ERROR\r\n', { result: 'error', status: 400, outcome: 'malformed' },
          discard ? { pending: { cmd: 'set', key, flags: 0, exptime: 0, bytelen, noreply: true, casTok: null, discard: true } } : {});
      }
      if (bytelen > maxItemCfg) {
        return done('SERVER_ERROR object too large for caching\r\n', { result: 'error', status: 500, outcome: 'too-large' }, { close: true });
      }
      return done(null, { result: 'pending', status: 0, outcome: 'pending', bytes: bytelen },
        { pending: { cmd: 'set', meta: true, key, flags: 0, exptime: 0, bytelen, noreply: false, casTok: null } });
    }

    function finishStorage(p, data) {
      const { cmd, key, flags, exptime, casTok, noreply, discard, meta } = p;
      const replyFor = (text) => {
        if (discard || noreply) return null;
        if (meta) return text === 'STORED\r\n' ? 'HD\r\n' : (text === 'NOT_STORED\r\n' ? 'NS\r\n' : text);
        return text;
      };
      if (discard) return { reply: null, fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'discarded', status: 400, outcome: 'malformed', bytes: data.length } };
      const existing = evictIfExpired(key);
      const storeIt = (valueData) => {
        putEntry(key, { flags, data: Buffer.from(valueData), expiresAt: expiryFor(exptime) });
        stats.cmdSet++;
      };
      if (cmd === 'add' && existing) {
        return { reply: replyFor('NOT_STORED\r\n', {}), fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'not-stored', status: 409, outcome: 'exists', bytes: data.length } };
      }
      if (cmd === 'replace' && !existing) {
        return { reply: replyFor('NOT_STORED\r\n', {}), fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'not-stored', status: 409, outcome: 'miss', bytes: data.length } };
      }
      if ((cmd === 'append' || cmd === 'prepend') && !existing) {
        return { reply: replyFor('NOT_FOUND\r\n', {}), fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'miss', status: 404, outcome: 'miss', bytes: data.length } };
      }
      if (cmd === 'cas') {
        if (!existing) {
          return { reply: replyFor('NOT_FOUND\r\n', {}), fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'miss', status: 404, outcome: 'miss', bytes: data.length } };
        }
        if (existing.cas !== casTok) {
          return { reply: replyFor('EXISTS\r\n', {}), fields: { cmd, key: censorText(key, MAX_KEY_BYTES), result: 'exists', status: 409, outcome: 'exists', bytes: data.length } };
        }
      }
      if (cmd === 'append') storeIt(Buffer.concat([existing.data, data]));
      else if (cmd === 'prepend') storeIt(Buffer.concat([data, existing.data]));
      else storeIt(data);
      const entry = liveEntry(key);
      return {
        reply: replyFor('STORED\r\n', {}),
        fields: {
          cmd, key: censorText(key, MAX_KEY_BYTES), result: 'stored', status: 200, outcome: 'ok',
          bytes: data.length, cas: entry ? entry.cas : null,
        },
      };
    }

    // ---- socket lifecycle ---------------------------------------------------------
    const server = createServer({ allowHalfOpen: true });
    server.maxConnections = Math.max(64, maxActiveCfg * 4);
    let actualPort = portWant;
    let closing = false;
    let closePromise = null;
    let connSeq = 0;
    const bootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts
    const sockets = new Set();
    const inflight = new Set();
    function track(p) {
      inflight.add(p);
      const fin = () => inflight.delete(p);
      p.then(fin, fin);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(p); } catch { /* optional */ }
      try { if (typeof ctx.tarpit?.track === 'function') ctx.tarpit.track(p); } catch { /* optional */ }
      return p;
    }

    function handleConnection(socket) {
      const ipPlain = (() => { try { return String(plainIpFn(socket.remoteAddress || '')); } catch { return plainIp(socket.remoteAddress || ''); } })();
      const key = keyOf(ipPlain);
      const sid = sidOf(ipPlain, key);
      const conn = `tcp-${bootTag}-${++connSeq}`;
      const startedAt = Date.now();
      stats.connections++;
      const s = {
        socket, key, sid, conn, startedAt,
        buf: Buffer.alloc(0), pending: null, cmds: 0,
        bytesIn: 0, bytesOut: 0, closed: false, chain: Promise.resolve(),
        idleTimer: null, doneResolve: null, donePromise: null,
      };
      s.donePromise = new Promise((r) => { s.doneResolve = r; });
      sockets.add(socket);
      track(s.donePromise);
      const baseEvent = (extra = {}) => ({
        ts: startedAt, rid: randomUUID(), sid, ip: key, srcIp: ipPlain,
        proto: NAME, port: actualPort, transport: 'tcp', conn,
        method: 'CMD', host: NAME, path: '/memcached/cmd', ...extra,
      });
      const armIdle = () => {
        if (s.idleTimer) clearTimeout(s.idleTimer);
        if (!(idleMsCfg > 0)) return;
        s.idleTimer = setTimeout(() => { try { socket.destroy(); } catch { /* gone */ } }, idleMsCfg);
        s.idleTimer.unref?.();
      };
      const emitCmd = (fields) => {
        emitFn(baseEvent({
          durationMs: Date.now() - startedAt,
          bytesIn: s.bytesIn, bytesOut: s.bytesOut, bytes: s.bytesOut,
          ...fields,
        }));
        captureFn({
          ts: Date.now(), rid: s.rid || randomUUID(), sid, ip: key, srcIp: ipPlain,
          port: socket.remotePort || 0, conn, proto: NAME,
          cmd: fields.cmd || null, key: fields.key || null,
          bytesIn: s.bytesIn, bytesOut: s.bytesOut,
        });
      };
      function writeReply(reply, fields, closeAfter) {
        if (reply !== null && reply !== undefined && !socket.destroyed && socket.writable) {
          const buf = Buffer.isBuffer(reply) ? reply : B(reply);
          s.bytesOut += buf.length;
          socket.write(buf);
        }
        emitCmd(fields);
        if (closeAfter && !socket.destroyed) {
          try { socket.end(); } catch { /* gone */ }
        }
      }
      function queueWork(fn) {
        const task = s.chain.then(fn, fn).then(() => {}, () => {});
        s.chain = task;
        track(task);
      }

      function processBuffer() {
        // Consume as many complete commands as the buffer currently holds.
        for (;;) {
          if (s.pending) {
            const need = s.pending.bytelen + 2;
            if (s.buf.length < need) return;
            const data = Buffer.from(s.buf.subarray(0, s.pending.bytelen));
            const crlf = s.buf[s.pending.bytelen] === 0x0d && s.buf[s.pending.bytelen + 1] === 0x0a;
            s.buf = s.buf.subarray(need);
            const p = s.pending;
            s.pending = null;
            if (!crlf) {
              queueWork(async () => {
                await tarpitWait('memcached', 10);
                writeReply('ERROR\r\n', { cmd: p.cmd, key: censorText(p.key, MAX_KEY_BYTES), result: 'error', status: 400, outcome: 'malformed', bytes: data.length });
              });
              continue;
            }
            const r = finishStorage(p, data);
            queueWork(async () => {
              await tarpitWait('memcached', 10);
              writeReply(r.reply, r.fields, false);
            });
            continue;
          }
          const lf = s.buf.indexOf(0x0a);
          if (lf < 0) {
            if (s.buf.length > MAX_LINE) {
              s.buf = Buffer.alloc(0);
              queueWork(async () => {
                writeReply('SERVER_ERROR line too long\r\n', { cmd: null, key: null, result: 'error', status: 400, outcome: 'too-big' }, true);
              });
            }
            return;
          }
          const end = lf > 0 && s.buf[lf - 1] === 0x0d ? lf - 1 : lf;
          const line = s.buf.toString('latin1', 0, end);
          s.buf = s.buf.subarray(lf + 1);
          if (line.length === 0) continue; // blank probes are ignored
          if (s.cmds >= MAX_COMMANDS) {
            queueWork(async () => { writeReply(null, { cmd: null, key: null, result: 'error', status: 429, outcome: 'too-many-commands' }, true); });
            return;
          }
          s.cmds++;
          const tokens = line.trim().split(/\s+/).filter(Boolean);
          if (!tokens.length) continue;
          const r = dispatch(s, tokens);
          if (r.pending) s.pending = r.pending;
          const reply = r.reply;
          const fields = r.fields;
          const closeAfter = !!r.close;
          queueWork(async () => {
            await tarpitWait('memcached', fields.cmd === 'stats' ? 20 : 8);
            writeReply(reply, fields, closeAfter);
          });
          if (closeAfter) return;
        }
      }

      socket.setNoDelay?.(true);
      socket.on('data', (chunk) => {
        if (s.closed || closing) return;
        s.bytesIn += chunk.length;
        armIdle();
        s.buf = s.buf.length ? Buffer.concat([s.buf, chunk]) : Buffer.from(chunk);
        try { processBuffer(); } catch { try { socket.destroy(); } catch { /* gone */ } }
      });
      socket.on('end', () => {
        // Peer half-closed: still flush queued replies, then end our side.
        s.chain.then(() => { if (!socket.destroyed && socket.writable) try { socket.end(); } catch { /* gone */ } });
      });
      socket.on('error', () => { /* close settles the session */ });
      socket.on('close', () => {
        s.closed = true;
        if (s.idleTimer) clearTimeout(s.idleTimer);
        sockets.delete(socket);
        inflight.delete(s.donePromise);
        s.doneResolve();
      });
      armIdle();
      if (!allowedIp(ipPlain, key)) {
        emitFn(baseEvent({
          durationMs: 0, bytesIn: 0, bytesOut: 0, bytes: 0,
          cmd: null, key: null, result: 'refused', status: 429, outcome: 'refused',
        }));
        try { socket.destroy(); } catch { /* gone */ }
      }
    }

    server.on('connection', (socket) => {
      try { handleConnection(socket); } catch { try { socket.destroy(); } catch { /* gone */ } }
    });
    server.on('error', () => {});
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      try {
        server.listen(portWant, hostWant, () => {
          server.off('error', rejectListen);
          const addr = server.address();
          if (addr && typeof addr === 'object') actualPort = addr.port;
          resolveListen();
        });
      } catch (e) { server.off('error', rejectListen); rejectListen(e); }
    });

    async function drainSessions(deadlineMs) {
      const limit = (typeof deadlineMs === 'number' && deadlineMs >= 0) ? deadlineMs : drainMsCfg;
      if (inflight.size && limit > 0) {
        let timer;
        await Promise.race([
          Promise.allSettled([...inflight]),
          new Promise((r) => { timer = setTimeout(r, limit); timer.unref?.(); }),
        ]);
        clearTimeout(timer);
      }
      for (const sock of [...sockets]) { try { sock.destroy(); } catch { /* gone */ } }
      if (inflight.size) await Promise.allSettled([...inflight]);
    }
    const closeFn = () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        try { server.close(() => {}); } catch { /* ignore */ }
        await drainSessions(drainMsCfg);
        try { server.close(() => {}); } catch { /* ignore */ }
        buckets.clear();
      })();
      return closePromise;
    };
    closeFn.port = actualPort;
    closeFn.server = server;
    closeFn.close = closeFn;
    closeFn.drain = async (ms) => { await drainSessions(ms); };
    closeFn.flush = () => {};
    closeFn.address = () => server.address();
    closeFn.seededKeys = [...seededKeys];
    closeFn.store = store;
    return closeFn;
  },
};

export { memcached };
export default memcached;
