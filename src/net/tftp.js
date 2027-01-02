// TFTP honeypot listener (RFC 1350 + RFC 2347/2348/2349 options subset).
//
// Contract: default export { name:'tftp', defaultPort:69, transport:'udp',
// async start(ctx) -> closeFn }; closeFn is callable and carries .port
// (plus .close/.drain/.flush/.socket/.server for handle-style callers).
//
// ctx is the shared shape from docs/specs/architecture.md section 1.3 /
// cheap-text.md section 0; every field is optional and guarded:
//   cfg                    loadConfig() result (host, domain, rate, burst,
//                          delayMs; tftp knobs: cfg.net.ports.tftp /
//                          cfg.tftpPort / cfg.tftpTimeoutMs)
//   world | seed           makeWorld()/makeSeed() results; all fake-file
//                          content derives from them (never Math.random,
//                          never the clock), so the same secret serves the
//                          same bytes after a restart
//   emit(ev)               telemetry sink (events/telemetry/record and
//                          event-array spellings are honoured too)
//   sidFor(ip)             session-id derivation (world.hex fallback)
//   clientKey(ip)          /64 grouping for IPv6 (local fallback)
//   allow(ip)              returning false drops the packet
//                          (cfg.allow.has(ip) allowlisted scanners bypass
//                          the local token bucket instead)
//   tarpit                 optional { delay(label) } for the WRQ tarpit
//   registerInflight(p)    drain tracking
//   port                   explicit listen port (0 = ephemeral, tests)
//   host                   explicit bind host (cfg.host otherwise)
//
// Behaviour (cheap-text.md section 9, with one documented narrowing):
// - The port-69 listener accepts only RRQ/WRQ. Every transfer gets a fresh
//   ephemeral dgram socket as its TID; all replies and RRQ DATA come from
//   that port, and only packets from the original client address:port are
//   honoured on it.
// - RRQ serves three seeded names only (pxelinux.cfg/default, config.txt,
//   firmware.bin), generated deterministically from world/seed, capped at
//   64 KB. Everything else is ERROR 1 (File not found). Names are lookup
//   keys only: no filesystem is ever read or written.
// - WRQ is an accept-and-discard sink (never written anywhere) capped at
//   1 MiB, ACKed per block. `..` segments and absolute paths are ERROR 2.
//   Documented decision: any other sanitized name is accepted into the
//   sink, not only `incoming/`-prefixed ones; `incoming/...` works too.
// - Modes: octet and netascii (CRLF folding on the wire, CR NUL accepted
//   on upload). `mail` and every other mode are ERROR 4.
// - Options: blksize clamped to 512..1468, timeout echoed clamped to
//   1..255 s (the internal retransmit wait is capped at 5 s, or
//   cfg.tftpTimeoutMs when set), tsize answered with the real size on RRQ
//   and echoed on WRQ when within the sink cap. Unknown options are
//   ignored; OACK is sent only when at least one option was accepted.
// - Retransmit policy (minimal): exactly one block is outstanding. On
//   timeout the same unACKed packet is resent, at most 5 retries, then
//   the transfer is dropped. A duplicate ACK never advances twice; a
//   duplicate WRQ DATA is re-ACKed but never double-counted.
// - Amplification guard: replies go only to the requester, at most one
//   DATA block per ACK, inbound packets under 4 bytes are dropped, an
//   inbound ERROR is never answered, listener ERROR 4 replies are small
//   (<32 B) and pass through the per-clientKey token bucket (cfg.rate /
//   cfg.burst, defaults 20/s + burst 40), at most 8 concurrent transfers
//   per clientKey and 256 globally.
// - Opcodes other than 1..6, and DATA/ACK/OACK arriving at the listener
//   port, get ERROR 4 from the listener; malformed RRQ/WRQ likewise.
//   Errors discovered after a transfer is created (bad mode, missing
//   file, traversal, oversize upload) come from the transfer TID socket.
//
// Events: exactly one per transfer at termination, plus one per dropped
// or refused listener packet. Fields include the section-0 base
// (ts/rid/sid/ip/proto/port/transport/conn/path) and op/opcode, filename,
// mode, blksize, timeout, tsize, blocks, bytes (payload delivered for
// RRQ, sink bytes for WRQ), bytesIn/bytesOut (wire totals), tidPort,
// durationMs, outcome/result (ok|error|timeout|too-big|refused|
// malformed|dropped|rate-limited), errorCode and status.
//
// Safety: the only sockets created are the listener and per-transfer TID
// sockets bound to the listen host; the only destinations are the
// requesting client. No fs access, no outbound connections, no relay.
import { createSocket } from 'node:dgram';
import { createHash, randomUUID } from 'node:crypto';

const OP = { RRQ: 1, WRQ: 2, DATA: 3, ACK: 4, ERROR: 5, OACK: 6 };
const OP_NAME = { 1: 'RRQ', 2: 'WRQ', 3: 'DATA', 4: 'ACK', 5: 'ERROR', 6: 'OACK' };
const ERR_TEXT = {
  0: 'Not defined',
  1: 'File not found',
  2: 'Access violation',
  3: 'Disk full or allocation exceeded',
  4: 'Illegal TFTP operation',
  5: 'Unknown transfer ID',
  6: 'File already exists',
  7: 'No such user',
  8: 'Transfer timeout',
};
const DEFAULT_BLKSIZE = 512;
const MIN_BLKSIZE = 512;
const MAX_BLKSIZE = 1468;
const MAX_FILE_BYTES = 64 * 1024;
const WRQ_CAP_BYTES = 1024 * 1024;
const MAX_PACKET_BYTES = 4096;
const MAX_FILENAME_CHARS = 255;
const MAX_RETRIES = 5; // retries after the first send of a block
const MAX_SENDS = MAX_RETRIES + 1;
const DEFAULT_TIMEOUT_SEC = 5;
const MAX_INTERNAL_TIMEOUT_MS = 5000;
const MAX_TRANSFER_MS = 120000;
const PER_IP_MAX_TRANSFERS = 8;
const GLOBAL_MAX_TRANSFERS = 256;
const KNOWN_FILES = new Set(['pxelinux.cfg/default', 'config.txt', 'firmware.bin']);

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const pickNumber = (...values) => {
  for (const v of values) if (isNum(Number(v)) && Number(v) > 0) return Number(v);
  return null;
};
const sleep = (ms) => new Promise((done) => { const t = setTimeout(done, ms); t.unref?.(); });
const hashDigest = (...key) => createHash('sha256').update(JSON.stringify(key)).digest();

// Same /64 unit and address spelling as the HTTP trap / DNS listener.
function plainIp(ip) {
  return String(ip || '').replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^::ffff:/i, '');
}
function clientKeyOf(ip) {
  const text = plainIp(ip);
  if (!text.includes(':')) return text;
  const [head, tail] = text.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
const capText = (value, max) => String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '?').slice(0, max);

// ---- wire helpers ----
const head2 = (op) => { const b = Buffer.alloc(2); b.writeUInt16BE(op, 0); return b; };
const errorPacket = (code, text) => Buffer.concat([
  head2(OP.ERROR),
  (() => { const b = Buffer.alloc(2); b.writeUInt16BE(code & 0xffff, 0); return b; })(),
  Buffer.from(capText(text || ERR_TEXT[code] || ERR_TEXT[0], 100), 'latin1'),
  Buffer.from([0]),
]);
const ackPacket = (block) => Buffer.concat([head2(OP.ACK), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(block & 0xffff, 0); return b; })()]);
const dataPacket = (block, payload) => Buffer.concat([head2(OP.DATA), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(block & 0xffff, 0); return b; })(), payload]);
const oackPacket = (pairs) => Buffer.concat([
  head2(OP.OACK),
  ...pairs.flatMap(([k, v]) => [Buffer.from(String(k), 'latin1'), Buffer.from([0]), Buffer.from(String(v), 'latin1'), Buffer.from([0])]),
]);

function parseRequest(buf) {
  const nameEnd = buf.indexOf(0, 2);
  if (nameEnd < 0) throw Object.assign(new Error('filename-not-terminated'), { code: 'malformed' });
  const filename = buf.subarray(2, nameEnd).toString('latin1');
  const modeEnd = buf.indexOf(0, nameEnd + 1);
  if (modeEnd < 0) throw Object.assign(new Error('mode-not-terminated'), { code: 'malformed' });
  const mode = buf.subarray(nameEnd + 1, modeEnd).toString('latin1');
  const options = [];
  let pos = modeEnd + 1;
  while (pos < buf.length) {
    const nameStop = buf.indexOf(0, pos);
    if (nameStop < 0) break;
    const optName = buf.subarray(pos, nameStop).toString('latin1');
    const valStop = buf.indexOf(0, nameStop + 1);
    if (valStop < 0) break;
    options.push([optName, buf.subarray(nameStop + 1, valStop).toString('latin1')]);
    pos = valStop + 1;
  }
  return { filename, mode, options };
}

const toNetascii = (buf) => Buffer.from(
  buf.toString('latin1').replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '\r\n'),
  'latin1',
);
const fromNetasciiLength = (buf) => Buffer.from(
  buf.toString('latin1').replace(/\r\n/g, '\n').replace(/\r\u0000/g, '\r'),
  'latin1',
).length;

// Names are lookup keys only; nothing here ever touches a filesystem.
const normalizeLookup = (raw) => {
  let s = String(raw || '').trim().replace(/\\/g, '/');
  while (s.startsWith('./')) s = s.slice(2);
  s = s.replace(/^\/+/, '');
  while (s.startsWith('./')) s = s.slice(2);
  return s.replace(/\/{2,}/g, '/');
};
const isTraversalOrAbsolute = (raw) => {
  const s = String(raw || '').trim().replace(/\\/g, '/');
  if (s.startsWith('/')) return true;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return true; // drive or scheme-shaped
  return s.split('/').includes('..');
};

const tftp = {
  name: 'tftp',
  defaultPort: 69,
  transport: 'udp',

  async start(ctx = {}) {
    const cfg = ctx.cfg || ctx.config || ctx.conf || {};
    const world = ctx.world || cfg.world || {};
    const seedObj = ctx.seed || world.seed || cfg.seed || null;
    const bootTag = randomUUID().slice(0, 8); // stats conn keys must not repeat across restarts

    const emitFn = typeof ctx.emit === 'function' ? (ev) => ctx.emit(ev)
      : Array.isArray(ctx.events) ? (ev) => ctx.events.push(ev)
        : typeof ctx.events?.emit === 'function' ? (ev) => ctx.events.emit(ev)
          : typeof ctx.events?.record === 'function' ? (ev) => ctx.events.record(ev)
            : typeof ctx.telemetry?.record === 'function' ? (ev) => ctx.telemetry.record(ev)
              : typeof ctx.record === 'function' ? (ev) => ctx.record(ev)
                : () => {};
    const clientKeyFn = typeof ctx.clientKey === 'function' ? (ip) => ctx.clientKey(ip)
      : typeof ctx.tarpit?.clientKey === 'function' ? (ip) => ctx.tarpit.clientKey(ip)
        : clientKeyOf;

    // Deterministic derivation: world/seed first, stable hash fallback.
    const primaryHex = typeof world.hex === 'function' ? world.hex : typeof seedObj?.hex === 'function' ? seedObj.hex : null;
    const primaryInt = typeof world.int === 'function' ? world.int : typeof seedObj?.int === 'function' ? seedObj.int : null;
    const deriveHex = (n, ...key) => {
      try {
        const v = primaryHex ? primaryHex(n, ...key) : null;
        if (typeof v === 'string') {
          const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
          if (clean.length >= n) return clean.slice(0, n);
        }
      } catch { /* fall through to the hash derivation */ }
      let out = '';
      for (let i = 0; out.length < n; i++) out += hashDigest('tftp-fallback-hex', ...key, i).toString('hex');
      return out.slice(0, n);
    };
    const deriveInt = (max, ...key) => {
      if (!(max > 0)) return 0;
      try {
        const v = primaryInt ? Number(primaryInt(max, ...key)) : NaN;
        if (Number.isFinite(v)) return ((Math.floor(v) % max) + max) % max;
      } catch { /* fall through */ }
      return hashDigest('tftp-fallback-int', max, ...key).readUInt32BE(0) % max;
    };

    const cleanDomain = (v) => (typeof v === 'string' ? v.trim().toLowerCase().replace(/:\d+$/, '').replace(/^\.+/, '').replace(/\.$/, '') : '');
    const baseCandidate = cleanDomain(world.base || world.domain || cfg.domain || ctx.domain || cfg.base);
    const base = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(baseCandidate) ? baseCandidate : 'example.test';
    const companyName = capText(world.company || cfg.company || 'Tarnwick Freight', 60) || 'Tarnwick Freight';

    // ---- deterministic fake files (the whole catalogue) ----
    const fileCache = new Map();
    const fileContent = (name) => {
      let hit = fileCache.get(name);
      if (hit) return hit;
      let buf;
      if (name === 'firmware.bin') {
        const size = clamp(2048 + deriveInt(4096, 'tftp', 'file-size', name) + 37, 512, MAX_FILE_BYTES);
        const parts = [Buffer.from('TFW1', 'latin1')];
        let have = 4, chunk = 0;
        while (have < size) {
          const piece = Buffer.from(deriveHex(1024, 'tftp', name, 'chunk', chunk++), 'hex');
          parts.push(piece);
          have += piece.length;
        }
        buf = Buffer.concat(parts).subarray(0, size);
      } else if (name === 'pxelinux.cfg/default') {
        const target = 480 + deriveInt(720, 'tftp', 'file-size', name);
        const lines = [
          'DEFAULT menu.c32',
          'PROMPT 0',
          'TIMEOUT 50',
          `LABEL linux`,
          ` MENU LABEL Linux (srv.${base})`,
          ` KERNEL vmlinuz-${deriveHex(8, 'tftp', name, 'kernel')}`,
          ` APPEND initrd=initrd.img-${deriveHex(4, 'tftp', name, 'initrd')} root=/dev/nfs nfsroot=10.${deriveInt(224, 'tftp', name, 'ip')}.0.1:/tftpboot rw quiet`,
          'LABEL rescue',
          ' KERNEL memtest.bin',
          ` APPEND boot=${deriveHex(16, 'tftp', name, 'rescue')}`,
        ];
        let text = lines.join('\n') + '\n';
        for (let i = 0; Buffer.byteLength(text) < target; i++) text += `# ${deriveHex(48, 'tftp', name, 'filler', i)}\n`;
        buf = Buffer.from(text, 'utf8');
      } else { // config.txt
        const target = 720 + deriveInt(960, 'tftp', 'file-size', name);
        let login = 'admin';
        try {
          const person = typeof world.person === 'function' ? world.person(deriveInt(9000, 'tftp', name, 'person')) : null;
          if (person && typeof person.login === 'string' && person.login) login = capText(person.login, 64);
        } catch { /* keep the default login */ }
        const lines = [
          `# srv.${base} configuration`,
          `hostname=srv.${base}`,
          `domain=${base}`,
          `company=${companyName}`,
          `admin=${login}`,
          `api_key=${deriveHex(32, 'tftp', name, 'api-key')}`,
          `installer_token=${deriveHex(32, 'tftp', name, 'installer-token')}`,
          `next_server=srv.${base}`,
          `firmware_checksum=${deriveHex(16, 'tftp', name, 'checksum')}`,
        ];
        let text = lines.join('\n') + '\n';
        for (let i = 0; Buffer.byteLength(text) < target; i++) text += `option_${i}=${deriveHex(40, 'tftp', name, 'filler', i)}\n`;
        buf = Buffer.from(text, 'utf8');
      }
      if (buf.length > MAX_FILE_BYTES) buf = buf.subarray(0, MAX_FILE_BYTES);
      fileCache.set(name, buf);
      return buf;
    };

    // ---- per-clientKey token bucket (cfg.rate/burst, DNS-style defaults) ----
    const ratePerSec = pickNumber(cfg.tftpRate, cfg.net?.tftpRate, cfg.net?.rate, cfg.rate) ?? 20;
    const burst = pickNumber(cfg.tftpBurst, cfg.net?.tftpBurst, cfg.net?.burst, cfg.burst) ?? 40;
    const buckets = new Map();
    const allowPacket = (key, plain, now) => {
      try {
        if (cfg.allow && typeof cfg.allow.has === 'function' && cfg.allow.has(plain)) return true;
      } catch { /* an unusable allowlist never blocks serving */ }
      try {
        if (typeof ctx.allow === 'function' && ctx.allow(key) === false) return false;
      } catch { /* allow errors do not kill the listener */ }
      let bucket = buckets.get(key);
      if (!bucket) {
        if (buckets.size >= 20000) buckets.delete(buckets.keys().next().value);
        bucket = { level: burst, at: now };
        buckets.set(key, bucket);
      }
      bucket.level = Math.min(burst, bucket.level + ((now - bucket.at) / 1000) * ratePerSec);
      bucket.at = now;
      if (bucket.level < 1) return false;
      bucket.level--;
      return true;
    };

    const sidCache = new Map();
    const sidForKey = (plain, key) => {
      let sid = sidCache.get(key);
      if (sid) return sid;
      try { if (typeof ctx.sidFor === 'function') sid = String(ctx.sidFor(plain)); } catch { sid = null; }
      if (!sid) { try { sid = typeof ctx.tarpit?.sidFor === 'function' ? String(ctx.tarpit.sidFor(plain)) : ''; } catch { sid = ''; } }
      if (!sid) { try { sid = typeof world.hex === 'function' ? String(world.hex(8, 'sid', key)) : ''; } catch { sid = ''; } }
      if (!sid || !/^[0-9a-f]+$/i.test(sid)) sid = deriveHex(8, 'sid', key);
      sid = capText(sid, 64);
      if (sidCache.size >= 20000) sidCache.delete(sidCache.keys().next().value);
      sidCache.set(key, sid);
      return sid;
    };

    const internalTimeoutMs = (negotiatedSec) => {
      const override = pickNumber(ctx.tftpTimeoutMs, ctx.retryMs, cfg.tftpTimeoutMs, cfg.tftpRetryMs, cfg.net?.tftpTimeoutMs);
      if (override !== null) return clamp(Math.round(override), 50, MAX_INTERNAL_TIMEOUT_MS);
      const sec = negotiatedSec !== null && negotiatedSec !== undefined ? negotiatedSec : DEFAULT_TIMEOUT_SEC;
      return clamp(Math.round(sec * 1000), 100, MAX_INTERNAL_TIMEOUT_MS);
    };
    const wrqDelayMs = () => {
      const cfgDelay = Number(cfg.delayMs);
      if (Number.isFinite(cfgDelay) && cfgDelay > 0) return Math.min(cfgDelay, 500);
      try {
        if (typeof ctx.tarpit?.delay === 'function') {
          const v = Number(ctx.tarpit.delay('tftp'));
          if (Number.isFinite(v) && v > 0) return Math.min(v, 500);
        }
      } catch { /* no tarpit delay */ }
      return 0;
    };

    const negotiate = (options, { isRrq, fileSize }) => {
      const offered = new Map();
      for (const [rawName, rawValue] of options || []) {
        const key = String(rawName).trim().toLowerCase();
        if (key && !offered.has(key)) offered.set(key, String(rawValue).trim());
      }
      const accepted = [];
      let blksize = DEFAULT_BLKSIZE;
      if (offered.has('blksize')) {
        const n = Number(offered.get('blksize'));
        if (Number.isInteger(n) && n > 0) {
          blksize = clamp(n, MIN_BLKSIZE, MAX_BLKSIZE);
          accepted.push(['blksize', String(blksize)]);
        }
      }
      let timeoutSec = null;
      if (offered.has('timeout')) {
        const n = Number(offered.get('timeout'));
        if (Number.isInteger(n) && n > 0) {
          timeoutSec = clamp(n, 1, 255);
          accepted.push(['timeout', String(timeoutSec)]);
        }
      }
      let tsize = null;
      if (offered.has('tsize')) {
        const n = Number(offered.get('tsize'));
        if (Number.isInteger(n) && n >= 0) {
          if (isRrq) { tsize = fileSize; accepted.push(['tsize', String(fileSize)]); }
          else if (n <= WRQ_CAP_BYTES) { tsize = n; accepted.push(['tsize', String(n)]); }
          // WRQ larger than the sink cap: tsize is simply not accepted.
        }
      }
      return { blksize, timeoutSec, tsize, accepted };
    };
    const candidateBlksize = (options) => {
      for (const [rawName, rawValue] of options || []) {
        if (String(rawName).trim().toLowerCase() !== 'blksize') continue;
        const n = Number(String(rawValue).trim());
        return Number.isInteger(n) && n > 0 ? clamp(n, MIN_BLKSIZE, MAX_BLKSIZE) : DEFAULT_BLKSIZE;
      }
      return DEFAULT_BLKSIZE;
    };

    // ---- lifecycle / drain tracking ----
    let closing = false;
    let closed = false;
    let boundPort = 0;
    const inflight = new Set();
    const track = (promise) => {
      inflight.add(promise);
      const done = () => inflight.delete(promise);
      promise.then(done, done);
      try { if (typeof ctx.registerInflight === 'function') ctx.registerInflight(promise); } catch { /* best-effort */ }
      return promise;
    };
    const waitInflight = async (timeoutMs) => {
      while (inflight.size) {
        const settled = Promise.allSettled([...inflight]);
        if (!(timeoutMs > 0)) { await settled; break; }
        const winner = await Promise.race([
          settled.then(() => 'settled'),
          new Promise((doneFlush) => { const t = setTimeout(() => doneFlush('timeout'), timeoutMs); t.unref?.(); }),
        ]);
        if (winner === 'timeout') break;
        timeoutMs = 0;
      }
    };

    let transferSeq = 0;
    const transfers = new Set();
    const perKeyCount = new Map();

    const makeBaseEvent = (meta, started, rid) => ({
      ts: started,
      rid,
      sid: sidForKey(meta.plain, meta.key),
      ip: meta.key,
      srcIp: meta.plain,
      proto: 'tftp',
      port: boundPort || 0,
      transport: 'udp',
      conn: meta.conn,
      method: 'QUERY',
      host: 'tftp',
      path: '/tftp',
    });
    const emitSafe = (ev) => {
      if (closed) return;
      try { emitFn(ev); } catch { /* a broken sink must not break the listener */ }
    };
    const emitListenerEvent = (meta, started, fields, bytesOut = 0) => emitSafe({
      ...makeBaseEvent(meta, started, randomUUID()),
      tidPort: boundPort || 0,
      filename: null, mode: null, blksize: null, timeout: null, timeoutSec: null, tsize: null,
      blocks: 0, bytes: 0, errorCode: null, status: null, ok: false,
      ...fields,
      bytesOut,
    });

    // ---- transfer engine ----
    const finishTransfer = (tr, { outcome, errorCode = null, errorText = null, silent = false } = {}) => {
      if (tr.done) return;
      tr.done = true;
      if (tr.timer) { clearTimeout(tr.timer); tr.timer = null; }
      transfers.delete(tr);
      const left = (perKeyCount.get(tr.key) || 1) - 1;
      if (left <= 0) perKeyCount.delete(tr.key); else perKeyCount.set(tr.key, left);
      try { tr.socket?.close(); } catch { /* already closed */ }
      if (silent || closed) return;
      emitSafe({
        ts: tr.startedAt,
        rid: tr.rid,
        sid: tr.sid,
        ip: tr.key,
        srcIp: tr.plain,
        proto: 'tftp',
        port: boundPort || 0,
        transport: 'udp',
        conn: tr.conn,
        method: tr.op,
        host: 'tftp',
        path: `/tftp/${tr.op.toLowerCase()}`,
        op: tr.op,
        opcode: tr.opcode,
        filename: tr.filenameEvent,
        mode: tr.mode,
        blksize: tr.blksize,
        timeout: tr.timeoutSec,
        timeoutSec: tr.timeoutSec,
        tsize: tr.tsize,
        blocks: tr.blocks,
        bytes: tr.bytes,
        bytesIn: tr.bytesInWire,
        bytesOut: tr.bytesOutWire,
        tidPort: tr.tidPort || 0,
        durationMs: Math.max(0, Date.now() - tr.startedAt),
        outcome,
        result: outcome,
        ok: outcome === 'ok',
        errorCode,
        errorText: errorText || (errorCode !== null ? (ERR_TEXT[errorCode] || ERR_TEXT[0]) : null),
        status: errorCode !== null ? errorCode : 0,
      });
    };

    const sendRaw = (tr, packet, cb) => {
      if (tr.done || closing) { cb?.(); return; }
      tr.bytesOutWire += packet.length;
      try {
        tr.socket.send(packet, tr.clientPort, tr.clientAddress, () => { try { cb?.(); } catch { /* ignore */ } });
      } catch {
        try { cb?.(); } catch { /* ignore */ }
      }
    };
    const sendErrorFinish = (tr, code, outcome = 'error') => {
      const packet = errorPacket(code);
      sendRaw(tr, packet, () => finishTransfer(tr, { outcome, errorCode: code }));
    };

    const armTimer = (tr) => {
      if (tr.timer) clearTimeout(tr.timer);
      tr.timer = setTimeout(() => {
        tr.timer = null;
        if (tr.done || closing) return;
        if (Date.now() - tr.startedAt > MAX_TRANSFER_MS) {
          finishTransfer(tr, { outcome: 'timeout', errorCode: null });
          return;
        }
        if (tr.attempts >= MAX_SENDS) {
          finishTransfer(tr, { outcome: 'timeout', errorCode: null });
          return;
        }
        tr.attempts++;
        if (tr.lastPacket) sendRaw(tr, tr.lastPacket);
        armTimer(tr);
      }, internalTimeoutMs(tr.timeoutSec));
      tr.timer.unref?.();
    };

    const sendCurrentBlock = (tr) => {
      const start = (tr.blockLogical - 1) * tr.blksize;
      const payload = tr.data.subarray(start, Math.min(start + tr.blksize, tr.data.length));
      tr.lastPayloadLength = payload.length;
      tr.lastPacket = dataPacket(tr.blockLogical & 0xffff, payload);
      tr.attempts = 1;
      tr.state = 'await-ack';
      sendRaw(tr, tr.lastPacket);
      armTimer(tr);
    };

    const handleRrqAck = (tr, blockNum) => {
      if (tr.state === 'await-oack') {
        if (blockNum !== 0) return; // only ACK 0 completes the OACK handshake
        sendCurrentBlock(tr);
        return;
      }
      if (blockNum !== (tr.blockLogical & 0xffff)) return; // duplicate/wrong ACK: ignore
      tr.blocks = tr.blockLogical;
      tr.bytes += tr.lastPayloadLength;
      if (tr.lastPayloadLength < tr.blksize) {
        finishTransfer(tr, { outcome: 'ok', errorCode: null });
        return;
      }
      tr.blockLogical++;
      sendCurrentBlock(tr);
    };

    const handleWrqData = async (tr, msg) => {
      if (msg.length < 4) { sendErrorFinish(tr, 4, 'malformed'); return; }
      const blockNum = msg.readUInt16BE(2);
      const payload = msg.subarray(4);
      if (payload.length > tr.blksize) { sendErrorFinish(tr, 4, 'malformed'); return; }
      const expected = tr.expectedBlockNum;
      if (blockNum === expected) {
        const decodedLength = tr.mode === 'netascii' ? fromNetasciiLength(payload) : payload.length;
        if (tr.bytes + decodedLength > WRQ_CAP_BYTES) { sendErrorFinish(tr, 3, 'too-big'); return; }
        tr.bytes += decodedLength;
        tr.blocks++;
        const ack = ackPacket(blockNum);
        const isFinal = payload.length < tr.blksize;
        tr.expectedBlockNum = (expected + 1) & 0xffff;
        tr.lastPacket = ack;
        tr.attempts = 1;
        tr.state = 'await-data';
        const delay = wrqDelayMs();
        if (delay > 0) await sleep(delay);
        if (tr.done || closing) return;
        if (isFinal) sendRaw(tr, ack, () => finishTransfer(tr, { outcome: 'ok', errorCode: null }));
        else { sendRaw(tr, ack); armTimer(tr); }
        return;
      }
      if (tr.blocks > 0 && blockNum === ((expected - 1) & 0xffff)) {
        // Duplicate DATA (our ACK was lost): re-ACK, never recount.
        const ack = ackPacket(blockNum);
        tr.lastPacket = ack;
        tr.attempts = 1;
        const delay = wrqDelayMs();
        if (delay > 0) await sleep(delay);
        if (tr.done || closing) return;
        sendRaw(tr, ack);
        armTimer(tr);
        return;
      }
      sendErrorFinish(tr, 4, 'malformed');
    };

    const beginTransfer = (tr, parsed) => {
      if (tr.done || closing) return;
      if (tr.mode !== 'octet' && tr.mode !== 'netascii') { sendErrorFinish(tr, 4, 'error'); return; }
      if (tr.op === 'RRQ') {
        const key = normalizeLookup(tr.filenameRaw);
        if (!KNOWN_FILES.has(key) || key.length > MAX_FILENAME_CHARS) { sendErrorFinish(tr, 1, 'error'); return; }
        const content = fileContent(key);
        const negotiated = negotiate(parsed.options, { isRrq: true, fileSize: content.length });
        tr.blksize = negotiated.blksize;
        tr.timeoutSec = negotiated.timeoutSec;
        tr.tsize = negotiated.tsize;
        tr.data = tr.mode === 'netascii' ? toNetascii(content) : content;
        if (negotiated.accepted.length) {
          tr.lastPacket = oackPacket(negotiated.accepted);
          tr.attempts = 1;
          tr.state = 'await-oack';
          sendRaw(tr, tr.lastPacket);
          armTimer(tr);
        } else {
          sendCurrentBlock(tr);
        }
        return;
      }
      // WRQ sink
      const key = normalizeLookup(tr.filenameRaw);
      if (isTraversalOrAbsolute(tr.filenameRaw) || !key || key.length > MAX_FILENAME_CHARS) {
        sendErrorFinish(tr, 2, 'refused');
        return;
      }
      const negotiated = negotiate(parsed.options, { isRrq: false, fileSize: 0 });
      tr.blksize = negotiated.blksize;
      tr.timeoutSec = negotiated.timeoutSec;
      tr.tsize = negotiated.tsize;
      tr.expectedBlockNum = 1;
      tr.state = 'await-data';
      tr.lastPacket = negotiated.accepted.length ? oackPacket(negotiated.accepted) : ackPacket(0);
      tr.attempts = 1;
      sendRaw(tr, tr.lastPacket);
      armTimer(tr);
    };

    const startTransfer = (meta, parsed, opcode, initialLength) => {
      const tr = {
        id: ++transferSeq,
        op: OP_NAME[opcode],
        opcode,
        rid: randomUUID(),
        sid: sidForKey(meta.plain, meta.key),
        plain: meta.plain,
        key: meta.key,
        clientAddress: meta.address,
        clientPort: meta.srcPort,
        conn: meta.conn,
        startedAt: Date.now(),
        filenameRaw: parsed.filename,
        filenameEvent: capText(String(parsed.filename).trim(), MAX_FILENAME_CHARS),
        mode: capText(String(parsed.mode).trim().toLowerCase(), 32),
        blksize: candidateBlksize(parsed.options),
        timeoutSec: null,
        tsize: null,
        tidPort: 0,
        blocks: 0,
        bytes: 0,
        bytesInWire: initialLength,
        bytesOutWire: 0,
        blockLogical: 1,
        expectedBlockNum: 1,
        lastPayloadLength: 0,
        data: null,
        state: 'new',
        attempts: 0,
        lastPacket: null,
        timer: null,
        queue: Promise.resolve(),
        done: false,
        socket: null,
      };
      transfers.add(tr);
      perKeyCount.set(tr.key, (perKeyCount.get(tr.key) || 0) + 1);
      const type = typeof meta.address === 'string' && meta.address.includes(':') ? 'udp6' : 'udp4';
      const socket = createSocket(type);
      tr.socket = socket;
      socket.on('error', () => { if (!tr.tidPort) finishTransfer(tr, { outcome: 'error', errorCode: 0, silent: true }); });
      socket.on('message', (msg, rinfo) => {
        if (closing || tr.done) return;
        if (rinfo.port !== tr.clientPort || plainIp(rinfo.address) !== tr.plain) return; // wrong source: silent
        if (!allowPacket(tr.key, tr.plain, Date.now())) return; // rate drop; timer expires the transfer
        tr.bytesInWire += msg.length;
        const task = tr.queue.then(async () => {
          if (tr.done || closing) return;
          if (Date.now() - tr.startedAt > MAX_TRANSFER_MS) { finishTransfer(tr, { outcome: 'timeout', errorCode: null }); return; }
          if (msg.length < 2) { sendErrorFinish(tr, 4, 'malformed'); return; }
          const op = msg.readUInt16BE(0);
          if (op === OP.ERROR) {
            const code = msg.length >= 4 ? msg.readUInt16BE(2) : 0;
            const text = msg.length > 4 ? capText(msg.subarray(4).toString('latin1').replace(/\u0000.*$/, ''), 100) : null;
            finishTransfer(tr, { outcome: 'error', errorCode: code, errorText: text });
            return;
          }
          if (tr.op === 'RRQ' && op === OP.ACK) {
            if (msg.length < 4) { sendErrorFinish(tr, 4, 'malformed'); return; }
            handleRrqAck(tr, msg.readUInt16BE(2));
            return;
          }
          if (tr.op === 'WRQ' && op === OP.DATA) { await handleWrqData(tr, msg); return; }
          sendErrorFinish(tr, 4, 'malformed');
        });
        tr.queue = task.then(() => {}, () => {});
        track(task.then(() => {}, () => {}));
      });
      try {
        socket.bind(0, bindHost, () => {
          if (tr.done || closing) { try { socket.close(); } catch { /* ignore */ } return; }
          try { tr.tidPort = socket.address()?.port || 0; } catch { tr.tidPort = 0; }
          try { beginTransfer(tr, parsed); }
          catch { sendErrorFinish(tr, 4, 'malformed'); }
        });
      } catch {
        finishTransfer(tr, { outcome: 'error', errorCode: 0, silent: true });
      }
    };

    // ---- listener socket ----
    const portNumber = (value) => {
      try {
        const v = typeof value === 'function' ? value(cfg) : value;
        const n = Number(v);
        return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
      } catch { return null; }
    };
    const requestedPort = (() => {
      const candidates = [
        ctx.port, ctx.tftpPort, ctx.listenPort, ctx.ports?.tftp,
        cfg.net?.ports?.tftp, cfg.ports?.tftp, cfg.tftpPort, cfg.portTftp, cfg.tftp?.port,
        /^\d{1,5}$/.test(process.env.HP_TFTP_PORT || '') ? Number(process.env.HP_TFTP_PORT) : null,
      ];
      for (const c of candidates) { const n = portNumber(c); if (n !== null) return n; }
      return tftp.defaultPort;
    })();
    const bindHost = [ctx.host, cfg.host, ctx.bind, cfg.bind, ctx.listenHost, cfg.listenHost]
      .find((v) => typeof v === 'string' && v.trim()) || '127.0.0.1';

    const listener = createSocket(bindHost.includes(':') ? 'udp6' : 'udp4');
    listener.on('message', (msg, rinfo) => {
      if (closing) return;
      const started = Date.now();
      const plain = plainIp(rinfo.address || '');
      let key = plain;
      try { key = String(clientKeyFn(plain)); } catch { /* keep the plain address */ }
      const meta = {
        plain, key, address: rinfo.address || plain, srcPort: rinfo.port || 0,
        conn: `udp-${bootTag}-${rinfo.port || 0}`,
      };
      const task = Promise.resolve().then(() => {
        if (msg.length < 4) {
          emitListenerEvent(meta, started, {
            method: 'QUERY', path: '/tftp', bytesIn: msg.length,
            outcome: 'malformed', result: 'malformed', dropped: true, dropReason: 'short-packet',
          });
          return;
        }
        if (msg.length > MAX_PACKET_BYTES || !allowPacket(key, plain, started)) {
          const tooBig = msg.length > MAX_PACKET_BYTES;
          emitListenerEvent(meta, started, {
            method: 'QUERY', path: '/tftp', bytesIn: msg.length,
            outcome: tooBig ? 'malformed' : 'rate-limited',
            result: tooBig ? 'malformed' : 'rate-limited',
            dropped: true, dropReason: tooBig ? 'too-big' : 'rate-limit',
          });
          return;
        }
        const opcode = msg.readUInt16BE(0);
        const opName = OP_NAME[opcode] || null;
        const replyError4 = (fields) => {
          const packet = errorPacket(4);
          try { listener.send(packet, rinfo.port, rinfo.address, () => {}); } catch { /* socket went away */ }
          emitListenerEvent(meta, started, {
            bytesIn: msg.length, op: fields.op ?? opName, opcode,
            filename: fields.filename ?? null, mode: fields.mode ?? null,
            outcome: fields.outcome || 'malformed', result: fields.outcome || 'malformed',
            errorCode: 4, status: 4, ...(fields.dropped ? { dropped: true, dropReason: fields.dropped } : {}),
          }, packet.length);
        };
        if (opcode === OP.ERROR) {
          emitListenerEvent(meta, started, {
            method: 'ERROR', path: '/tftp/error', bytesIn: msg.length, op: 'ERROR', opcode,
            outcome: 'malformed', result: 'malformed', dropped: true, dropReason: 'error-to-listener',
            errorCode: msg.readUInt16BE(2), status: msg.readUInt16BE(2),
          });
          return; // never answer an ERROR
        }
        if (opcode !== OP.RRQ && opcode !== OP.WRQ) { replyError4({}); return; }
        let parsed;
        try {
          parsed = parseRequest(msg);
        } catch {
          replyError4({ op: opName });
          return;
        }
        if (!String(parsed.filename).trim() || !String(parsed.mode).trim()) {
          replyError4({
            op: opName,
            filename: parsed.filename ? capText(parsed.filename.trim(), MAX_FILENAME_CHARS) : null,
            mode: parsed.mode ? capText(parsed.mode.trim().toLowerCase(), 32) : null,
          });
          return;
        }
        if ((perKeyCount.get(key) || 0) >= PER_IP_MAX_TRANSFERS || transfers.size >= GLOBAL_MAX_TRANSFERS) {
          emitListenerEvent(meta, started, {
            method: opName, path: `/tftp/${opName.toLowerCase()}`, bytesIn: msg.length,
            op: opName, opcode,
            filename: capText(parsed.filename.trim(), MAX_FILENAME_CHARS),
            mode: capText(parsed.mode.trim().toLowerCase(), 32),
            blksize: candidateBlksize(parsed.options),
            outcome: 'rate-limited', result: 'rate-limited', dropped: true, dropReason: 'too-many-transfers',
          });
          return;
        }
        startTransfer(meta, parsed, opcode, msg.length);
      }).then(() => {}, () => {});
      track(task);
    });

    await new Promise((doneBind, rejectBind) => {
      const onError = (error) => rejectBind(error);
      listener.once('error', onError);
      try {
        listener.bind(requestedPort, bindHost, () => {
          listener.off('error', onError);
          listener.on('error', () => {});
          try { boundPort = listener.address()?.port || requestedPort; } catch { boundPort = requestedPort; }
          doneBind();
        });
      } catch (error) {
        listener.removeListener('error', onError);
        rejectBind(error);
      }
    });

    const drainMsDefault = clamp(pickNumber(cfg.net?.drainMs, ctx.drainMs) ?? 5000, 0, 60000);
    let closePromise = null;
    const closeFn = async () => {
      if (closePromise) return closePromise;
      closing = true;
      closePromise = (async () => {
        for (const tr of [...transfers]) finishTransfer(tr, { outcome: 'timeout', errorCode: null, silent: true });
        const listenerClosed = new Promise((doneClose) => {
          try { listener.close(() => doneClose()); } catch { doneClose(); }
        });
        await Promise.allSettled([listenerClosed, waitInflight(1000)]);
        closed = true;
        buckets.clear();
        sidCache.clear();
        fileCache.clear();
        perKeyCount.clear();
        transfers.clear();
      })();
      return closePromise;
    };
    closeFn.close = closeFn;
    closeFn.drain = async (ms) => { await waitInflight(isNum(ms) ? clamp(ms, 0, 60000) : drainMsDefault); };
    closeFn.flush = () => {};
    closeFn.port = boundPort;
    closeFn.socket = listener;
    closeFn.server = listener;
    return closeFn;
  },
};

export default tftp;
export { tftp };
