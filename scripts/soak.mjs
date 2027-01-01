// Load/soak probe for the net listeners (docs/specs/architecture.md 1.2).
//
// Boots startApp in-process with every listener on an ephemeral port, then:
//   1. connection flood: N sockets per TCP protocol with partial handshakes,
//      held idle (slow-loris surface: buffers, per-client caps, idle timers)
//   2. slow trickle: 1 byte / 500 ms on a subset of the held sockets
//   3. churn: rapid short connections (redis + telnet) and DNS/UDP packets
//   4. one-source UDP flood: valid + garbage DNS and TFTP packets
// Fresh-connection probes run before and during the flood; app.close() is
// then timed with the flood sockets still open (drain-deadline behaviour).
// Findings are written to docs/audits/soak.md. This script only measures;
// it never fixes a module. Exit 1 when close hangs >25 s, RSS grows
// >400 MB during the hold, or fresh connections go unanswered.
//
// Usage:
//   node scripts/soak.mjs [--conns-per-proto N] [--hold-ms N]
//                         [--partial 0..1] [--fast] [--churn N]
//                         [--udp-packets N] [--out path]
import net from 'node:net';
import dgram from 'node:dgram';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SECRET = 'soak-fixed-secret-0123456789abcdef';
const ALL_PROTOCOLS = ['ssh', 'telnet', 'dns', 'smtp', 'pop3', 'imap', 'smb', 'mysql',
  'postgresql', 'redis', 'tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident',
  'tftp', 'ldap', 'proxy-decoy', 'memcached', 'mqtt', 'snmp'];
const PORT_ENV = ['HP_SSH_PORT', 'HP_TELNET_PORT', 'HP_DNS_PORT', 'HP_SMTP_PORT',
  'HP_POP3_PORT', 'HP_IMAP_PORT', 'HP_SMB_PORT', 'HP_MYSQL_PORT', 'HP_POSTGRESQL_PORT',
  'HP_PGSQL_PORT', 'HP_REDIS_PORT', 'HP_TDS_PORT', 'HP_FTP_PORT', 'HP_NNTP_PORT',
  'HP_WHOIS_PORT', 'HP_FINGER_PORT', 'HP_GOPHER_PORT', 'HP_IDENT_PORT', 'HP_TFTP_PORT',
  'HP_LDAP_PORT', 'HP_SOCKS_PORT', 'HP_HTTP_PROXY_PORT', 'HP_MEMCACHED_PORT',
  'HP_MQTT_PORT', 'HP_SNMP_PORT'];
// TCP targets: every tcp listener, plus dns-tcp (same port as dns/udp) and the
// proxy-decoy's second (HTTP) listener, whose port startApp does not expose
// in netPorts (handle.ports.http, src/net/proxy-decoy.js:1161).
const TCP_TARGETS = ['ssh', 'telnet', 'dns-tcp', 'smtp', 'pop3', 'imap', 'smb', 'mysql',
  'postgresql', 'redis', 'tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident',
  'ldap', 'proxy-decoy', 'proxy-http', 'memcached', 'mqtt'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const mb = (n) => `${(n / 1048576).toFixed(1)}MB`;
const esc = (s) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').replace(/\|/g, '/').slice(0, 160);

function parseArgs(argv) {
  const o = { connsPerProto: 25, holdMs: 8000, partial: 0.7, fast: false, churn: 200,
    udpPackets: 400, tricklePerProto: 3, closeTimeoutMs: 25000, out: null };
  const need = (i, flag) => { if (i >= argv.length) throw new Error(`${flag} needs a value`); return argv[i]; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const [flag, inline] = a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, null];
    const val = (f) => inline ?? need(++i, f);
    if (flag === '--fast') o.fast = true;
    else if (flag === '--conns-per-proto' || flag === '--conns') o.connsPerProto = Number(val(flag));
    else if (flag === '--hold-ms') o.holdMs = Number(val(flag));
    else if (flag === '--partial' || flag === '--partial-fraction') o.partial = Number(val(flag));
    else if (flag === '--churn') o.churn = Number(val(flag));
    else if (flag === '--udp-packets') o.udpPackets = Number(val(flag));
    else if (flag === '--trickle-per-proto') o.tricklePerProto = Number(val(flag));
    else if (flag === '--close-timeout-ms') o.closeTimeoutMs = Number(val(flag));
    else if (flag === '--out') o.out = val(flag);
    else if (flag === '--help' || flag === '-h') { console.log('Usage: node scripts/soak.mjs [--conns-per-proto N] [--hold-ms N] [--partial 0..1] [--fast] [--churn N] [--udp-packets N] [--out path]'); process.exit(0); }
    else throw new Error(`unknown argument: ${a}`);
  }
  if (!Number.isInteger(o.connsPerProto) || o.connsPerProto < 1 || o.connsPerProto > 500) throw new Error('--conns-per-proto must be an integer 1..500');
  if (!Number.isFinite(o.holdMs) || o.holdMs < 0 || o.holdMs > 120000) throw new Error('--hold-ms must be 0..120000');
  if (!Number.isFinite(o.partial) || o.partial < 0 || o.partial > 1) throw new Error('--partial must be a fraction 0..1');
  if (!Number.isInteger(o.churn) || o.churn < 0 || o.churn > 5000) throw new Error('--churn must be an integer 0..5000');
  if (!Number.isInteger(o.udpPackets) || o.udpPackets < 0 || o.udpPackets > 20000) throw new Error('--udp-packets must be an integer 0..20000');
  o.tricklePerProto = Math.max(0, Math.floor(o.tricklePerProto) || 0);
  o.closeTimeoutMs = Math.max(1000, Math.floor(o.closeTimeoutMs) || 25000);
  return o;
}

// ---------------------------------------------------------------------------
// Per-protocol partial handshakes. Empty means "connect and wait for banner".
const TLS_PARTIAL = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03]);
function dnsQuery(id, name = 'example.com', qtype = 1) {
  const qname = Buffer.concat(name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])));
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id & 0xffff, 0); head.writeUInt16BE(0x0100, 2); head.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4); tail.writeUInt16BE(qtype, 0); tail.writeUInt16BE(1, 2);
  return Buffer.concat([head, qname, Buffer.from([0]), tail]);
}
function partialFor(proto) {
  switch (proto) {
    case 'ssh': return Buffer.from('SSH-2.0-soak'); // no CRLF: version line never completes
    case 'telnet': return Buffer.alloc(0);
    case 'dns-tcp': return Buffer.concat([Buffer.from([0x00, 0x20]), dnsQuery(0x1234).subarray(0, 14)]); // len prefix > bytes sent
    case 'smtp': return Buffer.concat([Buffer.from('STARTTLS\r\n'), TLS_PARTIAL]);
    case 'pop3': return Buffer.concat([Buffer.from('STLS\r\n'), TLS_PARTIAL]);
    case 'imap': return Buffer.concat([Buffer.from('a001 STARTTLS\r\n'), TLS_PARTIAL]);
    case 'smb': return Buffer.from([0x00, 0x00, 0x00, 0x0c, 0xff, 0x53, 0x4d, 0x42, 0x72]); // NetBIOS len 12, 5 of 12 SMB bytes
    case 'mysql': return Buffer.alloc(0); // server speaks first
    case 'postgresql': return Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]); // SSLRequest, awaits real startup
    case 'redis': return Buffer.from('*2\r\n$4\r\nPI'); // truncated bulk string
    case 'tds': return Buffer.from([0x12, 0x01, 0x00, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]); // PreLogin header claims 32 bytes
    case 'ftp': case 'nntp': return Buffer.alloc(0);
    case 'whois': return Buffer.from('soak.example');
    case 'finger': return Buffer.from('/so');
    case 'gopher': return Buffer.from('/so');
    case 'ident': return Buffer.from('1234, 5');
    case 'ldap': return Buffer.from([0x30, 0x84, 0x00]); // BER SEQUENCE, long-form length incomplete
    case 'proxy-decoy': return Buffer.from([0x05, 0x01]); // SOCKS5 greeting: 1 method promised, none sent
    case 'proxy-http': return Buffer.from('GET http://example.invalid/ HTTP/1.1\r\nHost: exam');
    case 'memcached': return Buffer.from('get so'); // text protocol: no CRLF yet
    case 'mqtt': return Buffer.from([0x10, 0x08, 0x00, 0x04, 0x4d, 0x51]); // CONNECT fixed header claims 8 more bytes
    default: return Buffer.alloc(0);
  }
}

// ---------------------------------------------------------------------------
async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const startedAt = Date.now();
  const R = {
    opts, ports: {}, perProto: new Map(), probes: [], churn: {}, udp: null,
    rss: {}, consoleErrors: [], consoleErrorCount: 0, unhandled: [],
    closeMs: null, closeError: null, closeTimedOut: false, lagMaxMs: 0, listenerCloseMs: {},
    bootMs: null, runtimeMs: null, verdicts: [], findings: [], startedListeners: [],
  };
  // Server log capture: count console.error lines, keep truncated samples.
  const origError = console.error;
  console.error = (...a) => {
    R.consoleErrorCount++;
    if (R.consoleErrors.length < 20) R.consoleErrors.push(esc(a.map(String).join(' ')));
  };
  process.on('unhandledRejection', (e) => { R.unhandled.push(esc(e?.stack || e)); });
  process.on('uncaughtException', (e) => { R.unhandled.push(esc(e?.stack || e)); });

  let app = null, cfg = null;
  const tracked = []; // {proto, sock, bytesIn, sample, closedByPeer, intentional, errors}
  const trickleTimers = [];
  let udpSocket = null;

  const destroyTracked = (t) => { t.intentional = true; try { t.sock.destroy(); } catch { /* gone */ } };
  const openCount = (proto) => tracked.filter((t) => t.proto === proto && !t.sock.destroyed).length;
  const rssNow = () => { const m = process.memoryUsage(); return { rss: m.rss, heapUsed: m.heapUsed, external: m.external }; };

  function portFor(name) {
    const h = app?.listeners?.[name];
    const pub = app?.netPorts?.[name];
    if (Number.isFinite(pub) && pub > 0) return pub;
    if (Number.isFinite(h?.port) && h.port > 0) return h.port;
    try { const p = h?.server?.address?.()?.port ?? h?.address?.()?.port; if (Number.isFinite(p) && p > 0) return p; } catch { /* shape */ }
    return 0;
  }
  function proxyHttpPort() {
    const h = app?.listeners?.['proxy-decoy'];
    const p = h?.ports?.http ?? h?.httpServer?.address?.()?.port;
    return Number.isFinite(p) && p > 0 && p !== portFor('proxy-decoy') ? p : 0;
  }

  function connectTracked(proto, port, payload, timeoutMs = 3000) {
    return new Promise((resolvePromise) => {
      const t = { proto, sock: null, bytesIn: 0, sample: '', closedByPeer: false, intentional: false, errors: 0, connected: false };
      const sock = net.connect({ port, host: '127.0.0.1' });
      t.sock = sock;
      tracked.push(t);
      sock.setNoDelay?.(true);
      const timer = setTimeout(() => { if (!t.connected) { t.errors++; try { sock.destroy(); } catch { /* gone */ } resolvePromise(t); } }, timeoutMs);
      sock.once('connect', () => { t.connected = true; clearTimeout(timer); if (payload?.length) { try { sock.write(payload); } catch { t.errors++; } } resolvePromise(t); });
      sock.on('data', (c) => { t.bytesIn += c.length; if (t.sample.length < 80) t.sample += esc(c.toString('latin1')); });
      sock.on('error', () => { t.errors++; });
      sock.once('close', () => { clearTimeout(timer); if (!t.intentional) t.closedByPeer = true; });
    });
  }

  // Fresh-connection probe: connect, optionally send, await first bytes.
  async function probeTcp(label, port, sendBuf, timeoutMs = 4000) {
    const t0 = Date.now();
    return new Promise((resolvePromise) => {
      if (!port) return resolvePromise({ label, ok: false, ms: Date.now() - t0, bytes: 0, sample: '', error: 'no port' });
      const sock = net.connect({ port, host: '127.0.0.1' });
      let done = false, sample = '';
      const finish = (ok, bytes, error) => { if (done) return; done = true; clearTimeout(timer); try { sock.destroy(); } catch { /* gone */ } resolvePromise({ label, ok, ms: Date.now() - t0, bytes, sample: esc(sample), error: error || '' }); };
      const timer = setTimeout(() => finish(false, 0, 'timeout'), timeoutMs);
      sock.once('connect', () => { if (sendBuf?.length) { try { sock.write(sendBuf); } catch { /* gone */ } } });
      sock.on('data', (c) => { sample += c.toString('latin1'); finish(true, c.length); });
      sock.on('error', (e) => finish(false, 0, e.code || 'error'));
      sock.once('close', () => finish(false, 0, 'closed-no-data'));
    });
  }
  const probeRedisAuth = async (port) => {
    // PING first (preauth in redis.js:2439 -> NOAUTH fast), then a wrong AUTH
    // on the same socket: the auth-fail tarpit pause is the slow path.
    const t0 = Date.now();
    return new Promise((resolvePromise) => {
      if (!port) return resolvePromise({ label: 'redis-auth', ok: false, ms: 0, bytes: 0, sample: '', error: 'no port' });
      const sock = net.connect({ port, host: '127.0.0.1' });
      let stage = 0, buf = '', done = false;
      const finish = (ok, error) => { if (done) return; done = true; clearTimeout(timer); try { sock.destroy(); } catch { /* gone */ } resolvePromise({ label: 'redis-auth', ok, ms: Date.now() - t0, bytes: buf.length, sample: esc(buf), error: error || '' }); };
      const timer = setTimeout(() => finish(false, 'timeout'), 6000);
      sock.once('connect', () => sock.write('*1\r\n$4\r\nPING\r\n'));
      sock.on('data', (c) => {
        buf += c.toString('latin1');
        if (stage === 0) { stage = 1; buf = ''; sock.write('*2\r\n$4\r\nAUTH\r\n$8\r\nwrongpw0\r\n'); }
        else finish(true);
      });
      sock.on('error', (e) => finish(false, e.code || 'error'));
      sock.once('close', () => finish(false, 'closed'));
    });
  };
  async function probeDnsUdp(port, timeoutMs = 2500) {
    const t0 = Date.now();
    return new Promise((resolvePromise) => {
      if (!port) return resolvePromise({ label: 'dns-udp', ok: false, ms: 0, bytes: 0, sample: '', error: 'no port' });
      const s = dgram.createSocket('udp4');
      const timer = setTimeout(() => { try { s.close(); } catch { /* gone */ } resolvePromise({ label: 'dns-udp', ok: false, ms: Date.now() - t0, bytes: 0, sample: '', error: 'timeout' }); }, timeoutMs);
      s.once('message', (msg) => { clearTimeout(timer); try { s.close(); } catch { /* gone */ } resolvePromise({ label: 'dns-udp', ok: true, ms: Date.now() - t0, bytes: msg.length, sample: `id=0x${msg.readUInt16BE(0).toString(16)} flags=0x${msg.readUInt16BE(2).toString(16)}`, error: '' }); });
      s.on('error', () => {});
      s.send(dnsQuery(0xbeef), port, '127.0.0.1', () => {});
    });
  }
  async function runProbes(phase) {
    const P = R.ports;
    const jobs = [
      probeTcp('telnet-banner', P.telnet, null),
      probeTcp('redis-ping', P.redis, Buffer.from('*1\r\n$4\r\nPING\r\n')),
      probeTcp('http-robots', app.port, Buffer.from('GET /robots.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')),
      probeDnsUdp(P.dns),
    ];
    if (phase === 'baseline') jobs.push(probeRedisAuth(P.redis));
    const res = await Promise.all(jobs);
    for (const r of res) R.probes.push({ phase, ...r });
    return res;
  }
  const probeOk = (list, label) => list.find((p) => p.label === label)?.ok === true;

  async function churnTcp(proto, port, payload, total, firstByteMs = 300) {
    const out = { attempted: 0, connected: 0, gotData: 0, closedFast: 0, errors: 0 };
    let next = 0;
    const deadline = Date.now() + 25000;
    const worker = async () => {
      while (next < total && Date.now() < deadline) {
        next++; out.attempted++;
        await new Promise((resolvePromise) => {
          const sock = net.connect({ port, host: '127.0.0.1' });
          let settled = false;
          const finish = (kind) => { if (settled) return; settled = true; clearTimeout(timer); if (kind === 'data') out.gotData++; else if (kind === 'closed') out.closedFast++; else if (kind === 'error') out.errors++; try { sock.destroy(); } catch { /* gone */ } resolvePromise(); };
          const timer = setTimeout(() => finish('timeout'), firstByteMs);
          sock.once('connect', () => { out.connected++; if (payload?.length) { try { sock.write(payload); } catch { /* gone */ } } setTimeout(() => finish('timeout'), firstByteMs); });
          sock.once('data', () => finish('data'));
          sock.on('error', () => finish('error'));
          sock.once('close', () => finish('closed'));
        });
      }
    };
    await Promise.all(Array.from({ length: Math.min(12, Math.max(1, total)) }, worker));
    return out;
  }

  async function churnDnsUdp(port, total) {
    const out = { attempted: 0, responses: 0, errors: 0 };
    if (!port || !total) return out;
    const socks = [];
    const seen = new Set();
    await Promise.all(Array.from({ length: 5 }, async (_, si) => {
      const s = dgram.createSocket('udp4');
      socks.push(s);
      const mine = new Set();
      s.on('message', (msg) => { if (msg.length >= 2) { const id = msg.readUInt16BE(0); if (mine.has(id) && !seen.has(`${si}:${id}`)) { seen.add(`${si}:${id}`); out.responses++; } } });
      s.on('error', () => { out.errors++; });
      const per = Math.ceil(total / 5);
      for (let i = 0; i < per; i++) {
        const id = (si * 10000 + i) & 0xffff; mine.add(id); out.attempted++;
        await new Promise((r) => s.send(dnsQuery(id), port, '127.0.0.1', () => r()));
      }
      await sleep(900);
      try { s.close(); } catch { /* gone */ }
    }));
    return out;
  }

  try {
    // ---- Boot -------------------------------------------------------------
    for (const k of PORT_ENV) process.env[k] = '0';
    process.env.HP_PROTOCOLS = 'all';
    process.env.TRAP_PORT = '0';
    process.env.DASH_PORT = '0';
    process.env.TRAP_DELAY_MS = opts.fast ? '0' : '250';
    cfg = loadConfig(process.env);
    const bootT0 = Date.now();
    app = await startApp(cfg, SECRET, { persist: false });
    R.bootMs = Date.now() - bootT0;
    R.startedListeners = Object.keys(app.listeners || {}).sort();
    const nameFor = (t) => (t === 'dns-tcp' ? 'dns' : t === 'proxy-http' ? 'proxy-decoy' : t);
    for (const t of TCP_TARGETS) R.ports[t] = t === 'proxy-http' ? proxyHttpPort() : portFor(nameFor(t));
    R.ports.dns = portFor('dns');
    R.ports.tftp = portFor('tftp');
    R.ports.snmp = portFor('snmp');
    R.ports.trap = app.port; R.ports.dash = app.dashPort;
    await sleep(300);
    R.rss.boot = rssNow();

    // Baseline probes (redis auth-flow included once, pre-flood).
    const baseline = await runProbes('baseline');
    R.rss.baseline = rssNow();

    // ---- Phase 1+2: flood + trickle, held ----------------------------------
    const lagT0 = Date.now(); let lagLast = lagT0;
    const lagTimer = setInterval(() => { const n = Date.now(); R.lagMaxMs = Math.max(R.lagMaxMs, n - lagLast - 200); lagLast = n; }, 200);
    const holdStart = Date.now();
    const partialCount = Math.round(opts.connsPerProto * opts.partial);
    const jobs = [];
    for (const proto of TCP_TARGETS) {
      const port = R.ports[proto];
      const st = { proto, port, attempted: opts.connsPerProto, connected: 0, bytesIn: 0 };
      R.perProto.set(proto, st);
      if (!port) continue;
      const payload = partialFor(proto);
      for (let i = 0; i < opts.connsPerProto; i++) {
        const p = i < partialCount ? payload : Buffer.alloc(0);
        jobs.push(connectTracked(proto, port, p).then((t) => { if (t.connected) st.connected++; }));
      }
    }
    await Promise.all(jobs);
    await sleep(700); // settle: banners, immediate rejects/closes land here
    for (const t of tracked) R.perProto.get(t.proto).bytesIn += t.bytesIn;
    for (const [proto, st] of R.perProto) { st.openAtSettle = openCount(proto); st.closedByPeerAtSettle = tracked.filter((t) => t.proto === proto && t.closedByPeer).length; }
    R.rss.floodSettle = rssNow();

    for (const proto of TCP_TARGETS) {
      const mine = tracked.filter((t) => t.proto === proto && t.connected && !t.sock.destroyed).slice(0, opts.tricklePerProto);
      for (const t of mine) {
        let n = 0;
        const timer = setInterval(() => { if (!t.sock.destroyed && t.sock.writable) { try { t.sock.write(Buffer.from([0x78])); } catch { /* gone */ } n++; } }, 500);
        timer.unref?.();
        trickleTimers.push(timer);
      }
    }

    const during = await runProbes('during-flood');
    R.rss.during = rssNow();
    const heldUntil = holdStart + opts.holdMs;
    if (Date.now() < heldUntil) await sleep(heldUntil - Date.now());
    R.rss.holdEnd = rssNow();
    for (const [proto, st] of R.perProto) st.openAtHoldEnd = openCount(proto);

    // ---- Phase 3: churn (flood sockets still held) -------------------------
    if (opts.churn > 0) {
      const [rc, tc, dc] = await Promise.all([
        churnTcp('redis', R.ports.redis, Buffer.from('*1\r\n$4\r\nPING\r\n'), opts.churn),
        churnTcp('telnet', R.ports.telnet, null, opts.churn),
        churnDnsUdp(R.ports.dns, opts.churn),
      ]);
      R.churn = { redis: rc, telnet: tc, 'dns-udp': dc };
    }
    R.rss.afterChurn = rssNow();

    // ---- Phase 4: one-source UDP flood --------------------------------------
    if (opts.udpPackets > 0 && (R.ports.dns || R.ports.tftp || R.ports.snmp)) {
      const u = { sent: 0, dnsValidSent: 0, dnsGarbageSent: 0, tftpValidSent: 0, tftpGarbageSent: 0,
        snmpValidSent: 0, snmpGarbageSent: 0, responses: 0, dnsResponses: 0, snmpResponses: 0,
        tftpResponses: 0, otherResponses: 0, errors: 0, sample: '' };
      udpSocket = dgram.createSocket('udp4');
      const dnsSentIds = new Set(), dnsResponseIds = new Set();
      udpSocket.on('message', (msg, rinfo) => {
        u.responses++;
        if (rinfo.port === R.ports.dns) { u.dnsResponses++; if (msg.length >= 2) dnsResponseIds.add(msg.readUInt16BE(0)); }
        else if (R.ports.snmp && rinfo.port === R.ports.snmp) u.snmpResponses++;
        else if (rinfo.port === R.ports.tftp || msg.length >= 2) u.tftpResponses++;
        else u.otherResponses++;
        if (u.sample.length < 60) u.sample += esc(msg.toString('latin1'));
      });
      udpSocket.on('error', () => { u.errors++; });
      const tftpRrq = Buffer.concat([Buffer.from([0x00, 0x01]), Buffer.from('soak.txt\0octet\0')]);
      // Minimal SNMP v2c GetRequest (community "public", empty varbind list).
      const snmpGet = Buffer.from([0x30, 0x1b, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
        0xa0, 0x0e, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00]);
      for (let i = 0; i < opts.udpPackets; i++) {
        const kind = i % 6;
        try {
          if (kind === 0 && R.ports.dns) { dnsSentIds.add(i); await new Promise((r) => udpSocket.send(dnsQuery(i), R.ports.dns, '127.0.0.1', () => r())); u.dnsValidSent++; }
          else if (kind === 1 && R.ports.dns) { await new Promise((r) => udpSocket.send(Buffer.from([0xff, 0xff, 0x01, 0x00, 0x00, 0x01, 0xff, 0xff]), R.ports.dns, '127.0.0.1', () => r())); u.dnsGarbageSent++; }
          else if (kind === 2 && R.ports.tftp) { await new Promise((r) => udpSocket.send(tftpRrq, R.ports.tftp, '127.0.0.1', () => r())); u.tftpValidSent++; }
          else if (kind === 3 && R.ports.tftp) { await new Promise((r) => udpSocket.send(Buffer.from([0x00]), R.ports.tftp, '127.0.0.1', () => r())); u.tftpGarbageSent++; }
          else if (kind === 4 && R.ports.snmp) { await new Promise((r) => udpSocket.send(snmpGet, R.ports.snmp, '127.0.0.1', () => r())); u.snmpValidSent++; }
          else if (R.ports.snmp) { await new Promise((r) => udpSocket.send(Buffer.from([0xff, 0xff, 0x01]), R.ports.snmp, '127.0.0.1', () => r())); u.snmpGarbageSent++; }
          u.sent++;
        } catch { u.errors++; }
        if (i % 50 === 49) await sleep(1);
      }
      await sleep(900);
      u.dnsValidResponses = [...dnsResponseIds].filter((id) => dnsSentIds.has(id)).length;
      try { udpSocket.close(); } catch { /* gone */ }
      udpSocket = null;
      R.udp = u;
    }
    R.rss.afterUdp = rssNow();

    // Second fresh-probe round, flood still held.
    await runProbes('after-churn');
    R.rss.afterChurnProbes = rssNow();
    clearInterval(lagTimer);

    // ---- Close (flood sockets still open on the client side) ----------------
    // Instrument handles (only wrapping existing drain/close properties, no
    // behaviour change) so a slow app.close() can be attributed per listener:
    // app.js:108 races drain() at drainMs then calls close(); modules whose
    // close() drains again show up as drainMs+closeMs ≈ 2×drainMs.
    for (const [name, h] of Object.entries(app.listeners || {})) {
      const rec = R.listenerCloseMs[name] ??= {};
      const wrap = (orig, key) => (...a) => {
        const t0 = Date.now();
        const p = Promise.resolve().then(() => orig.apply(h, a));
        p.then(() => { rec[key] = Date.now() - t0; }, () => { rec[key] = Date.now() - t0; rec[`${key}Error`] = true; });
        return p;
      };
      try {
        if (typeof h?.drain === 'function') h.drain = wrap(h.drain, 'drainMs');
        const origClose = typeof h?.close === 'function' ? h.close : (typeof h === 'function' ? h : null);
        if (origClose) h.close = wrap(origClose, 'closeMs');
      } catch { /* frozen handle: close timing stays aggregate-only */ }
    }
    for (const t of trickleTimers) clearInterval(t);
    trickleTimers.length = 0;
    const drainMs = cfg.net?.drainMs ?? 5000;
    const closeT0 = Date.now();
    let closeTimer = null;
    try {
      const winner = await Promise.race([
        app.close().then(() => 'done', (e) => { R.closeError = esc(e?.stack || e); return 'error'; }),
        new Promise((r) => { closeTimer = setTimeout(() => r('timeout'), opts.closeTimeoutMs); }),
      ]);
      if (winner === 'timeout') R.closeTimedOut = true;
    } catch (e) { R.closeError = esc(e?.stack || e); }
    if (closeTimer) clearTimeout(closeTimer);
    R.closeMs = Date.now() - closeT0;
    R.drainMs = drainMs;
    await sleep(400);
    for (const [, st] of R.perProto) st.openAfterClose = openCount(st.proto);
    for (const t of tracked) destroyTracked(t);
    await sleep(200);
    R.rss.afterClose = rssNow();

    // ---- Verdicts -----------------------------------------------------------
    const rssGrowth = Math.max(R.rss.during?.rss || 0, R.rss.holdEnd?.rss || 0, R.rss.floodSettle?.rss || 0) - (R.rss.boot?.rss || 0);
    R.rssGrowthDuringHold = rssGrowth;
    const duringList = R.probes.filter((p) => p.phase === 'during-flood');
    const responsive = probeOk(duringList, 'telnet-banner') || probeOk(duringList, 'http-robots');
    R.responsiveDuringFlood = responsive;
    const baselineResponsive = probeOk(baseline, 'telnet-banner') || probeOk(baseline, 'http-robots');
    if (R.closeTimedOut) R.verdicts.push(['FAIL', `app.close() did not finish within ${opts.closeTimeoutMs}ms (drainMs=${drainMs})`]);
    else if (R.closeError) R.verdicts.push(['FAIL', `app.close() threw: ${R.closeError}`]);
    else if (R.closeMs > drainMs + 5000) R.verdicts.push(['WARN', `app.close() slow: ${R.closeMs}ms > drainMs+5s (${drainMs + 5000}ms) — suggests a second drain wait inside a listener close() (see per-listener timings)`]);
    else R.verdicts.push(['PASS', `app.close() completed in ${R.closeMs}ms (drainMs=${drainMs})`]);
    if (rssGrowth > 400 * 1048576) R.verdicts.push(['FAIL', `RSS grew ${mb(rssGrowth)} during hold (>400MB)`]);
    else if (rssGrowth > 150 * 1048576) R.verdicts.push(['WARN', `RSS grew ${mb(rssGrowth)} during hold`]);
    else R.verdicts.push(['PASS', `RSS growth during hold ${mb(rssGrowth)}`]);
    if (!responsive) R.verdicts.push(['FAIL', `unresponsive to fresh connections during flood (telnet=${probeOk(duringList, 'telnet-banner')}, http=${probeOk(duringList, 'http-robots')}, baselineResponsive=${baselineResponsive})`]);
    else R.verdicts.push(['PASS', 'fresh telnet/http probes answered during flood']);
    if (!probeOk(duringList, 'redis-ping')) R.findings.push(`Fresh redis probe got no data during flood (per-IP cap src/net/redis.js:58 PER_IP_MAX=8, enforced :2604 — flood holds all 8 slots; telnet/http still answered).`);
    for (const [proto, st] of R.perProto) {
      if (st.port && st.connected > 0 && (st.openAtSettle || 0) < st.connected)
        R.findings.push(proto === 'imap'
          ? `imap: ${st.connected - (st.openAtSettle || 0)} sockets closed within settle — pipelined TLS bytes after STARTTLS destroy the session (src/net/imap.js:644 destroys when reader.buffer is non-empty; smtp unshifts the partial record instead, src/net/smtp.js:670).`
          : `${proto}: ${st.connected - (st.openAtSettle || 0)} of ${st.connected} connected sockets closed by server within settle (cap hit, garbage rejection, or greeting timeout).`);
      if (st.port && (st.openAtHoldEnd ?? 0) < (st.openAtSettle || 0))
        R.findings.push(`${proto}: ${(st.openAtSettle || 0) - (st.openAtHoldEnd || 0)} socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).`);
      if (!st.port) R.findings.push(`${proto}: no port discovered (listener missing/failed to start?)`);
    }
    const slowListener = Object.entries(R.listenerCloseMs)
      .map(([n, r]) => [n, (r.drainMs || 0) + (r.closeMs || 0), r])
      .sort((a, b) => b[1] - a[1])[0];
    if (slowListener && slowListener[1] > (R.drainMs || 5000) + 500)
      R.findings.push(`Slowest listener close path: ${slowListener[0]} drain=${slowListener[2].drainMs ?? '?'}ms close=${slowListener[2].closeMs ?? '?'}ms (app races drain at drainMs then calls close(), src/app.js:115).`);
    R.slowestListener = slowListener ? slowListener[0] : null;
    if (R.churn.redis && R.churn.redis.gotData < R.churn.redis.attempted * 0.2 && R.churn.redis.attempted > 0)
      R.findings.push(`Redis churn got only ${R.churn.redis.gotData}/${R.churn.redis.attempted} responses while flood held (PER_IP_MAX=8 saturated, src/net/redis.js:2604 destroys over-cap sockets).`);
    if (R.churn.telnet && R.churn.telnet.closedFast > 0)
      R.findings.push(`Telnet churn: ${R.churn.telnet.closedFast}/${R.churn.telnet.attempted} connections closed with no banner — consistent with the per-IP rate/burst connection bucket (src/net/telnet.js:330-356, gate :847-849) refusing once burst (default 80) is spent.`);
    if (R.churn['dns-udp'] && R.churn['dns-udp'].attempted > 0 && R.churn['dns-udp'].responses < R.churn['dns-udp'].attempted * 0.8)
      R.findings.push(`DNS churn answered ${R.churn['dns-udp'].responses}/${R.churn['dns-udp'].attempted} pipelined queries within the collection window (server throttling and/or client receive-buffer drops under burst; single-threaded loopback UDP).`);
    if (R.udp && R.udp.dnsValidSent > 0 && (R.udp.dnsValidResponses ?? 0) < R.udp.dnsValidSent * 0.8)
      R.findings.push(`UDP flood: only ${R.udp.dnsValidResponses}/${R.udp.dnsValidSent} valid DNS queries matched a response (garbage DNS/TFTP mostly dropped or ERROR replies; see UDP section).`);
    if (R.unhandled.length) R.findings.push(`${R.unhandled.length} unhandled rejection/exception(s) captured (first: ${R.unhandled[0]})`);
    if (R.consoleErrorCount > 1) R.findings.push(`${R.consoleErrorCount} console.error lines during run (1 expected: ASN data load failure at boot, src/app.js:56). Samples in report.`);
    if (R.startedListeners.length < ALL_PROTOCOLS.length)
      R.findings.push(`Only ${R.startedListeners.length}/${ALL_PROTOCOLS.length} listeners started: ${R.startedListeners.join(', ')}`);
    const unknownStarted = R.startedListeners.filter((n) => !ALL_PROTOCOLS.includes(n));
    if (unknownStarted.length)
      R.findings.push(`Listeners started that this soak does not flood (update ALL_PROTOCOLS/TCP_TARGETS): ${unknownStarted.join(', ')}`);
  } catch (e) {
    R.bootError = esc(e?.stack || e);
    R.verdicts.push(['FAIL', `soak aborted: ${R.bootError}`]);
  } finally {
    R.runtimeMs = Date.now() - startedAt;
    for (const t of trickleTimers) clearInterval(t);
    try { udpSocket?.close(); } catch { /* gone */ }
    for (const t of tracked) destroyTracked(t);
    if (app && !R.closeMs) {
      // Boot-phase failure path: still try to close so the process can exit.
      try { await Promise.race([app.close(), sleep(3000)]); } catch { /* report already */ }
    }
    console.error = origError;
    writeReport(R);
    printCompact(R);
  }

  const failed = R.verdicts.some(([v]) => v === 'FAIL');
  if (R.closeTimedOut) process.exit(1); // close promise still pending: force exit
  if (failed) process.exitCode = 1;
  // Leak watchdog: unref'd, so a clean event loop exits 0 immediately; if
  // leaked handles keep the process alive it fires and fails the run.
  const watchdog = setTimeout(() => {
    let handles = [];
    try { handles = (process._getActiveHandles?.() || []).map((h) => h?.constructor?.name || '?'); } catch { /* private API */ }
    console.log(`FAIL process did not exit cleanly within 3s of close (active handles: ${handles.join(', ') || 'unknown'})`);
    process.exit(3);
  }, 3000);
  watchdog.unref?.();
}

// Code-inferred notes (verified line refs; integrator to confirm against
// current sources). Kept separate from observed results above.
const STATIC_NOTES = [
  'Shutdown path: src/app.js:107-122 closes trap/dash, awaits trap.drain(), then per net listener races drain() at drainMs (default 5000, src/config.js:100) and calls handle.close(). trap.drain() itself (src/trap.js:252-254) has no deadline; it is bounded in practice because closeAllConnections (src/app.js:108) destroys HTTP sockets first.',
  'Double-wait (observed, SMB): src/net/smb.js drain() waits race(pending, drainMs) without destroying sockets (:2221-2225) and close() repeats the same wait before destroying (:2199-2209). App sequence (race drain at drainMs, then close(), src/app.js:115-117) therefore serialises two drainMs waits ≈ 10s at defaults. SSH has the close()-side wait (src/net/ssh.js:1615-1627) but no drain(), so it is only waited once.',
  'Connection token buckets: telnet (src/net/telnet.js:330-356, gate :847-849) and redis (src/net/redis.js:994-1009) consume the shared rate/burst budget per connection (defaults rate=25/s, burst=80, src/config.js:111). Rapid churn from one IP is refused once burst is spent, independent of concurrency caps.',
  'Redis per-IP cap is hard 8: src/net/redis.js:58 PER_IP_MAX, enforced at :2604 (socket.destroy). Any soak/probe from one IP beyond 8 concurrent redis sessions is rejected by design — fresh-probe and churn failures on redis during a held flood are expected, not a hang.',
  'SSH has a global session cap but no per-client cap in the connection handler: maxSessions defaults to cfg.maxActive (300) at src/net/ssh.js:1555, gate at :1567. One source IP can occupy all SSH sessions. SMB has the same shape (src/net/smb.js:767, gate :2072).',
  'Trap (HTTP) caps: src/trap.js:261 global cfg.maxActive and per-client max(4, maxActive/5) = 60 at defaults; server.maxConnections = maxActive*8 at :275. Net modules mostly mirror 300/60; exceptions observed in caps: redis 8/IP, ldap 16/IP (src/net/ldap.js:822).',
  'Buffer ceilings seen in code: ssh pre-version buffer fails >1024B (src/net/ssh.js:633) and inBuf >256KB (:626); redis parser pending cap 256KB (src/net/redis.js:52,359) and 64KB max bulk (:747); smtp line reader pauses the socket past 64KB queued (src/net/smtp.js:45,108); ldap MAX_BUFFER 256KB (src/net/ldap.js:58). Trickle at 1B/0.5s stays far below all of these — caps are not exercised by this soak alone.',
  'STARTTLS partials: smtp caps concurrent handshakes at 32 with a 10s timeout (src/net/smtp.js:51-52, gate :940); pop3/imap have similar 10s upgrade timeouts. Partial-TLS sockets therefore pin a session for up to ~10s regardless of idleMs.',
  'proxy-decoy binds two listeners (SOCKS + HTTP proxy) from one descriptor (src/net/proxy-decoy.js:1079-1124) but handle.port is the SOCKS port only (:1160); the HTTP port is handle.ports.http (:1161) and is not surfaced in app.netPorts (src/app.js:103).',
  'DNS/TCP: maxConnections = max(16, maxActive*4) (src/net/dns.js:880); UDP drops messages >4096B (:25,767). TFTP transfers use fresh ephemeral TID sockets (src/net/tftp.js:681-712), so TFTP response source ports differ from the listener port.',
];

function writeReport(R) {
  const outPath = decideOutPath(R.opts.out);
  try { mkdirSync(dirname(outPath), { recursive: true }); } catch { /* surfaced below */ }
  const lines = [];
  lines.push('# Soak / load findings — net listeners', '');
  lines.push(`- Generated: ${new Date().toISOString()} (node ${process.version}, ${process.platform}/${process.arch})`);
  lines.push(`- Command: node scripts/soak.mjs --conns-per-proto ${R.opts.connsPerProto} --hold-ms ${R.opts.holdMs} --partial ${R.opts.partial}${R.opts.fast ? ' --fast' : ''} --churn ${R.opts.churn} --udp-packets ${R.opts.udpPackets}`);
  lines.push(`- Runtime: ${R.runtimeMs}ms; boot ${R.bootMs ?? '?'}ms; listeners started ${R.startedListeners.length}/${ALL_PROTOCOLS.length}: ${R.startedListeners.join(', ') || '(none)'}`);
  if (R.bootError) lines.push(`- Boot error: ${R.bootError}`);
  lines.push('', '## Headline numbers', '');
  if (R.rss.boot) {
    const g = (k) => (R.rss[k] ? `${mb(R.rss[k].rss)} (heap ${mb(R.rss[k].heapUsed)})` : '?');
    lines.push(`- RSS boot ${g('boot')} → flood-settle ${g('floodSettle')} → during ${g('during')} → hold-end ${g('holdEnd')} → after-close ${g('afterClose')}`);
    lines.push(`- RSS growth during hold: ${mb(R.rssGrowthDuringHold ?? 0)} (FAIL threshold 400MB). Note: client flood sockets live in this same process, so RSS mixes server + client memory.`);
  }
  lines.push(`- app.close(): ${R.closeMs ?? '?'}ms (drainMs=${R.drainMs ?? '?'}, FAIL if >25000ms or timed out)${R.closeTimedOut ? ' TIMED OUT' : ''}${R.closeError ? ` error=${R.closeError}` : ''}`);
  lines.push(`- Event-loop lag max during hold: ${R.lagMaxMs}ms (200ms sampler)`);
  lines.push(`- console.error lines: ${R.consoleErrorCount}; unhandled rejections/exceptions: ${R.unhandled.length}`);
  lines.push('', '## Verdicts', '');
  for (const [v, msg] of R.verdicts.length ? R.verdicts : [['WARN', 'no verdicts recorded']]) lines.push(`- ${v}: ${msg}`);
  lines.push('', '## Per-protocol flood (client-side view)', '');
  lines.push('| proto | port | att | conn | open@settle | open@hold-end | open@after-close | bytesIn | closedByPeer@settle |');
  lines.push('|---|---:|---:|---:|---:|---:|---:|---:|---:|');
  for (const t of TCP_TARGETS) {
    const st = R.perProto.get(t);
    if (!st) { lines.push(`| ${t} | ${R.ports[t] || '?'} | - | - | - | - | - | - | - |`); continue; }
    lines.push(`| ${t} | ${st.port || '?'} | ${st.attempted} | ${st.connected} | ${st.openAtSettle ?? '?'} | ${st.openAtHoldEnd ?? '?'} | ${st.openAfterClose ?? '?'} | ${st.bytesIn} | ${st.closedByPeerAtSettle ?? '?'} |`);
  }
  if (Object.keys(R.listenerCloseMs).length) {
    lines.push('', '## Per-listener close timings (instrumented handles)', '');
    lines.push('| listener | drain() ms | close() ms |');
    lines.push('|---|---:|---:|');
    for (const [n, r] of Object.entries(R.listenerCloseMs).sort((a, b) => ((b[1].drainMs || 0) + (b[1].closeMs || 0)) - ((a[1].drainMs || 0) + (a[1].closeMs || 0))))
      lines.push(`| ${n} | ${r.drainMs ?? '-'} | ${r.closeMs ?? '-'}${r.closeError || r.drainError ? ' (error)' : ''} |`);
  }
  lines.push('', '## Fresh-connection probes', '');
  lines.push('| phase | probe | ok | ms | bytes | error/sample |');
  lines.push('|---|---|---:|---:|---:|---|');
  for (const p of R.probes) lines.push(`| ${p.phase} | ${p.label} | ${p.ok} | ${p.ms} | ${p.bytes} | ${esc(p.error || p.sample)} |`);
  if (R.churn.redis) {
    lines.push('', '## Churn (flood sockets still held)', '');
    lines.push(`- redis: attempted=${R.churn.redis.attempted} connected=${R.churn.redis.connected} gotData=${R.churn.redis.gotData} closedFast=${R.churn.redis.closedFast} errors=${R.churn.redis.errors}`);
    lines.push(`- telnet: attempted=${R.churn.telnet.attempted} connected=${R.churn.telnet.connected} gotData=${R.churn.telnet.gotData} closedFast=${R.churn.telnet.closedFast} errors=${R.churn.telnet.errors}`);
    lines.push(`- dns-udp: attempted=${R.churn['dns-udp'].attempted} responses=${R.churn['dns-udp'].responses} errors=${R.churn['dns-udp'].errors}`);
  }
  if (R.udp) {
    const u = R.udp;
    lines.push('', '## UDP flood (one source socket)', '');
    lines.push(`- sent=${u.sent} (dnsValid=${u.dnsValidSent} dnsGarbage=${u.dnsGarbageSent} tftpValid=${u.tftpValidSent} tftpGarbage=${u.tftpGarbageSent} snmpValid=${u.snmpValidSent} snmpGarbage=${u.snmpGarbageSent})`);
    lines.push(`- responses=${u.responses} (from-dns-port=${u.dnsResponses}, matching-valid-dns=${u.dnsValidResponses}, from-snmp-port=${u.snmpResponses}, tftp/other=${u.tftpResponses + u.otherResponses}) errors=${u.errors} sample=${esc(u.sample)}`);
  }
  lines.push('', '## Observed findings', '');
  if (R.findings.length) for (const f of R.findings) lines.push(`- ${f}`);
  else lines.push('- none');
  if (R.consoleErrors.length) {
    lines.push('', '## console.error samples', '');
    for (const s of R.consoleErrors) lines.push(`- ${s}`);
  }
  if (R.unhandled.length) {
    lines.push('', '## Unhandled rejections/exceptions (first 5)', '');
    for (const s of R.unhandled.slice(0, 5)) lines.push(`- ${s}`);
  }
  lines.push('', '## Code-inferred notes (verify before acting)', '');
  for (const n of STATIC_NOTES) lines.push(`- ${n}`);
  lines.push('');
  try { writeFileSync(outPath, lines.join('\n')); } catch (e) { console.log(`soak: could not write ${outPath}: ${e.message}`); }
  R.outPath = outPath;
}

function decideOutPath(out) {
  if (!out) return join(ROOT, 'docs', 'audits', 'soak.md');
  return isAbsolute(out) ? out : resolve(process.cwd(), out);
}

function printCompact(R) {
  console.log(`soak: runtime=${R.runtimeMs}ms boot=${R.bootMs ?? '?'}ms listeners=${R.startedListeners.length}/${ALL_PROTOCOLS.length}`);
  if (R.rss.boot) console.log(`soak: RSS boot=${mb(R.rss.boot.rss)} during=${R.rss.during ? mb(R.rss.during.rss) : '?'} holdEnd=${R.rss.holdEnd ? mb(R.rss.holdEnd.rss) : '?'} afterClose=${R.rss.afterClose ? mb(R.rss.afterClose.rss) : '?'} growth=${mb(R.rssGrowthDuringHold ?? 0)}`);
  console.log(`soak: close=${R.closeMs ?? '?'}ms (drainMs=${R.drainMs ?? '?'})${R.closeTimedOut ? ' TIMED-OUT' : ''} lagMax=${R.lagMaxMs}ms console.error=${R.consoleErrorCount} unhandled=${R.unhandled.length}`);
  if (R.slowestListener) { const r = R.listenerCloseMs[R.slowestListener]; console.log(`soak: slowest listener ${R.slowestListener} drain=${r.drainMs ?? '?'}ms close=${r.closeMs ?? '?'}ms`); }
  const during = R.probes.filter((p) => p.phase === 'during-flood');
  for (const p of during) console.log(`soak: probe[during] ${p.label} ok=${p.ok} ms=${p.ms} ${p.error || p.sample}`);
  for (const [v, m] of R.verdicts) console.log(`soak: ${v} ${m}`);
  for (const f of R.findings.slice(0, 12)) console.log(`soak: finding ${f}`);
  console.log(`soak: report=${R.outPath || decideOutPath(R.opts.out)}`);
}

main().catch((e) => { console.error(e); process.exit(2); });
