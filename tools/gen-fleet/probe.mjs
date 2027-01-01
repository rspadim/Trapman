// Read-only discovery probe for hosts the operator owns (or is otherwise
// explicitly authorized to probe). Run it only against your own authorized
// targets: it connects, reads banners, handshakes TLS and sends one packet
// to a few UDP services, then writes an inventory JSON the fleet-design
// loop (console.mjs + RUNBOOK-FLEET.md) reads. It never authenticates,
// writes, exploits, or retries: one connection/packet per port.
// Safety: private/loopback/link-local/reserved literal IPs and hostnames
// (localhost, *.local) are refused, as is any hostname that resolves to
// such an address, unless allowPrivate / --allow-private is passed for a
// lab host you own. Zero deps, Node stdlib (net/tls/dgram/crypto/dns) only.
import { randomInt } from 'node:crypto';
import dns from 'node:dns';
import { mkdirSync, writeFileSync } from 'node:fs';
import { connect as tcpConnect, isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { connect as tlsConnect } from 'node:tls';
import dgram from 'node:dgram';
import { pathToFileURL } from 'node:url';

export const DEFAULT_TCP_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 5432, 6379,
  8080, 8443, 11211, 1883, 389, 119, 70, 43, 79, 113,
];
export const DEFAULT_UDP_PORTS = [53, 69, 161, 51820];

const TLS_PORTS = new Set([443, 8443, 993, 995]);
const HTTP_PORTS = new Set([80, 8080]);
const TLS_HTTP_PORTS = new Set([443, 8443]);
const TLS_BANNER_PORTS = new Set([993, 995]);
// Plain services that normally speak first (greeting/banner on connect).
const SPEAK_FIRST_PORTS = new Set([21, 22, 23, 25, 110, 119, 143, 3306, 113]);
const CONCURRENCY = 16;

export function parsePortsList(input) {
  const items = Array.isArray(input) ? input : String(input).split(',');
  const out = [];
  for (const raw of items) {
    const s = String(raw).trim();
    if (!s) throw new Error(`invalid port "" in ${JSON.stringify(String(input))}`);
    if (!/^\d+$/.test(s)) throw new Error(`invalid port "${s}"`);
    const n = Number(s);
    if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`port out of range 1-65535: "${s}"`);
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

// ---- private / reserved address detection ---------------------------------

function parseIPv4Parts(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
}

function ipv4Blocked([a, b, c]) {
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // private
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 0) return true; // 192.0.0.0/29 + TEST-NET-1 (192.0.2.0/24)
  if (a === 192 && b === 88 && c === 99) return true; // deprecated 6to4 relay
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking 198.18/15
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function expandIPv6(ip) {
  let s = ip.toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const idx = s.lastIndexOf(':');
    const v4 = parseIPv4Parts(s.slice(idx + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, idx + 1)}${hi}:${lo}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side) => {
    if (side === '') return [];
    const out = [];
    for (const p of side.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };
  const head = parseSide(halves[0]);
  const tail = halves.length === 2 ? parseSide(halves[1]) : [];
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  return [...head, ...Array(missing).fill(0), ...tail];
}

function ipv6Blocked(ip) {
  const g = expandIPv6(ip);
  if (!g) return true; // unparseable colon address: refuse by default
  if (g.every((x) => x === 0)) return true; // ::
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::/96 embed an IPv4 address.
  const embedded = (hi, lo) => ipv4Blocked([hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]);
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return embedded(g[6], g[7]);
  if (g[0] === 0x0064 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return embedded(g[6], g[7]);
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x0100 && g.slice(1, 4).every((x) => x === 0)) return true; // discard 100::/64
  return false;
}

export function isPrivateOrReservedAddress(ip) {
  const s = String(ip).trim().toLowerCase();
  const v4 = parseIPv4Parts(s);
  if (v4) return ipv4Blocked(v4);
  if (s.includes(':')) return ipv6Blocked(s);
  return false;
}

function isBlockedName(hostLower) {
  return hostLower === 'localhost' || hostLower.endsWith('.localhost') || hostLower.endsWith('.local');
}

function normalizeHost(host) {
  let h = String(host).trim();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  return h;
}

async function assertProbeAllowed(host, allowPrivate) {
  if (/\s/.test(host) || host.includes('/') || host.includes('\\')) {
    throw new Error(`invalid host "${host}"`);
  }
  const lower = host.toLowerCase().replace(/\.$/, '');
  const refusal = (why) => new Error(
    `refusing to probe ${host}: ${why}. Pass --allow-private only for lab hosts you own and are authorized to probe.`,
  );
  const version = isIP(host);
  if (version) {
    if (!allowPrivate && isPrivateOrReservedAddress(host)) {
      throw refusal('literal private/loopback/link-local/reserved IP');
    }
    return { address: host, family: version };
  }
  if (!allowPrivate && isBlockedName(lower)) throw refusal('localhost/.local names are private by definition');
  let addrs;
  try {
    addrs = await dns.promises.lookup(host, { all: true, verbatim: true });
  } catch (e) {
    throw new Error(`cannot resolve host ${host}: ${e.message}`);
  }
  if (!allowPrivate) {
    for (const a of addrs) {
      if (isPrivateOrReservedAddress(a.address)) {
        throw refusal(`resolves to private/loopback/link-local/reserved address ${a.address}`);
      }
    }
  }
  const first = addrs[0];
  return first ? { address: first.address, family: first.family || 4 } : { address: host, family: 4 };
}

// ---- small text helpers ----------------------------------------------------

function sanitizeLine(text, max = 200) {
  return String(text).replace(/[^\x09\x20-\x7e]/g, '.').replace(/\s+/g, ' ').trim().slice(0, max);
}

function bannerFromBuffer(buf) {
  if (!buf || !buf.length) return undefined;
  const first = buf.toString('latin1').split(/\r?\n/)[0];
  const clean = sanitizeLine(first);
  return clean || undefined;
}

function safeFromCodePoint(cp) {
  if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return '?';
  try { return String.fromCodePoint(cp); } catch { return '?'; }
}

function decodeEntities(s) {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => safeFromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => safeFromCodePoint(Number(dec)))
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&nbsp;/g, ' ');
}

function parseHttp(buf) {
  if (!buf || !buf.length) return null;
  const text = buf.toString('utf8');
  const m = /^HTTP\/\d+(?:\.\d+)?[ \t]+(\d{3})\b/.exec(text);
  if (!m) return null;
  const headers = {};
  for (const line of text.split(/\r?\n/).slice(1)) {
    if (!line.trim()) break;
    const idx = line.indexOf(':');
    if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  const titleM = /<title[^>]*>([^<]*)<\/title>/i.exec(text);
  const title = titleM ? sanitizeLine(decodeEntities(titleM[1]).trim()) : '';
  const server = headers.server ? sanitizeLine(headers.server) : '';
  const http = { status: Number(m[1]) };
  if (title) http.title = title;
  if (server) http.server = server;
  return http;
}

function httpLooksComplete(buf) {
  const text = buf.toString('latin1');
  if (/<\/title>/i.test(text)) return true;
  const headEnd = text.indexOf('\r\n\r\n') !== -1 ? text.indexOf('\r\n\r\n') + 4 : text.indexOf('\n\n') !== -1 ? text.indexOf('\n\n') + 2 : -1;
  if (headEnd === -1) return buf.length > 16384;
  const head = text.slice(0, headEnd);
  const cl = /content-length:\s*(\d+)/i.exec(head);
  if (cl) return buf.length - headEnd >= Number(cl[1]);
  return buf.length > 16384;
}

function hostHeader(host, port, defaultPort) {
  const h = isIP(host) === 6 ? `[${host}]` : host;
  return port === defaultPort ? h : `${h}:${port}`;
}

function httpRequest(host, port, defaultPort) {
  return `GET / HTTP/1.0\r\nHost: ${hostHeader(host, port, defaultPort)}\r\nUser-Agent: gen-fleet-probe\r\nConnection: close\r\n\r\n`;
}

// ---- TCP / TLS probing -----------------------------------------------------

function kindOfError(e) {
  if (e.code === 'ECONNREFUSED') return 'refused';
  if (e.code === 'ETIMEDOUT' || e.probeKind === 'timeout') return 'timeout';
  return 'error';
}

function connectTcp(address, port, timeoutMs, family) {
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const socket = tcpConnect({ host: address, port, ...(family ? { family } : {}) });
    const finish = (fn, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('connect', onConnect);
      socket.off('error', onError);
      socket.off('timeout', onTimeout);
      fn(v);
    };
    const onConnect = () => finish(resolvePromise, socket);
    const onError = (e) => { socket.destroy(); const err = new Error(e.message); err.code = e.code; err.probeKind = kindOfError(e); finish(rejectPromise, err); };
    const onTimeout = () => { socket.destroy(); const err = new Error(`connect timed out after ${timeoutMs}ms`); err.probeKind = 'timeout'; finish(rejectPromise, err); };
    const timer = setTimeout(onTimeout, timeoutMs);
    timer.unref?.();
    socket.setTimeout(timeoutMs);
    socket.once('connect', onConnect);
    socket.once('error', onError);
    socket.once('timeout', onTimeout);
  });
}

function connectTls(address, port, timeoutMs, servername, family) {
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const socket = tlsConnect({
      host: address, port, rejectUnauthorized: false, timeout: timeoutMs,
      ...(family ? { family } : {}),
      servername: servername && !isIP(servername) ? servername : undefined,
    });
    const finish = (fn, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('secureConnect', onSecure);
      socket.off('error', onError);
      socket.off('timeout', onTimeout);
      fn(v);
    };
    const onSecure = () => finish(resolvePromise, socket);
    const onError = (e) => { socket.destroy(); const err = new Error(e.message); err.code = e.code; err.probeKind = kindOfError(e); finish(rejectPromise, err); };
    const onTimeout = () => { socket.destroy(); const err = new Error(`TLS connect timed out after ${timeoutMs}ms`); err.probeKind = 'timeout'; finish(rejectPromise, err); };
    const timer = setTimeout(onTimeout, timeoutMs);
    timer.unref?.();
    socket.once('secureConnect', onSecure);
    socket.once('error', onError);
    socket.once('timeout', onTimeout);
  });
}

function waitForData(socket, waitMs, shouldStop) {
  return new Promise((resolvePromise) => {
    const chunks = [];
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('error', onError);
    };
    const finish = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(Buffer.concat(chunks));
    };
    const onData = (chunk) => {
      chunks.push(chunk);
      let stop = false;
      try { stop = shouldStop ? shouldStop(Buffer.concat(chunks)) : false; } catch { stop = false; }
      if (stop) finish();
    };
    const onEnd = finish;
    const onError = finish;
    const timer = setTimeout(finish, waitMs);
    timer.unref?.();
    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('error', onError);
  });
}

const hasNewline = (buf) => buf.includes(0x0a);

async function probePlainTcp(target, port, timeoutMs) {
  let socket;
  try {
    socket = await connectTcp(target.address, port, timeoutMs, target.family);
  } catch (e) {
    return { port, state: e.probeKind === 'refused' ? 'closed' : 'filtered' };
  }
  socket.on('error', () => { /* waitForData handles its own reads */ });
  socket.setTimeout(0);
  let buf = Buffer.alloc(0);
  let http = null;
  let banner;
  try {
    if (HTTP_PORTS.has(port)) {
      socket.write(httpRequest(target.name, port, 80));
      buf = await waitForData(socket, timeoutMs, httpLooksComplete);
      http = parseHttp(buf);
    } else if (SPEAK_FIRST_PORTS.has(port)) {
      buf = await waitForData(socket, timeoutMs, hasNewline);
      if (!buf.length) {
        // Greeting never came: maybe a web service on this port; one GET.
        try { socket.write(httpRequest(target.name, port, 80)); } catch { /* closed */ }
        buf = await waitForData(socket, Math.min(timeoutMs, 1000), httpLooksComplete);
        http = parseHttp(buf);
      }
    } else {
      // Unknown port: brief grace for a speak-first banner, then one HTTP GET
      // so web services on ephemeral/high ports are still identified.
      const grace = Math.min(timeoutMs, 600);
      buf = await waitForData(socket, grace, hasNewline);
      if (!buf.length) {
        try { socket.write(httpRequest(target.name, port, 80)); } catch { /* closed */ }
        buf = await waitForData(socket, timeoutMs, httpLooksComplete);
        http = parseHttp(buf);
      }
    }
  } catch { /* socket died mid-read; whatever we collected stands */ }
  try { socket.destroy(); } catch { /* already gone */ }
  if (!http) banner = bannerFromBuffer(buf);
  const entry = { port, state: 'open' };
  if (banner) entry.banner = banner;
  if (http) entry.http = http;
  return entry;
}

function formatCertName(name) {
  if (!name || typeof name !== 'object') return '';
  return Object.entries(name).map(([k, v]) => `${k}=${v}`).join(', ');
}

async function probeTlsTcp(target, port, timeoutMs) {
  let socket;
  try {
    socket = await connectTls(target.address, port, timeoutMs, target.name, target.family);
  } catch (e) {
    if (e.probeKind === 'refused') return { port, state: 'closed' };
    if (e.probeKind === 'timeout') return { port, state: 'filtered' };
    // Not TLS (plain service on a TLS port, reset, alert...): fall back to a
    // plain read so the port is still inventoried as what it actually is.
    return probePlainTcp(target, port, timeoutMs);
  }
  socket.on('error', () => { /* waitForData handles its own reads */ });
  socket.setTimeout(0);
  let buf = Buffer.alloc(0);
  let http = null;
  let banner;
  const cert = socket.getPeerCertificate() || {};
  const tls = {};
  const subject = formatCertName(cert.subject);
  const issuer = formatCertName(cert.issuer);
  if (subject) tls.subject = subject;
  if (issuer) tls.issuer = issuer;
  if (cert.subjectaltname) tls.san = cert.subjectaltname;
  if (cert.valid_to) tls.validTo = cert.valid_to;
  const protocol = socket.getProtocol();
  if (protocol) tls.protocol = protocol;
  // rejectUnauthorized:false makes authorized false in the normal case; that
  // is expected for a probe recording a cert, not a verdict on its validity.
  tls.authorized = socket.authorized;
  try {
    if (TLS_HTTP_PORTS.has(port)) {
      socket.write(httpRequest(target.name, port, 443));
      buf = await waitForData(socket, timeoutMs, httpLooksComplete);
      http = parseHttp(buf);
    } else if (TLS_BANNER_PORTS.has(port)) {
      buf = await waitForData(socket, Math.min(timeoutMs, 1000), hasNewline);
      banner = bannerFromBuffer(buf);
    }
  } catch { /* socket died mid-read */ }
  try { socket.destroy(); } catch { /* already gone */ }
  const entry = { port, state: 'open' };
  if (banner) entry.banner = banner;
  if (http) entry.http = http;
  entry.tls = tls;
  return entry;
}

// ---- UDP probing (one packet each, no retries) -----------------------------

function buildDnsQuery(id) {
  const labels = Buffer.concat('example.com'.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')])));
  const qname = Buffer.concat([labels, Buffer.from([0])]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // RD
  header.writeUInt16BE(1, 4); // QDCOUNT
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(1, 0); // QTYPE A
  tail.writeUInt16BE(1, 2); // QCLASS IN
  return Buffer.concat([header, qname, tail]);
}

const berLength = (len) => (len < 128 ? Buffer.from([len]) : Buffer.from([0x81, len]));
const berTlv = (tag, content) => Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
function berInteger(n) {
  if (n === 0) return berTlv(0x02, Buffer.from([0]));
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return berTlv(0x02, Buffer.from(bytes));
}
function buildSnmpGet(requestId) {
  const oid = berTlv(0x06, Buffer.from([1 * 40 + 3, 6, 1, 2, 1, 1, 1, 0])); // 1.3.6.1.2.1.1.1.0 sysDescr.0
  const varBind = berTlv(0x30, Buffer.concat([oid, berTlv(0x05, Buffer.alloc(0))]));
  const pdu = berTlv(0xa0, Buffer.concat([ // GetRequest-PDU
    berInteger(requestId), berInteger(0), berInteger(0), berTlv(0x30, varBind),
  ]));
  return berTlv(0x30, Buffer.concat([berInteger(1), berTlv(0x04, Buffer.from('public', 'ascii')), pdu])); // v2c
}
function buildTftpRrq() {
  return Buffer.concat([
    Buffer.from([0, 1]), Buffer.from('nonexistent-probe-file\0octet\0', 'ascii'),
  ]);
}

function describeUdpReply(port, buf, dnsId) {
  if (port === 53) {
    if (buf.length < 12) return { state: 'open', detail: `malformed DNS response (${buf.length} bytes)` };
    const flags = buf.readUInt16BE(2);
    const rcode = flags & 0x000f;
    const answers = buf.readUInt16BE(6);
    return { state: 'open', detail: `dns rcode=${rcode} answers=${answers}` };
  }
  if (port === 51820) {
    return { state: 'responded', detail: `bytes=${buf.length} type=${buf.length ? buf[0] : '-'}` };
  }
  if (port === 161) {
    return { state: 'open', detail: `response bytes=${buf.length}${buf[0] === 0x30 ? ' sequence' : ''}` };
  }
  if (port === 69) {
    if (buf.length < 2) return { state: 'open', detail: `short TFTP reply (${buf.length} bytes)` };
    const opcode = buf.readUInt16BE(0);
    if (opcode === 5 && buf.length >= 4) {
      const code = buf.readUInt16BE(2);
      const msg = buf.subarray(4).toString('ascii').replace(/\0.*$/, '').trim();
      return { state: 'open', detail: `error ${code}${msg ? ` ${sanitizeLine(msg, 80)}` : ''}` };
    }
    return { state: 'open', detail: `opcode=${opcode} bytes=${buf.length}` };
  }
  return { state: 'open', detail: `bytes=${buf.length}` };
}

function probeUdp(target, port, timeoutMs) {
  const { address, family } = target;
  const dnsId = randomInt(0, 65536);
  let payload;
  if (port === 53) payload = buildDnsQuery(dnsId);
  else if (port === 51820) payload = Buffer.alloc(148);
  else if (port === 161) payload = buildSnmpGet(randomInt(1, 65536));
  else if (port === 69) payload = buildTftpRrq();
  else return Promise.resolve({ port, state: 'no-response', detail: 'unsupported UDP probe' });

  return new Promise((resolvePromise) => {
    const socket = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
    let settled = false;
    const finish = (entry) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch { /* already closed */ }
      resolvePromise(entry);
    };
    const timer = setTimeout(() => finish({ port, state: 'no-response' }), timeoutMs);
    timer.unref?.();
    socket.once('error', (e) => finish({ port, state: 'filtered', detail: sanitizeLine(`${e.code || 'error'} ${e.message}`, 120) }));
    socket.once('message', (msg) => finish({ port, ...describeUdpReply(port, msg, dnsId) }));
    try {
      socket.send(payload, port, address, (e) => {
        if (e) finish({ port, state: 'filtered', detail: sanitizeLine(`${e.code || 'error'} ${e.message}`, 120) });
      });
    } catch (e) {
      finish({ port, state: 'filtered', detail: sanitizeLine(e.message, 120) });
    }
  });
}

// ---- orchestration ----------------------------------------------------------

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      try { out[i] = await fn(items[i]); }
      catch { out[i] = { port: items[i], state: 'filtered' }; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/**
 * Probe one authorized host read-only and return an inventory:
 * { host, probedAt, tcp: [{port, state, banner?, http?, tls?}],
 *   udp: [{port, state, detail?}] }
 * tcp state: 'open' | 'closed' (ECONNREFUSED) | 'filtered' (timeout/other).
 * udp state: 'open' | 'responded' (WireGuard port) | 'filtered' | 'no-response'.
 * opts.ports replaces the default TCP list; when given, UDP probes are the
 * default UDP ports contained in it, unless opts.udpPorts is given instead.
 */
export async function probeHost(host, { ports, timeoutMs = 2000, allowPrivate = false, udpPorts } = {}) {
  if (typeof host !== 'string' || !host.trim()) throw new Error('probe: host is required');
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('probe: timeoutMs must be a positive number');
  const hostName = normalizeHost(host);
  const tcpPorts = ports === undefined ? [...DEFAULT_TCP_PORTS] : parsePortsList(ports);
  const knownUdp = (p) => DEFAULT_UDP_PORTS.includes(p);
  const udpPortList = udpPorts !== undefined
    ? parsePortsList(udpPorts).filter(knownUdp)
    : ports === undefined ? [...DEFAULT_UDP_PORTS] : DEFAULT_UDP_PORTS.filter((p) => tcpPorts.includes(p));
  const resolved = await assertProbeAllowed(hostName, allowPrivate);
  const target = { name: hostName, address: resolved.address, family: resolved.family };
  const tcp = await mapLimit(tcpPorts, CONCURRENCY, (port) =>
    (TLS_PORTS.has(port) ? probeTlsTcp(target, port, timeoutMs) : probePlainTcp(target, port, timeoutMs)));
  const udp = await mapLimit(udpPortList, Math.max(1, udpPortList.length), (port) =>
    probeUdp(target, port, timeoutMs));
  return { host: hostName, probedAt: new Date().toISOString(), tcp, udp };
}

// ---- CLI --------------------------------------------------------------------

const USAGE = `usage:
  node tools/gen-fleet/probe.mjs <host> [--ports csv] [--allow-private] [--out file]
  Probe a host you own (or are authorized to probe) read-only and print/write
  an inventory JSON. Default TCP ports: ${DEFAULT_TCP_PORTS.join(',')}.
  Default UDP ports (when --ports is omitted): ${DEFAULT_UDP_PORTS.join(',')}.`;

async function main() {
  const argv = process.argv.slice(2);
  let host = null;
  let portsCsv = null;
  let outFile = null;
  let allowPrivate = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { console.log(USAGE); return; }
    else if (a === '--ports') { if (argv[i + 1] === undefined) { console.error(`probe: --ports needs a value\n${USAGE}`); process.exit(2); } portsCsv = argv[++i]; }
    else if (a === '--out') { if (argv[i + 1] === undefined) { console.error(`probe: --out needs a value\n${USAGE}`); process.exit(2); } outFile = argv[++i]; }
    else if (a === '--allow-private') allowPrivate = true;
    else if (a.startsWith('-')) { console.error(`probe: unknown argument ${a}\n${USAGE}`); process.exit(2); }
    else if (!host) host = a;
    else { console.error(`probe: unexpected extra argument ${a}\n${USAGE}`); process.exit(2); }
  }
  if (!host) { console.error(USAGE); process.exit(2); }
  let ports;
  try { ports = portsCsv === null ? undefined : parsePortsList(portsCsv); }
  catch (e) { console.error(`probe: ${e.message}\n${USAGE}`); process.exit(2); }
  let inventory;
  try {
    inventory = await probeHost(host, { ports, allowPrivate });
  } catch (e) {
    console.error(`probe: ${e.message}`);
    process.exit(1);
  }
  const json = JSON.stringify(inventory, null, 2);
  if (outFile) {
    const outAbs = resolve(outFile);
    mkdirSync(dirname(outAbs), { recursive: true });
    writeFileSync(outAbs, `${json}\n`);
  }
  console.log(json);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(`probe: ${e.message}`); process.exit(1); });
}
