import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { connect } from 'node:net';
import dns from '../src/net/dns.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'dns-test-secret-dns-test-secret-0123456789';
const BASE = 'example.test';
const T = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, OPT: 41, ANY: 255, AXFR: 252, IXFR: 251, CAA: 257 };

let cfg, world, handle, udpPort, tcpPort;
const events = [];

before(async () => {
  cfg = loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '1000', TRAP_BURST: '1000', TRAP_HOST: '127.0.0.1',
  });
  world = makeWorld(makeSeed(SECRET), cfg);
  handle = await dns.start({
    cfg, world, seed: world.seed, port: 0,
    emit: (ev) => events.push(ev),
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(ip)),
  });
  udpPort = handle.udpPort;
  tcpPort = handle.tcpPort;
});

after(async () => { await handle.close(); });

// ---- hand-built wire packets (no client library does the work for us) ----
let nextId = 0x1000;
function encodeName(name) {
  if (!name || name === '.') return Buffer.from([0]);
  const parts = name.replace(/\.$/, '').split('.').map((label) => {
    const buf = Buffer.from(label, 'latin1');
    return Buffer.concat([Buffer.from([buf.length]), buf]);
  });
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function buildQuery({ id = ++nextId, name = `www.${BASE}`, type = T.A, klass = 1, rd = true, cd = false, opcode = 0, edns = null, qd = 1, an = 0, ns = 0, rawQuestion = null, trailing = null } = {}) {
  const flags = ((opcode & 0xf) << 11) | (rd ? 0x0100 : 0) | (cd ? 0x0010 : 0);
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id & 0xffff, 0);
  head.writeUInt16BE(flags, 2);
  head.writeUInt16BE(qd, 4);
  head.writeUInt16BE(an, 6);
  head.writeUInt16BE(ns, 8);
  head.writeUInt16BE(edns ? 1 : 0, 10);
  const question = rawQuestion || Buffer.concat([encodeName(name), (() => { const b = Buffer.alloc(4); b.writeUInt16BE(type, 0); b.writeUInt16BE(klass, 2); return b; })()]);
  const parts = [head];
  if (qd > 0) parts.push(question);
  if (edns) {
    const opt = Buffer.alloc(11);
    opt.writeUInt16BE(T.OPT, 1);
    opt.writeUInt16BE(edns.size ?? 1232, 3);
    opt.writeUInt32BE((((edns.version ?? 0) & 0xff) << 16) | (edns.doBit ? 0x8000 : 0), 5);
    parts.push(opt);
  }
  if (trailing) parts.push(trailing);
  return { id, packet: Buffer.concat(parts) };
}

function decodeName(buf, start) {
  const labels = [];
  let pos = start, next = null, jumps = 0;
  for (;;) {
    assert.ok(pos < buf.length, 'name out of bounds');
    const len = buf[pos];
    if (len === 0) { if (next === null) next = pos + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      assert.ok(pos + 1 < buf.length, 'pointer out of bounds');
      if (next === null) next = pos + 2;
      assert.ok(++jumps <= 16, 'pointer loop');
      pos = ((len & 0x3f) << 8) | buf[pos + 1];
      continue;
    }
    assert.ok(pos + 1 + len <= buf.length, 'label out of bounds');
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('latin1'));
    pos += 1 + len;
  }
  return { name: labels.join('.'), next };
}

function formatAaaa(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(buf.readUInt16BE(i).toString(16));
  return groups.join(':');
}

function parseResponse(buf) {
  assert.ok(buf.length >= 12, 'response too short');
  const flags = buf.readUInt16BE(2);
  const out = {
    raw: buf,
    id: buf.readUInt16BE(0),
    qr: !!(flags & 0x8000),
    opcode: (flags >> 11) & 0xf,
    aa: !!(flags & 0x0400),
    tc: !!(flags & 0x0200),
    rd: !!(flags & 0x0100),
    ra: !!(flags & 0x0080),
    cd: !!(flags & 0x0010),
    rcode: flags & 0xf,
    qd: buf.readUInt16BE(4), an: buf.readUInt16BE(6), ns: buf.readUInt16BE(8), ar: buf.readUInt16BE(10),
    questions: [], answers: [], authority: [], additional: [],
  };
  let pos = 12;
  for (let i = 0; i < out.qd; i++) {
    const named = decodeName(buf, pos);
    assert.ok(named.next + 4 <= buf.length, 'question truncated');
    out.questions.push({ name: named.name, type: buf.readUInt16BE(named.next), klass: buf.readUInt16BE(named.next + 2) });
    pos = named.next + 4;
  }
  const readRR = () => {
    const named = decodeName(buf, pos);
    pos = named.next;
    assert.ok(pos + 10 <= buf.length, 'record truncated');
    const type = buf.readUInt16BE(pos), klass = buf.readUInt16BE(pos + 2);
    const ttl = buf.readUInt32BE(pos + 4), rdlen = buf.readUInt16BE(pos + 8);
    const rdataAt = pos + 10, rdataEnd = rdataAt + rdlen;
    assert.ok(rdataEnd <= buf.length, 'rdata truncated');
    const record = { name: named.name, type, klass, ttl, rdlen };
    if (type === T.A) record.address = [...buf.subarray(rdataAt, rdataEnd)].join('.');
    else if (type === T.AAAA) record.address = formatAaaa(buf.subarray(rdataAt, rdataEnd));
    else if (type === T.NS || type === T.CNAME || type === T.PTR) record.target = decodeName(buf, rdataAt).name;
    else if (type === T.SOA) {
      const mname = decodeName(buf, rdataAt);
      const rname = decodeName(buf, mname.next);
      let at = rname.next;
      record.mname = mname.name; record.rname = rname.name;
      record.serial = buf.readUInt32BE(at); record.refresh = buf.readUInt32BE(at + 4);
      record.retry = buf.readUInt32BE(at + 8); record.expire = buf.readUInt32BE(at + 12); record.minimum = buf.readUInt32BE(at + 16);
    } else if (type === T.MX) {
      record.preference = buf.readUInt16BE(rdataAt);
      record.exchange = decodeName(buf, rdataAt + 2).name;
    } else if (type === T.TXT) {
      record.strings = [];
      let at = rdataAt;
      while (at < rdataEnd) { const n = buf[at++]; record.strings.push(buf.subarray(at, at + n).toString('latin1')); at += n; }
    } else if (type === T.SRV) {
      record.priority = buf.readUInt16BE(rdataAt);
      record.weight = buf.readUInt16BE(rdataAt + 2);
      record.port = buf.readUInt16BE(rdataAt + 4);
      record.target = decodeName(buf, rdataAt + 6).name;
    } else if (type === T.OPT) {
      record.udpSize = klass; record.extendedRcode = (ttl >>> 24) & 0xff; record.version = (ttl >>> 16) & 0xff;
    } else record.data = buf.subarray(rdataAt, rdataEnd).toString('hex');
    pos = rdataEnd;
    return record;
  };
  for (let i = 0; i < out.an; i++) out.answers.push(readRR());
  for (let i = 0; i < out.ns; i++) out.authority.push(readRR());
  for (let i = 0; i < out.ar; i++) out.additional.push(readRR());
  out.end = pos;
  return out;
}

function udpExchange(packet, timeout = 900) {
  return new Promise((done) => {
    const sock = createSocket('udp4');
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.close(() => done(value)); } catch { done(value); }
    };
    const timer = setTimeout(() => finish(null), timeout);
    sock.on('error', () => finish(null));
    sock.on('message', (msg) => {
      try { finish({ raw: msg, msg: parseResponse(msg) }); }
      catch (e) { finish({ raw: msg, error: e }); }
    });
    sock.send(packet, udpPort, '127.0.0.1', (err) => { if (err) finish(null); });
  });
}
async function udpQuery(packet, timeout) {
  const got = await udpExchange(packet, timeout);
  assert.ok(got, 'no UDP response');
  assert.ok(!got.error, `unparsable UDP response: ${got.error}`);
  return got.msg;
}

function tcpChannel(port) {
  return new Promise((doneChannel, rejectChannel) => {
    const socket = connect(port, '127.0.0.1');
    const ready = [], waiting = [];
    let buffer = Buffer.alloc(0);
    socket.once('error', rejectChannel);
    socket.once('connect', () => {
      socket.off('error', rejectChannel);
      socket.on('error', () => {});
      doneChannel({
        query(packet) {
          const head = Buffer.alloc(2);
          head.writeUInt16BE(packet.length, 0);
          socket.write(Buffer.concat([head, packet]));
          if (ready.length) return Promise.resolve(ready.shift());
          return new Promise((resolveQuery, rejectQuery) => {
            const timer = setTimeout(() => rejectQuery(new Error('TCP timeout')), 2000);
            waiting.push({ resolveQuery: (v) => { clearTimeout(timer); resolveQuery(v); }, rejectQuery });
          });
        },
        close() { socket.destroy(); },
      });
    });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const len = buffer.readUInt16BE(0);
        if (buffer.length < 2 + len) break;
        const body = Buffer.from(buffer.subarray(2, 2 + len));
        buffer = buffer.subarray(2 + len);
        let parsed;
        try { parsed = parseResponse(body); } catch { parsed = null; }
        if (waiting.length) waiting.shift().resolveQuery(parsed);
        else ready.push(parsed);
      }
    });
  });
}
async function tcpQuery(packet, port = tcpPort) {
  const channel = await tcpChannel(port);
  try { return await channel.query(packet); } finally { channel.close(); }
}

const findEvent = (from, pred) => events.slice(from).find(pred);
const eventForId = (from, id) => findEvent(from, (ev) => ev.dnsId === id);

test('descriptor and bound handle', () => {
  assert.equal(dns.name, 'dns');
  assert.equal(dns.defaultPort, 53);
  assert.equal(dns.transport, 'both');
  assert.equal(typeof dns.start, 'function');
  assert.ok(Number.isInteger(udpPort) && udpPort > 0);
  assert.ok(Number.isInteger(tcpPort) && tcpPort > 0);
  assert.equal(typeof handle.close, 'function');
  assert.equal(handle.port, udpPort);
});

test('A and AAAA for existing hosts, deterministic and logged', async () => {
  const at = events.length;
  const q1 = buildQuery({ name: `www.${BASE}`, type: T.A });
  const r1 = await udpQuery(q1.packet);
  assert.equal(r1.id, q1.id);
  assert.equal(r1.qr, true);
  assert.equal(r1.aa, true);
  assert.equal(r1.ra, false);
  assert.equal(r1.rd, true);
  assert.equal(r1.rcode, 0);
  assert.equal(r1.questions[0].name, `www.${BASE}`);
  assert.equal(r1.answers.length, 2); // CNAME www -> apex, then the apex A
  assert.equal(r1.answers[0].type, T.CNAME);
  assert.equal(r1.answers[0].target, BASE);
  const a = r1.answers.find((x) => x.type === T.A);
  assert.ok(a, 'A record present');
  assert.match(a.address, /^10\.\d+\.\d+\.\d+$/);
  assert.equal(a.ttl, 300);

  const q2 = buildQuery({ name: `api.${BASE}`, type: T.AAAA });
  const r2 = await udpQuery(q2.packet);
  assert.equal(r2.answers.length, 1);
  assert.equal(r2.answers[0].type, T.AAAA);
  assert.match(r2.answers[0].address, /^fd00:/);

  const q3 = buildQuery({ name: `www.${BASE}`, type: T.A });
  const r3 = await udpQuery(q3.packet);
  assert.equal(r3.answers.find((x) => x.type === T.A).address, a.address, 'same name, same address');

  const ev = eventForId(at, q1.id);
  assert.ok(ev, 'event emitted');
  assert.equal(ev.proto, 'dns');
  assert.equal(ev.qname, `www.${BASE}`);
  assert.equal(ev.qtype, T.A);
  assert.equal(ev.qclass, 1);
  assert.equal(ev.rd, true);
  assert.equal(ev.cd, false);
  assert.equal(ev.transport, 'udp');
  assert.equal(ev.rcode, 0);
  assert.equal(ev.ra, false);
  assert.ok(ev.sid);
  assert.equal(ev.ip, clientKey('127.0.0.1'));
});

test('apex SOA, NS with glue, MX and TXT', async () => {
  const at = events.length;
  const soa = await udpQuery(buildQuery({ name: BASE, type: T.SOA }).packet);
  assert.equal(soa.rcode, 0);
  assert.equal(soa.answers[0].type, T.SOA);
  assert.equal(soa.answers[0].mname, `ns1.${BASE}`);
  assert.equal(soa.answers[0].rname, `hostmaster.${BASE}`);
  assert.match(String(soa.answers[0].serial), /^20261220\d{2}$/);
  assert.equal(soa.answers[0].refresh, 7200);
  assert.equal(soa.answers[0].retry, 3600);
  assert.equal(soa.answers[0].expire, 1209600);
  assert.equal(soa.answers[0].minimum, 3600);

  const ns = await udpQuery(buildQuery({ name: BASE, type: T.NS }).packet);
  assert.deepEqual(ns.answers.filter((x) => x.type === T.NS).map((x) => x.target), [`ns1.${BASE}`, `ns2.${BASE}`]);
  const glueNames = ns.additional.map((x) => `${x.name}/${x.type}`);
  assert.ok(glueNames.includes(`ns1.${BASE}/${T.A}`), 'ns1 glue A');
  assert.ok(glueNames.includes(`ns2.${BASE}/${T.AAAA}`), 'ns2 glue AAAA');

  const mx = await udpQuery(buildQuery({ name: BASE, type: T.MX }).packet);
  assert.equal(mx.answers[0].type, T.MX);
  assert.equal(mx.answers[0].preference, 10);
  assert.equal(mx.answers[0].exchange, `mail.${BASE}`);

  const txt = await udpQuery(buildQuery({ name: BASE, type: T.TXT }).packet);
  const texts = txt.answers.filter((x) => x.type === T.TXT).flatMap((x) => x.strings);
  assert.ok(texts.includes('v=spf1 mx -all'), JSON.stringify(texts));

  const dmarc = await udpQuery(buildQuery({ name: `_dmarc.${BASE}`, type: T.TXT }).packet);
  const dmarcTexts = dmarc.answers.flatMap((x) => x.strings || []);
  assert.ok(dmarcTexts.some((s) => s.startsWith('v=DMARC1; p=none; rua=mailto:hostmaster@')), JSON.stringify(dmarcTexts));

  const ev = findEvent(at, (e) => e.qname === BASE && e.qtype === T.SOA);
  assert.ok(ev);
  assert.equal(ev.nAnswers, 1);
});

test('NXDOMAIN, NODATA and out-of-zone REFUSED', async () => {
  const atNx = events.length;
  const qNx = buildQuery({ name: `nonexistent-zz9.${BASE}`, type: T.A });
  const nx = await udpQuery(qNx.packet);
  const nxEvent = eventForId(atNx, qNx.id);
  assert.equal(nxEvent.host, 'dns', 'a name that does not exist is not a maze host');
  assert.equal(nx.rcode, 3);
  assert.equal(nx.aa, true);
  assert.equal(nx.answers.length, 0);
  assert.equal(nx.authority[0].type, T.SOA);
  assert.equal(nx.authority[0].name, BASE);

  const nodata = await udpQuery(buildQuery({ name: `api.${BASE}`, type: T.TXT }).packet);
  assert.equal(nodata.rcode, 0);
  assert.equal(nodata.answers.length, 0);
  assert.equal(nodata.authority[0].type, T.SOA);

  const at = events.length;
  const q = buildQuery({ name: 'other.example.org', type: T.A });
  const refused = await udpQuery(q.packet);
  assert.equal(refused.rcode, 5);
  assert.equal(refused.aa, false);
  assert.equal(refused.answers.length, 0);
  const ev = eventForId(at, q.id);
  assert.equal(ev.outcome, 'refused');
  assert.equal(ev.qname, 'other.example.org');
});

test('aliases are CNAMEs to the canonical host', async () => {
  const r = await udpQuery(buildQuery({ name: `gitlab.${BASE}`, type: T.A }).packet);
  assert.equal(r.rcode, 0);
  assert.equal(r.answers[0].type, T.CNAME);
  assert.equal(r.answers[0].target, `git.${BASE}`);
  assert.ok(r.answers.some((x) => x.type === T.A && x.name === `git.${BASE}`), 'target A included');

  const cnameOnly = await udpQuery(buildQuery({ name: `s3.${BASE}`, type: T.CNAME }).packet);
  assert.equal(cnameOnly.answers.length, 1);
  assert.equal(cnameOnly.answers[0].target, `store.${BASE}`);

  const direct = await udpQuery(buildQuery({ name: `git.${BASE}`, type: T.CNAME }).packet);
  assert.equal(direct.rcode, 0);
  assert.equal(direct.answers.length, 0, 'canonical host has no CNAME');
  assert.equal(direct.authority[0].type, T.SOA);
});

test('validated role-env labels from the world exist', async () => {
  const label = world.makeLabel('api', 'stg', 'abc');
  const r = await udpQuery(buildQuery({ name: `${label}.${BASE}`, type: T.A }).packet);
  assert.equal(r.rcode, 0);
  assert.ok(r.answers.some((x) => x.type === T.A), 'world-validated label gets an A');
  const guessed = await udpQuery(buildQuery({ name: `api-stg-000000.${BASE}`, type: T.A }).packet);
  assert.equal(guessed.rcode, 3, 'a guessed label with a bad check is NXDOMAIN');
});

test('PTR only for our own addresses', async () => {
  const www = await udpQuery(buildQuery({ name: `www.${BASE}`, type: T.A }).packet);
  const ip = www.answers.find((x) => x.type === T.A).address;
  const reverse = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  const ptr = await udpQuery(buildQuery({ name: reverse, type: T.PTR }).packet);
  assert.equal(ptr.rcode, 0);
  assert.equal(ptr.answers[0].type, T.PTR);
  assert.ok(ptr.answers[0].target === BASE || ptr.answers[0].target === `www.${BASE}`, ptr.answers[0].target);

  const ns1 = await udpQuery(buildQuery({ name: `ns1.${BASE}`, type: T.A }).packet);
  const nsIp = ns1.answers.find((x) => x.type === T.A).address;
  const nsPtr = await udpQuery(buildQuery({ name: `${nsIp.split('.').reverse().join('.')}.in-addr.arpa`, type: T.PTR }).packet);
  assert.equal(nsPtr.answers[0].target, `ns1.${BASE}`);

  const unknown = await udpQuery(buildQuery({ name: '14.215.184.93.in-addr.arpa', type: T.PTR }).packet);
  assert.equal(unknown.rcode, 3, 'someone else\'s address is NXDOMAIN here');
});

test('SRV only at _http._tcp, CAA is NODATA', async () => {
  const srv = await udpQuery(buildQuery({ name: `_http._tcp.${BASE}`, type: T.SRV }).packet);
  assert.equal(srv.rcode, 0);
  assert.equal(srv.answers[0].type, T.SRV);
  assert.equal(srv.answers[0].port, 80);
  assert.ok(srv.answers[0].target === BASE || srv.answers[0].target === `www.${BASE}`);

  const nodata = await udpQuery(buildQuery({ name: `api.${BASE}`, type: T.SRV }).packet);
  assert.equal(nodata.answers.length, 0);
  assert.equal(nodata.authority[0].type, T.SOA);

  const caa = await udpQuery(buildQuery({ name: BASE, type: T.CAA }).packet);
  assert.equal(caa.rcode, 0);
  assert.equal(caa.answers.length, 0);
});

test('AXFR and IXFR are refused and logged, over UDP and TCP', async () => {
  const at = events.length;
  const q = buildQuery({ name: BASE, type: T.AXFR });
  const r = await udpQuery(q.packet);
  assert.equal(r.rcode, 5);
  assert.equal(r.answers.length, 0);
  const ev = eventForId(at, q.id);
  assert.equal(ev.axfr, true);
  assert.equal(ev.outcome, 'refused');

  const ix = await udpQuery(buildQuery({ name: BASE, type: T.IXFR }).packet);
  assert.equal(ix.rcode, 5);

  const viaTcp = await tcpQuery(buildQuery({ name: BASE, type: T.AXFR }).packet);
  assert.equal(viaTcp.rcode, 5);
  assert.equal(viaTcp.answers.length, 0);
});

test('ANY is truncated over UDP and complete over TCP', async () => {
  const at = events.length;
  const q = buildQuery({ name: BASE, type: T.ANY });
  const got = await udpExchange(q.packet);
  assert.ok(got);
  const r = got.msg;
  assert.equal(r.tc, true);
  assert.equal(r.rcode, 0);
  assert.equal(r.answers.length, 0);
  assert.ok(got.raw.length <= 512, 'no-EDNS UDP cap is the full 512 bytes');
  const ev = eventForId(at, q.id);
  assert.equal(ev.qtype, T.ANY);
  assert.equal(ev.truncated, true);

  const tcpAny = await tcpQuery(buildQuery({ name: `api.${BASE}`, type: T.ANY }).packet);
  assert.equal(tcpAny.tc, false);
  assert.deepEqual(tcpAny.answers.map((x) => x.type).sort(), [T.A, T.AAAA]);
});

test('EDNS OPT is echoed when offered and absent otherwise', async () => {
  const at = events.length;
  const q = buildQuery({ name: `www.${BASE}`, type: T.A, edns: { size: 1232, doBit: true } });
  const r = await udpQuery(q.packet);
  const opt = r.additional.find((x) => x.type === T.OPT);
  assert.ok(opt, 'OPT present');
  assert.equal(opt.name, '');
  assert.ok(opt.udpSize >= 1232 && opt.udpSize <= 4096);
  assert.equal(opt.version, 0);
  const ev = eventForId(at, q.id);
  assert.equal(ev.ednsSize, 1232);

  const plain = await udpQuery(buildQuery({ name: `www.${BASE}`, type: T.A }).packet);
  assert.equal(plain.additional.filter((x) => x.type === T.OPT).length, 0);

  // EDNS version >0 gets BADVERS (extended rcode 16), our OPT at version 0.
  const atBad = events.length;
  const badQ = buildQuery({ name: `www.${BASE}`, type: T.A, edns: { size: 1232, version: 1 } });
  const bad = await udpQuery(badQ.packet);
  const badOpt = bad.additional.find((x) => x.type === T.OPT);
  assert.ok(badOpt, 'BADVERS carries an OPT');
  assert.equal((badOpt.extendedRcode << 4) | bad.rcode, 16, 'extended rcode is BADVERS');
  assert.equal(badOpt.version, 0);
  assert.equal(bad.answers.length, 0);
  assert.equal(bad.tc, false);
  const badEv = eventForId(atBad, badQ.id);
  assert.ok(badEv);
  assert.equal(badEv.rcode, 16);
  assert.equal(badEv.rcodeName, 'BADVERS');
  assert.equal(badEv.outcome, 'badvers');
});

test('opcode, qdcount, pointer and malformed packets', async () => {
  const notimp = await udpQuery(buildQuery({ name: `www.${BASE}`, type: T.A, opcode: 1 }).packet);
  assert.equal(notimp.rcode, 4);

  const headerOnly = Buffer.alloc(12);
  headerOnly.writeUInt16BE(0xbeef, 0);
  headerOnly.writeUInt16BE(0x0100, 2);
  headerOnly.writeUInt16BE(0, 4);
  const formerr = await udpQuery(headerOnly);
  assert.equal(formerr.id, 0xbeef);
  assert.equal(formerr.rcode, 1);
  assert.equal(formerr.qd, 0);

  const pointerQuestion = Buffer.concat([
    (() => { const h = Buffer.alloc(12); h.writeUInt16BE(0x1234, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4); return h; })(),
    Buffer.from([0xc0, 0x0c, 0, 1, 0, 1]),
  ]);
  const pointerResp = await udpQuery(pointerQuestion);
  assert.equal(pointerResp.rcode, 1, 'compression pointer in a question is FORMERR');

  const at = events.length;
  const garbage = await udpExchange(Buffer.from([1, 2, 3, 4, 5]), 350);
  assert.equal(garbage, null, 'short garbage gets no reply');
  const ev = events.slice(at).find((e) => e.outcome === 'malformed');
  assert.ok(ev, 'malformed packet is logged');

  const truncated = Buffer.concat([
    (() => { const h = Buffer.alloc(12); h.writeUInt16BE(0x7777, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4); return h; })(),
    Buffer.from([5, 97, 98]),
  ]);
  assert.equal(await udpExchange(truncated, 350), null, 'truncated question gets no reply');
});

test('RD/CD flags are copied to the reply and logged', async () => {
  const at = events.length;
  const q = buildQuery({ name: `api.${BASE}`, type: T.A, rd: false, cd: true });
  const r = await udpQuery(q.packet);
  assert.equal(r.rd, false);
  assert.equal(r.cd, true);
  assert.equal(r.ra, false);
  const ev = eventForId(at, q.id);
  assert.equal(ev.rd, false);
  assert.equal(ev.cd, true);
});

test('non-IN class is refused; unknown types on real hosts are NODATA', async () => {
  const ch = await udpQuery(buildQuery({ name: `www.${BASE}`, type: T.A, klass: 3 }).packet);
  assert.equal(ch.rcode, 5);

  const priv = await udpQuery(buildQuery({ name: `api.${BASE}`, type: 65280 }).packet);
  assert.equal(priv.rcode, 0);
  assert.equal(priv.answers.length, 0);
  assert.equal(priv.authority[0].type, T.SOA);
});

test('tiny UDP questions get no response (amplification guard)', async () => {
  // The root question is 17 bytes on the wire: a valid question, but far
  // below any packet that can name a zone host, so UDP drops it silently.
  const tiny = buildQuery({ name: '.', type: T.NS });
  assert.ok(tiny.packet.length < 24, `tiny packet is ${tiny.packet.length} bytes`);
  const at = events.length;
  assert.equal(await udpExchange(tiny.packet, 400), null);
  const ev = eventForId(at, tiny.id);
  assert.ok(ev);
  assert.equal(ev.dropReason, 'tiny-query');
});

test('long and many-label names are answered but flagged as tunneling hints', async () => {
  const at = events.length;
  const longLabel = `${'a'.repeat(25)}.${'b'.repeat(25)}.${'c'.repeat(25)}.${BASE}`;
  const q = buildQuery({ name: longLabel, type: T.TXT });
  const r = await udpQuery(q.packet);
  assert.equal(r.rcode, 3, 'still a normal NXDOMAIN: hints are logged, not acted on');
  const ev = eventForId(at, q.id);
  assert.ok(ev);
  assert.ok(Array.isArray(ev.tunnelHints));
  assert.ok(ev.tunnelHints.includes('long-label'), JSON.stringify(ev.tunnelHints));
  assert.ok(ev.tunnelHints.includes('long-name'), JSON.stringify(ev.tunnelHints));
  assert.ok(ev.tunnelHints.includes('txt-long-query'), JSON.stringify(ev.tunnelHints));
  assert.equal(ev.tunnel, true);

  const many = ['l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'l8', 'l9', 'l10', BASE].join('.');
  const q2 = buildQuery({ name: many, type: T.A });
  await udpQuery(q2.packet);
  const ev2 = eventForId(at, q2.id);
  assert.ok(ev2.tunnelHints.includes('many-labels'), JSON.stringify(ev2.tunnelHints));
});

test('TCP serves the same answers as UDP', async () => {
  const udp = await udpQuery(buildQuery({ name: `mail.${BASE}`, type: T.A }).packet);
  const tcp = await tcpQuery(buildQuery({ name: `mail.${BASE}`, type: T.A }).packet);
  assert.equal(tcp.rcode, 0);
  assert.equal(tcp.answers.find((x) => x.type === T.A).address, udp.answers.find((x) => x.type === T.A).address);

  const at = events.length;
  const q = buildQuery({ name: `mail.${BASE}`, type: T.AAAA });
  const channel = await tcpChannel(tcpPort);
  try {
    const r = await channel.query(q.packet);
    assert.equal(r.answers[0].type, T.AAAA);
    // Second query on the same connection, sent right after the first.
    const r2 = await channel.query(buildQuery({ name: BASE, type: T.SOA }).packet);
    assert.equal(r2.answers[0].type, T.SOA);
  } finally { channel.close(); }
  const ev = eventForId(at, q.id);
  assert.equal(ev.transport, 'tcp');
});

test('answers are identical after a restart with the same secret', async () => {
  const first = await udpQuery(buildQuery({ name: `db.${BASE}`, type: T.A }).packet);
  const address = first.answers.find((x) => x.type === T.A).address;
  const again = await dns.start({
    cfg, world, seed: world.seed, port: 0, emit: () => {},
    clientKey, sidFor: (ip) => world.hex(8, 'sid', clientKey(ip)),
  });
  try {
    const sock = createSocket('udp4');
    const reply = await new Promise((doneReply) => {
      const timer = setTimeout(() => doneReply(null), 900);
      sock.on('message', (msg) => { clearTimeout(timer); doneReply(parseResponse(msg)); });
      sock.send(buildQuery({ name: `db.${BASE}`, type: T.A }).packet, again.udpPort, '127.0.0.1');
    });
    sock.close();
    assert.ok(reply);
    assert.equal(reply.answers.find((x) => x.type === T.A).address, address);
  } finally { await again.close(); }
});

test('UDP rate limit drops beyond the burst', async () => {
  const seen = [];
  const limited = await dns.start({
    cfg: { ...cfg, rate: 2, burst: 3 },
    world, seed: world.seed, port: 0,
    emit: (ev) => seen.push(ev), clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(ip)),
  });
  const sock = createSocket('udp4');
  const replies = [];
  sock.on('message', (msg) => replies.push(msg));
  try {
    for (let i = 0; i < 10; i++) {
      sock.send(buildQuery({ name: `www.${BASE}`, type: T.A }).packet, limited.udpPort, '127.0.0.1');
    }
    await new Promise((doneWait) => setTimeout(doneWait, 600));
    assert.ok(replies.length >= 1, 'some replies arrive');
    assert.ok(replies.length <= 3, `burst capped the replies at ${replies.length}`);
    assert.ok(seen.some((ev) => ev.dropReason === 'rate-limit'), 'drops are logged');
  } finally {
    sock.close();
    await limited.close();
  }
});

test('a minimal fake ctx (stub world + cfg.net port) still serves the zone', async () => {
  const stubSeed = makeSeed(SECRET);
  const stubEvents = [];
  const minimal = await dns.start({
    cfg: { domain: 'example.org', host: '127.0.0.1', epoch: '2026-12-20', delayMs: 0, net: { ports: { dns: 0 } } },
    // A stub whose resolve accepts everything must not invent hosts: only
    // the static zone shape above decides existence for such a world.
    world: { base: 'example.org', hex: stubSeed.hex, int: stubSeed.int, pick: stubSeed.pick, chance: stubSeed.chance, resolve: () => true },
    emit: (ev) => stubEvents.push(ev),
  });
  const sock = createSocket('udp4');
  try {
    const reply = await new Promise((doneReply) => {
      const timer = setTimeout(() => doneReply(null), 900);
      sock.on('message', (msg) => { clearTimeout(timer); doneReply(parseResponse(msg)); });
      sock.send(buildQuery({ name: 'www.example.org', type: T.A }).packet, minimal.udpPort, '127.0.0.1');
    });
    assert.ok(reply, 'minimal ctx answers');
    assert.equal(reply.rcode, 0);
    assert.ok(reply.answers.some((x) => x.type === T.A));
    assert.ok(stubEvents.some((ev) => ev.qname === 'www.example.org'));

    const miss = await new Promise((doneReply) => {
      const onMsg = (msg) => { clearTimeout(timer); sock.off('message', onMsg); doneReply(parseResponse(msg)); };
      const timer = setTimeout(() => doneReply(null), 900);
      sock.on('message', onMsg);
      sock.send(buildQuery({ name: 'nope-zz.example.org', type: T.A }).packet, minimal.udpPort, '127.0.0.1');
    });
    assert.ok(miss);
    assert.equal(miss.rcode, 3, 'unknown names stay NXDOMAIN even with a permissive stub');
  } finally {
    sock.close();
    await minimal.close();
  }
});
