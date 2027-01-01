import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import snmp from '../src/net/snmp.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'snmp-test-secret-snmp-test-secret-0123456789012345';
const BASE = 'example.test';

// Fake-ctx harness: real world from the fixed test secret, an events sink,
// ephemeral loopback bind. delayMs=0 keeps every test instant.
function makeCtx({ env = {}, ctxOverride = {} } = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_HOST: '127.0.0.1',
    ...env,
  });
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  const captures = [];
  const ctx = {
    cfg, world, seed: world.seed,
    censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    capture: (e) => captures.push(e),
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(String(ip).replace(/^::ffff:/, ''))),
    port: 0, host: '127.0.0.1',
    ...ctxOverride,
  };
  return { cfg, world, events, captures, ctx };
}

// ---- independent minimal BER codec (client side) ---------------------------
const B = (s) => Buffer.from(String(s), 'utf8');
function berLen(n) {
  if (n < 128) return Buffer.from([n]);
  if (n < 256) return Buffer.from([0x81, n]);
  return Buffer.from([0x82, n >> 8, n & 0xff]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), berLen(content.length), content]);
function intContent(v) {
  const buf = Buffer.alloc(8);
  buf.writeBigInt64BE(BigInt(Math.trunc(v)));
  let start = 0;
  while (start < buf.length - 1
    && ((buf[start] === 0x00 && (buf[start + 1] & 0x80) === 0)
      || (buf[start] === 0xff && (buf[start + 1] & 0x80) !== 0))) start++;
  return Buffer.from(buf.subarray(start));
}
const intTlv = (v) => tlv(0x02, intContent(v));
const NULL_TLV = Buffer.from([0x05, 0x00]);
function oidContent(arcs) {
  const subs = [40 * arcs[0] + arcs[1], ...arcs.slice(2)];
  const out = [];
  for (const sub of subs) {
    let v = sub >>> 0;
    const stack = [v & 0x7f];
    v >>= 7;
    while (v > 0) { stack.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...stack);
  }
  return Buffer.from(out);
}
const oidTlv = (arcs) => tlv(0x06, oidContent(arcs));
function decodeOid(content) {
  const subs = [];
  let v = 0;
  for (const byte of content) {
    v = (v * 128 + (byte & 0x7f)) >>> 0;
    if ((byte & 0x80) === 0) { subs.push(v); v = 0; }
  }
  const f = subs[0];
  const head = f < 40 ? [0, f] : f < 80 ? [1, f - 40] : [2, f - 80];
  return [...head, ...subs.slice(1)];
}
function parseTlv(buf, pos, end) {
  const tag = buf[pos];
  const first = buf[pos + 1];
  let headerLen = 2, len;
  if (first < 0x80) len = first;
  else if (first === 0x81) { len = buf[pos + 2]; headerLen = 3; }
  else { len = buf.readUInt16BE(pos + 2); headerLen = 4; }
  return { tag, start: pos + headerLen, end: pos + headerLen + len, next: pos + headerLen + len };
}
function parseSigned(content) {
  let v = 0n;
  for (const b of content) v = (v << 8n) | BigInt(b);
  if (content[0] & 0x80) v -= 1n << BigInt(content.length * 8);
  return Number(v);
}
function parseUnsigned(content) {
  let v = 0;
  for (const b of content) v = v * 256 + b;
  return v;
}
function buildRequest({ version = 1, community = 'public', pduTag = 0xa0, requestId = 12345, oids = [], values = null } = {}) {
  const vbs = oids.map((arcs, i) => tlv(0x30, Buffer.concat([oidTlv(arcs), values ? values[i] : NULL_TLV])));
  const pdu = tlv(pduTag, Buffer.concat([intTlv(requestId), intTlv(0), intTlv(0), tlv(0x30, Buffer.concat(vbs))]));
  return tlv(0x30, Buffer.concat([intTlv(version), tlv(0x04, B(community)), pdu]));
}
function parseResponse(buf) {
  const top = parseTlv(buf, 0, buf.length);
  assert.equal(top.tag, 0x30, 'message is a SEQUENCE');
  let p = top.start;
  const ver = parseTlv(buf, p, top.end); p = ver.next;
  const version = parseSigned(buf.subarray(ver.start, ver.end));
  const comm = parseTlv(buf, p, top.end); p = comm.next;
  const community = buf.toString('utf8', comm.start, comm.end);
  const pdu = parseTlv(buf, p, top.end);
  assert.equal(pdu.tag, 0xa2, 'response PDU tag 0xA2');
  let q = pdu.start;
  const reqId = parseTlv(buf, q, pdu.end); q = reqId.next;
  const errStatus = parseTlv(buf, q, pdu.end); q = errStatus.next;
  const errIndex = parseTlv(buf, q, pdu.end); q = errIndex.next;
  const vbList = parseTlv(buf, q, pdu.end);
  const varbinds = [];
  let r = vbList.start;
  while (r < vbList.end) {
    const vb = parseTlv(buf, r, vbList.end);
    const name = parseTlv(buf, vb.start, vb.end);
    const value = parseTlv(buf, name.next, vb.end);
    varbinds.push({
      oid: decodeOid(buf.subarray(name.start, name.end)),
      tag: value.tag,
      raw: Buffer.from(buf.subarray(value.start, value.end)),
    });
    r = vb.next;
  }
  return {
    version, community,
    requestId: parseSigned(buf.subarray(reqId.start, reqId.end)),
    errorStatus: parseSigned(buf.subarray(errStatus.start, errStatus.end)),
    errorIndex: parseSigned(buf.subarray(errIndex.start, errIndex.end)),
    varbinds,
  };
}
const textOf = (vb) => vb.raw.toString('utf8');

// One-shot UDP query: resolves with the response Buffer, or null on timeout.
function query(port, buf, timeoutMs = 1500) {
  return new Promise((resolveQuery) => {
    const sock = createSocket('udp4');
    const timer = setTimeout(() => { try { sock.close(); } catch { /* ignore */ } resolveQuery(null); }, timeoutMs);
    sock.on('message', (m) => { clearTimeout(timer); try { sock.close(); } catch { /* ignore */ } resolveQuery(m); });
    sock.on('error', () => { clearTimeout(timer); try { sock.close(); } catch { /* ignore */ } resolveQuery(null); });
    sock.send(buf, port, '127.0.0.1', () => {});
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const SYS = [1, 3, 6, 1, 2, 1, 1];
const SYS_DESCR = [...SYS, 1, 0];
const SYS_NAME = [...SYS, 5, 0];
const SYS_UPTIME = [...SYS, 3, 0];
const LAST_OID = [1, 3, 6, 1, 2, 1, 7, 5, 0];

let main;

before(async () => {
  main = makeCtx();
  main.close = await snmp.start(main.ctx);
  main.port = main.close.port;
  assert.ok(Number.isInteger(main.port) && main.port > 0, 'ephemeral port bound');
});
after(async () => { await main.close(); });

test('descriptor shape + handle attachments', () => {
  assert.equal(snmp.name, 'snmp');
  assert.equal(snmp.defaultPort, 161);
  assert.equal(snmp.transport, 'udp');
  assert.equal(typeof snmp.start, 'function');
  assert.equal(typeof main.close, 'function');
  assert.ok(main.close.server, 'dgram server attached');
  assert.equal(typeof main.close.drain, 'function');
});

test('v2c Get sysDescr.0: id/community/version echo, octet value', async () => {
  const resp = await query(main.port, buildRequest({ version: 1, community: 'public', requestId: 4242, oids: [SYS_DESCR] }));
  assert.ok(resp, 'response received');
  const parsed = parseResponse(resp);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.community, 'public');
  assert.equal(parsed.requestId, 4242, 'request-id echoed');
  assert.equal(parsed.errorStatus, 0);
  assert.equal(parsed.errorIndex, 0);
  assert.equal(parsed.varbinds.length, 1);
  assert.deepEqual(parsed.varbinds[0].oid, SYS_DESCR);
  assert.equal(parsed.varbinds[0].tag, 0x04, 'OCTET STRING');
  assert.match(textOf(parsed.varbinds[0]), /Linux/);
  assert.ok(textOf(parsed.varbinds[0]).includes(BASE) || textOf(parsed.varbinds[0]).includes('srv.'), 'descr names the host');
});

test('v2c Get sysName.0 returns the world host name; sysUpTime is TimeTicks', async () => {
  const resp = await query(main.port, buildRequest({ requestId: 777, oids: [SYS_NAME, SYS_UPTIME] }));
  const parsed = parseResponse(resp);
  assert.equal(parsed.errorStatus, 0);
  assert.equal(textOf(parsed.varbinds[0]), main.world.hostName('srv'));
  assert.equal(parsed.varbinds[1].tag, 0x43, 'TimeTicks');
  const ticks = parseUnsigned(parsed.varbinds[1].raw);
  assert.ok(ticks >= 0 && ticks < 2 ** 32, 'ticks in range');
});

test('v2c unknown OID -> noSuchObject (0x80); bad instance -> noSuchInstance (0x81)', async () => {
  const unknown = parseResponse(await query(main.port, buildRequest({ oids: [[1, 3, 6, 1, 2, 1, 99, 0]] })));
  assert.equal(unknown.errorStatus, 0, 'v2c uses exceptions, not error-status');
  assert.equal(unknown.varbinds[0].tag, 0x80, 'noSuchObject');
  assert.equal(unknown.varbinds[0].raw.length, 0);
  assert.deepEqual(unknown.varbinds[0].oid, [1, 3, 6, 1, 2, 1, 99, 0]);

  const badInstance = parseResponse(await query(main.port, buildRequest({ oids: [[...SYS, 1, 5]] })));
  assert.equal(badInstance.varbinds[0].tag, 0x81, 'noSuchInstance for sysDescr.5');
});

test('v1 Get: known OID works; unknown -> noSuchName(2) with error-index 1', async () => {
  const ok = parseResponse(await query(main.port, buildRequest({ version: 0, requestId: 99, oids: [SYS_DESCR] })));
  assert.equal(ok.version, 0);
  assert.equal(ok.errorStatus, 0);
  assert.match(textOf(ok.varbinds[0]), /Linux/);

  const bad = parseResponse(await query(main.port, buildRequest({ version: 0, requestId: 100, oids: [[1, 3, 6, 1, 2, 1, 99, 0]] })));
  assert.equal(bad.errorStatus, 2, 'v1 noSuchName');
  assert.equal(bad.errorIndex, 1);
  assert.equal(bad.requestId, 100);
});

test('GetNext walks the tree deterministically; end-of-tree per version', async () => {
  const first = parseResponse(await query(main.port, buildRequest({ pduTag: 0xa1, requestId: 11, oids: [SYS] })));
  assert.deepEqual(first.varbinds[0].oid, SYS_DESCR, 'group -> first instance');

  const mid = parseResponse(await query(main.port, buildRequest({ pduTag: 0xa1, requestId: 12, oids: [[...SYS, 7, 0]] })));
  assert.deepEqual(mid.varbinds[0].oid, [...SYS, 8, 0], 'sysServices.0 -> sysORLastChange.0');

  const endV2 = parseResponse(await query(main.port, buildRequest({ pduTag: 0xa1, requestId: 13, oids: [LAST_OID] })));
  assert.equal(endV2.errorStatus, 0);
  assert.equal(endV2.varbinds[0].tag, 0x80, 'v2c end-of-tree is noSuchObject');
  assert.deepEqual(endV2.varbinds[0].oid, LAST_OID);

  const endV1 = parseResponse(await query(main.port, buildRequest({ version: 0, pduTag: 0xa1, requestId: 14, oids: [LAST_OID] })));
  assert.equal(endV1.errorStatus, 2, 'v1 end-of-tree is noSuchName');
  assert.equal(endV1.errorIndex, 1);
});

test('GetBulk (0xA5) is unimplemented -> genErr(5); Set on read-only agent -> notWritable', async () => {
  const bulk = parseResponse(await query(main.port, buildRequest({ pduTag: 0xa5, requestId: 21, oids: [SYS] })));
  assert.equal(bulk.errorStatus, 5, 'genErr');
  assert.equal(bulk.requestId, 21);

  const set = parseResponse(await query(main.port, buildRequest({
    pduTag: 0xa3, requestId: 22, oids: [SYS_NAME],
    values: [tlv(0x04, B('pwned-host'))],
  })));
  assert.equal(set.errorStatus, 17, 'v2c notWritable');
  assert.equal(set.errorIndex, 1);
});

test('community captured as a mark only (raw secret never in events)', async () => {
  const at = main.events.length;
  const resp = await query(main.port, buildRequest({ community: 's3cr3tComm', requestId: 31, oids: [SYS_NAME] }));
  assert.equal(resp, null, 'unknown communities are dropped silently, like real snmpd');
  const evs = main.events.slice(at).filter((e) => e.proto === 'snmp');
  const ev = evs.find((e) => e.requestId === 31);
  assert.ok(ev, 'event for the secret-community query');
  assert.equal(ev.outcome, 'wrong-community');
  assert.equal(ev.version, 'v2c');
  assert.equal(ev.pdu, 'get');
  assert.match(ev.communityMark || '', /^\[hidden:[0-9a-f]{10}\]$/);
  assert.equal(ev.communityLen, 's3cr3tComm'.length);
  assert.ok(!JSON.stringify(main.events.slice(at)).includes('s3cr3tComm'), 'raw community never in events');
});

test('malformed datagram and unsupported version are dropped silently', async () => {
  const malformed = await query(main.port, Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01]), 500);
  assert.equal(malformed, null, 'truncated packet gets no reply');

  const futureVersion = buildRequest({ version: 3, requestId: 41, oids: [SYS_DESCR] });
  assert.equal(await query(main.port, futureVersion, 500), null, 'v3 packet gets no reply');
});

test('responses stay within the amplification cap', async () => {
  const req = buildRequest({ pduTag: 0xa1, requestId: 51, oids: [SYS] });
  const resp = await query(main.port, req);
  assert.ok(resp);
  assert.ok(resp.length <= Math.max(512, req.length * 2), `resp ${resp.length} <= cap for req ${req.length}`);
});

test('close is idempotent and drain exists', async () => {
  assert.equal(typeof main.close.drain, 'function');
  await main.close.drain(100);
  await main.close();
  await main.close();
  await sleep(10);
});

test('wrong community is dropped silently (no response)', async () => {
  const resp = await query(main.port, buildRequest({ version: 1, community: 'notpubliczz', oids: [SYS_DESCR] }));
  assert.equal(resp, null);
});
