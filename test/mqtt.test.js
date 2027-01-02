import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { createHash } from 'node:crypto';
import mqtt from '../src/net/mqtt.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'mqtt-test-secret-mqtt-test-secret-01234567890123';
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

// ---- minimal MQTT wire helpers (client side) -------------------------------
function encodeRemaining(n) {
  const out = [];
  let v = n;
  do {
    let b = v % 128;
    v = Math.floor(v / 128);
    if (v > 0) b |= 0x80;
    out.push(b);
  } while (v > 0);
  return Buffer.from(out);
}
function pkt(typeFlags, body = Buffer.alloc(0)) {
  return Buffer.concat([Buffer.from([typeFlags]), encodeRemaining(body.length), body]);
}
function strField(s) {
  const b = Buffer.from(String(s), 'utf8');
  const head = Buffer.alloc(2);
  head.writeUInt16BE(b.length, 0);
  return Buffer.concat([head, b]);
}
function binField(buf) {
  const head = Buffer.alloc(2);
  head.writeUInt16BE(buf.length, 0);
  return Buffer.concat([head, buf]);
}
function connectPacket({ clientId = 'honeypot-test-client', keepalive = 60, cleanSession = true, level = 4, protocolName = 'MQTT', username = null, password = null, connectFlags = null } = {}) {
  let flags = 0;
  if (username !== null) flags |= 0x80;
  if (password !== null) flags |= 0x40;
  if (cleanSession) flags |= 0x02;
  if (connectFlags !== null) flags = connectFlags;
  const head = Buffer.concat([
    strField(protocolName),
    Buffer.from([level, flags]),
    (() => { const b = Buffer.alloc(2); b.writeUInt16BE(keepalive, 0); return b; })(),
  ]);
  const parts = [head, strField(clientId)];
  if (username !== null) parts.push(strField(username));
  if (password !== null) parts.push(binField(Buffer.from(String(password), 'utf8')));
  return pkt(0x10, Buffer.concat(parts));
}
function publishPacket(topic, payload, { qos = 0, retain = false, packetId = 7 } = {}) {
  const typeFlags = 0x30 | (qos << 1) | (retain ? 0x1 : 0);
  const parts = [strField(topic)];
  if (qos > 0) { const b = Buffer.alloc(2); b.writeUInt16BE(packetId, 0); parts.push(b); }
  parts.push(Buffer.from(String(payload), 'utf8'));
  return pkt(typeFlags, Buffer.concat(parts));
}
function subscribePacket(packetId, subs) {
  const idb = Buffer.alloc(2);
  idb.writeUInt16BE(packetId, 0);
  const parts = [idb];
  for (const [topic, q] of subs) parts.push(strField(topic), Buffer.from([q]));
  return pkt(0x82, Buffer.concat(parts));
}
function unsubscribePacket(packetId, topics) {
  const idb = Buffer.alloc(2);
  idb.writeUInt16BE(packetId, 0);
  return pkt(0xa2, Buffer.concat([idb, ...topics.map((t) => strField(t))]));
}
const idBody = (id) => { const b = Buffer.alloc(2); b.writeUInt16BE(id, 0); return b; };
const sha16 = (s) => createHash('sha256').update(String(s)).digest('hex').slice(0, 16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Raw socket client with a consumable MQTT frame reader.
function connectClient(port) {
  return new Promise((resolveClient, rejectClient) => {
    const sock = connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    const waiters = new Set();
    let closedFlag = false;
    const tryFrames = () => {
      for (const w of [...waiters]) {
        const frame = w.tryTake();
        if (frame) { waiters.delete(w); clearTimeout(w.t); w.resolve(frame); }
      }
    };
    sock.on('data', (d) => { buf = buf.length ? Buffer.concat([buf, d]) : Buffer.from(d); tryFrames(); });
    sock.on('close', () => { closedFlag = true; tryFrames(); });
    sock.once('error', rejectClient);
    sock.once('connect', () => {
      sock.off('error', rejectClient);
      sock.on('error', () => {});
      const tryTakeFrame = () => {
        if (buf.length < 2) return null;
        let remaining = 0, mult = 1, headerLen = 0, complete = false;
        for (let i = 1; i <= 4 && i < buf.length; i++) {
          remaining += (buf[i] & 0x7f) * mult;
          headerLen = i + 1;
          if ((buf[i] & 0x80) === 0) { complete = true; break; }
          mult *= 128;
        }
        if (!complete || buf.length < headerLen + remaining) return null;
        const frame = { typeFlags: buf[0], type: buf[0] >> 4, body: Buffer.from(buf.subarray(headerLen, headerLen + remaining)) };
        buf = buf.subarray(headerLen + remaining);
        return frame;
      };
      resolveClient({
        sock,
        send: (bytes) => sock.write(bytes),
        bufferedLen: () => buf.length,
        isClosed: () => closedFlag,
        takeFrame: (ms = 4000) => {
          const immediate = tryTakeFrame();
          if (immediate) return Promise.resolve(immediate);
          return new Promise((res, rej) => {
            const w = { tryTake: tryTakeFrame, resolve: res };
            w.t = setTimeout(() => { waiters.delete(w); rej(new Error('timeout waiting for MQTT frame')); }, ms);
            waiters.add(w);
          });
        },
        waitClosed: (ms = 4000) => new Promise((res, rej) => {
          if (closedFlag) return res();
          const t = setTimeout(() => rej(new Error('socket did not close')), ms);
          sock.once('close', () => { clearTimeout(t); res(); });
        }),
        destroy: () => { try { sock.destroy(); } catch { /* ignore */ } },
      });
    });
  });
}

let main;

before(async () => {
  main = makeCtx();
  main.close = await mqtt.start(main.ctx);
  main.port = main.close.port;
  assert.ok(Number.isInteger(main.port) && main.port > 0, 'ephemeral port bound');
});
after(async () => { await main.close(); });

test('descriptor shape + handle attachments', () => {
  assert.equal(mqtt.name, 'mqtt');
  assert.equal(mqtt.defaultPort, 1883);
  assert.equal(mqtt.transport, 'tcp');
  assert.equal(typeof mqtt.start, 'function');
  assert.equal(typeof main.close, 'function');
  assert.ok(main.close.server, 'server attached');
  assert.equal(typeof main.close.drain, 'function');
});

async function connectedClient(t, opts = {}) {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send(connectPacket(opts));
  const connack = await c.takeFrame();
  assert.equal(connack.typeFlags, 0x20, 'CONNACK packet type');
  assert.deepEqual([...connack.body], [0x00, 0x00], 'CONNACK session-present 0, accepted 0');
  return c;
}

test('CONNECT captures clientId/keepalive/cleanSession and credentials as marks only', async (t) => {
  const at = main.events.length;
  const c = await connectedClient(t, { clientId: 'scanner-01', keepalive: 45, cleanSession: false, username: 'svc-mqtt', password: 'mqtt-secret-pw' });
  const evs = main.events.slice(at).filter((e) => e.proto === 'mqtt');
  const ev = evs.find((e) => e.cmd === 'connect');
  assert.ok(ev, 'connect event emitted');
  assert.equal(ev.clientId, 'scanner-01');
  assert.equal(ev.keepalive, 45);
  assert.equal(ev.cleanSession, false);
  assert.equal(ev.protocolLevel, 4);
  assert.equal(ev.user, 'svc-mqtt');
  assert.match(ev.credMark || '', /^\[hidden:[0-9a-f]{10}\]$/, 'password only as a censor mark');
  assert.ok(!JSON.stringify(main.events.slice(at)).includes('mqtt-secret-pw'), 'raw password never in events');
  c.send(pkt(0xe0, Buffer.alloc(0))); // DISCONNECT
  await c.waitClosed();
});

test('PUBLISH QoS0 captured (topic + payload hash), no ack; payload never retained', async (t) => {
  const at = main.events.length;
  const c = await connectedClient(t, { clientId: 'pub0-client' });
  c.send(publishPacket('sensors/temp', 'hello-payload-secret', { qos: 0 }));
  c.send(pkt(0xc0, Buffer.alloc(0))); // PINGREQ after publish proves ordering
  const pong = await c.takeFrame();
  assert.equal(pong.typeFlags, 0xd0, 'PINGRESP follows; QoS0 publish has no ack of its own');
  const pub = main.events.slice(at).find((e) => e.cmd === 'publish');
  assert.ok(pub, 'publish event emitted');
  assert.equal(pub.topic, 'sensors/temp');
  assert.equal(pub.qos, 0);
  assert.equal(pub.payloadLen, Buffer.byteLength('hello-payload-secret'));
  assert.equal(pub.payloadHash, sha16('hello-payload-secret'));
  const serialized = JSON.stringify(main.events.slice(at)) + JSON.stringify(main.captures);
  assert.ok(!serialized.includes('hello-payload-secret'), 'payload bytes never retained in events/captures');
  c.send(pkt(0xe0, Buffer.alloc(0)));
});

test('PUBLISH QoS1 -> PUBACK with packet id; QoS2 -> PUBREC then PUBREL -> PUBCOMP', async (t) => {
  const c = await connectedClient(t, { clientId: 'qos-client' });
  c.send(publishPacket('alerts/fire', 'qos1-payload', { qos: 1, packetId: 42 }));
  const ack = await c.takeFrame();
  assert.equal(ack.typeFlags, 0x40, 'PUBACK');
  assert.deepEqual([...ack.body], [0, 42]);

  c.send(publishPacket('alerts/fire', 'qos2-payload', { qos: 2, packetId: 43 }));
  const rec = await c.takeFrame();
  assert.equal(rec.typeFlags, 0x50, 'PUBREC');
  assert.deepEqual([...rec.body], [0, 43]);
  c.send(pkt(0x62, idBody(43))); // PUBREL
  const comp = await c.takeFrame();
  assert.equal(comp.typeFlags, 0x70, 'PUBCOMP');
  assert.deepEqual([...comp.body], [0, 43]);
  c.send(pkt(0xe0, Buffer.alloc(0)));
});

test('SUBSCRIBE -> SUBACK grants QoS0; UNSUBSCRIBE -> UNSUBACK; PINGREQ -> PINGRESP', async (t) => {
  const at = main.events.length;
  const c = await connectedClient(t, { clientId: 'sub-client' });
  c.send(subscribePacket(9, [['sensors/+/temp', 1], ['#', 2]]));
  const suback = await c.takeFrame();
  assert.equal(suback.typeFlags, 0x90, 'SUBACK');
  assert.deepEqual([...suback.body], [0, 9, 0x00, 0x00], 'both topics granted QoS 0');

  c.send(unsubscribePacket(10, ['sensors/+/temp']));
  const unsuback = await c.takeFrame();
  assert.equal(unsuback.typeFlags, 0xb0, 'UNSUBACK');
  assert.deepEqual([...unsuback.body], [0, 10]);

  c.send(pkt(0xc0, Buffer.alloc(0)));
  const pong = await c.takeFrame();
  assert.equal(pong.typeFlags, 0xd0, 'PINGRESP');
  assert.equal(pong.body.length, 0);

  const evs = main.events.slice(at);
  const sub = evs.find((e) => e.cmd === 'subscribe');
  assert.deepEqual(sub.topics, ['sensors/+/temp', '#']);
  assert.deepEqual(sub.requestedQos, [1, 2]);
  c.send(pkt(0xe0, Buffer.alloc(0)));
});

test('PUBLISH fans out live to a matching subscriber, not to others', async (t) => {
  const sub = await connectedClient(t, { clientId: 'fanout-sub' });
  sub.send(subscribePacket(9, [['sensors/+/temp', 1]]));
  assert.equal((await sub.takeFrame()).typeFlags, 0x90, 'SUBACK first');
  const other = await connectedClient(t, { clientId: 'fanout-other' });
  other.send(subscribePacket(9, [['alerts/#', 1]]));
  assert.equal((await other.takeFrame()).typeFlags, 0x90, 'SUBACK first');

  const pub = await connectedClient(t, { clientId: 'fanout-pub' });
  pub.send(publishPacket('sensors/house/temp', 'fanout-body', { qos: 0 }));
  await sleep(50);
  assert.equal(pub.bufferedLen(), 0, 'QoS0 publisher gets no ack of its own');

  const frame = await sub.takeFrame();
  assert.equal(frame.typeFlags, 0x30, 'delivered PUBLISH QoS0 no-retain');
  const tlen = frame.body.readUInt16BE(0);
  assert.equal(frame.body.toString('utf8', 2, 2 + tlen), 'sensors/house/temp');
  assert.equal(frame.body.toString('utf8', 2 + tlen), 'fanout-body');

  await sleep(120);
  assert.equal(other.bufferedLen(), 0, 'non-matching subscriber receives nothing');
  pub.send(pkt(0xe0, Buffer.alloc(0)));
});

test('wildcard-first filters never match $-topics (spec 4.7.2); explicit $SYS/# does', async (t) => {
  const wild = await connectedClient(t, { clientId: 'dollar-wild' });
  wild.send(subscribePacket(9, [['#', 0]]));
  assert.equal((await wild.takeFrame()).typeFlags, 0x90);
  const sys = await connectedClient(t, { clientId: 'dollar-sys' });
  sys.send(subscribePacket(9, [['$SYS/#', 0]]));
  assert.equal((await sys.takeFrame()).typeFlags, 0x90);
  const pub = await connectedClient(t, { clientId: 'dollar-pub' });
  pub.send(publishPacket('$SYS/broker/load', 'x', { qos: 0 }));
  await sleep(150);
  assert.equal(wild.bufferedLen(), 0, "'#' must not receive $SYS/*");
  const frame = await sys.takeFrame();
  assert.equal(frame.typeFlags, 0x30);
  pub.send(pkt(0xe0, Buffer.alloc(0)));
});

test('malformed topic filters are SUBACK-failed (0x80), not granted', async (t) => {
  const c = await connectedClient(t, { clientId: 'bad-filter' });
  c.send(subscribePacket(9, [['a/#/b', 0], ['ok/topic', 1], ['a/+b', 0]]));
  const ack = await c.takeFrame();
  assert.equal(ack.typeFlags, 0x90);
  assert.deepEqual([...ack.body], [0, 9, 0x80, 0x00, 0x80], 'only the well-formed filter is granted');
  c.send(pkt(0xe0, Buffer.alloc(0)));
});

test('pipelined publish after a malformed packet is never delivered', async (t) => {
  const sub = await connectedClient(t, { clientId: 'post-malformed-sub' });
  sub.send(subscribePacket(9, [['leak/topic', 0]]));
  assert.equal((await sub.takeFrame()).typeFlags, 0x90);
  const pub = await connectedClient(t, { clientId: 'post-malformed-pub' });
  const bad = pkt(0x30 | (3 << 1), Buffer.concat([strField('leak/topic'), Buffer.from('zz')]));
  const good = publishPacket('leak/topic', 'must-not-arrive', { qos: 0 });
  pub.send(Buffer.concat([bad, good])); // one write: malformed first, valid pipelined behind it
  await pub.waitClosed();
  await sleep(200);
  assert.equal(sub.bufferedLen(), 0, 'nothing pipelined after a terminal malformed packet may fan out');
  pub.send(pkt(0xe0, Buffer.alloc(0)));
});

test('DISCONNECT closes gracefully', async (t) => {
  const c = await connectedClient(t, { clientId: 'bye-client' });
  c.send(pkt(0xe0, Buffer.alloc(0)));
  await c.waitClosed();
});

test('malformed reserved flags close the connection (CONNECT reserved bit)', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  // Connect flags byte with reserved bit0 set (and clean session agreed).
  c.send(connectPacket({ clientId: 'bad-flags', connectFlags: 0x03 }));
  await c.waitClosed();
  assert.equal(c.bufferedLen(), 0, 'no CONNACK for a malformed CONNECT');
});

test('packet before CONNECT closes the connection', async (t) => {
  const c = await connectClient(main.port);
  t.after(() => c.destroy());
  c.send(pkt(0xc0, Buffer.alloc(0))); // PINGREQ first
  await c.waitClosed();
});

test('PUBLISH with reserved QoS 3 closes the connection', async (t) => {
  const c = await connectedClient(t, { clientId: 'bad-qos' });
  const bad = pkt(0x30 | (3 << 1), Buffer.concat([strField('x/y'), Buffer.from('zz')]));
  c.send(bad);
  await c.waitClosed();
});

test('second CONNECT closes the connection', async (t) => {
  const c = await connectedClient(t, { clientId: 'double-connect' });
  c.send(connectPacket({ clientId: 'double-connect' }));
  await c.waitClosed();
});

test('close is idempotent and drain exists', async () => {
  assert.equal(typeof main.close.drain, 'function');
  await main.close.drain(100);
  await main.close();
  await main.close();
  await sleep(10);
});
