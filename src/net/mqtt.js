// MQTT 3.1.1 honeypot listener (subset, accept-always broker).
//
// Contract: default export { name:'mqtt', defaultPort:1883, transport:'tcp',
// async start(ctx) -> closeFn } with .port/.server/.drain (and .close/.flush)
// attached to the returned close function.
//
// Self-contained per module: no shared helper file, no filesystem access, and
// the only socket created is the listening server (never outbound). Publish
// payloads are hashed (sha256 prefix) and length-counted for the event log,
// and fanned out live (QoS 0, matching the SUBACK grant) to currently
// connected subscribers whose filter matches - nothing is retained or
// stored beyond the live sessions of this listener instance.
//
// ctx (every field optional and guarded, mirroring sibling modules):
//   cfg | config            loadConfig() result (host, delayMs, rate, burst,
//                           maxActive, allow.has(ip)); port knobs from
//                           cfg.net.ports.mqtt / cfg.mqttPort / HP_MQTT_PORT
//   world                   makeWorld() result (hex/int/pick; only used for
//                           censor-mark derivation and sid fallback)
//   seed                    makeSeed() result, or a secret string
//   emit(ev) | events.emit/record | telemetry.record | record(ev) | events[]
//   capture(entry) | capture.record/emit(entry) | captures[]
//   censor                  makeCensor(world) result (text()/mark())
//   tarpit                    { delay(label), allowance(key,now), track(p),
//                           clientKey, plainIp, sidFor } or a delay function
//   clientKey(ip) | plainIp(ip) | sidFor(ip) | allow(ip) | registerInflight(p)
//   port | listenPort | host  explicit listen overrides (tests use port 0)
import { createServer } from 'node:net';
import { createHash, createHmac, randomUUID } from 'node:crypto';

const NAME = 'mqtt';
const DEFAULT_PORT = 1883;
const MAX_PACKET = 1024 * 1024;
const MAX_TOPICS = 100;
const MAX_PACKETS = 10000;
const BUCKET_CAP = 20000;

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
const cleanCtrl = (s, max = 128) => String(s ?? '').replace(/[\x00-\x1f\x7f]/g, '?').slice(0, max);
const cleanOneLine = (s, max = 128) => String(s ?? '').replace(/[\r\n]/g, '').slice(0, max);
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function shaHex(n, ...key) {
  let out = '';
  for (let i = 0; out.length < n; i++) out += createHash('sha256').update(JSON.stringify([i, 'mqtt-fallback', ...key])).digest('hex');
  return out.slice(0, n);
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

// MQTT remaining-length varint (7 bits/byte, max 4 bytes) + its encoder.
function encodeRemainingLength(n) {
  const out = [];
  let v = n;
  do {
    let byte = v % 128;
    v = Math.floor(v / 128);
    if (v > 0) byte |= 0x80;
    out.push(byte);
  } while (v > 0);
  return Buffer.from(out);
}
function packet(typeFlags, body = Buffer.alloc(0)) {
  return Buffer.concat([Buffer.from([typeFlags]), encodeRemainingLength(body.length), body]);
}
function packetIdBody(id) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(id & 0xffff, 0);
  return b;
}
// MQTT topic-filter match on pre-split levels: '+' one level, trailing '#'
// the rest (also the parent level itself, e.g. "sport/#" matches
// "sport"). Per spec 4.7.2 a filter whose first level is a wildcard never
// matches a topic beginning with '$' (e.g. $SYS/broker/...). Filters are
// split once at SUBSCRIBE time and the topic once per publish - splitting
// per (session, filter) pair on every publish was a CPU amplifier.
function topicMatchesLevels(f, t, isDollarTopic) {
  if (isDollarTopic && (f[0] === '+' || f[0] === '#')) return false;
  for (let i = 0; i < f.length; i++) {
    if (f[i] === '#') return i === f.length - 1;
    if (i >= t.length) return false;
    if (f[i] !== '+' && f[i] !== t[i]) return false;
  }
  return f.length === t.length;
}
class Malformed extends Error {}

// Bounds-checked cursor over one packet body.
function reader(body) {
  let pos = 0;
  const need = (n) => { if (pos + n > body.length) throw new Malformed('truncated'); };
  return {
    get pos() { return pos; },
    get remaining() { return body.length - pos; },
    u8() { need(1); return body[pos++]; },
    u16() { need(2); const v = body.readUInt16BE(pos); pos += 2; return v; },
    bytes(n) { need(n); const v = body.subarray(pos, pos + n); pos += n; return v; },
    str() {
      const len = this.u16();
      need(len);
      const v = body.toString('utf8', pos, pos + len);
      pos += len;
      return v;
    },
    bin() {
      const len = this.u16();
      need(len);
      const v = body.subarray(pos, pos + len);
      pos += len;
      return v;
    },
    done() { if (pos !== body.length) throw new Malformed('trailing-bytes'); },
  };
}

const mqtt = {
  name: NAME,
  defaultPort: DEFAULT_PORT,
  transport: 'tcp',
  port: (cfg = {}) => pickPort([cfg?.net?.ports?.mqtt, cfg?.mqttPort, cfg?.mqtt?.port, cfg?.HP_MQTT_PORT, cfg?.hpMqttPort, process.env.HP_MQTT_PORT]),

  async start(ctx = {}) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const cfg = (ctx.cfg && typeof ctx.cfg === 'object') ? ctx.cfg : (ctx.config && typeof ctx.config === 'object') ? ctx.config : {};
    const W = (ctx.world && typeof ctx.world === 'object') ? ctx.world : {};

    // ---- deterministic derivation (sid / censor marks): world, then hash ---
    const seedSources = [
      typeof ctx.seed === 'string' ? localSeed(ctx.seed) : ctx.seed,
      W.seed, W,
      (ctx.secret || cfg.secret) ? localSeed(String(ctx.secret || cfg.secret)) : null,
    ].filter((s) => s && typeof s === 'object');
    const firstFn = (name) => {
      for (const s of seedSources) if (typeof s[name] === 'function') return s[name].bind(s);
      return null;
    };
    const hexFn = firstFn('hex');
    const call = (fn, ...args) => { try { return fn ? fn(...args) : undefined; } catch { return undefined; } };
    const wHex = (n, ...key) => {
      const v = call(hexFn, n, ...key);
      if (typeof v === 'string') {
        const clean = v.toLowerCase().replace(/[^0-9a-f]/g, '');
        if (clean.length >= n) return clean.slice(0, n);
      }
      return shaHex(n, ...key);
    };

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
    const censor = (ctx.censor && typeof ctx.censor === 'object') ? ctx.censor : null;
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
    const maxPacketCfg = Math.min(MAX_PACKET, Math.max(1024, Math.trunc(pickNum([cfg.mqttMaxPacketBytes, cfg.mqtt?.maxPacketBytes], MAX_PACKET)) || MAX_PACKET));
    const ctxPortFn = typeof ctx.port === 'function' ? call(ctx.port, cfg) : ctx.port;
    const portWant = pickPort([ctxPortFn, ctx.listenPort, cfg.net?.ports?.mqtt, cfg.mqttPort, cfg.mqtt?.port, cfg.HP_MQTT_PORT, cfg.hpMqttPort, process.env.HP_MQTT_PORT]);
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

    // ---- packet handling ---------------------------------------------------------
    // handlePacket returns {reply?: Buffer, close?: bool, event: fields}.
    // Malformed throws; the caller emits a malformed event and closes.
    function handlePacket(s, typeFlags, body) {
      const type = (typeFlags >> 4) & 0xf;
      const flags = typeFlags & 0xf;
      const needFlags = (want) => { if (flags !== want) throw new Malformed(`bad-flags-type-${type}`); };
      const exactBody = (n) => { if (body.length !== n) throw new Malformed('body-length'); };

      if (type === 1) { // CONNECT
        needFlags(0x0);
        if (s.connected) throw new Malformed('second-connect');
        const r = reader(body);
        const protocolName = r.str();
        const protocolLevel = r.u8();
        const connectFlags = r.u8();
        if (connectFlags & 0x01) throw new Malformed('connect-reserved-bit');
        const hasUser = !!(connectFlags & 0x80);
        const hasPass = !!(connectFlags & 0x40);
        const willRetain = !!(connectFlags & 0x20);
        const willQos = (connectFlags >> 3) & 0x3;
        const willFlag = !!(connectFlags & 0x04);
        const cleanSession = !!(connectFlags & 0x02);
        if (willFlag && willQos === 3) throw new Malformed('will-qos-3');
        const keepalive = r.u16();
        const clientId = r.str();
        let willTopic = null, willPayloadHash = null, willPayloadLen = 0;
        if (willFlag) {
          willTopic = r.str();
          const willMsg = r.bin();
          willPayloadLen = willMsg.length;
          willPayloadHash = sha256(willMsg).slice(0, 16);
        }
        let username = null, passwordBuf = null;
        if (hasUser) username = r.str();
        if (hasPass) passwordBuf = r.bin();
        r.done();
        s.connected = true;
        s.clientId = cleanCtrl(clientId, 128);
        s.keepalive = keepalive;
        s.cleanSession = cleanSession;
        return {
          reply: packet(0x20, Buffer.from([0x00, 0x00])), // CONNACK: no session, accepted
          event: {
            method: 'CONNECT', cmd: 'connect', status: 200, outcome: 'ok', result: 'accepted',
            clientId: s.clientId, protocolName: cleanOneLine(protocolName, 32), protocolLevel,
            keepalive, cleanSession,
            ...(username !== null ? { user: censorText(username, 80), auth: true } : {}),
            ...(passwordBuf !== null ? { credMark: passMark(passwordBuf.toString('utf8')), passwordLen: passwordBuf.length } : {}),
            ...(willFlag ? { will: true, willTopic: cleanCtrl(willTopic, 256), willQos, willRetain, willPayloadLen, willPayloadHash } : {}),
          },
        };
      }
      if (!s.connected) throw new Malformed('packet-before-connect');

      switch (type) {
        case 3: { // PUBLISH
          const dup = !!(flags & 0x8);
          const qos = (flags >> 1) & 0x3;
          const retain = !!(flags & 0x1);
          if (qos === 3) throw new Malformed('publish-qos-3');
          const r = reader(body);
          const topic = r.str();
          if (topic.includes('+') || topic.includes('#')) throw new Malformed('publish-wildcard-topic');
          let packetId = null;
          if (qos > 0) {
            packetId = r.u16();
            if (packetId === 0) throw new Malformed('packet-id-0');
          }
          const payload = body.subarray(r.pos);
          const payloadHash = sha256(payload).slice(0, 16);
          const payloadLen = payload.length;
          let reply = null;
          if (qos === 1) reply = packet(0x40, packetIdBody(packetId)); // PUBACK
          else if (qos === 2) reply = packet(0x50, packetIdBody(packetId)); // PUBREC
          // QoS2 fanout is deferred until PUBREL (a real broker forwards
          // only after the PUBREC/PUBREL handshake completes).
          const deferred = qos === 2 ? { pendingFanout: { packetId, topic, payload: Buffer.from(payload) } } : {};
          return {
            reply,
            ...(qos === 2 ? deferred : { fanout: { topic, payload: Buffer.from(payload) } }),
            event: {
              method: 'DATA', cmd: 'publish', status: 200, outcome: 'ok',
              topic: censorText(topic, 256), qos, retain, dup,
              packetId, payloadLen, payloadHash,
            },
          };
        }
        case 4: // PUBACK (client acks a publish we never send): ignore
          needFlags(0x0); exactBody(2);
          return { event: { method: 'CMD', cmd: 'puback', status: 200, outcome: 'ignored', packetId: body.readUInt16BE(0) } };
        case 5: // PUBREC: ignore (no outbound QoS flows)
          needFlags(0x0); exactBody(2);
          return { event: { method: 'CMD', cmd: 'pubrec', status: 200, outcome: 'ignored', packetId: body.readUInt16BE(0) } };
        case 6: { // PUBREL -> PUBCOMP; completes a deferred QoS2 fanout
          needFlags(0x2);
          const id = reader(body).u16();
          if (id === 0) throw new Malformed('packet-id-0');
          if (body.length !== 2) throw new Malformed('body-length');
          const pending = s.pendingFanout ? s.pendingFanout.get(id) : undefined;
          if (pending) {
            s.pendingFanout.delete(id);
            s.pendingBytes = Math.max(0, (s.pendingBytes || 0) - pending.payload.length - pending.topic.length);
          }
          return {
            reply: packet(0x70, packetIdBody(id)),
            ...(pending ? { fanout: pending } : {}),
            event: { method: 'CMD', cmd: 'pubrel', status: 200, outcome: 'ok', packetId: id },
          };
        }
        case 7: // PUBCOMP: ignore
          needFlags(0x0); exactBody(2);
          return { event: { method: 'CMD', cmd: 'pubcomp', status: 200, outcome: 'ignored', packetId: body.readUInt16BE(0) } };
        case 8: { // SUBSCRIBE -> SUBACK granting QoS 0 per topic
          needFlags(0x2);
          const r = reader(body);
          const packetId = r.u16();
          if (packetId === 0) throw new Malformed('packet-id-0');
          const topics = [];
          const granted = [];
          const requested = [];
          while (r.remaining > 0) {
            if (topics.length >= MAX_TOPICS) throw new Malformed('too-many-topics');
            const topic = r.str();
            const qosByte = r.u8();
            if (qosByte & 0xfc) throw new Malformed('subscribe-qos-reserved');
            const filt = String(topic);
            const levels = filt.split('/');
            const validFilter = filt.length > 0 && filt.length <= 1024 && !/[\x00-\x1f\x7f]/.test(filt)
              && levels.every((lv, i) => (lv === '#' ? i === levels.length - 1 : (!lv.includes('#') && (lv === '+' || !lv.includes('+')))));
            topics.push(filt);
            requested.push(qosByte & 0x3);
            if (validFilter && (s.subs.has(filt) || s.subs.size < 1000)) {
              s.subs.set(filt, levels); // full raw filter -> pre-split levels; events censor at emit
              granted.push(0x00);
            } else granted.push(0x80); // SUBACK failure for malformed/over-cap filters
          }
          if (!topics.length) throw new Malformed('subscribe-empty');
          r.done();
          const ackBody = Buffer.concat([packetIdBody(packetId), Buffer.from(granted)]);
          return {
            reply: packet(0x90, ackBody),
            event: {
              method: 'CMD', cmd: 'subscribe', status: 200, outcome: 'ok', packetId,
              topics: topics.map((t) => censorText(t, 256)), requestedQos: requested,
            },
          };
        }
        case 10: { // UNSUBSCRIBE -> UNSUBACK
          needFlags(0x2);
          const r = reader(body);
          const packetId = r.u16();
          if (packetId === 0) throw new Malformed('packet-id-0');
          const topics = [];
          while (r.remaining > 0) {
            if (topics.length >= MAX_TOPICS) throw new Malformed('too-many-topics');
            topics.push(r.str());
          }
          if (!topics.length) throw new Malformed('unsubscribe-empty');
          r.done();
          for (const t of topics) s.subs.delete(String(t));
          return {
            reply: packet(0xb0, packetIdBody(packetId)),
            event: {
              method: 'CMD', cmd: 'unsubscribe', status: 200, outcome: 'ok', packetId,
              topics: topics.map((t) => censorText(t, 256)),
            },
          };
        }
        case 11: // UNSUBACK from client: ignore
          needFlags(0x0); exactBody(2);
          return { event: { method: 'CMD', cmd: 'unsuback', status: 200, outcome: 'ignored', packetId: body.readUInt16BE(0) } };
        case 12: // PINGREQ -> PINGRESP
          needFlags(0x0); exactBody(0);
          return {
            reply: packet(0xd0, Buffer.alloc(0)),
            event: { method: 'CMD', cmd: 'pingreq', status: 200, outcome: 'ok' },
          };
        case 14: // DISCONNECT
          needFlags(0x0); exactBody(0);
          s.disconnectSeen = true; // queued pipelined packets after this must not be processed
          return {
            close: true,
            event: { method: 'CMD', cmd: 'disconnect', status: 200, outcome: 'ok', ...(s.clientId ? { clientId: s.clientId } : {}) },
          };
        default:
          // 0/15 reserved, 2 CONNACK and 13 PINGRESP are server-to-client only.
          throw new Malformed(`packet-type-${type}`);
      }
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
    const sessions = new Set(); // live sessions for publish fanout
    const inflight = new Set();
    function deliverPublish(topic, payload) {
      const topicBytes = Buffer.from(String(topic), 'utf8');
      if (topicBytes.length > 65535) return; // cannot be framed in a PUBLISH topic field
      const len = Buffer.alloc(2);
      len.writeUInt16BE(topicBytes.length);
      const pkt = packet(0x30, Buffer.concat([len, topicBytes, payload])); // QoS0 + no retain, per SUBACK grant
      const tLevels = String(topic).split('/');
      const isDollar = String(topic).startsWith('$');
      for (const t of sessions) {
        if (t.closed || !t.connected || t.socket.destroyed || !t.socket.writable) continue;
        let match = false;
        for (const fLevels of t.subs.values()) { if (topicMatchesLevels(fLevels, tLevels, isDollar)) { match = true; break; } }
        if (!match) continue;
        // Backpressure: a subscriber that stopped reading must not turn
        // fanout into unbounded buffered memory - skip it for this
        // publish (fast subscribers are unaffected).
        if (t.socket.writableLength > 1024 * 1024) continue;
        try { t.bytesOut += pkt.length; t.socket.write(pkt); } catch { /* peer vanished */ }
      }
    }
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
      const s = {
        socket, key, sid, conn, startedAt,
        buf: Buffer.alloc(0), connected: false, clientId: null,
        keepalive: 0, cleanSession: true, subs: new Map(), pendingFanout: new Map(), pendingBytes: 0, disconnectSeen: false,
        packets: 0, bytesIn: 0, bytesOut: 0, closed: false,
        chain: Promise.resolve(), idleTimer: null, doneResolve: null, donePromise: null,
      };
      s.donePromise = new Promise((r) => { s.doneResolve = r; });
      sockets.add(socket);
      sessions.add(s);
      track(s.donePromise);
      const baseEvent = (path, extra = {}) => ({
        ts: startedAt, rid: randomUUID(), sid, ip: key, srcIp: ipPlain,
        proto: NAME, port: actualPort, transport: 'tcp', conn,
        method: 'CMD', host: NAME, path, ...extra,
      });
      const armIdle = () => {
        if (s.idleTimer) clearTimeout(s.idleTimer);
        // MQTT keepalive: the peer must speak within 1.5x its keepalive once
        // connected; before CONNECT (and when keepalive is 0) the generic
        // idle knob applies.
        const ms = (s.connected && s.keepalive > 0) ? Math.min(3600000, Math.round(s.keepalive * 1500)) : idleMsCfg;
        if (!(ms > 0)) return;
        s.idleTimer = setTimeout(() => {
          emitFn(baseEvent('/mqtt/packet', {
            durationMs: Date.now() - startedAt, bytesIn: s.bytesIn, bytesOut: s.bytesOut, bytes: s.bytesOut,
            cmd: null, status: 408, outcome: 'timeout', result: 'timeout',
            ...(s.clientId ? { clientId: s.clientId } : {}),
          }));
          try { socket.destroy(); } catch { /* gone */ }
        }, ms);
        s.idleTimer.unref?.();
      };
      const emitPacket = (fields) => {
        const path = fields.cmd === 'publish' ? '/mqtt/publish' : fields.cmd === 'connect' ? '/mqtt/connect' : '/mqtt/packet';
        emitFn(baseEvent(path, {
          durationMs: Date.now() - startedAt,
          bytesIn: s.bytesIn, bytesOut: s.bytesOut, bytes: s.bytesOut,
          ...(s.clientId && !fields.clientId ? { clientId: s.clientId } : {}),
          ...fields,
        }));
        if (fields.cmd === 'publish') {
          captureFn({
            ts: Date.now(), rid: randomUUID(), sid, ip: key, srcIp: ipPlain,
            port: socket.remotePort || 0, conn, proto: NAME, cmd: 'publish',
            topic: fields.topic || null, payloadLen: fields.payloadLen || 0, payloadHash: fields.payloadHash || null,
            bytesIn: s.bytesIn, bytesOut: s.bytesOut,
          });
        }
      };
      function processBuffer() {
        for (;;) {
          const buf = s.buf;
          if (buf.length < 2) return;
          // Remaining-length varint (max 4 bytes).
          let remaining = 0, multiplier = 1, headerLen = 0, complete = false;
          for (let i = 1; i <= 4 && i < buf.length; i++) {
            const byte = buf[i];
            remaining += (byte & 0x7f) * multiplier;
            headerLen = i + 1;
            if ((byte & 0x80) === 0) { complete = true; break; }
            multiplier *= 128;
            if (i === 4) {
              if (!s.terminalQueued) { // once only: post-terminal writes under backlog must not re-queue
                s.terminalQueued = true;
                queueWork(async () => {
                  s.disconnectSeen = true; // terminal: pipelined packets behind this must not run
                  emitPacket({ cmd: null, status: 400, outcome: 'malformed', result: 'malformed', dropReason: 'varint-too-long' });
                  try { socket.destroy(); } catch { /* gone */ }
                });
              }
              s.buf = Buffer.alloc(0);
              return;
            }
          }
          if (!complete) return; // need more bytes (or the loop above hit EOF guards)
          if (remaining > maxPacketCfg) {
            s.buf = Buffer.alloc(0);
            if (!s.terminalQueued) { // once only, same backlog-duplication guard as the 429 path
              s.terminalQueued = true;
              queueWork(async () => {
                s.disconnectSeen = true;
                emitPacket({ cmd: null, status: 400, outcome: 'malformed', result: 'malformed', dropReason: 'packet-too-large' });
                try { socket.destroy(); } catch { /* gone */ }
              });
            }
            return;
          }
          if (buf.length < headerLen + remaining) return;
          const typeFlags = buf[0];
          const body = Buffer.from(buf.subarray(headerLen, headerLen + remaining));
          s.buf = buf.subarray(headerLen + remaining);
          if (s.packets >= MAX_PACKETS) {
            // Queue the refusal once, synchronously: data events arriving
            // while the tarpit backlog drains must not queue duplicates.
            if (!s.terminalQueued) {
              s.terminalQueued = true;
              queueWork(async () => {
                s.disconnectSeen = true; // terminal: stop the chain, drop buffered pipelined bytes
                s.buf = Buffer.alloc(0);
                emitPacket({ cmd: null, status: 429, outcome: 'refused', result: 'refused', dropReason: 'too-many-packets' });
                try { socket.destroy(); } catch { /* gone */ }
              });
            }
            s.buf = Buffer.alloc(0);
            return;
          }
          s.packets++;
          queueWork(async () => {
            if (s.disconnectSeen) return; // pipelined past DISCONNECT: never processed, never fanned out
            let r;
            try {
              r = handlePacket(s, typeFlags, body);
            } catch (e) {
              s.disconnectSeen = true; // malformed packet is terminal: queued pipelined packets must not run
              emitPacket({
                cmd: null, status: 400, outcome: 'malformed', result: 'malformed',
                dropReason: cleanOneLine(e && e.message ? e.message : 'malformed', 64),
              });
              try { socket.destroy(); } catch { /* gone */ }
              return;
            }
            await tarpitWait(NAME, r.event.cmd === 'connect' ? 30 : 5);
            if (r.pendingFanout) {
              // Byte-bounded pending store: payloads are retained until
              // PUBREL, so cap total retained bytes per session (evict
              // oldest). A count cap alone was effectively the packet
              // cap and allowed a large memory push with no PUBRELs.
              const ent = { topic: r.pendingFanout.topic, payload: r.pendingFanout.payload };
              const sz = ent.payload.length + ent.topic.length;
              const prev = s.pendingFanout.get(r.pendingFanout.packetId);
              if (prev) {
                s.pendingFanout.delete(r.pendingFanout.packetId);
                s.pendingBytes = Math.max(0, s.pendingBytes - prev.payload.length - prev.topic.length);
              }
              while (s.pendingFanout.size && s.pendingBytes + sz > 4 * 1024 * 1024) {
                const [k0, v0] = s.pendingFanout.entries().next().value;
                s.pendingFanout.delete(k0);
                s.pendingBytes -= v0.payload.length + v0.topic.length;
              }
              if (sz <= 4 * 1024 * 1024) {
                s.pendingFanout.set(r.pendingFanout.packetId, ent);
                s.pendingBytes += sz;
              }
            }
            if (r.reply && !socket.destroyed && socket.writable) {
              s.bytesOut += r.reply.length;
              socket.write(r.reply);
            }
            emitPacket(r.event);
            if (r.fanout) deliverPublish(r.fanout.topic, r.fanout.payload);
            armIdle();
            if (r.close && !socket.destroyed) {
              try { socket.end(); } catch { /* gone */ }
            }
          });
          if (closing) return;
        }
      }
      function queueWork(fn) {
        const task = s.chain.then(fn, fn).then(() => {}, () => {});
        s.chain = task;
        track(task);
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
        s.chain.then(() => { if (!socket.destroyed && socket.writable) try { socket.end(); } catch { /* gone */ } });
      });
      socket.on('error', () => { /* close settles the session */ });
      socket.on('close', () => {
        s.closed = true;
        if (s.idleTimer) clearTimeout(s.idleTimer);
        sockets.delete(socket);
        sessions.delete(s);
        inflight.delete(s.donePromise);
        s.doneResolve();
      });
      armIdle();
      if (!allowedIp(ipPlain, key)) {
        emitFn(baseEvent('/mqtt/connect', {
          durationMs: 0, bytesIn: 0, bytesOut: 0, bytes: 0,
          cmd: null, status: 429, outcome: 'refused', result: 'refused',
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
    return closeFn;
  },
};

export { mqtt };
export default mqtt;
