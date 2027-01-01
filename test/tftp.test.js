import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import tftp from '../src/net/tftp.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'tftp-test-secret-tftp-test-secret-0123456789';
const BASE = 'example.test';

let cfg, world, handle, port;
const events = [];

function makeCfg(mutate) {
  const c = loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '1000', TRAP_BURST: '1000', TRAP_HOST: '127.0.0.1',
  });
  c.tftpTimeoutMs = 150;
  if (mutate) mutate(c);
  return c;
}

async function makeServer(mutate) {
  const c = makeCfg(mutate);
  const w = makeWorld(makeSeed(SECRET), c);
  const evs = [];
  const h = await tftp.start({
    cfg: c, world: w, seed: w.seed, port: 0,
    emit: (ev) => evs.push(ev),
    clientKey,
    sidFor: (ip) => w.hex(8, 'sid', clientKey(ip)),
  });
  return { handle: h, port: h.port, events: evs, cfg: c };
}

before(async () => {
  cfg = makeCfg();
  world = makeWorld(makeSeed(SECRET), cfg);
  handle = await tftp.start({
    cfg, world, seed: world.seed, port: 0,
    emit: (ev) => events.push(ev),
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(ip)),
  });
  port = handle.port;
});

after(async () => { await handle.close(); });

// ---- hand-built wire packets (no TFTP client library does the work) ----
function reqPacket(opcode, filename, mode = 'octet', options = []) {
  const parts = [
    (() => { const b = Buffer.alloc(2); b.writeUInt16BE(opcode, 0); return b; })(),
    Buffer.from(filename, 'latin1'), Buffer.from([0]),
    Buffer.from(mode, 'latin1'), Buffer.from([0]),
  ];
  for (const [k, v] of options) parts.push(Buffer.from(k, 'latin1'), Buffer.from([0]), Buffer.from(String(v), 'latin1'), Buffer.from([0]));
  return Buffer.concat(parts);
}
const ackPacket = (block) => { const b = Buffer.alloc(4); b.writeUInt16BE(4, 0); b.writeUInt16BE(block & 0xffff, 2); return b; };
const parsePacket = (buf) => {
  const opcode = buf.readUInt16BE(0);
  const out = { opcode, raw: buf };
  if (opcode === 3) { out.block = buf.readUInt16BE(2); out.payload = buf.subarray(4); }
  else if (opcode === 4) out.block = buf.readUInt16BE(2);
  else if (opcode === 5) {
    out.errorCode = buf.readUInt16BE(2);
    out.errorText = buf.subarray(4).toString('latin1').replace(/\u0000.*$/, '');
  } else if (opcode === 6) {
    out.options = {};
    const strings = buf.subarray(2).toString('latin1').split('\u0000').filter((s, i, a) => !(i === a.length - 1 && s === ''));
    for (let i = 0; i + 1 < strings.length; i += 2) out.options[strings[i].toLowerCase()] = strings[i + 1];
  }
  return out;
};

function makeClient() {
  return new Promise((resolveClient) => {
    const sock = createSocket('udp4');
    const queue = [], waiters = [];
    sock.on('error', () => {});
    sock.on('message', (msg, rinfo) => {
      const packet = { buf: Buffer.from(msg), rinfo, parsed: parsePacket(msg) };
      if (waiters.length) waiters.shift()(packet);
      else queue.push(packet);
    });
    sock.bind(0, '127.0.0.1', () => resolveClient({
      sock,
      port: sock.address().port,
      send: (buf, toPort) => new Promise((res, rej) => sock.send(buf, toPort, '127.0.0.1', (e) => (e ? rej(e) : res()))),
      next(timeout = 3000) {
        if (queue.length) return Promise.resolve(queue.shift());
        return new Promise((doneNext) => {
          const waiter = (packet) => { clearTimeout(timer); doneNext(packet); };
          const timer = setTimeout(() => {
            const at = waiters.indexOf(waiter);
            if (at >= 0) waiters.splice(at, 1);
            doneNext(null);
          }, timeout);
          timer.unref?.();
          waiters.push(waiter);
        });
      },
      close: () => { try { sock.close(); } catch { /* already closed */ } },
    }));
  });
}

async function withClient(fn) {
  const client = await makeClient();
  try { return await fn(client); } finally { client.close(); }
}

const blocksFor = (length, blksize) => (length % blksize === 0 ? length / blksize + 1 : Math.ceil(length / blksize));

async function download(client, serverPort, filename, { mode = 'octet', options = [] } = {}) {
  await client.send(reqPacket(1, filename, mode, options), serverPort);
  let pkt = await client.next(3000);
  assert.ok(pkt, 'RRQ: no first reply');
  const tidPort = pkt.rinfo.port;
  assert.notEqual(tidPort, serverPort, 'first RRQ reply must come from the ephemeral TID, not the listener');
  if (pkt.parsed.opcode === 5) return { error: pkt.parsed, tidPort };
  let blksize = 512, oack = null;
  if (pkt.parsed.opcode === 6) {
    oack = pkt.parsed.options;
    blksize = Number(oack.blksize || 512);
    await client.send(ackPacket(0), tidPort);
    pkt = await client.next(3000);
    assert.ok(pkt, 'RRQ: no DATA after OACK ACK 0');
  }
  const chunks = [];
  let maxPayload = 0;
  for (;;) {
    assert.equal(pkt.rinfo.port, tidPort, 'DATA must keep coming from the same TID');
    assert.equal(pkt.parsed.opcode, 3, `expected DATA, got opcode ${pkt.parsed.opcode}`);
    maxPayload = Math.max(maxPayload, pkt.parsed.payload.length);
    chunks.push(Buffer.from(pkt.parsed.payload));
    const block = pkt.parsed.block;
    const isFinal = pkt.parsed.payload.length < blksize;
    await client.send(ackPacket(block), tidPort);
    if (isFinal) break;
    pkt = await client.next(3000);
    assert.ok(pkt, 'RRQ: missing next DATA block');
  }
  return { data: Buffer.concat(chunks), blocks: chunks.length, tidPort, oack, blksize, maxPayload };
}

async function upload(client, serverPort, filename, data, { mode = 'octet', options = [] } = {}) {
  const wire = Buffer.isBuffer(data) ? data : Buffer.from(data);
  await client.send(reqPacket(2, filename, mode, options), serverPort);
  let pkt = await client.next(3000);
  assert.ok(pkt, 'WRQ: no first reply');
  const tidPort = pkt.rinfo.port;
  assert.notEqual(tidPort, serverPort, 'first WRQ reply must come from the ephemeral TID, not the listener');
  if (pkt.parsed.opcode === 5) return { error: pkt.parsed, tidPort };
  let blksize = 512, oack = null;
  if (pkt.parsed.opcode === 6) { oack = pkt.parsed.options; blksize = Number(oack.blksize || 512); }
  else {
    assert.equal(pkt.parsed.opcode, 4, 'expected ACK 0 or OACK');
    assert.equal(pkt.parsed.block, 0);
  }
  const chunks = [];
  for (let off = 0; ; off += blksize) {
    chunks.push(wire.subarray(off, Math.min(off + blksize, wire.length)));
    if (off + blksize >= wire.length) break;
  }
  if (wire.length === 0 || wire.length % blksize === 0) chunks.push(Buffer.alloc(0));
  for (let i = 0; i < chunks.length; i++) {
    const head = Buffer.alloc(4);
    head.writeUInt16BE(3, 0);
    head.writeUInt16BE((i + 1) & 0xffff, 2);
    await client.send(Buffer.concat([head, chunks[i]]), tidPort);
    const ack = await client.next(3000);
    assert.ok(ack, `WRQ: no ACK for block ${i + 1}`);
    assert.equal(ack.rinfo.port, tidPort);
    assert.equal(ack.parsed.opcode, 4, `expected ACK, got opcode ${ack.parsed.opcode}`);
    assert.equal(ack.parsed.block, (i + 1) & 0xffff);
  }
  return { blocks: chunks.length, tidPort, oack, blksize };
}

async function waitForEvent(evs, predicate, timeout = 3000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const hit = evs.find(predicate);
    if (hit) return hit;
    if (Date.now() > deadline) return null;
    await new Promise((r) => setTimeout(r, 10));
  }
}

test('descriptor contract: name/defaultPort/transport, closeFn carries ephemeral .port', () => {
  assert.equal(tftp.name, 'tftp');
  assert.equal(tftp.defaultPort, 69);
  assert.equal(tftp.transport, 'udp');
  assert.equal(typeof handle, 'function');
  assert.ok(Number.isInteger(port) && port > 0);
  assert.equal(handle.port, port);
});

test('RRQ download of config.txt over the TID hop, deterministic bytes, ok event', async () => {
  await withClient(async (client) => {
    const first = await download(client, port, 'config.txt');
    assert.ok(first.data.length > 512, `expected a multi-block file, got ${first.data.length} B`);
    assert.equal(first.blocks, blocksFor(first.data.length, 512));
    assert.equal(first.maxPayload, 512);
    const second = await download(client, port, 'config.txt');
    assert.deepEqual(second.data, first.data, 'same world must serve identical bytes');
    const ev = await waitForEvent(events, (e) => e.proto === 'tftp' && e.op === 'RRQ' && e.filename === 'config.txt' && e.outcome === 'ok' && e.bytes === first.data.length);
    assert.ok(ev, 'expected an ok RRQ event with the payload byte count');
    assert.equal(ev.mode, 'octet');
    assert.equal(ev.blksize, 512);
    assert.equal(ev.errorCode, null);
    assert.equal(ev.blocks, first.blocks);
    assert.equal(ev.tidPort, first.tidPort);
  });
});

test('RRQ pxelinux.cfg/default has the expected catalogue shape', async () => {
  await withClient(async (client) => {
    const res = await download(client, port, 'pxelinux.cfg/default');
    const text = res.data.toString('utf8');
    assert.match(text, /^DEFAULT menu\.c32/m);
    assert.match(text, /KERNEL vmlinuz-[0-9a-f]+/);
  });
});

test('RRQ firmware.bin with negotiated blksize 1024 (OACK + ACK 0 handshake)', async () => {
  await withClient(async (client) => {
    const res = await download(client, port, 'firmware.bin', { options: [['blksize', '1024']] });
    assert.ok(res.oack, 'expected an OACK');
    assert.equal(res.oack.blksize, '1024');
    assert.ok(res.data.length > 1024);
    assert.equal(res.blocks, blocksFor(res.data.length, 1024));
    assert.ok(res.maxPayload <= 1024);
  });
});

test('oversized blksize is clamped to 1468; undersized to 512', async () => {
  await withClient(async (client) => {
    await client.send(reqPacket(1, 'config.txt', 'octet', [['blksize', '8192']]), port);
    let pkt = await client.next(3000);
    assert.ok(pkt && pkt.parsed.opcode === 6, 'expected OACK for the clamped request');
    assert.equal(pkt.parsed.options.blksize, '1468');
    const tid = pkt.rinfo.port;
    await client.send(ackPacket(0), tid);
    pkt = await client.next(3000);
    assert.ok(pkt && pkt.parsed.opcode === 3 && pkt.parsed.payload.length <= 1468);
    // terminate this transfer with a client ERROR, then probe the low clamp
    const err = Buffer.alloc(5); err.writeUInt16BE(5, 0); err.writeUInt16BE(0, 2); err[4] = 0;
    await client.send(err, tid);
    await client.send(reqPacket(1, 'config.txt', 'octet', [['blksize', '100']]), port);
    pkt = await client.next(3000);
    assert.ok(pkt && pkt.parsed.opcode === 6, 'expected OACK for the low-clamp request');
    assert.equal(pkt.parsed.options.blksize, '512');
    const tid2 = pkt.rinfo.port;
    await client.send(err, tid2);
  });
});

test('timeout option is tolerated and echoed; unknown options ignored (no OACK when nothing accepted)', async () => {
  await withClient(async (client) => {
    const res = await download(client, port, 'config.txt', { options: [['timeout', '3'], ['bogus-opt', 'yes']] });
    assert.ok(res.oack, 'timeout alone should be accepted into an OACK');
    assert.equal(res.oack.timeout, '3');
    assert.equal(res.oack['bogus-opt'], undefined);
    const plain = await download(client, port, 'config.txt', { options: [['bogus-opt', 'yes']] });
    assert.equal(plain.oack, null, 'no accepted option means no OACK, DATA starts immediately');
    assert.ok(plain.data.length > 0);
  });
});

test('netascii RRQ folds LF to CRLF on the wire and round-trips to the octet bytes', async () => {
  await withClient(async (client) => {
    const ascii = await download(client, port, 'config.txt', { mode: 'netascii' });
    const octet = await download(client, port, 'config.txt', { mode: 'octet' });
    const text = ascii.data.toString('latin1');
    assert.ok(text.includes('\r\n'), 'netascii wire bytes must use CRLF');
    assert.ok(!/(?<!\r)\n/.test(text), 'netascii wire bytes must not contain a bare LF');
    assert.equal(text.replace(/\r\n/g, '\n'), octet.data.toString('latin1'));
    const ev = await waitForEvent(events, (e) => e.op === 'RRQ' && e.mode === 'netascii' && e.outcome === 'ok');
    assert.ok(ev);
  });
});

test('unknown RRQ names and traversal get ERROR 1 from the TID', async () => {
  await withClient(async (client) => {
    for (const name of ['nope.txt', '../config.txt', 'secret.key']) {
      const res = await download(client, port, name);
      assert.ok(res.error, `expected ERROR for ${name}`);
      assert.equal(res.error.errorCode, 1);
      assert.notEqual(res.tidPort, port);
    }
    const ev = await waitForEvent(events, (e) => e.op === 'RRQ' && e.filename === 'nope.txt' && e.errorCode === 1);
    assert.ok(ev, 'expected an ERROR 1 event for the unknown name');
    assert.equal(ev.outcome, 'error');
    assert.equal(ev.bytes, 0);
  });
});

test('unsupported mode (mail) gets ERROR 4 from the TID', async () => {
  await withClient(async (client) => {
    const res = await download(client, port, 'config.txt', { mode: 'mail' });
    assert.ok(res.error);
    assert.equal(res.error.errorCode, 4);
    assert.notEqual(res.tidPort, port);
  });
});

test('WRQ uploads are ACKed per block into the sink and counted, never stored', async () => {
  await withClient(async (client) => {
    const payload = Buffer.alloc(1200);
    for (let i = 0; i < payload.length; i++) payload[i] = i % 251;
    const res = await upload(client, port, 'incoming/upload.bin', payload);
    assert.equal(res.blocks, 3); // 512 + 512 + 176
    const ev = await waitForEvent(events, (e) => e.op === 'WRQ' && e.filename === 'incoming/upload.bin' && e.outcome === 'ok');
    assert.ok(ev, 'expected an ok WRQ event');
    assert.equal(ev.bytes, payload.length);
    assert.equal(ev.blocks, 3);
    assert.equal(ev.mode, 'octet');
    assert.equal(ev.errorCode, null);
    // a negotiated-blksize upload takes the OACK path and uses that block size
    const small = Buffer.alloc(1500, 0x61);
    const res2 = await upload(client, port, 'blob.bin', small, { options: [['blksize', '700'], ['tsize', String(small.length)]] });
    assert.ok(res2.oack);
    assert.equal(res2.oack.blksize, '700');
    assert.equal(res2.blocks, 3); // 700 + 700 + 100
  });
});

test('WRQ netascii counts decoded bytes (CRLF folds to LF)', async () => {
  await withClient(async (client) => {
    const wire = Buffer.from('one\r\ntwo\r\n', 'latin1'); // 10 wire bytes, 8 decoded
    const res = await upload(client, port, 'notes.txt', wire, { mode: 'netascii' });
    assert.equal(res.blocks, 1);
    const ev = await waitForEvent(events, (e) => e.op === 'WRQ' && e.filename === 'notes.txt' && e.outcome === 'ok');
    assert.ok(ev);
    assert.equal(ev.bytes, 8);
  });
});

test('WRQ traversal and absolute paths get ERROR 2 from the TID', async () => {
  await withClient(async (client) => {
    for (const name of ['../evil.txt', '/etc/passwd', 'incoming/../../evil.txt']) {
      const res = await upload(client, port, name, Buffer.from('x'));
      assert.ok(res.error, `expected ERROR for ${name}`);
      assert.equal(res.error.errorCode, 2);
      assert.notEqual(res.tidPort, port);
    }
    const ev = await waitForEvent(events, (e) => e.op === 'WRQ' && e.filename === '../evil.txt' && e.errorCode === 2);
    assert.ok(ev);
    assert.equal(ev.outcome, 'refused');
  });
});

test('malformed listener packets: short dropped silently, unknown/misplaced opcodes and bad RRQ get ERROR 4', async () => {
  await withClient(async (client) => {
    await client.send(Buffer.from([0]), port);
    assert.equal(await client.next(350), null, 'a 1-byte packet must be dropped without a reply');
    const badOpcode = Buffer.alloc(6); badOpcode.writeUInt16BE(99, 0); badOpcode.writeUInt16BE(1, 2);
    await client.send(badOpcode, port);
    let pkt = await client.next(2000);
    assert.ok(pkt && pkt.parsed.opcode === 5 && pkt.parsed.errorCode === 4, 'unknown opcode -> ERROR 4');
    assert.equal(pkt.rinfo.port, port, 'listener-level ERROR 4 comes from the listener port');
    const dataAtListener = Buffer.concat([(() => { const b = Buffer.alloc(4); b.writeUInt16BE(3, 0); b.writeUInt16BE(1, 2); return b; })(), Buffer.from('hello')]);
    await client.send(dataAtListener, port);
    pkt = await client.next(2000);
    assert.ok(pkt && pkt.parsed.opcode === 5 && pkt.parsed.errorCode === 4, 'DATA at the listener -> ERROR 4');
    const unterminated = Buffer.concat([(() => { const b = Buffer.alloc(2); b.writeUInt16BE(1, 0); return b; })(), Buffer.from('config.txt')]);
    await client.send(unterminated, port);
    pkt = await client.next(2000);
    assert.ok(pkt && pkt.parsed.opcode === 5 && pkt.parsed.errorCode === 4, 'unterminated RRQ -> ERROR 4');
    const ev = await waitForEvent(events, (e) => e.proto === 'tftp' && e.outcome === 'malformed');
    assert.ok(ev, 'expected a malformed listener event');
  });
});

test('an RRQ to the listener gets no second reply flood: wrong ACK ignored, correct ACK advances', async () => {
  const srv = await makeServer((c) => { c.tftpTimeoutMs = 150; });
  try {
    await withClient(async (client) => {
      await client.send(reqPacket(1, 'config.txt'), srv.port);
      const first = await client.next(3000);
      assert.ok(first && first.parsed.opcode === 3 && first.parsed.block === 1);
      const tid = first.rinfo.port;
      await client.send(ackPacket(7), tid); // wrong block: must not advance or duplicate-spam
      const dup = await client.next(3000);
      assert.ok(dup && dup.parsed.opcode === 3 && dup.parsed.block === 1, 'after a wrong ACK the only next packet is the timed retransmit of block 1');
      assert.deepEqual(dup.parsed.payload, first.parsed.payload);
      await client.send(ackPacket(1), tid);
      const second = await client.next(3000);
      assert.ok(second && second.parsed.opcode === 3 && second.parsed.block === 2, 'correct ACK 1 advances to block 2');
      const err = Buffer.alloc(5); err.writeUInt16BE(5, 0); err.writeUInt16BE(0, 2); err[4] = 0;
      await client.send(err, tid);
      const ev = await waitForEvent(srv.events, (e) => e.op === 'RRQ' && e.filename === 'config.txt' && e.errorCode === 0);
      assert.ok(ev, 'client ERROR terminates the transfer with one event');
    });
  } finally { await srv.handle.close(); }
});

test('unACKed RRQ retransmits the same block on timeout, then times out with a timeout event', async () => {
  const srv = await makeServer((c) => { c.tftpTimeoutMs = 120; });
  try {
    await withClient(async (client) => {
      await client.send(reqPacket(1, 'config.txt'), srv.port);
      const first = await client.next(3000);
      assert.ok(first && first.parsed.opcode === 3);
      const tid = first.rinfo.port;
      let retransmits = 0;
      const deadline = Date.now() + 4000;
      while (Date.now() < deadline) {
        const pkt = await client.next(500);
        if (!pkt) break;
        if (pkt.parsed.opcode === 3 && pkt.parsed.block === 1) retransmits++;
        else assert.fail(`unexpected packet during abandonment: opcode ${pkt.parsed.opcode}`);
      }
      assert.ok(retransmits >= 2, `expected timed retransmits of block 1, saw ${retransmits}`);
      const ev = await waitForEvent(srv.events, (e) => e.op === 'RRQ' && e.outcome === 'timeout', 3000);
      assert.ok(ev, 'expected a timeout event after the retry budget');
      assert.equal(ev.blocks, 0, 'nothing was ACKed, so no blocks completed');
      void tid;
    });
  } finally { await srv.handle.close(); }
});

test('per-IP token bucket caps a rapid RRQ flood (amplification guard)', async () => {
  const srv = await makeServer((c) => { c.rate = 1; c.burst = 2; c.tftpTimeoutMs = 150; });
  try {
    await withClient(async (client) => {
      for (let i = 0; i < 6; i++) await client.send(reqPacket(1, 'nope.txt'), srv.port);
      let replies = 0;
      const deadline = Date.now() + 600;
      while (Date.now() < deadline) {
        const pkt = await client.next(650);
        if (!pkt) break;
        replies++;
        assert.equal(pkt.parsed.opcode, 5);
        assert.equal(pkt.parsed.errorCode, 1);
      }
      assert.equal(replies, 2, `burst 2 should admit exactly the first two RRQs, got ${replies} replies`);
      const limited = srv.events.some((e) => e.outcome === 'rate-limited' && e.dropped);
      assert.ok(limited, 'expected a rate-limited drop event');
    });
  } finally { await srv.handle.close(); }
});

test('the same secret on a fresh instance serves byte-identical files', async () => {
  const srv = await makeServer();
  try {
    await withClient(async (client) => {
      const mine = await download(client, port, 'firmware.bin');
      const theirs = await download(client, srv.port, 'firmware.bin');
      assert.deepEqual(theirs.data, mine.data);
    });
  } finally { await srv.handle.close(); }
});
