import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import whois from '../src/net/whois.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { clientKey } from '../src/trap.js';

const SECRET = 'whois-test-secret-whois-test-secret-0123456789';
const BASE = 'example.test';

// Fake ctx harness: a real world from the fixed test secret, an events sink,
// and an ephemeral loopback bind. delayMs=0 keep every test instant unless a
// test overrides it on purpose.
function makeCtx({ env = {}, cfgOverride = {}, ctxOverride = {} } = {}) {
  const cfg = { ...loadConfig({
    TRAP_DOMAIN: BASE, TRAP_EPOCH: '2026-12-20', TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_HOST: '127.0.0.1',
    ...env,
  }), ...cfgOverride };
  const world = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  const ctx = {
    cfg, world, seed: world.seed,
    censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    events: { emit: (ev) => events.push(ev), record: (ev) => events.push(ev) },
    clientKey,
    sidFor: (ip) => world.hex(8, 'sid', clientKey(String(ip).replace(/^::ffff:/, ''))),
    port: 0, host: '127.0.0.1',
    ...ctxOverride,
  };
  return { cfg, world, events, ctx };
}

// Raw one-shot client: connect, optionally write one query line, collect
// everything until the server closes its side. No whois client required.
function rawQuery(port, text, { endSocket = false, timeoutMs = 5000 } = {}) {
  return new Promise((resolveQuery, rejectQuery) => {
    const sock = connect(port, '127.0.0.1');
    let data = '';
    const timer = setTimeout(() => { sock.destroy(); rejectQuery(new Error('whois query timeout')); }, timeoutMs);
    sock.on('data', (d) => { data += d.toString('utf8'); });
    sock.on('error', () => { /* a destroyed-by-server socket still resolves below */ });
    sock.once('close', () => { clearTimeout(timer); resolveQuery({ data, sock }); });
    sock.once('connect', () => {
      if (text != null) sock.write(text);
      if (endSocket) sock.end();
    });
  });
}
const linesOf = (data) => data.split('\r\n').filter((l) => l.length > 0);
const lastEvent = (events, pred = () => true) => [...events].reverse().find(pred);
const field = (lines, name) => lines.find((l) => l.startsWith(`${name}:`))?.slice(name.length + 1).trim();

let main;

before(async () => {
  main = makeCtx();
  main.close = await whois.start(main.ctx);
  main.port = main.close.port;
  assert.ok(Number.isInteger(main.port) && main.port > 0, 'ephemeral port bound');
});
after(async () => { await main.close(); });

test('descriptor shape', () => {
  assert.equal(whois.name, 'whois');
  assert.equal(whois.defaultPort, 43);
  assert.equal(whois.transport, 'tcp');
  assert.equal(typeof whois.start, 'function');
  assert.equal(typeof main.close, 'function');
  assert.ok(Number.isInteger(main.close.port) && main.close.port > 0);
});

test('no banner: silent until asked, then one answer and a server close', async (t) => {
  const sock = connect(main.port, '127.0.0.1');
  t.after(() => { try { sock.destroy(); } catch { /* ignore */ } });
  let data = '';
  sock.on('data', (d) => { data += d.toString('utf8'); });
  const closed = new Promise((r) => sock.once('close', r));
  await new Promise((r) => sock.once('connect', r));
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(data, '', 'whois has no greeting banner');
  const started = Date.now();
  sock.write(`${BASE}\r\n`);
  await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('server did not close')), 4000))]);
  assert.ok(Date.now() - started < 2000, 'delayMs=0 answers fast');
  assert.match(data, /^Domain Name: EXAMPLE\.TEST\r\n/);
  assert.ok(data.endsWith('\r\n'), 'CRLF line endings');
});

test('domain record: fictional registrar, ordered dates, name servers, contacts', async () => {
  const at = main.events.length;
  const first = await rawQuery(main.port, `${BASE}\r\n`);
  const lines = linesOf(first.data);
  assert.equal(field(lines, 'Domain Name'), 'EXAMPLE.TEST');
  assert.match(field(lines, 'Registry Domain ID'), /^[0-9A-F]+-TEST$/);
  const registrar = field(lines, 'Registrar');
  assert.ok(registrar, 'registrar line present');
  for (const real of ['GoDaddy', 'Namecheap', 'Cloudflare', 'Google', 'MarkMonitor', 'CSC', 'Network Solutions', 'Register.com']) {
    assert.ok(!registrar.includes(real), `registrar must be fictional, not ${real}`);
  }
  const creation = Date.parse(field(lines, 'Creation Date'));
  const updated = Date.parse(field(lines, 'Updated Date'));
  const expiry = Date.parse(field(lines, 'Registry Expiry Date'));
  assert.ok(Number.isFinite(creation) && Number.isFinite(updated) && Number.isFinite(expiry), 'ISO dates');
  assert.ok(creation <= updated && updated <= expiry, `expiry > updated > creation: ${creation} ${updated} ${expiry}`);
  assert.ok(creation < Date.parse('2026-12-20'), 'creation is in the epoch past');
  assert.equal(field(lines, 'Name Server'), `NS1.${BASE.toUpperCase()}`);
  assert.ok(lines.includes(`Name Server: NS1.${BASE.toUpperCase()}`));
  assert.ok(lines.includes(`Name Server: NS2.${BASE.toUpperCase()}`));
  assert.equal(field(lines, 'DNSSEC'), 'unsigned');
  assert.equal(field(lines, 'Registrant Organization'), main.cfg.company);
  assert.equal(field(lines, 'Abuse Contact'), `abuse@${BASE}`);
  assert.match(field(lines, 'Registrant Email'), new RegExp(`@${BASE.replace('.', '\\.')}$`));
  assert.match(field(lines, 'Tech Contact Email'), new RegExp(`@${BASE.replace('.', '\\.')}$`));
  assert.ok(!/ReferralServer|Registrar URL|whois\./i.test(first.data), 'no off-host referral lines');

  const ev = lastEvent(main.events.slice(at));
  assert.ok(ev, 'event emitted');
  assert.equal(ev.proto, 'whois');
  assert.equal(ev.transport, 'tcp');
  assert.equal(ev.method, 'QUERY');
  assert.equal(ev.kind, 'domain');
  assert.equal(ev.found, true);
  assert.equal(ev.matched, true);
  assert.equal(ev.query, BASE);
  assert.equal(ev.ip, clientKey('127.0.0.1'));
  assert.ok(ev.sid);

  // Same secret, same answer after another query.
  const second = await rawQuery(main.port, `${BASE}\r\n`);
  assert.equal(second.data, first.data, 'domain record is deterministic');
});

test('domain forms: `domain <name>`, leading flags, any subname; foreign domain misses', async () => {
  const plain = await rawQuery(main.port, `${BASE}\r\n`);
  const withKeyword = await rawQuery(main.port, `domain ${BASE}\r\n`);
  assert.equal(withKeyword.data, plain.data, '`domain <name>` gives the same record');

  const at = main.events.length;
  const withFlag = await rawQuery(main.port, `-x ${BASE}\r\n`);
  assert.equal(withFlag.data, plain.data, 'leading flags are stripped');
  const flagEv = lastEvent(main.events.slice(at));
  assert.deepEqual(flagEv.flags, ['-x'], 'stripped flags are logged');
  assert.equal(flagEv.query, `-x ${BASE}`);

  const sub = await rawQuery(main.port, `www.${BASE}\r\n`);
  assert.equal(field(linesOf(sub.data), 'Domain Name'), `WWW.${BASE.toUpperCase()}`);
  const infra = await rawQuery(main.port, `ns1.${BASE}\r\n`);
  assert.equal(field(linesOf(infra.data), 'Domain Name'), `NS1.${BASE.toUpperCase()}`);

  // Spec §5: "Our domain/subname" gets a record, DNS-validated or not.
  const anySub = await rawQuery(main.port, `nope-zz9.${BASE}\r\n`);
  assert.equal(field(linesOf(anySub.data), 'Domain Name'), `NOPE-ZZ9.${BASE.toUpperCase()}`);

  const missAt = main.events.length;
  const miss = await rawQuery(main.port, 'nope-zz9.example.org\r\n');
  assert.match(miss.data, /^No match for "nope-zz9\.example\.org"\.\r\n$/);
  const missEv = lastEvent(main.events.slice(missAt));
  assert.equal(missEv.kind, 'domain');
  assert.equal(missEv.found, false);
  assert.equal(missEv.matched, false);
});

test('IP netblock for the seeded DNS /16; other addresses do not match', async () => {
  // Same derivation the DNS listener uses for its A records.
  const netOctet = 16 + (main.world.int(208, 'dns-ip-net', BASE) % 208);
  const ip = `10.${netOctet}.20.30`;
  const at = main.events.length;
  const got = await rawQuery(main.port, `${ip}\r\n`);
  const lines = linesOf(got.data);
  assert.equal(field(lines, 'NetRange'), `10.${netOctet}.0.0 - 10.${netOctet}.255.255`);
  assert.equal(field(lines, 'CIDR'), `10.${netOctet}.0.0/16`);
  assert.match(field(lines, 'NetName'), /^[A-Z0-9-]+$/);
  assert.equal(field(lines, 'Organization'), main.cfg.company);
  assert.equal(field(lines, 'Abuse Contact'), `abuse@${BASE}`);
  assert.match(field(lines, 'Tech Contact'), /\([A-Z0-9-]+\)$/);
  const ev = lastEvent(main.events.slice(at));
  assert.equal(ev.kind, 'ip');
  assert.equal(ev.found, true);

  const again = await rawQuery(main.port, `${ip}\r\n`);
  assert.equal(again.data, got.data, 'netblock record is deterministic');

  const v6At = main.events.length;
  const v6 = await rawQuery(main.port, 'fd00::1\r\n');
  assert.equal(field(linesOf(v6.data), 'CIDR'), 'fd00::/16');
  assert.equal(lastEvent(main.events.slice(v6At)).kind, 'ip');

  const otherAt = main.events.length;
  const other = await rawQuery(main.port, '8.8.8.8\r\n');
  assert.match(other.data, /^No match for "8\.8\.8\.8"\.\r\n$/);
  const otherEv = lastEvent(main.events.slice(otherAt));
  assert.equal(otherEv.kind, 'ip');
  assert.equal(otherEv.found, false);

  const wrongNet = await rawQuery(main.port, `10.${(netOctet + 1) % 256}.1.1\r\n`);
  assert.match(wrongNet.data, /^No match for "10\./, 'a neighbouring /16 is not ours');
});

test('person handles: login, upper-case handle and e-mail all find the same person', async () => {
  const person = main.world.person(7);
  const byLogin = await rawQuery(main.port, `${person.login}\r\n`);
  const lines = linesOf(byLogin.data);
  assert.equal(field(lines, 'person'), person.name);
  assert.equal(field(lines, 'e-mail'), person.email);
  assert.equal(field(lines, 'nic-hdl'), person.login.toUpperCase());
  assert.ok(lines.some((l) => l.startsWith('address:')), 'address lines present');
  assert.ok(lines.some((l) => l.startsWith('phone:')), 'phone line present');

  const at = main.events.length;
  const byHandle = await rawQuery(main.port, `${person.login.toUpperCase()}\r\n`);
  assert.equal(byHandle.data, byLogin.data, 'handle lookup is case-insensitive and stable');
  const ev = lastEvent(main.events.slice(at));
  assert.equal(ev.kind, 'person');
  assert.equal(ev.found, true);

  const byEmail = await rawQuery(main.port, `${person.email}\r\n`);
  assert.equal(byEmail.data, byLogin.data, 'e-mail lookup finds the same person');

  const byName = await rawQuery(main.port, `${person.name}\r\n`);
  assert.equal(byName.data, byLogin.data, 'bare full-name lookup finds the same person');

  const missAt = main.events.length;
  assert.notEqual(main.world.person(98765).login, 'nosuchperson98765', 'precondition: the miss login really is unknown');
  const miss = await rawQuery(main.port, 'nosuchperson98765\r\n');
  assert.match(miss.data, /^No match for "nosuchperson98765"\.\r\n$/);
  const missEv = lastEvent(main.events.slice(missAt));
  assert.equal(missEv.kind, 'person');
  assert.equal(missEv.found, false);
});

test('not-found wording for foreign domains, garbage and the empty query', async () => {
  const foreign = await rawQuery(main.port, 'other.example.org\r\n');
  assert.match(foreign.data, /^No match for "other\.example\.org"\.\r\n$/);

  const empty = await rawQuery(main.port, '\r\n');
  assert.match(empty.data, /^No match for ""\.\r\n$/);
  const emptyEv = lastEvent(main.events, (e) => e.query === '');
  assert.ok(emptyEv);
  assert.equal(emptyEv.found, false);
  assert.equal(emptyEv.outcome, 'malformed');
});

test('query length cap: overlong lines are truncated to 256 bytes and still answered once', async () => {
  const at = main.events.length;
  const long = 'a'.repeat(400);
  const got = await rawQuery(main.port, `${long}\r\n`);
  assert.match(got.data, new RegExp(`^No match for "${'a'.repeat(256)}"\\.`));
  const ev = lastEvent(main.events.slice(at));
  assert.ok(ev && ev.query.length <= 256, `event query capped at ${ev?.query.length}`);
  assert.equal(ev.truncated, true);

  // No newline at all: the cap must trip on its own and close the socket.
  const at2 = main.events.length;
  const noNewline = await rawQuery(main.port, 'b'.repeat(300));
  assert.match(noNewline.data, /^No match for "b{256}"/);
  assert.equal(lastEvent(main.events.slice(at2)).truncated, true);
});

test('half-close without a newline still gets an answer', async () => {
  const got = await rawQuery(main.port, BASE, { endSocket: true });
  assert.match(got.data, /^Domain Name: EXAMPLE\.TEST\r\n/);
});

test('control characters in the query are sanitized in the event', async () => {
  const at = main.events.length;
  const got = await rawQuery(main.port, 'exa\x01mple.test\r\n');
  assert.match(got.data, /^No match for "/);
  const ev = lastEvent(main.events.slice(at));
  assert.ok(ev);
  assert.ok(!/[\u0000-\u001f\u007f]/.test(ev.query), 'no raw control bytes in the logged query');
});

test('per-IP rate limit: burst answers, then connections are refused and logged', async (t) => {
  const limited = makeCtx({ cfgOverride: { rate: 0, burst: 2 } });
  const close = await whois.start(limited.ctx);
  t.after(async () => { await close(); });
  assert.ok(close.port > 0);

  const one = await rawQuery(close.port, `${BASE}\r\n`);
  const two = await rawQuery(close.port, `${BASE}\r\n`);
  assert.match(one.data, /^Domain Name:/);
  assert.match(two.data, /^Domain Name:/);
  const three = await rawQuery(close.port, `${BASE}\r\n`);
  assert.equal(three.data, '', 'over-burst connection gets no answer');
  const ev = lastEvent(limited.events, (e) => e.outcome === 'refused');
  assert.ok(ev, 'rate-limit refusal is logged');
  assert.equal(ev.dropReason, 'rate-limit');
  assert.equal(ev.status, 429);
  assert.equal(ev.found, false);
});

test('tarpit: delay scales with cfg.delayMs and is routed through ctx.tarpit.after', async (t) => {
  const calls = [];
  const m = makeCtx({
    cfgOverride: { delayMs: 25 },
    ctxOverride: {
      tarpit: {
        after: (ms, fn) => { calls.push(ms); return new Promise((r) => setTimeout(() => { fn(); r(); }, ms)); },
      },
    },
  });
  const close = await whois.start(m.ctx);
  t.after(async () => { await close(); });

  const started = Date.now();
  const got = await rawQuery(close.port, `${BASE}\r\n`);
  const elapsed = Date.now() - started;
  assert.match(got.data, /^Domain Name:/);
  assert.equal(calls.length, 1, 'one tarpit wait per query');
  assert.ok(calls[0] > 20 && calls[0] <= 5000, `bounded scaled wait: ${calls[0]}ms`);
  assert.ok(elapsed >= calls[0] - 30 && elapsed < 4000, `response waited ~${calls[0]}ms (elapsed ${elapsed}ms)`);
});

test('tarpit: without a tarpit hook, cfg.delayMs alone delays the first byte', async (t) => {
  const m = makeCtx({ cfgOverride: { delayMs: 120 } });
  const close = await whois.start(m.ctx);
  t.after(async () => { await close(); });

  const started = Date.now();
  let firstByteAt = null;
  await new Promise((resolveWait, rejectWait) => {
    const sock = connect(close.port, '127.0.0.1');
    const timer = setTimeout(() => { sock.destroy(); rejectWait(new Error('timeout')); }, 6000);
    sock.once('data', () => { firstByteAt = Date.now(); });
    sock.once('close', () => { clearTimeout(timer); resolveWait(); });
    sock.on('error', () => {});
    sock.once('connect', () => sock.write(`${BASE}\r\n`));
  });
  assert.ok(firstByteAt, 'a response arrived');
  const waited = firstByteAt - started;
  assert.ok(waited >= 150 && waited < 4000, `first byte after a tarpit wait (got ${waited}ms)`);
});

test('a minimal fake ctx (stub world, cfg.net port) still serves records', async (t) => {
  const seed = makeSeed(SECRET);
  const events = [];
  const close = await whois.start({
    cfg: { domain: 'example.org', host: '127.0.0.1', epoch: '2026-12-20', delayMs: 0, net: { ports: { whois: 0 } } },
    world: { base: 'example.org', hex: seed.hex, int: seed.int, pick: seed.pick, chance: seed.chance },
    emit: (ev) => events.push(ev),
  });
  t.after(async () => { await close(); });
  assert.ok(close.port > 0, 'cfg.net.ports.whois=0 binds ephemeral');

  const got = await rawQuery(close.port, 'example.org\r\n');
  assert.match(got.data, /^Domain Name: EXAMPLE\.ORG\r\n/);
  assert.match(got.data, /Abuse Contact: abuse@example\.org\r\n/);
  assert.ok(events.some((e) => e.kind === 'domain' && e.found === true));

  const miss = await rawQuery(close.port, 'elsewhere.example.net\r\n');
  assert.match(miss.data, /^No match for "elsewhere\.example\.net"\./);
});

test('closeFn is idempotent, drains, and refuses new connections afterwards', async () => {
  const m = makeCtx();
  const close = await whois.start(m.ctx);
  const port = close.port;
  const got = await rawQuery(port, `${BASE}\r\n`);
  assert.match(got.data, /^Domain Name:/);
  await close.drain();
  await close();
  await close();
  const refused = await new Promise((resolveRefused) => {
    const sock = connect(port, '127.0.0.1');
    sock.once('connect', () => { sock.destroy(); resolveRefused(false); });
    sock.once('error', () => resolveRefused(true));
  });
  assert.equal(refused, true);
});
