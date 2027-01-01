import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import gopher from '../src/net/gopher.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeCensor } from '../src/capture.js';
import { makeContentStore } from '../src/contentstore.js';

const SECRET = 'gopher-test-secret-gopher-test-secret';
const DOMAIN = 'example.test';
const HTTP_PORT = '18088';

// Fake ctx harness (no app boot): real config/world/seed, events captured.
async function makeHarness(t, cfgEnv = {}, ctxExtra = {}) {
  const cfg = loadConfig({
    TRAP_DOMAIN: DOMAIN,
    TRAP_COMPANY: 'Example Freight',
    TRAP_PORT: HTTP_PORT,
    TRAP_DELAY_MS: '0',
    TRAP_RATE: '10000',
    TRAP_BURST: '100000',
    TRAP_HOST: '127.0.0.1',
    ...cfgEnv,
  });
  const seed = makeSeed(SECRET);
  const world = makeWorld(seed, cfg);
  const events = [];
  const ctx = {
    cfg, world, seed, censor: makeCensor(world),
    emit: (ev) => events.push(ev),
    port: 0, host: '127.0.0.1',
    ...ctxExtra,
  };
  const close = await gopher.start(ctx);
  t.after(async () => { await close(); });
  return { cfg, seed, world, events, close, port: close.port };
}

// Raw client: send one request (already terminated, or terminated here),
// collect until the server closes, which it must after one response.
function request(port, wire, { timeout = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = connect({ port, host: '127.0.0.1' });
    const chunks = [];
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`timeout waiting for gopher close; got ${JSON.stringify(Buffer.concat(chunks).toString('utf8').slice(0, 300))}`));
    }, timeout);
    sock.on('connect', () => sock.write(wire));
    sock.on('data', (d) => chunks.push(d));
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
    sock.once('close', () => {
      clearTimeout(timer);
      const text = Buffer.concat(chunks).toString('utf8');
      resolve({ text, lines: text.length ? text.replace(/\r\n$/, '').split('\r\n') : [], sock });
    });
  });
}
const CRLF = (line) => `${line}\r\n`;
const lastEvent = (events, pred = () => true) => [...events].reverse().find(pred);
function parseMenu(lines) {
  assert.equal(lines.at(-1), '.', 'directory menu ends with a lone . line');
  return lines.slice(0, -1).map((l) => {
    const parts = l.split('\t');
    assert.equal(parts.length, 4, `menu line has 4 tab fields: ${JSON.stringify(l)}`);
    return { type: parts[0].charAt(0), display: parts[0].slice(1), selector: parts[1], host: parts[2], port: parts[3] };
  });
}

test('descriptor shape and ephemeral bind', async (t) => {
  const h = await makeHarness(t);
  assert.equal(gopher.name, 'gopher');
  assert.equal(gopher.defaultPort, 70);
  assert.equal(gopher.transport, 'tcp');
  assert.equal(typeof gopher.start, 'function');
  assert.equal(typeof h.close, 'function');
  assert.ok(Number.isInteger(h.port) && h.port > 0, '.port attached to closeFn');
});

test('empty selector serves the root menu pointing at the maze HTTP port', async (t) => {
  const h = await makeHarness(t);
  const res = await request(h.port, CRLF(''));
  const items = parseMenu(res.lines);
  for (const it of items) {
    assert.equal(it.host, DOMAIN, 'fake host is the company domain');
    assert.equal(it.port, HTTP_PORT, 'port is the maze HTTP port from cfg');
  }
  const bySelector = new Map(items.filter((i) => i.type !== 'i').map((i) => [i.selector, i]));
  assert.equal(bySelector.get('sites')?.type, '1');
  assert.equal(bySelector.get('docs')?.type, '1');
  assert.equal(bySelector.get('hosts')?.type, '1');
  assert.equal(bySelector.get('search')?.type, '7');
  assert.equal(bySelector.get('about.txt')?.type, '0');
  assert.equal(bySelector.get('contacts.txt')?.type, '0');

  const ev = lastEvent(h.events, (e) => e.proto === 'gopher');
  assert.ok(ev && ev.selector === '' && ev.itemType === '1' && ev.found === true, JSON.stringify(ev));
  assert.equal(ev.searchQuery, '');
  assert.match(ev.sid, /^[0-9a-f]{8}$/);
  assert.equal(ev.status, 200);
});

test('directory menus nest deterministically: sites -> site -> hosts -> host -> file', async (t) => {
  const h = await makeHarness(t);
  const root1 = await request(h.port, CRLF(''));
  const root2 = await request(h.port, CRLF(''));
  assert.equal(root2.text, root1.text, 'same secret, same bytes on repeat');

  const sites = parseMenu((await request(h.port, CRLF('sites'))).lines);
  const siteItems = sites.filter((i) => i.type === '1');
  assert.ok(siteItems.length >= 3, 'several company sites from the world');
  for (const it of siteItems) assert.match(it.selector, /^sites\/[a-z0-9-]+$/);

  const siteSel = siteItems[0].selector;
  const siteMenu = parseMenu((await request(h.port, CRLF(siteSel))).lines);
  const aboutItem = siteMenu.find((i) => i.type === '0');
  const hostsItem = siteMenu.find((i) => i.type === '1' && i.selector.endsWith('/hosts'));
  assert.ok(aboutItem && hostsItem, JSON.stringify(siteMenu));

  const hostsMenu = parseMenu((await request(h.port, CRLF(hostsItem.selector))).lines);
  const hostItems = hostsMenu.filter((i) => i.type === '1' && i.selector.includes('/hosts/'));
  assert.ok(hostItems.length >= 1, 'site hosts listed');
  for (const it of hostsMenu) assert.equal(it.host, DOMAIN);

  const hostMenu = parseMenu((await request(h.port, CRLF(hostItems[0].selector))).lines);
  const hostAbout = hostMenu.find((i) => i.type === '0');
  assert.ok(hostAbout, 'host detail menu offers its about file');

  const file = await request(h.port, CRLF(hostAbout.selector));
  assert.match(file.text, /Host: /);
  assert.ok(!file.lines.includes('.'), 'text files carry no menu terminator');
  const ev = lastEvent(h.events, (e) => e.selector === hostAbout.selector);
  assert.equal(ev.itemType, '0');
  assert.equal(ev.found, true);
});

test('docs directory and deterministic bait text files', async (t) => {
  const h = await makeHarness(t);
  const docs = parseMenu((await request(h.port, CRLF('docs'))).lines);
  const files = docs.filter((i) => i.type === '0').map((i) => i.selector);
  assert.ok(files.includes('docs/index.txt'));
  assert.ok(files.includes('docs/honeytoken.txt'));

  const honey1 = await request(h.port, CRLF('docs/honeytoken.txt'));
  const honey2 = await request(h.port, CRLF('docs/honeytoken.txt'));
  assert.equal(honey2.text, honey1.text, 'file content repeats exactly');
  assert.match(honey1.text, /INTERNAL MEMO/);
  assert.match(honey1.text, /Example Freight/);
  assert.match(honey1.text, /Reference code [0-9A-F]{16}/);

  const about = await request(h.port, CRLF('about.txt'));
  assert.match(about.text, /About Example Freight/);
  assert.match(about.text, new RegExp(`${DOMAIN.replace(/\./g, '\\.')}`));
  const ev = lastEvent(h.events, (e) => e.selector === 'about.txt');
  assert.equal(ev.itemType, '0');
});

test('search (selector TAB terms, RFC 1436) returns a stub menu and logs the terms', async (t) => {
  const h = await makeHarness(t);
  const res = await request(h.port, CRLF('search\tfreight rates'));
  const items = parseMenu(res.lines);
  assert.ok(items.some((i) => i.type === 'i' && i.display.includes('freight rates')), JSON.stringify(items));
  assert.ok(items.some((i) => i.selector === 'docs'));
  assert.ok(items.some((i) => i.selector === 'sites'));
  let ev = lastEvent(h.events, (e) => e.searchQuery === 'freight rates');
  assert.ok(ev && ev.selector === 'search' && ev.itemType === '7' && ev.found === true, JSON.stringify(ev));

  // Empty selector with a tabbed query is the other RFC search spelling.
  const res2 = await request(h.port, CRLF('\tother terms'));
  parseMenu(res2.lines);
  ev = lastEvent(h.events, (e) => e.searchQuery === 'other terms');
  assert.ok(ev && ev.itemType === '7', JSON.stringify(ev));
});

test('unknown selector and traversal get a single type-3 error line', async (t) => {
  const h = await makeHarness(t);
  for (const sel of ['no-such-thing', '../about.txt', 'sites/nope/about.txt']) {
    const res = await request(h.port, CRLF(sel));
    assert.equal(res.lines.length, 1, sel);
    const parts = res.lines[0].split('\t');
    assert.equal(parts.length, 4, 'error line keeps the 4-field shape');
    assert.match(parts[0], /^3/);
    assert.equal(parts[2], DOMAIN);
    assert.equal(parts[3], HTTP_PORT);
    const ev = lastEvent(h.events, (e) => e.selector === sel.replace(/^\.\.\//, '../'));
    assert.ok(ev && ev.itemType === '3' && ev.found === false, JSON.stringify(ev));
  }
});

test('type-prefixed selectors and legacy selector/host/port fields are answered locally', async (t) => {
  const h = await makeHarness(t);
  const sites = parseMenu((await request(h.port, CRLF('/1/sites'))).lines);
  assert.ok(sites.some((i) => i.type === '1'));

  const legacy = parseMenu((await request(h.port, CRLF(`sites\t${DOMAIN}\t70`))).lines);
  assert.ok(legacy.some((i) => i.type === '1'));
  const ev = lastEvent(h.events, (e) => e.selector === 'sites' && e.hostArg === DOMAIN);
  assert.ok(ev && ev.portArg === '70', JSON.stringify(ev));

  const file = await request(h.port, CRLF('/0/about.txt'));
  assert.match(file.text, /About Example Freight/);
});

test('oversized selector and line are capped with a type-3 error', async (t) => {
  const h = await makeHarness(t);
  const longSelector = await request(h.port, CRLF('x'.repeat(300)));
  assert.match(longSelector.lines[0], /^3/);
  let ev = lastEvent(h.events, (e) => e.outcome === 'too-big');
  assert.ok(ev && ev.itemType === '3', JSON.stringify(ev));

  const longLine = await request(h.port, CRLF('y'.repeat(2000)));
  assert.match(longLine.lines[0], /^3.*too long/i);
  ev = lastEvent(h.events, (e) => e.outcome === 'too-big' && e.itemType === '3');
  assert.ok(ev, JSON.stringify(ev));
});

test('one response then close: pipelined extra requests are ignored', async (t) => {
  const h = await makeHarness(t);
  const res = await request(h.port, `${CRLF('about.txt')}${CRLF('contacts.txt')}`);
  assert.match(res.text, /About Example Freight/);
  assert.ok(!res.text.includes('General archive questions'), 'second pipelined request not answered');
  assert.equal((res.text.match(/About Example Freight/g) || []).length, 1);
});

test('a bare connect-and-close is harmless, and an EOF-terminated selector is served', async (t) => {
  const h = await makeHarness(t);
  await new Promise((resolve) => {
    const s = connect({ port: h.port, host: '127.0.0.1' });
    s.once('connect', () => s.end());
    s.once('close', resolve);
    s.on('error', resolve);
  });
  const res = await request(h.port, CRLF(''));
  parseMenu(res.lines); // server still healthy

  // Selector terminated by half-close instead of CRLF.
  const half = await new Promise((resolve, reject) => {
    const sock = connect({ port: h.port, host: '127.0.0.1' });
    const chunks = [];
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('timeout on half-close request')); }, 5000);
    sock.on('connect', () => { sock.write('about.txt'); sock.end(); });
    sock.on('data', (d) => chunks.push(d));
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
    sock.once('close', () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString('utf8')); });
  });
  assert.match(half, /About Example Freight/);
});

test('tarpit delay scales with cfg.delayMs', async (t) => {
  const h = await makeHarness(t, { TRAP_DELAY_MS: '50' });
  const started = Date.now();
  const res = await request(h.port, CRLF(''));
  const elapsed = Date.now() - started;
  parseMenu(res.lines);
  assert.ok(elapsed >= 40, `expected a scaled tarpit delay, got ${elapsed}ms`);
  assert.ok(elapsed < 4000, `delay stays bounded, got ${elapsed}ms`);
});

test('HTTP port falls back to 8088 when cfg does not resolve one', async (t) => {
  const h = await makeHarness(t, { TRAP_PORT: '0' });
  const res = await request(h.port, CRLF(''));
  const items = parseMenu(res.lines);
  for (const it of items) assert.equal(it.port, '8088');
});

test('minimal fake ctx (plain cfg, no world/seed) still serves the root menu', async (t) => {
  const events = [];
  const close = await gopher.start({
    cfg: { domain: 'fallback.example', company: 'Stub Co', delayMs: 0 },
    emit: (ev) => events.push(ev),
    port: 0, host: '127.0.0.1',
  });
  t.after(async () => { await close(); });
  assert.ok(close.port > 0);
  const res = await request(close.port, CRLF('/1/'));
  const items = parseMenu(res.lines);
  for (const it of items) {
    assert.equal(it.host, 'fallback.example');
    assert.equal(it.port, '8088');
  }
  assert.ok(items.some((i) => i.display.includes('Stub Co')));
  assert.ok(events.some((e) => e.proto === 'gopher' && e.itemType === '1'));
});

test('TRAP_CONTENTSTORE=1: docs files render from the store for this sid', async (t) => {
  const h = await makeHarness(t, { TRAP_CONTENTSTORE: '1' });
  const store = makeContentStore(h.world, { cfg: h.cfg });
  // Mirror Gopher sid derivation: world/seed hex(8, 'sid', clientKeyOf(ip)).
  const sid = h.world.hex(8, 'sid', '127.0.0.1');
  const slug = store.docForPath('gopher', 'docs/honeytoken.txt');
  assert.equal(slug, 'backup-instructions');

  const docs = parseMenu((await request(h.port, CRLF('docs'))).lines);
  const honeyItem = docs.find((i) => i.selector === 'docs/honeytoken.txt');
  assert.ok(honeyItem, 'legacy honeytoken selector stays in the menu');
  assert.equal(honeyItem.display, store.titleOf(slug), 'menu title comes from the store');

  const expectedWire = store.render(slug, sid).replace(/\n/g, '\r\n');
  const res = await request(h.port, CRLF('docs/honeytoken.txt'));
  assert.equal(res.text, expectedWire, 'legacy selector serves the store rendering');
  const bySlug = await request(h.port, CRLF(`docs/${slug}.txt`));
  assert.equal(bySlug.text, expectedWire, 'docs/<slug>.txt serves the same document');
  const ev = lastEvent(h.events, (e) => e.selector === 'docs/honeytoken.txt');
  assert.equal(ev.sid, sid);
});
