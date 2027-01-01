// Shared content store (TRAP_CONTENTSTORE): unit guarantees for the store
// itself. Flag-on listener cases live in smb/ftp/gopher.test.js and compare
// wire bytes against store.render computed from the same world/sid.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeContentStore } from '../src/contentstore.js';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { startApp } from '../src/app.js';

const SECRET_A = 'contentstore-secret-a-contentstore-a';
const SECRET_B = 'contentstore-secret-b-contentstore-b';
const cfg = loadConfig({ TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_EPOCH: '2026-12-20' });
const worldFor = (secret) => makeWorld(makeSeed(secret), cfg);
const tokenOf = (text) => /Access token: (\S+)/.exec(text)?.[1] ?? null;

test('docs() is a stable 6-9 document catalogue of lowercase-hyphen slugs', () => {
  const a = makeContentStore(worldFor(SECRET_A), { cfg });
  const b = makeContentStore(worldFor(SECRET_A), { cfg });
  assert.deepEqual(a.docs(), b.docs(), 'same secret, same catalogue');
  assert.ok(a.docs().length >= 6 && a.docs().length <= 9, `catalogue size ${a.docs().length}`);
  for (const d of a.docs()) {
    assert.match(d.slug, /^[a-z0-9]+(-[a-z0-9]+)*$/, d.slug);
    assert.ok(d.title && d.kind, d.slug);
    assert.equal(a.hasDoc(d.slug), true);
    assert.equal(a.titleOf(d.slug), d.title);
  }
  assert.equal(a.hasDoc('no-such-doc'), false);
  assert.equal(a.titleOf('no-such-doc'), null);
  // Callers cannot mutate the catalogue through a returned list.
  const leaked = a.docs();
  leaked[0].slug = 'mutated';
  assert.notEqual(a.docs()[0].slug, 'mutated');
});

test('render is byte-identical for same (world, slug, sid), sid-sensitive on token docs', () => {
  const secret = worldFor(SECRET_A);
  const a = makeContentStore(secret, { cfg });
  const b = makeContentStore(worldFor(SECRET_A), { cfg });
  for (const d of a.docs()) {
    assert.equal(a.render(d.slug, 'abcd1234'), b.render(d.slug, 'abcd1234'), `${d.slug} across worlds`);
    assert.equal(a.render(d.slug, 'abcd1234'), a.render(d.slug, 'abcd1234'), `${d.slug} repeat`);
    assert.ok(a.render(d.slug, 'abcd1234').startsWith(`${d.title}\n`), `${d.slug} title line`);
    assert.ok(a.render(d.slug, 'abcd1234').endsWith('\n'), `${d.slug} trailing newline`);
  }
  const tokenDoc = a.docs().find((d) => d.kind === 'token') ?? a.docs().find((d) => d.slug === 'wg-access');
  assert.ok(tokenDoc, 'catalogue carries a token doc');
  const tA = a.render(tokenDoc.slug, 'abcd1234');
  const tB = a.render(tokenDoc.slug, 'ef567890');
  assert.notEqual(tA, tB, 'token line is per-session');
  assert.notEqual(tokenOf(tA), tokenOf(tB));
  assert.ok(tokenOf(tA), 'token doc carries an access token');
  // The minted token resolves back to the session sid under its child label.
  const label = secret.child('www', 'contentstore', tokenDoc.slug);
  assert.equal(secret.checkCred(label, tokenOf(tA)), 'abcd1234');

  const plainDoc = a.docs().find((d) => !tokenOf(a.render(d.slug, 'abcd1234')));
  assert.ok(plainDoc, 'catalogue carries a non-token doc');
  assert.equal(a.render(plainDoc.slug, 'abcd1234'), a.render(plainDoc.slug, 'ef567890'),
    'non-token docs do not depend on the sid');
});

test('a different secret changes the token lines (and persons/dates)', () => {
  const a = makeContentStore(worldFor(SECRET_A), { cfg });
  const b = makeContentStore(worldFor(SECRET_B), { cfg });
  const tokenDoc = a.docs().find((d) => d.kind === 'token');
  assert.ok(tokenDoc);
  assert.notEqual(tokenOf(a.render(tokenDoc.slug, 'abcd1234')), tokenOf(b.render(tokenDoc.slug, 'abcd1234')));
});

test('docForPath is deterministic and namespaced', () => {
  const a = makeContentStore(worldFor(SECRET_A), { cfg });
  const b = makeContentStore(worldFor(SECRET_A), { cfg });
  const cases = [
    ['ftp', '/docs/backup-token.txt'],
    ['gopher', 'docs/honeytoken.txt'],
    ['Files', 'README.txt'],
    ['Files', 'Archive\\notes.txt'],
    ['backup', 'wg0.conf'],
    ['ftp', '/docs/about.txt'],
  ];
  for (const [share, path] of cases) {
    const slug = a.docForPath(share, path);
    assert.ok(a.hasDoc(slug), `${share}/${path} -> ${slug}`);
    assert.equal(a.docForPath(share, path), slug, 'repeat is stable');
    assert.equal(b.docForPath(share, path), slug, 'same secret, same slug');
  }
  // Keyword paths name the obvious document on every surface.
  assert.equal(a.docForPath('ftp', '/docs/backup-token.txt'), 'backup-instructions');
  assert.equal(a.docForPath('gopher', 'docs/honeytoken.txt'), 'backup-instructions');
  assert.equal(a.docForPath('ftp', '/docs/contacts.txt'), 'contacts');
});

test('factory is tolerant: ctx-shaped, seed-only and empty worlds, no caller mutation', () => {
  const w = worldFor(SECRET_A);
  const viaCtx = makeContentStore({ world: w, cfg }, {});
  assert.equal(viaCtx.render('contacts', 'abcd1234'), makeContentStore(w, { cfg }).render('contacts', 'abcd1234'));

  const seedOnly = { seed: makeSeed(SECRET_A) };
  const keysBefore = Object.keys(seedOnly);
  const viaSeed = makeContentStore(seedOnly);
  assert.deepEqual(Object.keys(seedOnly), keysBefore, 'caller world is not mutated');
  assert.match(viaSeed.render('contacts', 'abcd1234'), /^Contacts\n/);
  assert.ok(tokenOf(viaSeed.render('backup-instructions', 'abcd1234')), 'seed-only world still mints tokens');

  const bare = { seed: makeSeed(SECRET_A) };
  makeContentStore(bare, { cfg: { domain: 'example.test' } });
  assert.deepEqual(Object.keys(bare), ['seed']);

  const empty = makeContentStore({});
  assert.match(empty.render('contacts', 'abcd1234'), /^Contacts\n/);
  assert.ok(tokenOf(empty.render('backup-instructions', 'abcd1234')));
});

test('TRAP_CONTENTSTORE is a strict switch, off by default', () => {
  assert.equal(loadConfig({}).contentStore, false);
  assert.equal(loadConfig({ TRAP_CONTENTSTORE: '1' }).contentStore, true);
  assert.equal(loadConfig({ TRAP_CONTENTSTORE: '0' }).contentStore, false);
  assert.throws(() => loadConfig({ TRAP_CONTENTSTORE: 'yes' }), /TRAP_CONTENTSTORE must be 1/);
});

test('HTTP serves store docs only when TRAP_CONTENTSTORE=1 (byte-identical to the store)', async (t) => {
  const secret = 'contentstore-http-secret-0123456789';
  const cfgOn = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_CONTENTSTORE: '1',
  });
  const app = await startApp(cfgOn, secret, { persist: false });
  t.after(() => app.close());
  const sid = app.world.hex(8, 'sid', '127.0.0.1');
  const expected = makeContentStore(app.world, { cfg: cfgOn }).render('backup-instructions', sid);
  let body = null;
  for (let attempt = 0; attempt < 8 && body === null; attempt++) {
    const res = await fetch(`http://127.0.0.1:${app.port}/docs/backup-instructions.txt`);
    if (res.status === 200) body = await res.text();
  }
  assert.equal(body, expected);

  const cfgOff = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0',
  });
  const appOff = await startApp(cfgOff, secret, { persist: false });
  t.after(() => appOff.close());
  const resOff = await fetch(`http://127.0.0.1:${appOff.port}/docs/backup-instructions.txt`);
  assert.notEqual(await resOff.text(), expected);
});

test('HTTP doc downloads fail intermittently (503) on deterministic attempts, then succeed whole', async (t) => {
  const secret = 'flaky-http-seed-2'; // attempts 1-2 roll <30 (503), attempt 3 succeeds
  const cfgOn = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_CONTENTSTORE: '1',
  });
  const app = await startApp(cfgOn, secret, { persist: false });
  t.after(() => app.close());
  const sid = app.world.hex(8, 'sid', '127.0.0.1');
  const expected = makeContentStore(app.world, { cfg: cfgOn }).render('backup-instructions', sid);
  let saw503 = false;
  let saw200 = false;
  for (let attempt = 1; attempt <= 8; attempt++) {
    const expect503 = app.world.int(100, 'http-flaky', 'backup-instructions', attempt) % 100 < 30;
    const res = await fetch(`http://127.0.0.1:${app.port}/docs/backup-instructions.txt`);
    if (expect503) {
      assert.equal(res.status, 503, `attempt ${attempt}`);
      saw503 = true;
    } else {
      assert.equal(res.status, 200, `attempt ${attempt}`);
      assert.equal(await res.text(), expected);
      saw200 = true;
    }
  }
  assert.ok(saw200, 'eventually succeeds whole');
  assert.ok(saw503, 'at least one intermittent failure in 8 attempts for this seed');
});
