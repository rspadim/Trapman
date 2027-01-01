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
  // corpus:null pins the built-in catalogue this size/title contract is about;
  // the default (promoted corpus) catalogue is covered by the corpus tests below.
  const a = makeContentStore(worldFor(SECRET_A), { cfg, corpus: null });
  const b = makeContentStore(worldFor(SECRET_A), { cfg, corpus: null });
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
    // First line is the filled title: no raw {{slot}} may leak (listing
    // titles fill with sid '', renders with the session sid, so slot values
    // can differ between the two — the text around them cannot).
    const firstLine = a.render(d.slug, 'abcd1234').split('\n')[0];
    assert.ok(!firstLine.includes('{{') && !firstLine.includes('}}'), `${d.slug} title line has no raw slot`);
    assert.ok(!d.title.includes('{{'), `${d.slug} catalogue title has no raw slot`);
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

// ---- LLM world corpus slot-in (phase 4) ------------------------------------

const BUILTIN_SLUGS = ['handover-notes', 'backup-instructions', 'exports-guide', 'contacts', 'wg-access', 'roster-notes', 'finance-memo', 'archive-index'];
const BUILTIN_TITLES = ['Handover notes', 'Backup instructions', 'Exports guide', 'Contacts', 'WireGuard access', 'Roster notes', 'Finance memo', 'Archive index'];
const EXPLICIT_CORPUS = {
  letters: [{
    id: 'quarterly-handover-letter',
    subject: 'Quarterly handover letter',
    from: 'ops@example.test',
    body: 'lead={{lead_name}} login={{login}} team={{team}} email={{contact_email}} host={{host}} date={{date}} year={{year}} word={{word}} batch={{batch_id}} mystery={{mystery_slot}} end',
  }],
  baitDocs: [{
    id: 'retired-ledger-note',
    title: 'Retired ledger note',
    kind: 'note',
    body: 'Old note about {{fiscal_year}} and {{unknown_thing}}.',
  }],
};

test('explicit corpus object: docs/hasDoc/titleOf cover letters+baitDocs, slots fill deterministically per sid', () => {
  const w = worldFor(SECRET_A);
  const store = makeContentStore(w, { cfg, corpus: EXPLICIT_CORPUS });
  const again = makeContentStore(worldFor(SECRET_A), { cfg, corpus: EXPLICIT_CORPUS });
  const viaCtx = makeContentStore({ world: w, cfg, corpus: EXPLICIT_CORPUS }, {});

  assert.deepEqual(store.docs().find((d) => d.slug === 'quarterly-handover-letter'),
    { slug: 'quarterly-handover-letter', title: 'Quarterly handover letter', kind: 'letter' });
  assert.deepEqual(store.docs().find((d) => d.slug === 'retired-ledger-note'),
    { slug: 'retired-ledger-note', title: 'Retired ledger note', kind: 'bait' });
  assert.ok(store.hasDoc('quarterly-handover-letter'));
  assert.ok(store.hasDoc('retired-ledger-note'));
  assert.equal(store.titleOf('quarterly-handover-letter'), 'Quarterly handover letter');
  assert.equal(store.titleOf('retired-ledger-note'), 'Retired ledger note');
  assert.ok(store.hasDoc('backup-instructions'), 'built-in catalogue still present');
  assert.deepEqual(viaCtx.docs(), store.docs(), 'ctx-shaped corpus is honoured');

  const r1 = store.render('quarterly-handover-letter', 'abcd1234');
  assert.equal(r1, store.render('quarterly-handover-letter', 'abcd1234'), 'repeat render identical');
  assert.equal(r1, again.render('quarterly-handover-letter', 'abcd1234'), 'same secret+corpus identical');
  assert.ok(r1.startsWith('Quarterly handover letter\nOwner: '), 'title then Owner header');
  assert.match(r1, /\nTeam: .+\nUpdated: \d{4}-\d{2}-\d{2}/);
  assert.ok(!r1.includes('{{') && !r1.includes('}}'), 'no slot markers remain');
  assert.match(r1, /lead=[A-Z][a-z]+ [A-Z][a-z]+ login=/);
  assert.match(r1, /login=[A-Za-z0-9]+ team=/);
  assert.match(r1, /team=(.+?) email=/);
  assert.match(r1, /email=\S+@\S+ host=/);
  assert.match(r1, /host=srv\.example\.test date=/);
  assert.match(r1, /date=\d{4}-\d{2}-\d{2}T/);
  assert.match(r1, /year=(2019|2020|2021|2022|2023|2024|2025|2026) /);
  assert.match(r1, /word=[a-z]+ batch=/);
  assert.match(r1, /batch=[0-9a-f]{8} mystery=/);
  assert.match(r1, /mystery=[0-9a-f]{8} end/, 'unknown slot uses hex fallback');

  const r2 = store.render('quarterly-handover-letter', 'ef567890');
  assert.notEqual(r1, r2, 'sid changes filled slots/token');
  assert.ok(tokenOf(r1) && tokenOf(r2));
  assert.notEqual(tokenOf(r1), tokenOf(r2), 'letter token is per-session');
  const label = w.child('www', 'contentstore', 'quarterly-handover-letter');
  assert.equal(w.checkCred(label, tokenOf(r1)), 'abcd1234', 'letter token resolves to its sid');

  const bait1 = store.render('retired-ledger-note', 'abcd1234');
  const bait2 = store.render('retired-ledger-note', 'ef567890');
  assert.equal(bait1, again.render('retired-ledger-note', 'abcd1234'));
  assert.ok(bait1.startsWith('Retired ledger note\n'));
  assert.ok(!bait1.includes('{{') && !bait1.includes('}}'));
  assert.match(bait1, /Old note about (2019|2020|2021|2022|2023|2024|2025|2026) and [0-9a-f]{8}\./);
  assert.ok(tokenOf(bait1) && tokenOf(bait2));
  assert.notEqual(tokenOf(bait1), tokenOf(bait2), 'bait token is per-session');

  // A letter whose body already carries an access-token line gets no second one.
  const manual = makeContentStore(w, {
    cfg,
    corpus: { letters: [{ id: 'manual-token-letter', subject: 'Manual token letter', body: 'See Access token: manual-one here.' }] },
  });
  const manualText = manual.render('manual-token-letter', 'abcd1234');
  assert.equal((manualText.match(/Access token:/g) || []).length, 1);
  assert.equal(tokenOf(manualText), 'manual-one');
});

test('corpus wins slug collisions with the built-in catalogue', () => {
  const store = makeContentStore(worldFor(SECRET_A), {
    cfg,
    corpus: { letters: [{ id: 'contacts', subject: 'Custom contacts letter', body: 'Custom contacts body {{word}}.' }] },
  });
  assert.equal(store.docs().filter((d) => d.slug === 'contacts').length, 1);
  assert.deepEqual(store.docs().find((d) => d.slug === 'contacts'),
    { slug: 'contacts', title: 'Custom contacts letter', kind: 'letter' });
  const text = store.render('contacts', 'abcd1234');
  assert.ok(text.startsWith('Custom contacts letter\n'));
  assert.ok(text.includes('Custom contacts body'));
  assert.ok(!text.includes('duty contact for this document'), 'built-in contacts body replaced');
});

test('corpus:null pins the built-in catalogue exactly (no promoted-corpus docs)', () => {
  const store = makeContentStore(worldFor(SECRET_A), { cfg, corpus: null });
  assert.deepEqual(store.docs().map((d) => d.slug), BUILTIN_SLUGS);
  assert.equal(store.hasDoc('grant-cycle-handover'), false);
  assert.equal(store.hasDoc('legacy-grant-ledger-note'), false);
  assert.equal(store.titleOf('grant-cycle-handover'), null);
  assert.match(store.render('contacts', 'abcd1234'), /^Contacts\n/);
});

test('default construction loads the promoted src/content/world-corpus.json', () => {
  const w = worldFor(SECRET_A);
  const store = makeContentStore(w, { cfg }); // corpus omitted -> promoted file
  assert.ok(store.docs().length > BUILTIN_SLUGS.length, 'corpus docs extend the catalogue');
  assert.deepEqual(store.docs().find((d) => d.slug === 'grant-cycle-handover'),
    { slug: 'grant-cycle-handover', title: 'Q3 small-grant cycle handover and the old ledger export', kind: 'letter' });
  assert.equal(store.docs().find((d) => d.slug === 'legacy-grant-ledger-note')?.kind, 'bait');
  const onboardingTitle = store.titleOf('volunteer-onboarding-batch');
  assert.match(onboardingTitle, /^Onboarding batch [0-9a-f]+: mentor sign-offs and training notes$/);
  assert.ok(!onboardingTitle.includes('{{'), 'catalogue titles never leak raw slots');

  const letter = store.render('grant-cycle-handover', 'abcd1234');
  assert.equal(letter, store.render('grant-cycle-handover', 'abcd1234'), 'promoted letter deterministic');
  assert.ok(letter.startsWith('Q3 small-grant cycle handover'));
  assert.ok(!letter.includes('{{') && !letter.includes('}}'), 'promoted letter body slots filled');
  assert.ok(tokenOf(letter), 'promoted letter carries a per-session token');

  const onboarding = store.render('volunteer-onboarding-batch', 'abcd1234');
  assert.ok(!onboarding.includes('{{'), 'promoted letter title and body slots filled');
  assert.match(onboarding.split('\n')[0], /^Onboarding batch [0-9a-f]+: mentor sign-offs and training notes$/);

  const bait = store.render('legacy-grant-ledger-note', 'abcd1234');
  assert.ok(bait.startsWith('Legacy grant ledger handover (retired)\n'));
  assert.ok(tokenOf(bait));
  assert.notEqual(tokenOf(bait), tokenOf(store.render('legacy-grant-ledger-note', 'ef567890')));
});

test('malformed corpus falls back to the built-in catalogue without throwing', () => {
  for (const bad of [{ letters: 'nope' }, { letters: 'nope', baitDocs: 42 }, {}, 'nope', 42, []]) {
    let store;
    assert.doesNotThrow(() => { store = makeContentStore(worldFor(SECRET_A), { cfg, corpus: bad }); });
    assert.deepEqual(store.docs().map((d) => d.slug), BUILTIN_SLUGS, `corpus=${JSON.stringify(bad)}`);
    assert.match(store.render('contacts', 'abcd1234'), /^Contacts\n/);
  }
  const mixed = makeContentStore(worldFor(SECRET_A), {
    cfg,
    corpus: {
      letters: [null, 42, { id: 'no-body' }, { id: 'ok-letter', subject: 'OK letter', body: 'Body {{word}} here.' }],
      baitDocs: [{ id: 'ok-bait', body: 'Bait body text.' }],
    },
  });
  assert.equal(mixed.hasDoc('ok-letter'), true);
  assert.equal(mixed.hasDoc('ok-bait'), true);
  assert.equal(mixed.hasDoc('no-body'), false, 'entry without a body is skipped');
  assert.equal(mixed.titleOf('ok-bait'), 'ok-bait', 'missing title falls back to the slug');
  assert.ok(!mixed.render('ok-letter', 'abcd1234').includes('{{'));
});

test('unknown slug keeps the built-in fallback render (with and without corpus)', () => {
  for (const opts of [{ cfg, corpus: EXPLICIT_CORPUS }, { cfg, corpus: null }, { cfg }]) {
    const store = makeContentStore(worldFor(SECRET_A), opts);
    assert.equal(store.hasDoc('no-such-doc-at-all'), false);
    const text = store.render('no-such-doc-at-all', 'abcd1234');
    assert.ok(BUILTIN_TITLES.includes(text.split('\n')[0]), `fallback title: ${text.split('\n')[0]}`);
    assert.ok(text.endsWith('\n'));
  }
});
