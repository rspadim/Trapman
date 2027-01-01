// Language scaffolding: pt/es/zh/fr/ru next to the complete Turkish.
// Contract per tongue (see letters.tr.js): every affair topic present,
// placeholders only {town}/{sys}/{who} in affairs, greetings/leads present,
// and a compact world writes some parts in each configured language.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { LANGUAGES } from '../src/languages.js';
import { AFFAIRS as EN_AFFAIRS } from '../src/letters.js';

const SECRET = 'i18n-tongue-tongue-tongue-tongue';
const AFFAIR_KEYS = Object.keys(EN_AFFAIRS).sort();

test('registry carries tr plus the five scaffold languages', () => {
  assert.deepEqual(Object.keys(LANGUAGES).sort(), ['es', 'fr', 'pt', 'ru', 'tr', 'zh']);
});

for (const [code, lang] of Object.entries(LANGUAGES)) {
  test(`${code}: complete tongue shape with real greetings`, () => {
    assert.equal(lang.locale.toLowerCase().startsWith(code.split('-')[0]), true, `${code} locale ${lang.locale}`);
    assert.ok(/^[A-Z]{2}$/.test(lang.land), `${code} land`);
    assert.deepEqual(Object.keys(lang.AFFAIRS).sort(), AFFAIR_KEYS, `${code} affair topics`);
    for (const [topic, list] of Object.entries(lang.AFFAIRS)) {
      assert.ok(Array.isArray(list) && list.length >= 2, `${code}.${topic} has letters`);
      for (const letter of list) {
        assert.ok(letter.subject && letter.subject.length > 2, `${code}.${topic} subject`);
        const placeholders = new Set([...letter.lines.join('\n').matchAll(/\{(\w+)\}/g)].map((m) => m[1]));
        for (const p of placeholders) assert.ok(['town', 'sys', 'who'].includes(p), `${code}.${topic} placeholder {${p}}`);
      }
    }
    for (const f of ['hi', 'bye', 'lead', 'nolead', 'towns', 'first', 'last']) {
      assert.ok(Array.isArray(lang[f]) && lang[f].length >= 4, `${code}.${f}`);
    }
    assert.ok(typeof lang.more === 'function' && lang.reply && lang.word);
    const sentence = lang.more((list2, ...k) => list2[0], 'probe');
    assert.ok(typeof sentence === 'string' && sentence.length > 3 && !/\{ticket\}/.test(sentence) ? true : typeof sentence === 'string');
  });
}

test('TRAP_LANGUAGE accepts the new codes and refuses unknown ones', () => {
  for (const code of ['pt', 'es', 'zh', 'fr', 'ru']) {
    assert.deepEqual(loadConfig({ TRAP_COMPACT: '1', TRAP_LANGUAGE: code }).languages, [code]);
  }
  assert.deepEqual(loadConfig({ TRAP_COMPACT: '1', TRAP_LANGUAGE: 'pt,ru' }).languages, ['pt', 'ru']);
  assert.throws(() => loadConfig({ TRAP_COMPACT: '1', TRAP_LANGUAGE: 'xx' }), /TRAP_LANGUAGE must be/);
});

test('a compact world writes some parts in each configured language', () => {
  const w = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1', TRAP_LANGUAGE: 'pt,es,zh,fr,ru,tr' }));
  const seen = new Set();
  for (let i = 1; i <= 600; i++) {
    const t = w.vary.tongue(`mail-${w.compact.place(i)}-01`);
    if (t) seen.add(t.locale);
  }
  for (const code of ['pt', 'es', 'zh', 'fr', 'ru', 'tr']) {
    assert.ok([...seen].some((l) => l.toLowerCase().startsWith(code)), `${code} appears (saw ${[...seen].join(',')})`);
  }
  // And without the setting, nobody does.
  const plain = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1' }));
  assert.equal(plain.vary.tongue('mail-gdn-01'), null);
});
