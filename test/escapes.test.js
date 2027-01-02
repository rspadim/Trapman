import { test } from 'node:test';
import assert from 'node:assert/strict';
import { techniquesOf } from '../src/learn.js';
import { tracesOf, unescaped } from '../src/traces.js';

const tried = (o) => techniquesOf({ method: 'POST', path: '/', query: '', body: '', ua: '', ...o });
const hosts = (query) => tracesOf({ raw: [], headers: {}, httpVersion: '1.1', query, body: '', base: 'tarnwick.localhost' }).trace?.hosts;

test('one bad escape does not hide the rest', () => {
  for (const tail of ['', '&d=100%', '&d=%zz', '&d=%ff', '%ff']) {
    assert.deepEqual(tried({ query: `?q=%27%20or%201%3D1${tail}` }), ['SQL injection'], `query ${tail}`);
    assert.deepEqual(tried({ body: `q=%27+or+1%3D1${tail}` }), ['SQL injection'], `body ${tail}`);
    assert.deepEqual(hosts(`?u=http%3A%2F%2Fabc.oast.fun%2Fx${tail}`), ['abc.oast.fun'], `callback ${tail}`);
  }
  // Escaped twice, and letters outside of ASCII.
  assert.deepEqual(hosts('?u=http%253A%252F%252Fabc.oast.fun%252Fx&d=%'), ['abc.oast.fun']);
  assert.deepEqual(tried({ query: '?q=Malm%C3%B6&d=100%' }), []);
});

test('broken escapes take no longer than good ones', () => {
  // The best of several tries, against good escapes on the same machine: the clock of a busy one says little.
  const cost = (part) => Math.min(...Array.from({ length: 7 }, () => { const s = part.repeat(16384), t = process.cpuUsage(); unescaped(s); const { user, system } = process.cpuUsage(t); return (user + system) / 1000; }));
  cost('%41.');
  const good = cost('%41.');
  for (const part of ['%ff.', '%ff+', '%c3.']) { const ms = cost(part); assert.ok(ms < Math.max(4 * good + 25, 100), `${part}: ${ms} ms, good ones ${good} ms`); }
});
