import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeNetStats } from '../src/net/stats.js';
import { createDashboard } from '../src/dashboard.js';

const authOf = (s, proto) => {
  const p = s.snapshot().protocols[proto];
  return { attempts: p.authAttempts, ok: p.authOk };
};

test('events without a proto are ignored', () => {
  const s = makeNetStats({ since: 1000 });
  s.observe(null);
  s.observe('ssh');
  s.observe({ sid: 'aa01' });
  s.observe({ proto: '   ', sid: 'aa01' });
  s.observe({ proto: 22, sid: 'aa01' });
  assert.deepEqual(s.snapshot().protocols, {});
  assert.equal(s.snapshot().since, 1000);
});

test('auth attempts are counted across field-name variants, once per event', () => {
  const s = makeNetStats();
  s.observe({ proto: 'ssh', authOk: true });
  s.observe({ proto: 'ssh', authOk: false });
  s.observe({ proto: 'ssh', method: 'AUTH', result: 'ok' });
  s.observe({ proto: 'ssh', action: 'password', result: 'fail' });
  s.observe({ proto: 'ssh', method: 'AUTH', status: 401 });
  s.observe({ proto: 'ssh', method: 'AUTH', status: 200 });
  s.observe({ proto: 'ssh', credOk: true });
  s.observe({ proto: 'ssh', kind: 'auth', auth: false });
  assert.deepEqual(authOf(s, 'ssh'), { attempts: 8, ok: 4 });
});

test('same protocol on two ports keeps per-port counters separate', () => {
  const s = makeNetStats({ since: 1000 });
  // Public decoy port and internal real-leg port, same protocol name.
  s.observe({ proto: 'mysql', port: 3306, method: 'CONNECT', sid: 'aa01', ts: 1001 });
  s.observe({ proto: 'mysql', port: 3306, method: 'AUTH', authOk: false, sid: 'aa01', ts: 1002 });
  s.observe({ proto: 'mysql', port: 3307, method: 'CONNECT', sid: 'bb02', ts: 1003 });
  s.observe({ proto: 'mysql', port: 3307, method: 'AUTH', authOk: true, sid: 'bb02', ts: 1004 });
  s.observe({ proto: 'mysql', method: 'AUTH', authOk: false, ts: 1005 }); // no port: aggregate only
  const p = s.snapshot().protocols.mysql;
  assert.equal(p.connections, 2);
  assert.equal(p.authAttempts, 3);
  assert.equal(p.authOk, 1);
  assert.deepEqual(Object.keys(p.ports), ['3306', '3307']);
  assert.deepEqual(
    { c: p.ports['3306'].connections, a: p.ports['3306'].authAttempts, ok: p.ports['3306'].authOk },
    { c: 1, a: 1, ok: 0 });
  assert.deepEqual(
    { c: p.ports['3307'].connections, a: p.ports['3307'].authAttempts, ok: p.ports['3307'].authOk },
    { c: 1, a: 1, ok: 1 });
  // Replay keeps the port split (log events carry port through).
  s.observeReplay({ proto: 'mysql', port: 3306, method: 'AUTH', authOk: true, ts: 1006 });
  assert.equal(s.snapshot().protocols.mysql.ports['3306'].authOk, 1);
});

test('non-auth signals do not count as attempts', () => {
  const s = makeNetStats();
  // Shell command after login: credOk says the session is authenticated.
  s.observe({ proto: 'telnet', method: 'CMD', credOk: true, auth: true, cmd: 'ls' });
  // Session summary: numeric authOk/authAttempts are totals, not one try.
  s.observe({ proto: 'redis', method: 'CONNECT', authOk: 3, authAttempts: 3, auth: true });
  // A successful plain connection is not a login.
  s.observe({ proto: 'ldap', method: 'CONNECT', result: 'success', path: '/ldap/connect' });
  assert.deepEqual(authOf(s, 'telnet'), { attempts: 0, ok: 0 });
  assert.deepEqual(authOf(s, 'redis'), { attempts: 0, ok: 0 });
  assert.deepEqual(authOf(s, 'ldap'), { attempts: 0, ok: 0 });
});

test('users, credential marks and actions accept the variants each module emits', () => {
  const s = makeNetStats();
  s.observe({ proto: 'ssh', user: 'admin', credMark: '[hidden:aa]', action: 'password', authOk: false });
  s.observe({ proto: 'ssh', username: 'admin', passMark: '[hidden:bb]', cmd: 'SSH-2.0-client', authOk: false });
  s.observe({ proto: 'ssh', login: 'root', credMark: '[hidden:aa]', command: 'exec', authOk: true });
  s.observe({ proto: 'dns', query: 'example.test' });
  const p = s.snapshot().protocols.ssh;
  assert.deepEqual(p.topUsers, [{ name: 'admin', count: 2 }, { name: 'root', count: 1 }]);
  assert.deepEqual(p.topCredMarks, [{ name: '[hidden:aa]', count: 2 }, { name: '[hidden:bb]', count: 1 }]);
  assert.ok(p.topActions.some((a) => a.name === 'password' && a.count === 1));
  assert.ok(p.topActions.some((a) => a.name === 'exec'));
  assert.deepEqual(s.snapshot().protocols.dns.topActions, [{ name: 'example.test', count: 1 }]);
});

test('connections count CONNECT events and first sight of a connection id', () => {
  const s = makeNetStats();
  s.observe({ proto: 'ssh', method: 'CONNECT', conn: 'c1' });
  s.observe({ proto: 'ssh', method: 'AUTH', conn: 'c1', authOk: false });
  s.observe({ proto: 'ssh', method: 'CMD', conn: 'c1', cmd: 'id' });
  s.observe({ proto: 'ssh', method: 'AUTH', conn: 'c2', authOk: 'x' });
  // Per-event rids are not connection ids: CMD events without a conn id
  // (and without a new sid) do not count as connections.
  s.observe({ proto: 'ssh', method: 'CMD', rid: 'r9', cmd: 'id' });
  s.observe({ proto: 'ssh', method: 'CMD', rid: 'r9', cmd: 'whoami' });
  assert.equal(s.snapshot().protocols.ssh.connections, 2);
});

test('coalesced empty connects and invalid timestamps do not distort counts', () => {
  const s = makeNetStats();
  const base = 1735689600000;
  s.observe({ proto: 'redis', conn: 'c1', ts: base, emptyConns: 4 });
  assert.equal(s.snapshot().protocols.redis.connections, 4);
  s.observe({ proto: 'redis', conn: 'c2', ts: 1 }); // absurd ts: span untouched
  const p = s.snapshot().protocols.redis;
  assert.equal(p.connections, 5);
  assert.equal(p.first, base);
  assert.equal(p.last, base);
});

test('latent traps: null ts does not re-date spans, empty conn falls through to connId', () => {
  const s = makeNetStats();
  const base = 1735689600000;
  s.observe({ proto: 'ssh', conn: '', connId: 'real-1', ts: base });
  s.observe({ proto: 'ssh', conn: '', connId: 'real-1', ts: null });
  s.observe({ proto: 'ssh', conn: '', connId: 'real-2', ts: '' });
  const p = s.snapshot().protocols.ssh;
  assert.equal(p.connections, 2, 'empty conn must not block the connId dedupe/fallback');
  assert.equal(p.first, base);
  assert.equal(p.last, base);
});

test('distinct sids are counted once, first and last span the events', () => {
  const s = makeNetStats();
  const base = 1735689600000; // 2025-01-01, inside the sane-ts window
  s.observe({ proto: 'ssh', sid: 'aa01', ts: base + 3000 });
  s.observe({ proto: 'ssh', sid: 'aa01', ts: base + 1000 });
  s.observe({ proto: 'SSH', sid: 'bb02', ts: base + 2000 });
  const p = s.snapshot().protocols.ssh;
  assert.equal(p.uniqSids, 2); // proto name is normalised to one bucket
  assert.equal(p.first, base + 1000);
  assert.equal(p.last, base + 3000);
});

test('top maps evict the smallest entry past the cap', () => {
  const s = makeNetStats({ maxTop: 3 });
  for (const [user, n] of [['a', 3], ['b', 2], ['c', 1]])
    for (let i = 0; i < n; i++) s.observe({ proto: 'ssh', user });
  s.observe({ proto: 'ssh', user: 'd' }); // ties c at 1: the older entry goes
  assert.deepEqual(s.snapshot().protocols.ssh.topUsers,
    [{ name: 'a', count: 3 }, { name: 'b', count: 2 }, { name: 'd', count: 1 }]);
});

test('growth stays bounded at the default caps', () => {
  const s = makeNetStats();
  for (let i = 0; i < 6000; i++) s.observe({ proto: 'ssh', sid: `s${i}`, user: `u${i}`, ts: 1735689600000 + i });
  const p = s.snapshot().protocols.ssh;
  assert.ok(p.uniqSids <= 5000, `uniqSids ${p.uniqSids}`);
  assert.equal(p.topUsers.length, 50);
});

test('the sid set drops its oldest segment instead of growing past the cap', () => {
  const s = makeNetStats({ maxSids: 10 });
  for (let i = 0; i < 25; i++) s.observe({ proto: 'ssh', sid: `s${i}` });
  const p = s.snapshot().protocols.ssh;
  assert.equal(p.uniqSids, 10);
  s.observe({ proto: 'ssh', sid: 's24' }); // still remembered: no recount past the cap issue
  assert.equal(s.snapshot().protocols.ssh.uniqSids, 10);
});

test('snapshot is plain JSON data and listeners are sanitised copies', () => {
  const s = makeNetStats({ since: 42 });
  s.observe({ proto: 'ssh', sid: 'aa01', ts: 50, authOk: true });
  s.setListeners([
    { name: 'ssh', port: 22, up: true },
    { name: 'telnet', port: '23', up: false, error: new Error('EADDRINUSE') },
    'junk', null,
  ]);
  const snap = s.snapshot();
  assert.deepEqual(JSON.parse(JSON.stringify(snap)), snap);
  assert.deepEqual(snap.listeners, [
    { name: 'ssh', port: 22, up: true, error: null },
    { name: 'telnet', port: 23, up: false, error: 'EADDRINUSE' },
  ]);
  snap.listeners[0].name = 'mutated';
  snap.protocols.ssh.topUsers.push({ name: 'x', count: 1 });
  assert.equal(s.snapshot().listeners[0].name, 'ssh');
  assert.deepEqual(s.snapshot().protocols.ssh.topUsers, []);
  s.setListeners(undefined);
  assert.deepEqual(s.snapshot().listeners, []);
});

const fakeTelemetry = () => ({ overview: () => ({ totals: {}, whole: {}, sessions: [], operators: [], networks: [], learned: {} }) });
const serve = (t, dashboard) => new Promise((resolve) => {
  const server = dashboard.listen(0, '127.0.0.1', () => resolve(server));
  t.after(() => server.close());
});

test('overview exposes the net snapshot beside capture state', async (t) => {
  const netStats = makeNetStats({ since: 1000 });
  netStats.observe({ proto: 'ssh', sid: 'aa01', ts: 1500, user: 'admin', credMark: '[hidden:aa]', authOk: false });
  netStats.observe({ proto: 'ssh', sid: 'aa01', ts: 1600, authOk: true });
  netStats.setListeners([{ name: 'ssh', port: 2222, up: true, error: null }]);
  const server = await serve(t, createDashboard({
    access: { allows: () => true }, telemetry: fakeTelemetry(), netStats,
  }));
  const body = await (await fetch(`http://127.0.0.1:${server.address().port}/api/overview`)).json();
  assert.equal(body.net.since, 1000);
  assert.equal(body.net.protocols.ssh.authAttempts, 2);
  assert.equal(body.net.protocols.ssh.authOk, 1);
  assert.deepEqual(body.net.protocols.ssh.topUsers, [{ name: 'admin', count: 1 }]);
  assert.deepEqual(body.net.listeners, [{ name: 'ssh', port: 2222, up: true, error: null }]);
  assert.equal(body.capture, null); // existing shape untouched
});

test('overview still answers when net stats are absent or broken', async (t) => {
  for (const netStats of [undefined, { snapshot() { throw new Error('boom'); } }]) {
    const server = await serve(t, createDashboard({
      access: { allows: () => true }, telemetry: fakeTelemetry(), netStats,
    }));
    const body = await (await fetch(`http://127.0.0.1:${server.address().port}/api/overview`)).json();
    assert.deepEqual(body.net, { since: null, protocols: {}, listeners: [] });
  }
});
