import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Telemetry } from '../src/telemetry.js';
import { Origins } from '../src/origin.js';
import { makeNetStats } from '../src/net/stats.js';

const T = 1_700_000_000_000;
const events = [
  { ts: T, rid: 'r1', sid: 'aa01', ip: '203.0.113.9', proto: 'ssh', conn: 'c1', method: 'CONNECT', host: 'ssh', path: '/ssh/connect', status: 200, bytes: 0 },
  { ts: T + 1000, rid: 'r2', sid: 'aa01', ip: '203.0.113.9', proto: 'ssh', conn: 'c1', method: 'AUTH', host: 'ssh', path: '/ssh/auth', status: 401, auth: false, authOk: false, user: 'admin', credMark: '[hidden:aa]', action: 'password', result: 'fail', bytes: 0 },
  { ts: T + 2000, rid: 'r3', sid: 'aa01', ip: '203.0.113.9', proto: 'ssh', conn: 'c1', method: 'AUTH', host: 'ssh', path: '/ssh/auth', status: 200, auth: true, authOk: true, user: 'root', credMark: '[hidden:bb]', action: 'password', result: 'ok', bytes: 0 },
];
const httpEvent = { ts: T + 500, sid: 'bb02', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1, auth: false };

async function tmpTelemetryDir(t) {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-net-replay-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('dashboard counters rebuilt from the log on restart (Telemetry onReplay)', async (t) => {
  const dir = await tmpTelemetryDir(t);
  // Boot 1: live emits feed both the stats and the log, like app.js emitFor.
  const stats1 = makeNetStats();
  const boot1 = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await boot1.load();
  const emit1 = (ev) => { stats1.observe(ev); boot1.record(ev); };
  for (const ev of events) emit1(ev);
  emit1(httpEvent); // no proto: logged (it is a real event) but must not enter net stats
  await boot1.writing;
  const before = stats1.snapshot().protocols.ssh;
  assert.equal(before.connections, 1);
  assert.equal(before.authAttempts, 2);
  assert.equal(before.authOk, 1);

  // Boot 2: fresh stats, rebuilt purely by replaying the same log directory.
  const stats2 = makeNetStats();
  const boot2 = new Telemetry({
    dir, maxLogBytes: 1e6, origins: new Origins(),
    onReplay: (ev) => { if (ev?.proto) stats2.observe(ev, { replay: true }); },
  });
  await boot2.load();
  const snap2 = stats2.snapshot();
  const after = snap2.protocols.ssh;
  assert.equal(after.connections, before.connections);
  assert.equal(after.authAttempts, before.authAttempts);
  assert.equal(after.authOk, before.authOk);
  assert.equal(after.uniqSids, 1);
  assert.equal(after.first, T);
  assert.equal(after.last, T + 2000);
  assert.deepEqual(after.topUsers, [{ name: 'admin', count: 1 }, { name: 'root', count: 1 }]);
  assert.deepEqual(after.topCredMarks, [{ name: '[hidden:aa]', count: 1 }, { name: '[hidden:bb]', count: 1 }]);
  assert.equal(snap2.since, T, 'since is the earliest replayed protocol event, not this boot');

  // Splitting runs re-reads the log internally; it must not feed onReplay again.
  await boot2.startRun({ from: T + 1500 });
  const snap3 = stats2.snapshot();
  assert.equal(snap3.protocols.ssh.authAttempts, 2, 'startRun replay did not double-count');
  assert.equal(snap3.protocols.ssh.connections, 1);
});

test('since is boot, moved back only by an event that predates it (a replayed log event)', () => {
  const s = makeNetStats({ since: 5000 });
  s.observe({ proto: 'ssh', sid: 'aa01', ts: 9000 }); // after boot: since stays at boot, as before
  assert.equal(s.snapshot().since, 5000);
  s.observe({ proto: 'ssh', sid: 'aa01', ts: 3000 }); // predates boot (replayed from the log): moves back
  assert.equal(s.snapshot().since, 3000);
  s.observeReplay({ proto: 'ssh', sid: 'aa01', ts: 2000 });
  assert.equal(s.snapshot().since, 2000);
  s.observe({ proto: 'ssh', sid: 'aa01', ts: 1000 }, { replay: true });
  assert.equal(s.snapshot().since, 1000);
  s.observeReplay({ proto: 'ssh', sid: 'aa01' }); // no valid ts: cannot move since
  assert.equal(s.snapshot().since, 1000);
});

test('an empty log replay leaves since at boot and counters empty', async (t) => {
  const dir = await tmpTelemetryDir(t);
  const stats = makeNetStats({ since: 424242 });
  const tel = new Telemetry({
    dir, maxLogBytes: 1e6, origins: new Origins(),
    onReplay: (ev) => { if (ev?.proto) stats.observe(ev, { replay: true }); },
  });
  await tel.load();
  assert.equal(stats.snapshot().since, 424242);
  assert.deepEqual(stats.snapshot().protocols, {});
});
