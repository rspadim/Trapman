import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';

const SECRET = '0123456789abcdef0123456789abcdef';

function connect(port) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => resolve(s));
    s.once('error', reject);
  });
}

function readUntil(socket, needles, ms = 3000) {
  return new Promise((resolve) => {
    let buf = '';
    const done = () => { clearTimeout(timer); socket.off('data', on); resolve(buf); };
    const timer = setTimeout(done, ms);
    const on = (c) => { buf += c.toString('latin1'); if (needles.some((n) => buf.includes(n))) done(); };
    socket.on('data', on);
  });
}

test('net wiring starts enabled listeners, serves them, and closes cleanly', async (t) => {
  const cfg = loadConfig({
    TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0',
    HP_PROTOCOLS: 'redis,telnet', HP_REDIS_PORT: '0', HP_TELNET_PORT: '0',
  });
  const app = await startApp(cfg, SECRET, { persist: false });
  t.after(() => app.close());
  assert.ok(app.netPorts.redis > 0, 'redis bound on an ephemeral port');
  assert.ok(app.netPorts.telnet > 0, 'telnet bound on an ephemeral port');

  const redis = await connect(app.netPorts.redis);
  // Protected persona: commands before AUTH are refused, wrong AUTH rejected.
  redis.write('*1\r\n$4\r\nPING\r\n');
  assert.match(await readUntil(redis, ['NOAUTH']), /NOAUTH/);
  redis.write('*2\r\n$4\r\nAUTH\r\n$7\r\nwrongpw\r\n');
  assert.match(await readUntil(redis, ['WRONGPASS', '+OK']), /WRONGPASS/);
  redis.destroy();

  const telnet = await connect(app.netPorts.telnet);
  const greeting = await readUntil(telnet, ['ogin']);
  assert.ok(greeting.length > 0, 'telnet greets');
  telnet.destroy();
});

test('net wiring is off by default (bare runs unchanged)', async (t) => {
  const cfg = loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0' });
  const app = await startApp(cfg, SECRET, { persist: false });
  t.after(() => app.close());
  assert.deepEqual(cfg.net.enabled, []);
  assert.deepEqual(app.netPorts, {});
});

test('net config rejects unknown protocols and port collisions', () => {
  assert.throws(() => loadConfig({ HP_PROTOCOLS: 'mpls' }), /HP_PROTOCOLS: unknown protocol mpls/);
  assert.throws(
    () => loadConfig({ HP_PROTOCOLS: 'redis,telnet', HP_REDIS_PORT: '16379', HP_TELNET_PORT: '16379' }),
    /collide/,
  );
  assert.throws(
    () => loadConfig({ HP_PROTOCOLS: 'redis', HP_REDIS_PORT: '8088' }),
    /collides with the maze\/dashboard port/,
  );
});

test('HP_PROTOCOLS=all enables every known net protocol', () => {
  const cfg = loadConfig({ HP_PROTOCOLS: 'all', TRAP_PORT: '0', DASH_PORT: '0' });
  assert.equal(cfg.net.enabled.length, 24);
  for (const p of ['tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident', 'tftp', 'ldap', 'proxy-decoy', 'memcached', 'mqtt', 'snmp', 'wireguard']) {
    assert.ok(cfg.net.enabled.includes(p), p);
  }
  assert.equal(cfg.net.ports['proxy-decoy'], cfg.net.ports.socks);
});
