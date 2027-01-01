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

test('dashboard and maze HTTP stay loopback-pinned in every shipped compose', async () => {
  const { readFileSync } = await import('node:fs');
  const root = readFileSync(new URL('../compose.yml', import.meta.url), 'utf8');
  assert.match(root, /"127\.0\.0\.1:\$\{HP_PORT_DASH:-9091\}:9091"/, 'root compose dashboard is loopback-only');
  const front = readFileSync(new URL('../deploy/examples/frontdoor/compose.override.yml', import.meta.url), 'utf8');
  assert.match(front, /"127\.0\.0\.1:8088:8088"/, 'frontdoor maze HTTP is frontend-only (loopback)');
  assert.match(front, /"127\.0\.0\.1:9091:9091"/, 'frontdoor dashboard is loopback-only');
  assert.ok(!front.includes(':8088:8088"') || front.includes('"127.0.0.1:8088:8088"'), 'no HP_BIND-published 8088');
  assert.match(front, /TRAP_TRUST_PROXY: "1"/);
});

test('smtp/imap/pop3 present the SAME mail certificate (one mail host identity)', async (t) => {
  const { connect: tlsConnect } = await import('node:tls');
  const { createHash } = await import('node:crypto');
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0',
    HP_PROTOCOLS: 'smtp,imap,pop3', HP_SMTP_PORT: '0', HP_IMAP_PORT: '0', HP_POP3_PORT: '0',
  });
  const app = await startApp(cfg, SECRET, { persist: false });
  t.after(() => app.close());
  async function upgrade(port, before, accepted) {
    const sock = net.connect(port, '127.0.0.1');
    t.after(() => { try { sock.destroy(); } catch { /* gone */ } });
    let buf = '', lines = [], waiter = null;
    const onData = (d) => {
      buf += d.toString('latin1');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, '');
        buf = buf.slice(i + 1);
        if (waiter) { const w = waiter; waiter = null; w(line); } else lines.push(line);
      }
    };
    sock.on('data', onData);
    const line = () => lines.length ? Promise.resolve(lines.shift()) : new Promise((r) => { waiter = r; });
    const until = async (pred) => { for (;;) { const l = await line(); if (pred(l)) return l; } };
    await before(sock, line, until);
    sock.removeListener('data', onData);
    const tlsSock = tlsConnect({ socket: sock, rejectUnauthorized: false, servername: 'mail.example.test' });
    tlsSock.on('error', () => {});
    await Promise.race([
      new Promise((r) => tlsSock.once('secureConnect', r)),
      new Promise((_, rej) => setTimeout(() => rej(new Error('TLS handshake timeout')), 8000)),
    ]);
    const cert = tlsSock.getPeerCertificate(true);
    const fp = cert.fingerprint256 || createHash('sha256').update(cert.raw || cert.der).digest('hex').toUpperCase().replace(/(.{2})(?=.)/g, '$1:');
    tlsSock.destroy();
    return fp;
  }
  const smtpFp = await upgrade(app.netPorts.smtp, async (sock, line, until) => {
    await until((l) => l.startsWith('220 '));
    sock.write('EHLO tester.example\r\n');
    await until((l) => l.startsWith('250 '));
    sock.write('STARTTLS\r\n');
    await until((l) => l.startsWith('220 '));
  });
  const imapFp = await upgrade(app.netPorts.imap, async (sock, line, until) => {
    await until((l) => l.startsWith('* OK'));
    sock.write('a1 STARTTLS\r\n');
    await until((l) => l.startsWith('a1 OK'));
  });
  const pop3Fp = await upgrade(app.netPorts.pop3, async (sock, line, until) => {
    await until((l) => l.startsWith('+OK'));
    sock.write('STLS\r\n');
    await until((l) => l.startsWith('+OK'));
  });
  assert.equal(imapFp, smtpFp, 'imap serves the smtp mail certificate');
  assert.equal(pop3Fp, smtpFp, 'pop3 serves the smtp mail certificate');
});

test('a failed bind keeps the configured port + error for the dashboard, others stay up', async (t) => {
  const blocker = net.createServer(() => {});
  await new Promise((r) => blocker.listen(0, '127.0.0.1', r));
  t.after(() => blocker.close());
  const taken = blocker.address().port;
  const cfg = loadConfig({
    TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', HP_NET_DRAIN_MS: '200',
    HP_PROTOCOLS: 'telnet,redis', HP_TELNET_PORT: String(taken), HP_REDIS_PORT: '0',
  });
  const app = await startApp(cfg, SECRET, { persist: false });
  t.after(() => app.close());
  assert.equal(app.netPorts.telnet, taken, 'configured (occupied) port reported, not 0');
  const telnetState = app.netStats.snapshot().listeners.find((l) => l.name === 'telnet');
  assert.equal(telnetState.up, false);
  assert.match(telnetState.error, /EADDRINUSE|address already in use/i);
  assert.ok(app.netPorts.redis > 0, 'redis still bound');
  // close() with an idle session respects the small drain deadline and
  // releases the port immediately afterwards.
  const sock = await connect(app.netPorts.redis);
  const t0 = Date.now();
  await app.close();
  assert.ok(Date.now() - t0 < 3000, 'close settled promptly');
  sock.destroy();
  await assert.rejects(connect(app.netPorts.redis), /ECONNREFUSED/);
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

test('net config: duplicate names dedupe, http-proxy port collisions are caught', () => {
  const cfg = loadConfig({ HP_PROTOCOLS: 'ssh,ssh,telnet', TRAP_PORT: '0', DASH_PORT: '0' });
  assert.deepEqual(cfg.net.enabled, ['ssh', 'telnet']);
  assert.throws(
    () => loadConfig({ HP_PROTOCOLS: 'proxy-decoy,ssh', HP_HTTP_PROXY_PORT: '22', TRAP_PORT: '0', DASH_PORT: '0' }),
    /HP_HTTP_PROXY_PORT.*collide/,
  );
  assert.throws(
    () => loadConfig({ HP_PROTOCOLS: 'proxy-decoy', HP_HTTP_PROXY_PORT: '1080', TRAP_PORT: '0', DASH_PORT: '0' }),
    /HP_HTTP_PROXY_PORT.*collide/,
  );
  // Empty HP_POSTGRESQL_PORT must not shadow the HP_PGSQL_PORT alias.
  assert.equal(loadConfig({ HP_POSTGRESQL_PORT: '', HP_PGSQL_PORT: '15432' }).net.ports.postgresql, 15432);
  assert.equal(loadConfig({ HP_POSTGRESQL_PORT: '25432', HP_PGSQL_PORT: '15432' }).net.ports.postgresql, 25432);
  // Default trust covers loopback/private frontends; '' trusts nobody.
  const dflt = loadConfig({ HP_PROXY_PROTOCOL: '1' });
  assert.equal(dflt.net.proxyTrust.has('127.0.0.1'), true);
  assert.equal(dflt.net.proxyTrust.has('172.18.0.2'), true);
  assert.equal(dflt.net.proxyTrust.has('203.0.113.9'), false);
  assert.equal(loadConfig({ HP_PROXY_TRUST: '' }).net.proxyTrust.has('127.0.0.1'), false);
  assert.equal(loadConfig({ HP_PROXY_TRUST: '192.0.2.0/24' }).net.proxyTrust.has('192.0.2.7'), true);
});

test('HP_PROXY_PROTOCOL is strict: unset, 0 or 1 only', () => {
  assert.equal(loadConfig({}).net.proxyProtocol, false);
  assert.equal(loadConfig({ HP_PROXY_PROTOCOL: '' }).net.proxyProtocol, false);
  assert.equal(loadConfig({ HP_PROXY_PROTOCOL: '0' }).net.proxyProtocol, false);
  assert.equal(loadConfig({ HP_PROXY_PROTOCOL: '1' }).net.proxyProtocol, true);
  for (const wrong of ['true', 'yes', 'on', '2', 'false', ' 1'])
    assert.throws(() => loadConfig({ HP_PROXY_PROTOCOL: wrong }), /HP_PROXY_PROTOCOL must be 1/, wrong);
});

test('HP_PROTOCOLS=all enables every known net protocol', () => {
  const cfg = loadConfig({ HP_PROTOCOLS: 'all', TRAP_PORT: '0', DASH_PORT: '0' });
  assert.equal(cfg.net.enabled.length, 24);
  for (const p of ['tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident', 'tftp', 'ldap', 'proxy-decoy', 'memcached', 'mqtt', 'snmp', 'wireguard']) {
    assert.ok(cfg.net.enabled.includes(p), p);
  }
  assert.equal(cfg.net.ports['proxy-decoy'], cfg.net.ports.socks);
});
