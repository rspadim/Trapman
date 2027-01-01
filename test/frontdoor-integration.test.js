// Live front-door integration (Docker-gated): a generated bundle's nginx
// in front of two backends on segmented Docker networks — a fake "real
// app" that only the frontend can reach, and a fake honeypot likewise.
// This mirrors the rendered bundle's topology (app⊥honeypot, frontend
// straddling both) and proves the routing half of the design: real vhost
// → real backend, decoy vhost → honeypot, unknown host → default. Swap
// the app backend container for a second machine on your LAN (extra_hosts
// or an upstream IP) and the same generated config behaves identically.
// Skipped when Docker is unavailable.
//
// Optional live smoke (never in CI by default): set FRONTDOOR_LIVE_EXAMPLE=1
// to also route one vhost to https://example.com (IANA's documentation
// domain, built for exactly this) through the same nginx.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createServer, get as httpGet } from 'node:http';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { renderProxy } from '../tools/honeypot-proxy/gen-proxy.mjs';

const dockerOk = () => {
  const v = spawnSync('docker', ['--version'], { encoding: 'utf8', timeout: 15000 });
  if (v.status !== 0) return false;
  const info = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8', timeout: 30000 });
  return info.status === 0 && !!info.stdout.trim();
};
const docker = (args, timeout = 240000) => spawnSync('docker', args, { encoding: 'utf8', timeout });

const freePort = () => new Promise((resolve, reject) => {
  const s = createServer();
  s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  s.on('error', reject);
});

const fetchHost = (port, host) => new Promise((resolve, reject) => {
  const req = httpGet({ host: '127.0.0.1', port, path: '/', headers: { Host: host } }, (res) => {
    let body = '';
    res.on('data', (c) => { body += c; });
    res.on('end', () => resolve({ status: res.statusCode, body }));
  });
  req.setTimeout(10000, () => req.destroy(new Error('fetch timeout')));
  req.on('error', reject);
});

async function waitForPort(port, ms = 45000) {
  const end = Date.now() + ms;
  for (;;) {
    try { return await fetchHost(port, 'probe.invalid'); } catch { /* not up yet */ }
    if (Date.now() > end) throw new Error(`frontend did not come up on ${port}`);
    await new Promise((r) => setTimeout(r, 300));
  }
}

const backendConf = (listens, text) => `events {}\nhttp {\n  server {\n${listens.map((p) => `    listen ${p};`).join('\n')}\n    location / { default_type text/plain; return 200 '${text}'; }\n  }\n}\n`;

test('front door routes real/decoy/default to the right backend (segmented bundle shape)', { timeout: 420000 }, async (t) => {
  if (!dockerOk()) return t.skip('docker unavailable');
  const frontPort = await freePort();
  const tag = `hp-it-${process.pid}`;
  const netFront = `${tag}-front`, netDecoy = `${tag}-decoy`;
  const cApp = `${tag}-app`, cDecoy = `${tag}-decoy`, cFront = `${tag}-front`;
  const dir = mkdtempSync(join(tmpdir(), 'hp-frontdoor-'));
  t.after(() => {
    for (const c of [cFront, cApp, cDecoy]) docker(['rm', '-f', c], 60000);
    docker(['network', 'rm', netFront], 60000);
    docker(['network', 'rm', netDecoy], 60000);
    rmSync(dir, { recursive: true, force: true });
  });

  const spec = {
    version: 1,
    defaultAction: 'decoy',
    routes: [
      { serverName: 'real.example.test', kind: 'real', listen: 8080, upstream: 'app:8081' },
      { serverName: 'old.example.test', kind: 'decoy', listen: 8080, upstream: 'honeypot:8082' },
    ],
    streams: [],
    decoyPorts: [],
  };
  const { nginx } = renderProxy(spec, { upstreamPorts: ['app:8081', 'honeypot:8082'] });
  const confPath = join(dir, 'nginx.conf');
  writeFileSync(confPath, nginx);
  writeFileSync(join(dir, 'app.conf'), backendConf([8081], 'REAL-APP'));
  // The generated default server targets honeypot:8088 (the maze port);
  // listen there too so the default-action assertion hits the same backend.
  writeFileSync(join(dir, 'decoy.conf'), backendConf([8082, 8088], 'DECOY-HONEYPOT'));
  const mount = (f) => `${join(dir, f).replace(/\\/g, '/')}:/etc/nginx/nginx.conf:ro`;

  for (const net of [netFront, netDecoy]) {
    const r = docker(['network', 'create', net]);
    assert.equal(r.status, 0, `network create failed: ${r.stderr}`);
  }
  // --network-alias: in the real bundle the compose service names (app /
  // honeypot) are the DNS names; bare containers need the alias explicitly.
  const runs = [
    ['run', '-d', '--name', cApp, '--network', netFront, '--network-alias', 'app', '-v', mount('app.conf'), 'nginx:alpine'],
    ['run', '-d', '--name', cDecoy, '--network', netDecoy, '--network-alias', 'honeypot', '-v', mount('decoy.conf'), 'nginx:alpine'],
    ['run', '-d', '--name', cFront, '--network', netFront, '--network', netDecoy,
      '-p', `127.0.0.1:${frontPort}:8080`, '-v', mount('nginx.conf'), 'nginx:alpine'],
  ];
  for (const args of runs) {
    const r = docker(args);
    assert.equal(r.status, 0, `docker run failed: ${r.stderr}`);
  }

  await waitForPort(frontPort);
  assert.equal((await fetchHost(frontPort, 'real.example.test')).body.trim(), 'REAL-APP');
  assert.equal((await fetchHost(frontPort, 'old.example.test')).body.trim(), 'DECOY-HONEYPOT');
  assert.equal((await fetchHost(frontPort, 'nobody.example.test')).body.trim(), 'DECOY-HONEYPOT', 'unmapped host falls to the default (decoy)');
});

test('optional live smoke: example.com through the front door (env-gated)', { timeout: 420000 }, async (t) => {
  if (process.env.FRONTDOOR_LIVE_EXAMPLE !== '1') return t.skip('set FRONTDOOR_LIVE_EXAMPLE=1 for the live example.com check');
  if (!dockerOk()) return t.skip('docker unavailable');
  const frontPort = await freePort();
  const spec = {
    version: 1,
    defaultAction: '404',
    routes: [{ serverName: 'live.example.test', kind: 'real', listen: 8080, upstream: 'app:443' }],
    streams: [],
    decoyPorts: [],
  };
  const { nginx } = renderProxy(spec, { upstreamPorts: ['app:443'] });
  // The generator speaks HTTP to upstreams; for this one live check, flip
  // the app upstream to HTTPS with SNI (example.com's cert is public-valid,
  // and the domain exists precisely to be used in documentation/tests).
  const liveConf = nginx.replace('proxy_pass http://v_live_example_test_8080;',
    'proxy_pass https://v_live_example_test_8080;\n        proxy_ssl_server_name on;\n        proxy_ssl_name example.com;');
  assert.notEqual(liveConf, nginx, 'upstream rewrite applied');
  const dir = mkdtempSync(join(tmpdir(), 'hp-frontdoor-live-'));
  const confPath = join(dir, 'nginx.conf');
  writeFileSync(confPath, liveConf);
  const mount = `${confPath.replace(/\\/g, '/')}:/etc/nginx/nginx.conf:ro`;
  const name = `hp-frontdoor-live-${process.pid}`;
  t.after(() => { docker(['rm', '-f', name], 60000); rmSync(dir, { recursive: true, force: true }); });

  const run = docker([
    'run', '-d', '--name', name,
    '--add-host', 'app:93.184.215.14',
    '-p', `127.0.0.1:${frontPort}:8080`,
    '-v', mount,
    'nginx:alpine',
  ]);
  assert.equal(run.status, 0, `docker run failed: ${run.stderr}`);

  await waitForPort(frontPort);
  const got = await fetchHost(frontPort, 'live.example.test');
  assert.equal(got.status, 200);
  assert.match(got.body, /Example Domain/);
});
