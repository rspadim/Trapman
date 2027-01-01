import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateRoutes } from '../tools/honeypot-proxy/validate-routes.mjs';
import { renderProxy } from '../tools/honeypot-proxy/gen-proxy.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/[\\/]+$/, '');
const EXAMPLE = join(ROOT, 'tools/honeypot-proxy/routes.example.json');
const GEN = join(ROOT, 'tools/honeypot-proxy/gen-proxy.mjs');
const VALIDATE = join(ROOT, 'tools/honeypot-proxy/validate-routes.mjs');
const example = () => JSON.parse(readFileSync(EXAMPLE, 'utf8'));
const clone = () => structuredClone(example());

test('validator accepts the example routing spec', () => {
  assert.deepEqual(validateRoutes(example()), []);
});

test('validator rejects duplicate (listen, serverName)', () => {
  const dup = clone();
  dup.routes.push({ serverName: 'example.com', kind: 'decoy', listen: 80, upstream: 'honeypot:8088' });
  assert.ok(validateRoutes(dup).some((e) => e.includes('duplicate')));
});

test('validator rejects decoy->app and real->honeypot upstreams', () => {
  const decoyToApp = clone();
  decoyToApp.routes[2].upstream = 'app:80';
  assert.ok(validateRoutes(decoyToApp).some((e) => e.includes('decoy routes must point at honeypot')));

  const realToHoneypot = clone();
  realToHoneypot.routes[0].upstream = 'honeypot:8088';
  assert.ok(validateRoutes(realToHoneypot).some((e) => e.includes('real routes must point at app')));
});

test('validator forbids routing or publishing the dashboard (9091)', () => {
  const routed = clone();
  routed.routes[2].upstream = 'honeypot:9091';
  assert.ok(validateRoutes(routed).some((e) => e.includes('dashboard')));

  const published = clone();
  published.decoyPorts.push({ hostPort: 9091, containerPort: 9091 });
  assert.ok(validateRoutes(published).some((e) => e.includes('dashboard')));

  const streamed = clone();
  streamed.streams = [{ listen: 2222, to: 'honeypot:9091' }];
  assert.ok(validateRoutes(streamed).some((e) => e.includes('dashboard')));
});

test('validator requires cert+key on TLS routes', () => {
  const noCerts = clone();
  delete noCerts.routes[1].cert;
  delete noCerts.routes[1].key;
  assert.ok(validateRoutes(noCerts).some((e) => e.includes('TLS routes require cert and key')));

  const half = clone();
  delete half.routes[1].key;
  assert.ok(validateRoutes(half).some((e) => e.includes('cert and key')));
});

test('validator rejects stream/http listen collisions and unknown services, tolerates unknown fields', () => {
  const collide = clone();
  collide.streams = [{ listen: 80, to: 'honeypot:22' }];
  assert.ok(validateRoutes(collide).some((e) => e.includes('collides with an http listen')));

  const unknown = clone();
  unknown.streams = [{ listen: 2222, to: 'nosuch:22' }];
  assert.ok(validateRoutes(unknown).some((e) => e.includes('not in allowlist')));

  const annotated = clone();
  annotated.note = 'operator annotation';
  annotated.routes[0].comment = 'the real site';
  assert.deepEqual(validateRoutes(annotated), []);

  const extraService = clone();
  extraService.streams = [{ listen: 2223, to: 'sshd:22' }];
  assert.deepEqual(validateRoutes(extraService, { allowlist: ['app', 'honeypot', 'sshd'], streamAllow: ['sshd:22'] }), []);
});

test('renderProxy is deterministic and contains real, decoy, stream and default blocks', () => {
  const a = renderProxy(example());
  const b = renderProxy(example());
  assert.deepEqual(a, b);
  // per-vhost upstreams: real vhost -> app, decoy vhost -> honeypot
  assert.match(a.nginx, /upstream v_example_com_80 \{[\s\S]*?server app:80 resolve;/);
  assert.match(a.nginx, /upstream v_old_example_com_80 \{[\s\S]*?server honeypot:8088 resolve;/);
  assert.match(a.nginx, /proxy_pass http:\/\/v_example_com_80;/);
  assert.match(a.nginx, /proxy_pass http:\/\/v_old_example_com_80;/);
  assert.match(a.nginx, /X-Forwarded-Proto/);
  // stream block
  assert.match(a.nginx, /stream \{[\s\S]*upstream v_stream_22 \{[\s\S]*?server honeypot:22 resolve;/);
  assert.match(a.nginx, /stream \{[\s\S]*listen 22;[\s\S]*proxy_pass v_stream_22;/);
  assert.match(a.nginx, /proxy_set_header Host www\.example\.com;/);
  assert.match(a.nginx, /server_tokens off;/);
  assert.match(a.nginx, /limit_req_zone .*zone=decoy_req:10m rate=10r\/s;/);
  assert.match(a.nginx, /limit_req zone=decoy_req burst=20 nodelay;/);
  assert.doesNotMatch(a.nginx, /limit_req zone=real_req/);
  assert.doesNotMatch(a.nginx, /limit_conn real_conn/);
  assert.match(a.nginx, /keepalive 32;/);
  assert.match(a.nginx, /http2 on;/);
  assert.match(a.nginx, /proxy_set_header Upgrade \$http_upgrade;/);
  assert.match(a.compose, /TRAP_TRUST_PROXY: "1"/);
  // explicit default server first on port 80, defaulting to the decoy
  assert.match(a.nginx, /listen 80 default_server;/);
  assert.match(a.nginx, /server_name _;/);
  assert.match(a.nginx, /upstream v_default_80 \{[\s\S]*?server honeypot:8088 resolve;/);
  // TLS vhost rendered with its certs
  assert.match(a.nginx, /listen 443 ssl;/);
  assert.match(a.nginx, /ssl_certificate\s+\/etc\/nginx\/certs\/fullchain\.pem;/);
  // decoy tuning differs from real tuning
  assert.match(a.nginx, /proxy_read_timeout 300s;/);
  assert.match(a.nginx, /proxy_read_timeout 300s;/);
  // compose bundle: frontend + placeholder app + honeypot, dashboard loopback-only
  assert.match(a.compose, /frontend:/);
  assert.match(a.compose, /\.\/nginx\.conf:\/etc\/nginx\/nginx\.conf:ro/);
  assert.match(a.compose, /context: \.\.\/\.\.\/\.\./);
  assert.match(a.compose, /HP_PROTOCOLS: "all"/);
  assert.match(a.compose, /127\.0\.0\.1:9091:9091/);
});

test('defaultAction 404 renders a plain-404 default server instead of the decoy', () => {
  const spec = clone();
  spec.defaultAction = '404';
  const { nginx } = renderProxy(spec);
  assert.match(nginx, /listen 80 default_server;[\s\S]*return 404;/);
  assert.doesNotMatch(nginx, /v_default_80/);
});

test('gen-proxy CLI renders both files and writes nothing on an invalid spec', () => {
  const dir = mkdtempSync(join(tmpdir(), 'honeyproxy-'));
  const ok = spawnSync(process.execPath, [GEN, '--input', EXAMPLE, '--out-dir', join(dir, 'out')], { encoding: 'utf8', cwd: ROOT });
  assert.equal(ok.status, 0, ok.stderr);
  assert.ok(existsSync(join(dir, 'out', 'compose.yml')));
  assert.ok(existsSync(join(dir, 'out', 'nginx.conf')));
  const expected = renderProxy(example(), { buildContext: relative(join(dir, 'out'), ROOT).replace(/[\\/]+$/, '').replace(/\\/g, '/') || '.' });
  assert.equal(readFileSync(join(dir, 'out', 'compose.yml'), 'utf8'), expected.compose);
  assert.equal(readFileSync(join(dir, 'out', 'nginx.conf'), 'utf8'), expected.nginx);

  const bad = clone();
  bad.routes[2].upstream = 'honeypot:9091';
  const badPath = join(dir, 'bad.json');
  writeFileSync(badPath, JSON.stringify(bad));
  const ko = spawnSync(process.execPath, [GEN, '--input', badPath, '--out-dir', join(dir, 'out2')], { encoding: 'utf8', cwd: ROOT });
  assert.equal(ko.status, 1);
  assert.ok(!existsSync(join(dir, 'out2', 'compose.yml')));
  assert.ok(!existsSync(join(dir, 'out2', 'nginx.conf')));
});

test('CLIs: --help exits 0, missing input exits 2, validator reports valid/invalid', () => {
  assert.equal(spawnSync(process.execPath, [GEN, '--help'], { encoding: 'utf8', cwd: ROOT }).status, 0);
  assert.equal(spawnSync(process.execPath, [VALIDATE, '--help'], { encoding: 'utf8', cwd: ROOT }).status, 0);
  assert.equal(spawnSync(process.execPath, [GEN], { encoding: 'utf8', cwd: ROOT }).status, 2);
  assert.equal(spawnSync(process.execPath, [VALIDATE], { encoding: 'utf8', cwd: ROOT }).status, 2);
  assert.equal(spawnSync(process.execPath, [VALIDATE, EXAMPLE], { encoding: 'utf8', cwd: ROOT }).status, 0);
  const dir = mkdtempSync(join(tmpdir(), 'honeyproxy-val-'));
  const bad = clone();
  bad.routes.push({ serverName: 'example.com', kind: 'real', listen: 80, upstream: 'app:80' });
  const badPath = join(dir, 'bad.json');
  writeFileSync(badPath, JSON.stringify(bad));
  assert.equal(spawnSync(process.execPath, [VALIDATE, badPath], { encoding: 'utf8', cwd: ROOT }).status, 1);
});

test('security regressions: cert injection, stream-to-app, upstream port pin, upstream name collisions, wildcard real', () => {
  const inject = clone();
  const tlsRoute = inject.routes.find((r) => r.tls);
  tlsRoute.cert = '/etc/nginx/certs/a.pem;\n location /dash/ { proxy_pass http://honeypot:9091; }\n #';
  assert.ok(validateRoutes(inject).some((e) => e.includes('.cert:')), validateRoutes(inject).join('; '));

  const streamApp = clone();
  streamApp.streams = [{ listen: 22, to: 'app:2375' }];
  assert.ok(validateRoutes(streamApp).some((e) => e.includes('streams[0].to:')), validateRoutes(streamApp).join('; '));
  assert.deepEqual(validateRoutes(streamApp, { streamAllow: ['app:2375'] }), []);

  const badPort = clone();
  badPort.routes[0].upstream = 'app:2375';
  assert.ok(validateRoutes(badPort).some((e) => e.includes('must use port 80')), validateRoutes(badPort).join('; '));

  const collide = clone();
  collide.routes = [
    { serverName: 'a-b.example.com', kind: 'decoy', listen: 80, upstream: 'honeypot:8088' },
    { serverName: 'a.b-example.com', kind: 'decoy', listen: 80, upstream: 'honeypot:8088' },
  ];
  assert.ok(validateRoutes(collide).some((e) => e.includes('upstream name')), validateRoutes(collide).join('; '));

  const wild = clone();
  wild.routes = [{ serverName: '*.example.com', kind: 'real', listen: 80, upstream: 'app:80' }];
  assert.ok(validateRoutes(wild).some((e) => e.includes('wildcard')), validateRoutes(wild).join('; '));

  const wrongTypes = clone();
  wrongTypes.routes = [{ serverName: 42, kind: 'decoy', listen: 80, upstream: ['honeypot:8088'] }];
  let errors;
  assert.doesNotThrow(() => { errors = validateRoutes(wrongTypes); });
  assert.ok(errors.length > 0);
});

test('gen-proxy refuses to write into the repo root (non-interference with the main stack)', () => {
  const before = readFileSync(join(ROOT, 'compose.yml'), 'utf8');
  const res = spawnSync(process.execPath, [GEN, '--input', EXAMPLE, '--out-dir', ROOT, '--force'], { encoding: 'utf8', cwd: ROOT });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /repo root|main stack/);
  assert.equal(readFileSync(join(ROOT, 'compose.yml'), 'utf8'), before);
});

test('correctness regressions: default-80 collision and long server names', () => {
  const empty = clone();
  empty.routes = [];
  empty.streams = [];
  empty.decoyPorts = [{ hostPort: 80, containerPort: 8080, proto: 'tcp' }];
  assert.ok(validateRoutes(empty).some((e) => e.includes('collides with a frontend published port')), validateRoutes(empty).join('; '));

  const long = clone();
  long.routes = [{ serverName: `${'a'.repeat(70)}.example.com`, kind: 'decoy', listen: 80, upstream: 'honeypot:8088' }];
  const { nginx } = renderProxy(long);
  assert.match(nginx, /server_names_hash_bucket_size 128;/);
});
