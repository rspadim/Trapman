import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeHost } from '../tools/gen-fleet/probe.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/[\\/]+$/, '');
const PROBE_CLI = join(ROOT, 'tools/gen-fleet/probe.mjs');

function listen(server) {
  return new Promise((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(0, '127.0.0.1', () => resolvePromise(server.address().port));
  });
}

function close(server) {
  return new Promise((resolvePromise) => (server.listening ? server.close(() => resolvePromise()) : resolvePromise()));
}

function httpServer() {
  return createHttpServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html', Server: 'probe-test/1.0' });
    res.end('<html><head><title>Probe Title</title></head><body>hi</body></html>');
  });
}

// Async spawn (not spawnSync) so this test process keeps serving HTTP while
// the CLI child probes it.
function runCli(args) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [PROBE_CLI, ...args], { cwd: ROOT });
    let stdout = '', stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', rejectPromise);
    child.on('close', (code) => resolvePromise({ status: code, stdout, stderr }));
  });
}

test('probeHost reports banner and HTTP title from local ephemeral servers', async () => {
  const sockets = new Set();
  const bannerServer = createTcpServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    socket.write('SSH-2.0-OpenSSH_9.6 probe-test\r\n');
  });
  const webServer = httpServer();
  try {
    const bannerPort = await listen(bannerServer);
    const httpPort = await listen(webServer);
    const inv = await probeHost('127.0.0.1', { ports: [bannerPort, httpPort], timeoutMs: 1500, allowPrivate: true });
    assert.equal(inv.host, '127.0.0.1');
    assert.ok(!Number.isNaN(Date.parse(inv.probedAt)));
    const banner = inv.tcp.find((e) => e.port === bannerPort);
    assert.equal(banner.state, 'open');
    assert.match(banner.banner, /^SSH-2\.0-OpenSSH/);
    const web = inv.tcp.find((e) => e.port === httpPort);
    assert.equal(web.state, 'open');
    assert.equal(web.http.status, 200);
    assert.equal(web.http.title, 'Probe Title');
  } finally {
    for (const s of sockets) s.destroy();
    await close(bannerServer);
    await close(webServer);
  }
});

test('probeHost refuses loopback and private literal hosts without allowPrivate', async () => {
  await assert.rejects(probeHost('127.0.0.1'), /refusing to probe/);
  await assert.rejects(probeHost('10.0.0.1'), /refusing to probe/);
  await assert.rejects(probeHost('localhost'), /refusing to probe/);
});

test('probeHost reports a just-closed ephemeral port as closed', async () => {
  const tmp = createTcpServer(() => {});
  const port = await listen(tmp);
  await close(tmp);
  const inv = await probeHost('127.0.0.1', { ports: [port], timeoutMs: 1000, allowPrivate: true });
  assert.equal(inv.tcp.length, 1);
  assert.equal(inv.tcp[0].state, 'closed');
});

test('probe CLI writes inventory JSON for a local HTTP server', async () => {
  const webServer = httpServer();
  const dir = mkdtempSync(join(tmpdir(), 'genfleet-probe-'));
  const outFile = join(dir, 'inventory.json');
  try {
    const httpPort = await listen(webServer);
    const res = await runCli(['127.0.0.1', '--allow-private', '--ports', String(httpPort), '--out', outFile]);
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
    assert.ok(existsSync(outFile));
    const inv = JSON.parse(readFileSync(outFile, 'utf8'));
    const web = inv.tcp.find((e) => e.port === httpPort);
    assert.equal(web.state, 'open');
    assert.equal(web.http.status, 200);
    assert.equal(web.http.title, 'Probe Title');
  } finally {
    await close(webServer);
  }
});

test('probe CLI exits 2 on usage errors and 1 on refusal', async () => {
  const usage = await runCli([]);
  assert.equal(usage.status, 2);
  const refused = await runCli(['127.0.0.1']);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /refusing to probe/);
});
