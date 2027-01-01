// A configured censor that throws must fail closed: raw usernames/secrets
// never reach telemetry, and the session still answers normally.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import ftp from '../src/net/ftp.js';
import imap from '../src/net/imap.js';

const SECRET = 'censor-failclosed-test-secret-0123456';
const throwingCensor = { text() { throw new Error('censor boom'); } };

function makeCtx() {
  const cfg = loadConfig({
    TRAP_DOMAIN: 'example.test', TRAP_DELAY_MS: '0', TRAP_HOST: '127.0.0.1',
    TRAP_RATE: '10000', TRAP_BURST: '100000',
  });
  const w = makeWorld(makeSeed(SECRET), cfg);
  const events = [];
  return {
    events, world: w,
    ctx: {
      cfg, config: cfg, world: w, seed: makeSeed(SECRET), censor: throwingCensor,
      port: 0, host: '127.0.0.1', delayMs: 0, idleMs: 10000,
      emit: (e) => events.push(e), events: { emit: (e) => events.push(e) },
      capture: () => {},
    },
  };
}

class Lines {
  constructor(port) {
    this.sock = connect(port, '127.0.0.1');
    this.buf = ''; this.lines = []; this.waiters = [];
    this.sock.on('data', (d) => {
      this.buf += d.toString('latin1');
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i).replace(/\r$/, '');
        this.buf = this.buf.slice(i + 1);
        if (this.waiters.length) this.waiters.shift()(line); else this.lines.push(line);
      }
    });
    this.sock.on('error', () => {});
  }
  line() {
    if (this.lines.length) return Promise.resolve(this.lines.shift());
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('timeout waiting for line')), 8000); to.unref?.();
      this.waiters.push((v) => { clearTimeout(to); resolve(v); });
    });
  }
  send(s) { this.sock.write(s.endsWith('\n') ? s : s + '\r\n'); }
  destroy() { try { this.sock.destroy(); } catch { /* gone */ } }
}

test('ftp: throwing censor hides the login name, session still works', async (t) => {
  const m = makeCtx();
  const close = await ftp.start(m.ctx);
  t.after(async () => { await close(); });
  const c = new Lines(close.port);
  t.after(() => c.destroy());
  assert.match(await c.line(), /^220 /);
  c.send('USER zzTOPsecretuser');
  assert.match(await c.line(), /^331 /);
  c.send('PASS zzTOPsecretpass');
  await c.line(); // 230 or 530, either way the session answered
  const dump = JSON.stringify(m.events);
  assert.ok(!dump.includes('zzTOP'), `raw credential leaked into events: ${dump.slice(0, 400)}`);
  assert.match(dump, /\[hidden:[0-9a-f]{10}\]/);
  c.destroy();
});

test('imap: throwing censor hides the login name, session still works', async (t) => {
  const m = makeCtx();
  const close = await imap.start(m.ctx);
  t.after(async () => { await close(); });
  const c = new Lines(close.port);
  t.after(() => c.destroy());
  assert.match(await c.line(), /^\* OK/);
  c.send('a1 LOGIN "zzTOPsecretuser" "zzTOPsecretpass"');
  for (;;) {
    const line = await c.line();
    if (line.startsWith('a1 ')) break;
  }
  for (let i = 0; i < 100 && !m.events.some((e) => e.method === 'LOGIN'); i++) await new Promise((r) => setTimeout(r, 10));
  const dump = JSON.stringify(m.events);
  assert.ok(!dump.includes('zzTOP'), `raw credential leaked into events: ${dump.slice(0, 400)}`);
  assert.match(dump, /\[hidden:[0-9a-f]{10}\]/);
  c.destroy();
});
