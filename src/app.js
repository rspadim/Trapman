import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeSeed } from './seed.js';
import { makeWorld } from './world.js';
import { makeServices } from './services.js';
import { Telemetry } from './telemetry.js';
import { Origins } from './origin.js';
import { Capture, makeCensor } from './capture.js';
import { Adapt } from './adapt.js';
import { Firewall } from './firewall.js';
import { createTrap, clientKey } from './trap.js';

// trap.js keeps plainIp private; same definition (strip mapped-v4 prefix).
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
import ssh from './net/ssh.js';
import telnet from './net/telnet.js';
import dns from './net/dns.js';
import smtp, { buildTlsMaterial } from './net/smtp.js';
import pop3 from './net/pop3.js';
import imap from './net/imap.js';
import smb from './net/smb.js';
import mysql from './net/mysql.js';
import postgresql from './net/postgresql.js';
import redis from './net/redis.js';
import tds from './net/tds.js';
import ftp from './net/ftp.js';
import nntp from './net/nntp.js';
import whois from './net/whois.js';
import finger from './net/finger.js';
import gopher from './net/gopher.js';
import ident from './net/ident.js';
import tftp from './net/tftp.js';
import ldap from './net/ldap.js';
import proxyDecoy from './net/proxy-decoy.js';
import memcached from './net/memcached.js';
import mqtt from './net/mqtt.js';
import snmp from './net/snmp.js';
import wireguard from './net/wireguard.js';
import { Access } from './access.js';
import { createDashboard } from './dashboard.js';
import { makeNetStats } from './net/stats.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const listen = (server, port, host) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
});

// Literal registration list (no auto-discovery): each entry is a protocol
// descriptor { name, transport, defaultPort/port, start(ctx) } from src/net/.
const NET_MODULES = [ssh, telnet, dns, smtp, pop3, imap, smb, mysql, postgresql, redis,
  tds, ftp, nntp, whois, finger, gopher, ident, tftp, ldap, proxyDecoy, memcached, mqtt, snmp, wireguard];

export async function startApp(cfg, secret, { persist = true } = {}) {
  const origins = new Origins();
  // Optional: without a readable file the maze runs, only without network names.
  await origins.load(cfg.asnFile).catch((e) => console.error(`Address data not loaded: ${e.message}`));
  const world = makeWorld(makeSeed(secret), cfg);
  world.contentStoreEnabled = cfg.contentStore === true;
  const adapt = new Adapt({ world, on: cfg.adapt, times: cfg.adaptTimes });
  const telemetry = new Telemetry({ dir: persist ? cfg.dataDir : null, maxLogBytes: cfg.maxLogBytes, origins, restore: (ev) => adapt.restore(ev) });
  await telemetry.load();
  adapt.write = (line) => telemetry.append(`${JSON.stringify(line)}\n`);
  const capture = new Capture({ dir: persist && cfg.capture ? join(cfg.dataDir, 'capture') : null, maxBytes: cfg.maxCaptureBytes });
  await capture.load({ version: VERSION, node: process.version, domain: cfg.domain, epoch: cfg.epoch });
  const trap = createTrap({ cfg, world, handle: makeServices(world, adapt), telemetry, capture, adapt, firewall: new Firewall({ world, on: cfg.firewall }) });
  const access = new Access(persist ? cfg.dataDir : null);
  const netStats = makeNetStats();
  const dash = createDashboard({ access, telemetry, capture, adapt, firewall: cfg.firewall, domain: cfg.domain, company: cfg.company, netStats });
  const port = await listen(trap, cfg.port, cfg.host);
  const dashPort = await listen(dash, cfg.dashPort, cfg.dashHost);
  // Net listeners share the one world/telemetry/capture (sid, censor marks and
  // log shape match HTTP), so a visitor is one session across protocols.
  const censor = makeCensor(world);
  // No generic tarpit.delay: modules probe it first and would lose their
  // own label-specific ranges (auth failures are meant to take seconds).
  const tarpit = {
    // Dual signature: listeners probe after(ms, fn) or after(fn, ms); accept both.
    after: (a, b) => new Promise((r) => {
      const [ms, fn] = typeof a === 'function' ? [b, a] : [a, b];
      setTimeout(() => { if (typeof fn === 'function') fn(); r(); }, Number(ms) || 0);
    }),
  };
  const emitFor = (name) => (ev) => {
    const e = { ts: Date.now(), proto: name, ...ev };
    if (e.ip) e.ip = clientKey(plainIp(String(e.ip)));
    if (!e.sid && e.ip) e.sid = world.hex(8, 'sid', e.ip);
    try { netStats.observe(e); } catch { /* stats never break a listener */ }
    telemetry.record(e);
  };
  const mailTls = (() => {
    try {
      const epochMs = Number.isFinite(world.epoch) ? world.epoch : (Date.parse(cfg.epoch || '') || Date.now());
      return buildTlsMaterial(world, `mail.${cfg.domain}`, cfg.company, epochMs);
    } catch { return null; }
  })();
  const ctxFor = (name) => ({
    cfg, config: cfg, name, world, seed: makeSeed(secret), censor, telemetry, capture, tlsMaterial: mailTls,
    delayMs: cfg.delayMs, idleMs: cfg.net?.idleMs,
    events: { emit: emitFor(name), record: emitFor(name) }, emit: emitFor(name),
    sidFor: (ip) => world.hex(8, 'sid', clientKey(plainIp(ip))),
    clientKey, plainIp,
    tarpit, registerInflight: () => {},
    listen: (server, p, host) => listen(server, p ?? 0, host ?? cfg.host),
  });
  const listeners = {}, netPorts = {};
  for (const d of NET_MODULES) {
    if (!cfg.net?.enabled?.includes(d.name)) continue;
    try {
      const h = await d.start(ctxFor(d.name));
      listeners[d.name] = h;
      netPorts[d.name] = h?.port || cfg.net.ports[d.name] || 0;
      if (h?.ports?.http) netPorts['proxy-http'] = h.ports.http;
    } catch (e) { console.error(`net listener ${d.name} failed: ${e.message}`); }
  }
  netStats.setListeners(NET_MODULES.filter((d) => cfg.net?.enabled?.includes(d.name)).map((d) => ({ name: d.name, port: netPorts[d.name] || 0, up: Boolean(listeners[d.name]), error: listeners[d.name] ? null : 'failed to start' })));
  const close = async () => {
    for (const s of [trap, dash]) { s.close(); s.closeAllConnections(); }
    // Let requests that are still reading or waiting finish their log line first.
    await trap.drain().catch(() => {});
    // Net listeners drain with a deadline, then close: long-lived sessions
    // must not hang shutdown, and nothing may emit after the log waits below.
    await Promise.allSettled(Object.values(listeners).map(async (h) => {
      try {
        if (h?.drain) await Promise.race([h.drain(), new Promise((r) => setTimeout(r, cfg.net?.drainMs || 5000))]);
      } catch { /* closing anyway */ }
      try { if (typeof h?.close === 'function') await h.close(); else if (typeof h === 'function') await h(); } catch { /* already closed */ }
    }));
    trap.flush();
    while (telemetry.writing) await telemetry.writing;
    await capture.writing;
  };
  return { access, telemetry, world, port, dashPort, close, flush: trap.flush, listeners, netPorts };
}
