// Validates a fleet topology spec (see fleet.example.json + RUNBOOK-FLEET.md).
// The hard rules mirror the deployment invariants: the dashboard is never
// published off loopback, host ports never collide, and a real service
// always wins a contested port over a decoy (the spec is explicit about
// who owns every published port, so collisions are errors, not guesses).
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const SLUG = /^[a-z0-9-]+$/;
const DOMAIN = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const ROLES = ['real', 'honeypot', 'frontend'];
const IMAGE = /^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9._-]+)*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$/;
const IFACE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const CONTROL = /[\u0000-\u001f\u007f]/;
const KNOWN_PROTOCOLS = new Set(['ssh', 'telnet', 'dns', 'smtp', 'pop3', 'imap', 'smb', 'mysql', 'postgresql', 'redis', 'tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident', 'tftp', 'ldap', 'proxy-decoy', 'memcached', 'mqtt', 'snmp', 'wireguard']);

function rejectControl(errors, obj, at) {
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && CONTROL.test(v)) errors.push(`${at}.${k}: control characters not allowed`);
  }
}

export function validateFleet(spec) {
  const errors = [];
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return ['spec: must be a JSON object'];
  if (spec.version !== 1) errors.push('version: must be 1');

  const machines = Array.isArray(spec.machines) ? spec.machines : [];
  if (!machines.length) errors.push('machines: at least one machine is required');
  const byName = new Map();
  for (const [i, m] of machines.entries()) {
    const at = `machines[${i}]`;
    if (!m || typeof m !== 'object') { errors.push(`${at}: not an object`); continue; }
    if (!SLUG.test(m.name || '')) errors.push(`${at}.name: must be a slug`);
    else if (byName.has(m.name)) errors.push(`${at}.name: duplicate ${m.name}`);
    byName.set(m.name, m);
    if (!ROLES.includes(m.role)) errors.push(`${at}.role: must be real, honeypot or frontend`);
    rejectControl(errors, m, at);
    if (m.role === 'real') {
      if (typeof m.image !== 'string' || !m.image) errors.push(`${at}.image: real machines need an image`);
      else if (m.image.length > 200 || !IMAGE.test(m.image)) errors.push(`${at}.image: must be a valid docker image reference (<=200 chars)`);
    }
    if (m.role === 'honeypot' && m.protocols !== undefined) {
      if (typeof m.protocols !== 'string' || !m.protocols || CONTROL.test(m.protocols)) errors.push(`${at}.protocols: must be "all" or a comma list of known protocols`);
      else if (m.protocols !== 'all' && m.protocols.split(',').some((t) => !KNOWN_PROTOCOLS.has(t))) errors.push(`${at}.protocols: unknown protocol (must be "all" or a comma list of known protocols)`);
    }
    if (m.role === 'honeypot' && m.name !== 'honeypot') errors.push(`${at}.name: the honeypot machine must be named "honeypot" in v1 (single-node fleet)`);
  }
  const honeypots = machines.filter((m) => m?.role === 'honeypot');
  if (honeypots.length > 1) errors.push('machines: at most one honeypot machine in v1');
  const frontends = machines.filter((m) => m?.role === 'frontend');
  if (frontends.length > 1) errors.push('machines: at most one frontend machine');

  const network = spec.network || {};
  if (typeof network === 'object') rejectControl(errors, network, 'network');
  if (network.driver !== undefined && !['bridge', 'macvlan'].includes(network.driver)) errors.push('network.driver: must be bridge or macvlan');
  if (network.driver === 'macvlan') {
    if (!network.parent) errors.push('network.parent: required for macvlan');
    else if (typeof network.parent !== 'string' || network.parent.length > 64 || !IFACE.test(network.parent)) errors.push('network.parent: must be an interface token (<=64 chars)');
  }
  if (network.name !== undefined && !SLUG.test(network.name)) errors.push('network.name: must be a slug');

  const published = Array.isArray(spec.published) ? spec.published : [];
  const seenBind = new Map();
  for (const [i, p] of published.entries()) {
    const at = `published[${i}]`;
    if (!p || typeof p !== 'object') { errors.push(`${at}: not an object`); continue; }
    rejectControl(errors, p, at);
    if (!byName.has(p.machine)) errors.push(`${at}.machine: unknown machine ${p.machine}`);
    if (!['external', 'loopback'].includes(p.bind)) errors.push(`${at}.bind: must be external or loopback`);
    for (const k of ['hostPort', 'containerPort']) {
      if (!Number.isInteger(p[k]) || p[k] < 1 || p[k] > 65535) errors.push(`${at}.${k}: must be an integer 1-65535`);
    }
    if (!['tcp', 'udp'].includes(p.proto || 'tcp')) errors.push(`${at}.proto: must be tcp or udp`);
    if (p.containerPort === 9091 && p.bind !== 'loopback') errors.push(`${at}: the dashboard (9091) must stay on loopback`);
    const key = `${p.bind}:${p.hostPort}/${p.proto || 'tcp'}`;
    if (seenBind.has(key)) errors.push(`${at}: host port collision with published[${seenBind.get(key)}] (${key})`);
    seenBind.set(key, i);
  }

  const vhosts = Array.isArray(spec.vhosts) ? spec.vhosts : [];
  const seenNames = new Set();
  for (const [i, v] of vhosts.entries()) {
    const at = `vhosts[${i}]`;
    if (!v || typeof v !== 'object') { errors.push(`${at}: not an object`); continue; }
    rejectControl(errors, v, at);
    if (!DOMAIN.test(v.serverName || '')) errors.push(`${at}.serverName: must be a domain name`);
    if (seenNames.has(v.serverName)) errors.push(`${at}.serverName: duplicate ${v.serverName}`);
    seenNames.add(v.serverName);
    if (!['real', 'decoy'].includes(v.kind)) errors.push(`${at}.kind: must be real or decoy`);
    const up = /^([a-z0-9-]+):(\d+)$/.exec(v.upstream || '');
    if (!up) errors.push(`${at}.upstream: must be <machine>:<port>`);
    else {
      const target = byName.get(up[1]);
      if (!target) errors.push(`${at}.upstream: unknown machine ${up[1]}`);
      else if (v.kind === 'real' && target.role !== 'real') errors.push(`${at}.upstream: real vhosts must point at a real machine`);
      else if (v.kind === 'decoy' && target.role !== 'honeypot') errors.push(`${at}.upstream: decoy vhosts must point at the honeypot machine`);
    }
    if (v.tls !== undefined && typeof v.tls !== 'boolean') errors.push(`${at}.tls: must be boolean`);
  }
  if (vhosts.length && !frontends.length) errors.push('vhosts: a frontend machine is required to serve them');

  const streams = Array.isArray(spec.streams) ? spec.streams : [];
  const frontendPubs = new Set(published.filter((p) => byName.get(p.machine)?.role === 'frontend').map((p) => p.containerPort));
  for (const [i, s] of streams.entries()) {
    const at = `streams[${i}]`;
    if (!s || typeof s !== 'object') { errors.push(`${at}: not an object`); continue; }
    rejectControl(errors, s, at);
    if (!Number.isInteger(s.listen) || s.listen < 1 || s.listen > 65535) errors.push(`${at}.listen: must be an integer 1-65535`);
    const m = /^([a-z0-9-]+):(\d+)$/.exec(s.to || '');
    if (!m) errors.push(`${at}.to: must be <machine>:<port>`);
    else if (!byName.has(m[1])) errors.push(`${at}.to: unknown machine ${m[1]}`);
    if (!frontends.length) errors.push(`${at}: streams require a frontend machine`);
    else if (!frontendPubs.has(s.listen)) errors.push(`${at}.listen: frontend must publish this container port`);
  }

  return errors;
}

export function summary(spec) {
  return `machines=${spec.machines?.length || 0} published=${spec.published?.length || 0} vhosts=${spec.vhosts?.length || 0} streams=${spec.streams?.length || 0}`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2];
  if (!file) { console.error('usage: node tools/gen-fleet/validate-fleet.mjs <fleet.json>'); process.exit(2); }
  let spec;
  try { spec = JSON.parse(readFileSync(file, 'utf8')); }
  catch (e) { console.error(`INVALID: cannot read JSON from ${file}: ${e.message}`); process.exit(1); }
  const errors = validateFleet(spec);
  if (errors.length) {
    console.error(`INVALID (${errors.length} errors):`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`OK ${file}: ${summary(spec)}`);
}
