// Validates a front-door routing spec (see routes.example.json + README.md).
// The hard rules mirror the default-to-decoy posture: a real route only ever
// points at the `app` service, a decoy route only at `honeypot`, and the
// dashboard (9091) is never routed or published by this tool at all — the
// renderer always re-publishes it on loopback only. Unknown fields are
// tolerated so specs can carry annotations the renderer ignores.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const DOMAIN = /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const UPSTREAM = /^([a-z0-9-]+):(\d+)$/;
const DASHBOARD_PORT = 9091;

export const DEFAULT_ALLOWLIST = ['app', 'honeypot'];

// Effective listen port: explicit `listen`, else 443 for TLS, else 80.
export function effectiveListen(route) {
  if (Number.isInteger(route?.listen)) return route.listen;
  return route?.tls ? 443 : 80;
}

function allowlistOf(opts) {
  if (Array.isArray(opts)) return opts;
  const list = opts?.allowlist ?? opts?.upstreams ?? opts?.services;
  // An explicitly supplied empty allowlist denies everything; only an
  // absent one falls back to the defaults.
  return Array.isArray(list) ? list : DEFAULT_ALLOWLIST;
}

function parseUpstream(value, at, field, errors) {
  if (typeof value !== 'string') {
    errors.push(`${at}.${field}: must be <service>:<port>`);
    return null;
  }
  const m = UPSTREAM.exec(value);
  if (!m) {
    errors.push(`${at}.${field}: must be <service>:<port>`);
    return null;
  }
  const service = m[1];
  const port = Number(m[2]);
  if (port < 1 || port > 65535) errors.push(`${at}.${field}: port must be an integer 1-65535`);
  if (port === DASHBOARD_PORT) {
    errors.push(`${at}.${field}: the dashboard (${DASHBOARD_PORT}) must never be routed by this tool`);
  }
  return { service, port };
}

export function validateRoutes(spec, opts) {
  const allowlist = allowlistOf(opts);
  const streamAllow = new Set(Array.isArray(opts) ? [] : (opts?.streamAllow || []));
  const upstreamPorts = new Set(Array.isArray(opts) ? [] : (opts?.upstreamPorts || []));
  const errors = [];
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return ['spec: must be a JSON object'];
  if (spec.version !== 1) errors.push('version: must be 1');

  if (spec.defaultAction !== undefined && !['decoy', '404'].includes(spec.defaultAction)) {
    errors.push('defaultAction: must be "decoy" or "404"');
  }

  const routes = Array.isArray(spec.routes) ? spec.routes : [];
  if (spec.routes !== undefined && !Array.isArray(spec.routes)) errors.push('routes: must be an array');
  if (routes.length > 200) errors.push('routes: at most 200 routes');
  const httpListens = new Set();
  const tlsByListen = new Map();
  const seenRoutes = new Map();
  const seenUname = new Map();
  for (const [i, r] of routes.entries()) {
    const at = `routes[${i}]`;
    if (!r || typeof r !== 'object') { errors.push(`${at}: not an object`); continue; }
    if (typeof r.serverName !== 'string' || !DOMAIN.test(r.serverName)) errors.push(`${at}.serverName: must be a domain name`);
    if (typeof r.serverName === 'string' && r.serverName.startsWith('*.') && r.kind === 'real') {
      errors.push(`${at}.serverName: wildcard vhosts must be decoy kind in this tool (a real wildcard fails open to every unlisted subdomain)`);
    }
    if (!['real', 'decoy'].includes(r.kind)) errors.push(`${at}.kind: must be real or decoy`);
    if (r.listen !== undefined && (!Number.isInteger(r.listen) || r.listen < 1 || r.listen > 65535)) {
      errors.push(`${at}.listen: must be an integer 1-65535`);
    }
    const listen = Number.isInteger(r.listen) ? r.listen : effectiveListen(r);
    if (listen === DASHBOARD_PORT) errors.push(`${at}.listen: the dashboard (${DASHBOARD_PORT}) must never be routed by this tool`);
    httpListens.add(listen);
    const sName = typeof r.serverName === 'string' ? r.serverName.toLowerCase() : '';
    const key = `${listen}:${sName}`;
    if (seenRoutes.has(key)) errors.push(`${at}: duplicate (listen, serverName) ${key} already in routes[${seenRoutes.get(key)}]`);
    seenRoutes.set(key, i);
    const uname = `v_${sName.replace(/[^a-z0-9]/g, '_')}_${listen}`;
    if (seenUname.has(uname)) errors.push(`${at}: rendered upstream name ${uname} collides with routes[${seenUname.get(uname)}]`);
    seenUname.set(uname, i);

    const up = parseUpstream(r.upstream, at, 'upstream', errors);
    if (up) {
      if (!allowlist.includes(up.service)) errors.push(`${at}.upstream: service ${up.service} not in allowlist [${allowlist.join(', ')}]`);
      else if (r.kind === 'real' && up.service !== 'app') errors.push(`${at}.upstream: real routes must point at app`);
      else if (r.kind === 'decoy' && up.service !== 'honeypot') errors.push(`${at}.upstream: decoy routes must point at honeypot`);
      if (up) {
        const expectedPort = r.kind === 'real' ? 80 : 8088;
        if (up.port !== expectedPort && !upstreamPorts.has(`${up.service}:${up.port}`)) {
          errors.push(`${at}.upstream: ${r.kind} routes must use port ${expectedPort} by default (pass upstreamPorts to permit ${up.service}:${up.port})`);
        }
      }
    }

    if (r.tls !== undefined && typeof r.tls !== 'boolean') errors.push(`${at}.tls: must be boolean`);
    const CERT_OK = /^\/etc\/nginx\/certs\/[A-Za-z0-9][A-Za-z0-9._-]*$/;
    if (r.cert !== undefined && !(typeof r.cert === 'string' && CERT_OK.test(r.cert) && /\.(pem|crt|cer)$/i.test(r.cert))) {
      errors.push(`${at}.cert: must be a plain filename under /etc/nginx/certs/ ending .pem/.crt/.cer`);
    }
    if (r.key !== undefined && !(typeof r.key === 'string' && CERT_OK.test(r.key) && /\.(pem|key)$/i.test(r.key))) {
      errors.push(`${at}.key: must be a plain filename under /etc/nginx/certs/ ending .pem/.key`);
    }
    if (r.cert !== undefined && r.key !== undefined && r.cert === r.key) errors.push(`${at}: cert and key must be different files`);
    const hasCert = typeof r.cert === 'string' && r.cert.length > 0;
    const hasKey = typeof r.key === 'string' && r.key.length > 0;
    if (r.tls === true && !(hasCert && hasKey)) errors.push(`${at}: TLS routes require cert and key paths`);
    else if (hasCert !== hasKey) errors.push(`${at}: cert and key must be given together`);
    const prevTls = tlsByListen.get(listen);
    if (prevTls !== undefined && prevTls !== Boolean(r.tls)) {
      errors.push(`${at}.listen: cannot mix TLS and plain routes on listen ${listen}`);
    }
    tlsByListen.set(listen, Boolean(r.tls));
  }

  for (const [i, w] of routes.entries()) {
    if (typeof w?.serverName !== 'string' || !w.serverName.startsWith('*.')) continue;
    const suffix = w.serverName.slice(1).toLowerCase();
    routes.forEach((e, j) => {
      if (j === i || typeof e?.serverName !== 'string') return;
      if (effectiveListen(e) === effectiveListen(w) && e.kind !== w.kind && e.serverName.toLowerCase().endsWith(suffix)) {
        errors.push(`routes[${j}].serverName: overlaps wildcard routes[${i}] with opposite kind (ambiguous routing)`);
      }
    });
  }

  const streams = Array.isArray(spec.streams) ? spec.streams : [];
  if (spec.streams !== undefined && !Array.isArray(spec.streams)) errors.push('streams: must be an array');
  if (streams.length > 200) errors.push('streams: at most 200 streams');
  const seenStreams = new Map();
  for (const [i, s] of streams.entries()) {
    const at = `streams[${i}]`;
    if (!s || typeof s !== 'object') { errors.push(`${at}: not an object`); continue; }
    if (!Number.isInteger(s.listen) || s.listen < 1 || s.listen > 65535) errors.push(`${at}.listen: must be an integer 1-65535`);
    else {
      if (s.listen === DASHBOARD_PORT) errors.push(`${at}.listen: the dashboard (${DASHBOARD_PORT}) must never be routed by this tool`);
      if (httpListens.has(s.listen)) errors.push(`${at}.listen: stream listen ${s.listen} collides with an http listen`);
      if (seenStreams.has(s.listen)) errors.push(`${at}.listen: duplicate stream listen ${s.listen} (streams[${seenStreams.get(s.listen)}])`);
      seenStreams.set(s.listen, i);
    }
    const to = parseUpstream(s.to, at, 'to', errors);
    if (to && !allowlist.includes(to.service)) errors.push(`${at}.to: service ${to.service} not in allowlist [${allowlist.join(', ')}]`);
    else if (to && to.service !== 'honeypot' && !streamAllow.has(`${to.service}:${to.port}`)) {
      errors.push(`${at}.to: streams may only target honeypot by default (pass streamAllow "${to.service}:${to.port}" to permit this target)`);
    }
  }

  const decoyPorts = Array.isArray(spec.decoyPorts) ? spec.decoyPorts : [];
  if (spec.decoyPorts !== undefined && !Array.isArray(spec.decoyPorts)) errors.push('decoyPorts: must be an array');
  if (decoyPorts.length > 500) errors.push('decoyPorts: at most 500 entries');
  const frontendPorts = new Set([...httpListens, ...seenStreams.keys()]);
  if (!frontendPorts.size) frontendPorts.add(80); // renderer publishes a default 80 even with no routes/streams
  const seenDecoy = new Map();
  for (const [i, p] of decoyPorts.entries()) {
    const at = `decoyPorts[${i}]`;
    if (!p || typeof p !== 'object') { errors.push(`${at}: not an object`); continue; }
    for (const k of ['hostPort', 'containerPort']) {
      if (!Number.isInteger(p[k]) || p[k] < 1 || p[k] > 65535) errors.push(`${at}.${k}: must be an integer 1-65535`);
    }
    const proto = p.proto || 'tcp';
    if (!['tcp', 'udp'].includes(proto)) errors.push(`${at}.proto: must be tcp or udp`);
    if (p.bind !== undefined && !['external', 'loopback'].includes(p.bind)) errors.push(`${at}.bind: must be external or loopback`);
    if (p.containerPort === DASHBOARD_PORT || p.hostPort === DASHBOARD_PORT) {
      errors.push(`${at}: the dashboard (${DASHBOARD_PORT}) publication is forbidden in this tool (loopback-only, never routed)`);
    }
    const key = `${p.hostPort}/${proto}`;
    if (seenDecoy.has(key)) errors.push(`${at}: duplicate decoy port ${key} (decoyPorts[${seenDecoy.get(key)}])`);
    seenDecoy.set(key, i);
    if (proto === 'tcp' && frontendPorts.has(p.hostPort)) {
      errors.push(`${at}.hostPort: collides with a frontend published port (${p.hostPort})`);
    }
  }

  return errors;
}

export function summary(spec) {
  return `routes=${spec.routes?.length || 0} streams=${spec.streams?.length || 0} decoyPorts=${spec.decoyPorts?.length || 0} defaultAction=${spec.defaultAction || 'decoy'}`;
}

const USAGE = 'usage: node tools/honeypot-proxy/validate-routes.mjs <routes.json> [--allowlist a,b,c]';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const argv = process.argv.slice(2);
  if (argv.includes('--help') || argv.includes('-h')) { console.log(USAGE); process.exit(0); }
  let file = null;
  let allowlist = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--allowlist') {
      const value = argv[++i];
      if (!value) { console.error(`validate-routes: --allowlist needs a value\n${USAGE}`); process.exit(2); }
      allowlist = value.split(',').map((s) => s.trim()).filter(Boolean);
      if (!allowlist.length) { console.error('validate-routes: --allowlist needs at least one service'); process.exit(2); }
    } else if (argv[i].startsWith('-')) {
      console.error(`validate-routes: unknown flag ${argv[i]}\n${USAGE}`); process.exit(2);
    } else if (!file) {
      file = argv[i];
    } else {
      console.error(`validate-routes: unexpected argument ${argv[i]}\n${USAGE}`); process.exit(2);
    }
  }
  if (!file) { console.error(`validate-routes: ${USAGE}`); process.exit(2); }
  let spec;
  try { spec = JSON.parse(readFileSync(file, 'utf8')); }
  catch (e) { console.error(`INVALID: cannot read JSON from ${file}: ${e.message}`); process.exit(1); }
  let errors;
  try { errors = validateRoutes(spec, allowlist ? { allowlist } : undefined); }
  catch (e) { console.error(`INVALID: validator failed: ${e.message}`); process.exit(1); }
  if (errors.length) {
    console.error(`INVALID (${errors.length} errors):`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`OK ${file}: ${summary(spec)}`);
}
