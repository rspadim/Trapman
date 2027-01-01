import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BlockList, isIP } from 'node:net';
import { PROFILES } from './profiles.js';
import { LANGUAGES } from './languages.js';

// Addresses and networks, in any spelling. One that cannot be read is refused: left out
// silently, your own scanner would count as a visitor.
function allowed(text) {
  const list = new BlockList(), type = (ip) => (isIP(ip) === 6 ? 'ipv6' : 'ipv4');
  for (const entry of text.split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(entry), v = m && isIP(m[1]);
    if (!v || Number(m[2] ?? 0) > (v === 6 ? 128 : 32)) throw new Error(`TRAP_ALLOW: ${entry} is not an IP address or network`);
    if (m[2] === undefined) list.addAddress(m[1], type(m[1])); else list.addSubnet(m[1], Number(m[2]), type(m[1]));
  }
  return { has: (ip) => !!isIP(ip) && list.check(ip, type(ip)) };
}

function number(env, key, def, min, max, whole = false) {
  if (env[key] === undefined || env[key] === '') return def;
  const n = Number(env[key]);
  if (!Number.isFinite(n) || n < min || n > max || (whole && !Number.isInteger(n))) throw new Error(`${key} must be a ${whole ? 'whole ' : ''}number from ${min} to ${max}`);
  return n;
}

// "true" used to count as off without a word. It is refused and not taken for a 1, as
// that would turn a running maze into another one.
const SWITCHES = ['TRAP_TRUST_PROXY', 'TRAP_CAPTURE', 'TRAP_ADAPT', 'TRAP_COMPACT', 'TRAP_FIREWALL', 'TRAP_CONTENTSTORE'];

export function loadConfig(env = process.env) {
  for (const key of SWITCHES) if (!/^(1|0|false|no|off)?$/i.test(env[key] ?? '')) throw new Error(`${key} must be 1, or empty for off`);
  const dataDir = env.TRAP_DATA_DIR || 'data';
  const port = number(env, 'TRAP_PORT', 8088, 0, 65535, true);
  const domain = (env.TRAP_DOMAIN || 'tarnwick.localhost').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) throw new Error('TRAP_DOMAIN must be a domain name');
  const scheme = env.TRAP_SCHEME || 'http';
  if (!['http', 'https'].includes(scheme)) throw new Error('TRAP_SCHEME must be http or https');
  const epoch = env.TRAP_EPOCH || '2026-12-20';
  // Date.parse rolls a day that does not exist into the next month, so the day
  // is checked against the calendar: 2026-02-30 is refused, not moved to March.
  const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(epoch), at = day && new Date(Date.UTC(+day[1], +day[2] - 1, +day[3]));
  if (!at || at.getUTCFullYear() !== +day[1] || at.getUTCMonth() !== +day[2] - 1 || at.getUTCDate() !== +day[3]) throw new Error('TRAP_EPOCH must be a real day, written like 2026-12-20');
  const company = env.TRAP_COMPANY || 'Tarnwick Freight', tokenPrefix = env.TRAP_TOKEN_PREFIX || 'twk';
  if (company.length > 60) throw new Error('TRAP_COMPANY must have at most 60 characters');
  if (!/^[a-z]{2,8}$/.test(tokenPrefix) || ['shr', 'ctk'].includes(tokenPrefix)) throw new Error('TRAP_TOKEN_PREFIX must be 2 to 8 lower-case letters, not shr or ctk');
  const profile = env.TRAP_PROFILE || 'freight', portal = env.TRAP_PORTAL || '';
  if (!Object.hasOwn(PROFILES, profile)) throw new Error(`TRAP_PROFILE must be one of ${Object.keys(PROFILES).join(', ')}`);
  if (portal && !['app', 'portal', 'my', 'dashboard', 'www'].includes(portal)) throw new Error('TRAP_PORTAL must be app, portal, my, dashboard or www');
  const languages = [...new Set((env.TRAP_LANGUAGE || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean))];
  if (languages.some((l) => !Object.hasOwn(LANGUAGES, l))) throw new Error(`TRAP_LANGUAGE must be empty or a list of ${Object.keys(LANGUAGES).join(', ')}`);
  if (languages.length && env.TRAP_COMPACT !== '1') throw new Error('TRAP_LANGUAGE needs TRAP_COMPACT=1');
  // Net listeners (src/net/*): additive HP_* knobs only. Host-side publishing
  // uses HP_PORT_* in compose/.env; the process itself binds HP_<PROTO>_PORT.
  // Empty HP_PROTOCOLS (the default) starts no listeners: bare runs and the
  // upstream test suite stay byte-identical. The Docker image sets all.
  const KNOWN_NET = ['ssh', 'telnet', 'dns', 'smtp', 'pop3', 'imap', 'smb', 'mysql', 'postgresql', 'redis',
    'tds', 'ftp', 'nntp', 'whois', 'finger', 'gopher', 'ident', 'tftp', 'ldap', 'proxy-decoy', 'memcached', 'mqtt', 'snmp', 'wireguard'];
  const netPorts = {
    ssh: number(env, 'HP_SSH_PORT', 22, 0, 65535, true),
    telnet: number(env, 'HP_TELNET_PORT', 23, 0, 65535, true),
    dns: number(env, 'HP_DNS_PORT', 53, 0, 65535, true),
    smtp: number(env, 'HP_SMTP_PORT', 25, 0, 65535, true),
    pop3: number(env, 'HP_POP3_PORT', 110, 0, 65535, true),
    imap: number(env, 'HP_IMAP_PORT', 143, 0, 65535, true),
    smb: number(env, 'HP_SMB_PORT', 445, 0, 65535, true),
    mysql: number(env, 'HP_MYSQL_PORT', 3306, 0, 65535, true),
    // '' must not shadow the alias: an empty HP_POSTGRESQL_PORT falls back
    // to HP_PGSQL_PORT (number() would otherwise default '' to 5432).
    postgresql: number(env, env.HP_POSTGRESQL_PORT ? 'HP_POSTGRESQL_PORT' : 'HP_PGSQL_PORT', 5432, 0, 65535, true),
    redis: number(env, 'HP_REDIS_PORT', 6379, 0, 65535, true),
    tds: number(env, 'HP_TDS_PORT', 1433, 0, 65535, true),
    ftp: number(env, 'HP_FTP_PORT', 21, 0, 65535, true),
    nntp: number(env, 'HP_NNTP_PORT', 119, 0, 65535, true),
    whois: number(env, 'HP_WHOIS_PORT', 43, 0, 65535, true),
    finger: number(env, 'HP_FINGER_PORT', 79, 0, 65535, true),
    gopher: number(env, 'HP_GOPHER_PORT', 70, 0, 65535, true),
    ident: number(env, 'HP_IDENT_PORT', 113, 0, 65535, true),
    tftp: number(env, 'HP_TFTP_PORT', 69, 0, 65535, true),
    ldap: number(env, 'HP_LDAP_PORT', 389, 0, 65535, true),
    socks: number(env, 'HP_SOCKS_PORT', 1080, 0, 65535, true),
    httpProxy: number(env, 'HP_HTTP_PROXY_PORT', 3128, 0, 65535, true),
    memcached: number(env, 'HP_MEMCACHED_PORT', 11211, 0, 65535, true),
    mqtt: number(env, 'HP_MQTT_PORT', 1883, 0, 65535, true),
    snmp: number(env, 'HP_SNMP_PORT', 161, 0, 65535, true),
    wireguard: number(env, 'HP_WIREGUARD_PORT', 51820, 0, 65535, true),
  };
  netPorts['proxy-decoy'] = netPorts.socks; // enabled-name alias for the SOCKS listener
  const protoList = [...new Set((env.HP_PROTOCOLS || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean))];
  const netEnabled = protoList.includes('all') ? [...KNOWN_NET] : protoList;
  for (const p of netEnabled) if (!KNOWN_NET.includes(p)) throw new Error(`HP_PROTOCOLS: unknown protocol ${p} (known: ${KNOWN_NET.join(', ')})`);
  const dashPortCheck = number(env, 'DASH_PORT', 9091, 0, 65535, true);
  const seenPorts = new Map();
  for (const p of netEnabled) {
    const pt = netPorts[p];
    if (pt === 0) continue;
    if (pt === port || pt === dashPortCheck) throw new Error(`HP_${p.toUpperCase()}_PORT collides with the maze/dashboard port`);
    if (seenPorts.has(pt)) throw new Error(`HP_${p.toUpperCase()}_PORT and HP_${seenPorts.get(pt).toUpperCase()}_PORT collide on ${pt}`);
    seenPorts.set(pt, p);
  }
  // proxy-decoy also binds HP_HTTP_PROXY_PORT (a second listener behind the
  // same name): that port must not collide with the maze, dashboard or any
  // enabled net port (including its own SOCKS port) either.
  if (netEnabled.includes('proxy-decoy') && netPorts.httpProxy !== 0) {
    const hp = netPorts.httpProxy;
    if (hp === port || hp === dashPortCheck) throw new Error('HP_HTTP_PROXY_PORT collides with the maze/dashboard port');
    if (seenPorts.has(hp)) throw new Error(`HP_HTTP_PROXY_PORT and HP_${seenPorts.get(hp).toUpperCase()}_PORT collide on ${hp}`);
  }
  // Same strictness as the TRAP switches (not added to that list: HP_* is a
  // separate namespace), but only unset/''/'0'/'1' are accepted here.
  if (!/^(1|0)?$/.test(env.HP_PROXY_PROTOCOL ?? '')) throw new Error('HP_PROXY_PROTOCOL must be 1, or empty or 0 for off');
  // Who may claim a source IP in a PROXY header. Unset trusts loopback and
  // the private ranges a front-door container lives on (the Docker bridge
  // frontend); set HP_PROXY_TRUST to the exact frontend CIDRs, or '' to
  // trust nobody. Never enable HP_PROXY_PROTOCOL on ports also published
  // directly: a direct client inside a trusted range could spoof its IP.
  const proxyTrustDefault = '127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,::1/128,fd00::/8,fe80::/10';
  const proxyTrustInner = env.HP_PROXY_TRUST === undefined ? allowed(proxyTrustDefault)
    : env.HP_PROXY_TRUST === '' ? { has: () => false } : allowed(env.HP_PROXY_TRUST);
  const proxyTrust = { has: (ip) => proxyTrustInner.has(String(ip || '').replace(/^::ffff:/i, '')) };
  const net = {
    enabled: netEnabled, ports: netPorts,
    proxyProtocol: env.HP_PROXY_PROTOCOL === '1', proxyTrust,
    drainMs: number(env, 'HP_NET_DRAIN_MS', 5000, 0, 60000, true),
    idleMs: number(env, 'HP_NET_IDLE_MS', 60000, 1000, 3600000, true),
  };
  return {
    company, tokenPrefix, profile, portal, languages,
    dataDir, port, domain, scheme, epoch,
    host: env.TRAP_HOST || '127.0.0.1',
    publicPort: number(env, 'TRAP_PUBLIC_PORT', port, 0, 65535, true),
    dashHost: env.DASH_HOST || '127.0.0.1', dashPort: number(env, 'DASH_PORT', 9091, 0, 65535, true),
    trustProxy: env.TRAP_TRUST_PROXY === '1',
    allow: allowed(env.TRAP_ALLOW || ''),
    rate: number(env, 'TRAP_RATE', 25, 0.1, 10000), burst: number(env, 'TRAP_BURST', 80, 1, 100000),
    maxActive: number(env, 'TRAP_MAX_ACTIVE', 300, 1, 10000, true), delayMs: number(env, 'TRAP_DELAY_MS', 250, 0, 5000),
    maxLogBytes: number(env, 'TRAP_MAX_LOG_MB', 200, 1, 10000) * 1024 * 1024,
    // Off by default: the full record holds personal data of whoever sends it.
    capture: env.TRAP_CAPTURE === '1', maxCaptureBytes: number(env, 'TRAP_MAX_CAPTURE_MB', 2000, 1, 100000) * 1024 * 1024,
    adapt: env.TRAP_ADAPT === '1', compact: env.TRAP_COMPACT === '1', firewall: env.TRAP_FIREWALL === '1',
    contentStore: env.TRAP_CONTENTSTORE === '1',
    asnFile: env.TRAP_ASN_FILE || join(dataDir, 'ip2asn-combined.tsv.gz'),
    secret: env.TRAP_SECRET || null, net,
  };
}

// The secret defines the maze: with another one every host and token changes.
export function loadSecret(cfg) {
  if (cfg.secret) return cfg.secret;
  mkdirSync(cfg.dataDir, { recursive: true });
  const file = join(cfg.dataDir, 'secret');
  try { writeFileSync(file, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
  const secret = readFileSync(file, 'utf8').trim();
  if (secret.length < 32) throw new Error(`${file} is empty or too short`);
  return secret;
}
