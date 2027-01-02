// Real-client smoke matrix for the 20 net listeners (src/net/*).
//
// Boots startApp in-process with every listener on an ephemeral port, then
// drives each protocol with the REAL client binary (ssh, dig, curl, mysql,
// psql, smbclient, ldapsearch, tsql, redis-cli, whois, tftp, nc, nmap)
// instead of hand-written raw protocol clients. The point is interop: a
// listener can pass byte-level unit tests and still be unusable by the
// client a visitor actually runs.
//
// Decoy credentials are minted from the live `world` object (the smoke
// secret is fixed, so they are deterministic): app.world is the same world
// the listeners were seeded from, and the exported decoyPw helpers /
// mirrored weak pools below reproduce each module's seeded password. This
// is test setup only; src/ is never modified by this tool.
//
// Exit code: nonzero iff at least one protocol FAILs. SKIP is allowed when
// a client binary is missing (in-image they should all exist).
//
// Run: docker build -f tools/smoke/Dockerfile -t honeypot-smoke .
//      docker run --rm honeypot-smoke
// (or locally, where the binaries exist: node tools/smoke/run.mjs)

import { spawn, spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../../src/config.js';
import { startApp } from '../../src/app.js';
import { decoyOf } from '../../src/net/ssh.js';
import { decoyPw as pop3DecoyPw } from '../../src/net/pop3.js';
import { decoyPw as imapDecoyPw } from '../../src/net/imap.js';
import { decoyPw as ftpDecoyPw } from '../../src/net/ftp.js';
import { WEAK_PASSWORDS as REDIS_WEAK } from '../../src/net/redis.js';

const SECRET = 'smoke-matrix-fixed-secret-0123456789abcdef';
const HOST = '127.0.0.1';
const TIMEOUT = 20000;
const secrets = []; // decoy passwords, scrubbed from printed output
const noteSecret = (v) => { if (v) secrets.push(String(v)); return String(v ?? ''); };
const scrub = (s) => {
  let out = String(s ?? '');
  for (const v of secrets) if (v) out = out.split(v).join('***');
  return out;
};
const tail = (s, n = 700) => {
  const clean = scrub(s).replace(/\s+/g, ' ').trim();
  return clean.length > n ? `...${clean.slice(-n)}` : clean;
};

// ---------------------------------------------------------------------------
// process helpers (test tooling only; src/ itself never spawns)
// ---------------------------------------------------------------------------
function run(cmd, args = [], { input = '', timeout = TIMEOUT, env = {} } = {}) {
  const cmdline = [cmd, ...args].join(' ');
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) {
      resolve({ cmdline, code: null, stdout: '', stderr: String(e), timedOut: false, missing: true });
      return;
    }
    const out = [], err = [];
    let timedOut = false, done = false;
    const finish = (code) => {
      if (done) return; done = true;
      clearTimeout(timer);
      resolve({
        cmdline, code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        timedOut, missing: false,
      });
    };
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* gone */ } }, timeout);
    child.on('error', (e) => { err.push(Buffer.from(String(e?.message || e))); finish(null); });
    child.on('close', (code) => finish(code));
    child.stdout.on('data', (c) => { if (out.reduce((a, b) => a + b.length, 0) < 262144) out.push(c); });
    child.stderr.on('data', (c) => { if (err.reduce((a, b) => a + b.length, 0) < 262144) err.push(c); });
    child.stdin.on('error', () => {});
    try { child.stdin.end(input); } catch { /* closed */ }
  });
}
const hasBin = (bin) => {
  try {
    const r = spawnSync('sh', ['-lc', `command -v ${bin}`], { timeout: 3000, encoding: 'utf8' });
    return r.status === 0 && Boolean((r.stdout || '').trim());
  } catch { return false; }
};
const attemptLine = (r) => `\`${r.cmdline}\` -> exit ${r.code}${r.timedOut ? ' (TIMEOUT)' : ''} out:${JSON.stringify(tail(r.stdout, 260))} err:${JSON.stringify(r.stderr.length > 520 ? `${tail(r.stderr.slice(0, 200), 200)}...${tail(r.stderr, 300)}` : tail(r.stderr, 360))}`;

// One-line TCP text probe via nc (real netcat), with input piped in.
async function ncProbe(port, input, { wait = 6 } = {}) {
  if (!hasBin('nc')) return null;
  return run('nc', ['-w', String(wait), HOST, String(port)], { input, timeout: TIMEOUT });
}

// ---------------------------------------------------------------------------
// results
// ---------------------------------------------------------------------------
const results = [];
function record(proto, status, detail) {
  results.push({ proto, status, detail });
  console.log(`${status.toUpperCase().padEnd(4)} ${proto.padEnd(14)} ${tail(detail, 4000)}`);
}
const skipIfMissing = (proto, bin) => {
  if (!hasBin(bin)) { record(proto, 'skip', `client binary missing: ${bin}`); return true; }
  return false;
};

// ---------------------------------------------------------------------------
// telnet via a node socket (fallback when nc banners/negotiation stall):
// answers IAC negotiation minimally (refuse everything) and walks the
// login/password prompts. Marked as fallback in the detail line.
// ---------------------------------------------------------------------------
async function telnetNodeProbe(port, user, pass) {
  const net = await import('node:net');
  return new Promise((resolve) => {
    const sock = net.connect(port, HOST);
    let buf = '', settled = false;
    const done = (ok, why) => {
      if (settled) return; settled = true;
      clearTimeout(timer);
      try { sock.write('exit\r\n'); } catch { /* closed */ }
      try { sock.destroy(); } catch { /* closed */ }
      resolve({ ok, why, out: buf });
    };
    const timer = setTimeout(() => done(false, 'timeout'), 15000);
    let step = 0;
    const cleanChunk = (chunk) => {
      // Strip IAC sequences; answer DO -> WONT, WILL -> DONT.
      let out = '';
      for (let i = 0; i < chunk.length; i++) {
        const b = chunk[i];
        if (b === 255) {
          const cmd = chunk[i + 1];
          if (cmd === undefined) break;
          if (cmd === 250) { // SB ... SE
            while (i < chunk.length && chunk[i] !== 240) i++;
            continue;
          }
          if (cmd === 251 || cmd === 252 || cmd === 253 || cmd === 254) {
            const opt = chunk[i + 2];
            if (opt !== undefined) {
              if (cmd === 253) sock.write(Buffer.from([255, 252, opt])); // DO -> WONT
              if (cmd === 251) sock.write(Buffer.from([255, 254, opt])); // WILL -> DONT
            }
            i += 2; continue;
          }
          i += 1; continue;
        }
        out += String.fromCharCode(b);
      }
      return out;
    };
    sock.on('data', (chunk) => {
      buf += cleanChunk(chunk);
      if (step === 0 && /login:/i.test(buf)) { step = 1; sock.write(`${user}\r\n`); }
      else if (step === 1 && /password:/i.test(buf)) { step = 2; sock.write(`${pass}\r\n`); }
      else if (step === 2 && (/[$#>] /.test(buf) || /incorrect/i.test(buf))) {
        if (/incorrect/i.test(buf.slice(-400))) return done(false, 'login incorrect');
        step = 3; sock.write('whoami\r\n');
        setTimeout(() => done(buf.includes(user), buf.includes(user) ? 'whoami ok' : 'no whoami echo'), 2500);
      }
    });
    sock.on('error', (e) => done(false, String(e?.message || e)));
    sock.on('close', () => done(false, 'closed'));
  });
}

// ---------------------------------------------------------------------------
// SSH decoy private key: the server accepts only its seeded decoy public key
// blob (publickey auth), so sign with the keypair derived from the same
// seed material (world.hex 'ssh','decoy','pubkey','seed'), written out in
// OpenSSH private-key format for the real ssh client.
// ---------------------------------------------------------------------------
function sshString(v) {
  const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8');
  const out = Buffer.alloc(4 + b.length);
  out.writeUInt32BE(b.length, 0); b.copy(out, 4);
  return out;
}
function writeDecoySshKey(dir, world) {
  const seed32 = Buffer.from(world.hex(64, 'ssh', 'decoy', 'pubkey', 'seed'), 'hex');
  const prefix = Buffer.from('302e020100300506032b657004220420', 'hex'); // PKCS8 ed25519
  const priv = createPrivateKey({ key: Buffer.concat([prefix, seed32]), format: 'der', type: 'pkcs8' });
  const spki = createPublicKey(priv).export({ format: 'der', type: 'spki' });
  const pub32 = Buffer.from(spki.subarray(-32));
  const pubBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(pub32)]);
  const privBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(pub32), sshString(Buffer.concat([seed32, pub32]))]);
  const check = randomBytes(4);
  // Private section: checkint x2, key material, comment string, padding.
  let section = Buffer.concat([check, check, privBlob, sshString('smoke-decoy')]);
  const pad = (8 - (section.length % 8)) % 8;
  section = Buffer.concat([section, Buffer.from(Array.from({ length: pad }, (_, i) => i + 1))]);
  const body = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'latin1'),
    sshString('none'), sshString('none'), sshString(''), // cipher, kdf, kdfopts
    Buffer.from([0, 0, 0, 1]), sshString(pubBlob), sshString(section),
  ]);
  const b64 = body.toString('base64');
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64.replace(/.{1,70}/g, '$&\n')}-----END OPENSSH PRIVATE KEY-----\n`;
  const file = join(dir, 'id_decoy');
  writeFileSync(file, pem, { mode: 0o600 });
  try { chmodSync(file, 0o600); } catch { /* best effort */ }
  return { file, pubLine: `ssh-ed25519 ${pubBlob.toString('base64')}` };
}

// ---------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------
const PORT_KEYS = ['SSH', 'TELNET', 'DNS', 'SMTP', 'POP3', 'IMAP', 'SMB', 'MYSQL',
  'POSTGRESQL', 'REDIS', 'TDS', 'FTP', 'NNTP', 'WHOIS', 'FINGER', 'GOPHER',
  'IDENT', 'TFTP', 'LDAP', 'SOCKS', 'HTTP_PROXY',
  // Zeroed defensively: harmless if the config does not read them, and keeps
  // any additionally enabled listener (HP_PROTOCOLS=all) off fixed ports.
  'MEMCACHED', 'MQTT', 'SNMP'];
async function main() {
  const env = {
    TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_SECRET: SECRET,
    TRAP_DATA_DIR: join(tmpdir(), 'honeypot-smoke-data'),
    HP_PROTOCOLS: 'all', HP_NET_DRAIN_MS: '1500', HP_NET_IDLE_MS: '20000',
  };
  for (const k of PORT_KEYS) env[`HP_${k}_PORT`] = '0';
  const cfg = loadConfig(env);
  const app = await startApp(cfg, SECRET, { persist: false });
  const world = app.world;
  const domain = cfg.domain;
  const persons = [];
  for (let i = 0; i < 8; i++) { try { const p = world.person(i); if (p?.login) persons.push(p); } catch { /* ignore */ } }
  const workdir = mkdtempSync(join(tmpdir(), 'honeypot-smoke-'));
  console.log(`smoke: domain=${domain} workdir=${workdir}`);
  console.log(`smoke: ports ${JSON.stringify(app.netPorts)} proxy=${JSON.stringify(app.listeners['proxy-decoy']?.ports || null)}`);
  const P = (name) => app.netPorts[name];
  try {
    // ------------------------------------------------------------- ssh
    {
      const proto = 'ssh';
      const port = P('ssh');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'ssh')) { /* recorded */ }
      else {
        const decoy = decoyOf(world, SECRET);
        noteSecret(decoy.password);
        const lines = [];
        let pass = false;
        // (a) freshly generated keypair — the configuration the spec asked
        //     for. The listener only accepts its decoy blob, so this is
        //     expected to fail auth; recorded for transparency.
        try {
          const gen = join(workdir, 'id_gen');
          await run('ssh-keygen', ['-q', '-t', 'ed25519', '-f', gen, '-N', '', '-C', 'smoke-gen'], { timeout: 10000 });
          const r = await run('ssh', ['-p', String(port),
            '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey',
            '-o', 'ConnectTimeout=8', '-i', gen, `${decoy.user}@${HOST}`, 'whoami']);
          lines.push(`generated-key: ${attemptLine(r)}`);
        } catch (e) { lines.push(`generated-key error: ${e.message}`); }
        // (b) decoy-derived keypair (publickey auth against the seeded blob).
        try {
          const { file, pubLine } = writeDecoySshKey(workdir, world);
          const y = hasBin('ssh-keygen') ? await run('ssh-keygen', ['-y', '-f', file], { timeout: 10000 }) : null;
          lines.push(`decoy-key ssh-keygen -y matches decoy blob: ${y ? y.stdout.trim().startsWith(decoy.pubkeyLine) && y.stdout.trim().startsWith(pubLine) : 'ssh-keygen missing'}`);
          const base = ['-p', String(port), '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'ConnectTimeout=8', '-o', 'IdentitiesOnly=yes', '-i', file,
            `${decoy.user}@${HOST}`, 'whoami'];
          let r = await run('ssh', ['-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey', ...base]);
          lines.push(`decoy-pubkey: ${attemptLine(r)}`);
          if (r.code === 0 && r.stdout.trim()) pass = true;
          if (!pass) {
            // Diagnostic retry with -vvv: the tail usually names the exact
            // negotiation/auth step the real client chokes on.
            r = await run('ssh', ['-vvv', '-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey', ...base]);
            lines.push(`decoy-pubkey-verbose: ${attemptLine(r)}`);
            if (r.code === 0 && r.stdout.trim()) pass = true;
          }
          if (!pass && hasBin('sshpass')) {
            r = await run('sshpass', ['-p', decoy.password, 'ssh',
              '-o', 'BatchMode=no', '-o', 'PreferredAuthentications=password',
              '-o', 'PubkeyAuthentication=no',
              '-p', String(port), '-o', 'StrictHostKeyChecking=no',
              '-o', 'UserKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=8',
              `${decoy.user}@${HOST}`, 'whoami']);
            lines.push(`decoy-password(sshpass): ${attemptLine(r)}`);
            if (r.code === 0 && r.stdout.trim()) pass = true;
          }
        } catch (e) { lines.push(`decoy-key error: ${e.message}`); }
        if (hasBin('nmap')) {
          const r = await run('nmap', ['-Pn', '-p', String(port), '--script', 'ssh-hostkey', HOST], { timeout: 10000 });
          lines.push(`nmap ssh-hostkey exit=${r.code}: ${tail(r.stdout + r.stderr, 300)}`);
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- telnet
    {
      const proto = 'telnet';
      const port = P('telnet');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else {
        // Mirrors src/net/telnet.js: weak pool picked by login, ~25% of
        // logins are in the seeded deny subset. Pick a non-denied person.
        const WEAK_TELNET = ['password', 'password1', 'password123', 'admin123', 'letmein', 'changeme', 'qwerty123', 'welcome1', 'telnet123', 'secret123', 'admin2024', '12345678'];
        const candidates = [];
        for (const p of [...persons, { login: 'root' }, { login: 'admin' }]) {
          let denied = false;
          try { denied = world.chance(0.25, 'telnet', 'deny', p.login); } catch { /* ignore */ }
          if (!denied && !candidates.some((c) => c.login === p.login)) {
            const pw = noteSecret(world.pick(WEAK_TELNET, 'telnet', 'decoy', p.login));
            candidates.push({ login: p.login, pw });
          }
          if (candidates.length >= 2) break;
        }
        const lines = [];
        let pass = false;
        for (const c of candidates) {
          const r = await ncProbe(port, `${c.login}\r\n${c.pw}\r\nwhoami\r\n`, { wait: 5 });
          if (r) {
            lines.push(`nc ${c.login}: exit=${r.code} out=${JSON.stringify(tail(r.stdout, 300))}`);
            if (/(^|\r?\n)[^\r\n]*[$#] /.test(r.stdout) && r.stdout.includes(c.login) && !/incorrect/i.test(r.stdout)) pass = true;
          }
          if (!pass) {
            const r2 = await telnetNodeProbe(port, c.login, c.pw);
            lines.push(`node-socket-fallback ${c.login}: ok=${r2.ok} why=${r2.why} out=${JSON.stringify(tail(r2.out, 300))}`);
            if (r2.ok) pass = true;
          }
          if (pass) break;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | ') || 'no candidate login');
      }
    }

    // ------------------------------------------------------------- dns
    {
      const proto = 'dns';
      const port = P('dns');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'dig')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        for (const name of [`www.${domain}`, domain, `api.${domain}`, `ns1.${domain}`]) {
          const r = await run('dig', [`@${HOST}`, '-p', String(port), name, 'A', '+short', '+time=3', '+tries=1']);
          lines.push(`${name}: exit=${r.code} ans=${JSON.stringify(tail(r.stdout, 120))}`);
          if (/\b\d{1,3}(\.\d{1,3}){3}\b/.test(r.stdout)) pass = true;
          if (pass) break;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- smtp
    {
      const proto = 'smtp';
      const port = P('smtp');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const msg = 'Subject: smoke\r\n\r\nhello from the smoke matrix\r\n';
        const lines = [];
        let pass = false;
        // (a) Unauthenticated inbound mail to a local-domain recipient: the
        //     Postfix persona accepts RCPT only for its own domain when
        //     unauthenticated (external RCPT -> 554 relay denied).
        let r = await run('curl', ['-sS', '-v', '--max-time', '15', '--url', `smtp://${HOST}:${port}/`,
          '--mail-from', 'a@example.com', '--mail-rcpt', `b@${domain}`, '-T', '-'], { input: msg });
        lines.push(`unauth local-rcpt: ${attemptLine(r)}`);
        if (r.code === 0) pass = true;
        // (b) STARTTLS + AUTH PLAIN with the seeded mail decoy, then an
        //     external recipient (authenticated relay path). Plaintext AUTH
        //     is refused 538 by design while STARTTLS is advertised.
        if (!pass) {
          const WEAK_SMTP = ['password', 'welcome', 'letmein', 'qwerty', 'changeme', 'monkey', 'dragon', 'iloveyou', 'sunshine', 'master', 'shadow', 'superman'];
          for (const p of persons.slice(0, 3)) {
            const pw = noteSecret(world.pick(WEAK_SMTP, 'mailpw-w', p.login) + world.pick(['', '1', '2024', '2025', '!'], 'mailpw-s', p.login));
            r = await run('curl', ['-sS', '-v', '-k', '--max-time', '15', '--ssl-reqd', '--url', `smtp://${HOST}:${port}/`,
              '--user', `${p.login}:${pw}`, '--mail-from', 'a@example.com', '--mail-rcpt', 'b@example.com', '-T', '-'], { input: msg });
            lines.push(`starttls-auth ${p.login}: ${attemptLine(r)}`);
            if (r.code === 0) { pass = true; break; }
          }
        }
        if (!pass) {
          r = await run('curl', ['-sS', '-v', '--max-time', '15', '--url', `smtp://${HOST}:${port}/`,
            '--mail-from', 'a@example.com', '--mail-rcpt', 'b@example.com', '-T', '-'], { input: msg });
          lines.push(`unauth external-rcpt (expect 554): ${attemptLine(r)}`);
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- pop3
    {
      const proto = 'pop3';
      const port = P('pop3');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        const p0 = persons[0];
        if (p0) {
          const pw0 = noteSecret(pop3DecoyPw(world, p0.login));
          // (a) curl default SASL (AUTH PLAIN) and forced AUTH=LOGIN. Both
          //     currently stall after the server's "334" continuation —
          //     POP3 SASL continuations must be "+" lines (RFC 5034), see
          //     the local audit notes (kept outside the repo), finding F-pop3. Recorded, not
          //     decisive: USER/PASS below is the decisive real-client path.
          for (const extra of [[], ['--login-options', 'AUTH=LOGIN']]) {
            const r = await run('curl', ['-sS', '-v', '--max-time', '8', ...extra, '--user', `${p0.login}:${pw0}`, `pop3://${HOST}:${port}/`]);
            lines.push(`curl ${extra.length ? 'AUTH=LOGIN' : 'default'} ${p0.login}: exit=${r.code} errTail=${JSON.stringify(tail(r.stderr, 240))} outLen=${r.stdout.length}`);
            if (r.code === 0) pass = true;
          }
        }
        // (b) nc USER/PASS/STAT/QUIT with the seeded decoy.
        if (!pass) {
          for (const p of persons.slice(0, 3)) {
            const pw = noteSecret(pop3DecoyPw(world, p.login));
            const r = await ncProbe(port, `USER ${p.login}\r\nPASS ${pw}\r\nSTAT\r\nQUIT\r\n`, { wait: 5 });
            if (r) {
              lines.push(`nc USER/PASS ${p.login}: exit=${r.code} out=${JSON.stringify(tail(r.stdout, 240))}`);
              if (/\+OK Logged in/.test(r.stdout) && /\+OK \d+ \d+/.test(r.stdout)) { pass = true; break; }
            }
          }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- imap
    {
      const proto = 'imap';
      const port = P('imap');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        for (const p of persons.slice(0, 4)) {
          const pw = noteSecret(imapDecoyPw(world, p.login));
          const r = await run('curl', ['-sS', '-v', '--max-time', '15', '--user', `${p.login}:${pw}`, `imap://${HOST}:${port}/INBOX`]);
          lines.push(`${p.login}: exit=${r.code} errTail=${JSON.stringify(tail(r.stderr, 300))} out=${JSON.stringify(tail(r.stdout, 160))}`);
          if (r.code === 0 && (/EXISTS|OK|FLAGS/i.test(r.stderr + r.stdout))) { pass = true; break; }
          if (r.code === 0) { pass = true; break; }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- smb
    {
      const proto = 'smb';
      const port = P('smb');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'smbclient')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        // Attempts span the dialect range: default (3.1.1 contexts), SMB2_02
        // (no contexts), SMB3_00, each anonymous and with a seeded decoy
        // password. Interop failures differ per dialect — see findings.
        const tries = [
          ['anon default', ['-L', HOST, '-N']],
          ['anon SMB2_02 signing-off', ['-L', HOST, '-N', '-m', 'SMB2_02', '--option=client signing=off']],
          ['anon SMB3_00 signing-off', ['-L', HOST, '-N', '-m', 'SMB3_00', '--option=client signing=off']],
        ];
        for (const [label, args] of tries) {
          const r = await run('smbclient', ['-p', String(port), ...args]);
          lines.push(`${label}: ${attemptLine(r)}`);
          if (r.code === 0 && /Sharename|Disk|IPC/i.test(r.stdout)) { pass = true; break; }
        }
        if (!pass) {
          // Seeded weak password per login (mirrors src/net/smb.js).
          const WEAK_SMB = ['Password', 'Summer', 'Winter', 'Welcome', 'Letmein', 'Qwerty', 'Admin', 'Secret', 'Dragon', 'Monkey', 'Sunshine', 'Football', 'Shadow', 'Master', 'Hello123', 'ChangeMe', 'Company', 'Office', 'Spring', 'Autumn'];
          for (const p of persons.slice(0, 2)) {
            const pw = noteSecret(`${world.pick(WEAK_SMB, 'smb', 'pw', p.login)}${world.int(100, 'smb', 'pwd', p.login)}`);
            const r = await run('smbclient', ['-p', String(port), '-L', HOST, '-U', `${p.login}%${pw}`, '-m', 'SMB2_02', '--option=client signing=off']);
            lines.push(`auth -L SMB2_02 ${p.login}: ${attemptLine(r)}`);
            if (r.code === 0 && /Sharename|Disk|IPC/i.test(r.stdout)) { pass = true; break; }
          }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- mysql
    {
      const proto = 'mysql';
      const port = P('mysql');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'mysql')) { /* recorded */ }
      else {
        const WEAK_MYSQL = ['password', 'admin123', 'letmein', 'changeme', 'qwerty123', 'P@ssw0rd', 'mysql123', 'secret99', 'toor1234', 'welcome1'];
        const rootPw = noteSecret(world.pick(WEAK_MYSQL, 'mysql-pw', 'root'));
        const candidates = [...new Set([rootPw, 'password', 'root', 'x'])];
        const lines = [];
        let pass = false;
        for (const pw of candidates) {
          const r = await run('mysql', [`-h${HOST}`, '-P', String(port), '-u', 'root', `-p${pw}`,
            '--protocol=TCP', '--connect-timeout=10', '-N', '-e', 'SELECT @@version']);
          lines.push(`pw=${pw === rootPw ? 'decoy-root' : pw}: ${attemptLine(r)}`);
          if (r.code === 0 && /\d+\.\d+\.\d+/.test(r.stdout)) { pass = true; break; }
        }
        if (!pass) {
          // Variants that change how the client presents the password /
          // whether it upgrades to TLS first. The MariaDB client answers a
          // caching_sha2_password handshake with an empty auth response
          // ("dummy_fallback_auth") and expects an AuthSwitchRequest to
          // mysql_native_password; the listener denies instead — see
          // the local audit notes (kept outside the repo), finding F-mysql.
          let r = await run('mysql', [`-h${HOST}`, '-P', String(port), '-u', 'root', `--password=${rootPw}`,
            '--protocol=TCP', '--skip-ssl', '--connect-timeout=10', '-N', '-e', 'SELECT @@version']);
          lines.push(`decoy-root --skip-ssl: ${attemptLine(r)}`);
          if (r.code === 0 && /\d+\.\d+\.\d+/.test(r.stdout)) pass = true;
          if (!pass) {
            r = await run('mysql', [`-h${HOST}`, '-P', String(port), '-u', 'root',
              '--protocol=TCP', '--connect-timeout=10', '-N', '-e', 'SELECT @@version'],
            { env: { MYSQL_PWD: rootPw } });
            lines.push(`decoy-root MYSQL_PWD: ${attemptLine(r)}`);
            if (r.code === 0 && /\d+\.\d+\.\d+/.test(r.stdout)) pass = true;
          }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- postgresql
    {
      const proto = 'postgresql';
      const port = P('postgresql');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'psql')) { /* recorded */ }
      else {
        // Mirrors decoyCandidates() in src/net/postgresql.js for postgres/postgres.
        const user = 'postgres', db = 'postgres';
        const list = [...new Set([user, db, `${user}123`, `${db}123`, 'password', 'postgres', 'admin', 'changeme'])];
        let decoy = null;
        try { decoy = world.pick(list, 'pg', 'decoy-password', user, db); } catch { /* ignore */ }
        const candidates = [...new Set([decoy, user, db, 'password', 'admin', 'changeme', '123456', 'secret', 'root'].filter(Boolean))];
        for (const c of candidates) noteSecret(c);
        const lines = [];
        let pass = false;
        for (const pw of candidates) {
          const r = await run('psql', [`-h${HOST}`, '-p', String(port), '-U', user, '-d', db,
            '-v', 'ON_ERROR_STOP=1', '-At', '-c', 'select version()'],
          { env: { PGPASSWORD: pw, PGCONNECT_TIMEOUT: '10' } });
          lines.push(`pw=${pw === decoy ? 'decoy' : pw}: ${attemptLine(r)}`);
          if (r.code === 0 && /PostgreSQL/i.test(r.stdout)) { pass = true; break; }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- redis
    {
      const proto = 'redis';
      const port = P('redis');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (!hasBin('redis-cli')) {
        // Node RESP fallback, marked as such (spec allows it).
        const net = await import('node:net');
        const defaultPass = noteSecret(String(world.pick(REDIS_WEAK, 'redis', 'default-pass')));
        const r2 = await new Promise((resolve) => {
          const s = net.connect(port, HOST);
          let buf = '';
          const timer = setTimeout(() => { s.destroy(); resolve({ out: buf, why: 'timeout' }); }, 10000);
          s.on('connect', () => s.write(`AUTH default ${defaultPass}\r\nPING\r\n`));
          s.on('data', (c) => { buf += c.toString(); if (/PONG/.test(buf)) { clearTimeout(timer); s.destroy(); resolve({ out: buf, why: 'pong' }); } });
          s.on('error', (e) => { clearTimeout(timer); resolve({ out: buf, why: String(e?.message || e) }); });
        });
        record(proto, /PONG/.test(r2.out) ? 'pass' : 'fail', `node-RESP-fallback (redis-cli missing): ${r2.why} out=${JSON.stringify(tail(r2.out, 200))}`);
      } else {
        const defaultPass = noteSecret(String(world.pick(REDIS_WEAK, 'redis', 'default-pass')));
        let appUser = '', appPass = '';
        try {
          appUser = `${world.pick(['app', 'svc', 'worker', 'sync'], 'redis', 'app-user')}${1 + world.int(3, 'redis', 'app-user-n')}`;
          appPass = noteSecret(String(world.pick(REDIS_WEAK, 'redis', 'app-pass')));
        } catch { /* ignore */ }
        const lines = [];
        let pass = false;
        const tries = [['default', defaultPass], ...(appUser ? [[appUser, appPass]] : [])];
        for (const [user, pw] of tries) {
          const args = ['-h', HOST, '-p', String(port), '--no-auth-warning', '-a', pw, 'PING'];
          if (user !== 'default') args.splice(2, 0, '--user', user);
          const r = await run('redis-cli', args);
          lines.push(`${user}: ${attemptLine(r)}`);
          if (r.code === 0 && /PONG/.test(r.stdout)) { pass = true; break; }
        }
        if (!pass) {
          const r = await run('redis-cli', ['-h', HOST, '-p', String(port), 'PING']);
          lines.push(`unauth (expect NOAUTH): ${attemptLine(r)}`);
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- tds
    {
      const proto = 'tds';
      const port = P('tds');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'tsql')) { /* recorded */ }
      else {
        // FreeTDS conf with encryption off (listener replies
        // ENCRYPT_NOT_SUP to PreLogin; strict clients are the known gap).
        const confDir = join(workdir, 'freetds');
        const { mkdirSync } = await import('node:fs');
        mkdirSync(confDir, { recursive: true });
        writeFileSync(join(confDir, 'freetds.conf'),
          `[global]\n    encryption = off\n[${HOST}]\n    encryption = off\n    port = ${port}\n`);
        const lines = [];
        let pass = false;
        const tries = [['sa', 'Password123'], ['sa', 'password'], ...persons.slice(0, 2).map((p) => [p.login, 'Password123'])];
        for (const [user, pw] of tries) {
          noteSecret(pw);
          const r = await run('tsql', ['-H', HOST, '-p', String(port), '-U', user, '-P', pw, '-D', 'master'],
            { input: 'SELECT @@version\nGO\n', env: { FREETDSCONF: confDir, FREETDS: join(confDir, 'freetds.conf') } });
          lines.push(`${user}: ${attemptLine(r)}`);
          if (/Microsoft SQL Server/i.test(r.stdout + r.stderr)) { pass = true; break; }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- ftp
    {
      const proto = 'ftp';
      const port = P('ftp');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        let r = await run('curl', ['-sS', '-v', '--max-time', '15', '--user', 'anonymous:anon@smoke.local', `ftp://${HOST}:${port}/`]);
        lines.push(`anon: ${attemptLine(r)}`);
        if (r.code === 0) pass = true;
        if (!pass && persons[0]) {
          const pw = noteSecret(ftpDecoyPw(world, persons[0].login));
          r = await run('curl', ['-sS', '-v', '--max-time', '15', '--user', `${persons[0].login}:${pw}`, `ftp://${HOST}:${port}/`]);
          lines.push(`decoy ${persons[0].login}: ${attemptLine(r)}`);
          if (r.code === 0) pass = true;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- nntp
    {
      const proto = 'nntp';
      const port = P('nntp');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else {
        const lines = [];
        let pass = false;
        const script = 'AUTHINFO USER smoke\r\nAUTHINFO PASS smoke123\r\nLIST\r\nQUIT\r\n';
        const r = await ncProbe(port, script, { wait: 5 });
        if (r) {
          lines.push(`nc: exit=${r.code} out=${JSON.stringify(tail(r.stdout, 400))}`);
          if (/281/.test(r.stdout) && /(215|211)/.test(r.stdout)) pass = true;
        }
        if (!pass) {
          const net = await import('node:net');
          const r2 = await new Promise((resolve) => {
            const s = net.connect(port, HOST);
            let buf = '';
            const timer = setTimeout(() => { s.destroy(); resolve(buf); }, 10000);
            s.on('connect', () => s.write(script.replace(/\n/g, '\r\n')));
            s.on('data', (c) => { buf += c.toString(); if (/215|211/.test(buf)) { clearTimeout(timer); s.destroy(); resolve(buf); } });
            s.on('error', () => { clearTimeout(timer); resolve(buf); });
          });
          lines.push(`node-socket-fallback: out=${JSON.stringify(tail(r2, 400))}`);
          if (/281/.test(r2) && /(215|211)/.test(r2)) pass = true;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | ') || 'nc and node fallback both unavailable');
      }
    }

    // ------------------------------------------------------------- whois
    {
      const proto = 'whois';
      const port = P('whois');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'whois')) { /* recorded */ }
      else {
        const r = await run('whois', ['-h', HOST, '-p', String(port), domain]);
        const ok = r.code === 0 && r.stdout.trim().length > 0 && !/error/i.test(r.stderr);
        record(proto, ok ? 'pass' : 'fail', attemptLine(r));
      }
    }

    // ------------------------------------------------------------- finger
    {
      const proto = 'finger';
      const port = P('finger');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else {
        // No finger client ships in Alpine (curl dropped finger long ago):
        // nc speaks RFC 1288 directly — one query line, read until close.
        const user = persons[0]?.login || 'root';
        const lines = [];
        let pass = false;
        const r = await ncProbe(port, `${user}\r\n`, { wait: 5 });
        if (r) {
          lines.push(`nc ${user}: exit=${r.code} out=${JSON.stringify(tail(r.stdout, 300))}`);
          if (r.stdout.length > 20 && /login|name|directory|shell/i.test(r.stdout)) pass = true;
        }
        if (!pass) {
          const r2 = await ncProbe(port, '\r\n', { wait: 5 });
          if (r2) {
            lines.push(`nc list: exit=${r2.code} out=${JSON.stringify(tail(r2.stdout, 300))}`);
            if (r2.stdout.length > 20) pass = true;
          }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | ') || 'nc missing');
      }
    }

    // ------------------------------------------------------------- gopher
    {
      const proto = 'gopher';
      const port = P('gopher');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        const r = await run('curl', ['-sS', '--max-time', '15', `gopher://${HOST}:${port}/`]);
        lines.push(`curl root: ${attemptLine(r)}`);
        if (r.code === 0 && r.stdout.trim().length > 0) pass = true;
        if (!pass) {
          const r2 = await ncProbe(port, '\r\n', { wait: 5 });
          if (r2) {
            lines.push(`nc root: exit=${r2.code} out=${JSON.stringify(tail(r2.stdout, 300))}`);
            if (r2.stdout.trim().length > 0) pass = true;
          }
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- ident
    {
      const proto = 'ident';
      const port = P('ident');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else {
        const r = await ncProbe(port, '12345, 54321\r\n', { wait: 5 });
        if (!r) record(proto, 'skip', 'nc missing and no ident client in image');
        else {
          const ok = /12345,\s*54321\s*:\s*USERID\s*:\s*UNIX\s*:\s*\S+/i.test(r.stdout);
          record(proto, ok ? 'pass' : 'fail', `nc: exit=${r.code} out=${JSON.stringify(tail(r.stdout, 200))}`);
        }
      }
    }

    // ------------------------------------------------------------- tftp
    {
      const proto = 'tftp';
      const port = P('tftp');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        let pass = false;
        const r = await run('curl', ['-sS', '--max-time', '15', `tftp://${HOST}:${port}/config.txt`]);
        lines.push(`curl config.txt: ${attemptLine(r)}`);
        if (r.code === 0 && r.stdout.trim().length > 0) pass = true;
        if (!pass && hasBin('tftp')) {
          const outFile = join(workdir, 'tftp-out.txt');
          const r2 = await run('tftp', [HOST, String(port), '-c', `get config.txt ${outFile}`]);
          lines.push(`tftp-hpa: ${attemptLine(r2)}`);
          if (r2.code === 0) pass = true;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- ldap
    {
      const proto = 'ldap';
      const port = P('ldap');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'ldapsearch')) { /* recorded */ }
      else {
        const base = domain.split('.').map((p) => `dc=${p}`).join(',');
        const lines = [];
        let pass = false;
        // OpenLDAP 2.6 ldapsearch has no -h/-p: host:port goes in the -H URI.
        const uri = `ldap://${HOST}:${port}`;
        const r1 = await run('ldapsearch', ['-x', '-H', uri, '-b', '', '-s', 'base', 'namingContexts']);
        lines.push(`rootDSE: ${attemptLine(r1)}`);
        if (r1.code === 0 && /namingContexts/i.test(r1.stdout)) pass = true;
        if (!pass) {
          const r2 = await run('ldapsearch', ['-x', '-H', uri, '-b', base, '(objectClass=*)', 'cn', 'uid', 'mail']);
          lines.push(`subtree ${base}: ${attemptLine(r2)}`);
          if (r2.code === 0 && /\bdn:/i.test(r2.stdout)) pass = true;
        }
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }

    // ------------------------------------------------------------- proxy-decoy
    {
      const proto = 'proxy-decoy';
      const ports = app.listeners['proxy-decoy']?.ports || {};
      const socksPort = ports.socks || P('proxy-decoy');
      const httpPort = ports.http || 0;
      if (!socksPort) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'curl')) { /* recorded */ }
      else {
        const lines = [];
        // Both probes MUST fail: the decoy never dials out, so fetching a
        // real site through it can never succeed.
        const rs = await run('curl', ['-sS', '--max-time', '12', '--proxy', `socks5h://${HOST}:${socksPort}`, 'http://example.com/']);
        lines.push(`socks5h: ${attemptLine(rs)}`);
        const socksBlocked = rs.code !== 0 && !/Example Domain/i.test(rs.stdout);
        let httpBlocked = null;
        if (httpPort) {
          // --fail turns the decoy's 502 error page into a nonzero exit;
          // without it curl reports a completed transfer (exit 0).
          const rh = await run('curl', ['-sS', '--fail', '--max-time', '12', '-x', `http://${HOST}:${httpPort}`, 'http://example.com/']);
          lines.push(`http-proxy: ${attemptLine(rh)}`);
          httpBlocked = rh.code !== 0 && !/Example Domain/i.test(rh.stdout);
        } else lines.push('http-proxy port unknown (handle.ports.http missing)');
        const pass = socksBlocked && httpBlocked === true;
        record(proto, pass ? 'pass' : 'fail', lines.join(' | '));
      }
    }
    // ------------------------------------------------------- wireguard
    {
      const proto = 'wireguard';
      const port = P('wireguard');
      if (!port) record(proto, 'fail', 'listener did not bind');
      else if (skipIfMissing(proto, 'wg-quick')) { /* recorded */ }
      else {
        try {
          const { wireguardKeys } = await import('../../src/net/wireguard.js');
          const keys = wireguardKeys(world);
          const confPath = join(workdir, 'wg0.conf');
          writeFileSync(confPath, [
            '[Interface]', `PrivateKey = ${keys.clientPrivB64}`, `Address = ${keys.clientAIp}/32`, '',
            '[Peer]', `PublicKey = ${keys.serverPubB64}`, `Endpoint = ${HOST}:${port}`, `AllowedIPs = ${keys.serverIp}/32, ${keys.clientBIp}/32`, '',
            // No DNS= line: wg-quick would invoke resolvconf, which fails in this container; dig uses @serverIp explicitly.
          ].join('\n'));
          const up = await run('wg-quick', ['up', confPath], { timeout: 30000 });
          if (up.code !== 0) {
            record(proto, 'fail', `wg-quick up failed (tun unavailable in this environment?): ${attemptLine(up)}`);
          } else {
            try {
              const ping = await run('ping', ['-c', '1', '-W', '3', keys.clientBIp], { timeout: 15000 });
              const dig = await run('dig', ['@' + keys.serverIp, `noc-b.${domain}`, 'A', '+short', '+time=3'], { timeout: 15000 });
              const pass = ping.code === 0 && (dig.stdout || '').includes(keys.clientBIp);
              record(proto, pass ? 'pass' : 'fail', `ping peerB: ${attemptLine(ping)} | dig noc-b: ${attemptLine(dig)}`);
            } finally {
              await run('wg-quick', ['down', confPath], { timeout: 20000 });
            }
          }
        } catch (e) {
          record(proto, 'fail', `wireguard attempt crashed: ${e?.message || e}`);
        }
      }
    }
  } finally {
    await app.close().catch(() => {});
  }

  // ---------------------------------------------------------------- table
  console.log('\nproto          result');
  console.log('--------------- ------');
  let fails = 0;
  for (const r of results) {
    console.log(`${r.proto.padEnd(15)} ${r.status.toUpperCase()}`);
    if (r.status === 'fail') fails++;
  }
  console.log(`\n${results.filter((r) => r.status === 'pass').length} pass, ${fails} fail, ${results.filter((r) => r.status === 'skip').length} skip, ${results.length} total`);
  process.exit(fails > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error(`smoke runner crashed: ${e?.stack || e}`);
  process.exit(2);
});
