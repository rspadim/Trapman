// IMAP4rev1 listener (port 143): Dovecot-shaped, passive and deterministic.
// Self-contained by design: the mailbox view below is a local pure function of
// `world` (same derivation style as src/estate.js mail), STARTTLS cert building
// lives in this file, and nothing here ever opens an outbound connection.
// When the estate mail store is extracted into a shared module, this local
// view should be replaced by it so HTTP archive and IMAP cannot diverge.
import { createServer } from 'node:net';
import { TLSSocket } from 'node:tls';
import { createHash, createHmac, createPrivateKey, createECDH, createSign, randomBytes, timingSafeEqual } from 'node:crypto';

const NAME = 'imap';
const LABEL = 'mail';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MAILBOXES = ['INBOX', 'Sent', 'Trash'];
const FLAG_ORDER = ['\\Answered', '\\Flagged', '\\Deleted', '\\Seen', '\\Draft'];
const FLAG_CANON = Object.fromEntries(FLAG_ORDER.map((f) => [f.toLowerCase(), f]));
const WEAK = ['password', 'letmein', 'admin123', 'qwerty', 'changeme', 'secret1', 'welcome1', 'login123'];
const WEAK_SUFFIX = ['', '1', '2024', '2025', '!'];
const TOPICS = [
  { subjects: ['Access for the weekend shift', 'Token for the read replica', 'Login does not work since Monday'], lines: ['the accounts were switched off before the new ones worked, so nobody has looked at the queue since the weekend.', 'Please check the login again before the next shift.', 'I have unlocked the account and stopped the job that kept locking it.'] },
  { subjects: ['Payout batch on hold', 'Card settlement differs again', 'Second approver needed today'], lines: ['the payout batch is on hold again because the second approver left in the autumn.', 'The amounts in the settlement are off by the same amount as last month.', 'Please compare the batch with the export I sent yesterday.'] },
  { subjects: ['Salary run, corrections', 'Payroll questions for Thursday', 'Bonus list, please check'], lines: ['please look at the corrections for the salary run before Thursday.', 'Eleven people got the old night rate in the export.', 'The corrected list is attached to the ticket, not to this mail.'] },
  { subjects: ['Old server still running', 'Backup restored to the wrong place', 'VPN profile for the new site'], lines: ['the old server is still running and still gets the nightly copy.', 'The restore went to the wrong machine and landed on a reachable host.', 'Please move the profile back to the new site before Friday.'] },
  { subjects: ['Warehouse count on Friday', 'Meeting notes from Tuesday', 'Travel receipts for October'], lines: ['the count in the warehouse is on Friday morning, as usual.', 'I went through the notes with the team yesterday and nothing is open.', 'Please send the receipts to the office before the end of the month.'] },
];

export function normalizeLogin(login) {
  const s = String(login ?? '').trim().toLowerCase();
  const at = s.lastIndexOf('@');
  return (at >= 0 ? s.slice(0, at) : s).trim();
}

// The derived decoy password (docs/specs/mail.md section 1.2): a secret-derived
// weak word plus suffix. Exported for tests; the value itself never leaves here
// except as a censor mark in events.
export function decoyPw(world, login) {
  const key = normalizeLogin(login);
  const pickFrom = (list, ...keys) => (world?.pick ? world.pick(list, ...keys) : list[hashInt(list.length, ...keys)]);
  return pickFrom(WEAK, 'mailpw-w', key) + pickFrom(WEAK_SUFFIX, 'mailpw-s', key);
}

function hashInt(max, ...keys) {
  const d = createHmac('sha256', 'imap-fallback').update(JSON.stringify(keys)).digest();
  return d.readUInt32BE(0) % Math.max(1, max);
}
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  if (x.length !== y.length) { const z = Buffer.alloc(Math.max(x.length, y.length, 1)); timingSafeEqual(z, z); return false; }
  return timingSafeEqual(x, y);
}
const pad2 = (n) => String(n).padStart(2, '0');
function fmtRfc5322(date) {
  const d = date instanceof Date ? date : new Date(date);
  return `${DAYS[d.getUTCDay()]}, ${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}
function fmtInternalDate(date) {
  const d = date instanceof Date ? date : new Date(date);
  return `${pad2(d.getUTCDate())}-${MONTHS[d.getUTCMonth()]}-${d.getUTCFullYear()} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}
function cleanHeader(v) { return String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '?').trim(); }
function quoteStr(v) { return `"${cleanHeader(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`; }
function clientKey(ip) {
  const s = String(ip || '');
  if (!s.includes(':')) return s.replace(/^::ffff:/, '');
  const plain = s.replace(/^::ffff:/, '');
  const [head, tail] = plain.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');

// ---------------------------------------------------------------------------
// STARTTLS: deterministic ECDSA P-256 self-signed cert, built in-module.
// Private scalar = HMAC(secret-based world derivation), so the fingerprint is
// stable across restarts for the same secret. If anything throw, the caller
// omits STARTTLS from CAPABILITY entirely (never advertise-and-stall).
function derLen(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
const derSeq = (...parts) => tlv(0x30, Buffer.concat(parts));
const derSet = (...parts) => tlv(0x31, Buffer.concat(parts));
const derOid = (nums) => {
  const out = [40 * nums[0] + nums[1]];
  for (const n of nums.slice(2)) { const b = [n & 0x7f]; for (let v = n >> 7; v > 0; v >>= 7) b.unshift(0x80 | (v & 0x7f)); out.push(...b); }
  return tlv(0x06, Buffer.from(out));
};
const derInt = (buf) => { let b = Buffer.from(buf); while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(0x02, b); };
const derUtf8 = (s) => tlv(0x0c, Buffer.from(String(s), 'utf8'));
const derOctet = (c) => tlv(0x04, c);
const derBit = (c, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), c]));
const derExplicit = (n, c) => tlv(0xa0 + n, c);
function derTime(date) {
  const d = new Date(date), y = d.getUTCFullYear();
  const p = (n, l = 2) => String(n).padStart(l, '0');
  const body = y >= 1950 && y < 2050
    ? `${p(y % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`
    : `${p(y, 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tlv(y >= 1950 && y < 2050 ? 0x17 : 0x18, Buffer.from(body, 'ascii'));
}
function pem(label, der) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}
function buildTls(world, mailHost, company, epochMs) {
  if (!world?.hex) throw new Error('world.hex required for deterministic TLS key');
  const ORDER = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
  const raw = BigInt('0x' + world.hex(64, 'tls-key', 'mail'));
  const scalar = (raw % (ORDER - 1n)) + 1n;
  const dBuf = Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(dBuf);
  const pub = ecdh.getPublicKey(); // 0x04 || X || Y
  const b64url = (b) => Buffer.from(b).toString('base64url');
  const priv = createPrivateKey({ key: { kty: 'EC', crv: 'P-256', d: b64url(dBuf), x: b64url(pub.subarray(1, 33)), y: b64url(pub.subarray(33, 65)) }, format: 'jwk' });
  const key = pem('PRIVATE KEY', priv.export({ type: 'pkcs8', format: 'der' }));
  const sigAlg = derSeq(derOid([1, 2, 840, 10045, 4, 3, 2]));
  const spki = derSeq(derSeq(derOid([1, 2, 840, 10045, 2, 1]), derOid([1, 2, 840, 10045, 3, 1, 7])), derBit(pub));
  const name = derSeq(
    derSet(derSeq(derOid([2, 5, 4, 3]), derUtf8(mailHost))),
    derSet(derSeq(derOid([2, 5, 4, 10]), derUtf8(company || 'Mail'))),
  );
  const ski = createHash('sha1').update(pub).digest();
  const ext = (oidNums, valueDer, critical = false) => derSeq(derOid(oidNums), ...(critical ? [tlv(0x01, Buffer.from([0xff]))] : []), derOctet(valueDer));
  const exts = derSeq(
    ext([2, 5, 29, 19], derSeq(), true),
    ext([2, 5, 29, 17], derSeq(tlv(0x82, Buffer.from(mailHost, 'ascii')))),
    ext([2, 5, 29, 15], derBit(Buffer.from([0x80]), 7), true),
    ext([2, 5, 29, 37], derSeq(derOid([1, 3, 6, 1, 5, 5, 7, 3, 1]))),
    ext([2, 5, 29, 14], derOctet(ski)),
    ext([2, 5, 29, 35], derSeq(tlv(0x80, ski))),
  );
  const serial = Buffer.from(world.hex(16, 'tls-serial', 'mail') || '01', 'hex');
  const tbs = derSeq(
    derExplicit(0, derInt(Buffer.from([2]))),
    derInt(serial),
    sigAlg,
    name,
    derSeq(derTime(epochMs - 365 * 86400e3), derTime(epochMs + 730 * 86400e3)),
    name,
    spki,
    derExplicit(3, exts),
  );
  const signer = createSign('SHA256');
  signer.update(tbs); signer.end();
  const sig = signer.sign(priv);
  const cert = pem('CERTIFICATE', derSeq(tbs, sigAlg, derBit(sig)));
  return { key, cert };
}

// ---------------------------------------------------------------------------
// Buffered socket reader: line mode and exact-byte (literal) mode share one
// buffer, so pipelining and literals containing CRLF both work.
class Reader {
  constructor(sock, onActivity) {
    this.sock = sock; this.buffer = Buffer.alloc(0); this.closed = false;
    this.waiters = new Set(); this.onActivity = onActivity;
    this._onData = (chunk) => { this.onActivity?.(); this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : Buffer.from(chunk); this._wake(); };
    this._onGone = () => { this.closed = true; this._wake(); };
    sock.on('data', this._onData);
    sock.on('end', this._onGone); sock.on('close', this._onGone); sock.on('error', this._onGone);
  }
  _wake() { for (const r of this.waiters) r(); this.waiters.clear(); }
  _wait() { return new Promise((r) => this.waiters.add(r)); }
  detach() {
    this.sock.removeListener('data', this._onData);
    this.sock.removeListener('end', this._onGone);
    this.sock.removeListener('close', this._onGone);
    this.sock.removeListener('error', this._onGone);
  }
  unread(buf) { this.buffer = Buffer.concat([Buffer.from(buf), this.buffer]); }
  async readLine(maxBytes) {
    for (;;) {
      const i = this.buffer.indexOf(0x0a);
      if (i >= 0) {
        let line = this.buffer.subarray(0, i);
        if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, -1);
        this.buffer = this.buffer.subarray(i + 1);
        return Buffer.from(line);
      }
      if (this.buffer.length > maxBytes) { const e = new Error('line too long'); e.code = 'LINE_TOO_LONG'; throw e; }
      if (this.closed) { const e = new Error('eof'); e.code = 'EOF'; throw e; }
      await this._wait();
    }
  }
  async readLineWithTimeout(maxBytes, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const i = this.buffer.indexOf(0x0a);
      if (i >= 0) {
        let line = this.buffer.subarray(0, i);
        if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, -1);
        this.buffer = this.buffer.subarray(i + 1);
        return Buffer.from(line);
      }
      if (this.buffer.length > maxBytes) { const e = new Error('line too long'); e.code = 'LINE_TOO_LONG'; throw e; }
      if (this.closed) { const e = new Error('eof'); e.code = 'EOF'; throw e; }
      const remain = deadline - Date.now();
      if (remain <= 0) return null;
      let timer = null;
      await Promise.race([this._wait(), new Promise((r) => { timer = setTimeout(r, remain); })]);
      if (timer) clearTimeout(timer);
    }
  }
  async readExact(n) {
    while (this.buffer.length < n) {
      if (this.closed) { const e = new Error('eof'); e.code = 'EOF'; throw e; }
      await this._wait();
    }
    const out = this.buffer.subarray(0, n);
    this.buffer = this.buffer.subarray(n);
    return Buffer.from(out);
  }
}

class CmdError extends Error {
  constructor(word, message, code) { super(message); this.word = word; this.code = code; }
}

// ---------------------------------------------------------------------------
// Tokenizer over a logical line where literals are \\u0001<idx>\\u0002 islands.
function expandPlaceholders(s, literals) {
  return String(s).replace(/\x01(\d+)\x02/g, (_, i) => (literals[Number(i)] ?? Buffer.alloc(0)).toString('latin1'));
}
function tokenize(str, literals) {
  let i = 0; const n = str.length;
  const skip = () => { while (i < n && (str[i] === ' ' || str[i] === '\t')) i++; };
  function parseOne() {
    skip(); if (i >= n) return null;
    const c = str[i];
    if (c === '(') {
      i++; const items = [];
      for (;;) { skip(); if (i >= n) throw new CmdError('BAD', 'Unbalanced parenthesis'); if (str[i] === ')') { i++; break; } items.push(parseOne()); }
      return { kind: 'list', items, value: '' };
    }
    if (c === '"') {
      i++; let out = '', closed = false;
      while (i < n) { const ch = str[i]; if (ch === '\\' && i + 1 < n) { out += str[i + 1]; i += 2; continue; } if (ch === '"') { i++; closed = true; break; } out += ch; i++; }
      if (!closed) throw new CmdError('BAD', 'Unterminated quoted string');
      return { kind: 'string', value: expandPlaceholders(out, literals) };
    }
    if (str[i] === '\x01') {
      const j = str.indexOf('\x02', i);
      if (j < 0) throw new CmdError('BAD', 'Bad literal');
      const idx = Number(str.slice(i + 1, j)); i = j + 1;
      const lit = literals[idx] ?? Buffer.alloc(0);
      return { kind: 'literal', value: lit.toString('latin1'), literal: lit };
    }
    let out = '';
    while (i < n) {
      const ch = str[i];
      if (ch === ' ' || ch === '\t' || ch === '(' || ch === ')' || ch === '"') break;
      if (ch === '\x01') { const j = str.indexOf('\x02', i); if (j < 0) break; out += (literals[Number(str.slice(i + 1, j))] ?? Buffer.alloc(0)).toString('latin1'); i = j + 1; continue; }
      out += ch; i++;
    }
    return { kind: 'atom', value: out };
  }
  const out = [];
  for (;;) { skip(); if (i >= n) break; const t = parseOne(); if (t) out.push(t); }
  return out;
}
const tokVal = (t) => (t ? String(t.value ?? '') : '');
function flattenValues(tokens) {
  const out = [];
  for (const t of tokens || []) { if (t.kind === 'list') out.push(...flattenValues(t.items)); else out.push(t); }
  return out;
}

// ---------------------------------------------------------------------------
// Local deterministic mailbox view. Pure functions of world + box + index
// (UID == 1-based sequence index, oldest first), mirroring the estate mail
// derivations in spirit/namespaces without importing estate.js.
function makeStore(world, cfg, mailHost) {
  const W = {
    hex: (n, ...k) => (world.hex ? world.hex(n, ...k) : createHmac('sha256', 'imap').update(JSON.stringify([n, ...k])).digest('hex').slice(0, n)),
    int: (max, ...k) => (world.int ? world.int(max, ...k) : hashInt(max, ...k)),
    pick: (list, ...k) => (world.pick ? world.pick(list, ...k) : list[hashInt(list.length, ...k)]),
    chance: (p, ...k) => (world.chance ? world.chance(p, ...k) : hashInt(1000000, ...k) < p * 1e6),
  };
  const epochMs = Number(world.epoch) || Date.UTC(2026, 0, 1);
  const personOf = (...key) => {
    try { if (world.one) return world.one(...key); } catch { /* fall through */ }
    try { if (world.person) return world.person(W.int(9000, ...key)); } catch { /* fall through */ }
    const n = W.int(9000, ...key);
    return { name: `User ${n}`, login: `user${n}`, email: `user${n}@${world.base || cfg.domain || 'localhost'}`, team: '' };
  };
  const staff = (box) => {
    try { if (world.member) return world.member(LABEL, box, LABEL, 'user', box); } catch { /* fall through */ }
    return personOf(LABEL, 'user', box);
  };
  const countOverride = Number(cfg.imapMessageCount ?? cfg.mailMessageCount);
  function countFor(boxNum) {
    if (Number.isFinite(countOverride)) return Math.max(0, Math.floor(countOverride));
    try { return Math.max(0, Math.floor(world.size ? world.size(900, 260, LABEL, 'box', boxNum) : 900)); }
    catch { return 900; }
  }
  function headsCount() {
    try { const h = world.heads ? world.heads(LABEL, 4180) : 4180; return Math.max(1, Math.floor(h) || 4180); }
    catch { return 4180; }
  }
  let loginMap = null;
  function resolveLogin(login) {
    const local = normalizeLogin(login);
    if (!local) return null;
    if (!loginMap) {
      loginMap = new Map();
      const heads = headsCount();
      for (let box = 1; box <= heads; box++) {
        const p = staff(box);
        const key = normalizeLogin(p.login || '');
        if (key && !loginMap.has(key)) loginMap.set(key, { box, person: p });
      }
    }
    return loginMap.get(local) || null;
  }
  const cache = new Map();
  function messageAt(box, i) {
    const key = `${box}:${i}`;
    let m = cache.get(key);
    if (m) return m;
    const owner = staff(box);
    const sender = personOf(LABEL, 'from', box, i);
    const t = TOPICS[(box + i) % TOPICS.length];
    let subject = W.pick(t.subjects, LABEL, 'subj', box, i);
    if (i > 0 && W.chance(0.25, 'mail-re', box, i) && !/^re:/i.test(subject)) subject = `Re: ${subject}`;
    let dateIso;
    try { dateIso = world.nth ? world.nth(i, 0.8, LABEL, LABEL, box) : new Date(epochMs - i * 0.8 * 86400e3).toISOString(); }
    catch { dateIso = new Date(epochMs - i * 0.8 * 86400e3).toISOString(); }
    const date = new Date(Date.parse(dateIso));
    const safeDate = Number.isNaN(date.getTime()) ? new Date(epochMs - i * 0.8 * 86400e3) : date;
    const who = personOf(LABEL, 'cc', box, i);
    let sys = 'mailbox'; try { sys = world.system ? world.system(LABEL, 'mail', box, i) : sys; } catch { /* keep */ }
    let town = 'town'; try { town = world.city ? world.city(LABEL, 'mc', box, i) : town; } catch { /* keep */ }
    const hi = W.pick([`Hello,`, `Hi ${String(owner.name || '').split(' ')[0]},`, `Good morning,`], LABEL, 'hi', box, i);
    const story = W.pick(t.lines, LABEL, 'story', box, i);
    const body =
      `${hi}\r\n\r\n${story}\r\n\r\n` +
      `I went through it with ${who.name} yesterday. The pattern is always the same: it starts after the nightly run, ` +
      `it is worst between two and four, and by the time the first shift looks at it everything seems normal again.\r\n\r\n` +
      `The queue for ${sys} in ${town} is the one to watch. If anything changes, write back on this thread and keep the subject.\r\n\r\n` +
      `Regards,\r\n${sender.name}\r\n${sender.team || ''}, ${town}\r\n`;
    const msgId = `<${W.hex(24, 'msgid', box, i)}@${mailHost}>`;
    const headers = [
      ['From', `${sender.name} <${sender.email}>`],
      ['To', `${owner.name} <${owner.email}>`],
      ['Subject', subject],
      ['Date', fmtRfc5322(safeDate)],
      ['Message-ID', msgId],
      ['MIME-Version', '1.0'],
      ['Content-Type', 'text/plain; charset="utf-8"'],
    ];
    const headerText = headers.map(([k, v]) => `${k}: ${cleanHeader(v)}`).join('\r\n');
    const rendered = `${headerText}\r\n\r\n${body}`;
    m = {
      box, i, uid: i + 1, date: safeDate, dateText: fmtRfc5322(safeDate),
      from: sender, to: owner, subject: cleanHeader(subject), body, headers, headerText,
      rendered, size: Buffer.byteLength(rendered, 'utf8'), messageId: msgId,
    };
    if (cache.size >= 1000) cache.delete(cache.keys().next().value);
    cache.set(key, m);
    return m;
  }
  const uidvalidityFor = (keyName) => 1700000000 + W.int(100000000, 'uidvalidity', keyName);
  return { W, staff, countFor, resolveLogin, messageAt, uidvalidityFor, epochMs };
}

// ---------------------------------------------------------------------------
function parseSeqSet(str, count) {
  const s = String(str || '').trim();
  if (!s || s.length > 200) throw new CmdError('BAD', 'Invalid messageset');
  const out = new Set();
  let sawOutOfRange = false;
  for (const part of s.split(',')) {
    const m = /^(\d+|\*):(\d+|\*)$/.exec(part.trim());
    const single = /^(\d+|\*)$/.exec(part.trim());
    const val = (v) => (v === '*' ? count : Number(v));
    if (m) {
      let a = val(m[1]), b = val(m[2]);
      if (a < 1 || b < 1 || a > count + 1 || b > count + 1) { /* clamp below */ }
      if (a > b) [a, b] = [b, a];
      if (a > count || b < 1) sawOutOfRange = true;
      for (let v = Math.max(1, a); v <= Math.min(count, b); v++) out.add(v);
      if (b > count || a < 1) sawOutOfRange = true;
    } else if (single) {
      const v = val(single[1]);
      if (v >= 1 && v <= count) out.add(v); else sawOutOfRange = true;
    } else throw new CmdError('BAD', 'Invalid messageset');
  }
  return { uids: [...out].sort((a, b) => a - b), sawOutOfRange };
}
function splitTopLevel(str) {
  const items = []; let depthP = 0, depthB = 0, quote = false, cur = '';
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) { cur += ch; if (ch === '\\' && i + 1 < str.length) cur += str[++i]; else if (ch === '"') quote = false; continue; }
    if (ch === '"') { quote = true; cur += ch; continue; }
    if (ch === '(') depthP++; else if (ch === ')') depthP--;
    else if (ch === '[') depthB++; else if (ch === ']') depthB--;
    if ((ch === ' ' || ch === '\t') && depthP === 0 && depthB === 0) { if (cur) items.push(cur); cur = ''; }
    else cur += ch;
  }
  if (cur) items.push(cur);
  return items;
}
function parseFetchItems(str) {
  let s = String(str || '').trim();
  if (!s) throw new CmdError('BAD', 'Missing FETCH items');
  if (s.startsWith('(')) {
    let depth = 0, end = -1;
    for (let i = 0; i < s.length; i++) { if (s[i] === '(') depth++; else if (s[i] === ')' && --depth === 0) { end = i; break; } }
    if (end < 0) throw new CmdError('BAD', 'Unbalanced FETCH items');
    s = s.slice(1, end).trim();
    if (!s) throw new CmdError('BAD', 'Missing FETCH items');
  }
  const rawItems = splitTopLevel(s);
  const macros = {
    ALL: ['FLAGS', 'INTERNALDATE', 'RFC822.SIZE', 'ENVELOPE'],
    FAST: ['FLAGS', 'INTERNALDATE', 'RFC822.SIZE'],
    FULL: ['FLAGS', 'INTERNALDATE', 'RFC822.SIZE', 'ENVELOPE', 'BODY[]'],
  };
  const descriptors = [];
  for (let raw of rawItems) {
    const up = raw.toUpperCase();
    if (macros[up]) { for (const m of macros[up]) descriptors.push(parseFetchItem(m)); continue; }
    descriptors.push(parseFetchItem(raw));
  }
  return descriptors;
}
function parseFetchItem(raw) {
  const up = String(raw).trim().toUpperCase();
  if (/^(FLAGS|INTERNALDATE|RFC822\.SIZE|UID|ENVELOPE)$/.test(up)) return { kind: 'simple', name: up, raw };
  if (up === 'RFC822') return { kind: 'body', name: 'BODY[]', section: 'ALL', peek: false, raw };
  const m = /^BODY(\.PEEK)?(?:\[([^\]]*)\])?(?:<(\d+)(?:\.(\d+))?>)?$/.exec(up);
  if (!m) throw new CmdError('BAD', `Unknown FETCH item ${cleanHeader(raw).slice(0, 60)}`);
  const peek = !!m[1];
  if (m[2] === undefined) throw new CmdError('BAD', `Unsupported FETCH item ${cleanHeader(raw).slice(0, 60)}`);
  const sectionRaw = m[2].trim();
  const partial = m[3] !== undefined ? { start: Number(m[3]), count: m[4] !== undefined ? Number(m[4]) : undefined } : null;
  if (sectionRaw === '') return { kind: 'body', name: `BODY${peek ? '.PEEK' : ''}[]`, section: 'ALL', peek, partial, raw };
  if (sectionRaw === 'HEADER') return { kind: 'body', name: `BODY${peek ? '.PEEK' : ''}[HEADER]`, section: 'HEADER', peek, partial, raw };
  if (sectionRaw === 'TEXT') return { kind: 'body', name: `BODY${peek ? '.PEEK' : ''}[TEXT]`, section: 'TEXT', peek, partial, raw };
  const hf = /^HEADER\.FIELDS(?:\s*\(([^)]*)\))?$/.exec(sectionRaw);
  if (hf) {
    if (!hf[1]) throw new CmdError('BAD', 'BODY[HEADER.FIELDS] requires a field list');
    const fields = hf[1].split(/\s+/).filter(Boolean).map((f) => f.toUpperCase());
    return { kind: 'body', name: `BODY${peek ? '.PEEK' : ''}[HEADER.FIELDS (${fields.join(' ')})]`, section: 'HEADER.FIELDS', fields, peek, partial, raw };
  }
  throw new CmdError('BAD', `Unsupported FETCH item ${cleanHeader(raw).slice(0, 60)}`);
}
function envelopeOf(msg) {
  const addr = (p) => {
    if (!p) return 'NIL';
    const email = String(p.email || p.login || '');
    const at = email.lastIndexOf('@');
    const local = at >= 0 ? email.slice(0, at) : email;
    const host = at >= 0 ? email.slice(at + 1) : 'localhost';
    return `((${quoteStr(cleanHeader(p.name || ''))} NIL ${quoteStr(local)} ${quoteStr(host)}))`;
  };
  return `(${quoteStr(msg.dateText)} ${quoteStr(msg.subject)} ${addr(msg.from)} ${addr(msg.from)} NIL ${addr(msg.to)} NIL NIL NIL ${quoteStr(msg.messageId)})`;
}
function normalizeMailbox(name) {
  const s = String(name || '').trim().replace(/\/+$/, '');
  const low = s.toLowerCase();
  if (low === 'inbox') return 'INBOX';
  if (low === 'sent') return 'Sent';
  if (low === 'trash') return 'Trash';
  return null;
}
function wildcardMatch(pattern, name) {
  if (pattern === '') return false;
  const re = new RegExp('^' + pattern.split('*').map((p) => p.split('%').map((q) => q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[^/.]*')).join('.*') + '$', 'i');
  return re.test(name);
}

export default {
  name: NAME,
  defaultPort: 143,
  transport: 'tcp',
  async start(ctx = {}) {
    const world = ctx.world;
    if (!world) throw new Error('imap: ctx.world is required');
    const cfg = ctx.cfg || ctx.config || {};
    const descriptor = { name: NAME, defaultPort: 143, transport: 'tcp' };
    const pickNum = (...vals) => { for (const v of vals) { const n = Number(v); if (Number.isFinite(n)) return n; } return undefined; };
    const port = pickNum(ctx.port, ctx.listenPort, cfg.net?.ports?.imap, cfg.ports?.imap, cfg.imapPort, cfg.imap?.port, descriptor.defaultPort);
    const host = ctx.host || cfg.net?.host || cfg.host || '127.0.0.1';
    const domain = cfg.domain || world.base || 'localhost';
    const company = cfg.company || world.company || 'Tarnwick Freight';
    let mailHost = `mail.${domain}`;
    try { if (world.hostName) mailHost = world.hostName(LABEL); } catch { /* keep */ }
    const store = makeStore(world, cfg, mailHost);
    const version = (() => { try { return world.pick ? world.pick(['2.3.21', '2.4.1'], 'dovecot-version') : '2.3.21'; } catch { return '2.3.21'; } })();
    const epochMs = store.epochMs;
    let tlsCred = null;
    try { tlsCred = buildTls(world, mailHost, company, epochMs); } catch { tlsCred = null; }
    const caps = (tlsOn) => `IMAP4rev1${tlsCred && !tlsOn ? ' STARTTLS' : ''} CHILDREN IDLE LOGIN-REFERRALS MULTIAPPEND UNSELECT UIDPLUS LITERAL+ AUTH=PLAIN AUTH=LOGIN ID`;
    const lineMax = pickNum(cfg.imapLineMax, cfg.lineMax) || 8192;
    const maxLiteral = Math.floor(pickNum(cfg.mailMaxBytes, cfg.imapMaxBytes, cfg.maxBytes) || 2097152);
    const maxCommands = Math.floor(pickNum(cfg.imapMaxCommands) || 500);
    const idleMs = pickNum(cfg.net?.idleMs, cfg.idleMs, cfg.imapIdleMs, ctx.idleMs) ?? 120000;
    const absoluteMs = pickNum(cfg.net?.absoluteMs, cfg.absoluteMs) ?? 600000;
    const baseDelayMs = pickNum(cfg.delayMs);
    const emitFn = typeof ctx.emit === 'function' ? ctx.emit : (ctx.events?.emit || ctx.events?.record || ctx.telemetry?.record || ctx.record || null);
    const captureFn = typeof ctx.capture === 'function' ? ctx.capture : (ctx.capture?.record || null);
    const censorObj = ctx.censor || null;
    const censorText = (v) => { try { return censorObj?.text ? censorObj.text(String(v ?? '')) : String(v ?? ''); } catch { return String(v ?? ''); } };
    const passMark = (pw) => {
      if (!pw) return '';
      try { if (world.isToken && world.isToken(pw)) return pw; } catch { /* ignore */ }
      try { if (censorObj?.mark) return censorObj.mark(pw); } catch { /* ignore */ }
      try { return `[hidden:${world.hex(10, 'censor', pw)}]`; } catch { return `[hidden:${createHash('sha256').update(String(pw)).digest('hex').slice(0, 10)}]`; }
    };
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    async function tarpitWait(kind) {
      try {
        const t = ctx.tarpit;
        if (t && typeof t.delay === 'function') { const r = t.delay(kind); if (r && typeof r.then === 'function') await r; else if (Number.isFinite(Number(r))) await sleep(Number(r)); return; }
        if (typeof ctx.delay === 'function') { const r = ctx.delay(kind); if (r && typeof r.then === 'function') await r; else if (Number.isFinite(Number(r))) await sleep(Number(r)); return; }
      } catch { /* fall through to local delay */ }
      if (baseDelayMs === 0) return;
      if (kind === 'auth') {
        const explicit = pickNum(cfg.authDelayMs);
        await sleep(explicit !== undefined ? Math.random() * explicit : 800 + Math.random() * 1700);
      } else if (kind === 'greeting') await sleep(200 + Math.random() * 1300);
    }
    function sidFor(ip) {
      try { if (typeof ctx.sidFor === 'function') return ctx.sidFor(ip); } catch { /* ignore */ }
      try { return world.hex(8, 'sid', clientKey(plainIp(ip))); } catch { return '00000000'; }
    }
    function allowed(ip) {
      try {
        if (typeof ctx.allow === 'function' && ctx.allow(ip) === false) return false;
        if (ctx.tarpit && typeof ctx.tarpit.allow === 'function' && ctx.tarpit.allow(ip) === false) return false;
      } catch { /* a broken gate must not crash the listener */ }
      return true;
    }
    const flood = new Map();
    function floodOk(session, method) {
      if (method !== 'NOOP' && method !== 'FETCH') return true;
      const now = Date.now(), key = `${session.sid}:${method}`;
      let rec = flood.get(key);
      if (!rec || now - rec.at >= 60000) { rec = { at: now, n: 0 }; flood.set(key, rec); }
      rec.n++;
      if (flood.size > 10000) flood.delete(flood.keys().next().value);
      return rec.n <= 20;
    }

    const sessions = new Set();
    let connSeq = 0;

    function checkToken(pw) {
      try {
        if (!(world.isToken && world.isToken(pw))) return null;
        let sid = null;
        try { sid = world.tokens?.whose ? world.tokens.whose(pw) : null; } catch { sid = null; }
        if (!sid) { try { sid = world.checkCred ? world.checkCred(LABEL, pw) : null; } catch { sid = null; } }
        return sid ? String(sid) : null;
      } catch { return null; }
    }
    async function tryAuth(session, rawUser, rawPass) {
      const user = normalizeLogin(rawUser);
      const pw = String(rawPass ?? '');
      await tarpitWait('auth'); // identical delay on success and failure
      const resolved = user ? store.resolveLogin(user) : null;
      const issuer = checkToken(pw);
      let ok = false;
      if (resolved) {
        if (issuer) ok = true;
        else if (safeEq(pw, decoyPw(world, user))) ok = true;
      }
      return { ok, resolved, user, issuer: ok && issuer ? issuer : null, passMark: passMark(pw) };
    }

    // -- logical line reader (handles synchronising literals) ----------------
    async function readLogical(session) {
      const segments = []; const literals = [];
      let line = await session.reader.readLine(lineMax);
      let firstLine = null;
      for (;;) {
        const text = line.toString('latin1');
        if (firstLine === null) firstLine = text;
        const m = /\{(\d+)(\+)?\}[ \t]*$/.exec(text);
        let isLiteral = false;
        if (m && m.index > 0 && (text[m.index - 1] === ' ' || text[m.index - 1] === '\t' || text[m.index - 1] === '(')) {
          let quotes = 0;
          for (let i = 0; i < m.index; i++) { if (text[i] === '\\') i++; else if (text[i] === '"') quotes++; }
          if (quotes % 2 === 0) isLiteral = true;
        }
        if (!isLiteral) { segments.push({ text }); break; }
        const size = Number(m[1]);
        if (!Number.isSafeInteger(size) || size > maxLiteral) {
          const e = new Error('literal too big'); e.code = 'LITERAL_TOO_BIG'; e.firstLine = firstLine; throw e;
        }
        segments.push({ text: text.slice(0, m.index) });
        if (!m[2]) await writeRaw(session, '+ Ready for literal data\r\n');
        const lit = await session.reader.readExact(size);
        literals.push(lit);
        segments.push({ literal: literals.length - 1 });
        line = await session.reader.readLine(lineMax);
      }
      let logical = '';
      for (const seg of segments) logical += seg.text !== undefined ? seg.text : `\x01${seg.literal}\x02`;
      return { logical, literals };
    }
    function writeRaw(session, data) {
      const sock = session.socket;
      if (!sock || sock.destroyed) return Promise.resolve();
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
      session.cmdBytes += buf.length;
      return new Promise((resolve) => { try { sock.write(buf, () => resolve()); } catch { resolve(); } });
    }

    function flagsOf(session, uid) {
      const sel = session.selected;
      if (!sel) return new Set();
      let set = sel.overlay.get(uid);
      if (!set) {
        set = new Set();
        const i = uid - 1;
        if (store.W.chance(0.6, 'seen', sel.box, i)) set.add('\\Seen');
        if (store.W.chance(0.05, 'flagged', sel.box, i)) set.add('\\Flagged');
        if (store.W.chance(0.1, 'answered', sel.box, i)) set.add('\\Answered');
        if (store.W.chance(0.02, 'draft', sel.box, i)) set.add('\\Draft');
        sel.overlay.set(uid, set);
      }
      return set;
    }
    const flagsText = (set) => `(${FLAG_ORDER.filter((f) => set.has(f)).join(' ')})`;

    async function handle(session) {
      const sock = session.socket;
      session.idleTimer = null; session.absTimer = null;
      const armIdle = () => {
        if (session.idleTimer) clearTimeout(session.idleTimer);
        if (!idleMs || idleMs <= 0) return;
        const delay = session.idling ? Math.max(0, session.idleDeadline - Date.now()) : idleMs;
        session.idleTimer = setTimeout(() => {
          if (session.idling && Date.now() < session.idleDeadline) { armIdle(); return; }
          try { session.socket.destroy(); } catch { /* ignore */ }
        }, Math.min(delay, idleMs));
        session.idleTimer.unref?.();
      };
      session.armIdle = armIdle;
      session.reader = new Reader(sock, armIdle);
      if (absoluteMs > 0) { session.absTimer = setTimeout(() => { try { session.socket.destroy(); } catch { /* ignore */ } }, absoluteMs); session.absTimer.unref?.(); }
      armIdle();
      const emit = (ev) => {
        try { emitFn?.(ev); } catch { /* telemetry must never break a session */ }
        try { captureFn?.({ ts: ev.ts, rid: ev.rid, sid: ev.sid, ip: ev.ip, port: actualPort, conn: session.connId, proto: 'imap', ...ev }); } catch { /* ignore */ }
      };
      const emitCmd = (method, word, extra = {}) => {
        if (!floodOk(session, method)) return;
        const status = word === 'OK' ? 200 : word === 'BAD' ? 400 : 500;
        const detail = { cmd: extra.cmd || method, tag: extra.tag, user: extra.user ?? (session.user ? censorText(session.user) : undefined),
          passMark: extra.passMark, authOk: extra.authOk, attempt: extra.attempt, mailbox: extra.mailbox || session.selected?.name || 'INBOX',
          uids: extra.uids, search: extra.search, dataBytes: extra.dataBytes, dataSha256: extra.dataSha256, subject: extra.subject,
          issuer: extra.issuer };
        for (const k of Object.keys(detail)) if (detail[k] === undefined) delete detail[k];
        emit({
          ts: Date.now(), rid: session.rid, sid: session.sid, ip: session.key, proto: 'imap', host: LABEL,
          method, path: extra.path || (session.selected ? `/mailbox/${session.selected.box}` : session.box ? `/mailbox/${session.box}` : '/'),
          status, bytes: session.cmdBytes, auth: !!session.user, tls: session.tls ? 'starttls' : (session.tlsFailed ? 'failed' : 'plain'),
          ...detail, extra: detail,
        });
      };
      try {
        await tarpitWait('greeting');
        if (sock.destroyed) return;
        await writeRaw(session, `* OK [CAPABILITY ${caps(false)}] Dovecot ready.\r\n`);
        emitCmd('CONNECT', 'OK', { cmd: 'CONNECT' });
        let cmdCount = 0;
        while (!session.socket.destroyed) {
          session.cmdBytes = 0;
          if (++cmdCount > maxCommands) { await writeRaw(session, '* BAD Too many commands\r\n'); break; }
          let logical, literals;
          try { ({ logical, literals } = await readLogical(session)); }
          catch (e) {
            if (e.code === 'LINE_TOO_LONG') { await writeRaw(session, '* BAD Line too long\r\n'); }
            else if (e.code === 'LITERAL_TOO_BIG') {
              const tag = String(e.firstLine || '').split(/\s+/)[0] || '*';
              await writeRaw(session, /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/.test(tag) ? `${tag} NO [TOOBIG] Message too big\r\n` : '* NO [TOOBIG] Message too big\r\n');
            }
            break;
          }
          if (!logical.trim()) continue;
          const sp1 = logical.indexOf(' ');
          const tag = sp1 < 0 ? logical.trim() : logical.slice(0, sp1);
          if (!/^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$/.test(tag) || tag === '*') { await writeRaw(session, '* BAD Invalid tag\r\n'); continue; }
          const afterTag = sp1 < 0 ? '' : logical.slice(sp1 + 1).trimStart();
          const sp2 = afterTag.indexOf(' ');
          let cmdWord = (sp2 < 0 ? afterTag : afterTag.slice(0, sp2)).toUpperCase();
          let argStr = sp2 < 0 ? '' : afterTag.slice(sp2 + 1);
          if (!cmdWord) { await writeRaw(session, `${tag} BAD Invalid command\r\n`); continue; }
          const reply = async (word, msg, code) => { await writeRaw(session, `${tag} ${word}${code ? ` [${code}]` : ''} ${msg}\r\n`); return word; };
          let result = { word: 'OK', extra: { tag, cmd: cmdWord } };
          let closeAfter = false;
          try {
            result = await dispatch(session, { tag, cmdWord, argStr, literals, reply, emitCmd });
            closeAfter = !!result?.close;
          } catch (e) {
            if (e && e.code === 'EOF') break;
            if (e instanceof CmdError) { result = { word: e.word, extra: { tag, cmd: cmdWord } }; await reply(e.word, e.message, e.code && e.word !== 'BAD' ? e.code : undefined); }
            else { result = { word: 'BAD', extra: { tag, cmd: cmdWord } }; try { await reply('BAD', 'Internal error'); } catch { /* ignore */ } }
          }
          emitCmd(result?.extra?.method || cmdWord, result?.word || 'OK', { tag, cmd: cmdWord, ...(result?.extra || {}) });
          if (closeAfter) break;
        }
      } catch { /* EOF / socket errors end the session quietly */ }
      finally {
        if (session.idleTimer) clearTimeout(session.idleTimer);
        if (session.absTimer) clearTimeout(session.absTimer);
        sessions.delete(session);
        try { if (!session.socket.destroyed) session.socket.end(); } catch { /* ignore */ }
      }
    }

    async function dispatch(session, d) {
      const { tag, cmdWord, reply } = d;
      let argStr = d.argStr;
      let uidMode = false;
      let cmd = cmdWord;
      if (cmdWord === 'UID') {
        const sp = argStr.indexOf(' ');
        const sub = (sp < 0 ? argStr : argStr.slice(0, sp)).trim().toUpperCase();
        if (!['FETCH', 'SEARCH', 'STORE'].includes(sub)) return { word: await reply('BAD', 'Unknown command') , extra: { tag } };
        uidMode = true; cmd = sub; argStr = sp < 0 ? '' : argStr.slice(sp + 1);
        d.argStr = argStr;
      }
      const needAuth = () => { if (!session.user) throw new CmdError('NO', 'Not authenticated'); };
      const needSelected = () => { needAuth(); if (!session.selected) throw new CmdError('BAD', 'No mailbox selected'); };
      const tokens = () => tokenize(argStr, d.literals);

      switch (cmd) {
        case 'CAPABILITY': {
          await writeRaw(session, `* CAPABILITY ${caps(session.tls)}\r\n`);
          return { word: await reply('OK', 'Capability completed'), extra: { tag } };
        }
        case 'NOOP': return { word: await reply('OK', 'NOOP completed'), extra: { tag } };
        case 'LOGOUT': {
          await writeRaw(session, '* BYE Logging out\r\n');
          return { word: await reply('OK', 'Logout completed'), close: true, extra: { tag } };
        }
        case 'ID': {
          await writeRaw(session, `* ID ("name" "Dovecot" "version" "${version}")\r\n`);
          return { word: await reply('OK', 'ID completed'), extra: { tag } };
        }
        case 'STARTTLS': {
          if (session.tls) return { word: await reply('BAD', 'Already using TLS'), extra: { tag } };
          if (session.user) return { word: await reply('BAD', 'Already authenticated'), extra: { tag } };
          if (!tlsCred) return { word: await reply('NO', 'STARTTLS not available', 'UNAVAILABLE'), extra: { tag, tls: 'failed' } };
          if (session.reader.buffer.length > 0) { session.tlsFailed = true; try { session.socket.destroy(); } catch { /* ignore */ } return { word: 'BAD', close: true, extra: { tag } }; }
          await reply('OK', 'Begin TLS negotiation');
          let tlsSock;
          try {
            session.reader.detach();
            tlsSock = new TLSSocket(session.socket, { isServer: true, key: tlsCred.key, cert: tlsCred.cert, minVersion: 'TLSv1.2', handshakeTimeout: 10000 });
          } catch { session.tlsFailed = true; try { session.socket.destroy(); } catch { /* ignore */ } return { word: 'NO', close: true, extra: { tag } }; }
          try {
            await new Promise((resolve, reject) => {
              const to = setTimeout(() => reject(new Error('tls handshake timeout')), 10000);
              const done = () => { clearTimeout(to); resolve(); };
              tlsSock.once('secureConnect', done);
              tlsSock.once('secure', done);
              tlsSock.once('error', (e) => { clearTimeout(to); reject(e); });
            });
          } catch { session.tlsFailed = true; try { tlsSock.destroy(); } catch { /* ignore */ } return { word: 'NO', close: true, extra: { tag } }; }
          session.socket = tlsSock;
          session.tls = true;
          session.user = null; session.box = null; session.person = null; session.selected = null; session.authAttempts = 0;
          session.reader = new Reader(tlsSock, session.armIdle);
          return { word: 'OK', extra: { tag, tls: 'starttls' } };
        }
        case 'LOGIN': {
          if (session.user) return { word: await reply('NO', 'Already logged in'), extra: { tag } };
          const toks = tokens();
          if (toks.length !== 2) return { word: await reply('BAD', 'Invalid LOGIN arguments'), extra: { tag } };
          const r = await tryAuth(session, tokVal(toks[0]), tokVal(toks[1]));
          session.authAttempts++;
          const extra = { tag, user: r.user, passMark: r.passMark, authOk: r.ok, attempt: session.authAttempts, issuer: r.issuer || undefined };
          if (r.ok) {
            session.user = r.user; session.box = r.resolved.box; session.person = r.resolved.person;
            return { word: await reply('OK', 'Logged in', `CAPABILITY ${caps(session.tls)}`), extra };
          }
          const word = await reply('NO', 'Authentication failed', 'AUTHENTICATIONFAILED');
          if (session.authAttempts >= 3) { await writeRaw(session, '* BYE Too many authentication failures\r\n'); return { word, close: true, extra }; }
          return { word, extra };
        }
        case 'AUTHENTICATE': {
          if (session.user) return { word: await reply('NO', 'Already logged in'), extra: { tag } };
          return authAuthenticate(session, d, reply);
        }
        case 'LIST': case 'LSUB': {
          needAuth();
          const toks = tokens();
          const pattern = toks.length >= 2 ? tokVal(toks[toks.length - 1]) : '*';
          const verb = cmd;
          let lines = [];
          if (pattern === '') lines = [`* ${verb} (\\Noselect \\HasChildren) "/" ""`];
          else {
            for (const name of MAILBOXES) if (wildcardMatch(pattern, name)) lines.push(`* ${verb} (\\HasNoChildren) "/" "${name}"`);
          }
          for (const l of lines) await writeRaw(session, `${l}\r\n`);
          return { word: await reply('OK', `${cmd} completed`), extra: { tag } };
        }
        case 'SELECT': case 'EXAMINE': {
          needAuth();
          const toks = tokens();
          const name = normalizeMailbox(toks.length ? tokVal(toks[0]) : '');
          if (!name) return { word: await reply('NO', 'Mailbox does not exist', 'NONEXISTENT'), extra: { tag } };
          const readOnly = cmd === 'EXAMINE';
          const count = name === 'INBOX' ? store.countFor(session.box) : 0;
          session.selected = { name, box: session.box, readOnly, overlay: new Map(), count };
          await writeRaw(session, `* FLAGS (${FLAG_ORDER.join(' ')})\r\n`);
          await writeRaw(session, `* OK [PERMANENTFLAGS (${FLAG_ORDER.join(' ')} \\*)] Flags permitted\r\n`);
          await writeRaw(session, `* ${count} EXISTS\r\n`);
          const bucket = Math.floor(Date.now() / 60000);
          let recent = 0;
          try { recent = Math.min(count, store.W.int(4, 'recent', session.box, bucket)); } catch { recent = 0; }
          await writeRaw(session, `* ${recent} RECENT\r\n`);
          let unseen = 0; for (let uid = 1; uid <= count; uid++) if (!flagsOf(session, uid).has('\\Seen')) unseen++;
          await writeRaw(session, `* OK [UNSEEN ${unseen}] ${unseen} unseen\r\n`);
          const validity = store.uidvalidityFor(name === 'INBOX' ? session.box : name);
          await writeRaw(session, `* OK [UIDVALIDITY ${validity}] UIDs valid\r\n`);
          await writeRaw(session, `* OK [UIDNEXT ${count + 1}] Predicted next UID\r\n`);
          return { word: await reply('OK', `${cmd} completed`, readOnly ? 'READ-ONLY' : 'READ-WRITE'), extra: { tag, mailbox: name } };
        }
        case 'STATUS': {
          needAuth();
          const toks = tokens();
          if (toks.length < 2) return { word: await reply('BAD', 'Invalid STATUS arguments'), extra: { tag } };
          const name = normalizeMailbox(tokVal(toks[0]));
          if (!name) return { word: await reply('NO', 'Mailbox does not exist', 'NONEXISTENT'), extra: { tag } };
          const items = flattenValues(toks.slice(1)).map((t) => tokVal(t).toUpperCase());
          let count = 0;
          if (name === 'INBOX') count = store.countFor(session.box);
          let unseen = 0;
          if (name === 'INBOX') {
            // STATUS unseen is computed over the deterministic flags (overlay if selected).
            const tmp = session.selected?.name === 'INBOX' ? session.selected.overlay : null;
            for (let uid = 1; uid <= count; uid++) {
              let seen;
              if (tmp?.has(uid)) seen = tmp.get(uid).has('\\Seen');
              else seen = store.W.chance(0.6, 'seen', session.box, uid - 1);
              if (!seen) unseen++;
            }
          }
          const validity = store.uidvalidityFor(name === 'INBOX' ? session.box : name);
          const brief = [];
          for (const it of items) {
            if (it === 'MESSAGES') brief.push(`MESSAGES ${count}`);
            else if (it === 'UNSEEN') brief.push(`UNSEEN ${unseen}`);
            else if (it === 'UIDNEXT') brief.push(`UIDNEXT ${count + 1}`);
            else if (it === 'UIDVALIDITY') brief.push(`UIDVALIDITY ${validity}`);
            else if (it === 'RECENT') brief.push(`RECENT ${name === 'INBOX' ? Math.min(count, store.W.int(4, 'recent', session.box, Math.floor(Date.now() / 60000))) : 0}`);
            else return { word: await reply('BAD', `Unknown STATUS item ${it}`), extra: { tag } };
          }
          await writeRaw(session, `* STATUS ${name} (${brief.join(' ')})\r\n`);
          return { word: await reply('OK', 'STATUS completed'), extra: { tag, mailbox: name } };
        }
        case 'CHECK': {
          needSelected();
          return { word: await reply('OK', 'CHECK completed'), extra: { tag } };
        }
        case 'CLOSE': {
          needSelected();
          for (const set of session.selected.overlay.values()) set.delete('\\Deleted');
          const mailbox = session.selected.name; session.selected = null;
          return { word: await reply('OK', 'Close completed'), extra: { tag, mailbox } };
        }
        case 'UNSELECT': {
          needSelected();
          const mailbox = session.selected.name; session.selected = null;
          return { word: await reply('OK', 'Unselect completed'), extra: { tag, mailbox } };
        }
        case 'EXPUNGE': {
          needSelected();
          for (const set of session.selected.overlay.values()) set.delete('\\Deleted');
          return { word: await reply('OK', 'EXPUNGE completed'), extra: { tag } };
        }
        case 'IDLE': {
          needSelected();
          const idleTimeout = idleMs > 0 ? idleMs : 120000;
          session.idling = true;
          session.idleDeadline = Date.now() + idleTimeout;
          if (session.idleTimer) { clearTimeout(session.idleTimer); session.idleTimer = null; }
          await writeRaw(session, `${tag} OK Idling\r\n`);
          try {
            for (;;) {
              const line = await session.reader.readLineWithTimeout(lineMax, Math.max(1, session.idleDeadline - Date.now()));
              if (line === null) break; // idle timeout ends IDLE, session stays open
              const s = line.toString('utf8').trim();
              if (/^DONE$/i.test(s) || s === '') { if (s) break; continue; }
              session.reader.unread(Buffer.concat([line, Buffer.from('\r\n')]));
              break;
            }
          } finally { session.idling = false; session.armIdle?.(); }
          return { word: await reply('OK', 'Idle completed'), extra: { tag } };
        }
        case 'FETCH': return fetchHandler(session, d, reply, uidMode);
        case 'STORE': return storeHandler(session, d, reply, uidMode);
        case 'SEARCH': return searchHandler(session, d, reply, uidMode);
        case 'APPEND': return appendHandler(session, d, reply);
        default:
          return { word: await reply('BAD', 'Unknown command'), extra: { tag } };
      }
    }

    async function authAuthenticate(session, d, reply) {
      const tag = d.tag;
      let toks;
      try { toks = tokenize(d.argStr, d.literals); } catch (e) { throw e; }
      const mech = toks.length ? tokVal(toks[0]).toUpperCase() : '';
      if (!['PLAIN', 'LOGIN'].includes(mech)) return { word: await reply('BAD', 'Unsupported authentication mechanism'), extra: { tag } };
      const readContinuation = async () => {
        const line = await session.reader.readLine(lineMax);
        const s = line.toString('utf8').trim();
        if (s === '*') throw new CmdError('BAD', 'Authentication cancelled');
        return s;
      };
      const decodeB64 = (s) => {
        if (s === '' || s === '=') return '';
        if (!/^[A-Za-z0-9+/=\s]+$/.test(s)) return null;
        try { return Buffer.from(s, 'base64').toString('utf8'); } catch { return null; }
      };
      let user = null, pw = null, bad = false;
      if (mech === 'PLAIN') {
        let initial = toks.length >= 2 ? tokVal(toks[1]) : null;
        if (initial === null) { await writeRaw(session, '+ \r\n'); initial = await readContinuation(); }
        const dec = decodeB64(initial);
        if (dec === null) bad = true;
        else {
          const parts = dec.split('\0');
          if (parts.length === 3) { const [authzid, u, p] = parts; if (authzid && authzid !== u) bad = true; user = u; pw = p; }
          else if (parts.length === 2) { [user, pw] = parts; }
          else bad = true;
        }
      } else {
        let uB64 = null;
        if (toks.length >= 2) uB64 = tokVal(toks[1]);
        else { await writeRaw(session, '+ VXNlcm5hbWU6\r\n'); uB64 = await readContinuation(); }
        user = decodeB64(uB64);
        await writeRaw(session, '+ UGFzc3dvcmQ6\r\n');
        const pB64 = await readContinuation();
        pw = decodeB64(pB64);
        if (user === null || pw === null) bad = true;
      }
      if (bad || user === null || pw === null) {
        await tarpitWait('auth');
        session.authAttempts++;
        const extra = { tag, user: user ? normalizeLogin(user) : '', passMark: pw ? passMark(pw) : '', authOk: false, attempt: session.authAttempts };
        const word = await reply('NO', 'Authentication failed', 'AUTHENTICATIONFAILED');
        if (session.authAttempts >= 3) { await writeRaw(session, '* BYE Too many authentication failures\r\n'); return { word, close: true, extra }; }
        return { word, extra };
      }
      const r = await tryAuth(session, user, pw);
      session.authAttempts++;
      const extra = { tag, user: r.user, passMark: r.passMark, authOk: r.ok, attempt: session.authAttempts, issuer: r.issuer || undefined };
      if (r.ok) {
        session.user = r.user; session.box = r.resolved.box; session.person = r.resolved.person;
        return { word: await reply('OK', 'Logged in', `CAPABILITY ${caps(session.tls)}`), extra };
      }
      const word = await reply('NO', 'Authentication failed', 'AUTHENTICATIONFAILED');
      if (session.authAttempts >= 3) { await writeRaw(session, '* BYE Too many authentication failures\r\n'); return { word, close: true, extra }; }
      return { word, extra };
    }

    async function fetchHandler(session, d, reply, uidMode) {
      const tag = d.tag;
      if (!session.user) throw new CmdError('NO', 'Not authenticated');
      if (!session.selected) throw new CmdError('BAD', 'No mailbox selected');
      const argStr = expandPlaceholders(d.argStr, d.literals).trim();
      const sp = argStr.search(/\s/);
      if (sp < 0) throw new CmdError('BAD', 'Invalid FETCH arguments');
      const seqStr = argStr.slice(0, sp);
      const itemsStr = argStr.slice(sp + 1).trim();
      const descriptors = parseFetchItems(itemsStr);
      const count = session.selected.count;
      const { uids, sawOutOfRange } = parseSeqSet(seqStr, count);
      if (!uids.length) return { word: await reply('NO', 'No such message', 'NONEXISTENT'), extra: { tag } };
      const hasUid = descriptors.some((x) => x.kind === 'simple' && x.name === 'UID');
      for (const uid of uids) {
        const seq = uid;
        const msg = store.messageAt(session.selected.box, uid - 1);
        const parts = [];
        const pushPart = (bufOrStr) => parts.push(Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), 'utf8'));
        if (uidMode && !hasUid) pushPart(`UID ${uid}`);
        for (const desc of descriptors) {
          if (desc.kind === 'simple') {
            if (desc.name === 'FLAGS') pushPart(`FLAGS ${flagsText(flagsOf(session, uid))}`);
            else if (desc.name === 'INTERNALDATE') pushPart(`INTERNALDATE ${quoteStr(fmtInternalDate(msg.date))}`);
            else if (desc.name === 'RFC822.SIZE') pushPart(`RFC822.SIZE ${msg.size}`);
            else if (desc.name === 'UID') pushPart(`UID ${uid}`);
            else if (desc.name === 'ENVELOPE') pushPart(`ENVELOPE ${envelopeOf(msg)}`);
          } else if (desc.kind === 'body') {
            let content;
            if (desc.section === 'ALL') content = Buffer.from(msg.rendered, 'utf8');
            else if (desc.section === 'HEADER') content = Buffer.from(`${msg.headerText}\r\n\r\n`, 'utf8');
            else if (desc.section === 'TEXT') content = Buffer.from(msg.body, 'utf8');
            else if (desc.section === 'HEADER.FIELDS') {
              const lines = [];
              for (const f of desc.fields) { const h = msg.headers.find(([k]) => k.toUpperCase() === f); if (h) lines.push(`${h[0]}: ${cleanHeader(h[1])}`); }
              content = Buffer.from(lines.length ? `${lines.join('\r\n')}\r\n\r\n` : '\r\n', 'utf8');
            } else content = Buffer.alloc(0);
            let responseName = desc.name.replace(/\.PEEK(?=\[)/, '');
            if (desc.partial) {
              const start = desc.partial.start;
              const end = desc.partial.count !== undefined ? Math.min(content.length, start + desc.partial.count) : content.length;
              content = content.subarray(Math.max(0, start), Math.max(0, end));
              responseName += `<${start}>`;
            }
            pushPart(Buffer.concat([Buffer.from(`${responseName} {${content.length}}\r\n`, 'utf8'), content]));
            if (desc.section === 'ALL' && !desc.peek && !session.selected.readOnly && (!desc.partial || desc.partial.start === 0)) {
              flagsOf(session, uid).add('\\Seen');
            }
          }
        }
        const joined = [];
        parts.forEach((p, idx) => { if (idx) joined.push(Buffer.from(' ')); joined.push(p); });
        const line = Buffer.concat([Buffer.from(`* ${seq} FETCH (`, 'utf8'), ...joined, Buffer.from(')\r\n', 'utf8')]);
        await writeRaw(session, line);
      }
      const word = await reply('OK', uidMode ? 'UID FETCH completed' : 'FETCH completed');
      return { word, extra: { tag, uids, path: `/msg/${uids[0]}` } };
    }

    async function storeHandler(session, d, reply, uidMode) {
      const tag = d.tag;
      if (!session.user) throw new CmdError('NO', 'Not authenticated');
      if (!session.selected) throw new CmdError('BAD', 'No mailbox selected');
      const toks = tokenize(d.argStr, d.literals);
      if (toks.length < 3) throw new CmdError('BAD', 'Invalid STORE arguments');
      const seqStr = tokVal(toks[0]);
      const item = tokVal(toks[1]).toUpperCase();
      const m = /^([+-]?)FLAGS(\.SILENT)?$/.exec(item);
      if (!m) throw new CmdError('BAD', `Unsupported STORE item ${cleanHeader(item).slice(0, 40)}`);
      const flagToks = flattenValues(toks.slice(2));
      const flags = [];
      for (const t of flagToks) {
        const canon = FLAG_CANON[String(tokVal(t)).toLowerCase()];
        if (!canon) throw new CmdError('BAD', `Invalid flag ${cleanHeader(tokVal(t)).slice(0, 30)}`);
        flags.push(canon);
      }
      if (session.selected.readOnly) return { word: await reply('NO', 'Mailbox is read-only', 'READ-ONLY'), extra: { tag } };
      const { uids } = parseSeqSet(seqStr, session.selected.count);
      if (!uids.length) return { word: await reply('NO', 'No such message', 'NONEXISTENT'), extra: { tag } };
      const silent = !!m[2];
      for (const uid of uids) {
        const set = flagsOf(session, uid);
        if (m[1] === '+') flags.forEach((f) => set.add(f));
        else if (m[1] === '-') flags.forEach((f) => set.delete(f));
        else { set.clear(); flags.forEach((f) => set.add(f)); }
        if (!silent) {
          const extraUid = uidMode ? `UID ${uid} ` : '';
          await writeRaw(session, `* ${uid} FETCH (${extraUid}FLAGS ${flagsText(set)})\r\n`);
        }
      }
      return { word: await reply('OK', uidMode ? 'UID STORE completed' : 'STORE completed'), extra: { tag, uids } };
    }

    function parseSearchDate(s) {
      const m = /^(\d{1,2})-([A-Za-z]{3})-(\d{4})$/.exec(String(s || '').trim());
      if (!m) return null;
      const mon = MONTHS.findIndex((x) => x.toLowerCase() === m[2].toLowerCase());
      if (mon < 0) return null;
      return Date.UTC(Number(m[3]), mon, Number(m[1]));
    }

    async function searchHandler(session, d, reply, uidMode) {
      const tag = d.tag;
      if (!session.user) throw new CmdError('NO', 'Not authenticated');
      if (!session.selected) throw new CmdError('BAD', 'No mailbox selected');
      const toks = tokenize(d.argStr, d.literals);
      if (!toks.length) throw new CmdError('BAD', 'Missing SEARCH criteria');
      const count = session.selected.count;
      const upperOf = (t) => tokVal(t).toUpperCase();
      function parseTokens(arr) {
        const state = { arr, i: 0 };
        const all = [];
        while (state.i < arr.length) all.push(parsePrimary(state));
        return (uid) => all.every((p) => p(uid));
      }
      function parsePrimary(state) {
        const t = state.arr[state.i++];
        if (!t) throw new CmdError('BAD', 'Missing SEARCH criteria');
        if (t.kind === 'list') return parseTokens(t.items);
        const key = upperOf(t);
        const argTok = () => { const a = state.arr[state.i++]; if (!a || a.kind === 'list') throw new CmdError('BAD', `Missing argument for ${key}`); return tokVal(a); };
        switch (key) {
          case 'ALL': return () => true;
          case 'SEEN': return (uid) => flagsOf(session, uid).has('\\Seen');
          case 'UNSEEN': return (uid) => !flagsOf(session, uid).has('\\Seen');
          case 'FROM': { const w = argTok().toLowerCase(); return (uid) => store.messageAt(session.selected.box, uid - 1).from.email.toLowerCase().includes(w) || store.messageAt(session.selected.box, uid - 1).from.name.toLowerCase().includes(w); }
          case 'TO': { const w = argTok().toLowerCase(); return (uid) => store.messageAt(session.selected.box, uid - 1).to.email.toLowerCase().includes(w); }
          case 'SUBJECT': { const w = argTok().toLowerCase(); return (uid) => store.messageAt(session.selected.box, uid - 1).subject.toLowerCase().includes(w); }
          case 'BODY': { const w = argTok().toLowerCase(); return (uid) => store.messageAt(session.selected.box, uid - 1).body.toLowerCase().includes(w); }
          case 'TEXT': { const w = argTok().toLowerCase(); return (uid) => store.messageAt(session.selected.box, uid - 1).rendered.toLowerCase().includes(w); }
          case 'BEFORE': case 'AFTER': case 'SINCE': case 'ON': {
            const at = parseSearchDate(argTok());
            if (at === null) throw new CmdError('BAD', `Invalid date for ${key}`);
            if (key === 'BEFORE') return (uid) => store.messageAt(session.selected.box, uid - 1).date.getTime() < at;
            if (key === 'AFTER') return (uid) => store.messageAt(session.selected.box, uid - 1).date.getTime() >= at + 86400e3;
            if (key === 'SINCE') return (uid) => store.messageAt(session.selected.box, uid - 1).date.getTime() >= at;
            return (uid) => { const t = store.messageAt(session.selected.box, uid - 1).date.getTime(); return t >= at && t < at + 86400e3; };
          }
          case 'UID': { const { uids } = parseSeqSet(argTok(), count); const set = new Set(uids); return (uid) => set.has(uid); }
          case 'NOT': { const inner = parsePrimary(state); return (uid) => !inner(uid); }
          case 'OR': { const a = parsePrimary(state); const b = parsePrimary(state); return (uid) => a(uid) || b(uid); }
          default: {
            if (/^[\d\*][\d\*\,:]*$/.test(key) && /[\d\*]/.test(key)) {
              const { uids } = parseSeqSet(key, count); const set = new Set(uids); return (uid) => set.has(uid);
            }
            throw new CmdError('BAD', `Unknown SEARCH key ${cleanHeader(key).slice(0, 40)}`);
          }
        }
      }
      const match = parseTokens(toks);
      const hits = [];
      for (let uid = 1; uid <= count; uid++) if (match(uid)) hits.push(uid);
      const query = censorText(expandPlaceholders(d.argStr, d.literals)).slice(0, 300);
      await writeRaw(session, `* SEARCH${hits.length ? ' ' + hits.join(' ') : ''}\r\n`);
      return { word: await reply('OK', uidMode ? 'UID SEARCH completed' : 'SEARCH completed'), extra: { tag, uids: hits, search: query, mailbox: session.selected.name } };
    }

    async function appendHandler(session, d, reply) {
      const tag = d.tag;
      if (!session.user) throw new CmdError('NO', 'Not authenticated');
      const toks = tokenize(d.argStr, d.literals);
      if (!toks.length) throw new CmdError('BAD', 'Invalid APPEND arguments');
      const name = normalizeMailbox(tokVal(toks[0]));
      if (!name) return { word: await reply('NO', 'Mailbox does not exist', 'NONEXISTENT'), extra: { tag } };
      const litToks = toks.filter((t) => t.kind === 'literal');
      if (!litToks.length) throw new CmdError('BAD', 'APPEND requires a literal message');
      const hash = createHash('sha256');
      let total = 0;
      for (const t of litToks) { hash.update(t.literal); total += t.literal.length; }
      const first = litToks[0].literal.toString('latin1');
      const subjM = /^Subject:[ \t]*(.*)$/im.exec(first);
      const extra = {
        tag, mailbox: name, dataBytes: total, dataSha256: hash.digest('hex'),
        subject: subjM ? censorText(cleanHeader(subjM[1])).slice(0, 300) : undefined,
      };
      // Captured and dropped: never spooled into the deterministic store.
      return { word: await reply('OK', 'APPEND completed'), extra };
    }

    const server = createServer((sock) => {
      const ip = plainIp(sock.remoteAddress || '');
      if (!allowed(ip)) { try { sock.destroy(); } catch { /* ignore */ } return; }
      const session = {
        socket: sock, reader: null, tls: false, tlsFailed: false,
        user: null, box: null, person: null, selected: null,
        authAttempts: 0, cmdBytes: 0, idling: false, idleDeadline: 0,
        ip, key: clientKey(ip), sid: sidFor(ip), rid: randomBytes(8).toString('hex'),
        connId: ++connSeq, startedAt: Date.now(), armIdle: null, idleTimer: null, absTimer: null,
      };
      sessions.add(session);
      const p = handle(session).catch(() => { /* handle() cleans up */ });
      try { ctx.registerInflight?.(p); } catch { /* ignore */ }
      // A session socket that dies must unblock its handler via the Reader.
      sock.on('error', () => { /* Reader handles wakeup; swallow here too */ });
    });
    server.on('error', () => { /* listen errors surface through start() below */ });

    const actualPort = await new Promise((resolve, reject) => {
      const onErr = (e) => reject(e);
      server.once('error', onErr);
      server.listen(port, host, () => { server.removeListener('error', onErr); resolve(server.address()?.port ?? port); });
    });

    const close = async () => {
      for (const s of [...sessions]) { try { s.socket.destroy(); } catch { /* ignore */ } }
      await new Promise((r) => { try { server.close(() => r()); } catch { r(); } });
    };
    close.port = actualPort;
    close.address = () => ({ port: actualPort, host });
    close.close = close;
    close.drain = async (ms = 5000) => {
      const deadline = Date.now() + ms;
      while (sessions.size && Date.now() < deadline) await sleep(20);
      await close();
    };
    return close;
  },
};
