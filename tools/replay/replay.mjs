#!/usr/bin/env node
// replay.mjs — app-level tcpdump over already-decoded honeypot logs.
// Zero dependencies, Node stdlib only. Reads JSONL event logs (data/events.jsonl,
// data/capture/<day>.jsonl, ...) and renders tcpdump-style lines, a summary,
// an animated SVG growth chart, or a side-by-side comparison of two logs.
// It never decodes packets and never sees anything the log did not already
// record (user/credential fields in the log are already censored marks).
import { createReadStream } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { createInterface } from 'node:readline';

const HELP = `Usage:
  node tools/replay/replay.mjs <events.jsonl> [more.jsonl ...] [options]
  node tools/replay/replay.mjs --compare <a.jsonl> <b.jsonl> [options]

Modes:
  --format tcpdump|summary|svg   Output mode (default: tcpdump)
  --compare <a> <b>              Summary side-by-side per proto (a vs b)

Filters (exact match, combined):
  --proto X      Protocol, e.g. ssh (case-insensitive)
  --sid X        Session id as logged
  --ip X         IP as logged (ip, else srcIp)
  --since WHEN   Inclusive lower bound: ISO date or epoch (s or ms)
  --until WHEN   Inclusive upper bound: ISO date or epoch (s or ms)
  --run X        Run id or name from a {ts, run:{id,name,from}} marker line
                 (see src/telemetry.js startRun); 'first' = before any marker
  --limit N      tcpdump mode: cap output lines, then a "… N more" trailer
  --out FILE     Write output to FILE instead of stdout
  -              Read stdin instead of a file
  -h, --help     Show this help

Input: one JSON object per line (events.jsonl / capture JSONL). Blank lines
are skipped; unparsable lines (including a torn final line) are skipped and
counted on stderr. Run-marker lines define runs and are not events.
Multiple input files merge into one view, sorted by ts.

Exit codes: 0 ok, 2 usage / no input, 1 unreadable input or output file.`;

// ---- small tolerant field accessors (field spellings vary per module) ----

const str = (v) => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v).trim() : '');

// One tcpdump token: never empty, never containing whitespace, '-' when absent.
const token = (v) => {
  const s = str(v).replace(/\s+/g, '_');
  return s || '-';
};

const validTime = (n) => Number.isFinite(n) && Math.abs(n) <= 8.64e15;

function tsOf(ev) {
  const v = ev?.ts;
  if (typeof v === 'number') return validTime(v) ? v : null;
  if (typeof v === 'string' && v.trim()) {
    const s = v.trim();
    const n = /^-?\d+(\.\d+)?$/.test(s) ? Number(s) : Date.parse(s);
    return validTime(n) ? n : null;
  }
  return null;
}

const isoOf = (ts) => (ts === null || ts === undefined ? '-' : new Date(ts).toISOString());

const protoOf = (ev) => str(ev.proto).toLowerCase() || '-';
const ipOf = (ev) => str(ev.ip) || str(ev.srcIp) || str(ev.sourceIp) || str(ev.remoteIp);
const sidOf = (ev) => str(ev.sid) || str(ev.sessionId) || str(ev.session);
const pathOf = (ev) => str(ev.path) || str(ev.pathname);
const userOf = (ev) => str(ev.user) || str(ev.username) || str(ev.login);
const hostOf = (ev) => str(ev.host);
const statusOf = (ev) => (ev.status !== undefined && ev.status !== null && ev.status !== '' ? ev.status : ev.httpStatus);
const markOf = (ev) => str(ev.credMark) || str(ev.passMark) || str(ev.passwordMark);

function techniquesOf(ev) {
  if (Array.isArray(ev.techniques)) return ev.techniques.map(str).filter(Boolean);
  const t = str(ev.techniques);
  return t ? [t] : [];
}

// ---- auth detection (same tolerant rules as src/net/stats.js) ----

const AUTH_METHODS = new Set(['AUTH', 'LOGIN', 'LOGON', 'PASS', 'PASSWORD', 'BIND']);
const NON_AUTH_METHODS = new Set(['CONNECT', 'CMD', 'COMMAND', 'QUERY', 'DATA', 'CLOSE', 'DISCONNECT']);
const OK_WORDS = new Set(['ok', 'success', 'successful', 'succeeded', 'accepted', 'granted', 'authenticated', 'authorized', 'pass', 'passed', 'true', 'yes']);
const FAIL_WORDS = new Set(['fail', 'failed', 'failure', 'denied', 'deny', 'rejected', 'reject', 'invalid', 'wrong', 'unauthorized', 'error', 'refused', 'blocked', 'no']);

function authInfo(ev) {
  const method = str(ev.method).toUpperCase();
  const kind = str(ev.kind ?? ev.event ?? ev.type).toLowerCase();
  const actionWord = str(ev.action).toLowerCase();
  const pathWord = str(ev.path).toLowerCase();
  const resultWord = str(ev.result ?? ev.outcome).toLowerCase();
  const authContext = AUTH_METHODS.has(method) || method.includes('AUTH')
    || /(^|[^a-z])(auth|login|logon|password|passwd|bind)([^a-z]|$)/.test(actionWord)
    || /(^|[^a-z])auth([^a-z]|$)/.test(kind)
    || /\/(auth|login|logon|bind)(\/|$)/.test(pathWord)
    || str(ev.authMethod) !== '';
  const authOkBool = typeof ev.authOk === 'boolean';
  const credOkBool = typeof ev.credOk === 'boolean';
  const authBool = typeof ev.auth === 'boolean';
  const nonAuth = NON_AUTH_METHODS.has(method);
  const attempt = authOkBool || authContext || (credOkBool && !nonAuth) || (authBool && !nonAuth && resultWord !== '');
  if (!attempt) return { attempt: false, ok: null };
  let ok = null;
  if (authOkBool) ok = ev.authOk;
  else if (credOkBool && !nonAuth) ok = ev.credOk;
  else if (authBool) ok = ev.auth;
  else if (OK_WORDS.has(resultWord)) ok = true;
  else if (FAIL_WORDS.has(resultWord)) ok = false;
  else if (authContext && statusOf(ev) !== undefined && Number.isFinite(Number(statusOf(ev)))) {
    const s = Number(statusOf(ev));
    ok = s >= 200 && s < 300 ? true : s === 401 || s === 403 || s === 407 ? false : null;
  }
  return { attempt: true, ok };
}

function verbOf(ev) {
  const { attempt, ok } = authInfo(ev);
  if (attempt) return ok === true ? 'AUTH OK' : ok === false ? 'AUTH FAIL' : 'AUTH -';
  const v = ev.method ?? ev.event ?? ev.action ?? ev.kind ?? ev.cmd ?? ev.type;
  const s = token(v);
  return s === '-' ? '-' : s.toUpperCase();
}

// ---- argument parsing ----

class Usage extends Error {}

const VALUE_OPTS = new Set(['format', 'proto', 'sid', 'ip', 'since', 'until', 'run', 'limit', 'out']);

function parseArgs(argv) {
  const o = { files: [], format: 'tcpdump', compare: false };
  let positionalOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!positionalOnly && a === '--') { positionalOnly = true; continue; }
    if (!positionalOnly && (a === '-h' || a === '--help')) return { help: true };
    if (!positionalOnly && a === '--compare') { o.compare = true; continue; }
    if (!positionalOnly && a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq === -1 ? a.slice(2) : a.slice(2, eq);
      if (!VALUE_OPTS.has(name)) throw new Usage(`unknown option --${name}`);
      let v = eq === -1 ? argv[++i] : a.slice(eq + 1);
      if (v === undefined || v === '') throw new Usage(`--${name} needs a value`);
      o[name] = v;
      continue;
    }
    if (!positionalOnly && a.length > 1 && a.startsWith('-')) throw new Usage(`unknown option ${a}`);
    o.files.push(a);
  }
  return o;
}

// Epoch input: 10-digit-ish numbers are seconds, everything else is ms
// (event ts itself is always epoch ms, as logged). ISO strings via Date.parse.
function parseWhen(v, opt) {
  let n;
  if (/^-?\d+(\.\d+)?$/.test(v.trim())) {
    n = Number(v);
    if (Math.abs(n) >= 1e9 && Math.abs(n) < 1e11) n *= 1000;
  } else {
    n = Date.parse(v);
  }
  if (!validTime(n)) throw new Usage(`--${opt}: cannot parse '${v}' (want ISO date or epoch)`);
  return n;
}

// ---- reading ----

function markerOf(ev) {
  const r = ev.run;
  if (r && typeof r === 'object' && !Array.isArray(r)) {
    const from = typeof r.from === 'number' && validTime(r.from) ? r.from : tsOf(ev);
    if (from !== null || str(r.id) || str(r.name)) return { id: str(r.id), name: str(r.name), from: from ?? 0 };
  }
  return null;
}

async function readDataset(paths) {
  const events = [], markers = [];
  let skipped = 0;
  for (const path of paths) {
    const input = path === '-' ? process.stdin : createReadStream(path, { encoding: 'utf8' });
    try {
      const rl = createInterface({ input, crlfDelay: Infinity });
      for await (const line of rl) {
        if (!line.trim()) continue; // blank line: skipped, not counted
        let ev;
        try { ev = JSON.parse(line); } catch { skipped++; continue; }
        if (!ev || typeof ev !== 'object' || Array.isArray(ev)) { skipped++; continue; }
        const mark = markerOf(ev);
        if (mark) markers.push(mark);
        // A pure marker line ({ts, run}) defines a run; it is not an event.
        if (mark && !ev.sid && !ev.proto && !ev.method && !ev.path && !ev.event) continue;
        events.push(ev);
      }
    } catch (e) {
      const err = new Error(`${path}: ${e.message}`);
      err.code = 'READ';
      throw err;
    }
  }
  // Dedupe identical markers (same run seen in several merged files).
  const seen = new Set(), uniq = [];
  for (const m of markers) {
    const k = `${m.id}|${m.name}|${m.from}`;
    if (!seen.has(k)) { seen.add(k); uniq.push(m); }
  }
  uniq.sort((a, b) => a.from - b.from);
  return { events, markers: uniq, skipped };
}

// Which run-interval an event belongs to: last marker with from <= ts,
// else the implicit first run (telemetry starts with {id:'first', from:0}).
function runIntervalFor(markers, value) {
  const explicit = markers.find((m) => (m.id && m.id === value) || (m.name && m.name === value));
  if (explicit) {
    const next = markers.find((m) => m.from > explicit.from);
    return { from: explicit.from, to: next ? next.from : Infinity };
  }
  if (value === 'first' || value === 'Run 1') return { from: -Infinity, to: markers[0]?.from ?? Infinity };
  return { from: Infinity, to: -Infinity }; // unknown run matches nothing
}

function applyFilters(events, markers, f) {
  const runIvl = f.run !== undefined ? runIntervalFor(markers, f.run) : null;
  return events.filter((ev) => {
    if (f.proto !== undefined && protoOf(ev) !== f.proto.toLowerCase()) return false;
    if (f.sid !== undefined && sidOf(ev) !== f.sid) return false;
    if (f.ip !== undefined && ipOf(ev) !== f.ip) return false;
    const ts = tsOf(ev);
    if ((f.since !== undefined || f.until !== undefined) && ts === null) return false;
    if (f.since !== undefined && ts < f.since) return false;
    if (f.until !== undefined && ts > f.until) return false;
    if (runIvl) {
      if (typeof ev.run === 'string') { if (ev.run !== f.run) return false; }
      else if (ts === null || ts < runIvl.from || ts >= runIvl.to) return false;
    }
    return true;
  });
}

function sortedByTs(events) {
  return events
    .map((ev, i) => ({ ev, i, ts: tsOf(ev) }))
    .sort((a, b) => {
      if (a.ts === null && b.ts === null) return a.i - b.i;
      if (a.ts === null) return 1;
      if (b.ts === null) return -1;
      return a.ts - b.ts || a.i - b.i;
    })
    .map((x) => x.ev);
}

// ---- mode 1: tcpdump ----

function tcpdumpLine(ev) {
  const parts = [
    isoOf(tsOf(ev)),
    `proto=${token(protoOf(ev))}`,
    `ip=${token(ipOf(ev))}`,
    `sid=${token(sidOf(ev))}`,
    verbOf(ev),
    `user=${token(userOf(ev))}`,
    `path=${token(pathOf(ev))}`,
    `status=${token(statusOf(ev))}`,
  ];
  const host = hostOf(ev);
  if (host) parts.push(`host=${token(host)}`);
  const mark = markOf(ev);
  if (mark) parts.push(`credMark=${token(mark)}`);
  if (Number.isFinite(Number(ev.bytes)) && ev.bytes !== undefined && ev.bytes !== null && ev.bytes !== '') parts.push(`bytes=${token(ev.bytes)}`);
  const techs = techniquesOf(ev);
  if (techs.length) parts.push(`techniques=${techs.map((t) => token(t)).join(',')}`);
  return parts.join(' ');
}

function renderTcpdump(events, limit) {
  const sorted = sortedByTs(events);
  const shown = limit === undefined ? sorted : sorted.slice(0, limit);
  const lines = shown.map(tcpdumpLine);
  if (limit !== undefined && sorted.length > shown.length) lines.push(`… ${sorted.length - shown.length} more`);
  return lines.join('\n');
}

// ---- mode 2: summary ----

const bump = (map, key) => { if (key) map.set(key, (map.get(key) || 0) + 1); };
const topOf = (map, n = 10) => [...map.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n);

function summarize(events) {
  const byProto = new Map(), ips = new Map(), sids = new Map(), paths = new Map(), techs = new Map();
  const hosts = new Set(), ipSet = new Set(), sidSet = new Set();
  let first = null, last = null;
  for (const ev of events) {
    const p = protoOf(ev);
    let row = byProto.get(p);
    if (!row) byProto.set(p, row = { proto: p, events: 0, auth: 0, authOk: 0 });
    row.events++;
    const a = authInfo(ev);
    if (a.attempt) { row.auth++; if (a.ok === true) row.authOk++; }
    const ts = tsOf(ev);
    if (ts !== null) { first = first === null ? ts : Math.min(first, ts); last = last === null ? ts : Math.max(last, ts); }
    const ip = ipOf(ev), sid = sidOf(ev), path = pathOf(ev), host = hostOf(ev);
    bump(ips, ip); bump(sids, sid); bump(paths, path);
    if (ip) ipSet.add(ip);
    if (sid) sidSet.add(sid);
    if (host) hosts.add(host);
    for (const t of techniquesOf(ev)) bump(techs, t);
  }
  return {
    total: events.length, first, last, spanMs: first === null ? null : last - first,
    byProto: [...byProto.values()].sort((a, b) => b.events - a.events || (a.proto < b.proto ? -1 : 1)),
    topIps: topOf(ips), topSids: topOf(sids), topPaths: topOf(paths),
    distinctHosts: hosts.size, distinctIps: ipSet.size, distinctSids: sidSet.size,
    techniques: topOf(techs, 20),
  };
}

function spanStr(ms) {
  if (ms === null || ms === undefined) return '-';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const s = Math.floor(ms / 1000), d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return `${d}d ${h}h ${m}m ${s % 60}s`;
}

function kvList(title, entries) {
  const lines = [title];
  if (!entries.length) return lines.push('  (none)'), lines;
  const w = Math.max(...entries.map(([k]) => String(k).length));
  const nw = String(Math.max(...entries.map(([, n]) => n))).length;
  for (const [k, n] of entries) lines.push(`  ${String(k).padEnd(w)}  ${String(n).padStart(nw)}`);
  return lines;
}

function renderSummary(events, skipped) {
  const s = summarize(events);
  const lines = [
    `Events: ${s.total}`,
    `First: ${isoOf(s.first)}`,
    `Last: ${isoOf(s.last)}`,
    `Span: ${spanStr(s.spanMs)}`,
    `Distinct hosts: ${s.distinctHosts}`,
    `Distinct IPs: ${s.distinctIps}`,
    `Distinct sids: ${s.distinctSids}`,
    '',
    'By proto:',
  ];
  const pw = Math.max('proto'.length, ...s.byProto.map((r) => r.proto.length));
  const aw = String(Math.max(s.total, 1)).length;
  lines.push(`  ${'proto'.padEnd(pw)}  ${'events'.padStart(Math.max(aw, 6))}  auth  auth-ok`);
  for (const r of s.byProto) lines.push(`  ${r.proto.padEnd(pw)}  ${String(r.events).padStart(Math.max(aw, 6))}  ${String(r.auth).padStart(4)}  ${String(r.authOk).padStart(7)}`);
  if (!s.byProto.length) lines.push('  (none)');
  lines.push('', ...kvList('Top IPs:', s.topIps), '', ...kvList('Top sids:', s.topSids), '', ...kvList('Top paths:', s.topPaths));
  if (s.techniques.length) lines.push('', ...kvList('Techniques:', s.techniques));
  if (skipped > 0) lines.push('', `Skipped: ${skipped} bad line(s)`);
  return lines.join('\n');
}

// ---- mode 3: svg ----

const xml = (v) => String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function renderSvg(events) {
  const valid = events.filter((ev) => tsOf(ev) !== null).sort((a, b) => tsOf(a) - tsOf(b));
  const useHost = valid.some((ev) => hostOf(ev));
  const label = useHost ? 'hosts' : 'paths';
  const keyOf = (ev) => (useHost ? hostOf(ev) : pathOf(ev));

  let values = [], first = null, last = null;
  if (valid.length) {
    first = tsOf(valid[0]); last = tsOf(valid[valid.length - 1]);
    const buckets = first === last ? 1 : 60;
    const width = first === last ? 1 : (last - first) / buckets;
    const seen = new Set();
    let i = 0;
    for (let b = 0; b < buckets; b++) {
      const end = first === last ? last + 1 : first + (b + 1) * width;
      const inclusive = b === buckets - 1;
      while (i < valid.length && (inclusive ? tsOf(valid[i]) <= end : tsOf(valid[i]) < end)) {
        const k = keyOf(valid[i]);
        if (k) seen.add(k);
        i++;
      }
      values.push(seen.size);
    }
  }
  const W = 820, H = 420, L = 56, R = 16, T = 48, B = 56;
  const plotW = W - L - R, plotH = H - T - B, base = T + plotH;
  const maxY = Math.max(1, ...values);
  const bars = [];
  if (values.length) {
    const bw = plotW / values.length;
    values.forEach((v, i) => {
      const h = v / maxY * plotH;
      const x = L + i * bw, y = base - h;
      const at = first === last ? first : first + i * (last - first) / values.length;
      bars.push(
        `<rect x="${x.toFixed(1)}" y="${base}" width="${Math.max(1, bw - 2).toFixed(1)}" height="0" fill="#4a90d9">`
        + `<title>${xml(isoOf(at))}: ${v}</title>`
        + `<animate attributeName="height" from="0" to="${h.toFixed(1)}" dur="0.6s" begin="${(i * 0.02).toFixed(2)}s" fill="freeze"/>`
        + `<animate attributeName="y" from="${base}" to="${y.toFixed(1)}" dur="0.6s" begin="${(i * 0.02).toFixed(2)}s" fill="freeze"/>`
        + `</rect>`);
    });
  }
  const mid = Math.ceil(maxY / 2);
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img">`,
    `<title>Cumulative distinct ${xml(label)} over time</title>`,
    `<text x="${W / 2}" y="24" text-anchor="middle" font-size="16" font-family="sans-serif">Cumulative distinct ${xml(label)}</text>`,
    `<text x="${L - 8}" y="${T + 4}" text-anchor="end" font-size="11" font-family="sans-serif">${maxY}</text>`,
    `<text x="${L - 8}" y="${base - plotH / 2}" text-anchor="end" font-size="11" font-family="sans-serif">${mid}</text>`,
    `<text x="${L - 8}" y="${base}" text-anchor="end" font-size="11" font-family="sans-serif">0</text>`,
    `<text x="${L}" y="${base + 20}" font-size="11" font-family="sans-serif">${xml(isoOf(first))}</text>`,
    `<text x="${W - R}" y="${base + 20}" text-anchor="end" font-size="11" font-family="sans-serif">${xml(isoOf(last))}</text>`,
    `<text x="${W / 2}" y="${H - 8}" text-anchor="middle" font-size="11" font-family="sans-serif">distinct ${xml(label)} (cumulative)</text>`,
    `<line x1="${L}" y1="${base}" x2="${W - R}" y2="${base}" stroke="#333"/>`,
    ...bars,
    `</svg>`,
  ].join('\n');
}

// ---- mode 4: compare ----

const signed = (n) => (n > 0 ? `+${n}` : String(n));

function renderCompare(aEvents, bEvents, aName, bName) {
  const a = summarize(aEvents), b = summarize(bEvents);
  const protos = new Map();
  for (const r of a.byProto) protos.set(r.proto, { proto: r.proto, a: r.events, b: 0 });
  for (const r of b.byProto) {
    const row = protos.get(r.proto) || { proto: r.proto, a: 0, b: 0 };
    row.b = r.events;
    protos.set(r.proto, row);
  }
  const rows = [...protos.values()].sort((x, y) => Math.max(y.a, y.b) - Math.max(x.a, x.b) || (x.proto < y.proto ? -1 : 1));
  const pw = Math.max('proto'.length, ...rows.map((r) => r.proto.length));
  const nw = String(Math.max(a.total, b.total, 1)).length;
  const lines = [
    'Compare',
    `a: ${aName}`,
    `b: ${bName}`,
    '',
    `  ${'proto'.padEnd(pw)}  ${'a'.padStart(nw)}  ${'b'.padStart(nw)}  delta (b-a)`,
  ];
  for (const r of rows) lines.push(`  ${r.proto.padEnd(pw)}  ${String(r.a).padStart(nw)}  ${String(r.b).padStart(nw)}  ${signed(r.b - r.a)}`);
  if (!rows.length) lines.push('  (none)');
  lines.push(
    '',
    'Totals:',
    `  Events:          a=${a.total} b=${b.total} delta=${signed(b.total - a.total)}`,
    `  Distinct hosts:  a=${a.distinctHosts} b=${b.distinctHosts} delta=${signed(b.distinctHosts - a.distinctHosts)}`,
    `  Distinct IPs:    a=${a.distinctIps} b=${b.distinctIps} delta=${signed(b.distinctIps - a.distinctIps)}`,
    '',
    `Span a: ${spanStr(a.spanMs)} (${isoOf(a.first)} .. ${isoOf(a.last)})`,
    `Span b: ${spanStr(b.spanMs)} (${isoOf(b.first)} .. ${isoOf(b.last)})`,
  );
  return lines.join('\n');
}

// ---- main ----

async function emit(text, out) {
  const body = text.endsWith('\n') || text === '' ? text : `${text}\n`;
  if (!out) { process.stdout.write(body); return; }
  const dir = dirname(out);
  if (dir && dir !== '.') await mkdir(dir, { recursive: true });
  await writeFile(out, body, 'utf8');
}

async function main(argv) {
  let o;
  try {
    o = parseArgs(argv);
    if (o.help) { process.stdout.write(`${HELP}\n`); return 0; }
    if (o.files.length === 0) throw new Usage('no input file');
    if (!['tcpdump', 'summary', 'svg'].includes(o.format)) throw new Usage(`--format must be tcpdump, summary or svg (got '${o.format}')`);
    if (o.compare && o.files.length !== 2) throw new Usage('--compare needs exactly two files');
    if (o.limit !== undefined) {
      if (!/^\d+$/.test(o.limit) || !Number.isSafeInteger(Number(o.limit))) throw new Usage('--limit needs a non-negative integer');
      o.limit = Number(o.limit);
    }
    if (o.since !== undefined) o.since = parseWhen(o.since, 'since');
    if (o.until !== undefined) o.until = parseWhen(o.until, 'until');
    if (o.since !== undefined && o.until !== undefined && o.since > o.until) throw new Usage('--since is after --until');
  } catch (e) {
    if (e instanceof Usage) {
      process.stderr.write(`replay: ${e.message}\n\n${HELP}\n`);
      return 2;
    }
    throw e;
  }

  try {
    if (o.compare) {
      const [da, db] = [await readDataset([o.files[0]]), await readDataset([o.files[1]])];
      const skipped = da.skipped + db.skipped;
      if (skipped) process.stderr.write(`replay: skipped ${skipped} bad line(s)\n`);
      const a = applyFilters(da.events, da.markers, o);
      const b = applyFilters(db.events, db.markers, o);
      await emit(renderCompare(a, b, o.files[0], o.files[1]), o.out);
      return 0;
    }
    const data = await readDataset(o.files);
    if (data.skipped) process.stderr.write(`replay: skipped ${data.skipped} bad line(s)\n`);
    const events = applyFilters(data.events, data.markers, o);
    const text = o.format === 'summary' ? renderSummary(events, data.skipped)
      : o.format === 'svg' ? renderSvg(events)
      : renderTcpdump(events, o.limit);
    await emit(text, o.out);
    return 0;
  } catch (e) {
    process.stderr.write(`replay: ${e.message}\n`);
    return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
