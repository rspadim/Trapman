// Password-protected ZIP bait files (WinZip AE-2 / AES-256).
//
// Two tiers, both derived deterministically from the world secret:
// - sealed: a long random password nobody can guess. Pure tarpit — the
//   attacker burns cracking time on a file that never opens.
// - hinted: a patterned password ("<word>-<year>-<word>") whose pattern is
//   described by a clue planted in another service. An attacker who
//   explored the maze can work it out and grind the archive open offline,
//   revealing a session token — the recursion continues.
//
// Format notes (WinZip AE-2): salt 16B + password-verify 2B + AES-CTR
// ciphertext (little-endian counter nonce starting at 1) + HMAC-SHA1 tag
// truncated to 10 bytes; PBKDF2-HMAC-SHA1, 1000 iterations, 66-byte key
// material (enc 32 || mac 32 || pv 2); CRC field is 0 by AE-2 definition.
import { createCipheriv, createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';

const SEALED_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
const HINT_WORDS = ['ledger', 'harbor', 'willow', 'copper', 'saffron', 'meadow', 'tundra', 'velvet', 'orchard', 'basalt', 'quarry', 'summit'];

export function sealedPassword(world, entryPath) {
  const hex = world.hex(96, 'zipbait', 'sealed', entryPath);
  let out = '';
  for (let i = 0; i < hex.length && out.length < 16; i += 2) {
    out += SEALED_CHARSET[parseInt(hex.slice(i, i + 2), 16) % SEALED_CHARSET.length];
  }
  return out;
}

export function hintedPassword(world, entryPath) {
  const w1 = world.pick(HINT_WORDS, 'zipbait', 'word', entryPath);
  const w2 = world.pick(HINT_WORDS, 'zipbait', 'word2', entryPath);
  const year = 2019 + world.int(7, 'zipbait', 'year', entryPath);
  return `${w1}-${year}-${w2}`;
}

export function isHintedZip(filename) {
  return /archive|2024/i.test(String(filename || ''));
}

function aesCtrLe(key, data) {
  const out = Buffer.alloc(data.length);
  let counter = 1n;
  for (let off = 0; off < data.length; off += 16) {
    const iv = Buffer.alloc(16);
    iv.writeBigUInt64LE(counter, 0);
    const cipher = createCipheriv('aes-256-ecb', key, null);
    cipher.setAutoPadding(false);
    const ks = Buffer.concat([cipher.update(iv), cipher.final()]);
    const chunk = data.subarray(off, off + 16);
    for (let j = 0; j < chunk.length; j++) out[off + j] = chunk[j] ^ ks[j];
    counter++;
  }
  return out;
}

function dosDateTime(ms) {
  const d = new Date(ms);
  const year = Math.min(2107, Math.max(1980, d.getUTCFullYear()));
  const dosDate = ((year - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
  const dosTime = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2);
  return { dosDate, dosTime };
}

export function buildZipBait({ world, entryPath, filename, innerName, content, password }) {
  const plain = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  const comp = deflateRawSync(plain, { level: 9 });
  const salt = createHash('sha256').update(`zipbait-salt:${password}:${entryPath}:${filename}`).digest().subarray(0, 16);
  const keys = pbkdf2Sync(password, salt, 1000, 66, 'sha1');
  const encrypted = aesCtrLe(keys.subarray(0, 32), comp);
  const mac = createHmac('sha1', keys.subarray(32, 64)).update(encrypted).digest().subarray(0, 10);
  const data = Buffer.concat([salt, keys.subarray(64, 66), encrypted, mac]);

  const nameBuf = Buffer.from(innerName, 'utf8');
  const extra = Buffer.alloc(11);
  extra.writeUInt16LE(0x9901, 0);
  extra.writeUInt16LE(7, 2);
  extra.writeUInt16LE(2, 4); // AE-2
  extra.write('AE', 6, 'ascii');
  extra[8] = 3; // AES-256
  extra.writeUInt16LE(8, 9); // actual compression method: deflate

  const { dosDate, dosTime } = dosDateTime(world.epoch);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(51, 4); // version needed (AES)
  local.writeUInt16LE(0x0001, 6); // encrypted
  local.writeUInt16LE(99, 8); // method AES
  local.writeUInt16LE(dosTime, 10);
  local.writeUInt16LE(dosDate, 12);
  local.writeUInt32LE(0, 14); // CRC-32: 0 for AE-2
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(plain.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  local.writeUInt16LE(extra.length, 28);

  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(51, 4); // version made by
  central.writeUInt16LE(51, 6); // version needed
  central.writeUInt16LE(0x0001, 8);
  central.writeUInt16LE(99, 10);
  central.writeUInt16LE(dosTime, 12);
  central.writeUInt16LE(dosDate, 14);
  central.writeUInt32LE(0, 16);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(plain.length, 24);
  central.writeUInt16LE(nameBuf.length, 28);
  central.writeUInt16LE(extra.length, 30);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length + nameBuf.length + extra.length, 12);
  eocd.writeUInt32LE(local.length + nameBuf.length + extra.length + data.length, 16);

  return Buffer.concat([local, nameBuf, extra, data, central, nameBuf, extra, eocd]);
}

// --- plain ZIP + minimal XLSX (for the password-Excel bait) ----------------

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();
export function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function buildPlainZip(entries, epochMs) {
  const { dosDate, dosTime } = dosDateTime(epochMs);
  const locals = [], centrals = [];
  let offset = 0;
  for (const { name, content } of entries) {
    const plain = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    const comp = deflateRawSync(plain, { level: 9 });
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(plain);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 filenames
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(plain.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, comp);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(comp.length, 20);
    central.writeUInt32LE(plain.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([central, nameBuf]));
    offset += local.length + nameBuf.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const xmlEsc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// Minimal but valid .xlsx (inline strings, no shared-strings table needed).
export function buildMinimalXlsx(rows, epochMs) {
  const sheetRows = rows.map((row, ri) => {
    const cells = row.map((v, ci) => {
      const ref = `${String.fromCharCode(65 + ci)}${ri + 1}`;
      return `<c r="${ref}" t="inlineStr"><is><t>${xmlEsc(v)}</t></is></c>`;
    }).join('');
    return `<row r="${ri + 1}">${cells}</row>`;
  }).join('');
  const sheet = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${sheetRows}</sheetData></worksheet>`;
  return buildPlainZip([
    {
      name: '[Content_Types].xml',
      content: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
    },
    {
      name: '_rels/.rels',
      content: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    },
    {
      name: 'xl/workbook.xml',
      content: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="rId1"/></sheets></workbook>',
    },
    { name: 'xl/worksheets/sheet1.xml', content: sheet },
  ], epochMs);
}

// Password-protected Excel bait: a real .xlsx (plain ZIP of XML parts)
// wrapped in the AE-2 encrypted ZIP above. Tier by filename (hinted when
// the name signals an archive year, sealed otherwise).
export function excelBaitFor({ world, entryPath, filename, rows }) {
  const xlsx = buildMinimalXlsx(rows, world.epoch);
  const password = isHintedZip(filename) ? hintedPassword(world, entryPath) : sealedPassword(world, entryPath);
  return buildZipBait({ world, entryPath, filename, innerName: filename, content: xlsx, password });
}

// --- nested archive bomb ---------------------------------------------------
// The protocol only ever sends the compressed bytes; extraction happens on
// the ATTACKER's machine. Each level wraps `branch` copies of the previous
// level, so expanded size multiplies while the download stays small
// (inner content here is highly repetitive text: ~256KB -> ~1-3KB/zipped).
export const BOMB_DEPTH = 6, BOMB_BRANCH = 3;
const bombCache = new Map();

export function buildNestedZipBait({ world, entryPath, filename, innerName, content, depth = BOMB_DEPTH, branch = BOMB_BRANCH, corruptTail = false }) {
  const cacheKey = createHash('sha256')
    .update(`${world.hex(16, 'zipbait', 'cache', entryPath)}:${entryPath}:${filename}:${depth}:${branch}:${corruptTail ? 1 : 0}:${Buffer.isBuffer(content) ? content.length : String(content).length}`)
    .digest('hex');
  const hit = bombCache.get(cacheKey);
  if (hit) return hit;
  let innermost = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  if (corruptTail && innermost.length > 64) {
    // The payload itself is damaged (truncated mid-line, garbled tail) while
    // every ZIP layer stays structurally valid: the extractor burns the
    // full expansion, then distrusts its own copy and starts over.
    const cut = Math.floor(innermost.length * 0.85);
    const tailLen = innermost.length - cut;
    const tail = Buffer.alloc(tailLen);
    let seed = createHash('sha256').update(`zipbait-corrupt:${entryPath}:${filename}`).digest();
    for (let off = 0; off < tailLen; off += seed.length) {
      seed.copy(tail, off, 0, Math.min(seed.length, tailLen - off));
      seed = createHash('sha256').update(seed).digest();
    }
    innermost = Buffer.concat([innermost.subarray(0, cut), tail]);
  }
  let payload = buildPlainZip([{ name: innerName, content: innermost }], world.epoch);
  for (let level = 1; level < depth; level++) {
    const entries = Array.from({ length: branch }, (_, i) => ({ name: `part-${level}-${i}.zip`, content: payload }));
    payload = buildPlainZip(entries, world.epoch);
  }
  bombCache.set(cacheKey, payload);
  while (bombCache.size > 8) bombCache.delete(bombCache.keys().next().value);
  return payload;
}

// Full bait pipeline for a decoy archive entry: pick the tier by filename,
// derive the password from the world, build the encrypted ZIP.
export function zipBaitFor({ world, entryPath, filename, innerName, content }) {
  const password = isHintedZip(filename) ? hintedPassword(world, entryPath) : sealedPassword(world, entryPath);
  return buildZipBait({ world, entryPath, filename, innerName, content, password });
}
