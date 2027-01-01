import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHmac, pbkdf2Sync } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { buildZipBait, buildNestedZipBait, excelBaitFor, hintedPassword, isHintedZip, sealedPassword } from '../src/zipbait.js';

const world = makeWorld(makeSeed('zipbait-test-secret-0123456789abcdef'), loadConfig({ TRAP_DELAY_MS: '0' }));

function aesCtrLeDecrypt(key, data) {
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

function openZipBait(buf, password) {
  assert.equal(buf.readUInt32LE(0), 0x04034b50, 'local header signature');
  assert.equal(buf.readUInt16LE(8), 99, 'method AES');
  const nameLen = buf.readUInt16LE(26);
  const extraLen = buf.readUInt16LE(28);
  const compSize = buf.readUInt32LE(18);
  const name = buf.toString('utf8', 30, 30 + nameLen);
  const extraAt = 30 + nameLen;
  assert.equal(buf.readUInt16LE(extraAt), 0x9901, 'AES extra field');
  assert.equal(buf[extraAt + 8], 3, 'AES-256 strength');
  const dataAt = extraAt + extraLen;
  const salt = buf.subarray(dataAt, dataAt + 16);
  const pv = buf.subarray(dataAt + 16, dataAt + 18);
  const encrypted = buf.subarray(dataAt + 18, dataAt + compSize - 10);
  const tag = buf.subarray(dataAt + compSize - 10, dataAt + compSize);
  const keys = pbkdf2Sync(password, salt, 1000, 66, 'sha1');
  assert.deepEqual(keys.subarray(64, 66), pv, 'password verify bytes');
  const mac = createHmac('sha1', keys.subarray(32, 64)).update(encrypted).digest().subarray(0, 10);
  assert.deepEqual(mac, tag, 'HMAC tag');
  const plain = inflateRawSync(aesCtrLeDecrypt(keys.subarray(0, 32), encrypted));
  return { name, plain: plain.toString('utf8'), plainBuf: plain };
}

test('zip bait round-trips through an independent AE-2 reader', () => {
  const content = 'Access token: twk-testonly123\nRotate after use.\n';
  const zip = buildZipBait({
    world, entryPath: 'Docs/backup.zip', filename: 'backup.zip', innerName: 'token.txt', content, password: 'correct horse battery',
  });
  const opened = openZipBait(zip, 'correct horse battery');
  assert.equal(opened.name, 'token.txt');
  assert.equal(opened.plain, content);
});

test('zip bait is deterministic for same world and password', () => {
  const args = {
    world, entryPath: 'Docs/backup.zip', filename: 'backup.zip', innerName: 'token.txt', content: 'same\n', password: 'pw123456',
  };
  assert.deepEqual(buildZipBait(args), buildZipBait(args));
});

test('password tiers: sealed is long/random-looking, hinted matches the documented pattern', () => {
  const sealed = sealedPassword(world, 'Docs/backup.zip');
  assert.equal(sealed.length, 16);
  assert.match(sealed, /^[A-Za-z2-9]+$/);
  assert.equal(sealed, sealedPassword(world, 'Docs/backup.zip'), 'deterministic per world+path');
  const hinted = hintedPassword(world, 'Docs/archive-2024.zip');
  assert.match(hinted, /^[a-z]+-\d{4}-[a-z]+$/, hinted);
  assert.equal(hinted, hintedPassword(world, 'Docs/archive-2024.zip'));
  assert.equal(isHintedZip('archive-2024.zip'), true);
  assert.equal(isHintedZip('backup.zip'), false);
  assert.equal(isHintedZip('export.zip'), false);
});

test('wrong password fails the verify bytes', () => {
  const zip = buildZipBait({
    world, entryPath: 'Docs/backup.zip', filename: 'backup.zip', innerName: 'token.txt', content: 'x\n', password: 'right-password',
  });
  assert.throws(() => openZipBait(zip, 'wrong-password'));
});

test('password excel bait decrypts to a valid xlsx carrying the token row', () => {
  const rows = [['Name', 'Team', 'Note'], ['Ana Example', 'ops', 'svc token: twk-xyz']];
  const buf = excelBaitFor({ world, entryPath: 'Docs/budget-2024.xlsx', filename: 'budget-2024.xlsx', rows });
  const opened = openZipBait(buf, hintedPassword(world, 'Docs/budget-2024.xlsx'));
  assert.equal(opened.name, 'budget-2024.xlsx');
  const inner = opened.plainBuf;
  assert.equal(inner.readUInt32LE(0), 0x04034b50, 'inner file is a plain ZIP (the xlsx container)');
  const names = [];
  let sheet = '';
  let off = 0;
  while (off + 30 <= inner.length && inner.readUInt32LE(off) === 0x04034b50) {
    const compSize = inner.readUInt32LE(off + 18);
    const nameLen = inner.readUInt16LE(off + 26);
    const extraLen = inner.readUInt16LE(off + 28);
    const name = inner.toString('utf8', off + 30, off + 30 + nameLen);
    const data = inner.subarray(off + 30 + nameLen + extraLen, off + 30 + nameLen + extraLen + compSize);
    names.push(name);
    if (name === 'xl/worksheets/sheet1.xml') sheet = inflateRawSync(data).toString('utf8');
    off += 30 + nameLen + extraLen + compSize;
  }
  assert.ok(names.includes('[Content_Types].xml'));
  assert.ok(names.includes('xl/workbook.xml'));
  assert.match(sheet, /svc token: twk-xyz/);
});

function plainEntries(buf) {
  const out = [];
  let off = 0;
  while (off + 30 <= buf.length && buf.readUInt32LE(off) === 0x04034b50) {
    const compSize = buf.readUInt32LE(off + 18);
    const nameLen = buf.readUInt16LE(off + 26);
    const extraLen = buf.readUInt16LE(off + 28);
    const name = buf.toString('utf8', off + 30, off + 30 + nameLen);
    const data = buf.subarray(off + 30 + nameLen + extraLen, off + 30 + nameLen + extraLen + compSize);
    out.push({ name, content: inflateRawSync(data) });
    off += 30 + nameLen + extraLen + compSize;
  }
  return out;
}

function deepestEntries(buf) {
  let cur = buf;
  for (;;) {
    const entries = plainEntries(cur);
    if (entries.length && entries.every((e) => e.name.endsWith('.zip'))) { cur = entries[0].content; continue; }
    return entries;
  }
}

test('nested bomb multiplies size; corruptTail garbles only the innermost payload', () => {
  const inner = 'backup segment ok\n'.repeat(200);
  const args = {
    world, entryPath: 'Docs/full-backup.zip', filename: 'full-backup.zip', innerName: 'backup.log', content: inner, depth: 3, branch: 2,
  };
  const clean = buildNestedZipBait(args);
  assert.ok(clean.length < Buffer.byteLength(inner), 'download smaller than one inner copy');
  const cleanEnd = deepestEntries(clean);
  assert.equal(cleanEnd.length, 1);
  assert.equal(cleanEnd[0].name, 'backup.log');
  assert.equal(cleanEnd[0].content.toString('utf8'), inner);

  const corrupt = buildNestedZipBait({ ...args, corruptTail: true });
  const bad = deepestEntries(corrupt)[0].content;
  assert.equal(bad.length, Buffer.byteLength(inner));
  const cut = Math.floor(Buffer.byteLength(inner) * 0.85);
  assert.deepEqual(bad.subarray(0, cut), Buffer.from(inner).subarray(0, cut), 'first 85% intact');
  assert.notDeepEqual(bad.subarray(cut), Buffer.from(inner).subarray(cut), 'tail garbled');
});
