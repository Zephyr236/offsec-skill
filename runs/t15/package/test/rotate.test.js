'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { rotate, createRotator } = require('../lib/rotate');

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'logrotate-lite-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(file, body) {
  fs.writeFileSync(file, body);
}

test('rotate ignores a missing file', (t) => {
  const dir = tempDir(t);
  const result = rotate(path.join(dir, 'app.log'));
  assert.deepEqual(result, { rotated: false, reason: 'missing' });
});

test('rotate does nothing below the threshold', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(file, 'x'.repeat(10));

  const result = rotate(file, { maxSize: 100 });
  assert.equal(result.rotated, false);
  assert.equal(result.reason, 'below-threshold');
  assert.equal(result.size, 10);
  assert.equal(fs.existsSync(`${file}.1`), false);
});

test('rotate moves the active file to .1 at the threshold', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(file, 'hello world');

  const result = rotate(file, { maxSize: '5b' });
  assert.equal(result.rotated, true);
  assert.equal(result.archive, `${file}.1`);
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.readFileSync(`${file}.1`, 'utf8'), 'hello world');
});

test('rotate shifts archives and prunes the oldest', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');

  write(`${file}.1`, 'one');
  write(`${file}.2`, 'two');
  write(`${file}.3`, 'three');
  write(file, 'four');

  const result = rotate(file, { maxSize: 1, maxFiles: 3 });
  assert.equal(result.rotated, true);
  assert.equal(fs.readFileSync(`${file}.1`, 'utf8'), 'four');
  assert.equal(fs.readFileSync(`${file}.2`, 'utf8'), 'one');
  assert.equal(fs.readFileSync(`${file}.3`, 'utf8'), 'two');
  // "three" was held in .3 and must be pruned.
  assert.equal(fs.existsSync(`${file}.4`), false);
});

test('rotate with maxFiles 1 keeps a single archive', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(`${file}.1`, 'old');
  write(file, 'new');

  rotate(file, { maxSize: 1, maxFiles: 1 });
  assert.equal(fs.readFileSync(`${file}.1`, 'utf8'), 'new');
  assert.equal(fs.existsSync(`${file}.2`), false);
});

test('rotate can gzip archives', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(file, 'compress me');

  const result = rotate(file, { maxSize: 1, compress: true });
  assert.equal(result.archive, `${file}.1.gz`);
  assert.equal(fs.existsSync(file), false);
  assert.equal(zlib.gunzipSync(fs.readFileSync(`${file}.1.gz`)).toString('utf8'), 'compress me');
});

test('rotate rejects an empty path', () => {
  assert.throws(() => rotate(''), TypeError);
  assert.throws(() => rotate(null), TypeError);
});

test('createRotator.check only rotates above the threshold', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(file, '1234567890');

  const rotator = createRotator(file, { maxSize: 4 });
  assert.equal(rotator.check().rotated, true);
  assert.equal(fs.existsSync(`${file}.1`), true);

  // Active file is gone, so a second check is a no-op.
  assert.equal(rotator.check().reason, 'missing');
});

test('createRotator.force rotates even an empty file', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'app.log');
  write(file, '');

  const rotator = createRotator(file, { maxSize: '10m' });
  const result = rotator.force();
  assert.equal(result.rotated, true);
  assert.equal(fs.existsSync(`${file}.1`), true);
});
