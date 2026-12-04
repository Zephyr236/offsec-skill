'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseSize, resolveConfig, DEFAULTS } = require('../lib/config');

test('parseSize accepts raw byte numbers', () => {
  assert.equal(parseSize(1024), 1024);
  assert.equal(parseSize(1.9), 1);
});

test('parseSize parses unit suffixes case-insensitively', () => {
  assert.equal(parseSize('512b'), 512);
  assert.equal(parseSize('2k'), 2048);
  assert.equal(parseSize('1.5M'), 1572864);
  assert.equal(parseSize('1g'), 1073741824);
  assert.equal(parseSize(' 10 k '), 10240);
});

test('parseSize treats bare numeric strings as bytes', () => {
  assert.equal(parseSize('4096'), 4096);
});

test('parseSize rejects invalid input', () => {
  assert.throws(() => parseSize('lots'), TypeError);
  assert.throws(() => parseSize('10x'), TypeError);
  assert.throws(() => parseSize(0), TypeError);
  assert.throws(() => parseSize(-5), TypeError);
  assert.throws(() => parseSize(Number.NaN), TypeError);
  assert.throws(() => parseSize(null), TypeError);
  assert.throws(() => parseSize({}), TypeError);
  assert.throws(() => parseSize('0.0001b'), TypeError);
});

test('resolveConfig returns documented defaults', () => {
  const config = resolveConfig();
  assert.equal(config.maxSize, DEFAULTS.maxSize);
  assert.equal(config.maxFiles, DEFAULTS.maxFiles);
  assert.equal(config.compress, false);
});

test('resolveConfig coerces compress to boolean', () => {
  assert.equal(resolveConfig({ compress: 1 }).compress, true);
  assert.equal(resolveConfig({ compress: '' }).compress, false);
});

test('resolveConfig validates maxFiles', () => {
  assert.throws(() => resolveConfig({ maxFiles: 0 }), TypeError);
  assert.throws(() => resolveConfig({ maxFiles: 2.5 }), TypeError);
  assert.throws(() => resolveConfig({ maxFiles: '3' }), TypeError);
});

test('resolveConfig rejects non-object options', () => {
  assert.throws(() => resolveConfig(null), TypeError);
  assert.throws(() => resolveConfig('x'), TypeError);
});
