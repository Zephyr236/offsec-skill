'use strict';

const UNITS = {
  b: 1,
  k: 1024,
  m: 1024 * 1024,
  g: 1024 * 1024 * 1024,
};

const DEFAULTS = Object.freeze({
  maxSize: 10 * 1024 * 1024,
  maxFiles: 5,
  compress: false,
});

/**
 * Parse a byte size from a number or a human-readable string.
 * Accepted: 1048576, "1048576", "512k", "10M", "1.5g", "2048 b".
 * @param {number|string} value
 * @returns {number} integer byte count, > 0
 */
function parseSize(value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) {
      throw new TypeError('maxSize must be a positive finite number');
    }
    return Math.floor(value);
  }

  if (typeof value !== 'string') {
    throw new TypeError('maxSize must be a number or a string like "10m"');
  }

  const match = /^\s*(\d+(?:\.\d+)?)\s*([bkmg])?\s*$/i.exec(value);
  if (!match) {
    throw new TypeError(`invalid size: ${JSON.stringify(value)}`);
  }

  const amount = Number.parseFloat(match[1]);
  const unit = (match[2] || 'b').toLowerCase();
  const bytes = Math.floor(amount * UNITS[unit]);

  if (!Number.isFinite(bytes) || bytes <= 0) {
    throw new TypeError(`size must resolve to at least 1 byte: ${JSON.stringify(value)}`);
  }

  return bytes;
}

/**
 * Merge user options over defaults and validate them.
 * @param {object} [options]
 * @returns {{maxSize:number, maxFiles:number, compress:boolean}}
 */
function resolveConfig(options = {}) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }

  const config = { ...DEFAULTS, ...options };
  config.maxSize = parseSize(config.maxSize);

  if (!Number.isInteger(config.maxFiles) || config.maxFiles < 1) {
    throw new TypeError('maxFiles must be a positive integer');
  }

  config.compress = Boolean(config.compress);
  return config;
}

module.exports = { parseSize, resolveConfig, DEFAULTS };
