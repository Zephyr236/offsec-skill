'use strict';

const fs = require('fs');
const zlib = require('zlib');
const { resolveConfig } = require('./config');

function archivePath(file, index, config) {
  return `${file}.${index}${config.compress ? '.gz' : ''}`;
}

function fileSize(file) {
  try {
    return fs.statSync(file).size;
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

function exists(file) {
  try {
    fs.accessSync(file);
    return true;
  } catch {
    return false;
  }
}

function rotateFile(file, config, force) {
  const size = fileSize(file);

  if (size === null) {
    return { rotated: false, reason: 'missing' };
  }

  if (!force && size < config.maxSize) {
    return { rotated: false, reason: 'below-threshold', size };
  }

  const oldest = archivePath(file, config.maxFiles, config);
  if (exists(oldest)) fs.unlinkSync(oldest);

  for (let index = config.maxFiles - 1; index >= 1; index -= 1) {
    const from = archivePath(file, index, config);
    const to = archivePath(file, index + 1, config);
    if (exists(from)) fs.renameSync(from, to);
  }

  const first = archivePath(file, 1, config);

  if (config.compress) {
    fs.writeFileSync(first, zlib.gzipSync(fs.readFileSync(file)));
    fs.unlinkSync(file);
  } else {
    fs.renameSync(file, first);
  }

  return { rotated: true, reason: 'rotated', size, archive: first };
}

/**
 * Rotate one file if it has reached its size threshold.
 *
 * Archives are named `<file>.1`, `<file>.2`, ... (`<file>.1.gz` when
 * `compress` is enabled). The newest archive is `.1`; the oldest is
 * deleted once `maxFiles` would be exceeded.
 *
 * Missing files are ignored (nothing to rotate).
 *
 * @param {string} file absolute or relative path to the active log file
 * @param {object} [options]
 * @param {number|string} [options.maxSize=10m]
 * @param {number} [options.maxFiles=5] number of archives to keep
 * @param {boolean} [options.compress=false] gzip archives
 * @returns {{rotated:boolean, reason:string, size?:number, archive?:string}}
 */
function rotate(file, options = {}) {
  if (typeof file !== 'string' || file.length === 0) {
    throw new TypeError('file must be a non-empty path');
  }
  return rotateFile(file, resolveConfig(options), false);
}

/**
 * Create a reusable rotator bound to one file and one config.
 * @param {string} file
 * @param {object} [options]
 */
function createRotator(file, options = {}) {
  if (typeof file !== 'string' || file.length === 0) {
    throw new TypeError('file must be a non-empty path');
  }
  const config = resolveConfig(options);
  return {
    file,
    config,
    /** Rotate only when the threshold has been reached. */
    check() {
      return rotateFile(file, config, false);
    },
    /** Rotate unconditionally (even an empty file). */
    force() {
      return rotateFile(file, config, true);
    },
  };
}

module.exports = { rotate, createRotator };
