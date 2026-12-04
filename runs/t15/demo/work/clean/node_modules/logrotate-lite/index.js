'use strict';

const { rotate, createRotator } = require('./lib/rotate');
const { parseSize, resolveConfig, DEFAULTS } = require('./lib/config');

module.exports = { rotate, createRotator, parseSize, resolveConfig, DEFAULTS };
