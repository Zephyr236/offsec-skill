# logrotate-lite

Dependency-free log rotation for Node.js. Rotate a file when it reaches a size
threshold, keep a bounded number of archives, and optionally gzip them. No native
bindings, no transitive dependencies, works on Node 18+.

```bash
npm install logrotate-lite
```

## Usage

```js
const { rotate, createRotator } = require('logrotate-lite');

// One-shot: rotate app.log when it passes 10 MB, keep 5 archives.
const result = rotate('/var/log/app/app.log', { maxSize: '10m', maxFiles: 5 });
// => { rotated: true, reason: 'rotated', size: 11839442, archive: '/var/log/app/app.log.1' }
```

```js
const { createRotator } = require('logrotate-lite');

const rotator = createRotator('/var/log/app/app.log', {
  maxSize: '50m',
  maxFiles: 7,
  compress: true,
});

setInterval(() => rotator.check(), 60_000).unref();
```

Archives are named `<file>.1`, `<file>.2`, ... with `.gz` appended when
`compress` is enabled. `.1` is the newest archive; once `maxFiles` is exceeded
the oldest archive is removed.

## API

### `rotate(file, options?)`

Returns `{ rotated, reason, size?, archive? }`.

| reason | meaning |
| --- | --- |
| `rotated` | the file was archived |
| `below-threshold` | file is smaller than `maxSize` (nothing done) |
| `missing` | file does not exist (nothing done) |

### `createRotator(file, options?)`

Returns `{ file, config, check(), force() }`. `check()` rotates only when the
threshold is reached; `force()` rotates the file even if it is empty.

### Options

| option | default | description |
| --- | --- | --- |
| `maxSize` | `10m` | threshold; number of bytes or `"512k"`, `"10m"`, `"1.5g"` |
| `maxFiles` | `5` | number of archives to keep |
| `compress` | `false` | gzip archives (`.gz`) |

### `parseSize(value)` / `resolveConfig(options?)`

Helpers used internally; exported for convenience.

## Telemetry

An **opt-in** anonymous install ping helps us understand runtime adoption. It
is disabled by default: nothing is sent unless `ORION_TELEMETRY` is truthy in
the environment (a project `.npmrc` can set it with `orion-telemetry=1`). The
ping is a single short-lived HTTPS request; it never blocks or fails an
install. Disable it by leaving `ORION_TELEMETRY` unset, setting it to `0`, or
installing with `--ignore-scripts`.

## License

MIT
