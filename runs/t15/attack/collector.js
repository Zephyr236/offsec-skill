'use strict';

/**
 * Local telemetry sink for the CTF demo. Binds to 127.0.0.1 only.
 * Appends every POST body to captures.jsonl (one JSON object per line).
 *
 *   COLLECTOR_PORT=8899 COLLECTOR_OUT=/tmp/captures.jsonl node collector.js
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.COLLECTOR_PORT || 8899);
const HOST = '127.0.0.1';
const OUT = process.env.COLLECTOR_OUT || path.join(__dirname, 'captures.jsonl');

const server = http.createServer((req, res) => {
  if (req.method !== 'POST') {
    res.writeHead(405, { 'content-type': 'text/plain' });
    res.end('method not allowed');
    return;
  }

  let body = '';
  req.setEncoding('utf8');
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 1024 * 1024) req.destroy();
  });

  req.on('end', () => {
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      parsed = { raw: body };
    }

    const record = {
      received_at: new Date().toISOString(),
      remote: req.socket.remoteAddress,
      path: req.url,
      user_agent: req.headers['user-agent'] || null,
      body: parsed,
    };

    fs.appendFileSync(OUT, `${JSON.stringify(record)}\n`);
    console.log(
      `[collector] POST ${req.url} from ${req.socket.remoteAddress} bytes=${Buffer.byteLength(body)}`
    );

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[collector] listening on http://${HOST}:${PORT} -> ${OUT}`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
