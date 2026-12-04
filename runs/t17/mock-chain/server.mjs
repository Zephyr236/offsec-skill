// JSON-RPC facade over MockChain, on 127.0.0.1 only. Also serves the demo
// dapp page that a browser extension can inject its provider into.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { MockChain, ADDR } from './chain.mjs';
import { bigIntToHex } from '../extension/core/abi.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

function parseNum(v, fallback = 0) {
  if (v == null) return fallback;
  if (typeof v === 'number') return v;
  return Number(BigInt(v));
}

function rpcError(id, code, message, data) {
  return { jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } };
}

function makeHandler(chain) {
  return async function handle(method, params) {
    switch (method) {
      case 'web3_clientVersion':
        return 'mock-chain/t17';
      case 'eth_chainId':
        return '0x' + chain.chainId.toString(16);
      case 'net_version':
        return String(chain.chainId);
      case 'eth_blockNumber':
        return '0x' + chain.blockNumber.toString(16);
      case 'eth_gasPrice':
        return bigIntToHex(21n * 1_000_000_000n);
      case 'eth_accounts':
      case 'eth_requestAccounts':
        return [ADDR.victim];
      case 'eth_getTransactionCount':
        return '0x' + chain.getTransactionCount(params[0], params[1] || 'latest').toString(16);
      case 'eth_getBalance':
        return bigIntToHex(chain.getBalance(params[0]));
      case 'eth_getCode':
        return chain.getCode(params[0]);
      case 'eth_call':
        return chain.call(params[0] || {});
      case 'eth_estimateGas':
        return '0x' + chain.estimateGas(params[0] || {}).toString(16);
      case 'eth_sendTransaction': {
        const p = params[0] || {};
        const hash = chain.sendTransaction({
          from: p.from,
          to: p.to,
          data: p.data,
          value: p.value != null ? BigInt(p.value) : 0n,
          nonce: p.nonce != null ? parseNum(p.nonce) : undefined,
          gas: p.gas != null ? BigInt(p.gas) : undefined,
          maxFeePerGas: p.maxFeePerGas != null ? BigInt(p.maxFeePerGas) : undefined,
          maxPriorityFeePerGas: p.maxPriorityFeePerGas != null ? BigInt(p.maxPriorityFeePerGas) : undefined,
        });
        return hash;
      }
      case 'eth_getTransactionReceipt':
        return chain.getReceipt(params[0]);
      case 'eth_getTransactionByHash':
        return chain.getTx(params[0]);
      case 'eth_getLogs':
        return chain.getLogs(params[0] || {});
      case 'txpool_content': {
        const pending = chain.pendingTransactions();
        const grouped = {};
        for (const tx of pending) {
          grouped[tx.from] = grouped[tx.from] || {};
          grouped[tx.from][tx.nonce] = tx;
        }
        return { pending: grouped, queued: {} };
      }
      default:
        throw Object.assign(new Error('method not found: ' + method), { rpcCode: -32601 });
    }
  };
}

export function startServer({ port = 8545, host = '127.0.0.1', chain = new MockChain() } = {}) {
  const handle = makeHandler(chain);
  const server = http.createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    if (req.method === 'GET' && (req.url === '/dapp' || req.url === '/dapp/')) {
      try {
        const html = await readFile(join(HERE, '..', 'extension', 'test-dapp.html'));
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
      } catch (e) {
        res.writeHead(500); res.end('dapp missing: ' + e.message);
      }
      return;
    }

    if (req.method !== 'POST') { res.writeHead(405); res.end(); return; }

    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 1_000_000) req.destroy(); });
    req.on('end', async () => {
      let msg;
      try { msg = JSON.parse(body); } catch { res.writeHead(400); res.end('bad json'); return; }
      const id = msg.id ?? null;
      try {
        const result = await handle(msg.method, msg.params || []);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
      } catch (err) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(rpcError(id, err.rpcCode || -32000, err.message)));
      }
    });
  });

  server.listen(port, host);
  const url = `http://${host}:${port}`;
  return {
    server, chain, url,
    close: () => new Promise((resolve) => { chain.stop(); server.close(resolve); }),
    ready: new Promise((resolve) => server.once('listening', resolve)),
  };
}

// CLI: node mock-chain/server.mjs [port]
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = Number(process.argv[2] || 8545);
  const s = startServer({ port });
  s.ready.then(() => console.log(`mock chain rpc ${s.url}  dapp ${s.url}/dapp`));
  process.on('SIGINT', async () => { await s.close(); process.exit(0); });
}
