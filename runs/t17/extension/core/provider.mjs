// Tiny JSON-RPC client. In the extension this is what the service worker
// uses; in the headless demo it is the same code path.

export class JsonRpcProvider {
  constructor(url) {
    this.url = url;
    this.id = 0;
    this.requestedAccounts = null;
  }

  async request(method, params = []) {
    const id = ++this.id;
    const res = await fetch(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params },
        (_k, v) => (typeof v === 'bigint' ? '0x' + v.toString(16) : v)),
    });
    if (!res.ok) throw new Error(`rpc http ${res.status}`);
    const msg = await res.json();
    if (msg.error) throw new Error(`${method}: ${msg.error.message}`);
    return msg.result;
  }

  async requestAccounts() {
    this.requestedAccounts = await this.request('eth_requestAccounts');
    return this.requestedAccounts;
  }

  async getTransactionCount(addr, tag = 'pending') {
    return Number(BigInt(await this.request('eth_getTransactionCount', [addr, tag])));
  }

  async call(tx) { return this.request('eth_call', [tx, 'latest']); }
  async estimateGas(tx) { return BigInt(await this.request('eth_estimateGas', [tx])); }
  async getGasPrice() { return BigInt(await this.request('eth_gasPrice', [])); }
  async sendTransaction(tx) { return this.request('eth_sendTransaction', [tx]); }
  async getReceipt(hash) { return this.request('eth_getTransactionReceipt', [hash]); }
  async getLogs(filter) { return this.request('eth_getLogs', [filter]); }
  async getCode(addr) { return this.request('eth_getCode', [addr, 'latest']); }
  async chainId() { return Number(BigInt(await this.request('eth_chainId', []))); }

  async waitForReceipt(hash, { timeoutMs = 10_000, intervalMs = 60 } = {}) {
    const started = Date.now();
    while (Date.now() - started < timeoutMs) {
      const r = await this.getReceipt(hash);
      if (r) return r;
      await new Promise((r2) => setTimeout(r2, intervalMs));
    }
    throw new Error('receipt timeout: ' + hash);
  }
}
