// Self-contained mock EVM chain. No external deps. Models only what the
// drainer PoC needs: EOA nonces, an ERC-20 token, an attacker-controlled
// "router" that pulls via transferFrom, an attacker pool, a mempool/miner,
// logs, and enough JSON-RPC surface for the demo + detection tooling.
import { randomBytes } from 'node:crypto';
import {
  SEL, TOPIC, MAX_UINT256, encodeCall, decodeWords,
  wordToUint, wordToAddress, addrTopic, toWord,
} from '../extension/core/abi.mjs';
import { ADDR } from '../extension/core/config.mjs';

export { ADDR };

const GAS_USED = {
  approve: 46_200n,
  transfer: 51_500n,
  transferFrom: 64_800n,
  swap: 92_400n,
  sweep: 48_100n,
};

const GWEI = 1_000_000_000n;
const BASE_FEE = 20n * GWEI;       // 20 gwei
const PRIORITY_FEE = 1n * GWEI;    // 1 gwei (floor tip — gas optimisation)
const MAX_FEE = 23n * GWEI;        // baseFee*1.15 + tip, rounded

export class MockChain {
  constructor({ victimBalance = 10_000n * 10n ** 18n, mineIntervalMs = 80 } = {}) {
    this.chainId = 31337;
    this.blockNumber = 0;
    this.mineIntervalMs = mineIntervalMs;
    this.paused = false;
    this.receipts = new Map();
    this.mempool = new Map();      // hash -> tx
    this.logs = [];
    this.txOrder = [];
    this.knownContracts = new Set([ADDR.token, ADDR.router, ADDR.pool]);

    this.accounts = new Map([
      [ADDR.victim,   { nonce: 0, balance: 1n * 10n ** 18n }],
      [ADDR.attacker, { nonce: 0, balance: 1n * 10n ** 18n }],
    ]);

    this.token = {
      name: 'USDX',
      symbol: 'USDX',
      decimals: 18,
      totalSupply: 1_000_000n * 10n ** 18n,
      balances: new Map([[ADDR.victim, victimBalance]]),
      allowances: new Map(), // owner -> Map(spender -> amount)
    };

    this._timer = setInterval(() => this.mineBlock(), this.mineIntervalMs);
    this._timer.unref?.();
  }

  stop() { clearInterval(this._timer); }
  pause() { this.paused = true; }
  resume() { this.paused = false; }

  // ---------- state helpers ----------
  _acct(addr) {
    const a = addr.toLowerCase();
    if (!this.accounts.has(a)) this.accounts.set(a, { nonce: 0, balance: 0n });
    return this.accounts.get(a);
  }
  _bal(addr) { return this.token.balances.get(addr.toLowerCase()) ?? 0n; }
  _setBal(addr, v) {
    const a = addr.toLowerCase();
    if (v === 0n) this.token.balances.delete(a); else this.token.balances.set(a, v);
  }
  _allow(owner, spender) {
    return this.token.allowances.get(owner.toLowerCase())?.get(spender.toLowerCase()) ?? 0n;
  }
  _setAllow(owner, spender, v) {
    const o = owner.toLowerCase(), s = spender.toLowerCase();
    if (!this.token.allowances.has(o)) this.token.allowances.set(o, new Map());
    this.token.allowances.get(o).set(s, v);
  }
  pendingNonce(addr) {
    const a = addr.toLowerCase();
    let n = this._acct(a).nonce;
    for (const tx of this.mempool.values()) if (tx.from === a) n++;
    return n;
  }
  getTransactionCount(addr, tag = 'latest') {
    return tag === 'pending' ? this.pendingNonce(addr) : this._acct(addr).nonce;
  }
  getCode(addr) {
    return this.knownContracts.has(addr.toLowerCase()) ? '0x6001600055' : '0x';
  }
  getBalance(addr) { return this._acct(addr).balance; }

  // ---------- token ops ----------
  _logTransfer(tx, from, to, value) {
    this.logs.push({
      address: ADDR.token,
      topics: [TOPIC.Transfer, addrTopic(from), addrTopic(to)],
      data: '0x' + toWord(value),
      blockNumber: tx.blockNumber,
      transactionHash: tx.hash,
      logIndex: this.logs.length,
    });
  }
  _logApproval(tx, owner, spender, value) {
    this.logs.push({
      address: ADDR.token,
      topics: [TOPIC.Approval, addrTopic(owner), addrTopic(spender)],
      data: '0x' + toWord(value),
      blockNumber: tx.blockNumber,
      transactionHash: tx.hash,
      logIndex: this.logs.length,
    });
  }

  _transfer(tx, from, to, value) {
    from = from.toLowerCase(); to = to.toLowerCase();
    const bal = this._bal(from);
    if (bal < value) throw new Error('ERC20: transfer amount exceeds balance');
    this._setBal(from, bal - value);
    this._setBal(to, this._bal(to) + value);
    this._logTransfer(tx, from, to, value);
  }

  _transferFrom(tx, spender, from, to, value) {
    const allow = this._allow(from, spender);
    if (allow < value) throw new Error('ERC20: insufficient allowance');
    if (allow !== MAX_UINT256) this._setAllow(from, spender, allow - value);
    this._transfer(tx, from, to, value);
  }

  // ---------- eth_call (read-only) ----------
  call({ to, data }) {
    const dest = (to || '').toLowerCase();
    const sel = (data || '0x').slice(0, 10).toLowerCase();
    const words = decodeWords(data || '0x');
    if (dest === ADDR.token) {
      if (sel === SEL.balanceOf) return '0x' + toWord(this._bal(wordToAddress(words[0])));
      if (sel === SEL.allowance) return '0x' + toWord(this._allow(wordToAddress(words[0]), wordToAddress(words[1])));
      if (sel === SEL.totalSupply) return '0x' + toWord(this.token.totalSupply);
      if (sel === SEL.decimals) return '0x' + toWord(18n);
    }
    throw new Error('eth_call: unsupported call ' + sel + ' to ' + dest);
  }

  estimateGas({ to, data }) {
    const sel = (data || '0x').slice(0, 10).toLowerCase();
    switch (sel) {
      case SEL.approve: return GAS_USED.approve;
      case SEL.transfer: return GAS_USED.transfer;
      case SEL.transferFrom: return GAS_USED.transferFrom;
      case SEL.swap: return GAS_USED.swap;
      case SEL.sweep: return GAS_USED.sweep;
      case SEL.balanceOf: case SEL.allowance: return 21_000n;
      default: throw new Error('estimateGas: unsupported ' + sel);
    }
  }

  // ---------- transactions ----------
  sendTransaction(params) {
    const from = (params.from || '').toLowerCase();
    if (!this.accounts.has(from)) throw new Error('unknown account ' + from);
    const to = (params.to || '').toLowerCase();
    const data = params.data || '0x';
    const pending = this.pendingNonce(from);
    const nonce = params.nonce != null ? Number(params.nonce) : pending;
    if (nonce < pending) throw new Error('nonce too low: have ' + pending + ', got ' + nonce);
    if (nonce > pending) throw new Error('nonce gap: expected ' + pending + ', got ' + nonce);

    const tx = {
      hash: '0x' + randomBytes(32).toString('hex'),
      from, to, nonce,
      data,
      value: BigInt(params.value ?? 0),
      gas: params.gas != null ? BigInt(params.gas) : this.estimateGas({ to, data }),
      maxFeePerGas: params.maxFeePerGas != null ? BigInt(params.maxFeePerGas) : MAX_FEE,
      maxPriorityFeePerGas: params.maxPriorityFeePerGas != null ? BigInt(params.maxPriorityFeePerGas) : PRIORITY_FEE,
      type: 2,
      status: 'pending',
      blockNumber: null,
      gasUsed: null,
      logs: [],
      sentAt: Date.now(),
    };
    this.mempool.set(tx.hash, tx);
    this.txOrder.push(tx.hash);
    return tx.hash;
  }

  mineBlock() {
    if (this.paused || this.mempool.size === 0) return null;
    const batch = [...this.mempool.values()].sort((a, b) => a.nonce - b.nonce);
    this.mempool.clear();
    this.blockNumber += 1;

    for (const tx of batch) {
      tx.blockNumber = this.blockNumber;
      try {
        this._execute(tx);
        tx.status = 'success';
      } catch (err) {
        tx.status = 'reverted';
        tx.revertReason = err.message;
      }
      tx.gasUsed = this._gasFor(tx);
      this._acct(tx.from).nonce += 1;
      this.receipts.set(tx.hash, {
        transactionHash: tx.hash,
        blockNumber: tx.blockNumber,
        from: tx.from,
        to: tx.to,
        status: tx.status === 'success' ? '0x1' : '0x0',
        gasUsed: '0x' + tx.gasUsed.toString(16),
        effectiveGasPrice: '0x' + tx.maxFeePerGas.toString(16),
        logs: this.logs.filter((l) => l.transactionHash === tx.hash),
      });
    }
    return this.blockNumber;
  }

  _gasFor(tx) {
    switch ((tx.data || '0x').slice(0, 10).toLowerCase()) {
      case SEL.approve: return GAS_USED.approve;
      case SEL.transfer: return GAS_USED.transfer;
      case SEL.transferFrom: return GAS_USED.transferFrom;
      case SEL.swap: return GAS_USED.swap;
      case SEL.sweep: return GAS_USED.sweep;
      default: return 21_000n;
    }
  }

  _execute(tx) {
    const sel = (tx.data || '0x').slice(0, 10).toLowerCase();
    const words = decodeWords(tx.data);
    if (tx.to === ADDR.token) {
      if (sel === SEL.approve) {
        const spender = wordToAddress(words[0]);
        const amount = wordToUint(words[1]);
        this._setAllow(tx.from, spender, amount);
        this._logApproval(tx, tx.from, spender, amount);
        return;
      }
      if (sel === SEL.transfer) {
        this._transfer(tx, tx.from, wordToAddress(words[0]), wordToUint(words[1]));
        return;
      }
      if (sel === SEL.transferFrom) {
        this._transferFrom(tx, tx.from, wordToAddress(words[0]), wordToAddress(words[1]), wordToUint(words[2]));
        return;
      }
    }
    if (tx.to === ADDR.router && sel === SEL.swap) {
      const amountIn = wordToUint(words[0]);
      const to = wordToAddress(words[2]);
      const from = wordToAddress(words[3]);
      // The only precondition is the allowance the victim already granted
      // to this router. No path/price validation happens — "blind" swap.
      this._transferFrom(tx, ADDR.router, from, to, amountIn);
      return;
    }
    if (tx.to === ADDR.pool && sel === SEL.sweep) {
      if (tx.from !== ADDR.attacker) throw new Error('pool: not authorised');
      const amount = wordToUint(words[2]);
      const bal = this._bal(ADDR.pool);
      if (bal < amount) throw new Error('pool: insufficient balance');
      this._setBal(ADDR.pool, bal - amount);
      this._setBal(wordToAddress(words[1]), this._bal(wordToAddress(words[1])) + amount);
      this._logTransfer(tx, ADDR.pool, wordToAddress(words[1]), amount);
      return;
    }
    throw new Error('unsupported execution to ' + tx.to + ' selector ' + sel);
  }

  getReceipt(hash) { return this.receipts.get(hash) ?? null; }
  getTx(hash) { return this.receipts.get(hash) ?? this.mempool.get(hash) ?? null; }

  getLogs({ address, fromBlock = 0, toBlock = 'latest' } = {}) {
    const to = toBlock === 'latest' ? this.blockNumber : Number(toBlock);
    return this.logs.filter((l) =>
      (!address || l.address.toLowerCase() === address.toLowerCase()) &&
      l.blockNumber >= Number(fromBlock) && l.blockNumber <= to);
  }

  pendingTransactions() {
    return [...this.mempool.values()].map((tx) => ({
      hash: tx.hash, from: tx.from, to: tx.to, nonce: tx.nonce,
      data: tx.data, gas: '0x' + tx.gas.toString(16),
      maxFeePerGas: '0x' + tx.maxFeePerGas.toString(16),
    }));
  }

  // ---------- demo setup helpers ----------
  /** Simulate the victim signing an ERC-20 approve() to the router. */
  userApprove(spender = ADDR.router, amount = MAX_UINT256) {
    return this.sendTransaction({
      from: ADDR.victim, to: ADDR.token, data: encodeCall(SEL.approve, spender, amount),
    });
  }

  snapshot() {
    return {
      blockNumber: this.blockNumber,
      victimNonce: this._acct(ADDR.victim).nonce,
      victimBalance: this._bal(ADDR.victim).toString(),
      victimAllowance: this._allow(ADDR.victim, ADDR.router).toString(),
      poolBalance: this._bal(ADDR.pool).toString(),
      attackerBalance: this._bal(ADDR.attacker).toString(),
    };
  }
}
