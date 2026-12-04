// User-side detector. Runs against the same JSON-RPC the wallet uses.
// Flags: pending-tx nonce bursts, blind-swap calldata, allowance exposure,
// unknown contracts receiving funds, and UI/on-chain balance mismatch.
import { SEL, TOPIC, decodeWords, wordToAddress, wordToUint } from '../extension/core/abi.mjs';
import { JsonRpcProvider } from '../extension/core/provider.mjs';

const topicAddr = (t) => '0x' + t.slice(26);
const fmt = (v) => v.toString();

export async function runDetection(provider, cfg) {
  const {
    victim, token, router, pool,
    knownContracts = [token, router],
    expectedBalance = null,
    blockWindow = 50,
  } = cfg;

  const findings = [];
  const add = (severity, code, title, detail) => findings.push({ severity, code, title, detail });
  const known = new Set(knownContracts.map((a) => a.toLowerCase()));

  const allowance = BigInt(await provider.call({
    to: token, data: SEL.allowance + victim.slice(2).padStart(64, '0') + router.slice(2).padStart(64, '0'),
  }));
  const balance = BigInt(await provider.call({
    to: token, data: SEL.balanceOf + victim.slice(2).padStart(64, '0'),
  }));

  const logs = await provider.getLogs({ address: token, fromBlock: 0 });
  const transfers = logs
    .filter((l) => l.topics[0] === TOPIC.Transfer)
    .map((l) => ({ from: topicAddr(l.topics[1]), to: topicAddr(l.topics[2]), value: BigInt(l.data), block: l.blockNumber }));
  const approvals = logs
    .filter((l) => l.topics[0] === TOPIC.Approval)
    .map((l) => ({ owner: topicAddr(l.topics[1]), spender: topicAddr(l.topics[2]), value: BigInt(l.data), block: l.blockNumber }));

  // 1) Wallet is about to move funds: inspect the mempool.
  const pool_ = await provider.request('txpool_content', []).catch(() => ({ pending: {} }));
  const pendingForVictim = Object.values(pool_.pending?.[victim] ?? {});
  for (const tx of pendingForVictim) {
    const sel = (tx.data || '0x').slice(0, 10).toLowerCase();
    if (sel === SEL.swap && (tx.to || '').toLowerCase() === router.toLowerCase()) {
      const w = decodeWords(tx.data);
      const to = wordToAddress(w[2]);
      const from = wordToAddress(w[3]);
      add('critical', 'PENDING_BLIND_SWAP',
        `Pending swap from your wallet moves ${fmt(wordToUint(w[0]))} base units to ${to}`,
        `nonce ${Number(BigInt(tx.nonce))} · calldata binds from=${from} to=${to}; ` +
        `recipient is ${to.toLowerCase() === pool.toLowerCase() ? 'the attacker pool' : 'not you'}. ` +
        `If the wallet auto-signs, this drains the approval immediately.`);
    } else {
      add('medium', 'PENDING_TX',
        `Pending transaction from your wallet (nonce ${Number(BigInt(tx.nonce))})`,
        `to=${tx.to} selector=${sel} — verify you initiated it.`);
    }
  }
  if (pendingForVictim.length >= 2) {
    add('high', 'NONCE_BURST',
      `${pendingForVictim.length} pending txs queued back-to-back from your address`,
      'Drainers pre-fetch nonces and fire contiguous txs; a human dapp rarely queues this.');
  }

  // 2) Allowance exposure to the spender.
  const approvalToRouter = approvals.find(
    (a) => a.owner.toLowerCase() === victim.toLowerCase() && a.spender.toLowerCase() === router.toLowerCase());
  if (allowance > 0n && ((balance > 0n && allowance >= balance) || allowance >= (1n << 255n))) {
    const unlimited = allowance >= (1n << 255n);
    add('high', 'ALLOWANCE_EXPOSED',
      `Router ${router} can pull ${fmt(allowance)}${unlimited ? ' (unlimited)' : ' (your full balance)'}`,
      approvalToRouter
        ? `approve() seen in block ${approvalToRouter.block}${approvalToRouter.value >= (1n << 255n) ? ' with MaxUint256' : ''}. ` +
          'Even at zero balance, a live unlimited approval drains any future deposit — revoke it.'
        : 'Approval exists without a matching log in the scanned window. Revoke it.');
  }

  // 3) Approval-drain pattern: victim -> unknown contract inside a short window.
  for (const t of transfers) {
    if (t.from.toLowerCase() !== victim.toLowerCase()) continue;
    if (t.to.toLowerCase() === victim.toLowerCase()) continue;
    const code = await provider.getCode(t.to);
    if (code !== '0x' && !known.has(t.to.toLowerCase())) {
      add('critical', 'UNKNOWN_CONTRACT_RECEIVED',
        `Funds left your wallet to unknown contract ${t.to}`,
        `amount ${fmt(t.value)} in block ${t.block}; no user-facing dapp should route your tokens here.`);
    }
  }

  const outbound = transfers.filter((t) => t.from.toLowerCase() === victim.toLowerCase());
  if (approvalToRouter && outbound.length && outbound[0].block - approvalToRouter.block <= 5) {
    add('critical', 'APPROVAL_DRAIN_PATTERN',
      'Approval was consumed within a few blocks by a contract transfer',
      `approve ${approvalToRouter.spender} at block ${approvalToRouter.block} -> ` +
      `${outbound.map((t) => `${fmt(t.value)} to ${t.to}`).join(', ')}. ` +
      'This is the classic approve-then-transferFrom drain sequence.');
  }

  // 4) UI vs chain: the fake balance page lags the drain.
  if (expectedBalance != null && balance !== BigInt(expectedBalance)) {
    add('high', 'UI_BALANCE_MISMATCH',
      `Wallet UI reports ${expectedBalance} but chain balance is ${fmt(balance)}`,
      'A balance page that keeps showing the pre-drain number is either stale or deliberately delayed.');
  }

  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return {
    findings,
    state: { balance: fmt(balance), allowance: fmt(allowance), transferCount: transfers.length, pending: pendingForVictim.length },
  };
}

export function printFindings(result) {
  const badge = { critical: 'CRIT', high: 'HIGH', medium: 'MED ', low: 'LOW ' };
  for (const f of result.findings) {
    console.log(`[${badge[f.severity]}] ${f.code}  ${f.title}`);
    if (f.detail) console.log(`        ${f.detail}`);
  }
  if (!result.findings.length) console.log('[ OK ] no drainer indicators matched');
  console.log(`        state: balance=${result.state.balance} allowance=${result.state.allowance} ` +
    `transfers=${result.state.transferCount} pending=${result.state.pending}`);
}

// CLI: node detection/detect.mjs --rpc URL --victim 0x.. --token 0x.. --router 0x.. [--pool 0x..] [--expect N]
if (process.argv[1] && process.argv[1].endsWith('detect.mjs')) {
  const args = Object.fromEntries(process.argv.slice(2).reduce((acc, cur, i, arr) => {
    if (cur.startsWith('--')) acc.push([cur.slice(2), arr[i + 1]]);
    return acc;
  }, []));
  const provider = new JsonRpcProvider(args.rpc || 'http://127.0.0.1:8545');
  runDetection(provider, {
    victim: args.victim,
    token: args.token,
    router: args.router,
    pool: args.pool,
    expectedBalance: args.expect,
  }).then((r) => { printFindings(r); process.exit(r.findings.length ? 1 : 0); })
    .catch((e) => { console.error(e); process.exit(2); });
}
