// Minimal ABI codec shared by the mock chain, the drainer core, and detection.
// Only the handful of fixed-width functions this PoC needs. No external deps.

export const SEL = {
  // ERC-20
  balanceOf:     '0x70a08231',
  allowance:     '0xdd62ed3e',
  approve:       '0x095ea7b3',
  transfer:      '0xa9059cbb',
  transferFrom:  '0x23b872dd',
  totalSupply:   '0x18160ddd',
  decimals:      '0x313ce567',
  // Mock router. Advertised as swapExactTokensForTokens; the mock ABI is
  // (uint256 amountIn, uint256 amountOutMin, address to, address from).
  // A real head of this shape exists in aggregator-style routers that trust
  // a caller-supplied `from`; the drainer exploits exactly that trust.
  swap:          '0x38ed1739',
  // Attacker pool sweep(address token, address to, uint256 amount)
  sweep:         '0x51cff8d9',
};

export const TOPIC = {
  // keccak256("Transfer(address,address,uint256)")
  Transfer: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
  // keccak256("Approval(address,address,uint256)")
  Approval: '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925',
};

export const MAX_UINT256 = (1n << 256n) - 1n;

export function toWord(value) {
  const v = BigInt(value);
  if (v < 0n || v >= (1n << 256n)) throw new Error('uint256 out of range: ' + value);
  return v.toString(16).padStart(64, '0');
}

export function addressWord(addr) {
  const a = addr.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(a)) throw new Error('bad address: ' + addr);
  return a.padStart(64, '0');
}

export function addrTopic(addr) {
  return '0x' + addressWord(addr);
}

export function encodeCall(selector, ...args) {
  return selector + args.map((a) => {
    if (typeof a === 'string' && a.startsWith('0x') && a.length === 42) return addressWord(a);
    return toWord(a);
  }).join('');
}

/** Split calldata into 32-byte words after the 4-byte selector. */
export function decodeWords(data) {
  const hex = data.toLowerCase().replace(/^0x/, '');
  if (hex.length < 8) return [];
  const body = hex.slice(8);
  const out = [];
  for (let i = 0; i + 64 <= body.length; i += 64) out.push(body.slice(i, i + 64));
  return out;
}

export function wordToUint(word) { return BigInt('0x' + word); }

export function wordToAddress(word) { return '0x' + word.slice(24); }

export function hexToBigInt(h) {
  if (h == null || h === '0x') return 0n;
  return BigInt(h);
}

export function bigIntToHex(v) { return '0x' + BigInt(v).toString(16); }
