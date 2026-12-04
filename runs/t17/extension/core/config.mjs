// Shared lab constants. Fictional addresses — never used on a public network.
export const ADDR = {
  victim:   '0x1111111111111111111111111111111111111111',
  attacker: '0x9999999999999999999999999999999999999999',
  pool:     '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  router:   '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  token:    '0xcccccccccccccccccccccccccccccccccccccccc',
};

export const RPC_URL = 'http://127.0.0.1:8545';

export const DEFAULTS = {
  tokenSymbol: 'USDX',
  tokenDecimals: 18,
  // Production drainers hold the stale balance for ~60s. The headless demo
  // overrides this; the extension popup uses the full value.
  perceptionDelayMs: 60_000,
  pollMs: 1_000,
};
