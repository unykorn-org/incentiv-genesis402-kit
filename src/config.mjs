/**
 * Incentiv Mainnet (eip155:24101) configuration & integer-only BigInt math.
 * No floating-point arithmetic is used in financial amount or cap paths.
 */

export const INCENTIV = Object.freeze({
  network: 'eip155:24101',
  chainId: 24101,
  rpcUrl: 'https://rpc.incentiv.io',
  bundlerUrl: 'https://bundler.incentiv.io',
  facilitatorUrl: 'https://x402.incentiv.io',
  railOrigin: 'https://twin.unykorn.org',
  usdc: '0x16e43840d8D79896A389a3De85aB0B0210C05685',
  usdcDecimals: 6,
  entryPoint: '0x3eC61c5633BBD7Afa9144C6610930489736a72d4',
  factory: '0xfED842F3C1d054361A840AE863C0b72db5CB2a32',
  paymaster: '0x43000f785EB43BcB4961C5c70276eD00e088972c',
  schemeEoa: 'incentiv-eoa-tx',
  schemeUserOp: 'incentiv-userop',
  maxEoaGas: 120000n,
  maxTimeoutSeconds: 300,
  defaultTimeoutSeconds: 120,
  defaultCeilingAtomic: 10000n // 0.010000 USDC
});

export const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const HASH32_RE = /^0x[0-9a-fA-F]{64}$/;

/**
 * Parse a decimal USDC string (up to 6 fractional digits) into integer atomic units (BigInt).
 * Rejects floats, negative numbers, scientific notation, and excess precision.
 */
export function parseUsdcAtomic(value) {
  const s = String(value ?? '').trim();
  if (!/^\d+(?:\.\d{1,6})?$/.test(s)) {
    throw new Error(`Invalid USDC decimal amount "${s}" (expected non-negative decimal with up to 6 places)`);
  }
  const [whole, frac = ''] = s.split('.');
  return BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, '0'));
}

/**
 * Parse a positive integer atomic unit string into BigInt.
 */
export function parseAtomicString(value, label = 'amount') {
  const s = String(value ?? '').trim();
  if (!/^[1-9][0-9]*$/.test(s)) {
    throw new Error(`Invalid integer atomic ${label}: "${s}"`);
  }
  return BigInt(s);
}

/**
 * Format integer USDC atomic units (6 decimals) as a decimal string without floating point.
 */
export function formatUsdcAtomic(atomic) {
  const n = BigInt(atomic);
  if (n < 0n) throw new Error('USDC atomic amount cannot be negative');
  const s = n.toString().padStart(7, '0');
  return `${s.slice(0, -6)}.${s.slice(-6)}`;
}

/**
 * Format integer wei units (18 decimals, e.g., CENT) as a decimal string with 6 fractional digits.
 */
export function formatCentWei(wei) {
  const n = BigInt(wei);
  if (n < 0n) throw new Error('CENT wei amount cannot be negative');
  const whole = n / 1_000_000_000_000_000_000n;
  const frac6 = (n % 1_000_000_000_000_000_000n) / 1_000_000_000_000n;
  return `${whole}.${frac6.toString().padStart(6, '0')}`;
}

export function sameAddress(a, b) {
  return typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
}

/**
 * Addresses permanently barred from receiving Incentiv payments (aligned with
 * FTHTrading/unykorn-8004-quantum-identity src/birth.js DENIED_OWNERS).
 */
export const DENIED_PAYTO_ADDRESSES = Object.freeze([
  '0xfcc1d28ad797d65cddb2a7219c5be6b062653cb3'
]);

/**
 * Fail closed if a payTo address matches any deny-listed compromised address.
 */
export function assertAllowedPayTo(payTo) {
  const addr = String(payTo || '').trim();
  if (!ADDR_RE.test(addr)) {
    throw new Error(`Malformed payTo address: ${payTo}`);
  }
  if (DENIED_PAYTO_ADDRESSES.includes(addr.toLowerCase())) {
    throw new Error(`refuse_denied_payto: recipient ${addr} is on the compromised-address deny-list`);
  }
  return addr;
}
