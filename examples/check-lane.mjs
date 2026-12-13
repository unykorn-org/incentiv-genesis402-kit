#!/usr/bin/env node
/**
 * Read-only health check for Incentiv Mainnet (eip155:24101) and Genesis402.
 * Usage:
 *   node examples/check-lane.mjs [0xWalletOrOwnerAddress]
 */
import { createPublicClient, http, parseAbi } from 'viem';
import { INCENTIV, ADDR_RE, formatUsdcAtomic, formatCentWei } from '../src/config.mjs';
import { getSmartAccountAddress } from '../src/userop-client.mjs';

const holder = process.argv[2];
if (holder !== undefined && !ADDR_RE.test(holder)) {
  console.error('Optional argument must be a 0x EVM address (40 hex chars)');
  process.exit(2);
}

const rpcUrl = process.env.INCENTIV_RPC_URL || INCENTIV.rpcUrl;
const facilitatorUrl = (process.env.INCENTIV_FACILITATOR_URL || INCENTIV.facilitatorUrl).replace(/\/+$/, '');
const railOrigin = (process.env.GENESIS402_RAIL_URL || INCENTIV.railOrigin).replace(/\/+$/, '');

const ERC20_ABI = parseAbi([
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function balanceOf(address) view returns (uint256)'
]);

let failures = 0;
const row = (k, v) => console.log(k.padEnd(32) + v);
const fail = (k, e) => { failures++; row(k, 'ERROR ' + String(e?.message || e)); };

console.log(`Incentiv x Genesis402 Read-Only Check  ${new Date().toISOString()}\n`);

try {
  const fh = await fetch(`${facilitatorUrl}/health`, { signal: AbortSignal.timeout(15000) });
  row('facilitator /health', `${fh.status} ${await fh.text()}`);
  if (fh.status !== 200) failures++;
} catch (e) { fail('facilitator /health', e); }

try {
  const fs = await fetch(`${facilitatorUrl}/supported`, { signal: AbortSignal.timeout(15000) });
  const j = await fs.json();
  const schemes = (j.kinds || []).filter((k) => k.network === INCENTIV.network).map((k) => k.scheme);
  row('facilitator /supported', `${fs.status} schemes=[${schemes.join(', ')}] ext=[${(j.extensions || []).join(', ')}]`);
  if (fs.status !== 200) failures++;
} catch (e) { fail('facilitator /supported', e); }

try {
  const rh = await fetch(`${railOrigin}/health`, { signal: AbortSignal.timeout(15000) });
  const j = await rh.json();
  const inc = j.lanes && j.lanes['incentiv:usdc'];
  row('genesis402 /health', `${rh.status} incentiv:usdc=${JSON.stringify(inc)}`);
  if (rh.status !== 200 || !inc || !inc.payable) failures++;
} catch (e) { fail('genesis402 /health', e); }

try {
  const wk = await fetch(`${railOrigin}/.well-known/x402-incentiv`, { redirect: 'manual', signal: AbortSignal.timeout(15000) });
  const txt = await wk.text();
  row('genesis402 .well-known', `${wk.status} ${txt.slice(0, 140)}`);
} catch (e) { fail('genesis402 .well-known', e); }

try {
  const client = createPublicClient({ transport: http(rpcUrl) });
  const chainId = await client.getChainId();
  const [sym, dec] = await Promise.all([
    client.readContract({ address: INCENTIV.usdc, abi: ERC20_ABI, functionName: 'symbol' }),
    client.readContract({ address: INCENTIV.usdc, abi: ERC20_ABI, functionName: 'decimals' })
  ]);
  row('rpc eth_chainId', `${chainId}${chainId === INCENTIV.chainId ? ' (ok)' : ' MISMATCH'}`);
  row('usdc contract', `${INCENTIV.usdc} (${sym}, ${dec} decimals)`);
  if (chainId !== INCENTIV.chainId || Number(dec) !== INCENTIV.usdcDecimals) failures++;

  if (holder) {
    const [eoaUsdc, eoaCent, smartAccount] = await Promise.all([
      client.readContract({ address: INCENTIV.usdc, abi: ERC20_ABI, functionName: 'balanceOf', args: [holder] }),
      client.getBalance({ address: holder }),
      getSmartAccountAddress(holder, rpcUrl)
    ]);
    const saUsdc = await client.readContract({ address: INCENTIV.usdc, abi: ERC20_ABI, functionName: 'balanceOf', args: [smartAccount] });
    row('eoa address', holder);
    row('eoa balances', `${formatUsdcAtomic(eoaUsdc)} USDC · ${formatCentWei(eoaCent)} CENT`);
    row('derived smart account', smartAccount);
    row('smart account balance', `${formatUsdcAtomic(saUsdc)} USDC`);
  }
} catch (e) { fail('rpc / chain check', e); }

console.log('\n' + (failures ? `${failures} check(s) failed` : 'all checks passed'));
process.exitCode = failures ? 1 : 0;
