#!/usr/bin/env node
/**
 * Inference demo against POST https://twin.unykorn.org/v1/chat/completions ($0.002 USDC).
 * Usage:
 *   node examples/inference-chat.mjs --dry-run
 *   node examples/inference-chat.mjs --scheme userop --owner 0x... --dry-run
 *   INCENTIV_PRIVATE_KEY=0x... node examples/inference-chat.mjs --prompt "Explain x402." --max-usdc 0.01
 */
import { privateKeyToAccount } from 'viem/accounts';
import { INCENTIV, ADDR_RE, parseUsdcAtomic, formatUsdcAtomic } from '../src/config.mjs';
import { callWithIncentivEoa, parseChallengeResponse, selectIncentivOffer } from '../src/eoa-client.mjs';
import { buildUserOpPlan, getSmartAccountAddress } from '../src/userop-client.mjs';

const args = process.argv.slice(2);
const opt = (k, d) => {
  const i = args.indexOf('--' + k);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : d;
};
const dryRun = args.includes('--dry-run');
const scheme = opt('scheme', 'eoa');
const prompt = opt('prompt', 'Reply with OK and confirm Incentiv x402 inference.');
const maxTokens = Number(opt('max-tokens', '64'));
const maxUsdcAtomic = parseUsdcAtomic(opt('max-usdc', '0.01'));
const railOrigin = (process.env.GENESIS402_RAIL_URL || INCENTIV.railOrigin).replace(/\/+$/, '');
const rpcUrl = process.env.INCENTIV_RPC_URL || INCENTIV.rpcUrl;
const url = `${railOrigin}/v1/chat/completions`;
const body = { messages: [{ role: 'user', content: prompt }], max_tokens: maxTokens };

if (scheme === 'userop') {
  if (!dryRun) {
    console.error('Live userop submission requires a deployed smart-account bundler flow; use --dry-run or --scheme eoa.');
    process.exit(2);
  }
  const owner = opt('owner', process.env.INCENTIV_OWNER_ADDRESS || '0x0000000000000000000000000000000000000001');
  if (!ADDR_RE.test(owner)) throw new Error('Invalid --owner address');
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const json = await res.json();
  const challenge = parseChallengeResponse(res, json);
  const accepts = (challenge && challenge.accepts) || [];
  const baseOffer = accepts.find((a) => a.network === INCENTIV.network);
  if (!baseOffer) throw new Error(`No ${INCENTIV.network} offer on ${url}`);
  const amountAtomic = BigInt(baseOffer.amount);
  const smartAccount = await getSmartAccountAddress(owner, rpcUrl);
  const paymentId = '0x' + '11'.repeat(32);
  const validUntil = Math.floor(Date.now() / 1000) + 120;
  const plan = buildUserOpPlan({
    sender: smartAccount,
    payTo: baseOffer.payTo,
    amountAtomic,
    maxUsdcAtomic,
    paymentId,
    validUntil
  });
  console.log(JSON.stringify({ dryRun: true, url, owner, smartAccount, maxUsdc: formatUsdcAtomic(maxUsdcAtomic), plan }, null, 2));
} else {
  let signer = null;
  if (!dryRun) {
    const pk = process.env.INCENTIV_PRIVATE_KEY;
    if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
      console.error('Set INCENTIV_PRIVATE_KEY=0x... for live payment, or pass --dry-run.');
      process.exit(2);
    }
    const acct = privateKeyToAccount(pk);
    signer = { address: acct.address, signTransaction: (tx) => acct.signTransaction(tx) };
  }
  const out = await callWithIncentivEoa({ url, method: 'POST', body, maxUsdcAtomic, rpcUrl, signer, dryRun });
  console.log(JSON.stringify(out, null, 2));
  if (!dryRun && !out.paid) process.exitCode = 3;
}
