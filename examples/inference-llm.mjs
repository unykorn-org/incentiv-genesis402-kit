#!/usr/bin/env node
/**
 * Inference demo against POST https://twin.unykorn.org/llm ($0.003 USDC).
 * Usage:
 *   node examples/inference-llm.mjs --dry-run
 *   INCENTIV_PRIVATE_KEY=0x... node examples/inference-llm.mjs --prompt "Summarize x402 in one line."
 */
import { privateKeyToAccount } from 'viem/accounts';
import { INCENTIV, parseUsdcAtomic } from '../src/config.mjs';
import { callWithIncentivEoa } from '../src/eoa-client.mjs';

const args = process.argv.slice(2);
const opt = (k, d) => {
  const i = args.indexOf('--' + k);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : d;
};
const dryRun = args.includes('--dry-run');
const prompt = opt('prompt', 'Explain HTTP 402 agent payments in one sentence.');
const maxTokens = Number(opt('max-tokens', '64'));
const maxUsdcAtomic = parseUsdcAtomic(opt('max-usdc', '0.01'));
const railOrigin = (process.env.GENESIS402_RAIL_URL || INCENTIV.railOrigin).replace(/\/+$/, '');
const rpcUrl = process.env.INCENTIV_RPC_URL || INCENTIV.rpcUrl;
const url = `${railOrigin}/llm`;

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

const out = await callWithIncentivEoa({
  url,
  method: 'POST',
  body: { prompt, max_tokens: maxTokens },
  maxUsdcAtomic,
  rpcUrl,
  signer,
  dryRun
});
console.log(JSON.stringify(out, null, 2));
if (!dryRun && !out.paid) process.exitCode = 3;
