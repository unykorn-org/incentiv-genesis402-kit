import { encodeFunctionData, parseAbi } from 'viem';
import { INCENTIV, ADDR_RE, parseAtomicString, formatUsdcAtomic, sameAddress, assertAllowedPayTo } from './config.mjs';

const ERC20_TRANSFER_ABI = parseAbi(['function transfer(address to, uint256 amount) returns (bool)']);

/**
 * Build the x402 deadline access-list marker address (SPEC 3.3 item 4):
 * "x402" (4 bytes) + validUntil uint64 BE (8 bytes) + 8 zero bytes.
 */
export function buildDeadlineMarkerAddress(validUntil) {
  const buf = Buffer.alloc(20);
  buf.write('x402', 0, 'ascii');
  buf.writeBigUInt64BE(BigInt(validUntil), 4);
  return '0x' + buf.toString('hex');
}

/**
 * Extract the 402 PaymentRequired JSON payload from header or response body.
 */
export function parseChallengeResponse(res, body) {
  const hdr = res.headers.get('payment-required');
  if (hdr) {
    try {
      return JSON.parse(Buffer.from(hdr, 'base64').toString('utf8'));
    } catch {
      // fall back to JSON body
    }
  }
  return body;
}

/**
 * Validate and select an Incentiv offer from a 402 accepts[] list.
 */
export function selectIncentivOffer(challenge, scheme, maxUsdcAtomic) {
  const accepts = challenge && Array.isArray(challenge.accepts) ? challenge.accepts : [];
  const offer = accepts.find((a) => a && a.network === INCENTIV.network && a.scheme === scheme);
  if (!offer) {
    throw new Error(`No ${scheme} offer on ${INCENTIV.network} in 402 accepts[]`);
  }
  if (!sameAddress(offer.asset, INCENTIV.usdc)) {
    throw new Error(`Unexpected USDC asset ${offer.asset} (expected ${INCENTIV.usdc})`);
  }
  if (!ADDR_RE.test(String(offer.payTo || ''))) {
    throw new Error(`Malformed payTo address in 402 offer: ${offer.payTo}`);
  }
  assertAllowedPayTo(offer.payTo);
  const amountAtomic = parseAtomicString(offer.amount, 'offer.amount');
  const cap = BigInt(maxUsdcAtomic);
  if (amountAtomic > cap) {
    throw new Error(`Quoted amount ${formatUsdcAtomic(amountAtomic)} USDC exceeds cap ${formatUsdcAtomic(cap)} USDC`);
  }
  const timeout = Number(offer.maxTimeoutSeconds ?? INCENTIV.defaultTimeoutSeconds);
  if (!Number.isInteger(timeout) || timeout <= 0) {
    throw new Error(`Invalid maxTimeoutSeconds: ${offer.maxTimeoutSeconds}`);
  }
  return { offer, amountAtomic, timeout: Math.min(timeout, INCENTIV.maxTimeoutSeconds) };
}

export async function rpcCall(rpcUrl, method, params = [], fetchImpl = fetch) {
  const r = await fetchImpl(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(20000)
  });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
  return j.result;
}

/**
 * Call a paid Genesis402 endpoint using the Incentiv EOA scheme (`incentiv-eoa-tx`).
 * Strictly non-custodial: `signer` must be `{ address, signTransaction(tx) }`.
 * Never retries a signed payment with a second signature.
 */
export async function callWithIncentivEoa({
  url,
  method = 'POST',
  body = null,
  headers = {},
  maxUsdcAtomic = INCENTIV.defaultCeilingAtomic,
  rpcUrl = INCENTIV.rpcUrl,
  signer = null,
  dryRun = false,
  fetchImpl = fetch,
  nowSeconds = () => Math.floor(Date.now() / 1000)
}) {
  const reqHeaders = { ...headers };
  if (body !== null && !reqHeaders['content-type']) reqHeaders['content-type'] = 'application/json';
  const payloadBody = body === null || typeof body === 'string' ? body : JSON.stringify(body);

  const first = await fetchImpl(url, { method, headers: reqHeaders, body: payloadBody, signal: AbortSignal.timeout(30000) });
  const firstText = await first.text();
  let firstJson = null;
  try { firstJson = JSON.parse(firstText); } catch { /* leave null */ }

  if (first.status !== 402) {
    return { paid: false, status: first.status, body: firstJson ?? firstText, paymentResponse: null };
  }

  const challenge = parseChallengeResponse(first, firstJson);
  const { offer, amountAtomic, timeout } = selectIncentivOffer(challenge, INCENTIV.schemeEoa, maxUsdcAtomic);
  const validUntil = nowSeconds() + Math.min(timeout, INCENTIV.defaultTimeoutSeconds);
  const data = encodeFunctionData({
    abi: ERC20_TRANSFER_ABI,
    functionName: 'transfer',
    args: [offer.payTo, amountAtomic]
  });
  const accessList = [{ address: buildDeadlineMarkerAddress(validUntil), storageKeys: [] }];

  const txPlan = {
    type: 'eip1559',
    chainId: INCENTIV.chainId,
    to: INCENTIV.usdc,
    value: 0n,
    gas: INCENTIV.maxEoaGas,
    data,
    accessList
  };

  if (dryRun) {
    return {
      dryRun: true,
      paid: false,
      plan: {
        scheme: INCENTIV.schemeEoa,
        network: INCENTIV.network,
        header: 'PAYMENT-SIGNATURE',
        payTo: offer.payTo,
        asset: INCENTIV.usdc,
        amountAtomic: amountAtomic.toString(),
        amountUsdc: formatUsdcAtomic(amountAtomic),
        validUntil,
        tx: { ...txPlan, value: '0', gas: Number(txPlan.gas) }
      }
    };
  }

  if (!signer || typeof signer.signTransaction !== 'function' || !ADDR_RE.test(String(signer.address || ''))) {
    throw new Error('A signer with { address, signTransaction(tx) } is required for live payment');
  }

  const chainHex = await rpcCall(rpcUrl, 'eth_chainId', [], fetchImpl);
  if (Number(BigInt(chainHex)) !== INCENTIV.chainId) {
    throw new Error(`RPC chainId mismatch: got ${Number(BigInt(chainHex))}, expected ${INCENTIV.chainId}`);
  }

  const [nonceHex, gasPriceHex, tipHex] = await Promise.all([
    rpcCall(rpcUrl, 'eth_getTransactionCount', [signer.address, 'latest'], fetchImpl),
    rpcCall(rpcUrl, 'eth_gasPrice', [], fetchImpl),
    rpcCall(rpcUrl, 'eth_maxPriorityFeePerGas', [], fetchImpl).catch(() => '0x3b9aca00')
  ]);

  const gasPrice = BigInt(gasPriceHex);
  const tip = BigInt(tipHex);
  const maxFeePerGas = gasPrice * 2n + tip;
  const maxPriorityFeePerGas = tip > maxFeePerGas ? maxFeePerGas : tip;

  const signedTransaction = await signer.signTransaction({
    ...txPlan,
    nonce: Number(BigInt(nonceHex)),
    maxFeePerGas,
    maxPriorityFeePerGas
  });

  const paymentEnvelope = {
    x402Version: 2,
    resource: challenge.resource || { url },
    accepted: offer,
    payload: { signedTransaction }
  };
  const encodedPayment = Buffer.from(JSON.stringify(paymentEnvelope)).toString('base64');

  const second = await fetchImpl(url, {
    method,
    headers: { ...reqHeaders, 'PAYMENT-SIGNATURE': encodedPayment },
    body: payloadBody,
    signal: AbortSignal.timeout(65000)
  });
  const secondText = await second.text();
  let secondJson = null;
  try { secondJson = JSON.parse(secondText); } catch { /* leave null */ }

  let paymentResponse = null;
  const prHdr = second.headers.get('payment-response');
  if (prHdr) {
    try { paymentResponse = JSON.parse(Buffer.from(prHdr, 'base64').toString('utf8')); } catch { paymentResponse = prHdr; }
  }

  return {
    paid: second.status >= 200 && second.status < 300,
    status: second.status,
    body: secondJson ?? secondText,
    paymentResponse
  };
}
