import test from 'node:test';
import assert from 'node:assert/strict';
import { INCENTIV, assertAllowedPayTo, DENIED_PAYTO_ADDRESSES } from '../src/config.mjs';
import { callWithIncentivEoa, selectIncentivOffer } from '../src/eoa-client.mjs';
import { buildPaymentBatchCallData, buildUserOpPlan } from '../src/userop-client.mjs';
import {
  ALL_PQ_KEYS_URLS,
  EXPECTED_PQ_SUITE,
  ED25519_PUBKEY_BYTES,
  MLDSA87_PUBKEY_BYTES,
  validatePqKeyset,
  fetchPqKeyset,
  fetchAllPqKeysets
} from '../src/pq-receipt.mjs';

const DENIED_ADDR = '0xFCc1D28Ad797d65CDDb2A7219c5BE6B062653cb3';
const CLEAN_ADDR = '0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9';

test('assertAllowedPayTo refuses deny-listed compromised address (case-insensitive) and accepts clean merchant', () => {
  assert.ok(DENIED_PAYTO_ADDRESSES.includes(DENIED_ADDR.toLowerCase()));
  assert.throws(() => assertAllowedPayTo(DENIED_ADDR), /refuse_denied_payto/);
  assert.throws(() => assertAllowedPayTo(DENIED_ADDR.toLowerCase()), /refuse_denied_payto/);
  assert.throws(() => assertAllowedPayTo('not-an-address'), /Malformed payTo/);
  assert.equal(assertAllowedPayTo(CLEAN_ADDR), CLEAN_ADDR);
});

test('selectIncentivOffer and callWithIncentivEoa refuse 402 offers targeting deny-listed payTo before signing', async () => {
  const challenge = {
    accepts: [{
      scheme: INCENTIV.schemeEoa,
      network: INCENTIV.network,
      asset: INCENTIV.usdc,
      amount: '2000',
      payTo: DENIED_ADDR,
      maxTimeoutSeconds: 120
    }]
  };
  assert.throws(() => selectIncentivOffer(challenge, INCENTIV.schemeEoa, 10000n), /refuse_denied_payto/);

  const encoded = Buffer.from(JSON.stringify(challenge)).toString('base64');
  await assert.rejects(
    callWithIncentivEoa({
      url: 'https://example.invalid/v1/chat/completions',
      dryRun: true,
      fetchImpl: async () => new Response(JSON.stringify({ error: 'payment_required' }), {
        status: 402,
        headers: { 'payment-required': encoded }
      })
    }),
    /refuse_denied_payto/
  );
});

test('UserOp builders refuse deny-listed payTo before generating calldata or userOpHash', () => {
  assert.throws(
    () => buildPaymentBatchCallData({ payTo: DENIED_ADDR, amountAtomic: 2000n }),
    /refuse_denied_payto/
  );
  assert.throws(
    () => buildUserOpPlan({
      sender: '0x2d3D6b56eebe6a67a126DCb3F9BdF4424e50bc85',
      payTo: DENIED_ADDR,
      amountAtomic: 2000n,
      paymentId: '0x' + '11'.repeat(32),
      validUntil: 1800000000
    }),
    /refuse_denied_payto/
  );
});

test('validatePqKeyset validates exact 32B Ed25519 + 2592B ML-DSA-87 sha512-mldsa87-ed25519 keysets and fails closed', async () => {
  const valid = {
    type: 'x402-receipt',
    suite: EXPECTED_PQ_SUITE,
    ed25519_hex: 'aa'.repeat(ED25519_PUBKEY_BYTES),
    mldsa87_hex: 'bb'.repeat(MLDSA87_PUBKEY_BYTES)
  };
  const ok = validatePqKeyset(valid);
  assert.equal(ok.ok, true);
  assert.equal(ok.ed25519Bytes, 32);
  assert.equal(ok.mldsa87Bytes, 2592);

  assert.throws(() => validatePqKeyset({ ...valid, suite: 'ed25519-only' }), /unexpected suite/);
  assert.throws(() => validatePqKeyset({ ...valid, type: 'other' }), /unexpected type/);
  assert.throws(() => validatePqKeyset({ ...valid, ed25519_hex: 'aa'.repeat(31) }), /32 bytes/);
  assert.throws(() => validatePqKeyset({ ...valid, mldsa87_hex: 'bb'.repeat(100) }), /2592 bytes/);
  assert.throws(() => validatePqKeyset({ ...valid, ed25519_hex: 'zz'.repeat(32) }), /32 bytes/);

  const fetched = await fetchPqKeyset('https://mock.local/receipts/pq-keys', async () => new Response(JSON.stringify(valid), { status: 200 }));
  assert.equal(fetched.suite, EXPECTED_PQ_SUITE);

  assert.equal(ALL_PQ_KEYS_URLS.length, 4);
  const all = await fetchAllPqKeysets(ALL_PQ_KEYS_URLS, async () => new Response(JSON.stringify({
    ...valid,
    key_fingerprint: 'cc'.repeat(64)
  }), { status: 200 }));
  assert.equal(all.ok, true);
  assert.equal(all.originsChecked, 4);
  assert.equal(all.origins[0].keyFingerprint, 'cc'.repeat(64));
});
