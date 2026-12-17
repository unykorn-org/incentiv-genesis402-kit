import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { INCENTIV, assertAllowedPayTo, VAULT_NON_PAYTO_DENYLIST } from '../src/config.mjs';
import { callWithIncentivEoa, selectIncentivOffer } from '../src/eoa-client.mjs';
import { buildPaymentBatchCallData, buildUserOpPlan } from '../src/userop-client.mjs';
import {
  ALL_PQ_KEYS_URLS,
  EXPECTED_PQ_SUITE,
  ED25519_PUBKEY_BYTES,
  MLDSA87_PUBKEY_BYTES,
  computePqKeyFingerprint,
  validatePqKeyset,
  fetchPqKeyset,
  fetchAllPqKeysets,
  jcs,
  resourceDigest,
  verifyPqReceipt,
  verifyPaidText,
  extractPqReceiptFromPaidText
} from '../src/index.mjs';

const DENIED_ADDR = '0xFCc1D28Ad797d65CDDb2A7219c5BE6B062653cb3';
const CLEAN_ADDR = '0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9';
const enc = new TextEncoder();
const toHex = (u) => Buffer.from(u).toString('hex');
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};
const len32 = (b) => new Uint8Array([
  (b.length >>> 24) & 255,
  (b.length >>> 16) & 255,
  (b.length >>> 8) & 255,
  b.length & 255
]);

function makeTestVector(overrides = {}) {
  const seed = sha512(enc.encode('incentiv-genesis402-kit/unit-test-vector-v1'));
  const edSeed = seed.slice(0, 32);
  const mlXi = seed.slice(32, 64);
  const edPk = ed25519.getPublicKey(edSeed);
  const mlKp = ml_dsa87.keygen(mlXi);
  const ed25519Hex = toHex(edPk);
  const mldsa87Hex = toHex(mlKp.publicKey);
  const keyFingerprint = computePqKeyFingerprint(ed25519Hex, mldsa87Hex);
  const keyset = {
    type: 'x402-receipt',
    suite: EXPECTED_PQ_SUITE,
    key_fingerprint: keyFingerprint,
    ed25519_hex: ed25519Hex,
    mldsa87_hex: mldsa87Hex
  };

  const createdAt = overrides.createdAt || '2026-12-17T14:00:00Z';
  const expect = {
    protocol: 'x402/2',
    scheme: 'incentiv-eoa-tx',
    network: 'eip155:24101',
    asset: '0x16e43840d8d79896a389a3de85ab0b0210c05685',
    amount: '2000',
    payer: '0x7d9a65d06dcc435a52d5880c6310bd6e96c156db',
    payee: '0x8f6db4e660c37a60dbeded5d7bf1716b9468f4b9',
    requestId: '0x' + '11'.repeat(32),
    settlementTx: '0x' + '22'.repeat(32),
    receiptId: 'rcpt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    resource: 'https://incentiv.genesis402.com/v1/chat/completions',
    ...(overrides.expect || {})
  };

  const header = {
    v: 2,
    suite: EXPECTED_PQ_SUITE,
    kind: 'attestation',
    type: 'x402-receipt',
    created_at: createdAt,
    signer: keyFingerprint
  };
  const payload = {
    protocol: expect.protocol,
    scheme: expect.scheme,
    network: expect.network,
    asset: expect.asset,
    amount: expect.amount,
    payer: expect.payer,
    payee: expect.payee,
    settlement_tx: expect.settlementTx,
    request_id: expect.requestId,
    receipt_id: expect.receiptId,
    resource_sha512: resourceDigest(expect.resource).sha512,
    settled_at: createdAt
  };

  const pd = sha512(cat(enc.encode('UNYKORN-V2/ATTEST-PAYLOAD\0'), enc.encode(jcs(payload))));
  const hj = enc.encode(jcs(header));
  const msg = sha512(cat(enc.encode('UNYKORN-V2/ATTEST/X402-RECEIPT\0'), len32(hj), hj, pd));
  const signatures = [
    {
      alg: 'ml-dsa-87',
      key_id: keyFingerprint,
      sig: toHex(ml_dsa87.sign(msg, mlKp.secretKey, { context: enc.encode('UNYKORN-V2') }))
    },
    {
      alg: 'ed25519',
      key_id: keyFingerprint,
      sig: toHex(ed25519.sign(msg, edSeed))
    }
  ];
  const sj = enc.encode(jcs(signatures));
  const ad = toHex(sha512(cat(enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'), len32(hj), hj, pd, len32(sj), sj)));
  const attestation = jcs({
    attestation_digest: ad,
    header,
    payload,
    payload_digest: toHex(pd),
    signatures
  });

  return { keyset, expect, createdAt, header, payload, pd, hj, signatures, attestation };
}

test('assertAllowedPayTo refuses Vault/ERC-8004 owner wallet isolated from merchant payTo settlement (case-insensitive) and accepts clean merchant', () => {
  assert.ok(VAULT_NON_PAYTO_DENYLIST.includes(DENIED_ADDR.toLowerCase()));
  assert.throws(() => assertAllowedPayTo(DENIED_ADDR), /refuse_denied_payto/);
  assert.throws(() => assertAllowedPayTo(DENIED_ADDR.toLowerCase()), /refuse_denied_payto/);
  assert.throws(() => assertAllowedPayTo('not-an-address'), /Malformed payTo/);
  assert.equal(assertAllowedPayTo(CLEAN_ADDR), CLEAN_ADDR);
});

test('selectIncentivOffer and callWithIncentivEoa refuse 402 offers targeting non-payTo Vault address before signing', async () => {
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

test('UserOp builders refuse non-payTo Vault address before generating calldata or userOpHash', () => {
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

test('validatePqKeyset recomputes SHA-512 UNYKORN-V2/KEYFP, rejects mismatches, and enforces requireFingerprint', async () => {
  const edHex = 'aa'.repeat(ED25519_PUBKEY_BYTES);
  const mlHex = 'bb'.repeat(MLDSA87_PUBKEY_BYTES);
  const expectedFp = computePqKeyFingerprint(edHex, mlHex);

  const valid = {
    type: 'x402-receipt',
    suite: EXPECTED_PQ_SUITE,
    ed25519_hex: edHex,
    mldsa87_hex: mlHex
  };
  const ok = validatePqKeyset(valid);
  assert.equal(ok.ok, true);
  assert.equal(ok.ed25519Bytes, 32);
  assert.equal(ok.mldsa87Bytes, 2592);
  assert.equal(ok.keyFingerprint, expectedFp);

  const withValidFp = validatePqKeyset({ ...valid, key_fingerprint: expectedFp }, { requireFingerprint: true });
  assert.equal(withValidFp.keyFingerprint, expectedFp);

  assert.throws(() => validatePqKeyset(valid, { requireFingerprint: true }), /key_fingerprint is required/);
  assert.throws(() => validatePqKeyset({ ...valid, key_fingerprint: 'cc'.repeat(64) }), /key_fingerprint does not match/);
  assert.throws(() => validatePqKeyset({ ...valid, key_fingerprint: expectedFp.toUpperCase() }), /128 lowercase hex/);
  assert.throws(() => validatePqKeyset({ ...valid, suite: 'ed25519-only' }), /unexpected suite/);
  assert.throws(() => validatePqKeyset({ ...valid, type: 'other' }), /unexpected type/);
  assert.throws(() => validatePqKeyset({ ...valid, ed25519_hex: 'aa'.repeat(31) }), /32 bytes/);
  assert.throws(() => validatePqKeyset({ ...valid, mldsa87_hex: 'bb'.repeat(100) }), /2592 bytes/);
  assert.throws(() => validatePqKeyset({ ...valid, ed25519_hex: 'zz'.repeat(32) }), /32 bytes/);

  const fetched = await fetchPqKeyset('https://mock.local/receipts/pq-keys', async () => new Response(JSON.stringify(valid), { status: 200 }));
  assert.equal(fetched.suite, EXPECTED_PQ_SUITE);
  assert.equal(fetched.keyFingerprint, expectedFp);

  assert.equal(ALL_PQ_KEYS_URLS.length, 4);
  const all = await fetchAllPqKeysets(
    ALL_PQ_KEYS_URLS,
    async () => new Response(JSON.stringify({ ...valid, key_fingerprint: expectedFp }), { status: 200 }),
    { requireFingerprint: true }
  );
  assert.equal(all.ok, true);
  assert.equal(all.originsChecked, 4);
  assert.equal(all.origins[0].keyFingerprint, expectedFp);
});

test('verifyPqReceipt verifies valid ML-DSA-87 + Ed25519 ADR-0014 receipt and rejects tampering', async () => {
  const vec = makeTestVector();
  const nowMs = Date.parse(vec.createdAt) + 10_000;
  const basePolicy = {
    facilitatorKeys: vec.keyset,
    expect: vec.expect,
    now: nowMs,
    maxAgeSeconds: 300,
    allowUnchecked: ['settlement']
  };

  const pass = await verifyPqReceipt(vec.attestation, basePolicy);
  assert.equal(pass.ok, true);
  assert.equal(pass.check, null);
  assert.equal(pass.facts.amount, '2000');
  assert.deepEqual(pass.unchecked, ['settlement']);
  assert.equal(pass.settlement_checked, false);

  // checkSettlement passes when true, fails closed when false
  const settledPass = await verifyPqReceipt(vec.attestation, {
    facilitatorKeys: vec.keyset,
    expect: vec.expect,
    now: nowMs,
    checkSettlement: async (facts) => facts.settlement_tx === vec.expect.settlementTx
  });
  assert.equal(settledPass.ok, true);
  assert.equal(settledPass.settlement_checked, true);
  assert.deepEqual(settledPass.unchecked, []);

  const settledFail = await verifyPqReceipt(vec.attestation, {
    facilitatorKeys: vec.keyset,
    expect: vec.expect,
    now: nowMs,
    checkSettlement: async () => false
  });
  assert.equal(settledFail.ok, false);
  assert.match(settledFail.reason, /settlement not confirmed/);

  // Tampering payload breaks payload_digest (check 2)
  const badPayloadAtt = vec.attestation.replace('"amount":"2000"', '"amount":"1000"');
  const payloadReject = await verifyPqReceipt(badPayloadAtt, basePolicy);
  assert.equal(payloadReject.ok, false);
  assert.equal(payloadReject.check, 2);

  // Tampering ML-DSA-87 signature (with recomputed attestation_digest) fails check 5
  const badMlSigs = [
    { ...vec.signatures[0], sig: vec.signatures[0].sig.slice(0, -1) + (vec.signatures[0].sig.endsWith('0') ? '1' : '0') },
    vec.signatures[1]
  ];
  const badMlAd = toHex(sha512(cat(
    enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'),
    len32(vec.hj),
    vec.hj,
    vec.pd,
    len32(enc.encode(jcs(badMlSigs))),
    enc.encode(jcs(badMlSigs))
  )));
  const badMlAtt = jcs({
    attestation_digest: badMlAd,
    header: vec.header,
    payload: vec.payload,
    payload_digest: toHex(vec.pd),
    signatures: badMlSigs
  });
  const mlReject = await verifyPqReceipt(badMlAtt, basePolicy);
  assert.equal(mlReject.ok, false);
  assert.equal(mlReject.check, 5);

  // Tampering Ed25519 signature (with recomputed attestation_digest) fails check 6
  const badEdSigs = [
    vec.signatures[0],
    { ...vec.signatures[1], sig: vec.signatures[1].sig.slice(0, -1) + (vec.signatures[1].sig.endsWith('0') ? '1' : '0') }
  ];
  const badEdAd = toHex(sha512(cat(
    enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'),
    len32(vec.hj),
    vec.hj,
    vec.pd,
    len32(enc.encode(jcs(badEdSigs))),
    enc.encode(jcs(badEdSigs))
  )));
  const badEdAtt = jcs({
    attestation_digest: badEdAd,
    header: vec.header,
    payload: vec.payload,
    payload_digest: toHex(vec.pd),
    signatures: badEdSigs
  });
  const edReject = await verifyPqReceipt(badEdAtt, basePolicy);
  assert.equal(edReject.ok, false);
  assert.equal(edReject.check, 6);
});

test('verifyPqReceipt enforces clock, maxAgeSeconds, expect mismatches, allowUnchecked, and verifyPaidText duplicate guard', async () => {
  const vec = makeTestVector();
  const createdMs = Date.parse(vec.createdAt);
  const basePolicy = {
    facilitatorKeys: vec.keyset,
    expect: vec.expect,
    now: createdMs + 10_000,
    maxAgeSeconds: 300,
    allowUnchecked: ['settlement']
  };

  // maxAgeSeconds exceeded & invalid clock / maxAge
  const expired = await verifyPqReceipt(vec.attestation, { ...basePolicy, now: createdMs + 301_000 });
  assert.equal(expired.ok, false);
  assert.match(expired.reason, /older than allowed/);

  const future = await verifyPqReceipt(vec.attestation, { ...basePolicy, now: createdMs - 61_000 });
  assert.equal(future.ok, false);
  assert.match(future.reason, /dated in the future/);

  const badClock = await verifyPqReceipt(vec.attestation, { ...basePolicy, now: 'not-a-date' });
  assert.equal(badClock.ok, false);
  assert.match(badClock.reason, /clock is not usable/);

  const badMaxAge = await verifyPqReceipt(vec.attestation, { ...basePolicy, maxAgeSeconds: -1 });
  assert.equal(badMaxAge.ok, false);
  assert.match(badMaxAge.reason, /maxAgeSeconds/);

  // Required and optional expect mismatches
  const wrongAmount = await verifyPqReceipt(vec.attestation, {
    ...basePolicy,
    expect: { ...vec.expect, amount: '9999' }
  });
  assert.equal(wrongAmount.ok, false);
  assert.match(wrongAmount.reason, /amount differs/);

  const wrongScheme = await verifyPqReceipt(vec.attestation, {
    ...basePolicy,
    expect: { ...vec.expect, scheme: 'incentiv-userop' }
  });
  assert.equal(wrongScheme.ok, false);
  assert.match(wrongScheme.reason, /scheme differs/);

  const wrongProtocol = await verifyPqReceipt(vec.attestation, {
    ...basePolicy,
    expect: { ...vec.expect, protocol: 'x402/1' }
  });
  assert.equal(wrongProtocol.ok, false);
  assert.match(wrongProtocol.reason, /protocol differs/);

  const wrongReceiptId = await verifyPqReceipt(vec.attestation, {
    ...basePolicy,
    expect: { ...vec.expect, receiptId: 'rcpt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }
  });
  assert.equal(wrongReceiptId.ok, false);
  assert.match(wrongReceiptId.reason, /receipt id differs/);

  const noAllowUnchecked = await verifyPqReceipt(vec.attestation, {
    facilitatorKeys: vec.keyset,
    expect: vec.expect,
    now: createdMs + 10_000
  });
  assert.equal(noAllowUnchecked.ok, false);
  assert.match(noAllowUnchecked.reason, /settlement not checked/);

  // verifyPaidText passes with nested data.receipt_pq, refuses duplicate top-level receipt_pq (including escaped key)
  const validPaid = JSON.stringify({
    data: { receipt_pq: 'ignored-nested' },
    receipt_pq: vec.attestation
  });
  const paidOk = await verifyPaidText(validPaid, basePolicy);
  assert.equal(paidOk.ok, true);

  const dupPaid = `{"receipt_pq":${JSON.stringify(vec.attestation)},"\\u0072eceipt_pq":${JSON.stringify(vec.attestation)}}`;
  const paidDup = await verifyPaidText(dupPaid, basePolicy);
  assert.equal(paidDup.ok, false);
  assert.match(paidDup.reason, /more than one receipt_pq/);
  assert.equal(extractPqReceiptFromPaidText(dupPaid).ok, false);
});
