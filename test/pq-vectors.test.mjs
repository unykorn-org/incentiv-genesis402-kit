import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  EXPECTED_PQ_SUITE,
  computePqKeyFingerprint,
  validatePqKeyset,
  jcs,
  verifyPqReceipt
} from '../src/index.mjs';

// H-2 vectors: valid receipt, tampered payload, wrong key, fingerprint mismatch,
// plus a real public receipt from rail-primary.unykorn.org (offline fixture, optional live GET).

const enc = new TextEncoder();
const toHex = (u) => Buffer.from(u).toString('hex');
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const len32 = (b) => new Uint8Array([(b.length >>> 24) & 255, (b.length >>> 16) & 255, (b.length >>> 8) & 255, b.length & 255]);
const flipLastHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');

function keypair(label) {
  const seed = sha512(enc.encode('incentiv-genesis402-kit/h2-vectors/' + label));
  const edSeed = seed.slice(0, 32);
  const ml = ml_dsa87.keygen(seed.slice(32, 64));
  const ed25519_hex = toHex(ed25519.getPublicKey(edSeed));
  const mldsa87_hex = toHex(ml.publicKey);
  const key_fingerprint = computePqKeyFingerprint(ed25519_hex, mldsa87_hex);
  return {
    edSeed,
    mlSecret: ml.secretKey,
    keyset: { type: 'x402-receipt', suite: EXPECTED_PQ_SUITE, key_fingerprint, ed25519_hex, mldsa87_hex }
  };
}

function signReceipt(kp, { signer = kp.keyset.key_fingerprint, payload: payloadOverride } = {}) {
  const createdAt = '2026-12-17T14:00:00Z';
  const header = { v: 2, suite: EXPECTED_PQ_SUITE, kind: 'attestation', type: 'x402-receipt', created_at: createdAt, signer };
  const payload = {
    protocol: 'x402/2',
    scheme: 'exact',
    network: 'eip155:8453',
    asset: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    amount: '1000',
    payer: '0x' + '33'.repeat(20),
    payee: '0x7d9a65d06dcc435a52d5880c6310bd6e96c156db',
    settlement_tx: '0x' + '44'.repeat(32),
    request_id: '0x' + '55'.repeat(32),
    receipt_id: 'g402-0000000000000001',
    resource_sha512: toHex(sha512(enc.encode('https://example.invalid/v1/test'))),
    settled_at: createdAt,
    ...(payloadOverride || {})
  };
  const pd = sha512(cat(enc.encode('UNYKORN-V2/ATTEST-PAYLOAD\0'), enc.encode(jcs(payload))));
  const hj = enc.encode(jcs(header));
  const msg = sha512(cat(enc.encode('UNYKORN-V2/ATTEST/X402-RECEIPT\0'), len32(hj), hj, pd));
  const signatures = [
    { alg: 'ml-dsa-87', key_id: signer, sig: toHex(ml_dsa87.sign(msg, kp.mlSecret, { context: enc.encode('UNYKORN-V2') })) },
    { alg: 'ed25519', key_id: signer, sig: toHex(ed25519.sign(msg, kp.edSeed)) }
  ];
  const sj = enc.encode(jcs(signatures));
  const ad = toHex(sha512(cat(enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'), len32(hj), hj, pd, len32(sj), sj)));
  return { text: jcs({ attestation_digest: ad, header, payload, payload_digest: toHex(pd), signatures }), payload, createdAt };
}

const expectFrom = (p) => ({
  protocol: p.protocol, scheme: p.scheme, network: p.network, asset: p.asset, amount: p.amount,
  payer: p.payer, payee: p.payee, requestId: p.request_id, settlementTx: p.settlement_tx, receiptId: p.receipt_id
});
const policyFor = (keys, p) => ({
  facilitatorKeys: keys, expect: expectFrom(p), now: Date.parse(p.settled_at) + 5_000, allowUnchecked: ['settlement']
});

const A = keypair('A');
const B = keypair('B');

test('H-2 vector: valid dual-signed receipt verifies under its own pinned keys', async () => {
  const r = signReceipt(A);
  const res = await verifyPqReceipt(r.text, policyFor(A.keyset, r.payload));
  assert.equal(res.ok, true, res.reason);
  assert.equal(res.signer, A.keyset.key_fingerprint);
});

test('H-2 vector: tampered payload is rejected (with and without recomputed digests)', async () => {
  const r = signReceipt(A);
  const naive = r.text.replace('"amount":"1000"', '"amount":"9000"');
  const a = await verifyPqReceipt(naive, policyFor(A.keyset, r.payload));
  assert.equal(a.ok, false);
  assert.equal(a.check, 2);

  // Attacker recomputes payload_digest / attestation_digest but cannot re-sign: signatures must fail.
  const parsed = JSON.parse(r.text);
  const payload = { ...parsed.payload, amount: '9000' };
  const pd = sha512(cat(enc.encode('UNYKORN-V2/ATTEST-PAYLOAD\0'), enc.encode(jcs(payload))));
  const hj = enc.encode(jcs(parsed.header));
  const sj = enc.encode(jcs(parsed.signatures));
  const ad = toHex(sha512(cat(enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'), len32(hj), hj, pd, len32(sj), sj)));
  const forged = jcs({ ...parsed, payload, payload_digest: toHex(pd), attestation_digest: ad });
  const b = await verifyPqReceipt(forged, policyFor(A.keyset, payload));
  assert.equal(b.ok, false);
  assert.equal(b.check, 5, b.reason);
});

test('H-2 vector: wrong key is rejected (other keyset, and signer header relabelled to the other keyset)', async () => {
  const r = signReceipt(A);
  const res = await verifyPqReceipt(r.text, policyFor(B.keyset, r.payload));
  assert.equal(res.ok, false);
  assert.equal(res.check, 3);

  // Signed with A's private keys but claims B's fingerprint: fingerprint matches B's pinned keys,
  // so it must fail on the actual ML-DSA-87 signature check.
  const relabel = signReceipt(A, { signer: B.keyset.key_fingerprint });
  const res2 = await verifyPqReceipt(relabel.text, policyFor(B.keyset, relabel.payload));
  assert.equal(res2.ok, false);
  assert.equal(res2.check, 5, res2.reason);
});

test('H-2 vector: fingerprint mismatch is rejected (mixed keys, and lying key_fingerprint)', async () => {
  const r = signReceipt(A);
  const mixed = { ed25519_hex: A.keyset.ed25519_hex, mldsa87_hex: B.keyset.mldsa87_hex };
  const res = await verifyPqReceipt(r.text, policyFor(mixed, r.payload));
  assert.equal(res.ok, false);
  assert.equal(res.check, 3);

  assert.throws(
    () => validatePqKeyset({ ...A.keyset, key_fingerprint: B.keyset.key_fingerprint }),
    /key_fingerprint does not match/
  );
  assert.throws(
    () => validatePqKeyset({ ...A.keyset, mldsa87_hex: B.keyset.mldsa87_hex }),
    /key_fingerprint does not match/
  );
  assert.equal(
    validatePqKeyset(A.keyset, { requireFingerprint: true }).keyFingerprint,
    toHex(sha512(cat(enc.encode('UNYKORN-V2/KEYFP\0'), Buffer.from(A.keyset.ed25519_hex, 'hex'), Buffer.from(A.keyset.mldsa87_hex, 'hex'))))
  );
});

const fx = JSON.parse(readFileSync(new URL('./fixtures/live-receipt-pq.json', import.meta.url), 'utf8'));

async function checkLive(receiptText, keys, otherKeys) {
  const p = JSON.parse(receiptText).payload;
  const ks = validatePqKeyset(keys);
  assert.equal(ks.keyFingerprint, JSON.parse(receiptText).header.signer);
  const ok = await verifyPqReceipt(receiptText, policyFor(keys, p));
  assert.equal(ok.ok, true, ok.reason);

  const tampered = await verifyPqReceipt(receiptText.replace('"amount":"' + p.amount + '"', '"amount":"' + p.amount + '1"'), policyFor(keys, p));
  assert.equal(tampered.ok, false);

  const parsed = JSON.parse(receiptText);
  for (const [i, check] of [[0, 5], [1, 6]]) {
    const sigs = parsed.signatures.map((s, j) => (j === i ? { ...s, sig: flipLastHex(s.sig) } : s));
    const hj = enc.encode(jcs(parsed.header));
    const pd = Buffer.from(parsed.payload_digest, 'hex');
    const sj = enc.encode(jcs(sigs));
    const ad = toHex(sha512(cat(enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'), len32(hj), hj, pd, len32(sj), sj)));
    const bad = await verifyPqReceipt(jcs({ ...parsed, signatures: sigs, attestation_digest: ad }), policyFor(keys, p));
    assert.equal(bad.ok, false);
    assert.equal(bad.check, check, bad.reason);
  }

  if (otherKeys) {
    const wrong = await verifyPqReceipt(receiptText, policyFor(otherKeys, p));
    assert.equal(wrong.ok, false);
    assert.equal(wrong.check, 3);
  }
}

test('real public receipt fixture (rail-primary.unykorn.org) verifies with ML-DSA-87 + Ed25519 and rejects tampering / wrong origin keys', async () => {
  await checkLive(fx.receipt_pq, fx.keys, fx.other_origin_keys);
});

test('live GET of a public /receipts/<id>/pq (set PQ_LIVE=1)', { skip: process.env.PQ_LIVE !== '1' }, async () => {
  const rec = await (await fetch(fx.receipt_url)).json();
  const keys = await (await fetch(rec.keys)).json();
  await checkLive(rec.receipt_pq, keys, null);
});
