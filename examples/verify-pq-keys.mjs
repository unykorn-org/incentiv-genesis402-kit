import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  ALL_PQ_KEYS_URLS,
  computePqKeyFingerprint,
  fetchAllPqKeysets,
  fetchPqKeyset,
  jcs,
  resourceDigest,
  validatePqKeyset,
  verifyPqReceipt
} from '../src/index.mjs';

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

function flipLastHexNibble(hex) {
  const last = hex.slice(-1);
  return hex.slice(0, -1) + (last === '0' ? '1' : '0');
}

async function runCryptoSelfTest() {
  const seed = sha512(enc.encode('incentiv-genesis402-kit/demo-pq-check-self-test-vector-v1'));
  const edSeed = seed.slice(0, 32);
  const mlXi = seed.slice(32, 64);
  const edPk = ed25519.getPublicKey(edSeed);
  const mlKp = ml_dsa87.keygen(mlXi);

  const ed25519Hex = toHex(edPk);
  const mldsa87Hex = toHex(mlKp.publicKey);
  const keyFingerprint = computePqKeyFingerprint(ed25519Hex, mldsa87Hex);
  const testKeyset = {
    type: 'x402-receipt',
    suite: 'sha512-mldsa87-ed25519',
    key_fingerprint: keyFingerprint,
    ed25519_hex: ed25519Hex,
    mldsa87_hex: mldsa87Hex
  };
  validatePqKeyset(testKeyset, { requireFingerprint: true });

  const createdAt = '2026-12-17T14:00:00Z';
  const nowMs = Date.parse(createdAt) + 5000;
  const resource = 'https://incentiv.genesis402.com/v1/chat/completions';
  const expect = {
    protocol: 'x402/2',
    scheme: 'incentiv-eoa-tx',
    network: 'eip155:24101',
    asset: '0x16e43840d8d79896a389a3de85ab0b0210c05685',
    amount: '2000',
    payer: '0x7d9a65d06dcc435a52d5880c6310bd6e96c156db',
    payee: '0x8f6db4e660c37a60dbeded5d7bf1716b9468f4b9',
    requestId: '0x' + 'ab'.repeat(32),
    settlementTx: '0x' + 'cd'.repeat(32),
    receiptId: 'rcpt_0123456789abcdef0123456789abcdef',
    resource
  };

  const header = {
    v: 2,
    suite: 'sha512-mldsa87-ed25519',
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

  const policy = {
    facilitatorKeys: testKeyset,
    expect,
    now: nowMs,
    maxAgeSeconds: 300,
    allowUnchecked: ['settlement']
  };

  const validRes = await verifyPqReceipt(attestation, policy);
  if (!validRes.ok) {
    throw new Error(`selfTest valid ADR-0014 receipt verification failed: ${validRes.reason}`);
  }

  // Tamper ML-DSA-87 signature and recompute attestation_digest so check 5 (ml-dsa-87) is directly exercised.
  const tamperedMlSigs = [
    { ...signatures[0], sig: flipLastHexNibble(signatures[0].sig) },
    signatures[1]
  ];
  const tamperedMlAd = toHex(sha512(cat(
    enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'),
    len32(hj),
    hj,
    pd,
    len32(enc.encode(jcs(tamperedMlSigs))),
    enc.encode(jcs(tamperedMlSigs))
  )));
  const tamperedMlAtt = jcs({
    attestation_digest: tamperedMlAd,
    header,
    payload,
    payload_digest: toHex(pd),
    signatures: tamperedMlSigs
  });
  const mlReject = await verifyPqReceipt(tamperedMlAtt, policy);
  if (mlReject.ok || mlReject.check !== 5) {
    throw new Error(`selfTest ML-DSA-87 tamper was not rejected with check=5: ${JSON.stringify(mlReject)}`);
  }

  // Tamper Ed25519 signature and recompute attestation_digest so check 6 (ed25519) is directly exercised.
  const tamperedEdSigs = [
    signatures[0],
    { ...signatures[1], sig: flipLastHexNibble(signatures[1].sig) }
  ];
  const tamperedEdAd = toHex(sha512(cat(
    enc.encode('UNYKORN-V2/ATTEST-DIGEST\0'),
    len32(hj),
    hj,
    pd,
    len32(enc.encode(jcs(tamperedEdSigs))),
    enc.encode(jcs(tamperedEdSigs))
  )));
  const tamperedEdAtt = jcs({
    attestation_digest: tamperedEdAd,
    header,
    payload,
    payload_digest: toHex(pd),
    signatures: tamperedEdSigs
  });
  const edReject = await verifyPqReceipt(tamperedEdAtt, policy);
  if (edReject.ok || edReject.check !== 6) {
    throw new Error(`selfTest Ed25519 tamper was not rejected with check=6: ${JSON.stringify(edReject)}`);
  }

  return {
    ok: true,
    suite: 'sha512-mldsa87-ed25519',
    keyFingerprint,
    validReceiptVerified: true,
    attestationDigest: validRes.attestation_digest,
    mldsa87TamperRejected: { ok: mlReject.ok, check: mlReject.check, reason: mlReject.reason },
    ed25519TamperRejected: { ok: edReject.ok, check: edReject.check, reason: edReject.reason }
  };
}

const explicitUrl = process.argv.includes('--url')
  ? process.argv[process.argv.indexOf('--url') + 1]
  : process.env.PQ_KEYS_URL;

if (explicitUrl) {
  const verified = await fetchPqKeyset(explicitUrl, fetch, { requireFingerprint: true });
  const selfTest = await runCryptoSelfTest();
  console.log(JSON.stringify({ url: explicitUrl, ...verified, selfTest }, null, 2));
} else {
  const summary = await fetchAllPqKeysets(ALL_PQ_KEYS_URLS, fetch, { requireFingerprint: true });
  const selfTest = await runCryptoSelfTest();
  console.log(JSON.stringify({ ...summary, selfTest }, null, 2));
}
