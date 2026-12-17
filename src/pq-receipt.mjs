import { HASH32_RE } from './config.mjs';

export const EXPECTED_PQ_SUITE = 'sha512-mldsa87-ed25519';
export const ED25519_PUBKEY_BYTES = 32;
export const MLDSA87_PUBKEY_BYTES = 2592;
export const DEFAULT_PQ_KEYS_URL = 'https://rail-v2.unykorn.org/receipts/pq-keys';
export const ALL_PQ_KEYS_URLS = Object.freeze([
  'https://twin.unykorn.org/receipts/pq-keys',
  'https://rail-v2.unykorn.org/receipts/pq-keys',
  'https://incentiv.genesis402.com/receipts/pq-keys',
  'https://incentiv.digitalgiant.xyz/receipts/pq-keys'
]);

function isExactHexBytes(hex, bytes) {
  if (typeof hex !== 'string') return false;
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return clean.length === bytes * 2 && /^[0-9a-fA-F]+$/.test(clean);
}

/**
 * Validate a Genesis402 post-quantum receipt keyset (`sha512-mldsa87-ed25519`).
 * Checks exact Ed25519 (32 B) and FIPS 204 ML-DSA-87 (2592 B) public key lengths.
 * Fail-closed: throws on wrong type, suite, malformed hex, or truncated keys.
 */
export function validatePqKeyset(keyset) {
  if (!keyset || typeof keyset !== 'object') {
    throw new Error('pq_keyset_invalid: expected JSON object');
  }
  if (keyset.type !== 'x402-receipt') {
    throw new Error(`pq_keyset_invalid: unexpected type "${keyset.type}" (expected "x402-receipt")`);
  }
  if (keyset.suite !== EXPECTED_PQ_SUITE) {
    throw new Error(`pq_keyset_invalid: unexpected suite "${keyset.suite}" (expected "${EXPECTED_PQ_SUITE}")`);
  }
  if (!isExactHexBytes(keyset.ed25519_hex, ED25519_PUBKEY_BYTES)) {
    throw new Error(`pq_keyset_invalid: ed25519_hex must be exactly ${ED25519_PUBKEY_BYTES} bytes hex`);
  }
  if (!isExactHexBytes(keyset.mldsa87_hex, MLDSA87_PUBKEY_BYTES)) {
    throw new Error(`pq_keyset_invalid: mldsa87_hex must be exactly ${MLDSA87_PUBKEY_BYTES} bytes hex`);
  }
  if (keyset.key_id !== undefined && typeof keyset.key_id !== 'string') {
    throw new Error('pq_keyset_invalid: key_id must be a string when present');
  }
  if (keyset.birth_root !== undefined && !HASH32_RE.test(String(keyset.birth_root))) {
    throw new Error('pq_keyset_invalid: birth_root must be 32-byte 0x hex when present');
  }
  return {
    ok: true,
    type: keyset.type,
    suite: keyset.suite,
    ...(keyset.key_fingerprint ? { keyFingerprint: String(keyset.key_fingerprint).toLowerCase() } : {}),
    ed25519Bytes: ED25519_PUBKEY_BYTES,
    mldsa87Bytes: MLDSA87_PUBKEY_BYTES,
    ed25519Hex: keyset.ed25519_hex.startsWith('0x') ? keyset.ed25519_hex.slice(2).toLowerCase() : keyset.ed25519_hex.toLowerCase(),
    mldsa87HexPrefix: (keyset.mldsa87_hex.startsWith('0x') ? keyset.mldsa87_hex.slice(2) : keyset.mldsa87_hex).slice(0, 16).toLowerCase()
  };
}

/**
 * Fetch and validate a live dual-sign Ed25519 + ML-DSA-87 keyset endpoint.
 */
export async function fetchPqKeyset(url = DEFAULT_PQ_KEYS_URL, fetchImpl = fetch) {
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) {
    throw new Error(`Failed to fetch PQ keyset from ${url}: HTTP ${res.status}`);
  }
  const json = await res.json();
  return validatePqKeyset(json);
}

/**
 * Fetch and validate PQ keysets across multiple x402 origins (defaults to all 4 Genesis402 + Incentiv origins).
 */
export async function fetchAllPqKeysets(urls = ALL_PQ_KEYS_URLS, fetchImpl = fetch) {
  const results = [];
  for (const url of urls) {
    const verified = await fetchPqKeyset(url, fetchImpl);
    results.push({ url, ...verified });
  }
  return {
    ok: true,
    suite: EXPECTED_PQ_SUITE,
    originsChecked: results.length,
    origins: results
  };
}
