import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { HASH32_RE } from './config.mjs';

export const EXPECTED_PQ_SUITE = 'sha512-mldsa87-ed25519';
export const PQ_TYPE = 'x402-receipt';
export const RECEIPT_FIELD = 'receipt_pq';
export const KIT_CHECK = 8;
export const FUTURE_SKEW_SECONDS = 60;
export const ED25519_PUBKEY_BYTES = 32;
export const MLDSA87_PUBKEY_BYTES = 2592;
export const ED25519_SIG_BYTES = 64;
export const MLDSA87_SIG_BYTES = 4627;
export const MAX_ATTESTATION_BYTES = 32768;
export const MAX_ATTESTATION_DEPTH = 8;

export const DEFAULT_PQ_KEYS_URL = 'https://rail-v2.unykorn.org/receipts/pq-keys';
export const ALL_PQ_KEYS_URLS = Object.freeze([
  'https://twin.unykorn.org/receipts/pq-keys',
  'https://rail-v2.unykorn.org/receipts/pq-keys',
  'https://incentiv.genesis402.com/receipts/pq-keys',
  'https://incentiv.digitalgiant.xyz/receipts/pq-keys'
]);

export const REQUIRED_EXPECT = Object.freeze({
  payer: 'payer',
  payee: 'payee',
  amount: 'amount',
  asset: 'asset',
  network: 'network',
  requestId: 'request_id'
});

export const OPTIONAL_EXPECT_KEYS = Object.freeze([
  'resource',
  'settlementTx',
  'scheme',
  'protocol',
  'receiptId'
]);

const OPTIONAL_EXPECT = Object.freeze({
  settlementTx: ['settlement_tx', 'receipt settlement transaction differs'],
  scheme: ['scheme', 'receipt scheme differs'],
  protocol: ['protocol', 'receipt protocol differs'],
  receiptId: ['receipt_id', 'receipt id differs']
});

const MISMATCH = Object.freeze({
  payer: 'receipt payer differs',
  payee: 'receipt payee differs',
  amount: 'receipt amount differs',
  asset: 'receipt asset differs',
  network: 'receipt network differs',
  requestId: 'receipt request id differs'
});

const enc = new TextEncoder();
const MLDSA_CONTEXT = enc.encode('UNYKORN-V2');
const D = (s) => enc.encode(s + '\0');
const DOM = Object.freeze({
  keyfp: D('UNYKORN-V2/KEYFP'),
  payload: D('UNYKORN-V2/ATTEST-PAYLOAD'),
  digest: D('UNYKORN-V2/ATTEST-DIGEST'),
  'x402-receipt': D('UNYKORN-V2/ATTEST/X402-RECEIPT')
});

const R = Object.freeze({
  TOO_LARGE: [1, 'attestation exceeds the maximum size'],
  BOM: [1, 'attestation starts with a byte-order mark'],
  NOT_UTF8: [1, 'attestation is not valid UTF-8'],
  LONE: [1, 'attestation contains a lone surrogate escape'],
  DEEP: [1, 'attestation nesting depth exceeds 8'],
  SCHEMA: [1, 'attestation does not match the schema'],
  CANON: [1, 'attestation is not canonical JSON'],
  VERSION: [1, 'unsupported attestation version'],
  SUITE: [1, 'unsupported attestation suite'],
  NOT_ATT: [1, 'not an attestation'],
  UNKNOWN_TYPE: [1, 'unknown attestation type'],
  UNKNOWN_ALG: [1, 'unknown signature algorithm'],
  DUP: [1, 'duplicate signer'],
  SIG_MISSING: [1, 'signature missing'],
  SIG_ORDER: [1, 'signatures not in canonical order'],
  KEY_ID: [1, 'signature key_id does not match signer'],
  ML_LEN: [1, 'ml-dsa-87 signature must be 4627 bytes'],
  ED_LEN: [1, 'ed25519 signature must be 64 bytes'],
  SHAPE: [1, 'attestation payload does not match its type'],
  FIELD: [1, 'attestation field malformed'],
  AMOUNT: [1, 'amount is not a decimal string'],
  PAYLOAD_DIGEST: [2, 'attestation payload digest mismatch'],
  ATT_DIGEST: [2, 'attestation digest mismatch'],
  KEYS_MISSING: [3, 'signer keys not given'],
  KEYS_MISMATCH: [3, 'signer does not match the given keys'],
  ML_BAD: [5, 'ml-dsa-87 signature invalid'],
  ED_BAD: [6, 'ed25519 signature invalid']
});

const fail = ([check, reason]) => ({ ok: false, reason, check });
const refuse = (reason, check = KIT_CHECK) => ({ ok: false, reason, check });

const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const isLowerHex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]*$/.test(s);
const fromHex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const lc = (x) => (typeof x === 'string' && /^0x[0-9a-fA-F]+$/.test(x) ? x.toLowerCase() : x);
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o, keys) => isObj(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

const len32 = (b) => new Uint8Array([
  (b.length >>> 24) & 255,
  (b.length >>> 16) & 255,
  (b.length >>> 8) & 255,
  b.length & 255
]);

function ctEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i += 1) d |= a[i] ^ b[i];
  return d === 0;
}

function strip0xLower(hex) {
  const s = String(hex);
  return (s.startsWith('0x') || s.startsWith('0X') ? s.slice(2) : s).toLowerCase();
}

function isExactHexBytes(hex, bytes) {
  if (typeof hex !== 'string') return false;
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  return clean.length === bytes * 2 && /^[0-9a-fA-F]+$/.test(clean);
}

/**
 * RFC 8785 canonical JSON text serializer for ADR-0014 records.
 */
export function jcs(v) {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('non-integer number');
    return String(v);
  }
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
}

/**
 * Compute the ADR-0014 UNYKORN-V2 key fingerprint:
 * SHA-512("UNYKORN-V2/KEYFP\0" || ed25519_pk (32 B) || mldsa87_pk (2592 B)).
 */
export function computePqKeyFingerprint(ed25519Hex, mldsa87Hex) {
  if (!isExactHexBytes(ed25519Hex, ED25519_PUBKEY_BYTES)) {
    throw new Error(`pq_keyset_invalid: ed25519_hex must be exactly ${ED25519_PUBKEY_BYTES} bytes hex`);
  }
  if (!isExactHexBytes(mldsa87Hex, MLDSA87_PUBKEY_BYTES)) {
    throw new Error(`pq_keyset_invalid: mldsa87_hex must be exactly ${MLDSA87_PUBKEY_BYTES} bytes hex`);
  }
  const edPk = fromHex(strip0xLower(ed25519Hex));
  const mlPk = fromHex(strip0xLower(mldsa87Hex));
  return toHex(sha512(cat(DOM.keyfp, edPk, mlPk)));
}

/**
 * SHA-512 of the exact resource string bytes: { ok: true, sha512: <128 hex> }.
 */
export function resourceDigest(resource) {
  if (typeof resource !== 'string') return { ok: false, reason: 'resource must be a string', check: 0 };
  return { ok: true, sha512: toHex(sha512(enc.encode(resource))) };
}

/**
 * Validate a Genesis402 post-quantum receipt keyset (`sha512-mldsa87-ed25519`).
 * Checks exact Ed25519 (32 B) and FIPS 204 ML-DSA-87 (2592 B) public key lengths,
 * cryptographically recomputes SHA-512("UNYKORN-V2/KEYFP\0" || edPk || mlPk),
 * and enforces exact lowercase hex match against `keyset.key_fingerprint` when present
 * (or requires `key_fingerprint` when `{ requireFingerprint: true }` is passed).
 */
export function validatePqKeyset(keyset, opts = {}) {
  if (!isObj(keyset)) {
    throw new Error('pq_keyset_invalid: expected JSON object');
  }
  if (keyset.type !== PQ_TYPE) {
    throw new Error(`pq_keyset_invalid: unexpected type "${keyset.type}" (expected "${PQ_TYPE}")`);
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

  const edHex = strip0xLower(keyset.ed25519_hex);
  const mlHex = strip0xLower(keyset.mldsa87_hex);
  const computedFingerprint = computePqKeyFingerprint(edHex, mlHex);

  const hasFp = keyset.key_fingerprint !== undefined && keyset.key_fingerprint !== null && keyset.key_fingerprint !== '';
  if (opts?.requireFingerprint === true && !hasFp) {
    throw new Error('pq_keyset_invalid: key_fingerprint is required');
  }
  if (keyset.key_fingerprint !== undefined && keyset.key_fingerprint !== null) {
    if (!isLowerHex(keyset.key_fingerprint, 128)) {
      throw new Error('pq_keyset_invalid: key_fingerprint must be 128 lowercase hex characters');
    }
    if (!ctEq(fromHex(keyset.key_fingerprint), fromHex(computedFingerprint))) {
      throw new Error('pq_keyset_invalid: key_fingerprint does not match SHA-512("UNYKORN-V2/KEYFP\\0" || ed25519 || mldsa87)');
    }
  }

  return {
    ok: true,
    type: keyset.type,
    suite: keyset.suite,
    keyFingerprint: computedFingerprint,
    ed25519Bytes: ED25519_PUBKEY_BYTES,
    mldsa87Bytes: MLDSA87_PUBKEY_BYTES,
    ed25519Hex: edHex,
    mldsa87HexPrefix: mlHex.slice(0, 16)
  };
}

/**
 * Fetch and validate a live dual-sign Ed25519 + ML-DSA-87 keyset endpoint.
 */
export async function fetchPqKeyset(url = DEFAULT_PQ_KEYS_URL, fetchImpl = fetch, opts = {}) {
  let doFetch = fetchImpl;
  let options = opts;
  if (typeof fetchImpl === 'object' && fetchImpl !== null) {
    options = fetchImpl;
    doFetch = fetch;
  }
  const res = await doFetch(url, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) {
    throw new Error(`Failed to fetch PQ keyset from ${url}: HTTP ${res.status}`);
  }
  const json = await res.json();
  return validatePqKeyset(json, options);
}

/**
 * Fetch and validate PQ keysets across multiple x402 origins (defaults to all 4 Genesis402 + Incentiv origins).
 */
export async function fetchAllPqKeysets(urls = ALL_PQ_KEYS_URLS, fetchImpl = fetch, opts = {}) {
  let doFetch = fetchImpl;
  let options = opts;
  if (typeof fetchImpl === 'object' && fetchImpl !== null) {
    options = fetchImpl;
    doFetch = fetch;
  }
  const results = [];
  for (const url of urls) {
    const verified = await fetchPqKeyset(url, doFetch, options);
    results.push({ url, ...verified });
  }
  return {
    ok: true,
    suite: EXPECTED_PQ_SUITE,
    originsChecked: results.length,
    origins: results
  };
}

// ---- ADR-0014 x402-receipt structural & cryptographic verifier ----

function scanText(text) {
  let depth = 0;
  let max = 0;
  let inStr = false;
  let lone = false;
  const hex4 = (i) => (/^[0-9a-fA-F]{4}$/.test(text.slice(i, i + 4)) ? parseInt(text.slice(i, i + 4), 16) : null);
  for (let i = 0; i < text.length;) {
    const c = text[i];
    if (inStr) {
      if (c === '"') inStr = false;
      else if (c === '\\') {
        if (text[i + 1] === 'u') {
          const cp = hex4(i + 2);
          if (cp !== null) {
            if (cp >= 0xd800 && cp <= 0xdbff) {
              const lo = text[i + 6] === '\\' && text[i + 7] === 'u' ? hex4(i + 8) : null;
              if (lo !== null && lo >= 0xdc00 && lo <= 0xdfff) { i += 12; continue; }
              lone = true;
            } else if (cp >= 0xdc00 && cp <= 0xdfff) {
              lone = true;
            }
            i += 6;
            continue;
          }
        }
        i += 2;
        continue;
      }
    } else if (c === '"') {
      inStr = true;
    } else if (c === '{' || c === '[') {
      depth += 1;
      max = Math.max(max, depth);
    } else if (c === '}' || c === ']') {
      depth = Math.max(0, depth - 1);
    }
    i += 1;
  }
  return [lone, max];
}

const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
function validCreatedAt(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?Z$/.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const dim = [1, 3, 5, 7, 8, 10, 12].includes(mo) ? 31 : [4, 6, 9, 11].includes(mo) ? 30 : mo === 2 ? (isLeap(y) ? 29 : 28) : 0;
  return dim > 0 && d >= 1 && d <= dim && h <= 23 && mi <= 59 && se <= 59;
}

const safe = (s, min, max) => typeof s === 'string' && s.length >= min && s.length <= max && /^[\x21-\x7e]*$/.test(s) && !/["\\]/.test(s);
const oneSpelling = (s) => !s.startsWith('0x') || /^0x[0-9a-f]+$/.test(s);
const safeX = (s, max) => safe(s, 1, max) && oneSpelling(s);
const optSafeX = (v, max) => v === null || safeX(v, max);
const caip2 = (s) => {
  const m = /^([-a-z0-9]{3,8}):([-_a-zA-Z0-9]{1,32})$/.exec(s);
  return !!m && (m[1] !== 'eip155' || (/^[0-9]+$/.test(m[2]) && !m[2].startsWith('0')));
};
const token = (s, extra) => typeof s === 'string' && new RegExp('^[a-z0-9][a-z0-9' + extra + ']{0,31}$').test(s);
const decimal = (s) => /^(0|[1-9][0-9]{0,77})(\.[0-9]{1,36})?$/.test(s);
const X402_SPEC = {
  amount: 's', asset: 's', network: 's', payee: 's', payer: 's', protocol: 's', receipt_id: 'o',
  request_id: 's', resource_sha512: 's', scheme: 's', settled_at: 's', settlement_tx: 'o'
};

function checkX402Payload(p) {
  const keys = Object.keys(X402_SPEC);
  if (!exactKeys(p, keys)) return R.SHAPE;
  for (const k of keys) {
    const ok = X402_SPEC[k] === 's' ? typeof p[k] === 'string' : typeof p[k] === 'string' || p[k] === null;
    if (!ok) return R.SHAPE;
  }
  const checks = [
    [decimal(p.amount), R.AMOUNT],
    [safeX(p.asset, 128), R.FIELD],
    [caip2(p.network), R.FIELD],
    [safeX(p.payee, 128), R.FIELD],
    [safeX(p.payer, 128), R.FIELD],
    [token(p.protocol, './-'), R.FIELD],
    [optSafeX(p.receipt_id, 128), R.FIELD],
    [safeX(p.request_id, 128), R.FIELD],
    [isLowerHex(p.resource_sha512, 128), R.FIELD],
    [token(p.scheme, '_-'), R.FIELD],
    [validCreatedAt(p.settled_at), R.FIELD],
    [optSafeX(p.settlement_tx, 128), R.FIELD]
  ];
  const bad = checks.find(([ok]) => !ok);
  return bad ? bad[1] : null;
}

function parseKeys(keys) {
  if (!isObj(keys)) return null;
  if (!isExactHexBytes(keys.ed25519_hex, ED25519_PUBKEY_BYTES) || !isExactHexBytes(keys.mldsa87_hex, MLDSA87_PUBKEY_BYTES)) {
    return null;
  }
  return {
    ed: fromHex(strip0xLower(keys.ed25519_hex)),
    ml: fromHex(strip0xLower(keys.mldsa87_hex))
  };
}

/**
 * Verify one ADR-0014 `x402-receipt` attestation (exact canonical JCS JSON text)
 * under the facilitator's pinned public keys `{ ed25519_hex, mldsa87_hex }`.
 * Returns `{ ok: true, ... }` or `{ ok: false, reason, check }`.
 */
export function verifyAttestation(attestation, keys, expectType = PQ_TYPE) {
  let bytes;
  if (typeof attestation === 'string') bytes = enc.encode(attestation);
  else if (attestation instanceof Uint8Array) bytes = attestation;
  else return { ok: false, reason: 'record must be the exact canonical JSON text (a string or a Uint8Array of UTF-8)', check: 0 };
  if (expectType !== PQ_TYPE) return { ok: false, reason: 'this verifier checks x402-receipt attestations only', check: 0 };

  if (bytes.length > MAX_ATTESTATION_BYTES) return fail(R.TOO_LARGE);
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return fail(R.BOM);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return fail(R.NOT_UTF8);
  }
  const [lone, depth] = scanText(text);
  if (lone) return fail(R.LONE);
  if (depth > MAX_ATTESTATION_DEPTH) return fail(R.DEEP);

  let v;
  try {
    v = JSON.parse(text);
  } catch {
    return fail(R.SCHEMA);
  }
  if (!isObj(v)) return fail(R.SCHEMA);

  let canon;
  try {
    canon = jcs(v);
  } catch {
    return fail(R.SCHEMA);
  }
  if (canon !== text) return fail(R.CANON);

  const version = isObj(v.header) ? v.header.v : v.header === undefined ? v.v : undefined;
  if (v.header !== undefined && !isObj(v.header)) return fail(R.SCHEMA);
  if (version !== 2) return fail(R.VERSION);
  if (!isObj(v.header)) return fail(R.SCHEMA);

  const h = v.header;
  if (h.suite !== EXPECTED_PQ_SUITE) return fail(R.SUITE);
  if (h.kind !== 'attestation') return fail(R.NOT_ATT);
  if (h.type !== PQ_TYPE) return fail(R.UNKNOWN_TYPE);

  const headerOk = exactKeys(h, ['created_at', 'kind', 'signer', 'suite', 'type', 'v']) &&
    typeof h.created_at === 'string' &&
    validCreatedAt(h.created_at) &&
    isLowerHex(h.signer, 128);
  const topOk = exactKeys(v, ['attestation_digest', 'header', 'payload', 'payload_digest', 'signatures']) &&
    isLowerHex(v.payload_digest, 128) &&
    isLowerHex(v.attestation_digest, 128) &&
    isObj(v.payload);
  if (!headerOk || !topOk) return fail(R.SCHEMA);

  if (!Array.isArray(v.signatures)) return fail(R.SCHEMA);
  let ml = false;
  let ed = false;
  for (const e of v.signatures) {
    if (!exactKeys(e, ['alg', 'key_id', 'sig'])) return fail(R.SCHEMA);
    if (typeof e.alg !== 'string') return fail(R.SCHEMA);
    if (e.alg === 'ml-dsa-87') {
      if (ml) return fail(R.DUP);
      ml = true;
    } else if (e.alg === 'ed25519') {
      if (ed) return fail(R.DUP);
      ed = true;
    } else {
      return fail(R.UNKNOWN_ALG);
    }
  }
  if (!(ml && ed)) return fail(R.SIG_MISSING);
  if (v.signatures[0].alg !== 'ml-dsa-87' || v.signatures[1].alg !== 'ed25519') return fail(R.SIG_ORDER);
  for (const e of v.signatures) {
    if (typeof e.key_id !== 'string') return fail(R.SCHEMA);
    if (e.key_id !== h.signer) return fail(R.KEY_ID);
  }
  for (const [e, want, why] of [[v.signatures[0], MLDSA87_SIG_BYTES, R.ML_LEN], [v.signatures[1], ED25519_SIG_BYTES, R.ED_LEN]]) {
    if (typeof e.sig !== 'string' || e.sig.length % 2 !== 0 || !/^[0-9a-f]*$/.test(e.sig)) return fail(R.SCHEMA);
    if (e.sig.length / 2 !== want) return fail(why);
  }

  const shape = checkX402Payload(v.payload);
  if (shape) return fail(shape);

  // Rule 2: digests
  const pd = sha512(cat(DOM.payload, enc.encode(jcs(v.payload))));
  if (!ctEq(pd, fromHex(v.payload_digest))) return fail(R.PAYLOAD_DIGEST);
  const hj = enc.encode(jcs(h));
  const sj = enc.encode(jcs(v.signatures));
  const ad = sha512(cat(DOM.digest, len32(hj), hj, pd, len32(sj), sj));
  if (!ctEq(ad, fromHex(v.attestation_digest))) return fail(R.ATT_DIGEST);

  // Rule 3: signer binding to pinned keys
  if (keys === null || keys === undefined) return fail(R.KEYS_MISSING);
  const k = parseKeys(keys);
  if (!k || k.ed.length !== ED25519_PUBKEY_BYTES || k.ml.length !== MLDSA87_PUBKEY_BYTES) return fail(R.KEYS_MISMATCH);
  const computedFp = sha512(cat(DOM.keyfp, k.ed, k.ml));
  if (!ctEq(computedFp, fromHex(h.signer))) return fail(R.KEYS_MISMATCH);

  // Rules 5 and 6: ML-DSA-87 + Ed25519 verification over the 64-byte signing message
  const msg = sha512(cat(DOM[h.type], len32(hj), hj, pd));
  let mlOk = false;
  try {
    mlOk = ml_dsa87.verify(fromHex(v.signatures[0].sig), msg, k.ml, { context: MLDSA_CONTEXT });
  } catch {
    mlOk = false;
  }
  if (!mlOk) return fail(R.ML_BAD);

  let edOk = false;
  try {
    edOk = ed25519.verify(fromHex(v.signatures[1].sig), msg, k.ed, { zip215: false });
  } catch {
    edOk = false;
  }
  if (!edOk) return fail(R.ED_BAD);

  return {
    ok: true,
    reason: null,
    check: null,
    type: h.type,
    signer: h.signer,
    created_at: h.created_at,
    payload_digest: v.payload_digest,
    attestation_digest: v.attestation_digest,
    unchecked: ['settlement']
  };
}

function clockMs(policy) {
  const raw = policy.now ?? (typeof policy.clock === 'function' ? policy.clock() : Date.now());
  const ms = raw instanceof Date ? raw.getTime() : raw;
  return typeof ms === 'number' && Number.isFinite(ms) ? ms : null;
}

/**
 * Verify parsed receipt facts against caller payment expectations, clock/maxAgeSeconds,
 * and settlement policy (`checkSettlement` or `allowUnchecked: ['settlement']`).
 */
export async function verifyPqReceiptFacts(facts, policy = {}, meta = {}) {
  if (!isObj(facts)) {
    return refuse('attestation payload is not an object', 1);
  }
  const now = clockMs(policy);
  if (now === null) {
    return refuse('policy clock is not usable: now / clock() must give finite milliseconds or a valid Date');
  }
  const maxAge = policy.maxAgeSeconds;
  if (maxAge !== undefined && !(typeof maxAge === 'number' && Number.isFinite(maxAge) && maxAge >= 0)) {
    return refuse('policy maxAgeSeconds must be a finite number of seconds, 0 or more');
  }

  const e = policy.expect ?? {};
  for (const [k, field] of Object.entries(REQUIRED_EXPECT)) {
    if (e[k] === undefined || e[k] === null) return refuse(`receipt expectation missing: ${k}`);
    if (lc(e[k]) !== facts[field]) return refuse(MISMATCH[k]);
  }
  for (const [k, [field, why]] of Object.entries(OPTIONAL_EXPECT)) {
    if (e[k] !== undefined && lc(e[k]) !== facts[field]) return refuse(why);
  }
  if (e.resource !== undefined) {
    const rd = resourceDigest(e.resource);
    if (!rd.ok || rd.sha512 !== facts.resource_sha512) return refuse('receipt resource differs');
  }

  const createdRaw = meta.created_at ?? facts.settled_at;
  const created = Date.parse(createdRaw);
  if (!Number.isFinite(created)) return refuse('receipt created_at is not a time');
  if (created - now > FUTURE_SKEW_SECONDS * 1000) return refuse('receipt is dated in the future');
  if (maxAge !== undefined && now - created > maxAge * 1000) return refuse('receipt is older than allowed');

  let settlementChecked = false;
  if (typeof policy.checkSettlement === 'function') {
    let confirmed = false;
    try {
      confirmed = (await policy.checkSettlement(facts)) === true;
    } catch {
      confirmed = false;
    }
    if (!confirmed) return refuse('settlement not confirmed by the chain check');
    settlementChecked = true;
  }
  const unchecked = settlementChecked ? [] : ['settlement'];
  const allowed = new Set(policy.allowUnchecked ?? []);
  if (!settlementChecked && !allowed.has('settlement')) {
    return refuse('settlement not checked: no chain check given');
  }

  return {
    ok: true,
    reason: null,
    check: null,
    facts,
    attestation_digest: meta.attestation_digest ?? null,
    signer: meta.signer ?? null,
    unchecked,
    settlement_checked: settlementChecked
  };
}

/**
 * Verify an ADR-0014 `x402-receipt` attestation text against pinned facilitator keys
 * and caller payment policy (`expect`, `now`/`clock`, `maxAgeSeconds`, `checkSettlement`, `allowUnchecked`).
 */
export async function verifyPqReceipt(attestationText, policy = {}) {
  const now = clockMs(policy);
  if (now === null) {
    return refuse('policy clock is not usable: now / clock() must give finite milliseconds or a valid Date');
  }
  const maxAge = policy.maxAgeSeconds;
  if (maxAge !== undefined && !(typeof maxAge === 'number' && Number.isFinite(maxAge) && maxAge >= 0)) {
    return refuse('policy maxAgeSeconds must be a finite number of seconds, 0 or more');
  }

  const v = verifyAttestation(attestationText, policy.facilitatorKeys ?? null, PQ_TYPE);
  if (!v.ok) return v;

  const parsed = JSON.parse(typeof attestationText === 'string' ? attestationText : new TextDecoder().decode(attestationText));
  if (!isObj(parsed?.payload)) {
    return refuse('attestation payload is not an object', 1);
  }

  return verifyPqReceiptFacts(parsed.payload, policy, {
    created_at: v.created_at,
    attestation_digest: v.attestation_digest,
    signer: v.signer
  });
}

const JSON_WS = new Set([' ', '\t', '\n', '\r']);

/**
 * Decoded member names of a JSON object text's top level, in order, preserving duplicates.
 */
export function topLevelMemberNames(text) {
  const s = String(text);
  const n = s.length;
  let i = 0;
  const ws = () => {
    while (i < n && JSON_WS.has(s[i])) i += 1;
  };
  const str = () => {
    const start = i;
    i += 1;
    while (i < n && s[i] !== '"') i += s[i] === '\\' ? 2 : 1;
    i += 1;
    return s.slice(start, i);
  };
  const value = () => {
    let depth = 0;
    while (i < n) {
      const c = s[i];
      if (c === '"') {
        str();
        continue;
      }
      if (c === '{' || c === '[') depth += 1;
      else if (c === '}' || c === ']') {
        if (depth === 0) return;
        depth -= 1;
      } else if (c === ',' && depth === 0) return;
      i += 1;
    }
  };
  const names = [];
  ws();
  if (s[i] !== '{') return names;
  i += 1;
  for (;;) {
    ws();
    if (i >= n || s[i] !== '"') return names;
    let name;
    try {
      name = JSON.parse(str());
    } catch {
      return names;
    }
    names.push(name);
    ws();
    if (s[i] !== ':') return names;
    i += 1;
    value();
    if (s[i] !== ',') return names;
    i += 1;
  }
}

export function countReceiptMembers(text) {
  return topLevelMemberNames(text).filter((k) => k === RECEIPT_FIELD).length;
}

export function extractPqReceiptFromPaidText(text) {
  if (countReceiptMembers(text) > 1) {
    return refuse('paid body carries more than one receipt_pq');
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return refuse('paid response body is not JSON');
  }
  const t = body?.[RECEIPT_FIELD];
  if (typeof t !== 'string') {
    return refuse('paid response carries no post-quantum receipt');
  }
  return { ok: true, receipt: t, body };
}

/**
 * Verify the `receipt_pq` attestation inside a raw paid JSON response body text.
 * Refuses duplicate top-level `receipt_pq` keys (including escaped spellings) before JSON.parse.
 */
export async function verifyPaidText(text, policy = {}) {
  const extracted = extractPqReceiptFromPaidText(text);
  if (!extracted.ok) return extracted;
  return verifyPqReceipt(extracted.receipt, policy);
}
