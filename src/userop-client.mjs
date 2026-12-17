import {
  concatHex,
  decodeFunctionResult,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  numberToHex,
  pad,
  parseAbi,
  toHex
} from 'viem';
import { INCENTIV, ADDR_RE, formatUsdcAtomic, assertAllowedPayTo } from './config.mjs';
import { rpcCall } from './eoa-client.mjs';

const FACTORY_ABI = parseAbi([
  'function getAddress(address owner, bytes32[2] publicKey, uint256 salt) view returns (address)',
  'function createAccount(address owner, bytes32[2] publicKey, uint256 salt) returns (address)'
]);
const ACCOUNT_ABI = parseAbi(['function executeBatch(address[] dest, uint256[] value, bytes[] func)']);
const ERC20_ABI = parseAbi(['function transfer(address to, uint256 amount) returns (bool)']);
const ZERO32 = '0x' + '0'.repeat(64);

/**
 * Derive the deterministic Incentiv ERC-4337 smart-account address for an EOA owner.
 */
export async function getSmartAccountAddress(ownerAddress, rpcUrl = INCENTIV.rpcUrl, fetchImpl = fetch) {
  if (!ADDR_RE.test(String(ownerAddress || ''))) {
    throw new Error(`Invalid owner address: ${ownerAddress}`);
  }
  const data = encodeFunctionData({
    abi: FACTORY_ABI,
    functionName: 'getAddress',
    args: [ownerAddress, [ZERO32, ZERO32], 0n]
  });
  const res = await rpcCall(rpcUrl, 'eth_call', [{ to: INCENTIV.factory, data }, 'latest'], fetchImpl);
  return getAddress(decodeFunctionResult({ abi: FACTORY_ABI, functionName: 'getAddress', data: res }));
}

/**
 * Compute the 192-bit nonce key binding `paymentId` and `validUntil` (Incentiv SPEC.md s4.3).
 */
export function computePaymentNonceKey(paymentId, validUntil) {
  return BigInt(keccak256(encodeAbiParameters(
    [{ type: 'bytes32' }, { type: 'uint64' }],
    [paymentId, BigInt(validUntil)]
  ))) >> 64n;
}

/**
 * Build canonical `executeBatch` calldata for an `incentiv-userop` payment.
 * With `paymasterFeeAtomic > 0n`, prepends the USDC gas transfer to Incentiv's Unified Token Paymaster.
 */
export function buildPaymentBatchCallData({ payTo, amountAtomic, paymasterFeeAtomic = 0n, paymaster = INCENTIV.paymaster, usdc = INCENTIV.usdc }) {
  assertAllowedPayTo(payTo);
  const amt = BigInt(amountAtomic);
  const fee = BigInt(paymasterFeeAtomic);
  if (amt <= 0n) throw new Error('Payment amount must be positive');
  if (fee < 0n) throw new Error('Paymaster fee cannot be negative');

  const dest = [];
  const value = [];
  const func = [];

  if (fee > 0n) {
    dest.push(usdc);
    value.push(0n);
    func.push(encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [paymaster, fee] }));
  }
  dest.push(usdc);
  value.push(0n);
  func.push(encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [payTo, amt] }));

  return encodeFunctionData({
    abi: ACCOUNT_ABI,
    functionName: 'executeBatch',
    args: [dest, value, func]
  });
}

/**
 * Compute EntryPoint v0.7 `userOpHash` locally.
 */
export function computeUserOpHash(op, entryPoint = INCENTIV.entryPoint, chainId = INCENTIV.chainId) {
  const pair = (hi, lo) => concatHex([pad(numberToHex(hi), { size: 16 }), pad(numberToHex(lo), { size: 16 })]);
  const initCode = op.factory ? concatHex([op.factory, op.factoryData || '0x']) : '0x';
  const pmData = op.paymaster
    ? concatHex([
        op.paymaster,
        pad(numberToHex(op.paymasterVerificationGasLimit || 0n), { size: 16 }),
        pad(numberToHex(op.paymasterPostOpGasLimit || 0n), { size: 16 }),
        op.paymasterData || '0x'
      ])
    : '0x';
  const packed = keccak256(encodeAbiParameters(
    [
      { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' },
      { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' }
    ],
    [
      op.sender,
      op.nonce,
      keccak256(initCode),
      keccak256(op.callData),
      pair(op.verificationGasLimit, op.callGasLimit),
      op.preVerificationGas,
      pair(op.maxPriorityFeePerGas, op.maxFeePerGas),
      keccak256(pmData)
    ]
  ));
  return keccak256(encodeAbiParameters(
    [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }],
    [packed, entryPoint, BigInt(chainId)]
  )).toLowerCase();
}

/**
 * Convert an internal UserOperation object into x402 wire hex strings.
 */
export function userOpToWire(op) {
  const w = {
    sender: op.sender,
    nonce: toHex(op.nonce),
    callData: op.callData,
    callGasLimit: toHex(op.callGasLimit),
    verificationGasLimit: toHex(op.verificationGasLimit),
    preVerificationGas: toHex(op.preVerificationGas),
    maxFeePerGas: toHex(op.maxFeePerGas),
    maxPriorityFeePerGas: toHex(op.maxPriorityFeePerGas),
    signature: op.signature || '0x'
  };
  if (op.factory) {
    w.factory = op.factory;
    w.factoryData = op.factoryData;
  }
  if (op.paymaster) {
    w.paymaster = op.paymaster;
    w.paymasterVerificationGasLimit = toHex(op.paymasterVerificationGasLimit);
    w.paymasterPostOpGasLimit = toHex(op.paymasterPostOpGasLimit);
    w.paymasterData = op.paymasterData || '0x';
  }
  return w;
}

/**
 * Construct an `incentiv-userop` payment plan (or signed payload when `signHash` is provided).
 * Enforces integer `BigInt` ceilings on both `amountAtomic` and `paymasterFeeAtomic`.
 */
export function buildUserOpPlan({
  sender,
  payTo,
  amountAtomic,
  maxUsdcAtomic = INCENTIV.defaultCeilingAtomic,
  paymasterFeeAtomic = 30000n, // 0.030000 USDC typical paymaster fee
  maxPaymasterFeeAtomic = 250000n, // 0.250000 USDC cap
  paymentId,
  validUntil,
  nonceSeq = 0n,
  callGasLimit = 180000n,
  verificationGasLimit = 120000n,
  preVerificationGas = 60000n,
  maxFeePerGas = 70_000_000_000_000n,
  maxPriorityFeePerGas = 1_000_000_000n,
  factory = null
}) {
  const amt = BigInt(amountAtomic);
  const fee = BigInt(paymasterFeeAtomic);
  if (amt > BigInt(maxUsdcAtomic)) {
    throw new Error(`UserOp payment ${formatUsdcAtomic(amt)} USDC exceeds cap ${formatUsdcAtomic(maxUsdcAtomic)} USDC`);
  }
  if (fee > BigInt(maxPaymasterFeeAtomic)) {
    throw new Error(`Paymaster fee ${formatUsdcAtomic(fee)} USDC exceeds cap ${formatUsdcAtomic(maxPaymasterFeeAtomic)} USDC`);
  }

  const nonceKey = computePaymentNonceKey(paymentId, validUntil);
  const nonce = (nonceKey << 64n) | BigInt(nonceSeq);
  const callData = buildPaymentBatchCallData({ payTo, amountAtomic: amt, paymasterFeeAtomic: fee });

  const op = {
    sender,
    nonce,
    callData,
    callGasLimit,
    verificationGasLimit,
    preVerificationGas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    ...(factory ? { factory: factory.address, factoryData: factory.data } : {}),
    ...(fee > 0n ? {
      paymaster: INCENTIV.paymaster,
      paymasterVerificationGasLimit: 300000n,
      paymasterPostOpGasLimit: 50000n,
      paymasterData: '0x'
    } : {}),
    signature: '0x'
  };

  const userOpHash = computeUserOpHash(op);
  return {
    scheme: INCENTIV.schemeUserOp,
    network: INCENTIV.network,
    entryPoint: INCENTIV.entryPoint,
    paymaster: fee > 0n ? INCENTIV.paymaster : null,
    amountAtomic: amt.toString(),
    amountUsdc: formatUsdcAtomic(amt),
    paymasterFeeAtomic: fee.toString(),
    paymasterFeeUsdc: formatUsdcAtomic(fee),
    paymentId,
    validUntil,
    userOpHash,
    userOperation: userOpToWire(op)
  };
}
