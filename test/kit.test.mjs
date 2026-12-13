import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { decodeFunctionData, parseAbi, parseTransaction } from 'viem';
import { INCENTIV, parseUsdcAtomic, formatUsdcAtomic, formatCentWei } from '../src/config.mjs';
import { buildDeadlineMarkerAddress, callWithIncentivEoa } from '../src/eoa-client.mjs';
import { buildPaymentBatchCallData, buildUserOpPlan, computePaymentNonceKey, computeUserOpHash } from '../src/userop-client.mjs';

const PAYTO = '0xFCc1D28Ad797d65CDDb2A7219c5BE6B062653cb3';

test('integer BigInt USDC and CENT formatting avoids floating point errors', () => {
  assert.equal(parseUsdcAtomic('0.002'), 2000n);
  assert.equal(parseUsdcAtomic('0.01'), 10000n);
  assert.equal(parseUsdcAtomic('12.345678'), 12_345_678n);
  assert.equal(formatUsdcAtomic(2000n), '0.002000');
  assert.equal(formatCentWei(50_268_420_000_000_000_000n), '50.268420');
  assert.throws(() => parseUsdcAtomic('-0.01'));
  assert.throws(() => parseUsdcAtomic('0.0000001'));
  assert.throws(() => parseUsdcAtomic('1e-3'));
});

test('EOA dryRun builds exact transfer + x402 deadline marker and enforces cap', async () => {
  const srv = http.createServer((req, res) => {
    res.writeHead(402, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      x402Version: 2,
      accepts: [{
        scheme: 'incentiv-eoa-tx',
        network: 'eip155:24101',
        asset: INCENTIV.usdc,
        amount: '2000',
        payTo: PAYTO,
        maxTimeoutSeconds: 120,
        extra: {}
      }]
    }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/v1/chat/completions`;
  try {
    const dry = await callWithIncentivEoa({ url, body: { messages: [] }, dryRun: true, nowSeconds: () => 1_700_000_000 });
    assert.equal(dry.dryRun, true);
    assert.equal(dry.plan.amountAtomic, '2000');
    assert.equal(dry.plan.tx.accessList[0].address, buildDeadlineMarkerAddress(1_700_000_120));

    await assert.rejects(
      () => callWithIncentivEoa({ url, body: {}, maxUsdcAtomic: 1000n, dryRun: true }),
      /exceeds cap/
    );
  } finally {
    srv.close();
  }
});

test('EOA live flow signs once and delivers 200 with PAYMENT-SIGNATURE', async () => {
  const acct = privateKeyToAccount(generatePrivateKey());
  let calls = 0;
  let capturedHeader = null;
  const srv = http.createServer((req, res) => {
    calls++;
    const sig = req.headers['payment-signature'];
    if (!sig) {
      res.writeHead(402, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        x402Version: 2,
        accepts: [{
          scheme: 'incentiv-eoa-tx',
          network: 'eip155:24101',
          asset: INCENTIV.usdc,
          amount: '2000',
          payTo: PAYTO,
          maxTimeoutSeconds: 120,
          extra: {}
        }]
      }));
    }
    capturedHeader = JSON.parse(Buffer.from(sig, 'base64').toString('utf8'));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, choices: [{ message: { content: 'OK' } }] }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${srv.address().port}`;
  try {
    const mockFetch = (input, init) => {
      if (String(input) === 'https://mock.rpc') {
        const body = JSON.parse(init.body);
        const results = {
          eth_chainId: '0x5e25',
          eth_getTransactionCount: '0x0',
          eth_gasPrice: '0x3b9aca00',
          eth_maxPriorityFeePerGas: '0x3b9aca00'
        };
        return Promise.resolve(new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: results[body.method] }), { status: 200 }));
      }
      return fetch(input, init);
    };
    const out = await callWithIncentivEoa({
      url: `${origin}/v1/chat/completions`,
      body: { messages: [{ role: 'user', content: 'ping' }] },
      rpcUrl: 'https://mock.rpc',
      signer: { address: acct.address, signTransaction: (tx) => acct.signTransaction(tx) },
      fetchImpl: mockFetch
    });
    assert.equal(calls, 2);
    assert.equal(out.paid, true);
    assert.equal(out.status, 200);
    const tx = parseTransaction(capturedHeader.payload.signedTransaction);
    assert.equal(tx.chainId, 24101);
    assert.equal(tx.value ?? 0n, 0n);
  } finally {
    srv.close();
  }
});

test('UserOp plan builds canonical executeBatch with paymaster fee + payTo transfer and valid nonce lane', () => {
  const paymentId = '0x' + 'ab'.repeat(32);
  const validUntil = 1_700_000_120;
  const plan = buildUserOpPlan({
    sender: '0xa25adE464ad001faddfBF38EA3ba668177Beda9b',
    payTo: PAYTO,
    amountAtomic: 2000n,
    paymasterFeeAtomic: 30000n,
    paymentId,
    validUntil
  });
  assert.equal(plan.scheme, 'incentiv-userop');
  assert.equal(plan.entryPoint, INCENTIV.entryPoint);
  assert.equal(BigInt(plan.userOperation.nonce) >> 64n, computePaymentNonceKey(paymentId, validUntil));

  const decoded = decodeFunctionData({
    abi: parseAbi(['function executeBatch(address[] dest, uint256[] value, bytes[] func)']),
    data: plan.userOperation.callData
  });
  assert.equal(decoded.args[0].length, 2);
  const transferAbi = parseAbi(['function transfer(address to, uint256 amount)']);
  const gasCall = decodeFunctionData({ abi: transferAbi, data: decoded.args[2][0] });
  const payCall = decodeFunctionData({ abi: transferAbi, data: decoded.args[2][1] });
  assert.equal(gasCall.args[0].toLowerCase(), INCENTIV.paymaster.toLowerCase());
  assert.equal(gasCall.args[1], 30000n);
  assert.equal(payCall.args[0].toLowerCase(), PAYTO.toLowerCase());
  assert.equal(payCall.args[1], 2000n);

  const callData2 = buildPaymentBatchCallData({ payTo: PAYTO, amountAtomic: 2000n, paymasterFeeAtomic: 30000n });
  assert.equal(callData2, plan.userOperation.callData);
  assert.match(plan.userOpHash, /^0x[0-9a-f]{64}$/);
  assert.equal(
    computeUserOpHash({
      sender: plan.userOperation.sender,
      nonce: BigInt(plan.userOperation.nonce),
      callData: plan.userOperation.callData,
      callGasLimit: BigInt(plan.userOperation.callGasLimit),
      verificationGasLimit: BigInt(plan.userOperation.verificationGasLimit),
      preVerificationGas: BigInt(plan.userOperation.preVerificationGas),
      maxFeePerGas: BigInt(plan.userOperation.maxFeePerGas),
      maxPriorityFeePerGas: BigInt(plan.userOperation.maxPriorityFeePerGas),
      paymaster: plan.userOperation.paymaster,
      paymasterVerificationGasLimit: BigInt(plan.userOperation.paymasterVerificationGasLimit),
      paymasterPostOpGasLimit: BigInt(plan.userOperation.paymasterPostOpGasLimit),
      paymasterData: plan.userOperation.paymasterData,
      signature: '0x'
    }),
    plan.userOpHash
  );

  assert.throws(() => buildUserOpPlan({
    sender: '0xa25adE464ad001faddfBF38EA3ba668177Beda9b',
    payTo: PAYTO,
    amountAtomic: 20000n,
    maxUsdcAtomic: 10000n,
    paymentId,
    validUntil
  }), /exceeds cap/);
});
