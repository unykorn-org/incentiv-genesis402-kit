import test from 'node:test';
import assert from 'node:assert/strict';
import { handleMcpRequest } from '../src/mcp-server.mjs';

test('MCP initialize, notification, and tools/list adhere to protocol', async () => {
  const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.id, 1);
  assert.equal(init.result.serverInfo.name, 'incentiv-x402-mcp');

  const notif = await handleMcpRequest({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif, null);

  const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    ['incentiv_list_endpoints', 'incentiv_quote_endpoint', 'incentiv_smart_account_status', 'incentiv_call_endpoint']
  );
});

test('incentiv_quote_endpoint parses 402 header and returns exact integer BigInt USDC amounts', async () => {
  const challenge = {
    x402Version: 2,
    resource: { url: 'https://incentiv.genesis402.com/incentiv/aa/derive-smart-account', description: 'Derive AA' },
    accepts: [
      {
        scheme: 'incentiv-eoa-tx',
        network: 'eip155:24101',
        amount: '1000',
        asset: '0x16e43840d8D79896A389a3De85aB0B0210C05685',
        payTo: '0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9',
        maxTimeoutSeconds: 120
      }
    ]
  };
  const fetchImpl = async () => new Response(JSON.stringify(challenge), {
    status: 402,
    headers: { 'payment-required': Buffer.from(JSON.stringify(challenge)).toString('base64') }
  });
  const resp = await handleMcpRequest(
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'incentiv_quote_endpoint', arguments: { url: 'https://incentiv.genesis402.com/incentiv/aa/derive-smart-account' } }
    },
    { fetchImpl }
  );
  assert.equal(resp.result.isError, false);
  const parsed = JSON.parse(resp.result.content[0].text);
  assert.equal(parsed.payable, true);
  assert.equal(parsed.offers[0].amountAtomic, '1000');
  assert.equal(parsed.offers[0].amountUsdc, '0.001000');
  assert.equal(parsed.offers[0].usdcVerified, true);
});

test('incentiv_call_endpoint refuses missing INCENTIV_PRIVATE_KEY and excessive maxUsdc caps', async () => {
  const noKey = await handleMcpRequest(
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'incentiv_call_endpoint', arguments: { url: 'https://twin.unykorn.org/v1/chat/completions' } }
    },
    { env: {} }
  );
  assert.equal(noKey.result.isError, true);
  assert.match(noKey.result.content[0].text, /INCENTIV_PRIVATE_KEY/);

  const overCap = await handleMcpRequest(
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'incentiv_call_endpoint',
        arguments: { url: 'https://twin.unykorn.org/v1/chat/completions', maxUsdc: '0.50' }
      }
    },
    { env: { INCENTIV_PRIVATE_KEY: '0x' + '11'.repeat(32) } }
  );
  assert.equal(overCap.result.isError, true);
  assert.match(overCap.result.content[0].text, /0\.100000 USDC/);
});
