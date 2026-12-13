import { privateKeyToAccount } from 'viem/accounts';
import {
  ADDR_RE,
  INCENTIV,
  formatCentWei,
  formatUsdcAtomic,
  parseAtomicString,
  parseUsdcAtomic,
  sameAddress
} from './config.mjs';
import { callWithIncentivEoa, parseChallengeResponse, rpcCall } from './eoa-client.mjs';
import { getSmartAccountAddress } from './userop-client.mjs';

const OUR_HOSTS = new Set([
  'twin.unykorn.org',
  'incentiv.genesis402.com',
  'incentiv.digitalgiant.xyz'
]);
const MCP_MAX_USDC_CEILING_ATOMIC = 100_000n; // 0.100000 USDC per tool call
const DEFAULT_MAX_USDC_STR = '0.01';

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'incentiv_list_endpoints',
    description: 'List live Incentiv Mainnet (eip155:24101) endpoints indexed on the Incentiv x402 Bazaar across twin.unykorn.org, incentiv.genesis402.com, and incentiv.digitalgiant.xyz.',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', description: 'Optional host filter (e.g. incentiv.genesis402.com, incentiv.digitalgiant.xyz, twin.unykorn.org)' },
        scheme: { type: 'string', enum: ['incentiv-eoa-tx', 'incentiv-userop'], description: 'Optional payment scheme filter' },
        query: { type: 'string', description: 'Optional keyword substring filter against URL or description' },
        limit: { type: 'integer', minimum: 1, maximum: 103, description: 'Maximum items to return (default 25)' }
      }
    }
  },
  {
    name: 'incentiv_quote_endpoint',
    description: 'Dry-run x402 quote against an Incentiv Mainnet endpoint URL without signing or spending funds. Returns exact integer atomic and decimal USDC price, payTo, and supported schemes.',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Target https:// endpoint URL' },
        method: { type: 'string', enum: ['GET', 'POST'], description: 'HTTP method (default POST)' },
        body: { type: 'object', description: 'Optional JSON request body for POST probes' }
      }
    }
  },
  {
    name: 'incentiv_smart_account_status',
    description: 'Derive the deterministic Incentiv ERC-4337 Smart Account for an owner EOA and check live USDC, CENT, and deployment status on Incentiv Mainnet (chain 24101).',
    inputSchema: {
      type: 'object',
      required: ['owner'],
      properties: {
        owner: { type: 'string', description: '0x-prefixed 20-byte owner EOA address' }
      }
    }
  },
  {
    name: 'incentiv_call_endpoint',
    description: 'Execute a paid Incentiv Mainnet (incentiv-eoa-tx) x402 API call using local INCENTIV_PRIVATE_KEY from env, enforcing a hard 0.10 USDC cap ceiling.',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Target https:// Incentiv x402 URL' },
        method: { type: 'string', enum: ['GET', 'POST'], description: 'HTTP method (default POST)' },
        body: { type: 'object', description: 'Optional JSON body' },
        maxUsdc: { type: 'string', description: 'Decimal USDC spend cap (<= 0.10, default 0.01)' }
      }
    }
  }
]);

function assertHttpsUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || ''));
  } catch {
    throw new Error('Invalid URL');
  }
  if (u.protocol !== 'https:' && u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') {
    throw new Error('URL must use https://');
  }
  return u;
}

function encodeBalanceOf(addr) {
  return '0x70a08231' + String(addr).slice(2).toLowerCase().padStart(64, '0');
}

export async function listBazaarEndpoints(args = {}, deps = {}) {
  const fetchImpl = deps.fetchImpl || fetch;
  const facilitator = (deps.facilitatorUrl || INCENTIV.facilitatorUrl).replace(/\/+$/, '');
  const limit = Math.min(Math.max(1, Number(args.limit) || 25), 103);
  const hostFilter = args.host ? String(args.host).trim().toLowerCase() : '';
  const schemeFilter = args.scheme ? String(args.scheme).trim() : '';
  const qFilter = args.query ? String(args.query).trim().toLowerCase() : '';

  const all = [];
  for (let offset = 0; offset < 500; offset += 100) {
    const r = await fetchImpl(`${facilitator}/discovery/resources?limit=100&offset=${offset}`, {
      headers: { 'user-agent': 'incentiv-x402-mcp/1.0' },
      signal: AbortSignal.timeout(15000)
    });
    if (!r.ok) throw new Error(`Facilitator returned HTTP ${r.status}`);
    const j = await r.json();
    if (!Array.isArray(j.items) || j.items.length === 0) break;
    all.push(...j.items);
    if (j.items.length < 100) break;
  }

  const matched = [];
  for (const it of all) {
    let host = '';
    try { host = new URL(it.resource).host.toLowerCase(); } catch { continue; }
    if (!OUR_HOSTS.has(host)) continue;
    if (hostFilter && host !== hostFilter) continue;
    const accepts = Array.isArray(it.accepts) ? it.accepts : [];
    const schemes = accepts.map((a) => a.scheme).filter(Boolean);
    if (schemeFilter && !schemes.includes(schemeFilter)) continue;
    const desc = String(it.description || '');
    if (qFilter && !`${it.resource} ${desc}`.toLowerCase().includes(qFilter)) continue;
    const firstOffer = accepts.find((a) => a.network === INCENTIV.network) || accepts[0] || null;
    matched.push({
      url: it.resource,
      host,
      schemes,
      amountAtomic: firstOffer?.amount || null,
      amountUsdc: firstOffer?.amount && /^[1-9][0-9]*$/.test(String(firstOffer.amount))
        ? formatUsdcAtomic(parseAtomicString(firstOffer.amount, 'offer.amount'))
        : null,
      payTo: firstOffer?.payTo || null,
      description: desc.slice(0, 160)
    });
  }

  return {
    network: INCENTIV.network,
    total_matched: matched.length,
    endpoints: matched.slice(0, limit)
  };
}

export async function quoteEndpoint(args = {}, deps = {}) {
  const fetchImpl = deps.fetchImpl || fetch;
  const u = assertHttpsUrl(args.url);
  const method = String(args.method || 'POST').toUpperCase();
  const payloadBody = method === 'GET' || method === 'HEAD' ? undefined : JSON.stringify(args.body || {});
  const res = await fetchImpl(u.toString(), {
    method,
    headers: payloadBody !== undefined
      ? { 'content-type': 'application/json', 'user-agent': 'incentiv-x402-mcp/1.0' }
      : { 'user-agent': 'incentiv-x402-mcp/1.0' },
    body: payloadBody,
    signal: AbortSignal.timeout(20000)
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (res.status !== 402) {
    return { payable: false, http_status: res.status, url: u.toString(), body: json ?? text.slice(0, 300) };
  }
  const ch = parseChallengeResponse(res, json);
  const accepts = (Array.isArray(ch?.accepts) ? ch.accepts : []).filter((a) => a && a.network === INCENTIV.network);
  if (accepts.length === 0) {
    return { payable: false, http_status: 402, url: u.toString(), reason: `No ${INCENTIV.network} offer in accepts[]` };
  }
  return {
    payable: true,
    http_status: 402,
    url: ch.resource?.url || u.toString(),
    network: INCENTIV.network,
    description: ch.resource?.description || null,
    offers: accepts.map((a) => {
      const atomic = parseAtomicString(a.amount, 'offer.amount');
      const usdcMatch = sameAddress(a.asset, INCENTIV.usdc);
      return {
        scheme: a.scheme,
        asset: a.asset,
        usdcVerified: usdcMatch,
        payTo: a.payTo,
        amountAtomic: atomic.toString(),
        amountUsdc: usdcMatch ? formatUsdcAtomic(atomic) : null,
        maxTimeoutSeconds: Number(a.maxTimeoutSeconds || INCENTIV.defaultTimeoutSeconds)
      };
    })
  };
}

export async function getSmartAccountStatus(args = {}, deps = {}) {
  const owner = String(args.owner || '').trim();
  if (!ADDR_RE.test(owner)) throw new Error(`Invalid owner address: "${owner}"`);
  const rpcUrl = deps.rpcUrl || INCENTIV.rpcUrl;
  const fetchImpl = deps.fetchImpl || fetch;
  const smartAccount = await getSmartAccountAddress(owner, rpcUrl, fetchImpl);

  const [ownerCentHex, ownerUsdcHex, saCentHex, saUsdcHex, saCode] = await Promise.all([
    rpcCall(rpcUrl, 'eth_getBalance', [owner, 'latest'], fetchImpl),
    rpcCall(rpcUrl, 'eth_call', [{ to: INCENTIV.usdc, data: encodeBalanceOf(owner) }, 'latest'], fetchImpl),
    rpcCall(rpcUrl, 'eth_getBalance', [smartAccount, 'latest'], fetchImpl),
    rpcCall(rpcUrl, 'eth_call', [{ to: INCENTIV.usdc, data: encodeBalanceOf(smartAccount) }, 'latest'], fetchImpl),
    rpcCall(rpcUrl, 'eth_getCode', [smartAccount, 'latest'], fetchImpl)
  ]);

  return {
    network: INCENTIV.network,
    chainId: INCENTIV.chainId,
    usdcContract: INCENTIV.usdc,
    owner: {
      address: owner,
      usdc: formatUsdcAtomic(BigInt(ownerUsdcHex || '0x0')),
      cent: formatCentWei(BigInt(ownerCentHex || '0x0'))
    },
    smartAccount: {
      address: smartAccount,
      deployed: Boolean(saCode && saCode !== '0x'),
      usdc: formatUsdcAtomic(BigInt(saUsdcHex || '0x0')),
      cent: formatCentWei(BigInt(saCentHex || '0x0'))
    }
  };
}

export async function callPaidEndpoint(args = {}, deps = {}) {
  const u = assertHttpsUrl(args.url);
  const env = deps.env || process.env;
  const privKey = String(env.INCENTIV_PRIVATE_KEY || '').trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(privKey)) {
    throw new Error('INCENTIV_PRIVATE_KEY env var is not configured with a 0x-prefixed 32-byte key (strictly non-custodial: keys stay local).');
  }
  const maxAtomic = parseUsdcAtomic(args.maxUsdc ?? DEFAULT_MAX_USDC_STR);
  if (maxAtomic <= 0n || maxAtomic > MCP_MAX_USDC_CEILING_ATOMIC) {
    throw new Error(`maxUsdc must be > 0 and <= ${formatUsdcAtomic(MCP_MAX_USDC_CEILING_ATOMIC)} USDC`);
  }
  const acct = privateKeyToAccount(privKey);
  const signer = { address: acct.address, signTransaction: (tx) => acct.signTransaction(tx) };
  return callWithIncentivEoa({
    url: u.toString(),
    method: String(args.method || 'POST').toUpperCase(),
    body: args.body ?? {},
    maxUsdcAtomic: maxAtomic,
    rpcUrl: deps.rpcUrl || INCENTIV.rpcUrl,
    signer,
    dryRun: false,
    fetchImpl: deps.fetchImpl || fetch
  });
}

export async function handleMcpRequest(msg, deps = {}) {
  if (!msg || typeof msg !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const { id, method, params } = msg;
  if (id === undefined || id === null) {
    // JSON-RPC notifications (e.g. notifications/initialized) must not receive a response.
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'incentiv-x402-mcp', version: '1.0.0' }
      }
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOL_DEFINITIONS } };
  }
  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const handlers = {
      incentiv_list_endpoints: listBazaarEndpoints,
      incentiv_quote_endpoint: quoteEndpoint,
      incentiv_smart_account_status: getSmartAccountStatus,
      incentiv_call_endpoint: callPaidEndpoint
    };
    const fn = handlers[toolName];
    if (!fn) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${toolName}` } };
    }
    try {
      const result = await fn(args, deps);
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], isError: false }
      };
    } catch (e) {
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify({ error: e?.message || String(e) }) }], isError: true }
      };
    }
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}
