#!/usr/bin/env node
/**
 * Stdio MCP server exposing Genesis402 x Incentiv (eip155:24101) Bazaar discovery,
 * non-custodial 402 quoting, ERC-4337 Smart Account status, and capped EOA payments.
 */
import readline from 'node:readline';
import { handleMcpRequest } from '../src/mcp-server.mjs';

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
    return;
  }
  const resp = await handleMcpRequest(req);
  if (resp) {
    process.stdout.write(JSON.stringify(resp) + '\n');
  }
});

console.error('[incentiv-x402-mcp] stdio server ready (eip155:24101)');
