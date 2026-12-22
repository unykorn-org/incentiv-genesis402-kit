# Incentiv × Genesis402 Partner Kit (`eip155:24101`)

**Non-custodial SDK, CLI demos, and catalog reference for calling Genesis402 inference and x402 APIs from Incentiv Mainnet (`eip155:24101`).**

---

## Network & Contract Reference

| Parameter | Value |
|---|---|
| **Network** | Incentiv Mainnet · Chain ID `24101` · CAIP-2 `eip155:24101` |
| **RPC** | `https://rpc.incentiv.io` |
| **Bundler (ERC-4337 v0.7)** | `https://bundler.incentiv.io` |
| **x402 Facilitator** | `https://x402.incentiv.io` |
| **Bridged USDC (6 decimals)** | `0x16e43840d8D79896A389a3De85aB0B0210C05685` |
| **EntryPoint v0.7** | `0x3eC61c5633BBD7Afa9144C6610930489736a72d4` |
| **Incentiv Account Factory** | `0xfED842F3C1d054361A840AE863C0b72db5CB2a32` |
| **Unified Token Paymaster** | `0x43000f785EB43BcB4961C5c70276eD00e088972c` |
| **Official Bridge** | [https://bridge.incentiv.io](https://bridge.incentiv.io) |
| **Genesis402 Rail** | [https://twin.unykorn.org](https://twin.unykorn.org) (372 of 377 routes offer Incentiv payment, read 22 December 2026) |
| **Genesis402 `payTo`** | `0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9` |

---

## Live Mainnet Deployment & Bazaar Verification

100 endpoints on two Incentiv-native hosts, plus routes on `twin.unykorn.org`, take payment on Incentiv Mainnet (`eip155:24101`). 100 of our listings are in the Incentiv x402 Bazaar as read on 22 December 2026 ([`https://x402.incentiv.io/discovery/resources`](https://x402.incentiv.io/discovery/resources)):

| Host | Endpoints | `payTo` Address | Discovery & Identity Endpoints |
|---|---|---|---|
| [`https://twin.unykorn.org`](https://twin.unykorn.org) | 372 routes offer Incentiv payment; `1` listed | `0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9` | `/.well-known/x402-incentiv` |
| [`https://incentiv.genesis402.com`](https://incentiv.genesis402.com) | 50 Incentiv-native endpoints; `49` listed | `0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9` | `/.well-known/x402-incentiv`, `/.well-known/agent-card.json`, `/.well-known/agent-registration.json` (ERC-8004 `#95721`) |
| [`https://incentiv.digitalgiant.xyz`](https://incentiv.digitalgiant.xyz) | 50 Incentiv-native endpoints; `50` listed | `0x96c3153f5fAeAD667059d1cDf162a7fE1dcAA226` | `/.well-known/x402-incentiv`, `/.well-known/agent-card.json`, `/.well-known/agent-registration.json` (ERC-8004 `#95721`) |

### Verified On-Chain Mainnet Proofs

- **Live LLM Inference (`incentiv-eoa-tx`, `POST https://twin.unykorn.org/v1/chat/completions`, `0.002000 USDC`):** [`0x171c7599e1957acfc0c399e8c1f07f5b3df11c9692bed3cb8a46aaaf2199754c`](https://explorer.incentiv.io/tx/0x171c7599e1957acfc0c399e8c1f07f5b3df11c9692bed3cb8a46aaaf2199754c)
- **Live Smart Account Gasless USDC-Paymaster Settlement (`incentiv-userop`, `POST https://incentiv.genesis402.com/incentiv/aa/derive-smart-account`, `gas_fee_usdc: 0.026000`):**
  - `userOpHash`: `0xdc506072b87ddc4bcb50fcca8d9776bba8e98854eee2b1ffbbc717a60beef4bb`
  - On-chain tx: [`0x0ce403cbb112c3fac353039ca7dfa44d3328539732893651ad435f808a561395`](https://explorer.incentiv.io/tx/0x0ce403cbb112c3fac353039ca7dfa44d3328539732893651ad435f808a561395)
- **Verified Partner Test & Settlement Wallets:**
  - Buyer EOA: `0x7d9a65d06dcc435a52D5880C6310Bd6E96c156DB`
  - Buyer Smart Account (ERC-4337): `0xa25adE464ad001faddfBF38EA3ba668177Beda9b`

---

## Quickstart

```bash
npm install
npm test
npm run check
```

### 1. Dry-Run Live Inference (`0.002 USDC`, no signing)

```bash
# OpenAI-compatible chat completions ($0.002 USDC)
npm run demo:chat -- --dry-run

# Direct prompt inference ($0.003 USDC)
npm run demo:llm -- --dry-run

# Preview ERC-4337 Smart Account UserOperation (gas in USDC via Unified Token Paymaster)
npm run demo:userop-dryrun
```

### 2. Live Paid Inference (`incentiv-eoa-tx`)

Requires USDC and a small amount of native `CENT` (~2.1 `CENT` per payment) on Incentiv (`24101`):

```bash
INCENTIV_PRIVATE_KEY=0x... node examples/inference-chat.mjs --prompt "Explain x402 in one sentence." --max-usdc 0.01
```

Or pass `--owner 0xYourAddress` with `--scheme userop --dry-run` to inspect deterministic smart-account derivation and paymaster calldata without any private key.

---

## One-Command MCP Server (`incentiv-x402-mcp`)

Any MCP-compatible agent client (Claude Desktop, Cursor, Antigravity, OpenClaw) can discover, quote, inspect ERC-4337 Smart Accounts, and pay for Incentiv x402 endpoints with a `0.10 USDC` hard per-call cap:

```json
{
  "mcpServers": {
    "incentiv-x402": {
      "command": "npx",
      "args": ["--yes", "github:unykorn-org/incentiv-genesis402-kit"],
      "env": {
        "INCENTIV_PRIVATE_KEY": "0x..."
      }
    }
  }
}
```

Tools exposed:
- `incentiv_list_endpoints`: Filter the live Incentiv x402 Bazaar (`twin.unykorn.org`, `incentiv.genesis402.com`, `incentiv.digitalgiant.xyz`) by host, scheme, or keyword.
- `incentiv_quote_endpoint`: Read-only `402` quote with exact integer atomic and decimal USDC pricing.
- `incentiv_smart_account_status`: Deterministic ERC-4337 Smart Account derivation plus live `USDC`, `CENT`, and deployment checks.
- `incentiv_call_endpoint`: Non-custodial `incentiv-eoa-tx` call capped at `<= 0.10 USDC` (`INCENTIV_PRIVATE_KEY` optional; leave unset for read-only discovery and quoting).

---

## Post-Quantum (`ML-DSA-87 + Ed25519`) & `payTo` Guardrails

- **Client-side non-payTo Vault deny-list (`assertAllowedPayTo`):** Both `incentiv-eoa-tx` and `incentiv-userop` builders enforce `VAULT_NON_PAYTO_DENYLIST` (`0xfcc1d28ad797d65cddb2a7219c5be6b062653cb3`, Vault/ERC-8004 owner wallet isolated from merchant payTo settlement) and fail closed before building calldata or signing if any 402 quote targets a barred recipient.
- **Post-quantum dual-sign verification (`npm run demo:pq-check`):** `src/pq-receipt.mjs` fetches and validates the live `sha512-mldsa87-ed25519` public keysets across all 4 origins (`32`-byte Ed25519 + `2592`-byte FIPS 204 ML-DSA-87), cryptographically recomputes `SHA-512("UNYKORN-V2/KEYFP\0" || edPk || mlPk)`, and exports `verifyPqReceipt` for full ADR-0014 `ML-DSA-87 + Ed25519` attestation verification.

```bash
npm run demo:pq-check
```

---

## Package Structure

| Path | Purpose |
|---|---|
| `src/config.mjs` | Incentiv Mainnet constants and integer-only `BigInt` USDC/CENT arithmetic (`parseUsdcAtomic`, `formatUsdcAtomic`) |
| `src/eoa-client.mjs` | Non-custodial `incentiv-eoa-tx` x402 v2 buyer (EIP-1559 USDC `transfer` + `"x402"` deadline access-list marker) |
| `src/userop-client.mjs` | Non-custodial `incentiv-userop` ERC-4337 v0.7 smart-account builder (deterministic factory lookup, deadline nonce lane, canonical `executeBatch`, paymaster USDC transfer) |
| `examples/check-lane.mjs` | Read-only live verification of facilitator, RPC, USDC contract, rail `/health`, `/.well-known/x402-incentiv`, and wallet balances |
| `examples/inference-chat.mjs` | `POST /v1/chat/completions` (`0.002 USDC`) demo |
| `examples/inference-llm.mjs` | `POST /llm` (`0.003 USDC`) demo |
| `catalog/incentiv-routes.json` | Catalog manifest of Genesis402 endpoints offering `eip155:24101` |
| `docs/DISCOVERY-AND-PAYMASTER.md` | Bazaar discovery (`/.well-known/x402-incentiv`) and paymaster verification details |
| `test/kit.test.mjs` | Unit and loopback HTTP 402 → 200 tests |

---

<sub>Strictly non-custodial client tooling. Signers are injected locally and keys never leave the caller's process.</sub>
