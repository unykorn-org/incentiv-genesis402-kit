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
| **Genesis402 Rail** | [https://twin.unykorn.org](https://twin.unykorn.org) (375 of 380 routes configured for Incentiv) |
| **Genesis402 `payTo`** | `0xFCc1D28Ad797d65CDDb2A7219c5BE6B062653cb3` |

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
