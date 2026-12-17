# Incentiv Discovery (`/.well-known/x402-incentiv`) & Paymaster Verification

## 1. Two Settlement Schemes on `eip155:24101`

| Scheme | Account Type | Gas Asset | Use Case |
|---|---|---|---|
| `incentiv-eoa-tx` | Standard EVM EOA | Native `CENT` (~2.1 `CENT` / tx) | Lightweight EOA wallets signing EIP-1559 USDC `transfer` with `"x402"` deadline access-list marker |
| `incentiv-userop` | Incentiv ERC-4337 v0.7 Smart Account | Bridged `USDC` via Unified Token Paymaster (`0x43000f785EB43BcB4961C5c70276eD00e088972c`) | Agents holding only USDC (no `CENT` needed); canonical `executeBatch` transfers gas fee to paymaster and price to `payTo` |

### Server-Side Security Invariants on Genesis402
1. Recomputes EntryPoint v0.7 `userOpHash` locally (never trusts payer-supplied hashes).
2. Verifies `nonce >> 64n === keccak256(paymentId, validUntil) >> 64n` so the signed nonce authenticates the deadline.
3. Canonically decodes `executeBatch(address[], uint256[], bytes[])`, rejecting trailing bytes, array length mismatches, or extra calls.
4. Delivers only after on-chain confirmation shows `UserOperationEvent(..., success=true)` with an exact matching USDC `Transfer` inside that operation's log span.

---

## 2. Origin Verification (`/.well-known/x402-incentiv`)

For a resource server to appear in Incentiv's discovery index (`https://x402.incentiv.io/discovery/resources` and `/discovery/search`):
- `https://<host>/.well-known/x402-incentiv` must return **HTTP `200` `application/json`** directly on port `443` with **no redirects** and **no HTML challenge pages**:
  ```json
  {
    "network": "eip155:24101",
    "payTo": [
      "0x8F6DB4e660c37A60dbeDED5D7Bf1716B9468f4b9"
    ]
  }
  ```
- Paid routes declare `bazaar` schemas and `"incentiv-listing": {}` signed by the `payTo` key (or smart-account ERC-1271 signer).
