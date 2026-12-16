# BellGuard

BellGuard is a post-quantum Soroban smart account and delegated AI agent wallet built on Stellar Protocol 30 ("Bell"). A cold FIPS 204 ML-DSA-65 root key owns the account with zero classical admin paths, while hot delegated Ed25519 agent keys execute `@stellar/mpp` machine payments inside strict 6-rule spending policies enforced on-chain by `__check_auth`.

- **Live Web App (Vercel):** `TBD (deploy with the Vercel steps below before DoraHacks submission)`
- **Demo Walkthrough Video (2 to 3 min):** `TBD (insert recorded walkthrough link before DoraHacks submission)`
- **Network:** Stellar Protocol 30 Testnet (`https://soroban-testnet.stellar.org`)

## Architecture

```
+-------------------------------------------------------------------+
| Cold Quantum Core (Owner, In-Browser Testnet Keystore)            |
| FIPS 204 ML-DSA-65 (1,952B pk, 3,309B sig)                        |
| Context: "bellguard:v1:ml-dsa-65"                                 |
| On-chain storage: 32-byte sha256(ml_dsa_pk) (98.4% smaller)       |
+---------------------------------+---------------------------------+
                                  |
             ML-DSA-65 admin auth | add_agent / revoke_agent /
                                  | freeze / unfreeze / rotate_master
                                  v
+-------------------------------------------------------------------+
| BellGuardAccount (Soroban CustomAccountInterface / __check_auth)  |
| - Master path: sha256(pk) match + Protocol 30 ml_dsa_65_verify    |
| - Agent path: ed25519_verify + 6-rule on-chain policy engine      |
| - Zero classical admin: agents can only invoke SEP-41 transfer    |
| - Machine-readable introspection: get_pq_status()                 |
+---------------------------------+---------------------------------+
                                  |
         Bounded Ed25519 delegate | transfer(from=account, to, amt)
                                  v
+-------------------------------------------------------------------+
| Hot Agent Edge (@bellguard/sdk + @stellar/mpp HTTP 402 Charge)    |
| - Agent requests /api/mpp/market-brief -> receives 402 Challenge  |
| - Signs C-account Soroban auth entry with delegated Ed25519 key   |
| - Settles 0.50 bUSD on Testnet -> unlocks API response            |
+-------------------------------------------------------------------+
```

## Security Properties

- **Cold ML-DSA-65 Core:** `BellGuardAccount` stores only a 32-byte `sha256(ml_dsa_pk)` commitment on-chain. Admin actions supply the 1,952-byte public key and 3,309-byte FIPS 204 signature in the authorization entry, verified natively by Protocol 30 `env.crypto().ml_dsa_65_verify` with domain separation context `b"bellguard:v1:ml-dsa-65"`.
- **Zero Classical Admin:** Delegated Ed25519 keys are blocked inside `__check_auth` from calling `add_agent`, `revoke_agent`, `freeze`, `unfreeze`, `rotate_master`, `approve`, or contract creation host functions. Every attempt returns `Error(Contract, #8)` (`MethodNotAllowed`).
- **6-Rule On-Chain Agent Policy:** Every delegated Ed25519 key enforces per-transaction cap (`max_per_tx`), rolling time-window cap (`window_limit` / `window_secs`), token contract allowlist (`allowed_tokens`), optional recipient allowlist (`allowed_recipients`), expiry timestamp (`expires_at`), and global freeze or permanent per-agent revocation. Multi-transfer transactions are summed with checked arithmetic across all `auth_contexts`.
- **Post-Quantum Introspection:** `get_pq_status()` reports `scheme = "ML_DSA_65"`, `master_pk_hash`, `classical_admin = false`, `frozen`, `active_agent_count`, and `max_classical_exposure`.

## Deployed Protocol 30 Testnet Contracts

All contracts are deployed live on Stellar Protocol 30 Testnet (see [`deployments/testnet.json`](deployments/testnet.json)):

| Contract / Artifact | Address / Hash | Explorer |
| --- | --- | --- |
| `bellguard-factory` | `CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N) |
| `bellguard-usd` (`bUSD`, 7 decimals) | `CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF) |
| `bellguard-account` WASM hash | `88fc54486ccad24d1a11416857b5afeacdd9d3b64bda6ede9a01d5a639e0a250` | Installed on Testnet |
| Verified `bellguard-account` (`pnpm verify:testnet`) | `CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ) |
| Smoke `bellguard-account` (`freeze` / `unfreeze`) | `CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7) |

## Verified Live Testnet Proof (`pnpm verify:testnet`)

The table below comes directly from running `pnpm verify:testnet` against live Stellar Protocol 30 Testnet using an isolated factory-deployed account (`CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ`, master `sha256(ml_dsa_pk)` = `17dd0fd5af1666765cb8cb4842d248389de590495501e95e60e585cb723105e2`):

| Step / Scenario | Expected Outcome | Observed Result | On-Chain Proof |
| --- | --- | --- | --- |
| Deploy Account (`bellguard-factory`) | Atomic deploy with 32-byte ML-DSA-65 hash commitment | `PASS` | [`3e57c45736c6...`](https://stellar.expert/explorer/testnet/tx/3e57c45736c6b87758e1835a91aee7eb1cd151735ecf6d131f5e22cb406f789d) |
| Mint `100 bUSD` (`bellguard-usd`) | Account funded with `100.0000000 bUSD` | `PASS` | [`6f9d7f4bd3cb...`](https://stellar.expert/explorer/testnet/tx/6f9d7f4bd3cb6e39fcb1a84538ac65a2a7558bb2051f4a57a11e9eab20110c1d) |
| ML-DSA-65 `add_agent` | Protocol 30 `ml_dsa_65_verify` registers policy (`5 bUSD/tx`, `10 bUSD/24h`) | `PASS` (`active_agent_count=1`) | [`18341261c91a...`](https://stellar.expert/explorer/testnet/tx/18341261c91a1adc867197fd51cb3bd207d467aaf09876b9f791fd9e5b0417b7) |
| **Scenario 1:** Legit `0.50 bUSD` transfer | Allowlisted merchant receives `0.50 bUSD` | `PASS` (`merchant=0.5000000 bUSD`) | [`b753f1ed1efa...`](https://stellar.expert/explorer/testnet/tx/b753f1ed1efa4e7ece798dffce98d2f148ab60e5dcb061aa76a9667b07e26ecb) |
| **Scenario 2:** Overspend `50 bUSD` (`> 5 bUSD` cap) | Rejected on-chain by `__check_auth` | `PASS` (`Error(Contract, #11)` `PerTxLimitExceeded`) | Enforced on Testnet RPC |
| **Scenario 3a:** Unauthorized recipient transfer | Rejected on-chain by `__check_auth` | `PASS` (`Error(Contract, #10)` `RecipientNotAllowed`) | Enforced on Testnet RPC |
| **Scenario 3b:** Agent calls `add_agent` | Rejected on-chain by `__check_auth` | `PASS` (`Error(Contract, #8)` `MethodNotAllowed`) | Enforced on Testnet RPC |
| **Scenario 4a:** ML-DSA-65 `revoke_agent` | Post-quantum kill switch revokes Ed25519 key | `PASS` (`active_agent_count=0`) | [`f4b52365c9d8...`](https://stellar.expert/explorer/testnet/tx/f4b52365c9d8f041ca46c67da15110dca0a80962831dddba28a8ebe509fbbf1b) |
| **Scenario 4b:** Replay `0.50 bUSD` after revoke | Rejected on-chain by `__check_auth` | `PASS` (`Error(Contract, #6)` `AgentRevoked`) | Enforced on Testnet RPC |
| `get_pq_status()` introspection | `ML_DSA_65`, `classical_admin=false`, `frozen=false`, `active_agent_count=0` | `PASS` | [Contract State](https://stellar.expert/explorer/testnet/contract/CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ) |

Additional live Protocol 30 ML-DSA-65 resource measurements on `CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7` (from `scripts/smoke-mldsa-testnet.mjs`):

- ML-DSA-65 `freeze` TX: [`195bcfc30ac2...`](https://stellar.expert/explorer/testnet/tx/195bcfc30ac29a628d55c4adaf4ae779dad2c85e82dce94cd0876c6835c4b737) (4,092,383 CPU instructions, 24,070 stroops resource fee, 5,748-byte envelope)
- ML-DSA-65 `unfreeze` TX: [`1eec706f7a82...`](https://stellar.expert/explorer/testnet/tx/1eec706f7a82eb2707c8094a65a6959d7aae22c5b61519e7748ba61796d8228a) (4,092,153 CPU instructions, 24,070 stroops resource fee, 5,748-byte envelope)

## One-Command Local Quickstart

Requirements: Node `>= 22` and `pnpm >= 9` (Rust with `wasm32v1-none` and `stellar-cli >= 30.0.0` are only required if compiling or testing Soroban contracts).

### Run the Web Workbench (No Wallet Extension or API Key Needed)

```bash
pnpm install && pnpm dev
```

Open `http://localhost:3000`. In under 60 seconds, click **Launch Quantum Vault** to generate an ML-DSA-65 keypair in the browser, auto-fund a Testnet relayer via Friendbot, deploy an isolated BellGuard smart account, mint `100 bUSD`, authorize an Ed25519 agent preset, and execute all 4 live Testnet attack scenarios (including live `@stellar/mpp` HTTP 402 payment settlement on `/api/mpp/market-brief`).

### Reproduce the Live Testnet Proof from CLI

```bash
pnpm verify:testnet
```

This command generates fresh ML-DSA-65 and Ed25519 keys in memory, funds an ephemeral Friendbot fee-payer, deploys an isolated account through the live factory, runs all 4 scenarios plus `get_pq_status()`, asserts exact Soroban contract error codes (`#11`, `#10`, `#8`, `#6`), and prints clickable Stellar Expert links.

### Run All Tests and Checks

```bash
stellar contract build --package bellguard-account
cargo test --workspace
pnpm typecheck
pnpm test
pnpm --filter web build
```

## Deploying `apps/web` to Vercel

The Next.js app lives in `apps/web` and transpiles the local workspace package `@bellguard/sdk`.

1. Configure these environment variables in your Vercel project (matching [`.env.example`](.env.example)):

| Variable | Required | Value / Notes |
| --- | --- | --- |
| `NEXT_PUBLIC_STELLAR_RPC_URL` | Yes | `https://soroban-testnet.stellar.org` |
| `NEXT_PUBLIC_STELLAR_NETWORK_PASSPHRASE` | Yes | `Test SDF Network ; September 2015` |
| `NEXT_PUBLIC_FACTORY_CONTRACT_ID` | Yes | `CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N` |
| `NEXT_PUBLIC_BUSD_CONTRACT_ID` | Yes | `CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF` |
| `MERCHANT_ADDRESS` | Recommended | Public Stellar `G...` address receiving `@stellar/mpp` payments (defaults to a deterministic Testnet address if unset) |
| `RELAYER_SECRET_KEY` | Optional | Pre-funded Testnet `S...` fee-payer secret; if left blank, `/api/relayer` provisions and Friendbot-funds an ephemeral Testnet account |

2. Set Vercel **Root Directory** to `apps/web` (with **Include files outside the root directory in the Build Step** enabled so `packages/sdk` resolves cleanly), then deploy:

```bash
vercel --prod
```

## Repository Structure

- `contracts/bellguard-account`: Protocol 30 Soroban `CustomAccountInterface` (`__check_auth`) with native `ml_dsa_65_verify`, 32-byte key hash commitment, 6-rule agent policy enforcement, and `get_pq_status()`.
- `contracts/bellguard-factory`: Atomic factory deploying isolated `BellGuardAccount` instances from the installed WASM hash.
- `contracts/bellguard-usd`: 7-decimal SEP-41 Testnet token (`bUSD`) with a rate-capped (`<= 1,000 bUSD/call`) open faucet.
- `packages/sdk` (`@bellguard/sdk`): Shared TypeScript library for FIPS 204 ML-DSA-65 signing (`@noble/post-quantum`), AES-GCM keystore encryption, Soroban C-account auth builders, diagnostic-event error decoding (`decodeSimulationError`), and `@stellar/mpp` HTTP 402 client (`fetchWithMppBellGuard`).
- `apps/web`: Next.js 15 workbench with zero-key 60-second onboarding, Policy Presets, 4-scenario live Attack Bench, `/api/mpp/market-brief` 402 paid API, `/api/relayer` Testnet fee-payer, `/api/agent/run`, and optional BYOK Gemini/OpenAI prompt-injection drawer.
- `scripts/verify-testnet.ts`: One-command live Testnet verifier (`pnpm verify:testnet`).
- `deployments/testnet.json`: Deployed Protocol 30 Testnet contract IDs, WASM hash, and live ML-DSA-65 smoke telemetry.

## Honest Status and Limitations

- **Testnet-Only Browser Keystore:** Client-side ML-DSA-65 key generation and AES-GCM encrypted JSON backup/import are built for zero-friction Testnet demos. Do not treat browser storage as mainnet cold storage.
- **Optional BYOK LLM Mode:** The Gemini/OpenAI prompt-injection drawer accepts user-supplied API keys in memory for live adversarial prompting, and is never required. All 4 on-chain scenarios run with zero API keys.
- **Zero Mocked On-Chain Calls:** Every transaction hash, balance update, and `__check_auth` error code (`#11`, `#10`, `#8`, `#6`) in both the web app and `pnpm verify:testnet` executes against live Stellar Protocol 30 Testnet.
- **Submission Links Pending Final Publish:** The Vercel production URL and recorded 2 to 3 minute walkthrough video link at the top of this file are marked `TBD` until final deployment and recording.
