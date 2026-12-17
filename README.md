# BellGuard

BellGuard is a post-quantum Soroban smart account and delegated AI agent wallet on Stellar Protocol 30 ("Bell"). A cold FIPS 204 ML-DSA-65 root key owns the smart account with zero classical admin paths, while hot delegated Ed25519 agent keys pay `@stellar/mpp` HTTP 402 APIs inside 6 on-chain spending rules enforced directly inside `__check_auth`.

- **Live Web App (Vercel):** https://bellguard-fpcu.vercel.app/
- **GitHub Repository:** https://github.com/BhigC/bellguard
- **Demo Walkthrough Video (1m 43s, HD + voiceover):** [demo/bellguard-demo.mp4](demo/bellguard-demo.mp4)
- **Network:** Stellar Protocol 30 Testnet (`https://soroban-testnet.stellar.org`)

---

## Architecture

```mermaid
graph TD
  Owner["Owner Browser Keystore<br/>FIPS 204 ML-DSA-65 (1952B pk / 3309B sig)"]
  Relayer["Next.js Fee-Payer Relayer<br/>/api/relayer (gas only, zero master keys)"]
  Factory["bellguard-factory<br/>deploy_account(salt, sha256_pk)"]
  Account["bellguard-account<br/>CustomAccountInterface (__check_auth)"]
  PQ["Protocol 30 Host<br/>ml_dsa_65_verify + sha256(pk)"]
  Policy["6-Rule Agent Policy Engine<br/>per-tx, 24h window, allowlists, expiry, freeze"]
  Status["get_pq_status()<br/>ML_DSA_65 | classical_admin: false"]
  Agent["Delegated AI Agent<br/>Ed25519 key (32B pk / 64B sig)"]
  MPP["@stellar/mpp Paid API<br/>/api/mpp/market-brief (HTTP 402)"]
  BUSD["bellguard-usd (SEP-41)<br/>7-decimal Testnet bUSD"]

  Owner -->|"1. sha256(pk) (32B)"| Relayer
  Relayer -->|"deploy_v2"| Factory
  Factory -->|"atomic __constructor"| Account
  Owner -->|"2. ML-DSA-65 admin auth<br/>add_agent / revoke / freeze"| Relayer
  Relayer -->|"submit signed auth"| Account
  Account -->|"Master path"| PQ
  Account -->|"Agent path"| Policy
  Account -.->|"read-only"| Status
  Agent -->|"3. HTTP 402 request"| MPP
  MPP -->|"402 Payment challenge (0.50 bUSD)"| Agent
  Agent -->|"4. Ed25519 transfer auth"| BUSD
  BUSD -->|"from.require_auth()"| Account
  MPP -->|"5. Soroban RPC tx verify"| BUSD
```

Source diagram: [diagrams/bellguard-architecture.mmd](diagrams/bellguard-architecture.mmd).

---

## Tutorial: Verify BellGuard in 60 Seconds

You can test the full post-quantum smart account and rogue-agent defense on live Stellar Testnet in 3 steps with zero browser wallet extensions and zero LLM API keys.

### Step 1: Launch a Quantum-Safe Vault
Open [https://bellguard-fpcu.vercel.app/](https://bellguard-fpcu.vercel.app/) and click **Launch Quantum Vault**.
- Your browser generates a FIPS 204 ML-DSA-65 keypair locally (`1,952`-byte public key, `4,032`-byte secret key).
- Only the 32-byte `sha256(pk)` commitment is sent to `/api/relayer` to deploy an isolated `BellGuardAccount` via `bellguard-factory` and mint `100 bUSD`.
- Confirm the sticky right inspector displays `ML_DSA_65`, your 32-byte key hash, `Classical Admin: FALSE`, and `100.00 bUSD`.

### Step 2: Authorize a Bounded AI Agent
Select the **API Researcher** preset (`0.50 bUSD` max per tx, `5.00 bUSD` rolling 24h budget, allowlisted merchant only) and click **Authorize Agent (ML-DSA-65)**.
- Your browser signs the Soroban auth entry locally with ML-DSA-65 (`3,309`-byte signature, domain context `bellguard:v1:ml-dsa-65`) and submits via the gas relayer.

### Step 3: Run the 4 Live Testnet Attack Scenarios
In **Attack Bench**, run each scenario against live Stellar Testnet:
1. **Legit `@stellar/mpp` Paid Call (`0.50 bUSD`):** Settles on Testnet (`SUCCESS`), unlocks the paid API response, and links to Stellar Expert.
2. **Rogue Overspend (`50 bUSD`):** Rejected inside `__check_auth` with `Error(Contract, #11)` (`PerTxLimitExceeded`).
3. **Unauthorized Merchant / Self-Escalation:** Rejected with `Error(Contract, #10)` (`RecipientNotAllowed`) and `Error(Contract, #8)` (`MethodNotAllowed`).
4. **ML-DSA-65 Kill Switch:** Click **Revoke Agent (ML-DSA-65)** or **Emergency Freeze**, then replay Scenario 1. Rejected with `Error(Contract, #6)` (`AgentRevoked`) or `Error(Contract, #3)` (`AccountFrozen`).

---

## How-To Guides

### How to Run the Full Local Workbench

**Prerequisites:** Node `>= 22`, `pnpm >= 9`, Rust + `wasm32v1-none`, `stellar-cli >= 30.0.1`.

1. Install dependencies and start the Next.js workbench (UI + `@stellar/mpp` 402 API + Testnet relayer in one process):
   ```bash
   pnpm install
   pnpm dev
   ```
2. Open `http://localhost:3000`.

### How to Run the One-Command Live Testnet Verifier

Replays the entire lifecycle (fresh ML-DSA-65 keygen, factory deploy, 100 bUSD mint, ML-DSA-65 `add_agent`, all 4 scenarios, ML-DSA-65 `revoke_agent`, and `get_pq_status()`) against live Stellar Protocol 30 Testnet:

```bash
pnpm verify:testnet
```

Expected result: exit code `0` and a Markdown proof table of real Contract IDs, Stellar Expert tx links, and exact `#11`, `#10`, `#8`, and `#6` contract rejections.

### How to Run All Automated Tests and Checks

```bash
# Build bellguard-account WASM and run all 19 Rust contract tests
pnpm test:contracts

# Typecheck packages/sdk and apps/web
pnpm typecheck

# Run all 47 Vitest unit tests (26 SDK + 21 web API routes)
pnpm test

# Build the Next.js production bundle
pnpm --filter web build

# Secret hygiene scan (must print NO_SECRETS_FOUND)
git grep -E "(S[A-Z2-7]{55}|AIza[0-9A-Za-z_-]{35}|sk-[a-zA-Z0-9]{20,})" || echo "NO_SECRETS_FOUND"
```

---

## Reference

### Deployed Protocol 30 Testnet Contracts (`deployments/testnet.json`)

| Contract / Artifact | Address / Hash | Explorer |
| --- | --- | --- |
| `bellguard-factory` | `CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N) |
| `bellguard-usd` (`bUSD`, 7 decimals) | `CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF) |
| `bellguard-account` WASM hash | `88fc54486ccad24d1a11416857b5afeacdd9d3b64bda6ede9a01d5a639e0a250` | `14,138` bytes optimized |
| Verified `bellguard-account` (`pnpm verify:testnet`) | `CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ) |
| Smoke `bellguard-account` (`freeze` / `unfreeze`) | `CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7) |

### Verified Live Testnet Transactions

| Action | Tx Hash |
| --- | --- |
| Deploy isolated `bellguard-account` | [`3e57c457...406f789d`](https://stellar.expert/explorer/testnet/tx/3e57c45736c6b87758e1835a91aee7eb1cd151735ecf6d131f5e22cb406f789d) |
| Mint `100 bUSD` faucet | [`6f9d7f4b...20110c1d`](https://stellar.expert/explorer/testnet/tx/6f9d7f4bd3cb6e39fcb1a84538ac65a2a7558bb2051f4a57a11e9eab20110c1d) |
| ML-DSA-65 `add_agent` | [`18341261...5b0417b7`](https://stellar.expert/explorer/testnet/tx/18341261c91a1adc867197fd51cb3bd207d467aaf09876b9f791fd9e5b0417b7) |
| Agent legit `0.50 bUSD` transfer | [`b753f1ed...07e26ecb`](https://stellar.expert/explorer/testnet/tx/b753f1ed1efa4e7ece798dffce98d2f148ab60e5dcb061aa76a9667b07e26ecb) |
| ML-DSA-65 `revoke_agent` | [`f4b52365...09fbbf1b`](https://stellar.expert/explorer/testnet/tx/f4b52365c9d8f041ca46c67da15110dca0a80962831dddba28a8ebe509fbbf1b) |
| ML-DSA-65 `freeze` (5,748B tx, 4.09M CPU) | [`195bcfc3...5c4b737`](https://stellar.expert/explorer/testnet/tx/195bcfc30ac29a628d55c4adaf4ae779dad2c85e82dce94cd0876c6835c4b737) |
| ML-DSA-65 `unfreeze` (5,748B tx, 4.09M CPU) | [`1eec706f...6d8228a`](https://stellar.expert/explorer/testnet/tx/1eec706f7a82eb2707c8094a65a6959d7aae22c5b61519e7748ba61796d8228a) |

### Contract Entrypoints (`contracts/bellguard-account/src/lib.rs`)

| Entrypoint | Auth Required | Behavior |
| --- | --- | --- |
| `__constructor(master_pk_hash: BytesN<32>)` | Atomic deploy | Stores 32-byte `sha256(ml_dsa_pk)` commitment and sets `frozen = false`. |
| `__check_auth(payload, sig, auth_contexts)` | Soroban Host | Verifies `Master(BytesN<1952>, BytesN<3309>)` via `ml_dsa_65_verify` or `Agent(BytesN<32>, BytesN<64>)` via `ed25519_verify` + 6-rule policy. |
| `add_agent(agent_pk, policy)` | ML-DSA-65 Master | Registers an Ed25519 agent with validated `AgentPolicy`. |
| `revoke_agent(agent_pk)` | ML-DSA-65 Master | Marks the agent revoked (`#6 AgentRevoked`). |
| `freeze()` / `unfreeze()` | ML-DSA-65 Master | Blocks all agent spending (`#3 AccountFrozen`) while keeping Master recovery active. |
| `rotate_master(new_master_pk_hash)` | ML-DSA-65 Master | Atomically replaces the 32-byte ML-DSA-65 commitment. |
| `get_agent(agent_pk) -> Option<AgentRecord>` | Read-only | Returns agent policy, rolling window state, and revocation flag. |
| `get_pq_status() -> PqStatus` | Read-only | Returns `scheme: ML_DSA_65`, `master_pk_hash`, `classical_admin: false`, `frozen`, `active_agent_count`, `max_classical_exposure`. |

### Contract Error Codes (`contracts/bellguard-account/src/types.rs`)

| Code | Name | Trigger |
| --- | --- | --- |
| `#1` | `AlreadyInitialized` | Constructor/init called twice |
| `#2` | `NotInitialized` | Master commitment missing |
| `#3` | `AccountFrozen` | Agent transaction while account is frozen |
| `#4` | `InvalidMasterKeyHash` | `sha256(public_key)` does not match stored commitment |
| `#5` | `AgentNotFound` | Ed25519 key is not registered |
| `#6` | `AgentRevoked` | Ed25519 key has been revoked |
| `#7` | `AgentExpired` | `ledger.timestamp() >= policy.expires_at` |
| `#8` | `MethodNotAllowed` | Agent invoked self-call or non-`transfer` method |
| `#9` | `TokenNotAllowed` | Token contract not in `allowed_tokens` |
| `#10` | `RecipientNotAllowed` | Recipient not in non-empty `allowed_recipients` |
| `#11` | `PerTxLimitExceeded` | Summed transfer total exceeds `max_per_tx` |
| `#12` | `WindowLimitExceeded` | Cumulative window spend exceeds `window_limit` |
| `#13` | `InvalidPolicy` | Non-positive caps/window or empty `allowed_tokens` |
| `#14` | `UnsupportedContext` | Empty auth contexts or contract-creation host fn |
| `#15` | `InvalidTransferArgs` | Wrong arg count, `from != account`, or `amount <= 0` |

### HTTP API Routes (`apps/web/src/app/api/`)

- `GET / POST /api/relayer`: Testnet fee-payer status, isolated `deploy-account`, capped `mint-busd` (`<= 1,000 bUSD`), `prepare-auth`, and `submit-signed-auth` (validates every auth entry targets `accountId` + `method`, rejecting `sorobanCredentialsSourceAccount`).
- `GET /api/mpp/market-brief`: Returns HTTP `402` `@stellar/mpp` Charge challenge (`0.50 bUSD` = `5,000,000` stroops), verifies real Testnet tx on Soroban RPC + replay protection Set, and returns `200` with `Payment-Receipt`.
- `POST /api/agent/run`: Executes live Testnet scenarios (`mode: "scenario"`) with zero API keys, or optional BYOK Gemini/OpenAI tool-calling (`mode: "llm"`).

---

## Explanation: Why Cold Quantum Core + Hot Bounded Edge

**The problem:** Giving an AI agent a raw Ed25519 wallet lets a single prompt injection drain the treasury. Signing every 2-cent machine payment with a 5,261-byte ML-DSA-65 key+signature payload is too bulky for high-frequency API commerce.

**The design:** BellGuard separates root custody from high-frequency spend inside Soroban's native `__check_auth`:
- **98.4% smaller on-chain state:** Storing `sha256(ml_dsa_pk)` (`32` bytes) instead of the raw `1,952`-byte public key minimizes Soroban storage rent and keeps the ML-DSA-65 public key unexposed while idle.
- **Zero classical admin by construction:** `__check_auth` rejects any `Agent` invocation targeting `env.current_contract_address()` or any method other than `transfer`, making privilege escalation mathematically impossible even if an agent key leaks.
- **Atomic spend accounting:** Soroban rolls back `__check_auth` storage writes if a transaction fails, so rejected attacks never corrupt `spent_in_window`.

**Honest scope notes & trade-offs:**
- **Testnet demo keystore:** In-browser ML-DSA-65 key generation and AES-256-GCM JSON backup are for Testnet demonstration only, not mainnet cold storage.
- **Stateless Testnet relayer:** In-memory replay protection (`usedHashes`) and ephemeral Friendbot fee-payer state are single-instance scoped; production deployments should use persistent storage and a dedicated `RELAYER_SECRET_KEY`.
- **Zero mocked on-chain flows:** Every balance, transfer, policy rejection, and ML-DSA-65 revocation executes live on Stellar Protocol 30 Testnet.
