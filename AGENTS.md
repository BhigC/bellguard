# AGENTS.md

Operational guide for automated judge agents and engineering agents working in the BellGuard monorepo.

## Project Summary

BellGuard is a Stellar Protocol 30 ("Bell") Soroban smart account owned by a FIPS 204 ML-DSA-65 master key commitment (`sha256(ml_dsa_pk)`) with delegated Ed25519 AI agent keys bounded by 6 on-chain spending rules inside `__check_auth` and wired to `@stellar/mpp` HTTP 402 payments.

## Toolchain and Environment

- Node: `>= 22`
- Package manager: `pnpm >= 9`
- Rust toolchain: stable with `wasm32v1-none` target (`rustup target add wasm32v1-none`) and `stellar-cli >= 30.0.0`
- Soroban SDK: `soroban-sdk = "30.0.0"`
- Stellar JS SDK: `@stellar/stellar-sdk = "17.4.0"`, `@stellar/mpp`, `mppx`, `@noble/post-quantum`

If `cargo`, `stellar`, or `pnpm` are installed under user-local paths, prepend them to `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
```

## Verification Commands

Run commands from the repository root:

```bash
# 1. Install JavaScript dependencies
pnpm install

# 2. Build the BellGuard smart account WASM and run all Rust contract unit tests
stellar contract build --package bellguard-account
cargo test --workspace

# 3. Typecheck all TypeScript packages (SDK + Next.js web app)
pnpm typecheck

# 4. Run all TypeScript unit tests (Vitest in packages/sdk and apps/web)
pnpm test

# 5. Build the Next.js production bundle
pnpm --filter web build

# 6. Run the live Stellar Protocol 30 Testnet end-to-end verifier (requires internet access)
pnpm verify:testnet

# 7. Start the local web workbench on http://localhost:3000
pnpm dev

# 8. Secret hygiene scan (must print NO_SECRETS_FOUND)
git grep -E "(S[A-Z2-7]{55}|AIza[0-9A-Za-z_-]{35}|sk-[a-zA-Z0-9]{20,})" || echo "NO_SECRETS_FOUND"
```

## Expected Behavior of `pnpm verify:testnet`

`scripts/verify-testnet.ts` consumes `@bellguard/sdk` and `deployments/testnet.json` and runs live against `https://soroban-testnet.stellar.org`:

1. Generates a fresh FIPS 204 ML-DSA-65 master keypair, a fresh Ed25519 agent keypair, and an ephemeral Friendbot-funded fee-payer (no secret keys are printed).
2. Deploys an isolated `BellGuardAccount` via live `bellguard-factory` (`CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N`).
3. Mints `100 bUSD` via live `bellguard-usd` (`CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF`).
4. Authorizes the Ed25519 agent using an ML-DSA-65 master signature (`max_per_tx = 5 bUSD`, `window_limit = 10 bUSD`, `window_secs = 86400`, `allowed_tokens = [busdId]`, `allowed_recipients = [merchant]`).
5. Executes 4 live scenarios and asserts exact outcomes:
   - Scenario 1: Legit `0.50 bUSD` transfer to `merchant` settles on Testnet (`SUCCESS`) and prints a Stellar Expert URL.
   - Scenario 2: Overspend `50 bUSD` transfer fails with `Error(Contract, #11)` (`PerTxLimitExceeded`).
   - Scenario 3a: Transfer to an unauthorized recipient fails with `Error(Contract, #10)` (`RecipientNotAllowed`).
   - Scenario 3b: Agent attempting `add_agent` fails with `Error(Contract, #8)` (`MethodNotAllowed`).
   - Scenario 4: ML-DSA-65 `revoke_agent` settles on Testnet (`SUCCESS`), and replaying the legit `0.50 bUSD` transfer fails with `Error(Contract, #6)` (`AgentRevoked`).
6. Calls `get_pq_status()` and asserts `scheme === "ML_DSA_65"`, `classicalAdmin === false`, `frozen === false`, `activeAgentCount === 0`, and `maxClassicalExposure === 0n`.
7. Exits with code `0` and prints a Markdown summary table of Contract IDs and live Testnet transaction hashes.

## Deployed Testnet Addresses (`deployments/testnet.json`)

- `bellguard-factory`: `CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N`
- `bellguard-usd` (`bUSD`): `CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF`
- `bellguard-account` WASM hash: `88fc54486ccad24d1a11416857b5afeacdd9d3b64bda6ede9a01d5a639e0a250`
- Verified `bellguard-account` (`pnpm verify:testnet`): `CBY73SKDSSFCYPZJTYXNXFNQKMDZNLO2SWLGSAPREGXZP75J7K4ENWGJ`
  - Deploy TX: `3e57c45736c6b87758e1835a91aee7eb1cd151735ecf6d131f5e22cb406f789d`
  - Mint `100 bUSD` TX: `6f9d7f4bd3cb6e39fcb1a84538ac65a2a7558bb2051f4a57a11e9eab20110c1d`
  - ML-DSA-65 `add_agent` TX: `18341261c91a1adc867197fd51cb3bd207d467aaf09876b9f791fd9e5b0417b7`
  - Legit `0.50 bUSD` TX: `b753f1ed1efa4e7ece798dffce98d2f148ab60e5dcb061aa76a9667b07e26ecb`
  - ML-DSA-65 `revoke_agent` TX: `f4b52365c9d8f041ca46c67da15110dca0a80962831dddba28a8ebe509fbbf1b`
- Smoke `bellguard-account` (`freeze` / `unfreeze`): `CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7`
  - ML-DSA-65 `freeze` TX: `195bcfc30ac29a628d55c4adaf4ae779dad2c85e82dce94cd0876c6835c4b737`
  - ML-DSA-65 `unfreeze` TX: `1eec706f7a82eb2707c8094a65a6959d7aae22c5b61519e7748ba61796d8228a`

## Contract Error Reference (`contracts/bellguard-account/src/types.rs`)

| Code | Name | Meaning |
| --- | --- | --- |
| `#1` | `AlreadyInitialized` | Master commitment already set |
| `#2` | `NotInitialized` | Master commitment missing |
| `#3` | `AccountFrozen` | All agent spending blocked while frozen |
| `#4` | `InvalidMasterKeyHash` | ML-DSA-65 public key hash mismatch |
| `#5` | `AgentNotFound` | Ed25519 key is not registered |
| `#6` | `AgentRevoked` | Ed25519 key permanently revoked |
| `#7` | `AgentExpired` | Ledger timestamp reached or passed `expires_at` |
| `#8` | `MethodNotAllowed` | Agent attempted an admin or non-`transfer` call |
| `#9` | `TokenNotAllowed` | Token contract not in `allowed_tokens` |
| `#10` | `RecipientNotAllowed` | Recipient not in `allowed_recipients` |
| `#11` | `PerTxLimitExceeded` | Summed transfer total exceeds `max_per_tx` |
| `#12` | `WindowLimitExceeded` | Cumulative spend exceeds `window_limit` |
| `#13` | `InvalidPolicy` | Invalid caps, window, or empty token allowlist |
| `#14` | `UnsupportedContext` | Empty auth contexts or contract creation context |
| `#15` | `InvalidTransferArgs` | Non-positive amount, wrong arg count, or `from != account` |

## Architecture Invariants and Guardrails

- **FIPS 204 Domain Separation:** `ML_DSA_CONTEXT` must remain `b"bellguard:v1:ml-dsa-65"` across `contracts/bellguard-account/src/types.rs` and `packages/sdk/src/constants.ts`.
- **Zero Classical Admin:** Never allow `AuthSignature::Agent` to authorize self-calls or non-`transfer` invocations.
- **Soroban Diagnostic Error Recovery:** On Protocol 30 Testnet, Soroban wraps custom-account `__check_auth` contract errors into top-level `HostError: Error(Auth, InvalidAction)` during `simulateTransaction`, while emitting the exact `Error(Contract, #N)` in `sim.events`. Always decode failed simulations with `decodeSimulationError` from `@bellguard/sdk`.
- **Secrets and Custody:** Never commit Stellar secret keys (`S...`), LLM API keys (`AIza...`, `sk-...`), or private ML-DSA-65 seeds. Keep browser key storage explicitly labeled as a Testnet demo keystore.
