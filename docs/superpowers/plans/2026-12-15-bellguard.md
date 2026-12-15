# BellGuard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and deploy BellGuard on Stellar Protocol 30 ("Bell") Testnet: a post-quantum ML-DSA-65 Soroban smart account (`CustomAccountInterface`) that delegates strict on-chain spending policies to Ed25519 AI agent keys paying `@stellar/mpp` APIs, verifiable in 60 seconds via web UI or CLI.

**Architecture:** A pnpm + Cargo monorepo holding three Soroban Rust contracts (`bellguard-account`, `bellguard-factory`, `bellguard-usd`), a reusable TypeScript library (`@bellguard/sdk`), a Next.js App Router application hosting both the interactive dashboard and live `@stellar/mpp` 402 API + Testnet fee-payer relayer routes, and a one-command live Testnet verifier (`pnpm verify:testnet`). The smart account stores only a 32-byte `sha256(ml_dsa_pk)` commitment on-chain, enforces zero classical admin authority inside `__check_auth`, and exposes `get_pq_status()` for machine-readable post-quantum verification.

**Tech Stack:** Rust (`soroban-sdk = "30.0.0"`, `stellar-cli >= 30.0.1`, `wasm32v1-none`), TypeScript (`Node >= 22`, `pnpm`), `@stellar/stellar-sdk = "17.4.0"`, `@stellar/mpp`, `mppx`, `@noble/post-quantum` (FIPS 204 `ml_dsa65`), Next.js 15 App Router, Tailwind CSS, Vitest, Vercel.

**Spec:** [docs/designs/bellguard.md](file:///Users/mac/Documents/stellar%20hacks/docs/designs/bellguard.md)

## Global Constraints

- Protocol target: Stellar Protocol 30 ("Bell") Testnet (`https://soroban-testnet.stellar.org`, network passphrase `Test SDF Network ; September 2015`).
- Version floors: `stellar-cli >= 30.0.1`, `soroban-sdk = "30.0.0"`, `@stellar/stellar-sdk = "17.4.0"`, `Node >= 22`.
- Cryptographic constants: ML-DSA-65 public key = `1952` bytes, signature = `3309` bytes, on-chain key commitment = `sha256(pk)` (`32` bytes), FIPS 204 domain separation context = `b"bellguard:v1:ml-dsa-65"`.
- Zero classical admin authority: `add_agent`, `revoke_agent`, `freeze`, `unfreeze`, and `rotate_master` must reject every `AuthSignature::Agent` signature and require `AuthSignature::Master` verified via `env.crypto().ml_dsa_65_verify`.
- Testnet token precision: `bellguard-usd` (`bUSD`) uses `7` decimals matching Stellar SACs, with public `mint` capped at `1_000_0000000` (1,000 bUSD) per call.
- Zero mocked on-chain results, zero leaked secrets in git, browser keystore clearly labeled as Testnet demo custody.
- Submission deadline: Dec 29, 2026 at 12:00 PM UTC-8 (20:00 UTC) on DoraHacks; all core docs and UI copy follow `/no-ai-slop` (plain active prose, no filler).
- UI visual contract (pinned from `BhigC/UI-templates` + `/impeccable` Operate craft floor):
  - Palette: `--color-accent: #ffd209` (`--color-accent-hover: #ffe052`, `--color-accent-soft: #fff6cc`), `--surface-default: #ffffff`, `--surface-warm: #f2efec` (hover `#eae6e1`), `--surface-raised-hover: #f6f4f2`, `--color-black: #000000`, `--color-dark-grey: #2d2d2d`, `--text-default: #000000`, `--text-muted: #5c5c5c`, `--border-subtle: #dcd9d5`, `--border-strong: #8a8a8a`, `--text-error: #c4320a`, `--text-success: #1f7a3d`, `--code-surface: #000000`, `--code-text: #f2efec`, `--code-keyword: #ffd209`.
  - Typography: `'Space Grotesk'` (weights 300/400/500/700; light 300 display/headings at 56px H1 `-0.02em`, 40px H2 `-0.02em`, 28px H3 `-0.01em`, 20px lead, 16px body, 15px btn, 14px sm, 12px xsm) + `'JetBrains Mono'` (weights 400/500) strictly for hashes, contract IDs, byte sizes, and code/payload data with `tabular-nums`.
  - Layout & positioning: `.section-wide` (`1392px` + `32px` gutter) sticky hide-on-scroll `69px` navbar (`BELLGUARD` uppercase 700 `0.14em` tracking, center nav links, right `37px`-tall `4px`-radius secondary `#000000` + primary `#ffd209` buttons); `.section-plain` (`1280px` + `32px` gutter) main 2-column workbench grid (`minmax(0, 45rem) 22.5rem`, `6rem` column-gap) pairing the `720px` primary operational column with a `360px` sticky right PQ Status inspector card (`top: 96px`, `32px` padding, `1px solid #dcd9d5`, `8px` radius); warm `#f2efec` card grids (`16px` gap, `8px` radius); warm yellow radial light-leak banner with frosted `.glass-card` (`1px` specular border); hairline `.article-links` rows for Testnet tx receipts; five-column footer with faded full-width `BELLGUARD` SVG wordmark.
  - Impeccable Operate craft floor: zero kickers/eyebrows above page or section headings (keep uppercase small labels strictly inside sticky-aside metadata fields and data tables), zero emoji icons (use `lucide-react` strokes consistently), zero gradient text, themed selection/caret/scrollbar/focus rings, complete hover/focus/disabled/loading/error states.

## Review Focus

1. **Multi-context transfer splitting in one transaction:** A rogue agent bundles two `transfer` contexts in one tx (e.g., `$3 + $3` under a `$5` cap) -> `__check_auth` sums every transfer context with `checked_add` and rejects with `Error::PerTxLimitExceeded` (`#11`) or `Error::WindowLimitExceeded` (`#12`) (pinned in Task 2: `test_multi_context_transfer_sum_blocks_split_attack`).
2. **Negative, zero, or overflowing transfer amounts:** A malformed `transfer(from, to, -100)` or `i128::MAX` payload could corrupt `spent_in_window` -> `__check_auth` rejects `amount <= 0` with `Error::InvalidTransferArgs` (`#15`) and fails closed on `checked_add` overflow (pinned in Task 2: `test_negative_zero_and_overflow_transfer_amounts_rejected`).
3. **Frozen account owner recovery:** Freezing the account must block all `Agent` transactions with `Error::AccountFrozen` (`#3`) while allowing valid ML-DSA-65 `Master` signatures to call `unfreeze`, `revoke_agent`, and `rotate_master` (pinned in Task 2: `test_frozen_account_blocks_agent_but_allows_master_recovery`).
4. **FIPS 204 context byte mismatch across JS and Soroban:** Signing with wrong or empty context in `@noble/post-quantum` must fail `ml_dsa_65_verify`, while matching `b"bellguard:v1:ml-dsa-65"` passes on live Protocol 30 Testnet within CPU and tx size limits (pinned in Task 4: `test_mldsa65_context_mismatch_rejected_on_testnet` and Task 5: `ml_dsa65.test.ts`).
5. **Testnet Friendbot / Soroban RPC lag:** Unawaited tx submission or slow ledger close must never report false success or hang -> bounded polling with explicit error reporting (pinned in Task 5: `rpc-poller.test.ts` and Task 6: `mpp-route.test.ts`).

---

## File Structure

```text
stellar hacks/
├── Cargo.toml                                  # Rust workspace for Soroban contracts
├── package.json                                # Root pnpm scripts (dev, test, typecheck, verify:testnet)
├── pnpm-workspace.yaml                         # Workspace linking packages/sdk and apps/web
├── .env.example                                # Documented env vars (zero secrets)
├── .github/workflows/ci.yml                    # Runs cargo test, pnpm typecheck, pnpm test
├── README.md                                   # Judge-ready guide with Contract IDs & tx hashes
├── AGENTS.md                                   # Machine-readable build & verification steps
├── deployments/testnet.json                    # Deployed Protocol 30 Testnet contract IDs & smoke hashes
├── contracts/
│   ├── bellguard-account/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                          # Contract entrypoints + CustomAccountInterface impl
│   │       ├── types.rs                        # Error (1..15), AuthSignature, AgentPolicy, AgentRecord, PqStatus
│   │       ├── storage.rs                      # Typed instance/persistent storage helpers & TTL bumps
│   │       ├── policy.rs                       # 6-rule agent context inspection & rolling window accounting
│   │       └── test.rs                         # Unit tests for all 15 errors + Review Focus edge cases
│   ├── bellguard-factory/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                          # deploy_account(salt, master_pk_hash) via deploy_v2
│   │       └── test.rs                         # Factory deployment + deterministic address tests
│   └── bellguard-usd/
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs                          # Minimal 7-decimal SEP-41 Testnet USD with 1,000 bUSD faucet mint
│           └── test.rs                         # Transfer, require_auth, and mint-cap tests
├── packages/sdk/
│   ├── package.json                            # @bellguard/sdk
│   ├── tsconfig.json
│   └── src/
│       ├── index.ts                            # Public SDK exports
│       ├── constants.ts                        # Protocol 30 constants, FIPS 204 context, error-code map (1..15)
│       ├── ml-dsa.ts                           # FIPS 204 ML-DSA-65 keygen, sha256 commitment, sign, verify
│       ├── keystore.ts                         # WebCrypto AES-GCM encrypt/decrypt JSON backup
│       ├── auth.ts                             # SorobanAuthorizationEntry builders for Master (ML-DSA) & Agent (Ed25519)
│       ├── rpc.ts                              # Soroban RPC submit + bounded poll + contract error decoder
│       ├── client.ts                           # BellGuardClient (deploy, getPqStatus, addAgent, revoke, freeze, spend)
│       ├── mpp.ts                              # @stellar/mpp Charge client + C-account auth signing adapter
│       ├── presets.ts                          # Policy presets (API Researcher, Strict Single-Call, Daily Ops)
│       └── __tests__/                          # Vitest suite (ml_dsa65, keystore, auth-builder, rpc-poller, mpp-client)
├── scripts/
│   ├── deploy-testnet.sh                       # Builds optimized WASMs & deploys factory + bUSD to Testnet
│   └── verify-testnet.ts                       # One-command live 4-scenario Testnet proof runner
└── apps/web/
    ├── package.json                            # Next.js 15 App Router + Tailwind
    ├── next.config.ts
    └── src/
        ├── app/
        │   ├── layout.tsx                      # App shell & typography
        │   ├── page.tsx                        # Main BellGuard interactive workbench
        │   └── api/
        │       ├── relayer/route.ts            # Friendbot-funded Testnet gas sponsor + bUSD faucet helper
        │       ├── mpp/market-brief/route.ts   # @stellar/mpp HTTP 402 paid API + live Soroban RPC verifier
        │       └── agent/run/route.ts          # Deterministic 4-scenario runner + optional BYOK LLM route
        └── components/
            ├── VaultSetupCard.tsx              # 60-second ML-DSA-65 keygen, backup, deploy, optional Varial connect
            ├── PqStatusBanner.tsx              # Live get_pq_status() readout (ML_DSA_65, classical_admin=false)
            ├── AgentPolicyPanel.tsx            # Policy Presets + custom 6-rule editor + active agents table
            ├── AttackBenchPanel.tsx            # 4-scenario live Testnet proof runner + Stellar Expert links
            └── LlmDrawer.tsx                   # Optional BYOK Gemini/OpenAI live prompt-injection tester
```

---

### Task 1: Local Protocol 30 Toolchain & Monorepo Bootstrap

**Files:**
- Create: `Cargo.toml`
- Create: `package.json`
- Create: `pnpm-workspace.yaml`
- Create: `.gitignore`
- Create: `.env.example`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: local macOS shell (`node v26.13.1` already installed).
- Produces: working `rustc`, `wasm32v1-none` target, `stellar-cli >= 30.0.1`, `pnpm`, git repository, Cargo workspace, pnpm workspace, and CI workflow.

- [ ] **Step 1: Install missing local toolchain (`rustup`, `wasm32v1-none`, `stellar-cli 30.0.1`, `pnpm`) and initialize git**

Run:
```bash
git init
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup target add wasm32v1-none
cargo install --locked stellar-cli --version 30.0.1
corepack enable && corepack prepare pnpm@latest --activate
```
Expected: `stellar --version` prints `stellar 30.0.1` (or newer), `rustc --version` succeeds, `rustup target list --installed | grep wasm32v1-none` prints `wasm32v1-none`, `pnpm --version` succeeds.

- [ ] **Step 2: Create root workspace manifests and config files**

Create:
- `Cargo.toml`: workspace members `["contracts/bellguard-account", "contracts/bellguard-factory", "contracts/bellguard-usd"]`, resolver `"2"`, workspace dependency `soroban-sdk = "30.0.0"`, and `[profile.release]` (`opt-level = "z"`, `overflow-checks = true`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`).
- `pnpm-workspace.yaml`: packages `["packages/*", "apps/*"]`.
- `package.json`: scripts `dev`, `build`, `typecheck`, `test`, `test:contracts`, `deploy:testnet`, `verify:testnet`.
- `.gitignore`: excludes `node_modules/`, `target/`, `.next/`, `.env`, `.env.local`, `*.keystore.json`.
- `.env.example`: documents `NEXT_PUBLIC_STELLAR_RPC_URL`, `NEXT_PUBLIC_STELLAR_NETWORK_PASSPHRASE`, `NEXT_PUBLIC_FACTORY_CONTRACT_ID`, `NEXT_PUBLIC_BUSD_CONTRACT_ID`, `RELAYER_SECRET_KEY`, `MERCHANT_ADDRESS` (placeholder values only).
- `.github/workflows/ci.yml`: runs `cargo test --workspace`, `pnpm install --frozen-lockfile`, `pnpm typecheck`, and `pnpm test`.

- [ ] **Step 3: Verify workspace configuration**

Run: `cargo metadata --no-deps --format-version 1 > /dev/null && pnpm --version`
Expected: Exit code 0 (after placeholder crate stubs exist or verified at Task 2 start).

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml package.json pnpm-workspace.yaml .gitignore .env.example .github/workflows/ci.yml
git commit -m "chore: bootstrap Protocol 30 monorepo and CI config"
```

---

### Task 2: `bellguard-account` Smart Account Contract (`__check_auth` + ML-DSA-65 + 6-Rule Policy)

**Files:**
- Create: `contracts/bellguard-account/Cargo.toml`
- Create: `contracts/bellguard-account/src/types.rs`
- Create: `contracts/bellguard-account/src/storage.rs`
- Create: `contracts/bellguard-account/src/policy.rs`
- Create: `contracts/bellguard-account/src/lib.rs`
- Test: `contracts/bellguard-account/src/test.rs`

**Interfaces:**
- Consumes: `soroban-sdk = "30.0.0"` (`CustomAccountInterface`, `env.crypto().ml_dsa_65_verify`, `env.crypto().ed25519_verify`, `env.crypto().sha256`).
- Produces:
  - `pub const ML_DSA_CONTEXT: &[u8] = b"bellguard:v1:ml-dsa-65";`
  - `#[contracterror] pub enum Error` (`1..=15`: `AlreadyInitialized=1`, `NotInitialized=2`, `AccountFrozen=3`, `InvalidMasterKeyHash=4`, `AgentNotFound=5`, `AgentRevoked=6`, `AgentExpired=7`, `MethodNotAllowed=8`, `TokenNotAllowed=9`, `RecipientNotAllowed=10`, `PerTxLimitExceeded=11`, `WindowLimitExceeded=12`, `InvalidPolicy=13`, `UnsupportedContext=14`, `InvalidTransferArgs=15`)
  - `#[contracttype] pub enum AuthSignature { Master { public_key: BytesN<1952>, signature: BytesN<3309> }, Agent { public_key: BytesN<32>, signature: BytesN<64> } }`
  - `#[contracttype] pub struct AgentPolicy { pub max_per_tx: i128, pub window_limit: i128, pub window_secs: u64, pub expires_at: u64, pub allowed_tokens: Vec<Address>, pub allowed_recipients: Vec<Address> }`
  - `#[contracttype] pub struct AgentRecord { pub policy: AgentPolicy, pub window_start: u64, pub spent_in_window: i128, pub revoked: bool }`
  - `#[contracttype] pub struct PqStatus { pub scheme: Symbol, pub master_pk_hash: BytesN<32>, pub classical_admin: bool, pub frozen: bool, pub active_agent_count: u32, pub max_classical_exposure: i128 }`
  - Contract methods:
    - `pub fn __constructor(env: Env, master_pk_hash: BytesN<32>)`
    - `pub fn add_agent(env: Env, agent_pk: BytesN<32>, policy: AgentPolicy) -> Result<(), Error>`
    - `pub fn revoke_agent(env: Env, agent_pk: BytesN<32>) -> Result<(), Error>`
    - `pub fn freeze(env: Env)`
    - `pub fn unfreeze(env: Env)`
    - `pub fn rotate_master(env: Env, new_master_pk_hash: BytesN<32>)`
    - `pub fn get_agent(env: Env, agent_pk: BytesN<32>) -> Option<AgentRecord>`
    - `pub fn get_pq_status(env: Env) -> PqStatus`
    - `impl CustomAccountInterface for BellGuardAccount { type Signature = AuthSignature; type Error = Error; fn __check_auth(env: Env, signature_payload: Hash<32>, signature: AuthSignature, auth_contexts: Vec<Context>) -> Result<(), Error> }`

- [ ] **Step 1: Create crate manifest (`contracts/bellguard-account/Cargo.toml`) and failing unit tests (`src/test.rs`)**

Include dev-dependency `ml-dsa = "0.1"` (or `fips204`) in `[dev-dependencies]` to generate real FIPS 204 ML-DSA-65 keypairs and signatures in Rust unit tests. Write failing tests covering:
```rust
#[test] fn test_master_mldsa65_auth_succeeds_and_wrong_hash_fails() { /* assert InvalidMasterKeyHash #4 */ }
#[test] fn test_agent_within_policy_succeeds_and_updates_window_spend() { /* assert spent_in_window == amount */ }
#[test] fn test_agent_exceeding_per_tx_limit_returns_error_11() { /* assert Error::PerTxLimitExceeded */ }
#[test] fn test_agent_exceeding_window_limit_returns_error_12_and_resets_after_window() { /* advance ledger timestamp */ }
#[test] fn test_agent_blocked_on_unapproved_token_or_recipient_or_method() { /* assert #9, #10, #8 */ }
#[test] fn test_agent_cannot_call_admin_methods_zero_classical_admin() { /* add_agent / revoke / freeze / rotate_master all rejected for Agent */ }
#[test] fn test_agent_expired_and_revoked_rejected() { /* assert #7 and #6 */ }
#[test] fn test_multi_context_transfer_sum_blocks_split_attack() { /* 2x $3 transfers under $5 cap -> Error::PerTxLimitExceeded */ }
#[test] fn test_negative_zero_and_overflow_transfer_amounts_rejected() { /* amount <= 0 -> #15; checked_add overflow -> #11/#12 */ }
#[test] fn test_frozen_account_blocks_agent_but_allows_master_recovery() { /* freeze -> agent gets #3, master unfreeze succeeds */ }
#[test] fn test_get_pq_status_reports_ml_dsa_65_and_remaining_exposure() { /* scheme == ML_DSA_65, classical_admin == false, exact exposure */ }
```

- [ ] **Step 2: Run `cargo test -p bellguard-account` to confirm failure**

Run: `cargo test -p bellguard-account`
Expected: FAIL (missing modules / unimplemented functions).

- [ ] **Step 3: Implement `types.rs`, `storage.rs`, `policy.rs`, and `lib.rs`**

Key pinned rules:
- `storage.rs`: store `MasterPkHash(BytesN<32>)`, `Frozen(bool)`, `AgentKeys(Vec<BytesN<32>>)` in instance storage and `Agent(BytesN<32>) -> AgentRecord` in persistent storage, bumping TTL on reads/writes.
- `policy.rs`:
  - `validate_policy(policy: &AgentPolicy) -> Result<(), Error>`: require `max_per_tx > 0`, `window_limit >= max_per_tx`, `window_secs > 0`, `!allowed_tokens.is_empty()`.
  - `enforce_agent_contexts(env: &Env, record: &mut AgentRecord, auth_contexts: &Vec<Context>) -> Result<(), Error>`: reject empty `auth_contexts` (`#14`), reject any non-`Context::Contract` (`#14`), reject if `inv.contract == env.current_contract_address()` (`#8`), reject if `inv.fn_name != Symbol::new(env, "transfer")` (`#8`), reject if token not in `allowed_tokens` (`#9`), extract `to: Address` (arg 1) and `amount: i128` (arg 2) returning `#15` if missing/invalid or `amount <= 0`, enforce `allowed_recipients` if non-empty (`#10`), sum all amounts with `checked_add` (`#11` on overflow or `> max_per_tx`), reset `window_start`/`spent_in_window` when `now >= window_start + window_secs`, check `spent_in_window.checked_add(total) <= window_limit` (`#12`), and update `record.spent_in_window`.
- `lib.rs`:
  - In `__check_auth`:
    - `AuthSignature::Master { public_key, signature }`: compute `sha256(&public_key)`, compare against stored `MasterPkHash` (`#4`), then call `env.crypto().ml_dsa_65_verify(&public_key, &Bytes::from_slice(&env, &signature_payload.to_array()), &signature, &Bytes::from_slice(&env, ML_DSA_CONTEXT))`. Allowed even when `frozen == true`.
    - `AuthSignature::Agent { public_key, signature }`: fail with `#3` if `frozen`, load `AgentRecord` (`#5`), fail with `#6` if `revoked`, fail with `#7` if `env.ledger().timestamp() >= policy.expires_at`, call `env.crypto().ed25519_verify(&public_key, &Bytes::from_slice(&env, &signature_payload.to_array()), &signature)`, run `enforce_agent_contexts`, persist updated `AgentRecord`.
  - Admin methods (`add_agent`, `revoke_agent`, `freeze`, `unfreeze`, `rotate_master`) call `env.current_contract_address().require_auth()`.

- [ ] **Step 4: Run `cargo test -p bellguard-account` and verify all tests pass**

Run: `cargo test -p bellguard-account -- --nocapture`
Expected: PASS (11/11 tests green).

- [ ] **Step 5: Commit**

```bash
git add contracts/bellguard-account
git commit -m "feat(contracts): implement bellguard-account with ML-DSA-65 and 6-rule agent policy"
```

---

### Task 3: `bellguard-factory` & `bellguard-usd` Contracts

**Files:**
- Create: `contracts/bellguard-factory/Cargo.toml`
- Create: `contracts/bellguard-factory/src/lib.rs`
- Test: `contracts/bellguard-factory/src/test.rs`
- Create: `contracts/bellguard-usd/Cargo.toml`
- Create: `contracts/bellguard-usd/src/lib.rs`
- Test: `contracts/bellguard-usd/src/test.rs`

**Interfaces:**
- Consumes: compiled WASM hash of `bellguard-account` (for factory); `soroban-sdk = "30.0.0"`.
- Produces:
  - `bellguard-factory`:
    - `pub fn __constructor(env: Env, account_wasm_hash: BytesN<32>)`
    - `pub fn deploy_account(env: Env, salt: BytesN<32>, master_pk_hash: BytesN<32>) -> Address`
    - `pub fn wasm_hash(env: Env) -> BytesN<32>`
  - `bellguard-usd` (standard SEP-41 interface + Testnet faucet):
    - `pub fn __constructor(env: Env, name: String, symbol: String, decimals: u32)`
    - `pub fn mint(env: Env, to: Address, amount: i128)` (panics if `amount <= 0` or `amount > 1_000_0000000`)
    - Standard SEP-41 methods: `allowance`, `approve`, `balance`, `transfer`, `transfer_from`, `burn`, `burn_from`, `decimals`, `name`, `symbol` (calling `from.require_auth()` inside `transfer` so `bellguard-account.__check_auth` is invoked natively!).

- [ ] **Step 1: Write failing unit tests for `bellguard-factory` and `bellguard-usd`**

- `bellguard-factory/src/test.rs`: `test_deploy_account_initializes_master_hash_and_returns_pq_status` (imports compiled `bellguard_account.wasm` or uses registered WASM in test env, deploys two distinct salts, confirms isolated addresses and `get_pq_status().master_pk_hash`).
- `bellguard-usd/src/test.rs`: `test_faucet_mint_and_transfer_triggers_custom_account_auth`, `test_faucet_rejects_mint_above_1000_busd`.

- [ ] **Step 2: Run workspace tests to confirm failure**

Run: `cargo test -p bellguard-factory -p bellguard-usd`
Expected: FAIL (missing implementations).

- [ ] **Step 3: Implement `bellguard-factory` and `bellguard-usd`**

- `bellguard-factory`: use `env.deployer().with_current_contract(salt).deploy_v2(wasm_hash, (master_pk_hash,))` for atomic, front-run-free deployment.
- `bellguard-usd`: 7 decimals, `MAX_MINT_PER_CALL = 1_000_0000000i128`, standard SEP-41 `transfer(env, from, to, amount)` calling `from.require_auth()`.

- [ ] **Step 4: Build all WASMs and run full Cargo workspace tests**

Run: `stellar contract build && cargo test --workspace`
Expected: All three `.wasm` files produced in `target/wasm32v1-none/release/` and all workspace tests PASS.

- [ ] **Step 5: Commit**

```bash
git add contracts/bellguard-factory contracts/bellguard-usd
git commit -m "feat(contracts): add bellguard-factory and bellguard-usd SEP-41 Testnet token"
```

---

### Task 4: Protocol 30 Testnet Deployment & Live 5.3 KB ML-DSA-65 Smoke Gate

**Files:**
- Create: `scripts/deploy-testnet.sh`
- Create: `deployments/testnet.json`
- Test: `scripts/smoke-mldsa-testnet.mjs`

**Interfaces:**
- Consumes: built WASMs from Task 3, Stellar Testnet Friendbot & RPC (`https://soroban-testnet.stellar.org`).
- Produces: live Testnet Contract IDs (`factoryId`, `busdId`, `accountWasmHash`, `smokeAccountId`) recorded in `deployments/testnet.json`, plus live proof that a 5,261-byte ML-DSA-65 auth entry passes `ml_dsa_65_verify` on Testnet and fails on wrong FIPS 204 context.

- [ ] **Step 1: Write `scripts/deploy-testnet.sh`**

Script creates/funds a Testnet deployer identity via `stellar keys generate --network testnet --fund`, runs `stellar contract build`, uploads `bellguard_account.wasm` (`stellar contract upload`), deploys `bellguard_factory.wasm` with `--account_wasm_hash`, deploys `bellguard_usd.wasm` (`name="BellGuard USD"`, `symbol="bUSD"`, `decimals=7`), and writes `deployments/testnet.json`.

- [ ] **Step 2: Execute deployment to live Stellar Testnet**

Run: `bash scripts/deploy-testnet.sh`
Expected: Prints valid `C...` contract IDs for `factoryId` and `busdId`, valid 64-hex `accountWasmHash`, and writes `deployments/testnet.json`.

- [ ] **Step 3: Write and run `scripts/smoke-mldsa-testnet.mjs` (`test_mldsa65_context_mismatch_rejected_on_testnet`)**

Using `@noble/post-quantum` (`ml_dsa65`) and `@stellar/stellar-sdk` `17.4.0`:
1. Generate a real FIPS 204 ML-DSA-65 keypair and `sha256(pk)`.
2. Call `factory.deploy_account(salt, pkHash)` on Testnet.
3. Submit `freeze()` signed with ML-DSA-65 and **wrong context** (`b"wrong-context"`) -> assert simulation/submission traps cleanly.
4. Submit `freeze()` and `unfreeze()` signed with ML-DSA-65 and **correct context** (`b"bellguard:v1:ml-dsa-65"`) -> assert `SUCCESS` on live Testnet and log tx hashes + CPU/resource stats into `deployments/testnet.json`.

Run: `node scripts/smoke-mldsa-testnet.mjs`
Expected: Wrong context rejected; valid 5,261-byte ML-DSA-65 `freeze` and `unfreeze` transactions return `SUCCESS` on Testnet.

- [ ] **Step 4: Commit**

```bash
git add scripts/deploy-testnet.sh scripts/smoke-mldsa-testnet.mjs deployments/testnet.json
git commit -m "chore(testnet): deploy Protocol 30 contracts and verify live ML-DSA-65 auth"
```

---

### Task 5: `@bellguard/sdk` Package (ML-DSA-65, Keystore, Auth Builder, RPC Poller, `@stellar/mpp` Client)

**Files:**
- Create: `packages/sdk/package.json`
- Create: `packages/sdk/tsconfig.json`
- Create: `packages/sdk/src/constants.ts`
- Create: `packages/sdk/src/ml-dsa.ts`
- Create: `packages/sdk/src/keystore.ts`
- Create: `packages/sdk/src/auth.ts`
- Create: `packages/sdk/src/rpc.ts`
- Create: `packages/sdk/src/presets.ts`
- Create: `packages/sdk/src/client.ts`
- Create: `packages/sdk/src/mpp.ts`
- Create: `packages/sdk/src/index.ts`
- Test: `packages/sdk/src/__tests__/ml_dsa65.test.ts`
- Test: `packages/sdk/src/__tests__/keystore.test.ts`
- Test: `packages/sdk/src/__tests__/auth-builder.test.ts`
- Test: `packages/sdk/src/__tests__/rpc-poller.test.ts`
- Test: `packages/sdk/src/__tests__/mpp-client.test.ts`

**Interfaces:**
- Consumes: `@stellar/stellar-sdk = "17.4.0"`, `@noble/post-quantum`, `@stellar/mpp`, `mppx`, and `deployments/testnet.json` schema.
- Produces (`@bellguard/sdk` exports):
  - `ML_DSA_CONTEXT: Uint8Array` (`b"bellguard:v1:ml-dsa-65"`), `BELLGUARD_ERRORS: Record<number, { name: string; summary: string }>`
  - `generateMlDsa65Keypair(): { publicKey: Uint8Array; secretKey: Uint8Array; pkHash: Uint8Array }`
  - `signMlDsa65(payload32: Uint8Array, secretKey: Uint8Array): Uint8Array`
  - `verifyMlDsa65(payload32: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean`
  - `encryptKeystore(keypair, passphrase: string): Promise<EncryptedKeystoreJson>` / `decryptKeystore(json, passphrase: string)`
  - `signAuthEntryAsMaster(entry: xdr.SorobanAuthorizationEntry, networkPassphrase: string, validUntilLedger: number, masterKeys): xdr.SorobanAuthorizationEntry`
  - `signAuthEntryAsAgent(entry: xdr.SorobanAuthorizationEntry, networkPassphrase: string, validUntilLedger: number, agentKeypair: Keypair): xdr.SorobanAuthorizationEntry`
  - `decodeContractError(rawError: string): { code: number | null; name: string; summary: string }`
  - `pollTransaction(server: rpc.Server, hash: string, opts?: { timeoutMs?: number }): Promise<rpc.Api.GetSuccessfulTransactionResponse>`
  - `POLICY_PRESETS` (`api-researcher`, `strict-single-call`, `daily-ops`)
  - `BellGuardClient` class (`deployAccount`, `getPqStatus`, `getAgent`, `addAgent`, `revokeAgent`, `freeze`, `unfreeze`, `rotateMaster`, `agentTransfer`)
  - `fetchWithMppBellGuard(url: string, opts: { client: BellGuardClient; agentKeypair: Keypair; feePayerSecret: string }): Promise<{ status: number; paidTxHash?: string; data?: unknown; error?: DecodedError }>` (uses `@stellar/mpp` challenge parser + `BellGuardClient.agentTransfer` C-account auth signing adapter).

- [ ] **Step 1: Write failing Vitest tests across all 5 SDK test files**

- `ml_dsa65.test.ts`: asserts `publicKey.length === 1952`, `signature.length === 3309`, `pkHash.length === 32`, verify passes on matching payload+context and fails on tampered payload or wrong context.
- `keystore.test.ts`: encrypt + decrypt round-trip preserves exact bytes; wrong passphrase throws.
- `auth-builder.test.ts`: produces valid `xdr.SorobanAuthorizationEntry` carrying `AuthSignature::Master` (1952B + 3309B ScVal bytes) and `AuthSignature::Agent` (32B + 64B ScVal bytes).
- `rpc-poller.test.ts`: retries `NOT_FOUND` until `SUCCESS`; throws explicit timeout error after bounded `timeoutMs`; maps `Error(Contract, #11)` to `PerTxLimitExceeded`.
- `mpp-client.test.ts`: handles HTTP `402` challenge using `@stellar/mpp` challenge headers, triggers `agentTransfer`, retries with payment credential header, and returns decoded contract error without retrying when `__check_auth` rejects.

- [ ] **Step 2: Run `pnpm --filter @bellguard/sdk test` to confirm failure**

Run: `pnpm --filter @bellguard/sdk test`
Expected: FAIL (modules missing).

- [ ] **Step 3: Implement SDK modules cleanly**

Follow exact signatures in **Interfaces**. Probe `@stellar/mpp` types during implementation: use `@stellar/mpp` challenge/header parsing and wire format directly, delegating Soroban `C...` auth-entry signing to `signAuthEntryAsAgent` so custom smart accounts settle directly.

- [ ] **Step 4: Run SDK tests and typecheck**

Run: `pnpm --filter @bellguard/sdk typecheck && pnpm --filter @bellguard/sdk test`
Expected: PASS (0 type errors, all 5 test suites green).

- [ ] **Step 5: Commit**

```bash
git add packages/sdk
git commit -m "feat(sdk): implement @bellguard/sdk with ML-DSA-65, C-account auth, and @stellar/mpp client"
```

---

### Task 6: Next.js Backend Routes (Relayer, `@stellar/mpp` 402 Paid API, Agent Runner + BYOK LLM)

**Files:**
- Create: `apps/web/package.json`
- Create: `apps/web/next.config.ts`
- Create: `apps/web/tsconfig.json`
- Create: `apps/web/src/lib/server-relayer.ts`
- Create: `apps/web/src/app/api/relayer/route.ts`
- Create: `apps/web/src/app/api/mpp/market-brief/route.ts`
- Create: `apps/web/src/app/api/agent/run/route.ts`
- Test: `apps/web/src/app/api/__tests__/mpp-route.test.ts`
- Test: `apps/web/src/app/api/__tests__/agent-route.test.ts`

**Interfaces:**
- Consumes: `@bellguard/sdk`, `@stellar/mpp`, `mppx`, `deployments/testnet.json`.
- Produces:
  - `POST /api/relayer`: `{ action: "fund-relayer" | "deploy-account" | "mint-busd" | "submit-signed-auth", ... }`: auto-provisions an ephemeral Testnet Friendbot fee-payer if `RELAYER_SECRET_KEY` is unset (zero setup for local judges), sponsors Soroban gas, and never touches the user's ML-DSA-65 secret key.
  - `GET /api/mpp/market-brief`: returns HTTP `402 Payment Required` with `@stellar/mpp` Charge challenge (`amount = 0.50 bUSD`, `token = BUSD_CONTRACT_ID`, `recipient = MERCHANT_ADDRESS`, `network = stellar:testnet`). When called with payment proof (`Authorization: Payment ...` / tx hash), verifies the real Stellar Testnet transaction via Soroban RPC (checking `SUCCESS`, recipient, token contract, amount `>= 0.50 bUSD`, and replay-protection set) before returning HTTP `200` with live market brief JSON + explorer link.
  - `POST /api/agent/run`:
    - `mode: "scenario"`: executes real live Testnet scenario (`legit-mpp` | `overspend-50` | `unauthorized-merchant` | `self-escalation-add-agent`) using the caller's ephemeral agent keypair and returns real tx hash or decoded Soroban contract error (`#8`, `#10`, `#11`, `#6`, `#3`).
    - `mode: "llm"`: optional BYOK Gemini/OpenAI tool-calling loop exposing two tools (`pay_mpp_endpoint`, `transfer_tokens`) so users can run real prompt-injection attacks against their BellGuard account; rejects cleanly with HTTP `400` if no key supplied in `llm` mode without affecting `scenario` mode.

- [ ] **Step 1: Write failing route tests (`mpp-route.test.ts`, `agent-route.test.ts`)**

- `mpp-route.test.ts`: asserts unpaid `GET /api/mpp/market-brief` returns `402` with MPP challenge headers; invalid/unconfirmed tx hash returns `402`; valid mocked RPC `SUCCESS` transfer to merchant returns `200`; replaying the same tx hash returns `402`.
- `agent-route.test.ts`: asserts `mode: "llm"` without `apiKey` returns `400`; `mode: "scenario"` returns structured `{ scenario, allowed, txHash, errorCode, errorName, explorerUrl }`.

- [ ] **Step 2: Run web API tests to confirm failure**

Run: `pnpm --filter web test`
Expected: FAIL (routes missing).

- [ ] **Step 3: Implement Next.js config, `server-relayer.ts`, and the 3 API routes**

Ensure `next.config.ts` transpiles `@bellguard/sdk` cleanly (`transpilePackages: ["@bellguard/sdk"]`). Ensure zero secrets are logged or persisted to disk.

- [ ] **Step 4: Run web API tests and typecheck**

Run: `pnpm --filter web typecheck && pnpm --filter web test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/web/package.json apps/web/next.config.ts apps/web/tsconfig.json apps/web/src/lib apps/web/src/app/api
git commit -m "feat(web): add Testnet relayer, @stellar/mpp 402 paid API, and agent runner routes"
```

---

### Task 7: Next.js Interactive Workbench UI (`BhigC/UI-templates` + `/impeccable` Operate Craft Floor)

**Files:**
- Create: `apps/web/src/styles/tokens.css`
- Create: `apps/web/src/styles/global.css`
- Create: `apps/web/src/app/layout.tsx`
- Create: `apps/web/src/app/page.tsx`
- Create: `apps/web/src/components/Navbar.tsx`
- Create: `apps/web/src/components/VaultSetupBanner.tsx`
- Create: `apps/web/src/components/PqStatusAside.tsx`
- Create: `apps/web/src/components/AgentPolicyPanel.tsx`
- Create: `apps/web/src/components/AttackBenchPanel.tsx`
- Create: `apps/web/src/components/LlmDrawer.tsx`
- Create: `apps/web/src/components/Footer.tsx`

**Interfaces:**
- Consumes: `@bellguard/sdk` (`generateMlDsa65Keypair`, `encryptKeystore`, `decryptKeystore`, `signAuthEntryAsMaster`, `POLICY_PRESETS`), `/api/relayer`, `/api/mpp/market-brief`, `/api/agent/run`, optional `@stellar/freighter-api` (Varial) for extra funding, and the exact CSS tokens and layout system from `BhigC/UI-templates`.
- Produces: complete interactive workbench inheriting `BhigC/UI-templates`'s exact palette (`#ffd209`, `#ffffff`, `#f2efec`, `#000000`), `Space Grotesk` + `JetBrains Mono` typography, sticky hide-on-scroll `69px` navbar, `720px + 360px` (`96px` gap) 2-column workbench + sticky right PQ inspector card, warm `#f2efec` preset/scenario grids, yellow radial light-leak frosted-glass vault launch banner, hairline Testnet tx receipt rows, and faded giant `BELLGUARD` footer wordmark.

- [ ] **Step 1: Port exact `tokens.css` & `global.css` from `BhigC/UI-templates` and wire `Space Grotesk` + `JetBrains Mono` in `layout.tsx`**

- Load `Space Grotesk` (300, 400, 500, 700) and `JetBrains Mono` (400, 500) via `next/font/google` mapped to `--font-sans` and `--font-mono`.
- Port exact CSS variables from `BhigC/UI-templates` (`tokens.css`) and layout classes (`global.css`), plus themed `::selection` (`#fff6cc` / `#000000`), custom caret, `font-variant-numeric: tabular-nums` on balances/limits/hashes, and responsive breakpoints (`1120px`, `960px`, `640px`).
- Enforce Impeccable craft floor: NO eyebrow/kicker labels above page or section headings; crisp `lucide-react` icons only; zero emoji icons; zero gradient text; complete hover/focus/disabled/loading/error button and form states.

- [ ] **Step 2: Build `Navbar.tsx`, `VaultSetupBanner.tsx`, `PqStatusAside.tsx`, and `Footer.tsx`**

- `Navbar.tsx`: exact `BhigC/UI-templates` hide-on-scroll `69px` sticky bar (`BELLGUARD` uppercase 700 `0.14em` tracking, section nav links: Workbench / Policy / Attack Bench / Receipts, right secondary `#000000` "Testnet Status" + primary `#ffd209` "Launch Vault" CTA, responsive mobile drawer).
- `VaultSetupBanner.tsx`: signature `.newsletter-banner` warm yellow radial light-leak + frosted `.glass-card` (1px specular border) housing the 60-second **"Launch Quantum Vault"** one-click setup (in-browser FIPS 204 ML-DSA-65 keygen -> `bellguard-factory` deploy -> `100 bUSD` faucet mint -> downloadable AES-GCM encrypted JSON backup + restore file input + optional Varial connect), clearly labeled as a Testnet demo keystore.
- `PqStatusAside.tsx`: exact `360px` sticky `.aside-card` (`top: 96px`, `32px` padding, `1px solid #dcd9d5`, `8px` radius) polling live `get_pq_status()` from Testnet: displays `ML-DSA-65 (FIPS 204)`, `32-byte PK Hash` (with copy button), `Classical Admin: FALSE`, `Account State` (Active / Frozen), `Active Agents`, `Max Classical Exposure` in `bUSD`, and one-click **Emergency Freeze / Unfreeze (ML-DSA-65)** kill switch.
- `Footer.tsx`: exact 5-column `.footer-grid` (Protocol 30 links, Contract IDs, Resources) + full-width faded `BELLGUARD` SVG wordmark.

- [ ] **Step 3: Build `AgentPolicyPanel.tsx`, `AttackBenchPanel.tsx`, and `LlmDrawer.tsx`**

- `AgentPolicyPanel.tsx`: warm `#f2efec` 3-column `.related-grid` cards for one-click **Policy Presets** (`API Researcher`, `Strict Single-Call`, `Daily Ops`) + clean inline 6-rule editor + **"Authorize Agent (ML-DSA-65)"** button + active agent table with remaining 24h budget bar and per-agent **Revoke (ML-DSA-65)** button.
- `AttackBenchPanel.tsx`: 4 live Testnet scenario cards (`#f2efec` surface) + hairline `.article-links` receipt log linking every confirmed Testnet transaction directly to Stellar Expert and displaying decoded Soroban contract errors (`#11 PerTxLimitExceeded`, `#10 RecipientNotAllowed`, `#8 MethodNotAllowed`, `#6 AgentRevoked`, `#3 AccountFrozen`) in `#000000` monospace payload blocks (`--code-surface`).
- `LlmDrawer.tsx`: clean collapsible section inside the main column (not a modal!) for optional BYOK Gemini/OpenAI live prompt-injection testing with one-click malicious prompt injection preset.

- [ ] **Step 4: Build production bundle and verify zero build/type errors**

Run: `pnpm --filter web typecheck && pnpm --filter web build`
Expected: Clean Next.js production build with exit code 0.

- [ ] **Step 5: Commit**

```bash
git add apps/web/src/styles apps/web/src/app/layout.tsx apps/web/src/app/page.tsx apps/web/src/components
git commit -m "feat(web): build BellGuard workbench using BhigC/UI-templates design system"
```

---

### Task 8: One-Command CLI Verifier (`pnpm verify:testnet`), Judge Docs (`README.md`, `AGENTS.md`) & Vercel Deployment

**Files:**
- Create: `scripts/verify-testnet.ts`
- Create: `README.md`
- Create: `AGENTS.md`

**Interfaces:**
- Consumes: `@bellguard/sdk`, `deployments/testnet.json`, live Next.js server or direct RPC.
- Produces: reproducible end-to-end live Testnet proof table, judge-proof `README.md` + `AGENTS.md`, and live Vercel URL.

- [ ] **Step 1: Implement `scripts/verify-testnet.ts`**

Replays the complete lifecycle against live Stellar Protocol 30 Testnet:
1. Generates fresh ML-DSA-65 master keypair + Ed25519 agent keypair.
2. Funds an ephemeral Friendbot fee-payer, deploys an isolated BellGuard account via `bellguard-factory`, and mints `100 bUSD`.
3. Signs `add_agent` with ML-DSA-65 (`max_per_tx = 5 bUSD`, `window_limit = 10 bUSD`, `allowed_tokens = [bUSD]`, `allowed_recipients = [merchant]`).
4. Runs all 4 scenarios live on Testnet:
   - Legit `$0.50 bUSD` transfer -> prints `PASS` + Stellar Expert tx URL.
   - Overspend `$50 bUSD` -> asserts `Error(Contract, #11)` (`PerTxLimitExceeded`).
   - Unauthorized recipient / `add_agent` by agent -> asserts `#10` (`RecipientNotAllowed`) and `#8` (`MethodNotAllowed`).
   - ML-DSA-65 `revoke_agent` -> prints `PASS` + Stellar Expert tx URL -> replays legit `$0.50` -> asserts `#6` (`AgentRevoked`).
5. Queries `get_pq_status()` and asserts `scheme === "ML_DSA_65"` and `classical_admin === false`.
6. Prints a clean Markdown verification table with all real Contract IDs and tx hashes.

- [ ] **Step 2: Run live end-to-end verification against Stellar Testnet**

Run: `pnpm verify:testnet`
Expected: Exit code 0 with real Contract IDs, live Stellar Expert links, and all 4 scenarios verified.

- [ ] **Step 3: Write `README.md` and `AGENTS.md` (no AI slop)**

- `README.md`:
  - Concrete 2-sentence summary + architecture diagram (Cold ML-DSA-65 Core -> `__check_auth` -> Hot Bounded Ed25519 Agent -> `@stellar/mpp`).
  - Live Vercel URL + Demo Video link placeholder (to fill once recorded).
  - Exact deployed Protocol 30 Testnet Contract IDs (`bellguard-factory`, `bellguard-usd`, sample `bellguard-account`) + verified Testnet tx hashes from Step 2.
  - One-command local quickstart (`pnpm install && pnpm dev` and `pnpm verify:testnet`).
  - Honest status section (browser keystore is Testnet-only; BYOK LLM mode is optional; zero mocked on-chain calls).
- `AGENTS.md`: exact commands for automated judge agents to install, run `cargo test --workspace`, run `pnpm test`, and run `pnpm verify:testnet`.

- [ ] **Step 4: Run full verification gate and secret scan**

Run:
```bash
cargo test --workspace
pnpm typecheck
pnpm test
pnpm --filter web build
git grep -E "(S[A-Z2-7]{55}|AIza|sk-[a-zA-Z0-9]{20,})" || echo "NO_SECRETS_FOUND"
```
Expected: All tests and builds PASS, `NO_SECRETS_FOUND` printed.

- [ ] **Step 5: Commit & deploy to Vercel**

```bash
git add scripts/verify-testnet.ts README.md AGENTS.md
git commit -m "docs: add live Testnet verifier, README, and AGENTS.md for Full Orbit submission"
```
Deploy `apps/web` to Vercel with `NEXT_PUBLIC_STELLAR_RPC_URL`, `NEXT_PUBLIC_FACTORY_CONTRACT_ID`, `NEXT_PUBLIC_BUSD_CONTRACT_ID`, and `MERCHANT_ADDRESS` configured, then test the 60-second onboarding flow on the live production URL before submitting on DoraHacks.
