#![no_std]

#[cfg(test)]
mod test;

use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, ContractExecutable, Env};

const LEDGER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = LEDGER_DAY * 7;
const TTL_EXTEND_TO: u32 = LEDGER_DAY * 30;

/// Instance storage keys for `BellGuardFactory`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    AccountWasmHash,
}

fn bump_instance(env: &Env) {
    let extend_to = TTL_EXTEND_TO.min(env.storage().max_ttl());
    let threshold = TTL_THRESHOLD.min(extend_to);
    if extend_to > 0 {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

/// Factory contract that atomically deploys and initializes `BellGuardAccount` instances.
#[contract]
pub struct BellGuardFactory;

#[contractimpl]
impl BellGuardFactory {
    /// Stores the compiled `bellguard-account` WASM hash used for account deployments.
    pub fn __constructor(env: Env, account_wasm_hash: BytesN<32>) {
        if env.storage().instance().has(&DataKey::AccountWasmHash) {
            panic!("factory already initialized");
        }
        env.storage()
            .instance()
            .set(&DataKey::AccountWasmHash, &account_wasm_hash);
        bump_instance(&env);
    }

    /// Atomically deploys and initializes a `BellGuardAccount` using `salt` and `master_pk_hash`.
    pub fn deploy_account(env: Env, salt: BytesN<32>, master_pk_hash: BytesN<32>) -> Address {
        let wasm_hash = Self::wasm_hash(env.clone());
        env.deployer()
            .with_current_contract(salt)
            .deploy_contract(ContractExecutable::Wasm(wasm_hash), (master_pk_hash,))
    }

    /// Returns the `bellguard-account` WASM hash configured on this factory.
    pub fn wasm_hash(env: Env) -> BytesN<32> {
        let hash: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::AccountWasmHash)
            .expect("factory not initialized");
        bump_instance(&env);
        hash
    }
}
