#![cfg(test)]

extern crate std;

use soroban_sdk::{testutils::EnvTestConfig, Address, BytesN, Env, Symbol};

use crate::{BellGuardFactory, BellGuardFactoryClient};

mod account_wasm {
    soroban_sdk::contractimport!(
        file = "../../target/wasm32v1-none/release/bellguard_account.wasm"
    );
}

fn test_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

#[test]
fn test_deploy_account_initializes_master_hash_and_returns_pq_status() {
    let env = test_env();
    let wasm_hash = env.deployer().upload_contract_wasm(account_wasm::WASM);

    let factory_id = env.register(BellGuardFactory, (&wasm_hash,));
    let factory = BellGuardFactoryClient::new(&env, &factory_id);

    assert_eq!(factory.wasm_hash(), wasm_hash);

    let salt_a = BytesN::from_array(&env, &[0x11; 32]);
    let master_hash_a = BytesN::from_array(&env, &[0xAA; 32]);
    let account_a: Address = factory.deploy_account(&salt_a, &master_hash_a);

    let salt_b = BytesN::from_array(&env, &[0x22; 32]);
    let master_hash_b = BytesN::from_array(&env, &[0xBB; 32]);
    let account_b: Address = factory.deploy_account(&salt_b, &master_hash_b);

    assert_ne!(account_a, account_b);

    let client_a = account_wasm::Client::new(&env, &account_a);
    let status_a = client_a.get_pq_status();
    assert_eq!(status_a.scheme, Symbol::new(&env, "ML_DSA_65"));
    assert_eq!(status_a.master_pk_hash, master_hash_a);
    assert!(!status_a.classical_admin);
    assert!(!status_a.frozen);
    assert_eq!(status_a.active_agent_count, 0);
    assert_eq!(status_a.max_classical_exposure, 0);

    let client_b = account_wasm::Client::new(&env, &account_b);
    let status_b = client_b.get_pq_status();
    assert_eq!(status_b.scheme, Symbol::new(&env, "ML_DSA_65"));
    assert_eq!(status_b.master_pk_hash, master_hash_b);
    assert!(!status_b.classical_admin);
    assert!(!status_b.frozen);
    assert_eq!(status_b.active_agent_count, 0);
    assert_eq!(status_b.max_classical_exposure, 0);
}

#[test]
#[should_panic]
fn test_deploy_account_rejects_duplicate_salt() {
    let env = test_env();
    let wasm_hash = env.deployer().upload_contract_wasm(account_wasm::WASM);
    let factory_id = env.register(BellGuardFactory, (&wasm_hash,));
    let factory = BellGuardFactoryClient::new(&env, &factory_id);

    let salt = BytesN::from_array(&env, &[0x33; 32]);
    let master_hash = BytesN::from_array(&env, &[0xCC; 32]);
    factory.deploy_account(&salt, &master_hash);
    factory.deploy_account(&salt, &master_hash);
}
