#![cfg(test)]

extern crate std;

use ed25519_dalek::{Signer as EdSigner, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token, vec,
    xdr::{self, WriteXdr as _},
    Address, Bytes, BytesN, Env, IntoVal, String, TryFromVal, Val, Vec,
};

use crate::{BellGuardUsd, BellGuardUsdClient};

mod account_wasm {
    soroban_sdk::contractimport!(
        file = "../../target/wasm32v1-none/release/bellguard_account.wasm"
    );
}

const ML_DSA_CONTEXT: &[u8] = b"bellguard:v1:ml-dsa-65";

fn test_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

fn build_signed_auth_entry<F>(
    env: &Env,
    account: &Address,
    contract_id: &Address,
    fn_name: &str,
    args: Vec<Val>,
    nonce: i64,
    signer_fn: F,
) -> xdr::SorobanAuthorizationEntry
where
    F: FnOnce(&BytesN<32>) -> account_wasm::AuthSignature,
{
    let sc_args: xdr::VecM<xdr::ScVal> = args.into();
    let root_invocation = xdr::SorobanAuthorizedInvocation {
        function: xdr::SorobanAuthorizedFunction::ContractFn(xdr::InvokeContractArgs {
            contract_address: contract_id.clone().into(),
            function_name: xdr::ScSymbol(xdr::StringM::try_from(fn_name).unwrap()),
            args: sc_args,
        }),
        sub_invocations: xdr::VecM::default(),
    };
    let expiration = env.ledger().sequence() + 1000;
    let network_id = xdr::Hash(env.ledger().network_id().to_array());
    let preimage =
        xdr::HashIdPreimage::SorobanAuthorization(xdr::HashIdPreimageSorobanAuthorization {
            network_id,
            invocation: root_invocation.clone(),
            nonce,
            signature_expiration_ledger: expiration,
        });
    let mut buf = std::vec::Vec::new();
    preimage
        .write_xdr(&mut xdr::Limited::new(&mut buf, xdr::Limits::none()))
        .unwrap();
    let payload = env
        .crypto()
        .sha256(&Bytes::from_slice(env, &buf))
        .to_bytes();
    let auth_sig = signer_fn(&payload);
    let sig_val: Val = auth_sig.into_val(env);
    let sig_scval = xdr::ScVal::try_from_val(env, &sig_val).unwrap();
    xdr::SorobanAuthorizationEntry {
        credentials: xdr::SorobanCredentials::Address(xdr::SorobanAddressCredentials {
            address: account.clone().into(),
            nonce,
            signature_expiration_ledger: expiration,
            signature: sig_scval,
        }),
        root_invocation,
    }
}

#[test]
fn test_faucet_mint_and_transfer_triggers_custom_account_auth() {
    let env = test_env();
    env.ledger().set_timestamp(100);

    // Deploy BellGuardUsd token with 7 decimals.
    let name = String::from_str(&env, "BellGuard USD");
    let symbol = String::from_str(&env, "bUSD");
    let usd_id = env.register(BellGuardUsd, (&name, &symbol, &7u32));
    let usd = BellGuardUsdClient::new(&env, &usd_id);

    assert_eq!(usd.name(), name);
    assert_eq!(usd.symbol(), symbol);
    assert_eq!(usd.decimals(), 7);

    // Deploy real BellGuardAccount WASM with an ML-DSA-65 master key commitment.
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
    let pk_bytes = pk.into_bytes();
    let master_pk = BytesN::from_array(&env, &pk_bytes);
    let master_hash = env
        .crypto()
        .sha256(&Bytes::from_slice(&env, &pk_bytes))
        .to_bytes();

    let account_id = env.register(account_wasm::WASM, (&master_hash,));
    let account = account_wasm::Client::new(&env, &account_id);
    let merchant = Address::generate(&env);

    // Mint 1,000 bUSD via the faucet to the smart account.
    let mint_amount: i128 = 10_000_000_000;
    usd.mint(&account_id, &mint_amount);
    assert_eq!(usd.balance(&account_id), mint_amount);

    // Authorize an Ed25519 agent using a real ML-DSA-65 Master signature.
    let agent_sk = SigningKey::from_bytes(&[0x77; 32]);
    let agent_pk = BytesN::from_array(&env, &agent_sk.verifying_key().to_bytes());
    let policy = account_wasm::AgentPolicy {
        max_per_tx: 500_0000000,
        window_limit: 800_0000000,
        window_secs: 60,
        expires_at: 10_000,
        allowed_tokens: vec![&env, usd_id.clone()],
        allowed_recipients: vec![&env, merchant.clone()],
    };

    let add_entry = build_signed_auth_entry(
        &env,
        &account_id,
        &account_id,
        "add_agent",
        vec![&env, agent_pk.into_val(&env), policy.into_val(&env)],
        1,
        |payload| {
            let sig_bytes = sk.try_sign(&payload.to_array(), ML_DSA_CONTEXT).unwrap();
            account_wasm::AuthSignature::Master(
                master_pk.clone(),
                BytesN::from_array(&env, &sig_bytes),
            )
        },
    );
    env.set_auths(&[add_entry]);
    account.add_agent(&agent_pk, &policy);

    // Execute bUSD transfer signed by the delegated Ed25519 agent — triggers account.__check_auth natively.
    let transfer_amount: i128 = 250_0000000;
    let transfer_entry = build_signed_auth_entry(
        &env,
        &account_id,
        &usd_id,
        "transfer",
        vec![
            &env,
            account_id.into_val(&env),
            merchant.into_val(&env),
            transfer_amount.into_val(&env),
        ],
        2,
        |payload| {
            let sig = agent_sk.sign(&payload.to_array()).to_bytes();
            account_wasm::AuthSignature::Agent(agent_pk.clone(), BytesN::from_array(&env, &sig))
        },
    );
    env.set_auths(&[transfer_entry]);
    usd.transfer(&account_id, &merchant, &transfer_amount);

    assert_eq!(usd.balance(&account_id), 750_0000000);
    assert_eq!(usd.balance(&merchant), 250_0000000);
    assert_eq!(
        account.get_agent(&agent_pk).unwrap().spent_in_window,
        transfer_amount
    );
}

#[test]
#[should_panic]
fn test_faucet_rejects_mint_above_1000_busd() {
    let env = test_env();
    let name = String::from_str(&env, "BellGuard USD");
    let symbol = String::from_str(&env, "bUSD");
    let usd_id = env.register(BellGuardUsd, (&name, &symbol, &7u32));
    let usd = BellGuardUsdClient::new(&env, &usd_id);

    let recipient = Address::generate(&env);
    usd.mint(&recipient, &10_000_000_001);
}

#[test]
#[should_panic]
fn test_faucet_rejects_zero_mint() {
    let env = test_env();
    let name = String::from_str(&env, "BellGuard USD");
    let symbol = String::from_str(&env, "bUSD");
    let usd_id = env.register(BellGuardUsd, (&name, &symbol, &7u32));
    let usd = BellGuardUsdClient::new(&env, &usd_id);

    let recipient = Address::generate(&env);
    usd.mint(&recipient, &0);
}

#[test]
#[should_panic]
fn test_transfer_rejects_zero_amount() {
    let env = test_env();
    env.mock_all_auths();
    let name = String::from_str(&env, "BellGuard USD");
    let symbol = String::from_str(&env, "bUSD");
    let usd_id = env.register(BellGuardUsd, (&name, &symbol, &7u32));
    let usd = BellGuardUsdClient::new(&env, &usd_id);

    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    usd.mint(&alice, &100_0000000);
    usd.transfer(&alice, &bob, &0);
}

#[test]
fn test_sep41_approve_transfer_from_burn_and_token_client_compat() {
    let env = test_env();
    env.mock_all_auths();
    env.ledger().set_sequence_number(10);

    let name = String::from_str(&env, "BellGuard USD");
    let symbol = String::from_str(&env, "bUSD");
    let usd_id = env.register(BellGuardUsd, (&name, &symbol, &7u32));
    let usd = BellGuardUsdClient::new(&env, &usd_id);
    let sep41 = token::Client::new(&env, &usd_id);

    let alice = Address::generate(&env);
    let spender = Address::generate(&env);
    let bob = Address::generate(&env);

    usd.mint(&alice, &500_0000000);
    assert_eq!(sep41.balance(&alice), 500_0000000);
    assert_eq!(sep41.name(), name);
    assert_eq!(sep41.symbol(), symbol);
    assert_eq!(sep41.decimals(), 7);

    sep41.approve(&alice, &spender, &200_0000000, &50);
    assert_eq!(sep41.allowance(&alice, &spender), 200_0000000);

    sep41.transfer_from(&spender, &alice, &bob, &120_0000000);
    assert_eq!(sep41.balance(&alice), 380_0000000);
    assert_eq!(sep41.balance(&bob), 120_0000000);
    assert_eq!(sep41.allowance(&alice, &spender), 80_0000000);

    sep41.burn_from(&spender, &alice, &30_0000000);
    assert_eq!(sep41.balance(&alice), 350_0000000);
    assert_eq!(sep41.allowance(&alice, &spender), 50_0000000);

    sep41.burn(&bob, &20_0000000);
    assert_eq!(sep41.balance(&bob), 100_0000000);

    // Expired allowance reads as zero.
    env.ledger().set_sequence_number(51);
    assert_eq!(sep41.allowance(&alice, &spender), 0);
}
