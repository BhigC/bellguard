#![cfg(test)]

extern crate std;

use core::panic::AssertUnwindSafe;
use ed25519_dalek::{Signer as EdSigner, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use soroban_sdk::{
    auth::{
        Context, ContractContext, CreateContractHostFnContext,
        CreateContractWithConstructorHostFnContext,
    },
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token, vec,
    xdr::{self, WriteXdr as _},
    Address, Bytes, BytesN, ContractExecutable, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};

fn test_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

use crate::{
    AgentPolicy, AuthSignature, BellGuardAccount, BellGuardAccountClient, Error, ML_DSA_CONTEXT,
};

fn generate_master_keypair(
    env: &Env,
    seed: u8,
) -> (ml_dsa_65::PrivateKey, BytesN<1952>, BytesN<32>) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    let pk_bytes = pk.into_bytes();
    assert_eq!(pk_bytes.len(), 1952);
    let pk_n = BytesN::from_array(env, &pk_bytes);
    let pk_hash = env
        .crypto()
        .sha256(&Bytes::from_slice(env, &pk_bytes))
        .to_bytes();
    (sk, pk_n, pk_hash)
}

fn sign_master(
    env: &Env,
    pk: &BytesN<1952>,
    sk: &ml_dsa_65::PrivateKey,
    payload: &BytesN<32>,
    context: &[u8],
) -> AuthSignature {
    let sig_bytes = sk.try_sign(&payload.to_array(), context).unwrap();
    assert_eq!(sig_bytes.len(), 3309);
    AuthSignature::Master(pk.clone(), BytesN::from_array(env, &sig_bytes))
}

fn generate_agent_keypair(env: &Env, seed: u8) -> (SigningKey, BytesN<32>) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = BytesN::from_array(env, &sk.verifying_key().to_bytes());
    (sk, pk)
}

fn sign_agent(env: &Env, sk: &SigningKey, payload: &BytesN<32>) -> AuthSignature {
    let sig = sk.sign(&payload.to_array()).to_bytes();
    AuthSignature::Agent(
        BytesN::from_array(env, &sk.verifying_key().to_bytes()),
        BytesN::from_array(env, &sig),
    )
}

fn transfer_context(
    env: &Env,
    token: &Address,
    from: &Address,
    to: &Address,
    amount: i128,
) -> Context {
    Context::Contract(ContractContext {
        contract: token.clone(),
        fn_name: Symbol::new(env, "transfer"),
        args: vec![
            env,
            from.into_val(env),
            to.into_val(env),
            amount.into_val(env),
        ],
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
    F: FnOnce(&BytesN<32>) -> AuthSignature,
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

fn default_policy(env: &Env, token: &Address, recipient: &Address) -> AgentPolicy {
    AgentPolicy {
        max_per_tx: 500,
        window_limit: 1_000,
        window_secs: 60,
        expires_at: 10_000,
        allowed_tokens: vec![env, token.clone()],
        allowed_recipients: vec![env, recipient.clone()],
    }
}

#[test]
fn test_master_mldsa65_auth_succeeds_and_wrong_hash_fails() {
    // Assert exact discriminant mapping 1..=15.
    assert_eq!(Error::AlreadyInitialized as u32, 1);
    assert_eq!(Error::NotInitialized as u32, 2);
    assert_eq!(Error::AccountFrozen as u32, 3);
    assert_eq!(Error::InvalidMasterKeyHash as u32, 4);
    assert_eq!(Error::AgentNotFound as u32, 5);
    assert_eq!(Error::AgentRevoked as u32, 6);
    assert_eq!(Error::AgentExpired as u32, 7);
    assert_eq!(Error::MethodNotAllowed as u32, 8);
    assert_eq!(Error::TokenNotAllowed as u32, 9);
    assert_eq!(Error::RecipientNotAllowed as u32, 10);
    assert_eq!(Error::PerTxLimitExceeded as u32, 11);
    assert_eq!(Error::WindowLimitExceeded as u32, 12);
    assert_eq!(Error::InvalidPolicy as u32, 13);
    assert_eq!(Error::UnsupportedContext as u32, 14);
    assert_eq!(Error::InvalidTransferArgs as u32, 15);

    let env = test_env();
    // Use real OS-RNG FIPS 204 ML-DSA-65 keygen here to verify exact key/signature byte lengths.
    let (pk_os, sk) = ml_dsa_65::try_keygen().unwrap();
    let pk_bytes = pk_os.into_bytes();
    assert_eq!(pk_bytes.len(), 1952);
    let pk = BytesN::from_array(&env, &pk_bytes);
    let master_hash = env
        .crypto()
        .sha256(&Bytes::from_slice(&env, &pk_bytes))
        .to_bytes();

    let account = env.register(BellGuardAccount, (master_hash.clone(),));
    let payload = BytesN::from_array(&env, &[7u8; 32]);
    let contexts = vec![
        &env,
        Context::Contract(ContractContext {
            contract: account.clone(),
            fn_name: Symbol::new(&env, "freeze"),
            args: vec![&env],
        }),
    ];

    // Valid ML-DSA-65 signature with ML_DSA_CONTEXT passes.
    let valid_sig = sign_master(&env, &pk, &sk, &payload, ML_DSA_CONTEXT);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            valid_sig.clone().into_val(&env),
            &contexts,
        ),
        Ok(())
    );

    // Wrong FIPS 204 context fails host crypto verification.
    let wrong_ctx_sig = sign_master(&env, &pk, &sk, &payload, b"wrong-context");
    assert!(env
        .try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            wrong_ctx_sig.into_val(&env),
            &contexts,
        )
        .is_err());

    // Tampered payload hash fails host crypto verification.
    let tampered_payload = BytesN::from_array(&env, &[8u8; 32]);
    assert!(env
        .try_invoke_contract_check_auth::<Error>(
            &account,
            &tampered_payload,
            valid_sig.into_val(&env),
            &contexts,
        )
        .is_err());

    // Wrong master public key hash returns #4 InvalidMasterKeyHash.
    let (wrong_sk, wrong_pk, _) = generate_master_keypair(&env, 99);
    let wrong_hash_sig = sign_master(&env, &wrong_pk, &wrong_sk, &payload, ML_DSA_CONTEXT);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            wrong_hash_sig.into_val(&env),
            &contexts,
        ),
        Err(Ok(Error::InvalidMasterKeyHash))
    );

    // Re-initialization fails with #1 AlreadyInitialized.
    let reinit_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        env.as_contract(&account, || {
            BellGuardAccount::__constructor(env.clone(), master_hash.clone());
        });
    }));
    let panic_payload = reinit_res.expect_err("re-initialization must panic");
    let panic_msg = panic_payload
        .downcast_ref::<std::string::String>()
        .map(std::string::String::as_str)
        .or_else(|| panic_payload.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        panic_msg.contains("Error(Contract, #1)"),
        "unexpected re-init panic: {panic_msg}"
    );

    // Missing initialization fails with #2 NotInitialized.
    let env_uninit = test_env();
    let master_hash_uninit = BytesN::from_array(&env_uninit, &master_hash.to_array());
    let uninit_account = env_uninit.register(BellGuardAccount, (master_hash_uninit,));
    env_uninit.as_contract(&uninit_account, || {
        env_uninit
            .storage()
            .instance()
            .remove(&crate::storage::DataKey::MasterPkHash);
    });
    let pk_uninit = BytesN::from_array(&env_uninit, &pk_bytes);
    let payload_uninit = BytesN::from_array(&env_uninit, &payload.to_array());
    let uninit_sig = sign_master(
        &env_uninit,
        &pk_uninit,
        &sk,
        &payload_uninit,
        ML_DSA_CONTEXT,
    );
    assert_eq!(
        env_uninit.try_invoke_contract_check_auth::<Error>(
            &uninit_account,
            &payload_uninit,
            uninit_sig.into_val(&env_uninit),
            &vec![&env_uninit],
        ),
        Err(Ok(Error::NotInitialized))
    );
}

#[test]
fn test_agent_within_policy_succeeds_and_updates_window_spend() {
    let env = test_env();
    env.ledger().set_timestamp(1_000);

    let (master_sk, master_pk, master_hash) = generate_master_keypair(&env, 1);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);

    let sac_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(sac_admin.clone());
    let token_addr = sac.address();
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 2);

    // Verify invalid policies return #13 InvalidPolicy before adding valid one.
    env.mock_all_auths();
    let mut bad_policy = default_policy(&env, &token_addr, &merchant);
    bad_policy.max_per_tx = 0;
    assert_eq!(
        client.try_add_agent(&agent_pk, &bad_policy),
        Err(Ok(Error::InvalidPolicy))
    );
    bad_policy.max_per_tx = 600;
    bad_policy.window_limit = 500;
    assert_eq!(
        client.try_add_agent(&agent_pk, &bad_policy),
        Err(Ok(Error::InvalidPolicy))
    );
    bad_policy.window_limit = 1_000;
    bad_policy.window_secs = 0;
    assert_eq!(
        client.try_add_agent(&agent_pk, &bad_policy),
        Err(Ok(Error::InvalidPolicy))
    );
    bad_policy.window_secs = 60;
    bad_policy.allowed_tokens = vec![&env];
    assert_eq!(
        client.try_add_agent(&agent_pk, &bad_policy),
        Err(Ok(Error::InvalidPolicy))
    );

    // Fund account on SAC and add valid agent via real ML-DSA-65 auth entry on a clean auth setup.
    token::StellarAssetClient::new(&env, &token_addr).mint(&account, &2_000);
    let policy = default_policy(&env, &token_addr, &merchant);
    let add_entry = build_signed_auth_entry(
        &env,
        &account,
        &account,
        "add_agent",
        vec![&env, agent_pk.into_val(&env), policy.into_val(&env)],
        1,
        |payload| sign_master(&env, &master_pk, &master_sk, payload, ML_DSA_CONTEXT),
    );
    env.set_auths(&[add_entry]);
    client.add_agent(&agent_pk, &policy);

    // Direct __check_auth check updates window spend.
    let payload = BytesN::from_array(&env, &[11u8; 32]);
    let contexts = vec![
        &env,
        transfer_context(&env, &token_addr, &account, &merchant, 400),
    ];
    let agent_sig = sign_agent(&env, &agent_sk, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            agent_sig.into_val(&env),
            &contexts,
        ),
        Ok(())
    );
    assert_eq!(client.get_agent(&agent_pk).unwrap().spent_in_window, 400);

    // Real SAC token.transfer authorized via __check_auth + Ed25519 Agent signature.
    let transfer_entry = build_signed_auth_entry(
        &env,
        &account,
        &token_addr,
        "transfer",
        vec![
            &env,
            account.into_val(&env),
            merchant.into_val(&env),
            250_i128.into_val(&env),
        ],
        2,
        |p| sign_agent(&env, &agent_sk, p),
    );
    env.set_auths(&[transfer_entry]);
    let token_client = token::Client::new(&env, &token_addr);
    token_client.transfer(&account, &merchant, &250);
    assert_eq!(token_client.balance(&merchant), 250);
    assert_eq!(client.get_agent(&agent_pk).unwrap().spent_in_window, 650);
}

#[test]
fn test_agent_exceeding_per_tx_limit_returns_error_11() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 3);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 4);

    let policy = default_policy(&env, &token, &merchant);
    client.add_agent(&agent_pk, &policy);

    let payload = BytesN::from_array(&env, &[12u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);
    let contexts = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 501),
    ];

    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &contexts,
        ),
        Err(Ok(Error::PerTxLimitExceeded))
    );
    assert_eq!(client.get_agent(&agent_pk).unwrap().spent_in_window, 0);
}

#[test]
fn test_agent_exceeding_window_limit_returns_error_12_and_resets_after_window() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 5);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 6);

    let policy = AgentPolicy {
        max_per_tx: 500,
        window_limit: 800,
        window_secs: 60,
        expires_at: 10_000,
        allowed_tokens: vec![&env, token.clone()],
        allowed_recipients: vec![&env, merchant.clone()],
    };
    client.add_agent(&agent_pk, &policy);

    let payload = BytesN::from_array(&env, &[13u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);

    // Spend 500 at t=100.
    let ctx_500 = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 500),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &ctx_500,
        ),
        Ok(())
    );

    // Attempt 400 at t=130 -> 500 + 400 > 800 -> #12 WindowLimitExceeded.
    env.ledger().set_timestamp(130);
    let ctx_400 = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 400),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &ctx_400,
        ),
        Err(Ok(Error::WindowLimitExceeded))
    );

    // Advance past window (100 + 60 = 160) -> window resets, 400 succeeds.
    env.ledger().set_timestamp(160);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &ctx_400,
        ),
        Ok(())
    );
    let updated = client.get_agent(&agent_pk).unwrap();
    assert_eq!(updated.spent_in_window, 400);
    assert_eq!(updated.window_start, 160);
}

#[test]
fn test_agent_blocked_on_unapproved_token_or_recipient_or_method() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 7);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let allowed_token = Address::generate(&env);
    let rogue_token = Address::generate(&env);
    let allowed_merchant = Address::generate(&env);
    let rogue_merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 8);

    let policy = default_policy(&env, &allowed_token, &allowed_merchant);
    client.add_agent(&agent_pk, &policy);

    let payload = BytesN::from_array(&env, &[14u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);

    // Unapproved token -> #9 TokenNotAllowed.
    let bad_token_ctx = vec![
        &env,
        transfer_context(&env, &rogue_token, &account, &allowed_merchant, 100),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &bad_token_ctx,
        ),
        Err(Ok(Error::TokenNotAllowed))
    );

    // Unapproved recipient -> #10 RecipientNotAllowed.
    let bad_recipient_ctx = vec![
        &env,
        transfer_context(&env, &allowed_token, &account, &rogue_merchant, 100),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &bad_recipient_ctx,
        ),
        Err(Ok(Error::RecipientNotAllowed))
    );

    // Unapproved method on allowed token -> #8 MethodNotAllowed.
    let bad_method_ctx = vec![
        &env,
        Context::Contract(ContractContext {
            contract: allowed_token.clone(),
            fn_name: Symbol::new(&env, "approve"),
            args: vec![
                &env,
                account.into_val(&env),
                allowed_merchant.into_val(&env),
                100_i128.into_val(&env),
                1000_u32.into_val(&env),
            ],
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &bad_method_ctx,
        ),
        Err(Ok(Error::MethodNotAllowed))
    );

    // Empty contexts -> #14 UnsupportedContext.
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &vec![&env],
        ),
        Err(Ok(Error::UnsupportedContext))
    );

    // CreateContractHostFn and CreateContractWithCtorHostFn contexts -> #14 UnsupportedContext.
    let deploy_ctx = vec![
        &env,
        Context::CreateContractHostFn(CreateContractHostFnContext {
            executable: ContractExecutable::Wasm(BytesN::from_array(&env, &[2u8; 32])),
            salt: BytesN::from_array(&env, &[1u8; 32]),
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &deploy_ctx,
        ),
        Err(Ok(Error::UnsupportedContext))
    );

    let deploy_ctor_ctx = vec![
        &env,
        Context::CreateContractWithCtorHostFn(CreateContractWithConstructorHostFnContext {
            executable: ContractExecutable::Wasm(BytesN::from_array(&env, &[2u8; 32])),
            salt: BytesN::from_array(&env, &[1u8; 32]),
            constructor_args: vec![&env],
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &deploy_ctor_ctx,
        ),
        Err(Ok(Error::UnsupportedContext))
    );
}

#[test]
fn test_agent_cannot_call_admin_methods_zero_classical_admin() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 9);
    let account = env.register(BellGuardAccount, (master_hash.clone(),));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 10);

    // Even if account itself were listed in allowed_tokens, self-calls are unconditionally blocked.
    let mut policy = default_policy(&env, &token, &merchant);
    policy.allowed_tokens.push_back(account.clone());
    client.add_agent(&agent_pk, &policy);

    let payload = BytesN::from_array(&env, &[15u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);

    let admin_methods = [
        (
            "add_agent",
            vec![&env, agent_pk.into_val(&env), policy.into_val(&env)],
        ),
        ("revoke_agent", vec![&env, agent_pk.into_val(&env)]),
        ("freeze", vec![&env]),
        ("unfreeze", vec![&env]),
        ("rotate_master", vec![&env, master_hash.into_val(&env)]),
    ];

    for (method, args) in admin_methods {
        let ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: account.clone(),
                fn_name: Symbol::new(&env, method),
                args,
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<Error>(
                &account,
                &payload,
                sig.clone().into_val(&env),
                &ctx,
            ),
            Err(Ok(Error::MethodNotAllowed))
        );
    }

    // Also test via real require_auth entry on freeze() using Agent signature.
    let agent_freeze_entry =
        build_signed_auth_entry(&env, &account, &account, "freeze", vec![&env], 99, |p| {
            sign_agent(&env, &agent_sk, p)
        });
    env.set_auths(&[agent_freeze_entry]);
    assert!(client.try_freeze().is_err());
    assert!(!client.get_pq_status().frozen);
}

#[test]
fn test_agent_expired_and_revoked_rejected() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 11);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 12);
    let (unknown_sk, unknown_pk) = generate_agent_keypair(&env, 13);

    let payload = BytesN::from_array(&env, &[16u8; 32]);
    let ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 100),
    ];

    // Unknown agent returns #5 AgentNotFound.
    let unknown_sig = sign_agent(&env, &unknown_sk, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            unknown_sig.into_val(&env),
            &ctx,
        ),
        Err(Ok(Error::AgentNotFound))
    );
    assert_eq!(
        client.try_revoke_agent(&unknown_pk),
        Err(Ok(Error::AgentNotFound))
    );

    let mut policy = default_policy(&env, &token, &merchant);
    policy.expires_at = 500;
    client.add_agent(&agent_pk, &policy);

    let sig = sign_agent(&env, &agent_sk, &payload);

    // At timestamp == expires_at -> #7 AgentExpired.
    env.ledger().set_timestamp(500);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &ctx,
        ),
        Err(Ok(Error::AgentExpired))
    );

    // Move back before expiry and revoke -> #6 AgentRevoked.
    env.ledger().set_timestamp(200);
    client.revoke_agent(&agent_pk);
    assert!(client.get_agent(&agent_pk).unwrap().revoked);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(&account, &payload, sig.into_val(&env), &ctx,),
        Err(Ok(Error::AgentRevoked))
    );
}

#[test]
fn test_multi_context_transfer_sum_blocks_split_attack() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 14);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 15);

    let policy = AgentPolicy {
        max_per_tx: 5_0000000,
        window_limit: 20_0000000,
        window_secs: 3600,
        expires_at: 10_000,
        allowed_tokens: vec![&env, token.clone()],
        allowed_recipients: vec![&env, merchant.clone()],
    };
    client.add_agent(&agent_pk, &policy);

    let payload = BytesN::from_array(&env, &[17u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);

    // 2x $3 transfers under $5 cap = $6 > $5 -> #11 PerTxLimitExceeded.
    let split_ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 3_0000000),
        transfer_context(&env, &token, &account, &merchant, 3_0000000),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &split_ctx,
        ),
        Err(Ok(Error::PerTxLimitExceeded))
    );
    assert_eq!(client.get_agent(&agent_pk).unwrap().spent_in_window, 0);

    // 2x $2 transfers = $4 <= $5 -> succeeds and sums to $4.
    let ok_split_ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 2_0000000),
        transfer_context(&env, &token, &account, &merchant, 2_0000000),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &ok_split_ctx,
        ),
        Ok(())
    );
    assert_eq!(
        client.get_agent(&agent_pk).unwrap().spent_in_window,
        4_0000000
    );
}

#[test]
fn test_negative_zero_and_overflow_transfer_amounts_rejected() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 16);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 17);

    let max_policy = AgentPolicy {
        max_per_tx: i128::MAX,
        window_limit: i128::MAX,
        window_secs: 3600,
        expires_at: 10_000,
        allowed_tokens: vec![&env, token.clone()],
        allowed_recipients: vec![&env, merchant.clone()],
    };
    client.add_agent(&agent_pk, &max_policy);

    let payload = BytesN::from_array(&env, &[18u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);

    // Zero amount -> #15 InvalidTransferArgs.
    let zero_ctx = vec![&env, transfer_context(&env, &token, &account, &merchant, 0)];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &zero_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );

    // Negative amount -> #15 InvalidTransferArgs.
    let neg_ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, -100),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &neg_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );

    // Missing / wrong-type / extra transfer args -> #15 InvalidTransferArgs.
    let missing_args_ctx = vec![
        &env,
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: Symbol::new(&env, "transfer"),
            args: vec![&env, account.into_val(&env), merchant.into_val(&env)],
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &missing_args_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );

    let wrong_type_args_ctx = vec![
        &env,
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: Symbol::new(&env, "transfer"),
            args: vec![
                &env,
                account.into_val(&env),
                merchant.into_val(&env),
                Symbol::new(&env, "not_i128").into_val(&env),
            ],
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &wrong_type_args_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );

    let extra_args_ctx = vec![
        &env,
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: Symbol::new(&env, "transfer"),
            args: vec![
                &env,
                account.into_val(&env),
                merchant.into_val(&env),
                10_i128.into_val(&env),
                99_i128.into_val(&env),
            ],
        }),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &extra_args_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );

    // checked_add overflow across multiple contexts -> #11 PerTxLimitExceeded.
    let tx_overflow_ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, i128::MAX),
        transfer_context(&env, &token, &account, &merchant, 1),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &tx_overflow_ctx,
        ),
        Err(Ok(Error::PerTxLimitExceeded))
    );

    // First spend 100, then spend i128::MAX -> window checked_add overflow -> #12 WindowLimitExceeded.
    let spend_100 = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 100),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.clone().into_val(&env),
            &spend_100,
        ),
        Ok(())
    );
    let window_overflow_ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, i128::MAX),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &window_overflow_ctx,
        ),
        Err(Ok(Error::WindowLimitExceeded))
    );
}

#[test]
fn test_frozen_account_blocks_agent_but_allows_master_recovery() {
    let env = test_env();
    env.ledger().set_timestamp(100);

    let (master_sk1, master_pk1, master_hash1) = generate_master_keypair(&env, 18);
    let (master_sk2, master_pk2, master_hash2) = generate_master_keypair(&env, 19);
    let account = env.register(BellGuardAccount, (master_hash1,));
    let client = BellGuardAccountClient::new(&env, &account);

    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (agent_sk1, agent_pk1) = generate_agent_keypair(&env, 20);
    let (agent_sk2, agent_pk2) = generate_agent_keypair(&env, 21);
    let policy = default_policy(&env, &token, &merchant);

    // Add both agents via real ML-DSA-65 master signatures.
    for (nonce, pk) in [(1, &agent_pk1), (2, &agent_pk2)] {
        let entry = build_signed_auth_entry(
            &env,
            &account,
            &account,
            "add_agent",
            vec![&env, pk.into_val(&env), policy.into_val(&env)],
            nonce,
            |p| sign_master(&env, &master_pk1, &master_sk1, p, ML_DSA_CONTEXT),
        );
        env.set_auths(&[entry]);
        client.add_agent(pk, &policy);
    }

    // Freeze via real ML-DSA-65 master signature.
    let freeze_entry =
        build_signed_auth_entry(&env, &account, &account, "freeze", vec![&env], 3, |p| {
            sign_master(&env, &master_pk1, &master_sk1, p, ML_DSA_CONTEXT)
        });
    env.set_auths(&[freeze_entry]);
    client.freeze();
    assert!(client.get_pq_status().frozen);

    // Frozen account blocks Agent -> #3 AccountFrozen.
    let payload = BytesN::from_array(&env, &[19u8; 32]);
    let ctx = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 100),
    ];
    let agent2_sig = sign_agent(&env, &agent_sk2, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            agent2_sig.clone().into_val(&env),
            &ctx,
        ),
        Err(Ok(Error::AccountFrozen))
    );

    // While frozen, Master can still revoke_agent, rotate_master, and unfreeze.
    let revoke_entry = build_signed_auth_entry(
        &env,
        &account,
        &account,
        "revoke_agent",
        vec![&env, agent_pk1.into_val(&env)],
        4,
        |p| sign_master(&env, &master_pk1, &master_sk1, p, ML_DSA_CONTEXT),
    );
    env.set_auths(&[revoke_entry]);
    client.revoke_agent(&agent_pk1);
    assert!(client.get_agent(&agent_pk1).unwrap().revoked);

    let rotate_entry = build_signed_auth_entry(
        &env,
        &account,
        &account,
        "rotate_master",
        vec![&env, master_hash2.into_val(&env)],
        5,
        |p| sign_master(&env, &master_pk1, &master_sk1, p, ML_DSA_CONTEXT),
    );
    env.set_auths(&[rotate_entry]);
    client.rotate_master(&master_hash2);
    assert_eq!(client.get_pq_status().master_pk_hash, master_hash2);

    // Old master key is now rejected with #4 InvalidMasterKeyHash.
    let old_master_sig = sign_master(&env, &master_pk1, &master_sk1, &payload, ML_DSA_CONTEXT);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            old_master_sig.into_val(&env),
            &ctx,
        ),
        Err(Ok(Error::InvalidMasterKeyHash))
    );

    // New master key unfreezes the account.
    let unfreeze_entry =
        build_signed_auth_entry(&env, &account, &account, "unfreeze", vec![&env], 6, |p| {
            sign_master(&env, &master_pk2, &master_sk2, p, ML_DSA_CONTEXT)
        });
    env.set_auths(&[unfreeze_entry]);
    client.unfreeze();
    assert!(!client.get_pq_status().frozen);

    // Non-revoked agent2 works again after unfreeze; revoked agent1 remains blocked.
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            agent2_sig.into_val(&env),
            &ctx,
        ),
        Ok(())
    );
    let agent1_sig = sign_agent(&env, &agent_sk1, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            agent1_sig.into_val(&env),
            &ctx,
        ),
        Err(Ok(Error::AgentRevoked))
    );
}

#[test]
fn test_get_pq_status_reports_ml_dsa_65_and_remaining_exposure() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 22);
    let account = env.register(BellGuardAccount, (master_hash.clone(),));
    let client = BellGuardAccountClient::new(&env, &account);

    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (sk_a, pk_a) = generate_agent_keypair(&env, 23);
    let (sk_b, pk_b) = generate_agent_keypair(&env, 24);
    let (_, pk_c) = generate_agent_keypair(&env, 25);

    client.add_agent(
        &pk_a,
        &AgentPolicy {
            max_per_tx: 500,
            window_limit: 1_000,
            window_secs: 60,
            expires_at: 500,
            allowed_tokens: vec![&env, token.clone()],
            allowed_recipients: vec![&env, merchant.clone()],
        },
    );
    client.add_agent(
        &pk_b,
        &AgentPolicy {
            max_per_tx: 400,
            window_limit: 500,
            window_secs: 30,
            expires_at: 500,
            allowed_tokens: vec![&env, token.clone()],
            allowed_recipients: vec![&env],
        },
    );
    client.add_agent(
        &pk_c,
        &AgentPolicy {
            max_per_tx: 999,
            window_limit: 999,
            window_secs: 60,
            expires_at: 500,
            allowed_tokens: vec![&env, token.clone()],
            allowed_recipients: vec![&env],
        },
    );
    client.revoke_agent(&pk_c);

    // Spend 300 on A and 200 on B at t=100.
    let payload = BytesN::from_array(&env, &[20u8; 32]);
    let ctx_a = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 300),
    ];
    let ctx_b = vec![
        &env,
        transfer_context(&env, &token, &account, &merchant, 200),
    ];
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sign_agent(&env, &sk_a, &payload).into_val(&env),
            &ctx_a,
        ),
        Ok(())
    );
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sign_agent(&env, &sk_b, &payload).into_val(&env),
            &ctx_b,
        ),
        Ok(())
    );

    env.ledger().set_timestamp(110);
    let status_110 = client.get_pq_status();
    assert_eq!(status_110.scheme, Symbol::new(&env, "ML_DSA_65"));
    assert_eq!(status_110.master_pk_hash, master_hash);
    assert!(!status_110.classical_admin);
    assert!(!status_110.frozen);
    assert_eq!(status_110.active_agent_count, 2);
    assert_eq!(status_110.max_classical_exposure, 1_000); // (1000 - 300) + (500 - 200)

    // At t=135, B's 30s window expired cleanly while A's 60s window is still active.
    env.ledger().set_timestamp(135);
    let status_135 = client.get_pq_status();
    assert_eq!(status_135.active_agent_count, 2);
    assert_eq!(status_135.max_classical_exposure, 1_200); // (1000 - 300) + 500

    // Freeze flips frozen flag.
    client.freeze();
    assert!(client.get_pq_status().frozen);

    // At t=500, all agents have expired.
    env.ledger().set_timestamp(500);
    let status_500 = client.get_pq_status();
    assert_eq!(status_500.active_agent_count, 0);
    assert_eq!(status_500.max_classical_exposure, 0);
}

#[test]
fn test_agent_transfer_from_other_address_rejected() {
    let env = test_env();
    env.ledger().set_timestamp(100);
    env.mock_all_auths();

    let (_, _, master_hash) = generate_master_keypair(&env, 26);
    let account = env.register(BellGuardAccount, (master_hash,));
    let client = BellGuardAccountClient::new(&env, &account);
    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let other_from = Address::generate(&env);
    let (agent_sk, agent_pk) = generate_agent_keypair(&env, 27);

    client.add_agent(&agent_pk, &default_policy(&env, &token, &merchant));

    let payload = BytesN::from_array(&env, &[21u8; 32]);
    let sig = sign_agent(&env, &agent_sk, &payload);
    let foreign_from_ctx = vec![
        &env,
        transfer_context(&env, &token, &other_from, &merchant, 100),
    ];

    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &account,
            &payload,
            sig.into_val(&env),
            &foreign_from_ctx,
        ),
        Err(Ok(Error::InvalidTransferArgs))
    );
    assert_eq!(client.get_agent(&agent_pk).unwrap().spent_in_window, 0);
}
