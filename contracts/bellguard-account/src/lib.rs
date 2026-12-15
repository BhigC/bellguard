#![no_std]

pub mod policy;
pub mod storage;
pub mod types;

#[cfg(test)]
mod test;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    panic_with_error, Bytes, BytesN, Env, Symbol, Vec,
};

pub use types::{AgentPolicy, AgentRecord, AuthSignature, Error, PqStatus, ML_DSA_CONTEXT};

/// Post-quantum Soroban smart account owned by an ML-DSA-65 key commitment
/// with bounded Ed25519 agent delegation.
#[contract]
pub struct BellGuardAccount;

impl BellGuardAccount {
    fn require_initialized_and_auth(env: &Env) {
        if !storage::has_master_pk_hash(env) {
            panic_with_error!(env, Error::NotInitialized);
        }
        env.current_contract_address().require_auth();
    }
}

#[contractimpl]
impl BellGuardAccount {
    /// Initializes the account with the SHA-256 hash of the owner's ML-DSA-65 public key.
    pub fn __constructor(env: Env, master_pk_hash: BytesN<32>) {
        if storage::has_master_pk_hash(&env) {
            panic_with_error!(&env, Error::AlreadyInitialized);
        }
        storage::set_master_pk_hash(&env, &master_pk_hash);
        storage::set_frozen(&env, false);
        storage::init_agent_keys(&env);
    }

    /// Registers or updates a delegated Ed25519 agent key with a validated 6-rule policy.
    pub fn add_agent(env: Env, agent_pk: BytesN<32>, policy: AgentPolicy) -> Result<(), Error> {
        let _ = storage::get_master_pk_hash(&env)?;
        env.current_contract_address().require_auth();
        policy::validate_policy(&policy)?;

        let record = AgentRecord {
            policy,
            window_start: env.ledger().timestamp(),
            spent_in_window: 0,
            revoked: false,
        };
        storage::set_agent(&env, &agent_pk, &record);
        storage::register_agent_key(&env, &agent_pk);
        Ok(())
    }

    /// Permanently revokes a delegated agent key.
    pub fn revoke_agent(env: Env, agent_pk: BytesN<32>) -> Result<(), Error> {
        let _ = storage::get_master_pk_hash(&env)?;
        env.current_contract_address().require_auth();

        let mut record = storage::get_agent(&env, &agent_pk).ok_or(Error::AgentNotFound)?;
        record.revoked = true;
        storage::set_agent(&env, &agent_pk, &record);
        Ok(())
    }

    /// Freezes all delegated agent spending while preserving master ML-DSA-65 recovery.
    pub fn freeze(env: Env) {
        Self::require_initialized_and_auth(&env);
        storage::set_frozen(&env, true);
    }

    /// Unfreezes the account so active non-revoked agents can transact again.
    pub fn unfreeze(env: Env) {
        Self::require_initialized_and_auth(&env);
        storage::set_frozen(&env, false);
    }

    /// Rotates the master ML-DSA-65 public key commitment.
    pub fn rotate_master(env: Env, new_master_pk_hash: BytesN<32>) {
        Self::require_initialized_and_auth(&env);
        storage::set_master_pk_hash(&env, &new_master_pk_hash);
    }

    /// Returns the stored `AgentRecord` for `agent_pk`, if registered.
    pub fn get_agent(env: Env, agent_pk: BytesN<32>) -> Option<AgentRecord> {
        storage::get_agent(&env, &agent_pk)
    }

    /// Returns the account's post-quantum security posture and remaining classical exposure.
    pub fn get_pq_status(env: Env) -> PqStatus {
        let master_pk_hash =
            storage::get_master_pk_hash(&env).unwrap_or_else(|err| panic_with_error!(&env, err));
        let frozen = storage::is_frozen(&env);
        let now = env.ledger().timestamp();
        let mut active_agent_count: u32 = 0;
        let mut max_classical_exposure: i128 = 0;

        for agent_pk in storage::get_agent_keys(&env).iter() {
            if let Some(record) = storage::get_agent(&env, &agent_pk) {
                if !record.revoked && now < record.policy.expires_at {
                    active_agent_count = active_agent_count.saturating_add(1);
                    let (_, spent) = policy::effective_window_state(&record, now);
                    let remaining = record.policy.window_limit.saturating_sub(spent).max(0);
                    max_classical_exposure = max_classical_exposure.saturating_add(remaining);
                }
            }
        }

        PqStatus {
            scheme: Symbol::new(&env, "ML_DSA_65"),
            master_pk_hash,
            classical_admin: false,
            frozen,
            active_agent_count,
            max_classical_exposure,
        }
    }
}

#[contractimpl]
impl CustomAccountInterface for BellGuardAccount {
    type Signature = AuthSignature;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: AuthSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let master_pk_hash = storage::get_master_pk_hash(&env)?;
        let payload_bytes: Bytes = signature_payload.into();

        match signature {
            AuthSignature::Master(public_key, signature) => {
                let pk_bytes = Bytes::from(&public_key);
                let pk_hash = env.crypto().sha256(&pk_bytes).to_bytes();
                if pk_hash != master_pk_hash {
                    return Err(Error::InvalidMasterKeyHash);
                }
                let context = Bytes::from_slice(&env, ML_DSA_CONTEXT);
                env.crypto()
                    .ml_dsa_65_verify(&public_key, &payload_bytes, &signature, &context);
                Ok(())
            }
            AuthSignature::Agent(public_key, signature) => {
                if storage::is_frozen(&env) {
                    return Err(Error::AccountFrozen);
                }
                let mut record =
                    storage::get_agent(&env, &public_key).ok_or(Error::AgentNotFound)?;
                if record.revoked {
                    return Err(Error::AgentRevoked);
                }
                if env.ledger().timestamp() >= record.policy.expires_at {
                    return Err(Error::AgentExpired);
                }
                env.crypto()
                    .ed25519_verify(&public_key, &payload_bytes, &signature);
                policy::enforce_agent_contexts(&env, &mut record, &auth_contexts)?;
                storage::set_agent(&env, &public_key, &record);
                Ok(())
            }
        }
    }
}
