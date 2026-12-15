use soroban_sdk::{contracttype, BytesN, Env, Vec};

use crate::types::{AgentRecord, Error};

const LEDGER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = LEDGER_DAY * 7;
const TTL_EXTEND_TO: u32 = LEDGER_DAY * 30;

/// Storage keys for `BellGuardAccount` instance and persistent entries.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    MasterPkHash,
    Frozen,
    AgentKeys,
    Agent(BytesN<32>),
}

fn ttl_bounds(env: &Env) -> (u32, u32) {
    let extend_to = TTL_EXTEND_TO.min(env.storage().max_ttl());
    let threshold = TTL_THRESHOLD.min(extend_to);
    (threshold, extend_to)
}

fn bump_instance(env: &Env) {
    let (threshold, extend_to) = ttl_bounds(env);
    if extend_to > 0 {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

fn bump_persistent(env: &Env, key: &DataKey) {
    let (threshold, extend_to) = ttl_bounds(env);
    if extend_to > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, threshold, extend_to);
    }
}

/// Returns whether the account has been initialized with a master key commitment.
pub fn has_master_pk_hash(env: &Env) -> bool {
    env.storage().instance().has(&DataKey::MasterPkHash)
}

/// Reads the 32-byte SHA-256 master ML-DSA-65 public key commitment.
pub fn get_master_pk_hash(env: &Env) -> Result<BytesN<32>, Error> {
    let hash = env
        .storage()
        .instance()
        .get(&DataKey::MasterPkHash)
        .ok_or(Error::NotInitialized)?;
    bump_instance(env);
    Ok(hash)
}

/// Writes the 32-byte master key commitment and extends instance TTL.
pub fn set_master_pk_hash(env: &Env, hash: &BytesN<32>) {
    env.storage().instance().set(&DataKey::MasterPkHash, hash);
    bump_instance(env);
}

/// Reads whether the account is globally frozen for agent transactions.
pub fn is_frozen(env: &Env) -> bool {
    let frozen = env
        .storage()
        .instance()
        .get(&DataKey::Frozen)
        .unwrap_or(false);
    bump_instance(env);
    frozen
}

/// Sets the account freeze flag and extends instance TTL.
pub fn set_frozen(env: &Env, frozen: bool) {
    env.storage().instance().set(&DataKey::Frozen, &frozen);
    bump_instance(env);
}

/// Initializes the registered agent key list in instance storage.
pub fn init_agent_keys(env: &Env) {
    let empty: Vec<BytesN<32>> = Vec::new(env);
    env.storage().instance().set(&DataKey::AgentKeys, &empty);
    bump_instance(env);
}

/// Returns all registered agent public keys (active, expired, or revoked).
pub fn get_agent_keys(env: &Env) -> Vec<BytesN<32>> {
    let keys = env
        .storage()
        .instance()
        .get(&DataKey::AgentKeys)
        .unwrap_or_else(|| Vec::new(env));
    bump_instance(env);
    keys
}

/// Appends an agent key to `AgentKeys` if not already tracked.
pub fn register_agent_key(env: &Env, agent_pk: &BytesN<32>) {
    let mut keys = get_agent_keys(env);
    if !keys.contains(agent_pk) {
        keys.push_back(agent_pk.clone());
        env.storage().instance().set(&DataKey::AgentKeys, &keys);
        bump_instance(env);
    }
}

/// Reads an `AgentRecord` from persistent storage, bumping TTL when present.
pub fn get_agent(env: &Env, agent_pk: &BytesN<32>) -> Option<AgentRecord> {
    let key = DataKey::Agent(agent_pk.clone());
    let record: Option<AgentRecord> = env.storage().persistent().get(&key);
    if record.is_some() {
        bump_persistent(env, &key);
    }
    record
}

/// Writes an `AgentRecord` to persistent storage and bumps its TTL.
pub fn set_agent(env: &Env, agent_pk: &BytesN<32>, record: &AgentRecord) {
    let key = DataKey::Agent(agent_pk.clone());
    env.storage().persistent().set(&key, record);
    bump_persistent(env, &key);
}
