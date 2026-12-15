use soroban_sdk::{contracterror, contracttype, Address, BytesN, Symbol, Vec};

/// FIPS 204 domain separation context required for all Master ML-DSA-65 signatures.
pub const ML_DSA_CONTEXT: &[u8] = b"bellguard:v1:ml-dsa-65";

/// Deterministic contract errors returned by `BellGuardAccount`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    AccountFrozen = 3,
    InvalidMasterKeyHash = 4,
    AgentNotFound = 5,
    AgentRevoked = 6,
    AgentExpired = 7,
    MethodNotAllowed = 8,
    TokenNotAllowed = 9,
    RecipientNotAllowed = 10,
    PerTxLimitExceeded = 11,
    WindowLimitExceeded = 12,
    InvalidPolicy = 13,
    UnsupportedContext = 14,
    InvalidTransferArgs = 15,
}

/// Cryptographic signature variants accepted by `BellGuardAccount::__check_auth`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthSignature {
    /// Post-quantum FIPS 204 ML-DSA-65 owner signature (1,952-byte PK, 3,309-byte sig).
    Master(BytesN<1952>, BytesN<3309>),
    /// Delegated Ed25519 agent signature subject to the 6-rule spending policy.
    Agent(BytesN<32>, BytesN<64>),
}

/// Six-rule spending policy attached to a delegated Ed25519 agent key.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub max_per_tx: i128,
    pub window_limit: i128,
    pub window_secs: u64,
    pub expires_at: u64,
    pub allowed_tokens: Vec<Address>,
    pub allowed_recipients: Vec<Address>,
}

/// Persisted state for a delegated agent including rolling-window spend tracking.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRecord {
    pub policy: AgentPolicy,
    pub window_start: u64,
    pub spent_in_window: i128,
    pub revoked: bool,
}

/// Machine-readable post-quantum posture summary returned by `get_pq_status`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqStatus {
    pub scheme: Symbol,
    pub master_pk_hash: BytesN<32>,
    pub classical_admin: bool,
    pub frozen: bool,
    pub active_agent_count: u32,
    pub max_classical_exposure: i128,
}
