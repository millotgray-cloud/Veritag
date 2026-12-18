use soroban_sdk::{contracterror, contracttype, Address, BytesN, String, Vec};

/// Default maximum warranty claims allowed per unit unless overridden.
pub const DEFAULT_MAX_CLAIMS_PER_UNIT: u32 = 5;

/// Seconds per warranty month (30.4375 days average = 2,629,800 seconds, or standard 30 days = 2,592,000s).
/// Using 30 days (2,592,000 seconds) for deterministic, transparent on-chain calculation.
pub const SECONDS_PER_MONTH: u64 = 30 * 24 * 60 * 60;

/// Maximum total warranty duration measured from the unit's activation.
pub const MAX_WARRANTY_MONTHS: u32 = 120;

/// Minimum cooldown period (in seconds) required between consecutive unit transfers.
pub const TRANSFER_COOLDOWN_SECONDS: u64 = 24 * 60 * 60;

/// Maximum lifetime of a pending brand governance proposal (7 days).
pub const BRAND_ACTION_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    NotAuthorized = 3,
    BrandAlreadyExists = 4,
    BrandNotFound = 5,
    BrandNotVerified = 6,
    BatchExists = 7,
    BatchNotFound = 8,
    InvalidProof = 9,
    UnitAlreadyActivated = 10,
    UnitNotFound = 11,
    WarrantyExpired = 12,
    ClaimLimitReached = 13,
    TransferOfferNotFound = 14,
    TransferOfferExpired = 15,
    InvalidTransferCode = 16,
    UnitFlagged = 17,
    BatchRecalled = 18,
    ServiceCenterNotAuthorized = 19,
    ClaimNotFound = 20,
    ClaimAlreadyResolved = 21,
    InvalidInput = 22,
    UnitRetired = 23,
    BatchExpired = 24,
    BatchFrozen = 25,
    WarrantyLimitReached = 26,
    TransferLimitReached = 27,
    TransferCooldownActive = 28,
    ContractPaused = 29,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub admin: Address,
    pub max_claims_per_unit: u32,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Brand {
    pub admin: Address,
    pub domain: String,
    pub verified: bool,
    pub registered_at: u64,
    pub admin_config: BrandAdminConfig,
    pub admin_generation: u32,
    pub next_action_id: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrandAdminConfig {
    pub admins: Vec<Address>,
    pub threshold: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrandAction {
    FreezeBatch(BytesN<32>),
    UnfreezeBatch(BytesN<32>),
    RecallBatch(BytesN<32>, u32, BytesN<32>),
    RegisterServiceCenter(Address),
    RevokeServiceCenter(Address),
    UpdateServiceCenterTier(Address, u32),
    ConfigureAdmins(BrandAdminConfig),
    SetBatchMaxClaims(BytesN<32>, Option<u32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrandActionProposal {
    pub action: BrandAction,
    pub caller: Address,
    pub approvals: Vec<Address>,
    pub admin_generation: u32,
    pub executed: bool,
    pub expires_at: u64,
    pub cancelled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodyCheckpoint {
    pub actor: Address,
    pub checkpoint_type: u32,
    pub location_hash: BytesN<32>,
    pub telemetry_hash: BytesN<32>,
    pub recorded_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCenter {
    /// 1: inspection; 2: repair; 3: full replacement.
    pub tier: u32,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Batch {
    pub brand: Address,
    pub merkle_root: BytesN<32>,
    pub warranty_months: u32,
    /// None allows transfers without a batch cap; Some(0) disables transfers.
    pub max_transfers: Option<u32>,
    /// Optional per-batch warranty claim cap override. `None` uses the global
    /// `Config.max_claims_per_unit`; `Some(0)` disables claims for the batch.
    pub max_claims: Option<u32>,
    pub product_meta_hash: BytesN<32>,
    pub metadata_cid: Option<BytesN<32>>,
    pub unit_count: u64,
    pub created_at: u64,
    pub recalled: bool,
    pub frozen: bool,
    pub require_commit_reveal: bool,
    pub expires_at: Option<u64>,
    pub status: BatchStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationCommitment {
    pub committer: Address,
    pub commit_ledger: u32,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BatchStatus {
    Active,
    Expired,
    Recalled,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecallInfo {
    /// 1: critical/life safety; 2: functional defect; 3: cosmetic/labeling.
    /// Soroban represents small unsigned integers as u32 in its contract ABI.
    pub severity: u32,
    pub notice_hash: BytesN<32>,
    pub recalled_at: u64,
    pub amended_at: Option<u64>,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnitStatus {
    Active = 0,
    Flagged = 1,
    Recalled = 2,
    Retired = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitRetirement {
    pub caller: Address,
    pub reason_code: u32,
    pub cert_hash: BytesN<32>,
    pub retired_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unit {
    pub brand: Address,
    pub batch_id: BytesN<32>,
    pub owner: Address,
    pub status: UnitStatus,
    pub transfer_count: u32,
    pub activated_at: u64,
    pub last_transferred_at: u64,
    pub warranty_expiry: u64,
    pub claims_used: u32,
    pub history_len: u32,
    pub duplicate_attempts: u32,
    pub hardware_pubkey: Option<BytesN<65>>,
    pub last_tap_counter: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitView {
    pub unit_id: BytesN<32>,
    pub brand: Address,
    pub batch_id: BytesN<32>,
    pub owner: Address,
    pub status: UnitStatus,
    pub transfer_count: u32,
    pub activated_at: u64,
    pub warranty_expiry: u64,
    pub warranty_valid: bool,
    pub claims_used: u32,
    pub history_len: u32,
    pub duplicate_attempts: u32,
    pub batch_recalled: bool,
    pub hardware_pubkey: Option<BytesN<65>>,
    pub last_tap_counter: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferOffer {
    pub code_hash: BytesN<32>,
    pub expires_at: u64,
    pub created_at: u64,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClaimOutcome {
    Pending = 0,
    Approved = 1,
    Rejected = 2,
    Repaired = 3,
    Replaced = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    pub id: u32,
    pub service_center: Address,
    pub filed_at: u64,
    pub resolved_at: u64,
    pub outcome: ClaimOutcome,
    pub report_hash: BytesN<32>,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifyStatus {
    Unknown = 0,
    AuthenticInactive = 1,
    AuthenticActive = 2,
    Flagged = 3,
    Recalled = 4,
    Retired = 5,
    InvalidProof = 6,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyResult {
    pub status: VerifyStatus,
    pub unit_id: BytesN<32>,
    pub brand_verified: bool,
    pub proof_valid: bool,
    pub activated: bool,
    pub warranty_valid: bool,
    pub batch_recalled: bool,
    pub batch_frozen: bool,
    pub batch_expired: bool,
    pub owner: Option<Address>,
    pub activated_at: u64,
    pub warranty_expiry: u64,
    pub claims_used: u32,
    pub duplicate_attempts: u32,
}
