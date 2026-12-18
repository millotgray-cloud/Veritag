use soroban_sdk::{
    contracttype, Address, BytesN, Env, IntoVal, Map, String, Symbol, TryFromVal, Val, Vec,
};

use crate::types::{
    ActivationCommitment, Batch, BatchStatus, Brand, BrandActionProposal, BrandAdminConfig, Claim,
    Config, RecallInfo, ServiceCenter, TransferOffer, Unit, UnitRetirement, SECONDS_PER_MONTH,
};

/// Storage layout used before optional expiration was introduced.
#[contracttype]
#[derive(Clone)]
pub struct LegacyBatch {
    pub brand: Address,
    pub merkle_root: BytesN<32>,
    pub warranty_months: u32,
    pub product_meta_hash: BytesN<32>,
    pub unit_count: u64,
    pub created_at: u64,
    pub recalled: bool,
}

/// Storage layout used before threshold governance was introduced.
#[contracttype]
#[derive(Clone)]
pub struct LegacyBrand {
    pub admin: Address,
    pub domain: String,
    pub verified: bool,
    pub registered_at: u64,
}

/// Approximate Stellar ledger close interval (~5 seconds per ledger).
pub const SECONDS_PER_LEDGER: u64 = 5;
pub const DAY_IN_LEDGERS: u32 = 17_280;

/// Instance & admin metadata TTL constants (~30 days threshold, ~90 days extension).
pub const INSTANCE_LIFETIME_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
pub const INSTANCE_BUMP_AMOUNT: u32 = 90 * DAY_IN_LEDGERS;

/// Persistent record baseline TTL (~60 days threshold, ~180 days extension).
pub const PERSISTENT_LIFETIME_THRESHOLD: u32 = 60 * DAY_IN_LEDGERS;
pub const PERSISTENT_BUMP_AMOUNT: u32 = 180 * DAY_IN_LEDGERS;

/// Buffer added beyond warranty expiry (~90 days) when extending unit TTL.
pub const WARRANTY_TTL_BUFFER_LEDGERS: u32 = 90 * DAY_IN_LEDGERS;

/// Safety margin added to temporary transfer offer TTL (~1 day).
pub const OFFER_TTL_BUFFER_LEDGERS: u32 = DAY_IN_LEDGERS;

/// Lifetime of a pending activation commitment in ledgers and seconds (~1 hour).
pub const ACTIVATION_COMMITMENT_TTL_LEDGERS: u32 = 720;
pub const ACTIVATION_COMMITMENT_TTL_SECONDS: u64 = 3_600;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Brand(Address),
    BrandAction(Address, u32),
    ServiceCenter(Address, Address),
    Batch(Address, BytesN<32>),
    BatchRecallInfo(Address, BytesN<32>),
    Unit(BytesN<32>),
    UnitRetirement(BytesN<32>),
    Offer(BytesN<32>),
    Claim(BytesN<32>, u32),
    ActivationCommitment(BytesN<32>),
}

fn clamp_ttl(env: &Env, threshold: u32, extend_to: u32) -> (u32, u32) {
    let max_ttl = env.storage().max_ttl();
    let clamped_extend = extend_to.min(max_ttl);
    let clamped_threshold = threshold.min(clamped_extend);
    (clamped_threshold, clamped_extend)
}

pub fn extend_instance_ttl(env: &Env) {
    let (threshold, extend_to) = clamp_ttl(env, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
    if extend_to > 0 {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

pub fn extend_persistent_baseline(env: &Env, key: &DataKey) {
    let (threshold, extend_to) =
        clamp_ttl(env, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
    if extend_to > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, threshold, extend_to);
    }
}

/// Computes target TTL ledgers covering a unit's remaining warranty plus buffer,
/// clamped safely to the network's `max_ttl`.
pub fn extend_unit_ttl_for_warranty(env: &Env, key: &DataKey, warranty_expiry: u64) {
    let now = env.ledger().timestamp();
    let remaining_secs = warranty_expiry.saturating_sub(now);
    let warranty_ledgers = u32::try_from(remaining_secs / SECONDS_PER_LEDGER).unwrap_or(u32::MAX);
    let target = warranty_ledgers
        .saturating_add(WARRANTY_TTL_BUFFER_LEDGERS)
        .max(PERSISTENT_BUMP_AMOUNT);
    let threshold = target / 2;
    let (clamped_threshold, clamped_extend) = clamp_ttl(env, threshold, target);
    if clamped_extend > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, clamped_threshold, clamped_extend);
    }
}

pub fn extend_batch_ttl(env: &Env, key: &DataKey, warranty_months: u32) {
    let warranty_secs = (warranty_months as u64).saturating_mul(SECONDS_PER_MONTH);
    let warranty_ledgers = u32::try_from(warranty_secs / SECONDS_PER_LEDGER).unwrap_or(u32::MAX);
    let target = warranty_ledgers
        .saturating_add(WARRANTY_TTL_BUFFER_LEDGERS)
        .max(PERSISTENT_BUMP_AMOUNT);
    let threshold = target / 2;
    let (clamped_threshold, clamped_extend) = clamp_ttl(env, threshold, target);
    if clamped_extend > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, clamped_threshold, clamped_extend);
        // Keep recall metadata available for as long as the batch itself.
        if let DataKey::Batch(brand, batch_id) = key {
            let recall_key = DataKey::BatchRecallInfo(brand.clone(), batch_id.clone());
            if env.storage().persistent().has(&recall_key) {
                env.storage().persistent().extend_ttl(
                    &recall_key,
                    clamped_threshold,
                    clamped_extend,
                );
            }
        }
    }
}

// --- Config ---

pub fn has_config(env: &Env) -> bool {
    env.storage().instance().has(&DataKey::Config)
}

pub fn get_config(env: &Env) -> Option<Config> {
    env.storage().instance().get(&DataKey::Config)
}

pub fn set_config(env: &Env, config: &Config) {
    env.storage().instance().set(&DataKey::Config, config);
    extend_instance_ttl(env);
}

// --- Brand ---

pub fn get_brand(env: &Env, brand: &Address) -> Option<Brand> {
    let value: Val = env
        .storage()
        .persistent()
        .get(&DataKey::Brand(brand.clone()))?;
    if let Ok(record) = Brand::try_from_val(env, &value) {
        return Some(record);
    }
    let fields = Map::<Symbol, Val>::try_from_val(env, &value).expect("invalid brand storage");
    Some(if fields.len() == 4 {
        let legacy = LegacyBrand::try_from_val(env, &value).expect("invalid brand storage");
        Brand {
            admin_config: BrandAdminConfig {
                admins: Vec::from_array(env, [legacy.admin.clone()]),
                threshold: 1,
            },
            admin: legacy.admin,
            domain: legacy.domain,
            verified: legacy.verified,
            registered_at: legacy.registered_at,
            admin_generation: 0,
            next_action_id: 0,
        }
    } else {
        Brand::try_from_val(env, &value).expect("invalid brand storage")
    })
}

pub fn get_brand_action(
    env: &Env,
    brand: &Address,
    proposal_id: u32,
) -> Option<BrandActionProposal> {
    env.storage()
        .persistent()
        .get(&DataKey::BrandAction(brand.clone(), proposal_id))
}

pub fn set_brand_action(
    env: &Env,
    brand: &Address,
    proposal_id: u32,
    proposal: &BrandActionProposal,
) {
    let key = DataKey::BrandAction(brand.clone(), proposal_id);
    env.storage().persistent().set(&key, proposal);
    extend_persistent_baseline(env, &key);
}

pub fn set_brand(env: &Env, brand_addr: &Address, brand: &Brand) {
    let key = DataKey::Brand(brand_addr.clone());
    env.storage().persistent().set(&key, brand);
    extend_persistent_baseline(env, &key);
}

// --- Service Center ---

pub fn is_service_center(env: &Env, brand: &Address, service_center: &Address) -> bool {
    get_service_center(env, brand, service_center)
        .map(|record| record.active && (1..=3).contains(&record.tier))
        .unwrap_or(false)
}

pub fn get_service_center(
    env: &Env,
    brand: &Address,
    service_center: &Address,
) -> Option<ServiceCenter> {
    let key = DataKey::ServiceCenter(brand.clone(), service_center.clone());
    let value: Val = env.storage().persistent().get(&key)?;
    ServiceCenter::try_from_val(env, &value).ok().or_else(|| {
        // Existing boolean authorizations retain their original full privileges.
        bool::try_from_val(env, &value)
            .ok()
            .map(|active| ServiceCenter { tier: 3, active })
    })
}

pub fn set_service_center(
    env: &Env,
    brand: &Address,
    service_center: &Address,
    record: &ServiceCenter,
) {
    let key = DataKey::ServiceCenter(brand.clone(), service_center.clone());
    env.storage().persistent().set(&key, record);
    extend_persistent_baseline(env, &key);
}

// --- Batch ---

pub fn has_batch(env: &Env, brand: &Address, batch_id: &BytesN<32>) -> bool {
    env.storage()
        .persistent()
        .has(&DataKey::Batch(brand.clone(), batch_id.clone()))
}

pub fn get_batch(env: &Env, brand: &Address, batch_id: &BytesN<32>) -> Option<Batch> {
    let value: Val = env
        .storage()
        .persistent()
        .get(&DataKey::Batch(brand.clone(), batch_id.clone()))?;
    // Independently merged batch features may be absent from older stored records.
    let mut fields = Map::<Symbol, Val>::try_from_val(env, &value).expect("invalid batch storage");
    let metadata_key = Symbol::new(env, "metadata_cid");
    if !fields.contains_key(metadata_key.clone()) {
        fields.set(metadata_key, None::<BytesN<32>>.into_val(env));
    }
    let expiry_key = Symbol::new(env, "expires_at");
    if !fields.contains_key(expiry_key.clone()) {
        fields.set(expiry_key, None::<u64>.into_val(env));
    }
    let status_key = Symbol::new(env, "status");
    if !fields.contains_key(status_key.clone()) {
        fields.set(status_key, BatchStatus::Active.into_val(env));
    }
    let frozen_key = Symbol::new(env, "frozen");
    if !fields.contains_key(frozen_key.clone()) {
        fields.set(frozen_key, false.into_val(env));
    }
    let max_transfers_key = Symbol::new(env, "max_transfers");
    if !fields.contains_key(max_transfers_key.clone()) {
        fields.set(max_transfers_key, None::<u32>.into_val(env));
    }
    let max_claims_key = Symbol::new(env, "max_claims");
    if !fields.contains_key(max_claims_key.clone()) {
        fields.set(max_claims_key, None::<u32>.into_val(env));
    }
    let commit_reveal_key = Symbol::new(env, "require_commit_reveal");
    if !fields.contains_key(commit_reveal_key.clone()) {
        fields.set(commit_reveal_key, false.into_val(env));
    }
    let normalized: Val = fields.into_val(env);
    let mut batch = Batch::try_from_val(env, &normalized).expect("invalid batch storage");
    // Time advances without a transaction. Derive the effective status on every read.
    batch.status = if batch.recalled {
        BatchStatus::Recalled
    } else if batch
        .expires_at
        .is_some_and(|expiry| env.ledger().timestamp() > expiry)
    {
        BatchStatus::Expired
    } else {
        BatchStatus::Active
    };
    Some(batch)
}

pub fn set_batch(env: &Env, brand: &Address, batch_id: &BytesN<32>, batch: &Batch) {
    let key = DataKey::Batch(brand.clone(), batch_id.clone());
    env.storage().persistent().set(&key, batch);
    extend_batch_ttl(env, &key, batch.warranty_months);
}

// --- Recall metadata ---

pub fn get_batch_recall_info(
    env: &Env,
    brand: &Address,
    batch_id: &BytesN<32>,
) -> Option<RecallInfo> {
    let value: Val = env
        .storage()
        .persistent()
        .get(&DataKey::BatchRecallInfo(brand.clone(), batch_id.clone()))?;
    // Recall records created before amendment support do not carry `amended_at`.
    let mut fields = Map::<Symbol, Val>::try_from_val(env, &value).expect("invalid recall storage");
    let amended_key = Symbol::new(env, "amended_at");
    if !fields.contains_key(amended_key.clone()) {
        fields.set(amended_key, None::<u64>.into_val(env));
    }
    let normalized: Val = fields.into_val(env);
    Some(RecallInfo::try_from_val(env, &normalized).expect("invalid recall storage"))
}

pub fn set_batch_recall_info(
    env: &Env,
    brand: &Address,
    batch_id: &BytesN<32>,
    info: &RecallInfo,
    warranty_months: u32,
) {
    let key = DataKey::BatchRecallInfo(brand.clone(), batch_id.clone());
    env.storage().persistent().set(&key, info);
    extend_batch_ttl(env, &key, warranty_months);
}

// --- Custody Checkpoints ---

pub fn is_custody_actor(env: &Env, brand: &Address, actor: &Address) -> bool {
    env.storage()
        .persistent()
        .get(&DataKey::CustodyActor(brand.clone(), actor.clone()))
        .unwrap_or(false)
}

pub fn set_custody_actor(env: &Env, brand: &Address, actor: &Address, active: bool) {
    let key = DataKey::CustodyActor(brand.clone(), actor.clone());
    env.storage().persistent().set(&key, &active);
    extend_persistent_baseline(env, &key);
}

pub fn get_batch_checkpoint_count(env: &Env, brand: &Address, batch_id: &BytesN<32>) -> u32 {
    env.storage()
        .persistent()
        .get(&DataKey::BatchCheckpointCount(
            brand.clone(),
            batch_id.clone(),
        ))
        .unwrap_or(0)
}

pub fn set_batch_checkpoint_count(env: &Env, brand: &Address, batch_id: &BytesN<32>, count: u32) {
    let key = DataKey::BatchCheckpointCount(brand.clone(), batch_id.clone());
    env.storage().persistent().set(&key, &count);
    extend_persistent_baseline(env, &key);
}

pub fn get_batch_checkpoint(
    env: &Env,
    brand: &Address,
    batch_id: &BytesN<32>,
    index: u32,
) -> Option<CustodyCheckpoint> {
    env.storage().persistent().get(&DataKey::BatchCheckpoint(
        brand.clone(),
        batch_id.clone(),
        index,
    ))
}

pub fn set_batch_checkpoint(
    env: &Env,
    brand: &Address,
    batch_id: &BytesN<32>,
    index: u32,
    checkpoint: &CustodyCheckpoint,
) {
    let key = DataKey::BatchCheckpoint(brand.clone(), batch_id.clone(), index);
    env.storage().persistent().set(&key, checkpoint);
    extend_persistent_baseline(env, &key);
}

pub fn get_batch_checkpoints(
    env: &Env,
    brand: &Address,
    batch_id: &BytesN<32>,
) -> Vec<CustodyCheckpoint> {
    let count = get_batch_checkpoint_count(env, brand, batch_id);
    let mut checkpoints = Vec::new(env);
    let mut index = 0u32;
    while index < count {
        if let Some(checkpoint) = get_batch_checkpoint(env, brand, batch_id, index) {
            checkpoints.push_back(checkpoint);
        }
        index = index.saturating_add(1);
    }
    checkpoints
}

// --- Unit ---

pub fn has_unit(env: &Env, unit_id: &BytesN<32>) -> bool {
    env.storage()
        .persistent()
        .has(&DataKey::Unit(unit_id.clone()))
}

pub fn get_unit(env: &Env, unit_id: &BytesN<32>) -> Option<Unit> {
    let value: Val = env
        .storage()
        .persistent()
        .get(&DataKey::Unit(unit_id.clone()))?;
    let unit = match Unit::try_from_val(env, &value) {
        Ok(unit) => unit,
        Err(_) => {
            let mut fields =
                Map::<Symbol, Val>::try_from_val(env, &value).expect("invalid unit storage");
            let timestamp_key = Symbol::new(env, "last_transferred_at");
            if !fields.contains_key(timestamp_key.clone()) {
                fields.set(timestamp_key, 0u64.into_val(env));
            }
            let normalized: Val = fields.into_val(env);
            Unit::try_from_val(env, &normalized).expect("invalid unit storage")
        }
    };
    Some(unit)
}

pub fn set_unit(env: &Env, unit_id: &BytesN<32>, unit: &Unit) {
    let key = DataKey::Unit(unit_id.clone());
    env.storage().persistent().set(&key, unit);
    extend_unit_ttl_for_warranty(env, &key, unit.warranty_expiry);
}

pub fn get_unit_retirement(env: &Env, unit_id: &BytesN<32>) -> Option<UnitRetirement> {
    env.storage()
        .persistent()
        .get(&DataKey::UnitRetirement(unit_id.clone()))
}

pub fn set_unit_retirement(
    env: &Env,
    unit_id: &BytesN<32>,
    retirement: &UnitRetirement,
    warranty_expiry: u64,
) {
    let key = DataKey::UnitRetirement(unit_id.clone());
    env.storage().persistent().set(&key, retirement);
    extend_unit_ttl_for_warranty(env, &key, warranty_expiry);
}

// --- Transfer Offer (Temporary Storage) ---

pub fn get_offer(env: &Env, unit_id: &BytesN<32>) -> Option<TransferOffer> {
    env.storage()
        .temporary()
        .get(&DataKey::Offer(unit_id.clone()))
}

pub fn set_offer(env: &Env, unit_id: &BytesN<32>, offer: &TransferOffer) {
    let key = DataKey::Offer(unit_id.clone());
    env.storage().temporary().set(&key, offer);

    let now = env.ledger().timestamp();
    let remaining_secs = offer.expires_at.saturating_sub(now);
    let offer_ledgers = u32::try_from(remaining_secs / SECONDS_PER_LEDGER)
        .unwrap_or(u32::MAX)
        .saturating_add(OFFER_TTL_BUFFER_LEDGERS);
    let (threshold, extend_to) = clamp_ttl(env, offer_ledgers, offer_ledgers);
    if extend_to > 0 {
        env.storage()
            .temporary()
            .extend_ttl(&key, threshold, extend_to);
    }
}

pub fn remove_offer(env: &Env, unit_id: &BytesN<32>) {
    let key = DataKey::Offer(unit_id.clone());
    if env.storage().temporary().has(&key) {
        env.storage().temporary().remove(&key);
    }
}

// --- Claim ---

pub fn get_claim(env: &Env, unit_id: &BytesN<32>, claim_id: u32) -> Option<Claim> {
    env.storage()
        .persistent()
        .get(&DataKey::Claim(unit_id.clone(), claim_id))
}

pub fn set_claim(env: &Env, unit_id: &BytesN<32>, claim: &Claim) {
    let key = DataKey::Claim(unit_id.clone(), claim.id);
    env.storage().persistent().set(&key, claim);
    extend_persistent_baseline(env, &key);
}

// --- Activation Commitments (Temporary Storage) ---

pub fn has_activation_commitment(env: &Env, commitment: &BytesN<32>) -> bool {
    env.storage()
        .temporary()
        .has(&DataKey::ActivationCommitment(commitment.clone()))
}

pub fn get_activation_commitment(
    env: &Env,
    commitment: &BytesN<32>,
) -> Option<ActivationCommitment> {
    env.storage()
        .temporary()
        .get(&DataKey::ActivationCommitment(commitment.clone()))
}

pub fn set_activation_commitment(
    env: &Env,
    commitment: &BytesN<32>,
    record: &ActivationCommitment,
) {
    let key = DataKey::ActivationCommitment(commitment.clone());
    env.storage().temporary().set(&key, record);
    let (threshold, extend_to) = clamp_ttl(
        env,
        ACTIVATION_COMMITMENT_TTL_LEDGERS,
        ACTIVATION_COMMITMENT_TTL_LEDGERS,
    );
    if extend_to > 0 {
        env.storage()
            .temporary()
            .extend_ttl(&key, threshold, extend_to);
    }
}

pub fn remove_activation_commitment(env: &Env, commitment: &BytesN<32>) {
    let key = DataKey::ActivationCommitment(commitment.clone());
    if env.storage().temporary().has(&key) {
        env.storage().temporary().remove(&key);
    }
}
