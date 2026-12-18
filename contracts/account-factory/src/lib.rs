#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Bytes, BytesN, Env,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum FactoryError {
    NotInitialized = 1,
    InvalidPublicKey = 2,
    InvalidCredentialId = 3,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractUpgraded {
    #[topic]
    pub new_wasm_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FactoryDataKey {
    Admin,
    AccountWasmHash,
    DeployedBySalt(BytesN<32>),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDeployed {
    pub salt: BytesN<32>,
    pub account: Address,
    pub has_recovery: bool,
}

fn clamp_ttl(env: &Env, threshold: u32, extend_to: u32) -> (u32, u32) {
    let max_ttl = env.storage().max_ttl();
    let clamped_extend = extend_to.min(max_ttl);
    let clamped_threshold = threshold.min(clamped_extend);
    (clamped_threshold, clamped_extend)
}

fn extend_instance_ttl(env: &Env) {
    let (threshold, extend_to) = clamp_ttl(env, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
    if extend_to > 0 {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

fn extend_persistent_ttl(env: &Env, key: &FactoryDataKey) {
    let (threshold, extend_to) = clamp_ttl(env, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
    if extend_to > 0 {
        env.storage()
            .persistent()
            .extend_ttl(key, threshold, extend_to);
    }
}

#[contract]
pub struct AccountFactoryContract;

#[contractimpl]
impl AccountFactoryContract {
    pub fn __constructor(env: Env, admin: Address, account_wasm_hash: BytesN<32>) {
        env.storage().instance().set(&FactoryDataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&FactoryDataKey::AccountWasmHash, &account_wasm_hash);
        extend_instance_ttl(&env);
    }

    pub fn update_wasm_hash(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), FactoryError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&FactoryDataKey::Admin)
            .ok_or(FactoryError::NotInitialized)?;
        admin.require_auth();
        env.storage()
            .instance()
            .set(&FactoryDataKey::AccountWasmHash, &new_wasm_hash);
        extend_instance_ttl(&env);
        Ok(())
    }

    pub fn rotate_admin(env: Env, new_admin: Address) -> Result<(), FactoryError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&FactoryDataKey::Admin)
            .ok_or(FactoryError::NotInitialized)?;
        admin.require_auth();
        new_admin.require_auth();
        env.storage()
            .instance()
            .set(&FactoryDataKey::Admin, &new_admin);
        extend_instance_ttl(&env);
        Ok(())
    }

    /// Replaces the factory contract executable with an uploaded WASM hash (admin only).
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), FactoryError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&FactoryDataKey::Admin)
            .ok_or(FactoryError::NotInitialized)?;
        admin.require_auth();
        env.deployer()
            .update_current_contract_wasm(new_wasm_hash.clone());
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        ContractUpgraded { new_wasm_hash }.publish(&env);
        Ok(())
    }

    /// Deterministically deploys a PasskeyAccountContract instance for `salt` or returns
    /// the existing address if already deployed by this factory.
    pub fn deploy(
        env: Env,
        salt: BytesN<32>,
        credential_id: Bytes,
        public_key: BytesN<65>,
        recovery: Option<Address>,
    ) -> Result<Address, FactoryError> {
        if public_key.get(0) != Some(0x04) {
            return Err(FactoryError::InvalidPublicKey);
        }
        if credential_id.is_empty() {
            return Err(FactoryError::InvalidCredentialId);
        }
        extend_instance_ttl(&env);

        let salt_key = FactoryDataKey::DeployedBySalt(salt.clone());
        if let Some(existing) = env.storage().persistent().get::<_, Address>(&salt_key) {
            extend_persistent_ttl(&env, &salt_key);
            return Ok(existing);
        }

        let wasm_hash: BytesN<32> = env
            .storage()
            .instance()
            .get(&FactoryDataKey::AccountWasmHash)
            .ok_or(FactoryError::NotInitialized)?;

        let has_recovery = recovery.is_some();
        let deployed = env
            .deployer()
            .with_current_contract(salt.clone())
            .deploy_v2(wasm_hash, (credential_id, public_key, recovery));

        env.storage().persistent().set(&salt_key, &deployed);
        extend_persistent_ttl(&env, &salt_key);

        AccountDeployed {
            salt,
            account: deployed.clone(),
            has_recovery,
        }
        .publish(&env);

        Ok(deployed)
    }

    /// Computes the deterministic contract address for `salt` without deploying.
    pub fn get_address(env: Env, salt: BytesN<32>) -> Address {
        env.deployer()
            .with_current_contract(salt)
            .deployed_address()
    }

    /// Returns whether a wallet has already been deployed for `salt`.
    pub fn is_deployed(env: Env, salt: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&FactoryDataKey::DeployedBySalt(salt))
    }

    pub fn get_wasm_hash(env: Env) -> Option<BytesN<32>> {
        env.storage()
            .instance()
            .get(&FactoryDataKey::AccountWasmHash)
    }

    pub fn get_admin(env: Env) -> Option<Address> {
        env.storage().instance().get(&FactoryDataKey::Admin)
    }
}

#[cfg(test)]
mod test;
