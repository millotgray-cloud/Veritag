#![no_std]

pub mod events;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, BytesN, Env, Vec,
};

use crate::events::{PasskeyAdded, PasskeyRemoved, RecoveryAuthUsed, RecoverySignerUpdated};

/// Default delay before a pending recovery can replace a passkey (48 hours).
pub const DEFAULT_RECOVERY_DELAY_SECS: u64 = 172_800;

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;
pub const MAX_CREDENTIAL_ID_LEN: u32 = 1024;
pub const MAX_PASSKEYS: u32 = 16;

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AccountError {
    UnknownCredential = 1,
    InvalidAuthenticatorData = 2,
    UserNotPresent = 3,
    ChallengeMismatch = 4,
    RecoveryNotConfigured = 5,
    CannotRemoveLastAuthMethod = 6,
    InvalidPublicKey = 7,
    NonceExhausted = 8,
    InvalidCredentialId = 9,
    CredentialAlreadyExists = 10,
    MaxPasskeysReached = 11,
    InvalidClientDataType = 12,
    InvalidRpIdHash = 13,
    SignCountNotIncreasing = 14,
    UserNotVerified = 15,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractUpgraded {
    #[topic]
    pub new_wasm_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnCredential {
    pub credential_id: Bytes,
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum AccountSignature {
    WebAuthn(WebAuthnCredential),
    Recovery,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRecovery {
    pub new_credential_id: Bytes,
    pub new_public_key: BytesN<65>,
    pub execute_after: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Passkey(Bytes),
    PasskeyCount,
    RecoverySigner,
    RecoveryDelaySecs,
    PendingRecovery,
    Nonce,
    SignCount(Bytes),
    RpIdHash,
    RequireUv,
}

fn validate_credential_id(credential_id: &Bytes) -> Result<(), AccountError> {
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(AccountError::InvalidCredentialId);
    }
    Ok(())
}

/// Encodes a 32-byte array into a 43-byte unpadded RFC 4648 base64url string.
pub fn encode_base64url_32(input: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut i = 0usize;
    let mut j = 0usize;
    while i < 30 {
        let b0 = input[i] as usize;
        let b1 = input[i + 1] as usize;
        let b2 = input[i + 2] as usize;
        out[j] = B64URL_ALPHABET[b0 >> 2];
        out[j + 1] = B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[j + 2] = B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
        out[j + 3] = B64URL_ALPHABET[b2 & 0x3f];
        i += 3;
        j += 4;
    }
    let b30 = input[30] as usize;
    let b31 = input[31] as usize;
    out[40] = B64URL_ALPHABET[b30 >> 2];
    out[41] = B64URL_ALPHABET[((b30 & 0x03) << 4) | (b31 >> 4)];
    out[42] = B64URL_ALPHABET[(b31 & 0x0f) << 2];
    out
}

fn skip_json_whitespace(bytes: &Bytes, mut index: u32) -> u32 {
    while let Some(byte) = bytes.get(index) {
        if byte == b' ' || byte == b'\t' || byte == b'\r' || byte == b'\n' {
            index += 1;
        } else {
            break;
        }
    }
    index
}

fn parse_json_string(bytes: &Bytes, start: u32) -> Option<(u32, u32)> {
    if bytes.get(start)? != b'"' {
        return None;
    }
    let mut index = start + 1;
    let mut escaped = false;
    while let Some(byte) = bytes.get(index) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some((start + 1, index));
        } else if byte < 0x20 {
            return None;
        }
        index += 1;
    }
    None
}

fn byte_range_equals(bytes: &Bytes, start: u32, end: u32, expected: &[u8]) -> bool {
    if end.saturating_sub(start) != expected.len() as u32 {
        return false;
    }
    expected
        .iter()
        .enumerate()
        .all(|(offset, expected_byte)| bytes.get(start + offset as u32) == Some(*expected_byte))
}

fn top_level_json_string_field_matches_once(
    client_data_json: &Bytes,
    field: &[u8],
    expected: &[u8],
) -> bool {
    let json_len = client_data_json.len();
    let mut index = skip_json_whitespace(client_data_json, 0);
    if client_data_json.get(index) != Some(b'{') {
        return false;
    }
    index = skip_json_whitespace(client_data_json, index + 1);
    if client_data_json.get(index) == Some(b'}') {
        return false;
    }

    let mut field_count = 0u32;
    let mut field_matches = false;
    loop {
        index = skip_json_whitespace(client_data_json, index);
        let Some((key_start, key_end)) = parse_json_string(client_data_json, index) else {
            return false;
        };
        index = skip_json_whitespace(client_data_json, key_end + 1);
        if client_data_json.get(index) != Some(b':') {
            return false;
        }
        index = skip_json_whitespace(client_data_json, index + 1);

        let value_start = index;
        let value = match client_data_json.get(index) {
            Some(b'"') => {
                let Some((content_start, content_end)) = parse_json_string(client_data_json, index)
                else {
                    return false;
                };
                index = content_end + 1;
                Some((content_start, content_end))
            }
            Some(byte) if byte != b'{' && byte != b'[' && byte != b']' => {
                while let Some(primitive_byte) = client_data_json.get(index) {
                    if primitive_byte == b','
                        || primitive_byte == b'}'
                        || primitive_byte == b' '
                        || primitive_byte == b'\t'
                        || primitive_byte == b'\r'
                        || primitive_byte == b'\n'
                    {
                        break;
                    }
                    if primitive_byte == b'{'
                        || primitive_byte == b'['
                        || primitive_byte == b']'
                        || primitive_byte == b'"'
                    {
                        return false;
                    }
                    index += 1;
                }
                if index == value_start {
                    return false;
                }
                None
            }
            _ => return false,
        };

        if byte_range_equals(client_data_json, key_start, key_end, field) {
            field_count += 1;
            field_matches = match value {
                Some((content_start, content_end)) => {
                    byte_range_equals(client_data_json, content_start, content_end, expected)
                }
                None => false,
            };
        }

        index = skip_json_whitespace(client_data_json, index);
        match client_data_json.get(index) {
            Some(b',') => index += 1,
            Some(b'}') => {
                index += 1;
                break;
            }
            _ => return false,
        }
    }

    skip_json_whitespace(client_data_json, index) == json_len && field_count == 1 && field_matches
}

fn contains_client_data_type(client_data_json: &Bytes) -> bool {
    top_level_json_string_field_matches_once(client_data_json, b"type", b"webauthn.get")
}

fn contains_challenge_field(client_data_json: &Bytes, expected_b64: &[u8; 43]) -> bool {
    top_level_json_string_field_matches_once(client_data_json, b"challenge", expected_b64)
}

#[contract]
pub struct PasskeyAccountContract;

#[contractimpl]
impl PasskeyAccountContract {
    pub fn __constructor(
        env: Env,
        credential_id: Bytes,
        public_key: BytesN<65>,
        recovery: Option<Address>,
    ) -> Result<(), AccountError> {
        validate_credential_id(&credential_id)?;
        if public_key.get(0) != Some(0x04) {
            return Err(AccountError::InvalidPublicKey);
        }
        env.storage()
            .instance()
            .set(&DataKey::Passkey(credential_id.clone()), &public_key);
        env.storage()
            .instance()
            .set(&DataKey::SignCount(credential_id), &0u32);
        env.storage().instance().set(&DataKey::PasskeyCount, &1u32);
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        env.storage()
            .instance()
            .set(&DataKey::RecoveryDelaySecs, &DEFAULT_RECOVERY_DELAY_SECS);
        if let Some(rec) = recovery {
            env.storage().instance().set(&DataKey::RecoverySigner, &rec);
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Replaces this account contract executable with an uploaded WASM hash (self auth only).
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        env.deployer()
            .update_current_contract_wasm(new_wasm_hash.clone());
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        ContractUpgraded { new_wasm_hash }.publish(&env);
        Ok(())
    }

    pub fn add_passkey(
        env: Env,
        credential_id: Bytes,
        public_key: BytesN<65>,
    ) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        validate_credential_id(&credential_id)?;
        if public_key.get(0) != Some(0x04) {
            return Err(AccountError::InvalidPublicKey);
        }
        let key = DataKey::Passkey(credential_id.clone());
        if env.storage().instance().has(&key) {
            return Err(AccountError::CredentialAlreadyExists);
        }
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(0);
        let next_count = count
            .checked_add(1)
            .ok_or(AccountError::MaxPasskeysReached)?;
        if next_count > MAX_PASSKEYS {
            return Err(AccountError::MaxPasskeysReached);
        }
        env.storage().instance().set(&key, &public_key);
        env.storage()
            .instance()
            .set(&DataKey::SignCount(credential_id), &0u32);
        env.storage()
            .instance()
            .set(&DataKey::PasskeyCount, &next_count);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        PasskeyAdded {
            credential_id,
            public_key,
        }
        .publish(&env);
        Ok(())
    }

    pub fn remove_passkey(env: Env, credential_id: Bytes) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        let key = DataKey::Passkey(credential_id.clone());
        if !env.storage().instance().has(&key) {
            return Err(AccountError::UnknownCredential);
        }
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(1);
        let has_recovery = env.storage().instance().has(&DataKey::RecoverySigner);
        if count <= 1 && !has_recovery {
            return Err(AccountError::CannotRemoveLastAuthMethod);
        }
        env.storage().instance().remove(&key);
        env.storage()
            .instance()
            .remove(&DataKey::SignCount(credential_id));
        env.storage()
            .instance()
            .set(&DataKey::PasskeyCount, &count.saturating_sub(1));
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        PasskeyRemoved { credential_id }.publish(&env);
        Ok(())
    }

    pub fn set_recovery_signer(env: Env, recovery: Option<Address>) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        let contract_address = env.current_contract_address();
        if recovery.as_ref() == Some(&contract_address) {
            return Err(AccountError::InvalidRecoverySigner);
        }
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(0);
        if recovery.is_none() && count == 0 {
            return Err(AccountError::CannotRemoveLastAuthMethod);
        }
        match &recovery {
            Some(addr) => env.storage().instance().set(&DataKey::RecoverySigner, addr),
            None => env.storage().instance().remove(&DataKey::RecoverySigner),
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        RecoverySignerUpdated {
            recovery_signer: recovery,
        }
        .publish(&env);
        Ok(())
    }

    /// Starts a time-locked recovery that replaces the wallet's recovery credential.
    pub fn initiate_recovery(
        env: Env,
        new_credential_id: Bytes,
        new_public_key: BytesN<65>,
    ) -> Result<(), AccountError> {
        let recovery: Address = env
            .storage()
            .instance()
            .get(&DataKey::RecoverySigner)
            .ok_or(AccountError::RecoveryNotConfigured)?;
        if recovery == env.current_contract_address() {
            return Err(AccountError::InvalidRecoverySigner);
        }
        recovery.require_auth();
        if new_public_key.get(0) != Some(0x04) {
            return Err(AccountError::InvalidPublicKey);
        }
        if env.storage().instance().has(&DataKey::PendingRecovery) {
            return Err(AccountError::RecoveryAlreadyPending);
        }
        let delay_secs = Self::get_recovery_delay_secs(env.clone());
        let execute_after = env
            .ledger()
            .timestamp()
            .checked_add(delay_secs)
            .ok_or(AccountError::InvalidRecoveryDelay)?;
        let pending = PendingRecovery {
            new_credential_id,
            new_public_key,
            execute_after,
        };
        env.storage()
            .instance()
            .set(&DataKey::PendingRecovery, &pending);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Cancels a pending recovery. The active passkey authorizes this call for the account.
    pub fn cancel_recovery(env: Env) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        if !env.storage().instance().has(&DataKey::PendingRecovery) {
            return Err(AccountError::RecoveryNotPending);
        }
        env.storage().instance().remove(&DataKey::PendingRecovery);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Executes a pending recovery once its timelock has elapsed.
    pub fn execute_recovery(env: Env) -> Result<(), AccountError> {
        let pending: PendingRecovery = env
            .storage()
            .instance()
            .get(&DataKey::PendingRecovery)
            .ok_or(AccountError::RecoveryNotPending)?;
        if env.ledger().timestamp() < pending.execute_after {
            return Err(AccountError::RecoveryDelayNotElapsed);
        }
        if pending.new_public_key.get(0) != Some(0x04) {
            return Err(AccountError::InvalidPublicKey);
        }
        Self::insert_passkey(&env, &pending.new_credential_id, &pending.new_public_key);
        env.storage().instance().remove(&DataKey::PendingRecovery);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        PasskeyAdded {
            credential_id: pending.new_credential_id,
            public_key: pending.new_public_key,
        }
        .publish(&env);
        Ok(())
    }

    pub fn set_recovery_delay_secs(env: Env, delay_secs: u64) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        env.storage()
            .instance()
            .set(&DataKey::RecoveryDelaySecs, &delay_secs);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn set_recovery_delay(env: Env, delay_secs: u64) -> Result<(), AccountError> {
        Self::set_recovery_delay_secs(env, delay_secs)
    }

    pub fn get_recovery_delay_secs(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::RecoveryDelaySecs)
            .unwrap_or(DEFAULT_RECOVERY_DELAY_SECS)
    }

    pub fn get_recovery_delay(env: Env) -> u64 {
        Self::get_recovery_delay_secs(env)
    }

    pub fn get_pending_recovery(env: Env) -> Option<PendingRecovery> {
        env.storage().instance().get(&DataKey::PendingRecovery)
    }

    pub fn get_passkey(env: Env, credential_id: Bytes) -> Option<BytesN<65>> {
        env.storage()
            .instance()
            .get(&DataKey::Passkey(credential_id))
    }

    pub fn get_passkey_count(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(0)
    }

    pub fn get_recovery_signer(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::RecoverySigner)
    }

    /// Returns the next account authorization nonce.
    /// WebAuthn clients use SHA256(signature_payload || nonce.to_be_bytes()) as the challenge.
    pub fn get_nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Nonce).unwrap_or(0)
    }

    /// Updates the required WebAuthn rpIdHash, or clears the check when `None`.
    pub fn set_rp_id_hash(env: Env, rp_id_hash: Option<BytesN<32>>) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        match rp_id_hash {
            Some(hash) => env.storage().instance().set(&DataKey::RpIdHash, &hash),
            None => env.storage().instance().remove(&DataKey::RpIdHash),
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn get_rp_id_hash(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::RpIdHash)
    }

    /// Configures whether WebAuthn assertions must include the User Verification flag.
    pub fn set_require_uv(env: Env, require_uv: bool) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        env.storage()
            .instance()
            .set(&DataKey::RequireUv, &require_uv);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn get_require_uv(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::RequireUv)
            .unwrap_or(false)
    }

    pub fn get_sign_count(env: Env, credential_id: Bytes) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::SignCount(credential_id))
            .unwrap_or(0)
    }
}

impl PasskeyAccountContract {
    fn insert_passkey(env: &Env, credential_id: &Bytes, public_key: &BytesN<65>) {
        let key = DataKey::Passkey(credential_id.clone());
        let is_new = !env.storage().instance().has(&key);
        env.storage().instance().set(&key, public_key);
        if is_new {
            let count: u32 = env
                .storage()
                .instance()
                .get(&DataKey::PasskeyCount)
                .unwrap_or(0);
            env.storage()
                .instance()
                .set(&DataKey::PasskeyCount, &(count + 1));
        }
    }
}

#[contractimpl]
impl CustomAccountInterface for PasskeyAccountContract {
    type Signature = AccountSignature;
    type Error = AccountError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let nonce = Self::get_nonce(env.clone());
        let next_nonce = nonce.checked_add(1).ok_or(AccountError::NonceExhausted)?;
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        match signature {
            AccountSignature::Recovery => {
                let recovery: Address = env
                    .storage()
                    .instance()
                    .get(&DataKey::RecoverySigner)
                    .ok_or(AccountError::RecoveryNotConfigured)?;
                if recovery == env.current_contract_address() {
                    return Err(AccountError::InvalidRecoverySigner);
                }
                recovery.require_auth();
                RecoveryAuthUsed {
                    recovery_signer: recovery,
                }
                .publish(&env);
            }
            AccountSignature::WebAuthn(cred) => {
                let credential_id = cred.credential_id.clone();
                let public_key: BytesN<65> = env
                    .storage()
                    .instance()
                    .get(&DataKey::Passkey(credential_id.clone()))
                    .ok_or(AccountError::UnknownCredential)?;

                // Authenticator data must be at least 37 bytes (32 rpIdHash + 1 flags + 4 signCount)
                if cred.authenticator_data.len() < 37 {
                    return Err(AccountError::InvalidAuthenticatorData);
                }

                // Byte 32 is flags; bit 0 (0x01) is User Present (UP)
                let flags = cred
                    .authenticator_data
                    .get(32)
                    .ok_or(AccountError::InvalidAuthenticatorData)?;
                if (flags & 0x01) == 0 {
                    return Err(AccountError::UserNotPresent);
                }

                let require_uv: bool = env
                    .storage()
                    .instance()
                    .get(&DataKey::RequireUv)
                    .unwrap_or(false);
                if require_uv && (flags & 0x04) == 0 {
                    return Err(AccountError::UserNotVerified);
                }

                if let Some(expected_rp_id_hash) = env
                    .storage()
                    .instance()
                    .get::<_, BytesN<32>>(&DataKey::RpIdHash)
                {
                    let mut actual_rp_id_hash = [0u8; 32];
                    for (idx, byte) in cred.authenticator_data.iter().take(32).enumerate() {
                        actual_rp_id_hash[idx] = byte;
                    }
                    if BytesN::from_array(&env, &actual_rp_id_hash) != expected_rp_id_hash {
                        return Err(AccountError::InvalidRpIdHash);
                    }
                }

                if !contains_client_data_type(&cred.client_data_json) {
                    return Err(AccountError::InvalidClientDataType);
                }

                // Bind the challenge to the current sequential account nonce.
                // The nonce is an unsigned 64 bit integer in big endian byte order.
                let mut challenge_payload = Bytes::from_array(&env, &signature_payload.to_array());
                challenge_payload.extend_from_array(&nonce.to_be_bytes());
                let challenge_digest = env.crypto().sha256(&challenge_payload);
                let expected_b64 = encode_base64url_32(&challenge_digest.to_array());
                if !contains_challenge_field(&cred.client_data_json, &expected_b64) {
                    return Err(AccountError::ChallengeMismatch);
                }

                // Compute SHA-256(authenticator_data || SHA-256(client_data_json))
                let client_data_hash = env.crypto().sha256(&cred.client_data_json);
                let mut signed_data = cred.authenticator_data.clone();
                signed_data.extend_from_array(&client_data_hash.to_array());
                let message_digest = env.crypto().sha256(&signed_data);

                // Host trap panics on invalid signature
                env.crypto()
                    .secp256r1_verify(&public_key, &message_digest, &cred.signature);

                let new_sign_count = u32::from_be_bytes([
                    cred.authenticator_data
                        .get(33)
                        .ok_or(AccountError::InvalidAuthenticatorData)?,
                    cred.authenticator_data
                        .get(34)
                        .ok_or(AccountError::InvalidAuthenticatorData)?,
                    cred.authenticator_data
                        .get(35)
                        .ok_or(AccountError::InvalidAuthenticatorData)?,
                    cred.authenticator_data
                        .get(36)
                        .ok_or(AccountError::InvalidAuthenticatorData)?,
                ]);
                let stored_sign_count: u32 = env
                    .storage()
                    .instance()
                    .get(&DataKey::SignCount(credential_id.clone()))
                    .unwrap_or(0);
                if (new_sign_count != 0 || stored_sign_count != 0)
                    && new_sign_count <= stored_sign_count
                {
                    return Err(AccountError::SignCountNotIncreasing);
                }
                env.storage()
                    .instance()
                    .set(&DataKey::SignCount(credential_id), &new_sign_count);
            }
        }

        // Consume the nonce only after the passkey signature or recovery authorization succeeds.
        env.storage().instance().set(&DataKey::Nonce, &next_nonce);
        Ok(())
    }
}

#[cfg(test)]
mod test;
