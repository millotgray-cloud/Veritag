use soroban_sdk::{contractevent, Address, Bytes, BytesN};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyAdded {
    pub credential_id: Bytes,
    pub public_key: BytesN<65>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyRemoved {
    pub credential_id: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoverySignerUpdated {
    pub recovery_signer: Option<Address>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryAuthUsed {
    pub recovery_signer: Address,
}
