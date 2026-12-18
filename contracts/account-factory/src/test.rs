use super::*;
use soroban_sdk::{
    events::Event,
    testutils::{
        storage::Persistent as _, Address as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke,
    },
    IntoVal,
};

const PASSKEY_ACCOUNT_WASM: &[u8] =
    include_bytes!("../../../target/wasm32v1-none/release/passkey_account.wasm");

fn valid_public_key(env: &Env) -> BytesN<65> {
    let mut pubkey_arr = [0x11u8; 65];
    pubkey_arr[0] = 0x04;
    BytesN::from_array(env, &pubkey_arr)
}

fn setup_factory(
    env: &Env,
) -> (
    Address,
    Address,
    AccountFactoryContractClient<'_>,
    BytesN<32>,
) {
    let admin = Address::generate(env);
    let wasm_hash = env.deployer().upload_contract_wasm(PASSKEY_ACCOUNT_WASM);
    let factory_id = env.register(AccountFactoryContract, (admin.clone(), wasm_hash.clone()));
    let client = AccountFactoryContractClient::new(env, &factory_id);
    (admin, factory_id, client, wasm_hash)
}

#[test]
fn test_deterministic_address_prediction_and_deployment() {
    let env = Env::default();
    let (admin, factory_id, client, wasm_hash) = setup_factory(&env);

    assert_eq!(client.get_admin(), Some(admin));
    assert_eq!(client.get_wasm_hash(), Some(wasm_hash));

    let salt_a = BytesN::from_array(&env, &[0xaa; 32]);
    let salt_b = BytesN::from_array(&env, &[0xbb; 32]);

    let predicted_a = client.get_address(&salt_a);
    let predicted_b = client.get_address(&salt_b);
    assert_ne!(predicted_a, predicted_b);
    assert!(!client.is_deployed(&salt_a));

    let cred_id = Bytes::from_slice(&env, b"cred-factory-01");
    let pubkey = valid_public_key(&env);

    let deployed_a = client.deploy(&salt_a, &cred_id, &pubkey, &None);
    assert_eq!(deployed_a, predicted_a);
    assert!(client.is_deployed(&salt_a));
    assert_eq!(
        env.events().all().filter_by_contract(&factory_id),
        [AccountDeployed {
            salt: salt_a.clone(),
            account: deployed_a.clone(),
            has_recovery: false,
        }
        .to_xdr(&env, &factory_id)]
    );

    // Idempotent re-deploy returns the same address without failing
    let deployed_again = client.deploy(&salt_a, &cred_id, &pubkey, &None);
    assert_eq!(deployed_again, predicted_a);
    assert!(env
        .events()
        .all()
        .filter_by_contract(&factory_id)
        .events()
        .is_empty());

    let recovery = Address::generate(&env);
    let deployed_b = client.deploy(&salt_b, &cred_id, &pubkey, &Some(recovery));
    assert_eq!(deployed_b, predicted_b);
    assert_eq!(
        env.events().all().filter_by_contract(&factory_id),
        [AccountDeployed {
            salt: salt_b,
            account: deployed_b,
            has_recovery: true,
        }
        .to_xdr(&env, &factory_id)]
    );
}

#[test]
fn test_admin_controls_and_wasm_hash_rotation() {
    let env = Env::default();
    let (admin, factory_id, client, wasm_hash) = setup_factory(&env);
    let new_admin = Address::generate(&env);
    let other = Address::generate(&env);
    let rotated_hash = BytesN::from_array(&env, &[0xaa; 32]);
    let second_hash = BytesN::from_array(&env, &[0xbb; 32]);

    env.mock_auths(&[]);
    assert!(client.try_update_wasm_hash(&rotated_hash).is_err());
    assert_eq!(client.get_wasm_hash(), Some(wasm_hash));

    env.mock_auths(&[MockAuth {
        address: &other,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "update_wasm_hash",
            args: (rotated_hash.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(client.try_update_wasm_hash(&rotated_hash).is_err());

    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "update_wasm_hash",
            args: (rotated_hash.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.update_wasm_hash(&rotated_hash);
    assert_eq!(client.get_wasm_hash(), Some(rotated_hash));

    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "rotate_admin",
            args: (new_admin.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(client.try_rotate_admin(&new_admin).is_err());
    assert_eq!(client.get_admin(), Some(admin.clone()));

    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "rotate_admin",
            args: (new_admin.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(client.try_rotate_admin(&new_admin).is_err());
    assert_eq!(client.get_admin(), Some(admin.clone()));

    env.mock_auths(&[
        MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &factory_id,
                fn_name: "rotate_admin",
                args: (new_admin.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        },
        MockAuth {
            address: &new_admin,
            invoke: &MockAuthInvoke {
                contract: &factory_id,
                fn_name: "rotate_admin",
                args: (new_admin.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        },
    ]);
    client.rotate_admin(&new_admin);
    assert_eq!(client.get_admin(), Some(new_admin.clone()));

    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "update_wasm_hash",
            args: (second_hash.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(client.try_update_wasm_hash(&second_hash).is_err());

    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &factory_id,
            fn_name: "update_wasm_hash",
            args: (second_hash.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.update_wasm_hash(&second_hash);
    assert_eq!(client.get_wasm_hash(), Some(second_hash));
}

#[test]
fn test_deploy_rejects_invalid_inputs() {
    let env = Env::default();
    let (_admin, _factory_id, client, _wasm_hash) = setup_factory(&env);
    let salt = BytesN::from_array(&env, &[0xcc; 32]);
    let credential_id = Bytes::from_slice(&env, b"cred-invalid-input");
    let public_key = valid_public_key(&env);
    let invalid_public_key = BytesN::from_array(&env, &[0x03; 65]);

    assert_eq!(FactoryError::InvalidCredentialId as u32, 3);
    assert_eq!(
        client.try_deploy(&salt, &Bytes::new(&env), &public_key, &None),
        Err(Ok(FactoryError::InvalidCredentialId))
    );
    assert!(!client.is_deployed(&salt));

    assert_eq!(
        client.try_deploy(&salt, &credential_id, &invalid_public_key, &None),
        Err(Ok(FactoryError::InvalidPublicKey))
    );
    assert!(!client.is_deployed(&salt));
}

#[test]
fn test_repeated_deploy_extends_deployed_by_salt_ttl() {
    let env = Env::default();
    let (_admin, factory_id, client, _wasm_hash) = setup_factory(&env);
    let salt = BytesN::from_array(&env, &[0xdd; 32]);
    let credential_id = Bytes::from_slice(&env, b"cred-ttl-refresh");
    let public_key = valid_public_key(&env);
    let salt_key = FactoryDataKey::DeployedBySalt(salt.clone());

    let deployed = client.deploy(&salt, &credential_id, &public_key, &None);
    let initial_ttl = env.as_contract(&factory_id, || {
        env.storage().persistent().get_ttl(&salt_key)
    });
    assert!(initial_ttl > 0);

    env.ledger()
        .with_mut(|ledger| ledger.sequence_number += 100_000);
    let aged_ttl = env.as_contract(&factory_id, || {
        env.storage().persistent().get_ttl(&salt_key)
    });
    assert!(aged_ttl < initial_ttl);

    let deployed_again = client.deploy(&salt, &credential_id, &public_key, &None);
    assert_eq!(deployed_again, deployed);
    let refreshed_ttl = env.as_contract(&factory_id, || {
        env.storage().persistent().get_ttl(&salt_key)
    });
    assert!(refreshed_ttl > aged_ttl);
    assert!(refreshed_ttl <= env.storage().max_ttl());
}

#[test]
fn test_clamp_ttl_respects_network_maximum() {
    let env = Env::default();
    env.ledger().set_max_entry_ttl(100);

    assert_eq!(env.storage().max_ttl(), 100);
    assert_eq!(
        clamp_ttl(&env, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT),
        (100, 100)
    );
    assert_eq!(clamp_ttl(&env, 75, 50), (50, 50));
}

#[test]
fn test_upgrade_requires_factory_admin_and_emits_event() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let initial_hash = env.deployer().upload_contract_wasm(Bytes::new(&env));
    let factory_id = env.register(
        AccountFactoryContract,
        (admin.clone(), initial_hash.clone()),
    );
    let client = AccountFactoryContractClient::new(&env, &factory_id);

    env.set_auths(&[]);
    assert!(client.try_upgrade(&initial_hash).is_err());

    env.mock_all_auths();
    client.upgrade(&initial_hash);
    assert_eq!(
        env.events().all(),
        [ContractUpgraded {
            new_wasm_hash: initial_hash,
        }
        .to_xdr(&env, &factory_id)]
    );
    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, admin);
}
