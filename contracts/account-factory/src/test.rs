use super::*;
use soroban_sdk::testutils::{Address as _, Events as _};
use soroban_sdk::Event;

const PASSKEY_ACCOUNT_WASM: &[u8] =
    include_bytes!("../../../target/wasm32v1-none/release/passkey_account.wasm");

#[test]
fn test_deterministic_address_prediction_and_deployment() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let wasm_hash = env.deployer().upload_contract_wasm(PASSKEY_ACCOUNT_WASM);
    let factory_id = env.register(AccountFactoryContract, (admin.clone(), wasm_hash.clone()));
    let client = AccountFactoryContractClient::new(&env, &factory_id);

    assert_eq!(client.get_admin(), Some(admin));
    assert_eq!(client.get_wasm_hash(), Some(wasm_hash));

    let salt_a = BytesN::from_array(&env, &[0xaa; 32]);
    let salt_b = BytesN::from_array(&env, &[0xbb; 32]);

    let predicted_a = client.get_address(&salt_a);
    let predicted_b = client.get_address(&salt_b);
    assert_ne!(predicted_a, predicted_b);
    assert!(!client.is_deployed(&salt_a));

    let cred_id = Bytes::from_slice(&env, b"cred-factory-01");
    let mut pubkey_arr = [0x11u8; 65];
    pubkey_arr[0] = 0x04;
    let pubkey = BytesN::from_array(&env, &pubkey_arr);

    let deployed_a = client.deploy(&salt_a, &cred_id, &pubkey, &None);
    assert_eq!(deployed_a, predicted_a);
    assert!(client.is_deployed(&salt_a));

    // Idempotent re-deploy returns the same address without failing
    let deployed_again = client.deploy(&salt_a, &cred_id, &pubkey, &None);
    assert_eq!(deployed_again, predicted_a);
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
