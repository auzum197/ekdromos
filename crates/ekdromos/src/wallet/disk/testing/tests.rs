use crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED;
use crate::wallet::disk::WalletEncoder;
use bip0039::Mnemonic;
use zcash_keys::keys::Era;

use crate::{
    config::{Birthday, ChainType, DEFAULT_INDEXER_URI_TESTNET, WalletConfig},
    lightclient::{Encryption, LightClient, Unlock, store::FileStore},
    testutils::default_test_wallet_settings,
    wallet::{LightWallet, keys::unified::UnifiedKeyStore},
};

#[tokio::test]
async fn reload_wallet_from_file() {
    let wallet_dir = tempfile::tempdir().unwrap();
    let chain_type = ChainType::Testnet;

    let store = FileStore::new(wallet_dir.path().join("wallet.dat"));
    let indexer_uri: http::Uri = DEFAULT_INDEXER_URI_TESTNET.parse().unwrap();
    let mid_client = LightClient::create(
        store.clone(),
        chain_type,
        indexer_uri.clone(),
        WalletConfig::MnemonicPhrase {
            mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
            no_of_accounts: 1.try_into().unwrap(),
            birthday: Birthday::Height(2_000_000),
            wallet_settings: default_test_wallet_settings(),
        },
        Encryption::None,
    )
    .await
    .unwrap();

    mid_client.close().await.unwrap();

    let loaded_client = LightClient::open(store, chain_type, indexer_uri, Unlock::Plaintext)
        .await
        .unwrap();
    let loaded_wallet = loaded_client.wallet().read().await;

    let expected_mnemonic = Mnemonic::from_phrase(CHIMNEY_BETTER_SEED.to_string()).unwrap();

    let expected_keys =
        UnifiedKeyStore::new_from_mnemonic(chain_type, &expected_mnemonic, zip32::AccountId::ZERO)
            .unwrap();

    let UnifiedKeyStore::Spend(usk) = &loaded_wallet.account_keys(zip32::AccountId::ZERO).unwrap()
    else {
        panic!("should be spending key!")
    };
    let UnifiedKeyStore::Spend(expected_usk) = &expected_keys else {
        panic!("should be spending key!")
    };

    assert_eq!(
        usk.to_bytes(Era::Orchard),
        expected_usk.to_bytes(Era::Orchard)
    );
    assert_eq!(usk.orchard().to_bytes(), expected_usk.orchard().to_bytes());
    assert_eq!(usk.sapling().to_bytes(), expected_usk.sapling().to_bytes());
    assert_eq!(
        usk.transparent().to_bytes(),
        expected_usk.transparent().to_bytes()
    );

    assert_eq!(loaded_wallet.first_keyring().unified_addresses.len(), 1);
    for addr in loaded_wallet.first_keyring().unified_addresses.values() {
        let addr = addr.address();
        assert!(addr.orchard().is_some());
        assert!(addr.sapling().is_none());
        assert!(addr.transparent().is_none());
    }

    let ufvk = usk.to_unified_full_viewing_key();
    let ufvk_string = ufvk.encode(&chain_type).unwrap();
    let wallet_config = WalletConfig::Ufvk {
        ufvk: ufvk_string.clone(),
        birthday: Birthday::Height(loaded_client.birthday()),
        wallet_settings: loaded_wallet.wallet_settings.clone(),
    };
    let view_wallet = LightWallet::new(chain_type, wallet_config).unwrap();
    let UnifiedKeyStore::View(v_ufvk) = &view_wallet.account_keys(zip32::AccountId::ZERO).unwrap()
    else {
        panic!("should be viewing key!");
    };
    let v_ufvk_string = v_ufvk.encode(&view_wallet.chain_type).unwrap();
    assert_eq!(ufvk_string, v_ufvk_string);
}

/// Returns true if `haystack` contains `needle` as a contiguous subsequence.
fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// End-to-end at-rest encryption. A plaintext wallet still loads with no passphrase (backward
/// compat). Encrypting via the runtime setter and saving produces an envelope whose bytes never
/// contain the raw seed. The encrypted file round-trips with the correct passphrase and rejects
/// a wrong or absent one.
#[test]
fn encrypted_wallet_round_trip_and_backward_compat() {
    use crate::config::{Birthday, ChainType, WalletConfig};
    use crate::testutils::default_test_wallet_settings;
    use crate::wallet::encryption::is_encrypted;
    use std::num::NonZeroU32;

    let network = ChainType::Testnet;
    let seed = crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED;
    let seed_entropy = Mnemonic::<bip0039::English>::from_phrase(seed.to_string())
        .unwrap()
        .into_entropy();

    let wallet = LightWallet::new(
        network,
        WalletConfig::MnemonicPhrase {
            mnemonic_phrase: seed.to_string(),
            no_of_accounts: NonZeroU32::MIN,
            birthday: Birthday::Height(2_800_000),
            wallet_settings: default_test_wallet_settings(),
        },
    )
    .unwrap();

    // Backward compat: a plaintext save still loads with no passphrase.
    let mut encoder = WalletEncoder::new(None).unwrap();
    let plaintext = encoder
        .encode_changes(&wallet)
        .unwrap()
        .expect("save produced bytes");
    assert!(!is_encrypted(&plaintext));
    assert!(contains_subsequence(&plaintext, &seed_entropy)); // sanity: plaintext leaks the seed
    let (_, reloaded_plain) =
        LightWallet::read_encrypted(plaintext.as_slice(), network, None).unwrap();
    assert!(!reloaded_plain.is_encrypted());

    // Encrypt an already-open wallet via the runtime setter, then save.
    let passphrase = "correct horse battery staple".to_string();
    encoder.set_passphrase(passphrase.clone()).unwrap();
    assert!(encoder.is_encrypted());
    let encrypted = encoder
        .encode_changes(&wallet)
        .unwrap()
        .expect("encrypted save produced bytes");
    assert!(is_encrypted(&encrypted));
    // The raw seed entropy must not appear anywhere in the ciphertext.
    assert!(!contains_subsequence(&encrypted, &seed_entropy));

    // Round-trip with the correct passphrase. The session is carried forward.
    let (reloaded, encoder) =
        LightWallet::read_encrypted(encrypted.as_slice(), network, Some(passphrase.clone()))
            .expect("decrypt with correct passphrase");
    assert!(encoder.is_encrypted());
    assert_eq!(
        reloaded.mnemonic().unwrap().clone().into_entropy(),
        seed_entropy
    );

    // Wrong passphrase and missing passphrase both fail.
    assert!(
        LightWallet::read_encrypted(encrypted.as_slice(), network, Some("nope".to_string()))
            .is_err()
    );
    assert!(LightWallet::read_encrypted(encrypted.as_slice(), network, None).is_err());
}

/// Encryption supplied at construction with a custom KDF memory cost is honored and recorded in
/// the header, and the encrypted bytes round-trip (rejecting a wrong passphrase).
#[test]
fn construction_encryption_records_custom_memory_and_round_trips() {
    use crate::config::{Birthday, ChainType, WalletConfig};
    use crate::testutils::default_test_wallet_settings;
    use crate::wallet::encryption::{Argon2Params, EncryptionConfig, is_encrypted};
    use std::num::NonZeroU32;

    let network = ChainType::Testnet;
    let seed = crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED;
    let passphrase = "a passphrase".to_string();

    // Encrypt at construction with a non-default memory cost (32 MiB) to prove the chosen value
    // is honored.
    let wallet = LightWallet::new(
        network,
        WalletConfig::MnemonicPhrase {
            mnemonic_phrase: seed.to_string(),
            no_of_accounts: NonZeroU32::MIN,
            birthday: Birthday::Height(2_800_000),
            wallet_settings: default_test_wallet_settings(),
        },
    )
    .unwrap();
    let mut encoder = WalletEncoder::new(Some(EncryptionConfig::with_params(
        passphrase.clone(),
        Argon2Params::with_memory_mib(32),
    )))
    .unwrap();

    let bytes = encoder
        .encode_changes(&wallet)
        .unwrap()
        .expect("encrypted save produced bytes");
    assert!(is_encrypted(&bytes));

    // The header records the chosen memory cost (32 MiB = 32*1024 KiB) at bytes [10..14] LE.
    let m_cost = u32::from_le_bytes(bytes[10..14].try_into().unwrap());
    assert_eq!(m_cost, 32 * 1024);

    // Reload reuses the stored params and recovers the seed. A wrong passphrase fails.
    let (reloaded, _) = LightWallet::read_encrypted(bytes.as_slice(), network, Some(passphrase))
        .expect("decrypt with correct passphrase");
    assert!(reloaded.mnemonic().is_some());
    assert!(
        LightWallet::read_encrypted(bytes.as_slice(), network, Some("wrong".to_string())).is_err()
    );
}

#[test]
fn sapling_receivers_without_an_address_move_up_on_load() {
    use std::collections::BTreeMap;

    use crate::wallet::{
        disk::WalletFile,
        keys::KeyringId,
        keys::unified::{ReceiverSelection, Revision, UnifiedAddressId, UnifiedAddressSpec},
    };

    let chain_type = ChainType::Testnet;
    let wallet = LightWallet::new(
        chain_type,
        WalletConfig::MnemonicPhrase {
            mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
            no_of_accounts: 1.try_into().unwrap(),
            birthday: Birthday::Height(2_000_000),
            wallet_settings: default_test_wallet_settings(),
        },
    )
    .unwrap();
    let mut bytes = Vec::new();
    wallet.write(&mut bytes, &chain_type).unwrap();
    let mut file = WalletFile::read(bytes.as_slice(), chain_type).unwrap();

    let account = file
        .keyrings
        .get_mut(&KeyringId::FIRST)
        .and_then(|keyring| keyring.accounts.get_mut(&zip32::AccountId::ZERO))
        .unwrap();
    let keys = &account.keys;
    let next_sapling = |from| {
        keys.find_unified_address(from, ReceiverSelection::sapling_only())
            .unwrap()
            .0
    };
    let without_sapling = (0..).find(|&index| next_sapling(index) != index).unwrap();
    let with_sapling = next_sapling(without_sapling);
    let id = |address_index| UnifiedAddressId {
        account_id: zip32::AccountId::ZERO.into(),
        address_index,
    };
    let spec = |receivers| UnifiedAddressSpec {
        receivers,
        revision: Revision::R0,
    };
    account.unified_addresses = BTreeMap::from([
        (without_sapling, spec(ReceiverSelection::sapling_only())),
        (with_sapling, spec(ReceiverSelection::orchard_only())),
    ]);

    let wallet = LightWallet::from_file(file).unwrap();
    assert_eq!(
        wallet
            .first_keyring()
            .unified_addresses
            .keys()
            .collect::<Vec<_>>(),
        [&id(with_sapling)]
    );
    let address = &wallet.first_keyring().unified_addresses[&id(with_sapling)];
    assert!(address.address().has_orchard());
    assert!(address.address().has_sapling());
    assert_eq!(address.revision(), Revision::R0);
}

/// A wallet of a Pendrake release stores no revision. Its addresses keep the `u1` form that the
/// release gave, next to new addresses in the form they are generated in.
#[test]
fn each_address_keeps_the_revision_it_was_generated_at() {
    use crate::wallet::keys::unified::{ReceiverSelection, Revision, WalletUnifiedAddress};

    let chain_type = ChainType::Mainnet;
    let released = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../persistence/tests/wallet_file/data/pendrake-v0.0.2/addresses-settings-mainnet.dat"
    ))
    .unwrap();
    let mut wallet = LightWallet::read(released.as_slice(), chain_type).unwrap();
    let released_ids: Vec<_> = wallet
        .first_keyring()
        .unified_addresses
        .keys()
        .copied()
        .collect();
    assert!(!released_ids.is_empty());
    for address in wallet.first_keyring().unified_addresses.values() {
        assert_eq!(address.revision(), Revision::R0);
        assert!(address.encode(&chain_type).starts_with("u1"));
    }

    let mut generate = |revision| {
        wallet
            .generate_unified_address(
                ReceiverSelection::orchard_only(),
                revision,
                zip32::AccountId::ZERO,
            )
            .unwrap()
    };
    let generated = [generate(Revision::R0), generate(Revision::R2)];

    let mut saved = Vec::new();
    wallet.write(&mut saved, &chain_type).unwrap();
    let reloaded = LightWallet::read(saved.as_slice(), chain_type).unwrap();
    assert_eq!(
        reloaded.first_keyring().unified_addresses,
        wallet.first_keyring().unified_addresses
    );
    for id in released_ids {
        assert_eq!(
            reloaded.first_keyring().unified_addresses[&id].revision(),
            Revision::R0
        );
    }
    let forms = generated.map(|(id, address)| {
        let stored: &WalletUnifiedAddress = &reloaded.first_keyring().unified_addresses[&id];
        assert_eq!(*stored, address);
        stored.encode(&chain_type)
    });
    assert!(forms[0].starts_with("u1"));
    assert!(forms[1].starts_with("zu1"));
}
