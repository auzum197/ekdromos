//! A merged database must hold the same data for each wallet as the database that the wallet came
//! from, and must not scan its old blocks again.

use std::num::NonZeroU32;

use chain_router::{AllowedIdentifiers, Integrity};
use ekdromos_common::wallet::MAX_REORG_ALLOWANCE;
use ekdromos_persistence::{WalletFile, write_flat};
use pepper_sync::keys::WalletId;
use zcash_protocol::{PoolType, consensus::BlockHeight};

use super::{
    Encryption, LightClient, LightClientBuilder, MergedClient, Unlock,
    error::{CreateError, MergeStoresError, OpenError},
    imported_keys_tests::{
        ACCOUNT, assert_same_data, coins, host_and_guest, listed, outputs_without_witnesses,
        scanned_heights, send, ufvk,
    },
    store::{FileStore, MemoryStore, WalletStore as _},
};
use crate::{
    config::ChainType,
    testutils::{
        lightclient::get_base_address,
        mock_indexer::{MockNet, faucet_funding_transaction},
        vectors::seeds::{
            ABANDON_ART_SEED, CHIMNEY_BETTER_SEED, DARKSIDE_SEED, HOSPITAL_MUSEUM_SEED,
        },
    },
    wallet::{
        LightWallet, WalletDb,
        disk::WalletSerializer,
        encryption::{self, Argon2Params, EncryptionConfig},
        error::WalletImportError,
        merge::{MergeError, Merged},
    },
};

async fn db(client: &LightClient, net: &MockNet) -> WalletDb {
    let bytes = client.serialized_wallets().await.unwrap();
    WalletDb::read(&bytes[..], net.chain_type()).unwrap()
}

/// The database after a write to its file and a read, as a client that was closed has it.
fn stored(db: &WalletDb) -> WalletDb {
    let mut bytes = vec![];
    db.write(&mut bytes, &db.chain_type()).unwrap();
    WalletDb::read(&bytes[..], db.chain_type()).unwrap()
}

fn store_of(bytes: &[u8]) -> MemoryStore {
    let store = MemoryStore::default();
    store.write(bytes).unwrap();
    store
}

fn builder(net: &MockNet) -> LightClientBuilder {
    LightClient::builder(net.chain_type())
        .indexer(
            net.indexer_uri(),
            Integrity::Assumed,
            AllowedIdentifiers::all(),
        )
        .unwrap()
}

fn encryption(passphrase: &str) -> EncryptionConfig {
    let kdf = Argon2Params {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
    EncryptionConfig::with_params(passphrase.into(), kdf)
}

async fn encrypted(client: &LightClient, net: &MockNet, passphrase: &str) -> Vec<u8> {
    let serializer = WalletSerializer::new(Some(encryption(passphrase))).unwrap();
    serializer.serialize(&db(client, net).await).unwrap()
}

/// A host and a guest that paid each other in old blocks and in the blocks that a merge removes.
/// Both are at the chain tip.
async fn synced_host_and_guest(net: &mut MockNet) -> (LightClient, LightClient) {
    let (mut host, mut guest) = host_and_guest(net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    send(net, &mut host, &guest_address, 50_000).await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(MAX_REORG_ALLOWANCE + 200);
    // this spends a note of an old block in a block that the merge removes
    send(net, &mut guest, &host_address, 40_000).await;
    net.chain.write().await.mine_empty_blocks(5);
    host.sync_and_await().await.unwrap();
    guest.sync_and_await().await.unwrap();
    (host, guest)
}

#[tokio::test]
async fn merged_stores_have_the_data_of_each_wallet() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;

    let mut inputs = vec![];
    for client in [&host, &guest] {
        let store = MemoryStore::default();
        store
            .write(&client.serialized_wallets().await.unwrap())
            .unwrap();
        inputs.push((store, Unlock::Plaintext));
    }
    let MergedClient {
        client: mut merged,
        ids,
    } = LightClient::builder(net.chain_type())
        .indexer(
            net.indexer_uri(),
            Integrity::Assumed,
            AllowedIdentifiers::all(),
        )
        .unwrap()
        .merge_stores(MemoryStore::default(), inputs, Encryption::None)
        .unwrap();

    let guest_id = WalletId::from(1);
    assert_eq!(ids[0][&WalletId::FIRST], WalletId::FIRST);
    assert_eq!(ids[1][&WalletId::FIRST], guest_id);
    // only the blocks that a re-org can replace are scanned again
    let kept = net.chain.read().await.tip() - MAX_REORG_ALLOWANCE;
    assert_eq!(scanned_heights(&merged).await, vec![Some(kept); 2]);

    assert_same_data(&mut merged, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut merged, ACCOUNT.into(), &mut host).await;

    send(&net, &mut guest, &host_address, 25_000).await;
    send(&net, &mut host, &guest_address, 35_000).await;
    assert_same_data(&mut merged, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut merged, ACCOUNT.into(), &mut host).await;

    {
        let mut chain = net.chain.write().await;
        let fork = chain.tip() - 3;
        chain.reorg_to(fork);
        chain.mine_empty_blocks(5);
    }
    assert_same_data(&mut merged, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut merged, ACCOUNT.into(), &mut host).await;
}

/// The wallet that is behind continues at its own block, in both input sequences.
#[tokio::test]
async fn input_that_is_behind_continues_at_its_block() {
    for host_is_first in [true, false] {
        let mut net = MockNet::launch().await;
        let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
        let host_address = get_base_address(&host, PoolType::ORCHARD).await;
        let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
        let guest_kept = net.chain.read().await.tip() - MAX_REORG_ALLOWANCE;
        let stale = db(&guest, &net).await;

        send(&net, &mut host, &guest_address, 60_000).await;
        net.chain.write().await.mine_empty_blocks(1_500);
        send(&net, &mut guest, &host_address, 20_000).await;
        net.chain.write().await.mine_empty_blocks(700);
        host.sync_and_await().await.unwrap();
        let host_kept = net.chain.read().await.tip() - MAX_REORG_ALLOWANCE;

        let (Merged { db: merged, ids }, host_input) = if host_is_first {
            (db(&host, &net).await.merge([stale]).unwrap(), 0)
        } else {
            (stale.merge([db(&host, &net).await]).unwrap(), 1)
        };
        let host_id = ids[host_input][&WalletId::FIRST];
        let guest_id = ids[1 - host_input][&WalletId::FIRST];
        // the client is closed before its first sync
        *host.db().write().await = stored(&merged);
        let mut expected = vec![Some(host_kept), Some(guest_kept)];
        if !host_is_first {
            expected.reverse();
        }
        assert_eq!(scanned_heights(&host).await, expected);

        let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
        assert_same_data(&mut host, guest_id.first_account(), &mut guest).await;
        assert_same_data(&mut host, host_id.first_account(), &mut host_alone).await;
    }
}

/// An input without scanned blocks is scanned from the birthday of its wallet.
#[tokio::test]
async fn input_that_was_never_synced_is_scanned_from_its_birthday() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let new_guest = net.client(CHIMNEY_BETTER_SEED).await;

    let Merged { db: merged, ids } = db(&host, &net)
        .await
        .merge([db(&new_guest, &net).await])
        .unwrap();
    let guest_id = ids[1][&WalletId::FIRST];
    *host.db().write().await = merged;
    assert_eq!(scanned_heights(&host).await[1], None);

    let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
    assert_same_data(&mut host, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut host_alone).await;
}

#[tokio::test]
async fn key_that_two_inputs_have_is_refused() {
    let mut net = MockNet::launch().await;
    let (mut host, guest) = synced_host_and_guest(&mut net).await;
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let guest_account = imported.unwrap().first_account();

    let merged = db(&host, &net).await.merge([db(&guest, &net).await]);
    assert!(matches!(
        merged,
        Err(MergeError::Wallet {
            input: 1,
            source: WalletImportError::AlreadyInWallet(account_id),
        }) if account_id == guest_account
    ));
}

/// Neither input has a block that is final, so both lose their data and find it again.
#[tokio::test]
async fn inputs_of_a_short_chain_are_scanned_again() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    host.sync_and_await().await.unwrap();
    guest.sync_and_await().await.unwrap();

    let merged = db(&host, &net).await.merge([db(&guest, &net).await]);
    let Merged { db: merged, ids } = merged.unwrap();
    assert!(merged.wallet_transactions().is_empty());
    let guest_id = ids[1][&WalletId::FIRST];
    *host.db().write().await = merged;
    assert_eq!(scanned_heights(&host).await, [None, None]);

    let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
    assert_same_data(&mut host, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut host_alone).await;
}

/// An input with a wallet of each kind. The base is the input with one wallet.
#[tokio::test]
async fn each_kind_of_wallet_is_merged() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut seeded = net.client(ABANDON_ART_SEED).await;
    let mut watched = net.client(DARKSIDE_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let seeded_address = get_base_address(&seeded, PoolType::ORCHARD).await;
    let watched_address = get_base_address(&watched, PoolType::Transparent).await;
    let funding = faucet_funding_transaction(vec![
        (&seeded_address, 150_000, None),
        (
            &get_base_address(&seeded, PoolType::Transparent).await,
            60_000,
            None,
        ),
        (&watched_address, 80_000, None),
    ])
    .await;
    net.chain.write().await.mine_block(vec![funding]);

    let birthday = BlockHeight::from_u32(1);
    let seed = LightWallet::from_mnemonic(
        net.chain_type(),
        ABANDON_ART_SEED,
        NonZeroU32::MIN,
        birthday,
    );
    let seed = host.import_wallet(seed.unwrap()).await.unwrap();
    let address = host.import_transparent_address(&watched_address, birthday);
    let address = address.await.unwrap();
    host.wallet_mut(seed)
        .rename("savings".into())
        .await
        .unwrap();

    net.chain
        .write()
        .await
        .mine_empty_blocks(MAX_REORG_ALLOWANCE + 200);
    // these are in the blocks that the merge removes
    send(&net, &mut seeded, &host_address, 9_000).await;
    watched.sync_and_await().await.unwrap();
    watched.quick_shield(ACCOUNT).await.unwrap();
    {
        let mut chain = net.chain.write().await;
        chain.mine_mempool();
        chain.mine_empty_blocks(4);
    }
    host.sync_and_await().await.unwrap();
    guest.sync_and_await().await.unwrap();

    let merged = db(&guest, &net).await.merge([db(&host, &net).await]);
    let Merged { db: merged, ids } = merged.unwrap();
    let (host_id, seed_id, address_id) =
        (ids[1][&WalletId::FIRST], ids[1][&seed], ids[1][&address]);
    let mut guest_alone = net.client(CHIMNEY_BETTER_SEED).await;
    let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
    let mut merged_client = guest;
    *merged_client.db().write().await = stored(&merged);
    {
        let wallets = merged_client.wallets().await;
        assert_eq!(wallets.len(), 4);
        assert_eq!(
            wallets[usize::try_from(u32::from(seed_id)).unwrap()].name,
            "savings"
        );
    }

    for _ in 0..2 {
        assert_same_data(&mut merged_client, ACCOUNT.into(), &mut guest_alone).await;
        assert_same_data(&mut merged_client, host_id.first_account(), &mut host_alone).await;
        assert_same_data(&mut merged_client, seed_id.first_account(), &mut seeded).await;
        watched.sync_and_await().await.unwrap();
        assert_eq!(
            coins(&merged_client, address_id.first_account()).await,
            coins(&watched, ACCOUNT.into()).await
        );
        for (wallet_id, own) in [(host_id, &host_alone), (seed_id, &seeded)] {
            assert_eq!(
                listed(&merged_client, Some(wallet_id)).await,
                listed(own, None).await
            );
        }
        let chain_tip = net.chain.read().await.tip();
        assert_eq!(scanned_heights(&merged_client).await, [Some(chain_tip); 4]);

        // the next blocks are scanned for all wallets
        let funding = faucet_funding_transaction(vec![(&watched_address, 30_000, None)]).await;
        net.chain.write().await.mine_block(vec![funding]);
        send(&net, &mut seeded, &host_address, 7_000).await;
        send(&net, &mut host_alone, &seeded_address, 5_000).await;
    }
}

/// A wallet that the user paused stays as it is until a resume.
#[tokio::test]
async fn paused_wallet_stays_paused() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let mut seeded = net.client(ABANDON_ART_SEED).await;
    seeded.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let guest_id = imported.unwrap();
    host.sync_and_await().await.unwrap();
    host.wallet_mut(guest_id).set_paused(true).await.unwrap();
    send(&net, &mut guest, &host_address, 15_000).await;
    net.chain.write().await.mine_empty_blocks(3);
    host.sync_and_await().await.unwrap();

    let merged = db(&seeded, &net).await.merge([db(&host, &net).await]);
    let Merged { db: merged, ids } = merged.unwrap();
    let (host_id, guest_id) = (ids[1][&WalletId::FIRST], ids[1][&guest_id]);
    *seeded.db().write().await = merged;
    let paused = outputs_without_witnesses(&seeded, guest_id.first_account()).await;
    assert!(!paused.is_empty());
    assert!(seeded.wallets().await[2].is_paused);

    send(&net, &mut guest, &host_address, 12_000).await;
    seeded.sync_and_await().await.unwrap();
    assert_eq!(
        outputs_without_witnesses(&seeded, guest_id.first_account()).await,
        paused
    );
    let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
    assert_same_data(&mut seeded, host_id.first_account(), &mut host_alone).await;

    seeded.wallet_mut(guest_id).set_paused(false).await.unwrap();
    assert_same_data(&mut seeded, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut seeded, host_id.first_account(), &mut host_alone).await;
}

/// The scanned blocks of the input are in more than one range, or in none.
#[tokio::test]
async fn input_that_stopped_during_a_sync_is_merged() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(2_500);
    send(&net, &mut guest, &host_address, 20_000).await;
    net.chain.write().await.mine_empty_blocks(1_500);
    host.sync_and_await().await.unwrap();

    let mut stopped = net.client(CHIMNEY_BETTER_SEED).await;
    let mut events = stopped.subscribe_sync_events();
    stopped.sync().await.unwrap();
    events.recv().await.unwrap();
    stopped.stop_sync().unwrap();
    stopped.await_sync().await.unwrap();

    for stopped_is_first in [false, true] {
        let (merged, host_input) = if stopped_is_first {
            (db(&stopped, &net).await.merge([db(&host, &net).await]), 1)
        } else {
            (db(&host, &net).await.merge([db(&stopped, &net).await]), 0)
        };
        let Merged { db: merged, ids } = merged.unwrap();
        let mut merged_client = net.client(ABANDON_ART_SEED).await;
        *merged_client.db().write().await = stored(&merged);
        let host_id = ids[host_input][&WalletId::FIRST];
        let guest_id = ids[1 - host_input][&WalletId::FIRST];
        let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
        assert_same_data(&mut merged_client, guest_id.first_account(), &mut guest).await;
        assert_same_data(&mut merged_client, host_id.first_account(), &mut host_alone).await;
    }
}

/// A merged client can be an input of the next merge.
#[tokio::test]
async fn merged_database_is_merged_again() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let mut seeded = net.client(ABANDON_ART_SEED).await;
    seeded.sync_and_await().await.unwrap();

    let first = db(&host, &net).await.merge([db(&guest, &net).await]);
    let first = first.unwrap().db;
    let merged = db(&seeded, &net).await.merge([stored(&first)]);
    let Merged { db: merged, ids } = merged.unwrap();
    let (host_id, guest_id) = (ids[1][&WalletId::FIRST], ids[1][&WalletId::from(1)]);
    assert_eq!((host_id, guest_id), (WalletId::from(1), WalletId::from(2)));
    *seeded.db().write().await = merged;

    let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
    assert_same_data(&mut seeded, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut seeded, host_id.first_account(), &mut host_alone).await;
    host.sync_and_await().await.unwrap();
}

/// Each input has its own passphrase, and the merged file has a third one.
#[tokio::test]
async fn encrypted_stores_are_merged() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let host_bytes = encrypted(&host, &net, "host passphrase").await;
    let guest_bytes = encrypted(&guest, &net, "guest passphrase").await;
    assert!(encryption::is_encrypted(&guest_bytes));
    let unlock = |passphrase: &str| Unlock::Passphrase(passphrase.into());
    let inputs = |guest_unlock| {
        vec![
            (store_of(&host_bytes), unlock("host passphrase")),
            (store_of(&guest_bytes), guest_unlock),
        ]
    };

    for (guest_unlock, reason) in [
        (unlock("host passphrase"), "Decryption failed"),
        (Unlock::Plaintext, "needs a passphrase"),
    ] {
        let merge = builder(&net).merge_stores(
            MemoryStore::default(),
            inputs(guest_unlock),
            Encryption::None,
        );
        let Err(MergeStoresError::Open { input: 1, source }) = merge else {
            panic!("the second input must not open");
        };
        assert!(source.to_string().contains(reason), "{source}");
    }

    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::new(directory.path().join("merged.dat"));
    let merged = builder(&net).merge_stores(
        store.clone(),
        inputs(unlock("guest passphrase")),
        Encryption::Passphrase(encryption("merged passphrase")),
    );
    let MergedClient { client, ids } = merged.unwrap();
    let guest_id = ids[1][&WalletId::FIRST];
    // the merged file is in the store before the first sync
    assert!(encryption::is_encrypted(&store.load().unwrap().unwrap()));
    drop(client);

    let wrong = builder(&net).open(store.clone(), unlock("guest passphrase"));
    assert!(matches!(wrong.await, Err(OpenError::DecryptionFailed)));
    let reopened = builder(&net).open(store.clone(), unlock("merged passphrase"));
    let mut reopened = reopened.await.unwrap();
    assert_same_data(&mut reopened, guest_id.first_account(), &mut guest).await;
    assert_same_data(&mut reopened, ACCOUNT.into(), &mut host).await;

    // the changes of the sync are stored with the same passphrase
    reopened.flush().await.unwrap();
    assert!(encryption::is_encrypted(&store.load().unwrap().unwrap()));
    let balance = reopened.account_balance(guest_id.first_account()).await;
    drop(reopened);
    let again = builder(&net).open(store, unlock("merged passphrase"));
    let again = again.await.unwrap();
    assert_eq!(
        again
            .account_balance(guest_id.first_account())
            .await
            .unwrap(),
        balance.unwrap()
    );
}

/// A file of an older layout has one wallet. It is an input like the others.
#[tokio::test]
async fn files_of_older_layouts_are_merged() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
    let host_bytes = host.serialized_wallets().await.unwrap();
    let guest_bytes = guest.serialized_wallets().await.unwrap();
    let guest_file = WalletFile::read(&guest_bytes[..], net.chain_type()).unwrap();

    for version in 41..=43 {
        let old = write_flat(&guest_file, version);
        assert_ne!(old, guest_bytes);
        for old_is_first in [true, false] {
            let mut inputs = vec![
                (store_of(&host_bytes), Unlock::Plaintext),
                (store_of(&old), Unlock::Plaintext),
            ];
            if old_is_first {
                inputs.reverse();
            }
            let merged =
                builder(&net).merge_stores(MemoryStore::default(), inputs, Encryption::None);
            let MergedClient { mut client, ids } = merged.unwrap();
            let guest_id = ids[usize::from(!old_is_first)][&WalletId::FIRST];
            let host_id = ids[usize::from(old_is_first)][&WalletId::FIRST];
            // the old file keeps its scanned blocks
            let kept = net.chain.read().await.tip() - MAX_REORG_ALLOWANCE;
            assert_eq!(scanned_heights(&client).await, [Some(kept); 2]);
            assert_same_data(&mut client, guest_id.first_account(), &mut guest).await;
            assert_same_data(&mut client, host_id.first_account(), &mut host).await;
        }
    }
}

#[tokio::test]
async fn merge_needs_inputs_and_an_empty_store() {
    let mut net = MockNet::launch().await;
    let (host, guest) = host_and_guest(&mut net).await;
    let host_bytes = host.serialized_wallets().await.unwrap();
    let guest_bytes = guest.serialized_wallets().await.unwrap();
    let inputs = || {
        vec![
            (store_of(&host_bytes), Unlock::Plaintext),
            (store_of(&guest_bytes), Unlock::Plaintext),
        ]
    };

    let no_inputs: Vec<(MemoryStore, Unlock)> = vec![];
    let merge = builder(&net).merge_stores(MemoryStore::default(), no_inputs, Encryption::None);
    assert!(matches!(merge, Err(MergeStoresError::NoInputs)));

    let mut missing = inputs();
    missing.push((MemoryStore::default(), Unlock::Plaintext));
    let merge = builder(&net).merge_stores(MemoryStore::default(), missing, Encryption::None);
    assert!(matches!(
        merge,
        Err(MergeStoresError::Open {
            input: 2,
            source: OpenError::NotFound,
        })
    ));

    let mut not_encrypted = inputs();
    not_encrypted[0].1 = Unlock::Passphrase("passphrase".into());
    let merge = builder(&net).merge_stores(MemoryStore::default(), not_encrypted, Encryption::None);
    assert!(matches!(
        merge,
        Err(MergeStoresError::Open {
            input: 0,
            source: OpenError::NotEncrypted,
        })
    ));

    let mut twice = inputs();
    twice.push((store_of(&guest_bytes), Unlock::Plaintext));
    let merge = builder(&net).merge_stores(MemoryStore::default(), twice, Encryption::None);
    assert!(matches!(
        merge,
        Err(MergeStoresError::Merge(MergeError::Wallet {
            input: 2,
            source: WalletImportError::AlreadyInWallet(_),
        }))
    ));

    // the store of the merged file is not replaced, and the inputs stay
    let used = store_of(&host_bytes);
    let merge = builder(&net).merge_stores(used, inputs(), Encryption::None);
    assert!(matches!(
        merge,
        Err(MergeStoresError::Create(CreateError::AlreadyExists))
    ));
    let kept = inputs();
    let merge = builder(&net).merge_stores(MemoryStore::default(), inputs(), Encryption::None);
    assert_eq!(merge.unwrap().client.wallets().await.len(), 2);
    assert_eq!(kept[1].0.load().unwrap().unwrap(), guest_bytes);
}

#[tokio::test]
async fn database_is_stored_only_for_its_network() {
    let mut net = MockNet::launch().await;
    let (host, _guest) = host_and_guest(&mut net).await;
    let host_bytes = host.serialized_wallets().await.unwrap();

    let other_network = LightClient::builder(ChainType::Mainnet).create_from_db(
        MemoryStore::default(),
        db(&host, &net).await,
        Encryption::None,
    );
    assert!(matches!(other_network, Err(CreateError::WrongChain(_))));

    let used = builder(&net).create_from_db(
        store_of(&host_bytes),
        db(&host, &net).await,
        Encryption::None,
    );
    assert!(matches!(used, Err(CreateError::AlreadyExists)));

    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::new(directory.path().join("wallet.dat"));
    let created =
        builder(&net).create_from_db(store.clone(), db(&host, &net).await, Encryption::None);
    let created = created.unwrap();
    assert_eq!(created.wallets().await, host.wallets().await);
    let read = WalletDb::read(&store.load().unwrap().unwrap()[..], net.chain_type()).unwrap();
    assert_eq!(read.wallets().collect::<Vec<_>>(), host.wallets().await);
}

/// One input has blocks that a re-org replaced after its last sync. The merge removes them, so
/// the inputs do not disagree.
#[tokio::test]
async fn input_with_replaced_blocks_is_merged() {
    for stale_is_first in [false, true] {
        let mut net = MockNet::launch().await;
        let (mut host, mut guest) = synced_host_and_guest(&mut net).await;
        let host_address = get_base_address(&host, PoolType::ORCHARD).await;
        let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
        let fork = net.chain.read().await.tip();
        send(&net, &mut host, &guest_address, 21_000).await;
        net.chain.write().await.mine_empty_blocks(3);
        guest.sync_and_await().await.unwrap();
        let stale = db(&guest, &net).await;
        assert!(u32::from(stale.sync_state().fully_scanned_height().unwrap()) > fork);

        // the payment is in another block of the new chain, with another tree position
        {
            let mut chain = net.chain.write().await;
            let replaced = chain.reorg_to(fork);
            chain.mine_empty_blocks(2);
            chain.mine_block(replaced);
            chain.mine_empty_blocks(6);
        }
        send(&net, &mut host, &guest_address, 8_000).await;
        host.sync_and_await().await.unwrap();

        let (merged, host_input) = if stale_is_first {
            (stale.merge([db(&host, &net).await]), 1)
        } else {
            (db(&host, &net).await.merge([stale]), 0)
        };
        let Merged { db: merged, ids } = merged.unwrap();
        let host_id = ids[host_input][&WalletId::FIRST];
        let guest_id = ids[1 - host_input][&WalletId::FIRST];
        *host.db().write().await = stored(&merged);

        let mut host_alone = net.client(HOSPITAL_MUSEUM_SEED).await;
        assert_same_data(&mut host, guest_id.first_account(), &mut guest).await;
        assert_same_data(&mut host, host_id.first_account(), &mut host_alone).await;
        send(&net, &mut guest, &host_address, 6_000).await;
        assert_same_data(&mut host, guest_id.first_account(), &mut guest).await;
        assert_same_data(&mut host, host_id.first_account(), &mut host_alone).await;
    }
}
