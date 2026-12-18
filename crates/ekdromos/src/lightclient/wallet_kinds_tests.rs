//! Wallets of each kind in one client: a seed, a viewing key and watched addresses. What can be
//! imported and changed must sync, and what cannot sync must fail with an error.

use std::{collections::BTreeSet, num::NonZeroU32};

use chain_router::{AllowedIdentifiers, Integrity};
use pepper_sync::{
    config::TransparentAddressDiscovery,
    error::{SyncError, SyncNeed},
    events::SyncEvent,
    keys::{WalletId, transparent::encode_address},
    wallet::{KeyIdInterface as _, SyncMode},
};
use zcash_protocol::{PoolType, consensus::BlockHeight};
use zcash_transparent::address::TransparentAddress;

use super::{
    Encryption, LightClient, Unlock,
    error::{LightClientError, WalletChangeError},
    imported_keys_tests::{
        ACCOUNT, assert_same_data, coins, contains, host_and_guest, listed, outputs,
        scanned_heights, send, ufvk,
    },
    store::{MemoryStore, WalletStore as _},
};
use crate::{
    config::{Birthday, ChainType, WalletConfig},
    testutils::{
        default_test_wallet_settings,
        lightclient::{from_inputs::transaction_request_from_send_inputs, get_base_address},
        mock_indexer::{MockNet, faucet_funding_transaction},
        vectors::seeds::{
            ABANDON_ART_SEED, CHIMNEY_BETTER_SEED, DARKSIDE_SEED, HOSPITAL_MUSEUM_SEED,
        },
    },
    wallet::{
        LightWallet, RecoveryInfo, WalletDb,
        balance::AccountBalance,
        error::{KeyError, WalletImportError},
        keys::unified::{DEFAULT_ADDRESS_REVISION, ReceiverSelection},
        light_wallet::{
            AccountCreationError, UnknownWallet, WalletRemovalError, deserialize_wallets,
        },
    },
};

fn seed_config(
    phrase: &str,
    accounts: u32,
    discovery: TransparentAddressDiscovery,
) -> WalletConfig {
    let mut wallet_settings = default_test_wallet_settings();
    wallet_settings.sync_config.transparent_address_discovery = discovery;
    WalletConfig::MnemonicPhrase {
        mnemonic_phrase: phrase.into(),
        no_of_accounts: NonZeroU32::new(accounts).unwrap(),
        birthday: Birthday::Height(1),
        wallet_settings,
    }
}

/// A client whose source can receive `identifiers`.
async fn client_with(
    net: &MockNet,
    config: WalletConfig,
    identifiers: AllowedIdentifiers,
) -> LightClient {
    LightClient::builder(net.chain_type())
        .indexer(net.indexer_uri(), Integrity::Assumed, identifiers)
        .unwrap()
        .create(MemoryStore::default(), config, Encryption::None)
        .await
        .unwrap()
}

async fn fund(net: &MockNet, payments: Vec<(&str, u64)>) {
    let payments = payments
        .into_iter()
        .map(|(address, value)| (address, value, None))
        .collect();
    let funding = faucet_funding_transaction(payments).await;
    net.chain.write().await.mine_block(vec![funding]);
}

async fn tip(net: &MockNet) -> u32 {
    net.chain.read().await.tip()
}

/// The transactions of a watched transparent address come only from address requests. Where the
/// settings or the sources do not permit these, the import fails. The settings can change after an
/// import, so the sync has the same rule.
#[tokio::test]
async fn address_wallet_fails_without_address_requests() {
    let mut net = MockNet::launch().await;
    let (_host, guest) = host_and_guest(&mut net).await;
    let address = get_base_address(&guest, PoolType::Transparent).await;
    let birthday = BlockHeight::from_u32(1);
    let no_addresses = AllowedIdentifiers {
        transparent_address: false,
        ..AllowedIdentifiers::all()
    };
    let cases = [
        (
            TransparentAddressDiscovery::disabled(),
            AllowedIdentifiers::all(),
            SyncNeed::AddressDiscovery,
        ),
        (
            TransparentAddressDiscovery::minimal(),
            no_addresses,
            SyncNeed::AddressRequests,
        ),
    ];
    for (discovery, identifiers, need) in cases {
        let config = seed_config(HOSPITAL_MUSEUM_SEED, 1, discovery);
        let mut client = client_with(&net, config, identifiers).await;
        let refused = client.import_transparent_address(&address, birthday).await;
        assert!(matches!(refused, Err(WalletImportError::Needs(unmet)) if unmet == need));
        assert_eq!(client.wallets().await.len(), 1);
        // a viewing key needs no address request
        let key = client.import_ufvk(ufvk(&guest).await, birthday).await;
        client.wallet_mut(key.unwrap()).remove().await.unwrap();

        let wallet = LightWallet::from_transparent_address(net.chain_type(), &address, birthday);
        let stored = client.db().write().await.import_wallet(wallet.unwrap());
        let stored = stored.unwrap();
        let failed = client.sync_and_await().await;
        assert!(
            matches!(
                failed,
                Err(LightClientError::SyncError(SyncError::WalletNeeds { wallet_id, need: unmet }))
                    if wallet_id == stored && unmet == need
            ),
            "{failed:?}"
        );
        if need == SyncNeed::AddressDiscovery {
            // the other wallets sync without it
            client.wallet_mut(stored).set_paused(true).await.unwrap();
            client.sync_and_await().await.unwrap();
        }
    }
}

/// A client without a source only stores wallets, so it refuses no address.
#[tokio::test]
async fn client_without_a_source_stores_an_address_wallet() {
    let mut net = MockNet::launch().await;
    let (_host, guest) = host_and_guest(&mut net).await;
    let address = get_base_address(&guest, PoolType::Transparent).await;
    let config = seed_config(
        HOSPITAL_MUSEUM_SEED,
        1,
        TransparentAddressDiscovery::minimal(),
    );
    let offline = LightClient::builder(net.chain_type());
    let offline = offline.create(MemoryStore::default(), config, Encryption::None);
    let mut offline = offline.await.unwrap();
    let imported = offline.import_transparent_address(&address, 1.into()).await;
    assert_eq!(imported.unwrap(), WalletId::FIRST.next().unwrap());
    // the sync gives the reason
    let failed = offline.sync_and_await().await;
    assert!(
        matches!(
            failed,
            Err(LightClientError::SyncError(SyncError::WalletNeeds {
                need: SyncNeed::AddressRequests,
                ..
            }))
        ),
        "{failed:?}"
    );
}

/// A wallet without keys watches more than one address. All its addresses are asked from its
/// birthday, also when the address is added during a sync.
#[tokio::test]
async fn address_wallet_watches_more_addresses() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let mut third = net.client(ABANDON_ART_SEED).await;
    let address = get_base_address(&guest, PoolType::Transparent).await;
    let third_address = get_base_address(&third, PoolType::Transparent).await;
    fund(&net, vec![(&third_address, 70_000)]).await;
    net.chain.write().await.mine_empty_blocks(1_200);

    let imported = host.import_transparent_address(&address, 1.into()).await;
    let imported = imported.unwrap();
    let account_id = imported.first_account();
    host.sync_and_await().await.unwrap();

    let refused = |watched| match watched {
        Err(WalletChangeError::LightWallet(e)) => e,
        watched => panic!("the address is not refused: {watched:?}"),
    };
    let first = host.wallet_mut(WalletId::FIRST);
    let with_keys = refused(first.watch_transparent_address(&third_address).await);
    assert!(matches!(with_keys, WalletImportError::HasKeys));
    let again = host
        .wallet_mut(imported)
        .watch_transparent_address(&address);
    assert!(matches!(
        refused(again.await),
        WalletImportError::AlreadyInWallet(id) if id == account_id
    ));
    let own = get_base_address(&host, PoolType::Transparent).await;
    let own = host.wallet_mut(imported).watch_transparent_address(&own);
    assert!(matches!(
        refused(own.await),
        WalletImportError::AlreadyInWallet(id) if id == ACCOUNT.into()
    ));
    let unknown = imported.next().unwrap();
    let no_wallet = host
        .wallet_mut(unknown)
        .watch_transparent_address(&third_address);
    assert!(matches!(
        refused(no_wallet.await),
        WalletImportError::UnknownWallet(UnknownWallet(id)) if id == unknown
    ));
    let shielded = get_base_address(&host, PoolType::ORCHARD).await;
    let shielded = host
        .wallet_mut(imported)
        .watch_transparent_address(&shielded);
    assert!(matches!(
        refused(shielded.await),
        WalletImportError::NotTransparent
    ));

    net.chain.write().await.mine_empty_blocks(2_000);
    let blocks_before = tip(&net).await;
    host.sync().await.unwrap();
    let watched = host
        .wallet_mut(imported)
        .watch_transparent_address(&third_address);
    watched.await.unwrap();
    assert_ne!(host.sync_mode(), SyncMode::NotRunning);
    host.await_sync().await.unwrap();

    for round in 0..2 {
        host.sync_and_await().await.unwrap();
        guest.sync_and_await().await.unwrap();
        third.sync_and_await().await.unwrap();
        let mut expected = coins(&guest, ACCOUNT.into()).await;
        expected.extend(coins(&third, ACCOUNT.into()).await);
        expected.sort();
        assert_eq!(coins(&host, account_id).await, expected, "round {round}");
        let spent = expected.iter().filter(|(_, _, is_spent)| *is_spent);
        assert_eq!(spent.count(), round);
        let unspent = expected.iter().filter(|(_, _, is_spent)| !*is_spent);
        let balance = host.wallet(imported).balance(ACCOUNT).await.unwrap();
        assert_eq!(
            balance.confirmed_transparent_balance.unwrap().into_u64(),
            unspent.map(|(_, value, _)| value).sum::<u64>()
        );
        let tip = tip(&net).await;
        assert_eq!(scanned_heights(&host).await, [Some(tip), Some(tip)]);
        assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

        if round == 0 {
            assert_eq!(tip, blocks_before);
            third.quick_shield(ACCOUNT).await.unwrap();
            net.chain.write().await.mine_mempool();
            // the addresses are stored
            let bytes = host.serialized_wallets().await.unwrap();
            let reloaded = WalletDb::read(&bytes[..], net.chain_type()).unwrap();
            *host.db().write().await = reloaded;
        }
    }
    let exported = host.wallet(imported).export().await.unwrap();
    let addresses: Vec<_> = exported.transparent_addresses().collect();
    assert_eq!(addresses, [address.as_str(), third_address.as_str()]);
}

/// The first Orchard address of the second account of the first wallet.
async fn address_of_second(client: &LightClient, chain_type: ChainType) -> String {
    let second = zip32::AccountId::try_from(1).unwrap();
    let key_store = client.wallet(WalletId::FIRST).export().await.unwrap();
    key_store
        .derive_unified_address(second, 0, ReceiverSelection::orchard_only())
        .unwrap()
        .encode(&chain_type)
}

async fn two_account_client(net: &MockNet, phrase: &str) -> LightClient {
    let config = seed_config(phrase, 2, TransparentAddressDiscovery::minimal());
    client_with(net, config, AllowedIdentifiers::all()).await
}

/// An account that is added to a seed has the data of a wallet that had the account from its start.
/// An account that was never used needs no second scan.
#[tokio::test]
async fn account_is_added_to_a_wallet_with_a_seed() {
    let mut net = MockNet::launch().await;
    let (mut host, guest) = host_and_guest(&mut net).await;
    let chain_type = net.chain_type();
    let second = zip32::AccountId::try_from(1).unwrap();
    let phrase = guest.mnemonic_phrase().unwrap();
    let mut reference = two_account_client(&net, &phrase).await;
    let used = address_of_second(&reference, chain_type).await;
    fund(&net, vec![(&used, 90_000)]).await;
    net.chain.write().await.mine_empty_blocks(1_100);

    let birthday = BlockHeight::from_u32(1);
    let wallet = LightWallet::from_mnemonic(chain_type, &phrase, NonZeroU32::MIN, birthday);
    let imported = host.import_wallet(wallet.unwrap()).await.unwrap();
    let key = host.import_ufvk(ufvk(&reference).await, birthday).await;
    assert!(matches!(key, Err(WalletImportError::AlreadyInWallet(_))));
    host.sync_and_await().await.unwrap();

    let refused = |created| match created {
        Err(WalletChangeError::LightWallet(e)) => e,
        created => panic!("the account is not refused: {created:?}"),
    };
    let unknown = imported.next().unwrap();
    let no_wallet = host.wallet_mut(unknown).create_account(birthday).await;
    assert!(matches!(
        refused(no_wallet),
        AccountCreationError::Unknown(_)
    ));

    let created = host.wallet_mut(imported).create_account(birthday).await;
    assert_eq!(created.unwrap(), second);
    assert_eq!(scanned_heights(&host).await[1], None);
    host.sync_and_await().await.unwrap();
    reference.sync_and_await().await.unwrap();
    for account in [ACCOUNT, second] {
        let (shared, own) = (imported.account(account), WalletId::FIRST.account(account));
        assert_eq!(outputs(&host, shared).await, outputs(&reference, own).await);
        assert_eq!(
            host.account_balance(shared).await.unwrap(),
            reference.account_balance(own).await.unwrap()
        );
    }
    let balance = host.wallet(imported).balance(second).await.unwrap();
    let confirmed = balance.confirmed_ironwood_balance.unwrap().into_u64()
        + balance.confirmed_orchard_balance.unwrap().into_u64();
    assert_eq!(confirmed, 90_000);

    // a wallet that is imported with both accounts has the same data
    let mut other_host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let two = NonZeroU32::new(2).unwrap();
    let wallet = LightWallet::from_mnemonic(chain_type, &phrase, two, birthday);
    let with_both = other_host.import_wallet(wallet.unwrap()).await.unwrap();
    other_host.sync_and_await().await.unwrap();
    for account in [ACCOUNT, second] {
        let (shared, own) = (with_both.account(account), WalletId::FIRST.account(account));
        assert_eq!(
            outputs(&other_host, shared).await,
            outputs(&reference, own).await
        );
    }

    // the first wallet gets an account that was never used
    let blocks = host.db().read().await.sync_state().scan_ranges().to_vec();
    let chain_tip = tip(&net).await;
    let created = host.wallet_mut(WalletId::FIRST);
    let created = created.create_account((chain_tip + 1).into()).await;
    assert_eq!(created.unwrap(), second);
    let mut events = host.subscribe_sync_events();
    host.sync_and_await().await.unwrap();
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event.event, SyncEvent::WalletScanned { .. }));
    }
    assert_eq!(host.db().read().await.sync_state().scan_ranges(), blocks);
    assert_eq!(scanned_heights(&host).await, [Some(chain_tip); 2]);

    let new = address_of_second(&host, chain_type).await;
    fund(&net, vec![(&new, 45_000)]).await;
    host.sync_and_await().await.unwrap();
    let balance = host.wallet(WalletId::FIRST).balance(second).await.unwrap();
    let confirmed = balance.confirmed_ironwood_balance.unwrap().into_u64()
        + balance.confirmed_orchard_balance.unwrap().into_u64();
    assert_eq!(confirmed, 45_000);

    // the accounts are stored, and the recovery data has their number
    let bytes = host.serialized_wallets().await.unwrap();
    let reloaded = WalletDb::read(&bytes[..], chain_type).unwrap();
    *host.db().write().await = reloaded;
    for wallet_id in [WalletId::FIRST, imported] {
        let info = host.wallet(wallet_id).recovery_info().await.unwrap();
        assert_eq!(info.unwrap().no_of_accounts, 2);
        assert!(host.wallet(wallet_id).viewing_key(second).await.is_ok());
    }
}

#[tokio::test]
async fn account_needs_a_seed() {
    let mut net = MockNet::launch().await;
    let (mut host, guest) = host_and_guest(&mut net).await;
    let birthday = BlockHeight::from_u32(1);
    let key = host
        .import_ufvk(ufvk(&guest).await, birthday)
        .await
        .unwrap();
    let created = host.wallet_mut(key).create_account(birthday).await;
    assert!(matches!(
        created,
        Err(WalletChangeError::LightWallet(AccountCreationError::NoSeed))
    ));
    assert_eq!(host.wallet(key).recovery_info().await, Ok(None));
}

/// Each wallet with a seed gives what recovers it.
#[tokio::test]
async fn each_wallet_with_a_seed_has_its_recovery_info() {
    let mut net = MockNet::launch().await;
    let mut host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let wallet = LightWallet::from_mnemonic(
        net.chain_type(),
        CHIMNEY_BETTER_SEED,
        NonZeroU32::new(3).unwrap(),
        7.into(),
    );
    let imported = host.import_wallet(wallet.unwrap()).await.unwrap();
    let info = |seed_phrase: &str, birthday, no_of_accounts| RecoveryInfo {
        seed_phrase: seed_phrase.into(),
        birthday,
        no_of_accounts,
    };
    let first = host.wallet(WalletId::FIRST).recovery_info().await;
    assert_eq!(first, Ok(Some(info(HOSPITAL_MUSEUM_SEED, 1, 1))));
    let second = host.wallet(imported).recovery_info().await;
    assert_eq!(second, Ok(Some(info(CHIMNEY_BETTER_SEED, 7, 3))));
    let unknown = imported.next().unwrap();
    let no_wallet = host.wallet(unknown).recovery_info().await;
    assert_eq!(no_wallet, Err(UnknownWallet(unknown)));
}

/// A wallet with a seed that was imported spends its own notes and coins, and not those of the
/// other wallets.
#[tokio::test]
async fn imported_wallet_with_a_seed_spends() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let mut third = net.client(ABANDON_ART_SEED).await;
    let third_address = get_base_address(&third, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(10);

    let phrase = guest.mnemonic_phrase().unwrap();
    let wallet = LightWallet::from_mnemonic(net.chain_type(), &phrase, NonZeroU32::MIN, 1.into());
    let imported = host.import_wallet(wallet.unwrap()).await.unwrap();
    let account_id = imported.first_account();
    host.sync_and_await().await.unwrap();

    let request = transaction_request_from_send_inputs(vec![(&third_address, 25_000, None)]);
    host.quick_send(request.unwrap(), account_id, true)
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    third.sync_and_await().await.unwrap();
    let received = third.account_balance(ACCOUNT).await.unwrap();
    let received = received.confirmed_ironwood_balance.unwrap().into_u64()
        + received.confirmed_orchard_balance.unwrap().into_u64();
    assert_eq!(received, 25_000);

    host.quick_shield(account_id).await.unwrap();
    net.chain.write().await.mine_mempool();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    let balance = host.wallet(imported).balance(ACCOUNT).await.unwrap();
    assert_eq!(balance.confirmed_transparent_balance.unwrap().into_u64(), 0);
    assert_eq!(
        listed(&host, Some(imported)).await,
        listed(&guest, None).await
    );
}

/// A wallet that is removed while the scan of its blocks is not complete does not come back, in
/// the first sync of a client and in a later one.
#[tokio::test]
async fn wallet_is_removed_during_its_scan() {
    for is_first_sync in [true, false] {
        let mut net = MockNet::launch().await;
        let (mut host, guest) = host_and_guest(&mut net).await;
        let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
        if !is_first_sync {
            host.sync_and_await().await.unwrap();
        }
        net.chain.write().await.mine_empty_blocks(4_000);
        let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
        let imported = imported.unwrap();

        let mut events = host.subscribe_sync_events();
        host.sync().await.unwrap();
        while !matches!(
            events.recv().await.unwrap().event,
            SyncEvent::RangeScanned { .. } | SyncEvent::WalletScanned { .. }
        ) {}
        host.pause_sync().unwrap();
        let chain_tip = tip(&net).await;
        assert!(scanned_heights(&host).await[1] < Some(chain_tip));

        host.wallet_mut(imported).remove().await.unwrap();
        assert_eq!(host.sync_mode(), SyncMode::Paused);
        assert_eq!(host.wallets().await.len(), 1);
        host.resume_sync().unwrap();
        host.await_sync().await.unwrap();
        assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
        assert_eq!(listed(&host, None).await, listed(&reference, None).await);
        assert_eq!(scanned_heights(&host).await, [Some(chain_tip)]);
    }
}

struct Wallets<'a> {
    reference: &'a mut LightClient,
    key: (WalletId, &'a mut LightClient),
    seed: (WalletId, &'a mut LightClient),
    address: (WalletId, &'a mut LightClient),
}

/// Compares each wallet of `host` with the client that has only its keys.
async fn assert_each_wallet(net: &MockNet, host: &mut LightClient, wallets: &mut Wallets<'_>) {
    assert_same_data(host, ACCOUNT.into(), wallets.reference).await;
    for (wallet_id, own) in [&mut wallets.key, &mut wallets.seed] {
        assert_same_data(host, wallet_id.first_account(), own).await;
        assert_eq!(
            listed(host, Some(*wallet_id)).await,
            listed(own, None).await
        );
    }
    let (wallet_id, own) = &mut wallets.address;
    own.sync_and_await().await.unwrap();
    let watched = coins(host, wallet_id.first_account()).await;
    assert_eq!(watched, coins(own, ACCOUNT.into()).await);
    assert_eq!(scanned_heights(host).await, [Some(tip(net).await); 4]);
}

/// A client with a wallet of each kind has, for each one, the data of a client with only that
/// wallet, after each event that changes the chain data.
#[tokio::test]
async fn each_kind_of_wallet_follows_the_chain() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let mut seeded = net.client(ABANDON_ART_SEED).await;
    let mut watched = net.client(DARKSIDE_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let seeded_address = get_base_address(&seeded, PoolType::ORCHARD).await;
    let seeded_coins = get_base_address(&seeded, PoolType::Transparent).await;
    let watched_address = get_base_address(&watched, PoolType::Transparent).await;
    fund(
        &net,
        vec![
            (&seeded_address, 150_000),
            (&seeded_coins, 60_000),
            (&watched_address, 80_000),
        ],
    )
    .await;
    net.chain.write().await.mine_empty_blocks(5);

    // the wallets are imported before the first sync of the client
    let birthday = BlockHeight::from_u32(1);
    let chain_type = net.chain_type();
    let key = host
        .import_ufvk(ufvk(&guest).await, birthday)
        .await
        .unwrap();
    let seed = LightWallet::from_mnemonic(chain_type, ABANDON_ART_SEED, NonZeroU32::MIN, birthday);
    let seed = host.import_wallet(seed.unwrap()).await.unwrap();
    let address = host.import_transparent_address(&watched_address, birthday);
    let address = address.await.unwrap();
    let mut wallets = Wallets {
        reference: &mut reference,
        key: (key, &mut guest),
        seed: (seed, &mut seeded),
        address: (address, &mut watched),
    };
    assert_each_wallet(&net, &mut host, &mut wallets).await;

    // a copy without spending keys has all wallets and their data
    let view_only = host.export_view_only(Encryption::None).await.unwrap();
    let copies = deserialize_wallets(&view_only, chain_type, None).unwrap();
    assert_eq!(copies.len(), 4);
    assert!(copies.iter().all(|wallet| !wallet.has_spending_keys()));
    let store = MemoryStore::default();
    store.write(&view_only).unwrap();
    let viewer = LightClient::open(store, chain_type, net.indexer_uri(), Unlock::Plaintext);
    let mut viewer = viewer.await.unwrap();
    let blocks = viewer.db().read().await.sync_state().scan_ranges().to_vec();
    assert_each_wallet(&net, &mut viewer, &mut wallets).await;
    assert_eq!(viewer.db().read().await.sync_state().scan_ranges(), blocks);

    let fork = tip(&net).await;
    send(&net, wallets.key.1, &host_address, 11_000).await;
    send(&net, wallets.seed.1, &host_address, 9_000).await;
    wallets.address.1.quick_shield(ACCOUNT).await.unwrap();
    {
        let mut chain = net.chain.write().await;
        chain.mine_mempool();
        chain.mine_empty_blocks(4);
    }
    assert_each_wallet(&net, &mut host, &mut wallets).await;

    host.rescan_and_await().await.unwrap();
    assert_each_wallet(&net, &mut host, &mut wallets).await;

    let store = MemoryStore::default();
    store
        .write(&host.serialized_wallets().await.unwrap())
        .unwrap();
    let mut host = LightClient::open(store, chain_type, net.indexer_uri(), Unlock::Plaintext)
        .await
        .unwrap();
    net.chain.write().await.mine_empty_blocks(3);
    assert_each_wallet(&net, &mut host, &mut wallets).await;

    {
        let mut chain = net.chain.write().await;
        let replaced = chain.reorg_to(fork);
        chain.mine_empty_blocks(2);
        chain.mine_block(replaced);
        chain.mine_empty_blocks(12);
    }
    assert_each_wallet(&net, &mut host, &mut wallets).await;

    // a paused address wallet stays as it is, and finds the missed coins after a resume
    host.wallet_mut(address).set_paused(true).await.unwrap();
    let paused = coins(&host, address.first_account()).await;
    fund(&net, vec![(&watched_address, 30_000)]).await;
    host.sync_and_await().await.unwrap();
    assert_eq!(coins(&host, address.first_account()).await, paused);
    host.wallet_mut(address).set_paused(false).await.unwrap();
    assert_each_wallet(&net, &mut host, &mut wallets).await;
}

/// The wallet that a client was created with can be removed if another one stays. The client is
/// then a client of the other wallets, also after it is read from its store.
#[tokio::test]
async fn first_wallet_is_removed() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut third = net.client(ABANDON_ART_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let birthday = BlockHeight::from_u32(3);
    let phrase = guest.mnemonic_phrase().unwrap();
    let wallet = LightWallet::from_mnemonic(net.chain_type(), &phrase, NonZeroU32::MIN, birthday);
    let imported = host.import_wallet(wallet.unwrap()).await.unwrap();
    let account_id = imported.first_account();
    net.chain.write().await.mine_empty_blocks(1_100);
    send(&net, &mut guest, &host_address, 14_000).await;
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_eq!(
        host.mnemonic_phrase().as_deref(),
        Some(HOSPITAL_MUSEUM_SEED)
    );

    host.wallet_mut(WalletId::FIRST).remove().await.unwrap();
    assert_eq!(host.mnemonic_phrase(), Some(phrase.clone()));
    assert_eq!(host.birthday(), 3);
    assert!(host.account_balance(ACCOUNT).await.is_err());
    let last = host.wallet_mut(imported).remove().await;
    assert!(matches!(
        last,
        Err(WalletChangeError::LightWallet(
            WalletRemovalError::LastWallet
        ))
    ));

    for round in 0..2 {
        assert_same_data(&mut host, account_id, &mut guest).await;
        assert_eq!(listed(&host, None).await, listed(&guest, None).await);
        assert_eq!(
            listed(&host, Some(imported)).await,
            listed(&guest, None).await
        );
        assert_eq!(scanned_heights(&host).await, [Some(tip(&net).await)]);
        let bytes = host.serialized_wallets().await.unwrap();
        assert!(!contains(&bytes, HOSPITAL_MUSEUM_SEED.as_bytes()));

        if round == 0 {
            // the remaining wallet spends, and the store has no first wallet
            let third_address = get_base_address(&third, PoolType::ORCHARD).await;
            let request = transaction_request_from_send_inputs(vec![(&third_address, 8_000, None)]);
            host.quick_send(request.unwrap(), account_id, true)
                .await
                .unwrap();
            net.chain.write().await.mine_mempool();
            host.sync_and_await().await.unwrap();
            let store = MemoryStore::default();
            store
                .write(&host.serialized_wallets().await.unwrap())
                .unwrap();
            let uri = net.indexer_uri();
            let reopened = LightClient::open(store, net.chain_type(), uri, Unlock::Plaintext);
            host = reopened.await.unwrap();
            assert_eq!(host.mnemonic_phrase(), Some(phrase.clone()));
        }
    }
    third.sync_and_await().await.unwrap();
    let received = third.account_balance(ACCOUNT).await.unwrap();
    assert_eq!(
        received.confirmed_orchard_balance.unwrap().into_u64()
            + received.confirmed_ironwood_balance.unwrap().into_u64(),
        8_000
    );

    // a new wallet gets a new ID, and the client rescans
    let key = host
        .import_ufvk(ufvk(&third).await, 1.into())
        .await
        .unwrap();
    assert_eq!(key, imported.next().unwrap());
    host.rescan_and_await().await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, key.first_account(), &mut third).await;
}

fn shielded(balance: &AccountBalance) -> u64 {
    let orchard = balance.confirmed_orchard_balance.map_or(0, u64::from);
    orchard + balance.confirmed_ironwood_balance.map_or(0, u64::from)
}

/// An imported wallet with keys gives new addresses, finds the payments to them and signs for
/// them. A wallet without keys derives no address.
#[tokio::test]
async fn imported_wallets_give_new_addresses() {
    let mut net = MockNet::launch().await;
    let (mut host, guest) = host_and_guest(&mut net).await;
    let watched = net.client(DARKSIDE_SEED).await;
    let watched_address = get_base_address(&watched, PoolType::Transparent).await;
    let chain_type = net.chain_type();
    let birthday = BlockHeight::from_u32(1);
    let key = host
        .import_ufvk(ufvk(&guest).await, birthday)
        .await
        .unwrap();
    let seed = LightWallet::from_mnemonic(chain_type, ABANDON_ART_SEED, NonZeroU32::MIN, birthday);
    let seed = host.import_wallet(seed.unwrap()).await.unwrap();
    let address = host.import_transparent_address(&watched_address, birthday);
    let address = address.await.unwrap();
    host.sync_and_await().await.unwrap();

    let mut balances = vec![];
    let mut orchard_addresses = vec![];
    for wallet_id in [key, seed] {
        let account_id = wallet_id.first_account();
        let before = host.account_balance(account_id).await.unwrap();
        let before_coins = before.confirmed_transparent_balance.map_or(0, u64::from);
        balances.push((account_id, shielded(&before), before_coins));
        let receivers = ReceiverSelection::orchard_only();
        let unified =
            host.generate_unified_address(receivers, DEFAULT_ADDRESS_REVISION, account_id);
        let (address_id, unified) = unified.await.unwrap();
        assert_eq!(address_id.account_id, account_id);
        let (address_id, transparent) = host
            .generate_transparent_address(account_id, false)
            .await
            .unwrap();
        assert_eq!(address_id.account_id(), account_id);
        let unified = unified.address();
        let transparent = encode_address(&chain_type, transparent);
        let encoded = unified.encode(&chain_type);
        fund(&net, vec![(&encoded, 21_000), (&transparent, 13_000)]).await;
        orchard_addresses.push(*unified.orchard().unwrap());
    }

    for round in 0..2 {
        host.sync_and_await().await.unwrap();
        for (account_id, before, before_coins) in &balances {
            let balance = host.account_balance(*account_id).await.unwrap();
            assert_eq!(shielded(&balance), before + 21_000, "round {round}");
            let coins = balance.confirmed_transparent_balance.map_or(0, u64::from);
            assert_eq!(coins, before_coins + 13_000);
        }
        // the addresses are stored
        let bytes = host.serialized_wallets().await.unwrap();
        let reloaded = WalletDb::read(&bytes[..], chain_type).unwrap();
        *host.db().write().await = reloaded;
    }

    // only a wallet with a spending key signs for the spend authority
    let [of_key, of_seed] = &orchard_addresses[..] else {
        panic!("two wallets have keys");
    };
    assert!(
        host.sign_receive_authority(of_key, b"message")
            .await
            .is_ok()
    );
    assert!(host.sign_spend_authority(of_key, b"message").await.is_err());
    assert!(
        host.sign_receive_authority(of_seed, b"message")
            .await
            .is_ok()
    );
    assert!(host.sign_spend_authority(of_seed, b"message").await.is_ok());

    let account_id = address.first_account();
    let receivers = ReceiverSelection::orchard_only();
    let unified = host.generate_unified_address(receivers, DEFAULT_ADDRESS_REVISION, account_id);
    assert!(matches!(unified.await, Err(KeyError::NoAccountKeys)));
    let transparent = host.generate_transparent_address(account_id, false).await;
    assert!(matches!(transparent, Err(KeyError::NoAccountKeys)));
    assert!(host.wallet(address).viewing_key(ACCOUNT).await.is_err());
}

/// A pay-to-script-hash address is watched as a pay-to-public-key-hash address is.
#[tokio::test]
async fn script_address_is_watched() {
    let mut net = MockNet::launch().await;
    let mut host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let script = TransparentAddress::ScriptHash([5; 20]);
    let script = encode_address(&net.chain_type(), script);
    net.chain.write().await.mine_empty_blocks(3);
    fund(&net, vec![(&script, 44_000)]).await;
    net.chain.write().await.mine_empty_blocks(3);
    let imported = host.import_transparent_address(&script, 1.into()).await;
    let imported = imported.unwrap();
    for _ in 0..2 {
        host.sync_and_await().await.unwrap();
        let balance = host.wallet(imported).balance(ACCOUNT).await.unwrap();
        let coins = balance.confirmed_transparent_balance.unwrap();
        assert_eq!(coins.into_u64(), 44_000);
        fund(
            &net,
            vec![(&get_base_address(&host, PoolType::ORCHARD).await, 1_000)],
        )
        .await;
    }
}

/// A transaction gives the wallets that it belongs to, so an app can show a payment between two
/// wallets of the client as a transfer.
#[tokio::test]
async fn transaction_gives_its_wallets() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut third = net.client(ABANDON_ART_SEED).await;
    let third_address = get_base_address(&third, PoolType::ORCHARD).await;
    fund(&net, vec![(&third_address, 50_000)]).await;
    send(&net, &mut guest, &third_address, 6_000).await;
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let imported = imported.unwrap();
    host.sync_and_await().await.unwrap();

    let of_first = host.wallet(WalletId::FIRST).transactions(false).await;
    let of_first = of_first.unwrap().txids();
    let of_imported = host.wallet(imported).transactions(false).await;
    let of_imported = of_imported.unwrap().txids();
    let all = host.transaction_summaries(false).await.unwrap().txids();
    let mut counts = [0; 3];
    for txid in &all {
        let expected: BTreeSet<_> = [
            of_first.contains(txid).then_some(WalletId::FIRST),
            of_imported.contains(txid).then_some(imported),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(host.transaction_wallets(*txid).await, expected);
        counts[expected.len()] += 1;
    }
    // the payment of the guest to someone else, and its two transactions with the host
    assert_eq!(counts, [0, 1, 2]);
    third.sync_and_await().await.unwrap();
    let foreign = third.transaction_summaries(false).await.unwrap().txids();
    let foreign = foreign.iter().find(|txid| !all.contains(txid)).unwrap();
    assert!(host.transaction_wallets(*foreign).await.is_empty());
}

/// An account can be added while the scan of the new blocks is not complete. The other accounts of
/// the wallet still get all their notes.
#[tokio::test]
async fn account_is_added_during_a_sync() {
    let mut net = MockNet::launch().await;
    let (mut host, _guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    host.sync_and_await().await.unwrap();
    for value in [40_000, 50_000, 60_000] {
        net.chain.write().await.mine_empty_blocks(1_300);
        fund(&net, vec![(&host_address, value)]).await;
    }
    net.chain.write().await.mine_empty_blocks(100);
    let chain_tip = tip(&net).await;

    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    while !matches!(
        events.recv().await.unwrap().event,
        SyncEvent::RangeScanned { .. }
    ) {}
    host.pause_sync().unwrap();
    let scanned = host.db().read().await.sync_state().fully_scanned_height();
    assert!(scanned < Some(chain_tip.into()));
    let created = host.wallet_mut(WalletId::FIRST);
    created
        .create_account((chain_tip + 1).into())
        .await
        .unwrap();
    host.resume_sync().unwrap();
    host.await_sync().await.unwrap();

    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    assert_eq!(scanned_heights(&host).await, [Some(chain_tip)]);
}
