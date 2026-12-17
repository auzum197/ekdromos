//! A wallet that imports a viewing key must hold the same data for it as a wallet of that key alone.

use ekdromos_common::wallet::MAX_REORG_ALLOWANCE;
use pepper_sync::{
    events::SyncEvent,
    keys::{KeyringAccountId, KeyringId},
    wallet::{
        IronwoodNote, KeyIdInterface as _, NoteInterface, OutgoingNoteInterface as _, OutputId,
        OutputInterface, SaplingNote, TransparentCoin,
    },
};
use zcash_address::ZcashAddress;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{PoolType, consensus::BlockHeight};

use super::{Encryption, LightClient, store::MemoryStore};
use crate::{
    config::{Birthday, WalletConfig},
    testutils::{
        default_test_wallet_settings,
        lightclient::{from_inputs, get_base_address},
        mock_indexer::{MockNet, faucet_funding_transaction},
        vectors::seeds::{
            ABANDON_ART_SEED, CHIMNEY_BETTER_SEED, DARKSIDE_SEED, HOSPITAL_MUSEUM_SEED,
        },
    },
    wallet::{LightWallet, error::KeyringImportError, output::SpendStatus},
};

const ACCOUNT: zip32::AccountId = zip32::AccountId::ZERO;

async fn ufvk(client: &LightClient) -> String {
    let wallet = client.wallet().read().await;
    UnifiedFullViewingKey::try_from(wallet.account_keys(ACCOUNT).unwrap())
        .unwrap()
        .encode(&wallet.chain_type())
        .unwrap()
}

async fn send(net: &MockNet, sender: &mut LightClient, recipient: &str, value: u64) {
    sender.sync_and_await().await.unwrap();
    from_inputs::quick_send(sender, vec![(recipient, value, None)])
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
}

/// A host and a guest wallet that paid each other. The guest has shielded and transparent funds.
async fn host_and_guest(net: &mut MockNet) -> (LightClient, LightClient) {
    let host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let mut guest = net.client(CHIMNEY_BETTER_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    let funding = faucet_funding_transaction(vec![
        (&host_address, 500_000, None),
        (&guest_address, 400_000, None),
        (
            &get_base_address(&guest, PoolType::SAPLING).await,
            200_000,
            None,
        ),
        (
            &get_base_address(&guest, PoolType::Transparent).await,
            100_000,
            None,
        ),
    ])
    .await;
    {
        let mut chain = net.chain.write().await;
        chain.mine_empty_blocks(1);
        chain.mine_block(vec![funding]);
        chain.mine_empty_blocks(2);
    }
    send(net, &mut guest, &host_address, 30_000).await;
    (host, guest)
}

#[derive(Debug, PartialEq)]
struct Output {
    output_id: OutputId,
    value: u64,
    spent_by: Option<TxId>,
    /// The position and the encoded witness of an unspent note in a block.
    witness: Option<(u64, Vec<[u8; 32]>)>,
}

/// The shielded notes, coins and outgoing notes of `account_id` in blocks. A re-org leaves the removed
/// transactions as failed ones until a rescan, so they are not compared.
async fn outputs(client: &LightClient, account_id: KeyringAccountId) -> Vec<Vec<Output>> {
    fn of_account<'a, Op>(
        wallet: &'a LightWallet,
        account_id: KeyringAccountId,
        witness: impl Fn(&Op) -> Option<(u64, Vec<[u8; 32]>)>,
    ) -> Vec<Output>
    where
        Op: OutputInterface + 'a,
    {
        let mut outputs: Vec<_> = wallet
            .wallet_transactions()
            .values()
            .filter(|transaction| transaction.status().is_confirmed())
            .flat_map(Op::transaction_outputs)
            .filter(|output| output.key_id().account_id() == account_id)
            .map(|output| Output {
                output_id: output.output_id(),
                value: output.value(),
                spent_by: output.spending_transaction(),
                witness: witness(output),
            })
            .collect();
        outputs.sort_by_key(|output| output.output_id);
        outputs
    }

    /// The witness of an unspent note at `anchor`.
    macro_rules! witness {
        ($note:ty, $tree:expr, $anchor:expr) => {
            |note: &$note| {
                if note.spending_transaction().is_some() {
                    return None;
                }
                let position = note.position().unwrap();
                let path = $tree
                    .witness_at_checkpoint_id(position, $anchor)
                    .unwrap()
                    .expect("an unspent note has a witness");
                let nodes = path.path_elems().iter().map(|node| node.to_bytes());
                Some((position.into(), nodes.collect()))
            }
        };
    }

    let wallet = client.wallet().read().await;
    let trees = wallet.shard_trees();
    let anchor = wallet.sync_state().last_known_chain_height().unwrap();
    let ironwood = witness!(IronwoodNote, trees.ironwood, &anchor);
    let sapling = witness!(SaplingNote, trees.sapling, &anchor);

    let mut outgoing: Vec<_> = wallet
        .wallet_transactions()
        .values()
        .filter(|transaction| transaction.status().is_confirmed())
        .flat_map(|transaction| transaction.outgoing_ironwood_notes())
        .filter(|note| note.key_id().account_id == account_id)
        .map(|note| Output {
            output_id: note.output_id(),
            value: note.value(),
            spent_by: None,
            witness: None,
        })
        .collect();
    outgoing.sort_by_key(|output| output.output_id);
    vec![
        of_account::<IronwoodNote>(&wallet, account_id, ironwood),
        of_account::<SaplingNote>(&wallet, account_id, sapling),
        of_account::<TransparentCoin>(&wallet, account_id, |_| None),
        outgoing,
    ]
}

/// Syncs both wallets and compares the data of one account in each.
async fn assert_same_data(
    shared: &mut LightClient,
    account_id: KeyringAccountId,
    own: &mut LightClient,
) {
    shared.sync_and_await().await.unwrap();
    own.sync_and_await().await.unwrap();
    assert_eq!(
        outputs(shared, account_id).await,
        outputs(own, ACCOUNT.into()).await
    );
    assert_eq!(
        shared.account_balance(account_id).await.unwrap(),
        own.account_balance(ACCOUNT).await.unwrap()
    );
    let (shared, own) = (shared.wallet().read().await, own.wallet().read().await);
    assert_eq!(
        shared
            .shielded_spendable_balance(account_id, false)
            .unwrap(),
        own.shielded_spendable_balance(ACCOUNT, false).unwrap()
    );
    for address in own.transparent_addresses().values() {
        assert!(
            shared
                .transparent_addresses()
                .values()
                .any(|a| a == address)
        );
    }
}

/// The old blocks are scanned for the new key only. The transactions of the host stay in the wallet
/// and keep their spends.
#[tokio::test]
async fn imported_key_has_the_data_of_its_own_wallet() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    send(&net, &mut host, &guest_address, 50_000).await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(MAX_REORG_ALLOWANCE + 200);
    // these blocks are above the old ones that the wallet keeps
    send(&net, &mut guest, &host_address, 40_000).await;
    net.chain.write().await.mine_empty_blocks(5);

    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

    // the next blocks are scanned with both keys
    send(&net, &mut guest, &host_address, 25_000).await;
    send(&net, &mut host, &guest_address, 35_000).await;
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

    {
        let mut chain = net.chain.write().await;
        let fork = chain.tip() - 3;
        chain.reorg_to(fork);
        chain.mine_empty_blocks(5);
    }
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

    host.rescan_and_await().await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The host has no notes, so its trees have the notes around the birthday only in pruned nodes. The
/// witness of the first note after the birthday needs the notes before it.
#[tokio::test]
async fn key_with_a_later_birthday_has_witnesses() {
    let mut net = MockNet::launch().await;
    let (payee, mut payer) = host_and_guest(&mut net).await;
    let payee_address = get_base_address(&payee, PoolType::ORCHARD).await;
    let mut guest = net.client(ABANDON_ART_SEED).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    send(&net, &mut payer, &guest_address, 60_000).await;
    let birthday = net.chain.read().await.tip();
    for _ in 0..8 {
        send(&net, &mut payer, &payee_address, 10_000).await;
    }
    net.chain
        .write()
        .await
        .mine_empty_blocks(2 * MAX_REORG_ALLOWANCE);

    let unused = net.client(DARKSIDE_SEED).await;
    let mut host = late_host(&net, ufvk(&unused).await, 1).await;
    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, birthday.into()).await;
    let account_id = imported.unwrap().first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The host has the transaction as a payment from the guest, which has no change in it.
#[tokio::test]
async fn spend_without_change_is_found() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    guest.sync_and_await().await.unwrap();
    let all = guest
        .max_send_value(
            ZcashAddress::try_from_encoded(&host_address).unwrap(),
            ACCOUNT,
        )
        .await
        .unwrap();
    send(&net, &mut guest, &host_address, all.into_u64()).await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(MAX_REORG_ALLOWANCE + 50);

    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
    let wallet = host.wallet().read().await;
    let notes = wallet.note_summaries::<IronwoodNote>(true);
    assert!(
        notes
            .iter()
            .filter(|note| note.account_id == account_id && note.value > 0)
            .all(|note| matches!(note.spend_status, SpendStatus::Spent(_)))
    );
}

async fn late_host(net: &MockNet, ufvk: String, birthday: u32) -> LightClient {
    LightClient::create(
        MemoryStore::default(),
        net.chain_type(),
        net.indexer_uri(),
        WalletConfig::Ufvk {
            ufvk,
            birthday: Birthday::Height(birthday),
            wallet_settings: default_test_wallet_settings(),
        },
        Encryption::None,
    )
    .await
    .unwrap()
}

/// The imported key can be older than the wallet.
#[tokio::test]
async fn older_key_extends_the_wallet_below_its_birthday() {
    let mut net = MockNet::launch().await;
    let (host_seed, mut guest) = host_and_guest(&mut net).await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(2 * MAX_REORG_ALLOWANCE);
    for birthday in [500, 2 * MAX_REORG_ALLOWANCE - 100] {
        let mut host = late_host(&net, ufvk(&host_seed).await, birthday).await;
        host.sync_and_await().await.unwrap();
        let imported = host.import_ufvk(ufvk(&guest).await, 2.into()).await;
        let account_id = imported.unwrap().first_account();
        assert_same_data(&mut host, account_id, &mut guest).await;
        let wallet = host.wallet().read().await;
        assert!(wallet.sync_state().wallet_birthday() <= Some(2.into()));
    }
}

/// The progress is stored, so a new client continues and does not start again.
#[tokio::test]
async fn stopped_scan_continues_after_a_reload() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(1_500);
    send(&net, &mut guest, &host_address, 40_000).await;
    net.chain.write().await.mine_empty_blocks(3_500);
    host.sync_and_await().await.unwrap();
    let host_balance = host.account_balance(ACCOUNT).await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();

    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    let first = loop {
        if let SyncEvent::KeyringScanned { scanned_height, .. } = events.recv().await.unwrap().event
        {
            break scanned_height;
        }
    };
    host.stop_sync().unwrap();
    host.await_sync().await.unwrap();
    assert_eq!(host.account_balance(ACCOUNT).await.unwrap(), host_balance);
    {
        let wallet = host.wallet().read().await;
        let spendable = wallet.shielded_spendable_balance(account_id, false);
        assert_eq!(spendable.unwrap().into_u64(), 0);
    }

    let bytes = host.encoded_wallet().await.unwrap();
    *host.wallet().write().await = LightWallet::read(&bytes[..], net.chain_type()).unwrap();
    let mut events = host.subscribe_sync_events();
    assert_same_data(&mut host, account_id, &mut guest).await;
    let mut continued = vec![];
    while let Ok(event) = events.try_recv() {
        if let SyncEvent::KeyringScanned { scanned_height, .. } = event.event {
            continued.push(scanned_height);
        }
    }
    assert!(continued[0] > first);
    assert_eq!(host.account_balance(ACCOUNT).await.unwrap(), host_balance);
}

#[tokio::test]
async fn key_that_is_imported_during_the_scan_of_another_is_found() {
    let mut net = MockNet::launch().await;
    let (mut payee, payer) = host_and_guest(&mut net).await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(4 * MAX_REORG_ALLOWANCE);
    let unused = net.client(DARKSIDE_SEED).await;
    let mut host = late_host(&net, ufvk(&unused).await, 3_000).await;
    host.sync_and_await().await.unwrap();

    let payer_key = ufvk(&payer).await;
    host.import_ufvk(payer_key, 2_500.into()).await.unwrap();
    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    while !matches!(
        events.recv().await.unwrap().event,
        SyncEvent::KeyringScanned { .. }
    ) {}
    let second = host.import_ufvk(ufvk(&payee).await, 1.into()).await;
    let second = second.unwrap().first_account();
    host.await_sync().await.unwrap();
    assert_same_data(&mut host, second, &mut payee).await;
}

/// All blocks of a short chain can be in a re-org, so the wallet scans them again with all keys.
#[tokio::test]
async fn short_chain_is_scanned_again() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
}

#[tokio::test]
async fn key_before_the_first_sync_needs_no_second_scan() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();
    let mut events = host.subscribe_sync_events();
    assert_same_data(&mut host, account_id, &mut guest).await;
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event.event, SyncEvent::KeyringScanned { .. }));
    }
}

#[tokio::test]
async fn key_is_refused_where_it_has_no_use() {
    let mut net = MockNet::launch().await;
    let mut host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let guest = net.client(CHIMNEY_BETTER_SEED).await;
    let birthday = BlockHeight::from_u32(1);
    let own = host.import_ufvk(ufvk(&host).await, birthday).await;
    assert!(matches!(
        own,
        Err(KeyringImportError::AlreadyInWallet(account_id)) if account_id == ACCOUNT.into()
    ));
    let guest_key = ufvk(&guest).await;
    let early = host.import_ufvk(guest_key.clone(), 0.into()).await;
    assert!(matches!(
        early,
        Err(KeyringImportError::BirthdayBelowSapling(..))
    ));
    let invalid = host.import_ufvk("uview1".into(), birthday).await;
    assert!(matches!(invalid, Err(KeyringImportError::Key(_))));

    let imported = host.import_ufvk(guest_key.clone(), birthday).await.unwrap();
    assert_eq!(imported, KeyringId::FIRST.next().unwrap());
    let again = host.import_ufvk(guest_key, birthday).await;
    assert!(matches!(again, Err(KeyringImportError::AlreadyInWallet(_))));
}
