//! A wallet that imports a viewing key must hold the same data for it as a wallet of that key alone.

use std::num::NonZeroU32;

use ekdromos_common::wallet::MAX_REORG_ALLOWANCE;
use pepper_sync::{
    events::SyncEvent,
    keys::{WalletAccountId, WalletId},
    wallet::{
        IronwoodNote, KeyIdInterface as _, NoteInterface, OutgoingNoteInterface as _, OutputId,
        OutputInterface, SaplingNote, SyncMode, TransparentCoin,
    },
};
use zcash_address::ZcashAddress;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{PoolType, consensus::BlockHeight};

use super::{
    Encryption, LightClient, Unlock,
    error::WalletChangeError,
    store::{MemoryStore, WalletStore as _},
};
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
    wallet::{
        LightWallet, WalletDb,
        encryption::{Argon2Params, EncryptionConfig},
        error::WalletImportError,
        light_wallet::{WalletRemovalError, deserialize_wallets, serialize_wallets},
        output::SpendStatus,
    },
};

pub(super) const ACCOUNT: zip32::AccountId = zip32::AccountId::ZERO;

pub(super) async fn ufvk(client: &LightClient) -> String {
    let wallet = client.db().read().await;
    UnifiedFullViewingKey::try_from(wallet.account_keys(ACCOUNT).unwrap())
        .unwrap()
        .encode(&wallet.chain_type())
        .unwrap()
}

pub(super) async fn send(net: &MockNet, sender: &mut LightClient, recipient: &str, value: u64) {
    sender.sync_and_await().await.unwrap();
    from_inputs::quick_send(sender, vec![(recipient, value, None)])
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
}

/// A host and a guest wallet that paid each other. The guest has shielded and transparent funds.
pub(super) async fn host_and_guest(net: &mut MockNet) -> (LightClient, LightClient) {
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
pub(super) struct Output {
    output_id: OutputId,
    value: u64,
    spent_by: Option<TxId>,
    /// The position and the encoded witness of an unspent note in a block.
    witness: Option<(u64, Vec<[u8; 32]>)>,
}

/// The shielded notes, coins and outgoing notes of `account_id` in blocks. A re-org leaves the removed
/// transactions as failed ones until a rescan, so they are not compared.
pub(super) async fn outputs(client: &LightClient, account_id: WalletAccountId) -> Vec<Vec<Output>> {
    outputs_at(client, account_id, true).await
}

/// [`outputs`], with the witnesses only if the wallet is at the chain tip.
async fn outputs_at(
    client: &LightClient,
    account_id: WalletAccountId,
    with_witnesses: bool,
) -> Vec<Vec<Output>> {
    fn of_account<'a, Op>(
        wallet: &'a WalletDb,
        account_id: WalletAccountId,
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
                if note.spending_transaction().is_some() || !with_witnesses {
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

    let wallet = client.db().read().await;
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
pub(super) async fn assert_same_data(
    shared: &mut LightClient,
    account_id: WalletAccountId,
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
    let (shared, own) = (shared.db().read().await, own.db().read().await);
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
    let wallet = host.db().read().await;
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
        let wallet = host.db().read().await;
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
        if let SyncEvent::WalletScanned { scanned_height, .. } = events.recv().await.unwrap().event
        {
            break scanned_height;
        }
    };
    host.stop_sync().unwrap();
    host.await_sync().await.unwrap();
    assert_eq!(host.account_balance(ACCOUNT).await.unwrap(), host_balance);
    {
        let wallet = host.db().read().await;
        let spendable = wallet.shielded_spendable_balance(account_id, false);
        assert_eq!(spendable.unwrap().into_u64(), 0);
    }

    let bytes = host.serialized_wallets().await.unwrap();
    *host.db().write().await = WalletDb::read(&bytes[..], net.chain_type()).unwrap();
    let mut events = host.subscribe_sync_events();
    assert_same_data(&mut host, account_id, &mut guest).await;
    let mut continued = vec![];
    while let Ok(event) = events.try_recv() {
        if let SyncEvent::WalletScanned { scanned_height, .. } = event.event {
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
        SyncEvent::WalletScanned { .. }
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
        assert!(!matches!(event.event, SyncEvent::WalletScanned { .. }));
    }
}

pub(super) async fn scanned_heights(client: &LightClient) -> Vec<Option<u32>> {
    let wallet = client.db().read().await;
    let heights = wallet
        .wallets()
        .map(|light_wallet| light_wallet.scanned_height);
    heights.map(|height| height.map(u32::from)).collect()
}

/// The blocks are requested once for all wallets that are behind, from the lowest birthday.
#[tokio::test]
async fn wallets_that_are_behind_share_one_download() {
    let mut net = MockNet::launch().await;
    let (mut payee, mut payer) = host_and_guest(&mut net).await;
    net.chain.write().await.mine_empty_blocks(3_000);
    let unused = net.client(DARKSIDE_SEED).await;
    let mut host = late_host(&net, ufvk(&unused).await, 2_500).await;
    host.sync_and_await().await.unwrap();

    let mut account_ids = vec![];
    for (guest, birthday) in [(&payee, 1), (&payer, 1)] {
        let imported = host.import_ufvk(ufvk(guest).await, birthday.into()).await;
        account_ids.push(imported.unwrap().first_account());
    }
    let mut events = host.subscribe_sync_events();
    assert_same_data(&mut host, account_ids[0], &mut payee).await;
    assert_same_data(&mut host, account_ids[1], &mut payer).await;

    let mut scans = std::collections::BTreeMap::<WalletId, Vec<BlockHeight>>::new();
    while let Ok(event) = events.try_recv() {
        if let SyncEvent::WalletScanned {
            wallet_id,
            scanned_height,
            ..
        } = event.event
        {
            scans.entry(wallet_id).or_default().push(scanned_height);
        }
    }
    let [first, second] = scans.values().collect::<Vec<_>>()[..] else {
        panic!("two wallets were behind");
    };
    assert_eq!(first, second);
    let tip = net.chain.read().await.tip();
    assert_eq!(scanned_heights(&host).await, [Some(tip); 3]);
}

/// A wallet with a later birthday joins the scan of an older one at its birthday.
#[tokio::test]
async fn later_wallet_joins_the_scan_at_its_birthday() {
    let mut net = MockNet::launch().await;
    let (mut payee, mut payer) = host_and_guest(&mut net).await;
    let payee_address = get_base_address(&payee, PoolType::ORCHARD).await;
    let mut late = net.client(ABANDON_ART_SEED).await;
    let late_address = get_base_address(&late, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(700);
    send(&net, &mut payer, &late_address, 60_000).await;
    let birthday = net.chain.read().await.tip();
    send(&net, &mut late, &payee_address, 15_000).await;
    net.chain.write().await.mine_empty_blocks(900);

    let unused = net.client(DARKSIDE_SEED).await;
    let mut host = late_host(&net, ufvk(&unused).await, 1).await;
    host.sync_and_await().await.unwrap();
    let payee_key = ufvk(&payee).await;
    let payee_id = host.import_ufvk(payee_key, 1.into()).await.unwrap();
    let late_key = ufvk(&late).await;
    let late_id = host.import_ufvk(late_key, birthday.into()).await.unwrap();
    assert_same_data(&mut host, payee_id.first_account(), &mut payee).await;
    assert_same_data(&mut host, late_id.first_account(), &mut late).await;
}

/// New blocks are scanned for the active wallets before the old blocks of an imported one.
#[tokio::test]
async fn new_blocks_do_not_wait_for_an_imported_key() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(5_000);
    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();

    // sent after the sync of the host, so its first round must find it
    send(&net, &mut guest, &host_address, 40_000).await;
    let payment = net.chain.read().await.tip();
    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    let mut is_behind = false;
    while !is_behind {
        let event = events.recv().await.unwrap().event;
        is_behind = matches!(event, SyncEvent::WalletScanned { .. });
    }
    let heights = scanned_heights(&host).await;
    assert!(heights[0] >= Some(payment) && heights[1] < Some(payment));

    // a block during the scan is also read first
    net.chain.write().await.mine_empty_blocks(1);
    host.await_sync().await.unwrap();
    assert_eq!(scanned_heights(&host).await, [Some(payment + 1); 2]);
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The data of a paused wallet stays as of one block, also if others spend or receive with it.
#[tokio::test]
async fn paused_wallet_does_not_change_until_it_is_resumed() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();
    let account_id = imported.first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;

    host.wallet_mut(imported).set_paused(true).await.unwrap();
    let paused_at = scanned_heights(&host).await[1];
    let before = outputs_without_witnesses(&host, account_id).await;
    send(&net, &mut guest, &host_address, 40_000).await;
    send(&net, &mut host, &guest_address, 30_000).await;
    net.chain.write().await.mine_empty_blocks(3);
    for _ in 0..2 {
        assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
        assert_eq!(outputs_without_witnesses(&host, account_id).await, before);
        assert_eq!(scanned_heights(&host).await[1], paused_at);
        let wallet = host.db().read().await;
        let spendable = wallet.shielded_spendable_balance(account_id, false);
        assert_eq!(spendable.unwrap().into_u64(), 0);
    }

    host.wallet_mut(imported).set_paused(false).await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    let tip = net.chain.read().await.tip();
    assert_eq!(scanned_heights(&host).await, [Some(tip); 2]);
}

pub(super) async fn outputs_without_witnesses(
    client: &LightClient,
    account_id: WalletAccountId,
) -> Vec<(OutputId, Option<TxId>)> {
    let outputs = outputs_at(client, account_id, false).await;
    let outputs = outputs.into_iter().flatten();
    outputs
        .map(|output| (output.output_id, output.spent_by))
        .collect()
}

/// The blocks that a re-org replaces are scanned again for a paused wallet.
#[tokio::test]
async fn reorg_below_a_paused_wallet_is_scanned_after_a_resume() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let fork = net.chain.read().await.tip();
    send(&net, &mut guest, &host_address, 40_000).await;
    net.chain.write().await.mine_empty_blocks(4);
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();
    let account_id = imported.first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
    host.wallet_mut(imported).set_paused(true).await.unwrap();

    {
        let mut chain = net.chain.write().await;
        let replaced = chain.reorg_to(fork);
        chain.mine_empty_blocks(2);
        chain.mine_block(replaced);
        chain.mine_empty_blocks(6);
    }
    host.sync_and_await().await.unwrap();
    assert!(scanned_heights(&host).await[1] <= Some(fork));

    host.wallet_mut(imported).set_paused(false).await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The scan of the old blocks does not mix two chains. The normal scan removes the replaced blocks,
/// and then it continues.
#[tokio::test]
async fn reorg_during_the_scan_of_old_blocks_is_followed() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(4_000);
    let fork = net.chain.read().await.tip();
    send(&net, &mut guest, &host_address, 40_000).await;
    net.chain.write().await.mine_empty_blocks(3);
    host.sync_and_await().await.unwrap();
    let imported = host.import_ufvk(ufvk(&guest).await, 1.into()).await;
    let account_id = imported.unwrap().first_account();

    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    while !matches!(
        events.recv().await.unwrap().event,
        SyncEvent::WalletScanned { .. }
    ) {}
    let tip = {
        let mut chain = net.chain.write().await;
        let tip = chain.tip();
        let replaced = chain.reorg_to(fork);
        chain.mine_empty_blocks(1);
        chain.mine_block(replaced);
        let missing = tip - chain.tip();
        chain.mine_empty_blocks(missing);
        tip
    };
    host.await_sync().await.unwrap();
    let mut is_reverted = false;
    while let Ok(event) = events.try_recv() {
        is_reverted |= matches!(event.event, SyncEvent::Reorg { .. });
    }
    assert!(is_reverted, "the scan met the replaced blocks");
    assert_eq!(scanned_heights(&host).await, [Some(tip); 2]);
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The first wallet can also be paused, and a rescan keeps the pause.
#[tokio::test]
async fn first_wallet_can_be_paused() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();
    let account_id = imported.first_account();
    host.sync_and_await().await.unwrap();
    host.wallet_mut(WalletId::FIRST)
        .set_paused(true)
        .await
        .unwrap();
    host.rescan_and_await().await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_eq!(scanned_heights(&host).await[0], None);
    assert!(
        outputs_without_witnesses(&host, ACCOUNT.into())
            .await
            .is_empty()
    );

    // all wallets are paused, and the blocks are still followed
    host.wallet_mut(imported).set_paused(true).await.unwrap();
    net.chain.write().await.mine_empty_blocks(5);
    host.sync_and_await().await.unwrap();

    for wallet_id in [WalletId::FIRST, imported] {
        host.wallet_mut(wallet_id).set_paused(false).await.unwrap();
    }
    assert_same_data(&mut host, account_id, &mut guest).await;
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
}

/// The transactions of a wallet as text, for a comparison of all their fields. The ID of the wallet
/// is not in it, because the same key has another ID in another wallet.
pub(super) async fn listed(client: &LightClient, wallet_id: Option<WalletId>) -> (String, String) {
    let wallet = client.db().read().await;
    let (summaries, events) = match wallet_id {
        Some(wallet_id) => (
            wallet.wallet_transaction_summaries(wallet_id, false).await,
            wallet.wallet_events_of(wallet_id, false).await,
        ),
        None => (
            wallet.transaction_summaries(false).await,
            wallet.wallet_events(false).await,
        ),
    };
    let without_ids = |text: String| {
        let mut parts = text.split("WalletId(");
        let first = parts.next().unwrap_or_default().to_string();
        parts.fold(first, |text, part| {
            let (_id, after) = part.split_once(')').unwrap();
            text + after
        })
    };
    (
        without_ids(format!("{:?}", summaries.unwrap())),
        without_ids(format!("{:?}", events.unwrap())),
    )
}

/// Payments between the two wallets, in each direction, and a payment of each to someone else.
async fn host_with_guest(net: &mut MockNet) -> (LightClient, LightClient, WalletId) {
    let (mut host, mut guest) = host_and_guest(net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let guest_address = get_base_address(&guest, PoolType::ORCHARD).await;
    let other = net.client(ABANDON_ART_SEED).await;
    let other_address = get_base_address(&other, PoolType::ORCHARD).await;
    send(net, &mut host, &guest_address, 50_000).await;
    send(net, &mut guest, &other_address, 20_000).await;
    send(net, &mut host, &other_address, 25_000).await;
    send(net, &mut guest, &host_address, 15_000).await;
    net.chain.write().await.mine_empty_blocks(3);
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();
    assert_same_data(&mut host, imported.first_account(), &mut guest).await;
    (host, guest, imported)
}

/// The list of a wallet is the list of a client with only that wallet. In the list of the client, the
/// payments between its wallets are payments to itself.
#[tokio::test]
async fn each_wallet_has_the_transaction_list_of_its_own_wallet() {
    let mut net = MockNet::launch().await;
    let (mut host, guest, imported) = host_with_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    reference.sync_and_await().await.unwrap();

    assert_eq!(
        listed(&host, Some(imported)).await,
        listed(&guest, None).await
    );
    let first = listed(&host, Some(WalletId::FIRST)).await;
    assert_eq!(first, listed(&reference, None).await);
    assert_ne!(listed(&host, None).await, first);

    let unknown = imported.next().unwrap();
    let wallet = host.db().read().await;
    let refused = wallet.wallet_transaction_summaries(unknown, false).await;
    assert!(refused.is_err());
    drop(wallet);

    // the list is as of the last scanned block of the wallet
    host.wallet_mut(imported).set_paused(true).await.unwrap();
    let paused = listed(&host, Some(imported)).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    let mut guest = guest;
    send(&net, &mut guest, &host_address, 5_000).await;
    host.sync_and_await().await.unwrap();
    assert_eq!(listed(&host, Some(imported)).await, paused);
}

/// A client without a removed wallet is a client that never had it.
#[tokio::test]
async fn removed_wallet_leaves_no_data() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest, imported) = host_with_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let guest_key = ufvk(&guest).await;
    let stored = host.serialized_wallets().await.unwrap();
    assert!(contains(&stored, guest_key.as_bytes()));

    host.wallet_mut(imported).remove().await.unwrap();
    let last = host.wallet_mut(WalletId::FIRST).remove().await;
    assert!(matches!(
        last,
        Err(WalletChangeError::LightWallet(
            WalletRemovalError::LastWallet
        ))
    ));
    let again = host.wallet_mut(imported).remove().await;
    assert!(matches!(
        again,
        Err(WalletChangeError::LightWallet(WalletRemovalError::Unknown(
            _
        )))
    ));

    for _ in 0..2 {
        assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
        assert_eq!(listed(&host, None).await, listed(&reference, None).await);
        let wallet = host.db().read().await;
        assert_eq!(wallet.wallets().count(), 1);
        assert_eq!(wallet.accounts().count(), 1);
        let transactions = wallet.wallet_transactions().values();
        assert!(transactions.clone().all(|transaction| {
            !transaction.has_outputs_of(|account_id| account_id.wallet_id == imported)
        }));
        let reference = reference.db().read().await;
        assert_eq!(transactions.len(), reference.wallet_transactions().len());
        drop(wallet);
        let stored = host.serialized_wallets().await.unwrap();
        assert!(!contains(&stored, guest_key.as_bytes()));
        let reloaded = WalletDb::read(&stored[..], net.chain_type()).unwrap();
        *host.db().write().await = reloaded;
    }

    // the key can be imported again, also with the ID that is free now
    let imported = host.import_ufvk(guest_key, 1.into()).await.unwrap();
    assert_same_data(&mut host, imported.first_account(), &mut guest).await;
    assert_eq!(
        listed(&host, Some(imported)).await,
        listed(&guest, None).await
    );
}

pub(super) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A wallet that is removed during a sync does not come back.
#[tokio::test]
async fn wallet_is_removed_during_a_sync() {
    let mut net = MockNet::launch().await;
    let (mut host, guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    net.chain.write().await.mine_empty_blocks(4_000);
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();

    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    while !matches!(
        events.recv().await.unwrap().event,
        SyncEvent::TxDiscovered { .. }
    ) {}
    host.wallet_mut(imported).remove().await.unwrap();
    assert_ne!(host.sync_mode(), SyncMode::NotRunning);
    host.await_sync().await.unwrap();
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    assert_eq!(listed(&host, None).await, listed(&reference, None).await);
    assert_eq!(host.db().read().await.wallets().count(), 1);
}

/// A pause stops the scan for the wallet at once, and the sync continues for the others.
#[tokio::test]
async fn pause_applies_during_a_sync() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(6_000);
    send(&net, &mut guest, &host_address, 40_000).await;
    let imported = host
        .import_ufvk(ufvk(&guest).await, 1.into())
        .await
        .unwrap();
    let account_id = imported.first_account();

    // before the first sync, both wallets are in the normal scan
    let mut events = host.subscribe_sync_events();
    host.sync().await.unwrap();
    while !matches!(
        events.recv().await.unwrap().event,
        SyncEvent::RangeScanned { .. }
    ) {}
    host.wallet_mut(imported).set_paused(true).await.unwrap();
    assert_ne!(host.sync_mode(), SyncMode::NotRunning);
    let paused_at = scanned_heights(&host).await[1];
    let paused = outputs_without_witnesses(&host, account_id).await;

    host.await_sync().await.unwrap();
    let tip = net.chain.read().await.tip();
    assert!(paused_at < Some(tip));
    assert_eq!(scanned_heights(&host).await, [Some(tip), paused_at]);
    assert_eq!(outputs_without_witnesses(&host, account_id).await, paused);
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

    host.wallet_mut(imported).set_paused(false).await.unwrap();
    assert_same_data(&mut host, account_id, &mut guest).await;
}

/// The copy has no seed and no spending key, and it has the data of all wallets.
#[tokio::test]
async fn view_only_copy_has_no_secrets_and_needs_no_rescan() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest, imported) = host_with_guest(&mut net).await;
    host.wallet_mut(imported)
        .rename("Guest".into())
        .await
        .unwrap();
    let original = host.serialized_wallets().await.unwrap();
    let phrase = host.mnemonic_phrase().unwrap();
    let entropy = bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase)
        .unwrap()
        .into_entropy();
    let spending_key = {
        let wallet = host.db().read().await;
        let keys = wallet.account_keys(ACCOUNT).unwrap();
        zcash_keys::keys::UnifiedSpendingKey::try_from(keys)
            .unwrap()
            .to_bytes(zcash_keys::keys::Era::Orchard)
    };
    for secret in [&entropy, &spending_key] {
        assert!(contains(&original, secret));
    }

    let copy = host.export_view_only(Encryption::None).await.unwrap();
    for secret in [&entropy, &spending_key] {
        assert!(!contains(&copy, secret));
    }
    assert_eq!(
        host.serialized_wallets().await.unwrap().len(),
        original.len()
    );

    let store = MemoryStore::default();
    store.write(&copy).unwrap();
    let mut viewer = LightClient::open(
        store,
        net.chain_type(),
        net.indexer_uri(),
        Unlock::Plaintext,
    )
    .await
    .unwrap();
    assert_eq!(viewer.mnemonic_phrase(), None);
    {
        let wallet = viewer.db().read().await;
        assert!(wallet.accounts().all(|(_, keys)| !keys.is_spending_key()));
        let names: Vec<_> = wallet
            .wallets()
            .map(|light_wallet| light_wallet.name)
            .collect();
        assert_eq!(names, ["", "Guest"]);
        let scanned = wallet.sync_state().scan_ranges().to_vec();
        assert_eq!(scanned, host.db().read().await.sync_state().scan_ranges());
    }
    assert_eq!(listed(&viewer, None).await, listed(&host, None).await);

    // the copy follows the chain for all wallets
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    send(&net, &mut guest, &host_address, 5_000).await;
    assert_same_data(&mut viewer, imported.first_account(), &mut guest).await;
    assert_same_data(&mut viewer, ACCOUNT.into(), &mut host).await;

    let passphrase = "a passphrase for the copy".to_string();
    let kdf = Argon2Params {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let encryption = EncryptionConfig::with_params(passphrase.clone(), kdf);
    let sealed = host.export_view_only(Encryption::Passphrase(encryption));
    let sealed = sealed.await.unwrap();
    assert!(crate::wallet::encryption::is_encrypted(&sealed));
    let opened = WalletDb::read_encrypted(&sealed[..], net.chain_type(), Some(passphrase));
    assert!(opened.is_ok());
    assert!(!host.is_encrypted());
}

/// A second wallet can have a seed. The client has its data as its own client does.
#[tokio::test]
async fn wallet_with_a_seed_is_imported() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let host_address = get_base_address(&host, PoolType::ORCHARD).await;
    net.chain.write().await.mine_empty_blocks(10);
    host.sync_and_await().await.unwrap();

    let birthday = BlockHeight::from_u32(1);
    let phrase = guest.mnemonic_phrase().unwrap();
    let wallet = LightWallet::from_mnemonic(net.chain_type(), &phrase, NonZeroU32::MIN, birthday);
    let wallet = wallet.unwrap();
    let imported = host.import_wallet(wallet.clone()).await.unwrap();
    let account_id = imported.first_account();
    assert_same_data(&mut host, account_id, &mut guest).await;
    send(&net, &mut guest, &host_address, 12_000).await;
    assert_same_data(&mut host, account_id, &mut guest).await;

    let again = host.import_wallet(wallet).await;
    assert!(matches!(
        again,
        Err(WalletImportError::AlreadyInWallet(id)) if id == account_id
    ));
    let own = LightWallet::from_mnemonic(
        net.chain_type(),
        &host.mnemonic_phrase().unwrap(),
        NonZeroU32::MIN,
        birthday,
    );
    let own = host.import_wallet(own.unwrap()).await;
    assert!(matches!(
        own,
        Err(WalletImportError::AlreadyInWallet(id)) if id == ACCOUNT.into()
    ));
    let other_chain = LightWallet::from_mnemonic(
        crate::config::ChainType::Mainnet,
        CHIMNEY_BETTER_SEED,
        NonZeroU32::MIN,
        3_000_000.into(),
    );
    let other_chain = host.import_wallet(other_chain.unwrap()).await;
    assert!(matches!(other_chain, Err(WalletImportError::WrongChain(_))));

    // the seed is stored with its wallet, and the export has it
    let exported = host.wallet(imported).export().await.unwrap();
    assert_eq!(exported.mnemonic_phrase(), Some(phrase.clone()));
    let stored = host.serialized_wallets().await.unwrap();
    let wallets = deserialize_wallets(&stored, net.chain_type(), None).unwrap();
    let phrases: Vec<_> = wallets.iter().map(LightWallet::mnemonic_phrase).collect();
    assert_eq!(phrases, [host.mnemonic_phrase(), Some(phrase)]);
    let view_only = host.export_view_only(Encryption::None).await.unwrap();
    let wallets = deserialize_wallets(&view_only, net.chain_type(), None).unwrap();
    assert!(wallets.iter().all(|wallet| !wallet.has_spending_keys()));
}

/// The transparent coins of an account, with the transactions that spend them.
pub(super) async fn coins(
    client: &LightClient,
    account_id: WalletAccountId,
) -> Vec<(OutputId, u64, bool)> {
    let outputs = outputs_at(client, account_id, false).await;
    let coins = outputs[2].iter();
    coins
        .map(|coin| (coin.output_id, coin.value, coin.spent_by.is_some()))
        .collect()
}

/// A wallet with only a transparent address has the coins of the address and their spends, from the
/// blocks before its import and after it.
#[tokio::test]
async fn wallet_with_only_a_transparent_address_finds_its_coins() {
    let mut net = MockNet::launch().await;
    let (mut host, mut guest) = host_and_guest(&mut net).await;
    let mut reference = net.client(HOSPITAL_MUSEUM_SEED).await;
    let address = get_base_address(&guest, PoolType::Transparent).await;
    net.chain.write().await.mine_empty_blocks(1_200);
    host.sync_and_await().await.unwrap();
    guest.sync_and_await().await.unwrap();

    let shielded = get_base_address(&host, PoolType::ORCHARD).await;
    let refused = host.import_transparent_address(&shielded, 1.into()).await;
    assert!(matches!(refused, Err(WalletImportError::NotTransparent)));
    let own = get_base_address(&host, PoolType::Transparent).await;
    let refused = host.import_transparent_address(&own, 1.into()).await;
    assert!(matches!(
        refused,
        Err(WalletImportError::AlreadyInWallet(id)) if id == ACCOUNT.into()
    ));
    let blocks = host.db().read().await.sync_state().scan_ranges().to_vec();
    let imported = host.import_transparent_address(&address, 1.into()).await;
    let imported = imported.unwrap();
    let account_id = imported.first_account();
    let again = host.import_transparent_address(&address, 1.into()).await;
    assert!(matches!(
        again,
        Err(WalletImportError::AlreadyInWallet(id)) if id == account_id
    ));

    for round in 0..3 {
        host.sync_and_await().await.unwrap();
        guest.sync_and_await().await.unwrap();
        let guest_coins = coins(&guest, ACCOUNT.into()).await;
        assert_eq!(coins(&host, account_id).await, guest_coins, "round {round}");
        let spent = guest_coins.iter().filter(|(_, _, is_spent)| *is_spent);
        assert_eq!(spent.count(), round.min(1));

        let balance = host.wallet(imported).balance(ACCOUNT).await.unwrap();
        let guest_balance = guest.account_balance(ACCOUNT).await.unwrap();
        assert_eq!(
            balance.confirmed_transparent_balance,
            guest_balance.confirmed_transparent_balance
        );
        assert_eq!(balance.confirmed_ironwood_balance, None);
        let summary = host.wallet(imported).summary().await.unwrap();
        let tip = net.chain.read().await.tip();
        assert_eq!(summary.scanned_height, Some(tip.into()));
        let list = host.wallet(imported).transactions(false).await.unwrap();
        assert_eq!(list.iter().count(), 1 + round.min(1));
        assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;

        match round {
            // the import scanned no block again
            0 => {
                let db = host.db().read().await;
                assert_eq!(db.sync_state().scan_ranges(), blocks);
                drop(db);
                guest.quick_shield(ACCOUNT).await.unwrap();
                net.chain.write().await.mine_mempool();
            }
            // the address is stored
            _ => {
                let bytes = host.serialized_wallets().await.unwrap();
                let reloaded = WalletDb::read(&bytes[..], net.chain_type()).unwrap();
                *host.db().write().await = reloaded;
                net.chain.write().await.mine_empty_blocks(2);
            }
        }
    }

    host.wallet_mut(imported).remove().await.unwrap();
    assert_same_data(&mut host, ACCOUNT.into(), &mut reference).await;
    assert_eq!(listed(&host, None).await, listed(&reference, None).await);
}

/// A client whose only wallet watches a transparent address, from its first sync.
#[tokio::test]
async fn client_can_have_only_a_transparent_address() {
    let mut net = MockNet::launch().await;
    let (_host, mut guest) = host_and_guest(&mut net).await;
    let address = get_base_address(&guest, PoolType::Transparent).await;
    guest.sync_and_await().await.unwrap();

    let wallet = LightWallet::from_transparent_address(net.chain_type(), &address, 1.into());
    let bytes = serialize_wallets(&[wallet.unwrap()], None).unwrap();
    let store = MemoryStore::default();
    store.write(&bytes).unwrap();
    let mut watcher = LightClient::open(
        store,
        net.chain_type(),
        net.indexer_uri(),
        Unlock::Plaintext,
    )
    .await
    .unwrap();
    assert!(!watcher.has_spending_keys().await);
    watcher.sync_and_await().await.unwrap();
    assert_eq!(
        coins(&watcher, ACCOUNT.into()).await,
        coins(&guest, ACCOUNT.into()).await
    );
    let balance = watcher.account_balance(ACCOUNT).await.unwrap();
    let confirmed = balance.confirmed_transparent_balance.unwrap();
    assert_eq!(confirmed.into_u64(), 100_000);
}

#[tokio::test]
async fn name_and_pause_of_a_wallet_are_stored() {
    let mut net = MockNet::launch().await;
    let mut host = net.client(HOSPITAL_MUSEUM_SEED).await;
    let unknown = WalletId::FIRST.next().unwrap();
    assert!(host.wallet_mut(unknown).rename("a".into()).await.is_err());
    assert!(host.wallet_mut(unknown).set_paused(true).await.is_err());

    let first = WalletId::FIRST;
    host.wallet_mut(first)
        .rename("Savings".into())
        .await
        .unwrap();
    host.wallet_mut(first).set_paused(true).await.unwrap();
    let bytes = host.serialized_wallets().await.unwrap();
    let reloaded = WalletDb::read(&bytes[..], net.chain_type()).unwrap();
    let stored: Vec<_> = reloaded.wallets().collect();
    let [stored] = &stored[..] else {
        panic!("the client has one wallet");
    };
    assert_eq!((stored.name.as_str(), stored.is_paused), ("Savings", true));

    // a client without a chain source reads the stored wallets
    let store = MemoryStore::default();
    store.write(&bytes).unwrap();
    let offline = LightClient::builder(net.chain_type()).open(store, Unlock::Plaintext);
    let mut offline = offline.await.unwrap();
    assert_eq!(offline.wallets().await, std::slice::from_ref(stored));
    assert_eq!(offline.wallet(first).summary().await.as_ref(), Ok(stored));
    assert!(offline.wallet(unknown).summary().await.is_err());
    assert!(offline.wallet(first).balance(ACCOUNT).await.is_ok());
    assert!(offline.sync_and_await().await.is_err());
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
        Err(WalletImportError::AlreadyInWallet(account_id)) if account_id == ACCOUNT.into()
    ));
    let guest_key = ufvk(&guest).await;
    let early = host.import_ufvk(guest_key.clone(), 0.into()).await;
    assert!(matches!(
        early,
        Err(WalletImportError::BirthdayBelowSapling(..))
    ));
    let invalid = host.import_ufvk("uview1".into(), birthday).await;
    assert!(matches!(invalid, Err(WalletImportError::Key(_))));

    let imported = host.import_ufvk(guest_key.clone(), birthday).await.unwrap();
    assert_eq!(imported, WalletId::FIRST.next().unwrap());
    let again = host.import_ufvk(guest_key, birthday).await;
    assert!(matches!(again, Err(WalletImportError::AlreadyInWallet(_))));
}
