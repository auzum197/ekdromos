//! Reorg-semantics protections migrated from darkside-tests onto the
//! stateful mock indexer.
//!
//! The protections the darkside tests held (a wallet's behavior when
//! the chain changes its mind) port here onto
//! [`crate::testutils::mock_indexer`], whose [`MockChain::reorg_to`]
//! primitive plays the darksidewalletd role.
//!
//! Ported: receipt removed by reorg (`reorg_receipt_sync_generic`),
//! receipt moved to a new height (`reorg_changes_incoming_tx_height`),
//! receipt reorged away and never re-mined
//! (`reorg_expires_incoming_tx`), and an outgoing send reorged out
//! until it expires (`sent_transaction_reorged_into_mempool`,
//! `reorg_expires_outgoing_tx_height`). Not yet ported: the
//! transaction-index variants (`reorg_changes_{incoming,outgoing}_tx_index`,
//! which need index-position assertions the summary surface does not
//! yet expose), `reorg_changes_outgoing_tx_height`'s re-mine leg
//! (subsumed here by the incoming variant plus the expiry legs), and
//! the two proptest `any_source_sends_to_any_receiver` fuzzers
//! (blocked on pepper-sync's subtractive `darkside_test` feature,
//! zingolabs/zingolib#2447).

use std::time::Duration;

use ekdromos_common::status::ConfirmationStatus;
use ekdromos_common::wallet::MAX_REORG_ALLOWANCE;
use pepper_sync::SyncEvent;
use shardtree::store::ShardStore as _;
use zcash_protocol::PoolType;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;

use crate::check_client_balances;
use crate::lightclient::LightClient;
use crate::testutils::lightclient::{from_inputs, get_base_address};
use crate::testutils::mock_indexer::{Fault, MockNet, Rpc, faucet_funding_transaction};

const FUNDING: u64 = 100_000_000;

/// Fund `net`'s next block-but-two with a 100_000_000-zat ironwood note
/// to `address` (the faucet's V6 send routes the payment through the
/// ironwood bundle): two empty blocks, the funding block at height 3,
/// two more empties to give it confirmations. Mirrors the
/// darksidewalletd preparation the originals shared.
async fn fund_at_height_three(net: &MockNet, address: &str) -> Vec<u8> {
    let funding = faucet_funding_transaction(vec![(address, FUNDING, None)]).await;
    let mut chain = net.chain.write().await;
    chain.mine_empty_blocks(2);
    chain.mine_block(vec![funding.clone()]);
    chain.mine_empty_blocks(2);
    funding
}

/// A reorg deep enough to orphan the funding receipt, onto a branch
/// that never re-mines it: the receipt and its balance must vanish.
/// Port of `reorg_receipt_sync_generic` and the assertion core of
/// `reorg_expires_incoming_tx`.
#[tokio::test]
async fn reorg_removes_receipt() {
    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    fund_at_height_three(&net, &address).await;

    wallet.sync_and_await().await.unwrap();
    check_client_balances!(wallet, i: FUNDING o: 0 s: 0 t: 0);

    // The new branch is longer and funding-free.
    {
        let mut chain = net.chain.write().await;
        let evicted = chain.reorg_to(2);
        assert_eq!(evicted.len(), 1, "only the funding tx is evicted");
        chain.mine_empty_blocks(5);
    }
    wallet.sync_and_await().await.unwrap();
    check_client_balances!(wallet, i: 0 o: 0 s: 0 t: 0);
}

/// The tip call of the indexer is two blocks behind the wallet when a run starts, on the same chain, and has
/// a new block a moment later. The run must wait for it, keep the receipt, and end at the new tip.
#[tokio::test]
async fn indexer_behind_the_wallet_at_the_start_of_a_run_keeps_receipt() {
    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let funding = faucet_funding_transaction(vec![(address.as_str(), FUNDING, None)]).await;
    {
        let mut chain = net.chain.write().await;
        chain.mine_empty_blocks(2);
        chain.mine_block(vec![funding]);
        chain.mine_empty_blocks(1);
    }
    wallet.sync_and_await().await.unwrap();
    check_client_balances!(wallet, i: FUNDING o: 0 s: 0 t: 0);

    net.chain.write().await.latest_block_lag = 2;
    let mut events = wallet.subscribe_sync_events();
    let chain = net.chain.clone();
    let catch_up = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut chain = chain.write().await;
        chain.latest_block_lag = 0;
        chain.mine_empty_blocks(1);
    });

    let sync_result = wallet.sync_and_await().await.unwrap();
    catch_up.await.unwrap();

    assert_eq!(sync_result.sync_end_height, BlockHeight::from_u32(5));
    check_client_balances!(wallet, i: FUNDING o: 0 s: 0 t: 0);
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(event.event, SyncEvent::Reorg { .. }),
            "the wallet removed blocks of its own chain"
        );
    }
}

/// The indexer rolls back below the wallet height while a sync run is in work, onto a branch that never re-mines
/// the funding receipt and is shorter than the wallet's chain. The run in work must drop its scan tasks, which
/// are for blocks that the indexer no longer has, and end at the tip of the new branch without the receipt.
#[tokio::test]
async fn rollback_during_a_sync_run_removes_receipt() {
    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    fund_at_height_three(&net, &address).await;
    wallet.sync_and_await().await.unwrap();
    check_client_balances!(wallet, i: FUNDING o: 0 s: 0 t: 0);

    {
        let mut chain = net.chain.write().await;
        chain.mine_empty_blocks(3);
        chain
            .faults
            .inject(Rpc::BlockRange, Fault::Delay(Duration::from_secs(3)));
    }
    let mut events = wallet.subscribe_sync_events();
    wallet.sync().await.unwrap();
    while net.chain.read().await.faults.pending(Rpc::BlockRange) > 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    {
        let mut chain = net.chain.write().await;
        chain.reorg_to(2);
        chain.mine_empty_blocks(2);
    }
    let sync_result = tokio::time::timeout(Duration::from_secs(2), wallet.await_sync())
        .await
        .expect("the run ends after the rollback")
        .unwrap();

    assert_eq!(sync_result.sync_end_height, BlockHeight::from_u32(4));
    check_client_balances!(wallet, i: 0 o: 0 s: 0 t: 0);
    let mut reorg_announced = false;
    while let Ok(event) = events.try_recv() {
        reorg_announced |= matches!(event.event, SyncEvent::Reorg { .. });
    }
    assert!(reorg_announced);
}

/// A reorg that re-mines the funding transaction at a different
/// height: the balance survives and the receipt's confirmation height
/// follows the chain. Port of `reorg_changes_incoming_tx_height`.
#[tokio::test]
async fn reorg_moves_receipt_to_new_height() {
    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    fund_at_height_three(&net, &address).await;

    wallet.sync_and_await().await.unwrap();
    let confirmed_at = |summaries: &crate::wallet::summary::data::TransactionSummaries| {
        summaries
            .iter()
            .find(|summary| summary.value == FUNDING)
            .expect("the funding receipt has a summary")
            .status
    };
    let summaries = wallet.transaction_summaries(false).await.unwrap();
    assert_eq!(
        confirmed_at(&summaries),
        ConfirmationStatus::Confirmed(BlockHeight::from_u32(3)),
    );

    // Reorg out the funding block and re-mine the same transaction two
    // heights later on the new branch.
    {
        let mut chain = net.chain.write().await;
        let evicted = chain.reorg_to(2);
        assert_eq!(evicted.len(), 1);
        chain.mine_empty_blocks(2);
        chain.mine_block(evicted);
        chain.mine_empty_blocks(2);
    }
    wallet.sync_and_await().await.unwrap();
    check_client_balances!(wallet, i: FUNDING o: 0 s: 0 t: 0);
    let summaries = wallet.transaction_summaries(false).await.unwrap();
    assert_eq!(
        confirmed_at(&summaries),
        ConfirmationStatus::Confirmed(BlockHeight::from_u32(5)),
        "the receipt's confirmation height follows the re-mined block"
    );
}

/// An outgoing spend whose block is reorged away and never re-mined:
/// once the transaction's expiry height passes on the new branch, the
/// spend unwinds and the sender's full balance returns. Port of
/// `sent_transaction_reorged_into_mempool` (whose original asserted
/// exactly this restored balance) and `reorg_expires_outgoing_tx_height`.
#[tokio::test]
async fn reorg_expires_outgoing_transaction() {
    let mut net = MockNet::launch().await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::DARKSIDE_SEED)
        .await;
    let sender_address = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let recipient_address =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;
    fund_at_height_three(&net, &sender_address).await;
    sender.sync_and_await().await.unwrap();
    check_client_balances!(sender, i: FUNDING o: 0 s: 0 t: 0);

    // The send lands in the mock mempool. Mine it at height 6.
    from_inputs::quick_send(&mut sender, vec![(&recipient_address, 10_000, None)])
        .await
        .unwrap();
    {
        let mut chain = net.chain.write().await;
        chain.mine_mempool();
        chain.mine_empty_blocks(1);
    }
    sender.sync_and_await().await.unwrap();
    recipient.sync_and_await().await.unwrap();
    let spent_less_fee = FUNDING - 10_000 - 10_000;
    check_client_balances!(sender, i: spent_less_fee o: 0 s: 0 t: 0);
    check_client_balances!(recipient, i: 10_000 o: 0 s: 0 t: 0);

    // Reorg the send's block away and never re-mine it. The branch
    // grows far past the transaction's expiry height.
    {
        let mut chain = net.chain.write().await;
        let evicted = chain.reorg_to(5);
        assert_eq!(evicted.len(), 1, "only the send is evicted");
        chain.mine_empty_blocks(120);
    }
    sender.sync_and_await().await.unwrap();
    recipient.sync_and_await().await.unwrap();
    check_client_balances!(sender, i: FUNDING o: 0 s: 0 t: 0);
    check_client_balances!(recipient, i: 0 o: 0 s: 0 t: 0);
}

/// A wallet, and a net whose blocks each pay another wallet, at the returned address.
async fn net_with_a_commitment_in_each_block() -> (MockNet, LightClient, String) {
    let mut net = MockNet::launch().await;
    let wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let miner = net
        .client(crate::testutils::vectors::seeds::ABANDON_ART_SEED)
        .await;
    let address = get_base_address(&miner, PoolType::Shielded(ShieldedPool::Orchard)).await;
    net.set_miner_address(&address);
    (net, wallet, address)
}

async fn assert_ironwood_root_at_the_tip(net: &MockNet, wallet: &LightClient) {
    let chain = net.chain.read().await;
    let wallet = wallet.wallet().read().await;
    let root = wallet
        .chain
        .shard_trees
        .ironwood
        .root_at_checkpoint_id(&BlockHeight::from_u32(chain.tip()))
        .unwrap();
    assert_eq!(root, Some(chain.ironwood_root()));
}

#[tokio::test]
async fn rollback_within_the_allowance_restores_the_tree() {
    for depth in [1, 10, 100, MAX_REORG_ALLOWANCE] {
        let (net, mut wallet, _) = net_with_a_commitment_in_each_block().await;
        net.generate_blocks(MAX_REORG_ALLOWANCE + 50).await;
        wallet.sync_and_await().await.unwrap();

        let tip = net.chain_height().await;
        net.chain.write().await.reorg_to(tip - depth);
        net.generate_blocks(depth + 3).await;

        wallet.sync_and_await().await.unwrap();
        assert_ironwood_root_at_the_tip(&net, &wallet).await;
    }
}

/// The nullifiers of scanned blocks can show no new spend, because all notes in and below those
/// blocks are known.
#[tokio::test]
async fn nullifiers_are_removed_when_all_blocks_are_scanned() {
    let (net, mut wallet, _) = net_with_a_commitment_in_each_block().await;
    for _ in 0..2 {
        net.generate_blocks(20).await;
        wallet.sync_and_await().await.unwrap();
        let wallet = wallet.wallet().read().await;
        assert_eq!(wallet.chain.nullifier_map.sapling.len(), 0);
        assert_eq!(wallet.chain.nullifier_map.orchard.len(), 0);
        assert_eq!(wallet.chain.nullifier_map.ironwood.len(), 0);
    }
}

/// The tip is the block of the wallet when the run requests it, and is replaced before the run
/// compares the block itself. The next tip request is slower than the scan of the replacement.
#[tokio::test]
async fn tip_replaced_at_the_start_of_a_sync_leaves_no_old_commitments() {
    let (net, mut wallet, _) = net_with_a_commitment_in_each_block().await;
    net.generate_blocks(30).await;
    wallet.sync_and_await().await.unwrap();

    {
        let faults = &mut net.chain.write().await.faults;
        faults.inject(Rpc::SubtreeRoots, Fault::Delay(Duration::from_millis(500)));
        faults.inject(Rpc::LatestBlock, Fault::Delay(Duration::ZERO));
        faults.inject(Rpc::LatestBlock, Fault::Delay(Duration::from_secs(2)));
    }
    let chain = net.chain.clone();
    let replacement = tokio::spawn(async move {
        while chain.read().await.faults.pending(Rpc::SubtreeRoots) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut chain = chain.write().await;
        let tip = chain.tip();
        chain.reorg_to(tip - 1);
        chain.mine_empty_blocks(1);
    });
    wallet.sync_and_await().await.unwrap();
    replacement.await.unwrap();
    {
        let wallet = wallet.wallet().read().await;
        let tree = &wallet.chain.shard_trees.ironwood;
        let tip = BlockHeight::from_u32(net.chain_height().await);
        let checkpoint = tree.store().get_checkpoint(&tip).unwrap().unwrap();
        assert_eq!(tree.max_leaf_position(None).unwrap(), checkpoint.position());
    }

    net.generate_blocks(5).await;
    wallet.sync_and_await().await.unwrap();
    assert_ironwood_root_at_the_tip(&net, &wallet).await;
}

/// The spend of the wallet is found during the commit of its block, after the commitments are in
/// the tree. The request for its transaction fails, and the block is then replaced.
#[tokio::test]
async fn sync_recovers_if_a_block_is_replaced_after_its_commit_failed() {
    let (mut net, mut wallet, external_address) = net_with_a_commitment_in_each_block().await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let funding = faucet_funding_transaction(vec![(address.as_str(), FUNDING, None)]).await;
    net.generate_blocks(15).await;
    net.chain.write().await.mine_block(vec![funding]);
    net.generate_blocks(5).await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    sender.sync_and_await().await.unwrap();
    wallet.sync_and_await().await.unwrap();

    from_inputs::quick_send(
        &mut sender,
        vec![(&external_address, FUNDING - 10_000, None)],
    )
    .await
    .unwrap();
    net.generate_blocks(1).await;
    {
        let mut chain = net.chain.write().await;
        chain.garble_tip_ciphertexts();
        chain.faults.inject(
            Rpc::Transaction,
            Fault::Fail(tonic::Code::NotFound, "no such transaction".into()),
        );
    }
    wallet.sync_and_await().await.unwrap_err();

    let tip = net.chain_height().await;
    net.chain.write().await.reorg_to(tip - 1);
    net.generate_blocks(5).await;

    wallet.sync_and_await().await.unwrap();
    assert_ironwood_root_at_the_tip(&net, &wallet).await;
}
