//! Entrypoint for sync engine

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{RwLock, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::keys::WalletAccountId;
use chain_router::{
    SourceSet, WalletIdentifier,
    chain::{BlockId, RawTransaction},
};
use futures::TryStreamExt as _;
use incrementalmerkletree::{Marking, Retention};
use orchard::tree::MerkleHashOrchard;
use shardtree::store::ShardStore;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{self, BlockHeight};

use ekdromos_common::status::ConfirmationStatus;

use crate::client::{self, FetchRequest, Policy};
use crate::config::{PerformanceLevel, SyncConfig, UnrecognizedBundlePolicy};
use crate::engine::{
    InitialSyncStateOps as _, SyncStateOps as _, WalletNoteOps as _, WalletTransactionOps as _,
};
use crate::error::{
    ContinuityError, MempoolError, ScanError, ServerError, SyncError, SyncModeError,
    SyncStatusError,
};
use crate::events::{CommitTiming, ScanTiming, SyncEmitter, SyncEvent};
use crate::keys::transparent::TransparentAddressId;
use crate::scan::ScanResults;
use crate::scan::decoys::Blocks;
use crate::scan::task::{Scanner, ScannerState};
use crate::scan::transactions::scan_transaction;
use crate::transaction::ChainTransaction;
use crate::wallet::traits::{
    ShardTreeTiming, SyncBlocks, SyncNullifiers, SyncOutPoints, SyncShardTrees, SyncTransactions,
    SyncWallet,
};
use crate::wallet::{
    InitialSyncState, KeyIdInterface, NoteInterface, NullifierMap, OutputId, OutputInterface,
    ScanTarget, SyncMode, SyncState, WalletBlock, WalletTransaction,
    wallet_block_from_compact_block,
};
use crate::witness::LocatedTreeData;

#[cfg(not(feature = "darkside_test"))]
use crate::witness;
#[cfg(not(feature = "darkside_test"))]
use chain_router::{SourceError, chain::SubtreeRoot};

#[cfg(not(feature = "darkside_test"))]
pub(crate) mod transparent;

#[cfg(not(feature = "darkside_test"))]
mod behind;
#[cfg(not(feature = "darkside_test"))]
mod pq;
mod wallets;

pub(crate) mod spend;
pub(crate) mod state;
pub(crate) mod tip;

pub(crate) use ekdromos_common::engine::VerifyEnd;
pub use ekdromos_common::sync::{ScanPriority, ScanRange};
pub(crate) use ekdromos_common::wallet::{
    MAX_REORG_ALLOWANCE, SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE,
};

/// A snapshot of the current state of sync: scan range coverage and cumulative scanned counts.
///
/// Carries raw counts and coverage only. Derived metrics such as a progress percentage are
/// computed consumer-side from accumulated [`crate::events::SyncEvent::RangeScanned`] output
/// counts against the totals carried by [`crate::events::SyncEvent::SessionStarted`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct SyncStatus {
    pub scan_ranges: Vec<ScanRange>,
    pub sync_start_height: BlockHeight,
    pub total_blocks_scanned: u32,
    pub total_sapling_outputs_scanned: u32,
    pub total_orchard_outputs_scanned: u32,
    pub total_ironwood_outputs_scanned: u32,
}

impl std::fmt::Display for SyncStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "blocks scanned: {}, outputs scanned: {} (sapling: {}, orchard: {}, ironwood: {}), scan ranges: {}",
            self.total_blocks_scanned,
            self.total_sapling_outputs_scanned
                + self.total_orchard_outputs_scanned
                + self.total_ironwood_outputs_scanned,
            self.total_sapling_outputs_scanned,
            self.total_orchard_outputs_scanned,
            self.total_ironwood_outputs_scanned,
            self.scan_ranges.len(),
        )
    }
}

/// Returned when [`crate::sync::sync`] successfully completes.
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct SyncResult {
    pub sync_start_height: BlockHeight,
    pub sync_end_height: BlockHeight,
    pub blocks_scanned: u32,
    pub sapling_outputs_scanned: u32,
    pub orchard_outputs_scanned: u32,
    pub ironwood_outputs_scanned: u32,
}

#[cfg(not(feature = "darkside_test"))]
impl SyncResult {
    /// Adds the counts of a later scan in the same sync.
    fn add(&mut self, later: &Self) {
        self.sync_end_height = later.sync_end_height;
        self.blocks_scanned += later.blocks_scanned;
        self.sapling_outputs_scanned += later.sapling_outputs_scanned;
        self.orchard_outputs_scanned += later.orchard_outputs_scanned;
        self.ironwood_outputs_scanned += later.ironwood_outputs_scanned;
    }
}

impl std::fmt::Display for SyncResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Sync completed succesfully:
{{
    sync start height: {}
    sync end height: {}
    blocks scanned: {}
    sapling outputs scanned: {}
    orchard outputs scanned: {}
    ironwood outputs scanned: {}
}}",
            self.sync_start_height,
            self.sync_end_height,
            self.blocks_scanned,
            self.sapling_outputs_scanned,
            self.orchard_outputs_scanned,
            self.ironwood_outputs_scanned,
        )
    }
}

/// Syncs a wallet to the latest state of the blockchain.
///
/// `sync_mode` is the sending half of a [`tokio::sync::watch`] channel intended to be stored in a struct that owns the
/// wallet(s) (i.e. lightclient), which reads the current [`crate::wallet::SyncMode`] by borrowing it. The sync engine
/// will set the `sync_mode` to `Running` at the start of sync and wakes on every change afterwards.
/// However, the consumer is required to set the `sync_mode` back to `NotRunning` when sync is succussful or returns an
/// error. This allows more flexibility and safety with sync task handles etc.
/// `sync_mode` may also be set to `Paused` externally to pause scanning so the wallet lock can be acquired multiple
/// times in quick sucession without the sync engine interrupting.
/// Set `sync_mode` back to `Running` to resume scanning.
/// Set `sync_mode` to `Shutdown` to stop the sync process.
///
/// `events` announces committed sync events to subscribers as they happen (see [`crate::events`]).
/// Build one with [`SyncEmitter::new`], typically sized by
/// [`crate::config::SyncConfig::event_channel_capacity`].
pub async fn sync<P, W>(
    sources: Arc<SourceSet>,
    consensus_parameters: &P,
    wallet: Arc<RwLock<W>>,
    sync_mode: watch::Sender<SyncMode>,
    config: SyncConfig,
    events: SyncEmitter,
) -> Result<SyncResult, SyncError<W::Error>>
where
    P: consensus::Parameters + Sync + Send + 'static,
    W: SyncWallet
        + SyncBlocks
        + SyncTransactions
        + SyncNullifiers
        + SyncOutPoints
        + SyncShardTrees
        + Send,
{
    sync_with_policy(
        sources,
        consensus_parameters,
        wallet,
        sync_mode,
        config,
        events,
        Policy::Auto,
    )
    .await
}

pub(crate) async fn sync_with_policy<P, W>(
    sources: Arc<SourceSet>,
    consensus_parameters: &P,
    wallet: Arc<RwLock<W>>,
    sync_mode: watch::Sender<SyncMode>,
    config: SyncConfig,
    events: SyncEmitter,
    policy: Policy,
) -> Result<SyncResult, SyncError<W::Error>>
where
    P: consensus::Parameters + Sync + Send + 'static,
    W: SyncWallet
        + SyncBlocks
        + SyncTransactions
        + SyncNullifiers
        + SyncOutPoints
        + SyncShardTrees
        + Send,
{
    if *sync_mode.borrow() != SyncMode::NotRunning {
        return Err(SyncModeError::SyncAlreadyRunning.into());
    }
    #[cfg(not(feature = "darkside_test"))]
    {
        let nu8 = consensus_parameters.activation_height(consensus::NetworkUpgrade::Nu8);
        let unmet = wallets::unmet_need(&*wallet.read().await, &sources, &config, nu8.is_some());
        if let Some((wallet_id, need)) = unmet.map_err(SyncError::WalletError)? {
            return Err(SyncError::WalletNeeds { wallet_id, need });
        }
    }
    if let Some(identifier) = needed_identifiers(&config)
        .into_iter()
        .find(|identifier| !sources.allows(*identifier))
        .filter(|identifier| {
            *identifier != WalletIdentifier::Txid || sources.txid_minimum().is_none()
        })
    {
        let not_allowed = chain_router::SourceError::IdentifierNotAllowed(identifier);
        return Err(ServerError::RequestFailed(not_allowed).into());
    }
    sync_mode.send_replace(SyncMode::Running);

    tracing::info!("Starting sync...");

    #[cfg_attr(feature = "darkside_test", allow(unused_mut))]
    let mut total = sync_active_wallets(
        sources.clone(),
        consensus_parameters,
        wallet.clone(),
        &sync_mode,
        &config,
        events.clone(),
        policy,
    )
    .await?;
    #[cfg(not(feature = "darkside_test"))]
    {
        let mut is_changed_again = false;
        while *sync_mode.borrow() != SyncMode::Shutdown {
            let (fetch_request_sender, fetcher_handle) = create_fetcher(&sources, policy);
            let outcome = behind::BehindScan {
                consensus_parameters,
                wallet: &*wallet,
                fetch_request_sender,
                config: &config,
                events: &events,
            }
            .run(sync_mode.subscribe())
            .await;
            fetcher_handle.abort();
            match outcome? {
                behind::Outcome::Complete | behind::Outcome::Stopped => break,
                behind::Outcome::TipMoved => is_changed_again = false,
                // the normal scan did not find the replaced block
                behind::Outcome::ChainChanged if is_changed_again => {
                    return Err(ServerError::ChainVerificationError.into());
                }
                behind::Outcome::ChainChanged => is_changed_again = true,
            }
            let round = sync_active_wallets(
                sources.clone(),
                consensus_parameters,
                wallet.clone(),
                &sync_mode,
                &config,
                events.clone(),
                policy,
            )
            .await?;
            total.add(&round);
        }
    }
    Ok(total)
}

/// Syncs the wallets that are not behind to the chain tip, see [`wallets`].
async fn sync_active_wallets<P, W>(
    sources: Arc<SourceSet>,
    consensus_parameters: &P,
    wallet: Arc<RwLock<W>>,
    sync_mode: &watch::Sender<SyncMode>,
    config: &SyncConfig,
    events: SyncEmitter,
    policy: Policy,
) -> Result<SyncResult, SyncError<W::Error>>
where
    P: consensus::Parameters + Sync + Send + 'static,
    W: SyncWallet
        + SyncBlocks
        + SyncTransactions
        + SyncNullifiers
        + SyncOutPoints
        + SyncShardTrees
        + Send,
{
    let mut sync_mode_changes = sync_mode.subscribe();
    let (mut fetch_request_sender, mut fetcher_handle) = create_fetcher(&sources, policy);

    {
        let mut wallet = wallet.write().await;
        remove_unrecorded_data(&mut *wallet)?;
        wallets::select_active(&mut *wallet).map_err(SyncError::WalletError)?;
    }

    let (mempool_transaction_sender, mut mempool_transaction_receiver) = mpsc::channel(100);
    let shutdown_mempool = CancellationToken::new();
    let mempool_shutdown = shutdown_mempool.clone();
    let (termination_sender, termination_receiver) = mpsc::unbounded_channel();
    let mempool_sources = sources.clone();
    let mempool_handle = tokio::spawn(async move {
        mempool_monitor(
            mempool_sources,
            policy,
            mempool_transaction_sender,
            termination_sender,
            mempool_shutdown,
        )
        .await
    });

    let mut wallet_guard = wallet.write().await;

    let mut intervals = tip::REPETITION_INTERVALS.iter();
    let chain_tip = loop {
        let chain_tip = client::get_chain_tip(fetch_request_sender.clone()).await?;
        if chain_tip.height == 0.into() {
            return Err(SyncError::ServerError(ServerError::GenesisBlockOnly));
        }
        let wallet_height =
            match accept_source_tip(&mut *wallet_guard, fetch_request_sender.clone(), chain_tip)
                .await?
            {
                TipAcceptance::Accepted => break chain_tip,
                TipAcceptance::Reverted(reverted_to) => {
                    events.emit(SyncEvent::Reorg { reverted_to });
                    break chain_tip;
                }
                TipAcceptance::Behind { wallet_height } => wallet_height,
            };
        let Some(interval) = intervals.next() else {
            return Err(ServerError::SourceBehind {
                wallet_height: u32::from(wallet_height),
                source_height: u32::from(chain_tip.height),
            }
            .into());
        };
        drop(wallet_guard);
        tokio::time::sleep(*interval).await;
        wallet_guard = wallet.write().await;
    };
    let chain_height = chain_tip.height;
    let last_known_chain_height =
        checked_wallet_height(&mut *wallet_guard, chain_height, consensus_parameters)?;

    #[cfg(not(feature = "darkside_test"))]
    {
        drop(wallet_guard);
        pq::update_ledger(
            consensus_parameters,
            &*wallet,
            fetch_request_sender.clone(),
            chain_tip,
        )
        .await?;
        wallet_guard = wallet.write().await;
    }
    #[cfg(not(feature = "darkside_test"))]
    let pq_targets = {
        let targets = pq::missing_transactions(&*wallet_guard).map_err(SyncError::WalletError)?;
        let sync_state = wallet_guard
            .get_sync_state_mut()
            .map_err(SyncError::WalletError)?;
        let first_height = sync_state
            .wallet_birthday()
            .unwrap_or(last_known_chain_height + 1);
        sync_state.add_scan_targets(
            targets
                .iter()
                .filter(|target| target.block_height >= first_height)
                .copied(),
        );
        targets
    };

    let ufvks = wallets::active_ufvks(&*wallet_guard).map_err(SyncError::WalletError)?;

    #[cfg(not(feature = "darkside_test"))]
    transparent::update_addresses_and_scan_targets(
        consensus_parameters,
        &mut *wallet_guard,
        fetch_request_sender.clone(),
        &ufvks,
        last_known_chain_height,
        chain_height,
        &config.transparent_address_discovery,
    )
    .await?;

    if last_known_chain_height < chain_height
        && let Some(minimum) = client::decoy_minimum(fetch_request_sender.clone()).await?
    {
        let scanned = BTreeMap::new();
        let txids = Blocks::new(&scanned, fetch_request_sender.clone(), consensus_parameters)
            .bucket_txids(chain_height, chain_height, minimum)
            .await?;
        client::get_transactions_among_decoys(fetch_request_sender.clone(), txids, true).await?;
    }

    #[cfg(not(feature = "darkside_test"))]
    update_subtree_roots(
        consensus_parameters,
        fetch_request_sender.clone(),
        &mut *wallet_guard,
    )
    .await?;

    add_initial_frontier(
        consensus_parameters,
        fetch_request_sender.clone(),
        &mut *wallet_guard,
    )
    .await?;

    if let Some(reverted_to) = state::update_scan_ranges(
        consensus_parameters,
        fetch_request_sender.clone(),
        last_known_chain_height,
        chain_height,
        &mut *wallet_guard,
    )
    .await?
    {
        events.emit(SyncEvent::Reorg { reverted_to });
    }

    state::set_initial_state(
        consensus_parameters,
        fetch_request_sender.clone(),
        &mut *wallet_guard,
        chain_height,
    )
    .await?;

    #[cfg(not(feature = "darkside_test"))]
    {
        let sync_state = wallet_guard
            .get_sync_state()
            .map_err(SyncError::WalletError)?;
        let scanned_targets: Vec<_> = pq_targets
            .into_iter()
            .filter(|target| pq::is_scanned(sync_state, target.block_height))
            .collect();
        spend::scan_spending_transactions(
            fetch_request_sender.clone(),
            consensus_parameters,
            &mut *wallet_guard,
            &ufvks,
            scanned_targets.into_iter(),
            &BTreeMap::new(),
        )
        .await?;
    }

    check_bundles(
        config.unrecognized_bundles,
        wallet_guard
            .get_wallet_transactions()
            .map_err(SyncError::WalletError)?,
    )?;

    expire_transactions(&mut *wallet_guard)?;

    let sync_state = wallet_guard
        .get_sync_state()
        .map_err(SyncError::WalletError)?;
    let birthday = sync_state
        .wallet_birthday()
        .expect("scan ranges must be non-empty after initialisation");
    let initial_scan_plan = sync_state.scan_ranges().to_vec();
    let initial_sync_state = sync_state.initial_sync_state();
    let wallet_tree_bounds = initial_sync_state.wallet_tree_bounds();
    events.emit(SyncEvent::SessionStarted {
        sync_start_height: initial_sync_state.sync_start_height(),
        birthday,
        tip: chain_height,
        total_sapling_outputs: wallet_tree_bounds.sapling_final_tree_size
            - wallet_tree_bounds.sapling_initial_tree_size,
        total_orchard_outputs: wallet_tree_bounds.orchard_final_tree_size
            - wallet_tree_bounds.orchard_initial_tree_size,
        total_ironwood_outputs: wallet_tree_bounds.ironwood_final_tree_size
            - wallet_tree_bounds.ironwood_initial_tree_size,
        already_scanned_sapling_outputs: initial_sync_state.previously_scanned_sapling_outputs(),
        already_scanned_orchard_outputs: initial_sync_state.previously_scanned_orchard_outputs(),
        already_scanned_ironwood_outputs: initial_sync_state.previously_scanned_ironwood_outputs(),
        already_scanned_blocks: initial_sync_state.previously_scanned_blocks(),
    });
    events.emit(SyncEvent::ScanPlanUpdated {
        ranges: initial_scan_plan.clone(),
    });
    events.emit(SyncEvent::TipMoved { to: chain_height });
    let (reported_block_sender, mut reported_block_receiver) = mpsc::unbounded_channel();
    let tip_follower = tokio::spawn(tip::follow_tip(
        sources.clone(),
        policy,
        tip::ChainTip::new(chain_tip),
        termination_receiver,
        reported_block_sender,
        events.clone(),
        shutdown_mempool.clone(),
    ));

    drop(wallet_guard);

    let (mut scanner, mut scan_results_receiver) = create_scanner(
        consensus_parameters,
        &fetch_request_sender,
        &ufvks,
        &events,
        config.performance_level,
    );
    scanner.set_scan_plan(initial_scan_plan);
    let mut scanner_wake = scanner.wake.clone();

    // TODO: implement an option for continuous scanning where it doesnt exit when complete

    let mut nullifier_map_limit_exceeded = false;
    loop {
        tokio::select! {
            Some((scan_range, scan_results)) = scan_results_receiver.recv() => {
                // dequeued for commit: the wait behind the serialized commit stage is over.
                // announce before taking the lock, so the send never overlaps it (refetch
                // ranges announce nothing, mirroring `RangeScanned`)
                if scan_range.priority() != ScanPriority::ScannedWithoutMapping {
                    events.emit(SyncEvent::BatchCommitStarted {
                        range: scan_range.block_range().clone(),
                    });
                }
                if let Ok(results) = &scan_results {
                    check_bundles(config.unrecognized_bundles, &results.wallet_transactions)?;
                }
                let mut wallet_guard = wallet.write().await;
                let scan_events = process_scan_results(
                    consensus_parameters,
                    &mut *wallet_guard,
                    fetch_request_sender.clone(),
                    &ufvks,
                    scan_range,
                    scan_results,
                    last_known_chain_height,
                    config.performance_level,
                    &mut nullifier_map_limit_exceeded,
                )
                .await?;
                wallet_guard.set_save_flag().map_err(SyncError::WalletError)?;
                // a spend without change is found during the commit, and its record must stay
                check_bundles(
                    config.unrecognized_bundles,
                    wallet_guard
                        .get_wallet_transactions()
                        .map_err(SyncError::WalletError)?,
                )?;
                // release first, then announce, so the send never overlaps the wallet lock
                drop(wallet_guard);
                events.emit_all(scan_events);
                // the scan ranges changed, so the scanner may have new work or none left
                scanner.wake.notify_one();
            }

            Some(raw_transaction) = mempool_transaction_receiver.recv() => {
                scan_mempool_transaction(
                    consensus_parameters,
                    &ufvks,
                    &wallet,
                    &events,
                    raw_transaction,
                )
                .await?;
            }

            Some(reported) = reported_block_receiver.recv() => {
                let mut wallet_guard = wallet.write().await;
                let Some(reverted_to) = revert_to_reported_chain(
                    &mut *wallet_guard,
                    reported,
                    last_known_chain_height,
                )?
                else {
                    continue;
                };
                fetcher_handle.abort();
                (fetch_request_sender, fetcher_handle) = create_fetcher(&sources, policy);
                let (new_scanner, new_scan_results_receiver) = create_scanner(
                    consensus_parameters,
                    &fetch_request_sender,
                    &ufvks,
                    &events,
                    config.performance_level,
                );
                std::mem::replace(&mut scanner, new_scanner).terminate().await;
                scan_results_receiver = new_scan_results_receiver;
                scanner_wake = scanner.wake.clone();

                state::set_initial_state(
                    consensus_parameters,
                    fetch_request_sender.clone(),
                    &mut *wallet_guard,
                    reported.height,
                )
                .await?;
                wallet_guard.set_save_flag().map_err(SyncError::WalletError)?;
                drop(wallet_guard);
                events.emit(SyncEvent::Reorg { reverted_to });
            }

            _ = sync_mode_changes.changed() => {
                // a pause holds here, with the wallet lock released, until the mode changes again
                let mode = *sync_mode_changes
                    .wait_for(|mode| *mode != SyncMode::Paused)
                    .await
                    .expect("sync holds a sync mode sender");
                match mode {
                    SyncMode::Shutdown => {
                        let mut wallet_guard = wallet.write().await;
                        let sync_status = match sync_status(&*wallet_guard).await {
                            Ok(status) => status,
                            Err(SyncStatusError::WalletError(e)) => {
                                return Err(SyncError::WalletError(e));
                            }
                            Err(SyncStatusError::NoSyncData) => {
                                panic!("sync data must exist!");
                            }
                        };
                        let initial_sync_state = wallet_guard
                            .get_sync_state()
                            .map_err(SyncError::WalletError)?
                            .initial_sync_state()
                            .clone();
                        wallet_guard
                            .set_save_flag()
                            .map_err(SyncError::WalletError)?;
                        drop(wallet_guard);
                        mempool_handle.abort();
                        tip_follower.abort();
                        fetcher_handle.abort();
                        tracing::info!("Sync successfully shutdown.");

                        return Ok(build_sync_result(sync_status, &initial_sync_state));
                    }
                    SyncMode::Running => (),
                    SyncMode::Paused => unreachable!("waited for the pause to end"),
                    SyncMode::NotRunning => {
                        panic!("sync mode should not be manually set to NotRunning!");
                    },
                }
            }

            _ = scanner_wake.notified() => {
                let mut wallet_guard = wallet.write().await;
                scanner.update(&mut *wallet_guard, nullifier_map_limit_exceeded)?;
                scanner
                    .emit_scan_plan_if_changed(&*wallet_guard)
                    .map_err(SyncError::WalletError)?;

                if matches!(scanner.state, ScannerState::Shutdown) {
                    break;
                }
            }

            Some(exited) = scanner.join_next() => {
                exited?;
            }
        }
    }

    scanner.shutdown().await?;

    // the monitor stops pulling from the mempool stream and drops its sender, so the channel
    // closes once everything it already sent has been scanned
    shutdown_mempool.cancel();
    while let Some(raw_transaction) = mempool_transaction_receiver.recv().await {
        scan_mempool_transaction(
            consensus_parameters,
            &ufvks,
            &wallet,
            &events,
            raw_transaction,
        )
        .await?;
    }
    tracing::info!("Sync successfully shutdown.");

    let mut wallet_guard = wallet.write().await;
    let sync_status = match sync_status(&*wallet_guard).await {
        Ok(status) => status,
        Err(SyncStatusError::WalletError(e)) => {
            return Err(SyncError::WalletError(e));
        }
        Err(SyncStatusError::NoSyncData) => {
            panic!("sync data must exist!");
        }
    };
    let initial_sync_state = wallet_guard
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .initial_sync_state()
        .clone();
    // once sync is complete, all nullifiers will have been re-fetched so this note metadata can be discarded.
    for transaction in wallet_guard
        .get_wallet_transactions_mut()
        .map_err(SyncError::WalletError)?
        .values_mut()
    {
        for note in transaction.sapling_notes_mut() {
            note.set_refetch_nullifier_ranges(Vec::new());
        }
        for note in transaction.orchard_notes_mut() {
            note.set_refetch_nullifier_ranges(Vec::new());
        }
        for note in transaction.ironwood_notes_mut() {
            note.set_refetch_nullifier_ranges(Vec::new());
        }
    }
    wallet_guard
        .set_save_flag()
        .map_err(SyncError::WalletError)?;

    drop(wallet_guard);
    drop(fetch_request_sender);

    match mempool_handle.await.expect("task panicked") {
        Ok(()) => (),
        Err(e @ MempoolError::ShutdownWithoutStream) => tracing::warn!("{e}"),
        Err(e) => return Err(e.into()),
    }
    tip_follower.await.expect("task panicked");
    fetcher_handle.await.expect("task panicked");

    Ok(build_sync_result(sync_status, &initial_sync_state))
}

/// Fails if `policy` does not permit the unknown bundles of a confirmed transaction in `transactions`.
fn check_bundles<E>(
    policy: UnrecognizedBundlePolicy,
    transactions: &HashMap<TxId, WalletTransaction>,
) -> Result<(), SyncError<E>>
where
    E: std::fmt::Debug + std::fmt::Display,
{
    if policy == UnrecognizedBundlePolicy::Store {
        return Ok(());
    }
    for transaction in transactions.values() {
        let Some((block_height, parts)) = transaction
            .status()
            .get_confirmed_height()
            .zip(transaction.unrecognized())
        else {
            continue;
        };
        let bundles: Vec<_> = parts.still_unknown().collect();
        if !bundles.is_empty() {
            return Err(SyncError::UnrecognizedBundles {
                txid: transaction.txid(),
                block_height,
                bundles,
            });
        }
    }

    Ok(())
}

/// Starts the task that serves the fetch requests, and returns the sender of the requests with the task.
fn create_fetcher(
    sources: &Arc<SourceSet>,
    policy: Policy,
) -> (
    mpsc::UnboundedSender<FetchRequest>,
    tokio::task::JoinHandle<()>,
) {
    let (fetch_request_sender, fetch_request_receiver) = mpsc::unbounded_channel();
    let fetcher_handle = tokio::spawn(client::fetch::fetch(
        fetch_request_receiver,
        sources.clone(),
        policy,
    ));

    (fetch_request_sender, fetcher_handle)
}

type ScanResultsReceiver = mpsc::UnboundedReceiver<(ScanRange, Result<ScanResults, ScanError>)>;

/// Starts a scanner, which verifies first, and returns it with the receiver of its scan results.
fn create_scanner<P>(
    consensus_parameters: &P,
    fetch_request_sender: &mpsc::UnboundedSender<FetchRequest>,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    events: &SyncEmitter,
    performance_level: PerformanceLevel,
) -> (Scanner<P>, ScanResultsReceiver)
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    let (scan_results_sender, scan_results_receiver) = mpsc::unbounded_channel();
    let mut scanner = Scanner::new(
        consensus_parameters.clone(),
        scan_results_sender,
        fetch_request_sender.clone(),
        ufvks.clone(),
        events.clone(),
    );
    scanner.launch(performance_level);

    (scanner, scan_results_receiver)
}

/// What the wallet does with the tip of a source at the start of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TipAcceptance {
    /// The run can use the tip.
    Accepted,
    /// The source has a different chain. The wallet data above this height was removed, and the run can use the tip.
    Reverted(BlockHeight),
    /// The source has the chain of the wallet with fewer blocks, so the run cannot reach the wallet height.
    Behind {
        /// Last known chain height of the wallet.
        wallet_height: BlockHeight,
    },
}

/// Compares the tip of a source with the wallet when the tip is at or below the wallet height.
///
/// The comparison is at the highest block that the wallet holds at or below the tip. A different hash there is a
/// re-org, see [`revert_to_reported_chain`]. The same hash below the wallet height is a source that is behind. A lower
/// height alone removes no wallet data.
async fn accept_source_tip<W>(
    wallet: &mut W,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    chain_tip: BlockId,
) -> Result<TipAcceptance, SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let Some(wallet_height) = wallet
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .last_known_chain_height()
        .filter(|wallet_height| *wallet_height >= chain_tip.height)
    else {
        return Ok(TipAcceptance::Accepted);
    };
    if wallet_height - chain_tip.height >= MAX_REORG_ALLOWANCE {
        return Err(SyncError::ChainError(
            u32::from(wallet_height),
            MAX_REORG_ALLOWANCE,
            u32::from(chain_tip.height),
        ));
    }
    let without_comparison = if wallet_height == chain_tip.height {
        TipAcceptance::Accepted
    } else {
        TipAcceptance::Behind { wallet_height }
    };

    let Some(common_height) = wallet
        .get_wallet_blocks_mut()
        .map_err(SyncError::WalletError)?
        .range(..=chain_tip.height)
        .next_back()
        .map(|(height, _)| *height)
    else {
        return Ok(without_comparison);
    };
    let source_block = if common_height == chain_tip.height && chain_tip.hash.is_some() {
        chain_tip
    } else if wallet_height == chain_tip.height {
        return Ok(without_comparison);
    } else {
        let block = client::get_compact_block(fetch_request_sender, common_height).await?;
        BlockId {
            height: common_height,
            hash: Some(block.hash),
        }
    };

    Ok(
        revert_to_reported_chain(wallet, source_block, wallet_height)?
            .map_or(without_comparison, TipAcceptance::Reverted),
    )
}

/// Compares a block that a source reported as its tip with the wallet block at the same height.
///
/// A different hash means that the source has a different chain from that height, and no blocks above it. The
/// wallet data and the scan ranges above that height are removed, the blocks below it are set to `Verify`, and the
/// ranges in work are reset. The caller must then stop the scan tasks in work.
/// Returns the height that the wallet data was truncated to, or `None` if the wallet does not hold the block or holds
/// the same block.
/// `previous_chain_height` limits the depth as in [`process_scan_results`].
fn revert_to_reported_chain<W>(
    wallet: &mut W,
    reported: BlockId,
    previous_chain_height: BlockHeight,
) -> Result<Option<BlockHeight>, SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let Some(reported_hash) = reported.hash else {
        return Ok(None);
    };
    if !wallet
        .get_wallet_block(reported.height)
        .is_ok_and(|block| block.block_hash() != reported_hash)
    {
        return Ok(None);
    }
    tracing::info!("Re-org detected.");

    let mut sync_state = wallet
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .clone();
    sync_state.truncate_scan_ranges(reported.height);
    sync_state.reset_scan_ranges();
    let verify_start = sync_state
        .set_verify_scan_range(reported.height, VerifyEnd::VerifyHighest)
        .block_range()
        .start;
    sync_state.merge_scan_ranges(ScanPriority::Verify);

    if previous_chain_height - verify_start > MAX_REORG_ALLOWANCE {
        clear_wallet_data(wallet)?;

        return Err(ServerError::ChainVerificationError.into());
    }

    truncate_wallet_data(wallet, verify_start - 1)?;
    *wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)? = sync_state;

    Ok(Some(verify_start - 1))
}

/// The wallet identifiers that sync sends to a source.
fn needed_identifiers(config: &SyncConfig) -> Vec<WalletIdentifier> {
    let scopes = &config.transparent_address_discovery.scopes;
    let discovery = cfg!(not(feature = "darkside_test"))
        && (scopes.external || scopes.internal || scopes.refund);

    std::iter::once(WalletIdentifier::Txid)
        .chain(discovery.then_some(WalletIdentifier::TransparentAddress))
        .collect()
}

/// Builds a [`self::SyncResult`], recomputing this session's counts from the cumulative scanned
/// counts and the pre-session baseline.
fn build_sync_result(sync_status: SyncStatus, initial_sync_state: &InitialSyncState) -> SyncResult {
    SyncResult {
        sync_start_height: sync_status.sync_start_height,
        sync_end_height: (sync_status
            .scan_ranges
            .last()
            .expect("should be non-empty after syncing")
            .block_range()
            .end
            - 1),
        blocks_scanned: sync_status.total_blocks_scanned
            - initial_sync_state.previously_scanned_blocks(),
        sapling_outputs_scanned: sync_status.total_sapling_outputs_scanned
            - initial_sync_state.previously_scanned_sapling_outputs(),
        orchard_outputs_scanned: sync_status.total_orchard_outputs_scanned
            - initial_sync_state.previously_scanned_orchard_outputs(),
        ironwood_outputs_scanned: sync_status.total_ironwood_outputs_scanned
            - initial_sync_state.previously_scanned_ironwood_outputs(),
    }
}

/// This ensures that the wallet height used to calculate the lower bound for scan range creation is valid.
/// The comparison takes two heights and uses two bounds to select the correct height.
/// [`accept_source_tip`] runs first, so a last known chain height is never above `chain_height` here.
///
/// The heights are:
///
///   (1) chain_height:
///       * the best block-height reported by the proxy (zainod or lwd)
///   (2) last_known_chain_height
///       * the last max height the wallet recorded from earlier scans, read from the wallet's sync state
///
/// The bounds are:
///   (1) MAX_REORG_ALLOWANCE:
///       * the maximum number of blocks the wallet can truncate during re-org detection
///   (2) Sapling Activation Height:
///       * the lower bound on the wallet birthday
fn checked_wallet_height<W, P>(
    wallet: &mut W,
    chain_height: BlockHeight,
    consensus_parameters: &P,
) -> Result<BlockHeight, SyncError<W::Error>>
where
    W: SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
    P: zcash_protocol::consensus::Parameters,
{
    let sync_state = wallet.get_sync_state().map_err(SyncError::WalletError)?;
    if let Some(last_known_chain_height) = sync_state.last_known_chain_height() {
        // The last wallet reported height is equal or below the proxy height.
        Ok(last_known_chain_height)
    } else {
        // This is the wallet's first sync. Use [birthday - 1] as wallet height.
        let sapling_activation_height = consensus_parameters
            .activation_height(consensus::NetworkUpgrade::Sapling)
            .expect("sapling activation height should always return Some");
        let birthday = wallet.get_birthday().map_err(SyncError::WalletError)?;
        if birthday > chain_height {
            // Human attention requiring error, a birthday *above* the proxy reported
            // chain height has been provided.
            return Err(SyncError::ChainError(
                u32::from(birthday),
                MAX_REORG_ALLOWANCE,
                u32::from(chain_height),
            ));
        } else if birthday < sapling_activation_height {
            return Err(SyncError::BirthdayBelowSapling(
                u32::from(birthday),
                u32::from(sapling_activation_height),
            ));
        }

        Ok(birthday - 1)
    }
}

/// Creates a [`self::SyncStatus`] from the wallet's current [`crate::wallet::SyncState`].
///
/// Returns raw data only: scan range coverage and cumulative scanned counts. Intended for
/// reconciliation after a lagged event stream, reconnect, or wake from suspend. For live
/// observation, subscribe to the [`crate::events`] stream instead of polling this under the
/// wallet lock.
pub async fn sync_status<W>(wallet: &W) -> Result<SyncStatus, SyncStatusError<W::Error>>
where
    W: SyncWallet + SyncBlocks,
{
    let (
        total_sapling_outputs_scanned,
        total_orchard_outputs_scanned,
        total_ironwood_outputs_scanned,
    ) = state::calculate_scanned_outputs(wallet).map_err(SyncStatusError::WalletError)?;

    let sync_state = wallet
        .get_sync_state()
        .map_err(SyncStatusError::WalletError)?;

    Ok(SyncStatus {
        scan_ranges: sync_state.scan_ranges().to_vec(),
        sync_start_height: sync_state.initial_sync_state().sync_start_height(),
        total_blocks_scanned: sync_state.calculate_scanned_blocks(),
        total_sapling_outputs_scanned,
        total_orchard_outputs_scanned,
        total_ironwood_outputs_scanned,
    })
}

/// Scans a pending `transaction` with the ID `txid` and a given `status`, adding to the wallet and updating output spend statuses.
///
/// Used both internally for scanning mempool transactions and externally for scanning calculated and transmitted
/// transactions during send.
///
/// Panics if `status` is of `Confirmed` variant.
pub fn scan_pending_transaction<W>(
    consensus_parameters: &impl consensus::Parameters,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    wallet: &mut W,
    txid: TxId,
    transaction: ChainTransaction,
    status: ConfirmationStatus,
    datetime: u32,
) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    if matches!(status, ConfirmationStatus::Confirmed(_)) {
        panic!("this fn is for unconfirmed transactions only");
    }

    let mut pending_transaction_nullifiers = NullifierMap::new();
    let mut pending_transaction_outpoints = BTreeMap::new();
    let active = wallets::active_ids(wallet).map_err(SyncError::WalletError)?;
    let transparent_addresses: HashMap<String, TransparentAddressId> = wallet
        .get_transparent_addresses()
        .map_err(SyncError::WalletError)?
        .into_iter()
        .filter(|(id, _)| active.contains(&id.account_id().wallet_id))
        .map(|(id, address)| (address, id))
        .collect();
    let (transaction, unrecognized) = transaction.into_parts();
    let pending_transaction = scan_transaction(
        consensus_parameters,
        ufvks,
        txid,
        transaction,
        status,
        None,
        &mut pending_transaction_nullifiers,
        &mut pending_transaction_outpoints,
        &transparent_addresses,
        datetime,
    )?
    .with_unrecognized(unrecognized);

    let wallet_transactions = wallet
        .get_wallet_transactions()
        .map_err(SyncError::WalletError)?;
    let transparent_output_ids =
        spend::collect_transparent_output_ids(wallet_transactions, &active);
    let transparent_spend_scan_targets = spend::detect_transparent_spends(
        &mut pending_transaction_outpoints,
        transparent_output_ids,
    );
    let (sapling_derived_nullifiers, orchard_derived_nullifiers, ironwood_derived_nullifiers) =
        spend::collect_derived_nullifiers(wallet_transactions, ufvks);
    let (sapling_spend_scan_targets, orchard_spend_scan_targets, ironwood_spend_scan_targets) =
        spend::detect_shielded_spends(
            &mut pending_transaction_nullifiers,
            sapling_derived_nullifiers,
            orchard_derived_nullifiers,
            ironwood_derived_nullifiers,
        );

    // return if transaction is not relevant to the wallet
    if pending_transaction.transparent_coins().is_empty()
        && pending_transaction.sapling_notes().is_empty()
        && pending_transaction.orchard_notes().is_empty()
        && pending_transaction.ironwood_notes().is_empty()
        && pending_transaction.outgoing_orchard_notes().is_empty()
        && pending_transaction.outgoing_sapling_notes().is_empty()
        && pending_transaction.outgoing_ironwood_notes().is_empty()
        && transparent_spend_scan_targets.is_empty()
        && sapling_spend_scan_targets.is_empty()
        && orchard_spend_scan_targets.is_empty()
        && ironwood_spend_scan_targets.is_empty()
    {
        return Ok(());
    }

    wallet
        .insert_wallet_transaction(pending_transaction)
        .map_err(SyncError::WalletError)?;
    spend::update_spent_coins(
        wallet
            .get_wallet_transactions_mut()
            .map_err(SyncError::WalletError)?,
        transparent_spend_scan_targets,
    );
    spend::update_spent_notes(
        wallet,
        sapling_spend_scan_targets,
        orchard_spend_scan_targets,
        ironwood_spend_scan_targets,
        false,
    )
    .map_err(SyncError::WalletError)?;

    Ok(())
}

/// API for targetted scanning.
///
/// Allows `scan_targets` to be added externally to the wallet's `sync_state` and be prioritised for scanning. Each
/// scan target must include the block height which will be used to prioritise the block range containing the note
/// commitments to the surrounding ironwood shard(s). If the block height is pre-ironwood or the wallet holds no ironwood
/// shard ranges then the surrounding orchard shard(s) will be prioritised instead, or the sapling shard(s) if the block
/// height is pre-orchard. A scan target with `narrow_scan_area` set prioritises the 10,000 block window containing it
/// in place of a shard. The txid in each scan target may be omitted and set to [0u8; 32] in order to
/// prioritise the surrounding blocks for scanning but be ignored when fetching specific relevant transactions to the
/// wallet. However, in the case where a relevant spending transaction at a given height contains no decryptable
/// incoming notes (change), only the nullifier will be mapped and this transaction will be scanned when the
/// transaction containing the spent notes is scanned instead.
pub fn add_scan_targets(sync_state: &mut SyncState, scan_targets: &[ScanTarget]) {
    sync_state.add_scan_targets(scan_targets.iter().copied());
}

/// Resets the spending transaction field of all outputs that were previously spent but became unspent due to a
/// spending transactions becoming invalid.
///
/// `invalid_txids` are the id's of the invalidated spending transactions. Any outputs in the `wallet_transactions`
/// matching these spending transactions will be reset back to `None`.
pub fn reset_spends(
    wallet_transactions: &mut HashMap<TxId, WalletTransaction>,
    invalid_txids: Vec<TxId>,
) {
    wallet_transactions
        .values_mut()
        .flat_map(|transaction| transaction.ironwood_notes_mut())
        .filter(|output| {
            output
                .spending_transaction()
                .is_some_and(|spending_txid| invalid_txids.contains(&spending_txid))
        })
        .for_each(|output| {
            output.set_spending_transaction(None);
        });
    wallet_transactions
        .values_mut()
        .flat_map(|transaction| transaction.orchard_notes_mut())
        .filter(|output| {
            output
                .spending_transaction()
                .is_some_and(|spending_txid| invalid_txids.contains(&spending_txid))
        })
        .for_each(|output| {
            output.set_spending_transaction(None);
        });
    wallet_transactions
        .values_mut()
        .flat_map(|transaction| transaction.sapling_notes_mut())
        .filter(|output| {
            output
                .spending_transaction()
                .is_some_and(|spending_txid| invalid_txids.contains(&spending_txid))
        })
        .for_each(|output| {
            output.set_spending_transaction(None);
        });
    wallet_transactions
        .values_mut()
        .flat_map(|transaction| transaction.transparent_coins_mut())
        .filter(|output| {
            output
                .spending_transaction()
                .is_some_and(|spending_txid| invalid_txids.contains(&spending_txid))
        })
        .for_each(|output| {
            output.set_spending_transaction(None);
        });
}

/// Sets transactions associated with list of `failed_txids` in `wallet_transactions` to `Failed` status.
///
/// Sets the `spending_transaction` fields of any outputs spent in these transactions to `None`.
pub fn set_transactions_failed(
    wallet_transactions: &mut HashMap<TxId, WalletTransaction>,
    failed_txids: Vec<TxId>,
) {
    for failed_txid in failed_txids.iter() {
        if let Some(transaction) = wallet_transactions.get_mut(failed_txid) {
            let height = transaction.status().get_height();
            transaction.update_status(
                ConfirmationStatus::Failed(height),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .expect("infalliable for such long time periods")
                    .as_secs() as u32,
            );
        }
    }
    reset_spends(wallet_transactions, failed_txids);
}

/// Scan post-processing
///
/// Returns the [`crate::events::SyncEvent`]s describing what this call committed, for the caller
/// to emit once the wallet lock is released. Events are built on committed paths only, so an event
/// is never returned for data a reorg in the same call truncates.
/// `previous_chain_height` is the chain height the wallet's scanned state was formed against, the chain tip
/// of the previous session. The validator finalizes every block more than the re-org allowance below its tip,
/// so a hash that disagrees that far below it is a different chain and clears the wallet with the chain error,
/// as a re-org deeper than the allowance does.
#[allow(clippy::too_many_arguments)]
async fn process_scan_results<W>(
    consensus_parameters: &impl consensus::Parameters,
    wallet: &mut W,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    scan_range: ScanRange,
    scan_results: Result<ScanResults, ScanError>,
    previous_chain_height: BlockHeight,
    performance_level: PerformanceLevel,
    nullifier_map_limit_exceeded: &mut bool,
) -> Result<Vec<SyncEvent>, SyncError<W::Error>>
where
    W: SyncWallet
        + SyncBlocks
        + SyncTransactions
        + SyncNullifiers
        + SyncOutPoints
        + SyncShardTrees
        + Send,
{
    let mut events = Vec::new();
    match scan_results {
        Ok(results) => {
            let ScanResults {
                mut nullifiers,
                mut outpoints,
                scanned_blocks,
                wallet_transactions,
                sapling_located_trees,
                orchard_located_trees,
                ironwood_located_trees,
                chain_height,
                fetch_duration,
                decryption_duration,
                tree_duration,
            } = results;

            // the commit phase is the wallet work below. time it and patch it into the
            // `RangeScanned` event, which is built mid-commit before the writes finish
            let commit_started = Instant::now();
            let mut commit_timing = CommitTiming::default();
            let mut range_scanned_index = None;

            if scan_range.priority() == ScanPriority::ScannedWithoutMapping {
                // no events on this path: the range's blocks and outputs were already announced
                // when first scanned, before its nullifiers were discarded.

                // add missing block bounds in the case that nullifier batch limit was reached and the fetch nullifier
                // scan range was split.
                let full_refetching_nullifiers_range = wallet
                    .get_sync_state()
                    .map_err(SyncError::WalletError)?
                    .scan_ranges()
                    .iter()
                    .find(|&wallet_scan_range| {
                        wallet_scan_range
                            .block_range()
                            .contains(&scan_range.block_range().start)
                            && wallet_scan_range
                                .block_range()
                                .contains(&(scan_range.block_range().end - 1))
                    })
                    .expect("wallet scan range containing scan range should exist!");
                if scan_range.block_range().start
                    != full_refetching_nullifiers_range.block_range().start
                    || scan_range.block_range().end
                        != full_refetching_nullifiers_range.block_range().end
                {
                    let mut missing_block_bounds = BTreeMap::new();
                    for block_bound in [
                        scan_range.block_range().start - 1,
                        scan_range.block_range().start,
                        scan_range.block_range().end - 1,
                        scan_range.block_range().end,
                    ] {
                        if block_bound < full_refetching_nullifiers_range.block_range().start
                            || block_bound >= full_refetching_nullifiers_range.block_range().end
                        {
                            continue;
                        }
                        if wallet.get_wallet_block(block_bound).is_err() {
                            missing_block_bounds.insert(
                                block_bound,
                                wallet_block_from_compact_block(
                                    consensus_parameters,
                                    fetch_request_sender.clone(),
                                    &client::get_compact_block(
                                        fetch_request_sender.clone(),
                                        block_bound,
                                    )
                                    .await?,
                                )
                                .await?,
                            );
                        }
                    }
                    if !missing_block_bounds.is_empty() {
                        wallet
                            .append_wallet_blocks(missing_block_bounds)
                            .map_err(SyncError::WalletError)?;
                    }
                }

                let first_unscanned_range = wallet
                    .get_sync_state()
                    .map_err(SyncError::WalletError)?
                    .scan_ranges()
                    .iter()
                    .find(|scan_range| scan_range.priority() != ScanPriority::Scanned)
                    .expect("the scan range being processed is not yet set to scanned so at least one unscanned range must exist");
                if !first_unscanned_range
                    .block_range()
                    .contains(&scan_range.block_range().start)
                    || !first_unscanned_range
                        .block_range()
                        .contains(&(scan_range.block_range().end - 1))
                {
                    // in this rare edge case, a scanned `ScannedWithoutMapping` range was the highest priority yet it was not the first unscanned range so it must be discarded to avoid missing spends

                    // reset scan range from `RefetchingNullifiers` to `ScannedWithoutMapping`
                    wallet
                        .get_sync_state_mut()
                        .map_err(SyncError::WalletError)?
                        .reset_refetching_nullifiers_scan_range(scan_range.block_range().clone());
                    tracing::debug!(
                        "Nullifiers discarded and will be re-fetched to avoid missing spends."
                    );

                    return Ok(events);
                }

                // refetch path: this range emits no `RangeScanned`, so its timing is unused
                spend::update_shielded_spends(
                    consensus_parameters,
                    wallet,
                    fetch_request_sender.clone(),
                    ufvks,
                    &scanned_blocks,
                    Some(&mut nullifiers),
                )
                .await?;

                wallet
                    .get_sync_state_mut()
                    .map_err(SyncError::WalletError)?
                    .set_scanned_scan_range(
                        scan_range.block_range().clone(),
                        true, // NOTE: although nullifiers are not actually added to the wallet's nullifier map for efficiency, there is effectively no difference as spends are still updated using the `additional_nullifier_map` and would be removed on the following cleanup (`remove_irrelevant_data`) due to `ScannedWithoutMapping` ranges always being the first non-scanned range and therefore always raise the wallet's fully scanned height after processing.
                    );
            } else {
                // output counts are tree-size deltas summed over the batch's scanned blocks,
                // computed before `scanned_blocks` is moved into the wallet.
                let (sapling_outputs, orchard_outputs, ironwood_outputs) = scanned_blocks
                    .values()
                    .fold((0u32, 0u32, 0u32), |acc, block| {
                        let tree_bounds = block.tree_bounds();
                        (
                            acc.0
                                + (tree_bounds.sapling_final_tree_size
                                    - tree_bounds.sapling_initial_tree_size),
                            acc.1
                                + (tree_bounds.orchard_final_tree_size
                                    - tree_bounds.orchard_initial_tree_size),
                            acc.2
                                + (tree_bounds.ironwood_final_tree_size
                                    - tree_bounds.ironwood_initial_tree_size),
                        )
                    });
                events.reserve(wallet_transactions.len() + 1);
                range_scanned_index = Some(events.len());
                events.push(SyncEvent::RangeScanned {
                    range: scan_range.block_range().clone(),
                    priority: scan_range.priority(),
                    sapling_outputs,
                    orchard_outputs,
                    ironwood_outputs,
                    // commit is filled in once the wallet writes below complete
                    timing: ScanTiming {
                        fetch: fetch_duration,
                        decryption: decryption_duration,
                        tree: tree_duration,
                        commit: CommitTiming::default(),
                    },
                });
                for (txid, transaction) in &wallet_transactions {
                    events.push(SyncEvent::TxDiscovered {
                        txid: *txid,
                        status: transaction.status(),
                    });
                }

                // nullifiers are not mapped if nullifier map size limit will be exceeded
                if !*nullifier_map_limit_exceeded {
                    let nullifier_map = wallet.get_nullifiers().map_err(SyncError::WalletError)?;
                    if max_nullifier_map_size(performance_level).is_some_and(|max| {
                        nullifier_map.orchard.len()
                            + nullifier_map.sapling.len()
                            + nullifier_map.ironwood.len()
                            + nullifiers.orchard.len()
                            + nullifiers.sapling.len()
                            + nullifiers.ironwood.len()
                            > max
                    }) {
                        *nullifier_map_limit_exceeded = true;
                    }
                }
                let mut map_nullifiers = !*nullifier_map_limit_exceeded;

                // all transparent spend locations are known before scanning so there is no need to map outpoints from untargetted ranges.
                // outpoints of untargetted ranges will still be checked before being discarded.
                let map_outpoints = scan_range.priority() >= ScanPriority::FoundNote;

                // always map nullifiers if scanning the lowest range to be scanned for final spend detection.
                // this will set the range to `Scanned` (as oppose to `ScannedWithoutMapping`) and prevent immediate
                // re-fetching of the nullifiers in this range. these will be immediately cleared after cleanup so will not
                // have an impact on memory or wallet file size.
                // the selected range is not the lowest range to be scanned unless all ranges before it are scanned or
                // scanning.
                for query_scan_range in wallet
                    .get_sync_state()
                    .map_err(SyncError::WalletError)?
                    .scan_ranges()
                {
                    let scan_priority = query_scan_range.priority();
                    if scan_priority != ScanPriority::Scanned
                        && scan_priority != ScanPriority::Scanning
                        && scan_priority != ScanPriority::RefetchingNullifiers
                    {
                        break;
                    }

                    if scan_priority == ScanPriority::Scanning
                        && query_scan_range
                            .block_range()
                            .contains(&scan_range.block_range().start)
                        && query_scan_range
                            .block_range()
                            .contains(&(scan_range.block_range().end - 1))
                    {
                        map_nullifiers = true;
                        break;
                    }
                }

                let shard_tree_timing = update_wallet_data(
                    consensus_parameters,
                    wallet,
                    fetch_request_sender.clone(),
                    ufvks,
                    &scan_range,
                    chain_height,
                    if map_nullifiers {
                        Some(&mut nullifiers)
                    } else {
                        None
                    },
                    if map_outpoints {
                        Some(&mut outpoints)
                    } else {
                        None
                    },
                    wallet_transactions,
                    sapling_located_trees,
                    orchard_located_trees,
                    ironwood_located_trees,
                )
                .await?;
                commit_timing.checkpoints += shard_tree_timing.checkpoints;
                commit_timing.frontiers += shard_tree_timing.frontiers;
                commit_timing.insert_tree += shard_tree_timing.insert_tree;
                let active = wallets::active_ids(wallet).map_err(SyncError::WalletError)?;
                spend::update_transparent_spends(
                    wallet,
                    &active,
                    if map_outpoints {
                        None
                    } else {
                        Some(&mut outpoints)
                    },
                )
                .map_err(SyncError::WalletError)?;
                let spend_timing = spend::update_shielded_spends(
                    consensus_parameters,
                    wallet,
                    fetch_request_sender,
                    ufvks,
                    &scanned_blocks,
                    if map_nullifiers {
                        None
                    } else {
                        Some(&mut nullifiers)
                    },
                )
                .await?;
                commit_timing.spend_fetch += spend_timing.fetch;
                commit_timing.spend_cpu += spend_timing.cpu;
                add_scanned_blocks(wallet, scanned_blocks, &scan_range)
                    .map_err(SyncError::WalletError)?;

                let sync_state = wallet
                    .get_sync_state_mut()
                    .map_err(SyncError::WalletError)?;
                sync_state.set_scanned_scan_range(scan_range.block_range().clone(), map_nullifiers);
                sync_state.merge_scan_ranges(ScanPriority::ScannedWithoutMapping);
            }

            let cleanup_started = Instant::now();
            wallet
                .get_sync_state_mut()
                .map_err(SyncError::WalletError)?
                .merge_scan_ranges(ScanPriority::Scanned);
            remove_irrelevant_data(wallet).map_err(SyncError::WalletError)?;
            commit_timing.cleanup += cleanup_started.elapsed();
            tracing::debug!("Scan results processed.");

            // the wallet writes are done: record the commit breakdown, attributing the
            // remainder (block and transaction appends, state) to `other`
            if let Some(index) = range_scanned_index
                && let Some(SyncEvent::RangeScanned { timing, .. }) = events.get_mut(index)
            {
                commit_timing.other = commit_started
                    .elapsed()
                    .saturating_sub(commit_timing.total());
                timing.commit = commit_timing;
            }
        }
        Err(ScanError::ContinuityError(ContinuityError::HashDiscontinuity { height, .. })) => {
            tracing::warn!("Hash discontinuity detected before block {height}.");
            if height == scan_range.block_range().start
                && scan_range.priority() == ScanPriority::Verify
            {
                tracing::info!("Re-org detected.");
                let sync_state = wallet
                    .get_sync_state_mut()
                    .map_err(SyncError::WalletError)?;
                let last_known_chain_height = sync_state
                    .last_known_chain_height()
                    .expect("scan ranges should be non-empty in this scope");

                // reset scan range from `Scanning` to `Verify`
                sync_state.set_scan_priority(scan_range.block_range(), ScanPriority::Verify);

                // extend verification range to VERIFY_BLOCK_RANGE_SIZE blocks below current verification range
                let current_reorg_detection_start_height = sync_state
                    .set_verify_scan_range(height - 1, VerifyEnd::VerifyHighest)
                    .block_range()
                    .start;
                sync_state.merge_scan_ranges(ScanPriority::Verify);

                // a block more than the allowance below the chain height the wallet's state was formed against is
                // final on the wallet's chain, whatever its highest scanned block, so a disagreement there is a
                // different chain rather than a re-org to truncate
                if previous_chain_height - current_reorg_detection_start_height
                    > MAX_REORG_ALLOWANCE
                {
                    clear_wallet_data(wallet)?;

                    return Err(ServerError::ChainVerificationError.into());
                }

                truncate_wallet_data(wallet, current_reorg_detection_start_height - 1)?;
                events.push(SyncEvent::Reorg {
                    reverted_to: current_reorg_detection_start_height - 1,
                });

                state::set_initial_state(
                    consensus_parameters,
                    fetch_request_sender.clone(),
                    wallet,
                    last_known_chain_height,
                )
                .await?;
            } else {
                scan_results?;
            }
        }
        Err(e) => return Err(e.into()),
    }

    Ok(events)
}

/// Scans a mempool transaction under the wallet lock and announces a discovery once the lock is released.
async fn scan_mempool_transaction<P, W>(
    consensus_parameters: &P,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    wallet: &RwLock<W>,
    events: &SyncEmitter,
    raw_transaction: RawTransaction,
) -> Result<(), SyncError<W::Error>>
where
    P: consensus::Parameters + Sync + Send + 'static,
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let mut wallet_guard = wallet.write().await;
    let discovered = process_mempool_transaction(
        consensus_parameters,
        ufvks,
        &mut *wallet_guard,
        raw_transaction,
    )
    .await?;
    drop(wallet_guard);
    if let Some(event) = discovered {
        events.emit(event);
    }

    Ok(())
}

/// Processes mempool transaction.
///
/// Scan the transaction and add to the wallet if relevant. Returns the
/// [`crate::events::SyncEvent::TxDiscovered`] to emit once the wallet lock is released, or `None`
/// if the transaction is not relevant to the wallet.
async fn process_mempool_transaction<W>(
    consensus_parameters: &impl consensus::Parameters,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    wallet: &mut W,
    raw_transaction: RawTransaction,
) -> Result<Option<SyncEvent>, SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    // does not use raw transaction height due to lightwalletd off-by-one bug and potential to be zero
    let mempool_height = wallet
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .last_known_chain_height()
        .expect("wallet height must exist after sync is initialised")
        + 1;

    let transaction = ChainTransaction::read(
        &raw_transaction.data,
        consensus::BranchId::for_height(consensus_parameters, mempool_height),
    )
    .map_err(ServerError::InvalidTransaction)?;

    // The mempool stream has no IDs. The scan of its block gives the ID and stores the transaction.
    let Some(txid) = transaction.txid() else {
        tracing::warn!(
            "A mempool transaction has bundles that this version does not know: {:?}",
            transaction.unrecognized().map(|parts| parts.bundles())
        );
        return Ok(None);
    };
    let status = ConfirmationStatus::Mempool(mempool_height);

    tracing::debug!(
        "mempool received txid {} at height {}",
        txid,
        mempool_height
    );

    if let Some(tx) = wallet
        .get_wallet_transactions_mut()
        .map_err(SyncError::WalletError)?
        .get_mut(&txid)
    {
        tx.update_status(
            status,
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("infalliable for such long time periods")
                .as_secs() as u32,
        );

        return Ok(Some(SyncEvent::TxDiscovered { txid, status }));
    }

    scan_pending_transaction(
        consensus_parameters,
        ufvks,
        wallet,
        txid,
        transaction,
        status,
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("infalliable for such long time periods")
            .as_secs() as u32,
    )?;

    // `scan_pending_transaction` only inserts relevant transactions
    Ok(wallet
        .get_wallet_transactions()
        .map_err(SyncError::WalletError)?
        .contains_key(&txid)
        .then_some(SyncEvent::TxDiscovered { txid, status }))
}

/// Removes the wallet data above the highest scanned block if a shard tree has note commitments above it.
///
/// The scan of a block can stop after its note commitments are in the trees and before the block is recorded. If
/// the block is then replaced, its note commitments conflict with those of the new chain, and no comparison of block
/// hashes finds them.
fn remove_unrecorded_data<W>(wallet: &mut W) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let Some(highest_scanned_height) = wallet
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .highest_scanned_height()
    else {
        return Ok(());
    };
    if wallet.get_wallet_block(highest_scanned_height).is_err() {
        return Ok(());
    }
    let shard_trees = wallet.get_shard_trees().map_err(SyncError::WalletError)?;
    if !crate::witness::is_ahead(&shard_trees.sapling, highest_scanned_height)
        && !crate::witness::is_ahead(&shard_trees.orchard, highest_scanned_height)
        && !crate::witness::is_ahead(&shard_trees.ironwood, highest_scanned_height)
    {
        return Ok(());
    }

    tracing::warn!(
        "Removing wallet data above block {highest_scanned_height}, which is not recorded."
    );
    truncate_wallet_data(wallet, highest_scanned_height)?;
    wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?
        .truncate_shard_ranges(highest_scanned_height);
    wallet.set_save_flag().map_err(SyncError::WalletError)
}

/// Removes wallet blocks, transactions, nullifiers, outpoints and shard tree data above the given `truncate_height`.
fn truncate_wallet_data<W>(
    wallet: &mut W,
    truncate_height: BlockHeight,
) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let sync_state = wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?;
    let highest_scanned_height = sync_state
        .highest_scanned_height()
        .expect("should be non-empty in this scope");
    let wallet_birthday = sync_state
        .wallet_birthday()
        .expect("should be non-empty in this scope");
    let checked_truncate_height = match truncate_height.cmp(&wallet_birthday) {
        std::cmp::Ordering::Greater | std::cmp::Ordering::Equal => truncate_height,
        std::cmp::Ordering::Less => consensus::H0,
    };

    if checked_truncate_height > highest_scanned_height {
        return Ok(());
    }

    wallets::rewind(wallet, checked_truncate_height).map_err(SyncError::WalletError)?;
    wallet
        .truncate_wallet_blocks(checked_truncate_height)
        .map_err(SyncError::WalletError)?;
    wallet
        .truncate_wallet_transactions(checked_truncate_height)
        .map_err(SyncError::WalletError)?;
    wallet
        .truncate_nullifiers(checked_truncate_height)
        .map_err(SyncError::WalletError)?;
    wallet
        .truncate_outpoints(checked_truncate_height)
        .map_err(SyncError::WalletError)?;
    match wallet.truncate_shard_trees(checked_truncate_height) {
        Ok(_) => Ok(()),
        Err(SyncError::TruncationError(height, pooltype)) => {
            clear_wallet_data(wallet)?;

            Err(SyncError::TruncationError(height, pooltype))
        }
        Err(e) => Err(e),
    }?;

    Ok(())
}

fn clear_wallet_data<W>(wallet: &mut W) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let scan_targets = wallet
        .get_wallet_transactions()
        .map_err(SyncError::WalletError)?
        .values()
        .filter_map(|transaction| {
            transaction
                .status()
                .get_confirmed_height()
                .map(|height| ScanTarget {
                    block_height: height,
                    txid: transaction.txid(),
                    narrow_scan_area: true,
                })
        })
        .collect::<Vec<_>>();
    truncate_wallet_data(wallet, consensus::H0)?;
    wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?
        .truncate_scan_ranges(consensus::H0);
    wallet
        .get_wallet_transactions_mut()
        .map_err(SyncError::WalletError)?
        .clear();
    let sync_state = wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?;
    add_scan_targets(sync_state, &scan_targets);
    wallets::reset(wallet).map_err(SyncError::WalletError)?;
    wallet
        .get_pq_ledger_mut()
        .map_err(SyncError::WalletError)?
        .clear();
    wallet.set_save_flag().map_err(SyncError::WalletError)?;

    Ok(())
}

/// Updates the wallet with data from the scan results
#[allow(clippy::too_many_arguments)]
async fn update_wallet_data<W>(
    consensus_parameters: &impl consensus::Parameters,
    wallet: &mut W,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    scan_range: &ScanRange,
    chain_height: BlockHeight,
    nullifiers: Option<&mut NullifierMap>,
    outpoints: Option<&mut BTreeMap<OutputId, ScanTarget>>,
    mut transactions: HashMap<TxId, WalletTransaction>,
    sapling_located_trees: Vec<LocatedTreeData<sapling_crypto::Node>>,
    orchard_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
    ironwood_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
) -> Result<ShardTreeTiming, SyncError<W::Error>>
where
    W: SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees + Send,
{
    let sync_state = wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?;
    for transaction in transactions.values() {
        sync_state.update_found_note_shard_priority(
            consensus_parameters,
            ShieldedPool::Sapling,
            transaction,
        );
        sync_state.update_found_note_shard_priority(
            consensus_parameters,
            ShieldedPool::Orchard,
            transaction,
        );
        sync_state.update_found_note_shard_priority(
            consensus_parameters,
            ShieldedPool::Ironwood,
            transaction,
        );
    }
    // add all block ranges of scan ranges with `ScannedWithoutMapping` or `RefetchingNullifiers` priority above the
    // current scan range to each note to track which ranges need the nullifiers to be re-fetched before the note is
    // known to be unspent (in addition to all other ranges above the notes height being `Scanned`,
    // `ScannedWithoutMapping` or `RefetchingNullifiers` priority). this information is necessary as these ranges have been scanned but the
    // nullifiers have been discarded so must be re-fetched. if ranges are scanned but the nullifiers are discarded
    // (set to `ScannedWithoutMapping` priority) *after* this note has been added to the wallet, this is sufficient to
    // know this note has not been spent, even if this range is not set to `Scanned` priority.
    let refetch_nullifier_ranges = {
        let block_ranges: Vec<Range<BlockHeight>> = sync_state
            .scan_ranges()
            .iter()
            .filter(|&scan_range| {
                scan_range.priority() == ScanPriority::ScannedWithoutMapping
                    || scan_range.priority() == ScanPriority::RefetchingNullifiers
            })
            .map(|scan_range| scan_range.block_range().clone())
            .collect();

        block_ranges
            [block_ranges.partition_point(|range| range.start < scan_range.block_range().end)..]
            .to_vec()
    };
    for transaction in transactions.values_mut() {
        for note in transaction.sapling_notes_mut() {
            note.set_refetch_nullifier_ranges(refetch_nullifier_ranges.clone());
        }
        for note in transaction.orchard_notes_mut() {
            note.set_refetch_nullifier_ranges(refetch_nullifier_ranges.clone());
        }
        for note in transaction.ironwood_notes_mut() {
            note.set_refetch_nullifier_ranges(refetch_nullifier_ranges.clone());
        }
    }
    for transaction in transactions.values() {
        discover_unified_addresses(wallet, ufvks, transaction).map_err(SyncError::WalletError)?;
    }

    wallet
        .extend_wallet_transactions(transactions)
        .map_err(SyncError::WalletError)?;
    if let Some(nullifiers) = nullifiers {
        wallet
            .append_nullifiers(nullifiers)
            .map_err(SyncError::WalletError)?;
    }
    if let Some(outpoints) = outpoints {
        wallet
            .append_outpoints(outpoints)
            .map_err(SyncError::WalletError)?;
    }
    let shard_tree_timing = wallet
        .update_shard_trees(
            fetch_request_sender,
            scan_range,
            chain_height,
            sapling_located_trees,
            orchard_located_trees,
            ironwood_located_trees,
        )
        .await?;

    Ok(shard_tree_timing)
}

fn discover_unified_addresses<W>(
    wallet: &mut W,
    ufvks: &HashMap<WalletAccountId, UnifiedFullViewingKey>,
    transaction: &WalletTransaction,
) -> Result<(), W::Error>
where
    W: SyncWallet,
{
    for note in transaction
        .orchard_notes()
        .iter()
        .filter(|&note| note.key_id().scope == zip32::Scope::External)
    {
        let ivk = ufvks
            .get(&note.key_id().account_id())
            .expect("ufvk must exist to decrypt this note")
            .orchard()
            .expect("fvk must exist to decrypt this note")
            .to_ivk(zip32::Scope::External);

        wallet.add_orchard_address(
            note.key_id().account_id(),
            note.note().recipient(),
            ivk.diversifier_index(&note.note().recipient())
                .expect("must be key used to create this address"),
        )?;
    }
    // Ironwood recipients are orchard receivers, discovered the same way.
    for note in transaction
        .ironwood_notes()
        .iter()
        .filter(|&note| note.key_id().scope == zip32::Scope::External)
    {
        let ivk = ufvks
            .get(&note.key_id().account_id())
            .expect("ufvk must exist to decrypt this note")
            .orchard()
            .expect("fvk must exist to decrypt this note")
            .to_ivk(zip32::Scope::External);

        wallet.add_orchard_address(
            note.key_id().account_id(),
            note.note().recipient(),
            ivk.diversifier_index(&note.note().recipient())
                .expect("must be key used to create this address"),
        )?;
    }
    for note in transaction
        .sapling_notes()
        .iter()
        .filter(|&note| note.key_id().scope == zip32::Scope::External)
    {
        let ivk = ufvks
            .get(&note.key_id().account_id())
            .expect("ufvk must exist to decrypt this note")
            .sapling()
            .expect("fvk must exist to decrypt this note")
            .to_external_ivk();

        wallet.add_sapling_address(
            note.key_id().account_id(),
            note.note().recipient(),
            ivk.decrypt_diversifier(&note.note().recipient())
                .expect("must be key used to create this address"),
        )?;
    }

    Ok(())
}

fn remove_irrelevant_data<W>(wallet: &mut W) -> Result<(), W::Error>
where
    W: SyncWallet + SyncBlocks + SyncOutPoints + SyncNullifiers + SyncTransactions,
{
    let fully_scanned_height = wallet
        .get_sync_state()?
        .fully_scanned_height()
        .expect("scan ranges must be non-empty");

    wallet
        .get_outpoints_mut()?
        .retain(|_, scan_target| scan_target.block_height > fully_scanned_height);
    wallet
        .get_nullifiers_mut()?
        .sapling
        .retain(|_, scan_target| scan_target.block_height > fully_scanned_height);
    wallet
        .get_nullifiers_mut()?
        .orchard
        .retain(|_, scan_target| scan_target.block_height > fully_scanned_height);
    wallet
        .get_nullifiers_mut()?
        .ironwood
        .retain(|_, scan_target| scan_target.block_height > fully_scanned_height);
    wallet
        .get_sync_state_mut()?
        .remove_scanned_scan_targets(fully_scanned_height);
    remove_irrelevant_blocks(wallet)?;

    Ok(())
}

fn remove_irrelevant_blocks<W>(wallet: &mut W) -> Result<(), W::Error>
where
    W: SyncWallet + SyncBlocks + SyncTransactions,
{
    let sync_state = wallet.get_sync_state()?;
    let highest_scanned_height = sync_state
        .highest_scanned_height()
        .expect("should be non-empty");
    let scanned_range_bounds = sync_state
        .scan_ranges()
        .iter()
        .filter(|scan_range| {
            scan_range.priority() == ScanPriority::Scanned
                || scan_range.priority() == ScanPriority::ScannedWithoutMapping
                || scan_range.priority() == ScanPriority::RefetchingNullifiers
        })
        .flat_map(|scanned_range| {
            vec![
                scanned_range.block_range().start,
                scanned_range.block_range().end - 1,
            ]
        })
        .collect::<Vec<_>>();
    let wallet_transaction_heights = wallet
        .get_wallet_transactions()?
        .values()
        .filter_map(|tx| tx.status().get_confirmed_height())
        .collect::<Vec<_>>();

    wallet.get_wallet_blocks_mut()?.retain(|height, _| {
        *height >= highest_scanned_height.saturating_sub(MAX_REORG_ALLOWANCE)
            || scanned_range_bounds.contains(height)
            || wallet_transaction_heights.contains(height)
    });

    Ok(())
}

fn add_scanned_blocks<W>(
    wallet: &mut W,
    mut scanned_blocks: BTreeMap<BlockHeight, WalletBlock>,
    scan_range: &ScanRange,
) -> Result<(), W::Error>
where
    W: SyncWallet + SyncBlocks + SyncTransactions,
{
    let sync_state = wallet.get_sync_state()?;
    let highest_scanned_height = sync_state
        .highest_scanned_height()
        .expect("scan ranges must be non-empty");

    let wallet_transaction_heights = wallet
        .get_wallet_transactions()?
        .values()
        .filter_map(|tx| tx.status().get_confirmed_height())
        .collect::<Vec<_>>();

    scanned_blocks.retain(|height, _| {
        *height >= highest_scanned_height.saturating_sub(MAX_REORG_ALLOWANCE)
            || *height == scan_range.block_range().start
            || *height == scan_range.block_range().end - 1
            || wallet_transaction_heights.contains(height)
    });

    wallet.append_wallet_blocks(scanned_blocks)?;

    Ok(())
}

#[cfg(not(feature = "darkside_test"))]
async fn update_subtree_roots<W>(
    consensus_parameters: &impl consensus::Parameters,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    wallet: &mut W,
) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncShardTrees,
{
    let sapling_start_index = wallet
        .get_shard_trees()
        .map_err(SyncError::WalletError)?
        .sapling
        .store()
        .get_shard_roots()
        .expect("infallible")
        .len() as u32;
    let orchard_start_index = wallet
        .get_shard_trees()
        .map_err(SyncError::WalletError)?
        .orchard
        .store()
        .get_shard_roots()
        .expect("infallible")
        .len() as u32;
    let ironwood_start_index = wallet
        .get_shard_trees()
        .map_err(SyncError::WalletError)?
        .ironwood
        .store()
        .get_shard_roots()
        .expect("infallible")
        .len() as u32;
    let (sapling_subtree_roots, orchard_subtree_roots, ironwood_subtree_roots) = futures::join!(
        client::get_subtree_roots(
            fetch_request_sender.clone(),
            sapling_start_index,
            ShieldedPool::Sapling,
            0
        ),
        client::get_subtree_roots(
            fetch_request_sender.clone(),
            orchard_start_index,
            ShieldedPool::Orchard,
            0
        ),
        client::get_subtree_roots(
            fetch_request_sender,
            ironwood_start_index,
            ShieldedPool::Ironwood,
            0
        )
    );

    let sapling_subtree_roots = sapling_subtree_roots?;
    let orchard_subtree_roots = orchard_subtree_roots?;
    // Ironwood subtree roots are requested only where NU6.3 exists. A server
    // that rejects the unknown pool is tolerated: the shard ranges remain
    // empty and scan prioritisation falls back to the whole-pool range.
    let ironwood_subtree_roots = if consensus_parameters
        .activation_height(consensus::NetworkUpgrade::Nu6_3)
        .is_some()
    {
        match ironwood_subtree_roots {
            Ok(roots) => roots,
            Err(ServerError::RequestFailed(
                status @ (SourceError::Unsupported(_) | SourceError::Rejected(_)),
            )) => {
                tracing::warn!("server does not serve ironwood subtree roots: {status}");
                Vec::new()
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        Vec::new()
    };

    let sync_state = wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?;
    sync_state.add_shard_ranges(
        consensus_parameters,
        ShieldedPool::Sapling,
        subtree_completing_heights(&sapling_subtree_roots),
    );
    sync_state.add_shard_ranges(
        consensus_parameters,
        ShieldedPool::Orchard,
        subtree_completing_heights(&orchard_subtree_roots),
    );
    if !ironwood_subtree_roots.is_empty() {
        sync_state.add_shard_ranges(
            consensus_parameters,
            ShieldedPool::Ironwood,
            subtree_completing_heights(&ironwood_subtree_roots),
        );
    }

    let shard_trees = wallet
        .get_shard_trees_mut()
        .map_err(SyncError::WalletError)?;
    witness::add_subtree_roots(
        sapling_start_index as usize,
        sapling_subtree_roots,
        &mut shard_trees.sapling,
    )?;
    witness::add_subtree_roots(
        orchard_start_index as usize,
        orchard_subtree_roots,
        &mut shard_trees.orchard,
    )?;
    witness::add_subtree_roots(
        ironwood_start_index as usize,
        ironwood_subtree_roots,
        &mut shard_trees.ironwood,
    )?;

    Ok(())
}

#[cfg(not(feature = "darkside_test"))]
fn subtree_completing_heights(
    subtree_roots: &[SubtreeRoot],
) -> impl Iterator<Item = BlockHeight> + '_ {
    subtree_roots
        .iter()
        .map(|subtree_root| subtree_root.completing_block_height)
}

async fn add_initial_frontier<W>(
    consensus_parameters: &impl consensus::Parameters,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    wallet: &mut W,
) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncShardTrees,
{
    let birthday = wallet.get_birthday().map_err(SyncError::WalletError)?;
    if birthday
        == consensus_parameters
            .activation_height(consensus::NetworkUpgrade::Sapling)
            .expect("sapling activation height should always return Some")
    {
        return Ok(());
    }

    // if the shard store only contains the first checkpoint added on initialisation, add frontiers to complete the
    // shard trees.
    let shard_trees = wallet
        .get_shard_trees_mut()
        .map_err(SyncError::WalletError)?;
    if shard_trees
        .sapling
        .store()
        .checkpoint_count()
        .expect("infallible")
        == 1
    {
        let frontiers = client::get_frontiers(fetch_request_sender, birthday).await?;
        shard_trees
            .sapling
            .insert_frontier(
                frontiers.final_sapling_tree().clone(),
                Retention::Checkpoint {
                    id: birthday,
                    marking: Marking::None,
                },
            )
            .expect("infallible");
        shard_trees
            .orchard
            .insert_frontier(
                frontiers.final_orchard_tree().clone(),
                Retention::Checkpoint {
                    id: birthday,
                    marking: Marking::None,
                },
            )
            .expect("infallible");
        shard_trees
            .ironwood
            .insert_frontier(
                frontiers.final_ironwood_tree().clone(),
                Retention::Checkpoint {
                    id: birthday,
                    marking: Marking::None,
                },
            )
            .expect("infallible");
    }

    Ok(())
}

const RETRY_DELAY_START: Duration = Duration::from_secs(1);
const RETRY_DELAY_LIMIT: Duration = Duration::from_secs(60);

/// The longest wait before the retry that follows `failures` earlier failures.
fn retry_delay_limit(failures: u32) -> Duration {
    RETRY_DELAY_START
        .saturating_mul(2u32.saturating_pow(failures))
        .min(RETRY_DELAY_LIMIT)
}

// the wait is random between half of the limit and the limit, so the wallets of a server that failed do not all
// retry at the same moment
fn retry_delay(failures: u32) -> Duration {
    retry_delay_limit(failures).mul_f64(rand::random_range(0.5..=1.0))
}

/// How a mempool stream stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MempoolStreamTermination {
    /// The source closed the stream, which it does when a block is mined.
    Closed,
    /// The stream stopped with an error.
    Failed,
}

/// Sets up mempool stream.
///
/// If there is some raw transaction, send to be scanned.
/// If the mempool stream stops or the request failed, setup a new mempool stream. A stream that stops sends its
/// [`MempoolStreamTermination`], which is the signal to request the chain tip.
/// A failure waits [`retry_delay`] first. The wait doubles on each failure in sequence and starts again when a
/// stream opens.
/// Once `shutdown` is cancelled, the transactions the stream already delivered are still sent, then the monitor
/// returns without opening another stream.
async fn mempool_monitor(
    sources: Arc<SourceSet>,
    policy: Policy,
    mempool_transaction_sender: mpsc::Sender<RawTransaction>,
    termination_sender: mpsc::UnboundedSender<MempoolStreamTermination>,
    shutdown: CancellationToken,
) -> Result<(), MempoolError> {
    let mut failures = 0;
    'main: loop {
        if shutdown.is_cancelled() {
            break;
        }
        let response = client::get_mempool_transaction_stream(&sources, policy, &shutdown).await;

        match response {
            Ok(mut mempool_stream) => {
                failures = 0;
                loop {
                    tokio::select! {
                        biased;
                        mempool_stream_message = mempool_stream.try_next() => {
                            match mempool_stream_message {
                                Ok(Some(raw_transaction)) => {
                                    let _ignore_error = mempool_transaction_sender
                                        .send(raw_transaction)
                                        .await;
                                    continue;
                                }
                                Ok(None) => {
                                    let _ignore_error =
                                        termination_sender.send(MempoolStreamTermination::Closed);
                                }
                                Err(e) => {
                                    tracing::warn!("Mempool stream failed! Status: {e}.\nRetrying...");
                                    let _ignore_error =
                                        termination_sender.send(MempoolStreamTermination::Failed);
                                    tokio::select! {
                                        _ = tokio::time::sleep(retry_delay(failures)) => failures += 1,
                                        _ = shutdown.cancelled() => break 'main,
                                    }
                                }
                            }
                            continue 'main;
                        }

                        _ = shutdown.cancelled() => break 'main,
                    }
                }
            }
            Err(e @ MempoolError::ShutdownWithoutStream) => return Err(e),
            Err(MempoolError::ServerError(e)) => {
                tracing::warn!("Mempool stream request failed! Status: {e}.\nRetrying...");
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay(failures)) => failures += 1,
                    _ = shutdown.cancelled() => return Err(MempoolError::ShutdownWithoutStream),
                }
            }
        }
    }

    Ok(())
}

/// Transaction status will be set to `Failed` if it's still unconfirmed when the chain reaches it's expiry height.
fn expire_transactions<W>(wallet: &mut W) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncTransactions,
{
    let last_known_chain_height = wallet
        .get_sync_state()
        .map_err(SyncError::WalletError)?
        .last_known_chain_height()
        .expect("wallet height must exist after scan ranges have been updated");
    let wallet_transactions = wallet
        .get_wallet_transactions_mut()
        .map_err(SyncError::WalletError)?;

    let expired_txids = wallet_transactions
        .values()
        .filter(|transaction| {
            transaction.status().is_pending()
                && last_known_chain_height >= transaction.transaction().expiry_height()
        })
        .map(super::wallet::WalletTransaction::txid)
        .collect::<Vec<_>>();
    set_transactions_failed(wallet_transactions, expired_txids);

    Ok(())
}

fn max_nullifier_map_size(performance_level: PerformanceLevel) -> Option<usize> {
    match performance_level {
        PerformanceLevel::Low => Some(0),
        PerformanceLevel::Medium => Some(125_000),
        PerformanceLevel::High => Some(2_000_000),
        PerformanceLevel::Maximum => None,
    }
}

#[cfg(test)]
mod test {
    mod mempool_retry {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use chain_router::chain::BlockId;
        use chain_router::{
            BoxFuture, ChainSource, Integrity, Request, Response, SourceError, SourceInfo,
            SourceSet, TransportInfo,
        };
        use futures::StreamExt as _;
        use tokio::sync::mpsc;
        use tokio::time::Instant;
        use tokio_util::sync::CancellationToken;
        use zcash_protocol::consensus::BlockHeight;

        use crate::client::Policy;
        use crate::sync::{RETRY_DELAY_LIMIT, mempool_monitor, retry_delay, retry_delay_limit};

        enum Reply {
            Unavailable,
            BrokenStream,
            OpenStream,
        }

        struct Scripted {
            info: SourceInfo,
            replies: Mutex<VecDeque<Reply>>,
            request_times: Mutex<Vec<Instant>>,
        }

        impl ChainSource for Scripted {
            fn info(&self) -> &SourceInfo {
                &self.info
            }

            fn execute(&self, request: Request) -> BoxFuture<'_, Result<Response, SourceError>> {
                Box::pin(async move {
                    if request != Request::Mempool {
                        return Ok(Response::Tip(BlockId {
                            height: BlockHeight::from_u32(1),
                            hash: None,
                        }));
                    }
                    self.request_times.lock().unwrap().push(Instant::now());
                    match self.replies.lock().unwrap().pop_front() {
                        Some(Reply::Unavailable) => Err(SourceError::Unavailable("down".into())),
                        Some(Reply::BrokenStream) => {
                            let cut = Err(SourceError::Interrupted("cut".into()));
                            Ok(Response::Transactions(futures::stream::iter([cut]).boxed()))
                        }
                        Some(Reply::OpenStream) | None => {
                            Ok(Response::Transactions(futures::stream::pending().boxed()))
                        }
                    }
                })
            }
        }

        /// The times between the mempool requests of a monitor that gets `replies`.
        async fn waits(replies: impl IntoIterator<Item = Reply>) -> Vec<Duration> {
            let source = Arc::new(Scripted {
                info: SourceInfo::new("scripted", Integrity::Assumed, TransportInfo::direct()),
                replies: Mutex::new(replies.into_iter().collect()),
                request_times: Mutex::new(Vec::new()),
            });
            let sources = SourceSet::new(
                vec![source.clone()],
                Arc::new(chain_router::Failover::default()),
            );
            let (transaction_sender, _transaction_receiver) = mpsc::channel(1);
            let shutdown = CancellationToken::new();
            let (termination_sender, _termination_receiver) = mpsc::unbounded_channel();
            let monitor = tokio::spawn(mempool_monitor(
                Arc::new(sources),
                Policy::Auto,
                transaction_sender,
                termination_sender,
                shutdown.clone(),
            ));

            tokio::time::sleep(Duration::from_secs(3600)).await;
            shutdown.cancel();
            monitor.await.unwrap().unwrap();

            let times = source.request_times.lock().unwrap();
            times.windows(2).map(|pair| pair[1] - pair[0]).collect()
        }

        fn assert_wait(wait: Duration, failures: u32) {
            let limit = retry_delay_limit(failures);
            assert!(
                limit / 2 <= wait && wait <= limit,
                "wait of {wait:?} after {failures} failures, limit {limit:?}"
            );
        }

        #[test]
        fn limit_doubles_until_the_maximum() {
            let seconds = |failures| retry_delay_limit(failures).as_secs();

            assert_eq!([0, 1, 2, 5].map(seconds), [1, 2, 4, 32]);
            assert_eq!(retry_delay_limit(6), RETRY_DELAY_LIMIT);
            assert_eq!(retry_delay_limit(u32::MAX), RETRY_DELAY_LIMIT);
        }

        #[test]
        fn delay_is_between_half_of_the_limit_and_the_limit() {
            for failures in [0, 3, 10] {
                for _ in 0..1000 {
                    assert_wait(retry_delay(failures), failures);
                }
            }
        }

        #[tokio::test(start_paused = true)]
        async fn wait_doubles_while_the_source_is_unavailable() {
            let waits = waits((0..8).map(|_| Reply::Unavailable)).await;

            assert_eq!(waits.len(), 8);
            for (failures, wait) in (0..).zip(waits) {
                assert_wait(wait, failures);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn wait_starts_again_after_a_stream_opens() {
            let waits = waits([
                Reply::Unavailable,
                Reply::Unavailable,
                Reply::BrokenStream,
                Reply::Unavailable,
                Reply::OpenStream,
            ])
            .await;

            assert_eq!(waits.len(), 4);
            for (failures, wait) in [0, 1, 0, 1].into_iter().zip(waits) {
                assert_wait(wait, failures);
            }
        }
    }

    mod mempool_stream_terminations {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use chain_router::chain::RawTransaction;
        use chain_router::{
            BoxFuture, ChainSource, Integrity, Request, Response, ResponseStream, SourceError,
            SourceInfo, SourceSet, TransportInfo,
        };
        use futures::StreamExt as _;
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        use crate::client::Policy;
        use crate::sync::{MempoolStreamTermination, mempool_monitor};

        struct Scripted {
            info: SourceInfo,
            streams: Mutex<VecDeque<Vec<Result<RawTransaction, SourceError>>>>,
        }

        impl ChainSource for Scripted {
            fn info(&self) -> &SourceInfo {
                &self.info
            }

            fn execute(&self, _request: Request) -> BoxFuture<'_, Result<Response, SourceError>> {
                Box::pin(async move {
                    let stream: ResponseStream<RawTransaction> =
                        match self.streams.lock().unwrap().pop_front() {
                            Some(messages) => futures::stream::iter(messages).boxed(),
                            None => futures::stream::pending().boxed(),
                        };
                    Ok(Response::Transactions(stream))
                })
            }
        }

        fn transaction(tag: u8) -> RawTransaction {
            RawTransaction {
                data: vec![tag],
                mined_height: None,
            }
        }

        #[tokio::test]
        async fn stream_that_stops_sends_its_transactions_and_its_termination() {
            let source = Scripted {
                info: SourceInfo::new("scripted", Integrity::Assumed, TransportInfo::direct()),
                streams: Mutex::new(VecDeque::from([
                    vec![Ok(transaction(1)), Ok(transaction(2))],
                    vec![
                        Ok(transaction(3)),
                        Err(SourceError::Interrupted("cut".into())),
                    ],
                ])),
            };
            let sources = SourceSet::new(
                vec![Arc::new(source)],
                Arc::new(chain_router::Failover::default()),
            );
            let (transaction_sender, mut transaction_receiver) = mpsc::channel(8);
            let (termination_sender, mut termination_receiver) = mpsc::unbounded_channel();
            let shutdown = CancellationToken::new();
            let monitor = tokio::spawn(mempool_monitor(
                Arc::new(sources),
                Policy::Auto,
                transaction_sender,
                termination_sender,
                shutdown.clone(),
            ));

            let mut terminations = Vec::new();
            for _ in 0..2 {
                let termination =
                    tokio::time::timeout(Duration::from_secs(5), termination_receiver.recv())
                        .await
                        .expect("each stream that stops sends its termination");
                terminations.extend(termination);
            }
            assert_eq!(
                terminations,
                [
                    MempoolStreamTermination::Closed,
                    MempoolStreamTermination::Failed
                ]
            );
            shutdown.cancel();
            monitor.await.unwrap().unwrap();

            let mut transactions = Vec::new();
            while let Some(transaction) = transaction_receiver.recv().await {
                transactions.push(transaction.data[0]);
            }
            assert_eq!(transactions, [1, 2, 3]);
            assert_eq!(termination_receiver.recv().await, None);
        }
    }

    mod process_scan_results_events {
        use std::collections::{BTreeMap, HashMap};
        use std::time::Duration;

        use ekdromos_common::status::ConfirmationStatus;
        use incrementalmerkletree::Position;
        use shardtree::store::ShardStore;
        use tokio::sync::mpsc;
        use zcash_primitives::block::BlockHash;
        use zcash_primitives::transaction::{TransactionData, TxId, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::local_consensus::LocalNetwork;

        use crate::bench_support::{synthetic_orchard_leaves, synthetic_sapling_leaves};
        use crate::config::PerformanceLevel;
        use crate::engine::{WalletBlockOps as _, WalletTransactionOps as _};
        use crate::events::SyncEvent;
        use crate::mocks::MockWalletBuilder;
        use crate::scan::ScanResults;
        use crate::sync::{MAX_REORG_ALLOWANCE, ScanPriority, ScanRange, process_scan_results};
        use crate::wallet::traits::SyncShardTrees;
        use crate::wallet::{NullifierMap, SyncState, TreeBounds, WalletBlock, WalletTransaction};
        use crate::witness::build_located_trees;

        const LOCAL_NETWORK: LocalNetwork = LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(3)),
            blossom: Some(BlockHeight::from_u32(3)),
            heartwood: Some(BlockHeight::from_u32(3)),
            canopy: Some(BlockHeight::from_u32(3)),
            nu5: Some(BlockHeight::from_u32(3)),
            nu6: Some(BlockHeight::from_u32(3)),
            nu6_1: Some(BlockHeight::from_u32(3)),
            nu6_2: Some(BlockHeight::from_u32(3)),
            nu6_3: Some(BlockHeight::from_u32(3)),
            nu7: None,
            nu8: None,
        };

        fn wallet_block(
            height: u32,
            sapling_outputs: u32,
            orchard_outputs: u32,
        ) -> (BlockHeight, WalletBlock) {
            let block_height = BlockHeight::from_u32(height);
            (
                block_height,
                WalletBlock::from_parts(
                    block_height,
                    BlockHash([0; 32]),
                    BlockHash([0; 32]),
                    0,
                    Vec::new(),
                    TreeBounds {
                        sapling_initial_tree_size: 0,
                        sapling_final_tree_size: sapling_outputs,
                        orchard_initial_tree_size: 0,
                        orchard_final_tree_size: orchard_outputs,
                        ironwood_initial_tree_size: 0,
                        ironwood_final_tree_size: 0,
                    },
                ),
            )
        }

        fn empty_wallet_transaction(txid: TxId, status: ConfirmationStatus) -> WalletTransaction {
            let transaction = TransactionData::from_parts(
                TxVersion::V5,
                BranchId::Nu5,
                0,
                BlockHeight::from_u32(0),
                None,
                None,
                None,
                None,
            )
            .freeze()
            .expect("empty v5 transaction should always be valid");

            WalletTransaction::from_parts(
                txid,
                status,
                transaction,
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        }

        fn checkpoint_wallet_block(height: u32) -> (BlockHeight, WalletBlock) {
            let block_height = BlockHeight::from_u32(height);
            let initial_tree_size = height - 1;
            (
                block_height,
                WalletBlock::from_parts(
                    block_height,
                    BlockHash([height as u8; 32]),
                    BlockHash([initial_tree_size as u8; 32]),
                    0,
                    Vec::new(),
                    TreeBounds {
                        sapling_initial_tree_size: initial_tree_size,
                        sapling_final_tree_size: height,
                        orchard_initial_tree_size: initial_tree_size,
                        orchard_final_tree_size: height,
                        ironwood_initial_tree_size: initial_tree_size,
                        ironwood_final_tree_size: height,
                    },
                ),
            )
        }

        #[tokio::test]
        async fn checkpoint_window_covers_the_reorg_allowance() {
            let range_end = MAX_REORG_ALLOWANCE + 2;
            let scan_range = ScanRange::from_parts(
                BlockHeight::from_u32(1)..BlockHeight::from_u32(range_end),
                ScanPriority::Scanning,
            );
            let sync_state = SyncState::new_for_test(vec![scan_range.clone()]);
            let mut wallet = MockWalletBuilder::new()
                .sync_state(sync_state)
                .create_mock_wallet();

            let scanned_blocks = (1..range_end).map(checkpoint_wallet_block).collect();
            let sapling_located_trees = build_located_trees(
                Position::from(0),
                synthetic_sapling_leaves(range_end - 1, range_end - 1, &[]),
                4096,
            );
            let orchard_located_trees = build_located_trees(
                Position::from(0),
                synthetic_orchard_leaves(range_end - 1, range_end - 1, &[]),
                4096,
            );
            let ironwood_located_trees = build_located_trees(
                Position::from(0),
                synthetic_orchard_leaves(range_end - 1, range_end - 1, &[]),
                4096,
            );
            let scan_results = ScanResults {
                nullifiers: NullifierMap::new(),
                outpoints: BTreeMap::new(),
                scanned_blocks,
                wallet_transactions: HashMap::new(),
                sapling_located_trees,
                orchard_located_trees,
                ironwood_located_trees,
                chain_height: BlockHeight::from_u32(range_end - 1),
                fetch_duration: Duration::ZERO,
                decryption_duration: Duration::ZERO,
                tree_duration: Duration::ZERO,
            };

            let (fetch_request_sender, _fetch_request_receiver) = mpsc::unbounded_channel();
            let mut nullifier_map_limit_exceeded = false;
            process_scan_results(
                &LOCAL_NETWORK,
                &mut wallet,
                fetch_request_sender,
                &HashMap::new(),
                scan_range,
                Ok(scan_results),
                BlockHeight::from_u32(1),
                PerformanceLevel::High,
                &mut nullifier_map_limit_exceeded,
            )
            .await
            .unwrap();

            let shard_trees = wallet.get_shard_trees_mut().unwrap();
            for height in range_end - MAX_REORG_ALLOWANCE..range_end {
                let height = BlockHeight::from_u32(height);
                assert!(
                    shard_trees
                        .sapling
                        .store()
                        .get_checkpoint(&height)
                        .unwrap()
                        .is_some(),
                    "missing sapling checkpoint at {height}"
                );
                assert!(
                    shard_trees
                        .orchard
                        .store()
                        .get_checkpoint(&height)
                        .unwrap()
                        .is_some(),
                    "missing orchard checkpoint at {height}"
                );
            }
        }

        #[tokio::test]
        async fn range_scanned_and_tx_discovered_on_success() {
            let scan_range = ScanRange::from_parts(
                BlockHeight::from_u32(1)..BlockHeight::from_u32(10),
                ScanPriority::Historic,
            );
            // the processed range is mid-scan in the wallet's state, with a higher range already scanned
            let sync_state = SyncState::new_for_test(vec![
                ScanRange::from_parts(
                    BlockHeight::from_u32(1)..BlockHeight::from_u32(10),
                    ScanPriority::Scanning,
                ),
                ScanRange::from_parts(
                    BlockHeight::from_u32(10)..BlockHeight::from_u32(1001),
                    ScanPriority::Scanned,
                ),
            ]);
            let mut wallet = MockWalletBuilder::new()
                .sync_state(sync_state)
                .create_mock_wallet();

            let txid = TxId::from_bytes([1; 32]);
            let status = ConfirmationStatus::Confirmed(BlockHeight::from_u32(5));
            let scan_results = ScanResults {
                nullifiers: NullifierMap::new(),
                outpoints: BTreeMap::new(),
                scanned_blocks: (1..10).map(|height| wallet_block(height, 2, 1)).collect(),
                wallet_transactions: HashMap::from([(
                    txid,
                    empty_wallet_transaction(txid, status),
                )]),
                sapling_located_trees: Vec::new(),
                orchard_located_trees: Vec::new(),
                ironwood_located_trees: Vec::new(),
                // the rolling window hangs from the chain height and covers the range, so every checkpoint
                // copies the one below it and no tree state is fetched
                chain_height: BlockHeight::from_u32(1000),
                fetch_duration: Duration::ZERO,
                decryption_duration: Duration::ZERO,
                tree_duration: Duration::ZERO,
            };

            let (fetch_request_sender, _fetch_request_receiver) = mpsc::unbounded_channel();
            let mut nullifier_map_limit_exceeded = false;
            let events = process_scan_results(
                &LOCAL_NETWORK,
                &mut wallet,
                fetch_request_sender,
                &HashMap::new(),
                scan_range.clone(),
                Ok(scan_results),
                BlockHeight::from_u32(1000),
                PerformanceLevel::High,
                &mut nullifier_map_limit_exceeded,
            )
            .await
            .unwrap();

            assert_eq!(events.len(), 2);
            match &events[0] {
                SyncEvent::RangeScanned {
                    range,
                    priority,
                    sapling_outputs,
                    orchard_outputs,
                    ironwood_outputs,
                    timing,
                } => {
                    assert_eq!(range, scan_range.block_range());
                    assert_eq!(*priority, ScanPriority::Historic);
                    // 9 blocks of 2 sapling and 1 orchard outputs each
                    assert_eq!(*sapling_outputs, 18);
                    assert_eq!(*orchard_outputs, 9);
                    assert_eq!(*ironwood_outputs, 0);
                    // the mock bypasses the scan phases, but the commit phase is measured here.
                    // every checkpoint copies the one below it, so no `get_frontiers` fetch occurs and
                    // the frontier time is deterministically zero
                    assert_eq!(timing.fetch, Duration::ZERO);
                    assert_eq!(timing.decryption, Duration::ZERO);
                    assert_eq!(timing.tree, Duration::ZERO);
                    assert_eq!(timing.commit.frontiers, Duration::ZERO);
                }
                event => panic!("expected RangeScanned, found {event:?}"),
            }
            match &events[1] {
                SyncEvent::TxDiscovered {
                    txid: event_txid,
                    status: event_status,
                } => {
                    assert_eq!(*event_txid, txid);
                    assert_eq!(*event_status, status);
                }
                event => panic!("expected TxDiscovered, found {event:?}"),
            }
        }

        mod reported_tip {
            use std::sync::Arc;

            use chain_router::chain::{BlockId, CompactBlock};
            use chain_router::{
                BoxFuture, ChainSource, Integrity, Request, Response, SourceError, SourceInfo,
                SourceSet, TransportInfo,
            };

            use crate::client::Policy;
            use crate::error::{ServerError, SyncError};
            use crate::mocks::MockWallet;
            use crate::sync::{
                TipAcceptance, accept_source_tip, create_fetcher, revert_to_reported_chain,
            };
            use crate::wallet::traits::{SyncBlocks as _, SyncWallet as _};

            use super::*;

            const TIP: u32 = 40;

            fn range(start: u32, end: u32, priority: ScanPriority) -> ScanRange {
                ScanRange::from_parts(
                    BlockHeight::from_u32(start)..BlockHeight::from_u32(end),
                    priority,
                )
            }

            /// The block that the wallet of [`scanned_wallet`] holds at `height`.
            fn wallet_chain_block(height: u32) -> BlockId {
                BlockId {
                    height: BlockHeight::from_u32(height),
                    hash: Some(BlockHash([height as u8; 32])),
                }
            }

            fn other_chain_block(height: u32) -> BlockId {
                BlockId {
                    height: BlockHeight::from_u32(height),
                    hash: Some(BlockHash([0xff; 32])),
                }
            }

            /// A wallet that scanned blocks 1 to [`TIP`], with the tree data and checkpoints of a real scan.
            async fn scanned_wallet() -> MockWallet {
                let range_end = TIP + 1;
                let scan_range = range(1, range_end, ScanPriority::Scanning);
                let mut wallet = MockWalletBuilder::new()
                    .sync_state(SyncState::new_for_test(vec![scan_range.clone()]))
                    .create_mock_wallet();
                let leaves = || synthetic_orchard_leaves(TIP, TIP, &[]);
                let scan_results = ScanResults {
                    nullifiers: NullifierMap::new(),
                    outpoints: BTreeMap::new(),
                    scanned_blocks: (1..range_end).map(checkpoint_wallet_block).collect(),
                    wallet_transactions: HashMap::new(),
                    sapling_located_trees: build_located_trees(
                        Position::from(0),
                        synthetic_sapling_leaves(TIP, TIP, &[]),
                        4096,
                    ),
                    orchard_located_trees: build_located_trees(Position::from(0), leaves(), 4096),
                    ironwood_located_trees: build_located_trees(Position::from(0), leaves(), 4096),
                    chain_height: BlockHeight::from_u32(TIP),
                    fetch_duration: Duration::ZERO,
                    decryption_duration: Duration::ZERO,
                    tree_duration: Duration::ZERO,
                };
                let (fetch_request_sender, _fetch_request_receiver) = mpsc::unbounded_channel();
                process_scan_results(
                    &LOCAL_NETWORK,
                    &mut wallet,
                    fetch_request_sender,
                    &HashMap::new(),
                    scan_range,
                    Ok(scan_results),
                    BlockHeight::from_u32(1),
                    PerformanceLevel::High,
                    &mut false,
                )
                .await
                .unwrap();

                wallet
            }

            fn revert(wallet: &mut MockWallet, reported: BlockId) -> Option<u32> {
                revert_to_reported_chain(wallet, reported, BlockHeight::from_u32(TIP))
                    .unwrap()
                    .map(u32::from)
            }

            fn highest_block(wallet: &mut MockWallet) -> u32 {
                let (height, _) = wallet
                    .get_wallet_blocks_mut()
                    .unwrap()
                    .last_key_value()
                    .unwrap();
                u32::from(*height)
            }

            fn highest_orchard_checkpoint(wallet: &mut MockWallet) -> Option<u32> {
                wallet
                    .get_shard_trees_mut()
                    .unwrap()
                    .orchard
                    .store()
                    .max_checkpoint_id()
                    .unwrap()
                    .map(u32::from)
            }

            #[tokio::test]
            async fn block_of_the_wallet_chain_changes_nothing() {
                let mut wallet = scanned_wallet().await;

                for height in [TIP, TIP - 5] {
                    assert_eq!(revert(&mut wallet, wallet_chain_block(height)), None);
                }
                assert_eq!(
                    wallet.get_sync_state().unwrap().scan_ranges(),
                    [range(1, TIP + 1, ScanPriority::Scanned)]
                );
                assert_eq!(highest_block(&mut wallet), TIP);
            }

            #[tokio::test]
            async fn block_that_the_wallet_does_not_hold_or_without_a_hash_changes_nothing() {
                let mut wallet = scanned_wallet().await;
                let without_hash = BlockId {
                    hash: None,
                    ..other_chain_block(TIP)
                };

                assert_eq!(revert(&mut wallet, other_chain_block(TIP + 5)), None);
                assert_eq!(revert(&mut wallet, without_hash), None);
                assert_eq!(highest_block(&mut wallet), TIP);
            }

            #[tokio::test]
            async fn different_block_at_the_tip_removes_the_top_blocks_for_verification() {
                let mut wallet = scanned_wallet().await;

                assert_eq!(revert(&mut wallet, other_chain_block(TIP)), Some(30));

                assert_eq!(
                    wallet.get_sync_state().unwrap().scan_ranges(),
                    [
                        range(1, 31, ScanPriority::Scanned),
                        range(31, 41, ScanPriority::Verify)
                    ]
                );
                assert_eq!(highest_block(&mut wallet), 30);
                assert_eq!(highest_orchard_checkpoint(&mut wallet), Some(30));
            }

            #[tokio::test]
            async fn different_block_below_the_tip_also_removes_the_ranges_above_it() {
                let mut wallet = scanned_wallet().await;

                assert_eq!(revert(&mut wallet, other_chain_block(35)), Some(25));

                assert_eq!(
                    wallet.get_sync_state().unwrap().scan_ranges(),
                    [
                        range(1, 26, ScanPriority::Scanned),
                        range(26, 36, ScanPriority::Verify)
                    ]
                );
                assert_eq!(highest_block(&mut wallet), 25);
                assert_eq!(highest_orchard_checkpoint(&mut wallet), Some(25));
            }

            #[tokio::test]
            async fn ranges_in_work_are_reset() {
                let mut wallet = scanned_wallet().await;
                *wallet.get_sync_state_mut().unwrap() = SyncState::new_for_test(vec![
                    range(1, 11, ScanPriority::Scanned),
                    range(11, 21, ScanPriority::RefetchingNullifiers),
                    range(21, 31, ScanPriority::Scanning),
                    range(31, 41, ScanPriority::Scanned),
                    range(41, 51, ScanPriority::Scanning),
                ]);

                assert_eq!(revert(&mut wallet, other_chain_block(TIP)), Some(30));

                assert_eq!(
                    wallet.get_sync_state().unwrap().scan_ranges(),
                    [
                        range(1, 11, ScanPriority::Scanned),
                        range(11, 21, ScanPriority::ScannedWithoutMapping),
                        range(21, 31, ScanPriority::FoundNote),
                        range(31, 41, ScanPriority::Verify),
                    ]
                );
            }

            async fn accept(wallet: &mut MockWallet, chain_tip: BlockId) -> TipAcceptance {
                let (fetch_request_sender, _fetch_request_receiver) = mpsc::unbounded_channel();
                accept_source_tip(wallet, fetch_request_sender, chain_tip)
                    .await
                    .unwrap()
            }

            #[tokio::test]
            async fn source_behind_on_the_wallet_chain_removes_no_data() {
                let mut wallet = scanned_wallet().await;

                assert_eq!(
                    accept(&mut wallet, wallet_chain_block(TIP - 5)).await,
                    TipAcceptance::Behind {
                        wallet_height: BlockHeight::from_u32(TIP)
                    }
                );

                assert_eq!(
                    wallet.get_sync_state().unwrap().scan_ranges(),
                    [range(1, TIP + 1, ScanPriority::Scanned)]
                );
                assert_eq!(highest_block(&mut wallet), TIP);
                assert_eq!(highest_orchard_checkpoint(&mut wallet), Some(TIP));
            }

            #[tokio::test]
            async fn source_below_the_wallet_height_on_a_different_chain_is_reverted() {
                let mut wallet = scanned_wallet().await;

                assert_eq!(
                    accept(&mut wallet, other_chain_block(35)).await,
                    TipAcceptance::Reverted(BlockHeight::from_u32(25))
                );
                assert_eq!(highest_block(&mut wallet), 25);
            }

            struct BlockSource {
                info: SourceInfo,
                hash: BlockHash,
            }

            impl ChainSource for BlockSource {
                fn info(&self) -> &SourceInfo {
                    &self.info
                }

                fn execute(
                    &self,
                    request: Request,
                ) -> BoxFuture<'_, Result<Response, SourceError>> {
                    Box::pin(async move {
                        let Request::Block(height) = request else {
                            return Err(SourceError::Unsupported(format!("{request:?}")));
                        };
                        Ok(Response::Block(CompactBlock {
                            height,
                            hash: self.hash,
                            prev_hash: BlockHash([0; 32]),
                            time: 0,
                            transactions: Vec::new(),
                            tree_sizes: None,
                        }))
                    })
                }
            }

            /// The acceptance of a tip of height 35 with no hash, from a source whose block 35 has `hash`.
            async fn accept_tip_without_hash(
                wallet: &mut MockWallet,
                hash: BlockHash,
            ) -> TipAcceptance {
                let source = BlockSource {
                    info: SourceInfo::new("blocks", Integrity::Assumed, TransportInfo::direct()),
                    hash,
                };
                let (fetch_request_sender, _fetcher) =
                    create_fetcher(&Arc::new(SourceSet::single(source)), Policy::Auto);
                let chain_tip = BlockId {
                    height: BlockHeight::from_u32(35),
                    hash: None,
                };

                accept_source_tip(wallet, fetch_request_sender, chain_tip)
                    .await
                    .unwrap()
            }

            #[tokio::test]
            async fn tip_without_a_hash_is_compared_through_the_block_of_the_source() {
                let mut wallet = scanned_wallet().await;
                let wallet_chain_hash = wallet_chain_block(35).hash.unwrap();
                let other_chain_hash = other_chain_block(35).hash.unwrap();

                assert_eq!(
                    accept_tip_without_hash(&mut wallet, wallet_chain_hash).await,
                    TipAcceptance::Behind {
                        wallet_height: BlockHeight::from_u32(TIP)
                    }
                );
                assert_eq!(
                    accept_tip_without_hash(&mut wallet, other_chain_hash).await,
                    TipAcceptance::Reverted(BlockHeight::from_u32(25))
                );
            }

            #[tokio::test]
            async fn source_below_the_reorg_allowance_is_a_chain_error() {
                let mut wallet = scanned_wallet().await;
                let wallet_height = TIP + MAX_REORG_ALLOWANCE;
                *wallet.get_sync_state_mut().unwrap() = SyncState::new_for_test(vec![range(
                    1,
                    wallet_height + 1,
                    ScanPriority::Scanned,
                )]);
                let (fetch_request_sender, _fetch_request_receiver) = mpsc::unbounded_channel();

                let acceptance =
                    accept_source_tip(&mut wallet, fetch_request_sender, wallet_chain_block(TIP))
                        .await;

                assert!(matches!(
                    acceptance,
                    Err(SyncError::ChainError(wallet, allowance, source))
                        if (wallet, allowance, source) == (wallet_height, MAX_REORG_ALLOWANCE, TIP)
                ));
                assert_eq!(highest_block(&mut wallet), TIP);
            }

            #[tokio::test]
            async fn different_block_below_the_reorg_allowance_clears_the_wallet() {
                let mut wallet = scanned_wallet().await;
                let previous_chain_height = BlockHeight::from_u32(TIP + MAX_REORG_ALLOWANCE);

                let reverted = revert_to_reported_chain(
                    &mut wallet,
                    other_chain_block(TIP),
                    previous_chain_height,
                );

                assert!(matches!(
                    reverted,
                    Err(SyncError::ServerError(ServerError::ChainVerificationError))
                ));
                assert!(wallet.get_wallet_blocks_mut().unwrap().is_empty());
                assert!(wallet.get_sync_state().unwrap().scan_ranges().is_empty());
            }
        }
    }

    mod checked_height_validation {
        use zcash_protocol::consensus::BlockHeight;
        use zcash_protocol::local_consensus::LocalNetwork;
        const LOCAL_NETWORK: LocalNetwork = LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(3)),
            blossom: Some(BlockHeight::from_u32(3)),
            heartwood: Some(BlockHeight::from_u32(3)),
            canopy: Some(BlockHeight::from_u32(3)),
            nu5: Some(BlockHeight::from_u32(3)),
            nu6: Some(BlockHeight::from_u32(3)),
            nu6_1: Some(BlockHeight::from_u32(3)),
            nu6_2: Some(BlockHeight::from_u32(3)),
            nu6_3: Some(BlockHeight::from_u32(3)),
            nu7: None,
            nu8: None,
        };
        use crate::{error::SyncError, mocks::MockWalletError, sync::checked_wallet_height};
        // It's possible an error from an implementor's get_sync_state could bubble up to checked_wallet_height
        // this test shows that such an error is raies wrapped in a WalletError and return as the Err variant
        #[tokio::test]
        async fn get_sync_state_error() {
            let builder = crate::mocks::MockWalletBuilder::new();
            let test_error = "get_sync_state_error";
            let mut test_wallet = builder
                .get_sync_state_patch(Box::new(|_| {
                    Err(MockWalletError::AnErrorVariant(test_error.to_string()))
                }))
                .create_mock_wallet();
            let res =
                checked_wallet_height(&mut test_wallet, BlockHeight::from_u32(1), &LOCAL_NETWORK);
            assert!(matches!(
                res,
                Err(SyncError::WalletError(
                    crate::mocks::MockWalletError::AnErrorVariant(ref s)
                )) if s == test_error
            ));
        }

        mod no_last_known_chain_height {
            use super::*;
            #[tokio::test]
            async fn get_bday_error() {
                let test_error = "get_bday_error";
                let builder = crate::mocks::MockWalletBuilder::new();
                let mut test_wallet = builder
                    .get_birthday_patch(Box::new(|_| {
                        Err(crate::mocks::MockWalletError::AnErrorVariant(
                            test_error.to_string(),
                        ))
                    }))
                    .create_mock_wallet();
                let res = checked_wallet_height(
                    &mut test_wallet,
                    BlockHeight::from_u32(1),
                    &LOCAL_NETWORK,
                );
                assert!(matches!(
                    res,
                    Err(SyncError::WalletError(
                        crate::mocks::MockWalletError::AnErrorVariant(ref s)
                    )) if s == test_error
                ));
            }
            mod sapling_height {
                use super::*;
                #[tokio::test]
                async fn raw_bday_above() {
                    let builder = crate::mocks::MockWalletBuilder::new();
                    let mut test_wallet = builder
                        .birthday(BlockHeight::from_u32(4))
                        .create_mock_wallet();
                    let res = checked_wallet_height(
                        &mut test_wallet,
                        BlockHeight::from_u32(5),
                        &LOCAL_NETWORK,
                    );
                    assert_eq!(res.unwrap(), BlockHeight::from_u32(4 - 1));
                }
                #[tokio::test]
                async fn raw_bday_equal() {
                    let builder = crate::mocks::MockWalletBuilder::new();
                    let mut test_wallet = builder
                        .birthday(BlockHeight::from_u32(3))
                        .create_mock_wallet();
                    let res = checked_wallet_height(
                        &mut test_wallet,
                        BlockHeight::from_u32(5),
                        &LOCAL_NETWORK,
                    );
                    assert_eq!(res.unwrap(), BlockHeight::from_u32(3 - 1));
                }
                #[tokio::test]
                async fn raw_bday_below() {
                    let builder = crate::mocks::MockWalletBuilder::new();
                    let mut test_wallet = builder
                        .birthday(BlockHeight::from_u32(1))
                        .create_mock_wallet();
                    let res = checked_wallet_height(
                        &mut test_wallet,
                        BlockHeight::from_u32(5),
                        &LOCAL_NETWORK,
                    );
                    assert!(matches!(res, Err(SyncError::BirthdayBelowSapling(1, 3))));
                }
            }
        }
    }
}
