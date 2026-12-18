//! Scan of the blocks that other wallets have and some do not, see [`super::wallets`].
//!
//! A note can only be found with its key, so these blocks must be read again. One scan reads them in
//! height order for all wallets that are behind, so that a spend follows its note and each block is
//! requested once. It adds the results to the transactions and the trees of the other wallets.
//!
//! It runs after the normal scan, up to the last block of it. A wallet that reaches this block is
//! active from then on.

use std::{
    cmp,
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
};

use chain_router::{SourceError, SourceId, chain::CompactBlock};
use incrementalmerkletree::Retention;
use tokio::sync::{RwLock, mpsc, watch};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{self, BlockHeight, NetworkUpgrade};

use super::{
    ScanPriority, ScanRange, check_bundles, discover_unified_addresses, spend, transparent, wallets,
};
use crate::{
    client::{self, FetchRequest},
    config::SyncConfig,
    engine::{SyncStateOps as _, WalletTransactionOps as _},
    error::{ScanError, ServerError, SyncError, SyncNeed},
    events::{SyncEmitter, SyncEvent},
    keys::{WalletAccountId, WalletId},
    scan::{
        DecryptedNoteData, ScanResults, scan,
        task::{self, ScanTask},
        transactions::scan_transactions,
    },
    wallet::{
        KeyIdInterface, ScanTarget, SyncMode, WalletBlock, WalletTransaction,
        traits::{
            SyncBlocks, SyncNullifiers, SyncOutPoints, SyncShardTrees, SyncTransactions, SyncWallet,
        },
        wallet_block_from_compact_block,
    },
};

/// The maximum number of blocks in one batch. The progress is stored after each one.
const MAX_BATCH_BLOCKS: u32 = 1_000;

/// How [`BehindScan::run`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// No wallet is behind, except paused ones.
    Complete,
    /// The sync was stopped.
    Stopped,
    /// There are new blocks. The normal scan must read them first.
    TipMoved,
    /// The source has other blocks than the wallet. The normal scan must remove the replaced ones.
    ChainChanged,
}

pub(super) struct BehindScan<'a, P, W> {
    pub(super) consensus_parameters: &'a P,
    pub(super) wallet: &'a RwLock<W>,
    pub(super) fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    pub(super) config: &'a SyncConfig,
    pub(super) events: &'a SyncEmitter,
}

type Ufvks = HashMap<WalletAccountId, UnifiedFullViewingKey>;

/// The next batch to scan.
struct Plan {
    /// The wallets that are scanned from `range.start`.
    wallet_ids: BTreeSet<WalletId>,
    ufvks: Ufvks,
    /// It ends where another wallet starts, or after `last_block`.
    range: Range<BlockHeight>,
    /// The last block of the normal scan.
    last_block: BlockHeight,
}

/// The blocks of one scan task.
struct Batch {
    blocks: Vec<CompactBlock>,
    unverified_source: Option<SourceId>,
}

impl Batch {
    fn range(&self) -> Range<BlockHeight> {
        self.blocks[0].height..self.blocks[self.blocks.len() - 1].height + 1
    }

    /// Whether the batch is the start of `range`.
    fn starts(&self, range: &Range<BlockHeight>) -> bool {
        self.range().start == range.start && self.range().end <= range.end
    }
}

impl<P, W> BehindScan<'_, P, W>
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
    /// Scans for the wallets that are behind. The wallet data is not locked during a download.
    ///
    /// The wallets are selected again before each batch, so an import or a pause applies at once.
    pub(super) async fn run(
        &self,
        mut sync_mode: watch::Receiver<SyncMode>,
    ) -> Result<Outcome, SyncError<W::Error>> {
        let mut scan_targets = BTreeMap::<WalletId, BTreeSet<ScanTarget>>::new();
        let mut previous_block: Option<WalletBlock> = None;
        let mut fetched: Option<Batch> = None;
        loop {
            let mode = *sync_mode
                .wait_for(|mode| *mode != SyncMode::Paused)
                .await
                .expect("sync holds a sync mode sender");
            if mode == SyncMode::Shutdown {
                return Ok(Outcome::Stopped);
            }
            if !self.scan_address_wallets().await? {
                return Ok(Outcome::ChainChanged);
            }
            let Some(plan) = self.plan().await? else {
                self.extend_to_birthday().await?;
                return Ok(Outcome::Complete);
            };
            let start = plan.range.start;

            for wallet_id in &plan.wallet_ids {
                if !scan_targets.contains_key(wallet_id) {
                    let targets = self.find_scan_targets(*wallet_id, &plan).await?;
                    scan_targets.insert(*wallet_id, targets);
                }
            }
            let follows_previous = previous_block
                .as_ref()
                .is_some_and(|block| block.block_height() + 1 == start);
            if !follows_previous {
                previous_block = None;
                self.insert_frontiers(start).await?;
            }
            let batch = match fetched.take().filter(|batch| batch.starts(&plan.range)) {
                Some(batch) => batch,
                None => self.fetch_batch(plan.range.clone()).await?,
            };

            let batch_end = batch.range().end;
            let batch_targets = plan
                .wallet_ids
                .iter()
                .filter_map(|wallet_id| scan_targets.get(wallet_id))
                .flatten()
                .filter(|target| batch.range().contains(&target.block_height))
                .copied()
                .collect();
            let next_batch = async {
                if batch_end <= plan.last_block {
                    let range = batch_end..plan.last_block + 1;
                    self.fetch_batch(range).await.map(Some)
                } else {
                    Ok(None)
                }
            };
            let (scanned, next_batch) = tokio::join!(
                self.scan_batch(&plan, batch, batch_targets, previous_block.take()),
                next_batch
            );
            previous_block = match scanned {
                Ok(Some(last_block)) => Some(last_block),
                Ok(None) | Err(SyncError::ScanError(ScanError::ContinuityError(_))) => {
                    return Ok(Outcome::ChainChanged);
                }
                Err(e) => return Err(e),
            };

            let chain_tip = client::get_chain_tip(self.fetch_request_sender.clone()).await?;
            if chain_tip.height > plan.last_block {
                return Ok(Outcome::TipMoved);
            }
            fetched = next_batch?;
        }
    }

    /// Finds the missed transactions of the wallets that are behind and have no viewing key, only
    /// transparent addresses. These need no blocks, because a source lists the transactions of an
    /// address. Returns `false` if the wallet data has another block than the source at a height.
    async fn scan_address_wallets(&self) -> Result<bool, SyncError<W::Error>> {
        loop {
            let mut wallet = self.wallet.write().await;
            let last_block = wallet
                .get_sync_state()
                .map_err(SyncError::WalletError)?
                .fully_scanned_height()
                .expect("the normal scan is complete");
            let ufvks = wallet
                .get_unified_full_viewing_keys()
                .map_err(SyncError::WalletError)?;
            let behind = wallets::behind(&*wallet).map_err(SyncError::WalletError)?;
            let Some(scan_state) = behind.into_iter().find(|state| {
                !ufvks
                    .keys()
                    .any(|account| account.wallet_id == state.wallet_id)
            }) else {
                return Ok(true);
            };
            let wallet_id = scan_state.wallet_id;
            let wallet_ids = BTreeSet::from([wallet_id]);
            let next_block = scan_state.next_block.unwrap_or(scan_state.birthday);
            // The wallet can be imported after the check at the start of the sync. Without
            // discovery no address is asked, and the wallet must not be recorded as scanned.
            let scopes = &self.config.transparent_address_discovery.scopes;
            if !scopes.external && !scopes.internal && !scopes.refund {
                return Err(SyncError::WalletNeeds {
                    wallet_id,
                    need: SyncNeed::AddressDiscovery,
                });
            }

            let scan_targets = transparent::find_scan_targets(
                self.consensus_parameters,
                &mut *wallet,
                self.fetch_request_sender.clone(),
                &HashMap::new(),
                &wallet_ids,
                next_block..last_block + 1,
                &self.config.transparent_address_discovery,
            )
            .await?;
            let mut blocks = BTreeMap::new();
            for height in scan_targets.iter().map(|target| target.block_height) {
                if blocks.contains_key(&height) {
                    continue;
                }
                let fetch_request_sender = self.fetch_request_sender.clone();
                let block = client::get_compact_block(fetch_request_sender.clone(), height).await?;
                let block = wallet_block_from_compact_block(
                    self.consensus_parameters,
                    fetch_request_sender,
                    &block,
                )
                .await
                .map_err(SyncError::ServerError)?;
                let is_replaced = wallet
                    .get_wallet_block(height)
                    .is_ok_and(|stored| stored.block_hash() != block.block_hash());
                if is_replaced {
                    return Ok(false);
                }
                blocks.insert(height, block);
            }
            let transparent_addresses = wallet
                .get_transparent_addresses()
                .map_err(SyncError::WalletError)?
                .into_iter()
                .filter(|(id, _)| id.account_id().wallet_id == wallet_id)
                .map(|(id, address)| (address, id))
                .collect();
            let mut outpoints = BTreeMap::new();
            let transactions = scan_transactions(
                self.fetch_request_sender.clone(),
                self.consensus_parameters,
                &HashMap::new(),
                scan_targets,
                DecryptedNoteData::new(),
                &blocks,
                &mut outpoints,
                transparent_addresses,
                &HashMap::new(),
                last_block,
            )
            .await?;
            check_bundles(self.config.unrecognized_bundles, &transactions)?;
            let found: Vec<_> = transactions
                .iter()
                .map(|(txid, transaction)| (*txid, transaction.status()))
                .collect();
            add_transactions(&mut *wallet, &HashMap::new(), transactions)
                .map_err(SyncError::WalletError)?;
            spend::update_transparent_spends(&mut *wallet, &wallet_ids, Some(&mut outpoints))
                .map_err(SyncError::WalletError)?;
            wallet
                .append_wallet_blocks(blocks)
                .map_err(SyncError::WalletError)?;
            wallet
                .set_next_block(wallet_id, None)
                .map_err(SyncError::WalletError)?;
            wallet.set_save_flag().map_err(SyncError::WalletError)?;
            drop(wallet);

            for (txid, status) in found {
                self.events.emit(SyncEvent::TxDiscovered { txid, status });
            }
            self.events.emit(SyncEvent::WalletScanned {
                wallet_id,
                scanned_height: last_block,
                end_height: last_block,
            });
        }
    }

    /// Plans the batch at the lowest next block. Returns `None` if no wallet is behind.
    async fn plan(&self) -> Result<Option<Plan>, SyncError<W::Error>> {
        let mut wallet = self.wallet.write().await;
        let last_block = wallet
            .get_sync_state()
            .map_err(SyncError::WalletError)?
            .fully_scanned_height()
            .expect("the normal scan is complete");
        let mut ufvks = wallet
            .get_unified_full_viewing_keys()
            .map_err(SyncError::WalletError)?;
        let has_keys = |wallet_id| ufvks.keys().any(|account| account.wallet_id == wallet_id);
        let mut next_blocks = BTreeMap::new();
        for scan_state in wallets::behind(&*wallet).map_err(SyncError::WalletError)? {
            if !has_keys(scan_state.wallet_id) {
                continue;
            }
            match scan_state.next_block {
                Some(next_block) if next_block <= last_block => {
                    next_blocks.insert(scan_state.wallet_id, next_block);
                }
                _ => wallet
                    .set_next_block(scan_state.wallet_id, None)
                    .map_err(SyncError::WalletError)?,
            }
        }
        let Some(start) = next_blocks.values().min().copied() else {
            return Ok(None);
        };
        let end = next_blocks
            .values()
            .filter(|next_block| **next_block > start)
            .min()
            .map_or(last_block + 1, |next_block| *next_block);
        next_blocks.retain(|_, next_block| *next_block == start);
        let wallet_ids: BTreeSet<_> = next_blocks.into_keys().collect();
        ufvks.retain(|account_id, _| wallet_ids.contains(&account_id.wallet_id));
        Ok(Some(Plan {
            wallet_ids,
            ufvks,
            range: start..end,
            last_block,
        }))
    }

    /// Finds the transactions of the transparent addresses of a wallet up to the last block.
    async fn find_scan_targets(
        &self,
        wallet_id: WalletId,
        plan: &Plan,
    ) -> Result<BTreeSet<ScanTarget>, SyncError<W::Error>> {
        let mut ufvks = plan.ufvks.clone();
        ufvks.retain(|account_id, _| account_id.wallet_id == wallet_id);
        let mut wallet = self.wallet.write().await;
        transparent::find_scan_targets(
            self.consensus_parameters,
            &mut *wallet,
            self.fetch_request_sender.clone(),
            &ufvks,
            &BTreeSet::from([wallet_id]),
            plan.range.start..plan.last_block + 1,
            &self.config.transparent_address_discovery,
        )
        .await
    }

    /// Adds the state of the trees before the block at `next`. A tree can have the notes before it
    /// only in a pruned node, and a witness of a later note needs them.
    async fn insert_frontiers(&self, next: BlockHeight) -> Result<(), SyncError<W::Error>> {
        let sapling_activation = self
            .consensus_parameters
            .activation_height(NetworkUpgrade::Sapling)
            .expect("sapling activation height should always return Some");
        if next <= sapling_activation {
            return Ok(());
        }
        let frontiers = client::get_frontiers(self.fetch_request_sender.clone(), next - 1).await?;
        let mut wallet = self.wallet.write().await;
        let shard_trees = wallet
            .get_shard_trees_mut()
            .map_err(SyncError::WalletError)?;
        shard_trees
            .sapling
            .insert_frontier(frontiers.final_sapling_tree().clone(), Retention::Ephemeral)?;
        shard_trees
            .orchard
            .insert_frontier(frontiers.final_orchard_tree().clone(), Retention::Ephemeral)?;
        shard_trees.ironwood.insert_frontier(
            frontiers.final_ironwood_tree().clone(),
            Retention::Ephemeral,
        )?;
        Ok(())
    }

    /// Fetches the first blocks of `range`, until the batch has enough outputs.
    async fn fetch_batch(&self, range: Range<BlockHeight>) -> Result<Batch, ServerError> {
        let end = cmp::min(range.start + MAX_BATCH_BLOCKS, range.end);
        let range = range.start..end;
        match self.fetch_blocks(range.clone()).await {
            Err(ServerError::RequestFailed(
                SourceError::Timeout(_) | SourceError::Interrupted(_),
            )) => {
                tokio::time::sleep(task::STREAM_RETRY_DELAY).await;
                self.fetch_blocks(range).await
            }
            fetched => fetched,
        }
    }

    async fn fetch_blocks(&self, range: Range<BlockHeight>) -> Result<Batch, ServerError> {
        let max_outputs = task::max_batch_outputs(self.config.performance_level);
        let mut stream = task::open_stream(client::get_compact_block_range(
            self.fetch_request_sender.clone(),
            range.clone(),
        ))
        .await?;
        let mut blocks: Vec<CompactBlock> = Vec::new();
        let mut outputs = 0;
        while outputs < max_outputs
            && let Some(block) = task::next_block(&mut stream.blocks).await?
        {
            outputs += block
                .transactions
                .iter()
                .map(|transaction| {
                    transaction.outputs.len()
                        + transaction.actions.len()
                        + transaction.ironwood_actions.len()
                })
                .sum::<usize>();
            blocks.push(block);
        }
        let expected = u32::from(range.start)..;
        let is_continuous = expected
            .zip(&blocks)
            .all(|(height, block)| u32::from(block.height) == height);
        let is_complete = outputs >= max_outputs
            || blocks.len() as u32 == u32::from(range.end) - u32::from(range.start);
        if blocks.is_empty() || !is_continuous || !is_complete {
            let message = format!("no continuous blocks from {}", range.start);
            return Err(SourceError::InvalidData(message).into());
        }
        Ok(Batch {
            blocks,
            unverified_source: stream.unverified_source,
        })
    }

    /// Scans `batch` and stores the results. Returns the last block, or `None` if the wallet has
    /// another block at a height of the batch.
    async fn scan_batch(
        &self,
        plan: &Plan,
        batch: Batch,
        scan_targets: BTreeSet<ScanTarget>,
        start_seam_block: Option<WalletBlock>,
    ) -> Result<Option<WalletBlock>, SyncError<W::Error>> {
        let range = batch.range();
        let scan_range = ScanRange::from_parts(range.clone(), ScanPriority::Historic);
        let transparent_addresses = self
            .wallet
            .read()
            .await
            .get_transparent_addresses()
            .map_err(SyncError::WalletError)?
            .into_iter()
            .filter(|(id, _)| plan.wallet_ids.contains(&id.account_id().wallet_id))
            .map(|(id, address)| (address, id))
            .collect();
        let mut scan_task = ScanTask::from_parts(
            scan_range.clone(),
            start_seam_block,
            None,
            scan_targets,
            transparent_addresses,
            plan.last_block,
            HashMap::new(),
        );
        scan_task.compact_blocks = batch.blocks;
        scan_task.unverified_sources.extend(batch.unverified_source);
        let ScanResults {
            mut nullifiers,
            mut outpoints,
            scanned_blocks,
            wallet_transactions,
            sapling_located_trees,
            orchard_located_trees,
            ironwood_located_trees,
            ..
        } = scan(
            self.fetch_request_sender.clone(),
            self.consensus_parameters,
            &plan.ufvks,
            scan_task,
            task::max_batch_outputs(self.config.performance_level),
        )
        .await?;
        check_bundles(self.config.unrecognized_bundles, &wallet_transactions)?;

        let mut wallet = self.wallet.write().await;
        let is_replaced = |block: &WalletBlock| {
            wallet
                .get_wallet_block(block.block_height())
                .is_ok_and(|stored| stored.block_hash() != block.block_hash())
        };
        if scanned_blocks.values().any(is_replaced) {
            return Ok(None);
        }
        let mut found: BTreeMap<_, _> = wallet_transactions
            .iter()
            .map(|(txid, transaction)| (*txid, transaction.status()))
            .collect();
        add_transactions(&mut *wallet, &plan.ufvks, wallet_transactions)
            .map_err(SyncError::WalletError)?;

        let (sapling, orchard, ironwood) = spend::collect_derived_nullifiers(
            wallet
                .get_wallet_transactions()
                .map_err(SyncError::WalletError)?,
            &plan.ufvks,
        );
        let (sapling, orchard, ironwood) =
            spend::detect_shielded_spends(&mut nullifiers, sapling, orchard, ironwood);
        // A spend without change has no note of the wallets, so trial decryption does not find it.
        let spends: BTreeSet<_> = sapling
            .values()
            .chain(orchard.values())
            .chain(ironwood.values())
            .filter(|target| !found.contains_key(&target.txid))
            .copied()
            .collect();
        let spending_transactions = scan_transactions(
            self.fetch_request_sender.clone(),
            self.consensus_parameters,
            &plan.ufvks,
            spends,
            DecryptedNoteData::new(),
            &scanned_blocks,
            &mut outpoints,
            HashMap::new(),
            &HashMap::new(),
            plan.last_block,
        )
        .await?;
        check_bundles(self.config.unrecognized_bundles, &spending_transactions)?;
        found.extend(
            spending_transactions
                .iter()
                .map(|(txid, transaction)| (*txid, transaction.status())),
        );
        add_transactions(&mut *wallet, &plan.ufvks, spending_transactions)
            .map_err(SyncError::WalletError)?;

        wallet
            .update_shard_trees(
                self.fetch_request_sender.clone(),
                &scan_range,
                plan.last_block,
                sapling_located_trees,
                orchard_located_trees,
                ironwood_located_trees,
            )
            .await?;
        spend::update_spent_notes(&mut *wallet, sapling, orchard, ironwood, true)
            .map_err(SyncError::WalletError)?;
        spend::update_transparent_spends(&mut *wallet, &plan.wallet_ids, Some(&mut outpoints))
            .map_err(SyncError::WalletError)?;

        let last_block = scanned_blocks.values().next_back().cloned();
        let heights: BTreeSet<_> = found
            .values()
            .filter_map(|status| status.get_confirmed_height())
            .collect();
        wallet
            .append_wallet_blocks(
                scanned_blocks
                    .into_iter()
                    .filter(|(height, _)| heights.contains(height))
                    .collect(),
            )
            .map_err(SyncError::WalletError)?;
        for wallet_id in &plan.wallet_ids {
            wallet
                .set_next_block(*wallet_id, Some(range.end))
                .map_err(SyncError::WalletError)?;
        }
        wallet.set_save_flag().map_err(SyncError::WalletError)?;
        drop(wallet);

        for (txid, status) in found {
            self.events.emit(SyncEvent::TxDiscovered { txid, status });
        }
        for wallet_id in &plan.wallet_ids {
            self.events.emit(SyncEvent::WalletScanned {
                wallet_id: *wallet_id,
                scanned_height: range.end - 1,
                end_height: plan.last_block,
            });
        }
        Ok(last_block)
    }

    /// Extends the scan ranges down to the oldest active wallet.
    async fn extend_to_birthday(&self) -> Result<(), SyncError<W::Error>> {
        let (birthday, is_stored) = {
            let wallet = self.wallet.read().await;
            let birthday = wallet.get_birthday().map_err(SyncError::WalletError)?;
            let first = wallet
                .get_sync_state()
                .map_err(SyncError::WalletError)?
                .wallet_birthday();
            if first.is_none_or(|first| birthday >= first) {
                return Ok(());
            }
            (birthday, wallet.get_wallet_block(birthday).is_ok())
        };
        let blocks = if is_stored {
            BTreeMap::new()
        } else {
            let block =
                client::get_compact_block(self.fetch_request_sender.clone(), birthday).await?;
            let block = wallet_block_from_compact_block(
                self.consensus_parameters,
                self.fetch_request_sender.clone(),
                &block,
            )
            .await
            .map_err(SyncError::ServerError)?;
            BTreeMap::from([(birthday, block)])
        };
        let mut wallet = self.wallet.write().await;
        wallet
            .append_wallet_blocks(blocks)
            .map_err(SyncError::WalletError)?;
        wallet
            .get_sync_state_mut()
            .map_err(SyncError::WalletError)?
            .extend_to_birthday(birthday);
        wallet.set_save_flag().map_err(SyncError::WalletError)
    }
}

/// Adds `transactions`, which have only the outputs of `ufvks`.
fn add_transactions<W>(
    wallet: &mut W,
    ufvks: &Ufvks,
    transactions: HashMap<TxId, WalletTransaction>,
) -> Result<(), W::Error>
where
    W: SyncWallet + SyncTransactions,
{
    for transaction in transactions.values() {
        discover_unified_addresses(wallet, ufvks, transaction)?;
    }
    let stored = wallet.get_wallet_transactions_mut()?;
    for (txid, transaction) in transactions {
        match stored.get_mut(&txid) {
            Some(stored) if stored.status().is_confirmed() => stored.add_outputs_of(transaction),
            _ => {
                stored.insert(txid, transaction);
            }
        }
    }
    Ok(())
}
