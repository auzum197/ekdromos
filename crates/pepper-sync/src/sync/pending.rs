//! Scan of the old blocks for keyrings that were imported after other keys scanned them.
//!
//! A note can only be found with its key, so the blocks that the wallet has must be scanned again.
//! This scan reads them in height order with the keys of one keyring, so that a spend follows its
//! note, and adds the results to the transactions and the trees of the other keyrings.
//!
//! It runs before the normal scan and ends at the re-org allowance below the chain height. The wallet
//! data above that height is then removed, and the normal scan reads those blocks with all keys.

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
    MAX_REORG_ALLOWANCE, ScanPriority, ScanRange, check_bundles, clear_wallet_data,
    discover_unified_addresses, spend, transparent, truncate_wallet_data,
};
use crate::{
    client::{self, FetchRequest},
    config::SyncConfig,
    engine::{SyncStateOps as _, WalletTransactionOps as _},
    error::{ServerError, SyncError},
    events::{SyncEmitter, SyncEvent},
    keys::{KeyringAccountId, KeyringId},
    scan::{
        DecryptedNoteData, ScanResults, scan,
        task::{self, ScanTask},
        transactions::scan_transactions,
    },
    wallet::{
        KeyIdInterface, NoteInterface, ScanTarget, SyncMode, WalletBlock, WalletTransaction,
        traits::{
            SyncBlocks, SyncNullifiers, SyncOutPoints, SyncShardTrees, SyncTransactions, SyncWallet,
        },
        wallet_block_from_compact_block,
    },
};

/// The maximum number of blocks in one batch. The progress is stored after each one.
const MAX_BATCH_BLOCKS: u32 = 1_000;

/// How [`scan_pending_keyrings`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// No keyring is pending.
    Complete,
    /// The sync was stopped. The progress is stored.
    Stopped,
}

/// Scans the old blocks for each pending keyring. The wallet is not locked during a request.
pub(super) async fn scan_pending_keyrings<P, W>(
    consensus_parameters: &P,
    wallet: &RwLock<W>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    config: &SyncConfig,
    events: &SyncEmitter,
    mut sync_mode: watch::Receiver<SyncMode>,
) -> Result<Outcome, SyncError<W::Error>>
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
    // a keyring can be imported during the scan of another
    loop {
        let (pending, end, ufvks) = {
            let mut wallet = wallet.write().await;
            let Some(end) = last_height(&*wallet)? else {
                // the first scan of the wallet has all keys
                wallet
                    .get_pending_keyrings_mut()
                    .map_err(SyncError::WalletError)?
                    .clear();
                return Ok(Outcome::Complete);
            };
            let pending = wallet
                .get_pending_keyrings_mut()
                .map_err(SyncError::WalletError)?
                .clone();
            if pending.is_empty() {
                return Ok(Outcome::Complete);
            }
            let ufvks = wallet
                .get_unified_full_viewing_keys()
                .map_err(SyncError::WalletError)?;
            (pending, end, ufvks)
        };

        for (keyring_id, next) in pending {
            let keyring = KeyringScan {
                consensus_parameters,
                wallet,
                fetch_request_sender: fetch_request_sender.clone(),
                config,
                events,
                keyring_id,
                ufvks: ufvks
                    .iter()
                    .filter(|(account_id, _)| account_id.keyring_id == keyring_id)
                    .map(|(account_id, ufvk)| (*account_id, ufvk.clone()))
                    .collect(),
                end,
            };
            if keyring.scan_from(next, &mut sync_mode).await? == Outcome::Stopped {
                return Ok(Outcome::Stopped);
            }
        }

        let birthday = wallet
            .read()
            .await
            .get_birthday()
            .map_err(SyncError::WalletError)?;
        let birthday_block = bound_block(
            consensus_parameters,
            wallet,
            &fetch_request_sender,
            birthday,
        )
        .await?;
        let mut wallet = wallet.write().await;
        let is_complete = wallet
            .get_pending_keyrings_mut()
            .map_err(SyncError::WalletError)?
            .values()
            .all(|next| *next > end);
        if is_complete {
            finish(&mut *wallet, end, birthday, birthday_block)?;
            return wallet
                .set_save_flag()
                .map_err(SyncError::WalletError)
                .map(|()| Outcome::Complete);
        }
    }
}

/// The last block to scan for the pending keyrings, or `None` before the first sync. A block above
/// the highest scanned one is scanned with all keys later.
fn last_height<W: SyncWallet>(wallet: &W) -> Result<Option<BlockHeight>, SyncError<W::Error>> {
    let sync_state = wallet.get_sync_state().map_err(SyncError::WalletError)?;
    Ok(sync_state
        .last_known_chain_height()
        .zip(sync_state.highest_scanned_height())
        .map(|(chain_height, highest_scanned)| {
            cmp::min(
                chain_height.saturating_sub(MAX_REORG_ALLOWANCE),
                highest_scanned,
            )
        }))
}

/// The block at `height`, if the wallet does not have it and it is below the scan ranges.
async fn bound_block<P, W>(
    consensus_parameters: &P,
    wallet: &RwLock<W>,
    fetch_request_sender: &mpsc::UnboundedSender<FetchRequest>,
    height: BlockHeight,
) -> Result<Option<WalletBlock>, SyncError<W::Error>>
where
    P: consensus::Parameters,
    W: SyncBlocks,
{
    let is_needed = {
        let wallet = wallet.read().await;
        let sync_state = wallet.get_sync_state().map_err(SyncError::WalletError)?;
        sync_state
            .wallet_birthday()
            .is_some_and(|first| height < first)
            && wallet.get_wallet_block(height).is_err()
    };
    if !is_needed {
        return Ok(None);
    }
    let block = client::get_compact_block(fetch_request_sender.clone(), height).await?;
    let block =
        wallet_block_from_compact_block(consensus_parameters, fetch_request_sender.clone(), &block)
            .await
            .map_err(SyncError::ServerError)?;
    Ok(Some(block))
}

/// Removes the wallet data above `end`, which was scanned without the keys of the pending keyrings,
/// and extends the scan ranges down to `birthday`.
fn finish<W>(
    wallet: &mut W,
    end: BlockHeight,
    birthday: BlockHeight,
    birthday_block: Option<WalletBlock>,
) -> Result<(), SyncError<W::Error>>
where
    W: SyncWallet + SyncBlocks + SyncTransactions + SyncNullifiers + SyncOutPoints + SyncShardTrees,
{
    let sync_state = wallet.get_sync_state().map_err(SyncError::WalletError)?;
    let Some((first, highest_scanned)) = sync_state
        .wallet_birthday()
        .zip(sync_state.highest_scanned_height())
    else {
        return Ok(());
    };
    if end < first {
        // all blocks of the wallet can be in a re-org, so none was scanned for the pending keyrings
        return clear_wallet_data(wallet);
    }
    if end < highest_scanned {
        match truncate_wallet_data(wallet, end) {
            // the wallet data is cleared, and all keys scan it again
            Err(SyncError::TruncationError(..)) => return Ok(()),
            truncated => truncated?,
        }
        let sync_state = wallet
            .get_sync_state_mut()
            .map_err(SyncError::WalletError)?;
        sync_state.truncate_scan_ranges(end);
        sync_state.truncate_shard_ranges(end);
    }
    if let Some(block) = birthday_block {
        wallet
            .append_wallet_blocks(BTreeMap::from([(birthday, block)]))
            .map_err(SyncError::WalletError)?;
    }
    wallet
        .get_sync_state_mut()
        .map_err(SyncError::WalletError)?
        .extend_to_birthday(birthday);
    wallet
        .get_pending_keyrings_mut()
        .map_err(SyncError::WalletError)?
        .clear();
    Ok(())
}

struct KeyringScan<'a, P, W> {
    consensus_parameters: &'a P,
    wallet: &'a RwLock<W>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    config: &'a SyncConfig,
    events: &'a SyncEmitter,
    keyring_id: KeyringId,
    /// The keys of the keyring.
    ufvks: HashMap<KeyringAccountId, UnifiedFullViewingKey>,
    /// The last block to scan.
    end: BlockHeight,
}

/// The blocks of one scan task.
struct Batch {
    blocks: Vec<CompactBlock>,
    unverified_source: Option<SourceId>,
}

impl Batch {
    /// The height after the last block.
    fn end(&self) -> BlockHeight {
        self.blocks[self.blocks.len() - 1].height + 1
    }
}

impl<P, W> KeyringScan<'_, P, W>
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
    async fn scan_from(
        &self,
        next: BlockHeight,
        sync_mode: &mut watch::Receiver<SyncMode>,
    ) -> Result<Outcome, SyncError<W::Error>> {
        if next > self.end {
            return Ok(Outcome::Complete);
        }
        self.insert_frontiers(next).await?;
        let mut scan_targets = {
            let mut wallet = self.wallet.write().await;
            transparent::find_scan_targets(
                self.consensus_parameters,
                &mut *wallet,
                self.fetch_request_sender.clone(),
                &self.ufvks,
                next..self.end + 1,
                &self.config.transparent_address_discovery,
            )
            .await?
        };

        let mut previous_block = None;
        let mut batch = self.fetch_batch(next).await?;
        loop {
            let mode = *sync_mode
                .wait_for(|mode| *mode != SyncMode::Paused)
                .await
                .expect("sync holds a sync mode sender");
            if mode == SyncMode::Shutdown {
                return Ok(Outcome::Stopped);
            }

            let batch_end = batch.end();
            let later_targets = scan_targets.split_off(&ScanTarget {
                block_height: batch_end,
                txid: TxId::from_bytes([0; 32]),
                narrow_scan_area: false,
            });
            let batch_targets = std::mem::replace(&mut scan_targets, later_targets);
            let scan_batch = self.scan_batch(batch, batch_targets, previous_block.take());
            let next_batch = async {
                if batch_end > self.end {
                    Ok(None)
                } else {
                    self.fetch_batch(batch_end).await.map(Some)
                }
            };
            let (scanned, next_batch) = tokio::join!(scan_batch, next_batch);
            previous_block = scanned?;

            match next_batch? {
                Some(next_batch) => batch = next_batch,
                None => return Ok(Outcome::Complete),
            }
        }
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

    /// Fetches the blocks from `start` until the batch has enough outputs.
    async fn fetch_batch(&self, start: BlockHeight) -> Result<Batch, ServerError> {
        let max_outputs = task::max_batch_outputs(self.config.performance_level);
        let range = start..cmp::min(start + MAX_BATCH_BLOCKS, self.end + 1);
        let mut is_retry = false;
        loop {
            let fetched = self.fetch_blocks(range.clone(), max_outputs).await;
            match fetched {
                Err(ServerError::RequestFailed(
                    SourceError::Timeout(_) | SourceError::Interrupted(_),
                )) if !is_retry => {
                    is_retry = true;
                    tokio::time::sleep(task::STREAM_RETRY_DELAY).await;
                }
                fetched => return fetched,
            }
        }
    }

    async fn fetch_blocks(
        &self,
        range: Range<BlockHeight>,
        max_outputs: usize,
    ) -> Result<Batch, ServerError> {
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

    /// Scans `batch` and stores the results. Returns the last block.
    async fn scan_batch(
        &self,
        batch: Batch,
        scan_targets: BTreeSet<ScanTarget>,
        start_seam_block: Option<WalletBlock>,
    ) -> Result<Option<WalletBlock>, SyncError<W::Error>> {
        let range = batch.blocks[0].height..batch.end();
        let scan_range = ScanRange::from_parts(range.clone(), ScanPriority::Historic);
        let (chain_height, end_seam_block, transparent_addresses) = {
            let wallet = self.wallet.read().await;
            let chain_height = wallet
                .get_sync_state()
                .map_err(SyncError::WalletError)?
                .last_known_chain_height()
                .expect("a pending keyring is scanned only after the first sync");
            let transparent_addresses = wallet
                .get_transparent_addresses()
                .map_err(SyncError::WalletError)?
                .into_iter()
                .filter(|(id, _)| id.account_id().keyring_id == self.keyring_id)
                .map(|(id, address)| (address, id))
                .collect();
            let end_seam_block = wallet.get_wallet_block(range.end).ok();
            (chain_height, end_seam_block, transparent_addresses)
        };
        let mut scan_task = ScanTask::from_parts(
            scan_range.clone(),
            start_seam_block,
            end_seam_block,
            scan_targets,
            transparent_addresses,
            chain_height,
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
            &self.ufvks,
            scan_task,
            task::max_batch_outputs(self.config.performance_level),
        )
        .await?;
        check_bundles(self.config.unrecognized_bundles, &wallet_transactions)?;

        let mut wallet = self.wallet.write().await;
        let mut found: BTreeMap<_, _> = wallet_transactions
            .iter()
            .map(|(txid, transaction)| (*txid, transaction.status()))
            .collect();
        self.add_transactions(&mut *wallet, wallet_transactions)?;

        let (sapling, orchard, ironwood) = self.nullifiers(&*wallet)?;
        let (sapling, orchard, ironwood) =
            spend::detect_shielded_spends(&mut nullifiers, sapling, orchard, ironwood);
        // A spend without change has no note of the keyring, so trial decryption does not find it.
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
            &self.ufvks,
            spends,
            DecryptedNoteData::new(),
            &scanned_blocks,
            &mut outpoints,
            HashMap::new(),
            &HashMap::new(),
            chain_height,
        )
        .await?;
        check_bundles(self.config.unrecognized_bundles, &spending_transactions)?;
        found.extend(
            spending_transactions
                .iter()
                .map(|(txid, transaction)| (*txid, transaction.status())),
        );
        self.add_transactions(&mut *wallet, spending_transactions)?;

        wallet
            .update_shard_trees(
                self.fetch_request_sender.clone(),
                &scan_range,
                chain_height,
                sapling_located_trees,
                orchard_located_trees,
                ironwood_located_trees,
            )
            .await?;
        spend::update_spent_notes(&mut *wallet, sapling, orchard, ironwood, true)
            .map_err(SyncError::WalletError)?;
        spend::update_transparent_spends(&mut *wallet, Some(&mut outpoints))
            .map_err(SyncError::WalletError)?;

        let last_block = scanned_blocks.values().next_back().cloned();
        wallet
            .append_wallet_blocks(
                scanned_blocks
                    .into_iter()
                    .filter(|(height, _)| {
                        found
                            .values()
                            .any(|status| status.get_confirmed_height() == Some(*height))
                    })
                    .collect(),
            )
            .map_err(SyncError::WalletError)?;
        wallet
            .get_pending_keyrings_mut()
            .map_err(SyncError::WalletError)?
            .insert(self.keyring_id, range.end);
        wallet.set_save_flag().map_err(SyncError::WalletError)?;
        drop(wallet);

        for (txid, status) in found {
            self.events.emit(SyncEvent::TxDiscovered { txid, status });
        }
        self.events.emit(SyncEvent::KeyringScanned {
            keyring_id: self.keyring_id,
            scanned_height: range.end - 1,
            end_height: self.end,
        });
        Ok(last_block)
    }

    /// Adds `transactions`, which have only the outputs of this keyring.
    fn add_transactions(
        &self,
        wallet: &mut W,
        transactions: HashMap<TxId, WalletTransaction>,
    ) -> Result<(), SyncError<W::Error>> {
        for transaction in transactions.values() {
            discover_unified_addresses(wallet, &self.ufvks, transaction)
                .map_err(SyncError::WalletError)?;
        }
        let stored = wallet
            .get_wallet_transactions_mut()
            .map_err(SyncError::WalletError)?;
        for (txid, transaction) in transactions {
            match stored.get_mut(&txid) {
                Some(stored) if stored.status().is_confirmed() => {
                    stored.add_outputs_of(transaction);
                }
                _ => {
                    stored.insert(txid, transaction);
                }
            }
        }
        Ok(())
    }

    /// The nullifiers of the notes of the keyring.
    #[allow(clippy::type_complexity)]
    fn nullifiers(
        &self,
        wallet: &W,
    ) -> Result<
        (
            Vec<sapling_crypto::Nullifier>,
            Vec<orchard::note::Nullifier>,
            Vec<orchard::note::Nullifier>,
        ),
        SyncError<W::Error>,
    > {
        fn of_keyring<N: NoteInterface>(
            keyring_id: KeyringId,
            notes: &[N],
        ) -> impl Iterator<Item = N::Nullifier>
        where
            N::KeyId: KeyIdInterface,
        {
            notes
                .iter()
                .filter(move |note| note.key_id().account_id().keyring_id == keyring_id)
                .filter_map(NoteInterface::nullifier)
        }

        let transactions = wallet
            .get_wallet_transactions()
            .map_err(SyncError::WalletError)?;
        let id = self.keyring_id;
        Ok((
            transactions
                .values()
                .flat_map(|transaction| of_keyring(id, transaction.sapling_notes()))
                .collect(),
            transactions
                .values()
                .flat_map(|transaction| of_keyring(id, transaction.orchard_notes()))
                .collect(),
            transactions
                .values()
                .flat_map(|transaction| of_keyring(id, transaction.ironwood_notes()))
                .collect(),
        ))
    }
}
