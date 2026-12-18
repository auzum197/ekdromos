//! Traits for interfacing a wallet with the sync engine

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zip32::DiversifierIndex;

use crate::keys::{KeyringAccountId, KeyringId};
use orchard::tree::MerkleHashOrchard;
use shardtree::ShardTree;
use shardtree::store::memory::MemoryShardStore;
use shardtree::store::{Checkpoint, TreeState};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::{PoolType, ShieldedPool};

use crate::client::FetchRequest;
use crate::error::{ServerError, SyncError};
use crate::keys::transparent::TransparentAddressId;
use crate::pq::{PqLedger, WatchedReceivers};
use crate::sync::{SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE, ScanRange};
use crate::wallet::{
    NullifierMap, OutputId, ShardTrees, SyncState, WalletBlock, WalletTransaction,
};
use crate::witness::{self, LocatedTreeData};
use crate::{Ironwood, Orchard, Sapling, SyncDomain, client, set_transactions_failed};

use super::ScanTarget;

/// How far the shielded and legacy transparent outputs of a keyring are scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringScanState {
    /// The keyring.
    pub keyring_id: KeyringId,
    /// The first block that can have an output of the keyring.
    pub birthday: BlockHeight,
    /// Whether the user excluded the keyring from sync.
    pub is_paused: bool,
    /// The first block that is not scanned for the keyring. `None` if the scan ranges of the wallet
    /// apply to it.
    pub next_block: Option<BlockHeight>,
}

/// Trait for interfacing wallet with the sync engine.
pub trait SyncWallet {
    /// Errors associated with interfacing the sync engine with wallet data
    type Error: std::fmt::Debug + std::fmt::Display + std::error::Error;

    /// Returns the first block that can have a shielded or transparent output of a keyring without
    /// [`KeyringScanState::next_block`].
    fn get_birthday(&self) -> Result<BlockHeight, Self::Error>;

    /// Returns a reference to wallet sync state.
    fn get_sync_state(&self) -> Result<&SyncState, Self::Error>;

    /// Returns a mutable reference to wallet sync state.
    fn get_sync_state_mut(&mut self) -> Result<&mut SyncState, Self::Error>;

    /// Returns the scan state of each keyring with viewing keys.
    fn get_keyring_scan_states(&self) -> Result<Vec<KeyringScanState>, Self::Error>;

    /// Sets [`KeyringScanState::next_block`] of a keyring.
    fn set_next_block(
        &mut self,
        keyring_id: KeyringId,
        next_block: Option<BlockHeight>,
    ) -> Result<(), Self::Error>;

    /// Returns a reference to the post-quantum transparent coins of the wallet.
    fn get_pq_ledger(&self) -> Result<&PqLedger, Self::Error>;

    /// Returns a mutable reference to the post-quantum transparent coins of the wallet.
    fn get_pq_ledger_mut(&mut self) -> Result<&mut PqLedger, Self::Error>;

    /// Watches each post-quantum receiver below the window end of its account, for the accounts
    /// whose seed the wallet holds.
    fn add_pq_receivers(&mut self) -> Result<(), Self::Error>;

    /// Returns the post-quantum receivers of each keyring that has any and is not paused.
    fn get_watched_pq_receivers(&self) -> Result<Vec<WatchedReceivers>, Self::Error>;

    /// Returns all unified full viewing keys known to this wallet.
    fn get_unified_full_viewing_keys(
        &self,
    ) -> Result<HashMap<KeyringAccountId, UnifiedFullViewingKey>, Self::Error>;

    /// Add orchard address to wallet's unified address list.
    fn add_orchard_address(
        &mut self,
        account_id: KeyringAccountId,
        address: orchard::Address,
        diversifier_index: DiversifierIndex,
    ) -> Result<(), Self::Error>;

    /// Add sapling address to wallet's unified address list.
    fn add_sapling_address(
        &mut self,
        account_id: KeyringAccountId,
        address: sapling_crypto::PaymentAddress,
        diversifier_index: DiversifierIndex,
    ) -> Result<(), Self::Error>;

    /// Returns all transparent addresses known to this wallet.
    fn get_transparent_addresses(
        &self,
    ) -> Result<BTreeMap<TransparentAddressId, String>, Self::Error>;

    /// Add transparent address to the wallet's transparent address list.
    fn add_transparent_address(
        &mut self,
        address_id: TransparentAddressId,
        address: String,
    ) -> Result<(), Self::Error>;

    /// Aids in-memory wallets to only save when the wallet state has changed by setting a flag to mark that save is
    /// required.
    /// Persitance wallets may use the default implementation.
    fn set_save_flag(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Trait for interfacing [`crate::wallet::WalletBlock`]s with wallet data
pub trait SyncBlocks: SyncWallet {
    /// Get a stored wallet compact block from wallet data by block height
    ///
    /// Must return error if block is not found
    fn get_wallet_block(&self, block_height: BlockHeight) -> Result<WalletBlock, Self::Error>;

    /// Get mutable reference to wallet blocks
    fn get_wallet_blocks_mut(
        &mut self,
    ) -> Result<&mut BTreeMap<BlockHeight, WalletBlock>, Self::Error>;

    /// Append wallet compact blocks to wallet data
    fn append_wallet_blocks(
        &mut self,
        mut wallet_blocks: BTreeMap<BlockHeight, WalletBlock>,
    ) -> Result<(), Self::Error> {
        self.get_wallet_blocks_mut()?.append(&mut wallet_blocks);

        Ok(())
    }

    /// Removes all wallet blocks above the given `truncate_height`.
    fn truncate_wallet_blocks(&mut self, truncate_height: BlockHeight) -> Result<(), Self::Error> {
        self.get_wallet_blocks_mut()?
            .retain(|block_height, _| *block_height <= truncate_height);

        Ok(())
    }
}

/// Trait for interfacing [`crate::wallet::WalletTransaction`]s with wallet data
pub trait SyncTransactions: SyncWallet {
    /// Get reference to wallet transactions
    fn get_wallet_transactions(&self) -> Result<&HashMap<TxId, WalletTransaction>, Self::Error>;

    /// Get mutable reference to wallet transactions
    fn get_wallet_transactions_mut(
        &mut self,
    ) -> Result<&mut HashMap<TxId, WalletTransaction>, Self::Error>;

    /// Insert wallet transaction
    fn insert_wallet_transaction(
        &mut self,
        wallet_transaction: WalletTransaction,
    ) -> Result<(), Self::Error> {
        self.get_wallet_transactions_mut()?
            .insert(wallet_transaction.txid(), wallet_transaction);

        Ok(())
    }

    /// Extend wallet transaction map with new wallet transactions
    fn extend_wallet_transactions(
        &mut self,
        wallet_transactions: HashMap<TxId, WalletTransaction>,
    ) -> Result<(), Self::Error> {
        self.get_wallet_transactions_mut()?
            .extend(wallet_transactions);

        Ok(())
    }

    /// Sets all confirmed wallet transactions above the given `truncate_height` to `Failed` status.
    /// Also sets any output's `spending_transaction` field to `None` if it's spending transaction was set to `Failed`
    /// status.
    fn truncate_wallet_transactions(
        &mut self,
        truncate_height: BlockHeight,
    ) -> Result<(), Self::Error> {
        let invalid_txids: Vec<TxId> = self
            .get_wallet_transactions()?
            .values()
            .filter(|tx| tx.status().is_confirmed_after(&truncate_height))
            .map(|tx| tx.txid())
            .collect();

        set_transactions_failed(self.get_wallet_transactions_mut()?, invalid_txids);

        Ok(())
    }
}

/// Trait for interfacing nullifiers with wallet data
pub trait SyncNullifiers: SyncWallet {
    /// Get wallet nullifier map
    fn get_nullifiers(&self) -> Result<&NullifierMap, Self::Error>;

    /// Get mutable reference to wallet nullifier map
    fn get_nullifiers_mut(&mut self) -> Result<&mut NullifierMap, Self::Error>;

    /// Append nullifiers to wallet nullifier map
    fn append_nullifiers(&mut self, nullifiers: &mut NullifierMap) -> Result<(), Self::Error> {
        self.get_nullifiers_mut()?
            .sapling
            .append(&mut nullifiers.sapling);
        self.get_nullifiers_mut()?
            .orchard
            .append(&mut nullifiers.orchard);
        self.get_nullifiers_mut()?
            .ironwood
            .append(&mut nullifiers.ironwood);

        Ok(())
    }

    /// Removes all mapped nullifiers above the given `truncate_height`.
    fn truncate_nullifiers(&mut self, truncate_height: BlockHeight) -> Result<(), Self::Error> {
        let nullifier_map = self.get_nullifiers_mut()?;
        nullifier_map
            .sapling
            .retain(|_, scan_target| scan_target.block_height <= truncate_height);
        nullifier_map
            .orchard
            .retain(|_, scan_target| scan_target.block_height <= truncate_height);
        nullifier_map
            .ironwood
            .retain(|_, scan_target| scan_target.block_height <= truncate_height);

        Ok(())
    }
}

/// Trait for interfacing outpoints with wallet data
pub trait SyncOutPoints: SyncWallet {
    /// Get wallet outpoint map
    fn get_outpoints(&self) -> Result<&BTreeMap<OutputId, ScanTarget>, Self::Error>;

    /// Get mutable reference to wallet outpoint map
    fn get_outpoints_mut(&mut self) -> Result<&mut BTreeMap<OutputId, ScanTarget>, Self::Error>;

    /// Append outpoints to wallet outpoint map
    fn append_outpoints(
        &mut self,
        outpoints: &mut BTreeMap<OutputId, ScanTarget>,
    ) -> Result<(), Self::Error> {
        self.get_outpoints_mut()?.append(outpoints);

        Ok(())
    }

    /// Removes all mapped outpoints above the given `truncate_height`.
    fn truncate_outpoints(&mut self, truncate_height: BlockHeight) -> Result<(), Self::Error> {
        self.get_outpoints_mut()?
            .retain(|_, scan_target| scan_target.block_height <= truncate_height);

        Ok(())
    }
}

/// Wall-clock breakdown of [`SyncShardTrees::update_shard_trees`], for commit instrumentation.
#[derive(Clone, Copy, Debug, Default)]
pub struct ShardTreeTiming {
    /// The `add_checkpoint` loop's checkpoint-map scans and store inserts, excluding fetches.
    pub checkpoints: Duration,
    /// Awaited `get_frontiers` network fetches in the checkpoint path.
    pub frontiers: Duration,
    /// Merging the located trees into the commitment trees (`insert_tree`).
    pub insert_tree: Duration,
}

/// Trait for interfacing shard tree data with wallet data
pub trait SyncShardTrees: SyncWallet {
    /// Get reference to shard trees
    fn get_shard_trees(&self) -> Result<&ShardTrees, Self::Error>;

    /// Get mutable reference to shard trees
    fn get_shard_trees_mut(&mut self) -> Result<&mut ShardTrees, Self::Error>;

    /// Update wallet shard trees with new shard tree data.
    ///
    /// `chain_height` is the chain height when the task of `scan_range` was selected, which the rolling checkpoint
    /// window hangs from. The scan placed the leaf checkpoints of the located trees from the same height.
    fn update_shard_trees(
        &mut self,
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
        scan_range: &ScanRange,
        chain_height: BlockHeight,
        sapling_located_trees: Vec<LocatedTreeData<sapling_crypto::Node>>,
        orchard_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
        ironwood_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
    ) -> impl std::future::Future<Output = Result<ShardTreeTiming, SyncError<Self::Error>>> + Send
    where
        Self: std::marker::Send,
    {
        async move {
            let mut timing = ShardTreeTiming::default();
            let shard_trees = self.get_shard_trees_mut().map_err(SyncError::WalletError)?;

            // in the case that sapling and/or orchard and/or ironwood note commitments are not in an entire block there
            // will be no retention at that height. Therefore, to prevent anchor and truncate errors, checkpoints are
            // manually added first and copy the tree state from the previous checkpoint where the commitment tree has
            // not changed as of that block. the scan placed a leaf checkpoint on exactly these heights, so a block the
            // located trees hold no checkpoint for left the pool's tree unchanged.
            let checkpoints_started = Instant::now();
            for checkpoint_height in
                witness::checkpoint_heights(scan_range.block_range(), chain_height)
            {
                timing.frontiers += add_checkpoint::<
                    Sapling,
                    sapling_crypto::Node,
                    _,
                    { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH },
                    { witness::SHARD_HEIGHT },
                >(
                    fetch_request_sender.clone(),
                    checkpoint_height,
                    &sapling_located_trees,
                    &mut shard_trees.sapling,
                )
                .await?;
                timing.frontiers += add_checkpoint::<
                    Orchard,
                    MerkleHashOrchard,
                    _,
                    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                    { witness::SHARD_HEIGHT },
                >(
                    fetch_request_sender.clone(),
                    checkpoint_height,
                    &orchard_located_trees,
                    &mut shard_trees.orchard,
                )
                .await?;
                timing.frontiers += add_checkpoint::<
                    Ironwood,
                    MerkleHashOrchard,
                    _,
                    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                    { witness::SHARD_HEIGHT },
                >(
                    fetch_request_sender.clone(),
                    checkpoint_height,
                    &ironwood_located_trees,
                    &mut shard_trees.ironwood,
                )
                .await?;
            }
            // the loop's wall time minus the awaited fetches is the checkpoint-map CPU cost
            timing.checkpoints = checkpoints_started
                .elapsed()
                .saturating_sub(timing.frontiers);

            let insert_started = Instant::now();
            insert_located_trees(&mut shard_trees.sapling, sapling_located_trees)?;
            insert_located_trees(&mut shard_trees.orchard, orchard_located_trees)?;
            insert_located_trees(&mut shard_trees.ironwood, ironwood_located_trees)?;
            timing.insert_tree = insert_started.elapsed();

            Ok(timing)
        }
    }

    /// Removes all shard tree data above the given `truncate_height`.
    ///
    /// A `truncate_height` of zero should replace the shard trees with empty trees.
    fn truncate_shard_trees(
        &mut self,
        truncate_height: BlockHeight,
    ) -> Result<(), SyncError<Self::Error>> {
        if truncate_height == zcash_protocol::consensus::H0 {
            let shard_trees = self.get_shard_trees_mut().map_err(SyncError::WalletError)?;
            tracing::info!("Clearing shard trees.");
            shard_trees.sapling = ShardTree::new(
                MemoryShardStore::empty(),
                SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
            );
            shard_trees.orchard = ShardTree::new(
                MemoryShardStore::empty(),
                SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
            );
            shard_trees.ironwood = ShardTree::new(
                crate::wallet::IronwoodShardStore::empty(),
                SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
            );
        } else {
            if !self
                .get_shard_trees_mut()
                .map_err(SyncError::WalletError)?
                .sapling
                .truncate_to_checkpoint(&truncate_height)?
            {
                tracing::error!("Sapling shard tree is broken! Beginning rescan.");
                return Err(SyncError::TruncationError(
                    truncate_height,
                    PoolType::SAPLING,
                ));
            }
            if !self
                .get_shard_trees_mut()
                .map_err(SyncError::WalletError)?
                .orchard
                .truncate_to_checkpoint(&truncate_height)?
            {
                tracing::error!("Orchard shard tree is broken! Beginning rescan.");
                return Err(SyncError::TruncationError(
                    truncate_height,
                    PoolType::ORCHARD,
                ));
            }
            if !self
                .get_shard_trees_mut()
                .map_err(SyncError::WalletError)?
                .ironwood
                .truncate_to_checkpoint(&truncate_height)?
            {
                tracing::error!("Ironwood shard tree is broken! Beginning rescan.");
                return Err(SyncError::TruncationError(
                    truncate_height,
                    PoolType::IRONWOOD,
                ));
            }
        }

        Ok(())
    }
}

/// Merges a batch's located trees into a commitment tree, pruning excess checkpoints per
/// `insert_tree` call. This is the commit-phase insert shared by `update_shard_trees`, the
/// benchmarks, and the tests, so all three exercise the same code and any change to the commit
/// strategy applies everywhere at once.
pub(crate) fn insert_located_trees<L, S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    shard_tree: &mut shardtree::ShardTree<S, DEPTH, SHARD_HEIGHT>,
    located_trees: Vec<LocatedTreeData<L>>,
) -> Result<(), shardtree::error::ShardTreeError<std::convert::Infallible>>
where
    L: Clone + PartialEq + incrementalmerkletree::Hashable,
    S: shardtree::store::ShardStore<
            H = L,
            CheckpointId = BlockHeight,
            Error = std::convert::Infallible,
        >,
{
    for mut tree in located_trees {
        // a checkpoint that exists also has the marks to remove when it is pruned
        tree.checkpoints.retain(|height, position| {
            let stored = shard_tree.store().get_checkpoint(height);
            stored
                .expect("infallible")
                .and_then(|stored| stored.position())
                != Some(*position)
        });
        shard_tree.insert_tree(tree.subtree, tree.checkpoints)?;
    }
    Ok(())
}

/// Adds a checkpoint at `checkpoint_height`. Returns the wall-clock time spent on an awaited
/// `get_frontiers` fetch (zero when the checkpoint resolves without a network round trip), for
/// commit-phase instrumentation.
async fn add_checkpoint<D, L, S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    checkpoint_height: BlockHeight,
    located_trees: &[LocatedTreeData<L>],
    shard_tree: &mut shardtree::ShardTree<S, DEPTH, SHARD_HEIGHT>,
) -> Result<Duration, ServerError>
where
    L: Clone + PartialEq + incrementalmerkletree::Hashable,
    S: shardtree::store::ShardStore<
            H = L,
            CheckpointId = BlockHeight,
            Error = std::convert::Infallible,
        >,
    D: SyncDomain,
{
    let mut frontier_fetch = Duration::ZERO;
    let checkpoint = if let Some((_, position)) = located_trees
        .iter()
        .flat_map(|tree| tree.checkpoints.iter())
        .find(|(height, _)| **height == checkpoint_height)
    {
        Checkpoint::at_position(*position)
    } else {
        let previous_checkpoint = shard_tree
            .store()
            .get_checkpoint(&(checkpoint_height - 1))
            .expect("infallible");

        let tree_state = if let Some(checkpoint) = previous_checkpoint {
            checkpoint.tree_state()
        } else {
            let fetch_started = Instant::now();
            let frontiers =
                client::get_frontiers(fetch_request_sender.clone(), checkpoint_height).await?;
            frontier_fetch = fetch_started.elapsed();
            let tree_size = match D::SHIELDED_PROTOCOL {
                ShieldedPool::Sapling => frontiers.final_sapling_tree().tree_size(),
                ShieldedPool::Orchard => frontiers.final_orchard_tree().tree_size(),
                ShieldedPool::Ironwood => frontiers.final_ironwood_tree().tree_size(),
            };
            if tree_size == 0 {
                TreeState::Empty
            } else {
                TreeState::AtPosition(incrementalmerkletree::Position::from(tree_size - 1))
            }
        };

        Checkpoint::from_parts(tree_state, BTreeSet::new())
    };

    let is_stored = shard_tree
        .store()
        .get_checkpoint(&checkpoint_height)
        .expect("infallible")
        .is_some_and(|stored| stored.tree_state() == checkpoint.tree_state());
    if !is_stored {
        shard_tree
            .store_mut()
            .add_checkpoint(checkpoint_height, checkpoint)
            .expect("infallible");
    }

    Ok(frontier_fetch)
}
