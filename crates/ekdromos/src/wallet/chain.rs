//! The data that a wallet gets from the block chain.

use std::collections::{BTreeMap, HashMap};

use ekdromos_common::pq::PqLedger;
use pepper_sync::{
    keys::KeyringId,
    wallet::{
        NullifierMap, OutputId, ScanTarget, ShardTrees, SyncState, WalletBlock, WalletTransaction,
    },
};
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;

/// The scanned data and the scan progress. A rescan makes it again from the keys.
#[derive(Debug)]
pub(crate) struct ChainState {
    pub(crate) wallet_blocks: BTreeMap<BlockHeight, WalletBlock>,
    pub(crate) wallet_transactions: HashMap<TxId, WalletTransaction>,
    pub(crate) nullifier_map: NullifierMap,
    pub(crate) outpoint_map: BTreeMap<OutputId, ScanTarget>,
    pub(crate) shard_trees: ShardTrees,
    pub(crate) sync_state: SyncState,
    /// The post-quantum transparent coins, with the scan progress of each keyring.
    pub(crate) pq_ledger: PqLedger,
    /// The next block to scan for each keyring that was imported after its blocks were scanned with
    /// the other keys.
    pub(crate) pending_keyrings: BTreeMap<KeyringId, BlockHeight>,
}

impl ChainState {
    /// Removes the scanned data. The next sync scans the blocks of the known transactions first.
    pub(super) fn clear(&mut self) {
        self.sync_state = SyncState::new();
        pepper_sync::add_scan_targets(
            &mut self.sync_state,
            &self
                .wallet_transactions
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
                .collect::<Vec<_>>(),
        );

        self.wallet_blocks.clear();
        self.wallet_transactions.clear();
        self.nullifier_map.clear();
        self.outpoint_map.clear();
        self.shard_trees = ShardTrees::new();
        self.pq_ledger.clear();
        self.pending_keyrings.clear();
    }
}
