#![warn(missing_docs)]
#![allow(clippy::result_large_err)]
#![doc = r#"
# Pepper Sync

## Overview
Pepper-sync is a rust-based sync engine library for wallets operating on the zcash network and provides the following features:
- Non-linear scanning, allowing chain tip and targetted scanning.
- Spend-before-sync, combines the shard roots with high priority chain tip scanning to enable spending of notes as they are scanned.
- Speed, trial decryption and tree building are computed in parallel and a multi-task architecture maximizes throughput for fetching and scanning.
- Scan by shards, uses subtree metadata to create scan ranges that contain all note commitments to each shard to enable faster spending of decrypted outputs.
- Fixed memory batching, each scan worker receives a batch with a fixed number of outputs for stable memory usage.
- Pause/resume and stop, the sync engine can be paused to allow the wallet to perform time critical tasks that would require the acquisition of the wallet lock multiple times in quick succession. It can also be stopped before the wallet is fully synchronized.

## Terminology
- Chain height - highest block height of best chain from the server.
- Chain tip - the range of blocks at the top of the blockchain; Starting from the lowest block which contains the last note commitment to the latest shard of each shielded protocol; Ending at the chain height.
- Wallet height - highest block height of blockchain known to the wallet.
- Fully scanned height - block height in which the wallet has completed scanning all blocks equal to and below this height.
- Shard range - the range of blocks that contain all note commitments to a fully completed shard for a given shielded protocol.
- Nullifier map - a map of all the nullifiers collected from each transaction's shielded inputs/spends during scanning.
- Outpoint map - a map of all the outpoints collected from each transaction's transparent inputs/spends during scanning.
- Coin - transparent output.

## Initialization
At session start the engine launches the mempool monitor, discovers transparent addresses and their relevant transactions, fetches subtree metadata to seed shard trees and initial frontiers, extends scan ranges from the wallet height (or birthday minus one on first sync) up to the chain height, prioritizes scan targets and the chain tip, and schedules a verification window above the highest previously scanned block to check for re-orgs.

## Scanning
Scanning runs as a three-stage pipeline alongside mempool monitoring:
- Batching: selects the highest-priority scan range (splitting historic ranges by shard or prioritizing nullifier refetches when needed) and streams compact blocks or nullifiers into bounded output batches.
- Workers: verify block continuity, collect spend inputs, trial-decrypt shielded outputs, fetch and scan relevant full transactions, and build located note-commitment trees in parallel.
- Commit: updates wallet transactions, shard trees, nullifier and outpoint maps, spend statuses, and retained blocks, then merges scanned ranges and prunes irrelevant data until all ranges are scanned.

## Verification
After the sync process is initialized, it will be in a state of verification, only scanning ranges of "verify" priority to check for re-orgs. If a continuity check fails, it will set a verification window below the current "verify" scan range to "verify" and truncate the wallet data. This will repeat until the continuity check passes, proceeding to scan all other scan ranges, or the maximum verification window is exceeded, returning an error.

## Configuration
### Transparent Address Discovery
- Gap limit - number of unused addresses for each account
- Scopes - whether external, internal and/or refund (a.k.a ephemeral) addresses will be discovered and relevant transactions scanned.

### Performance Level
Trades memory footprint and batch size against scan throughput and spend-detection speed by scaling output batch sizes and nullifier map limits. See [`config::PerformanceLevel`].

"#]
#![doc = r"
## Sync Diagram
"]
#![doc = simple_mermaid::mermaid!("../diagrams/sync.mmd")]
#![doc = r"
## Initialization Diagram
"]
#![doc = simple_mermaid::mermaid!("../diagrams/initialization.mmd")]
#![doc = r"
## Verification Diagram
"]
#![doc = simple_mermaid::mermaid!("../diagrams/verification.mmd")]
#![doc = r"
## Scan Worker Diagram
"]
#![doc = simple_mermaid::mermaid!("../diagrams/scan_worker.mmd")]
#![doc = r"
## Process Scan Results Diagram
"]
#![doc = simple_mermaid::mermaid!("../diagrams/process_scan_results.mmd")]

pub(crate) mod client;
pub mod error;

/// Operations on the wallet data that only the sync engine performs.
pub mod engine {
    pub use ekdromos_common::engine::*;
}

pub mod events;
pub mod keys;
pub(crate) mod scan;
pub mod strategy;
pub mod sync;
pub(crate) mod utils;
pub mod wallet;
pub(crate) mod witness;

pub use ekdromos_common::{config, pq, transaction};
pub use events::{CommitTiming, ScanTiming, SequencedSyncEvent, SyncEmitter, SyncEvent};
use shardtree::store::ShardStore;
pub use strategy::{AssumedOnly, Auto, SyncContext, SyncStrategy, Verified};
pub use sync::add_scan_targets;
pub use sync::reset_spends;
pub use sync::scan_pending_transaction;
pub use sync::set_transactions_failed;
pub use sync::sync;
pub use sync::sync_status;

#[cfg(test)]
mod mocks;

/// Synthetic workloads for measuring the scan and commit paths offline. Available to in-crate
/// tests and, behind the `test-features` feature, to the `benches/` Criterion targets.
#[cfg(any(test, feature = "test-features"))]
pub mod bench_support;

use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;

use crate::wallet::{
    IronwoodNote, IronwoodShardStore, NoteInterface, OrchardNote, OrchardShardStore, SaplingNote,
    SaplingShardStore, WalletTransaction,
};

pub(crate) use crate::wallet::{Ironwood, Orchard, Sapling};

pub(crate) trait SyncDomain {
    const SHIELDED_PROTOCOL: ShieldedPool;

    type Note: NoteInterface;
    type ShardStore: ShardStore<CheckpointId = BlockHeight>;

    fn notes_mut(wallet_transaction: &mut WalletTransaction) -> Vec<&mut Self::Note>;
}

impl SyncDomain for Sapling {
    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Sapling;

    type Note = SaplingNote;
    type ShardStore = SaplingShardStore;

    fn notes_mut(wallet_transaction: &mut WalletTransaction) -> Vec<&mut Self::Note> {
        wallet_transaction.sapling_notes_mut()
    }
}

impl SyncDomain for Orchard {
    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Orchard;

    type Note = OrchardNote;
    type ShardStore = OrchardShardStore;

    fn notes_mut(wallet_transaction: &mut WalletTransaction) -> Vec<&mut Self::Note> {
        wallet_transaction.orchard_notes_mut()
    }
}

impl SyncDomain for Ironwood {
    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Ironwood;

    type Note = IronwoodNote;
    // Ironwood reuses the Orchard note commitment tree hash, so the same
    // store type serves its (separate) tree.
    type ShardStore = IronwoodShardStore;

    fn notes_mut(wallet_transaction: &mut WalletTransaction) -> Vec<&mut Self::Note> {
        wallet_transaction.ironwood_notes_mut()
    }
}
