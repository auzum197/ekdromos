//! Push-based sync event stream.
//!
//! The sync loop is the single writer of progress and the single point at which transactions are
//! decrypted. It announces the events it commits so observers subscribe instead of polling
//! [`crate::sync_status`] under the wallet lock.
//!
//! Delivery is best-effort and lag-tolerant. [`tokio::sync::broadcast`] never blocks the sender:
//! a slow or suspended receiver accrues [`tokio::sync::broadcast::error::RecvError::Lagged`] and
//! is fast-forwarded. `Lagged` does not indicate a stall. It signals the consumer to reconcile
//! against persisted wallet state, taking coverage from [`crate::sync_status`] and discoveries
//! from [`crate::wallet::traits::SyncTransactions::get_wallet_transactions`].
//!
//! The engine emits events describing the scan it performed. Derived metrics, including any
//! progress percentage, are the consumer's responsibility: accumulate
//! [`SyncEvent::RangeScanned`] output counts against the totals carried by
//! [`SyncEvent::SessionStarted`].

use std::ops::Range;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use ekdromos_common::status::ConfirmationStatus;
use tokio::sync::broadcast;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;

use crate::keys::KeyringId;
use crate::sync::{ScanPriority, ScanRange};

/// Wall-clock cost of the commit phase, split into its sub-phases for tuning. The sub-phases
/// are the named suspects in commit-phase performance work. `other` is the remainder of the
/// measured commit (block and transaction appends, state merges) so that [`CommitTiming::total`]
/// equals the wall-clock commit time.
#[derive(Clone, Copy, Debug, Default)]
pub struct CommitTiming {
    /// The `add_checkpoint` loop: checkpoint-map scans and store inserts, excluding fetches.
    pub checkpoints: Duration,
    /// Awaited `get_frontiers` network fetches in the checkpoint path (held under the lock).
    pub frontiers: Duration,
    /// Merging the located trees into the commitment trees (`insert_tree`, incl. its pruning).
    pub insert_tree: Duration,
    /// Awaited network fetches in shielded-spend detection (transactions and blocks).
    pub spend_fetch: Duration,
    /// The CPU portion of shielded-spend detection (nullifier derivation and matching).
    pub spend_cpu: Duration,
    /// Pruning wallet data no longer needed (`remove_irrelevant_data` and state merges).
    pub cleanup: Duration,
    /// The remaining measured commit time outside the named sub-phases.
    pub other: Duration,
}

impl CommitTiming {
    /// The full wall-clock cost of the commit phase, summed over all sub-phases.
    #[must_use]
    pub fn total(&self) -> Duration {
        self.checkpoints
            + self.frontiers
            + self.insert_tree
            + self.spend_fetch
            + self.spend_cpu
            + self.cleanup
            + self.other
    }
}

/// Wall-clock cost of processing a scanned range, split into its phases.
///
/// Sum the phases with [`ScanTiming::total`] for the batch's full processing time, and pair the
/// total with the range's output counts for a measured throughput. These are values for tuning
/// progress estimates, not chain facts: they vary with hardware, server latency, and contention.
#[derive(Clone, Copy, Debug)]
pub struct ScanTiming {
    /// Fetching the range's tree state and any discovered full transactions.
    pub fetch: Duration,
    /// Trial decryption of the range's compact outputs, the dominant cost.
    pub decryption: Duration,
    /// Constructing the note-commitment (witness) trees.
    pub tree: Duration,
    /// Committing the results to the wallet, split into sub-phases.
    pub commit: CommitTiming,
}

impl ScanTiming {
    /// The full wall-clock cost of processing the range, summed over all phases.
    #[must_use]
    pub fn total(&self) -> Duration {
        self.fetch + self.decryption + self.tree + self.commit.total()
    }
}

/// A committed sync event with its position in the stream.
#[derive(Clone, Debug)]
pub struct SequencedSyncEvent {
    /// Position in the event stream, scoped to the emitter's lifetime. A consumer can use it
    /// to tell whether its live view is current. It carries no chain meaning and cannot be
    /// used to resume the stream after a restart.
    pub seq: u64,
    /// The committed event.
    pub event: SyncEvent,
}

/// Events announced by the sync engine as they are committed to the wallet.
///
/// Events arrive in the order the engine commits them, which differs from chain order under
/// non-linear scanning. Consumers should render the discovered set sorted by height and gate
/// any balance display on contiguous coverage rather than on `seq`.
#[derive(Clone, Debug)]
pub enum SyncEvent {
    /// Emitted once after pre-scan initialisation. Carries the note-commitment totals and the
    /// already-scanned baseline from which a consumer computes its own progress metric.
    SessionStarted {
        /// One block above the fully scanned wallet height at the start of the session.
        sync_start_height: BlockHeight,
        /// Wallet birthday.
        birthday: BlockHeight,
        /// Chain height at the start of the session.
        tip: BlockHeight,
        /// Total sapling note commitments in the birthday..=tip window.
        total_sapling_outputs: u32,
        /// Total orchard note commitments in the birthday..=tip window.
        total_orchard_outputs: u32,
        /// Total ironwood note commitments in the birthday..=tip window.
        total_ironwood_outputs: u32,
        /// Sapling outputs scanned in previous sessions.
        already_scanned_sapling_outputs: u32,
        /// Orchard outputs scanned in previous sessions.
        already_scanned_orchard_outputs: u32,
        /// Ironwood outputs scanned in previous sessions.
        already_scanned_ironwood_outputs: u32,
        /// Blocks scanned in previous sessions.
        already_scanned_blocks: u32,
    },
    /// A batch of blocks was scanned for a keyring that is behind the others, because it was imported
    /// or paused. The totals of [`Self::SessionStarted`] do not include these blocks. If there are new
    /// blocks, the normal scan runs again with another [`Self::SessionStarted`], and this scan then
    /// continues.
    KeyringScanned {
        /// The keyring.
        keyring_id: KeyringId,
        /// The last block that was scanned for it.
        scanned_height: BlockHeight,
        /// The last block to scan.
        end_height: BlockHeight,
    },
    /// A complete snapshot of the scheduler's current chain ranges. This is advisory and is
    /// replaced by the next snapshot after a lagged stream or a later scheduler change.
    ScanPlanUpdated {
        /// Non-overlapping chain ranges with their current scheduler priorities.
        ranges: Vec<ScanRange>,
    },
    /// A batch was handed to a scan worker. Carries the exact output counts of the batch, so
    /// consumers can render an accurate in-flight progress bar against their measured
    /// throughput.
    ///
    /// Advisory rather than committed: a started batch may fail, be retried, or be discarded
    /// by a reorg before it commits. An unpaired `BatchScanStarted` has no durable meaning,
    /// and there is nothing to recover after a lagged stream. The pairing [`Self::RangeScanned`]
    /// carries the same range and counts once the batch commits.
    BatchScanStarted {
        /// The batch's block range.
        range: Range<BlockHeight>,
        /// The priority the range is being scanned with.
        priority: ScanPriority,
        /// Sapling note commitments in the batch.
        sapling_outputs: u32,
        /// Orchard note commitments in the batch.
        orchard_outputs: u32,
        /// Ironwood note commitments in the batch.
        ironwood_outputs: u32,
    },
    /// A batch finished scanning (fetch, decryption, and tree construction) and is now queued
    /// for the single-threaded commit stage. Because commits are serialized under the wallet
    /// lock, the range may wait here while another batch commits.
    ///
    /// Advisory like [`Self::BatchScanStarted`]: it pairs with the eventual
    /// [`Self::BatchCommitStarted`] and [`Self::RangeScanned`] for the same range, and an
    /// unpaired one has no durable meaning.
    BatchScanCompleted {
        /// The batch's block range.
        range: Range<BlockHeight>,
    },
    /// A batch acquired the wallet lock and began committing, ending the wait that follows
    /// [`Self::BatchScanCompleted`].
    ///
    /// Advisory: it precedes the committed [`Self::RangeScanned`] for the same range.
    BatchCommitStarted {
        /// The batch's block range.
        range: Range<BlockHeight>,
    },
    /// A contiguous range was fully scanned and committed. Output counts are tree-size deltas
    /// summed over the batch's scanned blocks.
    RangeScanned {
        /// The committed block range.
        range: Range<BlockHeight>,
        /// The priority the range was scanned with.
        priority: ScanPriority,
        /// Sapling note commitments scanned in this range.
        sapling_outputs: u32,
        /// Orchard note commitments scanned in this range.
        orchard_outputs: u32,
        /// Ironwood note commitments scanned in this range.
        ironwood_outputs: u32,
        /// Wall-clock cost of processing this range, split into phases (fetch, decryption,
        /// tree construction, and commit). Paired with the output counts above its total yields
        /// a measured throughput. See [`ScanTiming`].
        timing: ScanTiming,
    },
    /// A relevant transaction was decrypted and committed.
    /// Hint only: full data is queryable from the wallet by `txid`.
    TxDiscovered {
        /// Transaction ID.
        txid: TxId,
        /// Confirmation status at commit.
        status: ConfirmationStatus,
    },
    /// Wallet data above `reverted_to` was truncated by a reorg. Subscribers must roll back
    /// state derived from events above this height.
    Reorg {
        /// Highest block height that survived the truncation.
        reverted_to: BlockHeight,
    },
    /// The known chain tip advanced. Monotonic across all sources.
    TipMoved {
        /// The new chain tip.
        to: BlockHeight,
    },
}

/// Sequenced, non-blocking sender of [`SequencedSyncEvent`]s.
///
/// Created by the consumer via [`SyncEmitter::new`] and passed to [`crate::sync()`]. Clones
/// share the same channel and sequence counter.
#[derive(Clone)]
pub struct SyncEmitter {
    seq: Arc<AtomicU64>,
    tx: broadcast::Sender<SequencedSyncEvent>,
}

impl SyncEmitter {
    /// Creates an emitter with the given channel capacity, returning it with the root receiver.
    ///
    /// Capacity governs cadence tolerance: how far a subscriber may fall behind before it lags
    /// and must reconcile. See [`crate::config::SyncConfig::event_channel_capacity`].
    #[must_use]
    pub fn new(capacity: usize) -> (Self, broadcast::Receiver<SequencedSyncEvent>) {
        let (tx, rx) = broadcast::channel(capacity);
        (
            Self {
                seq: Arc::new(AtomicU64::new(0)),
                tx,
            },
            rx,
        )
    }

    /// Creates a new receiver for the live event stream.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SequencedSyncEvent> {
        self.tx.subscribe()
    }

    /// Non-blocking. `send` errors only when there are no live receivers, in which case the
    /// event is dropped.
    pub(crate) fn emit(&self, event: SyncEvent) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let _no_receivers = self.tx.send(SequencedSyncEvent { seq, event });
    }

    pub(crate) fn emit_all(&self, events: impl IntoIterator<Item = SyncEvent>) {
        for event in events {
            self.emit(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn height(h: u32) -> BlockHeight {
        BlockHeight::from_u32(h)
    }

    #[test]
    fn seq_strictly_increasing() {
        let (emitter, mut rx) = SyncEmitter::new(16);
        for h in 1..=5 {
            emitter.emit(SyncEvent::TipMoved { to: height(h) });
        }
        let mut last_seq = None;
        while let Ok(event) = rx.try_recv() {
            if let Some(last) = last_seq {
                assert!(event.seq > last);
            }
            last_seq = Some(event.seq);
        }
        assert_eq!(last_seq, Some(4));
    }

    #[test]
    fn emit_without_receivers_is_dropped() {
        let (emitter, rx) = SyncEmitter::new(4);
        drop(rx);
        emitter.emit(SyncEvent::TipMoved { to: height(1) });
    }

    #[test]
    fn lagged_subscriber_fast_forwards() {
        let (emitter, mut rx) = SyncEmitter::new(2);
        for h in 1..=5 {
            emitter.emit(SyncEvent::TipMoved { to: height(h) });
        }
        match rx.try_recv() {
            Err(broadcast::error::TryRecvError::Lagged(n)) => assert_eq!(n, 3),
            other => panic!("expected lag, got: {other:?}"),
        }
        // fast-forwarded to the oldest retained event
        let event = rx.try_recv().expect("retained event");
        assert_eq!(event.seq, 3);
    }

    #[test]
    fn range_scanned_carries_measured_timing() {
        let (emitter, mut rx) = SyncEmitter::new(16);
        let timing = ScanTiming {
            fetch: Duration::from_millis(50),
            decryption: Duration::from_millis(600),
            tree: Duration::from_millis(80),
            commit: CommitTiming {
                insert_tree: Duration::from_millis(12),
                spend_cpu: Duration::from_millis(8),
                ..CommitTiming::default()
            },
        };
        emitter.emit(SyncEvent::RangeScanned {
            range: height(100)..height(200),
            priority: ScanPriority::Historic,
            sapling_outputs: 4_096,
            orchard_outputs: 2_048,
            ironwood_outputs: 1_024,
            timing,
        });
        match rx.try_recv().expect("retained event").event {
            SyncEvent::RangeScanned { timing, .. } => {
                assert_eq!(timing.decryption, Duration::from_millis(600));
                assert_eq!(timing.commit.total(), Duration::from_millis(20));
                assert_eq!(timing.total(), Duration::from_millis(750));
            }
            event => panic!("expected RangeScanned, got: {event:?}"),
        }
    }
}
