//! Synthetic workloads for measuring the scan and commit paths offline.
//!
//! Gated behind the `test-features` feature so the `benches/` Criterion targets (separate
//! compilation units) can use it, and available to in-crate tests under `cfg(test)`. The commit
//! driver calls the same [`crate::wallet::traits::insert_located_trees`] the engine uses, so a
//! measured workload exercises the real code.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use incrementalmerkletree::{Marking, Position, Retention};
use orchard::tree::MerkleHashOrchard;
use sapling_crypto::Node;
use zcash_protocol::consensus::BlockHeight;

use crate::wallet::ShardTrees;
use crate::wallet::traits::insert_located_trees;
use crate::witness::build_located_trees;

/// Located-tree chunk size matching `Maximum` performance level.
pub const MAXIMUM_LOCATED_TREE_SIZE: usize = 4096;

/// Wall-clock split of a synthetic commit, mirroring the live `ScanTiming` `tree`/`commit`
/// breakdown.
#[derive(Clone, Copy, Debug, Default)]
pub struct CommitTiming {
    /// Time spent in [`build_located_trees`] (the `tree` phase live).
    pub tree_build: Duration,
    /// Time spent merging the located trees and pruning (the `insert_tree` sub-phase live).
    pub insert: Duration,
}

/// Builds `outputs` distinct Sapling leaves spread across `blocks`, marked at `marked` and checkpointed at each block's last leaf.
#[must_use]
pub fn synthetic_sapling_leaves(
    blocks: u32,
    outputs: u32,
    marked: &[u32],
) -> Vec<(Node, Retention<BlockHeight>)> {
    synthetic_leaves(blocks, outputs, marked, |position| {
        Node::from_bytes(distinct_field_bytes(position))
            .into_option()
            .expect("small counter is a canonical field element")
    })
}

/// The orchard counterpart of [`synthetic_sapling_leaves`].
#[must_use]
pub fn synthetic_orchard_leaves(
    blocks: u32,
    outputs: u32,
    marked: &[u32],
) -> Vec<(MerkleHashOrchard, Retention<BlockHeight>)> {
    synthetic_leaves(blocks, outputs, marked, |position| {
        MerkleHashOrchard::from_bytes(&distinct_field_bytes(position))
            .into_option()
            .expect("small counter is a canonical field element")
    })
}

fn distinct_field_bytes(position: u32) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&position.to_le_bytes());
    bytes
}

fn synthetic_leaves<L>(
    blocks: u32,
    outputs: u32,
    marked: &[u32],
    make_leaf: impl Fn(u32) -> L,
) -> Vec<(L, Retention<BlockHeight>)> {
    let marked: HashSet<u32> = marked.iter().copied().collect();
    let blocks = blocks.max(1);
    let mut leaves = Vec::with_capacity(outputs as usize);
    let mut position = 0u32;
    for block in 1..=blocks {
        let count = outputs / blocks + u32::from(block <= outputs % blocks);
        let block_start = leaves.len();
        for _ in 0..count {
            let retention = if marked.contains(&position) {
                Retention::Marked
            } else {
                Retention::Ephemeral
            };
            leaves.push((make_leaf(position), retention));
            position += 1;
        }
        // Checkpoint each non-empty block's last leaf.
        if leaves.len() > block_start {
            let (_, retention) = leaves.last_mut().expect("block is non-empty");
            *retention = match retention {
                Retention::Marked => Retention::Checkpoint {
                    id: BlockHeight::from_u32(block),
                    marking: Marking::Marked,
                },
                _ => Retention::Checkpoint {
                    id: BlockHeight::from_u32(block),
                    marking: Marking::None,
                },
            };
        }
    }
    leaves
}

/// Builds and inserts located trees for both pools starting at `sapling_position` and `orchard_position`, returning split timings.
pub fn commit_batch(
    shard_trees: &mut ShardTrees,
    sapling_leaves: Vec<(Node, Retention<BlockHeight>)>,
    orchard_leaves: Vec<(MerkleHashOrchard, Retention<BlockHeight>)>,
    sapling_position: u64,
    orchard_position: u64,
    located_tree_size: usize,
) -> CommitTiming {
    let build_started = Instant::now();
    let sapling_located = build_located_trees(
        Position::from(sapling_position),
        sapling_leaves,
        located_tree_size,
    );
    let orchard_located = build_located_trees(
        Position::from(orchard_position),
        orchard_leaves,
        located_tree_size,
    );
    let tree_build = build_started.elapsed();

    let insert_started = Instant::now();
    insert_located_trees(&mut shard_trees.sapling, sapling_located).expect("sapling insert");
    insert_located_trees(&mut shard_trees.orchard, orchard_located).expect("orchard insert");
    let insert = insert_started.elapsed();

    CommitTiming { tree_build, insert }
}

/// Commits a marks-free batch to advance both pools to a mid-shard position, reproducing the
/// growing-shard condition before a timed batch. Returns the per-pool leaf count committed, to be
/// passed as the next batch's positions. Assumes a freshly created [`ShardTrees`].
pub fn prefill_shard(
    shard_trees: &mut ShardTrees,
    blocks: u32,
    outputs: u32,
    located_tree_size: usize,
) -> (u64, u64) {
    let sapling = synthetic_sapling_leaves(blocks, outputs, &[]);
    let orchard = synthetic_orchard_leaves(blocks, outputs, &[]);
    let positions = (sapling.len() as u64, orchard.len() as u64);
    commit_batch(shard_trees, sapling, orchard, 0, 0, located_tree_size);
    positions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "checkpoint window insert timing, run with --release --ignored --nocapture"]
    fn insert_against_a_held_checkpoint_window() {
        for held in [
            100u32,
            crate::sync::SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE,
        ] {
            for batch_blocks in [300u32, 1] {
                let mut trees = ShardTrees::new();
                let (sapling_pos, orchard_pos) =
                    prefill_shard(&mut trees, held, held * 10, MAXIMUM_LOCATED_TREE_SIZE);
                let sapling = synthetic_sapling_leaves(batch_blocks, 3_000, &[]);
                let orchard = synthetic_orchard_leaves(batch_blocks, 3_000, &[]);
                let timing = commit_batch(
                    &mut trees,
                    sapling,
                    orchard,
                    sapling_pos,
                    orchard_pos,
                    MAXIMUM_LOCATED_TREE_SIZE,
                );
                println!(
                    "held {held} checkpoints, batch of {batch_blocks} blocks: tree_build={:?} insert={:?}",
                    timing.tree_build, timing.insert,
                );
            }
        }
    }

    #[test]
    fn commit_produces_valid_tree() {
        let marks = [10u32, 50, 120];
        let mut trees = ShardTrees::new();
        let sapling = synthetic_sapling_leaves(50, 200, &marks);
        let orchard = synthetic_orchard_leaves(50, 200, &marks);
        commit_batch(
            &mut trees,
            sapling,
            orchard,
            0,
            0,
            MAXIMUM_LOCATED_TREE_SIZE,
        );

        assert!(
            trees
                .sapling
                .root_at_checkpoint_depth(Some(0))
                .expect("root")
                .is_some(),
            "sapling tree should have a root"
        );
        for mark in marks {
            assert!(
                trees
                    .sapling
                    .witness_at_checkpoint_depth(Position::from(u64::from(mark)), 0)
                    .expect("witness query")
                    .is_some(),
                "marked sapling position {mark} should be witnessable"
            );
            assert!(
                trees
                    .orchard
                    .witness_at_checkpoint_depth(Position::from(u64::from(mark)), 0)
                    .expect("witness query")
                    .is_some(),
                "marked orchard position {mark} should be witnessable"
            );
        }
    }

    #[test]
    fn commit_is_deterministic() {
        let marks = [3u32, 17, 99];
        let root = |()| {
            let mut trees = ShardTrees::new();
            let sapling = synthetic_sapling_leaves(60, 250, &marks);
            let orchard = synthetic_orchard_leaves(60, 250, &marks);
            commit_batch(
                &mut trees,
                sapling,
                orchard,
                0,
                0,
                MAXIMUM_LOCATED_TREE_SIZE,
            );
            (
                trees
                    .sapling
                    .root_at_checkpoint_depth(Some(0))
                    .expect("root"),
                trees
                    .orchard
                    .root_at_checkpoint_depth(Some(0))
                    .expect("root"),
            )
        };
        assert_eq!(root(()), root(()), "commit should be deterministic");
    }
}
