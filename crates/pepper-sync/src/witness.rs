//! Module for structs and types associated with witness construction

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use chain_router::chain::TreeState;
use incrementalmerkletree::{Address, Hashable, Level, Position, Retention, frontier::Frontier};
use orchard::tree::MerkleHashOrchard;
use shardtree::LocatedPrunableTree;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::BlockHeight;

use crate::sync::SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE;

#[cfg(not(feature = "darkside_test"))]
use {
    crate::error::ServerError, chain_router::chain::SubtreeRoot, shardtree::store::ShardStore,
    subtle::CtOption,
};

pub(crate) use ekdromos_common::wallet::SHARD_HEIGHT;

/// Required data for updating [`shardtree::ShardTree`]
#[derive(Debug)]
pub(crate) struct WitnessData {
    pub(crate) sapling_initial_position: Position,
    pub(crate) orchard_initial_position: Position,
    pub(crate) ironwood_initial_position: Position,
    pub(crate) sapling_leaves_and_retentions: Vec<(sapling_crypto::Node, Retention<BlockHeight>)>,
    pub(crate) orchard_leaves_and_retentions: Vec<(MerkleHashOrchard, Retention<BlockHeight>)>,
    pub(crate) ironwood_leaves_and_retentions: Vec<(MerkleHashOrchard, Retention<BlockHeight>)>,
}

impl WitnessData {
    /// Creates new `WitnessData`
    pub(crate) fn new(
        sapling_initial_position: Position,
        orchard_initial_position: Position,
        ironwood_initial_position: Position,
    ) -> Self {
        WitnessData {
            sapling_initial_position,
            orchard_initial_position,
            ironwood_initial_position,
            sapling_leaves_and_retentions: Vec::new(),
            orchard_leaves_and_retentions: Vec::new(),
            ironwood_leaves_and_retentions: Vec::new(),
        }
    }
}

/// Located prunable tree data built from nodes and retentions during scanning for insertion into the shard store.
#[derive(Debug)]
pub struct LocatedTreeData<H> {
    pub(crate) subtree: LocatedPrunableTree<H>,
    pub(crate) checkpoints: BTreeMap<BlockHeight, Position>,
}

pub(crate) fn build_located_trees<H>(
    initial_position: Position,
    leaves_and_retentions: Vec<(H, Retention<BlockHeight>)>,
    located_tree_size: usize,
) -> Vec<LocatedTreeData<H>>
where
    H: Copy + PartialEq + incrementalmerkletree::Hashable + Sync + Send,
{
    let (sender, receiver) = crossbeam_channel::unbounded();
    rayon::scope_fifo(|scope| {
        for (i, chunk) in leaves_and_retentions.chunks(located_tree_size).enumerate() {
            let sender = sender.clone();
            scope.spawn_fifo(move |_scope| {
                let start_position = initial_position + ((i * located_tree_size) as u64);
                let tree = LocatedPrunableTree::from_iter(
                    start_position..(start_position + chunk.len() as u64),
                    incrementalmerkletree::Level::from(SHARD_HEIGHT),
                    chunk.iter().copied(),
                );
                let _ignore_error = sender.send(tree);
            });
        }
    });
    drop(sender);

    let mut located_tree_data = Vec::new();
    for tree in receiver.iter().flatten() {
        located_tree_data.push(LocatedTreeData {
            subtree: tree.subtree,
            checkpoints: tree.checkpoints,
        });
    }

    located_tree_data
}

#[cfg(not(feature = "darkside_test"))]
pub(crate) fn add_subtree_roots<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    subtree_root_start_index: usize,
    subtree_roots: Vec<SubtreeRoot>,
    shard_tree: &mut shardtree::ShardTree<S, DEPTH, SHARD_HEIGHT>,
) -> Result<(), ServerError>
where
    S: ShardStore<
            H: incrementalmerkletree::Hashable + Clone + PartialEq + FromBytes,
            CheckpointId: Clone + Ord + std::fmt::Debug,
            Error = std::convert::Infallible,
        >,
{
    for (index, tree_root) in subtree_roots.into_iter().enumerate() {
        let node = <S::H as FromBytes>::from_bytes(tree_root.root)
            .into_option()
            .ok_or(ServerError::InvalidSubtreeRoot)?;
        let shard = LocatedPrunableTree::with_root_value(
            incrementalmerkletree::Address::from_parts(
                incrementalmerkletree::Level::new(SHARD_HEIGHT),
                (subtree_root_start_index + index) as u64,
            ),
            (node, shardtree::RetentionFlags::EPHEMERAL),
        );
        shard_tree.store_mut().put_shard(shard).expect("infallible");
    }

    Ok(())
}

/// Allows generic construction of a shardtree node from raw byte representation
#[cfg(not(feature = "darkside_test"))]
pub(crate) trait FromBytes
where
    Self: Sized,
{
    fn from_bytes(array: [u8; 32]) -> CtOption<Self>;
}

#[cfg(not(feature = "darkside_test"))]
impl FromBytes for orchard::tree::MerkleHashOrchard {
    fn from_bytes(array: [u8; 32]) -> CtOption<Self> {
        Self::from_bytes(&array)
    }
}

#[cfg(not(feature = "darkside_test"))]
impl FromBytes for sapling_crypto::Node {
    fn from_bytes(array: [u8; 32]) -> CtOption<Self> {
        Self::from_bytes(array)
    }
}

/// Whether `shard_tree` has a checkpoint above `height`, or note commitments above its checkpoint at `height` in the
/// same shard. The roots of later shards come from the server and do not count.
pub(crate) fn is_ahead<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    shard_tree: &shardtree::ShardTree<S, DEPTH, SHARD_HEIGHT>,
    height: BlockHeight,
) -> bool
where
    S: shardtree::store::ShardStore<
            H: Hashable + Clone + PartialEq,
            CheckpointId = BlockHeight,
            Error = std::convert::Infallible,
        >,
{
    let store = shard_tree.store();
    if store.max_checkpoint_id().expect("infallible") > Some(height) {
        return true;
    }
    let Some(checkpoint) = store.get_checkpoint(&height).expect("infallible") else {
        return false;
    };
    let position = checkpoint.position();
    let shard_address = Address::above_position(
        Level::from(SHARD_HEIGHT),
        position.unwrap_or(Position::from(0)),
    );

    store
        .get_shard(shard_address)
        .expect("infallible")
        .and_then(|shard| shard.max_position())
        > position
}

/// Whether `leaves` appended to `start` give the root of `end`.
pub(crate) fn frontier_reaches<H, const DEPTH: u8>(
    start: &Frontier<H, DEPTH>,
    leaves: &[(H, Retention<BlockHeight>)],
    end: &Frontier<H, DEPTH>,
) -> bool
where
    H: Hashable + Clone + PartialEq,
{
    let mut frontier = start.clone();
    leaves.iter().all(|(leaf, _)| frontier.append(leaf.clone())) && frontier.root() == end.root()
}

/// The final note commitment tree state for each shielded pool, as of a particular block height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frontiers {
    block_height: BlockHeight,
    block_hash: BlockHash,
    final_sapling_tree:
        Frontier<sapling_crypto::Node, { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH }>,
    final_orchard_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
    final_ironwood_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
}

#[allow(dead_code)]
impl Frontiers {
    /// Construct a new empty chain state.
    pub(crate) fn empty(block_height: BlockHeight, block_hash: BlockHash) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree: Frontier::empty(),
            final_orchard_tree: Frontier::empty(),
            final_ironwood_tree: Frontier::empty(),
        }
    }

    pub(crate) fn new(
        block_height: BlockHeight,
        block_hash: BlockHash,
        final_sapling_tree: Frontier<
            sapling_crypto::Node,
            { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH },
        >,
        final_orchard_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
        final_ironwood_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    ) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree,
            final_orchard_tree,
            final_ironwood_tree,
        }
    }

    /// Returns the block height to which this chain state applies.
    pub(crate) fn block_height(&self) -> BlockHeight {
        self.block_height
    }

    pub(crate) fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// Returns the frontier of the Sapling note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    pub(crate) fn final_sapling_tree(
        &self,
    ) -> &Frontier<sapling_crypto::Node, { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH }> {
        &self.final_sapling_tree
    }

    /// Returns the frontier of the Orchard note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    pub(crate) fn final_orchard_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_orchard_tree
    }

    /// Returns the frontier of the Ironwood note commitment tree as of the end of the block at
    /// [`Self::block_height`]. Empty pre-activation, and also when the server
    /// does not serve the ironwood tree state yet.
    pub(crate) fn final_ironwood_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_ironwood_tree
    }
}

impl From<TreeState> for Frontiers {
    fn from(value: TreeState) -> Self {
        Frontiers::new(
            value.height,
            value.hash,
            value.sapling,
            value.orchard,
            value.ironwood,
        )
    }
}

// checkpoints are held for the top SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE blocks of the chain only: a re-org is
// measured from the chain height and a spend anchors close to it, so no anchor or truncation needs a checkpoint
// below this window once the chain tip is scanned.
fn checkpoint_range(
    block_range: &Range<BlockHeight>,
    chain_height: BlockHeight,
) -> Range<BlockHeight> {
    let window_start = chain_height.saturating_sub(SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE - 1);

    std::cmp::max(block_range.start, window_start)..block_range.end
}

// the blocks of `block_range`, one batch of a scan task, the shard trees hold a checkpoint for: the blocks inside
// the rolling window hanging from `chain_height`, and the batch's last block, so a session stopped after this
// batch anchors a spend there. the scan places a leaf checkpoint on these blocks and on no other, and the shard
// tree update adds a checkpoint to every tree the block leaves unchanged.
pub(crate) fn checkpoint_heights(
    block_range: &Range<BlockHeight>,
    chain_height: BlockHeight,
) -> BTreeSet<BlockHeight> {
    let window = checkpoint_range(block_range, chain_height);
    let mut heights = (u32::from(window.start)..u32::from(window.end))
        .map(BlockHeight::from_u32)
        .collect::<BTreeSet<_>>();
    heights.insert(block_range.end - 1);

    heights
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN_HEIGHT: u32 = 20_000;
    const WINDOW_START: u32 = CHAIN_HEIGHT - SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE + 1;

    fn heights(block_range: Range<u32>) -> Vec<u32> {
        checkpoint_heights(
            &(BlockHeight::from_u32(block_range.start)..BlockHeight::from_u32(block_range.end)),
            BlockHeight::from_u32(CHAIN_HEIGHT),
        )
        .into_iter()
        .map(u32::from)
        .collect()
    }

    #[test]
    fn a_batch_inside_the_window_checkpoints_every_block_from_the_window_start() {
        let range = WINDOW_START - 10..WINDOW_START + 10;

        assert_eq!(
            heights(range.clone()),
            (WINDOW_START..range.end).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_batch_at_the_chain_tip_checkpoints_the_whole_window() {
        let range = WINDOW_START - 10..CHAIN_HEIGHT + 1;

        let heights = heights(range);
        assert_eq!(
            heights.len(),
            SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize
        );
        assert_eq!(heights.first(), Some(&WINDOW_START));
        assert_eq!(heights.last(), Some(&CHAIN_HEIGHT));
    }

    #[test]
    fn a_batch_below_the_window_checkpoints_its_last_block_only() {
        let range = WINDOW_START - 2_000..WINDOW_START - 1_000;

        assert_eq!(heights(range.clone()), vec![range.end - 1]);
    }

    fn frontier(
        leaves: &[(MerkleHashOrchard, Retention<BlockHeight>)],
    ) -> Frontier<MerkleHashOrchard, 32> {
        let mut frontier = Frontier::empty();
        for (leaf, _) in leaves {
            frontier.append(*leaf);
        }
        frontier
    }

    #[test]
    fn frontier_reaches_the_end_only_with_the_exact_leaves() {
        let leaves = crate::bench_support::synthetic_orchard_leaves(2, 6, &[]);
        let (start, end) = (frontier(&leaves[..2]), frontier(&leaves));
        let range = &leaves[2..];
        assert!(frontier_reaches(&start, range, &end));

        let hidden = [&range[..1], &range[2..]].concat();
        assert!(!frontier_reaches(&start, &hidden, &end));

        let added = [range, &leaves[..1]].concat();
        assert!(!frontier_reaches(&start, &added, &end));

        let mut swapped = range.to_vec();
        swapped.swap(0, 1);
        assert!(!frontier_reaches(&start, &swapped, &end));

        assert!(!frontier_reaches(&Frontier::empty(), range, &end));
        assert!(!frontier_reaches(&start, &[], &end));
        assert!(frontier_reaches(&end, &[], &end));
    }

    #[test]
    fn only_commitments_after_the_checkpoint_in_its_shard_are_ahead() {
        use shardtree::{RetentionFlags, ShardTree, store::memory::MemoryShardStore};

        let checkpoint_height = BlockHeight::from_u32(10);
        let leaf = |byte: u8| sapling_crypto::Node::from_bytes([byte; 32]).unwrap();
        let mut tree = ShardTree::<MemoryShardStore<_, BlockHeight>, 32, SHARD_HEIGHT>::new(
            MemoryShardStore::empty(),
            10,
        );
        assert!(!is_ahead(&tree, checkpoint_height));
        tree.append(
            leaf(1),
            Retention::Checkpoint {
                id: checkpoint_height,
                marking: incrementalmerkletree::Marking::None,
            },
        )
        .unwrap();
        assert!(!is_ahead(&tree, checkpoint_height));
        assert!(is_ahead(&tree, checkpoint_height - 1));

        let later_shard = LocatedPrunableTree::with_root_value(
            Address::from_parts(Level::from(SHARD_HEIGHT), 1),
            (leaf(2), RetentionFlags::EPHEMERAL),
        );
        tree.store_mut().put_shard(later_shard).unwrap();
        assert!(!is_ahead(&tree, checkpoint_height));

        tree.store_mut().truncate_shards(1).unwrap();
        tree.append(leaf(3), Retention::Ephemeral).unwrap();
        assert!(is_ahead(&tree, checkpoint_height));
    }
}
