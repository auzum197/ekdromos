use std::{
    cmp,
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    time::Duration,
};

use crate::keys::KeyringAccountId;
use chain_router::{
    SourceError,
    chain::{BlockNullifiers, CompactAction, CompactBlock, CompactOutputDescription},
};
use incrementalmerkletree::{Marking, Position, Retention};
use orchard::tree::MerkleHashOrchard;
use sapling_crypto::Node;
use tokio::sync::mpsc;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_note_encryption::Domain;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{self, BlockHeight};

use crate::{
    client::{self, FetchRequest},
    engine::WalletBlockOps as _,
    error::{ContinuityError, ScanError, ServerError},
    keys::{KeyId, ScanningKeyOps, ScanningKeys},
    sync::{ScanPriority, ScanRange},
    utils::{
        get_compact_block_hash, get_compact_block_height, get_compact_block_prev_hash,
        get_compact_tx_txid,
    },
    wallet::{NullifierMap, OutputId, ScanTarget, TreeBounds, WalletBlock},
    witness::WitnessData,
};

#[cfg(not(feature = "darkside_test"))]
use zcash_protocol::{PoolType, ShieldedPool};

use self::runners::{BatchRunners, DecryptedOutput};

use super::{DecryptedNoteData, InitialScanData, ScanData, ScanResults, collect_nullifiers};

mod runners;

pub(super) fn scan_compact_blocks<P>(
    compact_blocks: Vec<CompactBlock>,
    consensus_parameters: &P,
    ufvks: &HashMap<KeyringAccountId, UnifiedFullViewingKey>,
    initial_scan_data: InitialScanData,
    trial_decrypt_task_size: usize,
    checkpoint_heights: &BTreeSet<BlockHeight>,
) -> Result<ScanData, ScanError>
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    check_continuity(
        &compact_blocks,
        initial_scan_data.start_seam_block.as_ref(),
        initial_scan_data.end_seam_block.as_ref(),
    )?;

    let scanning_keys = ScanningKeys::from_account_ufvks(ufvks.clone());
    let mut runners = trial_decrypt(
        consensus_parameters,
        &scanning_keys,
        &compact_blocks,
        trial_decrypt_task_size,
    )?;

    let mut wallet_blocks: BTreeMap<BlockHeight, WalletBlock> = BTreeMap::new();
    let mut nullifiers = NullifierMap::new();
    let mut decrypted_scan_targets = BTreeSet::new();
    let mut decrypted_note_data = DecryptedNoteData::new();
    let mut witness_data = WitnessData::new(
        Position::from(u64::from(initial_scan_data.sapling_initial_tree_size)),
        Position::from(u64::from(initial_scan_data.orchard_initial_tree_size)),
        Position::from(u64::from(initial_scan_data.ironwood_initial_tree_size)),
    );
    let mut sapling_initial_tree_size;
    let mut orchard_initial_tree_size;
    let mut ironwood_initial_tree_size;
    let mut sapling_final_tree_size = initial_scan_data.sapling_initial_tree_size;
    let mut orchard_final_tree_size = initial_scan_data.orchard_initial_tree_size;
    let mut ironwood_final_tree_size = initial_scan_data.ironwood_initial_tree_size;
    for block in &compact_blocks {
        sapling_initial_tree_size = sapling_final_tree_size;
        orchard_initial_tree_size = orchard_final_tree_size;
        ironwood_initial_tree_size = ironwood_final_tree_size;

        let block_height = get_compact_block_height(block);

        for transaction in &block.transactions {
            let incoming_sapling_outputs = runners.sapling.collect_results(
                get_compact_block_hash(block),
                get_compact_tx_txid(transaction),
            );
            let incoming_orchard_outputs = runners.orchard.collect_results(
                get_compact_block_hash(block),
                get_compact_tx_txid(transaction),
            );
            let incoming_ironwood_outputs = runners.ironwood.collect_results(
                get_compact_block_hash(block),
                get_compact_tx_txid(transaction),
            );

            // gather the txids of all transactions relevant to the wallet
            // the edge case of transactions that this capability created but did not receive change
            // or create outgoing data is handled when the nullifiers are added and linked
            for output_id in incoming_sapling_outputs.keys() {
                decrypted_scan_targets.insert(ScanTarget {
                    block_height,
                    txid: output_id.txid(),
                    narrow_scan_area: false,
                });
            }
            for output_id in incoming_orchard_outputs.keys() {
                decrypted_scan_targets.insert(ScanTarget {
                    block_height,
                    txid: output_id.txid(),
                    narrow_scan_area: false,
                });
            }
            for output_id in incoming_ironwood_outputs.keys() {
                decrypted_scan_targets.insert(ScanTarget {
                    block_height,
                    txid: output_id.txid(),
                    narrow_scan_area: false,
                });
            }

            collect_nullifiers(
                &mut nullifiers,
                get_compact_block_height(block),
                transaction,
            );

            witness_data.sapling_leaves_and_retentions.extend(
                calculate_sapling_leaves_and_retentions(
                    &transaction.outputs,
                    &incoming_sapling_outputs,
                ),
            );
            witness_data.orchard_leaves_and_retentions.extend(
                calculate_orchard_leaves_and_retentions(
                    &transaction.actions,
                    &incoming_orchard_outputs,
                ),
            );
            witness_data.ironwood_leaves_and_retentions.extend(
                calculate_orchard_leaves_and_retentions(
                    &transaction.ironwood_actions,
                    &incoming_ironwood_outputs,
                ),
            );

            calculate_nullifiers_and_positions(
                sapling_final_tree_size,
                &scanning_keys.sapling,
                &incoming_sapling_outputs,
                &mut decrypted_note_data.sapling_nullifiers_and_positions,
            );
            calculate_nullifiers_and_positions(
                orchard_final_tree_size,
                &scanning_keys.orchard,
                &incoming_orchard_outputs,
                &mut decrypted_note_data.orchard_nullifiers_and_positions,
            );
            calculate_nullifiers_and_positions(
                ironwood_final_tree_size,
                &scanning_keys.ironwood,
                &incoming_ironwood_outputs,
                &mut decrypted_note_data.ironwood_nullifiers_and_positions,
            );

            sapling_final_tree_size += u32::try_from(transaction.outputs.len())
                .expect("should not be more than 2^32 outputs in a transaction");
            orchard_final_tree_size += u32::try_from(transaction.actions.len())
                .expect("should not be more than 2^32 outputs in a transaction");
            ironwood_final_tree_size += u32::try_from(transaction.ironwood_actions.len())
                .expect("should not be more than 2^32 outputs in a transaction");
        }

        // a checkpoint on any other block would be built, inserted and pruned from the shard tree for nothing
        if checkpoint_heights.contains(&block_height) {
            set_checkpoint_retentions(
                block_height,
                &mut witness_data.sapling_leaves_and_retentions,
            );
            set_checkpoint_retentions(
                block_height,
                &mut witness_data.orchard_leaves_and_retentions,
            );
            set_checkpoint_retentions(
                block_height,
                &mut witness_data.ironwood_leaves_and_retentions,
            );
        }

        let wallet_block = WalletBlock::from_parts(
            get_compact_block_height(block),
            get_compact_block_hash(block),
            get_compact_block_prev_hash(block),
            block.time,
            block.transactions.iter().map(get_compact_tx_txid).collect(),
            TreeBounds {
                sapling_initial_tree_size,
                sapling_final_tree_size,
                orchard_initial_tree_size,
                orchard_final_tree_size,
                ironwood_initial_tree_size,
                ironwood_final_tree_size,
            },
        );

        check_tree_size(block, &wallet_block)?;

        wallet_blocks.insert(wallet_block.block_height(), wallet_block);
    }

    Ok(ScanData {
        nullifiers,
        wallet_blocks,
        decrypted_scan_targets,
        decrypted_note_data,
        witness_data,
    })
}

pub(crate) fn trial_decrypt<P>(
    consensus_parameters: &P,
    scanning_keys: &ScanningKeys,
    compact_blocks: &[CompactBlock],
    trial_decrypt_task_size: usize,
) -> Result<BatchRunners<(), (), ()>, ScanError>
where
    P: consensus::Parameters + Send + 'static,
{
    let mut runners = BatchRunners::<(), (), ()>::for_keys(trial_decrypt_task_size, scanning_keys);
    for block in compact_blocks {
        runners.add_block(consensus_parameters, block.clone());
    }
    runners.flush();

    Ok(runners)
}

/// Checks height and hash continuity of a batch of compact blocks.
///
/// If available, also checks continuity with the blocks adjacent to the `compact_blocks` forming the start and end
/// seams of the scan ranges.
fn check_continuity(
    compact_blocks: &[CompactBlock],
    start_seam_block: Option<&WalletBlock>,
    end_seam_block: Option<&WalletBlock>,
) -> Result<(), ContinuityError> {
    let mut prev_height: Option<BlockHeight> = None;
    let mut prev_hash: Option<BlockHash> = None;

    if let Some(start_seam_block) = start_seam_block {
        prev_height = Some(start_seam_block.block_height());
        prev_hash = Some(start_seam_block.block_hash());
    }

    for block in compact_blocks {
        if let Some(prev_height) = prev_height
            && get_compact_block_height(block) != prev_height + 1
        {
            return Err(ContinuityError::HeightDiscontinuity {
                height: get_compact_block_height(block),
                previous_block_height: prev_height,
            });
        }

        if let Some(prev_hash) = prev_hash
            && get_compact_block_prev_hash(block) != prev_hash
        {
            return Err(ContinuityError::HashDiscontinuity {
                height: get_compact_block_height(block),
                prev_hash: get_compact_block_prev_hash(block),
                previous_block_hash: prev_hash,
            });
        }

        prev_height = Some(get_compact_block_height(block));
        prev_hash = Some(get_compact_block_hash(block));
    }

    if let Some(end_seam_block) = end_seam_block {
        let prev_height = prev_height.expect("compact blocks should not be empty");
        if end_seam_block.block_height() != prev_height + 1 {
            return Err(ContinuityError::HeightDiscontinuity {
                height: end_seam_block.block_height(),
                previous_block_height: prev_height,
            });
        }

        let prev_hash = prev_hash.expect("compact blocks should not be empty");
        if end_seam_block.prev_hash() != prev_hash {
            return Err(ContinuityError::HashDiscontinuity {
                height: end_seam_block.block_height(),
                prev_hash: end_seam_block.prev_hash(),
                previous_block_hash: prev_hash,
            });
        }
    }

    Ok(())
}

fn check_tree_size(
    compact_block: &CompactBlock,
    wallet_block: &WalletBlock,
) -> Result<(), ScanError> {
    if let Some(tree_sizes) = &compact_block.tree_sizes {
        if tree_sizes.sapling != wallet_block.tree_bounds().sapling_final_tree_size {
            #[cfg(feature = "darkside_test")]
            {
                tracing::error!(
                    "darkside compact block sapling tree size incorrect.\nwallet block: {}\ncompact_block: {}",
                    wallet_block.tree_bounds().sapling_final_tree_size,
                    compact_block
                        .tree_sizes
                        .expect("should exist in this scope")
                        .sapling
                );
                return Ok(());
            }

            #[cfg(not(feature = "darkside_test"))]
            return Err(ScanError::IncorrectTreeSize {
                shielded_protocol: PoolType::Shielded(ShieldedPool::Sapling),
                block_metadata_size: tree_sizes.sapling,
                calculated_size: wallet_block.tree_bounds().sapling_final_tree_size,
            });
        }
        if tree_sizes.orchard != wallet_block.tree_bounds().orchard_final_tree_size {
            #[cfg(feature = "darkside_test")]
            {
                tracing::error!(
                    "darkside compact block orchard tree size incorrect.\nwallet block: {}\ncompact_block: {}",
                    wallet_block.tree_bounds().orchard_final_tree_size,
                    compact_block
                        .tree_sizes
                        .expect("should exist in this scope")
                        .orchard
                );
                return Ok(());
            }

            #[cfg(not(feature = "darkside_test"))]
            return Err(ScanError::IncorrectTreeSize {
                shielded_protocol: PoolType::Shielded(ShieldedPool::Orchard),
                block_metadata_size: tree_sizes.orchard,
                calculated_size: wallet_block.tree_bounds().orchard_final_tree_size,
            });
        }
        // Ironwood tolerates a zero on either side while parts of the ecosystem
        // do not serve ironwood data (wallet blocks synced before ironwood
        // tracking carry zero sizes, and servers without support send zero
        // metadata against real actions): warn instead of failing sync until
        // ironwood serving is universal. Two nonzero sizes disagreeing is
        // neither of those cases: both sides are actively tracking the pool, so
        // the mismatch is corruption and is rejected exactly as for the other
        // pools.
        let metadata_size = tree_sizes.ironwood;
        let calculated_size = wallet_block.tree_bounds().ironwood_final_tree_size;
        if metadata_size != 0 && calculated_size != 0 && metadata_size != calculated_size {
            #[cfg(feature = "darkside_test")]
            {
                tracing::error!(
                    "darkside compact block ironwood tree size incorrect.\nwallet block: {calculated_size}\ncompact_block: {metadata_size}",
                );
                return Ok(());
            }

            #[cfg(not(feature = "darkside_test"))]
            return Err(ScanError::IncorrectTreeSize {
                shielded_protocol: PoolType::Shielded(ShieldedPool::Ironwood),
                block_metadata_size: metadata_size,
                calculated_size,
            });
        } else if metadata_size != calculated_size {
            tracing::warn!(
                "ironwood tree size mismatch at block {}.\nwallet block: {calculated_size}\ncompact block metadata: {metadata_size}",
                wallet_block.block_height(),
            );
        }
    }

    Ok(())
}

/// Calculates nullifiers and positions of incoming decrypted outputs for a given compact transaction and insert into hash map
/// `tree_size` is the tree size of the corresponding shielded pool up to - and not including - the compact transaction
/// being processed
fn calculate_nullifiers_and_positions<D, K, Nf>(
    tree_size: u32,
    keys: &HashMap<KeyId, K>,
    incoming_decrypted_outputs: &HashMap<OutputId, DecryptedOutput<D, ()>>,
    nullifiers_and_positions: &mut HashMap<OutputId, (Nf, Position)>,
) where
    D: Domain,
    K: ScanningKeyOps<D, Nf>,
{
    for (output_id, incoming_output) in incoming_decrypted_outputs {
        let position = Position::from(u64::from(tree_size + output_id.output_index()));
        let key = keys
            .get(&incoming_output.ivk_tag)
            .expect("key should be available as it was used to decrypt output");
        let nullifier = key
            .nf(&incoming_output.note, position)
            .expect("only fvks currently supported");
        nullifiers_and_positions.insert(*output_id, (nullifier, position));
    }
}

// TODO: unify sapling and orchard leaf and retention fns
fn calculate_sapling_leaves_and_retentions<D: Domain>(
    outputs: &[CompactOutputDescription],
    incoming_decrypted_outputs: &HashMap<OutputId, DecryptedOutput<D, ()>>,
) -> Vec<(Node, Retention<BlockHeight>)> {
    let incoming_output_indexes = incoming_decrypted_outputs
        .keys()
        .copied()
        .map(|output_id| output_id.output_index())
        .collect::<Vec<_>>();

    outputs
        .iter()
        .enumerate()
        .map(|(output_index, output)| {
            let leaf = sapling_crypto::Node::from_cmu(&output.cmu);
            let decrypted: bool = incoming_output_indexes.contains(
                &output_index
                    .try_into()
                    .expect("output indexes should be valid u32"),
            );
            let retention = if decrypted {
                Retention::Marked
            } else {
                Retention::Ephemeral
            };

            (leaf, retention)
        })
        .collect()
}

fn calculate_orchard_leaves_and_retentions<D: Domain>(
    actions: &[CompactAction],
    incoming_decrypted_outputs: &HashMap<OutputId, DecryptedOutput<D, ()>>,
) -> Vec<(MerkleHashOrchard, Retention<BlockHeight>)> {
    let incoming_output_indexes = incoming_decrypted_outputs
        .keys()
        .copied()
        .map(|output_id| output_id.output_index())
        .collect::<Vec<_>>();

    actions
        .iter()
        .enumerate()
        .map(|(output_index, output)| {
            let leaf = MerkleHashOrchard::from_cmx(&output.cmx());
            let decrypted: bool = incoming_output_indexes.contains(
                &output_index
                    .try_into()
                    .expect("output indexes should be valid u32"),
            );
            let retention = if decrypted {
                Retention::Marked
            } else {
                Retention::Ephemeral
            };

            (leaf, retention)
        })
        .collect()
}

pub(crate) async fn calculate_block_tree_bounds(
    consensus_parameters: &impl consensus::Parameters,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    compact_block: &CompactBlock,
) -> Result<TreeBounds, ServerError> {
    let (sapling_final_tree_size, orchard_final_tree_size, ironwood_final_tree_size) =
        if let Some(tree_sizes) = compact_block.tree_sizes {
            (tree_sizes.sapling, tree_sizes.orchard, tree_sizes.ironwood)
        } else {
            let sapling_activation_height = consensus_parameters
                .activation_height(consensus::NetworkUpgrade::Sapling)
                .expect("should have some sapling activation height");

            match get_compact_block_height(compact_block).cmp(&sapling_activation_height) {
                cmp::Ordering::Greater => {
                    let frontiers = client::get_frontiers(
                        fetch_request_sender.clone(),
                        get_compact_block_height(compact_block),
                    )
                    .await?;
                    (
                        frontiers
                            .final_sapling_tree()
                            .tree_size()
                            .try_into()
                            .expect("should not be more than 2^32 note commitments in the tree!"),
                        frontiers
                            .final_orchard_tree()
                            .tree_size()
                            .try_into()
                            .expect("should not be more than 2^32 note commitments in the tree!"),
                        frontiers
                            .final_ironwood_tree()
                            .tree_size()
                            .try_into()
                            .expect("should not be more than 2^32 note commitments in the tree!"),
                    )
                }
                cmp::Ordering::Equal => (0, 0, 0),
                cmp::Ordering::Less => panic!("pre-sapling not supported!"),
            }
        };

    let sapling_output_count: u32 = compact_block
        .transactions
        .iter()
        .map(|tx| tx.outputs.len())
        .sum::<usize>()
        .try_into()
        .expect("Sapling output count cannot exceed a u32");
    let orchard_output_count: u32 = compact_block
        .transactions
        .iter()
        .map(|tx| tx.actions.len())
        .sum::<usize>()
        .try_into()
        .expect("Sapling output count cannot exceed a u32");
    let ironwood_output_count: u32 = compact_block
        .transactions
        .iter()
        .map(|tx| tx.ironwood_actions.len())
        .sum::<usize>()
        .try_into()
        .expect("Ironwood output count cannot exceed a u32");

    Ok(TreeBounds {
        sapling_initial_tree_size: sapling_final_tree_size.saturating_sub(sapling_output_count),
        sapling_final_tree_size,
        orchard_initial_tree_size: orchard_final_tree_size.saturating_sub(orchard_output_count),
        orchard_final_tree_size,
        ironwood_initial_tree_size: ironwood_final_tree_size.saturating_sub(ironwood_output_count),
        ironwood_final_tree_size,
    })
}

fn set_checkpoint_retentions<L>(
    block_height: BlockHeight,
    leaves_and_retentions: &mut [(L, Retention<BlockHeight>)],
) {
    if let Some((_leaf, retention)) = leaves_and_retentions.last_mut() {
        match retention {
            Retention::Marked => {
                *retention = Retention::Checkpoint {
                    id: block_height,
                    marking: Marking::Marked,
                };
            }
            Retention::Ephemeral => {
                *retention = Retention::Checkpoint {
                    id: block_height,
                    marking: Marking::None,
                };
            }
            // NOTE: if there are no outputs in the block, this last retention will be a checkpoint and nothing will need to be mutated.
            _ => (),
        }
    }
}

/// The nullifiers of consecutive blocks, which were discarded after the first scan of the blocks.
///
/// Only [`NullifierBatcher`] makes this type, and the scan range is calculated from the blocks, so
/// the two always agree.
#[derive(Debug)]
pub(crate) struct NullifierTask {
    start: BlockHeight,
    blocks: Vec<BlockNullifiers>,
    chain_height: BlockHeight,
}

impl NullifierTask {
    pub(crate) fn scan_range(&self) -> ScanRange {
        ScanRange::from_parts(
            self.start..self.start + self.blocks.len() as u32,
            ScanPriority::ScannedWithoutMapping,
        )
    }

    /// Maps each nullifier to the block and the transaction that reveal it.
    pub(crate) fn scan(self) -> ScanResults {
        let mut nullifiers = NullifierMap::new();
        for block in self.blocks {
            for transaction in block.transactions {
                let target = ScanTarget {
                    block_height: block.height,
                    txid: transaction.txid,
                    narrow_scan_area: false,
                };
                nullifiers
                    .sapling
                    .extend(transaction.sapling.into_iter().map(|nf| (nf, target)));
                nullifiers
                    .orchard
                    .extend(transaction.orchard.into_iter().map(|nf| (nf, target)));
                nullifiers
                    .ironwood
                    .extend(transaction.ironwood.into_iter().map(|nf| (nf, target)));
            }
        }

        ScanResults {
            nullifiers,
            outpoints: BTreeMap::new(),
            scanned_blocks: BTreeMap::new(),
            wallet_transactions: HashMap::new(),
            sapling_located_trees: Vec::new(),
            orchard_located_trees: Vec::new(),
            ironwood_located_trees: Vec::new(),
            chain_height: self.chain_height,
            fetch_duration: Duration::ZERO,
            decryption_duration: Duration::ZERO,
            tree_duration: Duration::ZERO,
        }
    }
}

/// Divides the blocks of a range into tasks of at most `max_nullifiers` nullifiers, or of one block if it
/// has more.
///
/// Accepts each block of the range one time and in sequence. A block that is left out can contain
/// a spend of the wallet.
pub(crate) struct NullifierBatcher {
    missing_range: Range<BlockHeight>,
    max_nullifiers: usize,
    pending_task: NullifierTask,
    pending_nullifier_count: usize,
}

impl NullifierBatcher {
    pub(crate) fn new(
        range: Range<BlockHeight>,
        max_nullifiers: usize,
        chain_height: BlockHeight,
    ) -> Self {
        Self {
            pending_task: NullifierTask {
                start: range.start,
                blocks: Vec::new(),
                chain_height,
            },
            pending_nullifier_count: 0,
            missing_range: range,
            max_nullifiers,
        }
    }

    /// The blocks that are not accepted yet, or `None` if there are none.
    pub(crate) fn missing_range(&self) -> Option<Range<BlockHeight>> {
        (!self.missing_range.is_empty()).then(|| self.missing_range.clone())
    }

    /// Adds the next block. Returns the pending task if the block does not fit in it.
    pub(crate) fn push(
        &mut self,
        block: BlockNullifiers,
    ) -> Result<Option<NullifierTask>, SourceError> {
        if self.missing_range.is_empty() || block.height != self.missing_range.start {
            return Err(SourceError::InvalidData(format!(
                "nullifiers of block {} are not in sequence",
                block.height
            )));
        }
        let nullifier_count: usize = block
            .transactions
            .iter()
            .map(|tx| tx.sapling.len() + tx.orchard.len() + tx.ironwood.len())
            .sum();
        let full_task = (!self.pending_task.blocks.is_empty()
            && self.pending_nullifier_count + nullifier_count > self.max_nullifiers)
            .then(|| {
                let next_task = NullifierTask {
                    start: block.height,
                    blocks: Vec::new(),
                    chain_height: self.pending_task.chain_height,
                };
                self.pending_nullifier_count = 0;
                std::mem::replace(&mut self.pending_task, next_task)
            });

        self.pending_nullifier_count += nullifier_count;
        self.missing_range.start = block.height + 1;
        self.pending_task.blocks.push(block);

        Ok(full_task)
    }

    /// The last task. Fails if a block of the range is missing.
    pub(crate) fn finish(self) -> Result<NullifierTask, SourceError> {
        if !self.missing_range.is_empty() || self.pending_task.blocks.is_empty() {
            return Err(SourceError::InvalidData(format!(
                "no nullifiers for block {}",
                self.missing_range.start
            )));
        }

        Ok(self.pending_task)
    }
}

#[cfg(all(test, not(feature = "darkside_test")))]
mod tests {
    use chain_router::chain::TreeSizes;

    use super::*;

    fn wallet_block_with_ironwood_size(size: u32) -> WalletBlock {
        WalletBlock::from_parts(
            BlockHeight::from_u32(100),
            BlockHash([1; 32]),
            BlockHash([0; 32]),
            0,
            vec![],
            TreeBounds {
                sapling_initial_tree_size: 10,
                sapling_final_tree_size: 10,
                orchard_initial_tree_size: 10,
                orchard_final_tree_size: 10,
                ironwood_initial_tree_size: size,
                ironwood_final_tree_size: size,
            },
        )
    }

    fn compact_block_with_ironwood_size(size: u32) -> CompactBlock {
        CompactBlock {
            height: BlockHeight::from_u32(100),
            hash: BlockHash([1; 32]),
            prev_hash: BlockHash([0; 32]),
            time: 0,
            transactions: vec![],
            tree_sizes: Some(TreeSizes {
                sapling: 10,
                orchard: 10,
                ironwood: size,
            }),
        }
    }

    /// A server actively serving ironwood metadata (nonzero) that disagrees
    /// with the wallet's own nonzero calculation is corruption, not the
    /// known "server does not serve ironwood yet" case (metadata zero).
    /// Validation must reject it exactly as it does for sapling and orchard.
    #[test]
    fn nonzero_ironwood_tree_size_mismatch_is_rejected() {
        let compact_block = compact_block_with_ironwood_size(999);
        let wallet_block = wallet_block_with_ironwood_size(7);
        assert!(matches!(
            check_tree_size(&compact_block, &wallet_block),
            Err(ScanError::IncorrectTreeSize {
                shielded_protocol: PoolType::Shielded(ShieldedPool::Ironwood),
                ..
            })
        ));
    }

    /// A server that does not serve ironwood data yet (metadata zero) must
    /// not abort the scan when the wallet has calculated real ironwood
    /// tree sizes, and vice versa.
    #[test]
    fn zero_ironwood_tree_size_mismatch_is_tolerated() {
        let compact_block = compact_block_with_ironwood_size(0);
        let wallet_block = wallet_block_with_ironwood_size(7);
        assert!(check_tree_size(&compact_block, &wallet_block).is_ok());

        let compact_block = compact_block_with_ironwood_size(7);
        let wallet_block = wallet_block_with_ironwood_size(0);
        assert!(check_tree_size(&compact_block, &wallet_block).is_ok());
    }
}

#[cfg(test)]
mod nullifier_batcher_tests {
    use chain_router::chain::TxNullifiers;
    use proptest::prelude::*;
    use zcash_protocol::TxId;

    use super::*;

    const START: u32 = 100;
    const CHAIN_HEIGHT: BlockHeight = BlockHeight::from_u32(900);

    fn bytes_from_number(number: u32) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&number.to_le_bytes());
        bytes
    }

    fn orchard_nullifier(number: u32) -> orchard::note::Nullifier {
        orchard::note::Nullifier::from_bytes(&bytes_from_number(number)).unwrap()
    }

    fn empty_block(height: u32) -> BlockNullifiers {
        BlockNullifiers {
            height: BlockHeight::from_u32(height),
            transactions: Vec::new(),
        }
    }

    fn batcher(end: u32, max_nullifiers: usize) -> NullifierBatcher {
        let range = BlockHeight::from_u32(START)..BlockHeight::from_u32(end);
        NullifierBatcher::new(range, max_nullifiers, CHAIN_HEIGHT)
    }

    type TxCounts = (usize, usize, usize);

    /// Consecutive blocks with different nullifiers, from the counts of each transaction.
    fn blocks_with_counts(counts: &[Vec<TxCounts>]) -> Vec<BlockNullifiers> {
        let mut numbers = 0..;
        (START..)
            .zip(counts)
            .map(|(height, transactions)| BlockNullifiers {
                height: BlockHeight::from_u32(height),
                transactions: transactions
                    .iter()
                    .map(|&(sapling, orchard, ironwood)| TxNullifiers {
                        txid: TxId::from_bytes(bytes_from_number(numbers.next().unwrap())),
                        sapling: (&mut numbers)
                            .take(sapling)
                            .map(|number| sapling_crypto::Nullifier(bytes_from_number(number)))
                            .collect(),
                        orchard: (&mut numbers)
                            .take(orchard)
                            .map(orchard_nullifier)
                            .collect(),
                        ironwood: (&mut numbers)
                            .take(ironwood)
                            .map(orchard_nullifier)
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    fn spend_targets<'a, Nf: Copy + 'a>(
        blocks: &'a [BlockNullifiers],
        pool: impl Fn(&'a TxNullifiers) -> &'a [Nf],
    ) -> Vec<(Nf, ScanTarget)> {
        let mut spends = Vec::new();
        for block in blocks {
            for tx in &block.transactions {
                let target = ScanTarget {
                    block_height: block.height,
                    txid: tx.txid,
                    narrow_scan_area: false,
                };
                spends.extend(pool(tx).iter().map(|nf| (*nf, target)));
            }
        }
        spends
    }

    proptest! {
        #[test]
        fn batcher_fills_each_task_and_maps_each_nullifier(
            counts in prop::collection::vec(
                prop::collection::vec((0usize..3, 0usize..3, 0usize..3), 0..3),
                1..8,
            ),
            max_nullifiers in 0usize..20,
        ) {
            let blocks = blocks_with_counts(&counts);
            let mut batcher = batcher(START + blocks.len() as u32, max_nullifiers);
            let mut tasks = Vec::new();
            for block in blocks.clone() {
                tasks.extend(batcher.push(block).unwrap());
            }
            tasks.push(batcher.finish().unwrap());

            let nullifier_count = |blocks: &[BlockNullifiers]| -> usize {
                let txs = blocks.iter().flat_map(|block| &block.transactions);
                txs.map(|tx| tx.sapling.len() + tx.orchard.len() + tx.ironwood.len()).sum()
            };
            let mut start = 0;
            for task in tasks {
                let range = task.scan_range().block_range().clone();
                prop_assert_eq!(u32::from(range.start), START + start as u32);
                let end = (u32::from(range.end) - START) as usize;
                let task_blocks = &blocks[start..end];
                prop_assert!(!task_blocks.is_empty());
                prop_assert!(task_blocks.len() == 1 || nullifier_count(task_blocks) <= max_nullifiers);
                prop_assert!(end == blocks.len() || nullifier_count(&blocks[start..=end]) > max_nullifiers);

                let mapped = task.scan();
                prop_assert_eq!(mapped.chain_height, CHAIN_HEIGHT);
                let sapling = spend_targets(task_blocks, |tx| &tx.sapling);
                let orchard = spend_targets(task_blocks, |tx| &tx.orchard);
                let ironwood = spend_targets(task_blocks, |tx| &tx.ironwood);
                prop_assert_eq!(mapped.nullifiers.sapling, BTreeMap::from_iter(sapling));
                prop_assert_eq!(mapped.nullifiers.orchard, BTreeMap::from_iter(orchard));
                prop_assert_eq!(mapped.nullifiers.ironwood, BTreeMap::from_iter(ironwood));
                start = end;
            }
            prop_assert_eq!(start, blocks.len());
        }

        #[test]
        fn batcher_accepts_only_the_next_block(
            length in 1u32..10,
            accepted in 0u32..10,
            height in START - 2..START + 12,
        ) {
            let end = START + length;
            let next = START + accepted.min(length);
            let mut batcher = batcher(end, 0);
            for height in START..next {
                batcher.push(empty_block(height)).unwrap();
            }

            let is_next = height == next && next < end;
            prop_assert_eq!(batcher.push(empty_block(height)).is_ok(), is_next);
            let first_missing = if is_next { next + 1 } else { next };
            prop_assert_eq!(
                batcher.missing_range().map(|range| u32::from(range.start)),
                (first_missing < end).then_some(first_missing)
            );
            prop_assert_eq!(batcher.finish().is_ok(), first_missing == end);
        }
    }
}
