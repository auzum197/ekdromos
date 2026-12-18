use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    time::{Duration, Instant},
};

use orchard::tree::MerkleHashOrchard;
use task::ScanTask;
use tokio::sync::mpsc;

use crate::keys::KeyringAccountId;
use chain_router::chain::{CompactAction, CompactBlock, CompactTx};
use incrementalmerkletree::Position;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::{block::BlockHash, transaction::TxId};
use zcash_protocol::consensus::{self, BlockHeight};
use zcash_protocol::{PoolType, ShieldedPool};

use crate::{
    client::{self, FetchRequest},
    error::{ScanError, ServerError},
    utils::{get_compact_block_height, get_compact_tx_txid},
    wallet::{NullifierMap, OutputId, ScanTarget, WalletBlock, WalletTransaction},
    witness::{self, Frontiers, LocatedTreeData, WitnessData},
};

use self::{compact_blocks::scan_compact_blocks, transactions::scan_transactions};

pub(crate) mod compact_blocks;
pub(crate) mod decoys;
pub(crate) mod task;
pub(crate) mod transactions;

struct InitialScanData {
    start_seam_block: Option<WalletBlock>,
    end_seam_block: Option<WalletBlock>,
    sapling_initial_tree_size: u32,
    orchard_initial_tree_size: u32,
    ironwood_initial_tree_size: u32,
}

impl InitialScanData {
    async fn new<P>(
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
        consensus_parameters: &P,
        first_block: &CompactBlock,
        start_seam_block: Option<WalletBlock>,
        end_seam_block: Option<WalletBlock>,
    ) -> Result<Self, ServerError>
    where
        P: consensus::Parameters + Sync + Send + 'static,
    {
        let (sapling_initial_tree_size, orchard_initial_tree_size, ironwood_initial_tree_size) =
            if let Some(prev) = &start_seam_block {
                (
                    prev.tree_bounds().sapling_final_tree_size,
                    prev.tree_bounds().orchard_final_tree_size,
                    prev.tree_bounds().ironwood_final_tree_size,
                )
            } else {
                let tree_bounds = compact_blocks::calculate_block_tree_bounds(
                    consensus_parameters,
                    fetch_request_sender,
                    first_block,
                )
                .await?;

                (
                    tree_bounds.sapling_initial_tree_size,
                    tree_bounds.orchard_initial_tree_size,
                    tree_bounds.ironwood_initial_tree_size,
                )
            };

        Ok(InitialScanData {
            start_seam_block,
            end_seam_block,
            sapling_initial_tree_size,
            orchard_initial_tree_size,
            ironwood_initial_tree_size,
        })
    }
}

struct ScanData {
    nullifiers: NullifierMap,
    wallet_blocks: BTreeMap<BlockHeight, WalletBlock>,
    decrypted_scan_targets: BTreeSet<ScanTarget>,
    decrypted_note_data: DecryptedNoteData,
    witness_data: WitnessData,
}

pub(crate) struct ScanResults {
    pub(crate) nullifiers: NullifierMap,
    pub(crate) outpoints: BTreeMap<OutputId, ScanTarget>,
    pub(crate) scanned_blocks: BTreeMap<BlockHeight, WalletBlock>,
    pub(crate) wallet_transactions: HashMap<TxId, WalletTransaction>,
    pub(crate) sapling_located_trees: Vec<LocatedTreeData<sapling_crypto::Node>>,
    pub(crate) orchard_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
    pub(crate) ironwood_located_trees: Vec<LocatedTreeData<MerkleHashOrchard>>,
    /// The chain height the task was selected at, which the shard tree update takes the
    /// checkpoint heights of the located trees from.
    pub(crate) chain_height: BlockHeight,
    /// Wall-clock time spent fetching this batch's tree state and any discovered full
    /// transactions. One phase of the timing carried out to consumers on
    /// [`crate::events::SyncEvent::RangeScanned`].
    pub(crate) fetch_duration: Duration,
    /// Wall-clock time spent on trial decryption of this batch's compact blocks, the dominant
    /// scan cost, measured in isolation from fetch and witness construction.
    pub(crate) decryption_duration: Duration,
    /// Wall-clock time spent constructing this batch's note-commitment (witness) trees.
    pub(crate) tree_duration: Duration,
}

pub(crate) struct DecryptedNoteData {
    sapling_nullifiers_and_positions: HashMap<OutputId, (sapling_crypto::Nullifier, Position)>,
    orchard_nullifiers_and_positions: HashMap<OutputId, (orchard::note::Nullifier, Position)>,
    ironwood_nullifiers_and_positions: HashMap<OutputId, (orchard::note::Nullifier, Position)>,
}

impl DecryptedNoteData {
    pub(crate) fn new() -> Self {
        DecryptedNoteData {
            sapling_nullifiers_and_positions: HashMap::new(),
            orchard_nullifiers_and_positions: HashMap::new(),
            ironwood_nullifiers_and_positions: HashMap::new(),
        }
    }
}

/// The tree states before the first block and after the last block of `block_range`. `None` if
/// the check of the range must not run.
async fn boundary_frontiers(
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    consensus_parameters: &impl consensus::Parameters,
    block_range: &Range<BlockHeight>,
) -> Result<Option<(Frontiers, Frontiers)>, ServerError> {
    let sapling_activation_height = consensus_parameters
        .activation_height(consensus::NetworkUpgrade::Sapling)
        .expect("should have some sapling activation height");
    let start = if block_range.start <= sapling_activation_height {
        Some(Frontiers::empty(block_range.start - 1, BlockHash([0; 32])))
    } else {
        client::get_boundary_frontiers(fetch_request_sender.clone(), block_range.start - 1).await?
    };
    let end = client::get_boundary_frontiers(fetch_request_sender, block_range.end - 1).await?;

    Ok(start.zip(end))
}

/// Scans a given range and returns all data relevant to the specified keys.
///
/// The `start_seam_block` and `end_seam_block` of `scan_task` are the blocks adjacent to its `scan_range` for
/// verification of continuity.
/// Its `scan_targets` are the block height and txid of transactions in the `scan_range` that are known to be relevant to the
/// wallet and are appended to during scanning if trial decryption succeeds. If there are no known relevant transctions
/// then `scan_targets` will start empty.
pub(crate) async fn scan<P>(
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    consensus_parameters: &P,
    ufvks: &HashMap<KeyringAccountId, UnifiedFullViewingKey>,
    scan_task: ScanTask,
    max_batch_outputs: usize,
) -> Result<ScanResults, ScanError>
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    let ScanTask {
        compact_blocks,
        scan_range,
        start_seam_block,
        end_seam_block,
        mut scan_targets,
        transparent_addresses,
        chain_height,
        unverified_sources,
        known_transactions,
    } = scan_task;

    if compact_blocks
        .first()
        .expect("compacts blocks should not be empty")
        .height
        != scan_range.block_range().start
        || compact_blocks
            .last()
            .expect("compacts blocks should not be empty")
            .height
            != scan_range.block_range().end - 1
    {
        panic!("compact blocks do not match scan range!")
    }

    // each phase is timed separately so consumers see where a batch spends its time and can
    // estimate the whole batch from measured rates
    let fetch_started = Instant::now();
    let initial_scan_data = InitialScanData::new(
        fetch_request_sender.clone(),
        consensus_parameters,
        compact_blocks
            .first()
            .expect("compacts blocks should not be empty"),
        start_seam_block,
        end_seam_block,
    )
    .await?;
    let mut fetch_duration = fetch_started.elapsed();

    let checkpoint_heights = witness::checkpoint_heights(scan_range.block_range(), chain_height);
    let consensus_parameters_clone = consensus_parameters.clone();
    let ufvks_clone = ufvks.clone();
    let decrypt_started = Instant::now();
    let scan_data = tokio::task::spawn_blocking(move || {
        scan_compact_blocks(
            compact_blocks,
            &consensus_parameters_clone,
            &ufvks_clone,
            initial_scan_data,
            max_batch_outputs / 8,
            &checkpoint_heights,
        )
    })
    .await
    .expect("task panicked")?;
    let decryption_duration = decrypt_started.elapsed();

    let ScanData {
        nullifiers,
        wallet_blocks,
        mut decrypted_scan_targets,
        decrypted_note_data,
        witness_data,
    } = scan_data;

    scan_targets.append(&mut decrypted_scan_targets);

    let boundary_frontiers = if unverified_sources.is_empty() {
        None
    } else {
        let boundary_started = Instant::now();
        let frontiers = boundary_frontiers(
            fetch_request_sender.clone(),
            consensus_parameters,
            scan_range.block_range(),
        )
        .await?;
        fetch_duration += boundary_started.elapsed();
        frontiers
    };
    let failure_sender = fetch_request_sender.clone();

    let mut outpoints = BTreeMap::new();
    let scan_transactions_started = Instant::now();
    let wallet_transactions = scan_transactions(
        fetch_request_sender,
        consensus_parameters,
        ufvks,
        scan_targets,
        decrypted_note_data,
        &wallet_blocks,
        &mut outpoints,
        transparent_addresses,
        &known_transactions,
        chain_height,
    )
    .await?;
    fetch_duration += scan_transactions_started.elapsed();

    let WitnessData {
        sapling_initial_position,
        orchard_initial_position,
        ironwood_initial_position,
        sapling_leaves_and_retentions,
        orchard_leaves_and_retentions,
        ironwood_leaves_and_retentions,
    } = witness_data;

    let tree_started = Instant::now();
    let located_trees = tokio::task::spawn_blocking(move || {
        if let Some((start, end)) = boundary_frontiers {
            let pools = [
                (
                    ShieldedPool::Sapling,
                    witness::frontier_reaches(
                        start.final_sapling_tree(),
                        &sapling_leaves_and_retentions,
                        end.final_sapling_tree(),
                    ),
                ),
                (
                    ShieldedPool::Orchard,
                    witness::frontier_reaches(
                        start.final_orchard_tree(),
                        &orchard_leaves_and_retentions,
                        end.final_orchard_tree(),
                    ),
                ),
                (
                    ShieldedPool::Ironwood,
                    witness::frontier_reaches(
                        start.final_ironwood_tree(),
                        &ironwood_leaves_and_retentions,
                        end.final_ironwood_tree(),
                    ),
                ),
            ];
            if let Some((pool, _)) = pools.into_iter().find(|(_, reaches)| !reaches) {
                return Err(pool);
            }
        }

        Ok((
            witness::build_located_trees(
                sapling_initial_position,
                sapling_leaves_and_retentions,
                max_batch_outputs / 8,
            ),
            witness::build_located_trees(
                orchard_initial_position,
                orchard_leaves_and_retentions,
                max_batch_outputs / 8,
            ),
            witness::build_located_trees(
                ironwood_initial_position,
                ironwood_leaves_and_retentions,
                max_batch_outputs / 8,
            ),
        ))
    })
    .await
    .expect("task panicked");
    let (sapling_located_trees, orchard_located_trees, ironwood_located_trees) = match located_trees
    {
        Ok(located_trees) => located_trees,
        Err(pool) => {
            for unverified_source in unverified_sources {
                let _ignore_error =
                    failure_sender.send(FetchRequest::FailedVerification(unverified_source));
            }
            return Err(ServerError::FrontierMismatch {
                pool: PoolType::Shielded(pool),
                start: scan_range.block_range().start,
                end: scan_range.block_range().end - 1,
            }
            .into());
        }
    };
    let tree_duration = tree_started.elapsed();

    Ok(ScanResults {
        nullifiers,
        outpoints,
        scanned_blocks: wallet_blocks,
        wallet_transactions,
        sapling_located_trees,
        orchard_located_trees,
        ironwood_located_trees,
        chain_height,
        fetch_duration,
        decryption_duration,
        tree_duration,
    })
}

/// Converts the nullifiers from a compact transaction and adds them to the nullifier map
fn collect_nullifiers(
    nullifier_map: &mut NullifierMap,
    block_height: BlockHeight,
    transaction: &CompactTx,
) {
    transaction.spends.iter().for_each(|nullifier| {
        nullifier_map.sapling.insert(
            *nullifier,
            ScanTarget {
                block_height,
                txid: get_compact_tx_txid(transaction),
                narrow_scan_area: false,
            },
        );
    });
    transaction
        .actions
        .iter()
        .map(CompactAction::nullifier)
        .for_each(|nullifier| {
            nullifier_map.orchard.insert(
                nullifier,
                ScanTarget {
                    block_height,
                    txid: get_compact_tx_txid(transaction),
                    narrow_scan_area: false,
                },
            );
        });
    transaction
        .ironwood_actions
        .iter()
        .map(CompactAction::nullifier)
        .for_each(|nullifier| {
            nullifier_map.ironwood.insert(
                nullifier,
                ScanTarget {
                    block_height,
                    txid: get_compact_tx_txid(transaction),
                    narrow_scan_area: false,
                },
            );
        });
}
