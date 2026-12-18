//! Scan of the post-quantum transparent coins of the wallet.
//!
//! The scan tasks run out of height order, but a spend follows its coin. This scan reads the
//! blocks in height order and has its own progress for each wallet in the [`PqLedger`]. It matches
//! receivers locally, so the source gets no receiver.

use std::{
    cmp,
    collections::{BTreeSet, HashMap},
};

use chain_router::{
    SourceError,
    chain::{BlockId, CompactBlock},
};
use tokio::sync::{RwLock, mpsc};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{self, BlockHeight, NetworkUpgrade};

use crate::{
    client::{self, FetchRequest},
    error::{ServerError, SyncError, SyncNeed},
    keys::WalletId,
    pq::{PqKeyId, PqLedger, PqSpend, WatchedReceivers},
    sync::{MAX_REORG_ALLOWANCE, ScanPriority},
    wallet::{
        OutputId, ScanTarget, SyncState,
        traits::{SyncTransactions, SyncWallet},
    },
};

/// The number of blocks in one request. The ledger is stored after each one.
const BATCH_SIZE: u32 = 1_000;

/// Brings the ledger of the wallet to `chain_tip`. The wallet is not locked during a request.
///
/// A source without post-quantum transparent data leaves the ledger at its height. It stops the sync only if a
/// wallet has no viewing key, see [`SyncNeed::PqBlocks`].
pub(super) async fn update_ledger<P, W>(
    consensus_parameters: &P,
    wallet: &RwLock<W>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    chain_tip: BlockId,
) -> Result<(), SyncError<W::Error>>
where
    P: consensus::Parameters,
    W: SyncWallet,
{
    let Some(activation) = consensus_parameters.activation_height(NetworkUpgrade::Nu8) else {
        return Ok(());
    };
    {
        let mut wallet = wallet.write().await;
        let watched = wallet
            .get_watched_pq_receivers()
            .map_err(SyncError::WalletError)?;
        let ledger = wallet.get_pq_ledger_mut().map_err(SyncError::WalletError)?;
        for receivers in watched {
            rewind_from_other_chain(ledger, receivers.wallet_id, chain_tip);
        }
    }

    let mut reorged = BTreeSet::new();
    loop {
        let (watched, mut ledger) = {
            let mut wallet = wallet.write().await;
            wallet.add_pq_receivers().map_err(SyncError::WalletError)?;
            let watched = wallet
                .get_watched_pq_receivers()
                .map_err(SyncError::WalletError)?;
            let ledger = wallet.get_pq_ledger().map_err(SyncError::WalletError)?;
            (watched, ledger.clone())
        };
        let scans: Vec<_> = watched
            .iter()
            .map(|receivers| WalletScan::new(receivers, &ledger, activation))
            .filter(|scan| scan.start <= chain_tip.height)
            .collect();
        let Some(start) = scans.iter().map(|scan| scan.start).min() else {
            return Ok(());
        };

        let end = cmp::min(start + BATCH_SIZE, chain_tip.height + 1);
        let blocks = match client::get_pq_blocks(fetch_request_sender.clone(), start..end).await {
            Ok(blocks) => blocks,
            Err(ServerError::RequestFailed(
                e @ (SourceError::Unsupported(_) | SourceError::NoSource),
            )) => {
                if let Some(receivers) = watched.iter().find(|receivers| receivers.without_keys) {
                    return Err(SyncError::WalletNeeds {
                        wallet_id: receivers.wallet_id,
                        need: SyncNeed::PqBlocks,
                    });
                }
                tracing::warn!("Post-quantum transparent coins are not scanned. {e}");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        check_links(&blocks, start, end)?;

        let replaced: Vec<_> = scans
            .iter()
            .filter(|scan| !scan.is_followed_by(&blocks))
            .collect();
        if replaced.is_empty() {
            for scan in &scans {
                add_blocks(&mut ledger, scan, &blocks);
            }
        }
        for scan in replaced {
            if !reorged.insert(scan.wallet_id) {
                return Err(invalid("the blocks do not follow one chain").into());
            }
            ledger.rewind(
                scan.wallet_id,
                scan.start.saturating_sub(MAX_REORG_ALLOWANCE + 1),
            );
        }

        let mut wallet = wallet.write().await;
        // receivers that were imported during the request need the blocks again
        if wallet
            .get_watched_pq_receivers()
            .map_err(SyncError::WalletError)?
            == watched
        {
            *wallet.get_pq_ledger_mut().map_err(SyncError::WalletError)? = ledger;
            wallet.set_save_flag().map_err(SyncError::WalletError)?;
        }
    }
}

/// The next blocks to scan for a wallet.
struct WalletScan {
    wallet_id: WalletId,
    /// The first block that is not scanned.
    start: BlockHeight,
    /// The hash of the block before `start`, if it is known.
    prev_hash: Option<BlockHash>,
    key_ids: HashMap<(u8, [u8; 32]), PqKeyId>,
}

impl WalletScan {
    fn new(watched: &WatchedReceivers, ledger: &PqLedger, activation: BlockHeight) -> Self {
        let first_height = cmp::max(activation, watched.birthday);
        let scanned = ledger
            .scanned(watched.wallet_id)
            .filter(|scanned| scanned.height + 1 >= first_height);
        Self {
            wallet_id: watched.wallet_id,
            start: scanned.map_or(first_height, |scanned| scanned.height + 1),
            prev_hash: scanned.and_then(|scanned| scanned.hash),
            key_ids: watched
                .receivers
                .iter()
                .map(|(key_id, receiver)| {
                    ((receiver.parameters.scheme(), receiver.commitment), *key_id)
                })
                .collect(),
        }
    }

    /// Whether the block at `start` follows the last scanned one. It does if `blocks` end before it.
    fn is_followed_by(&self, blocks: &[CompactBlock]) -> bool {
        let first = blocks.iter().find(|block| block.height == self.start);
        match (first, self.prev_hash) {
            (Some(block), Some(hash)) => block.prev_hash == hash,
            _ => true,
        }
    }
}

/// Rewinds the data of a wallet that has the block of a different chain at or above `chain_tip`.
fn rewind_from_other_chain(ledger: &mut PqLedger, wallet_id: WalletId, chain_tip: BlockId) {
    let is_other_chain = ledger.scanned(wallet_id).is_some_and(|scanned| {
        let differs = match (scanned.hash, chain_tip.hash) {
            (Some(scanned_hash), Some(tip_hash)) => scanned_hash != tip_hash,
            _ => false,
        };
        scanned.height > chain_tip.height || (scanned.height == chain_tip.height && differs)
    });
    if is_other_chain {
        ledger.rewind(
            wallet_id,
            chain_tip.height.saturating_sub(MAX_REORG_ALLOWANCE),
        );
    }
}

fn invalid(message: &str) -> ServerError {
    SourceError::InvalidData(message.to_string()).into()
}

/// Checks that `blocks` are the blocks from `start` to `end` of one chain.
fn check_links(
    blocks: &[CompactBlock],
    start: BlockHeight,
    end: BlockHeight,
) -> Result<(), ServerError> {
    let has_heights = blocks
        .iter()
        .map(|block| u32::from(block.height))
        .eq(u32::from(start)..u32::from(end));
    let is_linked = blocks
        .windows(2)
        .all(|pair| pair[1].prev_hash == pair[0].hash);
    if has_heights && is_linked {
        Ok(())
    } else {
        Err(invalid(
            "the post-quantum transparent block range is not continuous",
        ))
    }
}

/// Adds the `blocks` from the start of `scan` to the data of its wallet.
fn add_blocks(ledger: &mut PqLedger, scan: &WalletScan, blocks: &[CompactBlock]) {
    for block in blocks.iter().filter(|block| block.height >= scan.start) {
        for transaction in &block.transactions {
            let spend = PqSpend {
                txid: transaction.txid,
                height: block.height,
            };
            for outpoint in &transaction.pq_inputs {
                ledger.spend_coin(scan.wallet_id, OutputId::from(outpoint), spend);
            }
            for (output_index, output) in &transaction.pq_outputs {
                let receiver = (output.scheme(), *output.commitment());
                if let Some(key_id) = scan.key_ids.get(&receiver) {
                    ledger.add_coin(
                        OutputId::new(transaction.txid, *output_index),
                        *key_id,
                        output.value(),
                        block.height,
                    );
                }
            }
        }
        ledger.set_scanned(scan.wallet_id, block.height, block.hash);
    }
}

/// The transactions of the ledger that the wallet does not have.
pub(super) fn missing_transactions<W>(wallet: &W) -> Result<Vec<ScanTarget>, W::Error>
where
    W: SyncTransactions,
{
    let transactions = wallet.get_wallet_transactions()?;
    let is_missing = |target: &ScanTarget| {
        !transactions
            .get(&target.txid)
            .is_some_and(|transaction| transaction.status().is_confirmed())
    };
    let coins = wallet.get_pq_ledger()?.coins();
    let payments = coins
        .iter()
        .map(|(output_id, coin)| (output_id.txid(), coin.height));
    let spends = coins
        .values()
        .filter_map(|coin| coin.spend)
        .map(|spend| (spend.txid, spend.height));

    Ok(payments
        .chain(spends)
        .map(|(txid, block_height)| ScanTarget {
            block_height,
            txid,
            narrow_scan_area: true,
        })
        .filter(is_missing)
        .collect())
}

/// Whether the scan tasks are done with the block at `height`, so that they will not scan a
/// target there. They do not scan blocks below the birthday of the shielded keys.
pub(super) fn is_scanned(sync_state: &SyncState, height: BlockHeight) -> bool {
    let is_below = sync_state
        .wallet_birthday()
        .is_some_and(|birthday| height < birthday);
    is_below
        || sync_state.scan_ranges().iter().any(|range| {
            range.block_range().contains(&height)
                && matches!(
                    range.priority(),
                    ScanPriority::Scanned
                        | ScanPriority::ScannedWithoutMapping
                        | ScanPriority::RefetchingNullifiers
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(height: u32, hash: u8, prev_hash: u8) -> CompactBlock {
        CompactBlock {
            height: height.into(),
            hash: BlockHash([hash; 32]),
            prev_hash: BlockHash([prev_hash; 32]),
            time: 0,
            transactions: vec![],
            tree_sizes: None,
        }
    }

    #[test]
    fn only_the_complete_range_of_one_chain_is_accepted() {
        let check = |blocks: &[CompactBlock]| check_links(blocks, 5.into(), 7.into());
        assert!(check(&[block(5, 1, 0), block(6, 2, 1)]).is_ok());
        assert!(check(&[block(5, 1, 0)]).is_err());
        assert!(check(&[]).is_err());
        assert!(check(&[block(5, 1, 0), block(7, 2, 1)]).is_err());
        assert!(check(&[block(5, 1, 0), block(6, 2, 9)]).is_err());
    }
}
