//! Scan of the post-quantum transparent coins of the wallet.
//!
//! The scan tasks run out of height order, but the receivers to watch depend on payments below
//! (ZIP 333), and a spend follows its coin. This scan reads the blocks in height order and has
//! its own progress in the [`PqLedger`]. It matches receivers locally, so the source gets no
//! receiver.

use std::{cmp, collections::HashMap};

use chain_router::{
    SourceError,
    chain::{BlockId, CompactBlock},
};
use tokio::sync::{RwLock, mpsc};
use zcash_protocol::consensus::{self, BlockHeight, NetworkUpgrade};

use crate::{
    client::{self, FetchRequest},
    error::{ServerError, SyncError},
    pq::{PqKeyId, PqLedger, PqSpend},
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
/// A source without post-quantum data leaves the ledger at its height and does not stop the sync.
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
    let first_height = {
        let mut wallet = wallet.write().await;
        let birthday = wallet.get_birthday().map_err(SyncError::WalletError)?;
        let ledger = wallet.get_pq_ledger_mut().map_err(SyncError::WalletError)?;
        rewind_from_other_chain(ledger, chain_tip);
        cmp::max(activation, birthday)
    };

    let mut reorged = false;
    loop {
        let mut ledger = {
            let mut wallet = wallet.write().await;
            wallet.add_pq_receivers().map_err(SyncError::WalletError)?;
            wallet
                .get_pq_ledger()
                .map_err(SyncError::WalletError)?
                .clone()
        };
        let start = ledger.scanned().map_or(first_height, |scanned| {
            cmp::max(scanned.height + 1, first_height)
        });
        if ledger.receivers().values().all(Vec::is_empty) || start > chain_tip.height {
            return Ok(());
        }

        let end = cmp::min(start + BATCH_SIZE, chain_tip.height + 1);
        let blocks = match client::get_pq_blocks(fetch_request_sender.clone(), start..end).await {
            Ok(blocks) => blocks,
            Err(ServerError::RequestFailed(
                e @ (SourceError::Unsupported(_) | SourceError::NoSource),
            )) => {
                tracing::warn!("Post-quantum transparent coins are not scanned. {e}");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        check_links(&blocks, start, end)?;

        let follows_ledger = ledger
            .scanned()
            .filter(|scanned| scanned.height + 1 == start)
            .and_then(|scanned| scanned.hash)
            .is_none_or(|hash| blocks[0].prev_hash == hash);
        if follows_ledger {
            add_blocks(&mut ledger, &blocks);
        } else if reorged {
            return Err(invalid("the blocks do not follow one chain").into());
        } else {
            ledger.rewind(start.saturating_sub(MAX_REORG_ALLOWANCE + 1));
            reorged = true;
        }

        let mut wallet = wallet.write().await;
        let stored = wallet.get_pq_ledger_mut().map_err(SyncError::WalletError)?;
        // receivers that were imported during the request need the blocks again
        if stored.receivers() == ledger.receivers() {
            *stored = ledger;
            wallet.set_save_flag().map_err(SyncError::WalletError)?;
        }
    }
}

/// Rewinds a ledger that has the block of a different chain at or above `chain_tip`.
fn rewind_from_other_chain(ledger: &mut PqLedger, chain_tip: BlockId) {
    let is_other_chain = ledger.scanned().is_some_and(|scanned| {
        let differs = match (scanned.hash, chain_tip.hash) {
            (Some(scanned_hash), Some(tip_hash)) => scanned_hash != tip_hash,
            _ => false,
        };
        scanned.height > chain_tip.height || (scanned.height == chain_tip.height && differs)
    });
    if is_other_chain {
        ledger.rewind(chain_tip.height.saturating_sub(MAX_REORG_ALLOWANCE));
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
        Err(invalid("the post-quantum block range is not continuous"))
    }
}

fn add_blocks(ledger: &mut PqLedger, blocks: &[CompactBlock]) {
    let key_ids: HashMap<_, _> = ledger
        .receivers()
        .iter()
        .flat_map(|(account_id, receivers)| {
            (0..).zip(receivers).map(|(key_index, receiver)| {
                let key_id = PqKeyId {
                    account_id: *account_id,
                    key_index,
                };
                ((receiver.parameters.scheme(), receiver.commitment), key_id)
            })
        })
        .collect();

    for block in blocks {
        for transaction in &block.transactions {
            let spend = PqSpend {
                txid: transaction.txid,
                height: block.height,
            };
            for outpoint in &transaction.pq_inputs {
                ledger.spend_coin(OutputId::from(outpoint), spend);
            }
            for (output_index, output) in &transaction.pq_outputs {
                let receiver = (output.scheme(), *output.commitment());
                if let Some(key_id) = key_ids.get(&receiver) {
                    ledger.add_coin(
                        OutputId::new(transaction.txid, *output_index),
                        *key_id,
                        output.value(),
                        block.height,
                    );
                }
            }
        }
        ledger.set_scanned(block.height, block.hash);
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
/// target there.
pub(super) fn is_scanned(sync_state: &SyncState, height: BlockHeight) -> bool {
    sync_state.scan_ranges().iter().any(|range| {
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
    use zcash_primitives::block::BlockHash;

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
