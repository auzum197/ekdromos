//! The data that a wallet gets from the block chain.

pub(crate) use ekdromos_persistence::ChainState;
use pepper_sync::wallet::ScanTarget;

/// The state after a rescan was requested. The next sync scans the blocks of the known transactions
/// first.
pub(super) fn cleared(chain: &ChainState) -> ChainState {
    let targets: Vec<_> = chain
        .wallet_transactions
        .values()
        .filter_map(|transaction| {
            let block_height = transaction.status().get_confirmed_height()?;
            Some(ScanTarget {
                block_height,
                txid: transaction.txid(),
                narrow_scan_area: true,
            })
        })
        .collect();
    let mut cleared = ChainState::new();
    pepper_sync::add_scan_targets(&mut cleared.sync_state, &targets);
    cleared
}
