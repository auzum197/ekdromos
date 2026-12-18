//! Which wallets the normal scan covers, and from which block the others must be scanned.
//!
//! A wallet without a next block is active: the shared scan ranges apply to it. The others are
//! behind. They were imported or paused while the wallet scanned blocks without their keys.

use std::collections::{BTreeSet, HashMap};

use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus::BlockHeight;

#[cfg(not(feature = "darkside_test"))]
use crate::{config::SyncConfig, error::SyncNeed};
use crate::{
    keys::{WalletAccountId, WalletId},
    wallet::traits::SyncWallet,
};
#[cfg(not(feature = "darkside_test"))]
use chain_router::SourceSet;

/// Selects the active wallets at the start of a session.
pub(super) fn select_active<W: SyncWallet>(wallet: &mut W) -> Result<(), W::Error> {
    let sync_state = wallet.get_sync_state()?;
    let heights = sync_state
        .fully_scanned_height()
        .zip(sync_state.last_known_chain_height());
    let Some((fully_scanned, chain_height)) = heights else {
        return reset(wallet);
    };
    for scan_state in wallet.get_wallet_scan_states()? {
        let next_block = match scan_state.next_block {
            None if scan_state.is_paused => Some(fully_scanned + 1),
            Some(next) if !scan_state.is_paused && fully_scanned == chain_height => {
                (next <= chain_height).then_some(next)
            }
            next_block => next_block,
        };
        wallet.set_next_block(scan_state.wallet_id, next_block)?;
    }
    Ok(())
}

/// Records that no block is scanned for any wallet.
pub(super) fn reset<W: SyncWallet>(wallet: &mut W) -> Result<(), W::Error> {
    for scan_state in wallet.get_wallet_scan_states()? {
        let next_block = scan_state.is_paused.then_some(scan_state.birthday);
        wallet.set_next_block(scan_state.wallet_id, next_block)?;
    }
    Ok(())
}

/// Records that the blocks above `height` were replaced.
pub(super) fn rewind<W: SyncWallet>(wallet: &mut W, height: BlockHeight) -> Result<(), W::Error> {
    for scan_state in wallet.get_wallet_scan_states()? {
        if let Some(next_block) = scan_state.next_block.filter(|next| *next > height + 1) {
            let birthday = scan_state.birthday;
            wallet.set_next_block(
                scan_state.wallet_id,
                Some(next_block.min(birthday.max(height + 1))),
            )?;
        }
    }
    Ok(())
}

/// The active wallets. Some can have transparent addresses and no viewing key.
pub(super) fn active_ids<W: SyncWallet>(wallet: &W) -> Result<BTreeSet<WalletId>, W::Error> {
    let scan_states = wallet.get_wallet_scan_states()?;
    let active = scan_states
        .iter()
        .filter(|state| state.next_block.is_none());
    Ok(active.map(|state| state.wallet_id).collect())
}

/// The viewing keys of the active wallets.
pub(super) fn active_ufvks<W: SyncWallet>(
    wallet: &W,
) -> Result<HashMap<WalletAccountId, UnifiedFullViewingKey>, W::Error> {
    let behind: Vec<_> = wallet
        .get_wallet_scan_states()?
        .into_iter()
        .filter(|scan_state| scan_state.next_block.is_some())
        .map(|scan_state| scan_state.wallet_id)
        .collect();
    let mut ufvks = wallet.get_unified_full_viewing_keys()?;
    ufvks.retain(|account_id, _| !behind.contains(&account_id.wallet_id));
    Ok(ufvks)
}

/// The wallets that are behind and that the user did not pause.
#[cfg(not(feature = "darkside_test"))]
pub(super) fn behind<W: SyncWallet>(
    wallet: &W,
) -> Result<Vec<crate::wallet::traits::WalletScanState>, W::Error> {
    let mut scan_states = wallet.get_wallet_scan_states()?;
    scan_states.retain(|scan_state| scan_state.next_block.is_some() && !scan_state.is_paused);
    Ok(scan_states)
}

/// The first wallet that is not paused and that `sources` and `config` give no data for. Before
/// `is_pq_active`, no block has post-quantum data.
#[cfg(not(feature = "darkside_test"))]
pub(super) fn unmet_need<W: SyncWallet>(
    wallet: &W,
    sources: &SourceSet,
    config: &SyncConfig,
    is_pq_active: bool,
) -> Result<Option<(WalletId, SyncNeed)>, W::Error> {
    let ufvks = wallet.get_unified_full_viewing_keys()?;
    let has_keys = |wallet_id| ufvks.keys().any(|account| account.wallet_id == wallet_id);
    let scan_states = wallet.get_wallet_scan_states()?;
    // a wallet without keys has a scan state only for its transparent addresses
    let transparent = scan_states
        .iter()
        .filter(|state| !state.is_paused && !has_keys(state.wallet_id))
        .map(|state| (state.wallet_id, true, false));
    let watched = wallet.get_watched_pq_receivers()?;
    let post_quantum = watched
        .iter()
        .filter(|receivers| is_pq_active && receivers.imported)
        .map(|receivers| (receivers.wallet_id, false, true));
    let mut needs = transparent.chain(post_quantum).filter_map(|(id, t, pq)| {
        let need = SyncNeed::unmet(sources, config, t, pq)?;
        Some((id, need))
    });
    Ok(needs.next())
}
