//! Which keyrings the normal scan covers, and from which block the others must be scanned.
//!
//! A keyring without a next block is active: the scan ranges of the wallet apply to it. The others are
//! behind. They were imported or paused while the wallet scanned blocks without their keys.

use std::collections::HashMap;

use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus::BlockHeight;

use crate::{
    keys::KeyringAccountId,
    wallet::traits::{KeyringScanState, SyncWallet},
};

/// Selects the active keyrings at the start of a session.
pub(super) fn select_active<W: SyncWallet>(wallet: &mut W) -> Result<(), W::Error> {
    let sync_state = wallet.get_sync_state()?;
    let heights = sync_state
        .fully_scanned_height()
        .zip(sync_state.last_known_chain_height());
    let Some((fully_scanned, chain_height)) = heights else {
        return reset(wallet);
    };
    for keyring in wallet.get_keyring_scan_states()? {
        let next_block = match keyring.next_block {
            None if keyring.is_paused => Some(fully_scanned + 1),
            Some(next) if !keyring.is_paused && fully_scanned == chain_height => {
                (next <= chain_height).then_some(next)
            }
            next_block => next_block,
        };
        wallet.set_next_block(keyring.keyring_id, next_block)?;
    }
    Ok(())
}

/// Records that no block is scanned for any keyring.
pub(super) fn reset<W: SyncWallet>(wallet: &mut W) -> Result<(), W::Error> {
    for keyring in wallet.get_keyring_scan_states()? {
        let next_block = keyring.is_paused.then_some(keyring.birthday);
        wallet.set_next_block(keyring.keyring_id, next_block)?;
    }
    Ok(())
}

/// Records that the blocks above `height` were replaced.
pub(super) fn rewind<W: SyncWallet>(wallet: &mut W, height: BlockHeight) -> Result<(), W::Error> {
    for keyring in wallet.get_keyring_scan_states()? {
        if let Some(next_block) = keyring.next_block.filter(|next| *next > height + 1) {
            let birthday = keyring.birthday;
            wallet.set_next_block(
                keyring.keyring_id,
                Some(next_block.min(birthday.max(height + 1))),
            )?;
        }
    }
    Ok(())
}

/// The viewing keys of the active keyrings.
pub(super) fn active_ufvks<W: SyncWallet>(
    wallet: &W,
) -> Result<HashMap<KeyringAccountId, UnifiedFullViewingKey>, W::Error> {
    let behind: Vec<_> = wallet
        .get_keyring_scan_states()?
        .into_iter()
        .filter(|keyring| keyring.next_block.is_some())
        .map(|keyring| keyring.keyring_id)
        .collect();
    let mut ufvks = wallet.get_unified_full_viewing_keys()?;
    ufvks.retain(|account_id, _| !behind.contains(&account_id.keyring_id));
    Ok(ufvks)
}

/// The keyrings that are behind and that the user did not pause.
#[cfg(not(feature = "darkside_test"))]
pub(super) fn behind<W: SyncWallet>(wallet: &W) -> Result<Vec<KeyringScanState>, W::Error> {
    let mut keyrings = wallet.get_keyring_scan_states()?;
    keyrings.retain(|keyring| keyring.next_block.is_some() && !keyring.is_paused);
    Ok(keyrings)
}
