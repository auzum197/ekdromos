//! The type that a [`crate::lightclient::LightClient`] keeps in its lock.

use std::collections::BTreeMap;

use ekdromos_common::price::PriceList;
use pepper_sync::keys::WalletId;
use tokio::sync::watch;

use super::{WalletSettings, chain::ChainState, light_wallet::LightWallet, locks::OutputLocks};
use crate::config::ChainType;

/// The wallets of a client and the chain data that they share.
///
/// It is one unit for the lock, for sync and for the wallet file. An app uses it through its
/// [`crate::lightclient::LightClient`].
///
/// Every change due to sync, send or creating addresses is counted. A
/// [`super::disk::WalletEncoder`] returns the bytes to be persisted when the count has moved since
/// the last save.
#[derive(Debug)]
pub struct WalletDb {
    /// Blockchain network type
    pub(super) chain_type: ChainType,
    /// It always has [`WalletId::FIRST`]. Only that one can have a mnemonic.
    pub(super) wallets: BTreeMap<WalletId, LightWallet>,
    pub(crate) chain: ChainState,
    pub wallet_settings: WalletSettings,
    /// The current and historical daily price of zec.
    pub price_list: PriceList,
    /// The proposal the test harness is about to send. The wallet is watch-only, so this
    /// exists only for the tests.
    #[cfg(any(test, feature = "testutils"))]
    pub(crate) send_proposal: Option<crate::testutils::send::proposal::StoredProposal>,
    /// Advisory output locks held by in-flight proposals. Not persisted.
    pub(super) output_locks: OutputLocks,
    /// Counts the changes.
    pub(super) changes: watch::Sender<u64>,
}
