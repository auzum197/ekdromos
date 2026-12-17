//! The keys of a wallet and the addresses that they derive.

use std::collections::BTreeMap;

use bip0039::Mnemonic;
use pepper_sync::keys::transparent::TransparentAddressId;
use zcash_protocol::consensus::BlockHeight;
use zip32::AccountId;

use super::keys::unified::{UnifiedAddressId, UnifiedKeyStore, WalletUnifiedAddress};

/// Keys that enter a wallet together, with their addresses.
///
/// A rescan does not change it. The data that the keys find is in [`super::chain::ChainState`].
#[derive(Debug)]
pub(super) struct Keyring {
    /// The seed, stored as a zip339 mnemonic. `None` if the keys were imported without it.
    pub(super) mnemonic: Option<Mnemonic>,
    /// The first block that can have a transaction of the keys.
    pub(super) birthday: BlockHeight,
    pub(super) unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    pub(super) unified_addresses: BTreeMap<UnifiedAddressId, WalletUnifiedAddress>,
    pub(super) transparent_addresses: BTreeMap<TransparentAddressId, String>,
}
