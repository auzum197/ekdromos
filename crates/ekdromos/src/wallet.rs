//! Core module, containing `crate::wallet::LightWallet` with methods for all wallet functionality.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tokio::sync::watch;

use bip0039::Mnemonic;

use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, Parameters};

use ekdromos_common::{pq::PqLedger, price::PriceList};
use pepper_sync::{
    keys::{KeyringId, transparent::TransparentAddressId},
    wallet::{NullifierMap, ShardTrees, SyncState, WalletTransaction},
};

use crate::config::{ChainType, WalletConfig};
use chain::ChainState;
use error::{PriceError, WalletError};
use keyring::Keyring;
use keys::unified::{
    DEFAULT_ADDRESS_REVISION, UnifiedAddressId, UnifiedAddressSpec, UnifiedKeyStore,
    WalletUnifiedAddress, WalletUnifiedAddressId,
};
use locks::OutputLocks;
use pepper_sync::keys::transparent::TransparentScope;
use zcash_transparent::keys::NonHardenedChildIndex;

pub mod error;
pub mod utils;

// these mods contain pieces of the impl LightWallet
pub mod balance;
mod chain;
pub mod disk;
mod keyring;
pub mod keys;
mod locks;
pub mod output;
pub mod pq;
pub mod spendable;
pub mod summary;
pub mod sync;
pub mod transaction;
mod zcb_traits;

pub use ekdromos_persistence::{WalletSettings, encryption};
pub use pepper_sync::config::{
    PerformanceLevel, SyncConfig, TransparentAddressDiscovery, TransparentAddressDiscoveryScopes,
    UnrecognizedBundlePolicy,
};

/// The address set every wallet starts with: the default unified address of account 0
/// and its first external transparent address. Address derivation later drops the
/// transparent entry when the keys cannot view transparent funds.
fn first_addresses(
    unified_key: &UnifiedKeyStore,
) -> (
    BTreeMap<UnifiedAddressId, UnifiedAddressSpec>,
    BTreeSet<TransparentAddressId>,
) {
    let mut unified_addresses = BTreeMap::new();
    if let Some(receivers) = unified_key.default_receivers() {
        unified_addresses.insert(
            UnifiedAddressId {
                account_id: zip32::AccountId::ZERO.into(),
                address_index: 0,
            },
            UnifiedAddressSpec {
                receivers,
                revision: DEFAULT_ADDRESS_REVISION,
            },
        );
    }
    let transparent_addresses = BTreeSet::from([TransparentAddressId::new(
        zip32::AccountId::ZERO.into(),
        TransparentScope::External,
        NonHardenedChildIndex::ZERO,
    )]);
    (unified_addresses, transparent_addresses)
}

/// Provides necessary information to recover the wallet without the wallet file.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct RecoveryInfo {
    /// 24-word mnemonic phrase.
    pub seed_phrase: String,
    /// Block height wallet was created.
    pub birthday: u64,
    /// Number of accounts in use.
    pub no_of_accounts: u32,
}

impl std::fmt::Display for RecoveryInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Wallet backup info:
{{
    seed phrase: {}
    birthday: {}
    no_of_accounts: {}
}}",
            self.seed_phrase, self.birthday, self.no_of_accounts,
        )
    }
}

/// Base data required to construct a new [`crate::wallet::LightWallet`].
pub(crate) struct WalletBase {
    pub(crate) unified_key_store: BTreeMap<zip32::AccountId, UnifiedKeyStore>,
    pub(crate) mnemonic: Option<Mnemonic>,
    pub(crate) birthday: BlockHeight,
    pub(crate) wallet_settings: WalletSettings,
}

/// In-memory wallet data struct
///
/// The `mnemonic` can be `None` in the case of a wallet created directly from UFVKs or USKs.
///
/// As no relevant transactions related to this wallet will exist below the wallet's birthday, sync will start from
/// `birthday` block height.
///
/// Every change to wallet state due to sync, send or creating addresses is counted.
/// A [`disk::WalletEncoder`] returns the bytes to be persisted when the count has moved since the last save. A [`crate::lightclient::LightClient`] saves its wallet this way without being asked.
#[derive(Debug)]
pub struct LightWallet {
    /// Blockchain network type
    chain_type: ChainType,
    /// It always has [`KeyringId::FIRST`]. Only that one can have a mnemonic.
    keyrings: BTreeMap<KeyringId, Keyring>,
    pub(crate) chain: ChainState,
    pub wallet_settings: WalletSettings,
    /// The current and historical daily price of zec.
    pub price_list: PriceList,
    /// The proposal the test harness is about to send. The wallet is watch-only, so this
    /// exists only for the tests.
    #[cfg(any(test, feature = "testutils"))]
    pub(crate) send_proposal: Option<crate::testutils::send::proposal::StoredProposal>,
    /// Advisory output locks held by in-flight proposals. Not persisted.
    output_locks: OutputLocks,
    /// Counts changes to the wallet state.
    changes: watch::Sender<u64>,
}

impl LightWallet {
    /// Create a new in-memory wallet from [`crate::config::WalletConfig`].
    #[allow(clippy::result_large_err)]
    pub fn new(chain_type: ChainType, wallet_config: WalletConfig) -> Result<Self, WalletError> {
        Self::from_base(chain_type, wallet_config.resolve(chain_type)?)
    }

    /// Construct a wallet from [`crate::wallet::WalletBase`], resolved from a [`crate::config::WalletConfig`].
    #[allow(clippy::result_large_err)]
    pub(crate) fn from_base(
        chain_type: ChainType,
        wallet_base: WalletBase,
    ) -> Result<Self, WalletError> {
        let WalletBase {
            unified_key_store,
            mnemonic,
            birthday,
            wallet_settings,
        } = wallet_base;

        let sapling_activation_height = chain_type
            .activation_height(zcash_protocol::consensus::NetworkUpgrade::Sapling)
            .expect("should have some sapling activation height");
        if birthday < sapling_activation_height {
            return Err(WalletError::BirthdayBelowSapling(
                u32::from(birthday),
                u32::from(sapling_activation_height),
            ));
        }

        let (unified_addresses, transparent_addresses) = first_addresses(
            unified_key_store
                .get(&zip32::AccountId::ZERO)
                .expect("account 0 must exist"),
        );

        let wallet = Self::from_file(disk::WalletFile {
            read_version: Self::serialized_version(),
            chain_type,
            mnemonic,
            birthday: BlockHeight::from_u32(birthday.into()),
            unified_key_store,
            unified_addresses,
            transparent_addresses,
            wallet_blocks: BTreeMap::new(),
            wallet_transactions: HashMap::new(),
            nullifier_map: NullifierMap::new(),
            outpoint_map: BTreeMap::new(),
            shard_trees: ShardTrees::new(),
            sync_state: SyncState::new(),
            wallet_settings,
            price_list: PriceList::new(),
            pq_ledger: PqLedger::default(),
            pq_receivers: BTreeMap::new(),
            imported_keyrings: BTreeMap::new(),
            pending_keyrings: BTreeMap::new(),
        })?;

        Ok(wallet)
    }

    /// The birthday of the keyring that the wallet was created with.
    #[must_use]
    pub fn birthday(&self) -> BlockHeight {
        self.first_keyring().birthday
    }

    #[must_use]
    pub fn chain_type(&self) -> ChainType {
        self.chain_type
    }

    #[must_use]
    pub fn wallet_transactions(&self) -> &HashMap<TxId, WalletTransaction> {
        &self.chain.wallet_transactions
    }

    /// The note commitment trees.
    #[must_use]
    pub fn shard_trees(&self) -> &ShardTrees {
        &self.chain.shard_trees
    }

    /// The scan progress.
    #[must_use]
    pub fn sync_state(&self) -> &SyncState {
        &self.chain.sync_state
    }

    /// Returns the wallet's mnemonic for internal operations.
    #[must_use]
    pub(crate) fn mnemonic(&self) -> Option<&Mnemonic> {
        self.first_keyring().mnemonic.as_ref()
    }

    #[must_use]
    pub fn mnemonic_phrase(&self) -> Option<String> {
        self.mnemonic().map(|m| m.phrase().to_string())
    }

    /// The unified addresses of the wallet, each with the revision that it was generated at. Those
    /// with shielded receivers are first.
    ///
    /// From NU8, each watched post-quantum receiver has its own address. To select one for a new
    /// payment, use [`Self::pq_receive_address`]. Only Revision 2 of ZIP 316 can encode it, see
    /// [`keys::unified::DEFAULT_ADDRESS_REVISION`].
    #[must_use]
    pub fn unified_addresses(&self) -> BTreeMap<WalletUnifiedAddressId, WalletUnifiedAddress> {
        self.shielded_addresses()
            .map(|(address_id, address)| ((*address_id).into(), address.clone()))
            .chain(self.pq_addresses())
            .collect()
    }

    #[must_use]
    pub fn transparent_addresses(&self) -> BTreeMap<TransparentAddressId, String> {
        self.transparent_address_entries()
            .map(|(address_id, address)| (*address_id, address.clone()))
            .collect()
    }

    /// What recovers the keyring that the wallet was created with. It does not include the imported
    /// keyrings, which the app must import again.
    #[must_use]
    pub fn recovery_info(&self) -> Option<RecoveryInfo> {
        Some(RecoveryInfo {
            seed_phrase: self.mnemonic_phrase()?,
            birthday: self.birthday().into(),
            no_of_accounts: self.first_keyring().unified_key_store.len() as u32,
        })
    }

    /// Derives the next account of the seed.
    #[allow(clippy::result_large_err)]
    pub fn create_new_account(&mut self) -> Result<(), WalletError> {
        let chain_type = self.chain_type;
        let mnemonic = self.mnemonic().ok_or(WalletError::MnemonicNotFound)?;
        let last_account = self.first_keyring().unified_key_store.keys().next_back();
        let account_id = last_account.map_or(Ok(zip32::AccountId::ZERO), |last_account| {
            last_account
                .next()
                .ok_or(WalletError::AccountCreationFailed)
        })?;
        let keys = UnifiedKeyStore::new_from_mnemonic(chain_type, mnemonic, account_id)?;
        self.keyrings.entry(KeyringId::FIRST).and_modify(|keyring| {
            keyring.unified_key_store.insert(account_id, keys);
        });

        Ok(())
    }

    /// Records a change to the wallet state, so the next [`disk::WalletEncoder::encode_changes`]
    /// returns bytes.
    pub fn mark_dirty(&mut self) {
        self.changes.send_modify(|count| *count += 1);
    }

    /// The change count. It moves on every change to the wallet state.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Update and return current price of ZEC.
    ///
    /// Currently only USD is supported.
    pub async fn update_current_price(&mut self) -> Result<f32, PriceError> {
        let current_price = crate::price::get_current_price().await?.price_usd;
        self.mark_dirty();

        Ok(current_price)
    }

    /// Prunes historical prices to days containing transactions in the wallet.
    ///
    /// Avoids pruning above fully scanned height.
    // TODO: under development
    pub fn prune_price_list(&mut self) {
        let Some(fully_scanned_height) = self.chain.sync_state.fully_scanned_height() else {
            return;
        };
        let transaction_times = self
            .chain
            .wallet_transactions
            .values()
            .filter(|transaction| {
                transaction
                    .status()
                    .get_confirmed_height()
                    .is_some_and(|height| height <= fully_scanned_height)
            })
            .map(pepper_sync::wallet::WalletTransaction::datetime)
            .collect();

        let prune_below = self
            .chain
            .wallet_blocks
            .get(&fully_scanned_height)
            .expect("fully scanned height should always be on a scan range boundary")
            .time();
        self.price_list.prune(transaction_times, prune_below);
    }

    /// Clears all wallet data obtained from the block chain including the sync state.
    ///
    /// Adds scan targets to the new sync state to prioritise scanning relevant parts of the chain on rescan.
    /// Addresses are not cleared.
    pub fn clear_all(&mut self) {
        self.chain.clear();
        self.price_list = PriceList::new();
        self.mark_dirty();
    }
}
