//! The keys of a wallet and the addresses that they derive.

use std::collections::BTreeMap;

use bip0039::Mnemonic;
use ekdromos_common::pq::{PqKeyId, PqReceiver};
use pepper_sync::{
    keys::{
        KeyringAccountId, KeyringId,
        transparent::{TransparentAddressId, TransparentScope, encode_address},
    },
    wallet::KeyIdInterface as _,
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::keys::NonHardenedChildIndex;
use zip32::AccountId;

use super::{
    LightWallet,
    error::{KeyError, KeyringImportError},
    keys::unified::{
        DEFAULT_ADDRESS_REVISION, UnifiedAddressId, UnifiedKeyStore, WalletUnifiedAddress,
    },
};

/// Keys that enter a wallet together, with their addresses.
///
/// A rescan does not change it. The data that the keys find is in [`super::chain::ChainState`].
#[derive(Debug)]
pub(super) struct Keyring {
    /// The seed, stored as a zip339 mnemonic. `None` if the keys were imported without it.
    pub(super) mnemonic: Option<Mnemonic>,
    /// The first block that can have a transaction of the keys.
    pub(super) birthday: BlockHeight,
    /// Empty if the keyring has only post-quantum receivers.
    pub(super) unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    pub(super) unified_addresses: BTreeMap<UnifiedAddressId, WalletUnifiedAddress>,
    pub(super) transparent_addresses: BTreeMap<TransparentAddressId, String>,
    /// The watched post-quantum receivers. The position of a receiver is its key index.
    pub(super) pq_receivers: BTreeMap<AccountId, Vec<PqReceiver>>,
}

impl Keyring {
    /// A keyring without addresses.
    pub(super) fn new(
        mnemonic: Option<Mnemonic>,
        birthday: BlockHeight,
        unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    ) -> Self {
        Self {
            mnemonic,
            birthday,
            unified_key_store,
            unified_addresses: BTreeMap::new(),
            transparent_addresses: BTreeMap::new(),
            pq_receivers: BTreeMap::new(),
        }
    }

    /// Each watched post-quantum receiver with its key. `keyring_id` is the ID of this keyring.
    pub(super) fn pq_receiver_entries(
        &self,
        keyring_id: KeyringId,
    ) -> impl Iterator<Item = (PqKeyId, PqReceiver)> {
        self.pq_receivers
            .iter()
            .flat_map(move |(account_id, receivers)| {
                let account_id = keyring_id.account(*account_id);
                (0..).zip(receivers).map(move |(key_index, receiver)| {
                    let key_id = PqKeyId {
                        account_id,
                        key_index,
                    };
                    (key_id, *receiver)
                })
            })
    }
}

impl LightWallet {
    /// Adds `keyring` with the next free ID.
    pub(super) fn add_keyring(
        &mut self,
        keyring: Keyring,
    ) -> Result<KeyringId, KeyringImportError> {
        let sapling_activation = self
            .chain_type
            .activation_height(NetworkUpgrade::Sapling)
            .expect("should have some sapling activation height");
        if keyring.birthday < sapling_activation {
            return Err(KeyringImportError::BirthdayBelowSapling(
                keyring.birthday,
                sapling_activation,
            ));
        }
        let keyring_id = self
            .keyrings
            .keys()
            .next_back()
            .and_then(|last| last.next())
            .ok_or(KeyringImportError::TooManyKeyrings)?;
        self.keyrings.insert(keyring_id, keyring);
        self.mark_dirty();
        Ok(keyring_id)
    }

    /// Adds the keys of `ufvk` in a new keyring, which shares the blocks, transactions and note
    /// commitment trees of the wallet. The key can be unrelated to the other keys.
    ///
    /// The keyring has one account, [`KeyringId::first_account`]. The next sync first scans the
    /// blocks from `birthday` that the wallet already has, only for this keyring. Until then, its
    /// notes are not spendable, because their spends can be unknown.
    pub fn import_ufvk(
        &mut self,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<KeyringId, KeyringImportError> {
        let keys = UnifiedKeyStore::new_from_ufvk(self.chain_type, ufvk)?;
        let viewing_key = UnifiedFullViewingKey::try_from(&keys)?;
        for (account_id, account_keys) in self.accounts() {
            if shares_a_key(&viewing_key, &account_keys.try_into()?) {
                return Err(KeyringImportError::AlreadyInWallet(account_id));
            }
        }
        let keyring_id = self.add_keyring(Keyring::new(
            None,
            birthday,
            BTreeMap::from([(AccountId::ZERO, keys)]),
        ))?;
        self.chain.pending_keyrings.insert(keyring_id, birthday);
        self.add_first_addresses(keyring_id.first_account())?;
        Ok(keyring_id)
    }

    /// Derives the addresses that every account starts with.
    fn add_first_addresses(&mut self, account_id: KeyringAccountId) -> Result<(), KeyError> {
        let keys = self
            .account_keys(account_id)
            .ok_or(KeyError::NoAccountKeys)?;
        let unified = keys
            .default_receivers()
            .map(|receivers| keys.find_unified_address(0, receivers))
            .transpose()?;
        let transparent = match keys
            .generate_transparent_address(NonHardenedChildIndex::ZERO, TransparentScope::External)
        {
            Ok(address) => Some(address),
            Err(KeyError::NoViewCapability) => None,
            Err(e) => return Err(e),
        };
        if let Some((address_index, address)) = unified {
            let address_id = UnifiedAddressId {
                account_id,
                address_index,
            };
            let address = WalletUnifiedAddress::new(address, DEFAULT_ADDRESS_REVISION);
            self.insert_shielded_address(address_id, address);
        }
        if let Some(address) = transparent {
            let address_id = TransparentAddressId::new(
                account_id,
                TransparentScope::External,
                NonHardenedChildIndex::ZERO,
            );
            let address = encode_address(&self.chain_type, address);
            self.insert_transparent_address(address_id, address);
        }
        Ok(())
    }

    /// The keyring that the wallet was created with.
    pub(super) fn first_keyring(&self) -> &Keyring {
        &self.keyrings[&KeyringId::FIRST]
    }

    /// The first block that can have a transaction of each keyring.
    pub fn keyring_birthdays(&self) -> impl Iterator<Item = (KeyringId, BlockHeight)> {
        self.keyrings
            .iter()
            .map(|(keyring_id, keyring)| (*keyring_id, keyring.birthday))
    }

    /// Each account with its keys. A keyring with only post-quantum receivers has none.
    pub fn accounts(&self) -> impl Iterator<Item = (KeyringAccountId, &UnifiedKeyStore)> {
        self.keyrings.iter().flat_map(|(keyring_id, keyring)| {
            keyring
                .unified_key_store
                .iter()
                .map(|(account_id, keys)| (keyring_id.account(*account_id), keys))
        })
    }

    /// The keys of `account_id`.
    #[must_use]
    pub fn account_keys(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Option<&UnifiedKeyStore> {
        let account_id = account_id.into();
        self.keyrings
            .get(&account_id.keyring_id)?
            .unified_key_store
            .get(&account_id.account_id)
    }

    /// The stored unified addresses, which all have shielded receivers.
    pub(super) fn shielded_addresses(
        &self,
    ) -> impl Iterator<Item = (&UnifiedAddressId, &WalletUnifiedAddress)> {
        self.keyrings
            .values()
            .flat_map(|keyring| &keyring.unified_addresses)
    }

    pub(super) fn shielded_address(
        &self,
        address_id: UnifiedAddressId,
    ) -> Option<&WalletUnifiedAddress> {
        self.keyrings
            .get(&address_id.account_id.keyring_id)?
            .unified_addresses
            .get(&address_id)
    }

    /// Stores an address of a keyring that the wallet has.
    pub(super) fn insert_shielded_address(
        &mut self,
        address_id: UnifiedAddressId,
        address: WalletUnifiedAddress,
    ) {
        if let Some(keyring) = self.keyrings.get_mut(&address_id.account_id.keyring_id) {
            keyring.unified_addresses.insert(address_id, address);
        }
    }

    pub(super) fn transparent_address_entries(
        &self,
    ) -> impl Iterator<Item = (&TransparentAddressId, &String)> {
        self.keyrings
            .values()
            .flat_map(|keyring| &keyring.transparent_addresses)
    }

    /// Stores an address of a keyring that the wallet has.
    pub(super) fn insert_transparent_address(
        &mut self,
        address_id: TransparentAddressId,
        address: String,
    ) {
        if let Some(keyring) = self.keyrings.get_mut(&address_id.account_id().keyring_id) {
            keyring.transparent_addresses.insert(address_id, address);
        }
    }
}

/// Whether both keys find the outputs of one pool.
fn shares_a_key(a: &UnifiedFullViewingKey, b: &UnifiedFullViewingKey) -> bool {
    let sapling = a.sapling().map(|key| key.to_bytes());
    let transparent = a.p2pkh().map(|key| key.serialize());
    (a.orchard().is_some() && a.orchard() == b.orchard())
        || (sapling.is_some() && sapling == b.sapling().map(|key| key.to_bytes()))
        || (transparent.is_some() && transparent == b.p2pkh().map(|key| key.serialize()))
}
