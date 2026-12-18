//! The keys of a wallet and the addresses that they derive.

use std::collections::{BTreeMap, BTreeSet};

use bip0039::Mnemonic;
use ekdromos_common::{
    pq::{PqKeyId, PqLedger, PqReceiver},
    price::PriceList,
};
use ekdromos_persistence::{AccountRecord, AccountRecordRef, KeyringRecord, KeyringRecordRef};
use incrementalmerkletree::Position;
use pepper_sync::{
    keys::{
        KeyId, KeyringAccountId, KeyringId,
        transparent::{TransparentAddressId, TransparentScope, encode_address},
    },
    wallet::{KeyIdInterface as _, NoteInterface, OutputInterface},
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::keys::NonHardenedChildIndex;
use zip32::AccountId;

use crate::config::ChainType;

use super::{
    LightWallet,
    chain::ChainState,
    error::{KeyError, KeyringImportError, SummaryError},
    keys::unified::{
        DEFAULT_ADDRESS_REVISION, ReceiverSelection, UnifiedAddressId, UnifiedAddressSpec,
        UnifiedKeyStore, WalletUnifiedAddress,
    },
    summary::data::{TransactionSummaries, WalletEvents},
};

/// What a user needs to know about a keyring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringSummary<'a> {
    /// The ID, which the accounts of the keyring have.
    pub keyring_id: KeyringId,
    /// The name that the user gave. It can be empty.
    pub name: &'a str,
    /// The first block that can have a transaction of the keyring.
    pub birthday: BlockHeight,
    /// Whether the user excluded the keyring from sync.
    pub is_paused: bool,
    /// The last block that the balance of the keyring includes. `None` before its first scan. The
    /// post-quantum balance has its own height, see [`super::pq::PqBalance::scanned_height`].
    pub scanned_height: Option<BlockHeight>,
}

/// A keyring was not removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyringRemovalError {
    /// The wallet has no such keyring.
    #[error(transparent)]
    Unknown(#[from] UnknownKeyring),
    /// The wallet always has its first keyring.
    #[error("the first keyring of a wallet cannot be removed")]
    FirstKeyring,
}

/// The wallet has no keyring with the ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the wallet has no keyring {0}")]
pub struct UnknownKeyring(pub KeyringId);

/// Keys that enter a wallet together, with their addresses.
///
/// A rescan does not change it. The data that the keys find is in [`super::chain::ChainState`].
#[derive(Debug)]
pub(super) struct Keyring {
    /// The name that the user gave. It can be empty.
    pub(super) name: String,
    /// The seed, stored as a zip339 mnemonic. `None` if the keys were imported without it.
    pub(super) mnemonic: Option<Mnemonic>,
    /// The first block that can have a transaction of the keys.
    pub(super) birthday: BlockHeight,
    /// Whether the user excluded the keyring from sync.
    pub(super) is_paused: bool,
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
            name: String::new(),
            mnemonic,
            birthday,
            is_paused: false,
            unified_key_store,
            unified_addresses: BTreeMap::new(),
            transparent_addresses: BTreeMap::new(),
            pq_receivers: BTreeMap::new(),
        }
    }

    /// A copy without the seed and the spending keys.
    pub(super) fn to_view_only(&self) -> Result<Self, KeyError> {
        let unified_key_store = self
            .unified_key_store
            .iter()
            .map(|(account, keys)| {
                let keys = match keys {
                    UnifiedKeyStore::Empty => UnifiedKeyStore::Empty,
                    keys => UnifiedKeyStore::View(Box::new(keys.try_into()?)),
                };
                Ok((*account, keys))
            })
            .collect::<Result<_, KeyError>>()?;
        Ok(Self {
            name: self.name.clone(),
            mnemonic: None,
            birthday: self.birthday,
            is_paused: self.is_paused,
            unified_key_store,
            unified_addresses: self.unified_addresses.clone(),
            transparent_addresses: self.transparent_addresses.clone(),
            pq_receivers: self.pq_receivers.clone(),
        })
    }

    /// Derives the addresses of `record`.
    pub(super) fn from_record(
        chain_type: ChainType,
        keyring_id: KeyringId,
        record: KeyringRecord,
    ) -> Result<Self, KeyError> {
        let mut keyring = Self {
            name: record.name,
            is_paused: record.is_paused,
            ..Self::new(record.mnemonic, record.birthday, BTreeMap::new())
        };
        for (account, record) in record.accounts {
            let account_id = keyring_id.account(account);
            keyring
                .unified_addresses
                .extend(derive_unified_addresses(account_id, &record)?);
            for (scope, address_index) in record.transparent_addresses {
                match record
                    .keys
                    .generate_transparent_address(address_index, scope)
                {
                    Ok(address) => {
                        keyring.transparent_addresses.insert(
                            TransparentAddressId::new(account_id, scope, address_index),
                            encode_address(&chain_type, address),
                        );
                    }
                    Err(KeyError::NoViewCapability) => (),
                    Err(e) => return Err(e),
                }
            }
            let has_receivers = !record.pq_receivers.is_empty();
            if has_receivers {
                keyring.pq_receivers.insert(account, record.pq_receivers);
            }
            if !(has_receivers && matches!(record.keys, UnifiedKeyStore::Empty)) {
                keyring.unified_key_store.insert(account, record.keys);
            }
        }
        Ok(keyring)
    }

    /// The stored form. Only the index and the receivers of an address are stored.
    pub(super) fn to_record(&self) -> KeyringRecordRef<'_> {
        let accounts: BTreeSet<_> = self
            .unified_key_store
            .keys()
            .chain(self.pq_receivers.keys())
            .copied()
            .collect();
        KeyringRecordRef {
            name: &self.name,
            mnemonic: self.mnemonic.as_ref(),
            birthday: self.birthday,
            is_paused: self.is_paused,
            accounts: accounts
                .into_iter()
                .map(|account| (account, self.to_account_record(account)))
                .collect(),
        }
    }

    fn to_account_record(&self, account: AccountId) -> AccountRecordRef<'_> {
        AccountRecordRef {
            keys: self
                .unified_key_store
                .get(&account)
                .unwrap_or(&UnifiedKeyStore::Empty),
            unified_addresses: self
                .unified_addresses
                .iter()
                .filter(|(id, _)| id.account_id.account_id == account)
                .map(|(id, stored)| {
                    let address = stored.address();
                    let spec = UnifiedAddressSpec {
                        receivers: ReceiverSelection {
                            orchard: address.orchard().is_some(),
                            sapling: address.sapling().is_some(),
                        },
                        revision: stored.revision(),
                    };
                    (id.address_index, spec)
                })
                .collect(),
            transparent_addresses: self
                .transparent_addresses
                .keys()
                .filter(|id| id.account_id().account_id == account)
                .map(|id| (id.scope(), id.address_index()))
                .collect(),
            pq_receivers: self.pq_receivers.get(&account).map_or(&[], Vec::as_slice),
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
    /// The keyring has one account, [`KeyringId::first_account`]. The next sync scans the
    /// blocks from `birthday` that the wallet already has when the other keyrings are at the chain
    /// tip. Until then, the notes of this keyring are not spendable, because their spends can be
    /// unknown.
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
        self.chain.next_blocks.insert(keyring_id, birthday);
        self.add_first_addresses(keyring_id.first_account())?;
        Ok(keyring_id)
    }

    /// Derives the addresses that every account starts with.
    pub(super) fn add_first_addresses(
        &mut self,
        account_id: KeyringAccountId,
    ) -> Result<(), KeyError> {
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

    /// The keyrings in the sequence of their IDs.
    pub fn keyrings(&self) -> impl Iterator<Item = KeyringSummary<'_>> {
        self.keyrings
            .iter()
            .map(|(keyring_id, keyring)| KeyringSummary {
                keyring_id: *keyring_id,
                name: &keyring.name,
                birthday: keyring.birthday,
                is_paused: keyring.is_paused,
                scanned_height: self.scanned_height(*keyring_id, keyring),
            })
    }

    fn scanned_height(&self, keyring_id: KeyringId, keyring: &Keyring) -> Option<BlockHeight> {
        let scanned_height = if keyring.unified_key_store.is_empty() {
            let scanned = self.chain.pq_ledger.scanned(keyring_id)?;
            scanned.height
        } else if let Some(next_block) = self.chain.next_blocks.get(&keyring_id) {
            *next_block - 1
        } else {
            self.chain.sync_state.fully_scanned_height()?
        };
        Some(scanned_height).filter(|height| *height >= keyring.birthday)
    }

    /// Sets the name that the user sees. The wallet does not use it.
    pub fn rename_keyring(
        &mut self,
        keyring_id: KeyringId,
        name: String,
    ) -> Result<(), UnknownKeyring> {
        self.keyring_mut(keyring_id)?.name = name;
        self.mark_dirty();
        Ok(())
    }

    /// Excludes a keyring from sync, or includes it again.
    ///
    /// The data of a paused keyring stays as of [`KeyringSummary::scanned_height`], and sources get no
    /// request for its transparent addresses. After a resume, the next sync scans the missed blocks
    /// when the other keyrings are at the chain tip.
    pub fn set_keyring_paused(
        &mut self,
        keyring_id: KeyringId,
        is_paused: bool,
    ) -> Result<(), UnknownKeyring> {
        self.keyring_mut(keyring_id)?.is_paused = is_paused;
        self.mark_dirty();
        Ok(())
    }

    /// Removes a keyring with its notes, coins and addresses. The transactions that only this keyring
    /// has are removed too. The first keyring cannot be removed.
    ///
    /// Sync must not run, because it can add data of the keyring again. Use
    /// [`crate::lightclient::LightClient::remove_keyring`], which stops it.
    pub fn remove_keyring(&mut self, keyring_id: KeyringId) -> Result<(), KeyringRemovalError> {
        if keyring_id == KeyringId::FIRST {
            return Err(KeyringRemovalError::FirstKeyring);
        }
        if self.keyrings.remove(&keyring_id).is_none() {
            return Err(UnknownKeyring(keyring_id).into());
        }
        let is_removed = |account_id: KeyringAccountId| account_id.keyring_id == keyring_id;

        // A witness is kept for each marked note, so the marks of the removed notes must go.
        let position = |note: &dyn PositionedNote| note.position_of(keyring_id);
        let transactions = self.chain.wallet_transactions.values();
        let sapling: Vec<_> = transactions
            .clone()
            .flat_map(|transaction| transaction.sapling_notes())
            .filter_map(|note| position(note))
            .collect();
        let orchard: Vec<_> = transactions
            .clone()
            .flat_map(|transaction| transaction.orchard_notes())
            .filter_map(|note| position(note))
            .collect();
        let ironwood: Vec<_> = transactions
            .flat_map(|transaction| transaction.ironwood_notes())
            .filter_map(|note| position(note))
            .collect();
        let trees = &mut self.chain.shard_trees;
        for note_position in sapling {
            let _is_marked = trees.sapling.remove_mark(note_position, None);
        }
        for note_position in orchard {
            let _is_marked = trees.orchard.remove_mark(note_position, None);
        }
        for note_position in ironwood {
            let _is_marked = trees.ironwood.remove_mark(note_position, None);
        }

        let mut affected = self.keyring_txids(keyring_id);
        for transaction in self.chain.wallet_transactions.values_mut() {
            if transaction.has_outputs_of(is_removed) {
                affected.insert(transaction.txid());
                *transaction = transaction.with_outputs_of(|account_id| !is_removed(account_id));
            }
        }
        self.chain.pq_ledger.clear_keyring(keyring_id);
        self.chain.next_blocks.remove(&keyring_id);

        // a transaction can stay for another keyring, which has outputs of it or spends in it
        let still_used: BTreeSet<_> = self
            .keyrings
            .keys()
            .flat_map(|other| self.keyring_txids(*other))
            .collect();
        self.chain
            .wallet_transactions
            .retain(|txid, _| !affected.contains(txid) || still_used.contains(txid));
        self.mark_dirty();
        Ok(())
    }

    /// The transactions that have outputs of a keyring or that spend them.
    fn keyring_txids(&self, keyring_id: KeyringId) -> BTreeSet<TxId> {
        let is_of_keyring = |account_id: KeyringAccountId| account_id.keyring_id == keyring_id;
        let mut txids = BTreeSet::new();
        for transaction in self.chain.wallet_transactions.values() {
            if transaction.has_outputs_of(is_of_keyring) {
                txids.insert(transaction.txid());
            }
            let coins = transaction.transparent_coins().iter();
            let spends = coins
                .filter(|coin| is_of_keyring(coin.key_id().account_id()))
                .map(|coin| coin.spending_transaction())
                .chain(spends_of(transaction.sapling_notes(), keyring_id))
                .chain(spends_of(transaction.orchard_notes(), keyring_id))
                .chain(spends_of(transaction.ironwood_notes(), keyring_id));
            txids.extend(spends.flatten());
        }
        for (output_id, coin) in self.chain.pq_ledger.coins() {
            if is_of_keyring(coin.key_id.account_id) {
                txids.insert(output_id.txid());
                txids.extend(coin.spend.map(|spend| spend.txid));
            }
        }
        txids
    }

    /// A wallet with only the data of one keyring, without spending keys. A transaction is the same in
    /// it as in a wallet that has only the keys of the keyring.
    pub(super) fn keyring_view(&self, keyring_id: KeyringId) -> Result<Self, SummaryError> {
        let keyring = self
            .keyrings
            .get(&keyring_id)
            .ok_or(UnknownKeyring(keyring_id))?;
        let is_of_keyring = |account_id: KeyringAccountId| account_id.keyring_id == keyring_id;
        let txids = self.keyring_txids(keyring_id);
        let transactions = self.chain.wallet_transactions.values();
        let pq_coins = self.chain.pq_ledger.coins().iter();
        let pq_scanned = self.chain.pq_ledger.scanned(keyring_id);
        let chain = ChainState {
            wallet_transactions: transactions
                .filter(|transaction| txids.contains(&transaction.txid()))
                .map(|transaction| {
                    let transaction = transaction.with_outputs_of(is_of_keyring);
                    (transaction.txid(), transaction)
                })
                .collect(),
            pq_ledger: PqLedger::from_parts(
                pq_coins
                    .filter(|(_, coin)| is_of_keyring(coin.key_id.account_id))
                    .map(|(output_id, coin)| (*output_id, coin.clone()))
                    .collect(),
                pq_scanned
                    .map(|scanned| (keyring_id, scanned))
                    .into_iter()
                    .collect(),
            ),
            sync_state: self.chain.sync_state.clone(),
            ..ChainState::new()
        };
        Ok(Self::from_parts(
            self.chain_type,
            BTreeMap::from([(keyring_id, keyring.to_view_only()?)]),
            chain,
            self.wallet_settings.clone(),
            PriceList::new(),
        ))
    }

    /// The summaries of [`Self::transaction_summaries`] for one keyring. Each has only the notes and
    /// coins of the keyring, so a payment from another keyring of the wallet is a received one.
    ///
    /// It copies the transactions of the keyring.
    pub async fn keyring_transaction_summaries(
        &self,
        keyring_id: KeyringId,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        let view = self.keyring_view(keyring_id)?;
        view.transaction_summaries(reverse_sort).await
    }

    /// The events of [`Self::wallet_events`] for one keyring, see
    /// [`Self::keyring_transaction_summaries`].
    pub async fn keyring_wallet_events(
        &self,
        keyring_id: KeyringId,
        sort_highest_to_lowest: bool,
    ) -> Result<WalletEvents, SummaryError> {
        let view = self.keyring_view(keyring_id)?;
        view.wallet_events(sort_highest_to_lowest).await
    }

    fn keyring_mut(&mut self, keyring_id: KeyringId) -> Result<&mut Keyring, UnknownKeyring> {
        self.keyrings
            .get_mut(&keyring_id)
            .ok_or(UnknownKeyring(keyring_id))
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

/// The transactions that spend the notes of `keyring_id` in `notes`.
fn spends_of<N>(notes: &[N], keyring_id: KeyringId) -> impl Iterator<Item = Option<TxId>>
where
    N: NoteInterface<KeyId = KeyId>,
{
    notes
        .iter()
        .filter(move |note| note.key_id().account_id.keyring_id == keyring_id)
        .map(OutputInterface::spending_transaction)
}

/// A note with its position in the note commitment tree.
trait PositionedNote {
    /// The position, if the note is of `keyring_id`.
    fn position_of(&self, keyring_id: KeyringId) -> Option<Position>;
}

impl<N: NoteInterface<KeyId = KeyId>> PositionedNote for N {
    fn position_of(&self, keyring_id: KeyringId) -> Option<Position> {
        self.position()
            .filter(|_| self.key_id().account_id.keyring_id == keyring_id)
    }
}

/// Files written before unified addresses shared one diversifier index across receivers can hold a
/// sapling receiver at an index with no sapling address. Those entries move up to the next index that
/// has one, which keeps a sapling-only first address unchanged.
fn derive_unified_addresses(
    account_id: KeyringAccountId,
    record: &AccountRecord,
) -> Result<BTreeMap<UnifiedAddressId, WalletUnifiedAddress>, KeyError> {
    let mut specs = BTreeMap::<u32, UnifiedAddressSpec>::new();
    for (stored_index, spec) in &record.unified_addresses {
        let (address_index, _) = record
            .keys
            .find_unified_address(*stored_index, spec.receivers)?;
        specs
            .entry(address_index)
            .and_modify(|merged| {
                merged.receivers.orchard |= spec.receivers.orchard;
                merged.receivers.sapling |= spec.receivers.sapling;
            })
            .or_insert(*spec);
    }
    specs
        .into_iter()
        .map(|(address_index, spec)| {
            let address_id = UnifiedAddressId {
                account_id,
                address_index,
            };
            let address = record
                .keys
                .generate_unified_address(address_index, spec.receivers)?;
            Ok((
                address_id,
                WalletUnifiedAddress::new(address, spec.revision),
            ))
        })
        .collect()
}

/// Whether both keys find the outputs of one pool.
fn shares_a_key(a: &UnifiedFullViewingKey, b: &UnifiedFullViewingKey) -> bool {
    let sapling = a.sapling().map(|key| key.to_bytes());
    let transparent = a.p2pkh().map(|key| key.serialize());
    (a.orchard().is_some() && a.orchard() == b.orchard())
        || (sapling.is_some() && sapling == b.sapling().map(|key| key.to_bytes()))
        || (transparent.is_some() && transparent == b.p2pkh().map(|key| key.serialize()))
}
