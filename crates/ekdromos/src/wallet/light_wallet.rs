//! The keys of a wallet and the addresses that they derive.

use std::collections::{BTreeMap, BTreeSet};

use bip0039::Mnemonic;
use ekdromos_common::{
    pq::{PqKeyId, PqLedger, PqReceiver},
    price::PriceList,
};
use ekdromos_persistence::{AccountRecord, AccountRecordRef, WalletRecord, WalletRecordRef};
use incrementalmerkletree::Position;
use pepper_sync::{
    keys::{
        KeyId, WalletAccountId, WalletId,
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
    WalletDb,
    chain::ChainState,
    error::{KeyError, SummaryError, WalletImportError},
    keys::unified::{
        DEFAULT_ADDRESS_REVISION, ReceiverSelection, UnifiedAddressId, UnifiedAddressSpec,
        UnifiedKeyStore, WalletUnifiedAddress,
    },
    summary::data::{TransactionSummaries, WalletEvents},
};

/// What a user needs to know about a wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletSummary<'a> {
    /// The ID, which the accounts of the wallet have.
    pub wallet_id: WalletId,
    /// The name that the user gave. It can be empty.
    pub name: &'a str,
    /// The first block that can have a transaction of the wallet.
    pub birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub is_paused: bool,
    /// The last block that the balance of the wallet includes. `None` before its first scan. The
    /// post-quantum balance has its own height, see [`super::pq::PqBalance::scanned_height`].
    pub scanned_height: Option<BlockHeight>,
}

/// A wallet was not removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WalletRemovalError {
    /// The client has no such wallet.
    #[error(transparent)]
    Unknown(#[from] UnknownWallet),
    /// A client always has its first wallet.
    #[error("the first wallet of a client cannot be removed")]
    FirstWallet,
}

/// The client has no wallet with the ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the client has no wallet {0}")]
pub struct UnknownWallet(pub WalletId);

/// Keys that enter a wallet together, with their addresses.
///
/// A rescan does not change it. The data that the keys find is in [`super::chain::ChainState`].
#[derive(Debug)]
pub(super) struct LightWallet {
    /// The name that the user gave. It can be empty.
    pub(super) name: String,
    /// The seed, stored as a zip339 mnemonic. `None` if the keys were imported without it.
    pub(super) mnemonic: Option<Mnemonic>,
    /// The first block that can have a transaction of the keys.
    pub(super) birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub(super) is_paused: bool,
    /// Empty if the wallet has only post-quantum receivers.
    pub(super) unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    pub(super) unified_addresses: BTreeMap<UnifiedAddressId, WalletUnifiedAddress>,
    pub(super) transparent_addresses: BTreeMap<TransparentAddressId, String>,
    /// The watched post-quantum receivers. The position of a receiver is its key index.
    pub(super) pq_receivers: BTreeMap<AccountId, Vec<PqReceiver>>,
}

impl LightWallet {
    /// A wallet without addresses.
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
        wallet_id: WalletId,
        record: WalletRecord,
    ) -> Result<Self, KeyError> {
        let mut light_wallet = Self {
            name: record.name,
            is_paused: record.is_paused,
            ..Self::new(record.mnemonic, record.birthday, BTreeMap::new())
        };
        for (account, record) in record.accounts {
            let account_id = wallet_id.account(account);
            light_wallet
                .unified_addresses
                .extend(derive_unified_addresses(account_id, &record)?);
            for (scope, address_index) in record.transparent_addresses {
                match record
                    .keys
                    .generate_transparent_address(address_index, scope)
                {
                    Ok(address) => {
                        light_wallet.transparent_addresses.insert(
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
                light_wallet
                    .pq_receivers
                    .insert(account, record.pq_receivers);
            }
            if !(has_receivers && matches!(record.keys, UnifiedKeyStore::Empty)) {
                light_wallet.unified_key_store.insert(account, record.keys);
            }
        }
        Ok(light_wallet)
    }

    /// The stored form. Only the index and the receivers of an address are stored.
    pub(super) fn to_record(&self) -> WalletRecordRef<'_> {
        let accounts: BTreeSet<_> = self
            .unified_key_store
            .keys()
            .chain(self.pq_receivers.keys())
            .copied()
            .collect();
        WalletRecordRef {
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

    /// Each watched post-quantum receiver with its key. `wallet_id` is the ID of this wallet.
    pub(super) fn pq_receiver_entries(
        &self,
        wallet_id: WalletId,
    ) -> impl Iterator<Item = (PqKeyId, PqReceiver)> {
        self.pq_receivers
            .iter()
            .flat_map(move |(account_id, receivers)| {
                let account_id = wallet_id.account(*account_id);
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

impl WalletDb {
    /// Adds `wallet` with the next free ID.
    pub(super) fn add_wallet(
        &mut self,
        light_wallet: LightWallet,
    ) -> Result<WalletId, WalletImportError> {
        let sapling_activation = self
            .chain_type
            .activation_height(NetworkUpgrade::Sapling)
            .expect("should have some sapling activation height");
        if light_wallet.birthday < sapling_activation {
            return Err(WalletImportError::BirthdayBelowSapling(
                light_wallet.birthday,
                sapling_activation,
            ));
        }
        let wallet_id = self
            .wallets
            .keys()
            .next_back()
            .and_then(|last| last.next())
            .ok_or(WalletImportError::TooManyWallets)?;
        self.wallets.insert(wallet_id, light_wallet);
        self.mark_dirty();
        Ok(wallet_id)
    }

    /// Adds the keys of `ufvk` in a new wallet, which shares the blocks, transactions and note
    /// commitment trees of the wallet. The key can be unrelated to the other keys.
    ///
    /// The wallet has one account, [`WalletId::first_account`]. The next sync scans the
    /// blocks from `birthday` that the client already has when the other wallets are at the chain
    /// tip. Until then, the notes of this wallet are not spendable, because their spends can be
    /// unknown.
    pub fn import_ufvk(
        &mut self,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        let keys = UnifiedKeyStore::new_from_ufvk(self.chain_type, ufvk)?;
        let viewing_key = UnifiedFullViewingKey::try_from(&keys)?;
        for (account_id, account_keys) in self.accounts() {
            if shares_a_key(&viewing_key, &account_keys.try_into()?) {
                return Err(WalletImportError::AlreadyInWallet(account_id));
            }
        }
        let wallet_id = self.add_wallet(LightWallet::new(
            None,
            birthday,
            BTreeMap::from([(AccountId::ZERO, keys)]),
        ))?;
        self.chain.next_blocks.insert(wallet_id, birthday);
        self.add_first_addresses(wallet_id.first_account())?;
        Ok(wallet_id)
    }

    /// Derives the addresses that every account starts with.
    pub(super) fn add_first_addresses(
        &mut self,
        account_id: WalletAccountId,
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

    /// The wallet that the client was created with.
    pub(super) fn first_wallet(&self) -> &LightWallet {
        &self.wallets[&WalletId::FIRST]
    }

    /// The wallets in the sequence of their IDs.
    pub fn wallets(&self) -> impl Iterator<Item = WalletSummary<'_>> {
        self.wallets
            .iter()
            .map(|(wallet_id, light_wallet)| WalletSummary {
                wallet_id: *wallet_id,
                name: &light_wallet.name,
                birthday: light_wallet.birthday,
                is_paused: light_wallet.is_paused,
                scanned_height: self.scanned_height(*wallet_id, light_wallet),
            })
    }

    fn scanned_height(
        &self,
        wallet_id: WalletId,
        light_wallet: &LightWallet,
    ) -> Option<BlockHeight> {
        let scanned_height = if light_wallet.unified_key_store.is_empty() {
            let scanned = self.chain.pq_ledger.scanned(wallet_id)?;
            scanned.height
        } else if let Some(next_block) = self.chain.next_blocks.get(&wallet_id) {
            *next_block - 1
        } else {
            self.chain.sync_state.fully_scanned_height()?
        };
        Some(scanned_height).filter(|height| *height >= light_wallet.birthday)
    }

    /// Sets the name that the user sees. The wallet does not use it.
    pub fn rename_wallet(
        &mut self,
        wallet_id: WalletId,
        name: String,
    ) -> Result<(), UnknownWallet> {
        self.light_wallet_mut(wallet_id)?.name = name;
        self.mark_dirty();
        Ok(())
    }

    /// Excludes a wallet from sync, or includes it again.
    ///
    /// The data of a paused wallet stays as of [`WalletSummary::scanned_height`], and sources get no
    /// request for its transparent addresses. After a resume, the next sync scans the missed blocks
    /// when the other wallets are at the chain tip.
    pub fn set_wallet_paused(
        &mut self,
        wallet_id: WalletId,
        is_paused: bool,
    ) -> Result<(), UnknownWallet> {
        self.light_wallet_mut(wallet_id)?.is_paused = is_paused;
        self.mark_dirty();
        Ok(())
    }

    /// Removes a wallet with its notes, coins and addresses. The transactions that only this wallet
    /// has are removed too. The first wallet cannot be removed.
    ///
    /// Sync must not run, because it can add data of the wallet again. Use
    /// [`crate::lightclient::LightClient::remove_wallet`], which stops it.
    pub fn remove_wallet(&mut self, wallet_id: WalletId) -> Result<(), WalletRemovalError> {
        if wallet_id == WalletId::FIRST {
            return Err(WalletRemovalError::FirstWallet);
        }
        if self.wallets.remove(&wallet_id).is_none() {
            return Err(UnknownWallet(wallet_id).into());
        }
        let is_removed = |account_id: WalletAccountId| account_id.wallet_id == wallet_id;

        // A witness is kept for each marked note, so the marks of the removed notes must go.
        let position = |note: &dyn PositionedNote| note.position_of(wallet_id);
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

        let mut affected = self.wallet_txids(wallet_id);
        for transaction in self.chain.wallet_transactions.values_mut() {
            if transaction.has_outputs_of(is_removed) {
                affected.insert(transaction.txid());
                *transaction = transaction.with_outputs_of(|account_id| !is_removed(account_id));
            }
        }
        self.chain.pq_ledger.clear_wallet(wallet_id);
        self.chain.next_blocks.remove(&wallet_id);

        // a transaction can stay for another wallet, which has outputs of it or spends in it
        let still_used: BTreeSet<_> = self
            .wallets
            .keys()
            .flat_map(|other| self.wallet_txids(*other))
            .collect();
        self.chain
            .wallet_transactions
            .retain(|txid, _| !affected.contains(txid) || still_used.contains(txid));
        self.mark_dirty();
        Ok(())
    }

    /// The transactions that have outputs of a wallet or that spend them.
    fn wallet_txids(&self, wallet_id: WalletId) -> BTreeSet<TxId> {
        let is_of_wallet = |account_id: WalletAccountId| account_id.wallet_id == wallet_id;
        let mut txids = BTreeSet::new();
        for transaction in self.chain.wallet_transactions.values() {
            if transaction.has_outputs_of(is_of_wallet) {
                txids.insert(transaction.txid());
            }
            let coins = transaction.transparent_coins().iter();
            let spends = coins
                .filter(|coin| is_of_wallet(coin.key_id().account_id()))
                .map(|coin| coin.spending_transaction())
                .chain(spends_of(transaction.sapling_notes(), wallet_id))
                .chain(spends_of(transaction.orchard_notes(), wallet_id))
                .chain(spends_of(transaction.ironwood_notes(), wallet_id));
            txids.extend(spends.flatten());
        }
        for (output_id, coin) in self.chain.pq_ledger.coins() {
            if is_of_wallet(coin.key_id.account_id) {
                txids.insert(output_id.txid());
                txids.extend(coin.spend.map(|spend| spend.txid));
            }
        }
        txids
    }

    /// A database with only the data of one wallet, without spending keys. A transaction is the same in
    /// it as in a client that has only this wallet.
    pub(super) fn single_wallet_db(&self, wallet_id: WalletId) -> Result<Self, SummaryError> {
        let light_wallet = self
            .wallets
            .get(&wallet_id)
            .ok_or(UnknownWallet(wallet_id))?;
        let is_of_wallet = |account_id: WalletAccountId| account_id.wallet_id == wallet_id;
        let txids = self.wallet_txids(wallet_id);
        let transactions = self.chain.wallet_transactions.values();
        let pq_coins = self.chain.pq_ledger.coins().iter();
        let pq_scanned = self.chain.pq_ledger.scanned(wallet_id);
        let chain = ChainState {
            wallet_transactions: transactions
                .filter(|transaction| txids.contains(&transaction.txid()))
                .map(|transaction| {
                    let transaction = transaction.with_outputs_of(is_of_wallet);
                    (transaction.txid(), transaction)
                })
                .collect(),
            pq_ledger: PqLedger::from_parts(
                pq_coins
                    .filter(|(_, coin)| is_of_wallet(coin.key_id.account_id))
                    .map(|(output_id, coin)| (*output_id, coin.clone()))
                    .collect(),
                pq_scanned
                    .map(|scanned| (wallet_id, scanned))
                    .into_iter()
                    .collect(),
            ),
            sync_state: self.chain.sync_state.clone(),
            ..ChainState::new()
        };
        Ok(Self::from_parts(
            self.chain_type,
            BTreeMap::from([(wallet_id, light_wallet.to_view_only()?)]),
            chain,
            self.wallet_settings.clone(),
            PriceList::new(),
        ))
    }

    /// The summaries of [`Self::transaction_summaries`] for one wallet. Each has only the notes and
    /// coins of the wallet, so a payment from another wallet of the client is a received one.
    ///
    /// It copies the transactions of the wallet.
    pub async fn wallet_transaction_summaries(
        &self,
        wallet_id: WalletId,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        let view = self.single_wallet_db(wallet_id)?;
        view.transaction_summaries(reverse_sort).await
    }

    /// The events of [`Self::wallet_events`] for one wallet, see
    /// [`Self::wallet_transaction_summaries`].
    pub async fn wallet_events_of(
        &self,
        wallet_id: WalletId,
        sort_highest_to_lowest: bool,
    ) -> Result<WalletEvents, SummaryError> {
        let view = self.single_wallet_db(wallet_id)?;
        view.wallet_events(sort_highest_to_lowest).await
    }

    fn light_wallet_mut(&mut self, wallet_id: WalletId) -> Result<&mut LightWallet, UnknownWallet> {
        self.wallets
            .get_mut(&wallet_id)
            .ok_or(UnknownWallet(wallet_id))
    }

    /// Each account with its keys. A wallet with only post-quantum receivers has none.
    pub fn accounts(&self) -> impl Iterator<Item = (WalletAccountId, &UnifiedKeyStore)> {
        self.wallets.iter().flat_map(|(wallet_id, light_wallet)| {
            light_wallet
                .unified_key_store
                .iter()
                .map(|(account_id, keys)| (wallet_id.account(*account_id), keys))
        })
    }

    /// The keys of `account_id`.
    #[must_use]
    pub fn account_keys(&self, account_id: impl Into<WalletAccountId>) -> Option<&UnifiedKeyStore> {
        let account_id = account_id.into();
        self.wallets
            .get(&account_id.wallet_id)?
            .unified_key_store
            .get(&account_id.account_id)
    }

    /// The stored unified addresses, which all have shielded receivers.
    pub(super) fn shielded_addresses(
        &self,
    ) -> impl Iterator<Item = (&UnifiedAddressId, &WalletUnifiedAddress)> {
        self.wallets
            .values()
            .flat_map(|light_wallet| &light_wallet.unified_addresses)
    }

    pub(super) fn shielded_address(
        &self,
        address_id: UnifiedAddressId,
    ) -> Option<&WalletUnifiedAddress> {
        self.wallets
            .get(&address_id.account_id.wallet_id)?
            .unified_addresses
            .get(&address_id)
    }

    /// Stores an address of a wallet. Does nothing if the client does not have the wallet.
    pub(super) fn insert_shielded_address(
        &mut self,
        address_id: UnifiedAddressId,
        address: WalletUnifiedAddress,
    ) {
        if let Some(light_wallet) = self.wallets.get_mut(&address_id.account_id.wallet_id) {
            light_wallet.unified_addresses.insert(address_id, address);
        }
    }

    pub(super) fn transparent_address_entries(
        &self,
    ) -> impl Iterator<Item = (&TransparentAddressId, &String)> {
        self.wallets
            .values()
            .flat_map(|light_wallet| &light_wallet.transparent_addresses)
    }

    /// Stores an address of a wallet. Does nothing if the client does not have the wallet.
    pub(super) fn insert_transparent_address(
        &mut self,
        address_id: TransparentAddressId,
        address: String,
    ) {
        if let Some(light_wallet) = self.wallets.get_mut(&address_id.account_id().wallet_id) {
            light_wallet
                .transparent_addresses
                .insert(address_id, address);
        }
    }
}

/// The transactions that spend the notes of `wallet_id` in `notes`.
fn spends_of<N>(notes: &[N], wallet_id: WalletId) -> impl Iterator<Item = Option<TxId>>
where
    N: NoteInterface<KeyId = KeyId>,
{
    notes
        .iter()
        .filter(move |note| note.key_id().account_id.wallet_id == wallet_id)
        .map(OutputInterface::spending_transaction)
}

/// A note with its position in the note commitment tree.
trait PositionedNote {
    /// The position, if the note is of `wallet_id`.
    fn position_of(&self, wallet_id: WalletId) -> Option<Position>;
}

impl<N: NoteInterface<KeyId = KeyId>> PositionedNote for N {
    fn position_of(&self, wallet_id: WalletId) -> Option<Position> {
        self.position()
            .filter(|_| self.key_id().account_id.wallet_id == wallet_id)
    }
}

/// Files written before unified addresses shared one diversifier index across receivers can hold a
/// sapling receiver at an index with no sapling address. Those entries move up to the next index that
/// has one, which keeps a sapling-only first address unchanged.
fn derive_unified_addresses(
    account_id: WalletAccountId,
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
