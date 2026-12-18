//! One wallet of a client: its keys and the addresses that they derive.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use bip0039::Mnemonic;
use ekdromos_common::{
    pq::{PqKeyId, PqLedger, PqReceiver},
    price::PriceList,
};
use ekdromos_persistence::{
    AccountRecord, AccountRecordRef, WalletFile, WalletFileError, WalletFileRef, WalletRecord,
    WalletRecordRef,
};
use incrementalmerkletree::Position;
use pepper_sync::{
    keys::{
        KeyId, WalletAccountId, WalletId, decode_address, decode_unified_address,
        transparent::{TransparentAddressId, TransparentScope, encode_address},
    },
    wallet::{KeyIdInterface as _, NoteInterface, OutputInterface},
};
use zcash_keys::{
    address::{Address, UnifiedAddress},
    keys::UnifiedFullViewingKey,
};
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::{keys::NonHardenedChildIndex, pq::ParameterSet};
use zeroize::Zeroizing;
use zip32::AccountId;

use crate::config::ChainType;

use super::{
    RecoveryInfo, WalletDb, WalletSettings,
    chain::ChainState,
    encryption::EncryptionConfig,
    error::{KeyError, SummaryError, WalletError, WalletImportError},
    keys::unified::{
        DEFAULT_ADDRESS_REVISION, ReceiverSelection, UnifiedAddressId, UnifiedAddressSpec,
        UnifiedKeyStore, WalletUnifiedAddress,
    },
    summary::data::{TransactionSummaries, WalletEvents},
};

/// What a user needs to know about a wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletSummary {
    /// The ID, which the accounts of the wallet have.
    pub wallet_id: WalletId,
    /// The name that the user gave. It can be empty.
    pub name: String,
    /// The first block that can have a transaction of the wallet.
    pub birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub is_paused: bool,
    /// The last block that the balance of the wallet includes. `None` before its first scan. The
    /// post-quantum transparent balance has its own height, see [`super::pq::PqBalance::scanned_height`].
    pub scanned_height: Option<BlockHeight>,
}

/// A wallet was not removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WalletRemovalError {
    /// The client has no such wallet.
    #[error(transparent)]
    Unknown(#[from] UnknownWallet),
    /// A client always has a wallet.
    #[error("the last wallet of a client cannot be removed")]
    LastWallet,
}

/// An account was not added to a wallet.
#[derive(Debug, thiserror::Error)]
pub enum AccountCreationError {
    /// The client has no such wallet.
    #[error(transparent)]
    Unknown(#[from] UnknownWallet),
    /// Only a seed derives accounts.
    #[error("the wallet has no seed")]
    NoSeed,
    /// The wallet has the last ZIP 32 account.
    #[error("the wallet has the maximum number of accounts")]
    NoFreeAccount,
    /// The keys or the first addresses were not derived.
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// The client has no wallet with the ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the client has no wallet {0}")]
pub struct UnknownWallet(pub WalletId);

/// One wallet: keys that belong together, with their addresses. It has no chain data and needs no
/// network.
///
/// A wallet is a key store on its own: make one from a seed, a viewing key or an address, derive its
/// addresses, and store it with [`serialize_wallets`]. A [`crate::lightclient::LightClient`] can have
/// many wallets. It finds their transactions and has their balances.
///
/// A rescan does not change a wallet. The data that its keys find is in the chain data of the client.
#[derive(Clone, Debug)]
pub struct LightWallet {
    chain_type: ChainType,
    /// The ID that the keys of the address maps have. [`WalletId::FIRST`] outside a client.
    wallet_id: WalletId,
    /// The name that the user gave. It can be empty.
    pub(super) name: String,
    /// The seed, stored as a zip339 mnemonic. `None` if the keys were imported without it.
    pub(super) mnemonic: Option<Mnemonic>,
    /// The first block that can have a transaction of the keys.
    pub(super) birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub(super) is_paused: bool,
    /// Empty if the wallet has only addresses that it watches.
    pub(super) unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    pub(super) unified_addresses: BTreeMap<UnifiedAddressId, WalletUnifiedAddress>,
    /// The addresses that the keys derive. An account without keys has the watched addresses here,
    /// in the external scope, at the indices of their sequence.
    pub(super) transparent_addresses: BTreeMap<TransparentAddressId, String>,
    /// The watched post-quantum transparent receivers. The position of a receiver is its key index.
    pub(super) pq_receivers: BTreeMap<AccountId, Vec<PqReceiver>>,
}

impl LightWallet {
    /// A wallet without addresses.
    pub(super) fn new(
        chain_type: ChainType,
        mnemonic: Option<Mnemonic>,
        birthday: BlockHeight,
        unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    ) -> Self {
        Self {
            chain_type,
            wallet_id: WalletId::FIRST,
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

    /// A wallet with the first `no_of_accounts` accounts of a seed phrase. It has the spending keys.
    pub fn from_mnemonic(
        chain_type: ChainType,
        phrase: &str,
        no_of_accounts: NonZeroU32,
        birthday: BlockHeight,
    ) -> Result<Self, WalletImportError> {
        let mnemonic = Mnemonic::from_phrase(phrase).map_err(WalletImportError::Mnemonic)?;
        let keys = (0..no_of_accounts.get())
            .map(|index| {
                let account = AccountId::try_from(index)?;
                let keys = UnifiedKeyStore::new_from_mnemonic(chain_type, &mnemonic, account)?;
                Ok((account, keys))
            })
            .collect::<Result<BTreeMap<_, _>, KeyError>>()?;
        let accounts: Vec<_> = keys.keys().copied().collect();
        let mut wallet = Self::new(chain_type, Some(mnemonic), birthday, keys);
        for account in accounts {
            wallet.add_first_addresses(account)?;
        }
        Ok(wallet)
    }

    /// A wallet with one account, which has the unified full viewing key `ufvk`.
    pub fn from_ufvk(
        chain_type: ChainType,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<Self, WalletImportError> {
        let keys = UnifiedKeyStore::new_from_ufvk(chain_type, ufvk)?;
        let keys = BTreeMap::from([(AccountId::ZERO, keys)]);
        let mut wallet = Self::new(chain_type, None, birthday, keys);
        wallet.add_first_addresses(AccountId::ZERO)?;
        Ok(wallet)
    }

    /// A wallet that watches the post-quantum transparent receiver of a unified address. The other receivers of
    /// the address are not watched.
    pub fn from_pq_address(
        chain_type: ChainType,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<Self, WalletImportError> {
        let mut wallet = Self::new(chain_type, None, birthday, BTreeMap::new());
        wallet.watch_pq_address(address)?;
        Ok(wallet)
    }

    /// A wallet that watches one transparent address, a `t1` or `t3` address on mainnet, without a
    /// key that derives it. [`Self::watch_transparent_address`] adds more.
    ///
    /// A client finds its transactions only if transparent address discovery is on in the sync
    /// settings, and a source can receive transparent addresses. If not, the import and the sync
    /// fail with [`pepper_sync::error::SyncNeed`].
    pub fn from_transparent_address(
        chain_type: ChainType,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<Self, WalletImportError> {
        let mut wallet = Self::new(chain_type, None, birthday, BTreeMap::new());
        wallet.watch_transparent_address(address)?;
        Ok(wallet)
    }

    /// Watches one more transparent address. Only a wallet without keys can watch addresses,
    /// because a key derives its own.
    pub fn watch_transparent_address(&mut self, address: &str) -> Result<(), WalletImportError> {
        if !self.unified_key_store.is_empty() {
            return Err(WalletImportError::HasKeys);
        }
        let Address::Transparent(address) =
            decode_address(&self.chain_type, address).map_err(WalletImportError::Address)?
        else {
            return Err(WalletImportError::NotTransparent);
        };
        let address = encode_address(&self.chain_type, address);
        let account_id = self.wallet_id.first_account();
        if self
            .transparent_addresses()
            .any(|watched| watched == address)
        {
            return Err(WalletImportError::AlreadyInWallet(account_id));
        }
        // the watched addresses have the indices of their sequence
        let index = u32::try_from(self.transparent_addresses.len())
            .ok()
            .and_then(NonHardenedChildIndex::from_index)
            .ok_or(WalletImportError::TooManyAddresses)?;
        let address_id = TransparentAddressId::new(account_id, TransparentScope::External, index);
        self.transparent_addresses.insert(address_id, address);
        Ok(())
    }

    /// Watches the post-quantum transparent receiver of one more unified address. Only a wallet without keys
    /// can watch addresses.
    pub fn watch_pq_address(&mut self, address: &str) -> Result<(), WalletImportError> {
        if !self.unified_key_store.is_empty() {
            return Err(WalletImportError::HasKeys);
        }
        let address = decode_unified_address(&self.chain_type, address)
            .map_err(WalletImportError::Address)?;
        let (scheme, commitment) = address
            .pq_transparent()
            .ok_or(WalletImportError::NoPqReceiver)?;
        let receiver = PqReceiver {
            parameters: ParameterSet::from_address_scheme(scheme)
                .ok_or(WalletImportError::UnknownPqScheme)?,
            commitment: *commitment,
        };
        let account_id = self.wallet_id.first_account();
        let watched = self.pq_receivers.entry(AccountId::ZERO).or_default();
        if watched.contains(&receiver) {
            return Err(WalletImportError::AlreadyInWallet(account_id));
        }
        watched.push(receiver);
        Ok(())
    }

    /// Derives the next account of the seed, with its first addresses.
    pub fn add_account(&mut self) -> Result<AccountId, AccountCreationError> {
        let mnemonic = self.mnemonic.as_ref().ok_or(AccountCreationError::NoSeed)?;
        let last = self.unified_key_store.keys().next_back();
        let account = match last {
            Some(last) => last.next().ok_or(AccountCreationError::NoFreeAccount)?,
            None => AccountId::ZERO,
        };
        let keys = UnifiedKeyStore::new_from_mnemonic(self.chain_type, mnemonic, account)?;
        self.unified_key_store.insert(account, keys);
        self.add_first_addresses(account)?;
        Ok(account)
    }

    /// What recovers the wallet without its file, or `None` if it has no seed.
    #[must_use]
    pub fn recovery_info(&self) -> Option<RecoveryInfo> {
        Some(RecoveryInfo {
            seed_phrase: self.mnemonic_phrase()?,
            birthday: u32::from(self.birthday).into(),
            no_of_accounts: self.unified_key_store.len() as u32,
        })
    }

    /// Whether the wallet has no key and watches a transparent address, so its transactions can
    /// only come from address requests.
    pub(crate) fn watches_transparent(&self) -> bool {
        self.unified_key_store.is_empty() && !self.transparent_addresses.is_empty()
    }

    /// Whether the wallet has no key and watches a post-quantum transparent receiver, so its payments can only
    /// come from post-quantum transparent block data.
    pub(crate) fn watches_pq(&self) -> bool {
        self.unified_key_store.is_empty() && !self.pq_receivers.is_empty()
    }

    /// The network of the wallet.
    #[must_use]
    pub fn chain_type(&self) -> ChainType {
        self.chain_type
    }

    /// The name that the user gave. It can be empty.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets the name that the user sees.
    pub fn set_name(&mut self, name: String) {
        self.name = name;
    }

    /// The first block that can have a transaction of the wallet.
    #[must_use]
    pub fn birthday(&self) -> BlockHeight {
        self.birthday
    }

    /// The seed phrase, if the wallet was made from one.
    #[must_use]
    pub fn mnemonic_phrase(&self) -> Option<String> {
        let mnemonic = self.mnemonic.as_ref()?;
        Some(mnemonic.phrase().to_string())
    }

    /// The keys of each ZIP 32 account. A wallet that only watches addresses has none.
    pub fn accounts(&self) -> impl Iterator<Item = (AccountId, &UnifiedKeyStore)> {
        self.unified_key_store
            .iter()
            .map(|(account, keys)| (*account, keys))
    }

    /// The unified full viewing key of an account in its ZIP 316 encoding.
    pub fn viewing_key(&self, account: AccountId) -> Result<String, KeyError> {
        let keys = self.account_keys(account)?;
        UnifiedFullViewingKey::try_from(keys)?
            .encode(&self.chain_type)
            .map_err(|_| KeyError::NoViewCapability)
    }

    /// Derives the unified address of an account at `address_index`. The wallet does not store it.
    pub fn derive_unified_address(
        &self,
        account: AccountId,
        address_index: u32,
        receivers: ReceiverSelection,
    ) -> Result<UnifiedAddress, KeyError> {
        self.account_keys(account)?
            .generate_unified_address(address_index, receivers)
    }

    /// Derives the external transparent address of an account at `address_index`. The wallet does
    /// not store it.
    pub fn derive_transparent_address(
        &self,
        account: AccountId,
        address_index: u32,
    ) -> Result<String, KeyError> {
        let index = NonHardenedChildIndex::from_index(address_index)
            .ok_or(KeyError::InvalidNonHardenedChildIndex)?;
        let keys = self.account_keys(account)?;
        let address = keys.generate_transparent_address(index, TransparentScope::External)?;
        Ok(encode_address(&self.chain_type, address))
    }

    fn account_keys(&self, account: AccountId) -> Result<&UnifiedKeyStore, KeyError> {
        self.unified_key_store
            .get(&account)
            .ok_or(KeyError::NoAccountKeys)
    }

    /// The stored unified addresses, each with its account and index. All have shielded receivers.
    pub fn unified_addresses(
        &self,
    ) -> impl Iterator<Item = (AccountId, u32, &WalletUnifiedAddress)> {
        self.unified_addresses
            .iter()
            .map(|(id, address)| (id.account_id.account_id, id.address_index, address))
    }

    /// The encoded transparent addresses that the wallet knows or watches.
    pub fn transparent_addresses(&self) -> impl Iterator<Item = &str> {
        self.transparent_addresses.values().map(String::as_str)
    }

    /// The addresses of the watched post-quantum transparent receivers.
    pub fn pq_addresses(&self) -> impl Iterator<Item = UnifiedAddress> {
        let receivers = self.pq_receivers.values().flatten();
        receivers.map(PqReceiver::address)
    }

    /// Whether the wallet has a seed or a spending key.
    #[must_use]
    pub fn has_spending_keys(&self) -> bool {
        let mut keys = self.unified_key_store.values();
        self.mnemonic.is_some() || keys.any(UnifiedKeyStore::is_spending_key)
    }

    /// Whether sync scans blocks or asks for address transactions for the wallet. A wallet with only
    /// post-quantum transparent receivers has a scan of its own.
    pub(super) fn has_scanned_outputs(&self) -> bool {
        !self.unified_key_store.is_empty() || !self.transparent_addresses.is_empty()
    }

    /// Derives the addresses that every account with keys starts with.
    pub(super) fn add_first_addresses(&mut self, account: AccountId) -> Result<(), KeyError> {
        let account_id = self.wallet_id.account(account);
        let keys = self.account_keys(account)?;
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
            self.unified_addresses.insert(address_id, address);
        }
        if let Some(address) = transparent {
            let address_id = TransparentAddressId::new(
                account_id,
                TransparentScope::External,
                NonHardenedChildIndex::ZERO,
            );
            let address = encode_address(&self.chain_type, address);
            self.transparent_addresses.insert(address_id, address);
        }
        Ok(())
    }

    /// The wallet with `wallet_id` in the IDs of its addresses.
    pub(super) fn with_id(mut self, wallet_id: WalletId) -> Self {
        let account_id = |id: WalletAccountId| wallet_id.account(id.account_id);
        self.unified_addresses = std::mem::take(&mut self.unified_addresses)
            .into_iter()
            .map(|(id, address)| {
                let id = UnifiedAddressId {
                    account_id: account_id(id.account_id),
                    address_index: id.address_index,
                };
                (id, address)
            })
            .collect();
        self.transparent_addresses = std::mem::take(&mut self.transparent_addresses)
            .into_iter()
            .map(|(id, address)| {
                let account_id = account_id(id.account_id());
                let id = TransparentAddressId::new(account_id, id.scope(), id.address_index());
                (id, address)
            })
            .collect();
        self.wallet_id = wallet_id;
        self
    }

    /// A copy without the seed and the spending keys.
    pub fn to_view_only(&self) -> Result<Self, KeyError> {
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
            chain_type: self.chain_type,
            wallet_id: self.wallet_id,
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
            ..Self::new(
                chain_type,
                record.mnemonic,
                record.birthday,
                BTreeMap::new(),
            )
        };
        light_wallet.wallet_id = wallet_id;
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
            for (index, address) in (0..).zip(record.watched_transparent) {
                let Ok(Address::Transparent(_)) = decode_address(&chain_type, &address) else {
                    return Err(KeyError::KeyDecodingError);
                };
                let index =
                    NonHardenedChildIndex::from_index(index).ok_or(KeyError::KeyDecodingError)?;
                let address_id =
                    TransparentAddressId::new(account_id, TransparentScope::External, index);
                light_wallet
                    .transparent_addresses
                    .insert(address_id, address);
            }
            if !record.pq_receivers.is_empty() {
                light_wallet
                    .pq_receivers
                    .insert(account, record.pq_receivers);
            }
            // an account that only watches addresses has no keys
            if !matches!(record.keys, UnifiedKeyStore::Empty) {
                light_wallet.unified_key_store.insert(account, record.keys);
            }
        }
        Ok(light_wallet)
    }

    /// The stored form. Only the index and the receivers of an address are stored.
    pub(super) fn to_record(&self) -> WalletRecordRef<'_> {
        let with_addresses = self.transparent_addresses.keys();
        let accounts: BTreeSet<_> = self
            .unified_key_store
            .keys()
            .chain(self.pq_receivers.keys())
            .copied()
            .chain(with_addresses.map(|id| id.account_id().account_id))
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
        let has_keys = self.unified_key_store.contains_key(&account);
        let transparent = || {
            let addresses = self.transparent_addresses.iter();
            addresses.filter(move |(id, _)| id.account_id().account_id == account)
        };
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
            transparent_addresses: transparent()
                .filter(|_| has_keys)
                .map(|(id, _)| (id.scope(), id.address_index()))
                .collect(),
            pq_receivers: self.pq_receivers.get(&account).map_or(&[], Vec::as_slice),
            watched_transparent: transparent()
                .filter(|_| !has_keys)
                .map(|(_, address)| address.as_str())
                .collect(),
        }
    }

    /// Each watched post-quantum transparent receiver with its key. `wallet_id` is the ID of this wallet.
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
    /// Adds a wallet, which then shares the blocks, the transactions and the note commitment trees of
    /// the client. Its keys can be unrelated to those of the other wallets, and it can have a seed.
    ///
    /// The next sync scans the blocks from the birthday of the wallet that the client already has,
    /// when the other wallets are at the chain tip. Until then, its notes are not spendable, because
    /// their spends can be unknown.
    pub fn import_wallet(&mut self, wallet: LightWallet) -> Result<WalletId, WalletImportError> {
        if wallet.chain_type.to_string() != self.chain_type.to_string() {
            return Err(WalletImportError::WrongChain(wallet.chain_type));
        }
        let sapling_activation = self
            .chain_type
            .activation_height(NetworkUpgrade::Sapling)
            .expect("should have some sapling activation height");
        if wallet.birthday < sapling_activation {
            return Err(WalletImportError::BirthdayBelowSapling(
                wallet.birthday,
                sapling_activation,
            ));
        }
        self.derive_pq_receivers()?;
        if let Some(account_id) = self.account_with_keys_of(&wallet)? {
            return Err(WalletImportError::AlreadyInWallet(account_id));
        }
        let wallet_id = self
            .wallets
            .keys()
            .next_back()
            .and_then(|last| last.next())
            .ok_or(WalletImportError::TooManyWallets)?;
        if wallet.has_scanned_outputs() {
            self.chain.next_blocks.insert(wallet_id, wallet.birthday);
        }
        self.wallets.insert(wallet_id, wallet.with_id(wallet_id));
        self.mark_dirty();
        Ok(wallet_id)
    }

    /// An account of the client that has a key or a watched address of `wallet`.
    fn account_with_keys_of(
        &self,
        wallet: &LightWallet,
    ) -> Result<Option<WalletAccountId>, KeyError> {
        let seed = wallet.mnemonic.as_ref().map(Mnemonic::entropy);
        for (wallet_id, own) in &self.wallets {
            if seed.is_some() && own.mnemonic.as_ref().map(Mnemonic::entropy) == seed {
                return Ok(Some(wallet_id.first_account()));
            }
        }
        for keys in wallet.unified_key_store.values() {
            let viewing_key = UnifiedFullViewingKey::try_from(keys)?;
            for (account_id, own) in self.accounts() {
                if shares_a_key(&viewing_key, &own.try_into()?) {
                    return Ok(Some(account_id));
                }
            }
        }
        let mut addresses = self.transparent_address_entries();
        let transparent = addresses
            .find(|(_, address)| {
                wallet
                    .transparent_addresses()
                    .any(|a| a == address.as_str())
            })
            .map(|(id, _)| id.account_id());
        let receivers: Vec<_> = wallet.pq_receivers.values().flatten().collect();
        let post_quantum = self
            .pq_receiver_entries()
            .find(|(_, receiver)| receivers.contains(&receiver))
            .map(|(key_id, _)| key_id.account_id);
        Ok(transparent.or(post_quantum))
    }

    /// A copy of a wallet, with its seed and spending keys if it has them.
    pub fn export_wallet(&self, wallet_id: WalletId) -> Result<LightWallet, UnknownWallet> {
        let wallet = self
            .wallets
            .get(&wallet_id)
            .ok_or(UnknownWallet(wallet_id))?;
        Ok(wallet.clone().with_id(WalletId::FIRST))
    }

    /// [`Self::import_wallet`] of [`LightWallet::from_ufvk`].
    pub fn import_ufvk(
        &mut self,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        self.import_wallet(LightWallet::from_ufvk(self.chain_type, ufvk, birthday)?)
    }

    /// [`Self::import_wallet`] of [`LightWallet::from_transparent_address`].
    pub fn import_transparent_address(
        &mut self,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        let wallet = LightWallet::from_transparent_address(self.chain_type, address, birthday)?;
        self.import_wallet(wallet)
    }

    /// Watches one more transparent address in a wallet without keys, see
    /// [`LightWallet::watch_transparent_address`]. The next sync asks for all transactions of the
    /// wallet from its birthday.
    ///
    /// Sync must not run, because it can record a scan that did not have the address.
    pub fn watch_transparent_address(
        &mut self,
        wallet_id: WalletId,
        address: &str,
    ) -> Result<(), WalletImportError> {
        let birthday = self.light_wallet_mut(wallet_id)?.birthday;
        let added = LightWallet::from_transparent_address(self.chain_type, address, birthday)?;
        if let Some(account_id) = self.account_with_keys_of(&added)? {
            return Err(WalletImportError::AlreadyInWallet(account_id));
        }
        self.light_wallet_mut(wallet_id)?
            .watch_transparent_address(address)?;
        self.chain.next_blocks.insert(wallet_id, birthday);
        self.mark_dirty();
        Ok(())
    }

    /// Watches the post-quantum transparent receiver of one more address in a wallet without keys, see
    /// [`LightWallet::watch_pq_address`]. The next sync scans for all receivers of the wallet from
    /// the NU8 activation or its birthday.
    pub fn watch_pq_address(
        &mut self,
        wallet_id: WalletId,
        address: &str,
    ) -> Result<(), WalletImportError> {
        let birthday = self.light_wallet_mut(wallet_id)?.birthday;
        let added = LightWallet::from_pq_address(self.chain_type, address, birthday)?;
        self.derive_pq_receivers()?;
        if let Some(account_id) = self.account_with_keys_of(&added)? {
            return Err(WalletImportError::AlreadyInWallet(account_id));
        }
        self.light_wallet_mut(wallet_id)?
            .watch_pq_address(address)?;
        self.chain.pq_ledger.clear_wallet(wallet_id);
        self.mark_dirty();
        Ok(())
    }

    /// Derives the next account of the seed of a wallet, see [`LightWallet::add_account`].
    ///
    /// `first_block` is the first block that can have a transaction of the account. The next sync
    /// scans the blocks from it that the client already has, for all accounts of the wallet. Give
    /// the block after the chain tip for an account that was never used, and no block is scanned
    /// again.
    ///
    /// Sync must not run, because it has the keys from its start.
    pub fn create_account(
        &mut self,
        wallet_id: WalletId,
        first_block: BlockHeight,
    ) -> Result<AccountId, AccountCreationError> {
        let light_wallet = self.light_wallet_mut(wallet_id)?;
        let account = light_wallet.add_account()?;
        let birthday = light_wallet.birthday;
        // The blocks above the fully scanned height can have ranges that are not scanned for the
        // other accounts of the wallet, so the wallet is never recorded as scanned above it.
        let scanned = self.chain.sync_state.fully_scanned_height();
        let unscanned = scanned.map_or(birthday, |height| height + 1);
        let first_block = first_block.min(unscanned).max(birthday);
        let next_blocks = &mut self.chain.next_blocks;
        let next_block = next_blocks.entry(wallet_id).or_insert(first_block);
        *next_block = first_block.min(*next_block);
        self.mark_dirty();
        Ok(account)
    }

    /// What recovers a wallet without its file, or `None` if it has no seed.
    pub fn recovery_info_of(
        &self,
        wallet_id: WalletId,
    ) -> Result<Option<RecoveryInfo>, UnknownWallet> {
        let light_wallet = self
            .wallets
            .get(&wallet_id)
            .ok_or(UnknownWallet(wallet_id))?;
        Ok(light_wallet.recovery_info())
    }

    /// The wallet with the lowest ID. It is the wallet that the client was created with, until
    /// that one is removed.
    pub(super) fn first_wallet(&self) -> &LightWallet {
        let first = self.wallets.values().next();
        first.expect("a client always has a wallet")
    }

    /// The wallets in the sequence of their IDs.
    pub fn wallets(&self) -> impl Iterator<Item = WalletSummary> {
        self.wallets
            .iter()
            .map(|(wallet_id, light_wallet)| WalletSummary {
                wallet_id: *wallet_id,
                name: light_wallet.name.clone(),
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
        let shared = || match self.chain.next_blocks.get(&wallet_id) {
            Some(next_block) => Some(*next_block - 1),
            None => self.chain.sync_state.fully_scanned_height(),
        };
        // before NU8, no block has post-quantum transparent data
        let post_quantum = || match self.chain.pq_ledger.scanned(wallet_id) {
            Some(scanned) => Some(scanned.height),
            None if !self.is_nu8_active() => self.chain.sync_state.fully_scanned_height(),
            None => None,
        };
        // a wallet with keys has the height of its post-quantum transparent coins in its balance
        let watches_pq =
            light_wallet.unified_key_store.is_empty() && !light_wallet.pq_receivers.is_empty();
        let scanned_height = match (light_wallet.has_scanned_outputs(), watches_pq) {
            (true, true) => shared()?.min(post_quantum()?),
            (true, false) => shared()?,
            (false, _) => post_quantum()?,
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
    /// has are removed too. The last wallet of a client cannot be removed.
    ///
    /// Sync must not run, because it can add data of the wallet again. Use
    /// [`crate::lightclient::LightClient::remove_wallet`], which stops it.
    pub fn remove_wallet(&mut self, wallet_id: WalletId) -> Result<(), WalletRemovalError> {
        if !self.wallets.contains_key(&wallet_id) {
            return Err(UnknownWallet(wallet_id).into());
        }
        if self.wallets.len() == 1 {
            return Err(WalletRemovalError::LastWallet);
        }
        self.wallets.remove(&wallet_id);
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

    /// The wallets that have outputs of a transaction or that spend in it. None if the client does
    /// not have the transaction.
    ///
    /// A payment between two wallets of the client has both. [`Self::transaction_summaries`] has it
    /// as a payment of the client to itself, and the list of each wallet has it as sent or received.
    #[must_use]
    pub fn transaction_wallets(&self, txid: TxId) -> BTreeSet<WalletId> {
        let wallet_ids = self.wallets.keys().copied();
        wallet_ids
            .filter(|wallet_id| self.wallet_txids(*wallet_id).contains(&txid))
            .collect()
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

    /// Each account with its keys. A wallet with only post-quantum transparent receivers has none.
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

/// Serializes wallets as a wallet file without chain data. [`deserialize_wallets`] and a
/// [`crate::lightclient::LightClient`] can read it. The first wallet of the list is the first wallet
/// of such a client.
///
/// With `encryption`, the bytes are an envelope that needs the passphrase. Its key derivation is slow
/// on purpose.
pub fn serialize_wallets(
    wallets: &[LightWallet],
    encryption: Option<EncryptionConfig>,
) -> Result<Vec<u8>, WalletError> {
    let Some(first) = wallets.first() else {
        return Err(WalletImportError::NoWallets.into());
    };
    let chain_type = first.chain_type;
    if let Some(other) = wallets
        .iter()
        .find(|wallet| wallet.chain_type.to_string() != chain_type.to_string())
    {
        return Err(WalletImportError::WrongChain(other.chain_type).into());
    }
    let mut records = BTreeMap::new();
    let mut wallet_id = Some(WalletId::FIRST);
    for wallet in wallets {
        let id = wallet_id.ok_or(WalletImportError::TooManyWallets)?;
        records.insert(id, wallet.to_record());
        wallet_id = id.next();
    }
    // The plaintext has the seeds and the spending keys, so its buffer is zeroized on drop.
    let mut plaintext = Zeroizing::new(vec![]);
    WalletFileRef {
        chain_type,
        wallets: records,
        chain: &ChainState::new(),
        wallet_settings: &WalletSettings::default(),
        price_list: &PriceList::new(),
    }
    .write(&mut *plaintext, &chain_type)
    .map_err(WalletFileError::from)?;
    Ok(match encryption {
        Some(encryption) => encryption.derive()?.encrypt(&plaintext)?,
        None => plaintext.to_vec(),
    })
}

/// Reads the wallets of a wallet file, in the sequence of their IDs. The file can be from
/// [`serialize_wallets`] or from the store of a client. The chain data of the file is not used.
pub fn deserialize_wallets(
    bytes: &[u8],
    chain_type: ChainType,
    passphrase: Option<String>,
) -> Result<Vec<LightWallet>, WalletError> {
    let (file, _) = WalletFile::read_encrypted(bytes, chain_type, passphrase)?;
    file.wallets
        .into_values()
        .map(|record| {
            Ok(LightWallet::from_record(
                chain_type,
                WalletId::FIRST,
                record,
            )?)
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use ekdromos_common::serialization::ReadableWriteable as _;
    use zcash_keys::keys::{Era, UnifiedSpendingKey};

    use super::*;
    use crate::{
        testutils::vectors::seeds::{CHIMNEY_BETTER_SEED, HOSPITAL_MUSEUM_SEED},
        wallet::encryption::{self, Argon2Params},
    };

    const CHAIN: ChainType = ChainType::Mainnet;
    const BIRTHDAY: BlockHeight = BlockHeight::from_u32(2_000_000);
    const PASSPHRASE: &str = "a passphrase for the keys";

    fn seed_wallet(phrase: &str) -> LightWallet {
        let accounts = NonZeroU32::new(2).unwrap();
        LightWallet::from_mnemonic(CHAIN, phrase, accounts, BIRTHDAY).unwrap()
    }

    fn pq_address() -> String {
        let receiver = PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [7; 32],
        };
        receiver.address().encode(&CHAIN)
    }

    /// A seed, a viewing key and two addresses, as an app can keep them together.
    fn key_store() -> Vec<LightWallet> {
        let mut seed = seed_wallet(HOSPITAL_MUSEUM_SEED);
        seed.set_name("Savings".into());
        let other = seed_wallet(CHIMNEY_BETTER_SEED);
        let ufvk = other.viewing_key(AccountId::ZERO).unwrap();
        let address = other.transparent_addresses().next().unwrap();
        vec![
            LightWallet::from_ufvk(CHAIN, ufvk, BIRTHDAY).unwrap(),
            seed,
            LightWallet::from_pq_address(CHAIN, &pq_address(), BIRTHDAY).unwrap(),
            LightWallet::from_transparent_address(CHAIN, address, BIRTHDAY + 5).unwrap(),
        ]
    }

    /// What a wallet has, without the ID that a client gives it.
    fn content(wallet: &LightWallet) -> impl PartialEq + std::fmt::Debug {
        let keys: Vec<_> = wallet
            .accounts()
            .map(|(account, keys)| {
                let mut bytes = vec![];
                keys.write(&mut bytes, CHAIN).unwrap();
                (account, bytes)
            })
            .collect();
        let unified: Vec<_> = wallet
            .unified_addresses()
            .map(|(account, index, address)| (account, index, address.encode(&CHAIN)))
            .collect();
        (
            (wallet.name().to_string(), wallet.mnemonic_phrase()),
            (wallet.birthday(), wallet.has_spending_keys()),
            keys,
            unified,
            wallet.transparent_addresses().collect::<Vec<_>>().join(","),
            wallet.pq_addresses().collect::<Vec<_>>(),
        )
    }

    #[test]
    fn each_kind_of_wallet_has_its_keys_and_addresses() {
        let [viewing, seed, post_quantum, transparent] = &key_store()[..] else {
            panic!("the key store has four wallets");
        };
        assert_eq!(seed.accounts().count(), 2);
        assert!(seed.has_spending_keys() && seed.mnemonic_phrase().is_some());
        // each account has its first address
        assert_eq!(seed.unified_addresses().count(), 2);

        assert_eq!(viewing.accounts().count(), 1);
        assert!(!viewing.has_spending_keys());
        let derived =
            viewing.derive_unified_address(AccountId::ZERO, 0, ReceiverSelection::orchard_only());
        let (_, _, stored) = viewing.unified_addresses().next().unwrap();
        assert_eq!(&derived.unwrap(), stored.address());

        for watched in [post_quantum, transparent] {
            assert_eq!(watched.accounts().count(), 0);
            assert!(matches!(
                watched.viewing_key(AccountId::ZERO),
                Err(KeyError::NoAccountKeys)
            ));
        }
        assert_eq!(post_quantum.pq_addresses().count(), 1);
        assert_eq!(
            transparent.transparent_addresses().collect::<Vec<_>>(),
            viewing.transparent_addresses().collect::<Vec<_>>()
        );
    }

    #[test]
    fn stored_wallets_are_read_back() {
        let wallets = key_store();
        let kdf = Argon2Params {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let encryption = EncryptionConfig::with_params(PASSPHRASE.to_string(), kdf);
        for (encryption, passphrase) in [
            (None, None),
            (Some(encryption), Some(PASSPHRASE.to_string())),
        ] {
            let is_encrypted = encryption.is_some();
            let bytes = serialize_wallets(&wallets, encryption).unwrap();
            assert_eq!(encryption::is_encrypted(&bytes), is_encrypted);
            let read_back = deserialize_wallets(&bytes, CHAIN, passphrase).unwrap();
            assert_eq!(read_back.len(), wallets.len());
            for (read_back, wallet) in read_back.iter().zip(&wallets) {
                assert_eq!(content(read_back), content(wallet));
            }
            assert!(deserialize_wallets(&bytes, ChainType::Testnet, None).is_err());
            if is_encrypted {
                assert!(deserialize_wallets(&bytes, CHAIN, None).is_err());
                assert!(deserialize_wallets(&bytes, CHAIN, Some("wrong".into())).is_err());
            }
        }
        assert!(matches!(
            serialize_wallets(&[], None),
            Err(WalletError::Import(WalletImportError::NoWallets))
        ));
        let other_chain = LightWallet::from_mnemonic(
            ChainType::Testnet,
            HOSPITAL_MUSEUM_SEED,
            NonZeroU32::MIN,
            1.into(),
        );
        let mixed = [wallets[0].clone(), other_chain.unwrap()];
        assert!(matches!(
            serialize_wallets(&mixed, None),
            Err(WalletError::Import(WalletImportError::WrongChain(_)))
        ));
    }

    #[test]
    fn view_only_copy_has_no_seed_and_no_spending_key() {
        let seed = seed_wallet(HOSPITAL_MUSEUM_SEED);
        let entropy = seed.mnemonic.clone().unwrap().into_entropy();
        let (_, keys) = seed.accounts().next().unwrap();
        let spending_key = UnifiedSpendingKey::try_from(keys).unwrap();
        let spending_key = spending_key.to_bytes(Era::Orchard);
        let contains = |bytes: &[u8], secret: &[u8]| {
            bytes.windows(secret.len()).any(|window| window == secret)
        };

        let stored = serialize_wallets(std::slice::from_ref(&seed), None).unwrap();
        let view_only = seed.to_view_only().unwrap();
        let stored_view = serialize_wallets(std::slice::from_ref(&view_only), None).unwrap();
        for secret in [&entropy, &spending_key] {
            assert!(contains(&stored, secret));
            assert!(!contains(&stored_view, secret));
        }
        assert!(!view_only.has_spending_keys());
        for account in [0, 1].map(|index| AccountId::try_from(index).unwrap()) {
            let viewing_key = view_only.viewing_key(account).unwrap();
            assert_eq!(viewing_key, seed.viewing_key(account).unwrap());
        }
        assert_eq!(
            view_only.transparent_addresses().collect::<Vec<_>>(),
            seed.transparent_addresses().collect::<Vec<_>>()
        );
    }

    #[test]
    fn keys_and_addresses_of_another_kind_are_refused() {
        let birthday = BIRTHDAY;
        let seed = seed_wallet(HOSPITAL_MUSEUM_SEED);
        let shielded = seed.unified_addresses().next().unwrap().2.encode(&CHAIN);
        let transparent = seed.transparent_addresses().next().unwrap();

        let refused = LightWallet::from_transparent_address(CHAIN, &shielded, birthday);
        assert!(matches!(refused, Err(WalletImportError::NotTransparent)));
        let refused = LightWallet::from_transparent_address(CHAIN, &pq_address(), birthday);
        assert!(matches!(refused, Err(WalletImportError::NotTransparent)));
        let refused = LightWallet::from_pq_address(CHAIN, transparent, birthday);
        assert!(matches!(refused, Err(WalletImportError::Address(_))));
        let refused = LightWallet::from_pq_address(CHAIN, &shielded, birthday);
        assert!(matches!(refused, Err(WalletImportError::NoPqReceiver)));
        let refused = LightWallet::from_ufvk(
            ChainType::Testnet,
            seed.viewing_key(AccountId::ZERO).unwrap(),
            birthday,
        );
        assert!(matches!(refused, Err(WalletImportError::Key(_))));
        let refused = LightWallet::from_mnemonic(CHAIN, "not a phrase", NonZeroU32::MIN, birthday);
        assert!(matches!(refused, Err(WalletImportError::Mnemonic(_))));
    }
    /// A seed derives accounts, each with its first addresses, and transparent addresses.
    #[test]
    fn seed_derives_accounts_and_addresses() {
        let mut wallet = seed_wallet(HOSPITAL_MUSEUM_SEED);
        let third = AccountId::try_from(2).unwrap();
        assert_eq!(wallet.add_account().unwrap(), third);
        let with_three = LightWallet::from_mnemonic(
            CHAIN,
            HOSPITAL_MUSEUM_SEED,
            3.try_into().unwrap(),
            BIRTHDAY,
        );
        let with_three = with_three.unwrap();
        assert_eq!(content(&wallet), content(&with_three));
        let accounts: Vec<_> = wallet
            .unified_addresses()
            .map(|(account, ..)| account)
            .collect();
        assert_eq!(accounts.len(), 3);
        let info = wallet.recovery_info().unwrap();
        assert_eq!(info.seed_phrase, HOSPITAL_MUSEUM_SEED);
        assert_eq!((info.birthday, info.no_of_accounts), (2_000_000, 3));

        let stored: Vec<_> = wallet.transparent_addresses().collect();
        let derived = |account, index| wallet.derive_transparent_address(account, index);
        assert_eq!(derived(AccountId::ZERO, 0).unwrap(), stored[0]);
        assert_eq!(derived(third, 0).unwrap(), stored[2]);
        assert!(!stored.contains(&derived(third, 1).unwrap().as_str()));
        let unknown = AccountId::try_from(3).unwrap();
        assert!(matches!(derived(unknown, 0), Err(KeyError::NoAccountKeys)));
        let hardened = derived(third, 1 << 31);
        assert!(matches!(
            hardened,
            Err(KeyError::InvalidNonHardenedChildIndex)
        ));

        let view_only = wallet.to_view_only().unwrap();
        assert_eq!(
            view_only.derive_transparent_address(third, 1).ok(),
            derived(third, 1).ok()
        );
        assert_eq!(view_only.recovery_info(), None);
        let mut view_only = view_only;
        assert!(matches!(
            view_only.add_account(),
            Err(AccountCreationError::NoSeed)
        ));
    }

    /// A wallet without keys watches addresses of both kinds, and a wallet with keys watches none.
    #[test]
    fn wallet_without_keys_watches_addresses() {
        let other = seed_wallet(CHIMNEY_BETTER_SEED);
        let addresses: Vec<_> = other.transparent_addresses().collect();
        // the sequence of the two addresses is not that of their text
        assert!(addresses[0] > addresses[1]);
        let mut wallet =
            LightWallet::from_transparent_address(CHAIN, addresses[0], BIRTHDAY).unwrap();
        wallet.watch_transparent_address(addresses[1]).unwrap();
        wallet.watch_pq_address(&pq_address()).unwrap();
        assert!(matches!(
            wallet.watch_transparent_address(addresses[0]),
            Err(WalletImportError::AlreadyInWallet(_))
        ));
        assert!(matches!(
            wallet.watch_pq_address(&pq_address()),
            Err(WalletImportError::AlreadyInWallet(_))
        ));
        assert!(matches!(
            wallet.watch_transparent_address(&pq_address()),
            Err(WalletImportError::NotTransparent)
        ));
        assert!(matches!(
            wallet.watch_pq_address(addresses[0]),
            Err(WalletImportError::Address(_))
        ));
        assert!(wallet.watches_transparent() && wallet.watches_pq());

        // the sequence of the addresses is stored, because the coins have their positions
        let bytes = serialize_wallets(std::slice::from_ref(&wallet), None).unwrap();
        let read_back = deserialize_wallets(&bytes, CHAIN, None).unwrap();
        assert_eq!(content(&read_back[0]), content(&wallet));
        let watched: Vec<_> = read_back[0].transparent_addresses().collect();
        assert_eq!(watched, [addresses[0], addresses[1]]);
        assert_eq!(read_back[0].pq_addresses().count(), 1);

        let mut with_keys = seed_wallet(HOSPITAL_MUSEUM_SEED);
        assert!(matches!(
            with_keys.watch_transparent_address(addresses[0]),
            Err(WalletImportError::HasKeys)
        ));
        assert!(matches!(
            with_keys.watch_pq_address(&pq_address()),
            Err(WalletImportError::HasKeys)
        ));
        assert!(!with_keys.watches_transparent() && !with_keys.watches_pq());
    }
}
