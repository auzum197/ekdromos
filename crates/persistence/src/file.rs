//! The versioned wallet file container.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{self, Error, ErrorKind, Read, Write},
};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use log::info;

use bip0039::Mnemonic;
use zip32::AccountId;

use zcash_encoding::{Optional, Vector};
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{self, BlockHeight, NetworkUpgrade, Parameters};
use zcash_transparent::keys::NonHardenedChildIndex;

use ekdromos_common::pq::{PqKeyId, PqLedger, PqReceiver, PqScannedBlock};
use ekdromos_common::price::PriceList;
use ekdromos_common::sync::SyncState;
use ekdromos_common::{
    chain::ChainType,
    keys::{TransparentScope, UnifiedAddressSpec, UnifiedKeyStore, WalletId},
    serialization::{ReadableWriteable, invalid_data},
    wallet::{NullifierMap, OutputId, ScanTarget, ShardTrees, WalletBlock, WalletTransaction},
};
use secrecy::SecretString;

use crate::encryption::{self, EncryptionSession, WalletEncryptionError};
use crate::flat;
use crate::settings::WalletSettings;

/// Why a wallet file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum WalletFileError {
    /// The layout version is older or newer than the one this build reads.
    #[error("wallet layout version {0} is not supported, expected {expected}", expected = WalletFile::VERSION)]
    UnsupportedVersion(u64),
    /// The file belongs to another network.
    #[error("wallet file is for {0}")]
    WrongChain(ChainType),
    /// The envelope could not be opened.
    #[error(transparent)]
    Encryption(#[from] WalletEncryptionError),
    /// The bytes are truncated or do not decode as a wallet.
    #[error("wallet file could not be decoded. {0}")]
    Decode(#[from] io::Error),
}

/// Decoded contents of a wallet file. Every field is public so a wallet can be assembled
/// from it without this crate knowing anything about the wallet type.
///
/// A rescan makes [`Self::chain`] again. The other fields cannot be recovered from the block chain.
pub struct WalletFile {
    /// Layout version the file was read with.
    pub read_version: u64,
    /// Network of all wallets.
    pub chain_type: ChainType,
    /// The wallets. There is always one. A new file has [`WalletId::FIRST`], which can be removed
    /// later if another wallet stays.
    pub wallets: BTreeMap<WalletId, WalletRecord>,
    /// The scanned data of all wallets.
    pub chain: ChainState,
    /// Sync and confirmation settings.
    pub wallet_settings: WalletSettings,
    /// Cached ZEC prices.
    pub price_list: PriceList,
}

/// Keys that entered the wallet together.
pub struct WalletRecord {
    /// The name that the user gave. It can be empty.
    pub name: String,
    /// Seed phrase, absent for wallets built from keys.
    pub mnemonic: Option<Mnemonic>,
    /// First block that can hold activity of the wallet.
    pub birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub is_paused: bool,
    /// The accounts of the wallet.
    pub accounts: BTreeMap<AccountId, AccountRecord>,
}

/// The keys of one account and the addresses that they derive.
pub struct AccountRecord {
    /// [`UnifiedKeyStore::Empty`] if the account has only post-quantum transparent receivers.
    pub keys: UnifiedKeyStore,
    /// Receivers and revision per index, from which the unified address is derived again.
    pub unified_addresses: BTreeMap<u32, UnifiedAddressSpec>,
    /// Derivation paths of the transparent addresses in use.
    pub transparent_addresses: BTreeSet<TransparentPath>,
    /// Watched post-quantum transparent receivers. The position of a receiver is its key index.
    pub pq_receivers: Vec<PqReceiver>,
    /// Encoded transparent addresses that are watched without a key that derives them. Only an
    /// account with [`UnifiedKeyStore::Empty`] has them. The position of an address is the index
    /// that its coins have.
    pub watched_transparent: Vec<String>,
}

/// The derivation path of a transparent address in its account.
pub type TransparentPath = (TransparentScope, NonHardenedChildIndex);

/// The data that a client gets from the block chain, for all its wallets. Notes and coins have the
/// ID of their wallet and account.
#[derive(Debug)]
pub struct ChainState {
    /// Blocks with wallet activity.
    pub wallet_blocks: BTreeMap<BlockHeight, WalletBlock>,
    /// Transactions with wallet activity.
    pub wallet_transactions: HashMap<TxId, WalletTransaction>,
    /// Nullifiers of scanned blocks whose notes can still be found.
    pub nullifier_map: NullifierMap,
    /// Outpoints awaiting targeted scanning.
    pub outpoint_map: BTreeMap<OutputId, ScanTarget>,
    /// Note commitment trees.
    pub shard_trees: ShardTrees,
    /// Scan progress of the wallets without an entry in [`Self::next_blocks`].
    pub sync_state: SyncState,
    /// Post-quantum transparent coins, with their scan progress per wallet.
    pub pq_ledger: PqLedger,
    /// The first block that is not scanned for each wallet that is behind the others.
    pub next_blocks: BTreeMap<WalletId, BlockHeight>,
}

impl ChainState {
    /// The state before the first sync.
    #[must_use]
    pub fn new() -> Self {
        Self {
            wallet_blocks: BTreeMap::new(),
            wallet_transactions: HashMap::new(),
            nullifier_map: NullifierMap::new(),
            outpoint_map: BTreeMap::new(),
            shard_trees: ShardTrees::new(),
            sync_state: SyncState::new(),
            pq_ledger: PqLedger::default(),
            next_blocks: BTreeMap::new(),
        }
    }

    /// Reads the fields that all layouts have.
    pub(crate) fn read_shared<R: Read>(mut reader: R, chain_type: ChainType) -> io::Result<Self> {
        let wallet_blocks = collect_unique(
            Vector::read(&mut reader, |r| {
                WalletBlock::read(r, ()).map(|block| (block.block_height(), block))
            })?,
            BTreeMap::len,
            "wallet block height",
        )?;
        let wallet_transactions = collect_unique(
            Vector::read(&mut reader, |r| {
                WalletTransaction::read(r, &chain_type)
                    .map(|transaction| (transaction.txid(), transaction))
            })?,
            HashMap::len,
            "wallet transaction id",
        )?;
        let nullifier_map = NullifierMap::read(&mut reader, ())?;
        let outpoint_map: BTreeMap<_, ScanTarget> = collect_unique(
            Vector::read(&mut reader, |mut r| {
                Ok((OutputId::read(&mut r)?, ScanTarget::read(r, ())?))
            })?,
            BTreeMap::len,
            "outpoint",
        )?;
        let shard_trees = ShardTrees::read(&mut reader, ())?;
        let sync_state = SyncState::read(&mut reader, ())?;
        if let Some(activation) = chain_type.activation_height(NetworkUpgrade::Sapling)
            && let Some(target) = sync_state
                .scan_targets()
                .iter()
                .chain(nullifier_map.sapling.values())
                .chain(nullifier_map.orchard.values())
                .chain(nullifier_map.ironwood.values())
                .chain(outpoint_map.values())
                .find(|target| target.block_height < activation)
        {
            return Err(invalid_data(format!(
                "scan target at {} is below sapling activation at {activation}",
                target.block_height
            )));
        }
        Ok(Self {
            wallet_blocks,
            wallet_transactions,
            nullifier_map,
            outpoint_map,
            shard_trees,
            sync_state,
            pq_ledger: PqLedger::default(),
            next_blocks: BTreeMap::new(),
        })
    }

    pub(crate) fn write_shared<W: Write>(
        &self,
        mut writer: W,
        consensus_parameters: &impl consensus::Parameters,
    ) -> io::Result<()> {
        Vector::write(
            &mut writer,
            &self.wallet_blocks.values().collect::<Vec<_>>(),
            |w, &block| block.write(w, ()),
        )?;
        let mut transactions = self.wallet_transactions.values().collect::<Vec<_>>();
        transactions.sort_by_key(|transaction| transaction.txid());
        Vector::write(&mut writer, &transactions, |w, &transaction| {
            transaction.write(w, consensus_parameters)
        })?;
        self.nullifier_map.write(&mut writer, ())?;
        Vector::write(
            &mut writer,
            &self.outpoint_map.iter().collect::<Vec<_>>(),
            |w, &(&output_id, &scan_target)| {
                output_id.write(&mut *w)?;
                scan_target.write(w, ())
            },
        )?;
        self.shard_trees.write(&mut writer, ())?;
        self.sync_state.write(&mut writer, ())
    }

    fn read<R: Read>(mut reader: R, chain_type: ChainType) -> io::Result<Self> {
        let mut chain = Self::read_shared(&mut reader, chain_type)?;
        let coins = PqLedger::read_coins(&mut reader)?;
        let progress: BTreeMap<_, _> = collect_unique(
            Vector::read(&mut reader, |r| {
                let wallet_id = WalletId::from(r.read_u32::<LittleEndian>()?);
                let next_block = Optional::read(&mut *r, read_height)?;
                let pq_scanned = Optional::read(r, PqScannedBlock::read)?;
                Ok((wallet_id, (next_block, pq_scanned)))
            })?,
            BTreeMap::len,
            "wallet progress",
        )?;
        let mut pq_scanned = BTreeMap::new();
        for (wallet_id, (next_block, scanned)) in progress {
            chain
                .next_blocks
                .extend(next_block.map(|next_block| (wallet_id, next_block)));
            pq_scanned.extend(scanned.map(|scanned| (wallet_id, scanned)));
        }
        chain.pq_ledger = PqLedger::from_parts(coins, pq_scanned);
        Ok(chain)
    }

    /// The wallets with progress of their own.
    fn wallets_with_progress(&self) -> BTreeSet<WalletId> {
        let pq_scanned = self.pq_ledger.scanned_blocks().keys();
        self.next_blocks.keys().chain(pq_scanned).copied().collect()
    }

    fn write<W: Write>(
        &self,
        mut writer: W,
        consensus_parameters: &impl consensus::Parameters,
    ) -> io::Result<()> {
        self.write_shared(&mut writer, consensus_parameters)?;
        self.pq_ledger.write_coins(&mut writer)?;
        let wallet_ids: Vec<_> = self.wallets_with_progress().into_iter().collect();
        Vector::write(&mut writer, &wallet_ids, |w, wallet_id| {
            w.write_u32::<LittleEndian>((*wallet_id).into())?;
            let next_block = self.next_blocks.get(wallet_id).copied();
            Optional::write(&mut *w, next_block, write_height)?;
            let pq_scanned = self.pq_ledger.scanned(*wallet_id);
            Optional::write(w, pq_scanned, |w, scanned| scanned.write(w))
        })
    }
}

impl Default for ChainState {
    fn default() -> Self {
        Self::new()
    }
}

/// Borrowed view of what goes into a wallet file, so a wallet can be written without
/// cloning its collections.
pub struct WalletFileRef<'a> {
    /// Network of all wallets.
    pub chain_type: ChainType,
    /// The wallets.
    pub wallets: BTreeMap<WalletId, WalletRecordRef<'a>>,
    /// The scanned data of all wallets.
    pub chain: &'a ChainState,
    /// Sync and confirmation settings.
    pub wallet_settings: &'a WalletSettings,
    /// Cached ZEC prices.
    pub price_list: &'a PriceList,
}

/// Borrowed view of a [`WalletRecord`].
pub struct WalletRecordRef<'a> {
    /// The name that the user gave.
    pub name: &'a str,
    /// Seed phrase, absent for wallets built from keys.
    pub mnemonic: Option<&'a Mnemonic>,
    /// First block that can hold activity of the wallet.
    pub birthday: BlockHeight,
    /// Whether the user excluded the wallet from sync.
    pub is_paused: bool,
    /// The accounts of the wallet.
    pub accounts: BTreeMap<AccountId, AccountRecordRef<'a>>,
}

/// Borrowed view of an [`AccountRecord`].
pub struct AccountRecordRef<'a> {
    /// The keys.
    pub keys: &'a UnifiedKeyStore,
    /// Receivers and revision per index.
    pub unified_addresses: BTreeMap<u32, UnifiedAddressSpec>,
    /// Derivation paths of the transparent addresses in use.
    pub transparent_addresses: BTreeSet<TransparentPath>,
    /// Watched post-quantum transparent receivers.
    pub pq_receivers: &'a [PqReceiver],
    /// Encoded transparent addresses that are watched without a key.
    pub watched_transparent: Vec<&'a str>,
}

impl<'a> From<&'a WalletFile> for WalletFileRef<'a> {
    fn from(file: &'a WalletFile) -> Self {
        Self {
            chain_type: file.chain_type,
            wallets: file
                .wallets
                .iter()
                .map(|(wallet_id, light_wallet)| (*wallet_id, light_wallet.into()))
                .collect(),
            chain: &file.chain,
            wallet_settings: &file.wallet_settings,
            price_list: &file.price_list,
        }
    }
}

impl<'a> From<&'a WalletRecord> for WalletRecordRef<'a> {
    fn from(light_wallet: &'a WalletRecord) -> Self {
        Self {
            name: &light_wallet.name,
            mnemonic: light_wallet.mnemonic.as_ref(),
            birthday: light_wallet.birthday,
            is_paused: light_wallet.is_paused,
            accounts: light_wallet
                .accounts
                .iter()
                .map(|(account_id, account)| (*account_id, account.into()))
                .collect(),
        }
    }
}

impl<'a> From<&'a AccountRecord> for AccountRecordRef<'a> {
    fn from(account: &'a AccountRecord) -> Self {
        Self {
            keys: &account.keys,
            unified_addresses: account.unified_addresses.clone(),
            transparent_addresses: account.transparent_addresses.clone(),
            pq_receivers: &account.pq_receivers,
            watched_transparent: account
                .watched_transparent
                .iter()
                .map(String::as_str)
                .collect(),
        }
    }
}

impl WalletRecord {
    fn read<R: Read>(mut reader: R, chain_type: ChainType) -> io::Result<Self> {
        let name = Vector::read(&mut reader, |r| r.read_u8())?;
        Ok(Self {
            name: String::from_utf8(name).map_err(invalid_data)?,
            mnemonic: read_mnemonic(&mut reader)?,
            birthday: read_birthday(&mut reader, chain_type)?,
            is_paused: match reader.read_u8()? {
                0 => false,
                1 => true,
                flag => return Err(invalid_data(format!("invalid pause flag {flag}"))),
            },
            accounts: collect_unique(
                Vector::read(&mut reader, |r| {
                    let account_id = read_account_id(&mut *r)?;
                    Ok((account_id, AccountRecord::read(r, chain_type)?))
                })?,
                BTreeMap::len,
                "account",
            )?,
        })
    }
}

impl WalletRecordRef<'_> {
    fn write<W: Write>(&self, mut writer: W, chain_type: ChainType) -> io::Result<()> {
        Vector::write(&mut writer, self.name.as_bytes(), |w, byte| {
            w.write_u8(*byte)
        })?;
        write_mnemonic(&mut writer, self.mnemonic)?;
        write_height(&mut writer, self.birthday)?;
        writer.write_u8(self.is_paused.into())?;
        Vector::write(
            &mut writer,
            &self.accounts.iter().collect::<Vec<_>>(),
            |w, (account_id, account)| {
                w.write_u32::<LittleEndian>((**account_id).into())?;
                account.write(w, chain_type)
            },
        )
    }
}

impl AccountRecord {
    fn read<R: Read>(mut reader: R, chain_type: ChainType) -> io::Result<Self> {
        let account = Self {
            keys: UnifiedKeyStore::read(&mut reader, chain_type)?,
            unified_addresses: collect_unique(
                Vector::read(&mut reader, |r| {
                    let address_index = r.read_u32::<LittleEndian>()?;
                    Ok((address_index, UnifiedAddressSpec::read(r)?))
                })?,
                BTreeMap::len,
                "unified address index",
            )?,
            transparent_addresses: collect_unique(
                Vector::read(&mut reader, |r| {
                    let scope = TransparentScope::try_from(r.read_u8()?)?;
                    let index = NonHardenedChildIndex::from_index(r.read_u32::<LittleEndian>()?)
                        .ok_or_else(|| invalid_data("transparent address index is hardened"))?;
                    Ok((scope, index))
                })?,
                BTreeSet::len,
                "transparent address",
            )?,
            pq_receivers: Vector::read(&mut reader, |r| PqReceiver::read(r))?,
            watched_transparent: Vector::read(&mut reader, |r| {
                let bytes = Vector::read(r, |r| r.read_u8())?;
                String::from_utf8(bytes).map_err(invalid_data)
            })?,
        };
        // The position of an address is its index, which its coins have. So the sequence is kept.
        let unique: BTreeSet<_> = account.watched_transparent.iter().collect();
        if unique.len() != account.watched_transparent.len() {
            return Err(invalid_data("duplicate watched transparent address"));
        }
        let has_keys = !matches!(account.keys, UnifiedKeyStore::Empty);
        let has_addresses =
            !account.unified_addresses.is_empty() || !account.transparent_addresses.is_empty();
        if has_addresses && !has_keys {
            return Err(invalid_data("addresses of an account without keys"));
        }
        if has_keys && !account.watched_transparent.is_empty() {
            return Err(invalid_data("watched addresses in an account with keys"));
        }
        Ok(account)
    }
}

impl AccountRecordRef<'_> {
    fn write<W: Write>(&self, mut writer: W, chain_type: ChainType) -> io::Result<()> {
        self.keys.write(&mut writer, chain_type)?;
        Vector::write(
            &mut writer,
            &self.unified_addresses.iter().collect::<Vec<_>>(),
            |w, (address_index, spec)| {
                w.write_u32::<LittleEndian>(**address_index)?;
                spec.write(w)
            },
        )?;
        Vector::write(
            &mut writer,
            &self.transparent_addresses.iter().collect::<Vec<_>>(),
            |w, (scope, index)| {
                w.write_u8(*scope as u8)?;
                w.write_u32::<LittleEndian>(index.index())
            },
        )?;
        Vector::write(&mut writer, self.pq_receivers, |w, receiver| {
            receiver.write(w)
        })?;
        Vector::write(&mut writer, &self.watched_transparent, |w, address| {
            Vector::write(w, address.as_bytes(), |w, byte| w.write_u8(*byte))
        })
    }
}

impl WalletFile {
    /// The layout that is written. Version 42 appends the post-quantum transparent ledger. Version 43 adds the
    /// revision of each unified address. Version 44 has the wallets, each with its accounts, and
    /// then the data that they share.
    pub const VERSION: u64 = 44;

    /// The oldest layout accepted. The first pendrake-watch release wrote version 41, and no
    /// older layout was ever released, so nothing before it is readable.
    const OLDEST_VERSION: u64 = 41;

    /// Read a wallet file, transparently decrypting it first if it is an encrypted envelope.
    ///
    /// If the file begins with the encryption magic, `passphrase` is required and is used to
    /// derive the key and decrypt the payload. The session that opened the file is returned
    /// so later saves can re-encrypt with the same passphrase. Otherwise the file is read as
    /// a plaintext wallet, `passphrase` is ignored, and no session is returned.
    pub fn read_encrypted<R: Read>(
        reader: R,
        chain_type: ChainType,
        passphrase: Option<String>,
    ) -> Result<(Self, Option<EncryptionSession>), WalletFileError> {
        Self::open(reader, passphrase, |plaintext| {
            Self::read(plaintext, chain_type)
        })
    }

    /// [`Self::read_encrypted`] for a file whose chain is not known in advance. See
    /// [`Self::read_any`] for how the chain is recovered.
    pub fn read_encrypted_any<R: Read>(
        reader: R,
        passphrase: Option<String>,
    ) -> Result<(Self, Option<EncryptionSession>), WalletFileError> {
        Self::open(reader, passphrase, |plaintext| Self::read_any(plaintext))
    }

    fn open<R: Read, T>(
        mut reader: R,
        passphrase: Option<String>,
        decode: impl FnOnce(&mut dyn Read) -> Result<T, WalletFileError>,
    ) -> Result<(T, Option<EncryptionSession>), WalletFileError> {
        let mut head = [0u8; 8];
        reader.read_exact(&mut head)?;

        if encryption::is_encrypted(&head) {
            let passphrase = passphrase.ok_or(WalletEncryptionError::PassphraseRequired)?;
            let passphrase = SecretString::new(passphrase);
            let mut envelope = head.to_vec();
            reader.read_to_end(&mut envelope)?;
            let (plaintext, session) = encryption::decrypt(&passphrase, &envelope)?;
            let decoded = decode(&mut io::Cursor::new(plaintext.as_slice()))?;
            Ok((decoded, Some(session)))
        } else {
            // Not encrypted: replay the 8 bytes we peeked and read as a plaintext wallet.
            let decoded = decode(&mut io::Cursor::new(head).chain(reader))?;
            Ok((decoded, None))
        }
    }

    /// Deserialize into `reader`, checking that the file belongs to `chain_type`.
    ///
    /// `chain_type` is also what the keys and transactions are decoded against, so a regtest
    /// wallet is read with the activation heights the caller configured.
    pub fn read<R: Read>(mut reader: R, chain_type: ChainType) -> Result<Self, WalletFileError> {
        let version = Self::read_version(&mut reader)?;
        let stored = ChainType::read(&mut reader)?;
        if stored.to_string() != chain_type.to_string() {
            return Err(WalletFileError::WrongChain(stored));
        }
        Ok(Self::read_body(reader, chain_type, version)?)
    }

    /// Deserialize into `reader`, taking the chain from the file itself.
    ///
    /// The file only stores the network name, so a regtest wallet comes back with the
    /// default activation heights.
    ///
    /// ```no_run
    /// use ekdromos_persistence::WalletFile;
    ///
    /// let file = WalletFile::read_any(std::fs::File::open("zingo-wallet.dat")?)?;
    /// println!("{} wallet, layout version {}", file.chain_type, file.read_version);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn read_any<R: Read>(mut reader: R) -> Result<Self, WalletFileError> {
        let version = Self::read_version(&mut reader)?;
        let chain_type = ChainType::read(&mut reader)?;
        Ok(Self::read_body(reader, chain_type, version)?)
    }

    fn read_version<R: Read>(mut reader: R) -> Result<u64, WalletFileError> {
        let version = reader.read_u64::<LittleEndian>()?;
        info!("Reading wallet version {version}");
        match version {
            Self::OLDEST_VERSION..=Self::VERSION => Ok(version),
            encryption::MAGIC_AS_VERSION => Err(WalletEncryptionError::PassphraseRequired.into()),
            _ => Err(WalletFileError::UnsupportedVersion(version)),
        }
    }

    fn read_body<R: Read>(mut reader: R, chain_type: ChainType, version: u64) -> io::Result<Self> {
        if version < 44 {
            return flat::read_body(reader, chain_type, version);
        }
        let file = Self {
            read_version: version,
            chain_type,
            wallets: collect_unique(
                Vector::read(&mut reader, |r| {
                    let wallet_id = WalletId::from(r.read_u32::<LittleEndian>()?);
                    Ok((wallet_id, WalletRecord::read(r, chain_type)?))
                })?,
                BTreeMap::len,
                "wallet",
            )?,
            chain: ChainState::read(&mut reader, chain_type)?,
            wallet_settings: WalletSettings::read(&mut reader)?,
            price_list: PriceList::read(&mut reader, ())?,
        };
        file.check_wallets()?;
        Ok(file)
    }

    /// Checks that the file has a wallet, and that the chain data refers only to wallets and
    /// receivers of the file.
    pub(crate) fn check_wallets(&self) -> io::Result<()> {
        if self.wallets.is_empty() {
            return Err(invalid_data("the file has no wallet"));
        }
        if let Some(wallet_id) = self
            .chain
            .wallets_with_progress()
            .iter()
            .find(|wallet_id| !self.wallets.contains_key(wallet_id))
        {
            return Err(invalid_data(format!(
                "progress of unknown wallet {wallet_id}"
            )));
        }
        let is_watched = |key_id: &PqKeyId| {
            self.wallets
                .get(&key_id.account_id.wallet_id)
                .and_then(|light_wallet| light_wallet.accounts.get(&key_id.account_id.account_id))
                .is_some_and(|account| (key_id.key_index as usize) < account.pq_receivers.len())
        };
        let mut coins = self.chain.pq_ledger.coins().values();
        if coins.all(|coin| is_watched(&coin.key_id)) {
            Ok(())
        } else {
            Err(invalid_data(
                "post-quantum transparent coin of an unknown receiver",
            ))
        }
    }
}

pub(crate) fn read_mnemonic<R: Read>(mut reader: R) -> io::Result<Option<Mnemonic>> {
    let entropy = Vector::read(&mut reader, |r| r.read_u8())?;
    (!entropy.is_empty())
        .then(|| <Mnemonic>::from_entropy(entropy).map_err(invalid_data))
        .transpose()
}

pub(crate) fn write_mnemonic<W: Write>(
    mut writer: W,
    mnemonic: Option<&Mnemonic>,
) -> io::Result<()> {
    let entropy = mnemonic.map_or_else(Vec::new, |mnemonic| mnemonic.clone().into_entropy());
    Vector::write(&mut writer, &entropy, |w, byte| w.write_u8(*byte))
}

pub(crate) fn read_birthday<R: Read>(reader: R, chain_type: ChainType) -> io::Result<BlockHeight> {
    let birthday = read_height(reader)?;
    if let Some(activation) = chain_type.activation_height(NetworkUpgrade::Sapling)
        && birthday < activation
    {
        return Err(invalid_data(format!(
            "birthday {birthday} is below sapling activation at {activation}"
        )));
    }
    Ok(birthday)
}

pub(crate) fn read_account_id<R: Read>(mut reader: R) -> io::Result<AccountId> {
    AccountId::try_from(reader.read_u32::<LittleEndian>()?).map_err(invalid_data)
}

fn read_height<R: Read>(mut reader: R) -> io::Result<BlockHeight> {
    reader.read_u32::<LittleEndian>().map(BlockHeight::from_u32)
}

pub(crate) fn write_height<W: Write>(mut writer: W, height: BlockHeight) -> io::Result<()> {
    writer.write_u32::<LittleEndian>(height.into())
}

/// Collects decoded entries into a map or set, rejecting repeats. The writer iterates a map or set,
/// so a repeat is corruption, and collecting it would silently drop an entry.
pub(crate) fn collect_unique<T, C: FromIterator<T>>(
    entries: Vec<T>,
    len: fn(&C) -> usize,
    name: &str,
) -> io::Result<C> {
    let count = entries.len();
    let collected = entries.into_iter().collect();
    if len(&collected) == count {
        Ok(collected)
    } else {
        Err(Error::new(
            ErrorKind::InvalidData,
            format!("duplicate {name}"),
        ))
    }
}

impl WalletFileRef<'_> {
    /// Serialize into `writer`
    pub fn write<W: Write>(
        &self,
        mut writer: W,
        consensus_parameters: &impl consensus::Parameters,
    ) -> io::Result<()> {
        writer.write_u64::<LittleEndian>(WalletFile::VERSION)?;
        self.chain_type.write(&mut writer)?;
        Vector::write(
            &mut writer,
            &self.wallets.iter().collect::<Vec<_>>(),
            |w, (wallet_id, light_wallet)| {
                w.write_u32::<LittleEndian>((**wallet_id).into())?;
                light_wallet.write(w, self.chain_type)
            },
        )?;
        self.chain.write(&mut writer, consensus_parameters)?;
        self.wallet_settings.write(&mut writer)?;
        self.price_list.write(&mut writer, ())
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use ekdromos_common::chain::{LocalNetwork, REGTEST_NETWORK};
    use ekdromos_common::{
        keys::{ReceiverSelection, Revision},
        status::ConfirmationStatus,
    };
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::{
        block::BlockHash,
        transaction::{TransactionData, TxVersion},
    };
    use zcash_protocol::{consensus::BranchId, value::Zatoshis};
    use zcash_transparent::pq::ParameterSet;

    use crate::encryption::{Argon2Params, EncryptionConfig};

    use super::*;

    const PASSPHRASE: &str = "correct horse battery staple";

    fn fast_session(passphrase: &str) -> EncryptionSession {
        EncryptionConfig::with_params(
            passphrase.to_string(),
            Argon2Params {
                m_cost: 8,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .derive()
        .unwrap()
    }

    fn mnemonic() -> Mnemonic {
        Mnemonic::from_entropy([7u8; 32]).unwrap()
    }

    fn fresh(chain_type: ChainType) -> WalletFile {
        let keys =
            UnifiedKeyStore::new_from_mnemonic(chain_type, &mnemonic(), AccountId::ZERO).unwrap();
        let spec = UnifiedAddressSpec {
            receivers: keys.default_receivers().unwrap(),
            revision: Revision::R2,
        };
        let account = AccountRecord {
            keys,
            unified_addresses: BTreeMap::from([(0, spec)]),
            transparent_addresses: BTreeSet::from([FIRST_PATH]),
            pq_receivers: Vec::new(),
            watched_transparent: Vec::new(),
        };
        let light_wallet = WalletRecord {
            name: String::new(),
            mnemonic: Some(mnemonic()),
            birthday: BlockHeight::from_u32(2_000_000),
            is_paused: false,
            accounts: BTreeMap::from([(AccountId::ZERO, account)]),
        };
        WalletFile {
            read_version: WalletFile::VERSION,
            chain_type,
            wallets: BTreeMap::from([(WalletId::FIRST, light_wallet)]),
            chain: ChainState::new(),
            wallet_settings: WalletSettings::default(),
            price_list: PriceList::new(),
        }
    }

    const WATCHED_P2SH: &str = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd";

    const FIRST_PATH: TransparentPath = (TransparentScope::External, NonHardenedChildIndex::ZERO);

    fn first_account(file: &mut WalletFile) -> &mut AccountRecord {
        let light_wallet = file.wallets.get_mut(&WalletId::FIRST).unwrap();
        light_wallet.accounts.get_mut(&AccountId::ZERO).unwrap()
    }

    /// The fields of each wallet that have a comparison.
    type WalletFields<'a> = (
        &'a str,
        Option<String>,
        BlockHeight,
        bool,
        Vec<(
            &'a BTreeMap<u32, UnifiedAddressSpec>,
            &'a BTreeSet<TransparentPath>,
            &'a [PqReceiver],
            &'a [String],
        )>,
    );

    fn wallets(file: &WalletFile) -> Vec<WalletFields<'_>> {
        file.wallets
            .values()
            .map(|light_wallet| {
                (
                    light_wallet.name.as_str(),
                    light_wallet
                        .mnemonic
                        .as_ref()
                        .map(|m| m.phrase().to_string()),
                    light_wallet.birthday,
                    light_wallet.is_paused,
                    light_wallet
                        .accounts
                        .values()
                        .map(|account| {
                            (
                                &account.unified_addresses,
                                &account.transparent_addresses,
                                account.pq_receivers.as_slice(),
                                account.watched_transparent.as_slice(),
                            )
                        })
                        .collect(),
                )
            })
            .collect()
    }

    fn bytes(file: &WalletFile) -> Vec<u8> {
        let mut out = Vec::new();
        WalletFileRef::from(file)
            .write(&mut out, &file.chain_type)
            .unwrap();
        out
    }

    fn chains() -> [ChainType; 3] {
        [
            ChainType::Mainnet,
            ChainType::Testnet,
            ChainType::Regtest(REGTEST_NETWORK),
        ]
    }

    fn error_text<T>(read: Result<T, WalletFileError>) -> String {
        read.err().expect("expected an error").to_string()
    }

    #[test]
    fn read_and_read_any_agree_on_every_chain() {
        for chain_type in chains() {
            let original = fresh(chain_type);
            let written = bytes(&original);

            let with_chain = WalletFile::read(written.as_slice(), chain_type).unwrap();
            let discovered = WalletFile::read_any(written.as_slice()).unwrap();

            for file in [&with_chain, &discovered] {
                assert_eq!(file.read_version, WalletFile::VERSION);
                assert_eq!(file.chain_type.to_string(), chain_type.to_string());
                assert_eq!(wallets(file), wallets(&original));
                assert_eq!(file.wallet_settings, original.wallet_settings);
                assert_eq!(bytes(file), written);
            }
        }
    }

    #[test]
    fn read_any_uses_regtest_default_heights_and_read_keeps_the_callers() {
        let custom = ChainType::Regtest(LocalNetwork {
            sapling: Some(100.into()),
            blossom: Some(100.into()),
            heartwood: Some(100.into()),
            canopy: Some(100.into()),
            nu5: Some(100.into()),
            nu6: Some(100.into()),
            nu6_1: Some(100.into()),
            nu6_2: Some(100.into()),
            nu6_3: Some(100.into()),
            ..REGTEST_NETWORK
        });
        let written = bytes(&fresh(custom));

        let discovered = WalletFile::read_any(written.as_slice()).unwrap();
        assert_eq!(discovered.chain_type, ChainType::Regtest(REGTEST_NETWORK));

        let with_chain = WalletFile::read(written.as_slice(), custom).unwrap();
        assert_eq!(with_chain.chain_type, custom);
    }

    #[test]
    fn read_rejects_a_chain_mismatch() {
        let written = bytes(&fresh(ChainType::Testnet));
        assert!(matches!(
            WalletFile::read(written.as_slice(), ChainType::Mainnet),
            Err(WalletFileError::WrongChain(ChainType::Testnet))
        ));
        assert!(WalletFile::read_any(written.as_slice()).is_ok());
    }

    #[test]
    fn older_and_newer_layouts_are_rejected_by_both_readers() {
        let written = bytes(&fresh(ChainType::Mainnet));
        for version in [40, WalletFile::VERSION + 1] {
            let mut patched = written.clone();
            patched[..8].copy_from_slice(&version.to_le_bytes());
            for read in [
                WalletFile::read_any(patched.as_slice()),
                WalletFile::read(patched.as_slice(), ChainType::Mainnet),
            ] {
                assert!(
                    matches!(read, Err(WalletFileError::UnsupportedVersion(v)) if v == version)
                );
            }
        }
    }

    #[test]
    fn unknown_chain_tag_is_rejected() {
        let mut written = bytes(&fresh(ChainType::Mainnet));
        written[8] = 9;
        let message = error_text(WalletFile::read_any(written.as_slice()));
        assert!(message.contains("invalid chain type index"), "{message}");
    }

    #[test]
    fn plaintext_readers_refuse_an_envelope() {
        let envelope = fast_session(PASSPHRASE)
            .encrypt(&bytes(&fresh(ChainType::Mainnet)))
            .unwrap();
        for read in [
            WalletFile::read_any(envelope.as_slice()),
            WalletFile::read(envelope.as_slice(), ChainType::Mainnet),
        ] {
            assert!(matches!(
                read,
                Err(WalletFileError::Encryption(
                    WalletEncryptionError::PassphraseRequired
                ))
            ));
        }
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        let written = bytes(&fresh(ChainType::Testnet));
        for len in 0..written.len() {
            assert!(
                WalletFile::read_any(&written[..len]).is_err(),
                "prefix of {len} bytes read successfully"
            );
        }
    }

    #[test]
    fn encrypted_round_trip_with_and_without_a_known_chain() {
        let original = fresh(ChainType::Testnet);
        let written = bytes(&original);
        let envelope = fast_session(PASSPHRASE).encrypt(&written).unwrap();
        assert_ne!(envelope, written);

        let (discovered, session) =
            WalletFile::read_encrypted_any(envelope.as_slice(), Some(PASSPHRASE.to_string()))
                .unwrap();
        assert!(session.is_some());
        assert_eq!(bytes(&discovered), written);

        let (with_chain, session) = WalletFile::read_encrypted(
            envelope.as_slice(),
            ChainType::Testnet,
            Some(PASSPHRASE.to_string()),
        )
        .unwrap();
        assert!(session.is_some());
        assert_eq!(bytes(&with_chain), written);

        let reencrypted = session.unwrap().encrypt(&written).unwrap();
        let (again, _) =
            WalletFile::read_encrypted_any(reencrypted.as_slice(), Some(PASSPHRASE.to_string()))
                .unwrap();
        assert_eq!(bytes(&again), written);
    }

    #[test]
    fn encrypted_readers_need_the_right_passphrase() {
        let envelope = fast_session(PASSPHRASE)
            .encrypt(&bytes(&fresh(ChainType::Mainnet)))
            .unwrap();

        let missing = error_text(WalletFile::read_encrypted_any(envelope.as_slice(), None));
        assert!(missing.to_lowercase().contains("passphrase"), "{missing}");

        assert!(
            WalletFile::read_encrypted_any(envelope.as_slice(), Some("wrong".to_string())).is_err()
        );
        assert!(
            WalletFile::read_encrypted(
                envelope.as_slice(),
                ChainType::Mainnet,
                Some("wrong".to_string())
            )
            .is_err()
        );
    }

    #[test]
    fn encrypted_reader_still_checks_the_chain() {
        let envelope = fast_session(PASSPHRASE)
            .encrypt(&bytes(&fresh(ChainType::Testnet)))
            .unwrap();
        assert!(matches!(
            WalletFile::read_encrypted(
                envelope.as_slice(),
                ChainType::Mainnet,
                Some(PASSPHRASE.to_string()),
            ),
            Err(WalletFileError::WrongChain(ChainType::Testnet))
        ));
    }

    #[test]
    fn plaintext_file_ignores_a_passphrase_and_yields_no_session() {
        let original = fresh(ChainType::Mainnet);
        let written = bytes(&original);
        for passphrase in [None, Some(PASSPHRASE.to_string())] {
            let (file, session) =
                WalletFile::read_encrypted_any(written.as_slice(), passphrase).unwrap();
            assert!(session.is_none());
            assert_eq!(bytes(&file), written);
        }
    }

    #[test]
    fn view_only_wallet_without_a_seed_round_trips() {
        let chain_type = ChainType::Mainnet;
        let mut spend = fresh(chain_type);
        let usk = UnifiedSpendingKey::try_from(&first_account(&mut spend).keys).unwrap();
        let ufvk = usk
            .to_unified_full_viewing_key()
            .encode(&chain_type)
            .unwrap();

        let mut view = fresh(chain_type);
        first_account(&mut view).keys = UnifiedKeyStore::new_from_ufvk(chain_type, ufvk).unwrap();
        view.wallets.get_mut(&WalletId::FIRST).unwrap().mnemonic = None;

        let written = bytes(&view);
        let mut read_back = WalletFile::read_any(written.as_slice()).unwrap();
        assert!(read_back.wallets[&WalletId::FIRST].mnemonic.is_none());
        assert!(matches!(
            first_account(&mut read_back).keys,
            UnifiedKeyStore::View(_)
        ));
        assert_eq!(bytes(&read_back), written);
    }

    const EMPTY_NULLIFIER_MAP_LEN: usize = 4;

    /// Byte offsets of the vectors in a [`fresh`] file, which holds one account, one unified
    /// address, one transparent address and nothing else.
    struct Layout {
        written: Vec<u8>,
        /// The offset and the length of the only entry of each vector in the wallet.
        wallet_vectors: Vec<(usize, usize)>,
        blocks: usize,
    }

    impl Layout {
        fn transactions(&self) -> usize {
            self.blocks + 1
        }

        fn outpoints(&self) -> usize {
            self.transactions() + 1 + EMPTY_NULLIFIER_MAP_LEN
        }
    }

    fn layouts(file: &WalletFile) -> [Layout; 2] {
        let account = &file.wallets[&WalletId::FIRST].accounts[&AccountId::ZERO];
        let mut keys = Vec::new();
        account.keys.write(&mut keys, file.chain_type).unwrap();

        // The layout version and the chain tag come first. The seed is 32 bytes behind their
        // length, and the birthday and each ID have four bytes.
        let light_wallet = 9;
        let accounts = light_wallet + 1 + 4 + 1 + 33 + 4 + 1;
        let unified = accounts + 1 + 4 + keys.len();
        let transparent = unified + 1 + 7;
        let receivers = transparent + 1 + 5;
        let watched = receivers + 1;
        let blocks = watched + 1;
        let current = Layout {
            written: bytes(file),
            wallet_vectors: vec![
                (light_wallet, blocks - light_wallet - 1),
                (accounts, blocks - accounts - 1),
                (unified, 7),
                (transparent, 5),
            ],
            blocks,
        };

        let accounts = 9 + 33 + 4;
        let unified = accounts + 1 + 4 + keys.len();
        let transparent = unified + 1 + 11;
        let flat = Layout {
            written: flat::write_flat(file, 43),
            wallet_vectors: vec![(accounts, 4 + keys.len()), (unified, 11), (transparent, 9)],
            blocks: transparent + 1 + 9,
        };
        [current, flat]
    }

    /// A wallet with a viewing key and a post-quantum transparent receiver that were imported later. Both use
    /// account zero, like the first wallet.
    fn with_imported_wallets() -> WalletFile {
        let mut file = fresh(ChainType::Mainnet);
        let viewing = WalletId::FIRST.next().unwrap();
        let post_quantum = viewing.next().unwrap();
        let usk =
            UnifiedSpendingKey::from_seed(&ChainType::Mainnet, &[9; 32], AccountId::ZERO).unwrap();
        let birthday = BlockHeight::from_u32(2_100_000);
        let viewing_account = AccountRecord {
            keys: UnifiedKeyStore::View(Box::new(usk.to_unified_full_viewing_key())),
            unified_addresses: BTreeMap::new(),
            transparent_addresses: BTreeSet::from([FIRST_PATH]),
            pq_receivers: Vec::new(),
            watched_transparent: Vec::new(),
        };
        let pq_account = AccountRecord {
            keys: UnifiedKeyStore::Empty,
            unified_addresses: BTreeMap::new(),
            transparent_addresses: BTreeSet::new(),
            pq_receivers: vec![PqReceiver {
                parameters: ParameterSet::Bonsai,
                commitment: [3; 32],
            }],
            watched_transparent: Vec::new(),
        };
        let watched = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".to_string();
        let address_account = AccountRecord {
            keys: UnifiedKeyStore::Empty,
            unified_addresses: BTreeMap::new(),
            transparent_addresses: BTreeSet::new(),
            pq_receivers: Vec::new(),
            // not in the sequence of the text
            watched_transparent: vec![WATCHED_P2SH.to_string(), watched],
        };
        let address_wallet = post_quantum.next().unwrap();
        for (id, name, is_paused, account) in [
            (address_wallet, "t1", false, address_account),
            (viewing, "Ahorros \u{1f4b0}", true, viewing_account),
            (post_quantum, "", false, pq_account),
        ] {
            let light_wallet = WalletRecord {
                name: name.to_string(),
                mnemonic: None,
                birthday,
                is_paused,
                accounts: BTreeMap::from([(AccountId::ZERO, account)]),
            };
            file.wallets.insert(id, light_wallet);
        }
        file.chain.next_blocks.insert(viewing, birthday + 10);
        let key_id = PqKeyId {
            account_id: post_quantum.first_account(),
            key_index: 0,
        };
        let output_id = OutputId::new(TxId::from_bytes([1; 32]), 0);
        let value = Zatoshis::const_from_u64(5);
        let ledger = &mut file.chain.pq_ledger;
        ledger.add_coin(output_id, key_id, value, birthday);
        ledger.set_scanned(post_quantum, birthday, BlockHash([4; 32]));
        file
    }

    #[test]
    fn imported_wallets_are_read_back() {
        let file = with_imported_wallets();
        let written = bytes(&file);
        let read_back = WalletFile::read_any(written.as_slice()).unwrap();
        assert_eq!(bytes(&read_back), written);
        assert_eq!(wallets(&read_back), wallets(&file));
        assert_eq!(read_back.chain.pq_ledger, file.chain.pq_ledger);
        assert_eq!(read_back.chain.next_blocks, file.chain.next_blocks);
    }

    /// The index of a watched address is its position, so one address at two positions is an error.
    #[test]
    fn watched_address_is_stored_once() {
        let mut file = with_imported_wallets();
        let account = file.wallets.values_mut().next_back().unwrap();
        let account = account.accounts.get_mut(&AccountId::ZERO).unwrap();
        account.watched_transparent.push(WATCHED_P2SH.to_string());
        let read = WalletFile::read_any(bytes(&file).as_slice());
        assert!(error_text(read).contains("duplicate watched transparent address"));
    }

    /// The wallet that a file was made with can be removed if another one stays.
    #[test]
    fn file_without_the_first_wallet_is_read_back() {
        let mut file = with_imported_wallets();
        file.wallets.remove(&WalletId::FIRST);
        let written = bytes(&file);
        let read_back = WalletFile::read_any(written.as_slice()).unwrap();
        assert_eq!(bytes(&read_back), written);
        assert_eq!(wallets(&read_back), wallets(&file));
        assert!(!read_back.wallets.contains_key(&WalletId::FIRST));
    }

    #[test]
    fn data_of_an_unknown_wallet_is_rejected() {
        let removed: [fn(&mut WalletFile); 5] = [
            |file| file.wallets.clear(),
            |file| {
                file.wallets.remove(&WalletId::from(1));
            },
            |file| {
                file.wallets.remove(&WalletId::from(2));
            },
            |file| {
                let light_wallet = file.wallets.get_mut(&WalletId::from(2)).unwrap();
                light_wallet.accounts.clear();
            },
            |file| {
                let account = first_account(file);
                account.watched_transparent = vec!["t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".into()];
            },
        ];
        for remove in removed {
            let mut file = with_imported_wallets();
            remove(&mut file);
            assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());
        }
    }

    /// Replaces the vector whose count byte sits at `offset` and whose entries take `old_len`
    /// bytes with one holding `entries`.
    fn splice_vector(written: &[u8], offset: usize, old_len: usize, entries: &[&[u8]]) -> Vec<u8> {
        let count = u8::try_from(entries.len()).unwrap();
        [
            &written[..offset],
            &[count],
            &entries.concat(),
            &written[offset + 1 + old_len..],
        ]
        .concat()
    }

    /// Repeats the single entry of the vector at `offset`.
    fn repeat_entry(written: &[u8], offset: usize, entry_len: usize) -> Vec<u8> {
        let entry = &written[offset + 1..offset + 1 + entry_len];
        splice_vector(written, offset, entry_len, &[entry, entry])
    }

    fn wallet_block(height: u32) -> Vec<u8> {
        let mut out = vec![0];
        out.extend(height.to_le_bytes());
        out.extend([0; 68]);
        out.extend([0, 1]);
        out.extend([0; 24]);
        out
    }

    fn wallet_transaction() -> Vec<u8> {
        let transaction = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let mut out = vec![1];
        transaction.txid().write(&mut out).unwrap();
        ConfirmationStatus::Confirmed(BlockHeight::from_u32(2_000_000))
            .write(&mut out, ())
            .unwrap();
        transaction.write(&mut out).unwrap();
        out.extend(0u32.to_le_bytes());
        out.extend([0; 7]);
        out
    }

    fn outpoint(block_height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        OutputId::new(TxId::from_bytes([1; 32]), 0)
            .write(&mut out)
            .unwrap();
        ScanTarget {
            block_height: BlockHeight::from_u32(block_height),
            txid: TxId::from_bytes([1; 32]),
            narrow_scan_area: false,
        }
        .write(&mut out, ())
        .unwrap();
        out
    }

    #[test]
    fn old_layouts_are_read_as_the_first_wallet() {
        let mut file = fresh(ChainType::Mainnet);
        first_account(&mut file).pq_receivers = vec![PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [3; 32],
        }];
        let key_id = PqKeyId {
            account_id: AccountId::ZERO.into(),
            key_index: 0,
        };
        let height = BlockHeight::from_u32(2_000_005);
        let output_id = OutputId::new(TxId::from_bytes([1; 32]), 0);
        let ledger = &mut file.chain.pq_ledger;
        ledger.add_coin(output_id, key_id, Zatoshis::const_from_u64(5), height);
        ledger.set_scanned(WalletId::FIRST, height, BlockHash([4; 32]));

        for version in 41..=43 {
            let flat = flat::write_flat(&file, version);
            let migrated = WalletFile::read_any(flat.as_slice()).unwrap();
            assert_eq!(migrated.read_version, version);

            let expected = with_flat_content(&file, version);
            assert_eq!(wallets(&migrated), wallets(&expected));
            assert_eq!(migrated.chain.pq_ledger, expected.chain.pq_ledger);
            assert_eq!(bytes(&migrated), bytes(&expected));
        }
    }

    /// What layout `version` can hold of `file`.
    fn with_flat_content(file: &WalletFile, version: u64) -> WalletFile {
        let mut file = WalletFile::read_any(bytes(file).as_slice()).unwrap();
        if version < 43 {
            for spec in first_account(&mut file).unified_addresses.values_mut() {
                spec.revision = Revision::R0;
            }
        }
        if version < 42 {
            first_account(&mut file).pq_receivers.clear();
            file.chain.pq_ledger = PqLedger::default();
        }
        file
    }

    #[test]
    fn repeated_wallets_accounts_and_addresses_are_rejected() {
        for layout in layouts(&fresh(ChainType::Mainnet)) {
            for (offset, entry_len) in layout.wallet_vectors {
                assert_eq!(layout.written[offset], 1, "a vector starts at {offset}");
                let repeated = repeat_entry(&layout.written, offset, entry_len);
                let message = error_text(WalletFile::read_any(repeated.as_slice()));
                assert!(message.contains("duplicate"), "{message}");
            }
        }
    }

    #[test]
    fn repeated_blocks_transactions_and_outpoints_are_rejected() {
        for layout in layouts(&fresh(ChainType::Mainnet)) {
            for (offset, entry) in [
                (layout.blocks, wallet_block(2_000_000)),
                (layout.transactions(), wallet_transaction()),
                (layout.outpoints(), outpoint(2_000_000)),
            ] {
                let once = splice_vector(&layout.written, offset, 0, &[&entry]);
                assert!(WalletFile::read_any(once.as_slice()).is_ok());
                let twice = splice_vector(&layout.written, offset, 0, &[&entry, &entry]);
                assert!(WalletFile::read_any(twice.as_slice()).is_err());
            }
        }
    }

    #[test]
    fn addresses_for_an_account_without_keys_are_rejected() {
        let mut file = fresh(ChainType::Mainnet);
        first_account(&mut file).keys = UnifiedKeyStore::Empty;
        assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());

        // a flat layout has the account in each address
        let [_, flat] = layouts(&fresh(ChainType::Mainnet));
        let (unified, _) = flat.wallet_vectors[1];
        let mut written = flat.written;
        written[unified + 1] = 1;
        assert!(WalletFile::read_any(written.as_slice()).is_err());
    }

    #[test]
    fn birthday_below_sapling_activation_is_rejected() {
        let mut file = fresh(ChainType::Mainnet);
        let light_wallet = file.wallets.get_mut(&WalletId::FIRST).unwrap();
        light_wallet.birthday = BlockHeight::from_u32(1);
        assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());
    }

    #[test]
    fn scan_target_below_sapling_activation_is_rejected() {
        for layout in layouts(&fresh(ChainType::Mainnet)) {
            let offset = layout.outpoints();
            let below = splice_vector(&layout.written, offset, 0, &[&outpoint(1)]);
            assert!(WalletFile::read_any(below.as_slice()).is_err());
        }
    }

    #[test]
    fn seed_entropy_of_an_invalid_length_is_rejected() {
        let written = bytes(&fresh(ChainType::Mainnet));
        let seed = 15;
        assert_eq!(written[seed], 32);
        let odd = [&written[..seed], &[17], &[7; 17], &written[seed + 33..]].concat();
        assert!(WalletFile::read_any(odd.as_slice()).is_err());
    }

    #[test]
    fn envelope_holding_something_other_than_a_wallet_is_rejected() {
        let envelope = fast_session(PASSPHRASE).encrypt(b"not a wallet").unwrap();
        assert!(
            WalletFile::read_encrypted_any(envelope.as_slice(), Some(PASSPHRASE.to_string()))
                .is_err()
        );
    }

    #[test]
    fn address_sets_and_settings_survive_a_round_trip() {
        let mut file = fresh(ChainType::Testnet);
        let account = first_account(&mut file);
        for index in 1..4 {
            let spec = UnifiedAddressSpec {
                receivers: ReceiverSelection {
                    orchard: index % 2 == 0,
                    sapling: true,
                },
                revision: if index == 1 {
                    Revision::R0
                } else {
                    Revision::R2
                },
            };
            account.unified_addresses.insert(index, spec);
            let path = NonHardenedChildIndex::from_index(index).unwrap();
            account
                .transparent_addresses
                .insert((TransparentScope::Internal, path));
        }
        file.wallet_settings.min_confirmations = NonZeroU32::new(7).unwrap();

        let read_back = WalletFile::read_any(bytes(&file).as_slice()).unwrap();
        assert_eq!(wallets(&read_back), wallets(&file));
        assert_eq!(read_back.wallet_settings, file.wallet_settings);
    }
}
