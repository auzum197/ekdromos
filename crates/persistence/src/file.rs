//! The versioned wallet file container.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{self, Error, ErrorKind, Read, Write},
};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use log::info;

use bip0039::Mnemonic;
use zip32::AccountId;

use zcash_encoding::Vector;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{self, BlockHeight, NetworkUpgrade, Parameters};

use ekdromos_common::pq::{PqKeyId, PqLedger, PqReceivers, read_receivers, write_receivers};
use ekdromos_common::price::PriceList;
use ekdromos_common::sync::SyncState;
use ekdromos_common::{
    chain::ChainType,
    keys::{
        KeyringAccountId, KeyringId, ReceiverSelection, Revision, TransparentAddressId,
        UnifiedAddressId, UnifiedAddressSpec, UnifiedKeyStore,
    },
    serialization::{ReadableWriteable, invalid_data},
    wallet::{
        KeyIdInterface, NullifierMap, OutputId, ScanTarget, ShardTrees, WalletBlock,
        WalletTransaction,
    },
};
use secrecy::SecretString;

use crate::encryption::{self, EncryptionSession, WalletEncryptionError};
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

/// The keys of a keyring that was imported into a wallet.
#[derive(Debug)]
pub struct ImportedKeyring {
    /// First block that can hold activity of the keyring.
    pub birthday: BlockHeight,
    /// Keys per account. Empty if the keyring has only post-quantum receivers.
    pub unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
}

/// Decoded contents of a wallet file. Every field is public so a wallet can be assembled
/// from it without this crate knowing anything about the wallet type.
pub struct WalletFile {
    /// Layout version the file was read with.
    pub read_version: u64,
    /// Network the wallet belongs to.
    pub chain_type: ChainType,
    /// Seed phrase of the first keyring, absent for wallets built from keys.
    pub mnemonic: Option<Mnemonic>,
    /// First block that can hold activity of the first keyring.
    pub birthday: BlockHeight,
    /// Keys per account of the first keyring.
    pub unified_key_store: BTreeMap<AccountId, UnifiedKeyStore>,
    /// Receivers and revision per unified address, from which the address is re-derived.
    pub unified_addresses: BTreeMap<UnifiedAddressId, UnifiedAddressSpec>,
    /// Derivation paths of the transparent addresses in use.
    pub transparent_addresses: BTreeSet<TransparentAddressId>,
    /// Blocks with wallet activity.
    pub wallet_blocks: BTreeMap<BlockHeight, WalletBlock>,
    /// Transactions with wallet activity.
    pub wallet_transactions: HashMap<TxId, WalletTransaction>,
    /// Nullifiers of wallet notes.
    pub nullifier_map: NullifierMap,
    /// Outpoints awaiting targeted scanning.
    pub outpoint_map: BTreeMap<OutputId, ScanTarget>,
    /// Note commitment trees.
    pub shard_trees: ShardTrees,
    /// Scan progress.
    pub sync_state: SyncState,
    /// Sync and confirmation settings.
    pub wallet_settings: WalletSettings,
    /// Cached ZEC prices.
    pub price_list: PriceList,
    /// Post-quantum transparent coins.
    pub pq_ledger: PqLedger,
    /// Watched post-quantum receivers per account.
    pub pq_receivers: PqReceivers,
    /// The keyrings after the first.
    pub imported_keyrings: BTreeMap<KeyringId, ImportedKeyring>,
    /// Next block to scan for each keyring whose old blocks are not scanned yet.
    pub pending_keyrings: BTreeMap<KeyringId, BlockHeight>,
}

/// Borrowed view of what goes into a wallet file, so a wallet can be written without
/// cloning its collections.
pub struct WalletFileRef<'a> {
    /// Network the wallet belongs to.
    pub chain_type: ChainType,
    /// Seed phrase of the first keyring, absent for wallets built from keys.
    pub mnemonic: Option<&'a Mnemonic>,
    /// First block that can hold activity of the first keyring.
    pub birthday: BlockHeight,
    /// Keys per account of the first keyring.
    pub unified_key_store: &'a BTreeMap<AccountId, UnifiedKeyStore>,
    /// Receivers and revision per unified address.
    pub unified_addresses: BTreeMap<UnifiedAddressId, UnifiedAddressSpec>,
    /// Derivation paths of the transparent addresses in use.
    pub transparent_addresses: BTreeSet<TransparentAddressId>,
    /// Blocks with wallet activity.
    pub wallet_blocks: &'a BTreeMap<BlockHeight, WalletBlock>,
    /// Transactions with wallet activity.
    pub wallet_transactions: &'a HashMap<TxId, WalletTransaction>,
    /// Nullifiers of wallet notes.
    pub nullifier_map: &'a NullifierMap,
    /// Outpoints awaiting targeted scanning.
    pub outpoint_map: &'a BTreeMap<OutputId, ScanTarget>,
    /// Note commitment trees.
    pub shard_trees: &'a ShardTrees,
    /// Scan progress.
    pub sync_state: &'a SyncState,
    /// Sync and confirmation settings.
    pub wallet_settings: &'a WalletSettings,
    /// Cached ZEC prices.
    pub price_list: &'a PriceList,
    /// Post-quantum transparent coins.
    pub pq_ledger: &'a PqLedger,
    /// Watched post-quantum receivers per account.
    pub pq_receivers: PqReceivers,
    /// The birthday and the keys of the keyrings after the first.
    pub imported_keyrings:
        BTreeMap<KeyringId, (BlockHeight, &'a BTreeMap<AccountId, UnifiedKeyStore>)>,
    /// Next block to scan for each keyring whose old blocks are not scanned yet.
    pub pending_keyrings: &'a BTreeMap<KeyringId, BlockHeight>,
}

impl<'a> From<&'a WalletFile> for WalletFileRef<'a> {
    fn from(file: &'a WalletFile) -> Self {
        Self {
            chain_type: file.chain_type,
            mnemonic: file.mnemonic.as_ref(),
            birthday: file.birthday,
            unified_key_store: &file.unified_key_store,
            unified_addresses: file.unified_addresses.clone(),
            transparent_addresses: file.transparent_addresses.clone(),
            wallet_blocks: &file.wallet_blocks,
            wallet_transactions: &file.wallet_transactions,
            nullifier_map: &file.nullifier_map,
            outpoint_map: &file.outpoint_map,
            shard_trees: &file.shard_trees,
            sync_state: &file.sync_state,
            wallet_settings: &file.wallet_settings,
            price_list: &file.price_list,
            pq_ledger: &file.pq_ledger,
            pq_receivers: file.pq_receivers.clone(),
            imported_keyrings: file
                .imported_keyrings
                .iter()
                .map(|(id, keyring)| (*id, (keyring.birthday, &keyring.unified_key_store)))
                .collect(),
            pending_keyrings: &file.pending_keyrings,
        }
    }
}

impl WalletFile {
    /// The layout that is written. Version 42 appends the post-quantum ledger. Version 43 adds the
    /// revision of each unified address. Version 44 appends the imported keyrings and can have
    /// their IDs in each account ID.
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
        let seed_bytes = Vector::read(&mut reader, byteorder::ReadBytesExt::read_u8)?;
        let mnemonic = if seed_bytes.is_empty() {
            None
        } else {
            Some(
                <Mnemonic>::from_entropy(seed_bytes)
                    .map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?,
            )
        };
        let birthday = read_birthday(&mut reader, chain_type)?;
        let sapling_activation = chain_type.activation_height(NetworkUpgrade::Sapling);

        let unified_key_store = read_key_stores(&mut reader, chain_type)?;

        let unified_addresses = collect_unique(
            Vector::read(&mut reader, |r| {
                let address_id = UnifiedAddressId::read(&mut *r)?;
                let spec = if version >= 43 {
                    UnifiedAddressSpec::read(r)?
                } else {
                    // The releases that wrote these layouts encoded each address at Revision 0.
                    UnifiedAddressSpec {
                        receivers: ReceiverSelection::read(r, ())?,
                        revision: Revision::R0,
                    }
                };
                Ok((address_id, spec))
            })?,
            BTreeMap::len,
            "unified address id",
        )?;
        let transparent_addresses = collect_unique(
            Vector::read(&mut reader, |r| TransparentAddressId::read(r))?,
            BTreeSet::len,
            "transparent address id",
        )?;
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
        let outpoint_map = collect_unique(
            Vector::read(&mut reader, |mut r| {
                Ok((OutputId::read(&mut r)?, ScanTarget::read(r, ())?))
            })?,
            BTreeMap::len,
            "outpoint",
        )?;
        let shard_trees = ShardTrees::read(&mut reader, ())?;
        let sync_state = SyncState::read(&mut reader, ())?;
        if let Some(activation) = sapling_activation
            && let Some(target) = sync_state
                .scan_targets()
                .iter()
                .chain(nullifier_map.sapling.values())
                .chain(nullifier_map.orchard.values())
                .chain(nullifier_map.ironwood.values())
                .chain(outpoint_map.values())
                .find(|target| target.block_height < activation)
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "scan target at {} is below sapling activation at {activation}",
                    target.block_height
                ),
            ));
        }
        let wallet_settings = WalletSettings::read(&mut reader)?;
        let price_list = PriceList::read(&mut reader, ())?;
        let (pq_receivers, pq_ledger) = match version {
            44.. => {
                let ledger = PqLedger::read(&mut reader, ())?;
                (read_receivers(&mut reader)?, ledger)
            }
            42..=43 => PqLedger::read_with_receivers(&mut reader)?,
            _ => Default::default(),
        };
        let imported_keyrings = if version >= 44 {
            collect_unique(
                Vector::read(&mut reader, |r| {
                    let keyring_id = KeyringId::from(r.read_u32::<LittleEndian>()?);
                    if keyring_id == KeyringId::FIRST {
                        return Err(invalid_data("the first keyring is also an imported one"));
                    }
                    let keyring = ImportedKeyring {
                        birthday: read_birthday(&mut *r, chain_type)?,
                        unified_key_store: read_key_stores(r, chain_type)?,
                    };
                    Ok((keyring_id, keyring))
                })?,
                BTreeMap::len,
                "keyring",
            )?
        } else {
            BTreeMap::new()
        };

        let pending_keyrings: BTreeMap<_, _> = if version >= 44 {
            collect_unique(
                Vector::read(&mut reader, |r| {
                    let keyring_id = KeyringId::from(r.read_u32::<LittleEndian>()?);
                    let next_height = BlockHeight::from_u32(r.read_u32::<LittleEndian>()?);
                    Ok((keyring_id, next_height))
                })?,
                BTreeMap::len,
                "pending keyring",
            )?
        } else {
            BTreeMap::new()
        };
        if pending_keyrings
            .keys()
            .any(|keyring_id| !imported_keyrings.contains_key(keyring_id))
        {
            return Err(invalid_data("a pending keyring was not imported"));
        }

        let has_keys = |account_id: &KeyringAccountId| {
            let key_stores = if account_id.keyring_id == KeyringId::FIRST {
                Some(&unified_key_store)
            } else {
                imported_keyrings
                    .get(&account_id.keyring_id)
                    .map(|keyring| &keyring.unified_key_store)
            };
            key_stores.is_some_and(|key_stores| key_stores.contains_key(&account_id.account_id))
        };
        if let Some(account_id) = unified_addresses
            .keys()
            .map(|address_id: &UnifiedAddressId| address_id.account_id)
            .chain(
                transparent_addresses
                    .iter()
                    .map(|address_id: &TransparentAddressId| address_id.account_id()),
            )
            .find(|account_id| !has_keys(account_id))
        {
            return Err(invalid_data(format!(
                "address derived for account {account_id}, which has no keys"
            )));
        }
        let has_keyring = |keyring_id| {
            keyring_id == KeyringId::FIRST || imported_keyrings.contains_key(&keyring_id)
        };
        if let Some(account_id) = pq_receivers
            .keys()
            .find(|account_id| !has_keyring(account_id.keyring_id))
        {
            return Err(invalid_data(format!(
                "post-quantum receivers of account {account_id}, which has no keyring"
            )));
        }
        let is_watched = |key_id: &PqKeyId| {
            pq_receivers
                .get(&key_id.account_id)
                .is_some_and(|watched| (key_id.key_index as usize) < watched.len())
        };
        if !pq_ledger
            .coins()
            .values()
            .all(|coin| is_watched(&coin.key_id))
        {
            return Err(invalid_data("post-quantum coin of an unknown receiver"));
        }

        Ok(Self {
            read_version: version,
            chain_type,
            mnemonic,
            birthday,
            unified_key_store,
            unified_addresses,
            transparent_addresses,
            wallet_blocks,
            wallet_transactions,
            nullifier_map,
            outpoint_map,
            shard_trees,
            sync_state,
            wallet_settings,
            price_list,
            pq_ledger,
            pq_receivers,
            imported_keyrings,
            pending_keyrings,
        })
    }
}

fn read_birthday<R: Read>(mut reader: R, chain_type: ChainType) -> io::Result<BlockHeight> {
    let birthday = BlockHeight::from_u32(reader.read_u32::<LittleEndian>()?);
    if let Some(activation) = chain_type.activation_height(NetworkUpgrade::Sapling)
        && birthday < activation
    {
        return Err(invalid_data(format!(
            "birthday {birthday} is below sapling activation at {activation}"
        )));
    }
    Ok(birthday)
}

fn read_key_stores<R: Read>(
    mut reader: R,
    chain_type: ChainType,
) -> io::Result<BTreeMap<AccountId, UnifiedKeyStore>> {
    collect_unique(
        Vector::read(&mut reader, |r| {
            let account_id =
                AccountId::try_from(r.read_u32::<LittleEndian>()?).map_err(invalid_data)?;
            Ok((account_id, UnifiedKeyStore::read(r, chain_type)?))
        })?,
        BTreeMap::len,
        "account",
    )
}

fn write_key_stores<W: Write>(
    mut writer: W,
    key_stores: &BTreeMap<AccountId, UnifiedKeyStore>,
    chain_type: ChainType,
) -> io::Result<()> {
    Vector::write(
        &mut writer,
        &key_stores.iter().collect::<Vec<_>>(),
        |w, (account_id, unified_key)| {
            w.write_u32::<LittleEndian>(u32::from(**account_id))?;
            unified_key.write(w, chain_type)
        },
    )
}

/// Collects decoded entries into a map or set, rejecting repeats. The writer iterates a map or set,
/// so a repeat is corruption, and collecting it would silently drop an entry.
fn collect_unique<T, C: FromIterator<T>>(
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
        let seed_bytes = match self.mnemonic {
            Some(m) => m.clone().into_entropy(),
            None => vec![],
        };
        Vector::write(&mut writer, &seed_bytes, |w, byte| w.write_u8(*byte))?;
        writer.write_u32::<LittleEndian>(self.birthday.into())?;
        write_key_stores(&mut writer, self.unified_key_store, self.chain_type)?;
        // TODO: also store receiver selections in encoded memos.
        Vector::write(
            &mut writer,
            &self.unified_addresses.iter().collect::<Vec<_>>(),
            |w, (address_id, spec)| {
                address_id.write(&mut *w)?;
                spec.write(w)
            },
        )?;
        Vector::write(
            &mut writer,
            &self.transparent_addresses.iter().collect::<Vec<_>>(),
            |w, address_id| address_id.write(w),
        )?;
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
        self.sync_state.write(&mut writer, ())?;
        self.wallet_settings.write(&mut writer)?;
        self.price_list.write(&mut writer, ())?;
        self.pq_ledger.write(&mut writer, ())?;
        write_receivers(&mut writer, &self.pq_receivers)?;
        Vector::write(
            &mut writer,
            &self.imported_keyrings.iter().collect::<Vec<_>>(),
            |w, (keyring_id, (birthday, key_stores))| {
                w.write_u32::<LittleEndian>((**keyring_id).into())?;
                w.write_u32::<LittleEndian>((*birthday).into())?;
                write_key_stores(w, key_stores, self.chain_type)
            },
        )?;
        Vector::write(
            &mut writer,
            &self.pending_keyrings.iter().collect::<Vec<_>>(),
            |w, (keyring_id, next_height)| {
                w.write_u32::<LittleEndian>((**keyring_id).into())?;
                w.write_u32::<LittleEndian>((**next_height).into())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use ekdromos_common::chain::{LocalNetwork, REGTEST_NETWORK};
    use ekdromos_common::{keys::TransparentScope, pq::PqReceiver, status::ConfirmationStatus};
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::transaction::{TransactionData, TxVersion};
    use zcash_protocol::{consensus::BranchId, value::Zatoshis};
    use zcash_transparent::{keys::NonHardenedChildIndex, pq::ParameterSet};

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
        let mut unified_addresses = BTreeMap::new();
        unified_addresses.insert(
            UnifiedAddressId {
                account_id: AccountId::ZERO.into(),
                address_index: 0,
            },
            UnifiedAddressSpec {
                receivers: keys.default_receivers().unwrap(),
                revision: Revision::R2,
            },
        );
        let transparent_addresses = BTreeSet::from([TransparentAddressId::new(
            AccountId::ZERO.into(),
            TransparentScope::External,
            NonHardenedChildIndex::ZERO,
        )]);
        WalletFile {
            read_version: WalletFile::VERSION,
            chain_type,
            mnemonic: Some(mnemonic()),
            birthday: BlockHeight::from_u32(2_000_000),
            unified_key_store: BTreeMap::from([(AccountId::ZERO, keys)]),
            unified_addresses,
            transparent_addresses,
            wallet_blocks: BTreeMap::new(),
            wallet_transactions: HashMap::new(),
            nullifier_map: NullifierMap::new(),
            outpoint_map: BTreeMap::new(),
            shard_trees: ShardTrees::new(),
            sync_state: SyncState::new(),
            wallet_settings: WalletSettings::default(),
            price_list: PriceList::new(),
            pq_ledger: PqLedger::default(),
            pq_receivers: BTreeMap::new(),
            imported_keyrings: BTreeMap::new(),
            pending_keyrings: BTreeMap::new(),
        }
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
                assert_eq!(file.birthday, original.birthday);
                assert_eq!(
                    file.mnemonic.as_ref().map(|m| m.phrase().to_string()),
                    original.mnemonic.as_ref().map(|m| m.phrase().to_string())
                );
                assert_eq!(file.unified_addresses, original.unified_addresses);
                assert_eq!(file.transparent_addresses, original.transparent_addresses);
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
        let spend = fresh(chain_type);
        let usk = UnifiedSpendingKey::try_from(&spend.unified_key_store[&AccountId::ZERO]).unwrap();
        let ufvk = usk
            .to_unified_full_viewing_key()
            .encode(&chain_type)
            .unwrap();

        let mut view = fresh(chain_type);
        view.mnemonic = None;
        view.unified_key_store = BTreeMap::from([(
            AccountId::ZERO,
            UnifiedKeyStore::new_from_ufvk(chain_type, ufvk).unwrap(),
        )]);

        let written = bytes(&view);
        let read_back = WalletFile::read_any(written.as_slice()).unwrap();
        assert!(read_back.mnemonic.is_none());
        assert!(matches!(
            read_back.unified_key_store[&AccountId::ZERO],
            UnifiedKeyStore::View(_)
        ));
        assert_eq!(bytes(&read_back), written);
    }

    /// Offset of the key store vector in a [`fresh`] file: the layout version, the chain tag, the
    /// 32 bytes of entropy behind their length and the birthday come first.
    const KEYS: usize = 46;
    const UNIFIED_ADDRESS_LEN: usize = 11;
    const TRANSPARENT_ADDRESS_LEN: usize = 9;
    const EMPTY_NULLIFIER_MAP_LEN: usize = 4;

    /// Byte offsets of the vectors in a [`fresh`] file, which holds one account, one unified
    /// address, one transparent address and nothing else.
    struct Layout {
        key_entry_len: usize,
        unified: usize,
        transparent: usize,
        blocks: usize,
        transactions: usize,
        outpoints: usize,
    }

    fn layout(file: &WalletFile) -> Layout {
        let mut key_entry = 0u32.to_le_bytes().to_vec();
        file.unified_key_store[&AccountId::ZERO]
            .write(&mut key_entry, file.chain_type)
            .unwrap();
        let unified = KEYS + 1 + key_entry.len();
        let transparent = unified + 1 + UNIFIED_ADDRESS_LEN;
        let blocks = transparent + 1 + TRANSPARENT_ADDRESS_LEN;
        let transactions = blocks + 1;
        Layout {
            key_entry_len: key_entry.len(),
            unified,
            transparent,
            blocks,
            transactions,
            outpoints: transactions + 1 + EMPTY_NULLIFIER_MAP_LEN,
        }
    }

    /// The bytes after the price list of a wallet with only the first keyring: the version of the
    /// post-quantum ledger and five empty vectors.
    const EMPTY_LAYOUT_44_LEN: usize = 6;

    /// A wallet with a viewing key and a post-quantum receiver that were imported later. Both use
    /// account zero, like the first keyring.
    fn with_imported_keyrings() -> WalletFile {
        let mut file = fresh(ChainType::Mainnet);
        let viewing = KeyringId::FIRST.next().unwrap();
        let post_quantum = viewing.next().unwrap();
        let usk =
            UnifiedSpendingKey::from_seed(&ChainType::Mainnet, &[9; 32], AccountId::ZERO).unwrap();
        let keys = UnifiedKeyStore::View(Box::new(usk.to_unified_full_viewing_key()));
        let birthday = BlockHeight::from_u32(2_100_000);
        for (id, unified_key_store) in [
            (viewing, BTreeMap::from([(AccountId::ZERO, keys)])),
            (post_quantum, BTreeMap::new()),
        ] {
            let keyring = ImportedKeyring {
                birthday,
                unified_key_store,
            };
            file.imported_keyrings.insert(id, keyring);
        }
        file.pending_keyrings.insert(viewing, birthday + 10);
        file.transparent_addresses.insert(TransparentAddressId::new(
            viewing.first_account(),
            TransparentScope::External,
            NonHardenedChildIndex::ZERO,
        ));
        let receiver = PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [3; 32],
        };
        let account_id = post_quantum.first_account();
        file.pq_receivers.insert(account_id, vec![receiver]);
        let key_id = PqKeyId {
            account_id,
            key_index: 0,
        };
        let output_id = OutputId::new(TxId::from_bytes([1; 32]), 0);
        let value = Zatoshis::const_from_u64(5);
        file.pq_ledger.add_coin(output_id, key_id, value, birthday);
        file
    }

    #[test]
    fn imported_keyrings_are_read_back() {
        let file = with_imported_keyrings();
        let written = bytes(&file);
        let read_back = WalletFile::read_any(written.as_slice()).unwrap();
        assert_eq!(bytes(&read_back), written);
        assert_eq!(read_back.pq_receivers, file.pq_receivers);
        assert_eq!(read_back.pq_ledger, file.pq_ledger);
        assert_eq!(read_back.pending_keyrings, file.pending_keyrings);
        assert_eq!(read_back.transparent_addresses, file.transparent_addresses);
        let keyrings = |file: &WalletFile| -> Vec<_> {
            let keyrings = file.imported_keyrings.iter();
            keyrings
                .map(|(id, keyring)| (*id, keyring.birthday, keyring.unified_key_store.len()))
                .collect()
        };
        assert_eq!(keyrings(&read_back), keyrings(&file));
    }

    #[test]
    fn data_of_an_unknown_keyring_is_rejected() {
        let removed: [fn(&mut WalletFile); 3] = [
            |file| {
                file.imported_keyrings.pop_first();
            },
            |file| {
                file.imported_keyrings.pop_last();
            },
            |file| file.pq_receivers.clear(),
        ];
        for remove in removed {
            let mut file = with_imported_keyrings();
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
    fn addresses_without_a_stored_revision_are_revision_0() {
        let file = fresh(ChainType::Mainnet);
        let mut written = bytes(&file);
        let offset = layout(&file).unified;
        let entry = written[offset + 1..offset + UNIFIED_ADDRESS_LEN].to_vec();
        written = splice_vector(&written, offset, UNIFIED_ADDRESS_LEN, &[&entry]);
        let before_ledger = written.len() - EMPTY_LAYOUT_44_LEN;
        written.truncate(before_ledger);
        // version 0 of the ledger without receivers, coins and a scanned block
        written.extend([0; 4]);

        for (version, len) in [(41u64, before_ledger), (42, written.len())] {
            written[..8].copy_from_slice(&version.to_le_bytes());
            let migrated = WalletFile::read_any(&written[..len]).unwrap();
            assert_eq!(migrated.read_version, version);
            for (address_id, spec) in &migrated.unified_addresses {
                assert_eq!(spec.receivers, file.unified_addresses[address_id].receivers);
                assert_eq!(spec.revision, Revision::R0);
            }
            let saved = WalletFile::read_any(bytes(&migrated).as_slice()).unwrap();
            assert_eq!(saved.read_version, WalletFile::VERSION);
            assert_eq!(saved.unified_addresses, migrated.unified_addresses);
        }
    }

    #[test]
    fn repeated_accounts_and_addresses_are_rejected() {
        let file = fresh(ChainType::Mainnet);
        let written = bytes(&file);
        let layout = layout(&file);
        for (offset, entry_len) in [
            (KEYS, layout.key_entry_len),
            (layout.unified, UNIFIED_ADDRESS_LEN),
            (layout.transparent, TRANSPARENT_ADDRESS_LEN),
        ] {
            let repeated = repeat_entry(&written, offset, entry_len);
            assert!(WalletFile::read_any(repeated.as_slice()).is_err());
        }
    }

    #[test]
    fn repeated_blocks_transactions_and_outpoints_are_rejected() {
        let file = fresh(ChainType::Mainnet);
        let written = bytes(&file);
        let layout = layout(&file);
        for (offset, entry) in [
            (layout.blocks, wallet_block(2_000_000)),
            (layout.transactions, wallet_transaction()),
            (layout.outpoints, outpoint(2_000_000)),
        ] {
            let once = splice_vector(&written, offset, 0, &[&entry]);
            assert!(WalletFile::read_any(once.as_slice()).is_ok());
            let twice = splice_vector(&written, offset, 0, &[&entry, &entry]);
            assert!(WalletFile::read_any(twice.as_slice()).is_err());
        }
    }

    #[test]
    fn addresses_for_an_account_without_keys_are_rejected() {
        let mut file = fresh(ChainType::Mainnet);
        file.unified_addresses.insert(
            UnifiedAddressId {
                account_id: AccountId::try_from(1).unwrap().into(),
                address_index: 0,
            },
            UnifiedAddressSpec {
                receivers: ReceiverSelection::orchard_only(),
                revision: Revision::R2,
            },
        );
        assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());

        let mut file = fresh(ChainType::Mainnet);
        file.unified_key_store.clear();
        assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());
    }

    #[test]
    fn birthday_below_sapling_activation_is_rejected() {
        let mut file = fresh(ChainType::Mainnet);
        file.birthday = BlockHeight::from_u32(1);
        assert!(WalletFile::read_any(bytes(&file).as_slice()).is_err());
    }

    #[test]
    fn scan_target_below_sapling_activation_is_rejected() {
        let file = fresh(ChainType::Mainnet);
        let written = bytes(&file);
        let below = splice_vector(&written, layout(&file).outpoints, 0, &[&outpoint(1)]);
        assert!(WalletFile::read_any(below.as_slice()).is_err());
    }

    #[test]
    fn seed_entropy_of_an_invalid_length_is_rejected() {
        let written = bytes(&fresh(ChainType::Mainnet));
        let entropy = [7; 17];
        let odd = [&written[..9], &[17], &entropy, &written[42..]].concat();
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
        for index in 1..4 {
            file.unified_addresses.insert(
                UnifiedAddressId {
                    account_id: AccountId::ZERO.into(),
                    address_index: index,
                },
                UnifiedAddressSpec {
                    receivers: ReceiverSelection {
                        orchard: index % 2 == 0,
                        sapling: true,
                    },
                    revision: if index == 1 {
                        Revision::R0
                    } else {
                        Revision::R2
                    },
                },
            );
            file.transparent_addresses.insert(TransparentAddressId::new(
                AccountId::ZERO.into(),
                TransparentScope::Internal,
                NonHardenedChildIndex::from_index(index).unwrap(),
            ));
        }
        file.wallet_settings.min_confirmations = NonZeroU32::new(7).unwrap();

        let read_back = WalletFile::read_any(bytes(&file).as_slice()).unwrap();
        assert_eq!(read_back.unified_addresses, file.unified_addresses);
        assert_eq!(read_back.transparent_addresses, file.transparent_addresses);
        assert_eq!(read_back.wallet_settings, file.wallet_settings);
    }
}
