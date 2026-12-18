//! Reading and writing a [`LightWallet`] through the wallet file layout in
//! `ekdromos_persistence`.
//!
//! ## Encrypted wallets
//!
//! Build an encrypted wallet, save it, and reload it. The passphrase is a plain `String`, so
//! callers don't depend on the `secrecy` crate.
//!
//! ```no_run
//! use std::io::Cursor;
//!
//! use ekdromos::config::{ChainType, WalletConfig};
//! use ekdromos::wallet::{LightWallet, disk::WalletEncoder};
//! use ekdromos::wallet::encryption::{self, EncryptionConfig};
//!
//! # fn demo(chain_type: ChainType, wallet_config: WalletConfig) -> Result<(), Box<dyn std::error::Error>> {
//! let passphrase = "a strong passphrase".to_string();
//!
//! let wallet = LightWallet::new(chain_type, wallet_config)?;
//!
//! // Argon2id runs once here, and the derived key is cached so each later save only pays for the
//! // fast symmetric step. For a constrained device, use `EncryptionConfig::with_params(passphrase,
//! // encryption::Argon2Params::with_memory_mib(32))` instead.
//! let mut encoder = WalletEncoder::new(Some(EncryptionConfig::new(passphrase.clone())))?;
//!
//! // `encode_changes` returns an encrypted envelope, or `None` when nothing changed since the last
//! // call. Persist these bytes wherever the wallet file lives.
//! let Some(encrypted) = encoder.encode_changes(&wallet)? else { return Ok(()) };
//! assert!(encryption::is_encrypted(&encrypted));
//!
//! // Later, reload from those bytes with the same passphrase. A wrong or missing passphrase
//! // returns an error rather than a corrupt wallet.
//! let (reloaded, encoder) =
//!     LightWallet::read_encrypted(Cursor::new(&encrypted), chain_type, Some(passphrase))?;
//! assert!(encoder.is_encrypted());
//! # Ok(())
//! # }
//! ```
//!
//! To encrypt an already-open wallet or rotate the passphrase, use
//! [`WalletEncoder::set_passphrase`].

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

use zcash_protocol::consensus;

use ekdromos_common::{
    chain::ChainType,
    keys::{KeyError, ReceiverSelection, UnifiedAddressId, UnifiedAddressSpec},
};
pub use ekdromos_persistence::{WalletFile, WalletFileRef};
pub use encoder::WalletEncoder;

use super::LightWallet;
use super::chain::ChainState;
use super::error::WalletError;
use super::keyring::Keyring;
use super::keys::unified::WalletUnifiedAddress;
use super::locks::OutputLocks;
use pepper_sync::{
    keys::{KeyringAccountId, KeyringId, transparent},
    wallet::KeyIdInterface,
};

impl LightWallet {
    #[must_use]
    pub const fn serialized_version() -> u64 {
        WalletFile::VERSION
    }

    pub fn write<W: Write>(
        &self,
        writer: W,
        consensus_parameters: &impl consensus::Parameters,
    ) -> io::Result<()> {
        let first = self.first_keyring();
        WalletFileRef {
            chain_type: self.chain_type,
            mnemonic: first.mnemonic.as_ref(),
            birthday: first.birthday,
            unified_key_store: &first.unified_key_store,
            unified_addresses: self
                .shielded_addresses()
                .map(|(address_id, unified_address)| {
                    let address = unified_address.address();
                    (
                        *address_id,
                        UnifiedAddressSpec {
                            receivers: ReceiverSelection {
                                orchard: address.orchard().is_some(),
                                sapling: address.sapling().is_some(),
                            },
                            revision: unified_address.revision(),
                        },
                    )
                })
                .collect(),
            transparent_addresses: self
                .transparent_address_entries()
                .map(|(address_id, _)| *address_id)
                .collect(),
            wallet_blocks: &self.chain.wallet_blocks,
            wallet_transactions: &self.chain.wallet_transactions,
            nullifier_map: &self.chain.nullifier_map,
            outpoint_map: &self.chain.outpoint_map,
            shard_trees: &self.chain.shard_trees,
            sync_state: &self.chain.sync_state,
            wallet_settings: &self.wallet_settings,
            price_list: &self.price_list,
            pq_ledger: &self.chain.pq_ledger,
            pq_receivers: self.pq_receiver_lists(),
            imported_keyrings: self
                .keyrings
                .iter()
                .filter(|(keyring_id, _)| **keyring_id != KeyringId::FIRST)
                .map(|(keyring_id, keyring)| {
                    (*keyring_id, (keyring.birthday, &keyring.unified_key_store))
                })
                .collect(),
            pending_keyrings: &self.chain.pending_keyrings,
        }
        .write(writer, consensus_parameters)
    }

    /// Derives the wallet's addresses from the keys and address ids held in `file`.
    pub(crate) fn from_file(file: WalletFile) -> Result<Self, KeyError> {
        let WalletFile {
            read_version: _,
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
        } = file;

        let first = Keyring::new(mnemonic, birthday, unified_key_store);
        let mut keyrings: BTreeMap<_, _> = imported_keyrings
            .into_iter()
            .map(|(keyring_id, imported)| {
                let keyring = Keyring::new(None, imported.birthday, imported.unified_key_store);
                (keyring_id, keyring)
            })
            .chain([(KeyringId::FIRST, first)])
            .collect();
        let key_store = |account_id: KeyringAccountId| {
            keyrings
                .get(&account_id.keyring_id)
                .and_then(|keyring| keyring.unified_key_store.get(&account_id.account_id))
                .ok_or(KeyError::NoAccountKeys)
        };

        // Files written before unified addresses shared one diversifier index across receivers can hold a sapling
        // receiver at an index with no sapling address. Those entries move up to the next index that has one,
        // which keeps a sapling-only first address unchanged.
        let mut specs_by_id = BTreeMap::<UnifiedAddressId, UnifiedAddressSpec>::new();
        for (mut address_id, spec) in unified_addresses {
            (address_id.address_index, _) = key_store(address_id.account_id)?
                .find_unified_address(address_id.address_index, spec.receivers)?;
            specs_by_id
                .entry(address_id)
                .and_modify(|merged| {
                    merged.receivers.orchard |= spec.receivers.orchard;
                    merged.receivers.sapling |= spec.receivers.sapling;
                })
                .or_insert(spec);
        }
        let mut unified_addresses = specs_by_id
            .into_iter()
            .map(|(address_id, spec)| {
                let address = key_store(address_id.account_id)?
                    .generate_unified_address(address_id.address_index, spec.receivers)?;
                Ok((
                    address_id,
                    WalletUnifiedAddress::new(address, spec.revision),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, KeyError>>()?;

        let mut encoded_transparent_addresses = BTreeMap::new();
        for address_id in transparent_addresses {
            match key_store(address_id.account_id())?
                .generate_transparent_address(address_id.address_index(), address_id.scope())
            {
                Ok(address) => {
                    encoded_transparent_addresses.insert(
                        address_id,
                        transparent::encode_address(&chain_type, address),
                    );
                }
                Err(KeyError::NoViewCapability) => (),
                Err(e) => return Err(e),
            }
        }

        for (keyring_id, keyring) in &mut keyrings {
            keyring.unified_addresses = unified_addresses
                .extract_if(.., |address_id, _| {
                    address_id.account_id.keyring_id == *keyring_id
                })
                .collect();
            keyring.transparent_addresses = encoded_transparent_addresses
                .extract_if(.., |address_id, _| {
                    address_id.account_id().keyring_id == *keyring_id
                })
                .collect();
        }
        for (account_id, receivers) in pq_receivers {
            keyrings
                .get_mut(&account_id.keyring_id)
                .ok_or(KeyError::NoAccountKeys)?
                .pq_receivers
                .insert(account_id.account_id, receivers);
        }

        Ok(Self {
            chain_type,
            keyrings,
            chain: ChainState {
                wallet_blocks,
                wallet_transactions,
                nullifier_map,
                outpoint_map,
                shard_trees,
                sync_state,
                pq_ledger,
                pending_keyrings,
            },
            wallet_settings,
            price_list,
            #[cfg(any(test, feature = "testutils"))]
            send_proposal: None,
            output_locks: OutputLocks::default(),
            changes: tokio::sync::watch::Sender::new(0),
        })
    }

    /// Read a wallet, transparently decrypting it first if the file is an encrypted envelope.
    ///
    /// If the file begins with the encryption magic, `passphrase` is required. The returned
    /// encoder keeps the key, so it encrypts later saves with the same passphrase. Otherwise the
    /// file is read as a plaintext wallet and `passphrase` is ignored.
    pub fn read_encrypted<R: Read>(
        reader: R,
        chain_type: ChainType,
        passphrase: Option<String>,
    ) -> Result<(Self, WalletEncoder), WalletError> {
        let (file, session) = WalletFile::read_encrypted(reader, chain_type, passphrase)?;
        let wallet = Self::from_file(file)?;
        let encoder = WalletEncoder::for_stored(session, &wallet.subscribe_changes());
        Ok((wallet, encoder))
    }

    pub fn read<R: Read>(reader: R, chain_type: ChainType) -> Result<Self, WalletError> {
        Ok(Self::from_file(WalletFile::read(reader, chain_type)?)?)
    }
}

mod encoder;
#[cfg(any(test, feature = "testutils"))]
pub mod testing;
