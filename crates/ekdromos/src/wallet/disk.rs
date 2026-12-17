//! Reading and writing a [`WalletDb`] through the wallet file layout in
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
//! use ekdromos::wallet::{WalletDb, disk::WalletEncoder};
//! use ekdromos::wallet::encryption::{self, EncryptionConfig};
//!
//! # fn demo(chain_type: ChainType, wallet_config: WalletConfig) -> Result<(), Box<dyn std::error::Error>> {
//! let passphrase = "a strong passphrase".to_string();
//!
//! let wallet = WalletDb::new(chain_type, wallet_config)?;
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
//!     WalletDb::read_encrypted(Cursor::new(&encrypted), chain_type, Some(passphrase))?;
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

use ekdromos_common::{chain::ChainType, keys::KeyError};
pub use ekdromos_persistence::{WalletFile, WalletFileRef};
pub use encoder::WalletEncoder;

use super::{
    WalletDb,
    error::{ViewOnlyExportError, WalletError},
    light_wallet::LightWallet,
};

impl WalletDb {
    #[must_use]
    pub const fn serialized_version() -> u64 {
        WalletFile::VERSION
    }

    pub fn write<W: Write>(
        &self,
        writer: W,
        consensus_parameters: &impl consensus::Parameters,
    ) -> io::Result<()> {
        WalletFileRef {
            chain_type: self.chain_type,
            wallets: self
                .wallets
                .iter()
                .map(|(wallet_id, light_wallet)| (*wallet_id, light_wallet.to_record()))
                .collect(),
            chain: &self.chain,
            wallet_settings: &self.wallet_settings,
            price_list: &self.price_list,
        }
        .write(writer, consensus_parameters)
    }

    /// Writes the database without the seeds and the spending keys. The copy has all wallets and all
    /// scanned data, so it needs no rescan.
    ///
    /// A wallet with a seed first derives its post-quantum receivers, which the copy cannot derive.
    pub fn write_view_only<W: Write>(&mut self, writer: W) -> Result<(), ViewOnlyExportError> {
        self.derive_pq_receivers()?;
        let wallets = self
            .wallets
            .iter()
            .map(|(wallet_id, light_wallet)| Ok((*wallet_id, light_wallet.to_view_only()?)))
            .collect::<Result<BTreeMap<_, _>, KeyError>>()?;
        WalletFileRef {
            chain_type: self.chain_type,
            wallets: wallets
                .iter()
                .map(|(wallet_id, light_wallet)| (*wallet_id, light_wallet.to_record()))
                .collect(),
            chain: &self.chain,
            wallet_settings: &self.wallet_settings,
            price_list: &self.price_list,
        }
        .write(writer, &self.chain_type)?;
        Ok(())
    }

    /// Derives the wallet's addresses from the keys and address indices held in `file`.
    pub(crate) fn from_file(file: WalletFile) -> Result<Self, KeyError> {
        let chain_type = file.chain_type;
        let wallets = file
            .wallets
            .into_iter()
            .map(|(wallet_id, record)| {
                let light_wallet = LightWallet::from_record(chain_type, wallet_id, record)?;
                Ok((wallet_id, light_wallet))
            })
            .collect::<Result<_, KeyError>>()?;
        Ok(Self::from_parts(
            chain_type,
            wallets,
            file.chain,
            file.wallet_settings,
            file.price_list,
        ))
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
