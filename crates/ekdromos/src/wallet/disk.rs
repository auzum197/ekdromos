//! Reading and writing the wallets of a client through the wallet file layout in
//! `ekdromos_persistence`.
//!
//! A [`crate::lightclient::LightClient`] encrypts the file if it was created with
//! [`crate::lightclient::Encryption::Passphrase`], or after
//! [`crate::lightclient::LightClient::set_passphrase`].

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

use zcash_protocol::consensus;

use ekdromos_common::{chain::ChainType, keys::KeyError};
pub use ekdromos_persistence::{WalletFile, WalletFileRef};
#[cfg(any(test, feature = "testutils"))]
pub use serializer::WalletSerializer;
#[cfg(not(any(test, feature = "testutils")))]
pub(crate) use serializer::WalletSerializer;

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
    /// A wallet with a seed first derives its post-quantum transparent receivers, which the copy cannot derive.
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
    /// serializer keeps the key, so it encrypts later saves with the same passphrase. Otherwise the
    /// file is read as a plaintext wallet and `passphrase` is ignored.
    pub fn read_encrypted<R: Read>(
        reader: R,
        chain_type: ChainType,
        passphrase: Option<String>,
    ) -> Result<(Self, WalletSerializer), WalletError> {
        let (file, session) = WalletFile::read_encrypted(reader, chain_type, passphrase)?;
        let wallet = Self::from_file(file)?;
        let serializer = WalletSerializer::for_stored(session, &wallet.subscribe_changes());
        Ok((wallet, serializer))
    }

    pub fn read<R: Read>(reader: R, chain_type: ChainType) -> Result<Self, WalletError> {
        Ok(Self::from_file(WalletFile::read(reader, chain_type)?)?)
    }
}

mod serializer;
#[cfg(any(test, feature = "testutils"))]
pub mod testing;
