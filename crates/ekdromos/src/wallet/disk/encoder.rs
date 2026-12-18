//! Encodes a [`LightWallet`] for its store.

use std::io;

use tokio::sync::watch;
use zeroize::Zeroizing;

use super::LightWallet;
use crate::wallet::encryption::{
    Argon2Params, EncryptionConfig, EncryptionSession, WalletEncryptionError,
};
use crate::wallet::error::ViewOnlyExportError;

/// Encodes a wallet when it has changes, and encrypts it if a passphrase is set.
#[derive(Debug)]
pub struct WalletEncoder {
    /// The key is derived once, when the passphrase is set. Each encoding then runs only the fast
    /// AEAD step.
    encryption: Option<EncryptionSession>,
    /// The change count of the wallet at the last encoding. `None` if the next one is due in any
    /// case.
    encoded: Option<u64>,
}

impl WalletEncoder {
    /// An encoder for a new wallet. It derives the key of `encryption`, which is slow on purpose.
    pub fn new(encryption: Option<EncryptionConfig>) -> Result<Self, WalletEncryptionError> {
        Ok(Self {
            encryption: encryption.map(EncryptionConfig::derive).transpose()?,
            encoded: None,
        })
    }

    /// An encoder for a wallet that was read from its store and has no changes.
    pub(super) fn for_stored(
        encryption: Option<EncryptionSession>,
        changes: &watch::Receiver<u64>,
    ) -> Self {
        Self {
            encryption,
            encoded: Some(*changes.borrow()),
        }
    }

    /// Whether the wallet is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// Sets or replaces the passphrase, with the default [`Argon2Params`].
    ///
    /// Memory-constrained callers should prefer [`Self::set_passphrase_with_params`] with
    /// [`Argon2Params::with_memory_mib`] and a smaller memory cost.
    pub fn set_passphrase(&mut self, passphrase: String) -> Result<(), WalletEncryptionError> {
        self.set_passphrase_with_params(passphrase, Argon2Params::default())
    }

    /// Sets or replaces the passphrase. The new key has a new random salt. The next
    /// [`Self::encode_changes`] returns bytes.
    pub fn set_passphrase_with_params(
        &mut self,
        passphrase: String,
        params: Argon2Params,
    ) -> Result<(), WalletEncryptionError> {
        self.set_session(Some(
            EncryptionConfig::with_params(passphrase, params).derive()?,
        ));
        Ok(())
    }

    /// Removes the passphrase. The next [`Self::encode_changes`] returns the wallet in the clear.
    pub fn remove_passphrase(&mut self) {
        self.set_session(None);
    }

    pub(crate) fn set_session(&mut self, session: Option<EncryptionSession>) {
        self.encryption = session;
        self.encoded = None;
    }

    /// Encodes `wallet` if it has changes since the last call, and else returns `None`.
    pub fn encode_changes(&mut self, wallet: &LightWallet) -> io::Result<Option<Vec<u8>>> {
        let changes = *wallet.subscribe_changes().borrow();
        if self.encoded == Some(changes) {
            return Ok(None);
        }
        let bytes = self.encode(wallet)?;
        self.encoded = Some(changes);
        Ok(Some(bytes))
    }

    /// Encodes `wallet`.
    pub fn encode(&self, wallet: &LightWallet) -> io::Result<Vec<u8>> {
        // The plaintext has the seed and the spending keys, so its buffer is zeroized on drop.
        let mut plaintext = Zeroizing::new(vec![]);
        wallet.write(&mut *plaintext, &wallet.chain_type())?;
        self.seal(&plaintext)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Encodes `wallet` without its seed and spending keys, see [`LightWallet::write_view_only`].
    /// Use an encoder with the passphrase for the copy, which can be another one than that of the
    /// wallet.
    pub fn encode_view_only(
        &self,
        wallet: &mut LightWallet,
    ) -> Result<Vec<u8>, ViewOnlyExportError> {
        // The viewing keys show all transactions, so this buffer is zeroized on drop too.
        let mut plaintext = Zeroizing::new(vec![]);
        wallet.write_view_only(&mut *plaintext)?;
        Ok(self.seal(&plaintext)?)
    }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, WalletEncryptionError> {
        match &self.encryption {
            Some(session) => session.encrypt(plaintext),
            None => Ok(plaintext.to_vec()),
        }
    }
}
