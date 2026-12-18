//! Serializes a [`WalletDb`] for its store.

use std::io;

use tokio::sync::watch;
use zeroize::Zeroizing;

use super::WalletDb;
use crate::wallet::encryption::{
    Argon2Params, EncryptionConfig, EncryptionSession, WalletEncryptionError,
};
use crate::wallet::error::ViewOnlyExportError;

/// Serializes a wallet when it has changes, and encrypts it if a passphrase is set.
#[derive(Debug)]
pub struct WalletSerializer {
    /// The key is derived once, when the passphrase is set. Each serialization then runs only the fast
    /// AEAD step.
    encryption: Option<EncryptionSession>,
    /// The change count of the wallet at the last serialization. `None` if the next one is due in any
    /// case.
    serialized: Option<u64>,
}

impl WalletSerializer {
    /// A serializer for a new wallet. It derives the key of `encryption`, which is slow on purpose.
    pub fn new(encryption: Option<EncryptionConfig>) -> Result<Self, WalletEncryptionError> {
        Ok(Self {
            encryption: encryption.map(EncryptionConfig::derive).transpose()?,
            serialized: None,
        })
    }

    /// A serializer for a wallet that was read from its store and has no changes.
    pub(super) fn for_stored(
        encryption: Option<EncryptionSession>,
        changes: &watch::Receiver<u64>,
    ) -> Self {
        Self {
            encryption,
            serialized: Some(*changes.borrow()),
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
    /// [`Self::serialize_changes`] returns bytes.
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

    /// Removes the passphrase. The next [`Self::serialize_changes`] returns the wallet in the clear.
    pub fn remove_passphrase(&mut self) {
        self.set_session(None);
    }

    pub(crate) fn set_session(&mut self, session: Option<EncryptionSession>) {
        self.encryption = session;
        self.serialized = None;
    }

    /// Serializes `wallet` if it has changes since the last call, and else returns `None`.
    pub fn serialize_changes(&mut self, wallet: &WalletDb) -> io::Result<Option<Vec<u8>>> {
        let changes = *wallet.subscribe_changes().borrow();
        if self.serialized == Some(changes) {
            return Ok(None);
        }
        let bytes = self.serialize(wallet)?;
        self.serialized = Some(changes);
        Ok(Some(bytes))
    }

    /// Serializes `wallet`.
    pub fn serialize(&self, wallet: &WalletDb) -> io::Result<Vec<u8>> {
        // The plaintext has the seed and the spending keys, so its buffer is zeroized on drop.
        let mut plaintext = Zeroizing::new(vec![]);
        wallet.write(&mut *plaintext, &wallet.chain_type())?;
        self.seal(&plaintext)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Serializes `wallet` without its seed and spending keys, see [`WalletDb::write_view_only`].
    /// Use a serializer with the passphrase for the copy, which can be another one than that of the
    /// wallet.
    pub fn serialize_view_only(
        &self,
        wallet: &mut WalletDb,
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
