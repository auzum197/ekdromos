//! On-disk layout of the ekdromos wallet file: the container and the passphrase-encrypted
//! envelope around it.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod encryption;
mod file;
mod flat;
mod settings;

pub use file::{
    AccountRecord, AccountRecordRef, ChainState, KeyringRecord, KeyringRecordRef, TransparentPath,
    WalletFile, WalletFileError, WalletFileRef,
};
#[cfg(feature = "test-features")]
pub use flat::write_flat;
pub use settings::WalletSettings;
