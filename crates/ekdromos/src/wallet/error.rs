//! Errors for [`crate::wallet`] and sub-modules

use std::convert::Infallible;

use pepper_sync::{error::ScanError, keys::WalletAccountId, wallet::OutputId};
use shardtree::error::ShardTreeError;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BlockHeight};

pub use ekdromos_common::keys::KeyError;

// TODO: remove external types from public API
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("Key error. {0}")]
    KeyError(#[from] KeyError),
    #[error(transparent)]
    PqReceiver(#[from] ekdromos_common::pq::PqReceiverError),
    #[error("Mnemonic not found.")]
    MnemonicNotFound,
    #[error("Mnemonic error. {0}")]
    MnemonicError(#[from] bip0039::Error),
    #[error("Value outside valid range of zatoshis. {0:?}")]
    InvalidValue(#[from] zcash_protocol::value::BalanceError),
    #[error("Failed to read transaction. {0:?}")]
    TransactionRead(std::io::Error),
    #[error("Failed to write transaction. {0:?}")]
    TransactionWrite(std::io::Error),
    #[error(
        "Removal error. Transaction has not failed. Only failed transactions may be removed from the wallet."
    )]
    RemovalError,
    #[error("Transaction not found in the wallet: {0}")]
    TransactionNotFound(TxId),
    #[error("Wallet block at height {0} not found in the wallet.")]
    BlockNotFound(BlockHeight),
    #[error("Minimum confirmations must be non-zero.")]
    MinimumConfirmationError,
    #[error("Failed to scan calculated transaction. {0}")]
    CalculatedTxScanError(#[from] ScanError),
    #[error("Address parse error. {0}")]
    ParseError(#[from] zcash_address::ParseError),
    #[error("No sync data. Wallet has never been synced with the block chain.")]
    NoSyncData,
    #[error("Maximum number of accounts already in use.")]
    AccountCreationFailed,
    #[error("{shielded_protocol:?} shard store checkpoint not found at anchor height {height}.")]
    CheckpointNotFound {
        shielded_protocol: ShieldedPool,
        height: BlockHeight,
    },
    #[error("Shard tree error. {0}")]
    ShardTreeError(#[from] ShardTreeError<Infallible>),
    // TODO: move to lightclient?
    #[error("Conversion failed. {0}")]
    ConversionFailed(#[from] crate::utils::error::ConversionError),
    #[error(
        "birthday {0} below sapling activation height {1}. pre-sapling wallets are not supported!"
    )]
    BirthdayBelowSapling(u32, u32),
    #[error("The birthday is the chain tip, which only a lightclient can get from its indexer.")]
    ChainTipUnknown,
    #[error("Wallet file error. {0}")]
    File(#[from] ekdromos_persistence::WalletFileError),
    #[error(transparent)]
    Import(#[from] WalletImportError),
    #[error("Wallet encryption error. {0}")]
    Encryption(#[from] crate::wallet::encryption::WalletEncryptionError),
}

/// Keys were not imported as a new wallet.
#[derive(Debug, thiserror::Error)]
pub enum WalletImportError {
    #[error("not a unified address of the chain: {0}")]
    Address(std::io::Error),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("the seed phrase is not valid: {0}")]
    Mnemonic(bip0039::Error),
    #[error("the address is not a transparent address")]
    NotTransparent,
    #[error("the wallet is for {0}")]
    WrongChain(crate::config::ChainType),
    #[error("there is no wallet")]
    NoWallets,
    #[error("the address has no post-quantum transparent receiver")]
    NoPqReceiver,
    #[error("the post-quantum transparent receiver has an unknown scheme")]
    UnknownPqScheme,
    #[error("account {0} of the wallet already has the keys")]
    AlreadyInWallet(WalletAccountId),
    #[error("birthday {0} is below sapling activation at {1}")]
    BirthdayBelowSapling(BlockHeight, BlockHeight),
    #[error("the client has the maximum number of wallets")]
    TooManyWallets,
    #[error("the wallet has keys. only a wallet without keys can watch an address")]
    HasKeys,
    #[error("the wallet watches the maximum number of addresses")]
    TooManyAddresses,
    #[error(transparent)]
    UnknownWallet(#[from] super::light_wallet::UnknownWallet),
    /// The settings or the sources of the client give no data for the wallet, so no sync can find
    /// its transactions.
    #[error("no sync can find the transactions of the wallet. it needs {0}")]
    Needs(pepper_sync::error::SyncNeed),
    /// The receivers of the wallet were not derived for the comparison.
    #[error(transparent)]
    PqReceiver(#[from] ekdromos_common::pq::PqReceiverError),
}

/// A copy of the wallet without spending keys was not made.
#[derive(Debug, thiserror::Error)]
pub enum ViewOnlyExportError {
    /// A viewing key was not derived.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The post-quantum transparent receivers of the seed were not derived.
    #[error(transparent)]
    PqReceiver(#[from] ekdromos_common::pq::PqReceiverError),
    /// The key of the passphrase was not derived, or the encryption failed.
    #[error(transparent)]
    Encryption(#[from] crate::wallet::encryption::WalletEncryptionError),
    #[error("the wallet was not encoded. {0}")]
    Encoding(#[from] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum PriceError {
    #[error("price error. {0}")]
    PriceError(#[from] crate::price::PriceError),
    #[error("price list not initialised. please wait for sync to obtain time of wallet birthday")]
    NotInitialised,
}

#[derive(Debug, thiserror::Error)]
pub enum SummaryError {
    #[error(transparent)]
    UnknownWallet(#[from] super::light_wallet::UnknownWallet),
    #[error("key error. {0}")]
    KeyError(#[from] KeyError),
    #[error("address parse error. {0}")]
    ParseError(#[from] zcash_address::ParseError),
    #[error("spend error. {0}")]
    SpendError(#[from] SpendError),
}

#[derive(Debug)]
pub enum FeeError {
    SpendNotFound {
        txid: TxId,
        spend: String,
    },
    BalanceError(zcash_protocol::value::BalanceError),
    UnrecognizedFeeBundle(TxId),
}

impl std::error::Error for FeeError {}

impl std::fmt::Display for FeeError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self {
            Self::UnrecognizedFeeBundle(txid) => {
                write!(f, "the fee bundle of {txid} is not known to this version")
            }
            Self::SpendNotFound { txid, spend } => {
                write!(
                    f,
                    "Transparent spend not found for transaction id {txid}. Is the wallet fully synced? \nMissing spend: {spend}"
                )
            }
            Self::BalanceError(e) => write!(f, "{e}"),
        }
    }
}

impl From<zcash_protocol::value::BalanceError> for FeeError {
    fn from(value: zcash_protocol::value::BalanceError) -> Self {
        Self::BalanceError(value)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SpendError {
    #[error(
        "spend not found for transaction id {txid}. is the wallet fully synced?\nmissing spend: {spend}"
    )]
    SpendNotFound {
        pool: PoolType,
        txid: TxId,
        spend: String,
    },
    #[error("output has incorrect spending transaction id: {txid}.\noutput id: {output_id}")]
    IncorrectSpendingTransaction { output_id: OutputId, txid: TxId },
}

#[derive(Debug, thiserror::Error)]
pub enum BalanceError {
    #[error("key error. {0}")]
    KeyError(#[from] KeyError),
    #[error("conversion failed. {0}")]
    ConversionFailed(#[from] crate::utils::error::ConversionError),
    #[error("overflow occured during summation.")]
    Overflow,
}
