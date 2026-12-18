//! Pepper sync error module

use std::convert::Infallible;

use shardtree::error::ShardTreeError;
use zcash_primitives::{
    block::BlockHash,
    transaction::{TxId, v7::BundleId},
};
use zcash_protocol::PoolType;
use zcash_protocol::consensus::BlockHeight;

use crate::keys::WalletId;
use crate::wallet::OutputId;

/// Top level error enumerating any error that may occur during sync
#[derive(Debug, thiserror::Error)]
pub enum SyncError<E>
where
    E: std::fmt::Debug + std::fmt::Display,
{
    /// A transaction of the wallet has bundles that this version does not know, and the sync config does not
    /// permit them.
    #[error(
        "transaction {txid} at height {block_height} has bundles that this version does not know: {bundles:?}. a later version can be necessary."
    )]
    UnrecognizedBundles {
        /// Transaction ID.
        txid: TxId,
        /// Height of the block.
        block_height: BlockHeight,
        /// The unknown bundles.
        bundles: Vec<BundleId>,
    },
    /// Mempool error.
    #[error("mempool error. {0}")]
    MempoolError(#[from] MempoolError),
    /// Scan error.
    #[error("scan error. {0}")]
    ScanError(#[from] ScanError),
    /// Server error.
    #[error("server error. {0}")]
    ServerError(#[from] ServerError),
    /// Sync mode error.
    #[error("sync mode error. {0}")]
    SyncModeError(#[from] SyncModeError),
    /// Chain error.
    #[error("wallet height {0} is more than {1} blocks ahead of best chain height {2}")]
    ChainError(u32, u32, u32),
    /// Birthday below sapling error.
    #[error(
        "birthday {0} below sapling activation height {1}. pre-sapling wallets are not supported!"
    )]
    BirthdayBelowSapling(u32, u32),
    /// Shard tree error.
    #[error("shard tree error. {0}")]
    ShardTreeError(#[from] ShardTreeError<Infallible>),
    /// Critical non-recoverable truncation error due to missing shard tree checkpoints.
    #[error(
        "critical non-recoverable truncation error at height {0} due to missing {1} shard tree checkpoints. wallet data cleared. rescan required."
    )]
    TruncationError(BlockHeight, PoolType),
    /// Transparent address derivation error.
    #[error("transparent address derivation error. {0}")]
    TransparentAddressDerivationError(bip32::Error),
    /// A wallet has no viewing key and watches addresses, and the settings or the sources give no
    /// data for them.
    #[error("wallet {wallet_id} cannot be synced. it needs {need}")]
    WalletNeeds {
        /// The wallet. Pause or remove it to sync the others.
        wallet_id: WalletId,
        /// What is missing.
        need: SyncNeed,
    },
    /// Wallet error.
    #[error("wallet error. {0}")]
    WalletError(E),
}

/// What the sync of a wallet without a viewing key needs. A block scan finds nothing for it, so
/// the data of its watched addresses can only come from this. A wallet with a viewing key has no
/// such need, also if it watches post-quantum transparent receivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SyncNeed {
    /// Transparent address discovery is off in the sync settings.
    #[error("transparent address discovery, which is off in the sync settings")]
    AddressDiscovery,
    /// No source supports address requests and can receive a transparent address.
    #[error("a source that can receive a transparent address")]
    AddressRequests,
    /// No source has the post-quantum transparent data of the blocks.
    #[error("a source with post-quantum transparent block data")]
    PqBlocks,
}

impl SyncNeed {
    /// What `sources` and `config` do not give to a wallet that watches transparent addresses
    /// (`watches_transparent`) or post-quantum transparent receivers (`watches_pq`), and has no viewing key.
    #[must_use]
    pub fn unmet(
        sources: &chain_router::SourceSet,
        config: &crate::config::SyncConfig,
        watches_transparent: bool,
        watches_pq: bool,
    ) -> Option<Self> {
        let scopes = &config.transparent_address_discovery.scopes;
        let discovery = scopes.external || scopes.internal || scopes.refund;
        let mut infos = sources.sources().iter();
        let address_requests = |info: &chain_router::SourceInfo| {
            let allowed = &info.allowed_identifiers;
            info.capabilities.address_queries
                && allowed.allows(chain_router::WalletIdentifier::TransparentAddress)
        };
        if watches_transparent && !discovery {
            Some(Self::AddressDiscovery)
        } else if watches_transparent && !infos.clone().any(address_requests) {
            Some(Self::AddressRequests)
        } else if watches_pq && !infos.any(|info| info.capabilities.pq_blocks) {
            Some(Self::PqBlocks)
        } else {
            None
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> SyncError<E> {
    /// Returns `true` if retrying sync against the same server may succeed.
    ///
    /// A dropped fetcher task and mempool stream failures are recommend_same_server.
    /// Failed gRPC requests, invalid server data, configuration errors, wallet
    /// corruption, and data integrity failures are not.
    pub fn recommend_same_server(&self) -> bool {
        match self {
            // Network/server issues. The server error decides whether the same server is worth retrying.
            SyncError::ServerError(e) => e.recommend_same_server(),
            SyncError::MempoolError(_) => true,

            // Local or configuration errors — retrying won't help.
            SyncError::ScanError(_)
            | SyncError::SyncModeError(_)
            | SyncError::ChainError(..)
            | SyncError::UnrecognizedBundles { .. }
            | SyncError::BirthdayBelowSapling(..)
            | SyncError::ShardTreeError(_)
            | SyncError::TruncationError(..)
            | SyncError::TransparentAddressDerivationError(_)
            | SyncError::WalletNeeds { .. }
            | SyncError::WalletError(_) => false,
        }
    }
}

impl ServerError {
    /// Returns `true` if retrying with the same server may succeed.
    ///
    /// Only a dropped fetcher task is recommend_same_server.
    /// gRPC request failures and invalid data from the server suggest a bad
    /// server that should be avoided rather than retried.
    pub fn recommend_same_server(&self) -> bool {
        match self {
            // Internal channel issue — retry may help after restart.
            ServerError::FetcherDropped => true,

            ServerError::SourceBehind { .. } => true,

            // gRPC request failure — the server may be down or overloaded.
            // Switch to a different server rather than retrying the same one.
            ServerError::RequestFailed(_) => false,

            // Bad data from server — retrying the same server won't help.
            ServerError::InvalidTransaction(_)
            | ServerError::UnidentifiedTransaction { .. }
            | ServerError::InvalidSubtreeRoot
            | ServerError::ChainVerificationError
            | ServerError::FrontierMismatch { .. }
            | ServerError::GenesisBlockOnly
            | ServerError::IntegrityRequired
            | ServerError::UnverifiedTreeState => false,
        }
    }
}

/// Recommended action when sync fails.
///
/// Returned by [`SyncError::recovery_recommendation`] to give callers a concrete decision without needing to match on
/// error internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncRecoveryObservables {
    /// The error is transient (e.g. dropped fetcher task, mempool stream failure).
    /// Retrying sync with the same server may succeed.
    MaybeRecoverableServer,
    /// The server request failed or the server returned invalid or unverifiable data.
    /// A different server should be tried if available.
    ServerUnavailable,
    /// The error is not recoverable by retrying or switching servers.
    /// User intervention is required (e.g. rescan, fix config).
    Abort,
}

impl<E: std::fmt::Debug + std::fmt::Display> SyncError<E> {
    /// Returns the recommended recovery action for this error.
    ///
    /// This is the primary entry point for callers that need to decide
    /// whether to retry, switch servers, or give up.
    pub fn recovery_recommendation(&self) -> SyncRecoveryObservables {
        match self {
            SyncError::ServerError(e) => e.recovery_recommendation(),
            SyncError::MempoolError(_) => SyncRecoveryObservables::MaybeRecoverableServer,

            SyncError::ScanError(ScanError::ServerError(e)) => e.recovery_recommendation(),
            SyncError::ScanError(_) => SyncRecoveryObservables::Abort,

            SyncError::SyncModeError(_)
            | SyncError::ChainError(..)
            | SyncError::UnrecognizedBundles { .. }
            | SyncError::BirthdayBelowSapling(..)
            | SyncError::ShardTreeError(_)
            | SyncError::TruncationError(..)
            | SyncError::TransparentAddressDerivationError(_)
            | SyncError::WalletNeeds { .. }
            | SyncError::WalletError(_) => SyncRecoveryObservables::Abort,
        }
    }
}

impl ServerError {
    /// Returns the recommended recovery action for this server error.
    pub fn recovery_recommendation(&self) -> SyncRecoveryObservables {
        match self {
            // Internal channel issue — same server may work after restart.
            ServerError::FetcherDropped | ServerError::SourceBehind { .. } => {
                SyncRecoveryObservables::MaybeRecoverableServer
            }
            // gRPC request failure or bad data — try a different server.
            ServerError::RequestFailed(_)
            | ServerError::InvalidTransaction(_)
            | ServerError::UnidentifiedTransaction { .. }
            | ServerError::InvalidSubtreeRoot
            | ServerError::ChainVerificationError
            | ServerError::FrontierMismatch { .. } => SyncRecoveryObservables::ServerUnavailable,
            // Empty chain — no point retrying anywhere.
            ServerError::GenesisBlockOnly
            | ServerError::IntegrityRequired
            | ServerError::UnverifiedTreeState => SyncRecoveryObservables::Abort,
        }
    }
}

/// Sync status errors.
#[derive(Debug, thiserror::Error)]
pub enum SyncStatusError<E>
where
    E: std::fmt::Debug + std::fmt::Display,
{
    /// No sync data. Wallet has never been synced with the block chain.
    #[error("No sync data. Wallet has never been synced with the block chain.")]
    NoSyncData,
    /// Wallet error.
    #[error("wallet error. {0}")]
    WalletError(E),
}

/// Mempool errors.
#[derive(Debug, thiserror::Error)]
pub enum MempoolError {
    /// Server error.
    #[error("server error. {0}")]
    ServerError(#[from] ServerError),
    /// Timed out fetching mempool stream during shutdown.
    #[error(
        "timed out fetching mempool stream during shutdown.\nNON-CRITICAL: sync completed successfully but may not have scanned transactions in the mempool."
    )]
    ShutdownWithoutStream,
}

/// Scan errors.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// Server error.
    #[error("server error. {0}")]
    ServerError(#[from] ServerError),
    /// Continuity error.
    #[error("continuity error. {0}")]
    ContinuityError(#[from] ContinuityError),
    /// Incorrect tree size
    #[error(
        "incorrect tree size. {shielded_protocol} tree size recorded in block metadata {block_metadata_size} does not match calculated size {calculated_size}"
    )]
    IncorrectTreeSize {
        /// Shielded protocol
        shielded_protocol: PoolType,
        /// Block metadata size
        block_metadata_size: u32,
        /// Calculated size
        calculated_size: u32,
    },
    /// Txid of transaction returned by the server does not match requested txid.
    #[error(
        "txid of transaction returned by the server does not match requested txid.\ntxid requested: {txid_requested}\ntxid returned: {txid_returned}"
    )]
    IncorrectTxid {
        /// Txid requested
        txid_requested: TxId,
        /// Txid returned
        txid_returned: TxId,
    },
    /// The copy of a transaction in the wallet cannot be written or read.
    #[error("the copy of transaction {txid} in the wallet cannot be written or read.")]
    InvalidWalletTransaction {
        /// Txid of the transaction
        txid: TxId,
    },
    /// Decrypted note nullifier and position data not found.
    #[error("decrypted note nullifier and position data not found. output id: {0:?}")]
    DecryptedNoteDataNotFound(OutputId),
    /// Invalid memo bytes..
    #[error("invalid memo bytes. {0}")]
    InvalidMemoBytes(#[from] zcash_protocol::memo::Error),
    /// Failed to parse encoded address.
    #[error("failed to parse encoded address. {0}")]
    AddressParseError(#[from] zcash_address::unified::ParseError),
}

/// Block continuity errors.
#[derive(Debug, thiserror::Error)]
pub enum ContinuityError {
    /// Height discontinuity.
    #[error(
        "height discontinuity. block with height {height} is not continuous with previous block height {previous_block_height}"
    )]
    HeightDiscontinuity {
        /// Block height
        height: BlockHeight,
        /// Previous block height
        previous_block_height: BlockHeight,
    },
    /// Hash discontinuity.
    #[error(
        "hash discontinuity. block prev_hash {prev_hash} with height {height} does not match previous block hash {previous_block_hash}"
    )]
    HashDiscontinuity {
        /// Block height
        height: BlockHeight,
        /// Block's previous block hash data
        prev_hash: BlockHash,
        /// Actual previous block hash
        previous_block_hash: BlockHash,
    },
}

/// Server errors.
///
/// Errors associated with connecting to the server and receiving invalid data.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Server request failed.
    #[error("server request failed. {0}")]
    RequestFailed(#[from] chain_router::SourceError),
    /// Server returned invalid transaction.
    #[error("server returned invalid transaction. {0}")]
    InvalidTransaction(std::io::Error),
    /// A transaction of a transparent address has an unknown bundle, so its ID cannot be computed, and its
    /// block has no transaction with the same bytes.
    #[error(
        "a transaction of the wallet at height {block_height} has a bundle that this version does not know, and it was not found in its block."
    )]
    UnidentifiedTransaction {
        /// Height of the block.
        block_height: BlockHeight,
    },
    /// Server returned invalid subtree root.
    // TODO: add more info
    #[error("server returned invalid subtree root.")]
    InvalidSubtreeRoot,
    /// Server returned blocks that could not be verified against wallet block data. Exceeded max verification window.
    #[error(
        "server returned blocks that could not be verified against wallet block data. exceeded max verification window. wallet data has been cleared as shard tree data cannot be truncated further. wallet rescan required."
    )]
    ChainVerificationError,
    /// Fetcher task was dropped.
    #[error("fetcher task was dropped.")]
    FetcherDropped,
    /// Server reports only the genesis block exists.
    #[error("server reports only the genesis block exists.")]
    GenesisBlockOnly,
    /// The server has the chain of the wallet with fewer blocks.
    #[error(
        "server is at height {source_height}, behind the wallet height {wallet_height}, on the same chain."
    )]
    SourceBehind {
        /// Last known chain height of the wallet.
        wallet_height: u32,
        /// Height of the server's chain tip.
        source_height: u32,
    },
    /// The note commitments in a block range do not lead to the tree state at its end.
    #[error(
        "the {pool} note commitments in blocks {start} to {end} do not lead to the tree state at {end}."
    )]
    FrontierMismatch {
        /// Shielded pool
        pool: PoolType,
        /// First block of the range
        start: BlockHeight,
        /// Last block of the range
        end: BlockHeight,
    },
    /// The sync strategy accepts only results with assumed integrity.
    #[error("the sync strategy accepts only results with assumed integrity.")]
    IntegrityRequired,
    /// The sync strategy checks each block range, and the tree states for the check are from one
    /// unverified source.
    #[error(
        "the sync strategy checks each block range, and the tree states for the check are from one unverified source."
    )]
    UnverifiedTreeState,
}

/// Sync mode error.
#[derive(Debug, thiserror::Error)]
pub enum SyncModeError {
    /// Invalid sync mode.
    #[error("invalid sync mode. {0}")]
    InvalidSyncMode(u8),
    /// Sync is already running.
    #[error("sync is already running")]
    SyncAlreadyRunning,
    /// Sync is not running.
    #[error("sync is not running")]
    SyncNotRunning,
    /// Sync is not paused.
    #[error("sync is not paused")]
    SyncNotPaused,
}

#[cfg(test)]
mod sync_need_tests {
    use chain_router::{
        AllowedIdentifiers, BoxFuture, ChainSource, Integrity, Request, Response, SourceError,
        SourceInfo, SourceSet, TransportInfo,
    };

    use super::SyncNeed;
    use crate::config::{SyncConfig, TransparentAddressDiscovery};

    struct Silent(SourceInfo);

    impl ChainSource for Silent {
        fn info(&self) -> &SourceInfo {
            &self.0
        }

        fn execute(&self, _request: Request) -> BoxFuture<'_, Result<Response, SourceError>> {
            Box::pin(async { Err(SourceError::NoSource) })
        }
    }

    fn sources(change: impl FnOnce(&mut SourceInfo)) -> SourceSet {
        let mut info = SourceInfo::new("silent", Integrity::Assumed, TransportInfo::direct());
        info.allowed_identifiers = AllowedIdentifiers::all();
        change(&mut info);
        SourceSet::single(Silent(info))
    }

    #[test]
    fn need_is_unmet_only_for_what_a_wallet_watches() {
        let all = sources(|_| ());
        let no_addresses = sources(|info| info.allowed_identifiers.transparent_address = false);
        let no_address_requests = sources(|info| {
            info.capabilities.address_queries = false;
        });
        let no_pq = sources(|info| {
            info.capabilities.pq_blocks = false;
        });
        let on = SyncConfig::default();
        let off = SyncConfig {
            transparent_address_discovery: TransparentAddressDiscovery::disabled(),
            ..SyncConfig::default()
        };

        for (sources, config) in [(&all, &on), (&no_addresses, &off), (&no_pq, &off)] {
            assert_eq!(SyncNeed::unmet(sources, config, false, false), None);
        }
        assert_eq!(SyncNeed::unmet(&all, &on, true, true), None);
        let discovery = Some(SyncNeed::AddressDiscovery);
        assert_eq!(SyncNeed::unmet(&all, &off, true, false), discovery);
        assert_eq!(SyncNeed::unmet(&all, &off, false, true), None);
        let requests = Some(SyncNeed::AddressRequests);
        assert_eq!(SyncNeed::unmet(&no_addresses, &on, true, false), requests);
        assert_eq!(
            SyncNeed::unmet(&no_address_requests, &on, true, false),
            requests
        );
        assert_eq!(SyncNeed::unmet(&no_addresses, &on, false, true), None);
        let pq_blocks = Some(SyncNeed::PqBlocks);
        assert_eq!(SyncNeed::unmet(&no_pq, &on, false, true), pq_blocks);
        assert_eq!(SyncNeed::unmet(&no_pq, &on, true, false), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestSyncError = SyncError<String>;

    mod recommend_same_server {
        use super::*;

        mod server_error {
            use super::*;

            #[test]
            fn fetcher_dropped() {
                assert!(ServerError::FetcherDropped.recommend_same_server());
            }
        }

        mod sync_error {
            use super::*;

            #[test]
            fn mempool_error() {
                let e: TestSyncError = MempoolError::ShutdownWithoutStream.into();
                assert!(e.recommend_same_server());
            }
        }
    }

    mod recommend_change_server {
        use super::*;

        mod server_error {
            use super::*;

            #[test]
            fn request_failed() {
                let e = ServerError::RequestFailed(chain_router::SourceError::Timeout(
                    "timeout".into(),
                ));
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn invalid_transaction() {
                let e = ServerError::InvalidTransaction(std::io::Error::other("bad tx"));
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn invalid_subtree_root() {
                assert!(!ServerError::InvalidSubtreeRoot.recommend_same_server());
            }

            #[test]
            fn chain_verification_error() {
                assert!(!ServerError::ChainVerificationError.recommend_same_server());
            }

            #[test]
            fn genesis_block_only() {
                assert!(!ServerError::GenesisBlockOnly.recommend_same_server());
            }

            #[test]
            fn source_behind() {
                let behind = ServerError::SourceBehind {
                    wallet_height: 10,
                    source_height: 9,
                };
                assert!(behind.recommend_same_server());
                assert_eq!(
                    behind.recovery_recommendation(),
                    SyncRecoveryObservables::MaybeRecoverableServer
                );
            }
        }

        mod sync_error {
            use super::*;

            #[test]
            fn server_request_failed() {
                let e: TestSyncError = ServerError::RequestFailed(
                    chain_router::SourceError::Timeout("timeout".into()),
                )
                .into();
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn sync_mode_error() {
                let e: TestSyncError = SyncModeError::SyncAlreadyRunning.into();
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn chain_error() {
                let e: TestSyncError = SyncError::ChainError(100, 50, 50);
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn birthday_below_sapling() {
                let e: TestSyncError = SyncError::BirthdayBelowSapling(100, 419200);
                assert!(!e.recommend_same_server());
            }

            #[test]
            fn wallet_error() {
                let e: TestSyncError = SyncError::WalletError("db locked".to_string());
                assert!(!e.recommend_same_server());
            }
        }
    }

    mod recovery_recommendation {
        use super::*;

        mod retry_same_server {
            use super::*;

            #[test]
            fn fetcher_dropped() {
                assert_eq!(
                    ServerError::FetcherDropped.recovery_recommendation(),
                    SyncRecoveryObservables::MaybeRecoverableServer
                );
            }

            #[test]
            fn mempool_error() {
                let e: TestSyncError = MempoolError::ShutdownWithoutStream.into();
                assert_eq!(
                    e.recovery_recommendation(),
                    SyncRecoveryObservables::MaybeRecoverableServer
                );
            }
        }

        mod try_different_server {
            use super::*;

            #[test]
            fn request_failed() {
                let e = ServerError::RequestFailed(chain_router::SourceError::Timeout(
                    "timeout".into(),
                ));
                assert_eq!(
                    e.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }

            #[test]
            fn sync_error_from_request_failed() {
                let e: TestSyncError = ServerError::RequestFailed(
                    chain_router::SourceError::Unavailable("down".into()),
                )
                .into();
                assert_eq!(
                    e.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }

            #[test]
            fn invalid_transaction() {
                let e = ServerError::InvalidTransaction(std::io::Error::other("bad"));
                assert_eq!(
                    e.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }

            #[test]
            fn invalid_subtree_root() {
                assert_eq!(
                    ServerError::InvalidSubtreeRoot.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }

            #[test]
            fn chain_verification_error() {
                assert_eq!(
                    ServerError::ChainVerificationError.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }

            #[test]
            fn scan_error_wrapping_server_error() {
                let e: TestSyncError =
                    ScanError::ServerError(ServerError::InvalidSubtreeRoot).into();
                assert_eq!(
                    e.recovery_recommendation(),
                    SyncRecoveryObservables::ServerUnavailable
                );
            }
        }

        mod abort {
            use super::*;

            #[test]
            fn genesis_block_only() {
                assert_eq!(
                    ServerError::GenesisBlockOnly.recovery_recommendation(),
                    SyncRecoveryObservables::Abort
                );
            }

            #[test]
            fn sync_mode_error() {
                let e: TestSyncError = SyncModeError::SyncAlreadyRunning.into();
                assert_eq!(e.recovery_recommendation(), SyncRecoveryObservables::Abort);
            }

            #[test]
            fn chain_error() {
                let e: TestSyncError = SyncError::ChainError(100, 50, 50);
                assert_eq!(e.recovery_recommendation(), SyncRecoveryObservables::Abort);
            }

            #[test]
            fn wallet_error() {
                let e: TestSyncError = SyncError::WalletError("db locked".to_string());
                assert_eq!(e.recovery_recommendation(), SyncRecoveryObservables::Abort);
            }
        }
    }
}
