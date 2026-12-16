//! The chain source trait and the description of a source.

use futures::future::BoxFuture;

use crate::{Request, Response, TransportInfo, WalletIdentifier};

/// Position of a source in its [`crate::SourceSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(pub usize);

/// Whether the wallet accepts the data of a source without a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Integrity {
    /// Results are accepted without a check.
    Assumed,
    /// Results need a check or a quorum.
    Unverified,
}

/// When a source can receive the ID of a wallet transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxidRule {
    /// The source gets no txid.
    Never,
    /// The source gets a txid only in a request with at least this number of different txids.
    Among(usize),
    /// The source gets a txid alone.
    Alone,
}

/// The wallet identifiers that a source can receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedIdentifiers {
    /// When the source can receive a txid.
    pub txid: TxidRule,
    /// The source can receive a transparent address.
    pub transparent_address: bool,
    /// The source can receive a transaction that the wallet sends.
    pub sent_transaction: bool,
}

impl AllowedIdentifiers {
    /// No wallet identifier.
    pub const fn none() -> Self {
        Self {
            txid: TxidRule::Never,
            transparent_address: false,
            sent_transaction: false,
        }
    }

    /// Each wallet identifier.
    pub const fn all() -> Self {
        Self {
            txid: TxidRule::Alone,
            transparent_address: true,
            sent_transaction: true,
        }
    }

    /// Whether the source can receive `identifier` in a request that has only that identifier.
    pub fn allows(&self, identifier: WalletIdentifier) -> bool {
        match identifier {
            WalletIdentifier::Txid => self.txid == TxidRule::Alone,
            WalletIdentifier::TransparentAddress => self.transparent_address,
            WalletIdentifier::SentTransaction => self.sent_transaction,
        }
    }

    /// Whether the source can receive `request`.
    pub fn allows_request(&self, request: &Request) -> bool {
        match (request.wallet_identifier(), self.txid) {
            (None, _) => true,
            (Some(WalletIdentifier::Txid), TxidRule::Among(minimum)) => {
                matches!(request, Request::Transactions(_)) && request.txid_count() >= minimum
            }
            (Some(identifier), _) => self.allows(identifier),
        }
    }
}

/// The requests that a source supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capabilities {
    /// Support for [`Request::SubtreeRoots`].
    pub subtree_roots: bool,
    /// Support for [`Request::Nullifiers`].
    pub nullifier_ranges: bool,
    /// Support for [`Request::PqBlocks`].
    pub pq_blocks: bool,
    /// Support for [`Request::AddressTransactions`].
    pub address_queries: bool,
    /// Support for [`Request::Mempool`].
    pub mempool: bool,
    /// Support for [`Request::Broadcast`].
    pub broadcast: bool,
}

impl Capabilities {
    /// Support for every request.
    pub const fn all() -> Self {
        Self {
            subtree_roots: true,
            nullifier_ranges: true,
            pq_blocks: true,
            address_queries: true,
            mempool: true,
            broadcast: true,
        }
    }

    /// Whether the source supports `request`.
    pub fn supports(&self, request: &Request) -> bool {
        match request {
            Request::SubtreeRoots { .. } => self.subtree_roots,
            Request::Nullifiers(_) => self.nullifier_ranges,
            Request::PqBlocks(_) => self.pq_blocks,
            Request::AddressTransactions { .. } => self.address_queries,
            Request::Mempool => self.mempool,
            Request::Broadcast(_) => self.broadcast,
            _ => true,
        }
    }
}

/// Static description of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceInfo {
    /// Name for logs and display.
    pub name: String,
    /// Integrity of its data.
    pub integrity: Integrity,
    /// Transport properties.
    pub transport: TransportInfo,
    /// Supported requests.
    pub capabilities: Capabilities,
    /// Wallet identifiers that the source can receive.
    pub allowed_identifiers: AllowedIdentifiers,
}

impl SourceInfo {
    /// A source with all capabilities and no allowed wallet identifier.
    pub fn new(name: impl Into<String>, integrity: Integrity, transport: TransportInfo) -> Self {
        Self {
            name: name.into(),
            integrity,
            transport,
            capabilities: Capabilities::all(),
            allowed_identifiers: AllowedIdentifiers::none(),
        }
    }
}

/// Why a request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SourceError {
    /// No response in time.
    #[error("request timed out. {0}")]
    Timeout(String),
    /// The source could not be reached.
    #[error("source unavailable. {0}")]
    Unavailable(String),
    /// The source does not support the request.
    #[error("request not supported. {0}")]
    Unsupported(String),
    /// The request is invalid for the source.
    #[error("request rejected. {0}")]
    Rejected(String),
    /// A stream stopped before its end.
    #[error("stream interrupted. {0}")]
    Interrupted(String),
    /// Too few sources returned the same response.
    #[error("sources disagree")]
    Disagreement,
    /// No configured source supports the request.
    #[error("no source can serve this request")]
    NoSource,
    /// No source that supports the request can receive its wallet identifier.
    #[error("no source can receive this wallet identifier. {0:?}")]
    IdentifierNotAllowed(WalletIdentifier),
    /// The response kind does not match the request.
    #[error("source returned a response of the wrong kind")]
    UnexpectedResponse,
    /// The response has a wrong length or structure.
    #[error("invalid data from the source. {0}")]
    InvalidData(String),
    /// Data from the source failed a check.
    #[error("data from the source failed verification")]
    FailedVerification,
    /// Any other failure.
    #[error("{0}")]
    Other(String),
}

/// One provider of chain data, such as an indexer or a full node.
pub trait ChainSource: Send + Sync {
    /// Description of this source.
    fn info(&self) -> &SourceInfo;

    /// Executes one request.
    fn execute(&self, request: Request) -> BoxFuture<'_, Result<Response, SourceError>>;
}
