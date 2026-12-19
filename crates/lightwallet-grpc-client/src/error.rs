//! Error types for the [`Indexer`](super::Indexer) and
//! `TransparentIndexer` traits.

/// Errors returned when constructing a gRPC indexer client. URI validation errors are deterministic, while transport errors may be transient.
#[derive(Debug, thiserror::Error)]
pub enum GetClientError {
    /// The URI scheme is not `http` or `https`.
    #[error("bad uri: invalid scheme")]
    InvalidScheme,

    /// The URI has no authority.
    #[error("bad uri: invalid authority")]
    InvalidAuthority,

    /// The gRPC transport could not be set up.
    #[error(transparent)]
    Transport(#[from] tonic::transport::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_from_conversion() {
        let _: fn(tonic::transport::Error) -> GetClientError = GetClientError::from;
    }
}
