//! Types shared across the ekdromos workspace: the chain, key material, memo encoding,
//! confirmation status, the wallet state, the sync state and config, the price list and the
//! serialization trait they all use. The crate does no I/O and holds no network code.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "address-signatures")]
pub mod address_signature;
pub mod chain;
pub mod config;
pub mod engine;
pub mod keys;
pub mod memo;
pub mod pq;
pub mod price;
pub mod serialization;
pub mod status;
pub mod sync;
pub mod transaction;
pub mod wallet;
