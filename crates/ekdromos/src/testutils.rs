//! Test utilities for ekdromos

#![warn(missing_docs)]

use std::num::NonZeroU32;
use std::{io::Read, string::String, time::Duration};

use pepper_sync::config::{PerformanceLevel, SyncConfig, TransparentAddressDiscovery};
use pepper_sync::keys::decode_address;
use zcash_address::unified::Fvk;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::encoding::AddressCodec;
use zcash_protocol::consensus::NetworkConstants;
use zcash_protocol::{PoolType, ShieldedPool, consensus};

use crate::lightclient::LightClient;
use crate::lightclient::error::LightClientError;
use crate::wallet::WalletSettings;
use crate::wallet::keys::unified::UnifiedKeyStore;
use crate::wallet::output::SpendStatus;
use crate::wallet::summary::data::{
    BasicCoinSummary, BasicNoteSummary, OutgoingNoteSummary, TransactionSummary,
};

pub mod assertions;
pub mod chain_generics;
pub mod fee_tables;
pub mod lightclient;
pub mod macros;
pub mod mock_indexer;
pub mod scenarios;
pub mod send;
pub mod synthetic_wallet;
pub mod vectors;

pub use portpicker;
pub use tempfile;

/// Default wallet settings for testing
pub fn default_test_wallet_settings() -> WalletSettings {
    WalletSettings {
        sync_config: SyncConfig {
            transparent_address_discovery: TransparentAddressDiscovery::minimal(),
            performance_level: PerformanceLevel::High,
            ..SyncConfig::default()
        },
        min_confirmations: NonZeroU32::try_from(1).expect("hard-coded non-zero integer"),
    }
}

/// Extracts Orchard, Sapling, and transparent full viewing keys from a unified keystore.
#[must_use]
pub fn build_fvks_from_unified_keystore(unified_keystore: &UnifiedKeyStore) -> [Fvk; 3] {
    let orchard_vk: orchard::keys::FullViewingKey = unified_keystore.try_into().unwrap();
    let sapling_vk: sapling_crypto::zip32::DiversifiableFullViewingKey =
        unified_keystore.try_into().unwrap();
    let transparent_vk: zcash_transparent::keys::AccountPubKey =
        unified_keystore.try_into().unwrap();

    let mut transparent_vk_bytes = [0u8; 65];
    transparent_vk_bytes.copy_from_slice(&transparent_vk.serialize());

    [
        Fvk::Orchard(orchard_vk.to_bytes()),
        Fvk::Sapling(sapling_vk.to_bytes()),
        Fvk::P2pkh(transparent_vk_bytes),
    ]
}

/// Asserts that `lightclient` has a transaction summary matching `expected`.
pub async fn assert_transaction_summary_exists(
    lightclient: &LightClient,
    expected: &TransactionSummary,
) {
    assert!(
        check_transaction_summary_exists(lightclient, expected).await,
        "wallet summaries: {}\n\n\nexpected: {}\n\n\n",
        lightclient.transaction_summaries(false).await.unwrap(),
        expected,
    );
}

/// Returns whether `lightclient` has a transaction summary matching `transaction_summary`.
pub async fn check_transaction_summary_exists(
    lightclient: &LightClient,
    transaction_summary: &TransactionSummary,
) -> bool {
    lightclient
        .transaction_summaries(false)
        .await
        .unwrap()
        .iter()
        .any(|wallet_summary| {
            check_transaction_summary_equality(wallet_summary, transaction_summary)
        })
}

/// The form of the unified address `encoded` that the history shows.
#[must_use]
pub fn history_form(chain_type: crate::config::ChainType, encoded: &str) -> String {
    let address = ekdromos_common::keys::decode_unified_address(&chain_type, encoded).unwrap();
    ekdromos_common::keys::default_encoding(&chain_type, &address)
}

/// Asserts that two transaction summaries match across deterministic fields.
pub fn assert_transaction_summary_equality(
    observed: &TransactionSummary,
    expected: &TransactionSummary,
) {
    assert!(
        check_transaction_summary_equality(observed, expected),
        "observed: {observed}\n\n\nexpected: {expected}\n\n\n",
    );
}

/// Compares two summaries while ignoring non-deterministic fields (`txid`, `datetime`) and fields omitted by legacy test fixtures.
#[must_use]
pub fn check_transaction_summary_equality(
    first: &TransactionSummary,
    second: &TransactionSummary,
) -> bool {
    first.status == second.status
        && first.blockheight == second.blockheight
        && first.kind == second.kind
        && first.value == second.value
        && first.fee == second.fee
        && first.zec_price == second.zec_price
        && check_note_summary_equality(&first.orchard_notes, &second.orchard_notes)
        && check_note_summary_equality(&first.sapling_notes, &second.sapling_notes)
        && check_transparent_coin_summary_equality(
            &first.transparent_coins,
            &second.transparent_coins,
        )
        && first.pq_coins == second.pq_coins
        && first.outgoing_pq_coins == second.outgoing_pq_coins
        && check_outgoing_note_summary_equality(
            &first.outgoing_orchard_notes,
            &second.outgoing_orchard_notes,
        )
        && check_outgoing_note_summary_equality(
            &first.outgoing_sapling_notes,
            &second.outgoing_sapling_notes,
        )
}

fn check_note_summary_equality(first: &[BasicNoteSummary], second: &[BasicNoteSummary]) -> bool {
    if first.len() != second.len() {
        return false;
    }
    for i in 0..first.len() {
        if !(first[i].value == second[i].value
            && check_spend_status_equality(first[i].spend_status, second[i].spend_status)
            && first[i].memo == second[i].memo)
        {
            return false;
        }
    }
    true
}

fn check_outgoing_note_summary_equality(
    first: &[OutgoingNoteSummary],
    second: &[OutgoingNoteSummary],
) -> bool {
    if first.len() != second.len() {
        return false;
    }
    for i in 0..first.len() {
        if !(first[i].value == second[i].value
            && first[i].memo == second[i].memo
            && first[i].recipient == second[i].recipient
            && first[i].recipient_unified_address == second[i].recipient_unified_address)
            && first[i].account_id == second[i].account_id
            && first[i].scope == second[i].scope
        {
            return false;
        }
    }
    true
}

fn check_transparent_coin_summary_equality(
    first: &[BasicCoinSummary],
    second: &[BasicCoinSummary],
) -> bool {
    if first.len() != second.len() {
        return false;
    }
    for i in 0..first.len() {
        if !(first[i].value == second[i].value
            && check_spend_status_equality(first[i].spend_summary, second[i].spend_summary))
        {
            return false;
        }
    }
    true
}

fn check_spend_status_equality(first: SpendStatus, second: SpendStatus) -> bool {
    matches!(
        (first, second),
        (SpendStatus::Unspent, SpendStatus::Unspent)
            | (SpendStatus::Spent(_), SpendStatus::Spent(_))
            | (
                SpendStatus::TransmittedSpent(_),
                SpendStatus::TransmittedSpent(_)
            )
            | (SpendStatus::MempoolSpent(_), SpendStatus::MempoolSpent(_))
    )
}

/// Will hang if chain does not reach `target_block_height`
pub async fn sync_to_target_height(
    client: &mut LightClient,
    target_block_height: u32,
) -> Result<(), LightClientError> {
    // sync first so ranges exist for the `fully_scanned_height` call
    client.sync_and_await().await?;
    while u32::from(
        client
            .db()
            .read()
            .await
            .chain
            .sync_state
            .fully_scanned_height()
            .unwrap(),
    ) < target_block_height
    {
        tokio::time::sleep(Duration::from_millis(500)).await;
        client.sync_and_await().await?;
    }
    Ok(())
}

/// `Read` wrapper that logs and records the byte count of each read call.
pub struct RecordingReader<Reader> {
    from: Reader,
    read_lengths: Vec<usize>,
}
impl<T> Read for RecordingReader<T>
where
    T: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let for_info = self.from.read(buf)?;
        log::info!("{for_info:?}");
        self.read_lengths.push(for_info);
        Ok(for_info)
    }
}

/// Number of notes created and consumed in a transaction.
#[derive(Debug)]
pub struct TxNotesCount {
    /// Transparent notes in transaction.
    pub transparent_tx_notes: usize,
    /// Sapling notes in transaction.
    pub sapling_tx_notes: usize,
    /// Orchard notes in transaction.
    pub orchard_tx_notes: usize,
}

/// Number of logical actions in a transaction
#[derive(Debug)]
pub struct TxActionsCount {
    /// Transparent actions in transaction
    pub transparent_tx_actions: usize,
    /// Sapling actions in transaction
    pub sapling_tx_actions: usize,
    /// Orchard actions in transaction
    pub orchard_tx_actions: usize,
}

/// Builds an `http://localhost:<port>` URI.
pub fn port_to_localhost_uri(port: impl std::fmt::Display) -> http::Uri {
    format!("http://localhost:{port}").parse().unwrap()
}

/// a quick and dirty way to proptest across protocols.
#[must_use]
pub fn int_to_shieldedprotocol(int: i32) -> ShieldedPool {
    match int {
        1 => ShieldedPool::Sapling,
        2 => ShieldedPool::Orchard,
        _ => panic!("invalid protocol"),
    }
}

/// a quick and dirty way to proptest across pools.
#[must_use]
pub fn int_to_pooltype(int: i32) -> PoolType {
    match int {
        0 => PoolType::Transparent,
        n => PoolType::Shielded(int_to_shieldedprotocol(n)),
    }
}

/// Logs `text` with the current timestamp.
pub fn timestamped_test_log(text: &str) {
    tracing::info!("{}: {}", crate::utils::now(), text);
}

#[allow(unused_macros)]
macro_rules! build_method {
    ($name:ident, $localtype:ty) => {
        #[doc = concat!("Set the `", stringify!($name), "` field of the builder.")]
        pub fn $name(&mut self, $name: $localtype) -> &mut Self {
            self.$name = Some($name);
            self
        }
    };
}

#[allow(unused_macros)]
macro_rules! build_method_push {
    ($name:ident, $localtype:ty) => {
        #[doc = "Push onto the builder's list."]
        pub fn $name(&mut self, $name: $localtype) -> &mut Self {
            self.$name.push($name);
            self
        }
    };
}
#[allow(unused_macros)]
macro_rules! build_push_list {
    ($name:ident, $builder:ident, $struct:ident) => {
        for i in &$builder.$name {
            $struct.$name.push(i.build());
        }
    };
}

#[allow(unused_imports)]
pub(crate) use build_method;
#[allow(unused_imports)]
pub(crate) use build_method_push;
#[allow(unused_imports)]
pub(crate) use build_push_list;

/// Take a P2PKH taddr and interpret it as a tex addr
pub fn interpret_taddr_as_tex_addr(
    taddr_bytes: [u8; 20],
    p: &impl zcash_protocol::consensus::Parameters,
) -> String {
    bech32::encode::<bech32::Bech32m>(
        bech32::Hrp::parse_unchecked(p.network_type().hrp_tex_address()),
        &taddr_bytes,
    )
    .unwrap()
}

/// Decodes unified address and re-encode as sapling address.
pub fn encoded_sapling_address_from_ua(
    consensus_parameters: &impl consensus::Parameters,
    encoded_unified_address: &str,
) -> String {
    let zcash_keys::address::Address::Unified(unified_address) =
        decode_address(consensus_parameters, encoded_unified_address).unwrap()
    else {
        panic!("not unified address")
    };

    unified_address
        .sapling()
        .expect("no sapling receiver")
        .encode(consensus_parameters)
}

/// Decodes unified address and re-encode with only the orchard receiver.
pub fn encoded_orchard_only_from_ua(
    consensus_parameters: &impl consensus::Parameters,
    encoded_unified_address: &str,
) -> String {
    let zcash_keys::address::Address::Unified(unified_address) =
        decode_address(consensus_parameters, encoded_unified_address).unwrap()
    else {
        panic!("not unified address")
    };

    UnifiedAddress::from_receivers(
        Some(
            unified_address
                .orchard()
                .copied()
                .expect("no orchard receiver"),
        ),
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .encode(consensus_parameters)
}
