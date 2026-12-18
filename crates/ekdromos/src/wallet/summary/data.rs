//! Data structures for wallet summaries.

use std::collections::BTreeMap;

use chrono::DateTime;
use ekdromos_common::pq::{PqKeyId, PqReceiver};
use ekdromos_common::transaction::UnrecognizedParts;

use zcash_protocol::{PoolType, ShieldedPool, TxId, consensus::BlockHeight};

use ekdromos_common::status::ConfirmationStatus;
use pepper_sync::keys::{
    WalletAccountId,
    transparent::{TransparentAddressId, TransparentScope},
};

use crate::wallet::keys::unified::{UnifiedAddressId, WalletUnifiedAddressId};
use crate::wallet::output::SpendStatus;

/// Scope enum with `std::fmt::Display` impl for use with summaries.
#[derive(Clone, Debug, PartialEq)]
pub enum Scope {
    External,
    Internal,
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Scope::External => "external",
                Scope::Internal => "internal",
            }
        )
    }
}

impl From<zip32::Scope> for Scope {
    fn from(value: zip32::Scope) -> Self {
        match value {
            zip32::Scope::External => Scope::External,
            zip32::Scope::Internal => Scope::Internal,
        }
    }
}

/// A pool of wallet funds.
///
/// [`PoolType`] has one transparent pool. Here the post-quantum transparent funds have their own,
/// because they have different keys, addresses and balances.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum WalletPool {
    Transparent,
    PqTransparent,
    Sapling,
    Orchard,
    Ironwood,
}

impl std::fmt::Display for WalletPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            WalletPool::Transparent => "Transparent",
            WalletPool::PqTransparent => "PQ Transparent",
            WalletPool::Sapling => "Sapling",
            WalletPool::Orchard => "Orchard",
            WalletPool::Ironwood => "Ironwood",
        })
    }
}

/// [`PoolType::Transparent`] gives [`WalletPool::Transparent`].
impl From<PoolType> for WalletPool {
    fn from(pool: PoolType) -> Self {
        match pool {
            PoolType::Transparent => WalletPool::Transparent,
            PoolType::Shielded(ShieldedPool::Sapling) => WalletPool::Sapling,
            PoolType::Shielded(ShieldedPool::Orchard) => WalletPool::Orchard,
            PoolType::Shielded(ShieldedPool::Ironwood) => WalletPool::Ironwood,
        }
    }
}

/// The number of inputs and outputs of a transaction in one pool.
///
/// It has all of them, also those that the wallet has no keys for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PoolSize {
    pub pool: WalletPool,
    /// Transparent inputs, Sapling spends, or Orchard or Ironwood actions.
    pub inputs: usize,
    /// Transparent outputs, Sapling outputs, or Orchard or Ironwood actions.
    pub outputs: usize,
}

impl std::fmt::Display for PoolSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\t{{
            pool: {}
            inputs: {}
            outputs: {}
        }}",
            self.pool, self.inputs, self.outputs
        )
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum TransactionKind {
    Sent(SendType),
    Received,
}

impl std::fmt::Display for TransactionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            TransactionKind::Received => write!(f, "received"),
            TransactionKind::Sent(SendType::Send) => write!(f, "sent"),
            TransactionKind::Sent(SendType::Shield) => write!(f, "shield"),
            TransactionKind::Sent(SendType::SendToSelf) => write!(f, "send-to-self"),
            TransactionKind::Sent(SendType::PoolMove { .. }) => write!(f, "pool-move"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SendType {
    /// Transaction is sending funds to recipient other than the creator.
    Send,
    /// Transaction is only sending funds from transparent pool to the creator's shielded pool.
    Shield,
    /// Transaction is only sending funds to the creator's address(es), within the pools it spent
    /// from, and is not a shield.
    SendToSelf,
    /// Transaction is only sending funds to the creator's address(es), and moves value into a
    /// pool it did not spend from. After NU6.3 this is how Orchard funds reach Ironwood, since a
    /// payment to an Orchard receiver is built as an Ironwood output.
    PoolMove {
        /// The pool that gained the most value.
        to: WalletPool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WalletEventKind {
    Sent(SentWalletEvent),
    Received,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SentWalletEvent {
    /// Transferring funds to an address that is not derived by the wallet.
    Send,
    /// Transferring funds to an address that is derived by the wallet.
    SendToSelf(SelfSendWalletEvent),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SelfSendWalletEvent {
    /// Sending funds to one of the wallet's own addresses, without a memo.
    Basic,
    /// Shielding transparent funds to a shielded pool.
    Shield,
    /// Sending memo to a wallet's own address.
    MemoToSelf,
    /// Transferring funds from a shielded pool to one of the wallet's own refund (ephemeral) addresses as the
    /// first step in a TEX transaction.
    Refund,
    /// Moving funds into one of the wallet's own pools that the transaction did not spend from.
    PoolMove,
}

impl std::fmt::Display for WalletEventKind {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            WalletEventKind::Received => write!(f, "received"),
            WalletEventKind::Sent(sent) => match sent {
                SentWalletEvent::Send => write!(f, "sent"),
                SentWalletEvent::SendToSelf(selfsend) => match selfsend {
                    SelfSendWalletEvent::Basic => write!(f, "send-to-self"),
                    SelfSendWalletEvent::Shield => write!(f, "shield"),
                    SelfSendWalletEvent::MemoToSelf => write!(f, "memo-to-self"),
                    SelfSendWalletEvent::Refund => write!(f, "rejection"),
                    SelfSendWalletEvent::PoolMove => write!(f, "pool-move"),
                },
            },
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct TransactionSummary {
    pub txid: TxId,
    pub datetime: u32,
    pub status: ConfirmationStatus,
    pub blockheight: BlockHeight,
    pub kind: TransactionKind,
    pub value: u64,
    pub fee: Option<u64>,
    /// The ZIP 233 amount, which the transaction removes from circulation.
    pub zip233_amount: u64,
    /// The parts of the transaction that the build did not know when it scanned the transaction. If present, the
    /// wallet can have funds in the transaction that this summary and the balance do not include, and the user must
    /// be told so.
    pub unrecognized: Option<UnrecognizedParts>,
    /// The inputs and outputs of the transaction in each pool that has one, in the sequence of the variants of
    /// [`WalletPool`].
    ///
    /// An Orchard or Ironwood action is one input and one output, and the count includes the dummy ones. A bundle in
    /// [`Self::unrecognized`] is not included. If it is a new variant of the bundle of a pool, that pool has no
    /// entry.
    pub pool_sizes: Vec<PoolSize>,
    pub zec_price: Option<f32>,
    pub ironwood_notes: Vec<BasicNoteSummary>,
    pub orchard_notes: Vec<BasicNoteSummary>,
    pub sapling_notes: Vec<BasicNoteSummary>,
    pub transparent_coins: Vec<BasicCoinSummary>,
    /// The post-quantum transparent outputs that pay the wallet.
    pub pq_coins: Vec<BasicPqCoinSummary>,
    pub outgoing_ironwood_notes: Vec<OutgoingNoteSummary>,
    pub outgoing_orchard_notes: Vec<OutgoingNoteSummary>,
    pub outgoing_sapling_notes: Vec<OutgoingNoteSummary>,
    pub outgoing_transparent_coins: Vec<OutgoingCoinSummary>,
    /// The post-quantum transparent outputs that do not pay the wallet.
    pub outgoing_pq_coins: Vec<OutgoingPqCoinSummary>,
}

impl TransactionSummary {
    #[must_use]
    pub fn balance_delta(&self) -> Option<i64> {
        match self.kind {
            TransactionKind::Sent(SendType::Send) => self
                .fee
                .map(|fee| -((self.value + fee + self.zip233_amount) as i64)),
            TransactionKind::Sent(
                SendType::Shield | SendType::SendToSelf | SendType::PoolMove { .. },
            ) => self.fee.map(|fee| -((fee + self.zip233_amount) as i64)),
            TransactionKind::Received => Some(self.value as i64),
        }
    }
    #[must_use]
    pub fn prepare_for_display(
        &self,
    ) -> (
        String,
        String,
        String,
        BasicNoteSummaries,
        BasicNoteSummaries,
        BasicNoteSummaries,
        BasicCoinSummaries,
        OutgoingNoteSummaries,
        OutgoingNoteSummaries,
        OutgoingNoteSummaries,
        OutgoingCoinSummaries,
    ) {
        let datetime = if let Some(dt) = DateTime::from_timestamp(i64::from(self.datetime), 0) {
            format!("{dt}")
        } else {
            "not available".to_string()
        };
        let fee = if let Some(f) = self.fee {
            f.to_string()
        } else {
            "not available".to_string()
        };
        let zec_price = if let Some(price) = self.zec_price {
            price.to_string()
        } else {
            "not available".to_string()
        };
        let ironwood_notes = BasicNoteSummaries(self.ironwood_notes.clone());
        let orchard_notes = BasicNoteSummaries(self.orchard_notes.clone());
        let sapling_notes = BasicNoteSummaries(self.sapling_notes.clone());
        let transparent_coins = BasicCoinSummaries(self.transparent_coins.clone());
        let outgoing_ironwood_notes = OutgoingNoteSummaries(self.outgoing_ironwood_notes.clone());
        let outgoing_orchard_notes = OutgoingNoteSummaries(self.outgoing_orchard_notes.clone());
        let outgoing_sapling_notes = OutgoingNoteSummaries(self.outgoing_sapling_notes.clone());
        let outgoing_transparent_coins =
            OutgoingCoinSummaries(self.outgoing_transparent_coins.clone());

        (
            datetime,
            fee,
            zec_price,
            ironwood_notes,
            orchard_notes,
            sapling_notes,
            transparent_coins,
            outgoing_ironwood_notes,
            outgoing_orchard_notes,
            outgoing_sapling_notes,
            outgoing_transparent_coins,
        )
    }
}

impl std::fmt::Display for TransactionSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (
            datetime,
            fee,
            zec_price,
            ironwood_notes,
            orchard_notes,
            sapling_notes,
            transparent_coins,
            outgoing_ironwood_notes,
            outgoing_orchard_notes,
            outgoing_sapling_notes,
            outgoing_transparent_coins,
        ) = self.prepare_for_display();
        write!(
            f,
            "{{
    txid: {}
    datetime: {}
    status: {}
    blockheight: {}
    kind: {}
    value: {}
    fee: {}
    zec price: {}
    ironwood notes: {}
    orchard notes: {}
    sapling notes: {}
    transparent coins: {}
    post-quantum transparent coins: {}
    outgoing ironwood notes: {}
    outgoing orchard notes: {}
    outgoing sapling notes: {}
    outgoing transparent coins: {}
    outgoing post-quantum transparent coins: {}
    unrecognized bundles: {}
    pool sizes: {}
}}",
            self.txid,
            datetime,
            self.status,
            u64::from(self.blockheight),
            self.kind,
            self.value,
            fee,
            zec_price,
            ironwood_notes,
            orchard_notes,
            sapling_notes,
            transparent_coins,
            display_lines(&self.pq_coins),
            outgoing_ironwood_notes,
            outgoing_orchard_notes,
            outgoing_sapling_notes,
            outgoing_transparent_coins,
            display_lines(&self.outgoing_pq_coins),
            self.unrecognized.as_ref().map_or_else(
                || "none".to_string(),
                |parts| format!("{:?}", parts.bundles())
            ),
            display_lines(&self.pool_sizes),
        )
    }
}

/// Wraps a vec of transaction summaries for the implementation of `std::fmt::Display`
#[derive(PartialEq, Debug)]
pub struct TransactionSummaries(pub Vec<TransactionSummary>);

impl TransactionSummaries {
    #[must_use]
    pub fn new(transaction_summaries: Vec<TransactionSummary>) -> Self {
        TransactionSummaries(transaction_summaries)
    }
    /// Implicitly dispatch to the wrapped data
    pub fn iter(&self) -> std::slice::Iter<'_, TransactionSummary> {
        self.0.iter()
    }
    /// Sum total of all fees paid in sending transactions
    #[must_use]
    pub fn paid_fees(&self) -> u64 {
        self.iter()
            .filter_map(|summary| {
                if matches!(summary.kind, TransactionKind::Sent(_)) && summary.status.is_confirmed()
                {
                    summary.fee
                } else {
                    None
                }
            })
            .sum()
    }
    #[must_use]
    pub fn txids(&self) -> Vec<TxId> {
        self.iter().map(|summary| summary.txid).collect()
    }
}

impl std::fmt::Display for TransactionSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for transaction_summary in &self.0 {
            write!(f, "\n{transaction_summary}")?;
        }
        Ok(())
    }
}

/// A wallet event is a user-facing interpretation of transaction activity.
#[derive(Clone, PartialEq)]
pub struct WalletEvent {
    pub txid: TxId,
    pub datetime: u32,
    pub status: ConfirmationStatus,
    pub blockheight: BlockHeight,
    pub transaction_fee: Option<u64>,
    pub zec_price: Option<f32>,
    pub kind: WalletEventKind,
    pub value: u64,
    pub recipient_address: Option<String>,
    pub pool_received: Option<String>,
    pub memos: Vec<String>,
}

impl std::fmt::Debug for WalletEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletEvent")
            .field("txid", &self.txid)
            .field("datetime", &self.datetime)
            .field("status", &self.status)
            .field("blockheight", &self.blockheight)
            .field("transaction_fee", &self.transaction_fee)
            .field("zec_price", &self.zec_price)
            .field("kind", &self.kind)
            .field("value", &self.value)
            .field("recipient_address", &self.recipient_address)
            .field("pool_received", &self.pool_received)
            .field("memos", &self.memos)
            .finish()
    }
}

impl std::fmt::Display for WalletEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let datetime = if let Some(dt) = DateTime::from_timestamp(i64::from(self.datetime), 0) {
            format!("{dt}")
        } else {
            "not available".to_string()
        };
        let transaction_fee = if let Some(f) = self.transaction_fee {
            f.to_string()
        } else {
            "not available".to_string()
        };
        let zec_price = if let Some(price) = self.zec_price {
            price.to_string()
        } else {
            "not available".to_string()
        };
        let recipient_address = if let Some(addr) = self.recipient_address.as_ref() {
            addr.clone()
        } else {
            "not available".to_string()
        };
        let pool_received = if let Some(pool) = self.pool_received.as_ref() {
            pool.clone()
        } else {
            "not available".to_string()
        };
        let mut memos = String::new();
        for (index, memo) in self.memos.iter().enumerate() {
            memos.push_str(&format!("\n\tmemo {}: {}", (index + 1), memo));
        }
        write!(
            f,
            "{{
    txid: {}
    datetime: {}
    status: {}
    blockheight: {}
    transaction fee: {}
    zec price: {}
    kind: {}
    value: {}
    recipient_address: {}
    pool_received: {}
    memos: {}
}}",
            self.txid,
            datetime,
            self.status,
            u64::from(self.blockheight),
            transaction_fee,
            zec_price,
            self.kind,
            self.value,
            recipient_address,
            pool_received,
            memos
        )
    }
}

/// A wrapper struct for implementing display on a list of wallet events.
#[derive(PartialEq, Debug)]
pub struct WalletEvents(Vec<WalletEvent>);
impl<'a> std::iter::IntoIterator for &'a WalletEvents {
    type Item = &'a WalletEvent;
    type IntoIter = std::slice::Iter<'a, WalletEvent>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl std::ops::Deref for WalletEvents {
    type Target = Vec<WalletEvent>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for WalletEvents {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl std::ops::Index<usize> for WalletEvents {
    type Output = WalletEvent;

    fn index(&self, index: usize) -> &Self::Output {
        &self.0[index]
    }
}

impl WalletEvents {
    #[must_use]
    pub fn new(wallet_events: Vec<WalletEvent>) -> Self {
        WalletEvents(wallet_events)
    }
}

impl std::fmt::Display for WalletEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for wallet_event in &self.0 {
            write!(f, "\n{wallet_event}")?;
        }
        Ok(())
    }
}

/// Note summary.
///
/// Intended for returning a standalone summary of all notes to the user / consumer outside the context of transactions.
#[allow(missing_docs)]
#[derive(Debug)]
pub struct NoteSummary {
    pub value: u64,
    pub status: ConfirmationStatus,
    pub block_height: BlockHeight,
    pub spend_status: SpendStatus,
    pub memo: Option<String>,
    pub time: u32,
    pub txid: TxId,
    pub output_index: u32,
    pub account_id: WalletAccountId,
    pub scope: Scope,
    /// The unified address of the wallet that the note pays. `None` for change.
    pub address_id: Option<UnifiedAddressId>,
}

impl std::fmt::Display for NoteSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let memo = self.memo.clone().unwrap_or_default();
        let time = if let Some(dt) = chrono::DateTime::from_timestamp(i64::from(self.time), 0) {
            format!("{dt}")
        } else {
            "not available".to_string()
        };

        write!(
            f,
            "{{
                value: {}
                status: {} at block height {}
                spend status: {}
                memo: {}
                time: {}
                txid: {}
                output index: {}
                account id: {}
                scope: {}
                address index: {}
            }}",
            self.value,
            self.status,
            self.block_height,
            self.spend_status,
            memo,
            time,
            self.txid,
            self.output_index,
            self.account_id,
            self.scope,
            self.address_id
                .map_or_else(|| "none".to_string(), |id| id.address_index.to_string())
        )
    }
}

/// A wrapper struct for implementing display on a vec of note summaries
#[derive(Debug)]
pub struct NoteSummaries(Vec<NoteSummary>);

impl NoteSummaries {
    #[must_use]
    pub fn new(note_summaries: Vec<NoteSummary>) -> Self {
        NoteSummaries(note_summaries)
    }
}

impl<'a> std::iter::IntoIterator for &'a NoteSummaries {
    type Item = &'a NoteSummary;
    type IntoIter = std::slice::Iter<'a, NoteSummary>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl std::ops::Deref for NoteSummaries {
    type Target = Vec<NoteSummary>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for NoteSummaries {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::ops::Index<usize> for NoteSummaries {
    type Output = NoteSummary;

    fn index(&self, index: usize) -> &Self::Output {
        &self.0[index]
    }
}

impl std::fmt::Display for NoteSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for wallet_event in &self.0 {
            write!(f, "\n{wallet_event}")?;
        }
        Ok(())
    }
}

/// Basic note summary.
///
/// Intended in the context of a transaction summary to provide the most useful data to user without cluttering up
/// the interface. See [`NoteSummary`] for a note summary that is intended for use independently.
#[derive(Clone, PartialEq, Debug)]
pub struct BasicNoteSummary {
    pub value: u64,
    pub spend_status: SpendStatus,
    pub output_index: u32,
    pub memo: Option<String>,
    // TODO: add key id with address index, not implemented into sync engine yet
}

impl BasicNoteSummary {
    #[must_use]
    pub fn from_parts(
        value: u64,
        spend_status: SpendStatus,
        output_index: u32,
        memo: Option<String>,
    ) -> Self {
        BasicNoteSummary {
            value,
            spend_status,
            output_index,
            memo,
        }
    }
}

impl std::fmt::Display for BasicNoteSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let memo = self.memo.clone().unwrap_or_default();
        write!(
            f,
            "\t{{
            value: {}
            spend status: {}
            output index: {}
            memo: {}
        }}",
            self.value, self.spend_status, self.output_index, memo,
        )
    }
}

/// Wraps a vec of note summaries for the implementation of `std::fmt::Display`
pub struct BasicNoteSummaries(Vec<BasicNoteSummary>);

impl std::fmt::Display for BasicNoteSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for note in &self.0 {
            write!(f, "\n{note}")?;
        }
        Ok(())
    }
}

/// Coin summary.
///
/// Intended for returning a standalone summary of all transparent coins to the user / consumer outside the context of
/// transactions.
#[allow(missing_docs)]
pub struct CoinSummary {
    pub value: u64,
    pub status: ConfirmationStatus,
    pub block_height: BlockHeight,
    pub spend_status: SpendStatus,
    pub time: u32,
    pub txid: TxId,
    pub output_index: u32,
    pub account_id: WalletAccountId,
    pub scope: TransparentScope,
    pub address_index: u32,
}

impl std::fmt::Display for CoinSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let time = if let Some(dt) = chrono::DateTime::from_timestamp(i64::from(self.time), 0) {
            format!("{dt}")
        } else {
            "not available".to_string()
        };

        write!(
            f,
            "{{
                value: {}
                status: {} at block height {}
                spend status: {}
                time: {}
                txid: {}
                output index: {}
                account id: {}
                scope: {}
                address_index: {}
            }}",
            self.value,
            self.status,
            self.block_height,
            self.spend_status,
            time,
            self.txid,
            self.output_index,
            self.account_id,
            self.scope,
            self.address_index,
        )
    }
}

/// Post-quantum transparent coin summary.
///
/// Intended for a list of these coins outside the context of transactions. Each coin is mined.
#[derive(Clone, PartialEq, Debug)]
pub struct PqCoinSummary {
    pub value: u64,
    pub block_height: BlockHeight,
    pub spend_status: SpendStatus,
    pub txid: TxId,
    pub output_index: u32,
    /// The key that the coin pays.
    pub key_id: PqKeyId,
}

/// The total value of the outputs that paid each address of the wallet. An address without a
/// payment has no entry.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct ReceivedTotals {
    pub unified: BTreeMap<WalletUnifiedAddressId, u64>,
    pub transparent: BTreeMap<TransparentAddressId, u64>,
}

/// Post-quantum transparent coin in a transaction summary.
#[derive(Clone, PartialEq, Debug)]
pub struct BasicPqCoinSummary {
    pub value: u64,
    pub spend_status: SpendStatus,
    pub output_index: u32,
    /// The key that the coin pays.
    pub key_id: PqKeyId,
}

impl std::fmt::Display for BasicPqCoinSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\t{{
            value: {}
            spend status: {}
            output index: {}
            account id: {}
            key index: {}
        }}",
            self.value,
            self.spend_status,
            self.output_index,
            self.key_id.account_id,
            self.key_id.key_index,
        )
    }
}

/// Post-quantum transparent output that pays someone else.
#[derive(Clone, PartialEq, Debug)]
pub struct OutgoingPqCoinSummary {
    pub value: u64,
    /// [`PqReceiver::address`] gives its `tu` address.
    pub recipient: PqReceiver,
    pub output_index: u32,
}

impl std::fmt::Display for OutgoingPqCoinSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\t{{
            value: {}
            recipient commitment: {}
            output index: {}
        }}",
            self.value,
            hex::encode(self.recipient.commitment),
            self.output_index,
        )
    }
}

fn display_lines(summaries: &[impl std::fmt::Display]) -> String {
    summaries
        .iter()
        .map(|summary| format!("\n{summary}"))
        .collect()
}

/// Transparent coin summary.
// TODO: add scope to distinguish "refund" scope wallet events
#[derive(Clone, PartialEq, Debug)]
pub struct BasicCoinSummary {
    pub value: u64,
    pub spend_summary: SpendStatus,
    pub output_index: u32,
}

impl BasicCoinSummary {
    #[must_use]
    pub fn from_parts(value: u64, spend_status: SpendStatus, output_index: u32) -> Self {
        BasicCoinSummary {
            value,
            spend_summary: spend_status,
            output_index,
        }
    }
}

impl std::fmt::Display for BasicCoinSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\t{{
            value: {}
            spend status: {}
            output index: {}
        }}",
            self.value, self.spend_summary, self.output_index,
        )
    }
}
/// Wraps a vec of transparent coin summaries for the implementation of `std::fmt::Display`
pub struct BasicCoinSummaries(Vec<BasicCoinSummary>);

impl std::fmt::Display for BasicCoinSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for coin in &self.0 {
            write!(f, "\n{coin}")?;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct OutgoingNoteSummary {
    pub value: u64,
    pub memo: Option<String>,
    pub recipient: String,
    pub recipient_unified_address: Option<String>,
    pub output_index: u32,
    pub account_id: WalletAccountId,
    pub scope: Scope,
}

impl std::fmt::Display for OutgoingNoteSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let memo = self.memo.clone().unwrap_or_default();
        let recipient_unified_address = self
            .recipient_unified_address
            .clone()
            .unwrap_or_else(|| "not available".to_string());

        write!(
            f,
            "\t{{
            value: {}
            memo: {}
            recipient: {}
            recipient unified address: {}
            output index: {}
            account id: {}
            scope: {}
        }}",
            self.value,
            memo,
            self.recipient,
            recipient_unified_address,
            self.output_index,
            self.account_id,
            self.scope,
        )
    }
}

/// Wraps a vec of outgoing note summaries for the implementation of `std::fmt::Display`
pub struct OutgoingNoteSummaries(Vec<OutgoingNoteSummary>);

impl std::fmt::Display for OutgoingNoteSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for note in &self.0 {
            write!(f, "\n{note}")?;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct OutgoingCoinSummary {
    pub value: u64,
    pub recipient: String,
    pub output_index: u32,
}

impl std::fmt::Display for OutgoingCoinSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\t{{
            value: {}
            recipient: {}
            output index: {}
        }}",
            self.value, self.recipient, self.output_index,
        )
    }
}

/// Wraps a vec of outgoing coin summaries for the implementation of `std::fmt::Display`
pub struct OutgoingCoinSummaries(Vec<OutgoingCoinSummary>);

impl std::fmt::Display for OutgoingCoinSummaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for coin in &self.0 {
            write!(f, "\n{coin}")?;
        }
        Ok(())
    }
}

/// Summary types specifically for providing financial insight (a.k.a finsight).
pub mod finsight {
    pub struct ValuesSentToAddress(pub std::collections::HashMap<String, Vec<u64>>);
    pub struct TotalValueToAddress(pub std::collections::HashMap<String, u64>);
    pub struct TotalSendsToAddress(pub std::collections::HashMap<String, u64>);
    #[derive(Debug)]
    pub struct TotalMemoBytesToAddress(pub std::collections::HashMap<String, usize>);
}
