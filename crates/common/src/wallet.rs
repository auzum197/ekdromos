//! Wallet state a sync engine builds from block chain data and a wallet file stores: blocks,
//! transactions, notes, coins, nullifiers and the note commitment trees.
//!
//! Nothing here belongs to one sync engine. An engine keeps its own progress record elsewhere.

use std::{
    collections::BTreeMap, convert::Infallible, fmt::Debug, marker::PhantomData, ops::Range,
};

use incrementalmerkletree::{Address, Hashable, Position};
use orchard::tree::MerkleHashOrchard;
use shardtree::{
    LocatedTree, ShardTree,
    store::{Checkpoint, ShardStore, memory::MemoryShardStore},
};
use zcash_address::unified::ParseError;
use zcash_keys::{address::UnifiedAddress, encoding::encode_payment_address};
use zcash_primitives::{block::BlockHash, transaction::TxId};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};
use zcash_transparent::address::Script;
use zcash_transparent::bundle::OutPoint;

use crate::{
    keys::{KeyId, TransparentAddressId, WalletAccountId, WalletId, default_encoding},
    status::ConfirmationStatus,
    transaction::UnrecognizedParts,
};

pub mod serialization;

/// The deepest chain reorganization the wallet tolerates. It follows zebra's
/// `zebra_chain::parameters::constants::MAX_BLOCK_REORG_HEIGHT` (1000 since zebra 5.2.0), the depth
/// below its tip at which zebra finalizes a block and follows no fork beneath it. Zebra crates are
/// not dependencies of this workspace, so the value is pinned to its upstream by documentation.
pub const MAX_REORG_ALLOWANCE: u32 = 1000;
/// The checkpoints a shard tree holds in its rolling window for re-org handling and chain tip anchor
/// spends: one for every block a re-org inside the allowance may truncate to, and one for the tip.
pub const SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE: u32 = MAX_REORG_ALLOWANCE + 1;

/// Height of a note commitment tree shard.
pub const SHARD_HEIGHT: u8 = 16;

/// Decodes a 512-byte memo field, preserving the raw bytes as `Memo::Future` on an
/// interpretation failure (e.g. non-UTF-8 text) instead of aborting. Only a memo
/// that is not a valid length still errors.
///
/// Rationale: the strict `Memo::from_bytes` runs UTF-8 validation on any text-range
/// leading byte (`0x00..=0xF4`) and returns `InvalidUtf8` for non-UTF-8 bodies. Used
/// directly on the scan path this aborts the whole scan round (e.g. regtest coinbase
/// memos are 512 bytes of random noise, and any sender can attach a non-UTF-8 memo).
/// Sync only ever consumes `Memo::Arbitrary` (0xFF) memos via `parse_encoded_memos` —
/// a class disjoint from the failing text range — so degrading a failed text-memo
/// parse discards nothing the scanner reads.
pub fn decode_memo_relaxed(memo_bytes: &[u8]) -> Result<Memo, zcash_protocol::memo::Error> {
    let mb = MemoBytes::from_bytes(memo_bytes)?;
    Ok(Memo::try_from(mb.clone()).unwrap_or(Memo::Future(mb)))
}

/// Block height and txid of relevant transactions that have yet to be scanned. These may be added due to transparent
/// output/spend discovery or for targetted rescan.
///
/// `narrow_scan_area` is used to narrow the surrounding area scanned around the target from a shard to 10,000 blocks.
/// For example, this is useful when targetting transparent outputs as scanning the whole shard will not affect the
/// spendability of the scan target but will significantly reduce memory usage and/or storage as well as prioritise
/// creating spendable notes.
///
/// Scan targets with block heights below sapling activation height are not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScanTarget {
    /// Block height.
    pub block_height: BlockHeight,
    /// Txid.
    pub txid: TxId,
    /// Narrow surrounding scan area of target.
    pub narrow_scan_area: bool,
}

/// Initial and final tree sizes.
#[derive(Debug, Clone, Copy)]
#[allow(missing_docs)]
pub struct TreeBounds {
    pub sapling_initial_tree_size: u32,
    pub sapling_final_tree_size: u32,
    pub orchard_initial_tree_size: u32,
    pub orchard_final_tree_size: u32,
    pub ironwood_initial_tree_size: u32,
    pub ironwood_final_tree_size: u32,
}

/// Output ID for a given pool type.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy)]
pub struct OutputId {
    /// ID of associated transaction.
    txid: TxId,
    /// Index of output within the transactions bundle of the given pool type.
    output_index: u32,
}

impl OutputId {
    /// Creates new `OutputId` from parts.
    #[must_use]
    pub fn new(txid: TxId, output_index: u32) -> Self {
        OutputId { txid, output_index }
    }

    /// Transaction ID of output's associated transaction.
    #[must_use]
    pub fn txid(&self) -> TxId {
        self.txid
    }

    /// Index of output within the transactions bundle of the given pool type.
    #[must_use]
    pub fn output_index(&self) -> u32 {
        self.output_index
    }
}

impl std::fmt::Display for OutputId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{
                txid: {}
                output index: {}
            }}",
            self.txid, self.output_index
        )
    }
}

impl From<&OutPoint> for OutputId {
    fn from(value: &OutPoint) -> Self {
        OutputId::new(*value.txid(), value.n())
    }
}

impl From<OutputId> for OutPoint {
    fn from(value: OutputId) -> Self {
        OutPoint::new(value.txid.into(), value.output_index)
    }
}

/// Binary tree map of nullifiers from transaction spends or actions
#[derive(Debug)]
pub struct NullifierMap {
    /// Sapling nullifer map
    pub sapling: BTreeMap<sapling_crypto::Nullifier, ScanTarget>,
    /// Orchard nullifer map
    pub orchard: BTreeMap<orchard::note::Nullifier, ScanTarget>,
    /// Ironwood nullifer map
    pub ironwood: BTreeMap<orchard::note::Nullifier, ScanTarget>,
}

impl NullifierMap {
    /// Construct new nullifier map.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sapling: BTreeMap::new(),
            orchard: BTreeMap::new(),
            ironwood: BTreeMap::new(),
        }
    }

    /// Clear nullifier map.
    pub fn clear(&mut self) {
        self.sapling.clear();
        self.orchard.clear();
        self.ironwood.clear();
    }
}

impl Default for NullifierMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Wallet block data
#[derive(Debug, Clone)]
pub struct WalletBlock {
    pub(crate) block_height: BlockHeight,
    pub(crate) block_hash: BlockHash,
    pub(crate) prev_hash: BlockHash,
    pub(crate) time: u32,
    pub(crate) txids: Vec<TxId>,
    pub(crate) tree_bounds: TreeBounds,
}

impl WalletBlock {
    /// Block height.
    #[must_use]
    pub fn block_height(&self) -> BlockHeight {
        self.block_height
    }

    /// Block hash.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// Previous block hash.
    #[must_use]
    pub fn prev_hash(&self) -> BlockHash {
        self.prev_hash
    }

    /// Time block was mined.
    #[must_use]
    pub fn time(&self) -> u32 {
        self.time
    }

    /// Transaction IDs of transactions in the block.
    #[must_use]
    pub fn txids(&self) -> &[TxId] {
        &self.txids
    }

    /// Tree size bounds
    #[must_use]
    pub fn tree_bounds(&self) -> TreeBounds {
        self.tree_bounds
    }
}

/// Wallet transaction
pub struct WalletTransaction {
    pub(crate) txid: TxId,
    pub(crate) status: ConfirmationStatus,
    pub(crate) transaction: zcash_primitives::transaction::Transaction,
    pub(crate) unrecognized: Option<UnrecognizedParts>,
    pub(crate) datetime: u32,
    pub(crate) transparent_coins: Vec<TransparentCoin>,
    pub(crate) sapling_notes: Vec<SaplingNote>,
    pub(crate) orchard_notes: Vec<OrchardNote>,
    pub(crate) ironwood_notes: Vec<IronwoodNote>,
    pub(crate) outgoing_sapling_notes: Vec<OutgoingSaplingNote>,
    pub(crate) outgoing_orchard_notes: Vec<OutgoingOrchardNote>,
    pub(crate) outgoing_ironwood_notes: Vec<OutgoingIronwoodNote>,
}

impl WalletTransaction {
    /// Transaction ID
    #[must_use]
    pub fn txid(&self) -> TxId {
        self.txid
    }

    /// Confirmation status
    #[must_use]
    pub fn status(&self) -> ConfirmationStatus {
        self.status
    }

    /// The transaction with only the coins and notes of the accounts that `is_kept` selects.
    #[must_use]
    pub fn with_outputs_of(&self, is_kept: impl Fn(WalletAccountId) -> bool) -> Self {
        fn kept<O: Clone>(outputs: &[O], is_kept: impl Fn(&O) -> bool) -> Vec<O> {
            outputs.iter().filter(|o| is_kept(o)).cloned().collect()
        }
        Self {
            txid: self.txid,
            status: self.status,
            transaction: self.transaction.clone(),
            unrecognized: self.unrecognized.clone(),
            datetime: self.datetime,
            transparent_coins: kept(&self.transparent_coins, |o| is_kept(o.key_id.account_id())),
            sapling_notes: kept(&self.sapling_notes, |o| is_kept(o.key_id.account_id)),
            orchard_notes: kept(&self.orchard_notes, |o| is_kept(o.key_id.account_id)),
            ironwood_notes: kept(&self.ironwood_notes, |o| is_kept(o.key_id.account_id)),
            outgoing_sapling_notes: kept(&self.outgoing_sapling_notes, |o| {
                is_kept(o.key_id.account_id)
            }),
            outgoing_orchard_notes: kept(&self.outgoing_orchard_notes, |o| {
                is_kept(o.key_id.account_id)
            }),
            outgoing_ironwood_notes: kept(&self.outgoing_ironwood_notes, |o| {
                is_kept(o.key_id.account_id)
            }),
        }
    }

    /// Gives the coins and notes of each wallet the ID that `new_id` returns for it.
    pub fn renumber_wallets(&mut self, new_id: impl Fn(WalletId) -> WalletId) {
        let renumbered = |account_id: WalletAccountId| new_id(account_id.wallet_id);
        for coin in &mut self.transparent_coins {
            let key_id = coin.key_id;
            let account_id =
                renumbered(key_id.account_id()).account(key_id.account_id().account_id);
            coin.key_id =
                TransparentAddressId::new(account_id, key_id.scope(), key_id.address_index());
        }
        let received = (self.sapling_notes.iter_mut().map(|note| &mut note.key_id))
            .chain(self.orchard_notes.iter_mut().map(|note| &mut note.key_id))
            .chain(self.ironwood_notes.iter_mut().map(|note| &mut note.key_id));
        let sent = (self.outgoing_sapling_notes.iter_mut())
            .map(|note| &mut note.key_id)
            .chain((self.outgoing_orchard_notes.iter_mut()).map(|note| &mut note.key_id))
            .chain((self.outgoing_ironwood_notes.iter_mut()).map(|note| &mut note.key_id));
        for key_id in received.chain(sent) {
            key_id.account_id.wallet_id = renumbered(key_id.account_id);
        }
    }

    /// Whether the transaction has a coin or a note, also an outgoing one, of an account that
    /// `is_selected` selects.
    #[must_use]
    pub fn has_outputs_of(&self, is_selected: impl Fn(WalletAccountId) -> bool) -> bool {
        let coins = self.transparent_coins.iter().map(|o| o.key_id.account_id());
        let sapling = self.sapling_notes.iter().map(|o| o.key_id.account_id);
        let orchard = self.orchard_notes.iter().map(|o| o.key_id.account_id);
        let ironwood = self.ironwood_notes.iter().map(|o| o.key_id.account_id);
        let sent_sapling = self
            .outgoing_sapling_notes
            .iter()
            .map(|o| o.key_id.account_id);
        let sent_orchard = self
            .outgoing_orchard_notes
            .iter()
            .map(|o| o.key_id.account_id);
        let sent_ironwood = self
            .outgoing_ironwood_notes
            .iter()
            .map(|o| o.key_id.account_id);
        coins
            .chain(sapling)
            .chain(orchard)
            .chain(ironwood)
            .chain(sent_sapling)
            .chain(sent_orchard)
            .chain(sent_ironwood)
            .any(is_selected)
    }

    /// The parts that the build did not know when it scanned the transaction. The wallet can have
    /// funds in them that its notes and coins do not include.
    #[must_use]
    pub fn unrecognized(&self) -> Option<&UnrecognizedParts> {
        self.unrecognized.as_ref()
    }

    /// Writes the original encoding of the transaction, with its unrecognized parts.
    pub fn write_original<W: std::io::Write>(&self, mut writer: W) -> std::io::Result<()> {
        match &self.unrecognized {
            Some(unrecognized) => writer.write_all(unrecognized.bytes()),
            None => self.transaction.write(writer),
        }
    }

    /// The known parts of the transaction. Use [`Self::txid`] for the transaction ID, because
    /// the ID of the known parts is different if there are unrecognized parts.
    #[must_use]
    pub fn transaction(&self) -> &zcash_primitives::transaction::Transaction {
        &self.transaction
    }

    /// Datetime. In form of seconds since unix epoch.
    #[must_use]
    pub fn datetime(&self) -> u32 {
        self.datetime
    }

    /// Transparent coins
    #[must_use]
    pub fn transparent_coins(&self) -> &[TransparentCoin] {
        &self.transparent_coins
    }

    /// Transparent coins mutable
    pub fn transparent_coins_mut(&mut self) -> Vec<&mut TransparentCoin> {
        self.transparent_coins.iter_mut().collect()
    }

    /// Sapling notes
    #[must_use]
    pub fn sapling_notes(&self) -> &[SaplingNote] {
        &self.sapling_notes
    }

    /// Sapling notes mutable
    pub fn sapling_notes_mut(&mut self) -> Vec<&mut SaplingNote> {
        self.sapling_notes.iter_mut().collect()
    }

    /// Orchard notes
    #[must_use]
    pub fn orchard_notes(&self) -> &[OrchardNote] {
        &self.orchard_notes
    }

    /// Orchard notes mutable
    pub fn orchard_notes_mut(&mut self) -> Vec<&mut OrchardNote> {
        self.orchard_notes.iter_mut().collect()
    }

    /// Ironwood notes
    #[must_use]
    pub fn ironwood_notes(&self) -> &[IronwoodNote] {
        &self.ironwood_notes
    }

    /// Ironwood notes mutable
    pub fn ironwood_notes_mut(&mut self) -> Vec<&mut IronwoodNote> {
        self.ironwood_notes.iter_mut().collect()
    }

    /// Outgoing sapling notes
    #[must_use]
    pub fn outgoing_sapling_notes(&self) -> &[OutgoingSaplingNote] {
        &self.outgoing_sapling_notes
    }

    /// Outgoing orchard notes
    #[must_use]
    pub fn outgoing_orchard_notes(&self) -> &[OutgoingOrchardNote] {
        &self.outgoing_orchard_notes
    }

    /// Outgoing ironwood notes
    #[must_use]
    pub fn outgoing_ironwood_notes(&self) -> &[OutgoingIronwoodNote] {
        &self.outgoing_ironwood_notes
    }

    /// Returns nullifers from sapling bundle.
    /// Returns empty vec if bundle is `None`.
    pub fn sapling_nullifiers(&self) -> Vec<&sapling_crypto::Nullifier> {
        self.transaction
            .sapling_bundle()
            .map_or_else(Vec::new, |bundle| {
                bundle
                    .shielded_spends()
                    .iter()
                    .map(|spend| spend.nullifier())
                    .collect::<Vec<_>>()
            })
    }

    /// Returns nullifers from orchard bundle.
    /// Returns empty vec if bundle is `None`.
    pub fn orchard_nullifiers(&self) -> Vec<&orchard::note::Nullifier> {
        self.transaction
            .orchard_bundle()
            .map_or_else(Vec::new, |bundle| {
                bundle
                    .actions()
                    .iter()
                    .map(orchard::Action::nullifier)
                    .collect::<Vec<_>>()
            })
    }

    /// Returns nullifers from ironwood bundle.
    /// Returns empty vec if bundle is `None`.
    pub fn ironwood_nullifiers(&self) -> Vec<&orchard::note::Nullifier> {
        self.transaction
            .ironwood_bundle()
            .map_or_else(Vec::new, |bundle| {
                bundle
                    .actions()
                    .iter()
                    .map(orchard::Action::nullifier)
                    .collect::<Vec<_>>()
            })
    }

    /// Returns outpoints from transparent bundle.
    /// Returns empty vec if bundle is `None`.
    pub fn outpoints(&self) -> Vec<&OutPoint> {
        self.transaction
            .transparent_bundle()
            .map_or_else(Vec::new, |bundle| {
                bundle
                    .vin
                    .iter()
                    .map(zcash_transparent::bundle::TxIn::prevout)
                    .collect::<Vec<_>>()
            })
    }

    /// Updates transaction status if `status` is a valid update for the current transaction status.
    /// For example, if `status` is `Mempool` but the current transaction status is `Confirmed`, the status will remain
    /// unchanged.
    /// `datetime` refers to the time in which the status was updated, or the time the block was mined when updating
    /// to `Confirmed` status.
    pub fn update_status(&mut self, status: ConfirmationStatus, datetime: u32) {
        match status {
            ConfirmationStatus::Transmitted(_)
                if matches!(self.status(), ConfirmationStatus::Calculated(_)) =>
            {
                self.status = status;
                self.datetime = datetime;
            }
            ConfirmationStatus::Mempool(_)
                if matches!(
                    self.status(),
                    ConfirmationStatus::Calculated(_) | ConfirmationStatus::Transmitted(_)
                ) =>
            {
                self.status = status;
                self.datetime = datetime;
            }
            ConfirmationStatus::Confirmed(_)
                if matches!(
                    self.status(),
                    ConfirmationStatus::Calculated(_)
                        | ConfirmationStatus::Transmitted(_)
                        | ConfirmationStatus::Mempool(_)
                ) =>
            {
                self.status = status;
                self.datetime = datetime;
            }

            ConfirmationStatus::Failed(_)
                if !matches!(self.status(), ConfirmationStatus::Failed(_)) =>
            {
                self.status = status;
                self.datetime = datetime;
            }
            _ => (),
        }
    }
}

#[cfg(feature = "test-features")]
impl WalletTransaction {
    /// Creates a minimal `WalletTransaction` for testing purposes.
    ///
    /// Constructs a valid v5 transaction with empty bundles and the given `txid` and `status`.
    pub fn new_for_test(txid: TxId, status: ConfirmationStatus) -> Self {
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::consensus::BranchId;

        let transaction = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
        )
        .freeze()
        .expect("empty v5 transaction should always be valid");

        Self {
            txid,
            status,
            transaction,
            unrecognized: None,
            datetime: 0,
            transparent_coins: Vec::new(),
            sapling_notes: Vec::new(),
            orchard_notes: Vec::new(),
            ironwood_notes: Vec::new(),
            outgoing_sapling_notes: Vec::new(),
            outgoing_orchard_notes: Vec::new(),
            outgoing_ironwood_notes: Vec::new(),
        }
    }

    /// As [`Self::new_for_test`], with received sapling notes attached.
    #[must_use]
    pub fn with_sapling_notes_for_test(mut self, sapling_notes: Vec<SaplingNote>) -> Self {
        self.sapling_notes = sapling_notes;
        self
    }

    /// As [`Self::new_for_test`], with received transparent coins attached.
    #[must_use]
    pub fn with_transparent_coins_for_test(
        mut self,
        transparent_coins: Vec<TransparentCoin>,
    ) -> Self {
        self.transparent_coins = transparent_coins;
        self
    }

    /// As [`Self::new_for_test`], with outgoing sapling notes attached.
    #[must_use]
    pub fn with_outgoing_sapling_notes_for_test(
        mut self,
        outgoing_sapling_notes: Vec<OutgoingSaplingNote>,
    ) -> Self {
        self.outgoing_sapling_notes = outgoing_sapling_notes;
        self
    }

    /// As [`Self::new_for_test`], with received and outgoing ironwood notes attached.
    #[must_use]
    pub fn with_ironwood_notes_for_test(
        mut self,
        ironwood_notes: Vec<IronwoodNote>,
        outgoing_ironwood_notes: Vec<OutgoingIronwoodNote>,
    ) -> Self {
        self.ironwood_notes = ironwood_notes;
        self.outgoing_ironwood_notes = outgoing_ironwood_notes;
        self
    }

    /// As [`Self::new_for_test`], with received and outgoing orchard notes
    /// attached, for tests exercising summary/value-transfer derivation
    /// without a chain.
    pub fn new_for_test_with_orchard_notes(
        txid: TxId,
        status: ConfirmationStatus,
        orchard_notes: Vec<OrchardNote>,
        outgoing_orchard_notes: Vec<OutgoingOrchardNote>,
    ) -> Self {
        let mut transaction = Self::new_for_test(txid, status);
        transaction.orchard_notes = orchard_notes;
        transaction.outgoing_orchard_notes = outgoing_orchard_notes;
        transaction
    }

    /// As [`Self::new_for_test`], with received and outgoing ironwood notes
    /// attached, for tests exercising summary/value-transfer derivation
    /// without a chain.
    pub fn new_for_test_with_ironwood_notes(
        txid: TxId,
        status: ConfirmationStatus,
        ironwood_notes: Vec<IronwoodNote>,
        outgoing_ironwood_notes: Vec<OutgoingIronwoodNote>,
    ) -> Self {
        let mut transaction = Self::new_for_test(txid, status);
        transaction.ironwood_notes = ironwood_notes;
        transaction.outgoing_ironwood_notes = outgoing_ironwood_notes;
        transaction
    }
}

#[cfg(feature = "test-features")]
impl<N, Nf: Copy, P> WalletNote<N, Nf, P> {
    /// Creates a minimal received note for testing purposes.
    pub fn new_for_test(
        output_id: OutputId,
        account_id: WalletAccountId,
        scope: zip32::Scope,
        note: N,
        memo: Memo,
        position: Option<Position>,
    ) -> Self {
        Self {
            output_id,
            key_id: KeyId { account_id, scope },
            note,
            nullifier: None,
            position,
            memo,
            spending_transaction: None,
            refetch_nullifier_ranges: Vec::new(),
            marker: PhantomData,
        }
    }

    /// Attaches a nullifier, for tests exercising spend paths, since the
    /// spendable-note filter requires a known nullifier.
    #[must_use]
    pub fn with_nullifier_for_test(mut self, nullifier: Nf) -> Self {
        self.nullifier = Some(nullifier);
        self
    }
}

impl WalletTransaction {
    /// Returns the total value sent to receivers, excluding value sent to the wallet's own addresses.
    #[must_use]
    pub fn total_value_sent(&self) -> u64 {
        let legacy_output_value: u64 = self.transaction.transparent_bundle().map_or(0, |bundle| {
            bundle
                .vout
                .iter()
                .map(|output| output.value().into_u64())
                .sum()
        });
        // The wallet tracks no post-quantum transparent coins, so each post-quantum transparent output counts as sent.
        let pq_output_value: u64 = self.transaction.pq_parts().map_or(0, |pq| {
            pq.outputs()
                .iter()
                .map(|output| output.value().into_u64())
                .sum()
        });
        let transparent_value_sent = (legacy_output_value + pq_output_value)
            .saturating_sub(self.total_output_value::<TransparentCoin>());

        let sapling_value_sent =
            self.total_external_outgoing_note_value::<OutgoingSaplingNote, SaplingNote>();
        let orchard_value_sent =
            self.total_external_outgoing_note_value::<OutgoingOrchardNote, OrchardNote>();
        let ironwood_value_sent =
            self.total_external_outgoing_note_value::<OutgoingIronwoodNote, IronwoodNote>();

        transparent_value_sent + sapling_value_sent + orchard_value_sent + ironwood_value_sent
    }

    /// Returns the ZIP 233 amount, which a v7 transaction removes from circulation. It is
    /// not part of the fee.
    #[must_use]
    pub fn zip233_amount(&self) -> u64 {
        self.transaction.v7_fields().map_or(0, |fields| {
            i64::from(fields.value_deltas.nsm).unsigned_abs()
        })
    }

    /// Returns total sum of all output values.
    #[must_use]
    pub fn total_value_received(&self) -> u64 {
        self.total_output_value::<TransparentCoin>()
            + self.total_output_value::<SaplingNote>()
            + self.total_output_value::<OrchardNote>()
            + self.total_output_value::<IronwoodNote>()
    }

    /// Returns total sum of output values for a given pool.
    #[must_use]
    pub fn total_output_value<Op: OutputInterface>(&self) -> u64 {
        Op::transaction_outputs(self)
            .iter()
            .map(OutputInterface::value)
            .sum()
    }

    /// Returns total sum of outgoing note values for a given shielded pool.
    #[must_use]
    pub fn total_outgoing_note_value<Op: OutgoingNoteInterface>(&self) -> u64 {
        Op::transaction_outgoing_notes(self)
            .iter()
            .map(OutgoingNoteInterface::value)
            .sum()
    }

    /// Returns total sum of outgoing note values for outputs that are not wallet-owned.
    #[must_use]
    pub fn total_external_outgoing_note_value<Outgoing, Incoming>(&self) -> u64
    where
        Outgoing: OutgoingNoteInterface,
        Incoming: OutputInterface,
    {
        Outgoing::transaction_outgoing_notes(self)
            .iter()
            .filter(|outgoing_note| {
                !Incoming::transaction_outputs(self)
                    .iter()
                    .any(|wallet_note| wallet_note.output_id() == outgoing_note.output_id())
            })
            .map(OutgoingNoteInterface::value)
            .sum()
    }
}

impl std::fmt::Debug for WalletTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("WalletTransaction")
            .field("txid", &self.txid)
            .field("confirmation_status", &self.status)
            .field("unrecognized", &self.unrecognized)
            .field("datetime", &self.datetime)
            .field("transparent_coins", &self.transparent_coins)
            .field("sapling_notes", &self.sapling_notes)
            .field("orchard_notes", &self.orchard_notes)
            .field("ironwood_notes", &self.ironwood_notes)
            .field("outgoing_sapling_notes", &self.outgoing_sapling_notes)
            .field("outgoing_orchard_notes", &self.outgoing_orchard_notes)
            .field("outgoing_ironwood_notes", &self.outgoing_ironwood_notes)
            .finish()
    }
}

/// Provides a common API for all key identifiers.
pub trait KeyIdInterface {
    /// Account ID.
    fn account_id(&self) -> WalletAccountId;
}

/// Provides a common API for all output types.
pub trait OutputInterface: Sized {
    /// Identifier for key used to decrypt output.
    type KeyId: KeyIdInterface;
    /// Transaction input type associated with spend detection of output.
    type Input: Clone + Debug + PartialEq + Eq + PartialOrd + Ord;

    /// Output's associated pool type.
    const POOL_TYPE: PoolType;

    /// Output ID.
    fn output_id(&self) -> OutputId;

    /// Identifier for key used to decrypt output.
    fn key_id(&self) -> Self::KeyId;

    /// Transaction ID of transaction this output was spent.
    /// If `None`, output is not spent.
    fn spending_transaction(&self) -> Option<TxId>;

    /// Sets spending transaction.
    fn set_spending_transaction(&mut self, spending_transaction: Option<TxId>);

    /// Note value..
    // TODO: change to Zatoshis checked type
    fn value(&self) -> u64;

    /// Returns the type used to link with transaction inputs for spend detection.
    /// Returns `None` in the case the nullifier is not available for shielded outputs.
    ///
    /// Nullifier for shielded outputs.
    /// Outpoint for transparent outputs.
    fn spend_link(&self) -> Option<Self::Input>;

    /// Inputs within `transaction` used to detect an output's spend status.
    ///
    /// Nullifiers for shielded outputs.
    /// Out points for transparent outputs.
    fn transaction_inputs(transaction: &WalletTransaction) -> Vec<&Self::Input>;

    /// Outputs within `transaction`.
    fn transaction_outputs(transaction: &WalletTransaction) -> &[Self];
}

/// Provides a common API for all shielded output types.
pub trait NoteInterface: OutputInterface {
    /// Decrypted note type.
    type ZcashNote;
    /// Nullifier type.
    type Nullifier: Copy + Clone + PartialEq + Eq + PartialOrd + Ord;

    /// Note's associated shielded protocol.
    const SHIELDED_PROTOCOL: ShieldedPool;

    /// Decrypted note with recipient and value
    fn note(&self) -> &Self::ZcashNote;

    /// Derived nullifier
    fn nullifier(&self) -> Option<Self::Nullifier>;

    /// Commitment tree leaf position
    fn position(&self) -> Option<Position>;

    /// Memo
    fn memo(&self) -> &Memo;

    /// List of block ranges where the nullifiers must be re-fetched to guarantee the note has not been spent.
    /// These scan ranges were marked `ScannedWithoutMapping` or `RefetchingNullifiers` priority before this note was
    /// scanned, meaning the nullifiers were discarded due to memory constraints and will be re-fetched later in the
    /// sync process.
    fn refetch_nullifier_ranges(&self) -> &[Range<BlockHeight>];
}

///  Transparent coin (output) with metadata relevant to the wallet.
#[derive(Debug, Clone)]
pub struct TransparentCoin {
    pub(crate) output_id: OutputId,
    /// Identifier for key used to derive address.
    pub(crate) key_id: TransparentAddressId,
    /// Encoded transparent address.
    pub(crate) address: String,
    pub(crate) script: Script,
    pub(crate) value: Zatoshis,
    /// Transaction ID of transaction this output was spent.
    /// If `None`, output is not spent.
    pub(crate) spending_transaction: Option<TxId>,
}

#[cfg(feature = "test-features")]
impl TransparentCoin {
    /// Creates a minimal received coin for testing purposes. The script
    /// must be the real locking script for `address`: spendable-output
    /// selection reconstructs the recipient from it and silently drops
    /// coins whose script does not parse to an address.
    pub fn new_for_test(
        output_id: OutputId,
        key_id: TransparentAddressId,
        address: String,
        script: Script,
        value: Zatoshis,
    ) -> Self {
        Self {
            output_id,
            key_id,
            address,
            script,
            value,
            spending_transaction: None,
        }
    }
}

impl TransparentCoin {
    /// Address received to.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Script.
    #[must_use]
    pub fn script(&self) -> &Script {
        &self.script
    }
}

impl OutputInterface for TransparentCoin {
    type KeyId = TransparentAddressId;
    type Input = OutPoint;

    const POOL_TYPE: PoolType = PoolType::Transparent;

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> Self::KeyId {
        self.key_id
    }

    fn spending_transaction(&self) -> Option<TxId> {
        self.spending_transaction
    }

    fn set_spending_transaction(&mut self, spending_transaction: Option<TxId>) {
        self.spending_transaction = spending_transaction;
    }

    fn value(&self) -> u64 {
        self.value.into_u64()
    }

    fn spend_link(&self) -> Option<Self::Input> {
        Some(self.output_id.into())
    }

    fn transaction_inputs(transaction: &WalletTransaction) -> Vec<&Self::Input> {
        transaction.outpoints()
    }

    fn transaction_outputs(transaction: &WalletTransaction) -> &[Self] {
        &transaction.transparent_coins
    }
}

/// Marker for the Sapling pool, distinguishing note types whose inner data
/// is otherwise identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sapling;

/// Marker for the Orchard pool, distinguishing note types whose inner data
/// is otherwise identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Orchard;

/// Marker for the Ironwood pool. Ironwood reuses Orchard's note and
/// nullifier types (note version V3), so without the marker its wallet note
/// type would be the same type as the Orchard one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ironwood;

/// Wallet note, shielded output with metadata relevant to the wallet. `P` is
/// the pool marker ([`Sapling`], [`Orchard`] or [`Ironwood`]).
#[derive(Debug, Clone)]
pub struct WalletNote<N, Nf: Copy, P> {
    pub(crate) output_id: OutputId,
    /// Identifier for key used to decrypt output.
    pub(crate) key_id: KeyId,
    /// Decrypted note with recipient and value.
    pub(crate) note: N,
    /// Derived nullifier.
    pub(crate) nullifier: Option<Nf>, //TODO: syncing without nullifier deriving key
    /// Commitment tree leaf position.
    pub(crate) position: Option<Position>,
    pub(crate) memo: Memo,
    /// Transaction ID of transaction this output was spent.
    /// If `None`, output is not spent.
    pub(crate) spending_transaction: Option<TxId>,
    /// List of block ranges where the nullifiers must be re-fetched to guarantee the note has not been spent.
    /// These scan ranges were marked `ScannedWithoutMapping` or `RefetchingNullifiers` priority before this note was
    /// scanned, meaning the nullifiers were discarded due to memory constraints and will be re-fetched later in the
    /// sync process.
    pub(crate) refetch_nullifier_ranges: Vec<Range<BlockHeight>>,
    pub(crate) marker: PhantomData<P>,
}

/// Sapling note.
pub type SaplingNote = WalletNote<sapling_crypto::Note, sapling_crypto::Nullifier, Sapling>;

impl OutputInterface for SaplingNote {
    type KeyId = KeyId;
    type Input = sapling_crypto::Nullifier;

    const POOL_TYPE: PoolType = PoolType::Shielded(ShieldedPool::Sapling);

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn spending_transaction(&self) -> Option<TxId> {
        self.spending_transaction
    }

    fn set_spending_transaction(&mut self, spending_transaction: Option<TxId>) {
        self.spending_transaction = spending_transaction;
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn spend_link(&self) -> Option<Self::Input> {
        self.nullifier
    }

    fn transaction_inputs(transaction: &WalletTransaction) -> Vec<&Self::Input> {
        transaction.sapling_nullifiers()
    }

    fn transaction_outputs(transaction: &WalletTransaction) -> &[Self] {
        &transaction.sapling_notes
    }
}

impl NoteInterface for SaplingNote {
    type ZcashNote = sapling_crypto::Note;
    type Nullifier = Self::Input;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Sapling;

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn nullifier(&self) -> Option<Self::Nullifier> {
        self.nullifier
    }

    fn position(&self) -> Option<Position> {
        self.position
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn refetch_nullifier_ranges(&self) -> &[Range<BlockHeight>] {
        &self.refetch_nullifier_ranges
    }
}

/// Orchard note.
pub type OrchardNote = WalletNote<orchard::Note, orchard::note::Nullifier, Orchard>;

impl OutputInterface for OrchardNote {
    type KeyId = KeyId;
    type Input = orchard::note::Nullifier;

    const POOL_TYPE: PoolType = PoolType::Shielded(ShieldedPool::Orchard);

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn spending_transaction(&self) -> Option<TxId> {
        self.spending_transaction
    }

    fn set_spending_transaction(&mut self, spending_transaction: Option<TxId>) {
        self.spending_transaction = spending_transaction;
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn spend_link(&self) -> Option<Self::Input> {
        self.nullifier
    }

    fn transaction_inputs(transaction: &WalletTransaction) -> Vec<&Self::Input> {
        transaction.orchard_nullifiers()
    }

    fn transaction_outputs(transaction: &WalletTransaction) -> &[Self] {
        &transaction.orchard_notes
    }
}

impl NoteInterface for OrchardNote {
    type ZcashNote = orchard::Note;
    type Nullifier = Self::Input;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Orchard;

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn nullifier(&self) -> Option<Self::Nullifier> {
        self.spend_link()
    }

    fn position(&self) -> Option<Position> {
        self.position
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn refetch_nullifier_ranges(&self) -> &[Range<BlockHeight>] {
        &self.refetch_nullifier_ranges
    }
}

/// Ironwood note. Shares Orchard's note and nullifier types (version V3) but
/// belongs to the Ironwood pool with its own note commitment tree.
pub type IronwoodNote = WalletNote<orchard::Note, orchard::note::Nullifier, Ironwood>;

impl OutputInterface for IronwoodNote {
    type KeyId = KeyId;
    type Input = orchard::note::Nullifier;

    const POOL_TYPE: PoolType = PoolType::Shielded(ShieldedPool::Ironwood);

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn spending_transaction(&self) -> Option<TxId> {
        self.spending_transaction
    }

    fn set_spending_transaction(&mut self, spending_transaction: Option<TxId>) {
        self.spending_transaction = spending_transaction;
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn spend_link(&self) -> Option<Self::Input> {
        self.nullifier
    }

    fn transaction_inputs(transaction: &WalletTransaction) -> Vec<&Self::Input> {
        transaction.ironwood_nullifiers()
    }

    fn transaction_outputs(transaction: &WalletTransaction) -> &[Self] {
        &transaction.ironwood_notes
    }
}

impl NoteInterface for IronwoodNote {
    type ZcashNote = orchard::Note;
    type Nullifier = Self::Input;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Ironwood;

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn nullifier(&self) -> Option<Self::Nullifier> {
        self.spend_link()
    }

    fn position(&self) -> Option<Position> {
        self.position
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn refetch_nullifier_ranges(&self) -> &[Range<BlockHeight>] {
        &self.refetch_nullifier_ranges
    }
}

/// Provides a common API for all outgoing note types.
pub trait OutgoingNoteInterface: Sized {
    /// Decrypted note type.
    type ZcashNote;
    /// Address type.
    type Address: Clone + Copy + Debug + PartialEq + Eq;
    /// Encoding error
    type Error: Debug + std::error::Error;

    /// Note's associated shielded protocol.
    const SHIELDED_PROTOCOL: ShieldedPool;

    /// Output ID.
    fn output_id(&self) -> OutputId;

    /// Identifier for key used to decrypt outgoing note.
    fn key_id(&self) -> KeyId;

    /// Note value.
    fn value(&self) -> u64;

    /// Decrypted note with recipient and value.
    fn note(&self) -> &Self::ZcashNote;

    /// Memo.
    fn memo(&self) -> &Memo;

    /// Recipient address.
    fn recipient(&self) -> Self::Address;

    /// Recipient unified address as given by recipient and recorded in an encoded memo (all original receivers).
    fn recipient_full_unified_address(&self) -> Option<&UnifiedAddress>;

    /// Encoded recipient address recorded in note on chain (single receiver).
    fn encoded_recipient<P>(&self, parameters: &P) -> Result<String, Self::Error>
    where
        P: consensus::Parameters + consensus::NetworkConstants;

    /// Encoded recipient unified address as given by recipient and recorded in an encoded memo (all original receivers).
    fn encoded_recipient_full_unified_address<P>(&self, consensus_parameters: &P) -> Option<String>
    where
        P: consensus::Parameters + consensus::NetworkConstants;

    /// Outgoing notes within `transaction`.
    fn transaction_outgoing_notes(transaction: &WalletTransaction) -> &[Self];
}

/// Note sent from this capability to a recipient. `P` is the pool marker
/// ([`Sapling`], [`Orchard`] or [`Ironwood`]).
#[derive(Debug, Clone, PartialEq)]
pub struct OutgoingNote<N, P> {
    pub(crate) output_id: OutputId,
    /// Identifier for key used to decrypt output.
    pub(crate) key_id: KeyId,
    /// Decrypted note with recipient and value.
    pub(crate) note: N,
    pub(crate) memo: Memo,
    /// Recipient's full unified address from encoded memo.
    pub(crate) recipient_full_unified_address: Option<UnifiedAddress>,
    pub(crate) marker: PhantomData<P>,
}

/// Outgoing sapling note.
pub type OutgoingSaplingNote = OutgoingNote<sapling_crypto::Note, Sapling>;

impl OutgoingNoteInterface for OutgoingSaplingNote {
    type ZcashNote = sapling_crypto::Note;
    type Address = sapling_crypto::PaymentAddress;
    type Error = Infallible;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Sapling;

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn recipient(&self) -> Self::Address {
        self.note.recipient()
    }

    fn recipient_full_unified_address(&self) -> Option<&UnifiedAddress> {
        self.recipient_full_unified_address.as_ref()
    }

    fn encoded_recipient<P>(&self, consensus_parameters: &P) -> Result<String, Self::Error>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        Ok(encode_payment_address(
            consensus_parameters.hrp_sapling_payment_address(),
            &self.note().recipient(),
        ))
    }

    fn encoded_recipient_full_unified_address<P>(&self, consensus_parameters: &P) -> Option<String>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        self.recipient_full_unified_address
            .as_ref()
            .map(|unified_address| default_encoding(consensus_parameters, unified_address))
    }

    fn transaction_outgoing_notes(transaction: &WalletTransaction) -> &[Self] {
        &transaction.outgoing_sapling_notes
    }
}

/// Outgoing orchard note.
pub type OutgoingOrchardNote = OutgoingNote<orchard::Note, Orchard>;

impl OutgoingNoteInterface for OutgoingOrchardNote {
    type ZcashNote = orchard::Note;
    type Address = orchard::Address;
    type Error = ParseError;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Orchard;

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn recipient(&self) -> Self::Address {
        self.note.recipient()
    }

    fn recipient_full_unified_address(&self) -> Option<&UnifiedAddress> {
        self.recipient_full_unified_address.as_ref()
    }

    fn encoded_recipient<P>(&self, parameters: &P) -> Result<String, Self::Error>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        crate::engine::encode_orchard_receiver(parameters, &self.note().recipient())
    }

    fn encoded_recipient_full_unified_address<P>(&self, consensus_parameters: &P) -> Option<String>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        self.recipient_full_unified_address
            .as_ref()
            .map(|unified_address| default_encoding(consensus_parameters, unified_address))
    }

    fn transaction_outgoing_notes(transaction: &WalletTransaction) -> &[Self] {
        &transaction.outgoing_orchard_notes
    }
}

/// Outgoing ironwood note. Shares Orchard's note and receiver types.
pub type OutgoingIronwoodNote = OutgoingNote<orchard::Note, Ironwood>;

impl OutgoingNoteInterface for OutgoingIronwoodNote {
    type ZcashNote = orchard::Note;
    type Address = orchard::Address;
    type Error = ParseError;

    const SHIELDED_PROTOCOL: ShieldedPool = ShieldedPool::Ironwood;

    fn output_id(&self) -> OutputId {
        self.output_id
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn value(&self) -> u64 {
        self.note.value().inner()
    }

    fn note(&self) -> &Self::ZcashNote {
        &self.note
    }

    fn memo(&self) -> &Memo {
        &self.memo
    }

    fn recipient(&self) -> Self::Address {
        self.note.recipient()
    }

    fn recipient_full_unified_address(&self) -> Option<&UnifiedAddress> {
        self.recipient_full_unified_address.as_ref()
    }

    fn encoded_recipient<P>(&self, parameters: &P) -> Result<String, Self::Error>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        crate::engine::encode_orchard_receiver(parameters, &self.note().recipient())
    }

    fn encoded_recipient_full_unified_address<P>(&self, consensus_parameters: &P) -> Option<String>
    where
        P: consensus::Parameters + consensus::NetworkConstants,
    {
        self.recipient_full_unified_address
            .as_ref()
            .map(|unified_address| default_encoding(consensus_parameters, unified_address))
    }

    fn transaction_outgoing_notes(transaction: &WalletTransaction) -> &[Self] {
        &transaction.outgoing_ironwood_notes
    }
}

// TODO: allow consumer to define shard store. memory shard store has infallible error type but other may not so error
// handling will need to replace expects
/// Type alias for sapling memory shard store
pub type SaplingShardStore = MemoryShardStore<sapling_crypto::Node, BlockHeight>;

/// Type alias for orchard memory shard store
pub type OrchardShardStore = MemoryShardStore<MerkleHashOrchard, BlockHeight>;

/// Shard store for the Ironwood note commitment tree.
///
/// Ironwood reuses Orchard's node hash (`MerkleHashOrchard`), but the two pools'
/// commitment trees are distinct domains: sharing a representation is not
/// sharing a meaning. A nominal newtype (rather than a type alias, which would
/// be the same Rust type as [`OrchardShardStore`]) makes it a compile error to
/// use an Ironwood tree where an Orchard tree is expected, and vice versa.
#[derive(Debug)]
pub struct IronwoodShardStore(MemoryShardStore<MerkleHashOrchard, BlockHeight>);

impl IronwoodShardStore {
    /// Creates an empty store.
    #[must_use]
    pub fn empty() -> Self {
        Self(MemoryShardStore::empty())
    }

    /// Unwraps the Orchard-shaped store, for APIs that only accept the
    /// Orchard store type.
    #[must_use]
    pub fn into_inner(self) -> MemoryShardStore<MerkleHashOrchard, BlockHeight> {
        self.0
    }
}

impl From<MemoryShardStore<MerkleHashOrchard, BlockHeight>> for IronwoodShardStore {
    fn from(store: MemoryShardStore<MerkleHashOrchard, BlockHeight>) -> Self {
        Self(store)
    }
}

impl shardtree::store::ShardStore for IronwoodShardStore {
    type H = MerkleHashOrchard;
    type CheckpointId = BlockHeight;
    type Error =
        <MemoryShardStore<MerkleHashOrchard, BlockHeight> as shardtree::store::ShardStore>::Error;

    fn get_shard(
        &self,
        shard_root: incrementalmerkletree::Address,
    ) -> Result<Option<shardtree::LocatedPrunableTree<Self::H>>, Self::Error> {
        self.0.get_shard(shard_root)
    }

    fn last_shard(&self) -> Result<Option<shardtree::LocatedPrunableTree<Self::H>>, Self::Error> {
        self.0.last_shard()
    }

    fn put_shard(
        &mut self,
        subtree: shardtree::LocatedPrunableTree<Self::H>,
    ) -> Result<(), Self::Error> {
        self.0.put_shard(subtree)
    }

    fn get_shard_roots(&self) -> Result<Vec<incrementalmerkletree::Address>, Self::Error> {
        self.0.get_shard_roots()
    }

    fn truncate_shards(&mut self, shard_index: u64) -> Result<(), Self::Error> {
        self.0.truncate_shards(shard_index)
    }

    fn get_cap(&self) -> Result<shardtree::PrunableTree<Self::H>, Self::Error> {
        self.0.get_cap()
    }

    fn put_cap(&mut self, cap: shardtree::PrunableTree<Self::H>) -> Result<(), Self::Error> {
        self.0.put_cap(cap)
    }

    fn min_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        self.0.min_checkpoint_id()
    }

    fn max_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        self.0.max_checkpoint_id()
    }

    fn add_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
        checkpoint: shardtree::store::Checkpoint,
    ) -> Result<(), Self::Error> {
        self.0.add_checkpoint(checkpoint_id, checkpoint)
    }

    fn checkpoint_count(&self) -> Result<usize, Self::Error> {
        self.0.checkpoint_count()
    }

    fn get_checkpoint_at_depth(
        &self,
        checkpoint_depth: usize,
    ) -> Result<Option<(Self::CheckpointId, shardtree::store::Checkpoint)>, Self::Error> {
        self.0.get_checkpoint_at_depth(checkpoint_depth)
    }

    fn get_checkpoint(
        &self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<Option<shardtree::store::Checkpoint>, Self::Error> {
        self.0.get_checkpoint(checkpoint_id)
    }

    fn with_checkpoints<F>(&mut self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &shardtree::store::Checkpoint) -> Result<(), Self::Error>,
    {
        self.0.with_checkpoints(limit, callback)
    }

    fn for_each_checkpoint<F>(&self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &shardtree::store::Checkpoint) -> Result<(), Self::Error>,
    {
        self.0.for_each_checkpoint(limit, callback)
    }

    fn update_checkpoint_with<F>(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
        update: F,
    ) -> Result<bool, Self::Error>
    where
        F: Fn(&mut shardtree::store::Checkpoint) -> Result<(), Self::Error>,
    {
        self.0.update_checkpoint_with(checkpoint_id, update)
    }

    fn remove_checkpoint(&mut self, checkpoint_id: &Self::CheckpointId) -> Result<(), Self::Error> {
        self.0.remove_checkpoint(checkpoint_id)
    }

    fn add_retained_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        self.0.add_retained_checkpoint(checkpoint_id)
    }

    fn remove_retained_checkpoint(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        self.0.remove_retained_checkpoint(checkpoint_id)
    }

    fn retained_checkpoints(
        &self,
    ) -> Result<std::collections::BTreeSet<Self::CheckpointId>, Self::Error> {
        self.0.retained_checkpoints()
    }

    fn truncate_checkpoints_retaining(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        self.0.truncate_checkpoints_retaining(checkpoint_id)
    }
}

/// Shard tree wallet data struct
#[derive(Debug)]
pub struct ShardTrees {
    /// Sapling shard tree
    pub sapling: ShardTree<
        SaplingShardStore,
        { sapling_crypto::NOTE_COMMITMENT_TREE_DEPTH },
        { SHARD_HEIGHT },
    >,
    /// Orchard shard tree
    pub orchard: ShardTree<
        OrchardShardStore,
        { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        { SHARD_HEIGHT },
    >,
    /// Ironwood shard tree. Ironwood reuses the Orchard note commitment tree
    /// structure (same hash and depth), but its tree is a distinct domain with
    /// a nominally distinct store type.
    pub ironwood: ShardTree<
        IronwoodShardStore,
        { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        { SHARD_HEIGHT },
    >,
}

impl ShardTrees {
    /// Create new `ShardTrees`
    #[must_use]
    pub fn new() -> Self {
        let mut sapling = ShardTree::new(
            MemoryShardStore::empty(),
            SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
        );
        let mut orchard = ShardTree::new(
            MemoryShardStore::empty(),
            SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
        );
        let mut ironwood = ShardTree::new(
            IronwoodShardStore::empty(),
            SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE as usize,
        );

        sapling
            .checkpoint(BlockHeight::from_u32(0))
            .expect("should never fail");
        orchard
            .checkpoint(BlockHeight::from_u32(0))
            .expect("should never fail");
        ironwood
            .checkpoint(BlockHeight::from_u32(0))
            .expect("should never fail");

        Self {
            sapling,
            orchard,
            ironwood,
        }
    }
}

/// Two trees have different data for the same part of the chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TreeConflict {
    /// A node below the address has two hashes.
    #[error("the note commitment trees have different nodes below {0:?}")]
    Node(Address),
    /// The checkpoint of the block has two tree sizes.
    #[error("the note commitment trees have different sizes at block {0}")]
    Checkpoint(BlockHeight),
}

impl ShardTrees {
    /// Adds the nodes, the marks and the checkpoints of `other`, which is of the same chain.
    ///
    /// A node that only one tree has in full stays in full, so each tree keeps its witnesses.
    pub fn merge(&mut self, other: Self) -> Result<(), TreeConflict> {
        merge_tree(&mut self.sapling, other.sapling)?;
        merge_tree(&mut self.orchard, other.orchard)?;
        merge_tree(&mut self.ironwood, other.ironwood)
    }

    /// Removes the data above `height`. Returns `false` if a tree has a checkpoint above `height`
    /// and cannot go back to one at `height`. The trees can then have lost a part of their data.
    pub fn truncate(&mut self, height: BlockHeight) -> bool {
        truncate_tree(&mut self.sapling, height)
            && truncate_tree(&mut self.orchard, height)
            && truncate_tree(&mut self.ironwood, height)
    }
}

fn merge_tree<S, const DEPTH: u8, const SHARD: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD>,
    other: ShardTree<S, DEPTH, SHARD>,
) -> Result<(), TreeConflict>
where
    S: ShardStore<CheckpointId = BlockHeight, Error = Infallible>,
    S::H: Hashable + Clone + PartialEq,
{
    let cap_address = ShardTree::<S, DEPTH, SHARD>::root_addr();
    let store = tree.store_mut();
    let other = other.into_store();

    let Ok(shard_roots) = other.get_shard_roots();
    for address in shard_roots {
        let Ok(Some(shard)) = other.get_shard(address) else {
            continue;
        };
        let Ok(own) = store.get_shard(address);
        let shard = match own {
            Some(own) => {
                let root = (own.take_root())
                    .merge_checked(address, shard.take_root())
                    .map_err(|_| TreeConflict::Node(address))?;
                LocatedTree::from_parts(address, root).map_err(TreeConflict::Node)?
            }
            None => shard,
        };
        let Ok(()) = store.put_shard(shard);
    }

    // A hash of whole shards that are left of the first scanned block is only in the cap.
    let Ok(cap) = store.get_cap();
    let Ok(other_cap) = other.get_cap();
    let cap = cap
        .merge_checked(cap_address, other_cap)
        .map_err(|_| TreeConflict::Node(cap_address))?;
    let Ok(()) = store.put_cap(cap);

    let mut checkpoints = Vec::new();
    let Ok(()) = other.for_each_checkpoint(usize::MAX, |height, checkpoint| {
        checkpoints.push((*height, checkpoint.clone()));
        Ok(())
    });
    for (height, checkpoint) in checkpoints {
        let Ok(own) = store.get_checkpoint(&height);
        let checkpoint = match own {
            Some(own) if own.tree_state() != checkpoint.tree_state() => {
                return Err(TreeConflict::Checkpoint(height));
            }
            Some(own) => {
                let marks_removed = own.marks_removed() | checkpoint.marks_removed();
                let Ok(()) = store.remove_checkpoint(&height);
                Checkpoint::from_parts(own.tree_state(), marks_removed)
            }
            None => checkpoint,
        };
        let Ok(()) = store.add_checkpoint(height, checkpoint);
    }
    Ok(())
}

fn truncate_tree<S, const DEPTH: u8, const SHARD: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD>,
    height: BlockHeight,
) -> bool
where
    S: ShardStore<CheckpointId = BlockHeight, Error = Infallible>,
    S::H: Hashable + Clone + PartialEq,
{
    let Ok(highest) = tree.store().max_checkpoint_id();
    highest.is_none_or(|highest| highest <= height)
        || matches!(tree.truncate_to_checkpoint(&height), Ok(true))
}

impl Default for ShardTrees {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use zcash_primitives::transaction::{
        TransactionData,
        v7::{BundleId, PqParts, PqTxOut, V7Fields},
    };
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };
    use zcash_transparent::pq::ParameterSet;

    use super::{
        ConfirmationStatus, Memo, TxId, UnrecognizedParts, WalletTransaction, decode_memo_relaxed,
    };
    use crate::{chain::ChainType, serialization::ReadableWriteable as _};

    #[test]
    fn v7_sent_value_has_pq_outputs_and_not_the_zip233_amount() {
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = ZatBalance::const_from_i64(1_500);
        fields.value_deltas.fee = ZatBalance::const_from_i64(-200);
        fields.value_deltas.nsm = ZatBalance::const_from_i64(-300);
        let pq_output = PqTxOut::new(
            Zatoshis::const_from_u64(1_000),
            ParameterSet::Bonsai,
            [7; 32],
        );
        let transaction = TransactionData::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
            fields,
            Some(PqParts::from_parts(vec![], vec![pq_output])),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let wallet_transaction = WalletTransaction {
            txid: TxId::from_bytes([1; 32]),
            status: ConfirmationStatus::Mempool(BlockHeight::from_u32(1)),
            transaction,
            unrecognized: None,
            datetime: 0,
            transparent_coins: Vec::new(),
            sapling_notes: Vec::new(),
            orchard_notes: Vec::new(),
            ironwood_notes: Vec::new(),
            outgoing_sapling_notes: Vec::new(),
            outgoing_orchard_notes: Vec::new(),
            outgoing_ironwood_notes: Vec::new(),
        };

        assert_eq!(wallet_transaction.total_value_sent(), 1_000);
        assert_eq!(wallet_transaction.zip233_amount(), 300);
        assert_eq!(
            wallet_transaction
                .transaction()
                .fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
                .unwrap(),
            Some(Zatoshis::const_from_u64(200))
        );
    }

    /// A build that knows a bundle reads it from the bytes of a build that did not, and still has
    /// the list of the bundles that the scan left out.
    #[test]
    fn later_build_reads_the_bundles_that_the_scan_did_not_know() {
        let output = PqTxOut::new(
            Zatoshis::const_from_u64(1_000),
            ParameterSet::Bonsai,
            [7; 32],
        );
        let transaction = TransactionData::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(vec![], vec![output])),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut bytes = vec![];
        transaction.write(&mut bytes).unwrap();
        let nothing_known = TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
            V7Fields::default(),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let scanned = WalletTransaction {
            txid: transaction.txid(),
            status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(4_000_000)),
            transaction: nothing_known,
            unrecognized: Some(UnrecognizedParts {
                bundles: vec![BundleId::TRANSPARENT],
                bytes,
            }),
            datetime: 0,
            transparent_coins: Vec::new(),
            sapling_notes: Vec::new(),
            orchard_notes: Vec::new(),
            ironwood_notes: Vec::new(),
            outgoing_sapling_notes: Vec::new(),
            outgoing_orchard_notes: Vec::new(),
            outgoing_ironwood_notes: Vec::new(),
        };

        let mut stored = vec![];
        scanned.write(&mut stored, &ChainType::Mainnet).unwrap();
        let read = WalletTransaction::read(&stored[..], &ChainType::Mainnet).unwrap();
        assert_eq!(read.transaction().pq_parts().unwrap().outputs().len(), 1);
        assert_eq!(read.unrecognized(), scanned.unrecognized());
    }

    fn memo_field(leading: u8, body: u8) -> [u8; 512] {
        let mut bytes = [body; 512];
        bytes[0] = leading;
        bytes
    }

    #[test]
    fn non_utf8_text_memo_degrades_to_future_not_error() {
        // A text-range leading byte (0x00..=0xF4) with a non-UTF-8 body. This is
        // the regtest coinbase-noise / hostile-sender case that could abort the scan.
        let bytes = memo_field(0x01, 0xFF);
        let memo = decode_memo_relaxed(&bytes).expect("must not error on bad text memo");
        // Preserves raw bytes, and is NOT Arbitrary (so parse_encoded_memos ignores it).
        assert!(matches!(memo, Memo::Future(_)), "got {memo:?}");
    }

    #[test]
    fn arbitrary_memo_is_preserved() {
        // 0xFF leading byte: the wallet's own binary memos, the only class sync consumes.
        let bytes = memo_field(0xFF, 0x00);
        let memo = decode_memo_relaxed(&bytes).expect("arbitrary memo must decode");
        assert!(matches!(memo, Memo::Arbitrary(_)), "got {memo:?}");
    }

    #[test]
    fn valid_text_memo_decodes_as_text() {
        let mut bytes = [0u8; 512];
        bytes[..5].copy_from_slice(b"hello");
        let memo = decode_memo_relaxed(&bytes).expect("valid text memo must decode");
        assert!(matches!(memo, Memo::Text(_)), "got {memo:?}");
    }

    #[test]
    fn empty_memo_decodes_as_empty() {
        // 0xF6 followed by zeros is the canonical empty memo.
        let bytes = memo_field(0xF6, 0x00);
        let memo = decode_memo_relaxed(&bytes).expect("empty memo must decode");
        assert!(matches!(memo, Memo::Empty), "got {memo:?}");
    }

    mod shard_trees {
        use std::collections::BTreeSet;

        use incrementalmerkletree::{Marking, Position, Retention, frontier::Frontier};
        use orchard::tree::MerkleHashOrchard;
        use shardtree::store::{Checkpoint, ShardStore as _};
        use zcash_protocol::consensus::BlockHeight;

        use crate::wallet::{ShardTrees, TreeConflict};

        fn leaf(index: u8) -> MerkleHashOrchard {
            let mut bytes = [0; 32];
            bytes[0] = index + 1;
            MerkleHashOrchard::from_bytes(&bytes).unwrap()
        }

        fn height(height: u8) -> BlockHeight {
            BlockHeight::from_u32(height.into())
        }

        /// Trees with one orchard leaf in each block from height 1. The last block has a
        /// checkpoint, and the others have one if `every_block` is set. A leaf without a mark or
        /// a checkpoint is pruned.
        fn trees(
            leaves: impl IntoIterator<Item = MerkleHashOrchard>,
            marked: &[u8],
            every_block: bool,
        ) -> ShardTrees {
            let leaves: Vec<_> = leaves.into_iter().collect();
            let mut trees = ShardTrees::new();
            for (index, leaf) in (0u8..).zip(&leaves) {
                let is_marked = marked.contains(&index);
                let retention = if every_block || usize::from(index) == leaves.len() - 1 {
                    let marking = if is_marked {
                        Marking::Marked
                    } else {
                        Marking::None
                    };
                    Retention::Checkpoint {
                        id: height(index + 1),
                        marking,
                    }
                } else if is_marked {
                    Retention::Marked
                } else {
                    Retention::Ephemeral
                };
                trees.orchard.append(*leaf, retention).unwrap();
            }
            trees
        }

        fn chain(blocks: u8, marked: &[u8]) -> ShardTrees {
            trees((0..blocks).map(leaf), marked, false)
        }

        fn witness(trees: &ShardTrees, position: u8, at: u8) -> Vec<MerkleHashOrchard> {
            let position = Position::from(u64::from(position));
            let path = trees
                .orchard
                .witness_at_checkpoint_id(position, &height(at))
                .unwrap()
                .expect("the checkpoint is in the tree");
            path.path_elems().to_vec()
        }

        fn marked(trees: &ShardTrees) -> Vec<u64> {
            let positions = trees.orchard.marked_positions().unwrap();
            positions.into_iter().map(u64::from).collect()
        }

        #[test]
        fn merged_trees_have_the_witnesses_of_both() {
            let mut merged = chain(8, &[1]);
            merged.merge(chain(8, &[6])).unwrap();

            let reference = chain(8, &[1, 6]);
            assert_eq!(marked(&merged), [1, 6]);
            for position in [1, 6] {
                assert_eq!(
                    witness(&merged, position, 8),
                    witness(&reference, position, 8)
                );
            }
        }

        /// The shorter tree has no nodes for the last blocks, and the longer one has the first
        /// blocks only in a pruned node.
        #[test]
        fn tree_of_fewer_blocks_is_completed_in_both_sequences() {
            let reference = chain(8, &[1, 6]);
            for mut merged in [chain(4, &[1]), chain(8, &[6])] {
                let other = if marked(&merged) == [1] {
                    chain(8, &[6])
                } else {
                    chain(4, &[1])
                };
                merged.merge(other).unwrap();

                assert_eq!(marked(&merged), [1, 6]);
                for position in [1, 6] {
                    assert_eq!(
                        witness(&merged, position, 8),
                        witness(&reference, position, 8)
                    );
                }
                // the checkpoint of the shorter tree stays
                assert_eq!(witness(&merged, 1, 4), witness(&chain(4, &[1]), 1, 4));
            }
        }

        #[test]
        fn merge_changes_only_the_tree_that_has_data() {
            let mut merged = chain(8, &[1]);
            merged.merge(ShardTrees::new()).unwrap();
            assert_eq!(witness(&merged, 1, 8), witness(&chain(8, &[1]), 1, 8));

            let mut merged = ShardTrees::new();
            merged.merge(chain(8, &[1])).unwrap();
            assert_eq!(witness(&merged, 1, 8), witness(&chain(8, &[1]), 1, 8));
            assert_eq!(merged.sapling.marked_positions().unwrap(), BTreeSet::new());
        }

        /// A wallet with a late birthday has the notes before it only as hashes of whole shards,
        /// which are in the top part of the tree and in no shard.
        #[test]
        fn hashes_of_whole_shards_stay() {
            let first_of_second_shard = Position::from(1 << 16);
            let frontier = Frontier::from_parts(first_of_second_shard, leaf(0), vec![leaf(7)]);
            let mut late = ShardTrees::new();
            let tree = &mut late.orchard;
            tree.insert_frontier(frontier.unwrap(), Retention::Ephemeral)
                .unwrap();
            let checkpoint = Retention::Checkpoint {
                id: height(8),
                marking: Marking::Marked,
            };
            tree.append(leaf(1), checkpoint).unwrap();
            let note = first_of_second_shard + 1;
            let witness = |trees: &ShardTrees| {
                let path = trees.orchard.witness_at_checkpoint_id(note, &height(8));
                path.unwrap().unwrap().path_elems().to_vec()
            };
            let expected = witness(&late);
            assert_eq!(expected[16], leaf(7));

            let mut merged = ShardTrees::new();
            merged.merge(late).unwrap();
            assert_eq!(witness(&merged), expected);
        }

        #[test]
        fn trees_of_two_chains_are_refused() {
            let fork = (0..8).map(|index| leaf(if index == 5 { 99 } else { index }));
            let mut merged = chain(8, &[1]);
            let conflict = merged.merge(trees(fork, &[6], false));
            assert!(matches!(conflict, Err(TreeConflict::Node(_))));
        }

        #[test]
        fn checkpoints_with_two_tree_sizes_are_refused() {
            let mut other = chain(8, &[6]);
            let store = other.orchard.store_mut();
            store.remove_checkpoint(&height(8)).unwrap();
            let moved = Checkpoint::at_position(Position::from(6));
            store.add_checkpoint(height(8), moved).unwrap();

            let conflict = chain(8, &[1]).merge(other);
            assert_eq!(conflict, Err(TreeConflict::Checkpoint(height(8))));
        }

        /// A mark that a spend removed in one tree is removed in the merged tree when the
        /// checkpoint goes.
        #[test]
        fn removed_marks_of_both_checkpoints_stay() {
            let mut spent = chain(8, &[1]);
            let position = Position::from(1);
            assert!(
                spent
                    .orchard
                    .remove_mark(position, Some(&height(8)))
                    .unwrap()
            );

            let mut merged = chain(8, &[6]);
            merged.merge(spent).unwrap();
            let checkpoint = merged.orchard.store().get_checkpoint(&height(8)).unwrap();
            assert_eq!(
                checkpoint.unwrap().marks_removed(),
                &BTreeSet::from([position])
            );
        }

        #[test]
        fn truncate_goes_back_to_the_checkpoint_of_the_block() {
            let mut truncated = trees((0..8).map(leaf), &[1, 6], true);
            assert!(truncated.truncate(height(5)));

            let reference = trees((0..5).map(leaf), &[1], true);
            assert_eq!(marked(&truncated), [1]);
            assert_eq!(witness(&truncated, 1, 5), witness(&reference, 1, 5));
            let store = truncated.orchard.store();
            assert_eq!(store.max_checkpoint_id().unwrap(), Some(height(5)));
        }

        #[test]
        fn truncate_above_the_last_checkpoint_changes_nothing() {
            let mut truncated = chain(8, &[1]);
            assert!(truncated.truncate(height(8)));
            assert!(truncated.truncate(height(20)));
            assert_eq!(witness(&truncated, 1, 8), witness(&chain(8, &[1]), 1, 8));
        }

        #[test]
        fn truncate_fails_without_a_checkpoint_at_the_block() {
            assert!(!chain(8, &[1]).truncate(height(5)));
        }
    }
}
