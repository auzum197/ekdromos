//! All things needed to create, manaage, and use notes

use pepper_sync::keys::KeyringAccountId;
use pepper_sync::wallet::KeyIdInterface;
use shardtree::store::ShardStore;
use zcash_primitives::transaction::TxId;
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
use zcash_protocol::PoolType;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;

use super::LightWallet;
use super::error::WalletError;
use ekdromos_common::status::ConfirmationStatus;
use pepper_sync::wallet::NoteInterface;
use pepper_sync::wallet::OutputId;
use pepper_sync::wallet::OutputInterface;
use pepper_sync::wallet::TransparentCoin;
use pepper_sync::wallet::WalletTransaction;
use query::OutputQuery;
use query::OutputSpendStatusQuery;

pub mod query;

/// Output reference.
///
/// Identifier with pool type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutputRef {
    output_id: OutputId,
    pool_type: PoolType,
}

impl OutputRef {
    #[must_use]
    pub fn new(output_id: OutputId, pool_type: PoolType) -> Self {
        OutputRef {
            output_id,
            pool_type,
        }
    }

    #[must_use]
    pub fn output_id(&self) -> OutputId {
        self.output_id
    }

    #[must_use]
    pub fn txid(&self) -> TxId {
        self.output_id.txid()
    }

    #[must_use]
    pub fn output_index(&self) -> u32 {
        self.output_id.output_index()
    }

    #[must_use]
    pub fn pool_type(&self) -> PoolType {
        self.pool_type
    }
}

impl std::fmt::Display for OutputRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{
                output id: {}
                pool type: {}
            }}",
            self.output_id, self.pool_type
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpendStatus {
    Unspent,
    /// Output is pending spent.
    /// The transaction consuming this output has been calculated.
    CalculatedSpent(TxId),
    /// Output is pending spent.
    /// The transaction consuming this output has been transmitted.
    TransmittedSpent(TxId),
    /// Output is pending spent.
    /// The transaction consuming this output has been detected in the mempool.
    MempoolSpent(TxId),
    /// Output is spent.
    /// The transaction consuming this output is confirmed.
    Spent(TxId),
}

impl SpendStatus {
    #[must_use]
    pub fn is_unspent(&self) -> bool {
        matches!(self, Self::Unspent)
    }

    #[must_use]
    pub fn is_pending_spent(&self) -> bool {
        matches!(self, Self::CalculatedSpent(_))
            || matches!(self, Self::TransmittedSpent(_))
            || matches!(self, Self::MempoolSpent(_))
    }
    #[must_use]
    pub fn is_confirmed_spent(&self) -> bool {
        matches!(self, Self::Spent(_))
    }
}

impl std::fmt::Display for SpendStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpendStatus::Unspent => write!(f, "unspent"),
            SpendStatus::CalculatedSpent(txid) => write!(f, "calculated spent in {txid}"),
            SpendStatus::TransmittedSpent(txid) => write!(f, "transmitted spent in {txid}"),
            SpendStatus::MempoolSpent(txid) => write!(f, "mempool spent in {txid}"),
            SpendStatus::Spent(txid) => write!(f, "confirmed spent in {txid}"),
        }
    }
}

impl LightWallet {
    /// Returns the transaction the given `output` belongs to.
    pub fn output_transaction(&self, output: &impl OutputInterface) -> &WalletTransaction {
        self.chain
            .wallet_transactions
            .get(&output.output_id().txid())
            .expect("transaction should exist in the wallet")
    }

    pub fn output_spend_status(&self, output: &impl OutputInterface) -> SpendStatus {
        if let Some(txid) = output.spending_transaction() {
            match self
                .chain
                .wallet_transactions
                .get(&txid)
                .expect("transaction should exist in the wallet")
                .status()
            {
                ConfirmationStatus::Calculated(_) => SpendStatus::CalculatedSpent(txid),
                ConfirmationStatus::Transmitted(_) => SpendStatus::TransmittedSpent(txid),
                ConfirmationStatus::Mempool(_) => SpendStatus::MempoolSpent(txid),
                ConfirmationStatus::Confirmed(_) => SpendStatus::Spent(txid),
                ConfirmationStatus::Failed(_) => SpendStatus::Unspent,
            }
        } else {
            SpendStatus::Unspent
        }
    }

    /// Gets all outputs of a given type in the wallet.
    #[must_use]
    pub fn wallet_outputs<Op: OutputInterface>(&self) -> Vec<&Op> {
        self.chain
            .wallet_transactions
            .values()
            .flat_map(|transaction| Op::transaction_outputs(transaction))
            .collect()
    }

    /// Sum the values of all outputs in the wallet which match the given `query`.
    #[must_use]
    pub fn sum_queried_output_values(&self, query: OutputQuery) -> u64 {
        self.chain
            .wallet_transactions
            .values()
            .fold(0, |acc, transaction| {
                acc + self.sum_queried_transaction_output_values(transaction, query)
            })
    }

    /// Sum the values of all outputs in the `transaction` which match the given `query`.
    #[must_use]
    pub fn sum_queried_transaction_output_values(
        &self,
        transaction: &WalletTransaction,
        query: OutputQuery,
    ) -> u64 {
        let mut sum = 0;
        if query.transparent() {
            for output in transaction.transparent_coins() {
                if self.query_output_spend_status(query.spend_status, output) {
                    sum += output.value();
                }
            }
        }
        if query.sapling() {
            for output in transaction.sapling_notes() {
                if self.query_output_spend_status(query.spend_status, output) {
                    sum += output.value();
                }
            }
        }
        if query.orchard() {
            for output in transaction.orchard_notes() {
                if self.query_output_spend_status(query.spend_status, output) {
                    sum += output.value();
                }
            }
        }
        if query.ironwood() {
            for output in transaction.ironwood_notes() {
                if self.query_output_spend_status(query.spend_status, output) {
                    sum += output.value();
                }
            }
        }
        sum
    }

    /// Returns `true` if `output` spend status matches the `query`. Otherwise, returns `false`.
    fn query_output_spend_status(
        &self,
        query: OutputSpendStatusQuery,
        output: &impl OutputInterface,
    ) -> bool {
        if let Some(txid) = output.spending_transaction() {
            match self
                .chain
                .wallet_transactions
                .get(&txid)
                .expect("transaction should exist in the wallet")
                .status()
            {
                ConfirmationStatus::Confirmed(_) => query.spent,
                _confirmation_pending if query.pending_spent => true,
                _ => false,
            }
        } else {
            query.unspent
        }
    }

    /// Returns all spendable notes of the specified shielded pool and `account` confirmed at or below `anchor_height`.
    ///
    /// Any notes with output IDs in `exclude` will not be returned.
    /// Any notes without a nullifier or commitment tree position will not be returned.
    /// Any notes that the wallet cannot construct a witness for with the current sync state will not be returned.
    /// If `include_potentially_spent_notes` is `true`, notes will be included even if the wallet's current sync state
    /// cannot guarantee the notes are unspent.
    #[allow(clippy::result_large_err)]
    pub(crate) fn spendable_notes<'a, N: NoteInterface>(
        &'a self,
        anchor_height: BlockHeight,
        exclude: &'a [OutputId],
        account: KeyringAccountId,
        include_potentially_spent_notes: bool,
    ) -> Result<Vec<&'a N>, WalletError> {
        let Some(spend_horizon) = self.spend_horizon(false) else {
            return Err(WalletError::NoSyncData);
        };
        if self
            .chain
            .shard_trees
            .orchard
            .store()
            .get_checkpoint(&anchor_height)
            .expect("infallible")
            .is_none()
        {
            return Err(WalletError::CheckpointNotFound {
                shielded_protocol: ShieldedPool::Orchard,
                height: anchor_height,
            });
        }
        if self
            .chain
            .shard_trees
            .sapling
            .store()
            .get_checkpoint(&anchor_height)
            .expect("infallible")
            .is_none()
        {
            return Err(WalletError::CheckpointNotFound {
                shielded_protocol: ShieldedPool::Sapling,
                height: anchor_height,
            });
        }
        if self
            .chain
            .shard_trees
            .ironwood
            .store()
            .get_checkpoint(&anchor_height)
            .expect("infallible")
            .is_none()
        {
            return Err(WalletError::CheckpointNotFound {
                shielded_protocol: ShieldedPool::Ironwood,
                height: anchor_height,
            });
        }

        Ok(self
            .chain
            .wallet_transactions
            .values()
            .flat_map(|transaction| {
                if transaction
                    .status()
                    .is_confirmed_before_or_at(&anchor_height)
                {
                    N::transaction_outputs(transaction)
                        .iter()
                        .filter(move |&note| {
                            note.spending_transaction().is_none()
                                && note.nullifier().is_some()
                                && note.position().is_some()
                                && self.can_build_witness::<N>(
                                    transaction.status().get_height(),
                                    anchor_height,
                                )
                                && !exclude.contains(&note.output_id())
                                && note.key_id().account_id() == account
                                && (include_potentially_spent_notes
                                    || self.note_spends_confirmed(
                                        account.keyring_id,
                                        transaction.status().get_height(),
                                        spend_horizon,
                                        note.refetch_nullifier_ranges(),
                                    ))
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                }
            })
            .collect())
    }

    /// Returns all spendable transparent coins confirmed at or below `target_height`.
    ///
    /// Any coins from a coinbase transaction will not be returned without 100 additional confirmations.
    pub(crate) fn spendable_transparent_coins(
        &self,
        target_height: BlockHeight,
        allow_zero_conf_shielding: bool,
        include_potentially_spent_coins: bool,
    ) -> Vec<&TransparentCoin> {
        // TODO: add support for zero conf shielding
        assert!(
            !allow_zero_conf_shielding,
            "zero conf shielding not currently supported!"
        );

        let Some(spend_horizon) = self.spend_horizon(true) else {
            return Vec::new();
        };

        self.chain
            .wallet_transactions
            .values()
            .flat_map(|transaction| {
                let additional_confirmations = transaction
                    .transaction()
                    .transparent_bundle()
                    .map_or(0, |bundle| if bundle.is_coinbase() { 100 } else { 0 });

                if transaction
                    .status()
                    .is_confirmed_before_or_at(&(target_height - additional_confirmations))
                {
                    TransparentCoin::transaction_outputs(transaction)
                        .iter()
                        .filter(move |&coin| {
                            coin.spending_transaction().is_none()
                                && if include_potentially_spent_coins {
                                    true
                                } else {
                                    // checks all ranges with `FoundNote` priority or higher above the coin height are
                                    // scanned as all relevant transactions containing transparent spends are known and
                                    // targetted before scanning begins.
                                    transaction.status().get_height() >= spend_horizon
                                        && !self
                                            .chain
                                            .pending_keyrings
                                            .contains_key(&coin.key_id().account_id().keyring_id)
                                }
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect()
    }

    /// Selects spendable notes for a given pool and `account` confirmed at or below `anchor_height` up to the total
    /// value of `remaining_value_needed`.
    ///
    /// Selects notes with smallest value that satisfies the target value, without creating dust as change. Otherwise,
    /// selects the note with the largest value and repeats.
    #[allow(clippy::result_large_err)]
    pub(crate) fn select_spendable_notes_by_pool<'a, N: NoteInterface>(
        &'a self,
        remaining_value_needed: &mut RemainingNeeded,
        anchor_height: BlockHeight,
        exclude: &'a [OutputId],
        account: KeyringAccountId,
        include_potentially_spent_notes: bool,
    ) -> Result<Vec<&'a N>, WalletError> {
        let target_value = match remaining_value_needed {
            RemainingNeeded::Positive(value) => *value,
            RemainingNeeded::GracelessChangeAmount(_) => return Ok(Vec::new()),
        };

        let mut selected_notes: Vec<&'a N> = Vec::new();
        let mut unselected_notes = self.spendable_notes::<N>(
            anchor_height,
            exclude,
            account,
            include_potentially_spent_notes,
        )?;
        unselected_notes.sort_by_key(|&output| output.value());
        let dust_index =
            unselected_notes.partition_point(|output| output.value() <= MARGINAL_FEE.into_u64());
        let _dust_notes = unselected_notes.drain(..dust_index).collect::<Vec<_>>();
        let mut unselected_note_index = 0;
        let mut total_selected_note_value: Zatoshis;

        loop {
            // if no unselected notes are available, return the currently selected notes even if the target value has not been reached
            if unselected_notes.is_empty() {
                break;
            }
            // update target value for further note selection
            total_selected_note_value = Zatoshis::from_u64(
                selected_notes
                    .iter()
                    .fold(0, |acc, output: &&N| acc + output.value()),
            )?;

            *remaining_value_needed =
                calculate_remaining_needed(target_value, total_selected_note_value);

            let updated_target_value = match remaining_value_needed {
                RemainingNeeded::Positive(updated_target_value) => updated_target_value.into_u64(),
                RemainingNeeded::GracelessChangeAmount(_change) => {
                    break;
                }
            };

            if let Some(&smallest_unselected) = unselected_notes.get(unselected_note_index) {
                // select a note to test if it has enough value to complete the transaction without creating dust as change
                if smallest_unselected.value() > updated_target_value + MARGINAL_FEE.into_u64() {
                    selected_notes.push(smallest_unselected);
                    unselected_notes.remove(unselected_note_index);
                } else {
                    // this note is not big enough. try the next
                    unselected_note_index += 1;
                }
            } else {
                // the iterator went off the end of the vector without finding a note big enough to complete the transaction
                // add the biggest note and reset the iteration
                selected_notes.push(unselected_notes.pop().expect("should be nonempty"));
                unselected_note_index = 0;
            }
        }

        Ok(selected_notes)
    }
}

pub(crate) enum RemainingNeeded {
    Positive(Zatoshis),
    GracelessChangeAmount(Zatoshis),
}

/// Calculate remaining difference between target and selected.
/// There are two mutually exclusive cases:
///    (Change) There's no more needed so we've selected 0 or more change
///    (Positive) We need > 0 more value.
/// The (Change) case signals a break in the note selection where this helper is called.
fn calculate_remaining_needed(target_value: Zatoshis, selected_value: Zatoshis) -> RemainingNeeded {
    if let Some(amount) = target_value - selected_value {
        if amount == Zatoshis::ZERO {
            // Case (Change) target_value == total_selected_value
            RemainingNeeded::GracelessChangeAmount(Zatoshis::ZERO)
        } else {
            // Case (Positive) target_value > total_selected_value
            RemainingNeeded::Positive(amount)
        }
    } else {
        // Case (Change) target_value < total_selected_value
        // Return the non-zero change quantity
        RemainingNeeded::GracelessChangeAmount(
            (selected_value - target_value).expect("This is guaranteed positive"),
        )
    }
}
