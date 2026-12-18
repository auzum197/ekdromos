use zcash_primitives::transaction::{TxId, v7::BundleType};
use zcash_protocol::value::Zatoshis;

use pepper_sync::wallet::{
    IronwoodNote, OrchardNote, OutgoingNoteInterface, OutputId, OutputInterface, SaplingNote,
    TransparentCoin, WalletTransaction,
};

use super::WalletDb;
use super::error::{FeeError, SpendError};
use super::summary::data::{SendType, TransactionKind, WalletPool};
use crate::wallet::error::WalletError;

impl WalletDb {
    /// Gets all outputs of a given type spent in the given `transaction`.
    pub(super) fn find_spends<Op: OutputInterface>(
        &self,
        transaction: &WalletTransaction,
        fail_on_miss: bool,
    ) -> Result<Vec<&Op>, SpendError> {
        let spends = self
            .wallet_outputs::<Op>()
            .into_iter()
            .filter_map(|output| {
                output.spending_transaction().and_then(|txid| {
                    if txid == transaction.txid() {
                        let spend = Op::transaction_inputs(transaction)
                            .into_iter()
                            .find(|&input| output.spend_link() == Some(input.clone()));

                        if spend.is_none() {
                            return Some(Err(SpendError::IncorrectSpendingTransaction {
                                output_id: output.output_id(),
                                txid,
                            }));
                        }

                        Some(Ok(output))
                    } else {
                        None
                    }
                })
            })
            .collect::<Result<Vec<_>, SpendError>>()?;

        if fail_on_miss {
            let spend_links = spends
                .iter()
                .filter_map(|&spend| spend.spend_link())
                .collect::<Vec<_>>();

            for input in Op::transaction_inputs(transaction) {
                if !spend_links.contains(input) {
                    return Err(SpendError::SpendNotFound {
                        pool: Op::POOL_TYPE,
                        txid: transaction.txid(),
                        spend: format!("{input:?}"),
                    });
                }
            }
        }

        Ok(spends)
    }

    /// Calculate the fee for a transaction in the wallet.
    ///
    /// Fails if transparent spends are not found in the wallet.
    // TODO: write integration test
    pub fn calculate_transaction_fee(
        &self,
        transaction: &WalletTransaction,
    ) -> Result<Zatoshis, FeeError> {
        if transaction
            .unrecognized()
            .is_some_and(|parts| parts.has_type(BundleType::FEE))
        {
            return Err(FeeError::UnrecognizedFeeBundle(transaction.txid()));
        }
        Ok(transaction
            .transaction()
            .fee_paid(|outpoint| -> Result<Option<Zatoshis>, FeeError> {
                let outpoint = OutputId::from(outpoint);
                let prevout = self
                    .wallet_outputs::<TransparentCoin>()
                    .into_iter()
                    .find(|&output| output.output_id() == outpoint)
                    .ok_or(FeeError::SpendNotFound {
                        txid: transaction.txid(),
                        spend: format!("{outpoint:?}"),
                    })?;

                Ok(Some(
                    Zatoshis::from_u64(prevout.value()).expect("value converted from checked type"),
                ))
            })?
            .expect("fee should not be negative"))
    }

    /// Removes failed transaction with the given `txid` from the wallet.
    ///
    /// # Error
    ///
    /// Returns error if transaction is not `Failed` or does not exist in the wallet.
    pub fn remove_failed_transaction(&mut self, txid: TxId) -> Result<(), WalletError> {
        match self
            .chain
            .wallet_transactions
            .get(&txid)
            .map(|tx| tx.status().is_failed())
        {
            Some(true) => {
                self.chain.wallet_transactions.remove(&txid);
                self.mark_dirty();
                Ok(())
            }
            Some(false) => Err(WalletError::RemovalError),
            None => Err(WalletError::TransactionNotFound(txid)),
        }
    }

    /// Determine the kind of transaction from the current state of wallet data.
    pub(crate) fn transaction_kind(
        &self,
        transaction: &WalletTransaction,
    ) -> Result<TransactionKind, SpendError> {
        let transparent_spends = self.find_spends::<TransparentCoin>(transaction, false)?;
        let sapling_spends = self.find_spends::<SaplingNote>(transaction, false)?;
        let orchard_spends = self.find_spends::<OrchardNote>(transaction, false)?;
        let ironwood_spends = self.find_spends::<IronwoodNote>(transaction, false)?;
        let has_transparent_spends =
            !transparent_spends.is_empty() || self.spends_pq_coins(transaction.txid());

        if !has_transparent_spends
            && sapling_spends.is_empty()
            && orchard_spends.is_empty()
            && ironwood_spends.is_empty()
            && transaction.outgoing_sapling_notes().is_empty()
            && transaction.outgoing_orchard_notes().is_empty()
            && transaction.outgoing_ironwood_notes().is_empty()
        {
            Ok(TransactionKind::Received)
        } else if has_transparent_spends
            && !self.pays_other_pq_receivers(transaction)
            && sapling_spends.is_empty()
            && orchard_spends.is_empty()
            && ironwood_spends.is_empty()
            && transaction.outgoing_sapling_notes().is_empty()
            && transaction.outgoing_orchard_notes().is_empty()
            && transaction.outgoing_ironwood_notes().is_empty()
            && (!transaction.orchard_notes().is_empty()
                || !transaction.sapling_notes().is_empty()
                || !transaction.ironwood_notes().is_empty())
        {
            Ok(TransactionKind::Sent(SendType::Shield))
        } else if transaction
            .transaction()
            .transparent_bundle()
            .is_none_or(|bundle| bundle.vout.len() == transaction.transparent_coins().len())
            && !self.pays_other_pq_receivers(transaction)
            && transaction
                .outgoing_sapling_notes()
                .iter()
                .all(|outgoing_note| {
                    self.is_sapling_address_in_unified_addresses(&outgoing_note.note().recipient())
                        .is_some()
                        || outgoing_note.key_id().scope == zip32::Scope::Internal
                })
            && transaction
                .outgoing_orchard_notes()
                .iter()
                .all(|outgoing_note| {
                    self.is_orchard_address_in_unified_addresses(&outgoing_note.note().recipient())
                        .is_some()
                        || outgoing_note.key_id().scope == zip32::Scope::Internal
                })
            && transaction
                .outgoing_ironwood_notes()
                .iter()
                .all(|outgoing_note| {
                    self.is_orchard_address_in_unified_addresses(&outgoing_note.note().recipient())
                        .is_some()
                        || outgoing_note.key_id().scope == zip32::Scope::Internal
                })
        {
            // every output went back to the wallet: it is a move if value landed in a pool the
            // transaction did not spend from, named after the pool that gained the most
            match self
                .pools_moved_into(transaction)?
                .into_iter()
                .max_by_key(|(_, value)| *value)
            {
                Some((to, _)) => Ok(TransactionKind::Sent(SendType::PoolMove { to })),
                None => Ok(TransactionKind::Sent(SendType::SendToSelf)),
            }
        } else {
            Ok(TransactionKind::Sent(SendType::Send))
        }
    }

    /// The pools `transaction` spent the wallet's funds from.
    pub(crate) fn source_pools(
        &self,
        transaction: &WalletTransaction,
    ) -> Result<Vec<WalletPool>, SpendError> {
        let mut pools = Vec::new();
        if !self
            .find_spends::<TransparentCoin>(transaction, false)?
            .is_empty()
        {
            pools.push(WalletPool::Transparent);
        }
        if self.spends_pq_coins(transaction.txid()) {
            pools.push(WalletPool::PqTransparent);
        }
        if !self
            .find_spends::<SaplingNote>(transaction, false)?
            .is_empty()
        {
            pools.push(WalletPool::Sapling);
        }
        if !self
            .find_spends::<OrchardNote>(transaction, false)?
            .is_empty()
        {
            pools.push(WalletPool::Orchard);
        }
        if !self
            .find_spends::<IronwoodNote>(transaction, false)?
            .is_empty()
        {
            pools.push(WalletPool::Ironwood);
        }
        Ok(pools)
    }

    /// The pools `transaction` moved the wallet's value into, each with the value it gained.
    pub(crate) fn pools_moved_into(
        &self,
        transaction: &WalletTransaction,
    ) -> Result<Vec<(WalletPool, u64)>, SpendError> {
        let received = [
            (
                WalletPool::Transparent,
                transaction.total_output_value::<TransparentCoin>(),
            ),
            (
                WalletPool::PqTransparent,
                self.pq_value_received(transaction),
            ),
            (
                WalletPool::Sapling,
                transaction.total_output_value::<SaplingNote>(),
            ),
            (
                WalletPool::Orchard,
                transaction.total_output_value::<OrchardNote>(),
            ),
            (
                WalletPool::Ironwood,
                transaction.total_output_value::<IronwoodNote>(),
            ),
        ];
        Ok(pools_gaining_value(
            &self.source_pools(transaction)?,
            &received,
        ))
    }
}

/// The pools that received value without being spent from. A zero-value output is padding and
/// moves nothing, so it does not count.
pub(crate) fn pools_gaining_value(
    sources: &[WalletPool],
    received: &[(WalletPool, u64)],
) -> Vec<(WalletPool, u64)> {
    received
        .iter()
        .copied()
        .filter(|(pool, value)| *value > 0 && !sources.contains(pool))
        .collect()
}

#[cfg(test)]
mod pool_tests {
    use super::pools_gaining_value;
    use crate::wallet::summary::data::WalletPool;

    #[test]
    fn orchard_into_ironwood_is_a_move_and_the_zero_padding_is_not() {
        // the shape of a real mainnet transaction: 0.0102 ZEC of Orchard spent, 0.01 ZEC to
        // the wallet's own Ironwood address, and a zero-value Orchard output as padding
        let received = [(WalletPool::Orchard, 0), (WalletPool::Ironwood, 1_000_000)];
        assert_eq!(
            pools_gaining_value(&[WalletPool::Orchard], &received),
            vec![(WalletPool::Ironwood, 1_000_000)]
        );
    }

    #[test]
    fn staying_in_the_spent_pool_moves_nothing() {
        let received = [(WalletPool::Ironwood, 500), (WalletPool::Sapling, 0)];
        assert!(pools_gaining_value(&[WalletPool::Ironwood], &received).is_empty());
    }

    #[test]
    fn change_back_to_a_spent_pool_is_not_a_move() {
        // partial move: sapling spent, some lands in Ironwood, the rest returns to Sapling
        let received = [(WalletPool::Sapling, 600), (WalletPool::Ironwood, 400)];
        assert_eq!(
            pools_gaining_value(&[WalletPool::Sapling], &received),
            vec![(WalletPool::Ironwood, 400)]
        );
    }

    #[test]
    fn transparent_into_post_quantum_is_a_move() {
        let received = [
            (WalletPool::Transparent, 600),
            (WalletPool::PqTransparent, 400),
        ];
        assert_eq!(
            pools_gaining_value(&[WalletPool::Transparent], &received),
            vec![(WalletPool::PqTransparent, 400)]
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
    use ekdromos_common::status::ConfirmationStatus;
    use pepper_sync::wallet::WalletTransaction;
    use zcash_primitives::transaction::TxId;

    use crate::{
        config::{Birthday, ChainType, WalletConfig},
        testutils::default_test_wallet_settings,
        wallet::{WalletDb, disk::WalletSerializer, error::WalletError},
    };

    fn test_wallet() -> WalletDb {
        WalletDb::new(
            ChainType::Mainnet,
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: HOSPITAL_MUSEUM_SEED.to_string(),
                no_of_accounts: 1.try_into().unwrap(),
                birthday: Birthday::Height(419_200),
                wallet_settings: default_test_wallet_settings(),
            },
        )
        .unwrap()
    }

    #[test]
    fn remove_failed_transaction_not_found() {
        let mut wallet = test_wallet();
        let txid = TxId::from_bytes([0u8; 32]);

        let result = wallet.remove_failed_transaction(txid);

        assert!(matches!(result, Err(WalletError::TransactionNotFound(id)) if id == txid));
    }

    #[test]
    fn remove_failed_transaction_not_failed() {
        let mut wallet = test_wallet();
        let txid = TxId::from_bytes([1u8; 32]);
        let status = ConfirmationStatus::Calculated(1.into());
        wallet
            .chain
            .wallet_transactions
            .insert(txid, WalletTransaction::new_for_test(txid, status));

        let result = wallet.remove_failed_transaction(txid);

        assert!(matches!(result, Err(WalletError::RemovalError)));
        assert!(wallet.chain.wallet_transactions.contains_key(&txid));
    }

    #[test]
    fn remove_failed_transaction_success() {
        let mut wallet = test_wallet();
        let txid = TxId::from_bytes([2u8; 32]);
        let status = ConfirmationStatus::Failed(1.into());
        wallet
            .chain
            .wallet_transactions
            .insert(txid, WalletTransaction::new_for_test(txid, status));

        let mut serializer = WalletSerializer::new(None).unwrap();
        serializer.serialize_changes(&wallet).unwrap();
        let result = wallet.remove_failed_transaction(txid);

        assert!(result.is_ok());
        assert!(!wallet.chain.wallet_transactions.contains_key(&txid));
        assert!(serializer.serialize_changes(&wallet).unwrap().is_some());
    }
}
