//! Balance methods and types for `crate::wallet::WalletDb`.

use pepper_sync::keys::WalletAccountId;
use pepper_sync::wallet::{
    IronwoodNote, KeyIdInterface, NoteInterface, OrchardNote, OutputInterface, SaplingNote,
    TransparentCoin, WalletTransaction,
};
use zcash_client_backend::data_api::WalletRead;
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
use zcash_protocol::{PoolType, value::Zatoshis};

use crate::utils;

use super::{
    WalletDb,
    error::{BalanceError, KeyError},
    keys::unified::UnifiedKeyStore,
};

/// Minimum number of confirmations required for transparent coinbase outputs.
/// Per Zcash consensus rules (ZIP-213), transparent coinbase outputs cannot be
/// spent until they are 100 blocks deep.
const COINBASE_MATURITY: u32 = 100;

/// Unspent pool balances for a wallet account, excluding dust.
///
/// A field is `None` when the account lacks view capability for that pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBalance {
    pub confirmed_orchard_balance: Option<Zatoshis>,
    pub unconfirmed_orchard_balance: Option<Zatoshis>,
    pub total_orchard_balance: Option<Zatoshis>,

    pub confirmed_ironwood_balance: Option<Zatoshis>,
    pub unconfirmed_ironwood_balance: Option<Zatoshis>,
    pub total_ironwood_balance: Option<Zatoshis>,

    pub confirmed_sapling_balance: Option<Zatoshis>,
    pub unconfirmed_sapling_balance: Option<Zatoshis>,
    pub total_sapling_balance: Option<Zatoshis>,

    pub confirmed_transparent_balance: Option<Zatoshis>,
    pub unconfirmed_transparent_balance: Option<Zatoshis>,
    pub total_transparent_balance: Option<Zatoshis>,
}

impl std::fmt::Display for AccountBalance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[
    confirmed_orchard_balance: {}
    unconfirmed_orchard_balance: {}
    total_orchard_balance: {}

    confirmed_ironwood_balance: {}
    unconfirmed_ironwood_balance: {}
    total_ironwood_balance: {}

    confirmed_sapling_balance: {}
    unconfirmed_sapling_balance: {}
    total_sapling_balance: {}

    confirmed_transparent_balance: {}
    unconfirmed_transparent_balance: {}
    total_transparent_balance: {}
]",
            self.confirmed_orchard_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.unconfirmed_orchard_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.total_orchard_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.confirmed_ironwood_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.unconfirmed_ironwood_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.total_ironwood_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.confirmed_sapling_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.unconfirmed_sapling_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.total_sapling_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.confirmed_transparent_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.unconfirmed_transparent_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
            self.total_transparent_balance
                .map_or("no view capability".to_string(), |zats| {
                    format_zatoshis(zats)
                }),
        )
    }
}

fn format_zatoshis(zatoshis: Zatoshis) -> String {
    let zats = zatoshis.into_u64().to_string();
    let digits: Vec<char> = zats.chars().rev().collect();
    let mut formatted = String::new();

    for (index, digit) in digits.iter().enumerate() {
        if index > 0 && index % 3 == 0 {
            formatted.push('_');
        }
        formatted.push(*digit);
    }

    formatted.chars().rev().collect()
}

impl WalletDb {
    /// Returns whether the output is mature enough to count in balances (enforces coinbase maturity for transparent outputs).
    fn is_transparent_output_mature<Op: OutputInterface>(
        &self,
        transaction: &WalletTransaction,
    ) -> bool {
        if Op::POOL_TYPE != PoolType::Transparent {
            return true;
        }

        let is_coinbase = transaction
            .transaction()
            .transparent_bundle()
            .is_some_and(|bundle| bundle.is_coinbase());

        if is_coinbase {
            let current_height = self
                .chain
                .sync_state
                .last_known_chain_height()
                .unwrap_or(self.birthday());
            let tx_height = transaction.status().get_height();

            let current_height_u32: u32 = current_height.into();
            let tx_height_u32: u32 = tx_height.into();

            if current_height_u32 < tx_height_u32 {
                return false;
            }

            let confirmations = current_height_u32 - tx_height_u32;
            confirmations >= COINBASE_MATURITY
        } else {
            true
        }
    }

    pub fn account_balance(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<AccountBalance, BalanceError> {
        let account_id = account_id.into();
        let confirmed_orchard_balance =
            match self.confirmed_balance_excluding_dust::<OrchardNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let unconfirmed_orchard_balance =
            match self.unconfirmed_balance_excluding_dust::<OrchardNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let total_orchard_balance =
            confirmed_orchard_balance.and_then(|confirmed| unconfirmed_orchard_balance + confirmed);

        let confirmed_ironwood_balance =
            match self.confirmed_balance_excluding_dust::<IronwoodNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let unconfirmed_ironwood_balance =
            match self.unconfirmed_balance_excluding_dust::<IronwoodNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let total_ironwood_balance = confirmed_ironwood_balance
            .and_then(|confirmed| unconfirmed_ironwood_balance + confirmed);

        let confirmed_sapling_balance =
            match self.confirmed_balance_excluding_dust::<SaplingNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let unconfirmed_sapling_balance =
            match self.unconfirmed_balance_excluding_dust::<SaplingNote>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let total_sapling_balance =
            confirmed_sapling_balance.and_then(|confirmed| unconfirmed_sapling_balance + confirmed);

        let confirmed_transparent_balance =
            match self.confirmed_balance_excluding_dust::<TransparentCoin>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let unconfirmed_transparent_balance =
            match self.unconfirmed_balance_excluding_dust::<TransparentCoin>(account_id) {
                Ok(zats) => Some(zats),
                Err(BalanceError::KeyError(KeyError::NoViewCapability)) => None,
                Err(e) => return Err(e),
            };
        let total_transparent_balance = confirmed_transparent_balance
            .and_then(|confirmed| unconfirmed_transparent_balance + confirmed);

        Ok(AccountBalance {
            confirmed_orchard_balance,
            unconfirmed_orchard_balance,
            total_orchard_balance,
            confirmed_ironwood_balance,
            unconfirmed_ironwood_balance,
            total_ironwood_balance,
            confirmed_sapling_balance,
            unconfirmed_sapling_balance,
            total_sapling_balance,
            confirmed_transparent_balance,
            unconfirmed_transparent_balance,
            total_transparent_balance,
        })
    }

    /// Fails if the keys of `account_id` cannot view the pool of `Op`. An account that only watches
    /// transparent addresses has no keys and can view the transparent pool.
    fn check_view_capability<Op: OutputInterface>(
        &self,
        account_id: WalletAccountId,
    ) -> Result<(), KeyError> {
        let has_capability = match self.account_keys(account_id) {
            Some(UnifiedKeyStore::Spend(_)) => true,
            Some(UnifiedKeyStore::View(ufvk)) => match Op::POOL_TYPE {
                PoolType::Transparent => ufvk.p2pkh().is_some(),
                PoolType::SAPLING => ufvk.sapling().is_some(),
                // Ironwood outputs are viewed with the orchard key material.
                PoolType::ORCHARD | PoolType::IRONWOOD => ufvk.orchard().is_some(),
            },
            Some(UnifiedKeyStore::Empty) => false,
            None if !self.watches_transparent_addresses(account_id) => {
                return Err(KeyError::NoAccountKeys);
            }
            None => Op::POOL_TYPE == PoolType::Transparent,
        };
        has_capability
            .then_some(())
            .ok_or(KeyError::NoViewCapability)
    }

    fn watches_transparent_addresses(&self, account_id: WalletAccountId) -> bool {
        let mut addresses = self.transparent_address_entries();
        addresses.any(|(id, _)| id.account_id() == account_id)
    }

    /// Returns the total balance of unspent outputs for a pool and `account_id` matching `filter_function`.
    pub fn get_filtered_balance<Op, F>(
        &self,
        filter_function: F,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
        F: Fn(&Op, &WalletTransaction) -> bool,
    {
        let account_id = account_id.into();
        self.check_view_capability::<Op>(account_id)?;

        Ok(utils::conversion::zatoshis_from_u64(
            self.chain
                .wallet_transactions
                .values()
                .fold(0, |acc, transaction| {
                    acc + Op::transaction_outputs(transaction)
                        .iter()
                        .filter(|&output| {
                            filter_function(output, transaction)
                                && output.spending_transaction().is_none()
                                && output.key_id().account_id() == account_id
                        })
                        .map(pepper_sync::wallet::OutputInterface::value)
                        .sum::<u64>()
                }),
        )?)
    }

    /// Returns the total balance of unspent outputs for a pool and `account_id` matching mutable `filter_function`.
    pub fn get_filtered_balance_mut<Op, F>(
        &self,
        mut filter_function: F,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
        F: FnMut(&Op, &WalletTransaction) -> bool,
    {
        let account_id = account_id.into();
        self.check_view_capability::<Op>(account_id)?;

        Ok(utils::conversion::zatoshis_from_u64(
            self.chain
                .wallet_transactions
                .values()
                .fold(0, |acc, transaction| {
                    acc + Op::transaction_outputs(transaction)
                        .iter()
                        .filter(|&output| {
                            filter_function(output, transaction)
                                && output.spending_transaction().is_none()
                                && output.key_id().account_id() == account_id
                        })
                        .map(pepper_sync::wallet::OutputInterface::value)
                        .sum::<u64>()
                }),
        )?)
    }

    /// Returns the total balance of confirmed unspent outputs for a pool and `account_id`.
    pub fn confirmed_balance<Op>(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
    {
        let account_id = account_id.into();
        self.get_filtered_balance::<Op, _>(
            |_output, transaction: &WalletTransaction| {
                transaction.status().is_confirmed()
                    && self.is_transparent_output_mature::<Op>(transaction)
            },
            account_id,
        )
    }

    /// Returns the total balance of confirmed unspent outputs for a pool and `account_id`,
    /// excluding dust (at or below the marginal fee).
    pub fn confirmed_balance_excluding_dust<Op>(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
    {
        let account_id = account_id.into();
        self.get_filtered_balance::<Op, _>(
            |output, transaction: &WalletTransaction| {
                Op::value(output) > MARGINAL_FEE.into_u64()
                    && transaction.status().is_confirmed()
                    && self.is_transparent_output_mature::<Op>(transaction)
            },
            account_id,
        )
    }

    /// Returns the total balance of pending unspent outputs for a pool and `account_id`.
    pub fn unconfirmed_balance<Op>(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
    {
        let account_id = account_id.into();
        self.get_filtered_balance::<Op, _>(
            |_, transaction: &WalletTransaction| transaction.status().is_pending(),
            account_id,
        )
    }

    /// Returns the total balance of pending unspent outputs for a pool and `account_id`,
    /// excluding dust (at or below the marginal fee).
    pub fn unconfirmed_balance_excluding_dust<Op>(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Zatoshis, BalanceError>
    where
        Op: OutputInterface,
    {
        let account_id = account_id.into();
        self.get_filtered_balance::<Op, _>(
            |note, transaction: &WalletTransaction| {
                Op::value(note) > MARGINAL_FEE.into_u64() && transaction.status().is_pending()
            },
            account_id,
        )
    }

    /// Returns the total balance of spendable notes for a shielded pool and `account_id`.
    ///
    /// Includes confirmed, non-dust (above the marginal fee), witnessable, confirmed-unspent notes
    /// meeting the wallet's minimum confirmations. Setting `include_potentially_spent_notes` relaxes
    /// the confirmed-unspent check when sync is incomplete.
    pub fn spendable_balance<N>(
        &self,
        account_id: impl Into<WalletAccountId>,
        include_potentially_spent_notes: bool,
    ) -> Result<Zatoshis, BalanceError>
    where
        N: NoteInterface,
    {
        let account_id = account_id.into();
        let Some(spend_horizon) = self.spend_horizon(false) else {
            return Ok(Zatoshis::ZERO);
        };
        let Some((_, anchor_height)) = self
            .get_target_and_anchor_heights(self.wallet_settings.min_confirmations)
            .expect("infallible")
        else {
            return Ok(Zatoshis::ZERO);
        };

        let spendable_balance = self.get_filtered_balance::<N, _>(
            |note, transaction: &WalletTransaction| {
                N::value(note) > MARGINAL_FEE.into_u64()
                    && transaction.status().is_confirmed()
                    && transaction.status().get_height() <= anchor_height
                    && note.position().is_some()
                    && self.can_build_witness::<N>(transaction.status().get_height(), anchor_height)
                    && (include_potentially_spent_notes
                        || self.note_spends_confirmed(
                            account_id.wallet_id,
                            transaction.status().get_height(),
                            spend_horizon,
                            note.refetch_nullifier_ranges(),
                        ))
            },
            account_id,
        )?;

        Ok(spendable_balance)
    }

    /// Returns the total spendable balance across all shielded pools for `account_id`.
    ///
    /// See [`Self::spendable_balance`] for spendability criteria.
    pub fn shielded_spendable_balance(
        &self,
        account_id: impl Into<WalletAccountId>,
        include_potentially_spent_notes: bool,
    ) -> Result<Zatoshis, BalanceError> {
        let account_id = account_id.into();
        let orchard_balance = match self
            .spendable_balance::<OrchardNote>(account_id, include_potentially_spent_notes)
        {
            Ok(zats) => Ok(zats),
            Err(BalanceError::KeyError(KeyError::NoViewCapability)) => Ok(Zatoshis::ZERO),
            Err(e) => Err(e),
        }?;
        let ironwood_balance = match self
            .spendable_balance::<IronwoodNote>(account_id, include_potentially_spent_notes)
        {
            Ok(zats) => Ok(zats),
            Err(BalanceError::KeyError(KeyError::NoViewCapability)) => Ok(Zatoshis::ZERO),
            Err(e) => Err(e),
        }?;
        let sapling_balance = match self
            .spendable_balance::<SaplingNote>(account_id, include_potentially_spent_notes)
        {
            Ok(zats) => Ok(zats),
            Err(BalanceError::KeyError(KeyError::NoViewCapability)) => Ok(Zatoshis::ZERO),
            Err(e) => Err(e),
        }?;

        (orchard_balance + ironwood_balance)
            .and_then(|shielded| shielded + sapling_balance)
            .ok_or(BalanceError::Overflow)
    }
}
