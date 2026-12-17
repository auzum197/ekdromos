//! Post-quantum transparent funds of [`LightWallet`].

use ekdromos_common::pq::{
    ChangedReceiver, EXTERNAL_WINDOW, PqCoin, PqKeyId, PqLedger, PqReceiver, PqReceiverError,
    PqViewingKeyError, decode_viewing_key, encode_viewing_key, external_receivers,
};
use pepper_sync::wallet::{OutputId, WalletTransaction};
use secrecy::SecretVec;
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{TxId, v7::pq_output_index};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    value::{BalanceError, Zatoshis},
};
use zip32::AccountId;

use super::{
    LightWallet,
    keys::unified::{Revision, WalletUnifiedAddress, WalletUnifiedAddressId},
    output::SpendStatus,
    summary::data::{BasicPqCoinSummary, OutgoingPqCoinSummary, PqCoinSummary},
};

/// The post-quantum transparent balance of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqBalance {
    /// Sum of the unspent coins up to `scanned_height`.
    pub unspent: Zatoshis,
    /// The last block that the balance includes. `None` before the first scan. It stays below
    /// the chain tip if the server has no post-quantum data.
    pub scanned_height: Option<BlockHeight>,
}

/// An address for post-quantum transparent payments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqReceiveAddress {
    /// The key of the only receiver of `address`.
    pub key_id: PqKeyId,
    /// The address, which has the prefix `tu`.
    pub address: UnifiedAddress,
    /// A payment to the address is on the chain. If not, the address can still be known to
    /// others.
    pub is_used: bool,
}

/// A post-quantum address or viewing key is not available.
#[derive(Debug, thiserror::Error)]
pub enum PqKeyError {
    /// The wallet derives its receivers from its seed.
    #[error("the wallet has a seed, from which it derives its post-quantum receivers")]
    DerivedFromSeed,
    /// The wallet has no such account.
    #[error("no keys found for the given account")]
    NoAccountKeys,
    /// The wallet watches no receivers of the account.
    #[error("the wallet has no post-quantum receivers of the given account")]
    NoReceivers,
    /// NU8 is not active at the next block.
    #[error("post-quantum addresses are available from NU8, which is not active")]
    Nu8NotActive,
    /// No receiver was derived.
    #[error(transparent)]
    Receiver(#[from] PqReceiverError),
    /// The viewing key changes a receiver that the wallet watches.
    #[error(transparent)]
    ChangedReceiver(#[from] ChangedReceiver),
    /// The encoding is wrong.
    #[error(transparent)]
    ViewingKey(#[from] PqViewingKeyError),
}

impl LightWallet {
    /// The watched receivers and the coins that pay them.
    #[must_use]
    pub fn pq_ledger(&self) -> &PqLedger {
        &self.chain.pq_ledger
    }

    /// The balance of `account_id`, or `None` if the wallet watches no receivers of the account.
    ///
    /// A wallet without a seed watches receivers only after [`Self::import_pq_viewing_key`].
    pub fn pq_balance(&self, account_id: AccountId) -> Result<Option<PqBalance>, BalanceError> {
        if self.pq_receivers(account_id).is_empty() {
            return Ok(None);
        }
        let unspent = self
            .chain
            .pq_ledger
            .coins()
            .values()
            .filter(|coin| coin.key_id.account_id == account_id && coin.spend.is_none())
            .try_fold(Zatoshis::ZERO, |total, coin| total + coin.value)
            .ok_or(BalanceError::Overflow)?;

        Ok(Some(PqBalance {
            unspent,
            scanned_height: self.chain.pq_ledger.scanned().map(|scanned| scanned.height),
        }))
    }

    /// The watched receivers of `account_id`, in the sequence of their key indices.
    ///
    /// Payments to the same receiver are publicly linked. ZIP 333 requires a wallet to tell its
    /// user so before it shows a receiver again.
    #[must_use]
    pub fn pq_receivers(&self, account_id: AccountId) -> &[PqReceiver] {
        self.chain
            .pq_ledger
            .receivers()
            .get(&account_id)
            .map_or(&[], Vec::as_slice)
    }

    /// The address for post-quantum payments to `account_id`. It is always the one at key index 0,
    /// because the initial restrictions of ZIP 333 permit no other.
    ///
    /// Payments to it are publicly linked. ZIP 333 permits an app to show it again only after the
    /// user was told so and agreed. The wallet does not know when an address is shown, so the app
    /// must do this. A payment to the address also counts as shown, see
    /// [`PqReceiveAddress::is_used`].
    ///
    /// Fails before NU8, and in a wallet without a seed before [`Self::import_pq_viewing_key`].
    /// A payment is found only if the server has post-quantum data. [`PqBalance::scanned_height`]
    /// stays below the chain tip if it has none.
    pub fn pq_receive_address(
        &mut self,
        account_id: AccountId,
    ) -> Result<PqReceiveAddress, PqKeyError> {
        if !self.keyring.unified_key_store.contains_key(&account_id) {
            return Err(PqKeyError::NoAccountKeys);
        }
        if !self.is_nu8_active() {
            return Err(PqKeyError::Nu8NotActive);
        }
        if self.pq_receivers(account_id).is_empty() {
            self.derive_pq_receivers()?;
            self.mark_dirty();
        }
        let receiver = self
            .pq_receivers(account_id)
            .first()
            .ok_or(PqKeyError::NoReceivers)?;
        let key_id = PqKeyId {
            account_id,
            key_index: 0,
        };
        Ok(PqReceiveAddress {
            key_id,
            address: receiver.address(),
            is_used: self
                .chain
                .pq_ledger
                .coins()
                .values()
                .any(|coin| coin.key_id == key_id),
        })
    }

    fn is_nu8_active(&self) -> bool {
        self.chain_type
            .is_nu_active(NetworkUpgrade::Nu8, self.next_height())
    }

    /// The addresses of the watched receivers. There are none before NU8.
    pub(super) fn pq_addresses(
        &self,
    ) -> impl Iterator<Item = (WalletUnifiedAddressId, WalletUnifiedAddress)> {
        self.chain
            .pq_ledger
            .receivers()
            .iter()
            .filter(|_| self.is_nu8_active())
            .flat_map(|(account_id, receivers)| {
                (0..).zip(receivers).map(|(key_index, receiver)| {
                    let key_id = PqKeyId {
                        account_id: *account_id,
                        key_index,
                    };
                    (
                        WalletUnifiedAddressId::PqTransparent(key_id),
                        // Revision 0 has no post-quantum receiver.
                        WalletUnifiedAddress::new(receiver.address(), Revision::R2),
                    )
                })
            })
    }

    /// The key that the post-quantum receiver of `address` belongs to, if the wallet watches it.
    pub(super) fn pq_key_id(&self, address: &UnifiedAddress) -> Option<PqKeyId> {
        let (scheme, commitment) = address.pq_transparent()?;
        self.chain
            .pq_ledger
            .receivers()
            .iter()
            .find_map(|(account_id, receivers)| {
                let key_index = receivers.iter().position(|receiver| {
                    receiver.parameters.address_scheme() == scheme
                        && receiver.commitment == *commitment
                })?;
                Some(PqKeyId {
                    account_id: *account_id,
                    key_index: key_index as u32,
                })
            })
    }

    /// Encodes the watched receivers of `account_id` as a unified incoming viewing key, for
    /// [`Self::import_pq_viewing_key`] in a wallet without the seed.
    pub fn export_pq_viewing_key(&self, account_id: AccountId) -> Result<String, PqKeyError> {
        let receivers = self.pq_receivers(account_id);
        if receivers.is_empty() {
            return Err(PqKeyError::NoReceivers);
        }
        Ok(encode_viewing_key(self.chain_type, receivers)?)
    }

    /// Watches the post-quantum receivers in `viewing_key`, a Revision 2 unified incoming viewing
    /// key, for `account_id`. A unified full viewing key cannot derive them. Other items of the
    /// key are not used.
    ///
    /// A later key can only add receivers. It fails with [`PqKeyError::ChangedReceiver`] if it
    /// changes one that the wallet watches. The next sync scans for new receivers from the NU8 activation or the birthday.
    pub fn import_pq_viewing_key(
        &mut self,
        account_id: AccountId,
        viewing_key: &str,
    ) -> Result<(), PqKeyError> {
        if self.keyring.mnemonic.is_some() {
            return Err(PqKeyError::DerivedFromSeed);
        }
        if !self.keyring.unified_key_store.contains_key(&account_id) {
            return Err(PqKeyError::NoAccountKeys);
        }
        let receivers = decode_viewing_key(self.chain_type, viewing_key)?;
        self.chain
            .pq_ledger
            .import_receivers(account_id, receivers)?;
        self.mark_dirty();
        Ok(())
    }

    /// Watches the receivers in [`EXTERNAL_WINDOW`] of each account that has none. A wallet without
    /// a seed keeps its receivers.
    pub(super) fn derive_pq_receivers(&mut self) -> Result<(), PqReceiverError> {
        let is_scheduled = self
            .chain_type
            .activation_height(NetworkUpgrade::Nu8)
            .is_some();
        let Some(mnemonic) = self.keyring.mnemonic.as_ref().filter(|_| is_scheduled) else {
            return Ok(());
        };
        let mut seed = None;
        for account_id in self.keyring.unified_key_store.keys() {
            if !self.pq_receivers(*account_id).is_empty() {
                continue;
            }
            let seed = seed.get_or_insert_with(|| SecretVec::new(mnemonic.to_seed("").to_vec()));
            let receivers =
                external_receivers(self.chain_type, seed, *account_id, EXTERNAL_WINDOW)?;
            self.chain.pq_ledger.set_receivers(*account_id, receivers);
        }
        Ok(())
    }

    /// The post-quantum transparent coins. [`Self::coin_summaries`] does not include them.
    #[must_use]
    pub fn pq_coin_summaries(&self, include_spent_coins: bool) -> Vec<PqCoinSummary> {
        self.chain
            .pq_ledger
            .coins()
            .iter()
            .filter(|(_, coin)| include_spent_coins || coin.spend.is_none())
            .map(|(output_id, coin)| PqCoinSummary {
                value: coin.value.into_u64(),
                block_height: coin.height,
                spend_status: spend_status(coin),
                txid: output_id.txid(),
                output_index: output_id.output_index(),
                key_id: coin.key_id,
            })
            .collect()
    }

    /// The post-quantum outputs of `transaction` that do not pay the wallet.
    pub(super) fn outgoing_pq_coins(
        &self,
        transaction: &WalletTransaction,
    ) -> Vec<OutgoingPqCoinSummary> {
        let transparent_output_count = transaction
            .transaction()
            .transparent_bundle()
            .map_or(0, |bundle| bundle.vout.len());
        let is_own = |output_index| {
            self.pq_coins_of(transaction)
                .any(|(output_id, _)| output_id.output_index() == output_index)
        };
        transaction
            .transaction()
            .pq_parts()
            .map_or(&[][..], |pq| pq.outputs())
            .iter()
            .enumerate()
            .filter_map(|(pq_index, output)| {
                // Post-quantum outputs follow the legacy outputs in one index space.
                let output_index = pq_output_index(transparent_output_count, pq_index)
                    .expect("output index should be valid u32");
                (!is_own(output_index)).then(|| OutgoingPqCoinSummary {
                    value: output.value().into_u64(),
                    recipient: PqReceiver {
                        parameters: output.parameters(),
                        commitment: *output.commitment(),
                    },
                    output_index,
                })
            })
            .collect()
    }

    /// The coins that `transaction` pays to the wallet.
    pub(super) fn pq_coins_of(
        &self,
        transaction: &WalletTransaction,
    ) -> impl Iterator<Item = (&OutputId, &PqCoin)> {
        let txid = transaction.txid();
        let all = OutputId::new(txid, 0)..=OutputId::new(txid, u32::MAX);
        self.chain.pq_ledger.coins().range(all)
    }

    pub(super) fn pq_value_received(&self, transaction: &WalletTransaction) -> u64 {
        self.pq_coins_of(transaction)
            .map(|(_, coin)| coin.value.into_u64())
            .sum()
    }

    pub(super) fn spends_pq_coins(&self, txid: TxId) -> bool {
        self.chain
            .pq_ledger
            .coins()
            .values()
            .any(|coin| coin.spend.is_some_and(|spend| spend.txid == txid))
    }

    /// Whether `transaction` has a post-quantum output that does not pay the wallet.
    pub(super) fn pays_other_pq_receivers(&self, transaction: &WalletTransaction) -> bool {
        let outputs = transaction
            .transaction()
            .pq_parts()
            .map_or(0, |pq| pq.outputs().len());
        outputs > self.pq_coins_of(transaction).count()
    }

    pub(super) fn basic_pq_coin_summaries(
        &self,
        transaction: &WalletTransaction,
    ) -> impl Iterator<Item = BasicPqCoinSummary> {
        self.pq_coins_of(transaction)
            .map(|(output_id, coin)| BasicPqCoinSummary {
                value: coin.value.into_u64(),
                spend_status: spend_status(coin),
                output_index: output_id.output_index(),
                key_id: coin.key_id,
            })
    }
}

fn spend_status(coin: &PqCoin) -> SpendStatus {
    coin.spend
        .map_or(SpendStatus::Unspent, |spend| SpendStatus::Spent(spend.txid))
}
