//! Post-quantum transparent funds of [`LightWallet`].

use ekdromos_common::pq::{
    PqCoin, PqLedger, PqReceiver, PqReceiverError, PqViewingKeyError, decode_viewing_key,
    encode_viewing_key, external_receivers,
};
use pepper_sync::wallet::{OutputId, WalletTransaction};
use secrecy::SecretVec;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    value::{BalanceError, Zatoshis},
};
use zip32::AccountId;

use super::{LightWallet, output::SpendStatus, summary::data::BasicCoinSummary};

/// The post-quantum transparent balance of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqBalance {
    /// Sum of the unspent coins up to `scanned_height`.
    pub unspent: Zatoshis,
    /// The last block that the balance includes. `None` before the first scan. It stays below
    /// the chain tip if the server has no post-quantum data.
    pub scanned_height: Option<BlockHeight>,
}

/// A post-quantum viewing key was not imported or exported.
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
    /// The encoding is wrong.
    #[error(transparent)]
    ViewingKey(#[from] PqViewingKeyError),
}

impl LightWallet {
    /// The watched receivers and the coins that pay them.
    #[must_use]
    pub fn pq_ledger(&self) -> &PqLedger {
        &self.pq_ledger
    }

    /// The balance of `account_id`, or `None` if the wallet watches no receivers of the account.
    ///
    /// A wallet without a seed watches receivers only after [`Self::import_pq_viewing_key`].
    pub fn pq_balance(&self, account_id: AccountId) -> Result<Option<PqBalance>, BalanceError> {
        if self.pq_receivers(account_id).is_empty() {
            return Ok(None);
        }
        let unspent = self
            .pq_ledger
            .coins()
            .values()
            .filter(|coin| coin.key_id.account_id == account_id && coin.spend.is_none())
            .try_fold(Zatoshis::ZERO, |total, coin| total + coin.value)
            .ok_or(BalanceError::Overflow)?;

        Ok(Some(PqBalance {
            unspent,
            scanned_height: self.pq_ledger.scanned().map(|scanned| scanned.height),
        }))
    }

    /// The watched receivers of `account_id`, in the sequence of their key indices.
    ///
    /// Payments to the same receiver are publicly linked. ZIP 333 requires a wallet to tell its
    /// user so before it shows a receiver again.
    #[must_use]
    pub fn pq_receivers(&self, account_id: AccountId) -> &[PqReceiver] {
        self.pq_ledger
            .receivers()
            .get(&account_id)
            .map_or(&[], Vec::as_slice)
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
    /// key, in place of the present receivers of `account_id`. A unified full viewing key cannot
    /// derive them. Other items of the key are not used.
    ///
    /// The next sync scans for new receivers from the NU8 activation or the birthday.
    pub fn import_pq_viewing_key(
        &mut self,
        account_id: AccountId,
        viewing_key: &str,
    ) -> Result<(), PqKeyError> {
        if self.mnemonic.is_some() {
            return Err(PqKeyError::DerivedFromSeed);
        }
        if !self.unified_key_store.contains_key(&account_id) {
            return Err(PqKeyError::NoAccountKeys);
        }
        let receivers = decode_viewing_key(self.chain_type, viewing_key)?;
        self.pq_ledger.set_receivers(account_id, receivers);
        self.mark_dirty();
        Ok(())
    }

    /// Watches each receiver below the window end of its account. A wallet without a seed keeps
    /// its receivers.
    pub(super) fn derive_pq_receivers(&mut self) -> Result<(), PqReceiverError> {
        let is_scheduled = self
            .chain_type
            .activation_height(NetworkUpgrade::Nu8)
            .is_some();
        let Some(mnemonic) = self.mnemonic.as_ref().filter(|_| is_scheduled) else {
            return Ok(());
        };
        let mut seed = None;
        for account_id in self.unified_key_store.keys() {
            let watched = self
                .pq_ledger
                .receivers()
                .get(account_id)
                .map_or(0, Vec::len) as u32;
            let window_end = self.pq_ledger.window_end(*account_id);
            if watched >= window_end {
                continue;
            }
            let seed = seed.get_or_insert_with(|| SecretVec::new(mnemonic.to_seed("").to_vec()));
            let receivers =
                external_receivers(self.chain_type, seed, *account_id, watched..window_end)?;
            self.pq_ledger.extend_receivers(*account_id, receivers);
        }
        Ok(())
    }

    /// The coins that `transaction` pays to the wallet.
    pub(super) fn pq_coins_of(
        &self,
        transaction: &WalletTransaction,
    ) -> impl Iterator<Item = (&OutputId, &PqCoin)> {
        let txid = transaction.txid();
        let all = OutputId::new(txid, 0)..=OutputId::new(txid, u32::MAX);
        self.pq_ledger.coins().range(all)
    }

    pub(super) fn pq_value_received(&self, transaction: &WalletTransaction) -> u64 {
        self.pq_coins_of(transaction)
            .map(|(_, coin)| coin.value.into_u64())
            .sum()
    }

    pub(super) fn spends_pq_coins(&self, txid: TxId) -> bool {
        self.pq_ledger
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

    pub(super) fn pq_coin_summaries(
        &self,
        transaction: &WalletTransaction,
    ) -> impl Iterator<Item = BasicCoinSummary> {
        self.pq_coins_of(transaction).map(|(output_id, coin)| {
            let spend_status = coin
                .spend
                .map_or(SpendStatus::Unspent, |spend| SpendStatus::Spent(spend.txid));
            BasicCoinSummary::from_parts(
                coin.value.into_u64(),
                spend_status,
                output_id.output_index(),
            )
        })
    }
}
