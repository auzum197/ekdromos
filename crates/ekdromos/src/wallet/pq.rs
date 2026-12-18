//! Post-quantum transparent funds of [`LightWallet`].

use std::collections::BTreeMap;

use ekdromos_common::pq::{
    ChangedReceiver, EXTERNAL_WINDOW, PqCoin, PqKeyId, PqLedger, PqReceiver, PqReceiverError,
    PqReceivers, PqViewingKeyError, WatchedReceivers, append_receivers, decode_viewing_key,
    encode_viewing_key, external_receivers,
};
use pepper_sync::{
    keys::{KeyringAccountId, KeyringId, decode_unified_address},
    wallet::{OutputId, WalletTransaction},
};
use secrecy::SecretVec;
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{TxId, v7::pq_output_index};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    value::{BalanceError, Zatoshis},
};
use zcash_transparent::pq::ParameterSet;
use zip32::AccountId;

use super::{
    LightWallet,
    error::KeyringImportError,
    keyring::Keyring,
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
    /// Another account of the wallet watches a receiver of the viewing key.
    #[error("account {0} of the wallet already watches a receiver of the viewing key")]
    AlreadyWatched(KeyringAccountId),
    /// The encoding is wrong.
    #[error(transparent)]
    ViewingKey(#[from] PqViewingKeyError),
}

impl LightWallet {
    /// The coins that pay the watched receivers, and the scan progress of each keyring.
    #[must_use]
    pub fn pq_ledger(&self) -> &PqLedger {
        &self.chain.pq_ledger
    }

    /// The balance of `account_id`, or `None` if the wallet watches no receivers of the account.
    ///
    /// A wallet without a seed watches receivers only after [`Self::import_pq_viewing_key`].
    pub fn pq_balance(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<Option<PqBalance>, BalanceError> {
        let account_id = account_id.into();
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
            scanned_height: self
                .chain
                .pq_ledger
                .scanned(account_id.keyring_id)
                .map(|scanned| scanned.height),
        }))
    }

    /// The watched receivers of `account_id`, in the sequence of their key indices.
    ///
    /// Payments to the same receiver are publicly linked. ZIP 333 requires a wallet to tell its
    /// user so before it shows a receiver again.
    #[must_use]
    pub fn pq_receivers(&self, account_id: impl Into<KeyringAccountId>) -> &[PqReceiver] {
        let account_id = account_id.into();
        self.keyrings
            .get(&account_id.keyring_id)
            .and_then(|keyring| keyring.pq_receivers.get(&account_id.account_id))
            .map_or(&[], Vec::as_slice)
    }

    /// The watched receivers of each account.
    pub(super) fn pq_receiver_lists(&self) -> PqReceivers {
        self.keyrings
            .iter()
            .flat_map(|(keyring_id, keyring)| {
                keyring.pq_receivers.iter().map(|(account_id, receivers)| {
                    (keyring_id.account(*account_id), receivers.clone())
                })
            })
            .collect()
    }

    /// Each watched receiver with its key.
    fn pq_receiver_entries(&self) -> impl Iterator<Item = (PqKeyId, PqReceiver)> {
        self.keyrings
            .iter()
            .flat_map(|(keyring_id, keyring)| keyring.pq_receiver_entries(*keyring_id))
    }

    pub(super) fn watched_pq_receivers(&self) -> Vec<WatchedReceivers> {
        self.keyrings
            .iter()
            .map(|(keyring_id, keyring)| WatchedReceivers {
                keyring_id: *keyring_id,
                birthday: keyring.birthday,
                receivers: keyring.pq_receiver_entries(*keyring_id).collect(),
            })
            .filter(|watched| !watched.receivers.is_empty())
            .collect()
    }

    /// Whether the wallet has `account_id`, with keys or with only post-quantum receivers.
    fn has_account(&self, account_id: KeyringAccountId) -> bool {
        self.account_keys(account_id).is_some() || !self.pq_receivers(account_id).is_empty()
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
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<PqReceiveAddress, PqKeyError> {
        let account_id = account_id.into();
        if !self.has_account(account_id) {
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
        self.pq_receiver_entries()
            .filter(|_| self.is_nu8_active())
            .map(|(key_id, receiver)| {
                (
                    WalletUnifiedAddressId::PqTransparent(key_id),
                    // Revision 0 has no post-quantum receiver.
                    WalletUnifiedAddress::new(receiver.address(), Revision::R2),
                )
            })
    }

    /// The key that the post-quantum receiver of `address` belongs to, if the wallet watches it.
    pub(super) fn pq_key_id(&self, address: &UnifiedAddress) -> Option<PqKeyId> {
        let (scheme, commitment) = address.pq_transparent()?;
        self.pq_receiver_entries().find_map(|(key_id, receiver)| {
            (receiver.parameters.address_scheme() == scheme && receiver.commitment == *commitment)
                .then_some(key_id)
        })
    }

    /// Encodes the watched receivers of `account_id` as a unified incoming viewing key, for
    /// [`Self::import_pq_viewing_key`] in a wallet without the seed.
    pub fn export_pq_viewing_key(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<String, PqKeyError> {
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
    /// changes one that the wallet watches. The next sync scans for new receivers from the NU8
    /// activation or the birthday.
    ///
    /// The key must belong to the same owner as the account. To watch an unrelated address, use
    /// [`Self::import_pq_address`].
    pub fn import_pq_viewing_key(
        &mut self,
        account_id: impl Into<KeyringAccountId>,
        viewing_key: &str,
    ) -> Result<(), PqKeyError> {
        let account_id = account_id.into();
        if !self.has_account(account_id) {
            return Err(PqKeyError::NoAccountKeys);
        }
        let receivers = decode_viewing_key(self.chain_type, viewing_key)?;
        if let Some((key_id, _)) = self.pq_receiver_entries().find(|(key_id, receiver)| {
            key_id.account_id != account_id && receivers.contains(receiver)
        }) {
            return Err(PqKeyError::AlreadyWatched(key_id.account_id));
        }
        let keyring = self
            .keyrings
            .get_mut(&account_id.keyring_id)
            .ok_or(PqKeyError::NoAccountKeys)?;
        if keyring.mnemonic.is_some() {
            return Err(PqKeyError::DerivedFromSeed);
        }
        let watched = keyring
            .pq_receivers
            .entry(account_id.account_id)
            .or_default();
        if append_receivers(watched, receivers)? {
            // the new receivers can have earlier payments
            self.chain.pq_ledger.clear_keyring(account_id.keyring_id);
        }
        self.mark_dirty();
        Ok(())
    }

    /// Watches the post-quantum receiver of `address` in a new keyring, which shares the blocks and
    /// transactions of the wallet. The address can be unrelated to the other keys. Its other
    /// receivers are not watched.
    ///
    /// The keyring has one account, [`KeyringId::first_account`], with its own balance and scan
    /// progress. The next sync finds the payments from the NU8 activation or `birthday`.
    pub fn import_pq_address(
        &mut self,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<KeyringId, KeyringImportError> {
        let address = decode_unified_address(&self.chain_type, address)
            .map_err(KeyringImportError::Address)?;
        let (scheme, commitment) = address
            .pq_transparent()
            .ok_or(KeyringImportError::NoPqReceiver)?;
        let receiver = PqReceiver {
            parameters: ParameterSet::from_address_scheme(scheme)
                .ok_or(KeyringImportError::UnknownPqScheme)?,
            commitment: *commitment,
        };
        self.derive_pq_receivers()?;
        if let Some(key_id) = self.pq_key_id(&address) {
            return Err(KeyringImportError::AlreadyInWallet(key_id.account_id));
        }
        self.add_keyring(Keyring {
            pq_receivers: BTreeMap::from([(AccountId::ZERO, vec![receiver])]),
            ..Keyring::new(None, birthday, BTreeMap::new())
        })
    }

    /// Watches the receivers in [`EXTERNAL_WINDOW`] of each account of the seed that has none. A
    /// keyring without a seed keeps its receivers.
    pub(super) fn derive_pq_receivers(&mut self) -> Result<(), PqReceiverError> {
        let chain_type = self.chain_type;
        if chain_type.activation_height(NetworkUpgrade::Nu8).is_none() {
            return Ok(());
        }
        for (keyring_id, keyring) in &mut self.keyrings {
            let Some(mnemonic) = &keyring.mnemonic else {
                continue;
            };
            let mut seed = None;
            for account_id in keyring.unified_key_store.keys() {
                if keyring.pq_receivers.contains_key(account_id) {
                    continue;
                }
                let seed =
                    seed.get_or_insert_with(|| SecretVec::new(mnemonic.to_seed("").to_vec()));
                let receivers = external_receivers(chain_type, seed, *account_id, EXTERNAL_WINDOW)?;
                keyring.pq_receivers.insert(*account_id, receivers);
                self.chain.pq_ledger.clear_keyring(*keyring_id);
            }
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
