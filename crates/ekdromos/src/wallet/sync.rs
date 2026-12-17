//! Trait implementations for interfacing [`crate::wallet::WalletDb`] with [`pepper_sync`] sync engine.

use std::collections::{BTreeMap, HashMap};

use ekdromos_common::pq::{PqLedger, WatchedReceivers};
use pepper_sync::{
    keys::{WalletAccountId, WalletId, transparent::TransparentAddressId},
    wallet::{
        NullifierMap, OutputId, ScanTarget, ShardTrees, SyncState, WalletBlock,
        traits::{
            SyncBlocks, SyncNullifiers, SyncOutPoints, SyncShardTrees, SyncTransactions,
            SyncWallet, WalletScanState,
        },
    },
};
use zcash_keys::{address::UnifiedAddress, keys::UnifiedFullViewingKey};
use zcash_protocol::consensus::BlockHeight;
use zip32::DiversifierIndex;

use super::{
    WalletDb,
    error::WalletError,
    keys::unified::{DEFAULT_ADDRESS_REVISION, UnifiedAddressId, WalletUnifiedAddress},
};

impl WalletDb {
    /// Adds an address that sync found. A stored address that gets a receiver keeps its revision.
    /// The chain does not show the revision of a new one, so it gets the default.
    fn insert_synced_address(&mut self, address_id: UnifiedAddressId, address: UnifiedAddress) {
        let revision = self
            .shielded_address(address_id)
            .map_or(DEFAULT_ADDRESS_REVISION, WalletUnifiedAddress::revision);
        self.insert_shielded_address(address_id, WalletUnifiedAddress::new(address, revision));
    }
}

impl SyncWallet for WalletDb {
    type Error = WalletError;

    fn get_birthday(&self) -> Result<BlockHeight, Self::Error> {
        Ok(self
            .get_wallet_scan_states()?
            .into_iter()
            .filter(|light_wallet| light_wallet.next_block.is_none())
            .map(|light_wallet| light_wallet.birthday)
            .min()
            .unwrap_or_else(|| self.birthday()))
    }

    fn get_sync_state(&self) -> Result<&SyncState, Self::Error> {
        Ok(&self.chain.sync_state)
    }

    fn get_sync_state_mut(&mut self) -> Result<&mut SyncState, Self::Error> {
        Ok(&mut self.chain.sync_state)
    }

    fn get_wallet_scan_states(&self) -> Result<Vec<WalletScanState>, Self::Error> {
        Ok(self
            .wallets
            .iter()
            .filter(|(_, light_wallet)| !light_wallet.unified_key_store.is_empty())
            .map(|(wallet_id, light_wallet)| WalletScanState {
                wallet_id: *wallet_id,
                birthday: light_wallet.birthday,
                is_paused: light_wallet.is_paused,
                next_block: self.chain.next_blocks.get(wallet_id).copied(),
            })
            .collect())
    }

    fn set_next_block(
        &mut self,
        wallet_id: WalletId,
        next_block: Option<BlockHeight>,
    ) -> Result<(), Self::Error> {
        match next_block {
            Some(next_block) => self.chain.next_blocks.insert(wallet_id, next_block),
            None => self.chain.next_blocks.remove(&wallet_id),
        };
        Ok(())
    }

    fn get_pq_ledger(&self) -> Result<&PqLedger, Self::Error> {
        Ok(&self.chain.pq_ledger)
    }

    fn get_pq_ledger_mut(&mut self) -> Result<&mut PqLedger, Self::Error> {
        Ok(&mut self.chain.pq_ledger)
    }

    fn add_pq_receivers(&mut self) -> Result<(), Self::Error> {
        Ok(self.derive_pq_receivers()?)
    }

    fn get_watched_pq_receivers(&self) -> Result<Vec<WatchedReceivers>, Self::Error> {
        Ok(self.watched_pq_receivers())
    }

    fn get_unified_full_viewing_keys(
        &self,
    ) -> Result<HashMap<WalletAccountId, UnifiedFullViewingKey>, Self::Error> {
        self.accounts()
            .map(|(account_id, key)| Ok((account_id, UnifiedFullViewingKey::try_from(key)?)))
            .collect()
    }

    // The unified address index for a given account is equal to the orchard diversifier index used to derive the orchard address.
    fn add_orchard_address(
        &mut self,
        account_id: WalletAccountId,
        address: orchard::Address,
        diversifier_index: DiversifierIndex,
    ) -> Result<(), Self::Error> {
        let Ok(address_index) = u32::try_from(diversifier_index) else {
            return Ok(());
        };
        let address_id = UnifiedAddressId {
            account_id,
            address_index,
        };
        let unified_address = if let Some(wallet_address) = self.shielded_address(address_id) {
            if wallet_address.address().orchard() == Some(&address) {
                return Ok(());
            }

            UnifiedAddress::from_receivers(
                Some(address),
                wallet_address.address().sapling().copied(),
                None,
                None,
                None,
            )
            .expect("guaranteed to have at least 1 shielded receiver")
        } else {
            UnifiedAddress::from_receivers(Some(address), None, None, None, None)
                .expect("guaranteed to have at least 1 shielded receiver")
        };
        self.insert_synced_address(address_id, unified_address);

        Ok(())
    }

    // The unified address index for a given account is equal to the sapling diversifier index used to derive the sapling address.
    fn add_sapling_address(
        &mut self,
        account_id: WalletAccountId,
        address: sapling_crypto::PaymentAddress,
        diversifier_index: DiversifierIndex,
    ) -> Result<(), Self::Error> {
        let Ok(address_index) = u32::try_from(diversifier_index) else {
            return Ok(());
        };
        let address_id = UnifiedAddressId {
            account_id,
            address_index,
        };
        let unified_address = if let Some(wallet_address) = self.shielded_address(address_id) {
            if wallet_address.address().sapling() == Some(&address) {
                return Ok(());
            }

            UnifiedAddress::from_receivers(
                wallet_address.address().orchard().copied(),
                Some(address),
                None,
                None,
                None,
            )
            .expect("guaranteed to have at least 1 shielded receiver")
        } else {
            UnifiedAddress::from_receivers(None, Some(address), None, None, None)
                .expect("guaranteed to have at least 1 shielded receiver")
        };
        self.insert_synced_address(address_id, unified_address);

        Ok(())
    }

    fn get_transparent_addresses(
        &self,
    ) -> Result<BTreeMap<TransparentAddressId, String>, Self::Error> {
        Ok(self.transparent_addresses())
    }

    fn add_transparent_address(
        &mut self,
        address_id: TransparentAddressId,
        address: String,
    ) -> Result<(), Self::Error> {
        self.insert_transparent_address(address_id, address);
        Ok(())
    }

    fn set_save_flag(&mut self) -> Result<(), Self::Error> {
        self.mark_dirty();
        Ok(())
    }
}

impl SyncBlocks for WalletDb {
    fn get_wallet_block(&self, block_height: BlockHeight) -> Result<WalletBlock, Self::Error> {
        self.chain
            .wallet_blocks
            .get(&block_height)
            .cloned()
            .ok_or(WalletError::BlockNotFound(block_height))
    }

    fn get_wallet_blocks_mut(
        &mut self,
    ) -> Result<&mut BTreeMap<BlockHeight, WalletBlock>, Self::Error> {
        Ok(&mut self.chain.wallet_blocks)
    }
}

impl SyncTransactions for WalletDb {
    fn get_wallet_transactions(
        &self,
    ) -> Result<
        &HashMap<zcash_primitives::transaction::TxId, pepper_sync::wallet::WalletTransaction>,
        Self::Error,
    > {
        Ok(&self.chain.wallet_transactions)
    }

    fn get_wallet_transactions_mut(
        &mut self,
    ) -> Result<
        &mut HashMap<zcash_primitives::transaction::TxId, pepper_sync::wallet::WalletTransaction>,
        Self::Error,
    > {
        Ok(&mut self.chain.wallet_transactions)
    }
}

impl SyncNullifiers for WalletDb {
    fn get_nullifiers(&self) -> Result<&NullifierMap, Self::Error> {
        Ok(&self.chain.nullifier_map)
    }

    fn get_nullifiers_mut(&mut self) -> Result<&mut NullifierMap, Self::Error> {
        Ok(&mut self.chain.nullifier_map)
    }
}

impl SyncOutPoints for WalletDb {
    fn get_outpoints(&self) -> Result<&BTreeMap<OutputId, ScanTarget>, Self::Error> {
        Ok(&self.chain.outpoint_map)
    }

    fn get_outpoints_mut(&mut self) -> Result<&mut BTreeMap<OutputId, ScanTarget>, Self::Error> {
        Ok(&mut self.chain.outpoint_map)
    }
}

impl SyncShardTrees for WalletDb {
    fn get_shard_trees(&self) -> Result<&ShardTrees, Self::Error> {
        Ok(&self.chain.shard_trees)
    }

    fn get_shard_trees_mut(&mut self) -> Result<&mut ShardTrees, Self::Error> {
        Ok(&mut self.chain.shard_trees)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutils::vectors::seeds;
    use crate::{
        config::{Birthday, ChainType, WalletConfig},
        testutils::default_test_wallet_settings,
        wallet::{WalletDb, keys::unified::Revision},
    };
    use sapling_crypto::zip32::DiversifiableFullViewingKey;
    use zip32::DiversifierIndex;

    fn test_wallet() -> WalletDb {
        WalletDb::new(
            ChainType::Mainnet,
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: seeds::HOSPITAL_MUSEUM_SEED.to_string(),
                no_of_accounts: 1.try_into().unwrap(),
                birthday: Birthday::Height(419200),
                wallet_settings: default_test_wallet_settings(),
            },
        )
        .unwrap()
    }

    /// A discovered sapling address is stored at the unified address index equal to its
    /// diversifier index, however high that index is.
    #[test]
    fn add_sapling_address_uses_its_diversifier_index() {
        let mut wallet = test_wallet();
        let account_id = zip32::AccountId::try_from(0).unwrap();

        let fvk = DiversifiableFullViewingKey::try_from(wallet.account_keys(account_id).unwrap())
            .unwrap();
        let (diversifier_index, addr) =
            fvk.find_address(DiversifierIndex::from(70_000u32)).unwrap();

        let result = SyncWallet::add_sapling_address(
            &mut wallet,
            account_id.into(),
            addr,
            diversifier_index,
        );
        assert!(result.is_ok());
        let address_id = UnifiedAddressId {
            account_id: account_id.into(),
            address_index: u32::try_from(diversifier_index).unwrap(),
        };
        assert_eq!(
            wallet.first_wallet().unified_addresses[&address_id]
                .address()
                .sapling(),
            Some(&addr)
        );
    }

    /// A receiver that sync adds to a stored address does not change its revision. A new address
    /// gets the default one.
    #[test]
    fn synced_receivers_keep_the_stored_revision() {
        let mut wallet = test_wallet();
        let account_id = zip32::AccountId::ZERO;
        let fvk = DiversifiableFullViewingKey::try_from(wallet.account_keys(account_id).unwrap())
            .unwrap();
        let (stored_index, stored) = fvk.find_address(DiversifierIndex::from(1u32)).unwrap();
        let stored_id = UnifiedAddressId {
            account_id: account_id.into(),
            address_index: u32::try_from(stored_index).unwrap(),
        };
        let orchard = wallet
            .first_wallet()
            .unified_addresses
            .values()
            .next()
            .unwrap()
            .address()
            .clone();
        wallet.insert_shielded_address(stored_id, WalletUnifiedAddress::new(orchard, Revision::R0));
        let (new_index, new) = fvk.find_address(DiversifierIndex::from(70_000u32)).unwrap();
        let new_id = UnifiedAddressId {
            account_id: account_id.into(),
            address_index: u32::try_from(new_index).unwrap(),
        };

        for (index, address) in [(stored_index, stored), (new_index, new)] {
            SyncWallet::add_sapling_address(&mut wallet, account_id.into(), address, index)
                .unwrap();
        }
        let merged = &wallet.first_wallet().unified_addresses[&stored_id];
        assert!(merged.address().has_orchard() && merged.address().has_sapling());
        assert_eq!(merged.revision(), Revision::R0);
        assert_eq!(
            wallet.first_wallet().unified_addresses[&new_id].revision(),
            DEFAULT_ADDRESS_REVISION
        );
    }
}
