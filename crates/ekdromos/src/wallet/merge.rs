//! Merge of several databases into one, with their scanned data.

use std::collections::{BTreeMap, btree_map, hash_map::Entry};

use ekdromos_common::{
    pq::PqLedger,
    wallet::{MAX_REORG_ALLOWANCE, TreeConflict},
};
use pepper_sync::{
    engine::{SyncStateOps as _, WalletTransactionOps as _},
    keys::WalletId,
    sync::ScanPriority,
};
use zcash_protocol::consensus::BlockHeight;

use super::{WalletDb, chain::ChainState, error::WalletImportError, light_wallet::LightWallet};

/// The result of [`WalletDb::merge`].
#[derive(Debug)]
pub struct Merged {
    /// The database with all wallets.
    pub db: WalletDb,
    /// One map for each input, from the ID that a wallet had in the input to its ID in
    /// [`Self::db`]. Input 0 is the database that [`WalletDb::merge`] was called on, and its
    /// wallets keep their IDs. Input 1 is the first of `others`.
    pub ids: Vec<BTreeMap<WalletId, WalletId>>,
}

/// Why [`WalletDb::merge`] failed. `input` is a position in [`Merged::ids`].
#[derive(Debug, thiserror::Error)]
pub enum MergeError {
    /// The merged database cannot have a wallet of the input.
    #[error("input {input}: {source}")]
    Wallet {
        input: usize,
        source: WalletImportError,
    },
    /// The input has another block at the height than the other inputs. A chain reorganization
    /// replaced blocks that are more than [`MAX_REORG_ALLOWANCE`] below the chain height of an
    /// input.
    #[error("input {input} has another block at height {height}")]
    ChainConflict { input: usize, height: BlockHeight },
    /// The note commitment trees of the input are of another chain than those of the other inputs.
    #[error("input {input}: {source}")]
    Tree { input: usize, source: TreeConflict },
}

/// The chain data of one input, with the wallet IDs of the merged database.
struct Input {
    chain: ChainState,
    /// All blocks up to this one are scanned. `None` if the input has no scanned block.
    scanned: Option<BlockHeight>,
    /// The first block that can have a transaction of each wallet that sync scans blocks for.
    birthdays: BTreeMap<WalletId, BlockHeight>,
}

impl WalletDb {
    /// Moves the wallets and the chain data of `others` into this database.
    ///
    /// The wallets of this database keep their IDs, its settings and its prices. The wallets of
    /// `others` get the next free IDs, in input sequence.
    ///
    /// Each input first loses its blocks that are less than [`MAX_REORG_ALLOWANCE`] below its
    /// chain height, because another input can have other blocks there. The merged database has
    /// the scan progress of the input with the most blocks scanned in sequence. The next sync
    /// scans only the blocks that a wallet does not have up to there. An input that cannot go
    /// back that far, or that was never synced, is scanned from the birthdays of its wallets.
    #[allow(clippy::result_large_err)]
    pub fn merge(self, others: impl IntoIterator<Item = Self>) -> Result<Merged, MergeError> {
        let mut merged = self;
        let chain = std::mem::replace(&mut merged.chain, ChainState::new());
        let own_ids: BTreeMap<_, _> = merged.wallets.keys().map(|id| (*id, *id)).collect();
        let mut inputs = vec![Input::new(chain, &merged.wallets, &own_ids)];
        let mut ids = vec![own_ids];

        for (position, other) in others.into_iter().enumerate() {
            let input = position + 1;
            let mut new_ids = BTreeMap::new();
            for (wallet_id, wallet) in other.wallets {
                let new_id = merged
                    .import_wallet(wallet)
                    .map_err(|source| MergeError::Wallet { input, source })?;
                new_ids.insert(wallet_id, new_id);
            }
            inputs.push(Input::new(other.chain, &merged.wallets, &new_ids));
            ids.push(new_ids);
        }

        // The first of the inputs with the most blocks scanned in sequence.
        let most_scanned = (0..inputs.len())
            .rev()
            .max_by_key(|input| inputs[*input].scanned)
            .unwrap_or_default();
        merged.chain = std::mem::replace(&mut inputs[most_scanned].chain, ChainState::new());
        for (input, mut other) in inputs.into_iter().enumerate() {
            if input == most_scanned {
                continue;
            }
            other.fall_behind();
            add_chain(&mut merged.chain, other.chain)
                .map_err(|conflict| conflict.of_input(input))?;
        }
        merged.mark_dirty();
        Ok(Merged { db: merged, ids })
    }
}

impl Input {
    /// `wallets` are those of the merged database, and `ids` are those of the wallets of the input.
    fn new(
        mut chain: ChainState,
        wallets: &BTreeMap<WalletId, LightWallet>,
        ids: &BTreeMap<WalletId, WalletId>,
    ) -> Self {
        renumber_wallets(&mut chain, ids);
        let birthdays: BTreeMap<_, _> = ids
            .values()
            .filter(|id| wallets[*id].has_scanned_outputs())
            .map(|id| (*id, wallets[id].birthday))
            .collect();
        let scanned = remove_replaceable_blocks(&mut chain, &birthdays);
        if scanned.is_none() {
            // The post-quantum ledger has its own progress and compares the block hash itself.
            chain = ChainState {
                pq_ledger: chain.pq_ledger,
                ..ChainState::new()
            };
        }
        Self {
            chain,
            scanned,
            birthdays,
        }
    }

    /// Prepares the input for a database that has the scan progress of another input. Each wallet
    /// continues after the last block that this input scanned in sequence, in the scan for the
    /// wallets that are behind. That scan reads each block once, so the data above the block goes.
    fn fall_behind(&mut self) {
        if let Some(scanned) = self.scanned {
            remove_scanned_data(&mut self.chain, scanned);
        }
        for (wallet_id, birthday) in &self.birthdays {
            let next_block = self.scanned.map_or(*birthday, |s| (*birthday).max(s + 1));
            self.chain
                .next_blocks
                .entry(*wallet_id)
                .and_modify(|next| *next = (*next).min(next_block))
                .or_insert(next_block);
        }
    }
}

/// A conflict without its input.
enum Conflict {
    Block(BlockHeight),
    Tree(TreeConflict),
}

impl Conflict {
    fn of_input(self, input: usize) -> MergeError {
        match self {
            Self::Block(height) => MergeError::ChainConflict { input, height },
            Self::Tree(source) => MergeError::Tree { input, source },
        }
    }
}

fn renumber_wallets(chain: &mut ChainState, ids: &BTreeMap<WalletId, WalletId>) {
    for transaction in chain.wallet_transactions.values_mut() {
        transaction.renumber_wallets(|id| ids[&id]);
    }
    let coins = chain.pq_ledger.coins().iter().map(|(output_id, coin)| {
        let mut coin = coin.clone();
        coin.key_id.account_id.wallet_id = ids[&coin.key_id.account_id.wallet_id];
        (*output_id, coin)
    });
    let scanned = chain.pq_ledger.scanned_blocks().iter();
    chain.pq_ledger = PqLedger::from_parts(
        coins.collect(),
        scanned.map(|(id, block)| (ids[id], *block)).collect(),
    );
    chain.next_blocks = std::mem::take(&mut chain.next_blocks)
        .into_iter()
        .map(|(id, next_block)| (ids[&id], next_block))
        .collect();
}

/// Removes the data of the blocks that a chain reorganization can replace. Returns the last block
/// of those scanned in sequence, or `None` if no scanned block stays or the trees cannot go back.
fn remove_replaceable_blocks(
    chain: &mut ChainState,
    birthdays: &BTreeMap<WalletId, BlockHeight>,
) -> Option<BlockHeight> {
    let chain_height = chain.sync_state.last_known_chain_height()?;
    let first_block = chain.sync_state.wallet_birthday()?;
    let final_height = chain_height.saturating_sub(MAX_REORG_ALLOWANCE);
    // The trees have a checkpoint only at a scanned block.
    let height = (chain.sync_state.scan_ranges().iter())
        .filter(|range| {
            let scanned = [
                ScanPriority::Scanned,
                ScanPriority::ScannedWithoutMapping,
                ScanPriority::RefetchingNullifiers,
            ];
            scanned.contains(&range.priority()) && range.block_range().start <= final_height
        })
        .map(|range| final_height.min(range.block_range().end - 1))
        .max()?;
    if !chain.shard_trees.truncate(height) {
        return None;
    }
    remove_scanned_data(chain, height);
    chain.sync_state.truncate_scan_ranges(height);
    chain.sync_state.truncate_shard_ranges(height);
    for (wallet_id, next_block) in &mut chain.next_blocks {
        let birthday = birthdays.get(wallet_id).copied().unwrap_or(first_block);
        *next_block = (*next_block).min(birthday.max(height + 1));
    }
    chain.sync_state.fully_scanned_height()
}

/// Removes the blocks, the transactions, the nullifiers and the outpoints above `height`. The trees
/// stay, because their nodes are the same for all wallets.
fn remove_scanned_data(chain: &mut ChainState, height: BlockHeight) {
    chain.wallet_blocks.split_off(&(height + 1));
    let removed: Vec<_> = chain
        .wallet_transactions
        .values()
        .filter(|transaction| transaction.status().is_confirmed_after(&height))
        .map(|transaction| transaction.txid())
        .collect();
    pepper_sync::reset_spends(&mut chain.wallet_transactions, removed.clone());
    for txid in removed {
        chain.wallet_transactions.remove(&txid);
    }
    let nullifiers = &mut chain.nullifier_map;
    nullifiers
        .sapling
        .retain(|_, target| target.block_height <= height);
    nullifiers
        .orchard
        .retain(|_, target| target.block_height <= height);
    nullifiers
        .ironwood
        .retain(|_, target| target.block_height <= height);
    chain
        .outpoint_map
        .retain(|_, target| target.block_height <= height);
}

/// Adds the data of `other`, except its scan progress. Its wallets have other IDs than those of
/// `chain`.
fn add_chain(chain: &mut ChainState, mut other: ChainState) -> Result<(), Conflict> {
    for (height, block) in other.wallet_blocks {
        match chain.wallet_blocks.entry(height) {
            btree_map::Entry::Vacant(entry) => {
                entry.insert(block);
            }
            btree_map::Entry::Occupied(entry) if entry.get().block_hash() != block.block_hash() => {
                return Err(Conflict::Block(height));
            }
            btree_map::Entry::Occupied(_) => {}
        }
    }
    for (txid, transaction) in other.wallet_transactions {
        match chain.wallet_transactions.entry(txid) {
            Entry::Vacant(entry) => {
                entry.insert(transaction);
            }
            Entry::Occupied(mut entry) => {
                let own = entry.get_mut();
                let heights = (
                    own.status().get_confirmed_height(),
                    transaction.status().get_confirmed_height(),
                );
                match heights {
                    (Some(own_height), Some(height)) if own_height != height => {
                        return Err(Conflict::Block(height));
                    }
                    (None, Some(_)) => {
                        let unconfirmed = std::mem::replace(own, transaction);
                        own.add_outputs_of(unconfirmed);
                    }
                    _ => own.add_outputs_of(transaction),
                }
            }
        }
    }
    let nullifiers = &mut chain.nullifier_map;
    nullifiers.sapling.append(&mut other.nullifier_map.sapling);
    nullifiers.orchard.append(&mut other.nullifier_map.orchard);
    nullifiers
        .ironwood
        .append(&mut other.nullifier_map.ironwood);
    chain.outpoint_map.append(&mut other.outpoint_map);
    chain
        .shard_trees
        .merge(other.shard_trees)
        .map_err(Conflict::Tree)?;

    let mut coins = chain.pq_ledger.coins().clone();
    coins.extend(other.pq_ledger.coins().clone());
    let mut scanned = chain.pq_ledger.scanned_blocks().clone();
    scanned.extend(other.pq_ledger.scanned_blocks().clone());
    chain.pq_ledger = PqLedger::from_parts(coins, scanned);
    chain.next_blocks.append(&mut other.next_blocks);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, num::NonZeroU32};

    use ekdromos_common::{
        pq::{PqCoin, PqKeyId, PqLedger, PqScannedBlock},
        status::ConfirmationStatus,
        wallet::{MAX_REORG_ALLOWANCE, ShardTrees},
    };
    use pepper_sync::{
        engine::WalletBlockOps as _,
        keys::WalletId,
        wallet::{
            OutputId, OutputInterface as _, ScanTarget, TreeBounds, WalletBlock, WalletTransaction,
        },
    };
    use shardtree::store::ShardStore as _;
    use zcash_primitives::{block::BlockHash, transaction::TxId};
    use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};

    use super::{MergeError, Merged};
    use crate::{
        config::{Birthday, ChainType, WalletConfig},
        mocks::nullifier::{OrchardNullifierBuilder, SaplingNullifierBuilder},
        testutils::{
            default_test_wallet_settings,
            synthetic_wallet::SyntheticWalletBuilder,
            vectors::seeds::{
                ABANDON_ART_SEED, CHIMNEY_BETTER_SEED, DARKSIDE_SEED, HOSPITAL_MUSEUM_SEED,
            },
        },
        wallet::{LightWallet, WalletDb, error::WalletImportError},
    };

    const FIRST: WalletId = WalletId::FIRST;

    fn height(height: u32) -> BlockHeight {
        BlockHeight::from_u32(height)
    }

    fn id(index: u32) -> WalletId {
        WalletId::from(index)
    }

    /// A database that scanned the blocks 1 to `tip`. A merge removes the blocks above the
    /// returned height.
    fn kept(tip: u32) -> BlockHeight {
        height(tip - MAX_REORG_ALLOWANCE)
    }

    /// Gives the trees a checkpoint at the block that a merge goes back to, as a synced database
    /// has. All notes of the builder are below it.
    fn add_checkpoint(db: &mut WalletDb, tip: u32) {
        macro_rules! add {
            ($tree:expr) => {
                let store = $tree.store_mut();
                let checkpoint = store.get_checkpoint(&height(tip)).unwrap().unwrap();
                store.add_checkpoint(kept(tip), checkpoint).unwrap();
            };
        }
        add!(db.chain.shard_trees.sapling);
        add!(db.chain.shard_trees.orchard);
        add!(db.chain.shard_trees.ironwood);
    }

    /// A database without notes that scanned the blocks 1 to `tip`.
    fn scanned(seed: &str, tip: u32) -> WalletDb {
        let mut db = SyntheticWalletBuilder::new(seed).tip(tip).build();
        add_checkpoint(&mut db, tip);
        db
    }

    /// A database that scanned the blocks 1 to `tip` and has no tree data, so it is of the same
    /// chain as each database of [`funded`].
    fn without_trees(seed: &str, tip: u32) -> WalletDb {
        let mut db = SyntheticWalletBuilder::new(seed).tip(tip).build();
        db.chain.shard_trees = ShardTrees::new();
        db
    }

    /// A database with a note in each pool and a coin, in the blocks 2 to 5.
    fn funded(seed: &str, tip: u32) -> WalletDb {
        let mut db = SyntheticWalletBuilder::new(seed)
            .tip(tip)
            .ironwood_note(70_000)
            .orchard_note(50_000)
            .sapling_note(30_000)
            .transparent_coin(10_000)
            .build();
        add_checkpoint(&mut db, tip);
        db
    }

    fn import(db: &mut WalletDb, seed: &str, birthday: u32) -> WalletId {
        let wallet =
            LightWallet::from_mnemonic(db.chain_type(), seed, NonZeroU32::MIN, height(birthday));
        db.import_wallet(wallet.unwrap()).unwrap()
    }

    fn block(at: u32, hash: u8) -> (BlockHeight, WalletBlock) {
        let block = WalletBlock::from_parts(
            height(at),
            BlockHash([hash; 32]),
            BlockHash([0; 32]),
            0,
            vec![],
            TreeBounds {
                sapling_initial_tree_size: 0,
                sapling_final_tree_size: 0,
                orchard_initial_tree_size: 0,
                orchard_final_tree_size: 0,
                ironwood_initial_tree_size: 0,
                ironwood_final_tree_size: 0,
            },
        );
        (height(at), block)
    }

    fn transaction(txid: u8, status: ConfirmationStatus) -> (TxId, WalletTransaction) {
        let txid = TxId::from_bytes([txid; 32]);
        (txid, WalletTransaction::new_for_test(txid, status))
    }

    fn owners(db: &WalletDb) -> Vec<WalletId> {
        let mut owners: Vec<_> = (0..8)
            .map(id)
            .filter(|wallet_id| {
                let transactions = db.chain.wallet_transactions.values();
                transactions
                    .clone()
                    .any(|t| t.has_outputs_of(|account| account.wallet_id == *wallet_id))
            })
            .collect();
        owners.sort();
        owners
    }

    #[test]
    fn wallets_get_the_next_ids_in_input_sequence() {
        let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let settings = base.wallet_settings.clone();
        let mut two_wallets = scanned(CHIMNEY_BETTER_SEED, 3_000);
        two_wallets
            .wallet_settings
            .sync_config
            .event_channel_capacity += 1;
        let second = import(&mut two_wallets, ABANDON_ART_SEED, 7);
        let last = scanned(DARKSIDE_SEED, 3_000);

        let Merged { db, ids } = base.merge([two_wallets, last]).unwrap();
        assert_eq!(
            ids,
            [
                BTreeMap::from([(FIRST, FIRST)]),
                BTreeMap::from([(FIRST, id(1)), (second, id(2))]),
                BTreeMap::from([(FIRST, id(3))]),
            ]
        );
        let wallets: Vec<_> = db.wallets().collect();
        assert_eq!(wallets.len(), 4);
        assert_eq!(wallets[2].birthday, height(7));
        assert_eq!(db.wallet_settings, settings);
        // the merged database is not stored yet
        assert!(*db.subscribe_changes().borrow() > 0);
    }

    #[test]
    fn notes_and_coins_get_the_id_of_their_wallet() {
        let base = without_trees(HOSPITAL_MUSEUM_SEED, 3_000);
        let guest = funded(CHIMNEY_BETTER_SEED, 3_000);
        let balance = guest.account_balance(FIRST.first_account()).unwrap();
        let marked = guest.chain.shard_trees.orchard.marked_positions().unwrap();
        assert_eq!(owners(&guest), [FIRST]);

        let Merged { db, .. } = base.merge([guest]).unwrap();
        assert_eq!(owners(&db), [id(1)]);
        assert_eq!(db.account_balance(id(1).first_account()).unwrap(), balance);
        let empty = db.account_balance(FIRST.first_account()).unwrap();
        assert_eq!(empty.total_orchard_balance, Some(Zatoshis::ZERO));
        assert_eq!(
            db.chain.shard_trees.orchard.marked_positions().unwrap(),
            marked
        );
    }

    /// The file is the same after a write and a read, so no data of a merge is only in memory.
    #[test]
    fn merged_database_is_read_from_its_file() {
        let base = funded(HOSPITAL_MUSEUM_SEED, 3_000);
        let mut guest = scanned(CHIMNEY_BETTER_SEED, 2_000);
        import(&mut guest, ABANDON_ART_SEED, 7);
        let Merged { db, .. } = base.merge([guest]).unwrap();

        let mut bytes = vec![];
        db.write(&mut bytes, &db.chain_type()).unwrap();
        let read = WalletDb::read(&bytes[..], db.chain_type()).unwrap();
        assert_eq!(
            read.wallets().collect::<Vec<_>>(),
            db.wallets().collect::<Vec<_>>()
        );
        assert_eq!(read.chain.next_blocks, db.chain.next_blocks);
        assert_eq!(owners(&read), owners(&db));
        let mut again = vec![];
        read.write(&mut again, &read.chain_type()).unwrap();
        assert_eq!(again, bytes);
    }

    #[test]
    fn scan_progress_is_of_the_input_with_the_most_blocks() {
        for base_is_ahead in [true, false] {
            let (base_tip, other_tip) = if base_is_ahead {
                (3_000, 1_800)
            } else {
                (1_800, 3_000)
            };
            let base = funded(HOSPITAL_MUSEUM_SEED, base_tip);
            let other = scanned(CHIMNEY_BETTER_SEED, other_tip);

            let Merged { db, .. } = base.merge([other]).unwrap();
            let sync_state = &db.chain.sync_state;
            assert_eq!(sync_state.fully_scanned_height(), Some(kept(3_000)));
            assert_eq!(sync_state.last_known_chain_height(), Some(kept(3_000)));
            let behind = if base_is_ahead { id(1) } else { FIRST };
            assert_eq!(
                db.chain.next_blocks,
                BTreeMap::from([(behind, kept(1_800) + 1)])
            );
            // the notes are below both heights
            assert_eq!(owners(&db), [FIRST]);
        }
    }

    #[test]
    fn inputs_at_the_same_block_use_the_first_one() {
        let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let other = scanned(CHIMNEY_BETTER_SEED, 3_000);
        let Merged { db, .. } = base.merge([other]).unwrap();
        assert_eq!(
            db.chain.next_blocks,
            BTreeMap::from([(id(1), kept(3_000) + 1)])
        );
    }

    /// A wallet that was behind in its input does not skip blocks, and does not stay above the
    /// blocks that the merge removes.
    #[test]
    fn wallets_that_were_behind_keep_their_block() {
        for other_is_first in [false, true] {
            let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
            let mut other = scanned(CHIMNEY_BETTER_SEED, 3_000);
            let far_behind = import(&mut other, ABANDON_ART_SEED, 7);
            let near_tip = import(&mut other, DARKSIDE_SEED, 7);
            other.chain.next_blocks.insert(far_behind, height(300));
            other.chain.next_blocks.insert(near_tip, height(2_900));

            let (merged, input) = if other_is_first {
                (other.merge([base]).unwrap(), 0)
            } else {
                (base.merge([other]).unwrap(), 1)
            };
            let next_blocks = &merged.db.chain.next_blocks;
            assert_eq!(next_blocks[&merged.ids[input][&far_behind]], height(300));
            assert_eq!(next_blocks[&merged.ids[input][&near_tip]], kept(3_000) + 1);
        }
    }

    /// The trees of a new database cannot go back, so its transactions are found again.
    #[test]
    fn input_without_final_blocks_is_scanned_from_its_birthday() {
        let base = funded(HOSPITAL_MUSEUM_SEED, 3_000);
        let young = SyntheticWalletBuilder::new(CHIMNEY_BETTER_SEED)
            .tip(500)
            .orchard_note(50_000)
            .build();
        let mut never_synced = WalletDb::new(
            base.chain_type(),
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: ABANDON_ART_SEED.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(40),
                wallet_settings: default_test_wallet_settings(),
            },
        )
        .unwrap();
        let later = import(&mut never_synced, DARKSIDE_SEED, 90);

        let Merged { db, ids } = base.merge([young, never_synced]).unwrap();
        assert_eq!(owners(&db), [FIRST]);
        assert_eq!(
            db.chain.next_blocks,
            BTreeMap::from([
                (id(1), height(1)),
                (ids[2][&FIRST], height(40)),
                (ids[2][&later], height(90)),
            ])
        );
        assert_eq!(
            db.chain.sync_state.fully_scanned_height(),
            Some(kept(3_000))
        );
    }

    #[test]
    fn inputs_that_were_never_synced_are_merged() {
        let config = |seed: &str| WalletConfig::MnemonicPhrase {
            mnemonic_phrase: seed.into(),
            no_of_accounts: NonZeroU32::MIN,
            birthday: Birthday::Height(1),
            wallet_settings: default_test_wallet_settings(),
        };
        let chain_type = scanned(DARKSIDE_SEED, 3_000).chain_type();
        let base = WalletDb::new(chain_type, config(HOSPITAL_MUSEUM_SEED)).unwrap();
        let other = WalletDb::new(chain_type, config(CHIMNEY_BETTER_SEED)).unwrap();

        let Merged { db, .. } = base.merge([other]).unwrap();
        assert_eq!(db.wallets().count(), 2);
        assert!(db.chain.sync_state.scan_ranges().is_empty());
        assert_eq!(db.chain.next_blocks, BTreeMap::from([(id(1), height(1))]));
    }

    #[test]
    fn merge_without_other_inputs_removes_only_the_last_blocks() {
        let Merged { db, ids } = funded(HOSPITAL_MUSEUM_SEED, 3_000).merge([]).unwrap();
        assert_eq!(ids, [BTreeMap::from([(FIRST, FIRST)])]);
        assert_eq!(owners(&db), [FIRST]);
        assert_eq!(
            db.chain.sync_state.fully_scanned_height(),
            Some(kept(3_000))
        );
        assert!(db.chain.next_blocks.is_empty());
    }

    /// The blocks that a re-org can replace go, with the transactions in them and the spends that
    /// these made.
    #[test]
    fn data_of_the_last_blocks_is_removed() {
        let mut db = funded(HOSPITAL_MUSEUM_SEED, 3_000);
        let (old_spend, _) = transaction(0x11, ConfirmationStatus::Confirmed(height(1_500)));
        let (new_spend, _) = transaction(0x12, ConfirmationStatus::Confirmed(height(2_500)));
        for (txid, status) in [
            (0x11, ConfirmationStatus::Confirmed(height(1_500))),
            (0x12, ConfirmationStatus::Confirmed(height(2_500))),
            (0x13, ConfirmationStatus::Mempool(height(3_000))),
        ] {
            let (txid, transaction) = transaction(txid, status);
            db.chain.wallet_transactions.insert(txid, transaction);
        }
        for transaction in db.chain.wallet_transactions.values_mut() {
            for note in transaction.orchard_notes_mut() {
                note.set_spending_transaction(Some(old_spend));
            }
            for note in transaction.ironwood_notes_mut() {
                note.set_spending_transaction(Some(new_spend));
            }
        }
        db.chain
            .wallet_blocks
            .extend([block(1_500, 1), block(2_500, 2)]);
        let target = |at: u32| ScanTarget {
            block_height: height(at),
            txid: old_spend,
            narrow_scan_area: false,
        };
        let outpoint = |index: u32| OutputId::new(old_spend, index);
        db.chain
            .outpoint_map
            .extend([(outpoint(0), target(1_500)), (outpoint(1), target(2_500))]);

        let mut orchard = OrchardNullifierBuilder::new();
        let mut sapling = SaplingNullifierBuilder::new();
        for at in [1_500, 2_500] {
            let nullifiers = &mut db.chain.nullifier_map;
            let nullifier = orchard.assign_unique_nullifier().build();
            nullifiers.orchard.insert(nullifier, target(at));
            let nullifier = orchard.assign_unique_nullifier().build();
            nullifiers.ironwood.insert(nullifier, target(at));
            let nullifier = sapling.assign_unique_nullifier().build();
            nullifiers.sapling.insert(nullifier, target(at));
        }

        let Merged { db, .. } = db.merge([]).unwrap();
        let chain = &db.chain;
        let nullifiers = &chain.nullifier_map;
        let heights = (nullifiers.sapling.values())
            .chain(nullifiers.orchard.values())
            .chain(nullifiers.ironwood.values())
            .map(|target| target.block_height);
        assert_eq!(heights.collect::<Vec<_>>(), [height(1_500); 3]);
        let mut txids: Vec<_> = chain.wallet_transactions.keys().copied().collect();
        txids.retain(|txid| [0x11, 0x12, 0x13].contains(&txid.as_ref()[0]));
        txids.sort();
        let (mempool, _) = transaction(0x13, ConfirmationStatus::Mempool(height(3_000)));
        assert_eq!(txids, [old_spend, mempool]);
        let spends = |spends: Vec<Option<TxId>>| spends.into_iter().flatten().collect::<Vec<_>>();
        let transactions = chain.wallet_transactions.values();
        let orchard = transactions.clone().flat_map(|t| t.orchard_notes());
        let ironwood = transactions.flat_map(|t| t.ironwood_notes());
        assert_eq!(
            spends(orchard.map(|note| note.spending_transaction()).collect()),
            [old_spend]
        );
        assert_eq!(
            spends(ironwood.map(|note| note.spending_transaction()).collect()),
            []
        );
        assert_eq!(
            chain.wallet_blocks.keys().copied().collect::<Vec<_>>(),
            [height(1_500)]
        );
        assert_eq!(
            chain.outpoint_map.keys().copied().collect::<Vec<_>>(),
            [outpoint(0)]
        );
    }

    /// The base has the transaction without outputs, as a wallet that only spends in it. The
    /// confirmed one of the two stays.
    #[test]
    fn transaction_of_two_inputs_has_the_outputs_of_both() {
        let failed = ConfirmationStatus::Failed(height(3));
        for (is_confirmed_in_base, is_confirmed_in_guest) in
            [(true, true), (false, true), (true, false), (false, false)]
        {
            let mut guest = funded(CHIMNEY_BETTER_SEED, 3_000);
            let mut transactions = guest.chain.wallet_transactions.values_mut();
            let shared = transactions
                .find(|transaction| !transaction.orchard_notes().is_empty())
                .unwrap();
            let (txid, confirmed) = (shared.txid(), shared.status());
            if !is_confirmed_in_guest {
                shared.update_status(failed, 0);
            }
            let mut base = without_trees(HOSPITAL_MUSEUM_SEED, 3_000);
            let status = if is_confirmed_in_base {
                confirmed
            } else {
                failed
            };
            let own = WalletTransaction::new_for_test(txid, status);
            base.chain.wallet_transactions.insert(txid, own);

            let Merged { db, .. } = base.merge([guest]).unwrap();
            let merged = &db.chain.wallet_transactions[&txid];
            let expected = if is_confirmed_in_base || is_confirmed_in_guest {
                confirmed
            } else {
                failed
            };
            assert_eq!(merged.status(), expected);
            let owners = merged.orchard_notes().iter();
            assert_eq!(
                owners
                    .map(|note| note.key_id().account_id.wallet_id)
                    .collect::<Vec<_>>(),
                [id(1)]
            );
        }
    }

    #[test]
    fn blocks_of_two_chains_are_refused() {
        let mut base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let mut same = scanned(CHIMNEY_BETTER_SEED, 3_000);
        let mut fork = scanned(ABANDON_ART_SEED, 3_000);
        base.chain
            .wallet_blocks
            .extend([block(100, 1), block(200, 2)]);
        same.chain
            .wallet_blocks
            .extend([block(100, 1), block(300, 3)]);
        fork.chain.wallet_blocks.extend([block(200, 9)]);

        let conflict = base.merge([same, fork]).unwrap_err();
        assert!(matches!(
            conflict,
            MergeError::ChainConflict { input: 2, height: at } if at == height(200)
        ));
    }

    #[test]
    fn transaction_at_two_heights_is_refused() {
        let mut base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let mut fork = scanned(CHIMNEY_BETTER_SEED, 3_000);
        let (txid, at_100) = transaction(0x21, ConfirmationStatus::Confirmed(height(100)));
        let (_, at_101) = transaction(0x21, ConfirmationStatus::Confirmed(height(101)));
        base.chain.wallet_transactions.insert(txid, at_100);
        fork.chain.wallet_transactions.insert(txid, at_101);

        let conflict = base.merge([fork]).unwrap_err();
        assert!(matches!(
            conflict,
            MergeError::ChainConflict { input: 1, height: at } if at == height(101)
        ));
    }

    /// The builder gives each database a note at the first position of a tree, which one chain
    /// cannot have.
    #[test]
    fn trees_of_two_chains_are_refused() {
        let base = funded(HOSPITAL_MUSEUM_SEED, 3_000);
        let fork = funded(CHIMNEY_BETTER_SEED, 3_000);
        let conflict = base.merge([fork]).unwrap_err();
        assert!(matches!(conflict, MergeError::Tree { input: 1, .. }));
        assert!(conflict.to_string().starts_with("input 1: "));
    }

    #[test]
    fn key_of_another_input_is_refused() {
        let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let other = scanned(CHIMNEY_BETTER_SEED, 3_000);
        let mut again = scanned(ABANDON_ART_SEED, 3_000);
        import(&mut again, CHIMNEY_BETTER_SEED, 1);

        let refused = base.merge([other, again]).unwrap_err();
        assert!(matches!(
            refused,
            MergeError::Wallet {
                input: 2,
                source: WalletImportError::AlreadyInWallet(account),
            } if account == id(1).first_account()
        ));
    }

    #[test]
    fn wallet_of_another_network_is_refused() {
        let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let mainnet = WalletDb::new(
            ChainType::Mainnet,
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: CHIMNEY_BETTER_SEED.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(2_000_000),
                wallet_settings: default_test_wallet_settings(),
            },
        )
        .unwrap();

        let refused = base.merge([mainnet]).unwrap_err();
        assert!(matches!(
            refused,
            MergeError::Wallet {
                input: 1,
                source: WalletImportError::WrongChain(ChainType::Mainnet),
            }
        ));
    }

    /// The post-quantum ledger has its own progress for each wallet. It stays, also for an input
    /// that loses its other data.
    #[test]
    fn post_quantum_ledger_gets_the_new_ids() {
        let ledger = |txid: u8, scanned: u32| {
            let key_id = PqKeyId {
                account_id: FIRST.first_account(),
                key_index: 4,
            };
            let coin = PqCoin {
                key_id,
                value: Zatoshis::const_from_u64(5_000),
                height: height(scanned - 1),
                spend: None,
            };
            let scanned = PqScannedBlock {
                height: height(scanned),
                hash: Some(BlockHash([txid; 32])),
            };
            PqLedger::from_parts(
                BTreeMap::from([(OutputId::new(TxId::from_bytes([txid; 32]), 0), coin)]),
                BTreeMap::from([(FIRST, scanned)]),
            )
        };
        let mut base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let mut synced = scanned(CHIMNEY_BETTER_SEED, 2_000);
        let mut young = SyntheticWalletBuilder::new(ABANDON_ART_SEED)
            .tip(500)
            .build();
        base.chain.pq_ledger = ledger(1, 2_990);
        synced.chain.pq_ledger = ledger(2, 1_990);
        young.chain.pq_ledger = ledger(3, 490);

        let Merged { db, .. } = base.merge([synced, young]).unwrap();
        let ledger = &db.chain.pq_ledger;
        let coins: Vec<_> = ledger.coins().values().collect();
        let owners: Vec<_> = coins
            .iter()
            .map(|coin| (coin.key_id.account_id.wallet_id, coin.key_id.key_index))
            .collect();
        assert_eq!(owners, [(FIRST, 4), (id(1), 4), (id(2), 4)]);
        let scanned = ledger.scanned_blocks().iter();
        assert_eq!(
            scanned
                .map(|(wallet_id, block)| (*wallet_id, block.height, block.hash.is_some()))
                .collect::<Vec<_>>(),
            [
                (FIRST, height(2_990), true),
                (id(1), height(1_990), true),
                (id(2), height(490), true),
            ]
        );
    }

    /// An input that stopped during a sync has scanned blocks in more than one range. The merge
    /// goes back to a scanned block, and the wallet continues after the first range.
    #[test]
    fn input_with_two_scanned_ranges_continues_after_the_first() {
        use pepper_sync::{
            sync::{ScanPriority, ScanRange},
            wallet::SyncState,
        };

        let base = scanned(HOSPITAL_MUSEUM_SEED, 3_000);
        let mut stopped = funded(CHIMNEY_BETTER_SEED, 3_000);
        let ranges = [
            (1..801, ScanPriority::Scanned),
            (801..1_901, ScanPriority::Historic),
            (1_901..3_001, ScanPriority::Scanned),
        ];
        stopped.chain.sync_state = SyncState::new_for_test(
            ranges
                .into_iter()
                .map(|(range, priority)| {
                    ScanRange::from_parts(height(range.start)..height(range.end), priority)
                })
                .collect(),
        );
        stopped.chain.shard_trees = ShardTrees::new();
        let (txid, above) = transaction(0x31, ConfirmationStatus::Confirmed(height(1_950)));
        stopped.chain.wallet_transactions.insert(txid, above);

        let Merged { db, .. } = base.merge([stopped]).unwrap();
        assert_eq!(db.chain.next_blocks, BTreeMap::from([(id(1), height(801))]));
        assert!(!db.chain.wallet_transactions.contains_key(&txid));
        assert_eq!(owners(&db), [id(1)]);
    }

    /// The final block of the input is not scanned, and its trees have a checkpoint only at a
    /// scanned block. The merge goes back to the last scanned block below it.
    #[test]
    fn input_goes_back_to_a_scanned_block() {
        use pepper_sync::{
            sync::{ScanPriority, ScanRange},
            wallet::SyncState,
        };

        let mut stopped = without_trees(HOSPITAL_MUSEUM_SEED, 3_000);
        let ranges = [
            (1..801, ScanPriority::Scanned),
            (801..2_501, ScanPriority::Historic),
            (2_501..3_001, ScanPriority::Scanned),
        ];
        let ranges = ranges.into_iter().map(|(range, priority)| {
            ScanRange::from_parts(height(range.start)..height(range.end), priority)
        });
        stopped.chain.sync_state = SyncState::new_for_test(ranges.collect());

        let Merged { db, .. } = stopped.merge([]).unwrap();
        let scanned = ScanRange::from_parts(height(1)..height(801), ScanPriority::Scanned);
        assert_eq!(db.chain.sync_state.scan_ranges(), [scanned]);
    }
}
