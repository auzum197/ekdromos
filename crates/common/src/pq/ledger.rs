//! The post-quantum transparent coins of a wallet.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use zcash_encoding::{Optional, Vector};
use zcash_primitives::{block::BlockHash, transaction::TxId};
use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
use zcash_transparent::pq::ParameterSet;
use zip32::AccountId;

use super::{PqReceiver, SETTLEMENT_DEPTH, window_end};
use crate::{
    serialization::{ReadableWriteable, collect_unique, invalid_data},
    wallet::OutputId,
};

/// The key that a coin pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqKeyId {
    /// Account of the key.
    pub account_id: AccountId,
    /// Index of the external key in the account.
    pub key_index: u32,
}

/// The transaction that spends a coin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSpend {
    /// Transaction ID.
    pub txid: TxId,
    /// Height of the block that has the transaction.
    pub height: BlockHeight,
}

/// A mined output that pays a receiver of the wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCoin {
    /// The key that the output pays.
    pub key_id: PqKeyId,
    /// Value of the output.
    pub value: Zatoshis,
    /// Height of the block that has the output.
    pub height: BlockHeight,
    /// The spend of the output, if it is spent.
    pub spend: Option<PqSpend>,
}

/// The last block that the ledger includes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqScannedBlock {
    /// Block height.
    pub height: BlockHeight,
    /// Block hash. `None` after a rewind, which does not know the hash at its height.
    pub hash: Option<BlockHash>,
}

/// The receivers that a wallet watches and the coins that pay them.
///
/// Blocks enter in height order, so a payment is always recorded before its spend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqLedger {
    receivers: BTreeMap<AccountId, Vec<PqReceiver>>,
    coins: BTreeMap<OutputId, PqCoin>,
    scanned: Option<PqScannedBlock>,
}

impl PqLedger {
    /// The watched receivers of each account. The position of a receiver is its key index.
    #[must_use]
    pub fn receivers(&self) -> &BTreeMap<AccountId, Vec<PqReceiver>> {
        &self.receivers
    }

    /// The coins of the wallet, with the spent ones.
    #[must_use]
    pub fn coins(&self) -> &BTreeMap<OutputId, PqCoin> {
        &self.coins
    }

    /// The last block that the ledger includes, or `None` before the first scan.
    #[must_use]
    pub fn scanned(&self) -> Option<PqScannedBlock> {
        self.scanned
    }

    /// The end of the key index window of `account_id`, from the payments that are settled at
    /// the last scanned block.
    #[must_use]
    pub fn window_end(&self, account_id: AccountId) -> u32 {
        let Some(scanned) = self.scanned else {
            return window_end(&BTreeSet::new());
        };
        let settled = self
            .coins
            .values()
            .filter(|coin| coin.key_id.account_id == account_id)
            .filter(|coin| scanned.height + 1 >= coin.height + SETTLEMENT_DEPTH)
            .map(|coin| coin.key_id.key_index)
            .collect();
        window_end(&settled)
    }

    /// Watches more receivers of `account_id`, at the key indices after the present ones.
    ///
    /// A wallet gives out such a receiver only after the first payment to the previous one, so
    /// the ledger is rewound to that payment.
    pub fn extend_receivers(&mut self, account_id: AccountId, receivers: Vec<PqReceiver>) {
        if receivers.is_empty() {
            return;
        }
        let watched = self.receivers.entry(account_id).or_default();
        let last_index = watched.len().checked_sub(1);
        watched.extend(receivers);

        let first_payment = self
            .coins
            .values()
            .filter(|coin| coin.key_id.account_id == account_id)
            .filter(|coin| Some(coin.key_id.key_index as usize) == last_index)
            .map(|coin| coin.height)
            .min();
        match first_payment {
            Some(height) => self.rewind(height - 1),
            None => self.clear(),
        }
    }

    /// Replaces the receivers of `account_id`. The ledger is cleared if they are different.
    pub fn set_receivers(&mut self, account_id: AccountId, receivers: Vec<PqReceiver>) {
        if self.receivers.get(&account_id) != Some(&receivers) {
            self.receivers.insert(account_id, receivers);
            self.clear();
        }
    }

    /// Records an output that pays `key_id`.
    pub fn add_coin(
        &mut self,
        output_id: OutputId,
        key_id: PqKeyId,
        value: Zatoshis,
        height: BlockHeight,
    ) {
        self.coins.insert(
            output_id,
            PqCoin {
                key_id,
                value,
                height,
                spend: None,
            },
        );
    }

    /// Records the spend of `output_id` if it is a coin of the wallet.
    pub fn spend_coin(&mut self, output_id: OutputId, spend: PqSpend) {
        if let Some(coin) = self.coins.get_mut(&output_id) {
            coin.spend = Some(spend);
        }
    }

    /// Records that the ledger includes the block and each block below it.
    pub fn set_scanned(&mut self, height: BlockHeight, hash: BlockHash) {
        self.scanned = Some(PqScannedBlock {
            height,
            hash: Some(hash),
        });
    }

    /// Removes the data above `height`.
    pub fn rewind(&mut self, height: BlockHeight) {
        if self.scanned.is_none_or(|scanned| scanned.height <= height) {
            return;
        }
        self.coins.retain(|_, coin| coin.height <= height);
        for coin in self.coins.values_mut() {
            coin.spend = coin.spend.filter(|spend| spend.height <= height);
        }
        self.scanned = Some(PqScannedBlock { height, hash: None });
    }

    /// Removes the data from the block chain. The receivers stay.
    pub fn clear(&mut self) {
        self.coins.clear();
        self.scanned = None;
    }
}

impl PqReceiver {
    fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let scheme = reader.read_u8()?;
        let parameters = ParameterSet::from_scheme(scheme)
            .ok_or_else(|| invalid_data(format!("unknown post-quantum scheme {scheme}")))?;
        let mut commitment = [0; 32];
        reader.read_exact(&mut commitment)?;
        Ok(Self {
            parameters,
            commitment,
        })
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_u8(self.parameters.scheme())?;
        writer.write_all(&self.commitment)
    }
}

fn read_height<R: Read>(mut reader: R) -> io::Result<BlockHeight> {
    reader.read_u32::<LittleEndian>().map(BlockHeight::from_u32)
}

fn write_height<W: Write>(mut writer: W, height: BlockHeight) -> io::Result<()> {
    writer.write_u32::<LittleEndian>(height.into())
}

fn read_account_id<R: Read>(mut reader: R) -> io::Result<AccountId> {
    AccountId::try_from(reader.read_u32::<LittleEndian>()?).map_err(invalid_data)
}

impl PqCoin {
    fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            key_id: PqKeyId {
                account_id: read_account_id(&mut reader)?,
                key_index: reader.read_u32::<LittleEndian>()?,
            },
            value: Zatoshis::from_u64(reader.read_u64::<LittleEndian>()?).map_err(invalid_data)?,
            height: read_height(&mut reader)?,
            spend: Optional::read(&mut reader, |mut r| {
                Ok(PqSpend {
                    txid: TxId::read(&mut r)?,
                    height: read_height(r)?,
                })
            })?,
        })
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_u32::<LittleEndian>(self.key_id.account_id.into())?;
        writer.write_u32::<LittleEndian>(self.key_id.key_index)?;
        writer.write_u64::<LittleEndian>(self.value.into_u64())?;
        write_height(&mut writer, self.height)?;
        Optional::write(&mut writer, self.spend, |mut w, spend| {
            spend.txid.write(&mut w)?;
            write_height(w, spend.height)
        })
    }
}

impl ReadableWriteable for PqLedger {
    const VERSION: u8 = 0;

    fn read<R: Read>(mut reader: R, (): ()) -> io::Result<Self> {
        Self::get_version(&mut reader)?;
        let receivers: BTreeMap<_, _> = collect_unique(
            Vector::read(&mut reader, |r| {
                Ok((
                    read_account_id(&mut *r)?,
                    Vector::read(&mut *r, |r| PqReceiver::read(r))?,
                ))
            })?,
            BTreeMap::len,
            "post-quantum account",
        )?;
        let coins: BTreeMap<_, _> = collect_unique(
            Vector::read(&mut reader, |r| {
                Ok((OutputId::read(&mut *r)?, PqCoin::read(r)?))
            })?,
            BTreeMap::len,
            "post-quantum coin",
        )?;
        let scanned = Optional::read(&mut reader, |mut r| {
            let height = read_height(&mut r)?;
            let hash = Optional::read(r, |r| {
                let mut hash = [0; 32];
                r.read_exact(&mut hash)?;
                Ok(BlockHash(hash))
            })?;
            Ok(PqScannedBlock { height, hash })
        })?;

        let is_watched = |key_id: &PqKeyId| {
            receivers
                .get(&key_id.account_id)
                .is_some_and(|watched: &Vec<_>| (key_id.key_index as usize) < watched.len())
        };
        if !coins.values().all(|coin| is_watched(&coin.key_id)) {
            return Err(invalid_data("post-quantum coin of an unknown receiver"));
        }

        Ok(Self {
            receivers,
            coins,
            scanned,
        })
    }

    fn write<W: Write>(&self, mut writer: W, (): ()) -> io::Result<()> {
        writer.write_u8(Self::VERSION)?;
        Vector::write(
            &mut writer,
            &self.receivers.iter().collect::<Vec<_>>(),
            |mut w, (account_id, receivers)| {
                w.write_u32::<LittleEndian>(u32::from(**account_id))?;
                Vector::write(&mut w, receivers, |w, receiver| receiver.write(w))
            },
        )?;
        Vector::write(
            &mut writer,
            &self.coins.iter().collect::<Vec<_>>(),
            |mut w, (output_id, coin)| {
                output_id.write(&mut w)?;
                coin.write(w)
            },
        )?;
        Optional::write(&mut writer, self.scanned, |mut w, scanned| {
            write_height(&mut w, scanned.height)?;
            Optional::write(w, scanned.hash, |w, hash| w.write_all(&hash.0))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAID: BlockHeight = BlockHeight::from_u32(50);
    const SPENT: BlockHeight = BlockHeight::from_u32(60);

    fn receiver(tag: u8) -> PqReceiver {
        PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [tag; 32],
        }
    }

    fn output_id(tag: u8) -> OutputId {
        OutputId::new(TxId::from_bytes([tag; 32]), 3)
    }

    /// One coin that is paid at [`PAID`] and spent at [`SPENT`], scanned to `scanned`.
    fn ledger(scanned: u32) -> PqLedger {
        let mut ledger = PqLedger::default();
        ledger.set_receivers(AccountId::ZERO, vec![receiver(1)]);
        let key_id = PqKeyId {
            account_id: AccountId::ZERO,
            key_index: 0,
        };
        ledger.add_coin(output_id(1), key_id, Zatoshis::const_from_u64(7), PAID);
        let txid = TxId::from_bytes([2; 32]);
        ledger.spend_coin(
            output_id(1),
            PqSpend {
                txid,
                height: SPENT,
            },
        );
        ledger.set_scanned(BlockHeight::from_u32(scanned), BlockHash([9; 32]));
        ledger
    }

    #[test]
    fn written_ledger_is_read_back() {
        for ledger in [PqLedger::default(), ledger(70)] {
            let mut bytes = vec![];
            ledger.write(&mut bytes, ()).unwrap();
            assert_eq!(PqLedger::read(&bytes[..], ()).unwrap(), ledger);
        }
    }

    #[test]
    fn layout_is_pinned() {
        let mut bytes = vec![];
        ledger(70).write(&mut bytes, ()).unwrap();
        let expected = [
            "00",
            // one account with one receiver
            "01",
            "00000000",
            "01",
            "01",
            &"01".repeat(32),
            // one coin: outpoint, key, value, height and spend
            "01",
            &"01".repeat(32),
            "03000000",
            "00000000",
            "00000000",
            "0700000000000000",
            "32000000",
            "01",
            &"02".repeat(32),
            "3c000000",
            // the scanned block
            "01",
            "46000000",
            "01",
            &"09".repeat(32),
        ]
        .concat();
        assert_eq!(hex::encode(bytes), expected);
    }

    #[test]
    fn coin_of_an_unknown_receiver_is_not_read() {
        let mut ledger = ledger(70);
        ledger.receivers.clear();
        let mut bytes = vec![];
        ledger.write(&mut bytes, ()).unwrap();
        assert!(PqLedger::read(&bytes[..], ()).is_err());
    }

    #[test]
    fn rewind_removes_the_spends_and_the_coins_above_the_height() {
        let mut ledger = ledger(70);
        ledger.rewind(SPENT - 1);
        assert_eq!(ledger.coins[&output_id(1)].spend, None);
        ledger.rewind(PAID - 1);
        assert!(ledger.coins.is_empty());
        let scanned = ledger.scanned().unwrap();
        assert_eq!((scanned.height, scanned.hash), (PAID - 1, None));
    }

    #[test]
    fn window_moves_at_100_confirmations() {
        assert_eq!(ledger(148).window_end(AccountId::ZERO), 1);
        assert_eq!(ledger(149).window_end(AccountId::ZERO), 2);
    }

    #[test]
    fn second_receiver_is_scanned_from_the_first_payment() {
        let mut ledger = ledger(149);
        ledger.extend_receivers(AccountId::ZERO, vec![receiver(2)]);
        assert_eq!(ledger.receivers[&AccountId::ZERO].len(), 2);
        assert_eq!(ledger.scanned().unwrap().height, PAID - 1);
    }

    #[test]
    fn only_different_receivers_clear_the_ledger() {
        let mut ledger = ledger(70);
        ledger.set_receivers(AccountId::ZERO, vec![receiver(1)]);
        assert_eq!(ledger.coins.len(), 1);
        ledger.set_receivers(AccountId::ZERO, vec![receiver(1), receiver(2)]);
        assert!(ledger.coins.is_empty());
        assert_eq!(ledger.scanned(), None);
    }
}
