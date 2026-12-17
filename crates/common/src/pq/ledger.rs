//! The post-quantum transparent coins of a wallet.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use zcash_encoding::{Optional, Vector};
use zcash_primitives::{block::BlockHash, transaction::TxId};
use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
use zcash_transparent::pq::ParameterSet;

use super::PqReceiver;
use crate::{
    keys::{KeyringAccountId, KeyringId},
    serialization::{ReadableWriteable, check_oldest_version, collect_unique, invalid_data},
    wallet::OutputId,
};

/// The key that a coin pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PqKeyId {
    /// Account of the key.
    pub account_id: KeyringAccountId,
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

/// The last block that was scanned for a keyring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqScannedBlock {
    /// Block height.
    pub height: BlockHeight,
    /// Block hash. `None` after a rewind, which does not know the hash at its height.
    pub hash: Option<BlockHash>,
}

/// The post-quantum transparent coins of a wallet, with the scan progress of each keyring.
///
/// Blocks enter in height order for each keyring, so a payment is always recorded before its spend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqLedger {
    coins: BTreeMap<OutputId, PqCoin>,
    scanned: BTreeMap<KeyringId, PqScannedBlock>,
}

impl PqLedger {
    /// The coins of the wallet, with the spent ones.
    #[must_use]
    pub fn coins(&self) -> &BTreeMap<OutputId, PqCoin> {
        &self.coins
    }

    /// The last block that was scanned for `keyring_id`, or `None` before the first scan.
    #[must_use]
    pub fn scanned(&self, keyring_id: KeyringId) -> Option<PqScannedBlock> {
        self.scanned.get(&keyring_id).copied()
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

    /// Records the spend of `output_id` if it is a coin of `keyring_id`.
    pub fn spend_coin(&mut self, keyring_id: KeyringId, output_id: OutputId, spend: PqSpend) {
        if let Some(coin) = self
            .coins
            .get_mut(&output_id)
            .filter(|coin| coin.key_id.account_id.keyring_id == keyring_id)
        {
            coin.spend = Some(spend);
        }
    }

    /// Records that the block and each block below it were scanned for `keyring_id`.
    pub fn set_scanned(&mut self, keyring_id: KeyringId, height: BlockHeight, hash: BlockHash) {
        self.scanned.insert(
            keyring_id,
            PqScannedBlock {
                height,
                hash: Some(hash),
            },
        );
    }

    /// Removes the data of `keyring_id` above `height`.
    pub fn rewind(&mut self, keyring_id: KeyringId, height: BlockHeight) {
        if self
            .scanned(keyring_id)
            .is_none_or(|scanned| scanned.height <= height)
        {
            return;
        }
        self.coins.retain(|_, coin| {
            coin.key_id.account_id.keyring_id != keyring_id || coin.height <= height
        });
        for coin in self.coins.values_mut() {
            if coin.key_id.account_id.keyring_id == keyring_id {
                coin.spend = coin.spend.filter(|spend| spend.height <= height);
            }
        }
        self.scanned
            .insert(keyring_id, PqScannedBlock { height, hash: None });
    }

    /// Removes the data of `keyring_id`, which is then scanned again.
    pub fn clear_keyring(&mut self, keyring_id: KeyringId) {
        self.coins
            .retain(|_, coin| coin.key_id.account_id.keyring_id != keyring_id);
        self.scanned.remove(&keyring_id);
    }

    /// Removes the data of all keyrings.
    pub fn clear(&mut self) {
        self.coins.clear();
        self.scanned.clear();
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

/// The receivers of each account. The position of a receiver is its key index.
pub type PqReceivers = BTreeMap<KeyringAccountId, Vec<PqReceiver>>;

/// Reads the receivers that [`write_receivers`] wrote.
pub fn read_receivers<R: Read>(mut reader: R) -> io::Result<PqReceivers> {
    collect_unique(
        Vector::read(&mut reader, |r| {
            Ok((
                KeyringAccountId::read(&mut *r)?,
                Vector::read(&mut *r, |r| PqReceiver::read(r))?,
            ))
        })?,
        BTreeMap::len,
        "post-quantum account",
    )
}

/// Writes the receivers of each account.
pub fn write_receivers<W: Write>(mut writer: W, receivers: &PqReceivers) -> io::Result<()> {
    Vector::write(
        &mut writer,
        &receivers.iter().collect::<Vec<_>>(),
        |mut w, (account_id, receivers)| {
            account_id.write(&mut w)?;
            Vector::write(&mut w, receivers, |w, receiver| receiver.write(w))
        },
    )
}

impl PqScannedBlock {
    fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let height = read_height(&mut reader)?;
        let hash = Optional::read(reader, |mut r| {
            let mut hash = [0; 32];
            r.read_exact(&mut hash)?;
            Ok(BlockHash(hash))
        })?;
        Ok(Self { height, hash })
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        write_height(&mut writer, self.height)?;
        Optional::write(writer, self.hash, |mut w, hash| w.write_all(&hash.0))
    }
}

impl PqCoin {
    fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            key_id: PqKeyId {
                account_id: KeyringAccountId::read(&mut reader)?,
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
        self.key_id.account_id.write(&mut writer)?;
        writer.write_u32::<LittleEndian>(self.key_id.key_index)?;
        writer.write_u64::<LittleEndian>(self.value.into_u64())?;
        write_height(&mut writer, self.height)?;
        Optional::write(&mut writer, self.spend, |mut w, spend| {
            spend.txid.write(&mut w)?;
            write_height(w, spend.height)
        })
    }
}

impl PqLedger {
    /// Reads struct version 0, which has the receivers before the coins and one scanned block for
    /// the only keyring.
    pub fn read_with_receivers<R: Read>(mut reader: R) -> io::Result<(PqReceivers, Self)> {
        match reader.read_u8()? {
            0 => (),
            version => {
                return Err(invalid_data(format!(
                    "post-quantum ledger version {version}"
                )));
            }
        }
        let receivers = read_receivers(&mut reader)?;
        let coins = Self::read_coins(&mut reader)?;
        let scanned = Optional::read(reader, |r| PqScannedBlock::read(r))?
            .map(|scanned| (KeyringId::FIRST, scanned))
            .into_iter()
            .collect();
        Ok((receivers, Self { coins, scanned }))
    }

    fn read_coins<R: Read>(mut reader: R) -> io::Result<BTreeMap<OutputId, PqCoin>> {
        collect_unique(
            Vector::read(&mut reader, |r| {
                Ok((OutputId::read(&mut *r)?, PqCoin::read(r)?))
            })?,
            BTreeMap::len,
            "post-quantum coin",
        )
    }
}

impl ReadableWriteable for PqLedger {
    const VERSION: u8 = 1;

    fn read<R: Read>(mut reader: R, (): ()) -> io::Result<Self> {
        let version = Self::get_version(&mut reader)?;
        check_oldest_version(version, 1, "PqLedger")?;
        Ok(Self {
            coins: Self::read_coins(&mut reader)?,
            scanned: collect_unique(
                Vector::read(&mut reader, |r| {
                    let keyring_id = KeyringId::from(r.read_u32::<LittleEndian>()?);
                    Ok((keyring_id, PqScannedBlock::read(r)?))
                })?,
                BTreeMap::len,
                "post-quantum keyring",
            )?,
        })
    }

    fn write<W: Write>(&self, mut writer: W, (): ()) -> io::Result<()> {
        writer.write_u8(Self::VERSION)?;
        Vector::write(
            &mut writer,
            &self.coins.iter().collect::<Vec<_>>(),
            |mut w, (output_id, coin)| {
                output_id.write(&mut w)?;
                coin.write(w)
            },
        )?;
        Vector::write(
            &mut writer,
            &self.scanned.iter().collect::<Vec<_>>(),
            |mut w, (keyring_id, scanned)| {
                w.write_u32::<LittleEndian>((**keyring_id).into())?;
                scanned.write(&mut w)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use zip32::AccountId;

    use super::*;

    const PAID: BlockHeight = BlockHeight::from_u32(50);
    const SPENT: BlockHeight = BlockHeight::from_u32(60);

    fn output_id(tag: u8) -> OutputId {
        OutputId::new(TxId::from_bytes([tag; 32]), 3)
    }

    fn second() -> KeyringId {
        KeyringId::FIRST.next().unwrap()
    }

    /// One coin of each keyring that is paid at [`PAID`] and spent at [`SPENT`], scanned to
    /// `scanned`.
    fn ledger(keyring_ids: &[KeyringId], scanned: u32) -> PqLedger {
        let mut ledger = PqLedger::default();
        for (tag, keyring_id) in (1..).zip(keyring_ids) {
            let key_id = PqKeyId {
                account_id: keyring_id.account(AccountId::ZERO),
                key_index: 0,
            };
            ledger.add_coin(output_id(tag), key_id, Zatoshis::const_from_u64(7), PAID);
            let txid = TxId::from_bytes([tag + 1; 32]);
            let height = SPENT;
            ledger.spend_coin(*keyring_id, output_id(tag), PqSpend { txid, height });
            ledger.set_scanned(*keyring_id, scanned.into(), BlockHash([9; 32]));
        }
        ledger
    }

    #[test]
    fn written_ledger_is_read_back() {
        for ledger in [
            PqLedger::default(),
            ledger(&[KeyringId::FIRST], 70),
            ledger(&[KeyringId::FIRST, second()], 70),
        ] {
            let mut bytes = vec![];
            ledger.write(&mut bytes, ()).unwrap();
            assert_eq!(PqLedger::read(&bytes[..], ()).unwrap(), ledger);
        }
    }

    fn coin_bytes(account: &str) -> String {
        [
            "01",
            &"01".repeat(32),
            "03000000",
            account,
            "00000000",
            "0700000000000000",
            "32000000",
            "01",
            &"02".repeat(32),
            "3c000000",
        ]
        .concat()
    }

    fn scanned_bytes() -> String {
        ["46000000", "01", &"09".repeat(32)].concat()
    }

    #[test]
    fn layout_is_pinned() {
        for (keyring_id, account, keyring) in [
            (KeyringId::FIRST, "00000000", "00000000"),
            (second(), "0000008001000000", "01000000"),
        ] {
            let mut bytes = vec![];
            ledger(&[keyring_id], 70).write(&mut bytes, ()).unwrap();
            let expected = ["01", &coin_bytes(account), "01", keyring, &scanned_bytes()].concat();
            assert_eq!(hex::encode(bytes), expected);
        }
    }

    #[test]
    fn version_0_is_read_as_the_first_keyring() {
        let receiver = ["01", &"01".repeat(32)].concat();
        let coin = coin_bytes("00000000");
        let bytes = [
            "00",
            "01",
            "00000000",
            "01",
            &receiver,
            &coin,
            "01",
            &scanned_bytes(),
        ]
        .concat();
        let (receivers, read) =
            PqLedger::read_with_receivers(&hex::decode(bytes).unwrap()[..]).unwrap();
        assert_eq!(read, ledger(&[KeyringId::FIRST], 70));
        let receiver = PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [1; 32],
        };
        let account_id = KeyringAccountId::from(AccountId::ZERO);
        assert_eq!(receivers, PqReceivers::from([(account_id, vec![receiver])]));
    }

    #[test]
    fn rewind_removes_the_spends_and_the_coins_above_the_height() {
        let mut ledger = ledger(&[KeyringId::FIRST], 70);
        ledger.rewind(KeyringId::FIRST, SPENT - 1);
        assert_eq!(ledger.coins[&output_id(1)].spend, None);
        ledger.rewind(KeyringId::FIRST, PAID - 1);
        assert!(ledger.coins.is_empty());
        let scanned = ledger.scanned(KeyringId::FIRST).unwrap();
        assert_eq!((scanned.height, scanned.hash), (PAID - 1, None));
    }

    #[test]
    fn a_keyring_is_changed_alone() {
        let both = ledger(&[KeyringId::FIRST, second()], 70);
        let other = both.coins[&output_id(1)].clone();

        let mut rewound = both.clone();
        rewound.rewind(second(), PAID - 1);
        let mut cleared = both.clone();
        cleared.clear_keyring(second());
        assert_eq!(cleared.scanned(second()), None);

        for ledger in [rewound, cleared] {
            assert_eq!(
                ledger.coins,
                BTreeMap::from([(output_id(1), other.clone())])
            );
            assert_eq!(
                ledger.scanned(KeyringId::FIRST),
                both.scanned(KeyringId::FIRST)
            );
        }
    }
}
