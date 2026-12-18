//! The file layouts 41 to 43. They have the fields of one wallet in sequence, without a
//! hierarchy.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

use ekdromos_common::{
    chain::ChainType,
    keys::{
        ReceiverSelection, Revision, TransparentAddressId, UnifiedAddressId, UnifiedAddressSpec,
        UnifiedKeyStore, WalletAccountId, WalletId,
    },
    pq::{PqLedger, PqReceivers},
    price::PriceList,
    serialization::{ReadableWriteable, invalid_data},
    wallet::KeyIdInterface as _,
};
use zcash_encoding::Vector;
use zip32::AccountId;

use crate::{
    file::{
        AccountRecord, ChainState, WalletFile, WalletRecord, collect_unique, read_account_id,
        read_birthday, read_mnemonic,
    },
    settings::WalletSettings,
};

/// Reads the part after the chain type into a file with one wallet.
pub(crate) fn read_body<R: Read>(
    mut reader: R,
    chain_type: ChainType,
    version: u64,
) -> io::Result<WalletFile> {
    let mnemonic = read_mnemonic(&mut reader)?;
    let birthday = read_birthday(&mut reader, chain_type)?;
    let key_stores: BTreeMap<AccountId, UnifiedKeyStore> = collect_unique(
        Vector::read(&mut reader, |r| {
            let account_id = read_account_id(&mut *r)?;
            Ok((account_id, UnifiedKeyStore::read(r, chain_type)?))
        })?,
        BTreeMap::len,
        "account",
    )?;
    let unified_addresses: BTreeMap<UnifiedAddressId, UnifiedAddressSpec> = collect_unique(
        Vector::read(&mut reader, |r| {
            let address_id = UnifiedAddressId::read(&mut *r)?;
            let spec = if version >= 43 {
                UnifiedAddressSpec::read(r)?
            } else {
                // The releases that wrote these layouts encoded each address at Revision 0.
                UnifiedAddressSpec {
                    receivers: ReceiverSelection::read(r, ())?,
                    revision: Revision::R0,
                }
            };
            Ok((address_id, spec))
        })?,
        BTreeMap::len,
        "unified address id",
    )?;
    let transparent_addresses: BTreeSet<TransparentAddressId> = collect_unique(
        Vector::read(&mut reader, |r| TransparentAddressId::read(r))?,
        BTreeSet::len,
        "transparent address id",
    )?;
    let mut chain = ChainState::read_shared(&mut reader, chain_type)?;
    let wallet_settings = WalletSettings::read(&mut reader)?;
    let price_list = PriceList::read(&mut reader, ())?;
    let pq_receivers = if version >= 42 {
        let (receivers, ledger) = PqLedger::read_with_receivers(&mut reader)?;
        chain.pq_ledger = ledger;
        receivers
    } else {
        PqReceivers::new()
    };

    let mut accounts: BTreeMap<_, _> = key_stores
        .into_iter()
        .map(|(account_id, keys)| {
            let account = AccountRecord {
                keys,
                unified_addresses: BTreeMap::new(),
                transparent_addresses: BTreeSet::new(),
                pq_receivers: Vec::new(),
                watched_transparent: Vec::new(),
            };
            (account_id, account)
        })
        .collect();
    for (id, spec) in unified_addresses {
        account(&mut accounts, id.account_id)?
            .unified_addresses
            .insert(id.address_index, spec);
    }
    for id in transparent_addresses {
        account(&mut accounts, id.account_id())?
            .transparent_addresses
            .insert((id.scope(), id.address_index()));
    }
    for (id, receivers) in pq_receivers {
        account(&mut accounts, id)?.pq_receivers = receivers;
    }

    let light_wallet = WalletRecord {
        name: String::new(),
        mnemonic,
        birthday,
        is_paused: false,
        accounts,
    };
    let file = WalletFile {
        read_version: version,
        chain_type,
        wallets: BTreeMap::from([(WalletId::FIRST, light_wallet)]),
        chain,
        wallet_settings,
        price_list,
    };
    file.check_wallets()?;
    Ok(file)
}

fn account(
    accounts: &mut BTreeMap<AccountId, AccountRecord>,
    id: WalletAccountId,
) -> io::Result<&mut AccountRecord> {
    accounts
        .get_mut(&id.account_id)
        .filter(|_| id.wallet_id == WalletId::FIRST)
        .ok_or_else(|| invalid_data(format!("data of account {id}, which has no keys")))
}

/// Writes `file` in layout 41, 42 or 43, for tests of the reader. Only the first wallet is written.
#[cfg(any(test, feature = "test-features"))]
pub fn write_flat(file: &WalletFile, version: u64) -> Vec<u8> {
    use byteorder::{LittleEndian, WriteBytesExt as _};
    use zcash_encoding::Optional;

    use crate::file::{write_height, write_mnemonic};

    let light_wallet = &file.wallets[&WalletId::FIRST];
    let accounts = &light_wallet.accounts;
    let mut out = Vec::new();
    let mut write = || {
        out.write_u64::<LittleEndian>(version)?;
        file.chain_type.write(&mut out)?;
        write_mnemonic(&mut out, light_wallet.mnemonic.as_ref())?;
        write_height(&mut out, light_wallet.birthday)?;
        let key_stores: Vec<_> = accounts.iter().collect();
        Vector::write(&mut out, &key_stores, |w, (account_id, account)| {
            w.write_u32::<LittleEndian>((**account_id).into())?;
            account.keys.write(w, file.chain_type)
        })?;
        let unified: Vec<_> = accounts
            .iter()
            .flat_map(|(account_id, account)| {
                account.unified_addresses.iter().map(|(index, spec)| {
                    let id = UnifiedAddressId {
                        account_id: (*account_id).into(),
                        address_index: *index,
                    };
                    (id, spec)
                })
            })
            .collect();
        Vector::write(&mut out, &unified, |w, (id, spec)| {
            id.write(&mut *w)?;
            if version >= 43 {
                spec.write(w)
            } else {
                spec.receivers.write(w, ())
            }
        })?;
        let transparent: Vec<_> = accounts
            .iter()
            .flat_map(|(account_id, account)| {
                account.transparent_addresses.iter().map(|(scope, index)| {
                    TransparentAddressId::new((*account_id).into(), *scope, *index)
                })
            })
            .collect();
        Vector::write(&mut out, &transparent, |w, id| id.write(w))?;
        file.chain.write_shared(&mut out, &file.chain_type)?;
        file.wallet_settings.write(&mut out)?;
        file.price_list.write(&mut out, ())?;
        if version >= 42 {
            out.write_u8(0)?;
            let receivers: Vec<_> = accounts
                .iter()
                .filter(|(_, account)| !account.pq_receivers.is_empty())
                .collect();
            Vector::write(&mut out, &receivers, |w, (account_id, account)| {
                w.write_u32::<LittleEndian>((**account_id).into())?;
                Vector::write(w, &account.pq_receivers, |w, receiver| receiver.write(w))
            })?;
            file.chain.pq_ledger.write_coins(&mut out)?;
            let scanned = file.chain.pq_ledger.scanned(WalletId::FIRST);
            Optional::write(&mut out, scanned, |w, scanned| scanned.write(w))?;
        }
        io::Result::Ok(())
    };
    write().expect("in-memory writes succeed");
    out
}
