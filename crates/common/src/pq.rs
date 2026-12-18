//! Post-quantum transparent receivers (ZIP 333 keys, ZIP 273 commitments).
//!
//! Each key is a hardened child of the wallet seed. A unified spending or viewing key cannot
//! derive one.

use std::ops::Range;

use secrecy::SecretVec;
use zcash_address::unified::{
    Container as _, Encoding as _, Ivk, PQ_FORMAT_0_TYPECODE, PQ_RECEIVER_BYTES, ParseError,
    Revision, Uitem, Uivk,
};
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::pq::{ParameterSet, single_key};
use zip32::AccountId;
use zpq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner as _, PqSignerError, SeedPqSigner};

use crate::{chain::ChainType, keys::WalletId};

mod ledger;

pub use ledger::{PqCoin, PqKeyId, PqLedger, PqReceivers, PqScannedBlock, PqSpend};

/// The key indices that a wallet with the seed derives and watches.
///
/// The initial restrictions of ZIP 333 fix this window. A payment does not move it, so a new
/// address always has key index 0.
pub const EXTERNAL_WINDOW: Range<u32> = 0..1;

/// A receiver that an output pays if it has the same parameters and commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqReceiver {
    /// The signature scheme of the key.
    pub parameters: ParameterSet,
    /// The commitment to the script that spends the output.
    pub commitment: [u8; 32],
}

impl PqReceiver {
    /// Returns the unified address that has only this receiver.
    #[must_use]
    pub fn address(&self) -> UnifiedAddress {
        UnifiedAddress::from_pq_transparent_receiver(
            self.parameters.address_scheme(),
            self.commitment,
            None,
            None,
        )
    }
}

/// The receivers that a wallet watches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedReceivers {
    /// The wallet.
    pub wallet_id: WalletId,
    /// The first block that can pay a receiver.
    pub birthday: BlockHeight,
    /// Each receiver with its key.
    pub receivers: Vec<(PqKeyId, PqReceiver)>,
    /// Whether the wallet has no viewing key. The receivers are then all that it watches, so a
    /// source without post-quantum transparent data is an error for it.
    pub without_keys: bool,
}

/// An imported list has a different receiver at a key index that the wallet watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the receiver list has a different receiver at key index {key_index}")]
pub struct ChangedReceiver {
    /// The first key index that is different.
    pub key_index: u32,
}

/// Replaces `watched` with `imported` if that only adds receivers at the end. Returns whether it
/// adds any.
///
/// `imported` is the full list from key index 0 (ZIP 273, "Append-only re-exports"). A list that is
/// a prefix of the present one changes nothing.
pub fn append_receivers(
    watched: &mut Vec<PqReceiver>,
    imported: Vec<PqReceiver>,
) -> Result<bool, ChangedReceiver> {
    if let Some(key_index) = (0..)
        .zip(watched.iter().zip(&imported))
        .find_map(|(key_index, (known, imported))| (known != imported).then_some(key_index))
    {
        return Err(ChangedReceiver { key_index });
    }
    let is_longer = imported.len() > watched.len();
    if is_longer {
        *watched = imported;
    }
    Ok(is_longer)
}

/// A receiver was not derived.
#[derive(Debug, thiserror::Error)]
pub enum PqReceiverError {
    /// The chain has no activation height for NU8.
    #[error("NU8 has no activation height on {0}")]
    Nu8NotScheduled(ChainType),
    /// The key index is 2^31 or more.
    #[error("post-quantum transparent key index {0} is out of range")]
    KeyIndex(u32),
    /// The signer returned an error.
    #[error("post-quantum transparent key derivation failed: {0}")]
    Signer(PqSignerError),
    /// The public key does not agree with the signature scheme.
    #[error("post-quantum transparent public key: {0}")]
    PublicKey(#[from] single_key::Error),
}

/// Derives the external receivers of `account` at `key_indices`, with keys of the regular mode.
pub fn external_receivers(
    chain_type: ChainType,
    seed: &SecretVec<u8>,
    account: AccountId,
    key_indices: Range<u32>,
) -> Result<Vec<PqReceiver>, PqReceiverError> {
    let activation = chain_type
        .activation_height(NetworkUpgrade::Nu8)
        .ok_or(PqReceiverError::Nu8NotScheduled(chain_type))?;
    let key_index = |index| PqKeyIndex::new(index).ok_or(PqReceiverError::KeyIndex(index));
    let key_indices = key_index(key_indices.start)?..key_index(key_indices.end)?;

    SeedPqSigner::new(seed, &chain_type, activation)
        .and_then(|mut signer| {
            signer.keygen_public(account, PqKeyPolicy::first_slice(), key_indices)
        })
        .map_err(PqReceiverError::Signer)?
        .iter()
        .map(|key| {
            let parameters = ParameterSet::Bonsai;
            Ok(PqReceiver {
                parameters,
                commitment: single_key::commitment(parameters, &key.public_key)?,
            })
        })
        .collect()
}

/// A list of post-quantum transparent receivers has a wrong encoding.
#[derive(Debug, thiserror::Error)]
pub enum PqReceiverListError {
    /// The string is not a unified incoming viewing key, which is the container of the list.
    #[error("not a receiver list in a unified incoming viewing key: {0}")]
    Encoding(#[from] ParseError),
    /// The key belongs to another network.
    #[error("the receiver list is not for {0}")]
    WrongChain(ChainType),
    /// The key has no post-quantum transparent receivers.
    #[error("the list has no post-quantum transparent receivers")]
    NoReceivers,
    /// The scheme of a receiver is unknown.
    #[error("unknown post-quantum transparent scheme {0}")]
    UnknownScheme(u8),
}

/// Encodes `receivers` as a receiver list. Its container is a Revision 2 unified incoming viewing
/// key, but the list is no key: it has only the receivers, and no key derives them (ZIP 333, "PQ
/// list export"). The position of a receiver must be its key index.
pub fn encode_receivers(
    chain_type: ChainType,
    receivers: &[PqReceiver],
) -> Result<String, PqReceiverListError> {
    let data = receivers
        .iter()
        .flat_map(|receiver| {
            std::iter::once(receiver.parameters.scheme()).chain(receiver.commitment)
        })
        .collect();
    let list = Uitem::Data(Ivk::Unknown {
        typecode: PQ_FORMAT_0_TYPECODE,
        data,
    });
    let viewing_key = Uivk::try_from_items(Revision::R2, vec![list])?;
    Ok(viewing_key.encode(&chain_type.network_type()))
}

/// Decodes a receiver list from [`encode_receivers`], in the sequence of the key indices.
pub fn decode_receivers(
    chain_type: ChainType,
    receiver_list: &str,
) -> Result<Vec<PqReceiver>, PqReceiverListError> {
    let (network_type, _, viewing_key) = Uivk::decode(receiver_list)?;
    if network_type != chain_type.network_type() {
        return Err(PqReceiverListError::WrongChain(chain_type));
    }
    viewing_key
        .items_as_parsed()
        .iter()
        .find_map(|item| match item {
            Uitem::Data(Ivk::Unknown {
                typecode: PQ_FORMAT_0_TYPECODE,
                data,
            }) => Some(data),
            _ => None,
        })
        .ok_or(PqReceiverListError::NoReceivers)?
        .as_chunks::<PQ_RECEIVER_BYTES>()
        .0
        .iter()
        .map(|[scheme, commitment @ ..]| {
            Ok(PqReceiver {
                parameters: ParameterSet::from_scheme(*scheme)
                    .ok_or(PqReceiverListError::UnknownScheme(*scheme))?,
                commitment: *commitment,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::chain::{LocalNetwork, REGTEST_NETWORK};

    const REGULAR_MODE: u64 = 0;

    #[test]
    fn import_only_appends_receivers() {
        let receiver = |tag| PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [tag; 32],
        };
        let mut watched = vec![receiver(1)];
        assert_eq!(
            append_receivers(&mut watched, vec![receiver(2), receiver(1)]),
            Err(ChangedReceiver { key_index: 0 })
        );
        assert_eq!(append_receivers(&mut watched, vec![receiver(1)]), Ok(false));
        let longer = vec![receiver(1), receiver(2)];
        assert_eq!(append_receivers(&mut watched, longer.clone()), Ok(true));
        assert_eq!(append_receivers(&mut watched, vec![receiver(1)]), Ok(false));
        assert_eq!(watched, longer);
    }

    fn bytes(field: &Value) -> Vec<u8> {
        hex::decode(field.as_str().unwrap()).unwrap()
    }

    fn number(field: &Value) -> u32 {
        field.as_u64().unwrap().try_into().unwrap()
    }

    /// The vectors are from zcash/zcash-test-vectors at
    /// 6a879331667069e13b206aef42d8713fc9011ecf.
    #[test]
    fn receivers_agree_with_the_zip_333_vectors() {
        let rows: Vec<Vec<Value>> = serde_json::from_str(include_str!("pq/zip_0333.json")).unwrap();
        let mut checked = 0;
        for row in &rows[2..] {
            let [
                seed,
                network,
                account,
                _,
                key_index,
                scheme,
                mode,
                ..,
                receiver,
            ] = &row[..]
            else {
                panic!("a vector has fewer fields than the header");
            };
            if mode.as_u64() != Some(REGULAR_MODE) {
                continue;
            }
            let chain_type = match network.as_str().unwrap() {
                "mainnet" => ChainType::Mainnet,
                "testnet" => ChainType::Testnet,
                "regtest" => ChainType::Regtest(LocalNetwork {
                    nu8: Some(BlockHeight::from_u32(1)),
                    ..REGTEST_NETWORK
                }),
                other => panic!("unknown network {other}"),
            };
            let key_index = number(key_index);
            // The end of a range is also a key index, so the last index has no range.
            if key_index == i32::MAX as u32 {
                continue;
            }
            let derived = external_receivers(
                chain_type,
                &SecretVec::new(bytes(seed)),
                AccountId::try_from(number(account)).unwrap(),
                key_index..key_index + 1,
            )
            .unwrap();

            let mut encoded = vec![derived[0].parameters.scheme()];
            encoded.extend(derived[0].commitment);
            assert_eq!(encoded, bytes(receiver), "{row:?}");
            assert_eq!(u32::from(encoded[0]), number(scheme));
            checked += 1;
        }
        assert_eq!(checked, 5);
    }

    #[test]
    fn a_chain_without_nu8_has_no_receivers() {
        let derived = external_receivers(
            ChainType::Regtest(REGTEST_NETWORK),
            &SecretVec::new(vec![7; 64]),
            AccountId::ZERO,
            0..1,
        );
        assert!(matches!(derived, Err(PqReceiverError::Nu8NotScheduled(_))));
    }

    #[test]
    fn exported_receiver_list_is_imported_on_its_own_chain_only() {
        let receivers: Vec<_> = [1, 2]
            .map(|tag| PqReceiver {
                parameters: ParameterSet::Bonsai,
                commitment: [tag; 32],
            })
            .into();
        let viewing_key = encode_receivers(ChainType::Mainnet, &receivers).unwrap();
        assert_eq!(
            decode_receivers(ChainType::Mainnet, &viewing_key).unwrap(),
            receivers
        );
        assert!(matches!(
            decode_receivers(ChainType::Testnet, &viewing_key),
            Err(PqReceiverListError::WrongChain(ChainType::Testnet))
        ));
    }

    #[test]
    fn address_is_a_transparent_unified_address() {
        let receiver = PqReceiver {
            parameters: ParameterSet::Bonsai,
            commitment: [1; 32],
        };
        let address = receiver.address();
        assert!(address.encode(&ChainType::Mainnet).starts_with("tu1"));
        assert_eq!(address.pq_transparent().unwrap().1, &receiver.commitment);
    }
}
