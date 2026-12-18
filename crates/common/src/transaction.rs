//! Transactions with bundles that this build does not know.
//!
//! A network upgrade can add a bundle type, or a variant of a type, to the v7 format (ZIP 248)
//! with no new transaction version. The encoding of a v7 transaction gives the length of each
//! bundle, so the other bundles stay readable.

use std::io;

use zcash_primitives::transaction::{
    Transaction, TxId,
    v7::{BundleData, BundleId, BundleType, Envelope, Header, ValuePoolDelta},
};
use zcash_protocol::{
    consensus::BranchId,
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
};

/// The newest branch that this build knows. Its rules apply to a v7 transaction of a later one,
/// because a bundle type and variant keep their meaning in each branch.
const NEWEST_BRANCH: BranchId = BranchId::Nu8;

const OVERWINTERED: u32 = 1 << 31;

/// The parts of a v7 transaction that the build did not know when it read the transaction, with
/// the original bytes, from which a later build can read them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrecognizedParts {
    pub(crate) bundles: Vec<BundleId>,
    pub(crate) bytes: Vec<u8>,
}

impl UnrecognizedParts {
    /// The unknown bundles, by type. Empty if only the consensus branch is unknown.
    #[must_use]
    pub fn bundles(&self) -> &[BundleId] {
        &self.bundles
    }

    /// The bundles that the running build does not know. Fewer than [`Self::bundles`] if an earlier
    /// build read the transaction.
    pub fn still_unknown(&self) -> impl Iterator<Item = BundleId> {
        self.bundles
            .iter()
            .copied()
            .filter(|bundle| !is_known(bundle))
    }

    /// The original encoding of the transaction.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether a bundle of `bundle_type` has an unknown variant.
    #[must_use]
    pub fn has_type(&self, bundle_type: BundleType) -> bool {
        self.bundles
            .iter()
            .any(|bundle| bundle.bundle_type == bundle_type)
    }
}

/// A transaction from the block chain or the mempool.
#[derive(Debug)]
pub struct ChainTransaction {
    txid: Option<TxId>,
    transaction: Transaction,
    unrecognized: Option<UnrecognizedParts>,
}

impl From<Transaction> for ChainTransaction {
    fn from(transaction: Transaction) -> Self {
        Self {
            txid: Some(transaction.txid()),
            transaction,
            unrecognized: None,
        }
    }
}

impl ChainTransaction {
    /// Reads a transaction. `branch_id` has an effect only below version 5.
    ///
    /// Unknown bundles of a v7 transaction are left out of [`Self::transaction`].
    pub fn read(bytes: &[u8], branch_id: BranchId) -> io::Result<Self> {
        if !is_v7(bytes) {
            return Transaction::read(bytes, branch_id).map(Self::from);
        }
        let envelope = Envelope::read(bytes)?;
        let bundles = unknown_bundles(&envelope);
        let has_known_branch = BranchId::try_from(envelope.header().consensus_branch_id).is_ok();
        if bundles.is_empty() && has_known_branch {
            return Transaction::read(bytes, branch_id).map(Self::from);
        }

        let txid = envelope.txid(|_| None).ok();
        let mut known_bytes = Vec::with_capacity(bytes.len());
        known_parts(envelope)?.write(&mut known_bytes)?;
        Ok(Self {
            txid,
            transaction: Transaction::read(&known_bytes[..], branch_id)?,
            unrecognized: Some(UnrecognizedParts {
                bundles,
                bytes: bytes.to_vec(),
            }),
        })
    }

    /// The transaction ID, or `None` if it depends on the digest of an unknown bundle.
    #[must_use]
    pub fn txid(&self) -> Option<TxId> {
        self.txid
    }

    /// Whether the transaction can have the ID `txid`. An unknown bundle prevents the check.
    #[must_use]
    pub fn can_have_txid(&self, txid: TxId) -> bool {
        self.txid.is_none_or(|computed| computed == txid)
    }

    /// The known parts. Their ID is not the ID of the transaction if there are unknown parts.
    #[must_use]
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// The unknown parts.
    #[must_use]
    pub fn unrecognized(&self) -> Option<&UnrecognizedParts> {
        self.unrecognized.as_ref()
    }

    /// The known and the unknown parts.
    #[must_use]
    pub fn into_parts(self) -> (Transaction, Option<UnrecognizedParts>) {
        (self.transaction, self.unrecognized)
    }
}

fn is_v7(bytes: &[u8]) -> bool {
    let version = (OVERWINTERED | V7_TX_VERSION).to_le_bytes();
    let group_id = V7_VERSION_GROUP_ID.to_le_bytes();
    bytes.starts_with(&[version, group_id].concat())
}

fn is_known(bundle: &BundleId) -> bool {
    bundle.registration().is_some()
}

fn unknown_bundles(envelope: &Envelope) -> Vec<BundleId> {
    let deltas = envelope.value_pool_deltas().iter().map(|d| d.bundle);
    let effects = envelope.effect_bundles().iter().map(|b| b.bundle);
    // each bundle with authorizing data also has effecting data
    let mut bundles: Vec<_> = deltas
        .chain(effects)
        .filter(|bundle| !is_known(bundle))
        .collect();
    bundles.sort();
    bundles.dedup();
    bundles
}

fn known_parts(envelope: Envelope) -> io::Result<Envelope> {
    let (header, mut deltas, mut effects, mut auths) = envelope.into_parts();
    deltas.retain(|delta: &ValuePoolDelta| is_known(&delta.bundle));
    effects.retain(|effect: &BundleData| is_known(&effect.bundle));
    auths.retain(|auth: &BundleData| is_known(&auth.bundle));
    let header = match BranchId::try_from(header.consensus_branch_id) {
        Ok(_) => header,
        Err(_) => Header {
            consensus_branch_id: NEWEST_BRANCH.into(),
            ..header
        },
    };
    Envelope::new(header, deltas, effects, auths)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroI64;

    use zcash_primitives::transaction::{
        TransactionData,
        v7::{BundleVariant, PqParts, PqTxOut, V7Fields},
    };
    use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
    use zcash_transparent::pq::ParameterSet;

    use super::*;

    const NEW_TYPE: BundleId = BundleId::new(BundleType::new(9), BundleVariant::V0);
    const NEW_VARIANT: BundleId = BundleId::new(BundleType::SAPLING, BundleVariant::new(1));
    const NEW_BRANCH: u32 = 0x1234_5678;

    fn known() -> Transaction {
        let output = PqTxOut::new(
            Zatoshis::const_from_u64(1_000),
            ParameterSet::Bonsai,
            [7; 32],
        );
        TransactionData::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(40),
            None,
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(vec![], vec![output])),
        )
        .unwrap()
        .freeze()
        .unwrap()
    }

    /// The known transaction with `bundle` and with `branch_id` in its header.
    fn with_bundle(bundle: Option<BundleId>, branch_id: u32) -> Vec<u8> {
        let mut bytes = vec![];
        known().write(&mut bytes).unwrap();
        let (header, mut deltas, mut effects, mut auths) =
            Envelope::read(&bytes[..]).unwrap().into_parts();
        if let Some(bundle) = bundle {
            let value = NonZeroI64::new(-5).unwrap();
            deltas.push(ValuePoolDelta { bundle, value });
            let data = vec![1, 2, 3];
            effects.push(BundleData { bundle, data });
            let data = vec![4];
            auths.push(BundleData { bundle, data });
        }
        let header = Header {
            consensus_branch_id: branch_id,
            ..header
        };
        let mut bytes = vec![];
        Envelope::new(header, deltas, effects, auths)
            .unwrap()
            .write(&mut bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn known_transaction_has_no_unrecognized_parts() {
        let bytes = with_bundle(None, BranchId::Nu8.into());
        let read = ChainTransaction::read(&bytes, BranchId::Nu8).unwrap();
        assert_eq!(read.txid(), Some(known().txid()));
        assert_eq!(read.unrecognized(), None);
    }

    #[test]
    fn unknown_types_and_variants_leave_the_known_bundles_readable() {
        for bundle in [NEW_TYPE, NEW_VARIANT] {
            for branch_id in [BranchId::Nu8.into(), NEW_BRANCH] {
                let bytes = with_bundle(Some(bundle), branch_id);
                assert!(Transaction::read(&bytes[..], BranchId::Nu8).is_err());

                let read = ChainTransaction::read(&bytes, BranchId::Nu8).unwrap();
                assert_eq!(read.transaction().pq_parts(), known().pq_parts());
                assert_eq!(read.transaction().expiry_height(), known().expiry_height());
                let unrecognized = read.unrecognized().unwrap();
                assert_eq!(unrecognized.bundles(), [bundle]);
                assert_eq!(unrecognized.bytes(), bytes);
                assert_eq!(read.txid(), None);
                assert!(read.can_have_txid(TxId::from_bytes([1; 32])));
            }
        }
    }

    #[test]
    fn unknown_branch_alone_keeps_the_transaction_id() {
        let bytes = with_bundle(None, NEW_BRANCH);
        let read = ChainTransaction::read(&bytes, BranchId::Nu8).unwrap();
        assert!(read.unrecognized().unwrap().bundles().is_empty());
        let txid = Envelope::read(&bytes[..]).unwrap().txid(|_| None).unwrap();
        assert_eq!(read.txid(), Some(txid));
        assert_ne!(txid, known().txid());
        assert!(!read.can_have_txid(known().txid()));
    }

    /// The transaction pays a post-quantum transparent address in testnet block 4,732,144.
    #[test]
    fn transaction_from_testnet_is_read_with_and_without_an_unknown_bundle() {
        let bytes = hex::decode(include_str!("transaction/testnet_4732144.hex")).unwrap();
        let read = ChainTransaction::read(&bytes, BranchId::Nu8).unwrap();
        assert_eq!(
            read.txid().unwrap().to_string(),
            "7d2bacef47fb7be565e6261f8787ff5c87b0dc48c43adbff8344a79b363fb804"
        );
        assert_eq!(read.unrecognized(), None);
        let outputs = read.transaction().pq_parts().unwrap().outputs();
        assert_eq!(outputs.len(), 1);

        let (header, deltas, mut effects, auths) = Envelope::read(&bytes[..]).unwrap().into_parts();
        effects.push(BundleData {
            bundle: NEW_TYPE,
            data: vec![1],
        });
        let mut extended = vec![];
        Envelope::new(header, deltas, effects, auths)
            .unwrap()
            .write(&mut extended)
            .unwrap();
        let extended = ChainTransaction::read(&extended, BranchId::Nu8).unwrap();
        assert_eq!(extended.transaction().txid(), read.txid().unwrap());
        assert_eq!(extended.unrecognized().unwrap().bundles(), [NEW_TYPE]);
    }

    #[test]
    fn bundle_that_this_build_knows_is_not_still_unknown() {
        let parts = UnrecognizedParts {
            bundles: vec![BundleId::TRANSPARENT, NEW_VARIANT, NEW_TYPE],
            bytes: vec![],
        };
        let still_unknown: Vec<_> = parts.still_unknown().collect();
        assert_eq!(still_unknown, [NEW_VARIANT, NEW_TYPE]);
    }

    #[test]
    fn invalid_known_bundle_is_an_error() {
        let bytes = with_bundle(Some(NEW_TYPE), NEW_BRANCH);
        let (header, deltas, mut effects, auths) = Envelope::read(&bytes[..]).unwrap().into_parts();
        effects[0].data.pop();
        let mut bytes = vec![];
        Envelope::new(header, deltas, effects, auths)
            .unwrap()
            .write(&mut bytes)
            .unwrap();
        assert!(ChainTransaction::read(&bytes, BranchId::Nu8).is_err());
    }
}
