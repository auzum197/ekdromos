//! Pins every struct-version constant the wallet file layout depends on.
//!
//! A failing assertion here is not a bug to patch quietly: it means a layout changed. That is a
//! deliberate version bump, and it needs fresh pinned-release vectors under `tests/wallet_file/data/`
//! covering both the old and the new layout before this test is updated to match.

use zcash_keys::keys::UnifiedFullViewingKey;

use ekdromos_common::chain::ChainType;
use ekdromos_common::config::{PerformanceLevel, SyncConfig};
use ekdromos_common::keys::{ReceiverSelection, UnifiedKeyStore};
use ekdromos_common::pq::PqLedger;
use ekdromos_common::price::PriceList;
use ekdromos_common::serialization::ReadableWriteable;
use ekdromos_common::status::ConfirmationStatus;
use ekdromos_common::sync::SyncState;
use ekdromos_common::wallet::{
    IronwoodNote, NullifierMap, OrchardNote, OutgoingIronwoodNote, OutgoingOrchardNote,
    OutgoingSaplingNote, SaplingNote, ScanTarget, ShardTrees, TransparentCoin, TreeBounds,
    WalletBlock, WalletTransaction,
};
use ekdromos_persistence::WalletFile;

#[test]
fn struct_versions_are_pinned() {
    assert_eq!(
        <ScanTarget as ReadableWriteable>::VERSION,
        0,
        "ScanTarget::VERSION"
    );
    assert_eq!(
        <SyncState as ReadableWriteable>::VERSION,
        4,
        "SyncState::VERSION"
    );
    assert_eq!(
        <TreeBounds as ReadableWriteable>::VERSION,
        1,
        "TreeBounds::VERSION"
    );
    assert_eq!(
        <NullifierMap as ReadableWriteable>::VERSION,
        2,
        "NullifierMap::VERSION"
    );
    assert_eq!(
        <WalletBlock as ReadableWriteable>::VERSION,
        0,
        "WalletBlock::VERSION"
    );
    assert_eq!(
        <WalletTransaction as ReadableWriteable<&ChainType, &ChainType>>::VERSION,
        2,
        "WalletTransaction::VERSION"
    );
    assert_eq!(
        <TransparentCoin as ReadableWriteable>::VERSION,
        1,
        "TransparentCoin::VERSION"
    );
    assert_eq!(
        <SaplingNote as ReadableWriteable>::VERSION,
        2,
        "SaplingNote::VERSION"
    );
    assert_eq!(
        <OrchardNote as ReadableWriteable>::VERSION,
        2,
        "OrchardNote::VERSION"
    );
    assert_eq!(
        <IronwoodNote as ReadableWriteable>::VERSION,
        2,
        "IronwoodNote::VERSION"
    );
    assert_eq!(
        <OutgoingSaplingNote as ReadableWriteable<&ChainType, &ChainType>>::VERSION,
        1,
        "OutgoingSaplingNote::VERSION"
    );
    assert_eq!(
        <OutgoingOrchardNote as ReadableWriteable<&ChainType, &ChainType>>::VERSION,
        1,
        "OutgoingOrchardNote::VERSION"
    );
    assert_eq!(
        <OutgoingIronwoodNote as ReadableWriteable<&ChainType, &ChainType>>::VERSION,
        1,
        "OutgoingIronwoodNote::VERSION"
    );
    assert_eq!(
        <ShardTrees as ReadableWriteable>::VERSION,
        1,
        "ShardTrees::VERSION"
    );
    assert_eq!(
        <PerformanceLevel as ReadableWriteable>::VERSION,
        0,
        "PerformanceLevel::VERSION"
    );
    assert_eq!(
        <SyncConfig as ReadableWriteable>::VERSION,
        3,
        "SyncConfig::VERSION"
    );

    assert_eq!(
        <ConfirmationStatus as ReadableWriteable>::VERSION,
        1,
        "ConfirmationStatus::VERSION"
    );
    assert_eq!(
        <UnifiedKeyStore as ReadableWriteable<ChainType, ChainType>>::VERSION,
        0,
        "UnifiedKeyStore::VERSION"
    );
    assert_eq!(
        <UnifiedFullViewingKey as ReadableWriteable<ChainType, ChainType>>::VERSION,
        0,
        "UnifiedFullViewingKey::VERSION"
    );
    assert_eq!(
        <ReceiverSelection as ReadableWriteable>::VERSION,
        2,
        "ReceiverSelection::VERSION"
    );

    assert_eq!(
        <PriceList as ReadableWriteable>::VERSION,
        0,
        "PriceList::VERSION"
    );

    assert_eq!(
        <PqLedger as ReadableWriteable>::VERSION,
        0,
        "PqLedger::VERSION"
    );

    assert_eq!(WalletFile::VERSION, 42, "WalletFile::VERSION");
}
