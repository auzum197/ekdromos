use chain_router::chain::{CompactBlock, CompactTx};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{TxId, consensus::BlockHeight};

pub(crate) fn get_compact_block_hash(compact_block: &CompactBlock) -> BlockHash {
    compact_block.hash
}

pub(crate) fn get_compact_block_prev_hash(compact_block: &CompactBlock) -> BlockHash {
    compact_block.prev_hash
}

pub(crate) fn get_compact_block_height(compact_block: &CompactBlock) -> BlockHeight {
    compact_block.height
}

pub(crate) fn get_compact_tx_txid(compact_tx: &CompactTx) -> TxId {
    compact_tx.txid
}
