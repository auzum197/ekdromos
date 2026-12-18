//! Ports of chain-bound libtonode tests onto the stateful mock indexer
//! ([`crate::testutils::mock_indexer`]): the real wallet pipeline
//! (`GrpcIndexer`, pepper-sync scanning, record building, spend
//! bookkeeping) driven against a fabricated in-process chain, with no
//! zebrad or zainod.
//!
//! Every port here is an OFFLINE TWIN: the live original stays in
//! `ekdromos/tests/concrete.rs` as the control group.

use ekdromos_common::status::ConfirmationStatus;
use nonempty::NonEmpty;
use pepper_sync::wallet::IronwoodNote;
use zcash_address::ZcashAddress;
use zcash_primitives::transaction::TxId;
use zcash_protocol::PoolType;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;

use crate::check_client_balances;
use crate::testutils::chain_generics::conduct_chain::ConductChain as _;
use crate::testutils::lightclient::{from_inputs, get_base_address};
use crate::testutils::mock_indexer::{MockNet, faucet_funding_transaction};
use crate::testutils::send::error::{ProposeSendError, SendError, TransmissionError};
use crate::testutils::synthetic_wallet::SyntheticWalletBuilder;
use crate::wallet::keys::unified::{DEFAULT_ADDRESS_REVISION, ReceiverSelection};
use crate::wallet::summary::data::NoteSummaries;

/// An address belonging to no wallet on the mock net, so sends to it
/// are external.
fn external_address(pool: PoolType) -> String {
    let mut external_wallet =
        SyntheticWalletBuilder::new(crate::testutils::vectors::seeds::ABANDON_ART_SEED).build();
    let selection = match pool {
        PoolType::ORCHARD | PoolType::IRONWOOD => ReceiverSelection::orchard_only(),
        PoolType::SAPLING => ReceiverSelection::sapling_only(),
        _ => unimplemented!("only shielded external destinations are needed here"),
    };
    let (_, unified_address) = external_wallet
        .generate_unified_address(selection, DEFAULT_ADDRESS_REVISION, zip32::AccountId::ZERO)
        .unwrap();
    unified_address.encode(&external_wallet.chain_type())
}

/// Returns a TEX-encoded taddr from an external wallet.
fn external_tex_address() -> String {
    use pepper_sync::keys::decode_address;
    use zcash_client_backend::address::Address;
    use zcash_transparent::address::TransparentAddress;

    let external_wallet =
        SyntheticWalletBuilder::new(crate::testutils::vectors::seeds::ABANDON_ART_SEED).build();
    let taddr = external_wallet
        .transparent_addresses()
        .values()
        .next()
        .unwrap()
        .clone();
    let Address::Transparent(TransparentAddress::PublicKeyHash(taddr_bytes)) =
        decode_address(&external_wallet.chain_type(), &taddr).unwrap()
    else {
        panic!("a wallet-generated first taddr is p2pkh")
    };
    crate::testutils::interpret_taddr_as_tex_addr(taddr_bytes, &external_wallet.chain_type())
}

/// Funds `receivers` with one faucet-built transaction mined into the next
/// mock block, followed by `extra_blocks` empty blocks.
async fn fund(net: &MockNet, receivers: Vec<(&str, u64, Option<&str>)>, extra_blocks: u32) {
    let funding = faucet_funding_transaction(receivers).await;
    let mut chain = net.chain.write().await;
    chain.mine_block(vec![funding]);
    chain.mine_empty_blocks(extra_blocks);
}

/// The mock-net proof: a funding block scans to a confirmed balance,
/// a real quick_send round-trips through the mock's mempool into the
/// next block, and the post-confirmation balance carries the exact
/// ZIP-317 arithmetic.
#[tokio::test]
async fn funded_send_confirms_on_the_mock_chain() {
    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;

    recipient.sync_and_await().await.unwrap();
    check_client_balances!(recipient, i: 100_000 o: 0 s: 0 t: 0);

    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_address(PoolType::ORCHARD), 20_000, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();

    // 100_000 funding minus the 20_000 payment and its 10_000 one-orchard-
    // spend, two-logical-action ZIP-317 fee.
    check_client_balances!(recipient, i: 70_000 o: 0 s: 0 t: 0);
}

/// Tests that max_send_value() returns a non-zero value for a wallet
/// with funds.
#[tokio::test]
async fn max_send_value_to_tex_empties_the_wallet() {
    let funding = 100_000;
    let mut net = MockNet::launch().await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let sender_ua = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&sender_ua, funding, None)], 1).await;
    sender.sync_and_await().await.unwrap();
    check_client_balances!(sender, i: funding o: 0 s: 0 t: 0);

    let tex_address = external_tex_address();
    let max_send_value = sender
        .max_send_value(
            ZcashAddress::try_from_encoded(&tex_address).unwrap(),
            zip32::AccountId::ZERO,
        )
        .await
        .unwrap();
    assert!(
        max_send_value > Zatoshis::ZERO,
        "a funded wallet can send to a TEX address"
    );

    from_inputs::quick_send(
        &mut sender,
        vec![(&tex_address, max_send_value.into_u64(), None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    sender.sync_and_await().await.unwrap();

    check_client_balances!(sender, i: 0 o: 0 s: 0 t: 0);
}

/// The funding step of a TEX send comes before the step that spends from it.
#[tokio::test]
async fn tex_send_steps_are_summarized_in_chain_sequence() {
    let mut net = MockNet::launch().await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let sender_ua = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&sender_ua, 100_000, None)], 1).await;
    sender.sync_and_await().await.unwrap();

    let steps = from_inputs::quick_send(&mut sender, vec![(&external_tex_address(), 20_000, None)])
        .await
        .unwrap();
    assert_eq!(steps.len(), 2);
    let summarized_steps = |summaries: crate::wallet::summary::data::TransactionSummaries| {
        summaries
            .txids()
            .into_iter()
            .filter(|txid| steps.contains(txid))
            .collect::<Vec<_>>()
    };

    let pending = sender.transaction_summaries(false).await.unwrap();
    assert_eq!(summarized_steps(pending), Vec::from(steps.clone()));

    net.chain.write().await.mine_mempool();
    sender.sync_and_await().await.unwrap();
    let confirmed = sender.transaction_summaries(false).await.unwrap();
    assert_eq!(summarized_steps(confirmed), Vec::from(steps.clone()));
    let newest_first = sender.transaction_summaries(true).await.unwrap();
    assert_eq!(
        summarized_steps(newest_first),
        steps.iter().rev().copied().collect::<Vec<_>>()
    );
}

/// A note summary has the unified address that the note pays, and change has none.
#[tokio::test]
async fn note_summaries_have_the_address_that_each_note_pays() {
    use crate::wallet::keys::unified::WalletUnifiedAddressId;
    use pepper_sync::wallet::SaplingNote;

    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let first = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let sapling = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Sapling)).await;
    // The test wallet starts with the address at index 0 and one Sapling-only address.
    let mut ids = wallet.unified_addresses().await.into_keys().map(|id| {
        let WalletUnifiedAddressId::Shielded(id) = id else {
            panic!("the test wallet has no post-quantum address")
        };
        id
    });
    let (first_id, sapling_id) = (ids.next().unwrap(), ids.next().unwrap());
    assert_eq!(first_id.address_index, 0);
    let (second_id, second) = wallet
        .generate_unified_address(
            ReceiverSelection::orchard_only(),
            DEFAULT_ADDRESS_REVISION,
            zip32::AccountId::ZERO,
        )
        .await
        .unwrap();
    let second = second.encode(&net.chain_type());

    net.chain.write().await.mine_empty_blocks(1);
    fund(
        &net,
        vec![
            (&first, 100_000, None),
            (&second, 30_000, None),
            (&sapling, 50_000, None),
        ],
        1,
    )
    .await;
    wallet.sync_and_await().await.unwrap();

    let address_id = |value: u64, notes: &NoteSummaries| {
        let note = notes.iter().find(|note| note.value == value).unwrap();
        note.address_id
    };
    let ironwood = wallet.note_summaries::<IronwoodNote>(true).await;
    assert_eq!(address_id(100_000, &ironwood), Some(first_id));
    assert_eq!(address_id(30_000, &ironwood), Some(second_id));
    let sapling_notes = wallet.note_summaries::<SaplingNote>(true).await;
    assert_eq!(address_id(50_000, &sapling_notes), Some(sapling_id));

    from_inputs::quick_send(
        &mut wallet,
        vec![(&external_address(PoolType::ORCHARD), 10_000, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    wallet.sync_and_await().await.unwrap();
    let change = wallet
        .note_summaries::<IronwoodNote>(false)
        .await
        .iter()
        .filter(|note| note.scope == crate::wallet::summary::data::Scope::Internal)
        .map(|note| note.address_id)
        .collect::<Vec<_>>();
    assert_eq!(change, vec![None]);
}

/// A transaction summary has the number of inputs and outputs of the transaction in each pool.
#[tokio::test]
async fn transaction_summaries_have_the_inputs_and_outputs_of_each_pool() {
    use crate::wallet::keys::WalletId;
    use crate::wallet::summary::data::{PoolSize, WalletPool};

    let mut net = MockNet::launch().await;
    let mut wallet = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let address = get_base_address(&wallet, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let external_wallet =
        SyntheticWalletBuilder::new(crate::testutils::vectors::seeds::ABANDON_ART_SEED).build();
    let external_addresses = external_wallet.transparent_addresses();
    let external_transparent = external_addresses.values().next().unwrap();

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&address, 100_000, None)], 1).await;
    wallet.sync_and_await().await.unwrap();

    let txids = from_inputs::quick_send(
        &mut wallet,
        vec![
            (external_transparent, 10_000, None),
            (&external_address(PoolType::SAPLING), 20_000, None),
        ],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    wallet.sync_and_await().await.unwrap();

    // The builder adds a dummy Sapling output. The two Ironwood actions have the spend and the change.
    let size = |pool, inputs, outputs| PoolSize {
        pool,
        inputs,
        outputs,
    };
    let sizes = [
        size(WalletPool::Transparent, 0, 1),
        size(WalletPool::Sapling, 0, 2),
        size(WalletPool::Ironwood, 2, 2),
    ];
    let summary = wallet
        .transaction_summary(txids.head)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.pool_sizes, sizes);

    let summaries = wallet.transaction_summaries(true).await.unwrap();
    assert_eq!(summaries.0[0], summary);
    let of_wallet = wallet.wallet(WalletId::FIRST).transactions(true).await;
    assert_eq!(of_wallet.unwrap().0[0].pool_sizes, sizes);
    assert_eq!(
        summaries.0[1].pool_sizes,
        [size(WalletPool::Ironwood, 2, 2)]
    );
    assert!(summary.to_string().contains("pool: Sapling"));
}

/// Tests that max_send_value() to a shielded address
/// spends the whole balance across the ironwood and sapling pools.
#[tokio::test]
async fn max_send_value_to_shielded_empties_the_wallet() {
    let ironwood_funding = 100_000;
    let sapling_funding = 50_000;
    let mut net = MockNet::launch().await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let sender_ua = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let sender_sapling = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Sapling)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(
        &net,
        vec![
            (&sender_ua, ironwood_funding, None),
            (&sender_sapling, sapling_funding, None),
        ],
        1,
    )
    .await;
    sender.sync_and_await().await.unwrap();
    check_client_balances!(sender, i: ironwood_funding o: 0 s: sapling_funding t: 0);

    let recipient = external_address(PoolType::ORCHARD);
    let max_send_value = sender
        .max_send_value(
            ZcashAddress::try_from_encoded(&recipient).unwrap(),
            zip32::AccountId::ZERO,
        )
        .await
        .unwrap();
    assert!(
        max_send_value > Zatoshis::ZERO,
        "a funded wallet can send to a shielded address"
    );

    let one_zat = Zatoshis::const_from_u64(1);
    let past_max = (max_send_value + one_zat).unwrap();
    assert!(matches!(
        from_inputs::propose(&mut sender, vec![(&recipient, past_max.into_u64(), None)]).await,
        Err(ProposeSendError::Proposal(
            zcash_client_backend::data_api::error::Error::InsufficientFunds { .. }
        ))
    ));

    from_inputs::quick_send(
        &mut sender,
        vec![(&recipient, max_send_value.into_u64(), None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    sender.sync_and_await().await.unwrap();

    check_client_balances!(sender, i: 0 o: 0 s: 0 t: 0);
}

/// Mock-chain twin of libtonode `slow::zero_value_receipts` (live
/// original kept as the control): a zero-value receipt must surface as
/// exactly one Received{0, Ironwood} value transfer and must not perturb
/// spendable arithmetic across a subsequent send.
#[tokio::test]
async fn zero_value_receipts() {
    use crate::wallet::summary::data::{SentWalletEvent, WalletEventKind};

    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;
    // The zero-value receipt, in its own block as on the live chain.
    fund(&net, vec![(&recipient_ua, 0, None)], 1).await;

    recipient.sync_and_await().await.unwrap();
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_address(PoolType::ORCHARD), 1_000, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    net.chain.write().await.mine_empty_blocks(1);
    recipient.sync_and_await().await.unwrap();

    // The recipient holds the 100_000 funding
    // note less the 1_000 payment and its 10_000 ZIP-317 fee.
    check_client_balances!(recipient, i: 89_000 o: 0 s: 0 t: 0);

    let wallet_events = recipient.wallet_events(true).await.unwrap();
    assert!(
        wallet_events
            .iter()
            .any(|vt| vt.kind == WalletEventKind::Received && vt.value == 100_000)
    );
    assert_eq!(
        wallet_events
            .iter()
            .filter(|vt| vt.kind == WalletEventKind::Received
                && vt.value == 0
                && vt.pool_received.as_deref() == Some("Ironwood"))
            .count(),
        1
    );
    assert!(wallet_events.iter().any(|vt| {
        vt.kind == WalletEventKind::Sent(SentWalletEvent::Send)
            && vt.value == 1_000
            && vt.transaction_fee == Some(10_000)
    }));
}

/// Mock-chain twin of libtonode `slow::wallet_events_check_fees`
/// (live original kept as the control): a two-output cross-pool send to
/// the wallet's own transparent and sapling addresses costs the exact
/// composite ZIP-317 fee of 25_000. Every pool
/// balance lands where the arithmetic says. The
/// self-receipts arrive through real scanning of the mock blocks.
#[tokio::test]
async fn wallet_events_check_fees() {
    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let recipient_taddr = get_base_address(&recipient, PoolType::Transparent).await;
    let recipient_sapling =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Sapling)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;
    recipient.sync_and_await().await.unwrap();
    check_client_balances!(recipient, i: 100_000 o: 0 s: 0 t: 0);

    from_inputs::quick_send(
        &mut recipient,
        vec![
            (recipient_taddr.as_str(), 30_000, None),
            (recipient_sapling.as_str(), 30_000, None),
        ],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();

    // 100_000 − 30_000 − 30_000 − 25_000 fee = 15_000 ironwood change.
    check_client_balances!(recipient, i: 15_000 o: 0 s: 30_000 t: 30_000);
}

/// Mock-chain twin of libtonode
/// `slow::send_to_transparent_and_sapling_maintain_balance` (live
/// original kept as the control): full transaction-summary pinning
/// across funding waves, cross-pool sends, and the
/// Transmitted-to-Confirmed transition of an unmined send.
#[tokio::test]
async fn send_to_transparent_and_sapling_maintain_balance() {
    use crate::testutils::vectors::TEST_TXID;
    use ekdromos_common::status::ConfirmationStatus;
    use zcash_protocol::consensus::BlockHeight;

    use crate::testutils::{
        assert_transaction_summary_equality, assert_transaction_summary_exists,
    };
    use crate::utils::conversion::txid_from_hex_encoded_str;
    use crate::wallet::output::SpendStatus;
    use crate::wallet::summary::data::Scope as SummaryScope;
    use crate::wallet::summary::data::{
        BasicNoteSummary, OutgoingNoteSummary, SendType, TransactionKind, TransactionSummary,
    };

    let recipient_initial_funds = 100_000_000;
    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua = get_base_address(&recipient, PoolType::IRONWOOD).await;
    // The external destinations: the abandon-art wallet's sapling UA and
    // first taddr, the same derivations the live faucet answers with.
    let external_sapling = external_address(PoolType::SAPLING);
    let external_taddr = {
        let external_wallet =
            SyntheticWalletBuilder::new(crate::testutils::vectors::seeds::ABANDON_ART_SEED).build();
        external_wallet
            .transparent_addresses()
            .values()
            .next()
            .unwrap()
            .clone()
    };

    // Funding at height 2, as in the live layout (one empty launch block).
    net.chain.write().await.mine_empty_blocks(1);
    fund(
        &net,
        vec![(&recipient_ua, recipient_initial_funds, None)],
        0,
    )
    .await;
    recipient.sync_and_await().await.unwrap();

    let placeholder_txid = txid_from_hex_encoded_str(TEST_TXID).unwrap();
    let summary_orchard_receipt = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(2)),
        blockheight: BlockHeight::from_u32(2),
        kind: TransactionKind::Received,
        value: recipient_initial_funds,
        fee: Some(10_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            recipient_initial_funds,
            SpendStatus::Spent(placeholder_txid),
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };

    // Send to external sapling, mined at height 3.
    let first_send_to_sapling = 20_000;
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_sapling, first_send_to_sapling, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();
    let summary_external_sapling = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(3)),
        blockheight: BlockHeight::from_u32(3),
        kind: TransactionKind::Sent(SendType::Send),
        value: first_send_to_sapling,
        fee: Some(20_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            99_960_000,
            SpendStatus::TransmittedSpent(placeholder_txid),
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![OutgoingNoteSummary {
            output_index: 0,
            value: first_send_to_sapling,
            memo: None,
            recipient: "zregtestsapling1sa4rckrf4zs6ny3l3ljnezupacvxfnjjn90lpeaa4ddtjeyww2ypzqr3jxfsta3t8dn3jk8cm4f".to_string(),
            recipient_unified_address: Some(crate::testutils::history_form(recipient.chain_type(), "uregtest183rtm3qhxxermx3nxwa706va0xnypt3td648tayetchlp28hue08vrcnwq02ryyk5rh3y0xhftay8a5ynjdg8kr3juq5x0d9ygd5ffht")),
            account_id: zip32::AccountId::ZERO.into(),
            scope: SummaryScope::from(zip32::Scope::External),
        }],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };

    // Send to external transparent, left in the mempool: Transmitted,
    // targeting height 4.
    let first_send_to_transparent = 20_000;
    let summary_external_transparent = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Transmitted(BlockHeight::from_u32(4)),
        blockheight: BlockHeight::from_u32(4),
        kind: TransactionKind::Sent(SendType::Send),
        value: first_send_to_transparent,
        fee: Some(15_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            99_925_000,
            SpendStatus::Unspent,
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_taddr, first_send_to_transparent, None)],
    )
    .await
    .unwrap();

    assert_transaction_summary_equality(
        &recipient.transaction_summaries(false).await.unwrap().0[0],
        &summary_orchard_receipt,
    );
    assert_transaction_summary_equality(
        &recipient.transaction_summaries(false).await.unwrap().0[1],
        &summary_external_sapling,
    );
    assert_transaction_summary_equality(
        &recipient.transaction_summaries(false).await.unwrap().0[2],
        &summary_external_transparent,
    );

    // Mid-flight balances: everything sits in the unmined send's change.
    let expected_funds = recipient_initial_funds
        - first_send_to_sapling
        - 20_000
        - first_send_to_transparent
        - 15_000;
    {
        let recipient_wallet = recipient.db();
        let recipient_wallet = recipient_wallet.read().await;
        assert_eq!(
            recipient_wallet
                .unconfirmed_balance::<IronwoodNote>(zip32::AccountId::ZERO)
                .unwrap(),
            expected_funds.try_into().unwrap()
        );
        assert_eq!(
            recipient_wallet
                .confirmed_balance::<IronwoodNote>(zip32::AccountId::ZERO)
                .unwrap(),
            0.try_into().unwrap()
        );
    }

    // The pending transparent send confirms at height 4.
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();

    // Second funding wave, with a memo, at height 5.
    let recipient_second_funding = 1_000_000;
    fund(
        &net,
        vec![(
            &recipient_ua,
            recipient_second_funding,
            Some("Second wave incoming"),
        )],
        0,
    )
    .await;
    recipient.sync_and_await().await.unwrap();
    let summary_orchard_receipt_2 = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(5)),
        blockheight: BlockHeight::from_u32(5),
        kind: TransactionKind::Received,
        value: recipient_second_funding,
        fee: Some(10_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            recipient_second_funding,
            SpendStatus::Spent(placeholder_txid),
            0,
            Some("Second wave incoming".to_string()),
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };

    // Second wave of external sends: transparent and sapling mined into
    // the same block, height 6.
    let second_send_to_transparent = 20_000;
    let second_send_to_sapling = 20_000;
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_taddr, second_send_to_transparent, None)],
    )
    .await
    .unwrap();
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_sapling, second_send_to_sapling, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();
    let summary_external_transparent_2 = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(6)),
        blockheight: BlockHeight::from_u32(6),
        kind: TransactionKind::Sent(SendType::Send),
        value: second_send_to_transparent,
        fee: Some(15_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            965_000,
            SpendStatus::Spent(placeholder_txid),
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };
    let summary_external_sapling_2 = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(6)),
        blockheight: BlockHeight::from_u32(6),
        kind: TransactionKind::Sent(SendType::Send),
        value: second_send_to_sapling,
        fee: Some(20_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            99_885_000,
            SpendStatus::Unspent,
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![OutgoingNoteSummary {
            output_index: 0,
            value: second_send_to_sapling,
            memo: None,
            recipient: "zregtestsapling1sa4rckrf4zs6ny3l3ljnezupacvxfnjjn90lpeaa4ddtjeyww2ypzqr3jxfsta3t8dn3jk8cm4f".to_string(),
            recipient_unified_address: Some(crate::testutils::history_form(recipient.chain_type(), "uregtest183rtm3qhxxermx3nxwa706va0xnypt3td648tayetchlp28hue08vrcnwq02ryyk5rh3y0xhftay8a5ynjdg8kr3juq5x0d9ygd5ffht")),
            account_id: zip32::AccountId::ZERO.into(),
            scope: SummaryScope::from(zip32::Scope::External),
        }],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };

    // Third external transparent, mined at height 7.
    let external_transparent_3 = 20_000;
    from_inputs::quick_send(
        &mut recipient,
        vec![(&external_taddr, external_transparent_3, None)],
    )
    .await
    .unwrap();
    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();
    let summary_external_transparent_3 = TransactionSummary {
        txid: placeholder_txid,
        datetime: 0,
        status: ConfirmationStatus::Confirmed(BlockHeight::from_u32(7)),
        blockheight: BlockHeight::from_u32(7),
        kind: TransactionKind::Sent(SendType::Send),
        value: external_transparent_3,
        fee: Some(15_000),
        zip233_amount: 0,
        unrecognized: None,
        pool_sizes: vec![],
        zec_price: None,
        ironwood_notes: vec![BasicNoteSummary::from_parts(
            930_000,
            SpendStatus::Unspent,
            0,
            None,
        )],
        orchard_notes: vec![],
        sapling_notes: vec![],
        transparent_coins: vec![],
        pq_coins: vec![],
        outgoing_ironwood_notes: vec![],
        outgoing_orchard_notes: vec![],
        outgoing_sapling_notes: vec![],
        outgoing_transparent_coins: vec![],
        outgoing_pq_coins: vec![],
    };

    assert_transaction_summary_equality(
        &recipient.transaction_summaries(false).await.unwrap().0[3],
        &summary_orchard_receipt_2,
    );
    // Two sends share height 6, so summary order within the block is
    // not pinned. Assert existence as the live test does.
    assert_transaction_summary_exists(&recipient, &summary_external_transparent_2).await;
    assert_transaction_summary_exists(&recipient, &summary_external_sapling_2).await;
    assert_transaction_summary_equality(
        &recipient.transaction_summaries(false).await.unwrap().0[6],
        &summary_external_transparent_3,
    );

    let second_wave_expected_funds = expected_funds + recipient_second_funding
        - second_send_to_sapling
        - second_send_to_transparent
        - external_transparent_3
        - 50_000;
    assert_eq!(
        recipient
            .db()
            .read()
            .await
            .confirmed_balance::<IronwoodNote>(zip32::AccountId::ZERO)
            .unwrap(),
        second_wave_expected_funds.try_into().unwrap(),
    );
}

/// Mock-chain twin of libtonode `slow::from_t_z_o_tz_to_zo_tzo_to_orchard`
/// (live original kept as the control): the full pool-promotion ledger,
/// every funding source and self-send combination, two shields, exact
/// per-step balances, and the cumulative confirmed-fee total, driven
/// through real scanning of the mock chain.
///
/// Ignored because its ledger predates V6 and every step needs
/// re-deriving. Once re-derived it still meets the `darkside_test` hazard
/// of zingolabs/zingolib#2447: that subtractive pepper-sync feature
/// compiles out the transparent-address discovery this test's funding
/// depends on whenever feature unification enables it in multi-package
/// builds.
#[ignore = "The ledger's fees and amounts predate V6. Re-derive every step \
            before un-ignoring (step 10 under-drains, stranding 10_000 in sapling, because \
            V6's two-bundle fees lead the planner to leave the sapling note unspent)"]
#[tokio::test]
async fn from_t_z_o_tz_to_zo_tzo_to_orchard() {
    use crate::testutils::lightclient::get_fees_paid_by_client;
    use crate::testutils::send::error::ProposeSendError;
    use crate::testutils::send::error::SendError;
    use zcash_protocol::value::Zatoshis;

    let mut net = MockNet::launch().await;
    let mut client = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let pmc_unified = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let pmc_taddr = get_base_address(&client, PoolType::Transparent).await;
    let pmc_sapling = get_base_address(&client, PoolType::Shielded(ShieldedPool::Sapling)).await;

    net.chain.write().await.mine_empty_blocks(1);

    macro_rules! bump_and_check {
        (o: $o:tt i: $i:tt s: $s:tt t: $t:tt) => {
            net.chain.write().await.mine_mempool();
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: $i o:$o s:$s t:$t);
        };
    }

    let mut total_expected_fee = 0;
    // 1 receive 50_000 transparent. Expanded rather than using
    // bump_and_check so a failure surfaces the mock's taddr-request
    // ledger and the wallet's record count (nextest shows this stderr
    // only when the test fails).
    fund(&net, vec![(&pmc_taddr, 50_000, None)], 0).await;
    net.chain.write().await.mine_mempool();
    client.sync_and_await().await.unwrap();
    {
        let chain = net.chain.read().await;
        eprintln!("step-1 diagnostics: mock tip {}", chain.tip());
        eprintln!("taddr requests served: {:#?}", chain.taddr_request_log());
        let wallet = client.db();
        let wallet = wallet.read().await;
        eprintln!(
            "wallet transactions: {}",
            wallet.chain.wallet_transactions.len()
        );
    }
    check_client_balances!(client, i: 0 o: 0 s: 0 t: 50_000);
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 2 shield 50_000 transparent to orchard: 15_000 (1 t-in, 2 orchard)
    client.quick_shield(zip32::AccountId::ZERO).await.unwrap();
    bump_and_check!(o: 0 i: 35_000 s: 0 t: 0);
    total_expected_fee += 15_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 3 receive 50_000 sapling
    fund(&net, vec![(&pmc_sapling, 50_000, None)], 0).await;
    bump_and_check!(o: 0 i: 35_000 s: 50_000 t: 0);
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 4 migrate sapling to orchard: 20_000 (2 sapling, 2 orchard)
    from_inputs::quick_send(&mut client, vec![(&pmc_unified, 30_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 65_000 s: 0 t: 0);
    total_expected_fee += 20_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 5 orchard self-send: 10_000
    from_inputs::quick_send(&mut client, vec![(&pmc_unified, 55_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 55_000 s: 0 t: 0);
    total_expected_fee += 10_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 6 orchard to own transparent and sapling: 25_000
    from_inputs::quick_send(
        &mut client,
        vec![(&pmc_taddr, 10_000, None), (&pmc_sapling, 10_000, None)],
    )
    .await
    .unwrap();
    bump_and_check!(o: 0 i: 10_000 s: 10_000 t: 10_000);
    total_expected_fee += 25_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 7 receive 500_000 transparent
    fund(&net, vec![(&pmc_taddr, 500_000, None)], 0).await;
    bump_and_check!(o: 0 i: 10_000 s: 10_000 t: 510_000);
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 8 shield both coins: 20_000 (2 t-in, 2 orchard)
    client.quick_shield(zip32::AccountId::ZERO).await.unwrap();
    bump_and_check!(o: 0 i: 500_000 s: 10_000 t: 0);
    total_expected_fee += 20_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 9 orchard self-send: 10_000
    from_inputs::quick_send(&mut client, vec![(&pmc_unified, 30_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 490_000 s: 10_000 t: 0);
    total_expected_fee += 10_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 10 orchard + sapling demoted to own transparent: 30_000
    from_inputs::quick_send(&mut client, vec![(&pmc_taddr, 470_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 0 s: 0 t: 470_000);
    total_expected_fee += 30_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 10b transparent-to-transparent is refused: transparent funds are
    // not send-spendable.
    match from_inputs::quick_send(&mut client, vec![(&pmc_taddr, 10_000, None)]).await {
        Err(SendError::ProposeSendError(ProposeSendError::Proposal(
            zcash_client_backend::data_api::error::Error::InsufficientFunds {
                available,
                required,
            },
        ))) => {
            assert_eq!(available, Zatoshis::from_u64(0).unwrap());
            assert_eq!(required, Zatoshis::from_u64(20_000).unwrap());
        }
        other => panic!("expected InsufficientFunds, got {other:?}"),
    }
    bump_and_check!(o: 0 i: 0 s: 0 t: 470_000);
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 11 transparent-to-sapling likewise refused.
    match from_inputs::quick_send(&mut client, vec![(&pmc_sapling, 50_000, None)]).await {
        Err(SendError::ProposeSendError(ProposeSendError::Proposal(
            zcash_client_backend::data_api::error::Error::InsufficientFunds {
                available,
                required,
            },
        ))) => {
            assert_eq!(available, Zatoshis::from_u64(0).unwrap());
            assert_eq!(required, Zatoshis::from_u64(60_000).unwrap());
        }
        other => panic!("expected InsufficientFunds, got {other:?}"),
    }
    bump_and_check!(o: 0 i: 0 s: 0 t: 470_000);
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 12 shield: 15_000 (1 t-in, 2 orchard)
    client.quick_shield(zip32::AccountId::ZERO).await.unwrap();
    bump_and_check!(o: 0 i: 455_000 s: 0 t: 0);
    total_expected_fee += 15_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 13 orchard to own sapling: 20_000
    from_inputs::quick_send(&mut client, vec![(&pmc_sapling, 10_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 425_000 s: 10_000 t: 0);
    total_expected_fee += 20_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 14 orchard self-send: 10_000
    from_inputs::quick_send(&mut client, vec![(&pmc_unified, 20_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 415_000 s: 10_000 t: 0);
    total_expected_fee += 10_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 15 orchard + sapling to own sapling: 20_000
    from_inputs::quick_send(&mut client, vec![(&pmc_sapling, 405_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 0 s: 405_000 t: 0);
    total_expected_fee += 20_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);

    // 16 sapling self-send: 10_000
    from_inputs::quick_send(&mut client, vec![(&pmc_sapling, 380_000, None)])
        .await
        .unwrap();
    bump_and_check!(o: 0 i: 0 s: 395_000 t: 0);
    total_expected_fee += 10_000;
    assert_eq!(get_fees_paid_by_client(&client).await, total_expected_fee);
}

/// The transaction of a send whose reply was an error. Fails the test if the send returned
/// anything but [`TransmissionError::OutcomeUnknown`].
fn txid_of_unknown_outcome(sent: Result<NonEmpty<TxId>, SendError>) -> TxId {
    match sent {
        Err(SendError::TransmissionError(TransmissionError::OutcomeUnknown(txid, _))) => txid,
        other => panic!("expected an unknown outcome, got {other:?}"),
    }
}

/// The first submission gets into the mock mempool and its reply is lost. Each resubmission
/// gets the duplicate rejection of the validator. The replies say the send failed, but the
/// transaction is live: it must stay `Transmitted`, keep its notes spent, and confirm when sync
/// gets the block.
#[tokio::test]
async fn lost_reply_leaves_the_transaction_transmitted_until_sync_confirms_it() {
    use crate::testutils::mock_indexer::LostSendDestination;

    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;
    recipient.sync_and_await().await.unwrap();
    check_client_balances!(recipient, i: 100_000 o: 0 s: 0 t: 0);

    net.chain.write().await.lose_next_send_response = Some(LostSendDestination::Mempool);

    let txid = txid_of_unknown_outcome(
        from_inputs::quick_send(
            &mut recipient,
            vec![(&external_address(PoolType::ORCHARD), 20_000, None)],
        )
        .await,
    );
    assert!(matches!(
        recipient.db().read().await.chain.wallet_transactions[&txid].status(),
        ConfirmationStatus::Transmitted(_)
    ));

    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();
    assert!(
        recipient.db().read().await.chain.wallet_transactions[&txid]
            .status()
            .is_confirmed()
    );
    // Identical arithmetic to `funded_send_confirms_on_the_mock_chain`.
    check_client_balances!(recipient, i: 70_000 o: 0 s: 0 t: 0);
}

/// Twin of [`lost_reply_leaves_the_transaction_transmitted_until_sync_confirms_it`] for a
/// validator that still verifies the first submission when the resubmissions arrive. The
/// rejection text is different and the result must be the same.
#[tokio::test]
async fn lost_reply_while_queued_leaves_the_transaction_transmitted_until_sync_confirms_it() {
    use crate::testutils::mock_indexer::LostSendDestination;

    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;
    recipient.sync_and_await().await.unwrap();
    check_client_balances!(recipient, i: 100_000 o: 0 s: 0 t: 0);

    {
        let mut chain = net.chain.write().await;
        chain.lose_next_send_response = Some(LostSendDestination::DownloadQueue);
        chain.queued_rejections_before_promotion = 2;
    }

    let txid = txid_of_unknown_outcome(
        from_inputs::quick_send(
            &mut recipient,
            vec![(&external_address(PoolType::ORCHARD), 20_000, None)],
        )
        .await,
    );
    assert!(matches!(
        recipient.db().read().await.chain.wallet_transactions[&txid].status(),
        ConfirmationStatus::Transmitted(_)
    ));

    net.chain.write().await.mine_mempool();
    recipient.sync_and_await().await.unwrap();
    assert!(
        recipient.db().read().await.chain.wallet_transactions[&txid]
            .status()
            .is_confirmed()
    );
    check_client_balances!(recipient, i: 70_000 o: 0 s: 0 t: 0);
}

/// The other outcome: the indexer drops every submission, so the transaction is never in the
/// mempool or a block. It stays `Transmitted` until the chain is at its expiry height, then sync
/// sets it to `Failed` and the notes are spendable again.
#[tokio::test]
async fn dropped_transaction_fails_at_its_expiry_height() {
    let mut net = MockNet::launch().await;
    let mut recipient = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let recipient_ua =
        get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;

    net.chain.write().await.mine_empty_blocks(1);
    fund(&net, vec![(&recipient_ua, 100_000, None)], 1).await;
    recipient.sync_and_await().await.unwrap();

    net.chain.write().await.reject_all_sends = true;

    let txid = txid_of_unknown_outcome(
        from_inputs::quick_send(
            &mut recipient,
            vec![(&external_address(PoolType::ORCHARD), 20_000, None)],
        )
        .await,
    );
    let expiry_height = {
        let wallet = recipient.db().read().await;
        let transaction = &wallet.chain.wallet_transactions[&txid];
        assert!(matches!(
            transaction.status(),
            ConfirmationStatus::Transmitted(_)
        ));
        u32::from(transaction.transaction().expiry_height())
    };

    let chain_height = net.chain_height().await;
    net.chain
        .write()
        .await
        .mine_empty_blocks(expiry_height - chain_height);
    recipient.sync_and_await().await.unwrap();

    assert!(
        recipient.db().read().await.chain.wallet_transactions[&txid]
            .status()
            .is_failed()
    );
    check_client_balances!(recipient, i: 100_000 o: 0 s: 0 t: 0);
}

mod strict_chain {
    use std::time::Duration;

    use ekdromos_common::config::PerformanceLevel;
    use ekdromos_common::engine::SyncStateOps as _;
    use ekdromos_common::status::ConfirmationStatus;
    use tonic::Code;
    use zcash_protocol::consensus::COINBASE_MATURITY_BLOCKS;
    use zcash_protocol::value::Zatoshis;

    use crate::lightclient::LightClient;
    use crate::testutils::chain_generics::fixtures;
    use crate::testutils::mock_indexer::{Fault, Rpc};

    use super::*;

    const FUNDING: u64 = 100_000;
    const PAYMENT: u64 = 10_000;
    const REWARD_ZATS: u64 = 1_000_000;
    const REWARD: Zatoshis = Zatoshis::const_from_u64(REWARD_ZATS);

    async fn funded_sender(net: &mut MockNet) -> LightClient {
        let mut sender = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        let sender_ua = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(net, vec![(&sender_ua, FUNDING, None)], 1).await;
        sender.sync_and_await().await.unwrap();
        check_client_balances!(sender, i: FUNDING o: 0 s: 0 t: 0);
        sender
    }

    #[tokio::test]
    async fn transmitted_transaction_has_mempool_status_before_mining() {
        let mut net = MockNet::launch().await;
        let mut sender = funded_sender(&mut net).await;
        let txids = from_inputs::quick_send(
            &mut sender,
            vec![(&external_address(PoolType::ORCHARD), PAYMENT, None)],
        )
        .await
        .unwrap();
        assert_eq!(net.chain.read().await.mempool_len(), 1);

        sender.sync_and_await().await.unwrap();
        let summaries = sender.transaction_summaries(false).await.unwrap();
        let sent = summaries
            .iter()
            .find(|summary| summary.txid == txids[0])
            .unwrap();
        assert!(
            matches!(sent.status, ConfirmationStatus::Mempool(_)),
            "{:?}",
            sent.status
        );

        net.chain.write().await.mine_mempool();
        sender.sync_and_await().await.unwrap();
        let summaries = sender.transaction_summaries(false).await.unwrap();
        let sent = summaries
            .iter()
            .find(|summary| summary.txid == txids[0])
            .unwrap();
        assert!(matches!(sent.status, ConfirmationStatus::Confirmed(_)));
    }

    #[tokio::test]
    async fn sent_transaction_is_not_requested_by_txid_after_it_is_mined() {
        let mut net = MockNet::launch().await;
        let mut sender = funded_sender(&mut net).await;
        let txids = from_inputs::quick_send(
            &mut sender,
            vec![(&external_address(PoolType::ORCHARD), PAYMENT, None)],
        )
        .await
        .unwrap();
        {
            let mut chain = net.chain.write().await;
            chain.mine_mempool();
            let outage = Fault::Fail(Code::Unavailable, "mock outage".to_string());
            chain.faults.inject(Rpc::Transaction, outage);
        }

        sender.sync_and_await().await.unwrap();
        assert_eq!(net.chain.read().await.faults.pending(Rpc::Transaction), 1);
        let summaries = sender.transaction_summaries(false).await.unwrap();
        let sent = summaries
            .iter()
            .find(|summary| summary.txid == txids[0])
            .unwrap();
        assert!(matches!(sent.status, ConfirmationStatus::Confirmed(_)));
    }

    #[tokio::test]
    async fn transaction_list_returns_each_transaction_in_the_requested_sequence() {
        use futures::TryStreamExt as _;

        let mut net = MockNet::launch().await;
        let mut sender = funded_sender(&mut net).await;
        let mut txids = Vec::new();
        let address = external_address(PoolType::ORCHARD);
        for _ in 0..2 {
            let payment = vec![(address.as_str(), PAYMENT, None)];
            txids.extend(from_inputs::quick_send(&mut sender, payment).await.unwrap());
            net.chain.write().await.mine_mempool();
            sender.sync_and_await().await.unwrap();
        }
        txids.reverse();

        let fetched = sender
            .source_set()
            .transactions(txids.clone())
            .await
            .unwrap();
        let transactions: Vec<_> = fetched.value.try_collect().await.unwrap();

        let branch_id = zcash_protocol::consensus::BranchId::Nu6_1;
        let returned: Vec<_> = transactions
            .iter()
            .map(|raw| {
                let transaction =
                    zcash_primitives::transaction::Transaction::read(&raw.data[..], branch_id);
                transaction.unwrap().txid()
            })
            .collect();
        assert_eq!(returned, txids);
    }

    #[tokio::test]
    async fn sync_recovers_from_a_truncated_block_stream() {
        let mut net = MockNet::launch().await;
        let mut recipient = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        let recipient_ua =
            get_base_address(&recipient, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(&net, vec![(&recipient_ua, FUNDING, None)], 3).await;
        net.chain
            .write()
            .await
            .faults
            .inject(Rpc::BlockRange, Fault::TruncateStream { after: 1 });

        recipient.sync_and_await().await.unwrap();
        assert_eq!(net.chain.read().await.faults.pending(Rpc::BlockRange), 0);
        check_client_balances!(recipient, i: FUNDING o: 0 s: 0 t: 0);
    }

    /// The spend is in the chain tip shard, which is scanned before the note is found. With
    /// `PerformanceLevel::Low` its nullifiers are discarded, so only the second request for them
    /// can show that the note is spent. Each of those requests takes one of `nullifier_faults`.
    async fn assert_refetch_detects_the_spend(nullifier_faults: Vec<Fault>) {
        const SHARD_ENDS: [u32; 2] = [20, 30];

        let mut net = MockNet::launch().await;
        let seed = crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
        let mut sender = net.client(seed).await;
        let mut restored = net.client(seed).await;

        net.chain.write().await.mine_empty_blocks(15);
        let address = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(&net, vec![(&address, FUNDING, None)], 20).await;
        sender.sync_and_await().await.unwrap();
        let spend_txid = from_inputs::quick_send(
            &mut sender,
            vec![(&external_address(PoolType::ORCHARD), 90_000, None)],
        )
        .await
        .unwrap()
        .head;
        net.generate_blocks(5).await;

        {
            let chain_type = net.chain_type();
            let mut wallet = restored.db().write().await;
            wallet.wallet_settings.sync_config.performance_level = PerformanceLevel::Low;
            for pool in [ShieldedPool::Sapling, ShieldedPool::Orchard] {
                wallet.chain.sync_state.add_shard_ranges(
                    &chain_type,
                    pool,
                    SHARD_ENDS.map(BlockHeight::from_u32),
                );
            }
        }
        let fault_count = nullifier_faults.len();
        {
            let mut chain = net.chain.write().await;
            for fault in [
                Fault::Delay(Duration::ZERO),
                Fault::Delay(Duration::ZERO),
                Fault::TruncateStream { after: 1 },
            ] {
                chain.faults.inject(Rpc::BlockRange, fault);
            }
            for fault in nullifier_faults {
                chain.faults.inject(Rpc::BlockRangeNullifiers, fault);
            }
        }

        restored.sync_and_await().await.unwrap();

        let unused_fault_count = net
            .chain
            .read()
            .await
            .faults
            .pending(Rpc::BlockRangeNullifiers);
        assert!(
            unused_fault_count < fault_count,
            "the scan order did not cause a refetch"
        );
        let wallet = restored.db().read().await;
        assert_eq!(wallet.chain.wallet_transactions.len(), 2);
        assert!(
            wallet.chain.wallet_transactions[&spend_txid]
                .status()
                .is_confirmed()
        );
        drop(wallet);
        check_client_balances!(restored, i: 0 o: 0 s: 0 t: 0);
    }

    #[tokio::test]
    async fn sync_detects_a_spend_from_refetched_nullifiers() {
        assert_refetch_detects_the_spend(vec![Fault::Delay(Duration::ZERO)]).await;
    }

    #[tokio::test]
    async fn sync_detects_a_spend_after_interrupted_nullifier_streams() {
        assert_refetch_detects_the_spend(vec![Fault::TruncateStream { after: 7 }; 20]).await;
    }

    #[tokio::test]
    #[ignore = "reproduces a failure: the retry for full blocks requests an empty range"]
    async fn sync_recovers_from_a_stream_interrupted_after_its_last_block() {
        let mut net = MockNet::launch().await;
        let mut client = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        net.chain.write().await.mine_empty_blocks(5);
        let block_count = net.chain_height().await as usize;
        net.chain.write().await.faults.inject(
            Rpc::BlockRange,
            Fault::TruncateStream { after: block_count },
        );

        client.sync_and_await().await.unwrap();
    }

    #[tokio::test]
    async fn sync_fails_while_the_indexer_is_unavailable() {
        let mut net = MockNet::launch().await;
        let mut client = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        net.chain.write().await.mine_empty_blocks(2);
        {
            let mut chain = net.chain.write().await;
            for _ in 0..5 {
                chain.faults.inject(
                    Rpc::LatestBlock,
                    Fault::Fail(Code::Unavailable, "mock outage".to_string()),
                );
            }
        }
        assert!(client.sync_and_await().await.is_err());
    }

    #[tokio::test]
    async fn coinbase_reward_becomes_spendable_after_maturity() {
        let mut net = MockNet::launch().await;
        let mut miner = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        let miner_taddr = get_base_address(&miner, PoolType::Transparent).await;
        let coinbase = {
            let mut chain = net.chain.write().await;
            let coinbase = chain.mine_block_rewarding(&miner_taddr, REWARD, vec![]);
            chain.mine_empty_blocks(1);
            coinbase
        };
        miner.sync_and_await().await.unwrap();
        check_client_balances!(miner, i: 0 o: 0 s: 0 t: 0);
        let summaries = miner.transaction_summaries(false).await.unwrap();
        assert!(summaries.iter().any(|summary| summary.value == REWARD_ZATS
            && summary.status == ConfirmationStatus::Confirmed(BlockHeight::from_u32(1))));
        assert!(!coinbase.is_empty());

        net.chain
            .write()
            .await
            .mine_empty_blocks(COINBASE_MATURITY_BLOCKS);
        miner.sync_and_await().await.unwrap();
        check_client_balances!(miner, i: 0 o: 0 s: 0 t: REWARD_ZATS);

        miner.quick_shield(zip32::AccountId::ZERO).await.unwrap();
        assert_eq!(net.chain.read().await.mempool_len(), 1);
        net.chain.write().await.mine_mempool();
        miner.sync_and_await().await.unwrap();
        let balance = miner.account_balance(zip32::AccountId::ZERO).await.unwrap();
        assert_eq!(balance.confirmed_transparent_balance.unwrap().into_u64(), 0);
        assert!(balance.total_ironwood_balance.unwrap().into_u64() > 0);
    }

    #[tokio::test]
    async fn generate_a_range_of_wallet_events_on_the_mock_chain() {
        fixtures::create_various_wallet_events::<MockNet>().await;
    }

    #[tokio::test]
    async fn send_shield_cycle_on_the_mock_chain() {
        fixtures::send_shield_cycle::<MockNet>(1).await;
    }
}

#[tokio::test]
async fn chain_tip_birthday_is_100_blocks_below_the_tip() {
    let mut net = MockNet::launch().await;
    net.generate_blocks(150).await;

    let client = net.create_client().await;

    let chain_tip = client.server_info().await.unwrap().block_height;
    assert_eq!(client.birthday(), u32::from(chain_tip) - 100);
}

mod sources {
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use chain_router::{
        AllowedIdentifiers, BoxFuture, Connection, Connector, Integrity, Quorum, RequestEvent,
        RequestKind, SourceError, SourceExposure, SourceId, TransportInfo, TxidRule,
        WalletIdentifier,
    };
    use lightwallet_grpc_client::GrpcIndexer;
    use pepper_sync::AssumedOnly;
    use pepper_sync::config::TransparentAddressDiscovery;
    use pepper_sync::error::{ServerError, SyncError};
    use pepper_sync::sync::SyncResult;

    use super::*;
    use crate::config::{Birthday, WalletConfig};
    use crate::lightclient::error::LightClientError;
    use crate::lightclient::store::MemoryStore;
    use crate::lightclient::{Encryption, LightClient, LightClientBuilder};
    use crate::testutils::default_test_wallet_settings;

    async fn indexer(net: &MockNet) -> GrpcIndexer {
        GrpcIndexer::new(net.indexer_uri())
            .await
            .unwrap()
            .allow_identifiers(AllowedIdentifiers::all())
    }

    async fn create(builder: LightClientBuilder) -> LightClient {
        let wallet_config = WalletConfig::NewSeed {
            no_of_accounts: 1.try_into().unwrap(),
            birthday: Birthday::Height(1),
            wallet_settings: default_test_wallet_settings(),
        };
        builder
            .create(MemoryStore::default(), wallet_config, Encryption::None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn assumed_only_strategy_fails_on_an_unverified_source() {
        let net = MockNet::launch().await;
        net.generate_blocks(10).await;
        let builder = LightClient::builder(net.chain_type())
            .source(indexer(&net).await)
            .sync(AssumedOnly);
        let mut client = create(builder).await;

        let error = client.sync_and_await().await.unwrap_err();
        assert!(matches!(
            error,
            LightClientError::SyncError(SyncError::ServerError(ServerError::IntegrityRequired))
        ));
    }

    struct CountingTcp(Arc<AtomicUsize>);

    impl Connector for CountingTcp {
        fn connect<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn Connection>>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect((host, port)).await?;
                Ok(Box::new(stream) as Box<dyn Connection>)
            })
        }

        fn info(&self) -> TransportInfo {
            let mut info = TransportInfo::direct();
            info.exposed_to_source = SourceExposure::Nothing;
            info
        }
    }

    #[tokio::test]
    async fn sync_works_through_a_custom_connector() {
        let net = MockNet::launch().await;
        net.generate_blocks(10).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let indexer = GrpcIndexer::with_connector(net.indexer_uri(), CountingTcp(dials.clone()))
            .unwrap()
            .allow_identifiers(AllowedIdentifiers::all());
        let mut client = create(LightClient::builder(net.chain_type()).source(indexer)).await;

        let synced = client.sync_and_await().await.unwrap();
        assert_eq!(u32::from(synced.sync_end_height), net.chain_height().await);
        assert!(dials.load(Ordering::Relaxed) > 0);
        let transport = client.source_set().sources().first().unwrap().transport;
        assert_eq!(transport.exposed_to_source, SourceExposure::Nothing);
    }

    #[tokio::test]
    async fn indexer_short_form_emits_an_event_for_each_request() {
        let net = MockNet::launch().await;
        net.generate_blocks(10).await;
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let copy = events.clone();
        let builder = LightClient::builder(net.chain_type())
            .indexer(
                net.indexer_uri(),
                Integrity::Assumed,
                AllowedIdentifiers::all(),
            )
            .unwrap()
            .request_events(move |event: &RequestEvent| copy.lock().unwrap().push(event.clone()));
        let mut client = create(builder).await;

        client.sync_and_await().await.unwrap();

        let events = events.lock().unwrap();
        assert!(events.iter().any(|event| event.kind == RequestKind::Blocks));
        assert!(events.iter().all(|event| event.result.is_ok()));
        assert!(events.iter().all(|event| event.source == SourceId(0)));
    }

    #[tokio::test]
    async fn assumed_only_strategy_syncs_from_an_assumed_source() {
        let net = MockNet::launch().await;
        net.generate_blocks(10).await;
        let builder = LightClient::builder(net.chain_type())
            .source(indexer(&net).await.with_integrity(Integrity::Assumed))
            .sync(AssumedOnly);
        let mut client = create(builder).await;

        let synced = client.sync_and_await().await.unwrap();
        assert_eq!(u32::from(synced.sync_end_height), net.chain_height().await);
    }

    /// The result of one sync through an indexer that allows `identifiers`, and the requests
    /// that the sync sent.
    async fn sync_through(
        identifiers: AllowedIdentifiers,
        discovery: TransparentAddressDiscovery,
    ) -> (Result<SyncResult, LightClientError>, Vec<RequestKind>) {
        let net = MockNet::launch().await;
        net.generate_blocks(10).await;
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let copy = events.clone();
        let builder = LightClient::builder(net.chain_type())
            .indexer(net.indexer_uri(), Integrity::Assumed, identifiers)
            .unwrap()
            .request_events(move |event: &RequestEvent| copy.lock().unwrap().push(event.kind));
        let mut wallet_settings = default_test_wallet_settings();
        wallet_settings.sync_config.transparent_address_discovery = discovery;
        let wallet_config = WalletConfig::NewSeed {
            no_of_accounts: 1.try_into().unwrap(),
            birthday: Birthday::Height(1),
            wallet_settings,
        };
        let mut client = builder
            .create(MemoryStore::default(), wallet_config, Encryption::None)
            .await
            .unwrap();
        events.lock().unwrap().clear();

        let synced = client.sync_and_await().await;
        let sent = events.lock().unwrap().clone();
        (synced, sent)
    }

    const ONLY_TXID: AllowedIdentifiers = AllowedIdentifiers {
        txid: TxidRule::Alone,
        ..AllowedIdentifiers::none()
    };

    fn not_allowed(error: LightClientError) -> Option<WalletIdentifier> {
        match error {
            LightClientError::SyncError(SyncError::ServerError(ServerError::RequestFailed(
                SourceError::IdentifierNotAllowed(identifier),
            ))) => Some(identifier),
            _ => None,
        }
    }

    #[tokio::test]
    async fn sync_fails_before_any_request_if_no_source_allows_a_needed_identifier() {
        let only_address = AllowedIdentifiers {
            transparent_address: true,
            ..AllowedIdentifiers::none()
        };
        let cases = [
            (only_address, WalletIdentifier::Txid),
            (ONLY_TXID, WalletIdentifier::TransparentAddress),
        ];
        for (allowed, missing) in cases {
            let (synced, sent) =
                sync_through(allowed, TransparentAddressDiscovery::minimal()).await;
            assert_eq!(not_allowed(synced.unwrap_err()), Some(missing));
            assert!(sent.is_empty(), "{sent:?}");
        }
    }

    #[tokio::test]
    async fn sync_needs_no_transparent_address_if_discovery_is_off() {
        let (synced, sent) = sync_through(ONLY_TXID, TransparentAddressDiscovery::disabled()).await;

        synced.unwrap();
        assert!(sent.contains(&RequestKind::Blocks));
        assert!(!sent.contains(&RequestKind::AddressTransactions));
    }

    type Kinds = Arc<std::sync::Mutex<Vec<RequestKind>>>;

    /// A client whose indexer can receive a txid only among `minimum` txids, and the kinds of
    /// the requests that it sends.
    async fn decoy_client(net: &MockNet, minimum: usize) -> (LightClient, Kinds) {
        let kinds = Kinds::default();
        let copy = kinds.clone();
        let allowed = AllowedIdentifiers {
            txid: TxidRule::Among(minimum),
            transparent_address: true,
            sent_transaction: false,
        };
        let builder = LightClient::builder(net.chain_type())
            .indexer(net.indexer_uri(), Integrity::Assumed, allowed)
            .unwrap()
            .request_events(move |event: &RequestEvent| copy.lock().unwrap().push(event.kind));
        (create(builder).await, kinds)
    }

    fn decoy_requests(kinds: &Kinds) -> usize {
        let mut kinds = kinds.lock().unwrap();
        assert!(!kinds.contains(&RequestKind::Transaction));
        let count = kinds
            .iter()
            .filter(|kind| **kind == RequestKind::Transactions)
            .count();
        kinds.clear();
        count
    }

    #[tokio::test]
    async fn sync_gets_wallet_transactions_among_decoys() {
        let net = MockNet::launch().await;
        let (mut client, kinds) = decoy_client(&net, 2).await;
        let address = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(&net, vec![(&address, 100_000, None)], 1).await;
        fund(&net, vec![(&address, 50_000, None)], 1).await;

        client.sync_and_await().await.unwrap();

        check_client_balances!(client, i: 150_000 o: 0 s: 0 t: 0);
        assert!(decoy_requests(&kinds) > 0);
    }

    #[tokio::test]
    async fn wallet_transaction_at_the_tip_needs_no_request_after_the_tip_request() {
        let net = MockNet::launch().await;
        let (mut client, kinds) = decoy_client(&net, 1).await;
        let address = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(&net, vec![(&address, 100_000, None)], 0).await;

        client.sync_and_await().await.unwrap();

        check_client_balances!(client, i: 100_000 o: 0 s: 0 t: 0);
        assert_eq!(decoy_requests(&kinds), 1);
    }

    #[tokio::test]
    async fn sync_fails_if_the_chain_has_too_few_transactions_for_the_decoy_minimum() {
        let net = MockNet::launch().await;
        let (mut client, _kinds) = decoy_client(&net, 1000).await;
        let address = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
        fund(&net, vec![(&address, 100_000, None)], 1).await;

        let not_allowed = not_allowed(client.sync_and_await().await.unwrap_err());
        assert_eq!(not_allowed, Some(WalletIdentifier::Txid));
    }

    #[tokio::test]
    async fn sync_requests_the_tip_transactions_once_for_each_new_tip() {
        let net = MockNet::launch().await;
        let (mut client, kinds) = decoy_client(&net, 1).await;
        let other = external_address(PoolType::ORCHARD);
        fund(&net, vec![(&other, 100_000, None)], 1).await;

        client.sync_and_await().await.unwrap();
        assert_eq!(decoy_requests(&kinds), 1);

        client.sync_and_await().await.unwrap();
        assert_eq!(decoy_requests(&kinds), 0);

        fund(&net, vec![(&other, 100_000, None)], 0).await;
        client.sync_and_await().await.unwrap();
        assert_eq!(decoy_requests(&kinds), 1);
    }

    /// The time for two transaction requests at the same time, each with a delay at the indexer.
    async fn two_delayed_requests(indexer: GrpcIndexer, net: &MockNet) -> Duration {
        use crate::testutils::mock_indexer;

        const DELAY: Duration = Duration::from_millis(300);
        for _ in 0..2 {
            let mut chain = net.chain.write().await;
            chain.faults.inject(
                mock_indexer::Rpc::Transaction,
                mock_indexer::Fault::Delay(DELAY),
            );
        }
        let indexer = indexer.allow_identifiers(AllowedIdentifiers::all());
        let sources = chain_router::SourceSet::single(indexer);
        let txid = zcash_protocol::TxId::from_bytes([0; 32]);

        let start = Instant::now();
        let _ignore_errors = tokio::join!(sources.transaction(txid), sources.transaction(txid));
        start.elapsed()
    }

    #[tokio::test]
    async fn concurrency_limit_applies_to_all_requests_on_the_connection() {
        let net = MockNet::launch().await;
        let one = NonZeroUsize::new(1).unwrap();

        let limited = indexer(&net).await.with_concurrency_limit(one);
        assert!(two_delayed_requests(limited, &net).await >= Duration::from_millis(600));
        let unlimited = indexer(&net).await;
        assert!(two_delayed_requests(unlimited, &net).await < Duration::from_millis(550));
    }

    #[tokio::test]
    async fn unverified_sources_that_disagree_stop_sync() {
        let mut funded = MockNet::launch().await;
        funded.create_faucet().await;
        let empty = MockNet::launch().await;
        empty.generate_blocks(funded.chain_height().await).await;
        let builder = LightClient::builder(funded.chain_type())
            .source(indexer(&funded).await)
            .source(indexer(&empty).await)
            .router(Quorum::new(2));
        let mut client = create(builder).await;

        let error = client.sync_and_await().await.unwrap_err();
        assert!(error.to_string().contains("sources disagree"), "{error}");
    }
}

mod verification {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use chain_router::{
        AllowedIdentifiers, BoxFuture, ChainSource, Integrity, Request, Response, Route, Router,
        SourceError, SourceId, SourceInfo,
    };
    use lightwallet_grpc_client::GrpcIndexer;
    use pepper_sync::Verified;
    use pepper_sync::error::{ServerError, SyncError};

    use super::*;
    use crate::config::{Birthday, WalletConfig};
    use crate::lightclient::error::LightClientError;
    use crate::lightclient::store::MemoryStore;
    use crate::lightclient::{Encryption, LightClient, LightClientBuilder};
    use crate::testutils::default_test_wallet_settings;

    /// Sends block ranges to the second source and all other requests to the first source.
    #[derive(Default)]
    struct BlocksFromSecond(Mutex<Vec<SourceId>>);

    impl Router for &'static BlocksFromSecond {
        fn select_route(&self, request: &Request, _sources: &[SourceInfo]) -> Route {
            match request {
                Request::Blocks(_) => Route::Failover(vec![SourceId(1)]),
                _ => Route::Failover(vec![SourceId(0)]),
            }
        }

        fn on_failure(&self, source: SourceId, error: &SourceError) {
            if matches!(error, SourceError::FailedVerification) {
                self.0.lock().unwrap().push(source);
            }
        }
    }

    async fn indexer(net: &MockNet) -> GrpcIndexer {
        GrpcIndexer::new(net.indexer_uri())
            .await
            .unwrap()
            .allow_identifiers(AllowedIdentifiers::all())
    }

    struct CountingTreeStates(GrpcIndexer, Arc<AtomicUsize>);

    impl ChainSource for CountingTreeStates {
        fn info(&self) -> &SourceInfo {
            self.0.info()
        }

        fn execute(&self, request: Request) -> BoxFuture<'_, Result<Response, SourceError>> {
            if matches!(request, Request::TreeState(_)) {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            self.0.execute(request)
        }
    }

    /// The number of tree state requests in one sync from one source with `integrity`.
    async fn tree_state_requests(net: &MockNet, integrity: Integrity) -> usize {
        let count = Arc::new(AtomicUsize::new(0));
        let source =
            CountingTreeStates(indexer(net).await.with_integrity(integrity), count.clone());
        let mut client = create(LightClient::builder(net.chain_type()).source(source)).await;
        client.sync_and_await().await.unwrap();
        count.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn auto_strategy_does_not_check_blocks_against_tree_states_from_one_unverified_source() {
        let mut net = MockNet::launch().await;
        net.create_faucet().await;
        net.generate_blocks(5).await;

        let unverified = tree_state_requests(&net, Integrity::Unverified).await;
        assert_eq!(
            unverified,
            tree_state_requests(&net, Integrity::Assumed).await
        );
    }

    #[tokio::test]
    async fn verified_strategy_fails_if_the_tree_states_are_from_one_unverified_source() {
        let mut net = MockNet::launch().await;
        net.create_faucet().await;
        let builder = LightClient::builder(net.chain_type())
            .source(indexer(&net).await)
            .sync(Verified);
        let mut client = create(builder).await;

        let error = client.sync_and_await().await.unwrap_err();
        assert!(matches!(
            error,
            LightClientError::SyncError(SyncError::ServerError(ServerError::UnverifiedTreeState))
        ));
    }

    async fn create(builder: LightClientBuilder) -> LightClient {
        create_from(builder, 1).await
    }

    async fn create_from(builder: LightClientBuilder, birthday: u32) -> LightClient {
        let wallet_config = WalletConfig::NewSeed {
            no_of_accounts: 1.try_into().unwrap(),
            birthday: Birthday::Height(birthday),
            wallet_settings: default_test_wallet_settings(),
        };
        builder
            .create(MemoryStore::default(), wallet_config, Encryption::None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn verified_strategy_starts_from_the_tree_state_below_the_first_block() {
        let mut net = MockNet::launch().await;
        net.create_faucet().await;
        net.generate_blocks(5).await;
        let builder = LightClient::builder(net.chain_type())
            .source(indexer(&net).await.with_integrity(Integrity::Assumed))
            .sync(Verified);
        let mut client = create_from(builder, net.chain_height().await - 2).await;

        let synced = client.sync_and_await().await.unwrap();
        assert_eq!(u32::from(synced.sync_end_height), net.chain_height().await);
    }

    #[tokio::test]
    async fn verified_strategy_syncs_blocks_that_match_the_tree_state() {
        let mut net = MockNet::launch().await;
        net.create_faucet().await;
        net.generate_blocks(5).await;
        let builder = LightClient::builder(net.chain_type())
            .source(indexer(&net).await.with_integrity(Integrity::Assumed))
            .sync(Verified);
        let mut client = create(builder).await;

        let synced = client.sync_and_await().await.unwrap();
        assert_eq!(u32::from(synced.sync_end_height), net.chain_height().await);
        assert!(synced.orchard_outputs_scanned + synced.ironwood_outputs_scanned > 0);
    }

    #[tokio::test]
    async fn blocks_that_hide_outputs_stop_sync_and_their_source_is_reported() {
        let mut honest = MockNet::launch().await;
        honest.create_faucet().await;
        let liar = MockNet::launch().await;
        liar.generate_blocks(honest.chain_height().await).await;
        let router: &'static BlocksFromSecond = Box::leak(Box::default());
        let assumed = indexer(&honest).await.with_integrity(Integrity::Assumed);
        let builder = LightClient::builder(honest.chain_type())
            .source(assumed)
            .source(indexer(&liar).await)
            .router(router);
        let mut client = create(builder).await;

        let error = client.sync_and_await().await.unwrap_err();
        assert!(
            error.to_string().contains("do not lead to the tree state"),
            "{error}"
        );
        assert_eq!(*router.0.lock().unwrap(), [SourceId(1)]);
    }
}

/// Each address has the total of its payments, with the spent ones, without change and without
/// what the wallet sent to others.
#[tokio::test]
async fn received_totals_are_kept_for_each_address() {
    use crate::wallet::keys::unified::{UnifiedAddressId, WalletUnifiedAddressId};
    use pepper_sync::keys::transparent::{TransparentAddressId, TransparentScope};

    let mut net = MockNet::launch().await;
    let mut client = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    assert_eq!(client.received_totals().await, Default::default());

    let orchard = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let sapling = get_base_address(&client, PoolType::Shielded(ShieldedPool::Sapling)).await;
    let transparent = get_base_address(&client, PoolType::Transparent).await;
    for payments in [
        vec![(orchard.as_str(), 100_000, None), (&sapling, 20_000, None)],
        vec![
            (orchard.as_str(), 5_000, None),
            (&transparent, 30_000, None),
        ],
    ] {
        let funding = faucet_funding_transaction(payments).await;
        net.chain.write().await.mine_block(vec![funding]);
    }
    net.chain.write().await.mine_empty_blocks(3);
    client.sync_and_await().await.unwrap();

    let ids: Vec<_> = client.unified_addresses().await.into_keys().collect();
    let [orchard_id, sapling_id] = ids[..] else {
        panic!("the wallet starts with two unified addresses: {ids:?}");
    };
    let account_id = zip32::AccountId::ZERO;
    assert_eq!(
        orchard_id,
        WalletUnifiedAddressId::Shielded(UnifiedAddressId {
            account_id: account_id.into(),
            address_index: 0
        })
    );
    let transparent_id = TransparentAddressId::new(
        account_id.into(),
        TransparentScope::External,
        zcash_transparent::keys::NonHardenedChildIndex::ZERO,
    );
    let totals = client.received_totals().await;
    assert_eq!(
        totals.unified,
        [(orchard_id, 105_000), (sapling_id, 20_000)].into()
    );
    assert_eq!(totals.transparent, [(transparent_id, 30_000)].into());

    // a payment to others spends notes and makes change, and changes no total
    let external = external_address(PoolType::ORCHARD);
    from_inputs::quick_send(&mut client, vec![(&external, 1_000, None)])
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
    client.sync_and_await().await.unwrap();
    assert_eq!(client.received_totals().await, totals);

    // a payment to the wallet itself counts
    from_inputs::quick_send(&mut client, vec![(&orchard, 2_000, None)])
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
    client.sync_and_await().await.unwrap();
    let after = client.received_totals().await;
    assert_eq!(after.unified[&orchard_id], 107_000);
    assert_eq!(after.unified[&sapling_id], 20_000);
    assert_eq!(after.transparent, totals.transparent);
}

/// The history shows a recipient in the default form, and finds it in each form.
#[tokio::test]
async fn history_finds_a_recipient_in_each_address_revision() {
    use ekdromos_common::keys::{Revision, decode_unified_address, encode_unified_address};

    let mut net = MockNet::launch().await;
    let mut sender = net
        .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
        .await;
    let sender_address = get_base_address(&sender, PoolType::Shielded(ShieldedPool::Orchard)).await;
    let funding = faucet_funding_transaction(vec![(&sender_address, 100_000, None)]).await;
    net.chain.write().await.mine_block(vec![funding]);
    net.chain.write().await.mine_empty_blocks(3);
    sender.sync_and_await().await.unwrap();

    let chain_type = net.chain_type();
    let address =
        decode_unified_address(&chain_type, &external_address(PoolType::ORCHARD)).unwrap();
    let [old, new] = [Revision::R0, Revision::R2]
        .map(|revision| encode_unified_address(&chain_type, &address, revision).unwrap());
    assert_ne!(old, new);
    from_inputs::quick_send(&mut sender, vec![(&old, 1_000, Some("hello"))])
        .await
        .unwrap();
    net.chain.write().await.mine_mempool();
    sender.sync_and_await().await.unwrap();

    for form in [&old, &new] {
        let found = sender.messages_containing(Some(form)).await.unwrap();
        assert_eq!(found.len(), 1, "{form}");
        assert_eq!(found[0].recipient_address.as_ref(), Some(&new));
    }
    let found = sender
        .messages_containing(Some(&sender_address))
        .await
        .unwrap();
    assert!(found.is_empty());
    let totals = sender.do_total_value_to_address().await.unwrap();
    assert_eq!(totals.0.get(&new), Some(&1_000));
}

mod nu8 {
    use ekdromos_common::serialization::ReadableWriteable as _;
    use lightwallet_grpc_client::lightwallet_protocol::{
        BlockId, BlockRange, CompactPqTxOut, CompactTx, CompactTxStreamerClient,
        PoolType as ProtoPoolType,
    };
    use pepper_sync::wallet::WalletTransaction;
    use zcash_primitives::transaction::{
        Transaction, TransactionData, TxVersion,
        v7::{PqParts, PqTxOut, V7Fields},
    };
    use zcash_protocol::consensus::BranchId;
    use zcash_protocol::value::ZatBalance;
    use zcash_transparent::pq::ParameterSet;

    use crate::config::{LocalNetwork, REGTEST_NETWORK};
    use crate::lightclient::LightClient;
    use crate::testutils::mock_indexer::{
        MockChain, PqSupport, Rejection, faucet_funding_transaction_for,
    };

    use super::*;

    const ACTIVATION: u32 = 10;
    const FUNDING: u64 = 100_000;
    const PAYMENT: u64 = 20_000;
    const FEE: u64 = 10_000;
    const PQ_OUTPUT: u64 = 1_000;

    const NU7_NETWORK: LocalNetwork = LocalNetwork {
        nu7: Some(BlockHeight::from_u32(1)),
        ..REGTEST_NETWORK
    };
    const NU8_NETWORK: LocalNetwork = LocalNetwork {
        nu8: Some(BlockHeight::from_u32(ACTIVATION)),
        ..NU7_NETWORK
    };

    async fn launch() -> (MockNet, LightClient, String) {
        let mut net = MockNet::launch_with(MockChain::with_activation_heights(NU8_NETWORK)).await;
        let client = net
            .client(crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED)
            .await;
        let address = get_base_address(&client, PoolType::Shielded(ShieldedPool::Orchard)).await;
        (net, client, address)
    }

    /// Mines empty blocks until `height` is the next block.
    async fn mine_until_next_is(net: &MockNet, height: u32) {
        let mut chain = net.chain.write().await;
        let count = height - 1 - chain.tip();
        chain.mine_empty_blocks(count);
    }

    /// Sends [`PAYMENT`] through the strict mempool rules and returns the branch ID the
    /// transaction was signed for.
    async fn send_and_mine(net: &MockNet, sender: &mut LightClient) -> BranchId {
        let txids = from_inputs::quick_send(
            sender,
            vec![(&external_address(PoolType::ORCHARD), PAYMENT, None)],
        )
        .await
        .unwrap();
        net.chain.write().await.mine_mempool();
        sender.sync_and_await().await.unwrap();
        let wallet = sender.db().read().await;
        let sent = &wallet.chain.wallet_transactions[&txids[0]];
        assert!(sent.status().is_confirmed());
        sent.transaction().consensus_branch_id()
    }

    /// A v7 transaction that pays `address` in the Ironwood pool and has one post-quantum transparent
    /// output. The Ironwood bundle is from a v6 transaction, so its signatures are not valid
    /// for v7. Neither the mock chain nor the wallet verifies them.
    async fn v7_payment(address: &str, value: u64) -> Vec<u8> {
        let v6 = faucet_funding_transaction_for(NU8_NETWORK, vec![(address, value, None)]).await;
        let v6 = Transaction::read(&v6[..], BranchId::Nu8).unwrap();
        let ironwood = v6.ironwood_bundle().unwrap().clone();

        let pq_output = ZatBalance::const_from_i64(PQ_OUTPUT as i64);
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = -pq_output;
        fields.value_deltas.fee = (pq_output - *ironwood.value_balance()).unwrap();
        let outputs = vec![PqTxOut::new(
            Zatoshis::const_from_u64(PQ_OUTPUT),
            ParameterSet::Bonsai,
            [7; 32],
        )];
        let mut bytes = vec![];
        TransactionData::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            Some(ironwood),
            fields,
            Some(PqParts::from_parts(vec![], outputs)),
        )
        .unwrap()
        .freeze()
        .unwrap()
        .write(&mut bytes)
        .unwrap();
        bytes
    }

    #[tokio::test]
    async fn sends_are_accepted_on_each_side_of_the_activation_height() {
        let (net, mut sender, address) = launch().await;
        let funding =
            faucet_funding_transaction_for(NU7_NETWORK, vec![(&address, FUNDING, None)]).await;
        net.chain.write().await.mine_block(vec![funding]);

        mine_until_next_is(&net, ACTIVATION - 1).await;
        sender.sync_and_await().await.unwrap();
        assert_eq!(send_and_mine(&net, &mut sender).await, BranchId::Nu7);

        assert_eq!(net.chain_height().await, ACTIVATION - 1);
        assert_eq!(send_and_mine(&net, &mut sender).await, BranchId::Nu8);

        let remaining = FUNDING - 2 * (PAYMENT + FEE);
        check_client_balances!(sender, i: remaining o: 0 s: 0 t: 0);
    }

    #[tokio::test]
    async fn a_transaction_signed_without_nu8_is_rejected_from_the_activation_height() {
        let (net, _, address) = launch().await;
        mine_until_next_is(&net, ACTIVATION).await;
        let stale =
            faucet_funding_transaction_for(NU7_NETWORK, vec![(&address, FUNDING, None)]).await;

        assert!(matches!(
            net.chain.write().await.submit_transaction(stale),
            Err(Rejection::BranchId {
                expected: BranchId::Nu8,
                found: BranchId::Nu7,
            })
        ));
    }

    #[tokio::test]
    async fn a_v7_transaction_is_rejected_below_the_activation_height() {
        let (net, _, address) = launch().await;
        mine_until_next_is(&net, ACTIVATION - 1).await;
        let payment = v7_payment(&address, FUNDING).await;

        assert!(matches!(
            net.chain.write().await.submit_transaction(payment),
            Err(Rejection::BranchId {
                expected: BranchId::Nu7,
                found: BranchId::Nu8,
            })
        ));
    }

    #[tokio::test]
    async fn a_note_received_in_a_v7_transaction_is_stored_and_spent() {
        let (net, mut recipient, address) = launch().await;
        mine_until_next_is(&net, ACTIVATION).await;
        let payment = v7_payment(&address, FUNDING).await;
        let txid = {
            let mut chain = net.chain.write().await;
            // The faucet spends a note that is not on this chain.
            chain.rules.anchors = false;
            let txid = chain.submit_transaction(payment).unwrap();
            chain.rules.anchors = true;
            chain.mine_mempool();
            txid
        };

        recipient.sync_and_await().await.unwrap();
        check_client_balances!(recipient, i: FUNDING o: 0 s: 0 t: 0);
        {
            let wallet = recipient.db().read().await;
            let received = &wallet.chain.wallet_transactions[&txid];
            assert_eq!(received.transaction().version(), TxVersion::V7);

            let chain_type = net.chain_type();
            let mut stored = vec![];
            received.write(&mut stored, &chain_type).unwrap();
            let restored = WalletTransaction::read(&stored[..], &chain_type).unwrap();
            assert_eq!(restored.transaction().txid(), txid);
            assert_eq!(restored.total_value_received(), FUNDING);
        }

        assert_eq!(send_and_mine(&net, &mut recipient).await, BranchId::Nu8);
        let remaining = FUNDING - PAYMENT - FEE;
        check_client_balances!(recipient, i: remaining o: 0 s: 0 t: 0);
    }

    async fn compact_transactions(
        net: &MockNet,
        pool_types: Vec<i32>,
    ) -> Result<Vec<CompactTx>, tonic::Status> {
        let mut client = CompactTxStreamerClient::connect(net.indexer_uri().to_string())
            .await
            .unwrap();
        let block_id = |height| {
            Some(BlockId {
                height,
                hash: vec![],
            })
        };
        let range = BlockRange {
            start: block_id(1),
            end: block_id(net.chain_height().await.into()),
            pool_types,
        };
        let mut blocks = client.get_block_range(range).await?.into_inner();
        let mut transactions = vec![];
        while let Some(block) = blocks.message().await? {
            transactions.extend(block.vtx);
        }
        Ok(transactions)
    }

    #[tokio::test]
    async fn compact_blocks_have_pq_outputs_only_on_request() {
        let (net, _, address) = launch().await;
        mine_until_next_is(&net, ACTIVATION).await;
        let payment = v7_payment(&address, FUNDING).await;
        net.chain.write().await.mine_block(vec![payment]);

        let served = compact_transactions(&net, vec![ProtoPoolType::PqTransparent as i32]).await;
        assert_eq!(
            served.unwrap()[0].pq_vout,
            [CompactPqTxOut {
                value: PQ_OUTPUT,
                format: 0,
                scheme: 1,
                commitment: vec![7; 32],
                index: 0,
            }]
        );
        let default_pools = compact_transactions(&net, vec![]).await.unwrap();
        assert!(default_pools[0].pq_vout.is_empty());
    }

    #[tokio::test]
    async fn a_request_for_pq_outputs_fails_without_server_support() {
        let (net, _, _) = launch().await;
        {
            let mut chain = net.chain.write().await;
            chain.pq_support = PqSupport::Refused;
            chain.mine_empty_blocks(1);
        }

        let refused = compact_transactions(&net, vec![ProtoPoolType::PqTransparent as i32]).await;
        assert_eq!(refused.unwrap_err().code(), tonic::Code::Unimplemented);
        assert!(compact_transactions(&net, vec![]).await.is_ok());
    }

    mod pq_scan {
        use crate::wallet::{
            keys::{WalletAddressRef, WalletId, unified::WalletUnifiedAddressId},
            pq::PqKeyError,
            summary::data::{PoolSize, WalletPool},
        };
        use std::num::NonZeroU32;

        use ekdromos_common::{
            keys::{decode_unified_address, default_encoding},
            pq::{PqKeyId, PqReceiver},
        };
        use pepper_sync::keys::transparent::encode_address;
        use zcash_primitives::transaction::v7::{BundleId, Envelope, PqTxIn};
        use zcash_transparent::{address::Script, bundle::OutPoint};
        use zcash_transparent::{
            address::TransparentAddress,
            bundle::{Authorized, Bundle, TxOut},
        };

        use crate::config::{Birthday, WalletConfig};
        use crate::lightclient::{Encryption, store::MemoryStore};
        use crate::testutils::default_test_wallet_settings;
        use crate::wallet::output::SpendStatus;
        use crate::wallet::summary::data::{
            BasicPqCoinSummary, OutgoingPqCoinSummary, SendType, SentWalletEvent, TransactionKind,
            WalletEventKind,
        };

        use super::*;

        const ACCOUNT: zip32::AccountId = zip32::AccountId::ZERO;
        const VALUE: u64 = 40_000;

        /// A v7 transaction with only post-quantum transparent inputs and outputs. The mock chain takes it
        /// in a block without validation, so the inputs have no signatures.
        fn pq_transaction(spent: &[(TxId, u32)], paid: &[(PqReceiver, u64)]) -> (TxId, Vec<u8>) {
            transaction_with_outputs(spent, vec![], paid)
        }

        /// [`pq_transaction`] that also has `transparent_outputs`.
        fn transaction_with_outputs(
            spent: &[(TxId, u32)],
            transparent_outputs: Vec<TxOut>,
            paid: &[(PqReceiver, u64)],
        ) -> (TxId, Vec<u8>) {
            let transparent_bundle = (!transparent_outputs.is_empty()).then(|| Bundle {
                vin: vec![],
                vout: transparent_outputs,
                authorization: Authorized,
            });
            let inputs = spent
                .iter()
                .map(|(txid, index)| {
                    let prevout = OutPoint::new(*txid.as_ref(), *index);
                    PqTxIn::from_parts(prevout, Script::default(), u32::MAX)
                })
                .collect();
            let outputs = paid
                .iter()
                .map(|(receiver, value)| {
                    let value = Zatoshis::const_from_u64(*value);
                    PqTxOut::new(value, receiver.parameters, receiver.commitment)
                })
                .collect();
            let transaction = TransactionData::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(0),
                transparent_bundle,
                None,
                None,
                None,
                V7Fields::default(),
                Some(PqParts::from_parts(inputs, outputs)),
            )
            .unwrap()
            .freeze()
            .unwrap();
            let mut bytes = vec![];
            transaction.write(&mut bytes).unwrap();
            (transaction.txid(), bytes)
        }

        fn other_receiver() -> PqReceiver {
            PqReceiver {
                parameters: ParameterSet::Bonsai,
                commitment: [7; 32],
            }
        }

        /// The receivers that the seed of the test wallet derives.
        fn derived(key_index: u32) -> PqReceiver {
            let phrase = crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
            let mnemonic: bip0039::Mnemonic = bip0039::Mnemonic::from_phrase(phrase).unwrap();
            let seed = secrecy::SecretVec::new(mnemonic.to_seed("").to_vec());
            let chain_type = crate::config::ChainType::Regtest(NU8_NETWORK);
            let key_indices = key_index..key_index + 1;
            ekdromos_common::pq::external_receivers(chain_type, &seed, ACCOUNT, key_indices)
                .unwrap()[0]
        }

        async fn create(net: &MockNet, config: WalletConfig) -> LightClient {
            LightClient::create(
                MemoryStore::default(),
                net.chain_type(),
                net.indexer_uri(),
                config,
                Encryption::None,
            )
            .await
            .unwrap()
        }

        async fn seed_client(net: &MockNet) -> LightClient {
            let config = WalletConfig::MnemonicPhrase {
                mnemonic_phrase: crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            };
            create(net, config).await
        }

        /// A wallet with the unified full viewing key of `client` only.
        async fn view_client(net: &MockNet, client: &LightClient) -> LightClient {
            let ufvk = {
                let wallet = client.db().read().await;
                let keys = wallet.account_keys(ACCOUNT).unwrap();
                zcash_keys::keys::UnifiedFullViewingKey::try_from(keys)
                    .unwrap()
                    .encode(&net.chain_type())
                    .unwrap()
            };
            let config = WalletConfig::Ufvk {
                ufvk,
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            };
            create(net, config).await
        }

        async fn net_at_activation() -> MockNet {
            let net = MockNet::launch_with(MockChain::with_activation_heights(NU8_NETWORK)).await;
            mine_until_next_is(&net, ACTIVATION).await;
            net
        }

        async fn mine(net: &MockNet, transactions: Vec<Vec<u8>>) {
            net.chain.write().await.mine_block(transactions);
        }

        /// The unspent value and the scanned height.
        async fn balance(client: &LightClient) -> (u64, Option<u32>) {
            let balance = client.pq_balance(ACCOUNT).await.unwrap().unwrap();
            (
                balance.unspent.into_u64(),
                balance.scanned_height.map(u32::from),
            )
        }

        async fn kind_and_value(client: &LightClient, txid: TxId) -> (TransactionKind, u64) {
            let summary = client.transaction_summary(txid).await.unwrap().unwrap();
            (summary.kind, summary.value)
        }

        #[tokio::test]
        async fn seed_wallet_finds_a_payment_and_its_spend() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (paid, payment) =
                pq_transaction(&[], &[(other_receiver(), 5), (derived(0), VALUE)]);
            mine(&net, vec![payment]).await;

            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION)));
            assert_eq!(
                kind_and_value(&client, paid).await,
                (TransactionKind::Received, VALUE)
            );
            check_client_balances!(client, i: 0 o: 0 s: 0 t: 0);

            let change = VALUE - 30_000;
            let (spent, spend) = pq_transaction(
                &[(paid, 1)],
                &[(other_receiver(), 30_000), (derived(0), change)],
            );
            mine(&net, vec![spend]).await;
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (change, Some(ACTIVATION + 1)));
            assert_eq!(
                kind_and_value(&client, spent).await,
                (TransactionKind::Sent(SendType::Send), 30_000)
            );
            let summary = client.transaction_summary(spent).await.unwrap().unwrap();
            let key_id = PqKeyId {
                account_id: ACCOUNT.into(),
                key_index: 0,
            };
            assert_eq!(
                summary.pq_coins,
                [BasicPqCoinSummary {
                    value: change,
                    spend_status: SpendStatus::Unspent,
                    output_index: 1,
                    key_id,
                }]
            );
            assert_eq!(
                summary.outgoing_pq_coins,
                [OutgoingPqCoinSummary {
                    value: 30_000,
                    recipient: other_receiver(),
                    output_index: 0,
                }]
            );
            let text = summary.to_string();
            assert!(
                text.contains(&hex::encode(other_receiver().commitment)),
                "{text}"
            );
            let paid_summary = client.transaction_summary(paid).await.unwrap().unwrap();
            assert_eq!(
                paid_summary.pq_coins[0].spend_status,
                SpendStatus::Spent(spent)
            );
            assert_eq!(summary.transparent_coins, []);
            assert_eq!(summary.outgoing_transparent_coins, []);
            assert_eq!(
                summary.pool_sizes,
                [PoolSize {
                    pool: WalletPool::PqTransparent,
                    inputs: 1,
                    outputs: 2,
                }]
            );

            let events = client.wallet_events(false).await.unwrap();
            let pools: Vec<_> = events
                .iter()
                .map(|event| (event.value, event.pool_received.as_deref()))
                .collect();
            assert_eq!(
                pools,
                [
                    (VALUE, Some("PQ Transparent")),
                    (30_000, None),
                    (change, Some("PQ Transparent")),
                ]
            );
            let recipient = events[1].recipient_address.as_deref().unwrap();
            assert!(recipient.starts_with("turegtest1"), "{recipient}");
            assert_eq!(
                decode_unified_address(&net.chain_type(), recipient).unwrap(),
                other_receiver().address()
            );

            let wallet = client.db().read().await;
            // the spent coin stays in the total
            let totals = wallet.received_totals();
            let id = WalletUnifiedAddressId::PqTransparent(key_id);
            assert_eq!(totals.unified, [(id, VALUE + change)].into());
            assert!(totals.transparent.is_empty());
            assert!(wallet.coin_summaries(true).is_empty());
            assert_eq!(wallet.pq_coin_summaries(true).len(), 2);
            let unspent = wallet.pq_coin_summaries(false);
            assert_eq!(unspent.len(), 1);
            assert_eq!(
                (unspent[0].value, unspent[0].txid, unspent[0].key_id),
                (change, spent, key_id)
            );
        }

        #[tokio::test]
        async fn transparent_and_post_quantum_payments_stay_apart() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (paid, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            let taddr = TransparentAddress::PublicKeyHash([3; 20]);
            let transparent_output =
                TxOut::new(Zatoshis::const_from_u64(1_000), taddr.script().into());
            // two outputs to one post-quantum transparent receiver are one payment
            let (spent, spend) = transaction_with_outputs(
                &[(paid, 0)],
                vec![transparent_output],
                &[
                    (other_receiver(), 2_000),
                    (derived(0), 4_000),
                    (other_receiver(), 3_000),
                ],
            );
            mine(&net, vec![payment, spend]).await;
            client.sync_and_await().await.unwrap();

            let summary = client.transaction_summary(spent).await.unwrap().unwrap();
            let transparent: Vec<_> = summary
                .outgoing_transparent_coins
                .iter()
                .map(|coin| (coin.output_index, coin.value))
                .collect();
            assert_eq!(transparent, [(0, 1_000)]);
            // the post-quantum transparent outputs follow the transparent one in the index space
            let post_quantum: Vec<_> = summary
                .outgoing_pq_coins
                .iter()
                .map(|coin| (coin.output_index, coin.value))
                .collect();
            assert_eq!(post_quantum, [(1, 2_000), (3, 3_000)]);
            assert_eq!(
                (summary.pq_coins[0].output_index, summary.pq_coins[0].value),
                (2, 4_000)
            );
            assert_eq!(summary.transparent_coins, []);
            assert_eq!(summary.value, 6_000);

            let events = client.wallet_events(false).await.unwrap();
            let mut sent: Vec<_> = events
                .iter()
                .filter(|event| event.kind == WalletEventKind::Sent(SentWalletEvent::Send))
                .map(|event| (event.value, event.recipient_address.clone().unwrap()))
                .collect();
            sent.sort();
            let chain_type = net.chain_type();
            assert_eq!(
                sent,
                [
                    (1_000, encode_address(&chain_type, taddr)),
                    (
                        5_000,
                        default_encoding(&chain_type, &other_receiver().address())
                    ),
                ]
            );
        }

        #[tokio::test]
        async fn receive_address_is_a_wallet_address_from_nu8() {
            let net = MockNet::launch_with(MockChain::with_activation_heights(NU8_NETWORK)).await;
            mine_until_next_is(&net, ACTIVATION - 1).await;
            let mut client = seed_client(&net).await;
            client.sync_and_await().await.unwrap();
            assert!(matches!(
                client.pq_receive_address(ACCOUNT).await,
                Err(PqKeyError::Nu8NotActive)
            ));
            assert!(
                !client
                    .unified_addresses()
                    .await
                    .values()
                    .any(|address| address.address().has_pq_transparent())
            );

            mine_until_next_is(&net, ACTIVATION).await;
            client.sync_and_await().await.unwrap();
            let receive = client.pq_receive_address(ACCOUNT).await.unwrap();
            assert_eq!(receive.address, derived(0).address());
            assert!(!receive.is_used);
            let addresses = client.unified_addresses().await;
            let listed = &addresses[&WalletUnifiedAddressId::PqTransparent(receive.key_id)];
            assert_eq!(*listed.address(), receive.address);
            let encoded = listed.encode(&net.chain_type());
            assert!(encoded.starts_with("turegtest1"), "{encoded}");
            assert!(matches!(
                client.db().read().await.is_wallet_address(&encoded),
                Ok(Some(WalletAddressRef::PqTransparent { key_id, .. }))
                    if key_id == receive.key_id
            ));

            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();
            let used = client.pq_receive_address(ACCOUNT).await.unwrap();
            assert_eq!(used.key_id, receive.key_id);
            assert!(used.is_used);

            // a settled payment does not make a new address available
            net.chain.write().await.mine_empty_blocks(100);
            client.sync_and_await().await.unwrap();
            assert_eq!(client.pq_receive_address(ACCOUNT).await.unwrap(), used);
            assert_eq!(client.db().read().await.pq_receivers(ACCOUNT).len(), 1);
        }

        #[tokio::test]
        async fn receive_address_is_available_before_the_first_sync() {
            let net = net_at_activation().await;
            let config = WalletConfig::MnemonicPhrase {
                mnemonic_phrase: crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(ACTIVATION),
                wallet_settings: default_test_wallet_settings(),
            };
            let client = create(&net, config).await;
            let receive = client.pq_receive_address(ACCOUNT).await.unwrap();
            assert_eq!(receive.address, derived(0).address());
        }

        #[tokio::test]
        async fn payment_and_spend_in_one_block_leave_no_balance() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (paid, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            let (_, spend) = pq_transaction(&[(paid, 0)], &[(other_receiver(), VALUE)]);
            mine(&net, vec![payment, spend]).await;

            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (0, Some(ACTIVATION)));
        }

        /// The block request of the sync has no post-quantum transparent data, so the wallet block
        /// has none of these txids.
        #[tokio::test]
        async fn spends_in_one_block_are_summarized_in_chain_sequence() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let to_wallet = [(derived(0), VALUE)];
            let mut steps = vec![pq_transaction(&[], &to_wallet)];
            for _ in 0..3 {
                let funding = steps[steps.len() - 1].0;
                steps.push(pq_transaction(&[(funding, 0)], &to_wallet));
            }
            let (txids, block): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
            mine(&net, block).await;

            client.sync_and_await().await.unwrap();
            let summaries = client.transaction_summaries(false).await.unwrap();
            assert_eq!(summaries.txids(), txids);
        }

        #[tokio::test]
        async fn view_wallet_finds_a_payment_below_its_tip_after_the_import() {
            let net = net_at_activation().await;
            let mut seed_client = seed_client(&net).await;
            let mut client = view_client(&net, &seed_client).await;
            let (paid, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(5);

            client.sync_and_await().await.unwrap();
            assert_eq!(client.pq_balance(ACCOUNT).await.unwrap(), None);
            assert!(matches!(
                client.pq_receive_address(ACCOUNT).await,
                Err(PqKeyError::NoReceivers)
            ));

            seed_client.sync_and_await().await.unwrap();
            let receiver_list = seed_client.export_pq_receivers(ACCOUNT).await.unwrap();
            client
                .import_pq_receivers(ACCOUNT, &receiver_list)
                .await
                .unwrap();
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION + 5)));
            assert_eq!(
                kind_and_value(&client, paid).await,
                (TransactionKind::Received, VALUE)
            );
        }

        fn encoded(receiver: PqReceiver) -> String {
            let chain_type = crate::config::ChainType::Regtest(NU8_NETWORK);
            receiver.address().encode(&chain_type)
        }

        async fn wallet_balance(client: &LightClient, id: WalletId) -> (u64, Option<u32>) {
            let balance = client
                .pq_balance(id.first_account())
                .await
                .unwrap()
                .unwrap();
            let scanned_height = balance.scanned_height.map(u32::from);
            (balance.unspent.into_u64(), scanned_height)
        }

        /// An unrelated address has its own balance. Its import scans only its own blocks again.
        #[tokio::test]
        async fn imported_address_shares_the_wallet_of_other_keys() {
            let net = net_at_activation().await;
            let mut seed = seed_client(&net).await;
            let mut view = view_client(&net, &seed).await;
            let (paid, payment) =
                pq_transaction(&[], &[(derived(0), VALUE), (other_receiver(), 5)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(3);
            let tip = net.chain_height().await;

            for client in [&mut seed, &mut view] {
                client.sync_and_await().await.unwrap();
                let blocks = client.db().read().await.sync_state().scan_ranges().to_vec();
                let own_balance = client.pq_balance(ACCOUNT).await.unwrap();
                let wallet_id = client
                    .import_pq_address(&encoded(other_receiver()), ACTIVATION.into())
                    .await
                    .unwrap();
                assert_eq!(wallet_balance(client, wallet_id).await, (0, None));
                assert_eq!(client.pq_balance(ACCOUNT).await.unwrap(), own_balance);

                client.sync_and_await().await.unwrap();
                assert_eq!(wallet_balance(client, wallet_id).await, (5, Some(tip)));
                assert_eq!(client.pq_balance(ACCOUNT).await.unwrap(), own_balance);
                let wallet = client.db().read().await;
                assert_eq!(wallet.sync_state().scan_ranges(), blocks);
                assert!(wallet.wallet_transactions().contains_key(&paid));
                let address_id = WalletUnifiedAddressId::PqTransparent(PqKeyId {
                    account_id: wallet_id.first_account(),
                    key_index: 0,
                });
                assert!(wallet.unified_addresses().contains_key(&address_id));
            }

            // the spend of a coin of each wallet in one transaction
            let (_, spend) = pq_transaction(&[(paid, 0), (paid, 1)], &[(derived(1), 9)]);
            mine(&net, vec![spend]).await;
            seed.sync_and_await().await.unwrap();
            let imported = WalletId::FIRST.next().unwrap();
            assert_eq!(balance(&seed).await, (0, Some(tip + 1)));
            assert_eq!(wallet_balance(&seed, imported).await, (0, Some(tip + 1)));
        }

        /// The transactions below the birthday of the other keys are also in the wallet.
        #[tokio::test]
        async fn imported_address_can_be_older_than_the_wallet() {
            let net = net_at_activation().await;
            let (paid, payment) = pq_transaction(&[], &[(other_receiver(), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(200);
            let tip = net.chain_height().await;
            let mut client = create(
                &net,
                WalletConfig::MnemonicPhrase {
                    mnemonic_phrase: crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED.into(),
                    no_of_accounts: NonZeroU32::MIN,
                    birthday: Birthday::Height(tip - 20),
                    wallet_settings: default_test_wallet_settings(),
                },
            )
            .await;
            let address = encoded(other_receiver());
            let older = client.import_pq_address(&address, ACTIVATION.into()).await;
            let older = older.unwrap();
            for _ in 0..2 {
                client.sync_and_await().await.unwrap();
                assert_eq!(wallet_balance(&client, older).await, (VALUE, Some(tip)));
                assert_eq!(
                    kind_and_value(&client, paid).await,
                    (TransactionKind::Received, VALUE)
                );
            }
            client.rescan_and_await().await.unwrap();
            assert_eq!(wallet_balance(&client, older).await, (VALUE, Some(tip)));
        }

        /// The payments to an imported address come only from post-quantum transparent block data. A source
        /// without it stops the sync. The other wallets sync when the wallet is paused.
        #[tokio::test]
        async fn imported_address_fails_without_pq_data() {
            use crate::lightclient::error::LightClientError;
            use pepper_sync::error::{SyncError, SyncNeed};

            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            let imported = imported.unwrap();
            let (_, payment) = pq_transaction(&[], &[(other_receiver(), VALUE)]);
            mine(&net, vec![payment]).await;
            for support in [PqSupport::Refused, PqSupport::Ignored] {
                net.chain.write().await.pq_support = support;
                let failed = client.sync_and_await().await;
                assert!(
                    matches!(
                        failed,
                        Err(LightClientError::SyncError(SyncError::WalletNeeds {
                            wallet_id,
                            need: SyncNeed::PqBlocks,
                        })) if wallet_id == imported
                    ),
                    "{support:?} {failed:?}"
                );
            }

            client.wallet_mut(imported).set_paused(true).await.unwrap();
            client.sync_and_await().await.unwrap();
            net.chain.write().await.pq_support = PqSupport::Served;
            client.wallet_mut(imported).set_paused(false).await.unwrap();
            client.sync_and_await().await.unwrap();
            let found = wallet_balance(&client, imported).await;
            assert_eq!(found, (VALUE, Some(ACTIVATION)));
        }

        /// A wallet without keys watches more than one address, of both transparent kinds.
        #[tokio::test]
        async fn address_wallet_watches_more_pq_addresses() {
            use crate::lightclient::error::WalletChangeError;
            use crate::wallet::{LightWallet, error::WalletImportError};

            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let third = PqReceiver {
                parameters: ParameterSet::Bonsai,
                commitment: [8; 32],
            };
            let (_, payment) = pq_transaction(&[], &[(other_receiver(), VALUE), (third, 7)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(3);
            let tip = net.chain_height().await;
            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            let imported = imported.unwrap();
            client.sync_and_await().await.unwrap();
            assert_eq!(wallet_balance(&client, imported).await, (VALUE, Some(tip)));

            let refused = |watched| match watched {
                Err(WalletChangeError::LightWallet(e)) => e,
                watched => panic!("the address is not refused: {watched:?}"),
            };
            let first = client.wallet_mut(WalletId::FIRST);
            let with_keys = refused(first.watch_pq_address(&encoded(third)).await);
            assert!(matches!(with_keys, WalletImportError::HasKeys));
            let again = client.wallet_mut(imported).watch_pq_address(&address);
            assert!(matches!(
                refused(again.await),
                WalletImportError::AlreadyInWallet(id) if id == imported.first_account()
            ));
            let own = encoded(derived(0));
            let own = client.wallet_mut(imported).watch_pq_address(&own);
            assert!(matches!(
                refused(own.await),
                WalletImportError::AlreadyInWallet(id) if id == ACCOUNT.into()
            ));

            let third_address = encoded(third);
            let watched = client.wallet_mut(imported);
            watched.watch_pq_address(&third_address).await.unwrap();
            assert_eq!(wallet_balance(&client, imported).await, (0, None));
            let other_seed = crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED;
            let other = LightWallet::from_mnemonic(
                net.chain_type(),
                other_seed,
                NonZeroU32::MIN,
                ACTIVATION.into(),
            );
            let other = other.unwrap();
            let transparent = other.transparent_addresses().next().unwrap();
            let watched = client.wallet_mut(imported);
            watched
                .watch_transparent_address(transparent)
                .await
                .unwrap();

            for _ in 0..2 {
                client.sync_and_await().await.unwrap();
                let found = wallet_balance(&client, imported).await;
                assert_eq!(found, (VALUE + 7, Some(tip)));
                let summary = client.wallet(imported).summary().await.unwrap();
                assert_eq!(summary.scanned_height, Some(tip.into()));
                let exported = client.wallet(imported).export().await.unwrap();
                assert_eq!(exported.pq_addresses().count(), 2);
                let addresses: Vec<_> = exported.transparent_addresses().collect();
                assert_eq!(addresses, [transparent]);

                let bytes = client.serialized_wallets().await.unwrap();
                let reloaded = crate::wallet::WalletDb::read(&bytes[..], net.chain_type());
                *client.db().write().await = reloaded.unwrap();
            }
        }

        /// A client whose only wallet watches a post-quantum transparent address, from its first sync.
        #[tokio::test]
        async fn client_can_have_only_a_pq_address() {
            use crate::lightclient::{Unlock, store::WalletStore as _};
            use crate::wallet::{LightWallet, light_wallet::serialize_wallets};

            let net = net_at_activation().await;
            let (paid, payment) = pq_transaction(&[], &[(other_receiver(), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(4);
            let tip = net.chain_height().await;

            let address = encoded(other_receiver());
            let wallet = LightWallet::from_pq_address(net.chain_type(), &address, 1.into());
            let bytes = serialize_wallets(&[wallet.unwrap()], None).unwrap();
            let store = MemoryStore::default();
            store.write(&bytes).unwrap();
            let uri = net.indexer_uri();
            let watcher = LightClient::open(store, net.chain_type(), uri, Unlock::Plaintext);
            let mut watcher = watcher.await.unwrap();
            for _ in 0..2 {
                watcher.sync_and_await().await.unwrap();
                assert_eq!(balance(&watcher).await, (VALUE, Some(tip)));
                let summary = watcher.wallet(WalletId::FIRST).summary().await.unwrap();
                assert_eq!(summary.scanned_height, Some(tip.into()));
                assert_eq!(
                    kind_and_value(&watcher, paid).await,
                    (TransactionKind::Received, VALUE)
                );
            }
            watcher.rescan_and_await().await.unwrap();
            assert_eq!(balance(&watcher).await, (VALUE, Some(tip)));
        }

        /// A source that has no post-quantum transparent data, as its description says.
        struct WithoutPqData(chain_router::SourceInfo);

        impl chain_router::ChainSource for WithoutPqData {
            fn info(&self) -> &chain_router::SourceInfo {
                &self.0
            }

            fn execute(
                &self,
                _request: chain_router::Request,
            ) -> chain_router::BoxFuture<
                '_,
                Result<chain_router::Response, chain_router::SourceError>,
            > {
                Box::pin(async { Err(chain_router::SourceError::NoSource) })
            }
        }

        /// The import of a post-quantum transparent address or viewing key fails if no source has the data.
        #[tokio::test]
        async fn pq_import_fails_without_a_source_of_pq_data() {
            use crate::lightclient::error::WalletChangeError;
            use crate::wallet::error::WalletImportError;
            use pepper_sync::error::SyncNeed;

            let net = net_at_activation().await;
            let mut seed = seed_client(&net).await;
            seed.sync_and_await().await.unwrap();
            let receiver_list = seed.export_pq_receivers(ACCOUNT).await.unwrap();
            let ufvk = seed.wallet(WalletId::FIRST).viewing_key(ACCOUNT).await;

            let transport = chain_router::TransportInfo::direct();
            let mut info =
                chain_router::SourceInfo::new("old", chain_router::Integrity::Assumed, transport);
            info.allowed_identifiers = chain_router::AllowedIdentifiers::all();
            info.capabilities.pq_blocks = false;
            let config = WalletConfig::Ufvk {
                ufvk: ufvk.unwrap(),
                birthday: Birthday::Height(ACTIVATION + 1),
                wallet_settings: default_test_wallet_settings(),
            };
            let builder = LightClient::builder(net.chain_type()).source(WithoutPqData(info));
            let client = builder.create(MemoryStore::default(), config, Encryption::None);
            let mut client = client.await.unwrap();

            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            assert!(matches!(
                imported,
                Err(WalletImportError::Needs(SyncNeed::PqBlocks))
            ));
            // a wallet with a viewing key has other data, so it has no such need
            let imported = client.import_pq_receivers(ACCOUNT, &receiver_list).await;
            assert!(imported.is_ok());
            // a wallet that is in the store has the same rule
            let wallet = crate::wallet::LightWallet::from_pq_address(
                net.chain_type(),
                &address,
                ACTIVATION.into(),
            );
            let stored = client.db().write().await.import_wallet(wallet.unwrap());
            let watched = client.wallet_mut(stored.unwrap());
            let watched = watched.watch_pq_address(&encoded(derived(4))).await;
            assert!(matches!(
                watched,
                Err(WalletChangeError::LightWallet(WalletImportError::Needs(
                    SyncNeed::PqBlocks
                )))
            ));
        }

        /// A copy without the seed has the receivers that the seed derived. It has viewing keys,
        /// so a source without post-quantum transparent data does not stop its sync.
        #[tokio::test]
        async fn view_only_copy_syncs_without_pq_data() {
            use crate::lightclient::{Unlock, store::WalletStore as _};

            let net = net_at_activation().await;
            let mut seed = seed_client(&net).await;
            mine(&net, vec![]).await;
            seed.sync_and_await().await.unwrap();
            let view_only = seed.export_view_only(Encryption::None).await.unwrap();
            let store = MemoryStore::default();
            store.write(&view_only).unwrap();
            let uri = net.indexer_uri();
            let viewer = LightClient::open(store, net.chain_type(), uri, Unlock::Plaintext);
            let mut viewer = viewer.await.unwrap();

            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.pq_support = PqSupport::Refused;
            viewer.sync_and_await().await.unwrap();
            assert_eq!(balance(&viewer).await, (0, Some(ACTIVATION)));
            net.chain.write().await.pq_support = PqSupport::Served;
            viewer.sync_and_await().await.unwrap();
            assert_eq!(balance(&viewer).await, (VALUE, Some(ACTIVATION + 1)));
        }

        #[tokio::test]
        async fn paused_address_finds_its_payments_after_a_resume() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            let imported = imported.unwrap();
            mine(&net, vec![]).await;
            client.sync_and_await().await.unwrap();

            client.wallet_mut(imported).set_paused(true).await.unwrap();
            let (_, payment) =
                pq_transaction(&[], &[(other_receiver(), VALUE), (derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();
            let tip = net.chain_height().await;
            assert_eq!(balance(&client).await, (VALUE, Some(tip)));
            let paused = wallet_balance(&client, imported).await;
            assert_eq!(paused, (0, Some(tip - 1)));

            client.wallet_mut(imported).set_paused(false).await.unwrap();
            client.sync_and_await().await.unwrap();
            let resumed = wallet_balance(&client, imported).await;
            assert_eq!(resumed, (VALUE, Some(tip)));
        }

        #[tokio::test]
        async fn removed_address_leaves_only_the_payments_of_others() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            let imported = imported.unwrap();
            let (shared, payment) =
                pq_transaction(&[], &[(other_receiver(), VALUE), (derived(0), VALUE)]);
            let (alone, other_payment) = pq_transaction(&[], &[(other_receiver(), 3)]);
            mine(&net, vec![payment, other_payment]).await;
            client.sync_and_await().await.unwrap();
            assert_eq!(wallet_balance(&client, imported).await.0, VALUE + 3);

            let list = client.wallet(imported).transactions(false).await;
            let values: Vec<_> = list.unwrap().iter().map(|summary| summary.value).collect();
            assert_eq!(values.len(), 2);
            assert!(values.contains(&VALUE) && values.contains(&3));

            client.wallet_mut(imported).remove().await.unwrap();
            for _ in 0..2 {
                let wallet = client.db().read().await;
                let txids: Vec<_> = wallet.wallet_transactions().keys().copied().collect();
                assert_eq!(txids, [shared], "{alone} has no other payment");
                assert_eq!(wallet.pq_balance(imported.first_account()), Ok(None));
                assert_eq!(wallet.pq_coin_summaries(true).len(), 1);
                drop(wallet);
                assert_eq!(balance(&client).await.0, VALUE);
                client.sync_and_await().await.unwrap();
            }
        }

        /// The receivers of a seed are derived for each wallet that has one, not only for the first.
        #[tokio::test]
        async fn imported_seed_wallet_finds_its_post_quantum_payments() {
            let net = net_at_activation().await;
            let config = WalletConfig::MnemonicPhrase {
                mnemonic_phrase: crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            };
            let mut client = create(&net, config).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();

            let phrase = crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
            let wallet = crate::wallet::LightWallet::from_mnemonic(
                net.chain_type(),
                phrase,
                NonZeroU32::MIN,
                1.into(),
            );
            let imported = client.import_wallet(wallet.unwrap()).await.unwrap();
            client.sync_and_await().await.unwrap();
            let tip = net.chain_height().await;
            assert_eq!(wallet_balance(&client, imported).await, (VALUE, Some(tip)));
            let address = client.pq_receive_address(imported.first_account()).await;
            assert_eq!(address.unwrap().address, derived(0).address());
        }

        #[tokio::test]
        async fn imported_address_is_stored() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(other_receiver(), VALUE)]);
            mine(&net, vec![payment]).await;
            let address = encoded(other_receiver());
            let imported = client.import_pq_address(&address, ACTIVATION.into()).await;
            let account_id = imported.unwrap().first_account();
            client.sync_and_await().await.unwrap();

            let wallet = client.db().read().await;
            let mut bytes = vec![];
            wallet.write(&mut bytes, &net.chain_type()).unwrap();
            let reloaded =
                crate::wallet::WalletDb::read(bytes.as_slice(), net.chain_type()).unwrap();
            assert_eq!(
                reloaded.pq_balance(account_id),
                wallet.pq_balance(account_id)
            );
            assert_eq!(reloaded.unified_addresses(), wallet.unified_addresses());
            assert_eq!(
                reloaded.wallets().collect::<Vec<_>>(),
                wallet.wallets().collect::<Vec<_>>()
            );
        }

        #[tokio::test]
        async fn address_is_refused_where_it_has_no_use() {
            use crate::wallet::error::WalletImportError;

            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let birthday = BlockHeight::from_u32(ACTIVATION);
            let own = encoded(derived(0));
            let refused = client.import_pq_address(&own, birthday).await;
            assert!(matches!(
                refused,
                Err(WalletImportError::AlreadyInWallet(account_id)) if account_id == ACCOUNT.into()
            ));
            let other = encoded(other_receiver());
            let refused = client.import_pq_address(&other, 0.into()).await;
            assert!(matches!(
                refused,
                Err(WalletImportError::BirthdayBelowSapling(..))
            ));
            let imported = client.import_pq_address(&other, birthday).await.unwrap();
            let refused = client.import_pq_address(&other, birthday).await;
            assert!(matches!(
                refused,
                Err(WalletImportError::AlreadyInWallet(id)) if id == imported.first_account()
            ));
            let shielded = get_base_address(&client, PoolType::ORCHARD).await;
            let refused = client.import_pq_address(&shielded, birthday).await;
            assert!(matches!(refused, Err(WalletImportError::NoPqReceiver)));
            let refused = client.import_pq_address("tu1", birthday).await;
            assert!(matches!(refused, Err(WalletImportError::Address(_))));
        }

        #[tokio::test]
        async fn restored_wallet_watches_key_index_0_only() {
            let net = net_at_activation().await;
            for (key_index, value) in [(0, VALUE), (0, VALUE + 1), (1, VALUE)] {
                let (_, payment) = pq_transaction(&[], &[(derived(key_index), value)]);
                mine(&net, vec![payment]).await;
                net.chain.write().await.mine_empty_blocks(100);
            }

            let mut client = seed_client(&net).await;
            client.sync_and_await().await.unwrap();
            let tip = net.chain_height().await;
            assert_eq!(balance(&client).await, (2 * VALUE + 1, Some(tip)));
        }

        #[tokio::test]
        async fn payments_in_different_block_requests_are_found() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            for _ in 0..2 {
                let height = net.chain_height().await;
                let value = VALUE + u64::from(height);
                let (_, payment) = pq_transaction(&[], &[(derived(0), value)]);
                mine(&net, vec![payment]).await;
                net.chain.write().await.mine_empty_blocks(1_100);
            }

            client.sync_and_await().await.unwrap();
            let first = u64::from(ACTIVATION) - 1;
            let expected = 2 * VALUE + first + (first + 1_101);
            let tip = net.chain_height().await;
            assert_eq!(balance(&client).await, (expected, Some(tip)));
        }

        #[tokio::test]
        async fn reorg_replaces_the_payment() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(2);
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION + 2)));

            net.chain.write().await.reorg_to(ACTIVATION - 1);
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE + 1)]);
            net.chain.write().await.mine_empty_blocks(1);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(2);
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE + 1, Some(ACTIVATION + 3)));
        }

        #[tokio::test]
        async fn server_without_pq_data_leaves_the_scanned_height() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            mine(&net, vec![]).await;
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (0, Some(ACTIVATION)));

            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            for support in [PqSupport::Refused, PqSupport::Ignored] {
                net.chain.write().await.pq_support = support;
                client.sync_and_await().await.unwrap();
                assert_eq!(balance(&client).await, (0, Some(ACTIVATION)), "{support:?}");
            }

            net.chain.write().await.pq_support = PqSupport::Served;
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION + 1)));
        }

        #[tokio::test]
        async fn rescan_finds_the_payment_again() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();

            client.db().write().await.clear_all();
            assert_eq!(balance(&client).await, (0, None));
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION)));
        }

        #[tokio::test]
        async fn wallet_file_keeps_the_coins() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();

            let wallet = client.db().read().await;
            let chain_type = net.chain_type();
            let mut bytes = vec![];
            wallet.write(&mut bytes, &chain_type).unwrap();
            let restored = crate::wallet::WalletDb::read(&bytes[..], chain_type).unwrap();
            assert_eq!(restored.pq_ledger(), wallet.pq_ledger());
            assert_eq!(restored.pq_ledger().coins().len(), 1);
        }

        #[tokio::test]
        async fn coins_of_two_accounts_have_their_own_balances() {
            let net = net_at_activation().await;
            let config = WalletConfig::MnemonicPhrase {
                mnemonic_phrase: crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED.into(),
                no_of_accounts: NonZeroU32::new(2).unwrap(),
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            };
            let mut client = create(&net, config).await;
            client.sync_and_await().await.unwrap();
            let second = zip32::AccountId::try_from(1).unwrap();
            let receiver = client.db().read().await.pq_receivers(second)[0];
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE), (receiver, 7)]);
            mine(&net, vec![payment]).await;

            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION)));
            let balance = client.pq_balance(second).await.unwrap().unwrap();
            assert_eq!(balance.unspent, Zatoshis::const_from_u64(7));
        }

        #[tokio::test]
        async fn payment_is_found_after_an_interrupted_block_stream() {
            use crate::testutils::mock_indexer::{Fault, Rpc};

            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            let interrupted = Fault::TruncateStream { after: 0 };
            net.chain
                .write()
                .await
                .faults
                .inject(Rpc::BlockRange, interrupted);

            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION)));
        }

        #[tokio::test]
        async fn move_to_ironwood_is_a_shield_and_a_move_in_the_pool_is_a_send_to_self() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let ironwood = get_base_address(&client, PoolType::ORCHARD).await;
            let (paid, payment) =
                pq_transaction(&[], &[(derived(0), VALUE), (derived(0), VALUE + 1)]);
            mine(&net, vec![payment]).await;
            client.sync_and_await().await.unwrap();

            let (moved, own_payment) = pq_transaction(&[(paid, 0)], &[(derived(0), VALUE)]);
            let (header, deltas, mut effects, mut auths) =
                Envelope::read(&v7_payment(&ironwood, VALUE).await[..])
                    .unwrap()
                    .into_parts();
            // the payment in Ironwood, with the transparent bundle of a spend of the second coin
            let (_, spend) = pq_transaction(&[(paid, 1)], &[]);
            let (_, _, spend_effects, spend_auths) =
                Envelope::read(&spend[..]).unwrap().into_parts();
            effects.retain(|effect| effect.bundle != BundleId::TRANSPARENT);
            effects.splice(0..0, spend_effects);
            auths.splice(0..0, spend_auths);
            let mut shield = vec![];
            Envelope::new(header, deltas, effects, auths)
                .unwrap()
                .write(&mut shield)
                .unwrap();
            let shielded = Transaction::read(&shield[..], BranchId::Nu8)
                .unwrap()
                .txid();
            mine(&net, vec![own_payment, shield]).await;

            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await.0, VALUE);
            assert_eq!(
                kind_and_value(&client, moved).await,
                (TransactionKind::Sent(SendType::SendToSelf), VALUE)
            );
            assert_eq!(
                kind_and_value(&client, shielded).await,
                (TransactionKind::Sent(SendType::Shield), VALUE)
            );
        }

        #[tokio::test]
        async fn shorter_chain_replaces_the_payment() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(5);
            client.sync_and_await().await.unwrap();

            net.chain.write().await.reorg_to(ACTIVATION - 1);
            let (_, payment) = pq_transaction(&[], &[(derived(0), VALUE + 1)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(4);
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE + 1, Some(ACTIVATION + 4)));
        }

        /// A wallet that an earlier release synced past a payment has no ledger.
        #[tokio::test]
        async fn wallet_file_of_layout_41_finds_an_old_payment() {
            let net = net_at_activation().await;
            let mut client = seed_client(&net).await;
            let (paid, payment) = pq_transaction(&[], &[(derived(0), VALUE)]);
            mine(&net, vec![payment]).await;
            net.chain.write().await.mine_empty_blocks(3);
            net.chain.write().await.pq_support = PqSupport::Refused;
            client.sync_and_await().await.unwrap();

            let chain_type = net.chain_type();
            let file = {
                let wallet = client.db().read().await;
                let mut current = vec![];
                wallet.write(&mut current, &chain_type).unwrap();
                let current =
                    ekdromos_persistence::WalletFile::read(&current[..], chain_type).unwrap();
                ekdromos_persistence::write_flat(&current, 41)
            };
            let restored = crate::wallet::WalletDb::read(&file[..], chain_type).unwrap();
            assert!(restored.pq_receivers(ACCOUNT).is_empty());
            *client.db().write().await = restored;

            net.chain.write().await.pq_support = PqSupport::Served;
            client.sync_and_await().await.unwrap();
            assert_eq!(balance(&client).await, (VALUE, Some(ACTIVATION + 3)));
            assert_eq!(
                kind_and_value(&client, paid).await,
                (TransactionKind::Received, VALUE)
            );
        }

        #[tokio::test]
        async fn viewing_key_is_refused_where_it_has_no_use() {
            use crate::wallet::pq::PqKeyError;

            let net = net_at_activation().await;
            let mut seed_client = seed_client(&net).await;
            let mut client = view_client(&net, &seed_client).await;
            let exported = seed_client.export_pq_receivers(ACCOUNT).await;
            assert!(matches!(exported, Err(PqKeyError::NoReceivers)));

            seed_client.sync_and_await().await.unwrap();
            let receiver_list = seed_client.export_pq_receivers(ACCOUNT).await.unwrap();
            let refused = seed_client
                .import_pq_receivers(ACCOUNT, &receiver_list)
                .await;
            assert!(matches!(refused, Err(PqKeyError::DerivedFromSeed)));
            let other = zip32::AccountId::try_from(1).unwrap();
            let refused = client.import_pq_receivers(other, &receiver_list).await;
            assert!(matches!(refused, Err(PqKeyError::NoAccountKeys)));
            let refused = client.import_pq_receivers(ACCOUNT, "uivk").await;
            assert!(matches!(refused, Err(PqKeyError::ReceiverList(_))));
        }
    }

    mod unrecognized_bundles {
        use std::num::{NonZeroI64, NonZeroU32};

        use pepper_sync::{error::SyncError, keys::decode_address};
        use zcash_client_backend::address::Address;
        use zcash_primitives::transaction::v7::{
            BundleData, BundleId, BundleType, BundleVariant, Envelope, Header, ValuePoolDelta,
        };
        use zcash_transparent::bundle::{Authorized, Bundle, TxOut};

        use super::*;

        use crate::config::{Birthday, WalletConfig};
        use crate::lightclient::{Encryption, error::LightClientError};
        use crate::wallet::UnrecognizedBundlePolicy;
        use crate::wallet::summary::data::WalletPool;

        const NEW_TYPE: BundleId = BundleId::new(BundleType::new(9), BundleVariant::V0);
        const NEW_VARIANT: BundleId = BundleId::new(BundleType::SAPLING, BundleVariant::new(1));
        const LATER_BRANCH: u32 = 0x1234_5678;

        /// Adds `bundle` to a v7 transaction and puts it in a branch after NU8.
        fn add_bundle(bytes: &[u8], bundle: BundleId) -> Vec<u8> {
            let (header, mut deltas, mut effects, mut auths) =
                Envelope::read(bytes).unwrap().into_parts();
            let value = NonZeroI64::new(-5).unwrap();
            deltas.push(ValuePoolDelta { bundle, value });
            deltas.sort_by_key(|delta| delta.bundle);
            for (map, data) in [(&mut effects, vec![1, 2, 3]), (&mut auths, vec![4])] {
                map.push(BundleData { bundle, data });
                map.sort_by_key(|entry| entry.bundle);
            }
            let header = Header {
                consensus_branch_id: LATER_BRANCH,
                ..header
            };
            let mut bytes = vec![];
            Envelope::new(header, deltas, effects, auths)
                .unwrap()
                .write(&mut bytes)
                .unwrap();
            bytes
        }

        /// The Ironwood bundle of a v6 transaction in a v7 transaction.
        fn as_v7(v6: &[u8]) -> Vec<u8> {
            let v6 = Transaction::read(v6, BranchId::Nu8).unwrap();
            let mut bytes = vec![];
            TransactionData::from_parts_v7(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(0),
                None,
                None,
                None,
                v6.ironwood_bundle().cloned(),
                V7Fields::default(),
            )
            .unwrap()
            .freeze()
            .unwrap()
            .write(&mut bytes)
            .unwrap();
            bytes
        }

        /// The only transaction of the wallet.
        async fn stored(client: &LightClient) -> (TxId, Vec<u8>, Vec<BundleId>) {
            let wallet = client.db().read().await;
            let [transaction] = wallet
                .chain
                .wallet_transactions
                .values()
                .collect::<Vec<_>>()[..]
            else {
                panic!("the wallet has one transaction");
            };
            let parts = transaction.unrecognized().unwrap();
            let mut original = vec![];
            transaction.write_original(&mut original).unwrap();
            assert_eq!(original, parts.bytes());
            (transaction.txid(), original, parts.bundles().to_vec())
        }

        #[tokio::test]
        async fn note_is_found_and_the_original_bytes_are_stored() {
            for bundle in [NEW_TYPE, NEW_VARIANT] {
                let (net, mut client, address) = launch().await;
                mine_until_next_is(&net, ACTIVATION).await;
                let payment = add_bundle(&v7_payment(&address, FUNDING).await, bundle);
                net.chain.write().await.mine_block(vec![payment.clone()]);

                client.sync_and_await().await.unwrap();
                check_client_balances!(client, i: FUNDING o: 0 s: 0 t: 0);
                let (txid, original, bundles) = stored(&client).await;
                assert_eq!(original, payment);
                assert_eq!(bundles, [bundle]);
                let summary = client.transaction_summary(txid).await.unwrap().unwrap();
                // The payment has an Ironwood bundle and one post-quantum transparent output.
                let pools = summary.pool_sizes.iter().map(|size| size.pool);
                assert_eq!(
                    pools.collect::<Vec<_>>(),
                    [WalletPool::PqTransparent, WalletPool::Ironwood]
                );
                assert_eq!(summary.unrecognized.unwrap().bundles(), [bundle]);

                let chain_type = net.chain_type();
                let mut file = vec![];
                let wallet = client.db().read().await;
                wallet.write(&mut file, &chain_type).unwrap();
                let restored = crate::wallet::WalletDb::read(&file[..], chain_type).unwrap();
                assert_eq!(
                    restored.chain.wallet_transactions[&txid].unrecognized(),
                    wallet.chain.wallet_transactions[&txid].unrecognized()
                );
            }
        }

        #[tokio::test]
        async fn note_is_spent_and_a_reorg_removes_it() {
            let (net, mut client, address) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = add_bundle(&v7_payment(&address, FUNDING).await, NEW_TYPE);
            net.chain.write().await.mine_block(vec![payment]);
            client.sync_and_await().await.unwrap();
            assert_eq!(send_and_mine(&net, &mut client).await, BranchId::Nu8);
            let remaining = FUNDING - PAYMENT - FEE;
            check_client_balances!(client, i: remaining o: 0 s: 0 t: 0);

            net.chain.write().await.reorg_to(ACTIVATION - 1);
            net.chain.write().await.mine_empty_blocks(4);
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: 0 o: 0 s: 0 t: 0);
        }

        /// A v7 transaction with one output to the transparent address of `client`.
        async fn transparent_payment(net: &MockNet, client: &LightClient) -> Vec<u8> {
            let address = get_base_address(client, PoolType::Transparent).await;
            let Ok(Address::Transparent(address)) = decode_address(&net.chain_type(), &address)
            else {
                panic!("the wallet has a transparent address");
            };
            let bundle = Bundle {
                vin: vec![],
                vout: vec![TxOut::new(
                    Zatoshis::const_from_u64(FUNDING),
                    address.script().into(),
                )],
                authorization: Authorized,
            };
            let mut payment = vec![];
            TransactionData::from_parts_v7(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(0),
                Some(bundle),
                None,
                None,
                None,
                V7Fields::default(),
            )
            .unwrap()
            .freeze()
            .unwrap()
            .write(&mut payment)
            .unwrap();
            payment
        }

        #[tokio::test]
        async fn coin_of_a_transparent_address_is_found() {
            let (net, mut client, _) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = transparent_payment(&net, &client).await;
            let payment = add_bundle(&payment, NEW_TYPE);
            net.chain.write().await.mine_block(vec![payment.clone()]);
            net.chain.write().await.mine_empty_blocks(2);

            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: 0 o: 0 s: 0 t: FUNDING);
            assert_eq!(stored(&client).await.1, payment);
        }

        async fn configure(client: &LightClient, policy: UnrecognizedBundlePolicy) {
            let mut wallet = client.db().write().await;
            wallet.wallet_settings.sync_config.unrecognized_bundles = policy;
        }

        /// Syncs and returns the bundles and the height of the failure.
        async fn failure(client: &mut LightClient) -> (Vec<BundleId>, u32) {
            let error = client.sync_and_await().await.unwrap_err();
            let LightClientError::SyncError(SyncError::UnrecognizedBundles {
                bundles,
                block_height,
                ..
            }) = error
            else {
                panic!("{error}");
            };
            (bundles, block_height.into())
        }

        #[tokio::test]
        async fn sync_fails_before_it_stores_the_transaction_if_configured() {
            let (net, mut client, address) = launch().await;
            configure(&client, UnrecognizedBundlePolicy::Fail).await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = add_bundle(&v7_payment(&address, FUNDING).await, NEW_VARIANT);
            net.chain.write().await.enter_mempool(payment);
            client.sync_and_await().await.unwrap();

            net.chain.write().await.mine_mempool();
            for _ in 0..2 {
                assert_eq!(failure(&mut client).await, (vec![NEW_VARIANT], ACTIVATION));
                assert!(
                    client
                        .db()
                        .read()
                        .await
                        .chain
                        .wallet_transactions
                        .is_empty()
                );
            }

            configure(&client, UnrecognizedBundlePolicy::Store).await;
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: FUNDING o: 0 s: 0 t: 0);
            configure(&client, UnrecognizedBundlePolicy::Fail).await;
            assert_eq!(failure(&mut client).await, (vec![NEW_VARIANT], ACTIVATION));
        }

        #[tokio::test]
        async fn spend_without_change_is_recorded_before_the_failure() {
            let (mut net, mut client, address) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = v7_payment(&address, FUNDING).await;
            net.chain.write().await.mine_block(vec![payment]);
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: FUNDING o: 0 s: 0 t: 0);

            let seed = crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
            let config = WalletConfig::MnemonicPhrase {
                mnemonic_phrase: seed.into(),
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(1),
                wallet_settings: crate::testutils::default_test_wallet_settings(),
            };
            let (store, chain_type, uri) = net.client_target();
            let mut other = LightClient::create(store, chain_type, uri, config, Encryption::None)
                .await
                .unwrap();
            other.sync_and_await().await.unwrap();
            let recipient = external_address(PoolType::ORCHARD);
            from_inputs::quick_send(&mut other, vec![(&recipient, FUNDING - FEE, None)])
                .await
                .unwrap();
            let v6 = net.chain.write().await.take_mempool().remove(0);
            let spend = add_bundle(&as_v7(&v6), NEW_TYPE);
            net.chain.write().await.mine_block(vec![spend]);

            configure(&client, UnrecognizedBundlePolicy::Fail).await;
            let expected = (vec![NEW_TYPE], ACTIVATION + 1);
            assert_eq!(failure(&mut client).await, expected);
            configure(&client, UnrecognizedBundlePolicy::Store).await;
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: 0 o: 0 s: 0 t: 0);
        }

        /// Changes the variant of the bundle of `bundle_type` to an unknown one.
        fn change_variant(bytes: &[u8], bundle_type: BundleType) -> Vec<u8> {
            let (header, mut deltas, mut effects, mut auths) =
                Envelope::read(bytes).unwrap().into_parts();
            deltas
                .iter_mut()
                .map(|delta| &mut delta.bundle)
                .chain(effects.iter_mut().map(|effect| &mut effect.bundle))
                .chain(auths.iter_mut().map(|auth| &mut auth.bundle))
                .filter(|bundle| bundle.bundle_type == bundle_type)
                .for_each(|bundle| bundle.variant = BundleVariant::new(1));
            let mut bytes = vec![];
            Envelope::new(header, deltas, effects, auths)
                .unwrap()
                .write(&mut bytes)
                .unwrap();
            bytes
        }

        /// The address query finds the transaction, although the wallet cannot read its outputs.
        #[tokio::test]
        async fn unknown_transparent_variant_is_identified_and_stored() {
            let (net, mut client, _) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = transparent_payment(&net, &client).await;
            let payment = change_variant(&payment, BundleType::TRANSPARENT);
            let other = add_bundle(
                &v7_payment(&external_address(PoolType::ORCHARD), 5).await,
                NEW_TYPE,
            );
            {
                let mut chain = net.chain.write().await;
                chain.mine_block(vec![other, payment.clone()]);
                let address = get_base_address(&client, PoolType::Transparent).await;
                chain.reveal_transaction(&address, &payment);
            }

            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: 0 o: 0 s: 0 t: 0);
            let (_, original, bundles) = stored(&client).await;
            assert_eq!(original, payment);
            assert_eq!(bundles[0].bundle_type, BundleType::TRANSPARENT);
        }

        #[tokio::test]
        async fn fee_of_an_unknown_variant_is_not_shown_as_zero() {
            let (net, mut client, address) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = v7_payment(&address, FUNDING).await;
            let payment = change_variant(&payment, BundleType::FEE);
            net.chain.write().await.mine_block(vec![payment]);

            client.sync_and_await().await.unwrap();
            let (txid, ..) = stored(&client).await;
            let summary = client.transaction_summary(txid).await.unwrap().unwrap();
            assert_eq!((summary.value, summary.fee), (FUNDING, None));
            assert!(!summary.to_string().contains("unrecognized bundles: none"));
        }

        #[tokio::test]
        async fn policy_of_the_wallet_config_applies_from_the_first_sync() {
            let (mut net, _, address) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = add_bundle(&v7_payment(&address, FUNDING).await, NEW_TYPE);
            net.chain.write().await.mine_block(vec![payment]);

            for (policy, fails) in [
                (UnrecognizedBundlePolicy::default(), false),
                (UnrecognizedBundlePolicy::Fail, true),
            ] {
                let mut wallet_settings = crate::testutils::default_test_wallet_settings();
                wallet_settings.sync_config.unrecognized_bundles = policy;
                let config = WalletConfig::MnemonicPhrase {
                    mnemonic_phrase: crate::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED.into(),
                    no_of_accounts: NonZeroU32::MIN,
                    birthday: Birthday::Height(1),
                    wallet_settings,
                };
                let (store, chain_type, uri) = net.client_target();
                let mut client =
                    LightClient::create(store, chain_type, uri, config, Encryption::None)
                        .await
                        .unwrap();
                assert_eq!(client.sync_and_await().await.is_err(), fails, "{policy:?}");
            }
        }

        #[tokio::test]
        async fn mempool_transaction_is_stored_when_it_is_mined() {
            let (net, mut client, address) = launch().await;
            mine_until_next_is(&net, ACTIVATION).await;
            let payment = add_bundle(&v7_payment(&address, FUNDING).await, NEW_VARIANT);
            net.chain.write().await.enter_mempool(payment.clone());
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: 0 o: 0 s: 0 t: 0);

            net.chain.write().await.mine_mempool();
            client.sync_and_await().await.unwrap();
            check_client_balances!(client, i: FUNDING o: 0 s: 0 t: 0);
            assert_eq!(stored(&client).await.1, payment);
        }
    }
}
