use std::{num::NonZeroU32, time::Duration};

use ekdromos::config::{Birthday, ChainType, WalletConfig};
use ekdromos::data::PollReport;
use ekdromos::lightclient::DEFAULT_REQUEST_TIMEOUT;
use ekdromos::lightclient::{Encryption, store::FileStore};
use ekdromos::testutils::default_test_wallet_settings;
use ekdromos::testutils::lightclient::from_inputs::quick_send;
use ekdromos::testutils::scenarios::{self, increase_height_and_wait_for_client};
use ekdromos::testutils::tempfile::TempDir;
use ekdromos::testutils::vectors::seeds::HOSPITAL_MUSEUM_SEED;
use ekdromos::{
    config::{DEFAULT_INDEXER_URI, construct_lightwalletd_uri},
    get_base_address_macro,
    lightclient::LightClient,
};
use incrementalmerkletree::Position;
use lightwallet_grpc_client::lightwallet_protocol::GetSubtreeRootsArg;
use lightwallet_grpc_client::{GrpcIndexer, Indexer};
use pepper_sync::sync::ScanPriority;
use pepper_sync::wallet::{ShardTrees, traits::SyncShardTrees as _};
use shardtree::store::ShardStore;
use zcash_protocol::consensus::BlockHeight;

#[ignore = "dials the public mainnet indexer, not a local node: the mock chain is far too \
            short to complete a note commitment subtree, so it has no roots to compare"]
#[tokio::test]
async fn add_subtree_roots() {
    fn assert_subtree_roots_match_server(
        shard_trees: &mut ShardTrees,
        sapling_subtree_roots_server: Vec<Vec<u8>>,
        orchard_subtree_roots_server: Vec<Vec<u8>>,
    ) {
        let mut sapling_shard_addrs = shard_trees.sapling.store().get_shard_roots().unwrap();
        if sapling_shard_addrs.len() > sapling_subtree_roots_server.len() {
            sapling_shard_addrs.pop();
        }
        assert!(
            sapling_shard_addrs.len() == sapling_subtree_roots_server.len(),
            "no of sapling shard roots wallet: {}, no of sapling shard roots server: {}",
            sapling_shard_addrs.len(),
            sapling_subtree_roots_server.len()
        );
        let mut sapling_subtree_roots_wallet = Vec::new();
        for addr in sapling_shard_addrs {
            let root = shard_trees
                .sapling
                .root(addr, Position::from(u64::MAX))
                .unwrap();
            sapling_subtree_roots_wallet.push(root.to_bytes().to_vec());
        }

        assert!(!sapling_subtree_roots_server.is_empty());
        assert!(
            sapling_subtree_roots_wallet.len() == sapling_subtree_roots_server.len(),
            "no of sapling shard roots wallet: {}, no of sapling shard roots server: {}",
            sapling_subtree_roots_wallet.len(),
            sapling_subtree_roots_server.len()
        );
        sapling_subtree_roots_wallet
            .iter()
            .zip(sapling_subtree_roots_server.clone())
            .for_each(|(wallet_root, server_root)| {
                assert!(wallet_root.as_slice() == server_root.as_slice());
            });

        let mut orchard_shard_addrs = shard_trees.orchard.store().get_shard_roots().unwrap();
        if orchard_shard_addrs.len() > orchard_subtree_roots_server.len() {
            orchard_shard_addrs.pop();
        }
        assert!(
            orchard_shard_addrs.len() == orchard_subtree_roots_server.len(),
            "no of orchard shard roots wallet: {}, no of orchard shard roots server: {}",
            orchard_shard_addrs.len(),
            orchard_subtree_roots_server.len()
        );
        let mut orchard_subtree_roots_wallet = Vec::new();
        for addr in orchard_shard_addrs {
            let root = shard_trees
                .orchard
                .root(addr, Position::from(u64::MAX))
                .unwrap();
            orchard_subtree_roots_wallet.push(root.to_bytes().to_vec());
        }

        assert!(!orchard_subtree_roots_server.is_empty());
        assert!(
            orchard_subtree_roots_wallet.len() == orchard_subtree_roots_server.len(),
            "no of orchard shard roots wallet: {}, no of orchard shard roots server: {}",
            orchard_subtree_roots_wallet.len(),
            orchard_subtree_roots_server.len()
        );
        orchard_subtree_roots_wallet
            .iter()
            .zip(orchard_subtree_roots_server)
            .for_each(|(wallet_root, server_root)| {
                assert!(wallet_root.as_slice() == server_root.as_slice());
            });
    }

    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Ring to work as a default");

    let uri = construct_lightwalletd_uri(Some(DEFAULT_INDEXER_URI.to_string())).unwrap();
    let temp_dir = TempDir::new().unwrap();
    let mut lightclient = LightClient::create(
        FileStore::new(temp_dir.path().join("wallet.dat")),
        ChainType::Mainnet,
        uri,
        WalletConfig::MnemonicPhrase {
            mnemonic_phrase: HOSPITAL_MUSEUM_SEED.to_string(),
            no_of_accounts: NonZeroU32::try_from(1).expect("hard-coded integer"),
            birthday: Birthday::Height(2_000_000),
            wallet_settings: default_test_wallet_settings(),
        },
        Encryption::None,
    )
    .await
    .unwrap();

    let mut grpc_client = GrpcIndexer::new(
        construct_lightwalletd_uri(Some(DEFAULT_INDEXER_URI.to_string())).unwrap(),
    )
    .await
    .unwrap();

    let mut sapling_subtree_roots_server = Vec::new();
    let mut sapling_subtree_roots_stream = grpc_client
        .get_subtree_roots(
            GetSubtreeRootsArg {
                start_index: 0,
                shielded_protocol: 0,
                max_entries: 0,
            },
            DEFAULT_REQUEST_TIMEOUT,
        )
        .await
        .unwrap();
    while let Some(root) = sapling_subtree_roots_stream.message().await.unwrap() {
        sapling_subtree_roots_server.push(root.root_hash);
    }

    let mut orchard_subtree_roots_server = Vec::new();
    let mut orchard_subtree_roots_stream = grpc_client
        .get_subtree_roots(
            GetSubtreeRootsArg {
                start_index: 0,
                shielded_protocol: 1,
                max_entries: 0,
            },
            DEFAULT_REQUEST_TIMEOUT,
        )
        .await
        .unwrap();
    while let Some(root) = orchard_subtree_roots_stream.message().await.unwrap() {
        orchard_subtree_roots_server.push(root.root_hash);
    }

    lightclient.sync().await.unwrap();
    while !(lightclient
        .wallet()
        .read()
        .await
        .sync_state()
        .scan_ranges()
        .iter()
        .any(|range| range.priority() == ScanPriority::Scanning)
        || matches!(lightclient.poll_sync(), PollReport::Ready(_)))
    {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let _ = lightclient.stop_sync();
    let _ = lightclient.await_sync().await;

    {
        let mut wallet = lightclient.wallet().write().await;
        let shard_trees = wallet.get_shard_trees_mut().unwrap();

        assert_subtree_roots_match_server(
            shard_trees,
            sapling_subtree_roots_server.clone(),
            orchard_subtree_roots_server.clone(),
        );

        shard_trees
            .sapling
            .store_mut()
            .truncate_shards(500)
            .unwrap();
        let sapling_shard_addrs = shard_trees.sapling.store().get_shard_roots().unwrap();
        assert!(sapling_shard_addrs.len() != sapling_subtree_roots_server.len());

        shard_trees
            .orchard
            .store_mut()
            .truncate_shards(500)
            .unwrap();
        let orchard_shard_addrs = shard_trees.orchard.store().get_shard_roots().unwrap();
        assert!(orchard_shard_addrs.len() != orchard_subtree_roots_server.len());
    }

    lightclient.sync().await.unwrap();
    while !(lightclient
        .wallet()
        .read()
        .await
        .sync_state()
        .scan_ranges()
        .iter()
        .any(|range| range.priority() == ScanPriority::Scanning)
        || matches!(lightclient.poll_sync(), PollReport::Ready(_)))
    {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let _ = lightclient.stop_sync();
    let _ = lightclient.await_sync().await;

    {
        let mut wallet = lightclient.wallet().write().await;
        let shard_trees = wallet.get_shard_trees_mut().unwrap();

        assert_subtree_roots_match_server(
            shard_trees,
            sapling_subtree_roots_server.clone(),
            orchard_subtree_roots_server.clone(),
        );
    }
}

#[tokio::test]
async fn mock_chain_keeps_checkpoints_between_pool_updates() {
    let (local_net, mut faucet, mut recipient) = scenarios::faucet_recipient_default().await;
    increase_height_and_wait_for_client(&local_net, &mut faucet, 1)
        .await
        .unwrap();

    let orchard_address = get_base_address_macro!(recipient, "unified");
    quick_send(&mut faucet, vec![(&orchard_address, 10_000, None)])
        .await
        .unwrap();
    increase_height_and_wait_for_client(&local_net, &mut faucet, 1)
        .await
        .unwrap();
    recipient.sync_and_await().await.unwrap();
    let orchard_height = local_net.chain_height().await;

    let sapling_address = get_base_address_macro!(recipient, "sapling");
    quick_send(&mut faucet, vec![(&sapling_address, 10_000, None)])
        .await
        .unwrap();
    increase_height_and_wait_for_client(&local_net, &mut faucet, 1)
        .await
        .unwrap();
    recipient.sync_and_await().await.unwrap();
    let sapling_height = local_net.chain_height().await;

    let wallet = recipient.wallet().read().await;
    for height in [orchard_height, sapling_height] {
        assert!(
            wallet
                .shard_trees()
                .sapling
                .store()
                .get_checkpoint(&BlockHeight::from_u32(height))
                .unwrap()
                .is_some(),
            "missing sapling checkpoint at height {height}"
        );
        assert!(
            wallet
                .shard_trees()
                .orchard
                .store()
                .get_checkpoint(&BlockHeight::from_u32(height))
                .unwrap()
                .is_some(),
            "missing orchard checkpoint at height {height}"
        );
    }
}
