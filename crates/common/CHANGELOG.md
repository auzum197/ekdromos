# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `keys::WalletId` and `keys::WalletAccountId`: a wallet of a client, and an account of it.
- `pq::WatchedReceivers` and `pq::append_receivers`. `WatchedReceivers::without_keys` tells whether
  the wallet of the receivers has no viewing key.
- `keys::UnifiedKeyStore` implements `Clone`.
- `wallet::WalletTransaction::with_outputs_of` and `has_outputs_of`: the coins and notes of selected
  accounts.
- `engine::SyncStateOps::extend_to_birthday` and `engine::WalletTransactionOps::add_outputs_of`.

- `address_signature`, behind the `address-signatures` feature: off-chain signatures that bind a
  message to an Orchard address, with spend authority or receive authority. `AddressSigner`
  signs with the keys of a `UnifiedKeyStore`. `verify_spend_authority` and
  `verify_receive_authority` need no keys.
- `wallet`: the wallet state a sync engine produces and the wallet file stores, moved from
  `pepper_sync::wallet`: `ScanTarget`, `TreeBounds`, `OutputId`, `NullifierMap`, `WalletBlock`,
  `WalletTransaction`, `TransparentCoin`, `WalletNote`, `OutgoingNote` and their pool aliases, the
  pool markers, the `KeyIdInterface`, `OutputInterface`, `NoteInterface` and
  `OutgoingNoteInterface` traits, the shard stores, `ShardTrees`, `SHARD_HEIGHT`,
  `MAX_REORG_ALLOWANCE`, `SHARDTREE_CHECKPOINT_ROLLING_WINDOW_SIZE` and `decode_memo_relaxed`.
  `wallet::serialization` holds their codecs.
- `sync`: `SyncState` with the scan scheduler and its codec, `InitialSyncState`, `ScanRange` and
  `ScanPriority`, moved from `pepper_sync::sync` and `pepper_sync::wallet`.
- `config`: `PerformanceLevel`, `SyncConfig`, `TransparentAddressDiscovery`,
  `TransparentAddressDiscoveryScopes` and `DEFAULT_EVENT_CHANNEL_CAPACITY`, moved from
  `pepper_sync::config`.
- `engine`: the operations only a sync engine performs on the wallet data, as sealed traits:
  `KeyIdOps`, `WalletBlockOps`, `WalletTransactionOps`, `TransparentCoinOps`, `WalletNoteOps`,
  `OutgoingNoteOps`, `InitialSyncStateOps` and `SyncStateOps`, with `VerifyEnd` and
  `encode_orchard_receiver`. They were crate-private in `pepper-sync`.
- `price`: `PriceList` and `Price` with their codec, moved from `zingolib-price`.
- `keys`: `KeyId`, `AddressIndex`, `TransparentAddressId`, `decode_address` and
  `decode_unified_address`, moved from `pepper_sync::keys`.
- `serialization`: `invalid_data`, `check_oldest_version` and `collect_unique`, the reader checks
  shared by the codecs.
- `test-features` feature: the wallet type test constructors, as in `pepper-sync`.
- `memo`: moved from `zingolib-memo` 0.1.1
- `status`: moved from `zingolib-status` 0.2.1 (previously `confirmation_status`)
- `serialization::ReadableWriteable`: moved from `ekdromos::wallet::traits`. Versioned
  read/write trait now shared by every persisted type in the workspace.
- `chain::ChainType` and `chain::InvalidChainType`: moved from `ekdromos::config`.
- `chain::REGTEST_NETWORK`: the regtest activation heights with each upgrade up to NU6.3 active
  from block 1. `chain::LocalNetwork` is a re-export of the `zcash_protocol` type.
- `keys`: `UnifiedKeyStore`, `UnifiedAddressId`, `ReceiverSelection` and `KeyError` moved from
  `ekdromos::wallet`, and `TransparentScope` moved from `pepper_sync::keys::transparent`.
- `keys::KeyError::SaplingClosedToDeposits`.
- `keys::UnifiedAddressSpec`: the receivers and the revision of a unified address, as a wallet file
  keeps them.
- `keys::encode_unified_address`: encodes a unified address at a selected `keys::Revision` of
  ZIP 316. `keys::DEFAULT_ADDRESS_REVISION` is Revision 2, and
  `keys::default_encoding` encodes an address with it.
- `config::SyncConfig::unrecognized_bundles`: `Store` (the default) or `Fail` for a transaction of
  the wallet with bundles unknown to this version. A config without it is read as `Store`.
- `transaction::ChainTransaction`: reads a v7 transaction that has bundle types, bundle variants
  or a consensus branch unknown to the build. The known bundles are read and the unknown ones are
  left out. `wallet::WalletTransaction::unrecognized` gives the unknown bundles and the original
  bytes, which the wallet file keeps for a later build.
- `pq`: post-quantum transparent receivers and coins. `external_receivers` derives the ZIP 333
  receivers from the seed. `EXTERNAL_WINDOW` has the key indices that a wallet watches. `PqLedger` holds the watched receivers, the coins and the last scanned
  block. `encode_receivers` and `decode_receivers` convert receivers to and from a receiver list,
  which has a Revision 2 unified incoming viewing key as its container.
- `wallet::WalletTransaction::zip233_amount`: the amount a v7 transaction removes from
  circulation.

### Changed
- `account_id` of `keys::KeyId`, `keys::UnifiedAddressId`, `keys::TransparentAddressId`, `pq::PqKeyId`
  and `wallet::KeyIdInterface` is a `keys::WalletAccountId`. The encoding of an account of the first
  wallet is the same.
- `pq::PqLedger` has the coins and the scanned block of each wallet, but no receivers. The wallet
  file stores its parts, so it does not implement `ReadableWriteable`. `read_with_receivers` reads the
  ledger of the wallet file layouts 42 and 43.
- `wallet::OutgoingNoteInterface::encoded_recipient`, for an Orchard receiver, and
  `encoded_recipient_full_unified_address` give a Revision 2 address, `zu` or `tu`.
- `wallet::WalletTransaction::total_value_sent` counts the post-quantum transparent outputs of a
  v7 transaction.
- The zakura-common crates are at 7.0.0, which adds NU8. NU8 is active on testnet from height
  4,726,000 and on mainnet from height 3,685,000. `LocalNetwork` has the field `nu8`, and
  `REGTEST_NETWORK` leaves it unset. `keys::decode_unified_address` and the types of these crates
  in the public API follow the new versions.
- `shardtree` is the package `zcashlabs-shardtree`
  0.7.2. Parent nodes of a shard tree now store their root more frequently, so wallet files are
  larger. The file layout is the same.
- `chain::ChainType::Regtest` holds a `zcash_protocol::local_consensus::LocalNetwork`. It held
  an `ActivationHeights` of `ekdromos-common-components`, and that crate is removed.

- The crate is named `ekdromos-common`, formerly `zingolib-common`.
- `memo::parse_zingolib_memo` is named `memo::parse_ekdromos_memo`.
- `keys`: `UnifiedAddress`, `Era` and `UnifiedSpendingKey` come from `zcash_keys`.
- The `zcash_client_backend` dependency is removed. The crate writes the shards of the wallet
  file with its own codec, and the bytes do not change.

- `status::ConfirmationStatus`: `read` and `write` are now the `ReadableWriteable` impl.
  Layout 0 is no longer read.
- `keys`: a stored spending key whose sapling `ask` is zero or non-canonical, or a viewing key
  whose sapling `ak` is not a curve point, is rejected instead of panicking inside
  sapling-crypto. Key material lengths past the end of the input are an error, not an
  allocation.
