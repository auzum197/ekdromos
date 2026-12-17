use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{RwLock, watch},
    task::JoinHandle,
};

use bip0039::Mnemonic;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::address::TransparentAddress;

use chain_router::{
    AllowedIdentifiers, ChainSource, EventReceiver, Failover, Integrity, RequestEvent, Router,
    SourceError, SourceSet, chain::ServerInfo,
};
use lightwallet_grpc_client::{GrpcIndexer, TcpConnector};
use pepper_sync::{
    SyncStrategy,
    error::SyncError,
    events::SyncEmitter,
    keys::{KeyringAccountId, KeyringId, transparent::TransparentAddressId},
    sync::SyncResult,
    wallet::SyncMode,
};

use crate::wallet::pq::{PqBalance, PqKeyError, PqReceiveAddress};
use crate::{
    address_signature::{ReceiveAuthoritySignature, SignError, SpendAuthoritySignature},
    config::{Birthday, ChainType, WalletConfig},
    wallet::{
        LightWallet,
        balance::AccountBalance,
        disk::WalletEncoder,
        encryption::{self, EncryptionConfig, WalletEncryptionError},
        error::{
            BalanceError, KeyError, KeyringImportError, SummaryError, ViewOnlyExportError,
            WalletError,
        },
        keyring::{KeyringRemovalError, UnknownKeyring},
        keys::unified::{
            ReceiverSelection, Revision, UnifiedAddressId, WalletUnifiedAddress,
            WalletUnifiedAddressId,
        },
        summary::data::{
            ReceivedTotals, TransactionSummaries, TransactionSummary, WalletEvents,
            finsight::{TotalMemoBytesToAddress, TotalSendsToAddress, TotalValueToAddress},
        },
    },
};
use ekdromos_persistence::WalletFileError;
use error::{CreateError, KeyringChangeError, LightClientError, OpenError};
use save::SaveState;
use store::WalletStore;

pub mod error;
pub mod save;
pub mod store;
pub mod sync;

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Wallet struct owned by a [`crate::lightclient::LightClient`], with metadata and immutable wallet data stored outside
/// the read/write lock.
struct WalletMeta {
    /// The chain type, extracted at construction for lock-free access.
    chain_type: ChainType,
    birthday: BlockHeight,
    /// The mnemonic seed phrase, if this is a spending wallet.
    mnemonic: Option<Mnemonic>,
    /// The locked mutable wallet state.
    wallet_data: Arc<RwLock<LightWallet>>,
}

impl std::fmt::Debug for WalletMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletMeta")
            .field("chain_type", &self.chain_type)
            .field("birthday", &self.birthday)
            .field("mnemonic", &self.mnemonic)
            .finish()
    }
}

impl WalletMeta {
    /// Creates a new `WalletMeta` by wrapping a [`crate::wallet::LightWallet`] in a lock alongside metadata and
    /// immutable wallet data.
    fn new(wallet: LightWallet) -> Self {
        Self {
            chain_type: wallet.chain_type(),
            birthday: wallet.birthday(),
            mnemonic: wallet.mnemonic().cloned(),
            wallet_data: Arc::new(RwLock::new(wallet)),
        }
    }
}

/// How [`LightClient::create`] stores the new wallet.
pub enum Encryption {
    None,
    Passphrase(EncryptionConfig),
}

/// How [`LightClient::open`] reads the stored wallet.
pub enum Unlock {
    Plaintext,
    Passphrase(String),
}

/// Struct which owns and manages the [`crate::wallet::LightWallet`]. Responsible for network operations such as
/// storing the indexer URI, creating gRPC clients and syncing the wallet to the blockchain.
///
/// `sync_mode` publishes the [`pepper_sync::wallet::SyncMode`] to the sync engine, which wakes on every change.
pub struct LightClient {
    sources: Arc<SourceSet>,
    strategy: Arc<dyn SyncStrategy<ChainType, LightWallet>>,
    events: Option<Arc<dyn EventReceiver>>,
    wallet: WalletMeta,
    sync_mode: watch::Sender<SyncMode>,
    sync_handle: Option<JoinHandle<Result<SyncResult, SyncError<WalletError>>>>,
    sync_events: SyncEmitter,
    changes: watch::Receiver<u64>,
    encoder: Arc<Mutex<WalletEncoder>>,
    save_state: watch::Receiver<SaveState>,
}

/// Configures the sources, the router and the sync strategy of a [`LightClient`].
pub struct LightClientBuilder {
    chain_type: ChainType,
    sources: Vec<Arc<dyn ChainSource>>,
    router: Arc<dyn Router>,
    strategy: Arc<dyn SyncStrategy<ChainType, LightWallet>>,
    events: Option<Arc<dyn EventReceiver>>,
}

fn source_set(
    sources: Vec<Arc<dyn ChainSource>>,
    router: Arc<dyn Router>,
    events: &Option<Arc<dyn EventReceiver>>,
) -> SourceSet {
    let sources = SourceSet::new(sources, router);
    match events.clone() {
        Some(events) => sources.with_events(move |event: &RequestEvent| events.on_event(event)),
        None => sources,
    }
}

impl LightClientBuilder {
    /// Adds a chain source. The order of the calls is the order of preference.
    pub fn source(mut self, source: impl ChainSource + 'static) -> Self {
        self.sources.push(Arc::new(source));
        self
    }

    /// Adds an indexer at `uri` with the default connector. It can receive `identifiers`.
    pub fn indexer(
        self,
        uri: http::Uri,
        integrity: Integrity,
        identifiers: AllowedIdentifiers,
    ) -> Result<Self, lightwallet_grpc_client::GetClientError> {
        let indexer = GrpcIndexer::with_connector(uri, TcpConnector::default())?
            .with_integrity(integrity)
            .allow_identifiers(identifiers);
        Ok(self.source(indexer))
    }

    /// Sends one [`RequestEvent`] to `receiver` for each request to a source.
    pub fn request_events(mut self, receiver: impl EventReceiver + 'static) -> Self {
        self.events = Some(Arc::new(receiver));
        self
    }

    /// Replaces the default [`Failover`] router.
    pub fn router(mut self, router: impl Router + 'static) -> Self {
        self.router = Arc::new(router);
        self
    }

    /// Replaces the default [`pepper_sync::Auto`] strategy.
    pub fn sync(mut self, strategy: impl SyncStrategy<ChainType, LightWallet> + 'static) -> Self {
        self.strategy = Arc::new(strategy);
        self
    }

    /// Creates a wallet and its client. Fails if `store` already holds a wallet.
    ///
    /// A [`Birthday::ChainTip`] is read from the sources, so it needs network access.
    #[allow(clippy::result_large_err)]
    pub async fn create(
        self,
        store: impl WalletStore,
        mut wallet_config: WalletConfig,
        encryption: Encryption,
    ) -> Result<LightClient, CreateError> {
        if store.load()?.is_some() {
            return Err(CreateError::AlreadyExists);
        }
        let chain_type = self.chain_type;
        let sources = source_set(self.sources, self.router, &self.events);
        let birthday = wallet_config.birthday_mut();
        if *birthday == Birthday::ChainTip {
            let chain_tip = u32::from(sources.tip().await?.value.height);
            let sapling_activation = chain_type
                .activation_height(NetworkUpgrade::Sapling)
                .map_or(0, u32::from);
            *birthday = Birthday::Height(chain_tip.saturating_sub(100).max(sapling_activation));
        }
        let encryption = match encryption {
            Encryption::None => None,
            Encryption::Passphrase(config) => Some(config),
        };
        let wallet = LightWallet::new(chain_type, wallet_config)?;
        let mut encoder = WalletEncoder::new(encryption).map_err(WalletError::from)?;
        if let Some(bytes) = encoder.encode_changes(&wallet)? {
            store.write(&bytes)?;
        }

        Ok(LightClient::assemble(
            store,
            sources,
            self.strategy,
            self.events,
            wallet,
            encoder,
        ))
    }

    /// Opens the wallet held by `store`. `unlock` must match how the wallet was stored.
    #[allow(clippy::result_large_err)]
    pub async fn open(
        self,
        store: impl WalletStore,
        unlock: Unlock,
    ) -> Result<LightClient, OpenError> {
        let bytes = store.load()?.ok_or(OpenError::NotFound)?;
        let passphrase = match (unlock, encryption::is_encrypted(&bytes)) {
            (Unlock::Plaintext, false) => None,
            (Unlock::Passphrase(passphrase), true) => Some(passphrase),
            (Unlock::Plaintext, true) => return Err(OpenError::PassphraseRequired),
            (Unlock::Passphrase(_), false) => return Err(OpenError::NotEncrypted),
        };
        let (wallet, encoder) =
            LightWallet::read_encrypted(bytes.as_slice(), self.chain_type, passphrase).map_err(
                |e| match e {
                    WalletError::File(WalletFileError::Encryption(
                        WalletEncryptionError::DecryptionFailed,
                    )) => OpenError::DecryptionFailed,
                    e => OpenError::Wallet(e),
                },
            )?;
        let sources = source_set(self.sources, self.router, &self.events);

        Ok(LightClient::assemble(
            store,
            sources,
            self.strategy,
            self.events,
            wallet,
            encoder,
        ))
    }
}

impl LightClient {
    /// Starts a client configuration with no sources.
    pub fn builder(chain_type: ChainType) -> LightClientBuilder {
        // Both `ring` and `aws-lc-rs` are enabled through transitive dependencies, so rustls
        // cannot select a provider itself.
        let _ = rustls::crypto::ring::default_provider().install_default();

        LightClientBuilder {
            chain_type,
            sources: Vec::new(),
            router: Arc::new(Failover::default()),
            strategy: Arc::new(pepper_sync::Auto),
            events: None,
        }
    }

    /// Creates a wallet and its client with one indexer with assumed integrity, which can
    /// receive every wallet identifier.
    /// Fails if `store` already holds a wallet.
    ///
    /// A [`Birthday::ChainTip`] is read from the indexer, so it needs network access.
    #[allow(clippy::result_large_err)]
    pub async fn create(
        store: impl WalletStore,
        chain_type: ChainType,
        indexer_uri: http::Uri,
        wallet_config: WalletConfig,
        encryption: Encryption,
    ) -> Result<Self, CreateError> {
        Self::builder(chain_type)
            .indexer(indexer_uri, Integrity::Assumed, AllowedIdentifiers::all())?
            .create(store, wallet_config, encryption)
            .await
    }

    /// Opens the wallet held by `store` with one indexer with assumed integrity, which can
    /// receive every wallet identifier.
    /// `unlock` must match how the wallet was stored.
    #[allow(clippy::result_large_err)]
    pub async fn open(
        store: impl WalletStore,
        chain_type: ChainType,
        indexer_uri: http::Uri,
        unlock: Unlock,
    ) -> Result<Self, OpenError> {
        Self::builder(chain_type)
            .indexer(indexer_uri, Integrity::Assumed, AllowedIdentifiers::all())?
            .open(store, unlock)
            .await
    }

    fn assemble(
        store: impl WalletStore,
        sources: SourceSet,
        strategy: Arc<dyn SyncStrategy<ChainType, LightWallet>>,
        events: Option<Arc<dyn EventReceiver>>,
        wallet: LightWallet,
        encoder: WalletEncoder,
    ) -> Self {
        let (sync_events, _root_receiver) =
            SyncEmitter::new(wallet.wallet_settings.sync_config.event_channel_capacity);

        let changes = wallet.subscribe_changes();
        let wallet = WalletMeta::new(wallet);
        let encoder = Arc::new(Mutex::new(encoder));
        let save_state = save::spawn(
            Arc::downgrade(&wallet.wallet_data),
            changes.clone(),
            encoder.clone(),
            Arc::new(store),
        );

        LightClient {
            sources: Arc::new(sources),
            strategy,
            events,
            wallet,
            sync_mode: watch::Sender::new(SyncMode::NotRunning),
            sync_handle: None,
            sync_events,
            changes,
            encoder,
            save_state,
        }
    }

    /// Returns the chain type for lock-free access.
    pub fn chain_type(&self) -> ChainType {
        self.wallet.chain_type
    }

    /// Returns the wallet birthday height for lock-free access.
    pub fn birthday(&self) -> u32 {
        u32::from(self.wallet.birthday)
    }

    pub fn mnemonic_phrase(&self) -> Option<String> {
        self.wallet
            .mnemonic
            .as_ref()
            .map(|m| m.phrase().to_string())
    }

    /// Returns a reference to the locked mutable wallet state.
    // TODO: remove this from public API and replace with APIs to pass through all wallet methods without the consumer having access to the rwlock
    pub fn wallet(&self) -> &Arc<RwLock<LightWallet>> {
        &self.wallet.wallet_data
    }

    /// The source set of this client.
    pub fn source_set(&self) -> &Arc<SourceSet> {
        &self.sources
    }

    /// Replaces the sources with one indexer with assumed integrity, which can receive every
    /// wallet identifier.
    pub async fn set_indexer_uri(
        &mut self,
        server: http::Uri,
    ) -> Result<(), lightwallet_grpc_client::GetClientError> {
        let indexer = GrpcIndexer::with_connector(server, TcpConnector::default())?
            .with_integrity(Integrity::Assumed)
            .allow_identifiers(AllowedIdentifiers::all());
        self.sources = Arc::new(source_set(
            vec![Arc::new(indexer)],
            Arc::new(Failover::default()),
            &self.events,
        ));
        Ok(())
    }

    /// Returns server information.
    pub async fn server_info(&self) -> Result<ServerInfo, SourceError> {
        Ok(self.sources.info().await?.value)
    }

    /// Wrapper for [`crate::wallet::LightWallet::generate_unified_address`].
    pub async fn generate_unified_address(
        &mut self,
        receivers: ReceiverSelection,
        revision: Revision,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<(UnifiedAddressId, WalletUnifiedAddress), KeyError> {
        self.wallet()
            .write()
            .await
            .generate_unified_address(receivers, revision, account_id)
    }

    /// Wrapper for [`crate::wallet::LightWallet::generate_transparent_address`].
    pub async fn generate_transparent_address(
        &mut self,
        account_id: impl Into<KeyringAccountId>,
        enforce_no_gap: bool,
    ) -> Result<(TransparentAddressId, TransparentAddress), KeyError> {
        self.wallet()
            .write()
            .await
            .generate_transparent_address(account_id, enforce_no_gap)
    }

    /// Signs `message` for `address` with its spend authorizing key. See
    /// [`crate::address_signature`] for what the signature proves.
    ///
    /// The wallet lock is released before the proof is built.
    pub async fn sign_spend_authority(
        &self,
        address: &orchard::Address,
        message: &[u8],
    ) -> Result<SpendAuthoritySignature, SignError> {
        let signer = self.wallet().read().await.address_signer(address)?;
        let message = message.to_vec();
        tokio::task::spawn_blocking(move || signer.sign_spend_authority(&message, rand::rng()))
            .await
            .expect("task panicked")
    }

    /// Signs `message` for `address` with its incoming viewing key. See
    /// [`crate::address_signature`] for what the signature proves.
    pub async fn sign_receive_authority(
        &self,
        address: &orchard::Address,
        message: &[u8],
    ) -> Result<ReceiveAuthoritySignature, SignError> {
        let signer = self.wallet().read().await.address_signer(address)?;
        signer.sign_receive_authority(message, rand::rng())
    }

    /// Wrapper for [`crate::wallet::LightWallet::unified_addresses`].
    pub async fn unified_addresses(
        &self,
    ) -> BTreeMap<WalletUnifiedAddressId, WalletUnifiedAddress> {
        self.wallet().read().await.unified_addresses()
    }

    /// Returns the wallet's transparent addresses and their derivation identifiers.
    pub async fn transparent_addresses(&self) -> BTreeMap<TransparentAddressId, String> {
        self.wallet().read().await.transparent_addresses()
    }

    /// Wrapper for [`crate::wallet::LightWallet::account_balance`].
    pub async fn account_balance(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<AccountBalance, BalanceError> {
        self.wallet().read().await.account_balance(account_id)
    }

    /// Wrapper for [`crate::wallet::LightWallet::pq_balance`].
    pub async fn pq_balance(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<Option<PqBalance>, zcash_protocol::value::BalanceError> {
        self.wallet().read().await.pq_balance(account_id)
    }

    /// Wrapper for [`crate::wallet::LightWallet::pq_receive_address`].
    pub async fn pq_receive_address(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<PqReceiveAddress, PqKeyError> {
        self.wallet().write().await.pq_receive_address(account_id)
    }

    /// Wrapper for [`crate::wallet::LightWallet::export_pq_viewing_key`].
    pub async fn export_pq_viewing_key(
        &self,
        account_id: impl Into<KeyringAccountId>,
    ) -> Result<String, PqKeyError> {
        self.wallet().read().await.export_pq_viewing_key(account_id)
    }

    /// Wrapper for [`crate::wallet::LightWallet::import_pq_viewing_key`].
    pub async fn import_pq_viewing_key(
        &mut self,
        account_id: impl Into<KeyringAccountId>,
        viewing_key: &str,
    ) -> Result<(), PqKeyError> {
        self.wallet()
            .write()
            .await
            .import_pq_viewing_key(account_id, viewing_key)
    }

    /// Wrapper for [`crate::wallet::LightWallet::import_ufvk`].
    pub async fn import_ufvk(
        &mut self,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<KeyringId, KeyringImportError> {
        self.wallet().write().await.import_ufvk(ufvk, birthday)
    }

    /// Wrapper for [`crate::wallet::LightWallet::rename_keyring`].
    pub async fn rename_keyring(
        &mut self,
        keyring_id: KeyringId,
        name: String,
    ) -> Result<(), UnknownKeyring> {
        self.wallet().write().await.rename_keyring(keyring_id, name)
    }

    /// Excludes a keyring from sync, or includes it again, see
    /// [`crate::wallet::LightWallet::set_keyring_paused`].
    ///
    /// A pause applies at once: a running sync is stopped and started again without the keyring.
    pub async fn set_keyring_paused(
        &mut self,
        keyring_id: KeyringId,
        is_paused: bool,
    ) -> Result<(), KeyringChangeError<UnknownKeyring>> {
        self.change_keyrings(|wallet| wallet.set_keyring_paused(keyring_id, is_paused))
            .await
    }

    /// Removes a keyring, see [`crate::wallet::LightWallet::remove_keyring`]. A running sync is
    /// stopped and started again.
    pub async fn remove_keyring(
        &mut self,
        keyring_id: KeyringId,
    ) -> Result<(), KeyringChangeError<KeyringRemovalError>> {
        self.change_keyrings(|wallet| wallet.remove_keyring(keyring_id))
            .await
    }

    /// Makes a change that a running sync must not miss. Sync has its keys from its start, so it is
    /// stopped before the change and started again after it. The result of the stopped sync is
    /// discarded.
    async fn change_keyrings<E>(
        &mut self,
        change: impl FnOnce(&mut LightWallet) -> Result<(), E>,
    ) -> Result<(), KeyringChangeError<E>> {
        let mode = self.sync_mode();
        let was_running = matches!(mode, SyncMode::Running | SyncMode::Paused);
        if was_running {
            self.stop_sync().map_err(LightClientError::from)?;
            let _stopped = self.await_sync().await;
        }
        let changed = change(&mut *self.wallet().write().await);
        if was_running {
            self.sync().await?;
            if mode == SyncMode::Paused {
                self.pause_sync().map_err(LightClientError::from)?;
            }
        }
        changed.map_err(KeyringChangeError::Keyring)
    }

    /// Wrapper for [`crate::wallet::LightWallet::keyring_transaction_summaries`].
    pub async fn keyring_transaction_summaries(
        &self,
        keyring_id: KeyringId,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        self.wallet()
            .read()
            .await
            .keyring_transaction_summaries(keyring_id, reverse_sort)
            .await
    }

    /// Wrapper for [`crate::wallet::LightWallet::keyring_wallet_events`].
    pub async fn keyring_wallet_events(
        &self,
        keyring_id: KeyringId,
        sort_highest_to_lowest: bool,
    ) -> Result<WalletEvents, SummaryError> {
        self.wallet()
            .read()
            .await
            .keyring_wallet_events(keyring_id, sort_highest_to_lowest)
            .await
    }

    /// The wallet without its seed and spending keys, in the encoding of a wallet store. A client
    /// that opens it can watch all keyrings and needs no rescan.
    ///
    /// The viewing keys in it show all transactions, so give an `encryption` if the bytes leave the
    /// device. The key derivation of the passphrase is slow on purpose and blocks the thread.
    pub async fn export_view_only(
        &self,
        encryption: Encryption,
    ) -> Result<Vec<u8>, ViewOnlyExportError> {
        let encryption = match encryption {
            Encryption::None => None,
            Encryption::Passphrase(config) => Some(config),
        };
        let encoder = WalletEncoder::new(encryption)?;
        encoder.encode_view_only(&mut *self.wallet().write().await)
    }

    /// Wrapper for [`crate::wallet::LightWallet::import_pq_address`].
    pub async fn import_pq_address(
        &mut self,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<KeyringId, KeyringImportError> {
        self.wallet()
            .write()
            .await
            .import_pq_address(address, birthday)
    }

    /// Wrapper for [`crate::wallet::LightWallet::transaction_summaries`].
    pub async fn transaction_summaries(
        &self,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        self.wallet()
            .read()
            .await
            .transaction_summaries(reverse_sort)
            .await
    }

    /// Wrapper for [`crate::wallet::LightWallet::transaction_summary`].
    pub async fn transaction_summary(
        &self,
        txid: TxId,
    ) -> Result<Option<TransactionSummary>, SummaryError> {
        self.wallet().read().await.transaction_summary(txid)
    }

    /// Wrapper for [`crate::wallet::LightWallet::wallet_events`].
    pub async fn wallet_events(
        &self,
        sort_highest_to_lowest: bool,
    ) -> Result<WalletEvents, SummaryError> {
        self.wallet()
            .read()
            .await
            .wallet_events(sort_highest_to_lowest)
            .await
    }

    /// Wrapper for [`crate::wallet::LightWallet::messages_containing`].
    pub async fn messages_containing(
        &self,
        filter: Option<&str>,
    ) -> Result<WalletEvents, SummaryError> {
        self.wallet().read().await.messages_containing(filter).await
    }

    /// Wrapper for [`crate::wallet::LightWallet::do_total_memobytes_to_address`].
    pub async fn do_total_memobytes_to_address(
        &self,
    ) -> Result<TotalMemoBytesToAddress, SummaryError> {
        self.wallet()
            .read()
            .await
            .do_total_memobytes_to_address()
            .await
    }

    /// Wrapper for [`crate::wallet::LightWallet::do_total_spends_to_address`].
    pub async fn do_total_spends_to_address(&self) -> Result<TotalSendsToAddress, SummaryError> {
        self.wallet()
            .read()
            .await
            .do_total_spends_to_address()
            .await
    }

    /// Wrapper for [`crate::wallet::LightWallet::received_totals`].
    pub async fn received_totals(&self) -> ReceivedTotals {
        self.wallet().read().await.received_totals()
    }

    /// Wrapper for [`crate::wallet::LightWallet::do_total_value_to_address`].
    pub async fn do_total_value_to_address(&self) -> Result<TotalValueToAddress, SummaryError> {
        self.wallet().read().await.do_total_value_to_address().await
    }
}

impl std::fmt::Debug for LightClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LightClient")
            .field("sources", &self.sources.sources())
            .field("wallet_meta", &self.wallet)
            .field("sync_mode", &self.sync_mode())
            .field("save_state", &*self.save_state.borrow())
            .finish()
    }
}

#[cfg(test)]
mod darkside;
#[cfg(test)]
mod imported_keys_tests;
#[cfg(test)]
mod mock_chain_tests;

#[cfg(test)]
mod tests {
    use crate::config::REGTEST_NETWORK;
    use crate::testutils::vectors::seeds::CHIMNEY_BETTER_SEED;
    use crate::{
        address_signature::{
            SignError, orchard_receiver, verify_receive_authority, verify_spend_authority,
        },
        config::{Birthday, ChainType, DEFAULT_INDEXER_URI, WalletConfig},
        lightclient::{
            Encryption, LightClient, Unlock,
            error::{CreateError, OpenError},
            store::{FileStore, MemoryStore, WalletStore},
        },
        testutils::default_test_wallet_settings,
        wallet::{
            error::KeyError,
            keys::unified::{DEFAULT_ADDRESS_REVISION, ReceiverSelection},
        },
    };
    use ekdromos_common::chain::LocalNetwork;
    use tempfile::TempDir;
    use zcash_protocol::consensus::BlockHeight;

    struct WriteOnce(MemoryStore);

    impl WalletStore for WriteOnce {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.0.load()
        }

        fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
            if self.0.load()?.is_some() {
                return Err(std::io::Error::other("store is full"));
            }
            self.0.write(bytes)
        }

        fn delete(&self) -> std::io::Result<()> {
            self.0.delete()
        }
    }

    #[tokio::test]
    async fn flush_reports_a_failed_save() {
        let mut lc = LightClient::create(
            WriteOnce(MemoryStore::default()),
            ChainType::Regtest(REGTEST_NETWORK),
            DEFAULT_INDEXER_URI.parse().unwrap(),
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
                no_of_accounts: 1.try_into().unwrap(),
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            },
            Encryption::None,
        )
        .await
        .unwrap();
        lc.flush().await.unwrap();

        lc.generate_unified_address(
            ReceiverSelection::all_shielded(),
            DEFAULT_ADDRESS_REVISION,
            zip32::AccountId::ZERO,
        )
        .await
        .unwrap();
        lc.flush().await.unwrap_err();
    }

    #[tokio::test]
    async fn new_address_has_no_sapling_receiver_from_nu8() {
        let nu8_network = LocalNetwork {
            nu7: Some(BlockHeight::from_u32(1)),
            nu8: Some(BlockHeight::from_u32(1)),
            ..REGTEST_NETWORK
        };
        let mut lc = LightClient::create(
            MemoryStore::default(),
            ChainType::Regtest(nu8_network),
            DEFAULT_INDEXER_URI.parse().unwrap(),
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
                no_of_accounts: 1.try_into().unwrap(),
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            },
            Encryption::None,
        )
        .await
        .unwrap();

        for receivers in [
            ReceiverSelection::all_shielded(),
            ReceiverSelection::sapling_only(),
        ] {
            assert!(matches!(
                lc.generate_unified_address(
                    receivers,
                    DEFAULT_ADDRESS_REVISION,
                    zip32::AccountId::ZERO
                )
                .await,
                Err(KeyError::SaplingClosedToDeposits)
            ));
        }
        lc.generate_unified_address(
            ReceiverSelection::orchard_only(),
            DEFAULT_ADDRESS_REVISION,
            zip32::AccountId::ZERO,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn address_signatures() {
        let chain_type = ChainType::Regtest(REGTEST_NETWORK);
        let lc = LightClient::create(
            MemoryStore::default(),
            chain_type,
            DEFAULT_INDEXER_URI.parse().unwrap(),
            WalletConfig::MnemonicPhrase {
                mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
                no_of_accounts: 1.try_into().unwrap(),
                birthday: Birthday::Height(1),
                wallet_settings: default_test_wallet_settings(),
            },
            Encryption::None,
        )
        .await
        .unwrap();
        let unified_addresses = lc.unified_addresses().await;
        let encoded = unified_addresses
            .values()
            .next()
            .unwrap()
            .encode(&chain_type);
        let address = orchard_receiver(chain_type, &encoded).unwrap();

        let spend = lc.sign_spend_authority(&address, b"message").await.unwrap();
        assert_eq!(
            verify_spend_authority(chain_type, &address, b"message", &spend),
            Ok(())
        );
        let receive = lc
            .sign_receive_authority(&address, b"message")
            .await
            .unwrap();
        assert_eq!(
            verify_receive_authority(chain_type, &address, b"message", &receive),
            Ok(())
        );

        let foreign = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
        )
        .address_at(0u32, zip32::Scope::External);
        assert_eq!(
            lc.sign_receive_authority(&foreign, b"message").await,
            Err(SignError::AddressNotFromKeys)
        );
    }

    #[tokio::test]
    async fn create_then_open() {
        let temp_dir = TempDir::new().unwrap();
        let store = FileStore::new(temp_dir.path().join("wallet.dat"));
        let chain_type = ChainType::Regtest(REGTEST_NETWORK);
        let indexer_uri: http::Uri = DEFAULT_INDEXER_URI.parse().unwrap();
        let open =
            |unlock| LightClient::open(store.clone(), chain_type, indexer_uri.clone(), unlock);
        let create = || {
            LightClient::create(
                store.clone(),
                chain_type,
                indexer_uri.clone(),
                WalletConfig::MnemonicPhrase {
                    mnemonic_phrase: CHIMNEY_BETTER_SEED.to_string(),
                    no_of_accounts: 1.try_into().unwrap(),
                    birthday: Birthday::Height(1),
                    wallet_settings: default_test_wallet_settings(),
                },
                Encryption::None,
            )
        };

        assert!(matches!(
            open(Unlock::Plaintext).await,
            Err(OpenError::NotFound)
        ));

        let lc = create().await.unwrap();

        assert!(matches!(create().await, Err(CreateError::AlreadyExists)));
        assert!(matches!(
            open(Unlock::Passphrase("unused".to_string())).await,
            Err(OpenError::NotEncrypted)
        ));
        let reopened = open(Unlock::Plaintext).await.unwrap();
        assert_eq!(reopened.mnemonic_phrase(), lc.mnemonic_phrase());

        // The first transparent address and unified address should be derived
        let transparent_addresses = lc.transparent_addresses().await;
        assert_eq!(
            "tmYd5GP6JxUxTUcz98NLPumEotvaMPaXytz",
            transparent_addresses.values().next().unwrap()
        );
        let unified_addresses = lc.unified_addresses().await;
        assert_eq!(
            "zuregtest19k4vqlvv7fw4e9w4ddry63euas69cucfghrwxx655gdyp8tyg7vvppec00a4xjr9kdvtmksy0vesu7hjtkaj69wk0yu2m2wywql6k6sp",
            unified_addresses
                .values()
                .next()
                .unwrap()
                .encode(&lc.chain_type())
        );
    }
}
