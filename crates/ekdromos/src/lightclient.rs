use std::{
    collections::{BTreeMap, BTreeSet},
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
    error::{SyncError, SyncNeed, SyncStatusError},
    events::SyncEmitter,
    keys::{KeyId, WalletAccountId, WalletId, transparent::TransparentAddressId},
    sync::{SyncResult, SyncStatus},
    wallet::{NoteInterface, SyncMode},
};

use crate::wallet::pq::{PqBalance, PqKeyError, PqReceiveAddress};
use crate::{
    address_signature::{ReceiveAuthoritySignature, SignError, SpendAuthoritySignature},
    config::{Birthday, ChainType, WalletConfig},
    wallet::{
        LightWallet, RecoveryInfo, WalletDb,
        balance::AccountBalance,
        disk::WalletSerializer,
        encryption::{self, EncryptionConfig, WalletEncryptionError},
        error::{
            BalanceError, KeyError, SummaryError, ViewOnlyExportError, WalletError,
            WalletImportError,
        },
        keys::unified::{
            ReceiverSelection, Revision, UnifiedAddressId, WalletUnifiedAddress,
            WalletUnifiedAddressId,
        },
        light_wallet::WalletSummary,
        light_wallet::{AccountCreationError, UnknownWallet, WalletRemovalError},
        merge::Merged,
        summary::ReceivedNote,
        summary::data::{
            CoinSummary, NoteSummaries, PqCoinSummary, ReceivedTotals, TransactionSummaries,
            TransactionSummary, WalletEvents,
            finsight::{TotalMemoBytesToAddress, TotalSendsToAddress, TotalValueToAddress},
        },
    },
};
use ekdromos_persistence::WalletFileError;
use error::{CreateError, LightClientError, MergeStoresError, OpenError, WalletChangeError};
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
    wallet_data: Arc<RwLock<WalletDb>>,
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
    /// Creates a new `WalletMeta` by wrapping a [`crate::wallet::WalletDb`] in a lock alongside metadata and
    /// immutable wallet data.
    fn new(wallet: WalletDb) -> Self {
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

/// One wallet of a [`LightClient`], from [`LightClient::wallet`].
///
/// A wallet has its own keys, addresses, balances and transactions. All wallets of a client share
/// the downloaded chain data and the sync.
#[derive(Clone, Copy)]
pub struct WalletHandle<'a> {
    client: &'a LightClient,
    wallet_id: WalletId,
}

impl WalletHandle<'_> {
    /// The ID of the wallet.
    pub fn id(&self) -> WalletId {
        self.wallet_id
    }

    /// The name, the birthday, the pause state and the last scanned block.
    pub async fn summary(&self) -> Result<WalletSummary, UnknownWallet> {
        let db = self.client.db().read().await;
        db.wallets()
            .find(|summary| summary.wallet_id == self.wallet_id)
            .ok_or(UnknownWallet(self.wallet_id))
    }

    /// The balance of a ZIP 32 account of the wallet. A wallet from a viewing key has only
    /// [`zip32::AccountId::ZERO`].
    pub async fn balance(&self, account: zip32::AccountId) -> Result<AccountBalance, BalanceError> {
        let db = self.client.db().read().await;
        db.account_balance(self.wallet_id.account(account))
    }

    /// The post-quantum transparent balance of an account, or `None` if the wallet watches no
    /// receivers of it.
    pub async fn pq_balance(
        &self,
        account: zip32::AccountId,
    ) -> Result<Option<PqBalance>, zcash_protocol::value::BalanceError> {
        let db = self.client.db().read().await;
        db.pq_balance(self.wallet_id.account(account))
    }

    /// The transactions of the wallet, sorted by confirmation status (confirmed first) and then by
    /// block height (lowest first). `reverse_sort` reverses the sequence.
    ///
    /// Each has only the notes and coins of this wallet, so a payment from another wallet of the
    /// client is a received one. This copies the transactions of the wallet.
    pub async fn transactions(
        &self,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        let db = self.client.db().read().await;
        db.wallet_transaction_summaries(self.wallet_id, reverse_sort)
            .await
    }

    /// The wallet events of [`LightClient::wallet_events`] for this wallet, see
    /// [`Self::transactions`].
    pub async fn events(&self, sort_highest_to_lowest: bool) -> Result<WalletEvents, SummaryError> {
        let db = self.client.db().read().await;
        db.wallet_events_of(self.wallet_id, sort_highest_to_lowest)
            .await
    }

    /// A copy of the wallet as a key store, with its seed and spending keys if it has them. It has no
    /// chain data. Use [`LightWallet::to_view_only`] for a copy that cannot spend.
    pub async fn export(&self) -> Result<LightWallet, UnknownWallet> {
        self.client.db().read().await.export_wallet(self.wallet_id)
    }

    /// The unified full viewing key of an account in its ZIP 316 encoding. `import_ufvk` of another
    /// client takes it.
    pub async fn viewing_key(&self, account: zip32::AccountId) -> Result<String, KeyError> {
        let db = self.client.db().read().await;
        let keys = db
            .account_keys(self.wallet_id.account(account))
            .ok_or(KeyError::NoAccountKeys)?;
        zcash_keys::keys::UnifiedFullViewingKey::try_from(keys)?
            .encode(&db.chain_type())
            .map_err(|_| KeyError::NoViewCapability)
    }

    /// What recovers the wallet without its file: the seed phrase, the birthday and the number of
    /// accounts. `None` if the wallet has no seed.
    pub async fn recovery_info(&self) -> Result<Option<RecoveryInfo>, UnknownWallet> {
        let db = self.client.db().read().await;
        db.recovery_info_of(self.wallet_id)
    }

    /// The receivers that a new unified address of an account gets by default, or `None` if its keys
    /// can view no shielded pool.
    pub async fn default_receivers(
        &self,
        account: zip32::AccountId,
    ) -> Result<Option<ReceiverSelection>, KeyError> {
        let db = self.client.db().read().await;
        db.account_keys(self.wallet_id.account(account))
            .map(|keys| keys.default_receivers())
            .ok_or(KeyError::NoAccountKeys)
    }
}

/// One wallet of a [`LightClient`], from [`LightClient::wallet_mut`].
pub struct WalletHandleMut<'a> {
    client: &'a mut LightClient,
    wallet_id: WalletId,
}

impl WalletHandleMut<'_> {
    /// Sets the name that the user sees. The client does not use it.
    pub async fn rename(self, name: String) -> Result<(), UnknownWallet> {
        let mut db = self.client.db().write().await;
        db.rename_wallet(self.wallet_id, name)
    }

    /// Excludes the wallet from sync, or includes it again.
    ///
    /// A pause applies at once: a running sync is stopped and started again without the wallet. The
    /// data of a paused wallet stays as of [`WalletSummary::scanned_height`], and sources get no
    /// request for its transparent addresses. After a resume, sync scans the missed blocks when the
    /// other wallets are at the chain tip.
    pub async fn set_paused(self, is_paused: bool) -> Result<(), WalletChangeError<UnknownWallet>> {
        let wallet_id = self.wallet_id;
        self.client
            .change_wallets(|db| db.set_wallet_paused(wallet_id, is_paused))
            .await
    }

    /// Watches one more transparent address in a wallet without keys. A running sync is stopped and
    /// started again, and it asks for all transactions of the wallet from its birthday.
    pub async fn watch_transparent_address(
        self,
        address: &str,
    ) -> Result<(), WalletChangeError<WalletImportError>> {
        let wallet_id = self.wallet_id;
        let unmet = self.client.check_needs(true, false).await;
        unmet.map_err(|need| WalletChangeError::LightWallet(WalletImportError::Needs(need)))?;
        self.client
            .change_wallets(|db| db.watch_transparent_address(wallet_id, address))
            .await
    }

    /// Watches the post-quantum transparent receiver of one more unified address in a wallet without keys. A
    /// running sync is stopped and started again, and it scans for all receivers of the wallet.
    pub async fn watch_pq_address(
        self,
        address: &str,
    ) -> Result<(), WalletChangeError<WalletImportError>> {
        let wallet_id = self.wallet_id;
        let unmet = self.client.check_needs(false, true).await;
        unmet.map_err(|need| WalletChangeError::LightWallet(WalletImportError::Needs(need)))?;
        self.client
            .change_wallets(|db| db.watch_pq_address(wallet_id, address))
            .await
    }

    /// Derives the next ZIP 32 account of the seed of the wallet and returns its ID. A running sync
    /// is stopped and started again.
    ///
    /// `first_block` is the first block that can have a transaction of the account. Sync scans the
    /// blocks from it that the client already has. Give the block after the chain tip for an
    /// account that was never used, and no block is scanned again.
    pub async fn create_account(
        self,
        first_block: BlockHeight,
    ) -> Result<zip32::AccountId, WalletChangeError<AccountCreationError>> {
        let wallet_id = self.wallet_id;
        self.client
            .change_wallets(|db| db.create_account(wallet_id, first_block))
            .await
    }

    /// Removes the wallet with its notes, coins, addresses and the transactions that only it has. A
    /// running sync is stopped and started again. The last wallet of a client cannot be removed.
    ///
    /// The functions of the client that take a bare [`zip32::AccountId`] use the wallet
    /// [`WalletId::FIRST`]. After its removal they find no account, so use [`LightClient::wallet`]
    /// then. [`LightClient::birthday`] and [`LightClient::mnemonic_phrase`] are those of the wallet
    /// with the lowest ID.
    pub async fn remove(self) -> Result<(), WalletChangeError<WalletRemovalError>> {
        let wallet_id = self.wallet_id;
        let removed = self.client.change_wallets(|db| db.remove_wallet(wallet_id));
        removed.await?;
        let (birthday, mnemonic) = {
            let db = self.client.db().read().await;
            (db.birthday(), db.mnemonic().cloned())
        };
        self.client.wallet.birthday = birthday;
        self.client.wallet.mnemonic = mnemonic;
        Ok(())
    }
}

/// A light client of the chain: one or more wallets and the chain data that they share. Responsible for network operations such as
/// storing the indexer URI, creating gRPC clients and syncing the wallet to the blockchain.
///
/// `sync_mode` publishes the [`pepper_sync::wallet::SyncMode`] to the sync engine, which wakes on every change.
pub struct LightClient {
    sources: Arc<SourceSet>,
    strategy: Arc<dyn SyncStrategy<ChainType, WalletDb>>,
    events: Option<Arc<dyn EventReceiver>>,
    wallet: WalletMeta,
    sync_mode: watch::Sender<SyncMode>,
    sync_handle: Option<JoinHandle<Result<SyncResult, SyncError<WalletError>>>>,
    sync_events: SyncEmitter,
    changes: watch::Receiver<u64>,
    serializer: Arc<Mutex<WalletSerializer>>,
    save_state: watch::Receiver<SaveState>,
}

/// Configures the sources, the router and the sync strategy of a [`LightClient`].
pub struct LightClientBuilder {
    chain_type: ChainType,
    sources: Vec<Arc<dyn ChainSource>>,
    router: Arc<dyn Router>,
    strategy: Arc<dyn SyncStrategy<ChainType, WalletDb>>,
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

/// Reads the wallet held by `store`. `unlock` must match how the wallet was stored.
#[allow(clippy::result_large_err)]
fn read_db(
    store: &impl WalletStore,
    chain_type: ChainType,
    unlock: Unlock,
) -> Result<(WalletDb, WalletSerializer), OpenError> {
    let bytes = store.load()?.ok_or(OpenError::NotFound)?;
    let passphrase = match (unlock, encryption::is_encrypted(&bytes)) {
        (Unlock::Plaintext, false) => None,
        (Unlock::Passphrase(passphrase), true) => Some(passphrase),
        (Unlock::Plaintext, true) => return Err(OpenError::PassphraseRequired),
        (Unlock::Passphrase(_), false) => return Err(OpenError::NotEncrypted),
    };
    WalletDb::read_encrypted(bytes.as_slice(), chain_type, passphrase).map_err(|e| match e {
        WalletError::File(WalletFileError::Encryption(WalletEncryptionError::DecryptionFailed)) => {
            OpenError::DecryptionFailed
        }
        e => OpenError::Wallet(e),
    })
}

/// Writes a new wallet to `store` and makes its client.
#[allow(clippy::result_large_err)]
fn store_db(
    store: impl WalletStore,
    sources: SourceSet,
    strategy: Arc<dyn SyncStrategy<ChainType, WalletDb>>,
    events: Option<Arc<dyn EventReceiver>>,
    db: WalletDb,
    encryption: Encryption,
) -> Result<LightClient, CreateError> {
    let encryption = match encryption {
        Encryption::None => None,
        Encryption::Passphrase(config) => Some(config),
    };
    let mut serializer = WalletSerializer::new(encryption).map_err(WalletError::from)?;
    if let Some(bytes) = serializer.serialize_changes(&db)? {
        store.write(&bytes)?;
    }
    Ok(LightClient::assemble(
        store, sources, strategy, events, db, serializer,
    ))
}

/// The result of [`LightClientBuilder::merge_stores`].
pub struct MergedClient {
    /// The client with all wallets.
    pub client: LightClient,
    /// One map for each input, from the ID that a wallet had in the input to its ID in
    /// [`Self::client`].
    pub ids: Vec<BTreeMap<WalletId, WalletId>>,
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
    pub fn sync(mut self, strategy: impl SyncStrategy<ChainType, WalletDb> + 'static) -> Self {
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
        let db = WalletDb::new(chain_type, wallet_config)?;
        store_db(store, sources, self.strategy, self.events, db, encryption)
    }

    /// Stores `db` and makes its client. Fails if `store` already holds a wallet. It needs no
    /// network access.
    #[allow(clippy::result_large_err)]
    pub fn create_from_db(
        self,
        store: impl WalletStore,
        db: WalletDb,
        encryption: Encryption,
    ) -> Result<LightClient, CreateError> {
        if store.load()?.is_some() {
            return Err(CreateError::AlreadyExists);
        }
        if db.chain_type() != self.chain_type {
            return Err(CreateError::WrongChain(db.chain_type()));
        }
        let sources = source_set(self.sources, self.router, &self.events);
        store_db(store, sources, self.strategy, self.events, db, encryption)
    }

    /// Makes one client with the wallets and the scanned data of the wallet files in `inputs`,
    /// and stores it. Fails if `store` already holds a wallet. It needs no network access.
    ///
    /// `inputs` stay as they are. The wallets of the first one keep their IDs, its settings and
    /// its prices. See [`WalletDb::merge`] for the blocks that the next sync scans again.
    #[allow(clippy::result_large_err)]
    pub fn merge_stores<S: WalletStore>(
        self,
        store: impl WalletStore,
        inputs: impl IntoIterator<Item = (S, Unlock)>,
        encryption: Encryption,
    ) -> Result<MergedClient, MergeStoresError> {
        let mut dbs = Vec::new();
        for (input, (input_store, unlock)) in inputs.into_iter().enumerate() {
            let (db, _) = read_db(&input_store, self.chain_type, unlock)
                .map_err(|source| MergeStoresError::Open { input, source })?;
            dbs.push(db);
        }
        let mut dbs = dbs.into_iter();
        let first = dbs.next().ok_or(MergeStoresError::NoInputs)?;
        let Merged { db, ids } = first.merge(dbs)?;
        let client = self.create_from_db(store, db, encryption)?;
        Ok(MergedClient { client, ids })
    }

    /// Opens the wallet held by `store`. `unlock` must match how the wallet was stored.
    #[allow(clippy::result_large_err)]
    pub async fn open(
        self,
        store: impl WalletStore,
        unlock: Unlock,
    ) -> Result<LightClient, OpenError> {
        let (wallet, serializer) = read_db(&store, self.chain_type, unlock)?;
        let sources = source_set(self.sources, self.router, &self.events);

        Ok(LightClient::assemble(
            store,
            sources,
            self.strategy,
            self.events,
            wallet,
            serializer,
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
        strategy: Arc<dyn SyncStrategy<ChainType, WalletDb>>,
        events: Option<Arc<dyn EventReceiver>>,
        wallet: WalletDb,
        serializer: WalletSerializer,
    ) -> Self {
        let (sync_events, _root_receiver) =
            SyncEmitter::new(wallet.wallet_settings.sync_config.event_channel_capacity);

        let changes = wallet.subscribe_changes();
        let wallet = WalletMeta::new(wallet);
        let serializer = Arc::new(Mutex::new(serializer));
        let save_state = save::spawn(
            Arc::downgrade(&wallet.wallet_data),
            changes.clone(),
            serializer.clone(),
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
            serializer,
            save_state,
        }
    }

    /// Returns the chain type for lock-free access.
    pub fn chain_type(&self) -> ChainType {
        self.wallet.chain_type
    }

    /// The birthday of the wallet with the lowest ID, which is the wallet that the client was
    /// created with until that one is removed. It needs no lock.
    pub fn birthday(&self) -> u32 {
        u32::from(self.wallet.birthday)
    }

    /// The seed phrase of the wallet with the lowest ID, if it has one.
    /// [`WalletHandle::recovery_info`] has the seed of each wallet.
    pub fn mnemonic_phrase(&self) -> Option<String> {
        self.wallet
            .mnemonic
            .as_ref()
            .map(|m| m.phrase().to_string())
    }

    /// The lock that holds the wallets and their shared chain data. Only the tests can use it.
    #[cfg(any(test, feature = "testutils"))]
    pub fn db(&self) -> &Arc<RwLock<WalletDb>> {
        &self.wallet.wallet_data
    }

    #[cfg(not(any(test, feature = "testutils")))]
    pub(crate) fn db(&self) -> &Arc<RwLock<WalletDb>> {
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

    /// Returns a new unified address for the given `receivers` and `account_id`, adding this new unified address to
    /// the wallet. The wallet file keeps `revision` with the address.
    ///
    /// Fails for a Sapling receiver when NU8 is active at the next block, because the Sapling pool takes no new
    /// value from NU8 (ZIP 219).
    pub async fn generate_unified_address(
        &mut self,
        receivers: ReceiverSelection,
        revision: Revision,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<(UnifiedAddressId, WalletUnifiedAddress), KeyError> {
        self.db()
            .write()
            .await
            .generate_unified_address(receivers, revision, account_id)
    }

    /// Generates a new transparent address of `external` scope for the given `account_id`.
    /// The new address is added to the wallet and returned.
    ///
    /// If `enforce_no_gap` is `true`, an error is returned if the latest transparent address has not received funds.
    pub async fn generate_transparent_address(
        &mut self,
        account_id: impl Into<WalletAccountId>,
        enforce_no_gap: bool,
    ) -> Result<(TransparentAddressId, TransparentAddress), KeyError> {
        self.db()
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
        let signer = self.db().read().await.address_signer(address)?;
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
        let signer = self.db().read().await.address_signer(address)?;
        signer.sign_receive_authority(message, rand::rng())
    }

    /// The unified addresses of the wallet, each with the revision that it was generated at. Those
    /// with shielded receivers are first.
    ///
    /// From NU8, each watched post-quantum transparent receiver has its own address. To select one for a new
    /// payment, use [`Self::pq_receive_address`]. Only Revision 2 of ZIP 316 can encode it, see
    /// [`crate::wallet::keys::unified::DEFAULT_ADDRESS_REVISION`].
    pub async fn unified_addresses(
        &self,
    ) -> BTreeMap<WalletUnifiedAddressId, WalletUnifiedAddress> {
        self.db().read().await.unified_addresses()
    }

    /// Returns the wallet's transparent addresses and their derivation identifiers.
    pub async fn transparent_addresses(&self) -> BTreeMap<TransparentAddressId, String> {
        self.db().read().await.transparent_addresses()
    }

    /// The balances of an account in each pool. A bare ZIP 32 account is an account of the first
    /// wallet. For another wallet, use [`WalletHandle::balance`].
    pub async fn account_balance(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<AccountBalance, BalanceError> {
        self.db().read().await.account_balance(account_id)
    }

    /// The balance of `account_id`, or `None` if the wallet watches no receivers of the account.
    ///
    /// A wallet without a seed watches receivers only after [`Self::import_pq_receivers`].
    pub async fn pq_balance(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<Option<PqBalance>, zcash_protocol::value::BalanceError> {
        self.db().read().await.pq_balance(account_id)
    }

    /// The address for post-quantum transparent payments to `account_id`. It is always the one at key index 0,
    /// because the initial restrictions of ZIP 333 permit no other.
    ///
    /// Payments to it are publicly linked. ZIP 333 permits an app to show it again only after the
    /// user was told so and agreed. The wallet does not know when an address is shown, so the app
    /// must do this. A payment to the address also counts as shown, see
    /// [`PqReceiveAddress::is_used`].
    ///
    /// Fails before NU8, and in a wallet without a seed before [`Self::import_pq_receivers`].
    /// A payment is found only if the server has post-quantum transparent data. [`PqBalance::scanned_height`]
    /// stays below the chain tip if it has none.
    pub async fn pq_receive_address(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<PqReceiveAddress, PqKeyError> {
        self.db().write().await.pq_receive_address(account_id)
    }

    /// Encodes the watched receivers of `account_id` as a receiver list, for
    /// [`Self::import_pq_receivers`] in a wallet without the seed.
    pub async fn export_pq_receivers(
        &self,
        account_id: impl Into<WalletAccountId>,
    ) -> Result<String, PqKeyError> {
        self.db().read().await.export_pq_receivers(account_id)
    }

    /// Watches the post-quantum transparent receivers in `receiver_list` for `account_id`.
    ///
    /// The list is not a key. Only the seed derives these receivers, and a unified full viewing key
    /// cannot. The list has the receivers themselves, in a Revision 2 unified incoming viewing key
    /// as its container. Other items of the container are not used. So the wallet cannot check
    /// that the receivers belong to the account, and it watches any valid list.
    ///
    /// A later list can only add receivers. It fails with [`PqKeyError::ChangedReceiver`] if it
    /// changes one that the wallet watches. The next sync scans for new receivers from the NU8
    /// activation or the birthday.
    ///
    /// Give only a list from the wallet that has the seed of the account. To watch an unrelated address, use
    /// [`Self::import_pq_address`].
    pub async fn import_pq_receivers(
        &mut self,
        account_id: impl Into<WalletAccountId>,
        receiver_list: &str,
    ) -> Result<(), PqKeyError> {
        self.db()
            .write()
            .await
            .import_pq_receivers(account_id, receiver_list)
    }

    /// Adds the keys of `ufvk` in a new wallet, which shares the blocks, transactions and note
    /// commitment trees of the wallet. The key can be unrelated to the other keys.
    ///
    /// The wallet has one account, [`WalletId::first_account`]. The next sync scans the
    /// blocks from `birthday` that the client already has when the other wallets are at the chain
    /// tip. Until then, the notes of this wallet are not spendable, because their spends can be
    /// unknown.
    pub async fn import_ufvk(
        &mut self,
        ufvk: String,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        let wallet = LightWallet::from_ufvk(self.chain_type(), ufvk, birthday)?;
        self.import_wallet(wallet).await
    }

    /// Adds a wallet to the client. It can have a seed, a viewing key or only addresses that it
    /// watches. When the other wallets are at the chain tip, sync scans the blocks from its birthday
    /// that the client already has.
    ///
    /// A wallet with only watched addresses fails with [`WalletImportError::Needs`] if the sync
    /// settings or the sources give no data for them. The transactions of such a wallet cannot
    /// come from a block scan, so the next sync would fail too.
    pub async fn import_wallet(
        &mut self,
        wallet: LightWallet,
    ) -> Result<WalletId, WalletImportError> {
        let unmet = self.check_needs(wallet.watches_transparent(), wallet.watches_pq());
        unmet.await.map_err(WalletImportError::Needs)?;
        self.db().write().await.import_wallet(wallet)
    }

    /// [`Self::import_wallet`] of [`LightWallet::from_transparent_address`]: a wallet that watches one
    /// transparent address without a key that derives it.
    pub async fn import_transparent_address(
        &mut self,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        let wallet = LightWallet::from_transparent_address(self.chain_type(), address, birthday)?;
        self.import_wallet(wallet).await
    }

    /// The wallets of the client, in the sequence of their IDs. The first one is the wallet that the
    /// client was created with.
    pub async fn wallets(&self) -> Vec<WalletSummary> {
        self.db().read().await.wallets().collect()
    }

    /// One wallet of the client, to read its data.
    pub fn wallet(&self, wallet_id: WalletId) -> WalletHandle<'_> {
        WalletHandle {
            client: self,
            wallet_id,
        }
    }

    /// One wallet of the client, to change it.
    pub fn wallet_mut(&mut self, wallet_id: WalletId) -> WalletHandleMut<'_> {
        WalletHandleMut {
            client: self,
            wallet_id,
        }
    }

    /// Whether a wallet of the client has a spending key.
    pub async fn has_spending_keys(&self) -> bool {
        let db = self.db().read().await;
        db.accounts().any(|(_, keys)| keys.is_spending_key())
    }

    /// Scan range coverage and cumulative scanned counts, see [`pepper_sync::sync_status`]. Fails
    /// before the first sync.
    pub async fn sync_status(&self) -> Result<SyncStatus, SyncStatusError<WalletError>> {
        pepper_sync::sync_status(&*self.db().read().await).await
    }

    /// The shielded notes of one pool, of all wallets.
    pub async fn note_summaries<N>(&self, include_spent_notes: bool) -> NoteSummaries
    where
        N: NoteInterface<KeyId = KeyId> + ReceivedNote,
    {
        let db = self.db().read().await;
        db.note_summaries::<N>(include_spent_notes)
    }

    /// The transparent coins of all wallets.
    pub async fn coin_summaries(&self, include_spent_coins: bool) -> Vec<CoinSummary> {
        self.db().read().await.coin_summaries(include_spent_coins)
    }

    /// The post-quantum transparent coins of all wallets.
    pub async fn pq_coin_summaries(&self, include_spent_coins: bool) -> Vec<PqCoinSummary> {
        let db = self.db().read().await;
        db.pq_coin_summaries(include_spent_coins)
    }

    /// Refuses a wallet that the next sync would fail for, so the caller has the reason at the
    /// import. `watches_transparent` and `watches_pq` are as in [`SyncNeed::unmet`].
    async fn check_needs(
        &self,
        watches_transparent: bool,
        watches_pq: bool,
    ) -> Result<(), SyncNeed> {
        let db = self.db().read().await;
        let config = &db.wallet_settings.sync_config;
        // before NU8, no block has post-quantum transparent data and the sync asks for none
        let watches_pq = watches_pq && db.is_nu8_active();
        match SyncNeed::unmet(&self.sources, config, watches_transparent, watches_pq) {
            Some(SyncNeed::AddressDiscovery) => Err(SyncNeed::AddressDiscovery),
            // a client without sources only stores wallets, so it has no source to refuse
            Some(need) if !self.sources.sources().is_empty() => Err(need),
            _ => Ok(()),
        }
    }

    /// Makes a change that a running sync must not miss. Sync has its keys from its start, so it is
    /// stopped before the change and started again after it. The result of the stopped sync is
    /// discarded.
    async fn change_wallets<T, E>(
        &mut self,
        change: impl FnOnce(&mut WalletDb) -> Result<T, E>,
    ) -> Result<T, WalletChangeError<E>> {
        let mode = self.sync_mode();
        let was_running = matches!(mode, SyncMode::Running | SyncMode::Paused);
        if was_running {
            self.stop_sync().map_err(LightClientError::from)?;
            let _stopped = self.await_sync().await;
        }
        let changed = change(&mut *self.db().write().await);
        if was_running {
            self.sync().await?;
            if mode == SyncMode::Paused {
                self.pause_sync().map_err(LightClientError::from)?;
            }
        }
        changed.map_err(WalletChangeError::LightWallet)
    }

    /// The wallet without its seed and spending keys, as the bytes of a wallet store. A client
    /// that opens it can watch all wallets and needs no rescan.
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
        let serializer = WalletSerializer::new(encryption)?;
        serializer.serialize_view_only(&mut *self.db().write().await)
    }

    /// Watches the post-quantum transparent receiver of `address` in a new wallet, which shares the blocks and
    /// transactions of the wallet. The address can be unrelated to the other keys. Its other
    /// receivers are not watched.
    ///
    /// The wallet has one account, [`WalletId::first_account`], with its own balance and scan
    /// progress. The next sync finds the payments from the NU8 activation or `birthday`.
    pub async fn import_pq_address(
        &mut self,
        address: &str,
        birthday: BlockHeight,
    ) -> Result<WalletId, WalletImportError> {
        let wallet = LightWallet::from_pq_address(self.chain_type(), address, birthday)?;
        self.import_wallet(wallet).await
    }

    /// Returns summaries of all transactions in the wallet, sorted by confirmation status (confirmed first) and then
    /// blockheight (lowest first).
    ///
    /// `reverse_sort` will sort by unconfirmed first and then highest first.
    pub async fn transaction_summaries(
        &self,
        reverse_sort: bool,
    ) -> Result<TransactionSummaries, SummaryError> {
        self.db()
            .read()
            .await
            .transaction_summaries(reverse_sort)
            .await
    }

    /// Returns a summary of the wallet transaction with the given `txid`, or `None` if the
    /// transaction is not in the wallet.
    pub async fn transaction_summary(
        &self,
        txid: TxId,
    ) -> Result<Option<TransactionSummary>, SummaryError> {
        self.db().read().await.transaction_summary(txid)
    }

    /// The wallets that have outputs of a transaction or that spend in it. None if the client does
    /// not have the transaction.
    ///
    /// A payment between two wallets of the client has both. [`Self::transaction_summaries`] has it
    /// as a payment of the client to itself, and [`WalletHandle::transactions`] of each wallet has it
    /// as sent or received.
    pub async fn transaction_wallets(&self, txid: TxId) -> BTreeSet<WalletId> {
        self.db().read().await.transaction_wallets(txid)
    }

    /// Provides the wallet events related to this capability.
    /// Transaction-backed events group notes sent to the same receiver.
    pub async fn wallet_events(
        &self,
        sort_highest_to_lowest: bool,
    ) -> Result<WalletEvents, SummaryError> {
        self.db()
            .read()
            .await
            .wallet_events(sort_highest_to_lowest)
            .await
    }

    /// Provides wallet events with the recipient address `filter`, or a memo that contains it. A
    /// unified address matches in each revision.
    pub async fn messages_containing(
        &self,
        filter: Option<&str>,
    ) -> Result<WalletEvents, SummaryError> {
        self.db().read().await.messages_containing(filter).await
    }

    /// The total size of the memos that the wallets sent to each address.
    pub async fn do_total_memobytes_to_address(
        &self,
    ) -> Result<TotalMemoBytesToAddress, SummaryError> {
        self.db().read().await.do_total_memobytes_to_address().await
    }

    /// The number of payments that the wallets sent to each address.
    pub async fn do_total_spends_to_address(&self) -> Result<TotalSendsToAddress, SummaryError> {
        self.db().read().await.do_total_spends_to_address().await
    }

    /// The total value that each address of the wallet received. It includes spent outputs and
    /// payments from the wallet to itself, but no change in the internal scope and no failed
    /// transactions.
    pub async fn received_totals(&self) -> ReceivedTotals {
        self.db().read().await.received_totals()
    }

    /// The total value that the wallet sent to each address of others. [`Self::received_totals`]
    /// has the addresses of the wallet.
    pub async fn do_total_value_to_address(&self) -> Result<TotalValueToAddress, SummaryError> {
        self.db().read().await.do_total_value_to_address().await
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
mod merge_tests;
#[cfg(test)]
mod mock_chain_tests;
#[cfg(test)]
mod wallet_kinds_tests;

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
