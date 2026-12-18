use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc,
        atomic::{self, AtomicBool},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc},
    task::JoinSet,
};

use crate::keys::KeyringAccountId;
use chain_router::{ResponseStream, SourceError, SourceId, chain::CompactBlock};
use futures::TryStreamExt as _;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{self, BlockHeight};

use crate::{
    client::{self, BlockStream, FetchRequest},
    config::PerformanceLevel,
    engine::SyncStateOps as _,
    error::{ScanError, ServerError, SyncError},
    events::{SyncEmitter, SyncEvent},
    keys::transparent::TransparentAddressId,
    scan::get_compact_block_height,
    sync::{self, ScanPriority, ScanRange},
    wallet::{
        ScanTarget, WalletBlock,
        traits::{SyncBlocks, SyncNullifiers, SyncTransactions, SyncWallet},
        wallet_block_from_compact_block,
    },
};

use super::{
    ScanResults,
    compact_blocks::{NullifierBatcher, NullifierTask},
    scan,
};

const MAX_WORKER_POOLSIZE: usize = 2;
const MAX_BATCH_NULLIFIERS: usize = 2usize.pow(14);

const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_MSG_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const STREAM_RETRY_DELAY: Duration = Duration::from_secs(3);
const SCAN_TASK_TIMEOUT: Duration = Duration::from_secs(120);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) enum ScannerState {
    Verification,
    Scan,
    Shutdown,
}

impl ScannerState {
    fn verified(&mut self) {
        *self = ScannerState::Scan;
    }

    fn shutdown(&mut self) {
        *self = ScannerState::Shutdown;
    }
}

pub(crate) struct Scanner<P> {
    pub(crate) state: ScannerState,
    /// Signalled whenever [`Self::update`] may make progress: a batch is ready, the batcher or a
    /// worker went idle, or the wallet's scan ranges changed.
    pub(crate) wake: Arc<Notify>,
    batcher: Option<Batcher<P>>,
    workers: Vec<ScanWorker<P>>,
    tasks: JoinSet<Result<(), ServerError>>,
    unique_id: usize,
    scan_results_sender: mpsc::UnboundedSender<(ScanRange, Result<ScanResults, ScanError>)>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    consensus_parameters: P,
    ufvks: HashMap<KeyringAccountId, UnifiedFullViewingKey>,
    events: SyncEmitter,
    last_scan_plan: Vec<ScanRange>,
}

impl<P> Scanner<P>
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    pub(crate) fn new(
        consensus_parameters: P,
        scan_results_sender: mpsc::UnboundedSender<(ScanRange, Result<ScanResults, ScanError>)>,
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
        ufvks: HashMap<KeyringAccountId, UnifiedFullViewingKey>,
        events: SyncEmitter,
    ) -> Self {
        let workers: Vec<ScanWorker<P>> = Vec::with_capacity(MAX_WORKER_POOLSIZE);

        Self {
            state: ScannerState::Verification,
            wake: Arc::new(Notify::new()),
            batcher: None,
            workers,
            tasks: JoinSet::new(),
            unique_id: 0,
            scan_results_sender,
            fetch_request_sender,
            consensus_parameters,
            ufvks,
            events,
            last_scan_plan: Vec::new(),
        }
    }

    pub(crate) fn set_scan_plan(&mut self, ranges: Vec<ScanRange>) {
        self.last_scan_plan = ranges;
    }

    pub(crate) fn emit_scan_plan_if_changed<W>(&mut self, wallet: &W) -> Result<(), W::Error>
    where
        W: SyncWallet,
    {
        let ranges = wallet.get_sync_state()?.scan_ranges().to_vec();
        if ranges != self.last_scan_plan {
            self.last_scan_plan = ranges.clone();
            self.events.emit(SyncEvent::ScanPlanUpdated { ranges });
        }
        Ok(())
    }

    pub(crate) fn launch(&mut self, performance_level: PerformanceLevel) {
        let max_batch_outputs = max_batch_outputs(performance_level);

        self.spawn_batcher(max_batch_outputs);
        self.spawn_workers(max_batch_outputs);
        self.wake.notify_one();
    }

    /// Resolves when a batcher or worker task exits, surfacing its error.
    ///
    /// Before [`Self::shutdown`] only a failed batcher exits, so this is the sync loop's error
    /// signal for the scan tasks.
    pub(crate) async fn join_next(&mut self) -> Option<Result<(), ServerError>> {
        self.tasks
            .join_next()
            .await
            .map(|joined| joined.expect("scan task panicked"))
    }

    /// Stops the batcher and the workers at once. Their scan tasks in work are dropped.
    pub(crate) async fn terminate(mut self) {
        self.tasks.shutdown().await;
    }

    /// Closes the batcher's and workers' task channels and joins them as they exit.
    pub(crate) async fn shutdown(mut self) -> Result<(), ServerError> {
        tracing::debug!("Shutting down scanner");
        self.batcher = None;
        self.workers.clear();
        let joined = tokio::time::timeout(SHUTDOWN_TIMEOUT, async {
            while let Some(joined) = self.tasks.join_next().await {
                joined.expect("scan task panicked")?;
            }
            Ok::<(), ServerError>(())
        })
        .await;
        match joined {
            Ok(joined) => joined,
            Err(_) => {
                self.tasks.shutdown().await;
                Err(SourceError::Timeout("scanner shutdown timeout".into()).into())
            }
        }
    }

    /// Spawns the batcher.
    ///
    /// When the batcher is running it will wait for a scan task.
    pub(crate) fn spawn_batcher(&mut self, max_batch_outputs: usize) {
        tracing::debug!("Spawning batcher");
        let mut batcher = Batcher::new(
            self.consensus_parameters.clone(),
            self.fetch_request_sender.clone(),
        );
        batcher.run(max_batch_outputs, &mut self.tasks, self.wake.clone());
        self.batcher = Some(batcher);
    }

    /// Spawns a worker.
    ///
    /// When the worker is running it will wait for a scan task.
    pub(crate) fn spawn_worker(&mut self, max_batch_outputs: usize) {
        tracing::debug!("Spawning worker {}", self.unique_id);
        let mut worker = ScanWorker::new(
            self.unique_id,
            self.consensus_parameters.clone(),
            self.scan_results_sender.clone(),
            self.fetch_request_sender.clone(),
            self.ufvks.clone(),
            self.events.clone(),
        );
        worker.run(max_batch_outputs, &mut self.tasks, self.wake.clone());
        self.workers.push(worker);
        self.unique_id += 1;
    }

    /// Spawns the initial pool of workers.
    ///
    /// Poolsize is set by [`self::MAX_WORKER_POOLSIZE`].
    pub(crate) fn spawn_workers(&mut self, max_batch_outputs: usize) {
        for _ in 0..MAX_WORKER_POOLSIZE {
            self.spawn_worker(max_batch_outputs);
        }
    }

    /// Updates the scanner.
    ///
    /// Creates a new scan task and sends to batcher if it's idle.
    /// The batcher will stream compact blocks into the scan task, splitting the scan task when the maximum number of
    /// outputs is reached. When a scan task is ready it is stored in the batcher ready to be taken by an idle scan
    /// worker for scanning.
    /// When verification is still in progress, only scan tasks with `Verify` scan priority are created.
    /// When all ranges are scanned the scanner enters [`ScannerState::Shutdown`] and the sync loop
    /// calls [`Self::shutdown`].
    pub(crate) fn update<W>(
        &mut self,
        wallet: &mut W,
        nullifier_map_limit_exceeded: bool,
    ) -> Result<(), SyncError<W::Error>>
    where
        W: SyncWallet + SyncBlocks + SyncNullifiers + SyncTransactions,
    {
        match self.state {
            ScannerState::Verification => {
                self.update_workers();

                let sync_state = wallet.get_sync_state().map_err(SyncError::WalletError)?;
                if !sync_state
                    .scan_ranges()
                    .iter()
                    .any(|scan_range| scan_range.priority() == ScanPriority::Verify)
                {
                    if sync_state
                        .scan_ranges()
                        .iter()
                        .any(|scan_range| scan_range.priority() == ScanPriority::Scanning)
                    {
                        // the last scan ranges with `Verify` priority are currently being scanned.
                        return Ok(());
                    }
                    // verification complete, so scanning starts without waiting for another wake
                    self.state.verified();
                    self.update_batcher(wallet, nullifier_map_limit_exceeded)?;
                    return Ok(());
                }

                // scan ranges with `Verify` priority
                self.update_batcher(wallet, nullifier_map_limit_exceeded)?;
            }
            ScannerState::Scan => {
                self.update_workers();
                self.update_batcher(wallet, nullifier_map_limit_exceeded)?;
            }
            ScannerState::Shutdown => (),
        }

        Ok(())
    }

    /// Hands ready batches to idle workers until either runs out.
    fn update_workers(&mut self) {
        let batcher = self.batcher.as_mut().expect("batcher should be running");
        while let Some(worker_index) = self.workers.iter().position(|worker| !worker.is_scanning())
        {
            batcher.update_batch_store();
            let Some(batch) = batcher.batch.take() else {
                break;
            };
            // nullifier refetch batches announce nothing, mirroring the commit side where
            // refetch ranges emit no `RangeScanned`
            if let ScanBatch::Blocks(scan_task) = &batch {
                let (sapling_outputs, orchard_outputs, ironwood_outputs) =
                    scan_task.output_counts();
                self.events.emit(SyncEvent::BatchScanStarted {
                    range: scan_task.scan_range.block_range().clone(),
                    priority: scan_task.scan_range.priority(),
                    sapling_outputs,
                    orchard_outputs,
                    ironwood_outputs,
                });
            }
            self.workers[worker_index].add_batch(batch);
        }
    }

    fn update_batcher<W>(
        &mut self,
        wallet: &mut W,
        nullifier_map_limit_exceeded: bool,
    ) -> Result<(), SyncError<W::Error>>
    where
        W: SyncWallet + SyncBlocks + SyncNullifiers + SyncTransactions,
    {
        let batcher = self.batcher.as_ref().expect("batcher should be running");
        if !batcher.is_batching() {
            if let Some(scan_task) = sync::state::create_scan_task(
                &self.consensus_parameters,
                wallet,
                &self.ufvks,
                nullifier_map_limit_exceeded,
            )? {
                batcher.add_scan_task(scan_task);
            } else if wallet
                .get_sync_state()
                .map_err(SyncError::WalletError)?
                .scan_complete()
            {
                self.state.shutdown();
            }
        }

        Ok(())
    }
}

struct Batcher<P> {
    is_batching: Arc<AtomicBool>,
    batch: Option<ScanBatch>,
    consensus_parameters: P,
    scan_task_sender: Option<mpsc::Sender<ScanTask>>,
    batch_receiver: Option<mpsc::Receiver<ScanBatch>>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
}

impl<P> Batcher<P>
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    fn new(
        consensus_parameters: P,
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    ) -> Self {
        Self {
            is_batching: Arc::new(AtomicBool::new(false)),
            batch: None,
            consensus_parameters,
            scan_task_sender: None,
            batch_receiver: None,
            fetch_request_sender,
        }
    }

    /// Runs the batcher in a new tokio task.
    ///
    /// Waits for a scan task and then fetches compact blocks to form fixed output batches. The scan task is split if
    /// needed and the compact blocks are added to each scan task and sent to the scan workers for scanning.
    /// `wake` is signalled whenever a batch is ready and when the batcher goes idle.
    fn run(
        &mut self,
        max_batch_outputs: usize,
        tasks: &mut JoinSet<Result<(), ServerError>>,
        wake: Arc<Notify>,
    ) {
        let (scan_task_sender, mut scan_task_receiver) = mpsc::channel::<ScanTask>(1);
        let (batch_sender, batch_receiver) = mpsc::channel::<ScanBatch>(1);

        let is_batching = self.is_batching.clone();
        let fetch_request_sender = self.fetch_request_sender.clone();
        let consensus_parameters = self.consensus_parameters.clone();

        tasks.spawn(async move {
            // save seam blocks between scan tasks for linear scanning continuity checks
            // during non-linear scanning the wallet blocks from the scanned ranges will already be saved in the wallet
            let mut previous_task_first_block: Option<WalletBlock> = None;
            let mut previous_task_last_block: Option<WalletBlock> = None;

            while let Some(mut scan_task) = scan_task_receiver.recv().await {
                if scan_task.scan_range.priority() == ScanPriority::ScannedWithoutMapping {
                    send_nullifier_tasks(
                        fetch_request_sender.clone(),
                        NullifierBatcher::new(
                            scan_task.scan_range.block_range().clone(),
                            MAX_BATCH_NULLIFIERS,
                            scan_task.chain_height,
                        ),
                        &batch_sender,
                        &wake,
                    )
                    .await?;

                    is_batching.store(false, atomic::Ordering::Release);
                    wake.notify_one();
                    continue;
                }

                let mut retry_height = scan_task.scan_range.block_range().start;
                let mut sapling_output_count = 0;
                let mut orchard_output_count = 0;
                let mut ironwood_output_count = 0;
                let mut first_batch = true;

                let range = scan_task.scan_range.block_range().clone();
                let opened = open_stream(client::get_compact_block_range(
                    fetch_request_sender.clone(),
                    range.clone(),
                ))
                .await?;
                scan_task
                    .unverified_sources
                    .extend(opened.unverified_source);
                let mut block_stream = opened.blocks;

                loop {
                    let maybe_block = match next_block(&mut block_stream).await {
                        Err(SourceError::Timeout(_) | SourceError::Interrupted(_)) => {
                            tokio::time::sleep(STREAM_RETRY_DELAY).await;

                            let reopened = open_stream(client::get_compact_block_range(
                                fetch_request_sender.clone(),
                                retry_height..range.end,
                            ))
                            .await?;
                            scan_task
                                .unverified_sources
                                .extend(reopened.unverified_source);
                            block_stream = reopened.blocks;
                            next_block(&mut block_stream).await?
                        }
                        next => next?,
                    };

                    let Some(compact_block) = maybe_block else {
                        break;
                    };

                    if let Some(block) = previous_task_last_block.as_ref()
                        && scan_task.start_seam_block.is_none()
                        && scan_task.scan_range.block_range().start == block.block_height() + 1
                    {
                        scan_task.start_seam_block = previous_task_last_block.clone();
                    }
                    if let Some(block) = previous_task_first_block.as_ref()
                        && scan_task.end_seam_block.is_none()
                        && scan_task.scan_range.block_range().end == block.block_height()
                    {
                        scan_task.end_seam_block = previous_task_first_block.clone();
                    }
                    if first_batch {
                        previous_task_first_block = Some(
                            wallet_block_from_compact_block(
                                &consensus_parameters,
                                fetch_request_sender.clone(),
                                &compact_block,
                            )
                            .await?,
                        );
                        first_batch = false;
                    }
                    if get_compact_block_height(&compact_block)
                        == scan_task.scan_range.block_range().end - 1
                    {
                        previous_task_last_block = Some(
                            wallet_block_from_compact_block(
                                &consensus_parameters,
                                fetch_request_sender.clone(),
                                &compact_block,
                            )
                            .await?,
                        );
                    }

                    sapling_output_count += compact_block
                        .transactions
                        .iter()
                        .fold(0, |acc, transaction| acc + transaction.outputs.len());
                    orchard_output_count += compact_block
                        .transactions
                        .iter()
                        .fold(0, |acc, transaction| acc + transaction.actions.len());
                    ironwood_output_count += compact_block
                        .transactions
                        .iter()
                        .fold(0, |acc, transaction| {
                            acc + transaction.ironwood_actions.len()
                        });

                    if sapling_output_count + orchard_output_count + ironwood_output_count
                        > max_batch_outputs
                    {
                        let (full_batch, new_batch) = scan_task
                            .clone()
                            .split(
                                &consensus_parameters,
                                fetch_request_sender.clone(),
                                get_compact_block_height(&compact_block),
                            )
                            .await?;

                        let _ignore_error = batch_sender
                            .send(ScanBatch::Blocks(Box::new(full_batch)))
                            .await;
                        wake.notify_one();

                        scan_task = new_batch;
                        sapling_output_count = 0;
                        orchard_output_count = 0;
                        ironwood_output_count = 0;
                    }

                    retry_height = get_compact_block_height(&compact_block) + 1;
                    scan_task.compact_blocks.push(compact_block);
                }

                let _ignore_error = batch_sender
                    .send(ScanBatch::Blocks(Box::new(scan_task)))
                    .await;

                is_batching.store(false, atomic::Ordering::Release);
                wake.notify_one();
            }

            is_batching.store(false, atomic::Ordering::Release);

            Ok(())
        });

        self.scan_task_sender = Some(scan_task_sender);
        self.batch_receiver = Some(batch_receiver);
    }

    fn is_batching(&self) -> bool {
        self.is_batching.load(atomic::Ordering::Acquire)
    }

    fn add_scan_task(&self, scan_task: ScanTask) {
        tracing::trace!("Adding scan task to batcher:\n{:#?}", &scan_task);
        self.scan_task_sender
            .clone()
            .expect("batcher should be running")
            .try_send(scan_task)
            .expect("batcher should never be sent multiple tasks at one time");
        self.is_batching.store(true, atomic::Ordering::Release);
    }

    fn update_batch_store(&mut self) {
        let batch_receiver = self
            .batch_receiver
            .as_mut()
            .expect("batcher should be running");
        if self.batch.is_none() && !batch_receiver.is_empty() {
            self.batch = Some(
                batch_receiver
                    .try_recv()
                    .expect("channel should be non-empty!"),
            );
        }
    }
}

/// The number of outputs that ends a batch.
pub(crate) fn max_batch_outputs(performance_level: PerformanceLevel) -> usize {
    match performance_level {
        PerformanceLevel::Low => 2usize.pow(11),
        PerformanceLevel::Medium | PerformanceLevel::High => 2usize.pow(13),
        PerformanceLevel::Maximum => 2usize.pow(15),
    }
}

pub(crate) async fn open_stream<T>(
    stream_request: impl Future<Output = Result<BlockStream<T>, ServerError>>,
) -> Result<BlockStream<T>, ServerError> {
    tokio::time::timeout(STREAM_OPEN_TIMEOUT, stream_request)
        .await
        .map_err(|_| SourceError::Timeout("open stream timeout".into()))?
}

pub(crate) async fn next_block<T>(
    blocks: &mut ResponseStream<T>,
) -> Result<Option<T>, SourceError> {
    tokio::time::timeout(STREAM_MSG_TIMEOUT, blocks.try_next())
        .await
        .map_err(|_| SourceError::Timeout("stream message timeout".into()))?
}

/// Fetches the blocks that `batcher` does not have and sends its tasks.
async fn send_nullifier_tasks(
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    mut batcher: NullifierBatcher,
    batch_sender: &mpsc::Sender<ScanBatch>,
    wake: &Notify,
) -> Result<(), ServerError> {
    let open_nullifier_stream = |range| {
        open_stream(client::get_nullifier_range(
            fetch_request_sender.clone(),
            range,
        ))
    };
    let Some(range) = batcher.missing_range() else {
        return Ok(());
    };
    let mut block_stream = open_nullifier_stream(range).await?.blocks;

    while let Some(missing_range) = batcher.missing_range() {
        let maybe_block = match next_block(&mut block_stream).await {
            Err(SourceError::Timeout(_) | SourceError::Interrupted(_)) => {
                tokio::time::sleep(STREAM_RETRY_DELAY).await;

                block_stream = open_nullifier_stream(missing_range).await?.blocks;
                next_block(&mut block_stream).await?
            }
            next => next?,
        };
        let Some(block) = maybe_block else {
            break;
        };
        if let Some(full_task) = batcher.push(block)? {
            let _ignore_error = batch_sender.send(ScanBatch::Nullifiers(full_task)).await;
            wake.notify_one();
        }
    }

    let last_task = batcher.finish()?;
    let _ignore_error = batch_sender.send(ScanBatch::Nullifiers(last_task)).await;

    Ok(())
}

pub(crate) struct ScanWorker<P> {
    id: usize,
    is_scanning: Arc<AtomicBool>,
    consensus_parameters: P,
    batch_sender: Option<mpsc::Sender<ScanBatch>>,
    scan_results_sender: mpsc::UnboundedSender<(ScanRange, Result<ScanResults, ScanError>)>,
    fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
    ufvks: HashMap<KeyringAccountId, UnifiedFullViewingKey>,
    events: SyncEmitter,
}

impl<P> ScanWorker<P>
where
    P: consensus::Parameters + Sync + Send + 'static,
{
    fn new(
        id: usize,
        consensus_parameters: P,
        scan_results_sender: mpsc::UnboundedSender<(ScanRange, Result<ScanResults, ScanError>)>,
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
        ufvks: HashMap<KeyringAccountId, UnifiedFullViewingKey>,
        events: SyncEmitter,
    ) -> Self {
        Self {
            id,
            is_scanning: Arc::new(AtomicBool::new(false)),
            consensus_parameters,
            batch_sender: None,
            scan_results_sender,
            fetch_request_sender,
            ufvks,
            events,
        }
    }

    /// Runs the worker in a new tokio task.
    ///
    /// Waits for a batch and then calls [`crate::scan::scan`] or [`NullifierTask::scan`] on it.
    /// `wake` is signalled when the worker goes idle.
    fn run(
        &mut self,
        max_batch_outputs: usize,
        tasks: &mut JoinSet<Result<(), ServerError>>,
        wake: Arc<Notify>,
    ) {
        let (batch_sender, mut batch_receiver) = mpsc::channel::<ScanBatch>(1);

        let is_scanning = self.is_scanning.clone();
        let scan_results_sender = self.scan_results_sender.clone();
        let fetch_request_sender = self.fetch_request_sender.clone();
        let consensus_parameters = self.consensus_parameters.clone();
        let ufvks = self.ufvks.clone();
        let events = self.events.clone();

        tasks.spawn(async move {
            while let Some(batch) = batch_receiver.recv().await {
                let scan_task = match batch {
                    ScanBatch::Blocks(scan_task) => *scan_task,
                    ScanBatch::Nullifiers(nullifier_task) => {
                        let scan_range = nullifier_task.scan_range();
                        let scan_results = nullifier_task.scan();
                        let _ignore_error =
                            scan_results_sender.send((scan_range, Ok(scan_results)));

                        is_scanning.store(false, atomic::Ordering::Release);
                        wake.notify_one();
                        continue;
                    }
                };
                let scan_range = scan_task.scan_range.clone();

                let scan_fut = scan(
                    fetch_request_sender.clone(),
                    &consensus_parameters,
                    &ufvks,
                    scan_task,
                    max_batch_outputs,
                );

                let scan_results = match tokio::time::timeout(SCAN_TASK_TIMEOUT, scan_fut).await {
                    Ok(res) => res,
                    Err(_) => {
                        // Best-effort: maps timeout into existing error types.
                        Err(
                            ServerError::from(SourceError::Timeout("scan task timeout".into()))
                                .into(),
                        )
                    }
                };

                // scanning is done and the result now queues for the serialized commit stage.
                events.emit(SyncEvent::BatchScanCompleted {
                    range: scan_range.block_range().clone(),
                });
                let _ignore_error = scan_results_sender.send((scan_range, scan_results));

                is_scanning.store(false, atomic::Ordering::Release);
                wake.notify_one();
            }

            is_scanning.store(false, atomic::Ordering::Release);

            Ok(())
        });

        self.batch_sender = Some(batch_sender);
    }

    fn is_scanning(&self) -> bool {
        self.is_scanning.load(atomic::Ordering::Acquire)
    }

    fn add_batch(&self, batch: ScanBatch) {
        tracing::trace!("Adding batch to worker {}:\n{:#?}", self.id, &batch);
        self.batch_sender
            .clone()
            .expect("worker should be running")
            .try_send(batch)
            .expect("worker should never be sent multiple tasks at one time");
        self.is_scanning.store(true, atomic::Ordering::Release);
    }
}

/// The work of one [`ScanWorker`] run.
#[derive(Debug)]
pub(crate) enum ScanBatch {
    Blocks(Box<ScanTask>),
    Nullifiers(NullifierTask),
}

#[derive(Debug, Clone)]
pub(crate) struct ScanTask {
    pub(crate) compact_blocks: Vec<CompactBlock>,
    pub(crate) scan_range: ScanRange,
    pub(crate) start_seam_block: Option<WalletBlock>,
    pub(crate) end_seam_block: Option<WalletBlock>,
    pub(crate) scan_targets: BTreeSet<ScanTarget>,
    pub(crate) transparent_addresses: HashMap<String, TransparentAddressId>,
    // the chain height when the task was selected, which the rolling checkpoint window of each batch hangs from
    pub(crate) chain_height: BlockHeight,
    /// The sources of blocks that must be verified against the tree state.
    pub(crate) unverified_sources: Vec<SourceId>,
    /// Serialized transactions that the wallet already has and that are not confirmed.
    pub(crate) known_transactions: Arc<HashMap<TxId, Vec<u8>>>,
}

impl ScanTask {
    /// Returns the (sapling, orchard, ironwood) note commitment counts across the task's compact
    /// blocks.
    ///
    /// Matches the quantities a consumer later receives on the pairing
    /// [`crate::events::SyncEvent::RangeScanned`], which sums tree-size deltas over the same
    /// blocks.
    fn output_counts(&self) -> (u32, u32, u32) {
        self.compact_blocks
            .iter()
            .fold((0u32, 0u32, 0u32), |acc, block| {
                block
                    .transactions
                    .iter()
                    .fold(acc, |(sapling, orchard, ironwood), transaction| {
                        (
                            sapling + transaction.outputs.len() as u32,
                            orchard + transaction.actions.len() as u32,
                            ironwood + transaction.ironwood_actions.len() as u32,
                        )
                    })
            })
    }

    pub(crate) fn from_parts(
        scan_range: ScanRange,
        start_seam_block: Option<WalletBlock>,
        end_seam_block: Option<WalletBlock>,
        scan_targets: BTreeSet<ScanTarget>,
        transparent_addresses: HashMap<String, TransparentAddressId>,
        chain_height: BlockHeight,
        known_transactions: HashMap<TxId, Vec<u8>>,
    ) -> Self {
        Self {
            compact_blocks: Vec::new(),
            scan_range,
            start_seam_block,
            end_seam_block,
            scan_targets,
            transparent_addresses,
            chain_height,
            unverified_sources: Vec::new(),
            known_transactions: Arc::new(known_transactions),
        }
    }

    /// Splits a scan task into two at `block_height`.
    ///
    /// Panics if `block_height` is not contained in the scan task's block range.
    async fn split(
        self,
        consensus_parameters: &impl consensus::Parameters,
        fetch_request_sender: mpsc::UnboundedSender<FetchRequest>,
        block_height: BlockHeight,
    ) -> Result<(Self, Self), ServerError> {
        if block_height < self.scan_range.block_range().start
            && block_height > self.scan_range.block_range().end - 1
        {
            panic!("block height should be within scan tasks block range!");
        }

        let mut lower_compact_blocks = self.compact_blocks;
        let upper_compact_blocks = if let Some(index) = lower_compact_blocks
            .iter()
            .position(|block| get_compact_block_height(block) == block_height)
        {
            lower_compact_blocks.split_off(index)
        } else {
            Vec::new()
        };

        let mut lower_task_scan_targets = self.scan_targets;
        let upper_task_scan_targets = lower_task_scan_targets.split_off(&ScanTarget {
            block_height,
            txid: TxId::from_bytes([0; 32]),
            narrow_scan_area: false,
        });

        let lower_task_last_block = if let Some(block) = lower_compact_blocks.last() {
            Some(
                wallet_block_from_compact_block(
                    consensus_parameters,
                    fetch_request_sender.clone(),
                    block,
                )
                .await?,
            )
        } else {
            None
        };
        let upper_task_first_block = if let Some(block) = upper_compact_blocks.first() {
            Some(
                wallet_block_from_compact_block(
                    consensus_parameters,
                    fetch_request_sender.clone(),
                    block,
                )
                .await?,
            )
        } else {
            None
        };

        Ok((
            ScanTask {
                compact_blocks: lower_compact_blocks,
                scan_range: self
                    .scan_range
                    .truncate_end(block_height)
                    .expect("block height should be within block range"),
                start_seam_block: self.start_seam_block,
                end_seam_block: upper_task_first_block,
                scan_targets: lower_task_scan_targets,
                transparent_addresses: self.transparent_addresses.clone(),
                chain_height: self.chain_height,
                unverified_sources: self.unverified_sources.clone(),
                known_transactions: self.known_transactions.clone(),
            },
            ScanTask {
                compact_blocks: upper_compact_blocks,
                scan_range: self
                    .scan_range
                    .truncate_start(block_height)
                    .expect("block height should be within block range"),
                start_seam_block: lower_task_last_block,
                end_seam_block: self.end_seam_block,
                scan_targets: upper_task_scan_targets,
                transparent_addresses: self.transparent_addresses,
                chain_height: self.chain_height,
                unverified_sources: self.unverified_sources,
                known_transactions: self.known_transactions,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use chain_router::chain::{
        BlockHash, CompactAction, CompactBlock, CompactOutputDescription, CompactTx,
    };
    use zcash_note_encryption::EphemeralKeyBytes;
    use zcash_protocol::consensus::BlockHeight;

    use crate::sync::{ScanPriority, ScanRange};

    use super::ScanTask;

    fn compact_block(
        sapling_outputs: usize,
        orchard_actions: usize,
        ironwood_actions: usize,
    ) -> CompactBlock {
        let output = CompactOutputDescription {
            cmu: sapling_crypto::note::ExtractedNoteCommitment::from_bytes(&[0; 32]).unwrap(),
            ephemeral_key: EphemeralKeyBytes([0; 32]),
            enc_ciphertext: [0; 52],
        };
        let action = CompactAction::from_parts(
            orchard::note::Nullifier::from_bytes(&[0; 32]).unwrap(),
            orchard::note::ExtractedNoteCommitment::from_bytes(&[0; 32]).unwrap(),
            EphemeralKeyBytes([0; 32]),
            [0; 52],
        );
        CompactBlock {
            height: BlockHeight::from_u32(1),
            hash: BlockHash([0; 32]),
            prev_hash: BlockHash([0; 32]),
            time: 0,
            transactions: vec![CompactTx {
                outputs: vec![output; sapling_outputs],
                actions: vec![action.clone(); orchard_actions],
                ironwood_actions: vec![action; ironwood_actions],
                ..CompactTx::new(0, zcash_protocol::TxId::from_bytes([0; 32]))
            }],
            tree_sizes: None,
        }
    }

    #[test]
    fn output_counts_sum_over_compact_blocks() {
        let mut scan_task = ScanTask::from_parts(
            ScanRange::from_parts(
                BlockHeight::from_u32(1)..BlockHeight::from_u32(4),
                ScanPriority::Historic,
            ),
            None,
            None,
            BTreeSet::new(),
            HashMap::new(),
            BlockHeight::from_u32(3),
            HashMap::new(),
        );
        scan_task.compact_blocks = vec![
            compact_block(2, 1, 4),
            compact_block(0, 0, 0),
            compact_block(3, 5, 3),
        ];

        assert_eq!(scan_task.output_counts(), (5, 6, 7));
    }
}

#[cfg(test)]
mod nullifier_task_tests {
    use chain_router::chain::{BlockNullifiers, TxNullifiers};
    use futures::{StreamExt as _, stream};
    use proptest::prelude::*;
    use tokio::time::timeout;
    use zcash_protocol::consensus::MAIN_NETWORK;

    use super::*;

    type StreamItem = Result<BlockNullifiers, SourceError>;

    const START: u32 = 100;
    const END: u32 = 103;

    fn block_at(height: u32) -> BlockNullifiers {
        BlockNullifiers {
            height: BlockHeight::from_u32(height),
            transactions: vec![TxNullifiers {
                txid: TxId::from_bytes([1; 32]),
                sapling: vec![sapling_crypto::Nullifier([height as u8; 32])],
                orchard: Vec::new(),
                ironwood: Vec::new(),
            }],
        }
    }

    fn stream_items(heights: std::ops::Range<u32>) -> Vec<StreamItem> {
        heights.map(|height| Ok(block_at(height))).collect()
    }

    fn interrupted_error() -> SourceError {
        SourceError::Interrupted("cut".into())
    }

    fn unavailable_error() -> SourceError {
        SourceError::Unavailable("down".into())
    }

    /// The result of [`send_nullifier_tasks`] for `START..end`, the first height of each request,
    /// and the start and the end of each task.
    struct FinishedRun {
        result: Result<(), ServerError>,
        request_starts: Vec<u32>,
        task_ranges: Vec<(u32, u32)>,
    }

    impl FinishedRun {
        fn error(self) -> SourceError {
            match self.result {
                Err(ServerError::RequestFailed(error)) => error,
                other => panic!("expected a source error, found {other:?}"),
            }
        }
    }

    /// Each request takes one of `replies`. A stream stays open and silent after its items if
    /// `stays_open`.
    async fn run_with_replies(
        end: u32,
        max_nullifiers: usize,
        stays_open: bool,
        replies: Vec<Result<Vec<StreamItem>, SourceError>>,
    ) -> FinishedRun {
        let (fetch_sender, mut fetch_receiver) = mpsc::unbounded_channel();
        let (batch_sender, mut batch_receiver) = mpsc::channel(32);
        let source = async {
            let mut request_starts = Vec::new();
            let mut replies = replies.into_iter();
            while let Some(request) = fetch_receiver.recv().await {
                let FetchRequest::NullifierRange(sender, range) = request else {
                    panic!("only nullifiers are requested");
                };
                assert_eq!(u32::from(range.end), end);
                request_starts.push(u32::from(range.start));
                let reply = replies.next().expect("one request for each reply");
                let opened = reply.map(|items| {
                    let blocks = stream::iter(items);
                    BlockStream {
                        blocks: if stays_open {
                            blocks.chain(stream::pending()).boxed()
                        } else {
                            blocks.boxed()
                        },
                        unverified_source: None,
                    }
                });
                let _ = sender.send(opened.map_err(ServerError::from));
            }
            request_starts
        };
        let range = BlockHeight::from_u32(START)..BlockHeight::from_u32(end);
        let batcher = NullifierBatcher::new(range, max_nullifiers, BlockHeight::from_u32(end));
        let wake = Notify::new();
        let (result, request_starts) = tokio::join!(
            send_nullifier_tasks(fetch_sender, batcher, &batch_sender, &wake),
            source
        );

        let mut task_ranges = Vec::new();
        while let Ok(ScanBatch::Nullifiers(task)) = batch_receiver.try_recv() {
            let scan_range = task.scan_range();
            let range = scan_range.block_range();
            task_ranges.push((range.start.into(), range.end.into()));
        }
        FinishedRun {
            result,
            request_starts,
            task_ranges,
        }
    }

    proptest! {
        #[test]
        fn nullifier_stream_resumes_at_the_next_block_after_each_interruption(
            block_counts in prop::collection::vec(1u32..4, 1..6),
            max_nullifiers in 1u32..5,
            stays_open: bool,
        ) {
            let mut request_starts = Vec::new();
            let mut replies = Vec::new();
            let mut next = START;
            for block_count in block_counts {
                let mut items = stream_items(next..next + block_count);
                if !stays_open {
                    items.push(Err(interrupted_error()));
                }
                request_starts.push(next);
                replies.push(Ok(items));
                next += block_count;
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();

            let run = runtime.block_on(run_with_replies(
                next,
                max_nullifiers as usize,
                stays_open,
                replies,
            ));

            prop_assert!(run.result.is_ok());
            prop_assert_eq!(run.request_starts, request_starts);
            let task_ranges: Vec<_> = (START..next)
                .step_by(max_nullifiers as usize)
                .map(|start| (start, next.min(start + max_nullifiers)))
                .collect();
            prop_assert_eq!(run.task_ranges, task_ranges);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nullifier_stream_is_not_read_past_the_last_block() {
        for trailing_item in [
            Err(interrupted_error()),
            Err(unavailable_error()),
            Ok(block_at(END - 1)),
            Ok(block_at(END)),
        ] {
            let mut items = stream_items(START..END);
            items.push(trailing_item);

            let run = run_with_replies(END, 10, false, vec![Ok(items)]).await;
            assert!(run.result.is_ok());
            assert_eq!(run.request_starts, [START]);
            assert_eq!(run.task_ranges, [(START, END)]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn missing_or_unordered_nullifier_blocks_are_rejected() {
        for heights in [
            vec![],
            vec![START],
            vec![START + 1],
            vec![START - 1, START, START + 1, START + 2],
            vec![START, START, START + 1, START + 2],
            vec![START, START + 2],
            vec![START, START + 2, START + 1],
        ] {
            let items = heights.iter().map(|height| Ok(block_at(*height))).collect();

            let run = run_with_replies(END, 10, false, vec![Ok(items)]).await;
            assert_eq!(run.task_ranges, []);
            assert!(
                matches!(run.error(), SourceError::InvalidData(_)),
                "{heights:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nullifier_stream_error_is_returned() {
        let refused = run_with_replies(END, 10, false, vec![Err(unavailable_error())]).await;
        assert_eq!(refused.error(), unavailable_error());

        let items = vec![Ok(block_at(START)), Err(unavailable_error())];
        let failed = run_with_replies(END, 10, false, vec![Ok(items)]).await;
        assert_eq!(failed.error(), unavailable_error());

        let interrupted_reply = || Ok(vec![Err(interrupted_error())]);
        let stalled = run_with_replies(
            END,
            10,
            false,
            vec![interrupted_reply(), interrupted_reply()],
        )
        .await;
        assert_eq!(stalled.request_starts, [START, START]);
        assert_eq!(stalled.error(), interrupted_error());

        let silent = run_with_replies(END, 10, true, vec![Ok(vec![]), Ok(vec![])]).await;
        assert!(matches!(silent.error(), SourceError::Timeout(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn nullifier_request_without_a_reply_fails() {
        let run = |fetch_sender| async move {
            let range = BlockHeight::from_u32(START)..BlockHeight::from_u32(END);
            let batcher = NullifierBatcher::new(range, 10, BlockHeight::from_u32(END));
            let (batch_sender, _batch_receiver) = mpsc::channel(1);
            send_nullifier_tasks(fetch_sender, batcher, &batch_sender, &Notify::new()).await
        };

        let (fetch_sender, _fetch_receiver) = mpsc::unbounded_channel();
        assert!(matches!(
            run(fetch_sender).await,
            Err(ServerError::RequestFailed(SourceError::Timeout(_)))
        ));

        let (fetch_sender, fetch_receiver) = mpsc::unbounded_channel();
        drop(fetch_receiver);
        assert!(matches!(
            run(fetch_sender).await,
            Err(ServerError::FetcherDropped)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn nullifier_scan_emits_no_events() {
        let mut tasks = JoinSet::new();
        let (fetch_sender, mut fetch_receiver) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let scan_range = ScanRange::from_parts(
            BlockHeight::from_u32(START)..BlockHeight::from_u32(END),
            ScanPriority::ScannedWithoutMapping,
        );
        let mut batcher = Batcher::new(MAIN_NETWORK, fetch_sender.clone());
        batcher.run(1, &mut tasks, wake.clone());
        batcher.add_scan_task(ScanTask::from_parts(
            scan_range.clone(),
            None,
            None,
            BTreeSet::new(),
            HashMap::new(),
            BlockHeight::from_u32(END),
            HashMap::new(),
        ));
        let Some(FetchRequest::NullifierRange(reply, _)) = fetch_receiver.recv().await else {
            panic!("only nullifiers are requested");
        };
        let _ = reply.send(Ok(BlockStream {
            blocks: stream::iter(stream_items(START..END)).boxed(),
            unverified_source: None,
        }));
        timeout(STREAM_OPEN_TIMEOUT, wake.notified()).await.unwrap();
        assert!(!batcher.is_batching());
        batcher.update_batch_store();

        let (results_sender, mut results_receiver) = mpsc::unbounded_channel();
        let (events, mut event_receiver) = SyncEmitter::new(8);
        let mut worker = ScanWorker::new(
            0,
            MAIN_NETWORK,
            results_sender,
            fetch_sender,
            HashMap::new(),
            events,
        );
        worker.run(1, &mut tasks, wake.clone());
        worker.add_batch(batcher.batch.take().unwrap());
        timeout(SCAN_TASK_TIMEOUT, wake.notified()).await.unwrap();

        assert!(!worker.is_scanning());
        let (scanned_range, scan_results) = results_receiver.try_recv().unwrap();
        assert_eq!(scanned_range, scan_range);
        assert_eq!(scan_results.unwrap().nullifiers.sapling.len(), 3);
        assert!(event_receiver.try_recv().is_err());
    }
}
