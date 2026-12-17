//! Sync implementations for [`crate::lightclient::LightClient`] and related types.

use std::borrow::BorrowMut;
use std::time::Duration;

use futures::FutureExt;
use pepper_sync::SyncContext;
use pepper_sync::error::{SyncError, SyncModeError, SyncRecoveryObservables};
use pepper_sync::events::SequencedSyncEvent;
use pepper_sync::wallet::SyncMode;
use tokio::time::timeout;

use crate::data::PollReport;
use crate::wallet::error::WalletError;

use super::LightClient;
use super::SyncResult;
use super::error::LightClientError;

const SYNC_START_TIMEOUT: Duration = Duration::from_secs(3);

impl LightClient {
    /// Launches a task for syncing the wallet to the latest state of the block chain, storing the handle in the
    /// `sync_handle` field.
    pub async fn sync(&mut self) -> Result<(), LightClientError> {
        if self.sync_mode() != SyncMode::NotRunning {
            return Err(LightClientError::SyncModeError(
                SyncModeError::SyncAlreadyRunning,
            ));
        }

        let chain_type = self.chain_type();
        let sync_config = self.db().read().await.wallet_settings.sync_config.clone();
        let context = SyncContext::new(
            self.sources.clone(),
            chain_type,
            self.db().clone(),
            self.sync_mode.clone(),
            sync_config,
            self.sync_events.clone(),
        );
        let sync_handle = tokio::spawn(self.strategy.run(context));
        self.sync_handle = Some(sync_handle);

        let mut sync_mode = self.sync_mode.subscribe();
        if timeout(
            SYNC_START_TIMEOUT,
            sync_mode.wait_for(|mode| *mode != SyncMode::NotRunning),
        )
        .await
        .is_err()
        {
            match self.poll_sync() {
                PollReport::Ready(sync_result) => {
                    // sync can only return an error in this context so ignore success and return errror.
                    let _ignore_sync_success = sync_result?;
                }
                PollReport::NotReady => {
                    // this error should never be reached.
                    // timeout only occurs when sync has returned an error so handle will always be ready.
                    // cleans up sync handle and sets sync mode back to 'not running'.
                    if let Some(sync_handle) = self.sync_handle.take() {
                        sync_handle.abort();
                        let _ignore_cancelled = sync_handle.await;
                    }
                    self.sync_mode.send_replace(SyncMode::NotRunning);
                    return Err(LightClientError::SyncLaunchError);
                }
                PollReport::NoHandle => {
                    // this error should never be reached.
                    // sync handle must exist in this scope.
                    return Err(LightClientError::SyncLaunchError);
                }
            }
        }

        Ok(())
    }

    /// Clear the wallet data obtained from the blockchain and launch sync from wallet birthday.
    ///
    /// If sync is already running, stops sync and waits for it to shutdown before clearing the wallet and rescanning.
    pub async fn rescan(&mut self) -> Result<(), LightClientError> {
        if self.sync_mode() != SyncMode::NotRunning {
            self.stop_sync().expect("infallible in this scope");
            let _ignore_stopped_sync_result = self.await_sync().await;
        }
        self.db().write().await.clear_all();
        self.sync().await
    }

    /// Subscribes to the live sync event stream.
    ///
    /// The subscription persists across sync sessions. On
    /// [`tokio::sync::broadcast::error::RecvError::Lagged`], reconcile against wallet state via
    /// [`pepper_sync::sync_status`] and the wallet's transactions instead of replaying the
    /// stream.
    pub fn subscribe_sync_events(&self) -> tokio::sync::broadcast::Receiver<SequencedSyncEvent> {
        self.sync_events.subscribe()
    }

    pub fn sync_mode(&self) -> SyncMode {
        *self.sync_mode.borrow()
    }

    /// Pause the sync engine, releasing the wallet lock until [`crate::lightclient::LightClient::resume_sync`] is called.
    ///
    /// Returns an error if sync is not running or paused.
    pub fn pause_sync(&self) -> Result<(), SyncModeError> {
        if self.sync_mode() != SyncMode::Running {
            return Err(SyncModeError::SyncNotRunning);
        }
        self.sync_mode.send_replace(SyncMode::Paused);

        Ok(())
    }

    /// Stop the sync engine after the next batch is scanned.
    ///
    /// Returns an error if sync is not running.
    pub fn stop_sync(&self) -> Result<(), SyncModeError> {
        if self.sync_mode() == SyncMode::NotRunning {
            return Err(SyncModeError::SyncNotRunning);
        }
        self.sync_mode.send_replace(SyncMode::Shutdown);

        Ok(())
    }

    /// Resume scanning after [`crate::lightclient::LightClient::pause_sync`] has been called.
    ///
    /// Returns an error if sync is not paused.
    pub fn resume_sync(&self) -> Result<(), SyncModeError> {
        if self.sync_mode() != SyncMode::Paused {
            return Err(SyncModeError::SyncNotPaused);
        }
        self.sync_mode.send_replace(SyncMode::Running);

        Ok(())
    }

    /// Polls the sync task, returning [`self::PollReport`].
    pub fn poll_sync(&mut self) -> PollReport<SyncResult, SyncError<WalletError>> {
        if let Some(mut sync_handle) = self.sync_handle.take() {
            if let Some(sync_result) = sync_handle.borrow_mut().now_or_never() {
                self.sync_mode.send_replace(SyncMode::NotRunning);
                PollReport::Ready(sync_result.expect("task panicked"))
            } else {
                self.sync_handle = Some(sync_handle);
                PollReport::NotReady
            }
        } else {
            self.sync_mode.send_replace(SyncMode::NotRunning);
            PollReport::NoHandle
        }
    }

    /// Awaits until sync has successfully completed or failed.
    /// Returns [`pepper_sync::sync::SyncResult`] if successful.
    /// Returns [`crate::lightclient::error::LightClientError`] on failure.
    ///
    /// Cancel safe: the sync task keeps running and its handle stays stored if this future is dropped.
    pub async fn await_sync(&mut self) -> Result<SyncResult, LightClientError> {
        let Some(sync_handle) = self.sync_handle.as_mut() else {
            self.sync_mode.send_replace(SyncMode::NotRunning);
            return Err(LightClientError::SyncNotRunning);
        };
        let sync_result = sync_handle.await.expect("task panicked");
        self.sync_handle = None;
        self.sync_mode.send_replace(SyncMode::NotRunning);
        sync_result.map_err(LightClientError::SyncError)
    }

    pub async fn sync_and_await(&mut self) -> Result<SyncResult, LightClientError> {
        self.sync().await?;
        self.await_sync().await
    }

    pub async fn rescan_and_await(&mut self) -> Result<SyncResult, LightClientError> {
        self.rescan().await?;
        self.await_sync().await
    }

    /// Polls the sync task and, if it failed, returns the recommended
    /// recovery action alongside the error description.
    ///
    /// This is the primary entry point for consumers
    /// that need to decide whether to retry, switch servers, or give up
    /// after a sync failure.
    ///
    /// Returns `None` if sync has not been launched, is still running,
    /// or completed successfully.
    pub fn poll_sync_recovery(&mut self) -> Option<(SyncRecoveryObservables, String)> {
        match self.poll_sync() {
            PollReport::Ready(Err(e)) => {
                let action = e.recovery_recommendation();
                let description = e.to_string();
                Some((action, description))
            }
            _ => None,
        }
    }
}
