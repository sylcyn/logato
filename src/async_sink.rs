//! Non-blocking background queue wrapper for any [`AuditSink`].
//!
//! Uses only `std::sync::mpsc::sync_channel` and one dedicated worker thread (zero external
//! async runtime bloat), keeping UI and main threads free of disk or network latency while
//! guaranteeing deterministic [`AsyncAuditSink::flush`] draining on shutdown.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};

use crate::domain::SignedAuditEntry;
use crate::error::LogatoError;
use crate::sinks::AuditSink;

/// Queue saturation behavior for [`AsyncAuditSink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BackpressurePolicy {
    /// Waits for queue space or reports a disconnected worker. Successful enqueueing
    /// leaves delivery pending. Check [`AsyncAuditSink::flush`] for worker errors and
    /// use the underlying sink's durability guarantees when acknowledging an event.
    #[default]
    Block,
    /// Non-blocking burst mode: drops newly arriving entries when full and increments
    /// [`AsyncAuditSink::dropped_count`].
    ///
    /// Use it only for a display. A store that misses one entry never verifies again, because a
    /// dropped entry looks the same as a deleted one.
    DropNewest,
}

enum WorkerCommand {
    Write(Box<SignedAuditEntry>),
    Flush(mpsc::Sender<()>),
}

/// Non-blocking background [`AuditSink`] decorator wrapping any inner sink (e.g., `SqliteAuditSink`).
///
/// If the inner sink fails, writing stops there and every later call returns that error. What was
/// stored stays a valid log. To continue, build a new logger with
/// [`resume_from`](crate::AuditLoggerBuilder::resume_from).
///
/// Dropping `AsyncAuditSink` automatically drains all queued entries before joining its worker thread.
pub struct AsyncAuditSink {
    tx: Mutex<Option<SyncSender<WorkerCommand>>>,
    policy: BackpressurePolicy,
    written: Arc<AtomicU64>,
    /// The first error. It stays, so everyone who had an entry accepted can learn of it.
    failed: Arc<OnceLock<LogatoError>>,
    dropped: Arc<AtomicU64>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl AsyncAuditSink {
    /// Wraps `inner` with a background queue of `capacity` entries, from 1 to 65,536.
    ///
    /// Prefer [`write_to_async`](crate::AuditLoggerBuilder::write_to_async), which also lets
    /// [`AuditLogger::close_and_flush`](crate::AuditLogger::close_and_flush) close the queue.
    pub fn new(
        inner: impl AuditSink + 'static,
        capacity: usize,
        policy: BackpressurePolicy,
    ) -> Self {
        let cap = capacity.clamp(1, 65_536);
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(cap);
        let written = Arc::new(AtomicU64::new(0));
        let worker_written = Arc::clone(&written);

        let failed = Arc::new(OnceLock::new());
        let worker_failed = Arc::clone(&failed);

        let handle = thread::spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    // Nothing is written after a failure. The next entry would leave a gap, and a log
                    // with a gap never verifies again.
                    WorkerCommand::Write(entry) if worker_failed.get().is_none() => {
                        match inner.write_entry(&entry) {
                            Ok(()) => {
                                worker_written.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                let _ = worker_failed.set(e);
                            }
                        }
                    }
                    WorkerCommand::Write(_) => {}
                    WorkerCommand::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });

        Self {
            tx: Mutex::new(Some(tx)),
            policy,
            written,
            failed,
            dropped: Arc::new(AtomicU64::new(0)),
            worker: Mutex::new(Some(handle)),
        }
    }

    /// Returns the total number of entries durably written to the wrapped sink so far.
    pub fn written_count(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Returns the number of entries dropped under [`BackpressurePolicy::DropNewest`].
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Blocks until every previously enqueued entry has been written to the wrapped sink, or returns
    /// the first background error.
    pub fn flush(&self) -> Result<(), LogatoError> {
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| LogatoError::Storage("async sink lock poisoned".to_owned()))?;
            guard.clone()
        };
        let Some(tx) = sender else {
            return self.join_worker();
        };
        let (ack_tx, ack_rx) = mpsc::channel();
        tx.send(WorkerCommand::Flush(ack_tx))
            .map_err(|_| LogatoError::Storage("async audit worker disconnected".to_owned()))?;
        ack_rx
            .recv()
            .map_err(|_| LogatoError::Storage("async audit flush interrupted".to_owned()))?;
        self.outcome()
    }

    fn outcome(&self) -> Result<(), LogatoError> {
        self.failed.get().cloned().map_or(Ok(()), Err)
    }

    /// Refuses new entries, writes every accepted one, and returns the first background error.
    pub fn close_and_flush(&self) -> Result<(), LogatoError> {
        // The worker ends when the last sender is gone. That includes a copy held by a call to
        // `write_entry` that is still running, so its entry is written too.
        drop(
            self.tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        self.join_worker()
    }

    /// Waits for the worker to end.
    fn join_worker(&self) -> Result<(), LogatoError> {
        let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        if worker.take().is_some_and(|handle| handle.join().is_err()) {
            let _ = self.failed.set(LogatoError::Storage(
                "the background audit writer panicked".to_owned(),
            ));
        }
        drop(worker);
        self.outcome()
    }
}

impl AuditSink for AsyncAuditSink {
    fn flush(&self) -> Result<(), LogatoError> {
        Self::flush(self)
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        self.outcome()?;
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| LogatoError::Storage("async sink lock poisoned".to_owned()))?;
            guard.clone()
        };
        let Some(tx) = sender else {
            return Err(LogatoError::Storage(
                "async audit sink is closed".to_owned(),
            ));
        };

        match self.policy {
            BackpressurePolicy::Block => tx
                .send(WorkerCommand::Write(Box::new(entry.clone())))
                .map_err(|_| LogatoError::Storage("async audit worker disconnected".to_owned())),
            BackpressurePolicy::DropNewest => {
                match tx.try_send(WorkerCommand::Write(Box::new(entry.clone()))) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(TrySendError::Disconnected(_)) => Err(LogatoError::Storage(
                        "async audit worker disconnected".to_owned(),
                    )),
                }
            }
        }
    }
}

impl Drop for AsyncAuditSink {
    fn drop(&mut self) {
        let _ = self.close_and_flush();
    }
}
