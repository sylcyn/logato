//! Non-blocking background queue wrapper for any [`AuditSink`].
//!
//! Uses only `std::sync::mpsc::sync_channel` and one dedicated worker thread (zero external
//! async runtime bloat), keeping UI and main threads free of disk or network latency while
//! guaranteeing deterministic [`AsyncAuditSink::flush`] draining on shutdown.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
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
    Flush(mpsc::Sender<Result<(), LogatoError>>),
}

/// Non-blocking background [`AuditSink`] decorator wrapping any inner sink (e.g., `SqliteAuditSink`).
///
/// Dropping `AsyncAuditSink` automatically drains all queued entries before joining its worker thread.
pub struct AsyncAuditSink {
    tx: Mutex<Option<SyncSender<WorkerCommand>>>,
    policy: BackpressurePolicy,
    written: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    worker: Mutex<Option<JoinHandle<Result<(), LogatoError>>>>,
}

impl AsyncAuditSink {
    /// Wraps `inner` with a bounded background queue of `capacity` entries (`>= 1`).
    pub fn new(inner: Arc<dyn AuditSink>, capacity: usize, policy: BackpressurePolicy) -> Self {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(cap);
        let written = Arc::new(AtomicU64::new(0));
        let worker_written = Arc::clone(&written);

        let handle = thread::spawn(move || {
            // The first failure since the last flush. Later ones usually follow from it.
            let mut failed = Ok(());
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WorkerCommand::Write(entry) => match inner.write_entry(&entry) {
                        Ok(()) => {
                            worker_written.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => failed = failed.and(Err(e)),
                    },
                    WorkerCommand::Flush(ack) => {
                        let _ = ack.send(std::mem::replace(&mut failed, Ok(())));
                    }
                }
            }
            failed
        });

        Self {
            tx: Mutex::new(Some(tx)),
            policy,
            written,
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

    /// Blocks until every previously enqueued entry has been written to the wrapped sink,
    /// surfacing any background sink error.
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
            .map_err(|_| LogatoError::Storage("async audit flush interrupted".to_owned()))?
    }

    /// Refuses new entries, writes every accepted one, and returns the first background error that
    /// was not reported yet.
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

    /// Waits for the worker to end. Only the first caller gets its error.
    fn join_worker(&self) -> Result<(), LogatoError> {
        let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        worker.take().map_or(Ok(()), |handle| {
            handle.join().unwrap_or_else(|_| {
                Err(LogatoError::Storage(
                    "the background audit writer panicked".to_owned(),
                ))
            })
        })
    }
}

impl AuditSink for AsyncAuditSink {
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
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
