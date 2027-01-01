//! Pluggable [`AuditSink`]s, hot storage adapters (`MemoryAuditSink`, optional
//! `SqliteAuditSink`), cold bundle storage (`ColdBundleStore`), and [`ConsoleAuditSink`].

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{Arc, RwLock};

use crate::domain::{
    AuditBundle, AuditCheckpoint, AuditPayloadMode, AuditSeverity, PrunedRangeSummary,
    SignedAuditEntry,
};
use crate::error::LogatoError;
use crate::id::LogId;

/// Pluggable sink receiving every signed audit entry produced by [`crate::AuditLogger`].
///
/// ```
/// use std::sync::mpsc;
///
/// use logato::{
///     AuditLogger, AuditSink, EncryptionKey, LogId, LogatoError, SignedAuditEntry, SigningKey,
/// };
///
/// /// Passes entries to another part of the program, such as an uploader.
/// struct Forward(mpsc::Sender<Vec<u8>>);
///
/// impl AuditSink for Forward {
///     fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
///         self.0
///             .send(entry.to_canonical_bytes()?)
///             .map_err(|e| LogatoError::Storage(e.to_string()))
///     }
/// }
///
/// # fn main() -> Result<(), LogatoError> {
/// let (sender, receiver) = mpsc::channel();
/// let logger = AuditLogger::builder(LogId::named("my-app"), SigningKey::generate()?)
///     .encrypted_with(EncryptionKey::generate()?)
///     .write_to(Forward(sender))
///     .build()?;
/// logger.info("worker.started")?;
///
/// let received = receiver.try_iter().next().ok_or(LogatoError::InvalidEncoding)?;
/// assert_eq!(SignedAuditEntry::from_canonical_bytes(&received)?.seq, 1);
/// drop(receiver);
/// assert!(logger.info("worker.stopped").is_err());
/// # Ok(())
/// # }
/// ```
pub trait AuditSink: Send + Sync {
    /// Return `true` if this sink stores entries and an entry is safely stored when
    /// [`Self::write_entry`] succeeds. Return `false` for displays and background queues.
    ///
    /// A logger writes to these sinks first. If none of them keeps an entry, it was not recorded, even
    /// if a display could have shown it.
    fn acknowledges_delivery(&self) -> bool {
        false
    }

    /// Persists or emits one newly signed [`SignedAuditEntry`].
    ///
    /// The logger waits for this call. Recording to the same logger from here never returns.
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError>;

    /// Waits until every accepted entry has been handled. Only sinks that work in the background
    /// need this.
    fn flush(&self) -> Result<(), LogatoError> {
        Ok(())
    }
}

/// Lets a program keep using a sink, for example to search it, after giving a clone to a logger.
impl<S: AuditSink + ?Sized> AuditSink for Arc<S> {
    fn acknowledges_delivery(&self) -> bool {
        (**self).acknowledges_delivery()
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        (**self).write_entry(entry)
    }

    fn flush(&self) -> Result<(), LogatoError> {
        (**self).flush()
    }
}

impl<S: HotAuditStore + ?Sized> HotAuditStore for Arc<S> {
    fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
        (**self).latest_tip(log_id)
    }

    fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        (**self).list_entries(log_id)
    }

    fn delete_entries_up_to(&self, log_id: LogId, up_to_seq: u64) -> Result<usize, LogatoError> {
        (**self).delete_entries_up_to(log_id, up_to_seq)
    }

    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), LogatoError> {
        (**self).save_checkpoint(checkpoint)
    }

    fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError> {
        (**self).latest_checkpoint(log_id)
    }

    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), LogatoError> {
        (**self).save_pruned_summary(summary)
    }

    fn list_pruned_summaries(&self, log_id: LogId) -> Result<Vec<PrunedRangeSummary>, LogatoError> {
        (**self).list_pruned_summaries(log_id)
    }

    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, LogatoError> {
        (**self).commit_checkpoint(checkpoint)
    }

    fn list_entries_range(
        &self,
        log_id: LogId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        (**self).list_entries_range(log_id, from_seq, to_seq, descending, limit)
    }
}

/// Queryable, compactable audit storage implemented by [`MemoryAuditSink`].
#[cfg_attr(
    feature = "sqlite",
    doc = "The `sqlite` feature also provides [`crate::SqliteAuditSink`]."
)]
pub trait HotAuditStore: AuditSink {
    /// Returns the latest `(seq, entry_hash)` tip for `(log_id)` (`(0, [0; 32])` if empty).
    fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError>;
    /// Lists all active hot entries for `(log_id)` ordered by `seq ASC`.
    fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError>;
    /// Deletes hot entries with `seq <= up_to_seq` after they have been archived into cold bundles.
    fn delete_entries_up_to(&self, log_id: LogId, up_to_seq: u64) -> Result<usize, LogatoError>;
    /// Persists the latest signed compaction [`AuditCheckpoint`]. Must fail if the stored one
    /// already covers more entries.
    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), LogatoError>;
    /// Retrieves the latest signed compaction [`AuditCheckpoint`] for `(log_id)`.
    fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError>;
    /// Persists a signed [`PrunedRangeSummary`] attestation created by opt-in range thinning.
    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), LogatoError>;
    /// Lists all signed [`PrunedRangeSummary`] attestations for `(log_id)`.
    fn list_pruned_summaries(&self, log_id: LogId) -> Result<Vec<PrunedRangeSummary>, LogatoError>;

    /// Persists `checkpoint` and deletes every hot entry with `seq <= checkpoint.end_seq` as one
    /// atomic step, returning the number of entries deleted.
    ///
    /// The provided implementation performs the two writes one after the other and is therefore
    /// not crash-atomic; stores backed by a transactional engine should override it.
    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, LogatoError> {
        self.save_checkpoint(checkpoint)?;
        self.delete_entries_up_to(checkpoint.log_id, checkpoint.end_seq)
    }

    /// Lists at most `limit` hot entries with `from_seq <= seq <= to_seq`, ordered by `seq`
    /// ascending, or descending when `descending` is set.
    ///
    /// The provided implementation filters [`Self::list_entries`]; stores that can range over
    /// `seq` directly should override it.
    fn list_entries_range(
        &self,
        log_id: LogId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        let in_range = self
            .list_entries(log_id)?
            .into_iter()
            .filter(|e| e.seq >= from_seq && e.seq <= to_seq);
        Ok(if descending {
            in_range.rev().take(limit).collect()
        } else {
            in_range.take(limit).collect()
        })
    }
}

/// Pluggable cold-archive store holding compacted weekly/monthly [`AuditBundle`]s.
pub trait ColdBundleStore: Send + Sync {
    /// Stores an immutable cold [`AuditBundle`].
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), LogatoError>;
    /// Lists all cold [`AuditBundle`]s for `(log_id)` ordered by `from_seq ASC`.
    ///
    /// The returned bundles are **unverified**: they are whatever the archive currently holds.
    /// Call [`AuditBundle::verify_with`] on each one, or use
    /// [`crate::retention::load_verified_bundles`], before trusting any field.
    fn list_bundles(&self, log_id: LogId) -> Result<Vec<AuditBundle>, LogatoError>;
    /// Like [`Self::list_bundles`], but skips archive items that cannot be read as a bundle instead
    /// of failing, returning the (still unverified) readable bundles together with the number of
    /// items skipped. A skipped item cannot be attributed to a log, so it is counted for every
    /// `(log_id)`.
    fn list_readable_bundles(
        &self,
        log_id: LogId,
    ) -> Result<(Vec<AuditBundle>, usize), LogatoError> {
        Ok((self.list_bundles(log_id)?, 0))
    }
    /// Permanently deletes a cold [`AuditBundle`] by its `bundle_hash`.
    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, LogatoError>;
}

#[derive(Default)]
struct MemoryHotState {
    entries: BTreeMap<(LogId, u64), SignedAuditEntry>,
    checkpoints: BTreeMap<LogId, AuditCheckpoint>,
    pruned: BTreeMap<LogId, Vec<PrunedRangeSummary>>,
}

impl MemoryHotState {
    fn set_checkpoint(&mut self, new: &AuditCheckpoint) -> Result<(), LogatoError> {
        if self
            .checkpoints
            .get(&new.log_id)
            .is_some_and(|old| old.end_seq > new.end_seq)
        {
            return Err(stale_checkpoint());
        }
        self.checkpoints.insert(new.log_id, new.clone());
        Ok(())
    }
}

fn stale_entry(seq: u64) -> LogatoError {
    LogatoError::ChainIntegrityViolation(format!(
        "entry {seq} was already written: the log is open somewhere else"
    ))
}

fn stale_checkpoint() -> LogatoError {
    LogatoError::Storage("another compaction of this log finished first".to_owned())
}

/// Thread-safe in-memory [`HotAuditStore`] & [`AuditSink`] (works on native and `wasm32`).
#[derive(Default)]
pub struct MemoryAuditSink {
    state: RwLock<MemoryHotState>,
}

impl MemoryAuditSink {
    /// Creates an empty in-memory audit sink.
    pub fn new() -> Self {
        Self::default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn acknowledges_delivery(&self) -> bool {
        true
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        let key = (entry.log_id, entry.seq);
        if s.entries.contains_key(&key) {
            return Err(stale_entry(entry.seq));
        }
        if s.checkpoints
            .get(&entry.log_id)
            .is_some_and(|cp| entry.seq <= cp.end_seq)
        {
            return Err(stale_entry(entry.seq));
        }
        s.entries.insert(key, entry.clone());
        Ok(())
    }
}

impl HotAuditStore for MemoryAuditSink {
    fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
        let s = self
            .state
            .read()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        if let Some(last) = s
            .entries
            .iter()
            .rev()
            .find(|((log, _), _)| *log == log_id)
            .map(|(_, e)| e)
        {
            return Ok((last.seq, last.entry_hash));
        }
        if let Some(cp) = s.checkpoints.get(&(log_id)) {
            return Ok((cp.end_seq, cp.end_hash));
        }
        Ok((0, [0u8; 32]))
    }

    fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        let s = self
            .state
            .read()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.entries
            .iter()
            .filter(|((log, _), _)| *log == log_id)
            .map(|(_, e)| e.clone())
            .collect())
    }

    fn delete_entries_up_to(&self, log_id: LogId, up_to_seq: u64) -> Result<usize, LogatoError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        let before = s.entries.len();
        s.entries
            .retain(|(log, seq), _| !(*log == log_id && *seq <= up_to_seq));
        Ok(before - s.entries.len())
    }

    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), LogatoError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        s.set_checkpoint(checkpoint)?;
        Ok(())
    }

    fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError> {
        let s = self
            .state
            .read()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.checkpoints.get(&(log_id)).cloned())
    }

    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), LogatoError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        s.pruned
            .entry(summary.log_id)
            .or_default()
            .push(summary.clone());
        Ok(())
    }

    fn list_pruned_summaries(&self, log_id: LogId) -> Result<Vec<PrunedRangeSummary>, LogatoError> {
        let s = self
            .state
            .read()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.pruned.get(&(log_id)).cloned().unwrap_or_default())
    }

    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, LogatoError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        let (log_id, end_seq) = (checkpoint.log_id, checkpoint.end_seq);
        s.set_checkpoint(checkpoint)?;
        let before = s.entries.len();
        s.entries
            .retain(|(log, seq), _| !(*log == log_id && *seq <= end_seq));
        Ok(before - s.entries.len())
    }

    fn list_entries_range(
        &self,
        log_id: LogId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        if from_seq > to_seq {
            return Ok(Vec::new());
        }
        let s = self
            .state
            .read()
            .map_err(|_| LogatoError::Storage("audit memory lock poisoned".to_owned()))?;
        let range = s
            .entries
            .range((log_id, from_seq)..=(log_id, to_seq))
            .map(|(_, e)| e.clone());
        Ok(if descending {
            range.rev().take(limit).collect()
        } else {
            range.take(limit).collect()
        })
    }
}

/// Thread-safe in-memory [`ColdBundleStore`] holding compacted archival [`AuditBundle`]s.
#[derive(Default)]
pub struct MemoryColdBundleStore {
    bundles: RwLock<BTreeMap<[u8; 32], AuditBundle>>,
}

impl MemoryColdBundleStore {
    /// Creates an empty in-memory cold bundle store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ColdBundleStore for MemoryColdBundleStore {
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), LogatoError> {
        let mut map = self
            .bundles
            .write()
            .map_err(|_| LogatoError::Storage("cold bundle lock poisoned".to_owned()))?;
        map.insert(bundle.bundle_hash, bundle.clone());
        Ok(())
    }

    fn list_bundles(&self, log_id: LogId) -> Result<Vec<AuditBundle>, LogatoError> {
        let map = self
            .bundles
            .read()
            .map_err(|_| LogatoError::Storage("cold bundle lock poisoned".to_owned()))?;
        let mut out: Vec<AuditBundle> = map
            .values()
            .filter(|b| b.log_id == log_id)
            .cloned()
            .collect();
        out.sort_by_key(|b| b.from_seq);
        Ok(out)
    }

    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, LogatoError> {
        let mut map = self
            .bundles
            .write()
            .map_err(|_| LogatoError::Storage("cold bundle lock poisoned".to_owned()))?;
        Ok(map.remove(&bundle_hash).is_some())
    }
}

/// The largest archive file that is written or read.
#[cfg(not(target_arch = "wasm32"))]
const MAX_BUNDLE_FILE: u64 = 256 * 1024 * 1024;

/// Disk-backed [`ColdBundleStore`] writing immutable canonical `.lgbd` archive files atomically
/// with owner-only OS permissions into a dedicated local directory.
#[cfg(not(target_arch = "wasm32"))]
pub struct FileColdBundleStore {
    dir: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileColdBundleStore {
    /// Opens a cold-bundle archive directory at `dir`. If it is missing, creates one that only the
    /// current user can read.
    pub fn open_dir(dir: impl AsRef<std::path::Path>) -> Result<Self, LogatoError> {
        let path = dir.as_ref().to_path_buf();
        crate::files::create_private_dirs(&path)
            .map_err(|e| LogatoError::Storage(format!("create cold bundle dir failed: {e}")))?;
        Ok(Self { dir: path })
    }

    /// Returns the root archive directory path.
    pub fn directory(&self) -> &std::path::Path {
        &self.dir
    }

    fn bundle_path(&self, bundle_hash: &[u8; 32]) -> std::path::PathBuf {
        let mut hex = String::with_capacity(64);
        for b in bundle_hash {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.dir.join(format!("bundle_{hex}.lgbd"))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl FileColdBundleStore {
    fn scan_bundles(
        &self,
        log_id: LogId,
        skip_unreadable: bool,
    ) -> Result<(Vec<AuditBundle>, usize), LogatoError> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| LogatoError::Storage(format!("read cold bundle dir failed: {e}")))?;
        let mut out = Vec::new();
        let mut skipped = 0usize;
        for entry in entries {
            let entry = entry.map_err(|e| {
                LogatoError::Storage(format!("iterate cold bundle dir failed: {e}"))
            })?;
            if entry.path().extension().and_then(|s| s.to_str()) != Some("lgbd") {
                continue;
            }
            let bundle = match self.read_bundle(&entry) {
                Ok(bundle) => bundle,
                Err(_) if skip_unreadable => {
                    skipped += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if bundle.log_id == log_id {
                out.push(bundle);
            }
        }
        out.sort_by_key(|b| b.from_seq);
        Ok((out, skipped))
    }

    fn read_bundle(&self, entry: &std::fs::DirEntry) -> Result<AuditBundle, LogatoError> {
        use std::io::Read as _;
        let failed =
            |e: std::io::Error| LogatoError::Storage(format!("read cold bundle file failed: {e}"));
        let refused = |why: &str| LogatoError::Storage(format!("cold bundle file {why}"));
        // A link is refused too: deleting it would leave the bundle itself behind.
        if !entry.file_type().map_err(failed)?.is_file() {
            return Err(refused("is not a regular file"));
        }
        let path = entry.path();
        let file = std::fs::File::open(&path).map_err(failed)?;
        if file.metadata().map_err(failed)?.len() > MAX_BUNDLE_FILE {
            return Err(refused("is too large"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BUNDLE_FILE)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        let bundle = AuditBundle::from_canonical_bytes(&bytes)?;
        // `delete_bundle` finds a file by its name.
        if path != self.bundle_path(&bundle.bundle_hash) {
            return Err(refused("does not have the name of its bundle"));
        }
        Ok(bundle)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ColdBundleStore for FileColdBundleStore {
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), LogatoError> {
        let bytes = bundle.to_canonical_bytes()?;
        if bytes.len() as u64 > MAX_BUNDLE_FILE {
            return Err(LogatoError::Storage(
                "the cold bundle is too large to read back".to_owned(),
            ));
        }
        let final_path = self.bundle_path(&bundle.bundle_hash);
        crate::files::write_owner_only_file(&final_path, &bytes)
            .map_err(|e| LogatoError::Storage(format!("write cold bundle file failed: {e}")))?;
        Ok(())
    }

    fn list_bundles(&self, log_id: LogId) -> Result<Vec<AuditBundle>, LogatoError> {
        Ok(self.scan_bundles(log_id, false)?.0)
    }

    fn list_readable_bundles(
        &self,
        log_id: LogId,
    ) -> Result<(Vec<AuditBundle>, usize), LogatoError> {
        self.scan_bundles(log_id, true)
    }

    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, LogatoError> {
        let path = self.bundle_path(&bundle_hash);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(LogatoError::Storage(format!(
                "delete cold bundle file failed: {e}"
            ))),
        }
    }
}

/// Formatted console/line sink that automatically redacts encrypted payloads and
/// prints decoded action names when operating in explicit plaintext opt-in mode.
pub struct ConsoleAuditSink {
    sink_fn: Box<dyn Fn(&str) + Send + Sync>,
    min_severity: AuditSeverity,
}

impl ConsoleAuditSink {
    /// Creates a sink printing formatted audit lines to standard output.
    pub fn stdout() -> Self {
        Self {
            // `println!` would panic, and stop the log, when nobody reads the output any more.
            sink_fn: Box::new(|line| {
                let _ = writeln!(std::io::stdout().lock(), "{line}");
            }),
            min_severity: AuditSeverity::Debug,
        }
    }

    /// Creates a sink delivering formatted audit lines to a custom callback (e.g., file or test buffer).
    pub fn with_writer<F>(writer: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            sink_fn: Box::new(writer),
            min_severity: AuditSeverity::Debug,
        }
    }

    /// Shows only entries of at least this severity. Everything the logger records is shown by
    /// default.
    ///
    /// Only a display can leave entries out. A store that does fails verification, because a
    /// missing entry looks like a deleted one.
    #[must_use]
    pub const fn minimum_severity(mut self, level: AuditSeverity) -> Self {
        self.min_severity = level;
        self
    }
}

impl AuditSink for ConsoleAuditSink {
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        if entry.severity < self.min_severity {
            return Ok(());
        }
        let detail = match entry.payload_mode {
            AuditPayloadMode::Encrypted => {
                format!("<encrypted {} bytes>", entry.payload_bytes.len())
            }
            AuditPayloadMode::PlaintextOptIn => entry.open_event(None).map_or_else(
                |_| "<invalid plaintext>".to_owned(),
                // An action must not be able to add lines or control the terminal.
                |ev| ev.action.escape_debug().to_string(),
            ),
        };
        let line = format!(
            "[LOGATO seq={} ts={} sev={:?} signer={}] {}",
            entry.seq, entry.timestamp_ms, entry.severity, entry.signer_key_id, detail
        );
        (self.sink_fn)(&line);
        Ok(())
    }
}

/// SQLite storage.
#[cfg(feature = "sqlite")]
pub mod sqlite {
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, TransactionBehavior, params};

    use crate::crypto::hash;
    use crate::id::KeyId;

    use super::{
        AuditCheckpoint, AuditSink, HotAuditStore, LogId, LogatoError, PrunedRangeSummary,
        SignedAuditEntry, stale_checkpoint, stale_entry,
    };

    /// SQLite connection that the application can share with the log.
    pub type SharedSqliteConnection = Arc<Mutex<Connection>>;

    const SCHEMA: &str = "
CREATE TABLE logato_audit_entries (
    log_id BLOB NOT NULL,
    seq INTEGER NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    entry_blob BLOB NOT NULL,
    PRIMARY KEY (log_id, seq)
);
CREATE TABLE logato_audit_checkpoints (
    log_id BLOB NOT NULL PRIMARY KEY,
    end_seq INTEGER NOT NULL,
    end_hash BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    bundle_hash BLOB,
    signer_key_id BLOB NOT NULL,
    signature BLOB NOT NULL
);
CREATE TABLE logato_pruned_ranges (
    log_id BLOB NOT NULL,
    from_seq INTEGER NOT NULL,
    to_seq INTEGER NOT NULL,
    prev_hash BLOB NOT NULL,
    end_hash BLOB NOT NULL,
    entry_count INTEGER NOT NULL,
    bundle_hash BLOB NOT NULL,
    pruned_at_ms INTEGER NOT NULL,
    signer_key_id BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (log_id, from_seq)
);";

    const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

    fn enable_secure_delete(conn: &Connection) -> Result<(), LogatoError> {
        let mode: i64 = conn
            .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
            .map_err(|e| LogatoError::Storage(format!("enabling secure_delete failed: {e}")))?;
        if mode == 1 {
            Ok(())
        } else {
            Err(LogatoError::Storage(format!(
                "secure_delete not enabled (sqlite reported mode {mode})"
            )))
        }
    }

    /// Settings for a connection that belongs to the log alone. `FULL` keeps an entry that was
    /// reported as written even if the power fails right after. Apple systems also need `fullfsync`
    /// for that. Others ignore it.
    fn configure(conn: &Connection) -> Result<(), LogatoError> {
        let started = Instant::now();
        loop {
            // Switching to WAL can fail at once, without waiting, while another process does the
            // same to a new file.
            match conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
                 PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON;",
            ) {
                Err(e)
                    if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
                        && started.elapsed() < BUSY_TIMEOUT =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                done => return done.map_err(map_err),
            }
        }
    }

    /// Reads the columns `seq` and `entry_blob`.
    fn entry(log_id: LogId, row: &Row<'_>) -> Result<SignedAuditEntry, LogatoError> {
        let seq = row.get(0).map_err(map_err)?;
        let blob: Vec<u8> = row.get(1).map_err(map_err)?;
        SignedAuditEntry::from_row(log_id, seq, &blob)
    }

    fn create_tables(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch("CREATE TABLE logato_schema (checksum BLOB NOT NULL);")?;
        conn.execute_batch(SCHEMA)
    }

    /// Everything in the database that names the log's tables: the tables themselves, and indexes, views
    /// and triggers that were added. The SQL decides what these do, so their other columns do not count.
    fn definitions(conn: &Connection) -> rusqlite::Result<Vec<String>> {
        conn.prepare(
            "SELECT sql FROM sqlite_schema WHERE instr(lower(sql), 'logato_') > 0 ORDER BY sql",
        )?
        .query_map([], |row| row.get(0))?
        .collect()
    }

    fn prepare(conn: &mut Connection) -> Result<(), LogatoError> {
        enable_secure_delete(conn)?;
        // Another process may be creating the same tables, so take the write lock first.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let checksum = hash(SCHEMA.as_bytes());
        let found = definitions(&tx).map_err(map_err)?;
        if found.is_empty() {
            create_tables(&tx).map_err(map_err)?;
            tx.execute(
                "INSERT INTO logato_schema (checksum) VALUES (?1)",
                params![checksum.as_slice()],
            )
            .map_err(map_err)?;
            return tx.commit().map_err(map_err);
        }
        // An index, view, trigger or constraint that somebody added could hide or delete entries, so look
        // before the first use of a table.
        let fresh = Connection::open_in_memory().map_err(map_err)?;
        create_tables(&fresh).map_err(map_err)?;
        let unchanged = found == definitions(&fresh).map_err(map_err)?;
        let same_version = || {
            tx.query_row("SELECT checksum FROM logato_schema", [], |row| row.get(0))
                .optional()
                .map(|found: Option<Vec<u8>>| found.is_some_and(|found| found == checksum))
        };
        if unchanged && same_version().map_err(map_err)? {
            return Ok(());
        }
        Err(LogatoError::Storage(
            "this database was made by a different version of logato, or something was added to its \
             tables"
                .to_owned(),
        ))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn map_err(err: rusqlite::Error) -> LogatoError {
        LogatoError::Storage(err.to_string())
    }

    fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], LogatoError> {
        bytes
            .try_into()
            .map_err(|_| LogatoError::Storage(format!("expected {N} bytes, got {}", bytes.len())))
    }

    /// SQLite orders numbers as signed, so a larger one would sort before every other.
    fn int(value: u64) -> Result<i64, LogatoError> {
        i64::try_from(value)
            .map_err(|_| LogatoError::Storage(format!("{value} is too large for the database")))
    }

    fn upsert_checkpoint(conn: &Connection, cp: &AuditCheckpoint) -> Result<(), LogatoError> {
        let bh_ref = cp.bundle_hash.as_ref().map(<[u8; 32]>::as_slice);
        let changed = conn
            .execute(
                "INSERT INTO logato_audit_checkpoints (
                log_id, end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(log_id) DO UPDATE SET
                end_seq = excluded.end_seq,
                end_hash = excluded.end_hash,
                created_at_ms = excluded.created_at_ms,
                bundle_hash = excluded.bundle_hash,
                signer_key_id = excluded.signer_key_id,
                signature = excluded.signature
             WHERE excluded.end_seq >= logato_audit_checkpoints.end_seq",
                params![
                    cp.log_id.as_bytes().as_slice(),
                    int(cp.end_seq)?,
                    cp.end_hash.as_slice(),
                    int(cp.created_at_ms)?,
                    bh_ref,
                    cp.signer_key_id.as_bytes().as_slice(),
                    cp.signature.as_slice(),
                ],
            )
            .map_err(map_err)?;
        if changed == 0 {
            return Err(stale_checkpoint());
        }
        Ok(())
    }

    /// SQLite-backed [`HotAuditStore`] & [`AuditSink`].
    pub struct SqliteAuditSink {
        conn: SharedSqliteConnection,
    }

    impl SqliteAuditSink {
        /// Opens or creates a persistent SQLite audit database at `path`.
        pub fn open_file(path: impl AsRef<Path>) -> Result<Self, LogatoError> {
            // SQLite keeps a database named `:memory:`, or some `file:` addresses, only in memory. A
            // full path always means a real file.
            let path = std::path::absolute(path).map_err(|e| {
                LogatoError::Storage(format!("the audit file path is unusable: {e}"))
            })?;
            crate::files::ensure_owner_only_file(&path).map_err(|e| {
                LogatoError::Storage(format!("creating owner-only audit file failed: {e}"))
            })?;
            let mut conn = Connection::open(path).map_err(map_err)?;
            conn.busy_timeout(BUSY_TIMEOUT).map_err(map_err)?;
            configure(&conn)?;
            prepare(&mut conn)?;
            Ok(Self {
                conn: Arc::new(Mutex::new(conn)),
            })
        }

        /// Opens an isolated in-memory SQLite audit database.
        pub fn open_in_memory() -> Result<Self, LogatoError> {
            let mut conn = Connection::open_in_memory().map_err(map_err)?;
            prepare(&mut conn)?;
            Ok(Self {
                conn: Arc::new(Mutex::new(conn)),
            })
        }

        /// Keeps the log in a database that the application already has open.
        ///
        /// Do not add indexes, views or triggers that name the log's tables: the log then refuses to open.
        ///
        /// Turns on `secure_delete` for the connection and leaves its other settings alone. For
        /// entries to survive a power failure, the application must use `synchronous = FULL`, and
        /// on Apple systems also `fullfsync = ON`.
        ///
        /// Release the connection's lock before you record anything, or the call never returns.
        /// Recording fails while a transaction is open on the connection, because rolling it back
        /// would remove an entry that was reported as written.
        pub fn from_shared(conn: SharedSqliteConnection) -> Result<Self, LogatoError> {
            {
                let mut guard = conn
                    .lock()
                    .map_err(|_| LogatoError::Storage("sqlite lock poisoned".to_owned()))?;
                prepare(&mut guard)?;
            }
            Ok(Self { conn })
        }

        /// Returns a cloned handle to the underlying [`SharedSqliteConnection`].
        pub fn shared_connection(&self) -> SharedSqliteConnection {
            Arc::clone(&self.conn)
        }

        fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, LogatoError> {
            self.conn
                .lock()
                .map_err(|_| LogatoError::Storage("sqlite lock poisoned".to_owned()))
        }

        fn lock_for_write(&self) -> Result<std::sync::MutexGuard<'_, Connection>, LogatoError> {
            let conn = self.lock()?;
            if conn.is_autocommit() {
                Ok(conn)
            } else {
                Err(LogatoError::Storage(
                    "the application has a transaction open on this connection".to_owned(),
                ))
            }
        }
    }

    impl AuditSink for SqliteAuditSink {
        fn acknowledges_delivery(&self) -> bool {
            true
        }

        fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            let blob = entry.to_canonical_bytes()?;
            let conn = self.lock_for_write()?;
            // Entries at or below the checkpoint were archived, so their numbers are taken even
            // though their rows are gone.
            let added = conn.execute(
                "INSERT INTO logato_audit_entries (log_id, seq, timestamp_ms, entry_blob)
                 SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (
                    SELECT 1 FROM logato_audit_checkpoints WHERE log_id = ?1 AND end_seq >= ?2
                 )",
                params![
                    entry.log_id.as_bytes().as_slice(),
                    int(entry.seq)?,
                    int(entry.timestamp_ms)?,
                    blob.as_slice(),
                ],
            );
            match added {
                Ok(0) => Err(stale_entry(entry.seq)),
                Ok(_) => Ok(()),
                Err(e) if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
                    Err(stale_entry(entry.seq))
                }
                Err(e) => Err(map_err(e)),
            }
        }
    }

    impl HotAuditStore for SqliteAuditSink {
        fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
            let conn = self.lock()?;
            let last = conn
                .query_row(
                    "SELECT seq, entry_blob FROM logato_audit_entries
                     WHERE log_id = ?1
                     ORDER BY seq DESC LIMIT 1",
                    params![log_id.as_bytes().as_slice()],
                    |row| Ok(entry(log_id, row)),
                )
                .optional()
                .map_err(map_err)?;
            drop(conn);
            if let Some(entry) = last.transpose()? {
                return Ok((entry.seq, entry.entry_hash));
            }
            if let Some(cp) = self.latest_checkpoint(log_id)? {
                return Ok((cp.end_seq, cp.end_hash));
            }
            Ok((0, [0u8; 32]))
        }

        fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
            // The same query as a search, so that checking the log checks what a search reads.
            self.list_entries_range(log_id, 0, u64::MAX, false, usize::MAX)
        }

        fn delete_entries_up_to(
            &self,
            log_id: LogId,
            up_to_seq: u64,
        ) -> Result<usize, LogatoError> {
            let conn = self.lock_for_write()?;
            conn.execute(
                "DELETE FROM logato_audit_entries
                 WHERE log_id = ?1 AND seq <= ?2",
                // No stored number is larger.
                params![
                    log_id.as_bytes().as_slice(),
                    int(up_to_seq).unwrap_or(i64::MAX)
                ],
            )
            .map_err(map_err)
        }

        fn save_checkpoint(&self, cp: &AuditCheckpoint) -> Result<(), LogatoError> {
            let conn = self.lock_for_write()?;
            upsert_checkpoint(&conn, cp)
        }

        fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError> {
            let conn = self.lock()?;
            let row = conn
                .query_row(
                    "SELECT end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
                     FROM logato_audit_checkpoints WHERE log_id = ?1",
                    params![log_id.as_bytes().as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_err)?;

            let Some((end_seq, end_hash, created_at_ms, bh_opt, signer_kid, sig)) = row else {
                return Ok(None);
            };
            let bundle_hash = bh_opt.map(|b| to_arr::<32>(&b)).transpose()?;
            Ok(Some(AuditCheckpoint {
                log_id,
                end_seq: end_seq.cast_unsigned(),
                end_hash: to_arr::<32>(&end_hash)?,
                created_at_ms: created_at_ms.cast_unsigned(),
                bundle_hash,
                signer_key_id: KeyId::from_bytes(to_arr::<16>(&signer_kid)?),
                signature: to_arr::<64>(&sig)?,
            }))
        }

        fn save_pruned_summary(&self, s: &PrunedRangeSummary) -> Result<(), LogatoError> {
            let conn = self.lock_for_write()?;
            conn.execute(
                "INSERT OR REPLACE INTO logato_pruned_ranges (
                    log_id, from_seq, to_seq, prev_hash, end_hash, entry_count,
                    bundle_hash, pruned_at_ms, signer_key_id, signature
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    s.log_id.as_bytes().as_slice(),
                    int(s.from_seq)?,
                    int(s.to_seq)?,
                    s.prev_hash.as_slice(),
                    s.end_hash.as_slice(),
                    int(s.entry_count)?,
                    s.bundle_hash.as_slice(),
                    int(s.pruned_at_ms)?,
                    s.signer_key_id.as_bytes().as_slice(),
                    s.signature.as_slice(),
                ],
            )
            .map_err(map_err)?;
            Ok(())
        }

        fn list_pruned_summaries(
            &self,
            log_id: LogId,
        ) -> Result<Vec<PrunedRangeSummary>, LogatoError> {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(
                    "SELECT from_seq, to_seq, prev_hash, end_hash, entry_count, bundle_hash,
                            pruned_at_ms, signer_key_id, signature
                     FROM logato_pruned_ranges
                     WHERE log_id = ?1
                     ORDER BY from_seq ASC",
                )
                .map_err(map_err)?;
            let mut rows = stmt
                .query(params![log_id.as_bytes().as_slice()])
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(map_err)? {
                out.push(PrunedRangeSummary {
                    log_id,
                    from_seq: r.get::<_, i64>(0).map_err(map_err)?.cast_unsigned(),
                    to_seq: r.get::<_, i64>(1).map_err(map_err)?.cast_unsigned(),
                    prev_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(2).map_err(map_err)?)?,
                    end_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(3).map_err(map_err)?)?,
                    entry_count: r.get::<_, i64>(4).map_err(map_err)?.cast_unsigned(),
                    bundle_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(5).map_err(map_err)?)?,
                    pruned_at_ms: r.get::<_, i64>(6).map_err(map_err)?.cast_unsigned(),
                    signer_key_id: KeyId::from_bytes(to_arr::<16>(
                        &r.get::<_, Vec<u8>>(7).map_err(map_err)?,
                    )?),
                    signature: to_arr::<64>(&r.get::<_, Vec<u8>>(8).map_err(map_err)?)?,
                });
            }
            Ok(out)
        }

        fn commit_checkpoint(&self, cp: &AuditCheckpoint) -> Result<usize, LogatoError> {
            let mut conn = self.lock_for_write()?;
            let tx = conn.transaction().map_err(map_err)?;
            upsert_checkpoint(&tx, cp)?;
            let deleted = tx
                .execute(
                    "DELETE FROM logato_audit_entries
                     WHERE log_id = ?1 AND seq <= ?2",
                    params![cp.log_id.as_bytes().as_slice(), int(cp.end_seq)?],
                )
                .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
            Ok(deleted)
        }

        fn list_entries_range(
            &self,
            log_id: LogId,
            from_seq: u64,
            to_seq: u64,
            descending: bool,
            limit: usize,
        ) -> Result<Vec<SignedAuditEntry>, LogatoError> {
            let Ok(from_seq) = int(from_seq) else {
                return Ok(Vec::new());
            };
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(if descending {
                    "SELECT seq, entry_blob FROM logato_audit_entries
                     WHERE log_id = ?1 AND seq >= ?2 AND seq <= ?3
                     ORDER BY seq DESC LIMIT ?4"
                } else {
                    "SELECT seq, entry_blob FROM logato_audit_entries
                     WHERE log_id = ?1 AND seq >= ?2 AND seq <= ?3
                     ORDER BY seq ASC LIMIT ?4"
                })
                .map_err(map_err)?;
            let mut rows = stmt
                .query(params![
                    log_id.as_bytes().as_slice(),
                    from_seq,
                    int(to_seq).unwrap_or(i64::MAX),
                    i64::try_from(limit).unwrap_or(i64::MAX),
                ])
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_err)? {
                out.push(entry(log_id, row)?);
            }
            Ok(out)
        }
    }
}
