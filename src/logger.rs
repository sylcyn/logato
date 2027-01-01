//! Fluent [`AuditLogger`] pipeline fanning signed, hash-chained audit entries out
//! to any number of pluggable [`AuditSink`]s.

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(not(target_arch = "wasm32"))]
use crate::async_sink::{AsyncAuditSink, BackpressurePolicy};
use crate::crypto::{EncryptionKey, SigningKey, VerifyingKey, same};
use crate::domain::{
    AttrValue, AuditEvent, AuditSeverity, ChainAnchor, SignedAuditEntry, SignerRole, seq_after,
    shorthands,
};
use crate::error::LogatoError;
use crate::id::{KeyId, LogId, TraceId};
#[cfg(not(target_arch = "wasm32"))]
use crate::query::AuditRecord;
use crate::retention::{RetentionPolicy, RetentionReport, execute_retention_with_keys};
use crate::sinks::{AuditSink, ColdBundleStore, HotAuditStore};
use crate::trace::{AuditTrace, AuditTraceBuilder, TraceContext, bound_trace_event};

#[cfg(not(target_arch = "wasm32"))]
pub fn open_plaintext_file(path: &std::path::Path) -> Result<std::fs::File, LogatoError> {
    crate::files::open_plaintext_log(path)
        .map_err(|e| LogatoError::Storage(format!("opening the plaintext file failed: {e}")))
}

/// Verified head of a stored chain plus the `(seq, hash)` its checkpoint covers.
struct StoredHead {
    tip: (u64, [u8; 32]),
    checkpoint_tip: (u64, [u8; 32]),
    /// Timestamp of the newest stored entry (`0` when no entry is left in hot storage).
    tip_timestamp_ms: u64,
}

/// Checks one stored entry on its own, without its place in the chain.
fn verify_stored(
    entry: &SignedAuditEntry,
    log_id: LogId,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<(), LogatoError> {
    if entry.log_id != log_id {
        return Err(LogatoError::ChainIntegrityViolation(format!(
            "stored entry {} belongs to another log",
            entry.seq
        )));
    }
    let vk = resolve_vk(SignerRole::Entry, entry.signer_key_id).ok_or_else(|| {
        LogatoError::ChainIntegrityViolation(format!("unknown signer key for entry {}", entry.seq))
    })?;
    entry.verify(&vk)
}

/// Reads the head of `store` and verifies it before a logger continues the chain from it: the
/// latest checkpoint's signature, the newest entry's hash and signature, and that entry's link
/// to its predecessor (the previous entry, or the checkpoint when it is the first hot entry).
fn verified_stored_head<H: HotAuditStore>(
    store: &H,
    log_id: LogId,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<StoredHead, LogatoError> {
    let mut checkpoint_tip = (0u64, [0u8; 32]);
    if let Some(cp) = store.latest_checkpoint(log_id)? {
        let vk = resolve_vk(SignerRole::Authority, cp.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&vk)?;
        checkpoint_tip = (cp.end_seq, cp.end_hash);
    }
    let verify_entry = |entry: &_| verify_stored(entry, log_id, &resolve_vk);

    let newest = store.list_entries_range(log_id, 0, u64::MAX, true, 2)?;
    let Some(last) = newest.first() else {
        return Ok(StoredHead {
            tip: checkpoint_tip,
            checkpoint_tip,
            tip_timestamp_ms: 0,
        });
    };
    verify_entry(last)?;
    if last.seq <= checkpoint_tip.0 {
        // Rows an interrupted compaction left behind; the checkpoint already covers them.
        if last.seq == checkpoint_tip.0 && !same(&last.entry_hash, &checkpoint_tip.1) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "stored entry {} conflicts with the signed checkpoint",
                last.seq
            )));
        }
        return Ok(StoredHead {
            tip: checkpoint_tip,
            checkpoint_tip,
            tip_timestamp_ms: last.timestamp_ms,
        });
    }
    let predecessor = match newest.get(1) {
        Some(prev) if prev.seq > checkpoint_tip.0 => {
            verify_entry(prev)?;
            (prev.seq, prev.entry_hash)
        }
        _ => checkpoint_tip,
    };
    if last.seq != predecessor.0.saturating_add(1) || !same(&last.prev_hash, &predecessor.1) {
        return Err(LogatoError::ChainIntegrityViolation(format!(
            "stored entry {} is not linked to its predecessor",
            last.seq
        )));
    }
    Ok(StoredHead {
        tip: (last.seq, last.entry_hash),
        checkpoint_tip,
        tip_timestamp_ms: last.timestamp_ms,
    })
}

enum PayloadSecurity {
    Unconfigured,
    Encrypted(EncryptionKey),
    PlaintextOptIn,
}

/// Gives the current time in milliseconds since 1970.
fn registered_key(
    signers: &[VerifyingKey],
    authorities: &[VerifyingKey],
    role: SignerRole,
    key_id: KeyId,
) -> Option<VerifyingKey> {
    let signers = match role {
        SignerRole::Entry => signers,
        SignerRole::Authority => &[],
    };
    let mut keys = authorities.iter().chain(signers).copied();
    keys.find(|vk| vk.key_id() == key_id)
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

#[cfg(not(target_arch = "wasm32"))]
fn system_clock() -> Result<u64, LogatoError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
        .ok_or_else(|| LogatoError::Config("the system clock is before 1970".to_owned()))
}

/// `build` refuses a logger without a clock here, so this is not reached.
#[cfg(target_arch = "wasm32")]
fn system_clock() -> Result<u64, LogatoError> {
    Err(LogatoError::Config(
        "set a clock with with_clock(...)".to_owned(),
    ))
}

/// Fluent builder for [`AuditLogger`].
pub struct AuditLoggerBuilder {
    log_id: LogId,
    signer: SigningKey,
    min_severity: AuditSeverity,
    security: PayloadSecurity,
    sinks: Vec<Arc<dyn AuditSink>>,
    #[cfg(not(target_arch = "wasm32"))]
    async_sinks: Vec<Arc<AsyncAuditSink>>,
    retention: RetentionPolicy,
    /// `(seq, entry_hash, timestamp_ms)` of the entry the chain continues from.
    initial_tip: (u64, [u8; 32], u64),
    trusted_signers: Vec<VerifyingKey>,
    previous_authorities: Vec<VerifyingKey>,
    clock: Option<Clock>,
    default_attributes: BTreeMap<String, AttrValue>,
    #[cfg(not(target_arch = "wasm32"))]
    plaintext_files: Vec<std::fs::File>,
}

impl AuditLoggerBuilder {
    /// Lets the holder of this key sign entries with [`AuditLogger::log_signed_by`]. The key counts
    /// for entries only, so its holder cannot sign away what other people did.
    #[must_use]
    pub fn with_trusted_signer(mut self, verifying_key: VerifyingKey) -> Self {
        self.trusted_signers.push(verifying_key);
        self
    }

    /// Accepts what this key signed when it was the logger's own key, before it was replaced. That
    /// includes archives and checkpoints, so never use it for another person's key.
    #[must_use]
    pub fn with_previous_authority(mut self, verifying_key: VerifyingKey) -> Self {
        self.previous_authorities.push(verifying_key);
        self
    }

    fn resolve_key(&self, role: SignerRole, key_id: KeyId) -> Option<VerifyingKey> {
        let own = self.signer.verifying_key();
        if own.key_id() == key_id {
            return Some(own);
        }
        registered_key(
            &self.trusted_signers,
            &self.previous_authorities,
            role,
            key_id,
        )
    }

    /// Sets the minimum [`AuditSeverity`] recorded (events below this threshold are skipped).
    #[must_use]
    pub const fn minimum_severity(mut self, level: AuditSeverity) -> Self {
        self.min_severity = level;
        self
    }

    /// Encrypts what every entry says with `audit_key`.
    #[must_use]
    pub fn encrypted_with(mut self, audit_key: EncryptionKey) -> Self {
        self.security = PayloadSecurity::Encrypted(audit_key);
        self
    }

    /// Explicitly opts into plaintext audit payloads.
    #[must_use]
    pub fn allow_plaintext_opt_in(mut self) -> Self {
        self.security = PayloadSecurity::PlaintextOptIn;
        self
    }

    /// Adds a pluggable [`AuditSink`] to the fan-out pipeline (chainable for multiple sinks).
    ///
    /// To keep using the sink yourself, put it in an [`Arc`] and pass a clone.
    #[must_use]
    pub fn write_to(mut self, sink: impl AuditSink + 'static) -> Self {
        self.sinks.push(Arc::new(sink));
        self
    }

    /// Wraps `sink` in a non-blocking [`AsyncAuditSink`] inline inside the fluent pipeline,
    /// automatically tracked by [`AuditLogger::flush`] and [`AuditLogger::close_and_flush`].
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn write_to_async(
        mut self,
        sink: impl AuditSink + 'static,
        capacity: usize,
        policy: BackpressurePolicy,
    ) -> Self {
        let wrapped = Arc::new(AsyncAuditSink::new(sink, capacity, policy));
        self.sinks.push(wrapped.clone());
        self.async_sinks.push(wrapped);
        self
    }

    /// Resumes the chain from an existing [`HotAuditStore`]'s persisted head.
    ///
    /// The head is verified first: the latest checkpoint's signature, and the newest entry's
    /// hash, signature, and link to its predecessor, using this logger's own key plus any
    /// [`Self::with_trusted_signer`] keys (register those before calling this). Resuming fails
    /// rather than extending a head that does not verify.
    ///
    /// This cannot notice that the newest entries were removed: a truncated chain still ends in
    /// a validly signed entry. Detecting truncation requires an anchor kept outside the
    /// database; see [`Self::resume_with_anchor`].
    pub fn resume_from<H: HotAuditStore>(mut self, store: &H) -> Result<Self, LogatoError> {
        let head =
            verified_stored_head(store, self.log_id, |role, kid| self.resolve_key(role, kid))?;
        self.initial_tip = (head.tip.0, head.tip.1, head.tip_timestamp_ms);
        Ok(self)
    }

    /// Resumes like [`Self::resume_from`], and additionally requires the stored chain to contain
    /// the head recorded in `expected` (from [`AuditLogger::head_anchor`]).
    ///
    /// Fails with [`LogatoError::RollbackDetected`] when the stored head is behind the anchor, and
    /// with [`LogatoError::ChainIntegrityViolation`] when the entry at the anchored sequence
    /// number has a different hash or is missing. A stored head ahead of the anchor is accepted
    /// when every entry since the anchor links to the one before it, so opening takes longer the older
    /// the anchor is.
    ///
    /// The anchor only protects against truncation if the application stores it somewhere an
    /// attacker with write access to the audit database cannot also rewrite (for example the OS
    /// keystore or a remote service), and refreshes it after logging.
    pub fn resume_with_anchor<H: HotAuditStore>(
        mut self,
        store: &H,
        expected: ChainAnchor,
    ) -> Result<Self, LogatoError> {
        let head =
            verified_stored_head(store, self.log_id, |role, kid| self.resolve_key(role, kid))?;
        if head.tip.0 < expected.seq {
            return Err(LogatoError::RollbackDetected {
                expected_min_seq: expected.seq,
                observed_seq: head.tip.0,
            });
        }
        let differs = |seq| {
            LogatoError::ChainIntegrityViolation(format!(
                "the stored chain does not continue from the anchor at entry {seq}"
            ))
        };
        // Every entry from the anchor to the newest must link to the one before it. One genuine entry in
        // another chain would prove nothing. An anchor behind the signed checkpoint can no longer be
        // compared, so then the checkpoint is where the chain starts.
        let (mut next, mut hash) = (expected.seq, expected.hash);
        if expected.seq <= head.checkpoint_tip.0 {
            if expected.seq == head.checkpoint_tip.0 && !same(&head.checkpoint_tip.1, &hash) {
                return Err(differs(expected.seq));
            }
            (next, hash) = (
                head.checkpoint_tip.0.saturating_add(1),
                head.checkpoint_tip.1,
            );
        }
        while next <= head.tip.0 {
            let page = store.list_entries_range(self.log_id, next, head.tip.0, false, 256)?;
            if page.is_empty() {
                return Err(differs(next));
            }
            for entry in page {
                verify_stored(&entry, self.log_id, |role, kid| self.resolve_key(role, kid))?;
                let anchored = entry.seq == expected.seq && same(&entry.entry_hash, &hash);
                if entry.seq != next || !(anchored || same(&entry.prev_hash, &hash)) {
                    return Err(differs(next));
                }
                (next, hash) = (next.saturating_add(1), entry.entry_hash);
            }
        }
        if !same(&hash, &head.tip.1) {
            return Err(differs(head.tip.0));
        }
        self.initial_tip = (head.tip.0, head.tip.1, head.tip_timestamp_ms);
        Ok(self)
    }

    /// Configures tiered retention & cold-bundle compaction rules.
    #[must_use]
    pub const fn with_retention(mut self, policy: RetentionPolicy) -> Self {
        self.retention = policy;
        self
    }

    /// Adds an attribute to every entry that does not have one named `key`, including those of
    /// traces. Use it for facts about the program, such as its version.
    ///
    /// Each entry stores a copy, so keep these few and short. They count towards the size limits
    /// of a trace's events.
    #[must_use]
    pub fn with_default_attr(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Self {
        self.default_attributes.insert(key.into(), value.into());
        self
    }

    /// Also writes every entry to the file at `path` as readable JSON, even when the log is
    /// encrypted. **Anyone who can read the file can read everything in it.** It is meant for
    /// development.
    ///
    /// Each entry adds one line, as [`AuditRecord::to_json`] writes it. The file is a copy, not a
    /// destination: it gets an entry only after a destination accepted it, and a line that cannot
    /// be written is left out without an error. Nothing reads the file back, protects it from
    /// changes or removes old lines.
    ///
    /// A new file is private to the current user. An existing one is continued, and must already
    /// be such a copy. On Windows it keeps its permissions.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_plaintext_file(
        mut self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, LogatoError> {
        self.plaintext_files
            .push(open_plaintext_file(path.as_ref())?);
        Ok(self)
    }

    /// Reads the time from `clock`, in milliseconds since 1970, instead of the system clock.
    ///
    /// Use it for tests, or for an application with its own clock. It is required in a browser,
    /// which has no system clock that Logato can read.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Builds the [`AuditLogger`], failing closed if neither encryption nor explicit plaintext
    /// opt-in was selected.
    pub fn build(self) -> Result<AuditLogger, LogatoError> {
        let encrypt_key = match self.security {
            PayloadSecurity::Encrypted(ek) => Some(ek),
            PayloadSecurity::PlaintextOptIn => None,
            PayloadSecurity::Unconfigured => {
                return Err(LogatoError::Config(
                    "configure either encrypted_with(...) or allow_plaintext_opt_in()".to_owned(),
                ));
            }
        };
        if self.sinks.is_empty() {
            return Err(LogatoError::Config(
                "add a sink with write_to(...), or nothing would be recorded".to_owned(),
            ));
        }
        if cfg!(target_arch = "wasm32") && self.clock.is_none() {
            return Err(LogatoError::Config(
                "set a clock with with_clock(...)".to_owned(),
            ));
        }
        Ok(AuditLogger {
            log_id: self.log_id,
            default_signer: self.signer,
            min_severity: self.min_severity,
            encrypt_key,
            sinks: self.sinks,
            #[cfg(not(target_arch = "wasm32"))]
            async_sinks: self.async_sinks,
            retention: self.retention,
            tip: Mutex::new(self.initial_tip),
            trusted_signers: self.trusted_signers,
            previous_authorities: self.previous_authorities,
            compaction: Mutex::new(()),
            clock: self.clock,
            default_attributes: self.default_attributes,
            #[cfg(not(target_arch = "wasm32"))]
            plaintext_files: self.plaintext_files,
        })
    }
}

/// Thread-safe, tamper-evident cryptographic audit logger.
pub struct AuditLogger {
    log_id: LogId,
    default_signer: SigningKey,
    min_severity: AuditSeverity,
    encrypt_key: Option<EncryptionKey>,
    sinks: Vec<Arc<dyn AuditSink>>,
    #[cfg(not(target_arch = "wasm32"))]
    async_sinks: Vec<Arc<AsyncAuditSink>>,
    retention: RetentionPolicy,
    /// `(seq, entry_hash, timestamp_ms)` of the newest entry in the chain.
    tip: Mutex<(u64, [u8; 32], u64)>,
    trusted_signers: Vec<VerifyingKey>,
    previous_authorities: Vec<VerifyingKey>,
    /// Held while entries move to the archive, so two runs cannot work from different views.
    compaction: Mutex<()>,
    /// The system clock is used when there is none.
    clock: Option<Clock>,
    pub(crate) default_attributes: BTreeMap<String, AttrValue>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) plaintext_files: Vec<std::fs::File>,
}

impl AuditLogger {
    /// Whether this logger has one direct destination accepting informational
    /// events for this scope. Its sink must acknowledge writes synchronously.
    pub fn supports_delivery(&self, log_id: LogId) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        if !self.async_sinks.is_empty() {
            return false;
        }
        self.log_id == log_id
            && matches!(self.sinks.as_slice(), [sink] if sink.acknowledges_delivery())
            && self.min_severity <= AuditSeverity::Info
    }

    /// Starts a fluent [`AuditLoggerBuilder`] scoped to `(log_id)`.
    pub fn builder(log_id: LogId, default_signer: SigningKey) -> AuditLoggerBuilder {
        AuditLoggerBuilder {
            log_id,
            signer: default_signer,
            min_severity: AuditSeverity::Info,
            security: PayloadSecurity::Unconfigured,
            sinks: Vec::new(),
            #[cfg(not(target_arch = "wasm32"))]
            async_sinks: Vec::new(),
            retention: RetentionPolicy::default(),
            initial_tip: (0, [0u8; 32], 0),
            trusted_signers: Vec::new(),
            previous_authorities: Vec::new(),
            clock: None,
            default_attributes: BTreeMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            plaintext_files: Vec::new(),
        }
    }

    /// Returns the current chain head as a small serialisable [`ChainAnchor`].
    ///
    /// Persist it outside the audit database and pass it to
    /// [`AuditLoggerBuilder::resume_with_anchor`] on the next start to detect tail truncation.
    pub fn head_anchor(&self) -> Result<ChainAnchor, LogatoError> {
        let tip = self
            .tip
            .lock()
            .map_err(|_| LogatoError::Storage("logger tip lock poisoned".to_owned()))?;
        Ok(ChainAnchor {
            seq: tip.0,
            hash: tip.1,
        })
    }

    /// The time in milliseconds since 1970, from this logger's clock.
    pub(crate) fn now(&self) -> Result<u64, LogatoError> {
        self.clock
            .as_ref()
            .map_or_else(system_clock, |clock| Ok(clock()))
    }

    pub(crate) const fn minimum_severity(&self) -> AuditSeverity {
        self.min_severity
    }

    /// Writes a span bookend event with the default signer, bypassing the severity filter.
    pub(crate) fn write_bookend(
        &self,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<SignedAuditEntry, LogatoError> {
        self.write_event(event, &self.default_signer, now_ms)
    }

    /// Returns the default signer's public `Ed25519` [`VerifyingKey`].
    pub fn verifying_key(&self) -> VerifyingKey {
        self.default_signer.verifying_key()
    }

    /// Returns the active [`RetentionPolicy`].
    pub const fn retention_policy(&self) -> RetentionPolicy {
        self.retention
    }

    /// Logs an [`AuditEvent`] signed by the logger's default authority key, fanning out to all sinks.
    ///
    /// Returns `Ok(None)` when `event.severity < minimum_severity`. A span bookend marker on
    /// `event` ([`AuditEvent::bookend`]) is dropped: only the trace API writes bookends.
    ///
    /// Recorded timestamps never decrease along the chain: when the clock is earlier than the
    /// previous entry's timestamp (for example after it was set back), the entry records the
    /// previous entry's timestamp instead. After resuming from a store whose entries have all
    /// been compacted into cold bundles, the first new entry uses the clock as it is.
    ///
    /// So one entry recorded while the clock is far ahead gives every later entry that time too, until
    /// the clock catches up.
    ///
    /// Sinks that store entries are written first. If all of them fail, nothing was recorded and the
    /// error is theirs. If some sinks fail, the error is [`LogatoError::PartialWrite`].
    pub fn log(&self, event: &AuditEvent) -> Result<Option<SignedAuditEntry>, LogatoError> {
        self.log_signed_by(event, &self.default_signer)
    }

    shorthands!(log -> Option<SignedAuditEntry>);

    /// Starts a fluent [`AuditTraceBuilder`] for a new root trace with automatic
    /// `<name>.started` / `<name>.completed` (or `.failed`) bookend events.
    pub fn trace(&self, name: impl Into<String>) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::new_root(self, name)
    }

    /// Shorthand that immediately starts a new root [`AuditTrace`] and emits `<name>.started`.
    pub fn start_trace(&self, name: impl Into<String>) -> Result<AuditTrace<'_>, LogatoError> {
        self.trace(name).start()
    }

    /// Starts a fluent [`AuditTraceBuilder`] attached to an existing [`TraceId`] (e.g., received
    /// from another service, worker, or device). The new span is a child of that trace's root
    /// span, never a second root.
    pub fn attach_trace(
        &self,
        trace_id: TraceId,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::attach_trace(self, trace_id, name)
    }

    /// Starts a fluent [`AuditTraceBuilder`] for a nested child span under a [`TraceContext`]
    /// passed from another thread, task, or process. The acting user and device carried by
    /// `parent` are inherited.
    pub fn attach_span(
        &self,
        parent: TraceContext,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::child_of(self, parent, name)
    }

    /// Flushes every sink, then returns the first error.
    pub fn flush(&self) -> Result<(), LogatoError> {
        self.sinks
            .iter()
            .map(AuditSink::flush)
            .fold(Ok(()), Result::and)
    }

    /// Flushes every sink and shuts down those added with
    /// [`AuditLoggerBuilder::write_to_async`], then returns the first error.
    pub fn close_and_flush(&self) -> Result<(), LogatoError> {
        let flushed = self.flush();
        #[cfg(not(target_arch = "wasm32"))]
        let flushed = self
            .async_sinks
            .iter()
            .map(|sink| sink.close_and_flush())
            .fold(flushed, Result::and);
        flushed
    }

    /// Logs an [`AuditEvent`] signed with the acting person's own [`SigningKey`], so whoever runs
    /// the logger cannot invent their actions.
    ///
    /// Register the key with [`AuditLoggerBuilder::with_trusted_signer`] first. Any other key is
    /// refused, because the log could not be verified or reopened afterwards.
    pub fn log_signed_by(
        &self,
        event: &AuditEvent,
        actor_signer: &SigningKey,
    ) -> Result<Option<SignedAuditEntry>, LogatoError> {
        let signer = actor_signer.verifying_key();
        if signer != self.verifying_key() && !self.trusted_signers.contains(&signer) {
            return Err(LogatoError::Config(
                "register this signer with with_trusted_signer(...) first".to_owned(),
            ));
        }
        if event.severity < self.min_severity {
            return Ok(None);
        }
        let now_ms = self.now()?;
        if event.bookend.is_some() {
            // Span bookend markers decide a trace's status, so only the trace API writes them
            // (through `write_bookend`); a decoded or re-logged event loses its marker here.
            let mut cleared = event.clone();
            cleared.bookend = None;
            return self.write_event(&cleared, actor_signer, now_ms).map(Some);
        }
        self.write_event(event, actor_signer, now_ms).map(Some)
    }

    fn write_event(
        &self,
        event: &AuditEvent,
        actor_signer: &SigningKey,
        now_ms: u64,
    ) -> Result<SignedAuditEntry, LogatoError> {
        let filled;
        let event = if self.default_attributes.is_empty() {
            event
        } else {
            let mut event = event.clone();
            event.fill_attributes(&self.default_attributes);
            filled = event;
            &filled
        };
        let bounded;
        let event = if event.trace_id.is_some() {
            bounded = bound_trace_event(event)?;
            &bounded
        } else {
            event
        };

        let mut tip_guard = self
            .tip
            .lock()
            .map_err(|_| LogatoError::Storage("logger tip lock poisoned".to_owned()))?;
        let next_seq = seq_after(tip_guard.0)?;
        let prev_hash = tip_guard.1;
        // Timestamps never decrease along the chain, so a clock set back cannot place an entry
        // before its predecessor (retention orders and expires the archive by these timestamps).
        let timestamp_ms = now_ms.max(tip_guard.2);

        let entry = SignedAuditEntry::create(
            next_seq,
            self.log_id,
            timestamp_ms,
            prev_hash,
            event,
            self.encrypt_key.as_ref(),
            actor_signer,
        )?;

        let mut succeeded_sinks = 0usize;
        let mut failed_sink_indices = Vec::new();
        let mut first_err: Option<LogatoError> = None;
        // Stores go first. If none of them keeps the entry, the others never see it and its number
        // is used again: a display that accepted it must not leave a gap in every store.
        let (stores, others): (Vec<_>, Vec<_>) =
            (0..self.sinks.len()).partition(|&index| self.sinks[index].acknowledges_delivery());
        for group in [stores, others] {
            for index in group {
                match self.sinks[index].write_entry(&entry) {
                    Ok(()) => succeeded_sinks += 1,
                    Err(err) => {
                        failed_sink_indices.push(index);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if first_err.is_some() && succeeded_sinks == 0 {
                break;
            }
        }
        failed_sink_indices.sort_unstable();

        // Advance the chain tip when a sink accepted `entry`, so subsequent events never fork or
        // collide on `entry.seq` after a partial fan-out error.
        if succeeded_sinks > 0 {
            *tip_guard = (entry.seq, entry.entry_hash, entry.timestamp_ms);
            #[cfg(not(target_arch = "wasm32"))]
            self.copy_as_plaintext(&entry, event);
        }
        drop(tip_guard);
        if let Some(err) = first_err {
            if succeeded_sinks > 0 {
                let failed_sinks = failed_sink_indices.len();
                return Err(LogatoError::PartialWrite {
                    entry: Box::new(entry),
                    succeeded_sinks,
                    failed_sinks,
                    failed_sink_indices,
                    cause: Box::new(err),
                });
            }
            return Err(err);
        }
        Ok(entry)
    }

    /// Runs under the tip lock, so lines keep the order of the entries.
    #[cfg(not(target_arch = "wasm32"))]
    fn copy_as_plaintext(&self, entry: &SignedAuditEntry, event: &AuditEvent) {
        if self.plaintext_files.is_empty() {
            return;
        }
        let record = AuditRecord {
            entry: entry.clone(),
            event: Some(event.clone()),
        };
        let line = record.to_json() + "\n";
        for mut file in &self.plaintext_files {
            // The entry is already in the log. An error here would make callers record it again.
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// Executes tiered retention (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
    /// signed by this logger's authority key.
    ///
    /// Accepts what was signed by this logger's key and by keys registered with
    /// [`AuditLoggerBuilder::with_trusted_signer`] (entries only) and
    /// [`AuditLoggerBuilder::with_previous_authority`].
    pub fn compact_and_prune<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        hot: &H,
        cold: &C,
    ) -> Result<RetentionReport, LogatoError> {
        self.compact_and_prune_with_keys(hot, cold, |_, _| None)
    }

    /// Like [`Self::compact_and_prune`], additionally resolving signer keys through `resolve_vk`
    /// (for example a directory of per-user verifying keys). Return a key only for the
    /// [`SignerRole`] that it may have.
    pub fn compact_and_prune_with_keys<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        hot: &H,
        cold: &C,
        resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
    ) -> Result<RetentionReport, LogatoError> {
        self.compact_as(self.retention, hot, cold, resolve_vk)
    }

    /// Waits for a running compaction to end and holds off the next one.
    pub(crate) fn pause_compaction(&self) -> MutexGuard<'_, ()> {
        self.compaction
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn compact_as<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        policy: RetentionPolicy,
        hot: &H,
        cold: &C,
        resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
    ) -> Result<RetentionReport, LogatoError> {
        let _one_at_a_time = self.pause_compaction();
        execute_retention_with_keys(
            policy,
            self.log_id,
            hot,
            cold,
            &self.default_signer,
            |role, kid| {
                registered_key(&self.trusted_signers, &self.previous_authorities, role, kid)
                    .or_else(|| resolve_vk(role, kid))
            },
            self.now()?,
        )
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::MemoryAuditSink;

    #[test]
    fn a_copy_that_cannot_be_written_never_fails_the_log() -> Result<(), Box<dyn std::error::Error>>
    {
        let path = std::env::temp_dir().join(format!("logato-copy-{}", std::process::id()));
        std::fs::write(&path, b"")?;
        let store = Arc::new(MemoryAuditSink::new());
        let log = LogId::named("app");
        let mut logger = AuditLogger::builder(log, SigningKey::generate()?)
            .encrypted_with(EncryptionKey::generate()?)
            .write_to(store.clone())
            .build()?;
        // Opened for reading only, so every write to it fails.
        logger.plaintext_files.push(std::fs::File::open(&path)?);
        logger.info("one")?;
        logger.info("two")?;
        assert_eq!(store.latest_tip(log)?.0, 2);
        assert_eq!(std::fs::read(&path)?, b"");
        drop(logger);
        Ok(std::fs::remove_file(path)?)
    }
}
