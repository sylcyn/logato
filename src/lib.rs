//! A tamper-evident, encrypted audit log.
//!
#![cfg_attr(
    all(feature = "sqlite", not(target_arch = "wasm32")),
    doc = "Start with [`Score`]:

```
use score::{AuditEvent, AuditSeverity, Keys, Score};

# fn main() -> Result<(), score::ScoreError> {
let log = Score::in_memory(\"my-app\", Keys::generate()?)?;
log.info(\"backup.completed\")?;
log.record(
    &AuditEvent::new(AuditSeverity::Warning, \"login.failed\").with_attr(\"reason\", \"bad password\"),
)?;

let failed = log.query().where_action_prefix(\"login.\").to_vec()?;
assert_eq!(failed.len(), 1);
assert_eq!(log.verify()?.tip_seq, 2);
# Ok(())
# }
```
"
)]
//! [`ScoreLogger`] is the full logger underneath. It writes to several destinations, records
//! traces and lets other people sign their own entries.

#[cfg(not(target_arch = "wasm32"))]
mod async_sink;
mod codec;
mod crypto;
mod domain;
mod error;
#[cfg(not(target_arch = "wasm32"))]
mod files;
mod id;
mod logger;
#[cfg(kani)]
mod proofs;
mod query;
mod registry;
mod retention;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod score;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod settings;
mod sinks;
mod trace;

#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use score::{Keys, Score};
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use settings::{ArchiveSettings, Settings, SettingsLimits};

#[cfg(not(target_arch = "wasm32"))]
pub use async_sink::{AsyncAuditSink, BackpressurePolicy};
pub use crypto::{EncryptionKey, SigningKey, VerifyingKey};
pub use domain::{
    AuditBundle, AuditChainTip, AuditCheckpoint, AuditEvent, AuditPayloadMode, AuditSeverity,
    ChainAnchor, MAX_EVENT_BYTES, PrunedRangeSummary, SignedAuditEntry, SpanBookend,
    verify_audit_chain, verify_bundle_continuity, verify_no_rollback,
};
pub use error::ScoreError;
pub use id::{DeviceId, KeyId, LogId, SpanId, TraceId, UserId};
pub use logger::{ScoreLogger, ScoreLoggerBuilder};
pub use query::{AuditQuery, AuditQueryResult, AuditRecord, DEFAULT_MAX_SCANNED_ENTRIES};
pub use registry::ScoreRegistry;
pub use retention::{
    RetentionPolicy, RetentionPolicyBuilder, RetentionReport, VerifiedBundles, execute_retention,
    execute_retention_with_keys, load_verified_bundles,
};
#[cfg(not(target_arch = "wasm32"))]
pub use sinks::FileColdBundleStore;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use sinks::sqlite::{SharedSqliteConnection, SqliteAuditSink};
pub use sinks::{
    AuditSink, ColdBundleStore, ConsoleAuditSink, HotAuditStore, MemoryAuditSink,
    MemoryColdBundleStore,
};
pub use trace::{
    AuditTrace, AuditTraceBuilder, MAX_TRACE_ATTR_KEY_BYTES, MAX_TRACE_ATTR_VALUE_BYTES,
    MAX_TRACE_ATTRS_PER_EVENT, MAX_TRACE_FAILURE_CODE_BYTES, MAX_TRACE_FAILURE_REASON_BYTES,
    MAX_TRACE_NAME_BYTES, MAX_TRACE_TARGET_BYTES, TraceContext, TraceStatus, TraceSummary,
    generate_span_id, generate_trace_id, root_span_id, summarize_trace,
};
