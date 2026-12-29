//! A tamper-evident, encrypted audit log.
//!
#![cfg_attr(
    all(feature = "sqlite", not(target_arch = "wasm32")),
    doc = "Start with [`Logato`]:

```
use logato::{AuditEvent, Keys, Logato};

# fn main() -> Result<(), logato::LogatoError> {
let log = Logato::in_memory(\"my-app\", Keys::generate()?)?;
log.info(\"backup.completed\")?;
log.record(&AuditEvent::warn(\"login.failed\").with_attr(\"reason\", \"bad password\"))?;

let failed = log.query().where_action_prefix(\"login.\").to_vec()?;
assert_eq!(failed.len(), 1);
assert_eq!(log.verify()?.tip_seq, 2);
# Ok(())
# }
```
"
)]
//! [`AuditLogger`] is the full logger underneath. It writes to several destinations, records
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
mod json;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod logato;
mod logger;
#[cfg(all(feature = "postgres", not(target_arch = "wasm32")))]
mod postgres_sink;
#[cfg(kani)]
mod proofs;
mod query;
mod retention;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod settings;
mod sinks;
mod trace;

#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use logato::{Keys, Logato, Scope};
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use settings::{ArchiveSettings, Settings, SettingsLimits};

#[cfg(not(target_arch = "wasm32"))]
pub use async_sink::{AsyncAuditSink, BackpressurePolicy};
pub use crypto::{EncryptionKey, SigningKey, VerifyingKey};
pub use domain::{
    AttrValue, AuditBundle, AuditChainTip, AuditCheckpoint, AuditEvent, AuditPayloadMode,
    AuditSeverity, ChainAnchor, MAX_EVENT_BYTES, PrunedRangeSummary, SignedAuditEntry, SignerRole,
    SpanBookend, verify_audit_chain, verify_bundle_continuity, verify_no_rollback,
};
pub use error::LogatoError;
pub use id::{DeviceId, KeyId, LogId, SpanId, TraceId, UserId};
pub use logger::{AuditLogger, AuditLoggerBuilder};
/// The version that [`PostgresAuditSink`] uses.
#[cfg(all(feature = "postgres", not(target_arch = "wasm32")))]
pub use postgres;
#[cfg(all(feature = "postgres", not(target_arch = "wasm32")))]
pub use postgres_sink::PostgresAuditSink;
pub use query::{AuditQuery, AuditQueryResult, AuditRecord, DEFAULT_MAX_SCANNED_ENTRIES};
pub use retention::{
    RetentionPolicy, RetentionPolicyBuilder, RetentionReport, VerifiedBundles, execute_retention,
    execute_retention_with_keys, load_verified_bundles,
};
/// The version that [`SharedSqliteConnection`] belongs to.
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use rusqlite;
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
