//! What a log is made of: [`AuditEvent`], [`SignedAuditEntry`],
//! [`AuditCheckpoint`], [`AuditBundle`], [`PrunedRangeSummary`], and offline chain verification.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::codec::{Malformed, Tag, WireDecoder, WireEncoder};
use crate::crypto::{EncryptionKey, SigningKey, VerifyingKey, hash, same};
use crate::error::LogatoError;
use crate::id::{DeviceId, KeyId, LogId, SpanId, TraceId, UserId};
use crate::trace::TraceContext;

const ENTRY_HASH_DOMAIN: &[u8] = b"logato.v1.entry-hash\0";
const CHECKPOINT_DOMAIN: &[u8] = b"logato.v1.checkpoint\0";
const BUNDLE_DOMAIN: &[u8] = b"logato.v1.bundle\0";
const PRUNED_DOMAIN: &[u8] = b"logato.v1.pruned-range\0";
const ENTRY_MAGIC: &[u8; 4] = b"LGTO";
const ENTRY_VERSION: u8 = 1;
const EVENT_VERSION: u8 = 1;
const BUNDLE_MAGIC: &[u8; 4] = b"LGBD";
const BUNDLE_VERSION: u8 = 1;

/// Largest encoded [`AuditEvent`] that can be logged, in bytes.
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// Severity tier for configurable sink filtering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AuditSeverity {
    /// Low-level security diagnostics.
    Debug = 1,
    /// Standard operational security event (e.g., successful login, token issuance).
    #[default]
    Info = 2,
    /// Notable administrative change (e.g., role assigned, group created).
    Notice = 3,
    /// Suspicious or sensitive event (e.g., failed MFA, password reset, role revocation).
    Warning = 4,
    /// High-impact event (e.g., all sessions revoked, a damaged log, a leaked key).
    Critical = 5,
}

impl AuditSeverity {
    pub(crate) const fn from_u8(b: u8) -> Result<Self, Malformed> {
        match b {
            1 => Ok(Self::Debug),
            2 => Ok(Self::Info),
            3 => Ok(Self::Notice),
            4 => Ok(Self::Warning),
            5 => Ok(Self::Critical),
            _ => Err(Malformed),
        }
    }
}

/// Encoding mode of [`SignedAuditEntry::payload_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditPayloadMode {
    /// Default mode: the payload is encrypted.
    Encrypted = 1,
    /// Opt-in mode: anyone who can read the store can read the payload.
    PlaintextOptIn = 2,
}

impl AuditPayloadMode {
    const fn from_u8(b: u8) -> Result<Self, Malformed> {
        match b {
            1 => Ok(Self::Encrypted),
            2 => Ok(Self::PlaintextOptIn),
            _ => Err(Malformed),
        }
    }
}

/// Lifecycle marker carried only by the automatic bookend events of a trace span.
///
/// Set exclusively by [`crate::AuditTraceBuilder::start`] and the [`crate::AuditTrace`] closing
/// methods; ordinary events never carry one, whatever their action name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SpanBookend {
    /// The span started.
    Started = 1,
    /// The span finished successfully.
    Completed = 2,
    /// The span finished with a failure.
    Failed = 3,
    /// The span handle was dropped without being finished or failed.
    Abandoned = 4,
}

impl SpanBookend {
    const fn from_u8(b: u8) -> Result<Self, Malformed> {
        match b {
            1 => Ok(Self::Started),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Failed),
            4 => Ok(Self::Abandoned),
            _ => Err(Malformed),
        }
    }

    /// Dotted action suffix used by this bookend (`"started"`, `"completed"`, ...).
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Abandoned => "abandoned",
        }
    }
}

/// The value of an event's attribute.
///
/// [`AuditEvent::with_attr`] takes text, whole numbers and `bool` directly. Record a fraction as
/// text, or in a smaller unit such as cents or milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttrValue {
    /// Text.
    Text(String),
    /// A whole number. It holds every value of Rust's integer types up to 64 bits.
    Integer(i128),
    /// Yes or no.
    Bool(bool),
}

impl AttrValue {
    /// The text, if this is text.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Integer(_) | Self::Bool(_) => None,
        }
    }

    fn write(&self, enc: &mut WireEncoder) -> Result<(), LogatoError> {
        match self {
            Self::Text(text) => enc.write_str(text)?,
            Self::Integer(number) => enc.write_i128(*number),
            Self::Bool(yes) => enc.write_bool(*yes),
        }
        Ok(())
    }

    fn read(dec: &mut WireDecoder<'_>) -> Result<Self, LogatoError> {
        Ok(if dec.next_is(Tag::I128) {
            Self::Integer(dec.read_i128()?)
        } else if dec.next_is(Tag::Bool) {
            Self::Bool(dec.read_bool()?)
        } else {
            Self::Text(dec.read_str()?.to_owned())
        })
    }
}

impl core::fmt::Display for AttrValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Integer(number) => write!(f, "{number}"),
            Self::Bool(yes) => write!(f, "{yes}"),
        }
    }
}

macro_rules! attr_from {
    ($($from:ty: $value:ident => $to:expr;)*) => {$(
        impl From<$from> for AttrValue {
            fn from($value: $from) -> Self {
                $to
            }
        }
    )*};
}

attr_from! {
    String: v => Self::Text(v);
    &String: v => Self::Text(v.clone());
    &str: v => Self::Text(v.to_owned());
    std::borrow::Cow<'_, str>: v => Self::Text(v.into_owned());
    bool: v => Self::Bool(v);
    u8: v => Self::Integer(v.into());
    u16: v => Self::Integer(v.into());
    u32: v => Self::Integer(v.into());
    u64: v => Self::Integer(v.into());
    usize: v => Self::Integer(v as i128);
    i8: v => Self::Integer(v.into());
    i16: v => Self::Integer(v.into());
    i32: v => Self::Integer(v.into());
    i64: v => Self::Integer(v.into());
    isize: v => Self::Integer(v as i128);
}

/// Adds one method for each severity that logs an action by its name alone.
macro_rules! shorthands {
    ($log:ident -> $out:ty) => {
        /// Logs a `Debug` action by name.
        pub fn debug(&self, action: impl Into<String>) -> Result<$out, LogatoError> {
            self.$log(&AuditEvent::debug(action))
        }

        /// Logs an ordinary action by name, such as `"backup.completed"`.
        pub fn info(&self, action: impl Into<String>) -> Result<$out, LogatoError> {
            self.$log(&AuditEvent::info(action))
        }

        /// Logs an important but expected action by name, such as `"billing.invoice.exported"`.
        pub fn notice(&self, action: impl Into<String>) -> Result<$out, LogatoError> {
            self.$log(&AuditEvent::notice(action))
        }

        /// Logs a suspicious or sensitive action by name, such as `"login.failed"`.
        pub fn warn(&self, action: impl Into<String>) -> Result<$out, LogatoError> {
            self.$log(&AuditEvent::warn(action))
        }

        /// Logs an action that needs attention at once by name, such as `"keys.exported"`.
        pub fn critical(&self, action: impl Into<String>) -> Result<$out, LogatoError> {
            self.$log(&AuditEvent::critical(action))
        }
    };
}
pub(crate) use shorthands;

/// Extensible structured audit event for any application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Severity level for sink filtering.
    pub severity: AuditSeverity,
    /// Dotted event category (e.g., `"auth.login_failed"`, `"billing.invoice.exported"`).
    pub action: String,
    /// Optional acting user identifier.
    pub actor_user: Option<UserId>,
    /// Optional acting device identifier.
    pub actor_device: Option<DeviceId>,
    /// Optional target resource type (e.g., `"user"`, `"document"`).
    pub target_kind: Option<String>,
    /// Optional target resource identifier string.
    pub target_id: Option<String>,
    /// Extensible structured key-value attributes.
    pub attributes: BTreeMap<String, AttrValue>,
    /// Optional correlated trace identifier grouping related actions end-to-end.
    pub trace_id: Option<TraceId>,
    /// Optional span identifier for this unit of work within a trace.
    pub span_id: Option<SpanId>,
    /// Optional parent span identifier for nested sub-tasks within a trace.
    pub parent_span_id: Option<SpanId>,
    /// Span lifecycle marker, present only on automatic span bookend events.
    pub(crate) bookend: Option<SpanBookend>,
}

impl AuditEvent {
    /// Starts a fluent [`AuditEvent`] with `severity` and dotted `action` name.
    pub fn new(severity: AuditSeverity, action: impl Into<String>) -> Self {
        Self {
            severity,
            action: action.into(),
            actor_user: None,
            actor_device: None,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            bookend: None,
        }
    }

    /// An event for diagnosing problems.
    pub fn debug(action: impl Into<String>) -> Self {
        Self::new(AuditSeverity::Debug, action)
    }

    /// An ordinary event, such as `"backup.completed"`.
    pub fn info(action: impl Into<String>) -> Self {
        Self::new(AuditSeverity::Info, action)
    }

    /// An important but expected event, such as `"billing.invoice.exported"`.
    pub fn notice(action: impl Into<String>) -> Self {
        Self::new(AuditSeverity::Notice, action)
    }

    /// A suspicious or sensitive event, such as `"login.failed"`.
    pub fn warn(action: impl Into<String>) -> Self {
        Self::new(AuditSeverity::Warning, action)
    }

    /// An event that needs attention at once, such as `"keys.exported"`.
    pub fn critical(action: impl Into<String>) -> Self {
        Self::new(AuditSeverity::Critical, action)
    }

    /// Returns the span lifecycle marker when this is an automatic span bookend event.
    #[must_use]
    pub const fn bookend(&self) -> Option<SpanBookend> {
        self.bookend
    }

    pub(crate) const fn with_bookend(mut self, bookend: SpanBookend) -> Self {
        self.bookend = Some(bookend);
        self
    }

    /// Attaches the acting [`UserId`].
    #[must_use]
    pub const fn with_actor_user(mut self, user_id: UserId) -> Self {
        self.actor_user = Some(user_id);
        self
    }

    /// Attaches the acting [`DeviceId`].
    #[must_use]
    pub const fn with_actor_device(mut self, device_id: DeviceId) -> Self {
        self.actor_device = Some(device_id);
        self
    }

    /// Attaches the target resource kind and identifier.
    #[must_use]
    pub fn with_target(mut self, kind: impl Into<String>, id: impl Into<String>) -> Self {
        self.target_kind = Some(kind.into());
        self.target_id = Some(id.into());
        self
    }

    /// Attaches a custom structured attribute pair. The value can be text, a whole number or a
    /// `bool`.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<AttrValue>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Adds each of `attributes` that this event does not have yet.
    pub(crate) fn fill_attributes(&mut self, attributes: &BTreeMap<String, AttrValue>) {
        for (key, value) in attributes {
            self.attributes
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
    }

    /// Attaches a correlated [`TraceId`] to this event.
    #[must_use]
    pub const fn with_trace(mut self, trace_id: TraceId) -> Self {
        self.trace_id = Some(trace_id);
        self
    }

    /// Attaches explicit trace and span correlation identifiers to this event.
    #[must_use]
    pub const fn with_span(
        mut self,
        trace_id: TraceId,
        span_id: SpanId,
        parent_span_id: Option<SpanId>,
    ) -> Self {
        self.trace_id = Some(trace_id);
        self.span_id = Some(span_id);
        self.parent_span_id = parent_span_id;
        self
    }

    /// Attaches a [`TraceContext`] (`trace_id`, `span_id`, and optional `parent_span_id`).
    #[must_use]
    pub const fn with_trace_context(mut self, ctx: TraceContext) -> Self {
        self.trace_id = Some(ctx.trace_id);
        self.span_id = Some(ctx.span_id);
        self.parent_span_id = ctx.parent_span_id;
        self
    }

    /// Trace fields must be complete and must not hold empty identifiers.
    fn check_trace(&self) -> Result<(), LogatoError> {
        let orphan = self.trace_id.is_none()
            && (self.span_id.is_some() || self.parent_span_id.is_some() || self.bookend.is_some());
        let empty = self.trace_id.is_some_and(|t| t.is_nil())
            || self.span_id.is_some_and(|s| s.is_nil())
            || self.parent_span_id.is_some_and(|p| p.is_nil());
        if orphan || empty || (self.bookend.is_some() && self.span_id.is_none()) {
            return Err(LogatoError::InvalidEncoding);
        }
        Ok(())
    }

    /// Encodes this event into canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, LogatoError> {
        self.check_trace()?;
        let mut enc = WireEncoder::new();
        enc.write_u8(EVENT_VERSION);
        enc.write_u8(self.severity as u8);
        enc.write_str(&self.action)?;
        write_opt_id16(&mut enc, self.actor_user.map(|u| *u.as_bytes()));
        write_opt_id16(&mut enc, self.actor_device.map(|d| *d.as_bytes()));
        write_opt_str(&mut enc, self.target_kind.as_deref())?;
        write_opt_str(&mut enc, self.target_id.as_deref())?;
        let count =
            u32::try_from(self.attributes.len()).map_err(|_| LogatoError::InvalidEncoding)?;
        enc.write_array_header(count);
        for (k, v) in &self.attributes {
            enc.write_str(k)?;
            v.write(&mut enc)?;
        }
        write_opt_id16(&mut enc, self.trace_id.map(|t| *t.as_bytes()));
        write_opt_id16(&mut enc, self.span_id.map(|s| *s.as_bytes()));
        write_opt_id16(&mut enc, self.parent_span_id.map(|p| *p.as_bytes()));
        // Zero means that this is an ordinary event.
        enc.write_u8(self.bookend.map_or(0, |bookend| bookend as u8));
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`AuditEvent`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, LogatoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_u8()? != EVENT_VERSION {
            return Err(LogatoError::InvalidEncoding);
        }
        let severity = AuditSeverity::from_u8(dec.read_u8()?)?;
        let action = dec.read_str()?.to_owned();
        let actor_user = read_opt_id16(&mut dec)?.map(UserId::from_bytes);
        let actor_device = read_opt_id16(&mut dec)?.map(DeviceId::from_bytes);
        let target_kind = read_opt_str(&mut dec)?;
        let target_id = read_opt_str(&mut dec)?;
        let count = dec.enter_array()? as usize;
        let mut attributes = BTreeMap::new();
        for _ in 0..count {
            let k = dec.read_str()?.to_owned();
            // Ascending keys only: any other order, or a repeated key, was not written by Logato.
            if attributes
                .last_key_value()
                .is_some_and(|(last, _)| *last >= k)
            {
                return Err(LogatoError::InvalidEncoding);
            }
            attributes.insert(k, AttrValue::read(&mut dec)?);
        }
        dec.exit_array();
        let trace_id = read_opt_id16(&mut dec)?.map(TraceId::from_bytes);
        let span_id = read_opt_id16(&mut dec)?.map(SpanId::from_bytes);
        let parent_span_id = read_opt_id16(&mut dec)?.map(SpanId::from_bytes);
        let bookend = match dec.read_u8()? {
            0 => None,
            marker => Some(SpanBookend::from_u8(marker)?),
        };
        dec.finish()?;
        let event = Self {
            severity,
            action,
            actor_user,
            actor_device,
            target_kind,
            target_id,
            attributes,
            trace_id,
            span_id,
            parent_span_id,
            bookend,
        };
        event.check_trace()?;
        Ok(event)
    }
}

/// One hash-chained, `Ed25519`-signed entry in a tamper-evident log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuditEntry {
    /// Strictly monotonic sequence number (`1, 2, 3, ...`) per log.
    pub seq: u64,
    /// Log this belongs to.
    pub log_id: LogId,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Outer severity level (visible for sink routing even when payload is encrypted).
    pub severity: AuditSeverity,
    /// Whether `payload_bytes` is encrypted or explicit opt-in plaintext.
    pub payload_mode: AuditPayloadMode,
    /// `BLAKE3` `entry_hash` of entry `seq - 1` (`[0u8; 32]` for `seq == 1`).
    pub prev_hash: [u8; 32],
    /// Fingerprint of the `Ed25519` key that signed this entry.
    pub signer_key_id: KeyId,
    /// Encrypted event (default) or canonical `AuditEvent` bytes (plaintext opt-in).
    pub payload_bytes: Vec<u8>,
    /// `BLAKE3` digest binding every field above (including `payload_bytes`).
    pub entry_hash: [u8; 32],
    /// `Ed25519` signature over `entry_hash`.
    pub signature: [u8; 64],
}

impl SignedAuditEntry {
    /// Reads an entry that a database keeps under the number `seq` of a log. Searches go by these, so an
    /// entry with others could hide some, keep a search going for ever or show up in the wrong log.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub(crate) fn from_row(log_id: LogId, seq: i64, blob: &[u8]) -> Result<Self, LogatoError> {
        let entry = Self::from_canonical_bytes(blob)?;
        if entry.log_id != log_id {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "stored entry {seq} belongs to another log"
            )));
        }
        if i64::try_from(entry.seq) != Ok(seq) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "stored entry {seq} says that it is entry {}",
                entry.seq
            )));
        }
        Ok(entry)
    }

    /// Builds, optionally encrypts, hashes, and signs a new [`SignedAuditEntry`].
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        seq: u64,
        log_id: LogId,
        timestamp_ms: u64,
        prev_hash: [u8; 32],
        event: &AuditEvent,
        encrypt_key: Option<&EncryptionKey>,
        signer: &SigningKey,
    ) -> Result<Self, LogatoError> {
        let raw_event = Zeroizing::new(event.to_canonical_bytes()?);
        if raw_event.len() > MAX_EVENT_BYTES {
            return Err(LogatoError::Config(format!(
                "the event is larger than {MAX_EVENT_BYTES} bytes"
            )));
        }
        let (payload_mode, payload_bytes) = match encrypt_key {
            Some(key) => (
                AuditPayloadMode::Encrypted,
                key.seal(log_id, seq, &raw_event)?,
            ),
            None => (AuditPayloadMode::PlaintextOptIn, raw_event.to_vec()),
        };

        let signer_key_id = signer.verifying_key().key_id();
        let entry_hash = hash(&entry_message(
            seq,
            log_id,
            timestamp_ms,
            event.severity,
            payload_mode,
            &prev_hash,
            signer_key_id,
            &payload_bytes,
        )?);
        let signature = signer.sign(&entry_hash);

        Ok(Self {
            seq,
            log_id,
            timestamp_ms,
            severity: event.severity,
            payload_mode,
            prev_hash,
            signer_key_id,
            payload_bytes,
            entry_hash,
            signature,
        })
    }

    /// Verifies this entry's `BLAKE3` hash and `Ed25519` signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), LogatoError> {
        if verifying_key.key_id() != self.signer_key_id {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "entry {} signer key_id mismatch",
                self.seq
            )));
        }
        let expected_hash = hash(&entry_message(
            self.seq,
            self.log_id,
            self.timestamp_ms,
            self.severity,
            self.payload_mode,
            &self.prev_hash,
            self.signer_key_id,
            &self.payload_bytes,
        )?);
        if !same(&expected_hash, &self.entry_hash) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "entry {} hash mismatch",
                self.seq
            )));
        }
        verifying_key
            .verify(&self.entry_hash, &self.signature)
            .map_err(|_| {
                LogatoError::ChainIntegrityViolation(format!(
                    "entry {} invalid signature",
                    self.seq
                ))
            })
    }

    /// Decrypts (when `Encrypted`) or decodes (when `PlaintextOptIn`) the inner [`AuditEvent`].
    /// Fails if the entry shows another severity than its event.
    pub fn open_event(
        &self,
        decrypt_key: Option<&EncryptionKey>,
    ) -> Result<AuditEvent, LogatoError> {
        let event = match self.payload_mode {
            AuditPayloadMode::Encrypted => {
                let ek = decrypt_key.ok_or_else(|| {
                    LogatoError::Config(
                        "decrypt_key required to open encrypted audit entry".to_owned(),
                    )
                })?;
                AuditEvent::from_canonical_bytes(&ek.open(
                    self.log_id,
                    self.seq,
                    &self.payload_bytes,
                )?)?
            }
            AuditPayloadMode::PlaintextOptIn => {
                AuditEvent::from_canonical_bytes(&self.payload_bytes)?
            }
        };
        // The severity outside the encryption is the one that searches and displays filter by.
        if event.severity != self.severity {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "entry {} shows another severity than its event",
                self.seq
            )));
        }
        Ok(event)
    }

    /// Encodes this entry into canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, LogatoError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ENTRY_MAGIC)?;
        enc.write_u8(ENTRY_VERSION);
        enc.write_u64(self.seq);
        enc.write_bytes(self.log_id.as_bytes())?;
        enc.write_u64(self.timestamp_ms);
        enc.write_u8(self.severity as u8);
        enc.write_u8(self.payload_mode as u8);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_id16(self.signer_key_id.as_bytes());
        enc.write_bytes(&self.payload_bytes)?;
        enc.write_bytes(&self.entry_hash)?;
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`SignedAuditEntry`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, LogatoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != ENTRY_MAGIC || dec.read_u8()? != ENTRY_VERSION {
            return Err(LogatoError::InvalidEncoding);
        }
        let seq = dec.read_u64()?;
        let log_id = LogId::from_bytes(read_array(&mut dec)?);
        let timestamp_ms = dec.read_u64()?;
        let severity = AuditSeverity::from_u8(dec.read_u8()?)?;
        let payload_mode = AuditPayloadMode::from_u8(dec.read_u8()?)?;
        let prev_hash = read_array(&mut dec)?;
        let signer_key_id = KeyId::from_bytes(dec.read_id16()?);
        let payload_bytes = dec.read_bytes()?.to_vec();
        let entry_hash = read_array(&mut dec)?;
        let signature = read_array(&mut dec)?;
        dec.finish()?;
        Ok(Self {
            seq,
            log_id,
            timestamp_ms,
            severity,
            payload_mode,
            prev_hash,
            signer_key_id,
            payload_bytes,
            entry_hash,
            signature,
        })
    }
}

/// Signed anchor summarizing the chain up through `end_seq` (enables hot-table compaction and
/// client-side tail-truncation / rollback detection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    /// Log this belongs to.
    pub log_id: LogId,
    /// Highest sequence number covered by this checkpoint.
    pub end_seq: u64,
    /// `entry_hash` of entry `end_seq`.
    pub end_hash: [u8; 32],
    /// Checkpoint issuance timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional `BLAKE3` digest of the cold [`AuditBundle`] archived up through `end_seq`.
    pub bundle_hash: Option<[u8; 32]>,
    /// Fingerprint of the authority key signing this checkpoint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature over the canonical checkpoint digest.
    pub signature: [u8; 64],
}

impl AuditCheckpoint {
    /// Signs a new [`AuditCheckpoint`] with `signer`.
    pub fn sign(
        log_id: LogId,
        end_seq: u64,
        end_hash: [u8; 32],
        created_at_ms: u64,
        bundle_hash: Option<[u8; 32]>,
        signer: &SigningKey,
    ) -> Result<Self, LogatoError> {
        let signer_key_id = signer.verifying_key().key_id();
        let digest = hash(&checkpoint_message(
            log_id,
            end_seq,
            &end_hash,
            created_at_ms,
            bundle_hash.as_ref(),
            signer_key_id,
        )?);
        let signature = signer.sign(&digest);
        Ok(Self {
            log_id,
            end_seq,
            end_hash,
            created_at_ms,
            bundle_hash,
            signer_key_id,
            signature,
        })
    }

    /// Verifies this checkpoint's `Ed25519` signature.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), LogatoError> {
        if vk.key_id() != self.signer_key_id {
            return Err(LogatoError::ChainIntegrityViolation(
                "checkpoint signer key_id mismatch".to_owned(),
            ));
        }
        let digest = hash(&checkpoint_message(
            self.log_id,
            self.end_seq,
            &self.end_hash,
            self.created_at_ms,
            self.bundle_hash.as_ref(),
            self.signer_key_id,
        )?);
        vk.verify(&digest, &self.signature).map_err(|_| {
            LogatoError::ChainIntegrityViolation("checkpoint signature invalid".to_owned())
        })
    }
}

/// Signed attestation recording an intentionally policy-thinned cold window without breaking the
/// surrounding chain's cryptographic verifiability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedRangeSummary {
    /// Log this belongs to.
    pub log_id: LogId,
    /// First pruned sequence number (inclusive).
    pub from_seq: u64,
    /// Last pruned sequence number (inclusive).
    pub to_seq: u64,
    /// `prev_hash` entering `from_seq`.
    pub prev_hash: [u8; 32],
    /// `entry_hash` leaving `to_seq`.
    pub end_hash: [u8; 32],
    /// Number of entries removed in this thinned window.
    pub entry_count: u64,
    /// `BLAKE3` digest of the pruned bundle.
    pub bundle_hash: [u8; 32],
    /// Timestamp when retention thinning executed.
    pub pruned_at_ms: u64,
    /// Signing key fingerprint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature attesting that this gap was intentional retention thinning.
    pub signature: [u8; 64],
}

impl PrunedRangeSummary {
    /// Signs a [`PrunedRangeSummary`] attesting the legitimate thinning of `bundle`.
    ///
    /// `bundle` is fully verified first; this variant accepts only bundles whose entries and
    /// bundle signature were all produced by `signer`. Use [`Self::from_bundle_with`] when other
    /// keys signed entries in the bundle.
    pub fn from_bundle(
        bundle: &AuditBundle,
        pruned_at_ms: u64,
        signer: &SigningKey,
    ) -> Result<Self, LogatoError> {
        let vk = signer.verifying_key();
        Self::from_bundle_with(bundle, pruned_at_ms, signer, |_, kid| {
            (kid == vk.key_id()).then_some(vk)
        })
    }

    /// Verifies `bundle` against `resolve_vk` and only then signs a [`PrunedRangeSummary`]
    /// attesting its legitimate thinning.
    pub fn from_bundle_with(
        bundle: &AuditBundle,
        pruned_at_ms: u64,
        signer: &SigningKey,
        resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
    ) -> Result<Self, LogatoError> {
        bundle.verify_with(resolve_vk)?;
        let signer_key_id = signer.verifying_key().key_id();
        let entry_count = bundle.entries.len() as u64;
        let digest = hash(&pruned_message(
            bundle.log_id,
            bundle.from_seq,
            bundle.to_seq,
            &bundle.prev_hash,
            &bundle.end_hash,
            entry_count,
            &bundle.bundle_hash,
            pruned_at_ms,
            signer_key_id,
        )?);
        let signature = signer.sign(&digest);
        Ok(Self {
            log_id: bundle.log_id,
            from_seq: bundle.from_seq,
            to_seq: bundle.to_seq,
            prev_hash: bundle.prev_hash,
            end_hash: bundle.end_hash,
            entry_count,
            bundle_hash: bundle.bundle_hash,
            pruned_at_ms,
            signer_key_id,
            signature,
        })
    }

    /// Verifies the signed retention attestation.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), LogatoError> {
        if vk.key_id() != self.signer_key_id {
            return Err(LogatoError::ChainIntegrityViolation(
                "pruned summary key_id mismatch".to_owned(),
            ));
        }
        let digest = hash(&pruned_message(
            self.log_id,
            self.from_seq,
            self.to_seq,
            &self.prev_hash,
            &self.end_hash,
            self.entry_count,
            &self.bundle_hash,
            self.pruned_at_ms,
            self.signer_key_id,
        )?);
        vk.verify(&digest, &self.signature).map_err(|_| {
            LogatoError::ChainIntegrityViolation("pruned summary signature invalid".to_owned())
        })
    }
}

/// Immutable cold-storage archive window bundling a contiguous range of [`SignedAuditEntry`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBundle {
    /// Log this belongs to.
    pub log_id: LogId,
    /// First entry sequence in this bundle.
    pub from_seq: u64,
    /// Last entry sequence in this bundle.
    pub to_seq: u64,
    /// Timestamp of earliest entry in this bundle.
    pub first_timestamp_ms: u64,
    /// Timestamp of latest entry in this bundle.
    pub last_timestamp_ms: u64,
    /// `prev_hash` entering `from_seq`.
    pub prev_hash: [u8; 32],
    /// `entry_hash` of `to_seq`.
    pub end_hash: [u8; 32],
    /// Contiguous signed entries contained in this window.
    pub entries: Vec<SignedAuditEntry>,
    /// `BLAKE3` digest committing to the entire bundle.
    pub bundle_hash: [u8; 32],
    /// Signer key fingerprint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature over `bundle_hash`.
    pub signature: [u8; 64],
}

impl AuditBundle {
    /// Packs and signs a contiguous non-empty window of [`SignedAuditEntry`]s into a cold bundle.
    pub fn seal_window(
        entries: Vec<SignedAuditEntry>,
        signer: &SigningKey,
    ) -> Result<Self, LogatoError> {
        let first = entries
            .first()
            .ok_or_else(|| LogatoError::Config("cannot create empty audit bundle".to_owned()))?;
        let last = entries
            .last()
            .ok_or_else(|| LogatoError::Config("cannot create empty audit bundle".to_owned()))?;

        let log_id = first.log_id;
        let from_seq = first.seq;
        let to_seq = last.seq;
        let first_timestamp_ms = first.timestamp_ms;
        let last_timestamp_ms = last.timestamp_ms;
        let prev_hash = first.prev_hash;
        let end_hash = last.entry_hash;

        let signer_key_id = signer.verifying_key().key_id();
        let mut bundle = Self {
            log_id,
            from_seq,
            to_seq,
            first_timestamp_ms,
            last_timestamp_ms,
            prev_hash,
            end_hash,
            entries,
            bundle_hash: [0u8; 32],
            signer_key_id,
            signature: [0u8; 64],
        };
        bundle.bundle_hash = hash(&bundle.message()?);
        bundle.signature = signer.sign(&bundle.bundle_hash);
        Ok(bundle)
    }

    /// Newest entry timestamp in this bundle, read from the signed entries.
    #[must_use]
    pub fn newest_timestamp_ms(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| e.timestamp_ms)
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn message(&self) -> Result<Vec<u8>, Malformed> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(BUNDLE_DOMAIN)?;
        enc.write_bytes(self.log_id.as_bytes())?;
        enc.write_u64(self.from_seq);
        enc.write_u64(self.to_seq);
        enc.write_u64(self.first_timestamp_ms);
        enc.write_u64(self.last_timestamp_ms);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_bytes(&self.end_hash)?;
        enc.write_id16(self.signer_key_id.as_bytes());
        for e in &self.entries {
            enc.write_bytes(&e.entry_hash)?;
        }
        Ok(enc.finish())
    }

    /// Serializes this cold bundle into canonical binary bytes for archival storage.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, LogatoError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(BUNDLE_MAGIC)?;
        enc.write_u8(BUNDLE_VERSION);
        enc.write_bytes(self.log_id.as_bytes())?;
        enc.write_u64(self.from_seq);
        enc.write_u64(self.to_seq);
        enc.write_u64(self.first_timestamp_ms);
        enc.write_u64(self.last_timestamp_ms);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_bytes(&self.end_hash)?;
        let count = u32::try_from(self.entries.len()).map_err(|_| LogatoError::InvalidEncoding)?;
        enc.write_array_header(count);
        for e in &self.entries {
            enc.write_bytes(&e.to_canonical_bytes()?)?;
        }
        enc.write_bytes(&self.bundle_hash)?;
        enc.write_id16(self.signer_key_id.as_bytes());
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`AuditBundle`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, LogatoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != BUNDLE_MAGIC || dec.read_u8()? != BUNDLE_VERSION {
            return Err(LogatoError::InvalidEncoding);
        }
        let log_id = LogId::from_bytes(read_array(&mut dec)?);
        let from_seq = dec.read_u64()?;
        let to_seq = dec.read_u64()?;
        let first_timestamp_ms = dec.read_u64()?;
        let last_timestamp_ms = dec.read_u64()?;
        let prev_hash = read_array(&mut dec)?;
        let end_hash = read_array(&mut dec)?;
        let count = dec.enter_array()? as usize;
        let mut entries = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            entries.push(SignedAuditEntry::from_canonical_bytes(dec.read_bytes()?)?);
        }
        dec.exit_array();
        let bundle_hash = read_array(&mut dec)?;
        let signer_key_id = KeyId::from_bytes(dec.read_id16()?);
        let signature = read_array(&mut dec)?;
        dec.finish()?;

        Ok(Self {
            log_id,
            from_seq,
            to_seq,
            first_timestamp_ms,
            last_timestamp_ms,
            prev_hash,
            end_hash,
            entries,
            bundle_hash,
            signer_key_id,
            signature,
        })
    }

    /// Verifies this cold bundle against a single key that signed both the bundle and every
    /// contained entry. Use [`Self::verify_with`] when entries were signed by other keys.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), LogatoError> {
        if vk.key_id() != self.signer_key_id {
            return Err(LogatoError::ChainIntegrityViolation(
                "audit bundle signer key_id mismatch".to_owned(),
            ));
        }
        self.verify_with(|_, kid| (kid == vk.key_id()).then_some(*vk))
    }

    /// Verifies this cold bundle's header fields, internal entry hash chain, every entry
    /// signature, the `BLAKE3` bundle digest, and the bundle's `Ed25519` signature, resolving the
    /// bundle signer and each entry signer through `resolve_vk`.
    pub fn verify_with(
        &self,
        resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
    ) -> Result<(), LogatoError> {
        let bundle_vk = resolve_vk(SignerRole::Authority, self.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown audit bundle signing key".to_owned())
        })?;
        let first = self.entries.first().ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("audit bundle has no entries".to_owned())
        })?;
        let last = self.entries.last().ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("audit bundle has no entries".to_owned())
        })?;
        if first.log_id != self.log_id
            || first.seq != self.from_seq
            || last.seq != self.to_seq
            || first.prev_hash != self.prev_hash
            || last.entry_hash != self.end_hash
            || first.timestamp_ms != self.first_timestamp_ms
            || last.timestamp_ms != self.last_timestamp_ms
        {
            return Err(LogatoError::ChainIntegrityViolation(
                "audit bundle header does not match contained entries".to_owned(),
            ));
        }
        let mut expected_seq = self.from_seq;
        let mut expected_prev = self.prev_hash;
        for entry in &self.entries {
            if entry.log_id != self.log_id
                || entry.seq != expected_seq
                || entry.prev_hash != expected_prev
            {
                return Err(LogatoError::ChainIntegrityViolation(
                    "audit bundle internal chain broken".to_owned(),
                ));
            }
            let vk = resolve_vk(SignerRole::Entry, entry.signer_key_id).ok_or_else(|| {
                LogatoError::ChainIntegrityViolation(format!(
                    "unknown signer key for entry {}",
                    entry.seq
                ))
            })?;
            entry.verify(&vk)?;
            expected_seq = seq_after(entry.seq)?;
            expected_prev = entry.entry_hash;
        }
        if !same(&hash(&self.message()?), &self.bundle_hash) {
            return Err(LogatoError::ChainIntegrityViolation(
                "audit bundle digest mismatch".to_owned(),
            ));
        }
        bundle_vk
            .verify(&self.bundle_hash, &self.signature)
            .map_err(|_| {
                LogatoError::ChainIntegrityViolation("audit bundle signature invalid".to_owned())
            })
    }
}

/// The sequence number that follows `seq`. No entry may use the last possible number.
pub(crate) fn seq_after(seq: u64) -> Result<u64, LogatoError> {
    seq.checked_add(1).ok_or_else(|| {
        LogatoError::ChainIntegrityViolation("the sequence number is out of range".to_owned())
    })
}

pub(crate) fn foreign_record() -> LogatoError {
    LogatoError::ChainIntegrityViolation("a record belongs to another log".to_owned())
}

/// Checks that every removed range is signed and belongs to `log`.
fn verify_pruned(
    ranges: &[PrunedRangeSummary],
    log: Option<LogId>,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<(), LogatoError> {
    for summary in ranges {
        if log.is_some_and(|log| log != summary.log_id) {
            return Err(foreign_record());
        }
        let vk = resolve_vk(SignerRole::Authority, summary.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown pruned summary signing key".to_owned())
        })?;
        summary.verify(&vk)?;
    }
    Ok(())
}

/// Follows verified `pruned_ranges` from `expected_seq` towards `target_seq`. Every step moves
/// forward, so this always ends.
pub(crate) fn bridge_pruned(
    expected_seq: &mut u64,
    expected_prev: &mut [u8; 32],
    target_seq: u64,
    pruned_ranges: &[PrunedRangeSummary],
) -> Result<(), LogatoError> {
    while *expected_seq < target_seq {
        let Some(bridge) = pruned_ranges.iter().find(|p| {
            p.from_seq == *expected_seq
                && p.to_seq >= p.from_seq
                && same(&p.prev_hash, expected_prev)
        }) else {
            return Ok(());
        };
        *expected_seq = seq_after(bridge.to_seq)?;
        *expected_prev = bridge.end_hash;
    }
    Ok(())
}

/// Verifies that already verified cold `bundles` (ordered by `from_seq`) form one unbroken
/// chain: every bundle must start exactly where the previous one ended, or be joined to it by
/// signed [`PrunedRangeSummary`] attestations. Everything must belong to one log. When `tail` is
/// given, the chain must also end exactly at that hot [`AuditCheckpoint`], so a deleted trailing
/// bundle, or a database restored from an old backup, is detected as well.
///
/// The oldest bundle may start at any sequence number because hard expiry legitimately removes
/// the head of the archive. For the same reason a missing oldest bundle, or an empty archive,
/// is not an error.
pub fn verify_bundle_continuity(
    bundles: &[AuditBundle],
    pruned_ranges: &[PrunedRangeSummary],
    tail: Option<&AuditCheckpoint>,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<(), LogatoError> {
    let Some(first) = bundles.first() else {
        return Ok(());
    };
    if bundles.iter().any(|b| b.log_id != first.log_id)
        || tail.is_some_and(|cp| cp.log_id != first.log_id)
    {
        return Err(foreign_record());
    }
    verify_pruned(pruned_ranges, Some(first.log_id), &resolve_vk)?;
    let mut expected_seq = first.from_seq;
    let mut expected_prev = first.prev_hash;
    for bundle in bundles {
        bridge_pruned(
            &mut expected_seq,
            &mut expected_prev,
            bundle.from_seq,
            pruned_ranges,
        )?;
        if bundle.from_seq != expected_seq || !same(&bundle.prev_hash, &expected_prev) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "cold bundle chain broken at seq {expected_seq} (next bundle starts at {})",
                bundle.from_seq
            )));
        }
        expected_seq = seq_after(bundle.to_seq)?;
        expected_prev = bundle.end_hash;
    }
    if let Some(cp) = tail {
        let vk = resolve_vk(SignerRole::Authority, cp.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&vk)?;
        let after_checkpoint = seq_after(cp.end_seq)?;
        bridge_pruned(
            &mut expected_seq,
            &mut expected_prev,
            after_checkpoint,
            pruned_ranges,
        )?;
        if expected_seq != after_checkpoint || !same(&expected_prev, &cp.end_hash) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "cold bundle chain does not end at checkpoint seq {} (ends before seq {expected_seq})",
                cp.end_seq
            )));
        }
    }
    Ok(())
}

/// Small serialisable `(seq, entry_hash)` record of a chain head.
///
/// A database alone cannot prove that its newest rows were not removed: a truncated chain is
/// still a valid, shorter chain. To detect tail truncation an application must keep the latest
/// anchor (see [`crate::AuditLogger::head_anchor`]) somewhere outside the audit database and
/// present it on restart through [`crate::AuditLoggerBuilder::resume_with_anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainAnchor {
    /// Sequence number of the chain head (`0` for an empty chain).
    pub seq: u64,
    /// `entry_hash` of the chain head (`[0u8; 32]` for an empty chain).
    pub hash: [u8; 32],
}

impl ChainAnchor {
    /// Length in bytes of the fixed encoding produced by [`Self::to_bytes`].
    pub const ENCODED_LEN: usize = 40;

    /// Encodes this anchor as `seq` (big-endian `u64`) followed by the 32-byte hash.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..].copy_from_slice(&self.hash);
        out
    }

    /// Decodes an anchor previously produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LogatoError> {
        let (seq, hash) = bytes
            .split_first_chunk::<8>()
            .ok_or(LogatoError::InvalidEncoding)?;
        Ok(Self {
            seq: u64::from_be_bytes(*seq),
            hash: hash.try_into().map_err(|_| LogatoError::InvalidEncoding)?,
        })
    }
}

/// What a signature is needed for. Functions that check a log ask for a key with the role that it
/// must have.
///
/// Someone who may sign their own entries must not be given [`Self::Authority`]. That role can state
/// that entries were archived or removed on purpose, so it can hide what other people did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignerRole {
    /// Signed one entry.
    Entry,
    /// Signed a checkpoint, an archive or a removed range.
    Authority,
}

/// Verified tip summary returned by [`verify_audit_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChainTip {
    /// Highest verified sequence number (`0` when empty with no checkpoint).
    pub tip_seq: u64,
    /// Hash of `tip_seq` (`[0u8; 32]` when empty with no checkpoint).
    pub tip_hash: [u8; 32],
    /// Number of individual entries verified.
    pub verified_entries: usize,
}

/// Verifies a sequence of [`SignedAuditEntry`]s of one log offline, optionally anchored to a prior
/// [`AuditCheckpoint`] (from hot compaction) and/or known [`PrunedRangeSummary`] attestations.
///
/// `resolve_vk` returns the key with that ID only if it may sign in that [`SignerRole`]. This does
/// not know which log you expect, so compare `log_id` yourself.
pub fn verify_audit_chain(
    entries: &[SignedAuditEntry],
    anchor: Option<&AuditCheckpoint>,
    pruned_ranges: &[PrunedRangeSummary],
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<AuditChainTip, LogatoError> {
    let (mut expected_seq, mut expected_prev_hash) = if let Some(cp) = anchor {
        let cp_vk = resolve_vk(SignerRole::Authority, cp.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&cp_vk)?;
        (seq_after(cp.end_seq)?, cp.end_hash)
    } else {
        (1, [0u8; 32])
    };

    let log = anchor
        .map(|cp| cp.log_id)
        .or_else(|| entries.first().map(|e| e.log_id));
    verify_pruned(pruned_ranges, log, &resolve_vk)?;

    for entry in entries {
        if log != Some(entry.log_id) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "entry {} belongs to another log",
                entry.seq
            )));
        }
        // Bridge any legitimately signed thinned range immediately preceding `entry.seq`.
        bridge_pruned(
            &mut expected_seq,
            &mut expected_prev_hash,
            entry.seq,
            pruned_ranges,
        )?;
        if entry.seq > expected_seq {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "missing audit entry at seq {expected_seq} (found {})",
                entry.seq
            )));
        }
        if entry.seq != expected_seq {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "expected seq {expected_seq}, got {}",
                entry.seq
            )));
        }
        if !same(&entry.prev_hash, &expected_prev_hash) {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "broken prev_hash link at seq {}",
                entry.seq
            )));
        }
        let vk = resolve_vk(SignerRole::Entry, entry.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation(format!(
                "unknown signer key for entry {}",
                entry.seq
            ))
        })?;
        entry.verify(&vk)?;

        expected_seq = seq_after(entry.seq)?;
        expected_prev_hash = entry.entry_hash;
    }

    Ok(AuditChainTip {
        tip_seq: expected_seq.saturating_sub(1),
        tip_hash: expected_prev_hash,
        verified_entries: entries.len(),
    })
}

/// Checks a newly observed chain tip against a client's previously cached `(seq, hash)` checkpoint
/// to catch server tail-truncation or history forks immediately.
///
/// A fork is found only if `entries` still holds `last_seen_seq` or it is the tip. If that entry was
/// archived, this returns `Ok`. [`crate::AuditLoggerBuilder::resume_with_anchor`] also compares
/// with the checkpoint.
pub fn verify_no_rollback(
    last_seen_seq: u64,
    last_seen_hash: [u8; 32],
    entries: &[SignedAuditEntry],
    current_tip: AuditChainTip,
) -> Result<(), LogatoError> {
    if current_tip.tip_seq < last_seen_seq {
        return Err(LogatoError::RollbackDetected {
            expected_min_seq: last_seen_seq,
            observed_seq: current_tip.tip_seq,
        });
    }
    if last_seen_seq == current_tip.tip_seq && !same(&last_seen_hash, &current_tip.tip_hash) {
        return Err(LogatoError::ChainIntegrityViolation(format!(
            "split-view fork detected at seq {last_seen_seq}"
        )));
    }
    if let Some(entry) = entries.iter().find(|e| e.seq == last_seen_seq)
        && !same(&entry.entry_hash, &last_seen_hash)
    {
        return Err(LogatoError::ChainIntegrityViolation(format!(
            "history rewritten at seq {last_seen_seq}"
        )));
    }
    Ok(())
}

/// Everything an entry's hash covers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn entry_message(
    seq: u64,
    log_id: LogId,
    timestamp_ms: u64,
    severity: AuditSeverity,
    payload_mode: AuditPayloadMode,
    prev_hash: &[u8; 32],
    signer_key_id: KeyId,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, Malformed> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(ENTRY_HASH_DOMAIN)?;
    enc.write_u64(seq);
    enc.write_bytes(log_id.as_bytes())?;
    enc.write_u64(timestamp_ms);
    enc.write_u8(severity as u8);
    enc.write_u8(payload_mode as u8);
    enc.write_bytes(prev_hash)?;
    enc.write_id16(signer_key_id.as_bytes());
    enc.write_bytes(payload_bytes)?;
    Ok(enc.finish())
}

pub(crate) fn checkpoint_message(
    log_id: LogId,
    end_seq: u64,
    end_hash: &[u8; 32],
    created_at_ms: u64,
    bundle_hash: Option<&[u8; 32]>,
    signer_key_id: KeyId,
) -> Result<Vec<u8>, Malformed> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(CHECKPOINT_DOMAIN)?;
    enc.write_bytes(log_id.as_bytes())?;
    enc.write_u64(end_seq);
    enc.write_bytes(end_hash)?;
    enc.write_u64(created_at_ms);
    match bundle_hash {
        Some(h) => {
            enc.write_bool(true);
            enc.write_bytes(h)?;
        }
        None => enc.write_bool(false),
    }
    enc.write_id16(signer_key_id.as_bytes());
    Ok(enc.finish())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pruned_message(
    log_id: LogId,
    from_seq: u64,
    to_seq: u64,
    prev_hash: &[u8; 32],
    end_hash: &[u8; 32],
    entry_count: u64,
    bundle_hash: &[u8; 32],
    pruned_at_ms: u64,
    signer_key_id: KeyId,
) -> Result<Vec<u8>, Malformed> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(PRUNED_DOMAIN)?;
    enc.write_bytes(log_id.as_bytes())?;
    enc.write_u64(from_seq);
    enc.write_u64(to_seq);
    enc.write_bytes(prev_hash)?;
    enc.write_bytes(end_hash)?;
    enc.write_u64(entry_count);
    enc.write_bytes(bundle_hash)?;
    enc.write_u64(pruned_at_ms);
    enc.write_id16(signer_key_id.as_bytes());
    Ok(enc.finish())
}

fn read_array<const N: usize>(dec: &mut WireDecoder<'_>) -> Result<[u8; N], Malformed> {
    dec.read_bytes()?.try_into().map_err(|_| Malformed)
}

fn write_opt_id16(enc: &mut WireEncoder, id: Option<[u8; 16]>) {
    match id {
        Some(bytes) => {
            enc.write_bool(true);
            enc.write_id16(&bytes);
        }
        None => enc.write_bool(false),
    }
}

fn read_opt_id16(dec: &mut WireDecoder<'_>) -> Result<Option<[u8; 16]>, Malformed> {
    if dec.read_bool()? {
        Ok(Some(dec.read_id16()?))
    } else {
        Ok(None)
    }
}

fn write_opt_str(enc: &mut WireEncoder, s: Option<&str>) -> Result<(), Malformed> {
    match s {
        Some(v) => {
            enc.write_bool(true);
            enc.write_str(v)?;
        }
        None => enc.write_bool(false),
    }
    Ok(())
}

fn read_opt_str(dec: &mut WireDecoder<'_>) -> Result<Option<String>, Malformed> {
    if dec.read_bool()? {
        Ok(Some(dec.read_str()?.to_owned()))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: LogId = LogId::from_bytes([1; 32]);

    #[allow(clippy::unwrap_used)]
    fn signer() -> SigningKey {
        SigningKey::from_seed([1; 32]).unwrap()
    }

    fn resolve(_: SignerRole, id: KeyId) -> Option<VerifyingKey> {
        let key = signer().verifying_key();
        (id == key.key_id()).then_some(key)
    }

    fn entry(seq: u64, prev_hash: [u8; 32]) -> Result<SignedAuditEntry, LogatoError> {
        let event = AuditEvent::new(AuditSeverity::Info, "a").with_attr("k", "v");
        SignedAuditEntry::create(seq, LOG, 1, prev_hash, &event, None, &signer())
    }

    fn pruned(from_seq: u64, to_seq: u64) -> Result<PrunedRangeSummary, LogatoError> {
        pruned_in(LOG, from_seq, to_seq)
    }

    fn pruned_in(
        log_id: LogId,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<PrunedRangeSummary, LogatoError> {
        let mut summary = PrunedRangeSummary {
            log_id,
            from_seq,
            to_seq,
            prev_hash: [2; 32],
            end_hash: [2; 32],
            entry_count: 1,
            bundle_hash: [0; 32],
            pruned_at_ms: 1,
            signer_key_id: signer().verifying_key().key_id(),
            signature: [0; 64],
        };
        let digest = hash(&pruned_message(
            log_id,
            from_seq,
            to_seq,
            &summary.prev_hash,
            &summary.end_hash,
            1,
            &summary.bundle_hash,
            1,
            summary.signer_key_id,
        )?);
        summary.signature = signer().sign(&digest);
        Ok(summary)
    }

    #[test]
    fn the_last_sequence_number_is_refused() -> Result<(), LogatoError> {
        let checkpoint = |seq| AuditCheckpoint::sign(LOG, seq, [2; 32], 1, None, &signer());
        let last = entry(u64::MAX, [2; 32])?;
        let before_last = checkpoint(u64::MAX - 1)?;
        assert!(verify_audit_chain(&[], Some(&before_last), &[], resolve).is_ok());
        assert!(verify_audit_chain(&[], Some(&checkpoint(u64::MAX)?), &[], resolve).is_err());
        let entries = [last.clone()];
        assert!(verify_audit_chain(&entries, Some(&before_last), &[], resolve).is_err());

        let repeated = entry(u64::MAX, last.entry_hash)?;
        let bundle = AuditBundle::seal_window(vec![last, repeated], &signer())?;
        assert!(bundle.verify_with(resolve).is_err());
        Ok(())
    }

    #[test]
    fn a_pruned_range_never_leads_backwards() -> Result<(), LogatoError> {
        let anchor = AuditCheckpoint::sign(LOG, 4, [2; 32], 1, None, &signer())?;
        let entries = [entry(9, [2; 32])?];
        let verify = |ranges: &[PrunedRangeSummary]| {
            verify_audit_chain(&entries, Some(&anchor), ranges, resolve)
        };
        assert_eq!(verify(&[pruned(5, 8)?])?.tip_seq, 9);
        assert!(verify(&[pruned(5, 4)?]).is_err());
        assert!(verify(&[pruned(5, 7)?]).is_err());
        assert!(verify(&[pruned(5, u64::MAX)?]).is_err());
        Ok(())
    }

    #[test]
    fn records_of_another_log_are_refused() -> Result<(), LogatoError> {
        const OTHER: LogId = LogId::from_bytes([9; 32]);
        let first = entry(1, [0; 32])?;
        let tail = |log| AuditCheckpoint::sign(log, 1, first.entry_hash, 1, None, &signer());
        let bundles = [AuditBundle::seal_window(vec![first.clone()], &signer())?];
        for (log, accepted) in [(LOG, true), (OTHER, false)] {
            // It joins nothing, so only its log can be wrong.
            let range = [pruned_in(log, 50, 60)?];
            let entries = [first.clone()];
            let chain = verify_audit_chain(&entries, None, &range, resolve);
            assert_eq!(chain.is_ok(), accepted);
            let empty = verify_audit_chain(&[], Some(&tail(LOG)?), &range, resolve);
            assert_eq!(empty.is_ok(), accepted);
            let archive = verify_bundle_continuity(&bundles, &range, None, resolve);
            assert_eq!(archive.is_ok(), accepted);
            let ends = verify_bundle_continuity(&bundles, &[], Some(&tail(log)?), resolve);
            assert_eq!(ends.is_ok(), accepted);
        }
        Ok(())
    }

    #[test]
    fn an_entry_cannot_show_another_severity_than_its_event() -> Result<(), LogatoError> {
        let key = EncryptionKey::generate()?;
        for key in [None, Some(&key)] {
            let event = AuditEvent::critical("a");
            let mut entry = SignedAuditEntry::create(1, LOG, 1, [0; 32], &event, key, &signer())?;
            assert_eq!(entry.open_event(key)?, event);
            entry.severity = AuditSeverity::Debug;
            entry.entry_hash = hash(&entry_message(
                1,
                LOG,
                1,
                entry.severity,
                entry.payload_mode,
                &entry.prev_hash,
                entry.signer_key_id,
                &entry.payload_bytes,
            )?);
            entry.signature = signer().sign(&entry.entry_hash);
            entry.verify(&signer().verifying_key())?;
            assert!(entry.open_event(key).is_err());
        }
        Ok(())
    }

    #[test]
    fn attributes_decode_only_as_they_were_written() -> Result<(), LogatoError> {
        let event = AuditEvent::new(AuditSeverity::Info, "a")
            .with_attr("k", "1")
            .with_attr("m", "2");
        let bytes = event.to_canonical_bytes()?;
        assert_eq!(AuditEvent::from_canonical_bytes(&bytes)?, event);
        let second = bytes.iter().rposition(|b| *b == b'm');
        for key in *b"ka" {
            let mut changed = bytes.clone();
            changed[second.ok_or(LogatoError::InvalidEncoding)?] = key;
            assert!(AuditEvent::from_canonical_bytes(&changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn typed_attributes_read_back_exactly_and_text_is_stored_as_before() -> Result<(), LogatoError>
    {
        let mut event = AuditEvent::info("a")
            .with_attr("yes", true)
            .with_attr("no", false);
        for (i, number) in [i128::MIN, -1, 0, 1, u64::MAX.into(), i128::MAX]
            .into_iter()
            .enumerate()
        {
            event = event.with_attr(format!("n{i}"), AttrValue::Integer(number));
        }
        let event = event.with_attr("text", "1").with_attr("max", u64::MAX);
        let bytes = event.to_canonical_bytes()?;
        assert_eq!(AuditEvent::from_canonical_bytes(&bytes)?, event);
        assert_eq!(event.attributes["max"], AttrValue::Integer(u64::MAX.into()));
        for end in 0..bytes.len() {
            assert!(AuditEvent::from_canonical_bytes(&bytes[..end]).is_err());
        }

        // Written by the first version, which only had text.
        let first = b"\x02\x01\x02\x02\x07\0\0\0\x01a\x01\0\x01\0\x01\0\x01\0\x0a\0\0\0\x01\
            \x07\0\0\0\x01k\x07\0\0\0\x01v\x01\0\x01\0\x01\0\x02\0";
        let event = AuditEvent::info("a").with_attr("k", "v");
        assert_eq!(event.to_canonical_bytes()?, first);
        assert_eq!(AuditEvent::from_canonical_bytes(first)?, event);
        Ok(())
    }

    #[test]
    fn every_shape_of_event_reads_back_the_same() -> Result<(), LogatoError> {
        let severities = [
            AuditSeverity::Debug,
            AuditSeverity::Info,
            AuditSeverity::Notice,
            AuditSeverity::Warning,
            AuditSeverity::Critical,
        ];
        let mut written = 0;
        for shape in 0..1usize << 11 {
            let has = |bit: u32| shape >> bit & 1 == 1;
            let severity = severities[shape % severities.len()];
            let mut event = AuditEvent::new(severity, "action");
            event.actor_user = has(0).then(|| UserId::from_bytes([1; 16]));
            event.actor_device = has(1).then(|| DeviceId::from_bytes([2; 16]));
            event.target_kind = has(2).then(|| "kind".to_owned());
            event.target_id = has(3).then(String::new);
            event.trace_id = has(4).then(|| TraceId::from_bytes([3; 16]));
            event.span_id = has(5).then(|| SpanId::from_bytes([4; 16]));
            event.parent_span_id = has(6).then(|| SpanId::from_bytes([5; 16]));
            event.bookend = has(7).then_some(SpanBookend::Started);
            for (bit, key) in [(8, "z"), (9, ""), (10, "\u{e9}")] {
                if has(bit) {
                    event = event.with_attr(key, "value");
                }
            }
            // Incomplete trace fields are refused before anything is written.
            if let Ok(bytes) = event.to_canonical_bytes() {
                assert_eq!(AuditEvent::from_canonical_bytes(&bytes)?, event);
                written += 1;
            }
        }
        // Without a trace: no span, parent or bookend. With one: a bookend needs a span.
        assert_eq!(written, (1 + 6) << 7);
        Ok(())
    }

    #[test]
    fn every_changed_byte_of_a_stored_entry_is_noticed() -> Result<(), LogatoError> {
        let stored = entry(1, [0; 32])?.to_canonical_bytes()?;
        let accepted = |bytes: &[u8]| {
            SignedAuditEntry::from_canonical_bytes(bytes)
                .is_ok_and(|entry| verify_audit_chain(&[entry], None, &[], resolve).is_ok())
        };
        assert!(accepted(&stored));
        for at in 0..stored.len() {
            assert!(!accepted(&stored[..at]), "length {at}");
            for change in 1..=u8::MAX {
                let mut changed = stored.clone();
                changed[at] ^= change;
                assert!(!accepted(&changed), "byte {at}, change {change}");
            }
        }
        Ok(())
    }
}
