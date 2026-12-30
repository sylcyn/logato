//! Deterministic simulation, fault-injection, crash-recovery, and stateful oracle tests for
//! `logato` powered by `prova`.

use std::sync::Arc;

use logato::{
    AttrValue, AuditBundle, AuditCheckpoint, AuditEvent, AuditLogger, AuditQuery, AuditRecord,
    AuditSeverity, AuditSink, ChainAnchor, ColdBundleStore, EncryptionKey, HotAuditStore, LogId,
    LogatoError, MemoryAuditSink, PrunedRangeSummary, RetentionPolicy, SignedAuditEntry,
    SignerRole, SigningKey, UserId, VerifyingKey, load_verified_bundles, verify_audit_chain,
    verify_bundle_continuity, verify_no_rollback,
};
use prova::{
    Clock, Config, Faults, Fs, SimEnv, Stateful, Tape, check, check_enum, check_fault_points,
    check_stateful, check_tape, ensure,
};

const DAY_MS: u64 = 86_400_000;
const LOG: LogId = LogId::from_bytes([0x42; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeverityKind {
    Debug,
    Info,
    Notice,
    Warning,
    Critical,
}

check_enum!(
    SeverityKind =>
        SeverityKind::Debug,
        SeverityKind::Info,
        SeverityKind::Notice,
        SeverityKind::Warning,
        SeverityKind::Critical
);

const fn to_severity(kind: SeverityKind) -> AuditSeverity {
    match kind {
        SeverityKind::Debug => AuditSeverity::Debug,
        SeverityKind::Info => AuditSeverity::Info,
        SeverityKind::Notice => AuditSeverity::Notice,
        SeverityKind::Warning => AuditSeverity::Warning,
        SeverityKind::Critical => AuditSeverity::Critical,
    }
}

/// Cold bundle store backed by `prova::SimEnv`'s crash-simulating virtual filesystem.
struct SimFsColdStore {
    env: SimEnv,
    atomic: bool,
}

impl SimFsColdStore {
    const fn new(env: SimEnv, atomic: bool) -> Self {
        Self { env, atomic }
    }

    fn bundle_path(hash: &[u8; 32]) -> String {
        let mut hex = String::with_capacity(64);
        for b in hash {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!("archive/bundle_{hex}.scbd")
    }
}

impl ColdBundleStore for SimFsColdStore {
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), LogatoError> {
        let bytes = bundle.to_canonical_bytes()?;
        let path = Self::bundle_path(&bundle.bundle_hash);
        let res = if self.atomic {
            self.env.write_atomic(&path, &bytes)
        } else {
            self.env.write(&path, &bytes)
        };
        res.map_err(|e| LogatoError::Storage(e.to_string()))
    }

    fn list_bundles(&self, log_id: LogId) -> Result<Vec<AuditBundle>, LogatoError> {
        let (bundles, unreadable) = self.list_readable_bundles(log_id)?;
        if unreadable > 0 {
            return Err(LogatoError::InvalidEncoding);
        }
        Ok(bundles)
    }

    fn list_readable_bundles(
        &self,
        log_id: LogId,
    ) -> Result<(Vec<AuditBundle>, usize), LogatoError> {
        let paths = match self.env.list_dir("archive") {
            // Nothing was archived yet.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            listed => listed.map_err(|e| LogatoError::Storage(e.to_string()))?,
        };
        let mut out = Vec::new();
        let mut unreadable = 0usize;
        for path in paths {
            let Ok(bytes) = self.env.read(&path) else {
                unreadable += 1;
                continue;
            };
            let Ok(bundle) = AuditBundle::from_canonical_bytes(&bytes) else {
                unreadable += 1;
                continue;
            };
            if Self::bundle_path(&bundle.bundle_hash) != path {
                unreadable += 1;
                continue;
            }
            if bundle.log_id == log_id {
                out.push(bundle);
            }
        }
        out.sort_by_key(|b| b.from_seq);
        Ok((out, unreadable))
    }

    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, LogatoError> {
        let path = Self::bundle_path(&bundle_hash);
        if !self.env.exists(&path) {
            return Ok(false);
        }
        self.env
            .remove(&path)
            .map_err(|e| LogatoError::Storage(e.to_string()))?;
        self.env
            .sync_all()
            .map_err(|e| LogatoError::Storage(e.to_string()))?;
        Ok(true)
    }
}

// --- 1. Stateful oracle: interleaved log, clock jumps, compaction, query, and verification ---

#[derive(Debug, Clone)]
enum LogAction {
    Record {
        severity: AuditSeverity,
        action: String,
        value: AttrValue,
    },
    JumpClock {
        backward: bool,
        days: u64,
    },
    Compact,
    VerifyAndQuery,
}

struct LogSut {
    env: SimEnv,
    hot: Arc<MemoryAuditSink>,
    cold: SimFsColdStore,
    logger: AuditLogger,
    enc_key: EncryptionKey,
}

struct LogRef {
    expected_seq: u64,
    last_anchor: ChainAnchor,
    last_ts: u64,
    /// The latest time at which old archives were deleted.
    compacted_at: u64,
    /// The time and the contents of each entry, starting with number 1.
    recorded: Vec<(u64, AuditEvent)>,
}

struct LogatoOracle {
    signer: SigningKey,
    enc_key: EncryptionKey,
}

impl LogatoOracle {
    fn verify_and_query(sut: &LogSut, reference: &LogRef) -> Result<(), String> {
        let vk = sut.logger.verifying_key();
        let resolve = |_role: SignerRole, kid| (kid == vk.key_id()).then_some(vk);
        let hot_entries = sut.hot.list_entries(LOG).map_err(|e| e.to_string())?;
        let cp = sut.hot.latest_checkpoint(LOG).map_err(|e| e.to_string())?;
        let tip = verify_audit_chain(&hot_entries, cp.as_ref(), &[], resolve)
            .map_err(|e| e.to_string())?;
        ensure!(
            tip.tip_seq == reference.expected_seq,
            "tip seq {} != expected {}",
            tip.tip_seq,
            reference.expected_seq
        );
        verify_no_rollback(
            reference.last_anchor.seq,
            reference.last_anchor.hash,
            &hot_entries,
            tip,
        )
        .map_err(|e| e.to_string())?;

        let found = AuditQuery::new(sut.hot.as_ref(), LOG)
            .with_decryption_key(&sut.enc_key)
            .with_cold_bundles(&sut.cold, resolve)
            .to_vec()
            .map_err(|e| e.to_string())?;
        // Only entries in archives past their age limit may be missing.
        let missing = reference.recorded.len().saturating_sub(found.len());
        let (gone, kept) = reference.recorded.split_at(missing);
        let kept_since = reference.compacted_at.saturating_sub(90 * DAY_MS);
        ensure!(
            gone.iter().all(|(time, _)| *time < kept_since),
            "{missing} entries are missing too early"
        );
        ensure!(found.len() == kept.len(), "an entry was found twice");
        for (seq, (record, (time, event))) in (missing as u64 + 1..).zip(found.iter().zip(kept)) {
            ensure!(
                record.entry.seq == seq
                    && record.entry.timestamp_ms == *time
                    && record.event.as_ref() == Some(event),
                "entry {seq} differs from what was recorded"
            );
        }
        Ok(())
    }

    fn build_sut(&self) -> Result<LogSut, String> {
        let env = SimEnv::at(100 * DAY_MS, 1);
        let clock_env = env.clone();
        let hot = Arc::new(MemoryAuditSink::new());
        let cold = SimFsColdStore::new(env.clone(), true);
        let logger = AuditLogger::builder(LOG, self.signer.clone())
            .minimum_severity(AuditSeverity::Debug)
            .with_clock(move || clock_env.now_ms())
            .encrypted_with(self.enc_key.clone())
            .write_to(hot.clone())
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(10)
                    .bundle_window_days(5)
                    .max_retention_days(90)
                    .build(),
            )
            .build()
            .map_err(|e| e.to_string())?;
        Ok(LogSut {
            env,
            hot,
            cold,
            logger,
            enc_key: self.enc_key.clone(),
        })
    }
}

impl Stateful for LogatoOracle {
    type Sut = LogSut;
    type Reference = LogRef;
    type Action = LogAction;

    fn init(&self) -> Result<(LogSut, LogRef), String> {
        let reference = LogRef {
            expected_seq: 0,
            last_anchor: ChainAnchor {
                seq: 0,
                hash: [0; 32],
            },
            last_ts: 0,
            compacted_at: 0,
            recorded: Vec::new(),
        };
        Ok((self.build_sut()?, reference))
    }

    fn draw_action(&self, _reference: &LogRef, tape: &mut Tape) -> Option<LogAction> {
        match tape.draw_u64(3)? {
            0 => {
                let sev = match tape.draw_u64(4)? {
                    0 => AuditSeverity::Debug,
                    1 => AuditSeverity::Info,
                    2 => AuditSeverity::Notice,
                    3 => AuditSeverity::Warning,
                    _ => AuditSeverity::Critical,
                };
                let name = (*tape.draw_one_of(&[
                    "auth.login",
                    "auth.logout",
                    "billing.paid",
                    "ops.deploy",
                ])?)
                .to_owned();
                let value = match tape.draw_u64(2)? {
                    0 => AttrValue::Text(tape.draw_ascii(12)?),
                    1 => AttrValue::Integer(i128::from(tape.draw_i64_range(-100, 100)?)),
                    _ => AttrValue::Bool(tape.draw_bool()?),
                };
                Some(LogAction::Record {
                    severity: sev,
                    action: name,
                    value,
                })
            }
            1 => Some(LogAction::JumpClock {
                backward: tape.draw_bool()?,
                days: tape.draw_range(0, 20)?,
            }),
            2 => Some(LogAction::Compact),
            _ => Some(LogAction::VerifyAndQuery),
        }
    }

    fn step(
        &self,
        sut: &mut LogSut,
        reference: &mut LogRef,
        action: &LogAction,
    ) -> Result<(), String> {
        match action {
            LogAction::Record {
                severity,
                action,
                value,
            } => {
                let event = AuditEvent::new(*severity, action.clone())
                    .with_attr("v", value.clone())
                    .with_actor_user(UserId::from_bytes([0xaa; 16]));
                let entry = sut
                    .logger
                    .log(&event)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "expected entry to be recorded".to_owned())?;
                reference.expected_seq += 1;
                ensure!(
                    entry.seq == reference.expected_seq,
                    "seq mismatch: got {}, expected {}",
                    entry.seq,
                    reference.expected_seq
                );
                ensure!(
                    entry.timestamp_ms >= reference.last_ts,
                    "timestamp went backwards: {} < {}",
                    entry.timestamp_ms,
                    reference.last_ts
                );
                reference.last_ts = entry.timestamp_ms;
                reference.last_anchor = ChainAnchor {
                    seq: entry.seq,
                    hash: entry.entry_hash,
                };
                reference.recorded.push((entry.timestamp_ms, event));
            }
            LogAction::JumpClock { backward, days } => {
                let delta = days.saturating_mul(DAY_MS);
                if *backward {
                    sut.env.set_time_ms(sut.env.now_ms().saturating_sub(delta));
                } else {
                    sut.env.advance_ms(delta);
                }
            }
            LogAction::Compact => {
                reference.compacted_at = reference.compacted_at.max(sut.env.now_ms());
                let report = sut
                    .logger
                    .compact_and_prune(sut.hot.as_ref(), &sut.cold)
                    .map_err(|e| e.to_string())?;
                ensure!(
                    report.rejected_bundles.is_empty(),
                    "unexpected rejected bundles: {:?}",
                    report.rejected_bundles
                );
                ensure!(
                    report.unreadable_bundles == 0,
                    "unexpected unreadable bundles: {}",
                    report.unreadable_bundles
                );
                ensure!(
                    report.cold_continuity_error.is_none(),
                    "unexpected cold continuity error: {:?}",
                    report.cold_continuity_error
                );
            }
            LogAction::VerifyAndQuery => Self::verify_and_query(sut, reference)?,
        }
        Ok(())
    }

    fn check_invariant(&self, sut: &LogSut, reference: &LogRef) -> Result<(), String> {
        let hot_entries = sut.hot.list_entries(LOG).map_err(|e| e.to_string())?;
        for pair in hot_entries.windows(2) {
            ensure!(
                pair[0].timestamp_ms <= pair[1].timestamp_ms,
                "non-monotonic hot timestamps: {} > {}",
                pair[0].timestamp_ms,
                pair[1].timestamp_ms
            );
        }
        let head = sut.logger.head_anchor().map_err(|e| e.to_string())?;
        ensure!(
            head == reference.last_anchor,
            "head anchor {head:?} != reference {:?}",
            reference.last_anchor
        );
        Ok(())
    }
}

#[test]
fn stateful_log_compact_query_and_verify_match_reference() -> Result<(), String> {
    let oracle = LogatoOracle {
        signer: SigningKey::from_seed([0x11; 32]).map_err(|e| e.to_string())?,
        enc_key: EncryptionKey::from_bytes([0x22; 32]),
    };
    let pass = check_stateful(Config::default().cases(120).seed(2026), 24, &oracle)
        .map_err(|e| e.to_string())?;
    assert_eq!(pass.cases_run, 120);
    Ok(())
}

// --- 2. Torn-write archive crash simulation with SimFs ---

#[test]
fn torn_archive_files_are_never_accepted_as_valid_bundles() -> Result<(), String> {
    let signer = SigningKey::from_seed([0x33; 32]).map_err(|e| e.to_string())?;
    let vk = signer.verifying_key();
    let enc_key = EncryptionKey::from_bytes([0x44; 32]);
    let resolve = |_role: SignerRole, kid| (kid == vk.key_id()).then_some(vk);

    let pass = check_tape(Config::default().cases(150).seed(99), |tape| {
        let env = SimEnv::at(10 * DAY_MS, 1);
        let clock_env = env.clone();
        let hot = Arc::new(MemoryAuditSink::new());
        let atomic = tape.draw_bool().unwrap_or(true);
        let cold = SimFsColdStore::new(env.clone(), atomic);
        let logger = AuditLogger::builder(LOG, signer.clone())
            .with_clock(move || clock_env.now_ms())
            .encrypted_with(enc_key.clone())
            .write_to(hot.clone())
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(5)
                    .bundle_window_days(2)
                    .max_retention_days(365)
                    .build(),
            )
            .build()
            .map_err(|e| e.to_string())?;

        let count = tape.draw_range(1, 6).unwrap_or(1);
        for i in 0..count {
            env.advance_ms(DAY_MS);
            let _ = logger
                .log(&AuditEvent::info(format!("evt.{i}")).with_attr("i", i))
                .map_err(|e| e.to_string())?;
        }
        env.advance_ms(10 * DAY_MS);
        let _ = logger
            .compact_and_prune(hot.as_ref(), &cold)
            .map_err(|e| e.to_string())?;

        env.fs().crash_with_tape(tape);
        let loaded = load_verified_bundles(&cold, LOG, resolve).map_err(|e| e.to_string())?;

        if atomic {
            ensure!(
                loaded.rejected.is_empty() && loaded.unreadable == 0,
                "atomic archive lost integrity after crash"
            );
            let cp = hot.latest_checkpoint(LOG).map_err(|e| e.to_string())?;
            verify_bundle_continuity(&loaded.bundles, &[], cp.as_ref(), resolve)
                .map_err(|e| e.to_string())?;
        } else {
            // Every bundle returned in `loaded.bundles` must genuinely pass full verification.
            for bundle in &loaded.bundles {
                bundle.verify_with(resolve).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    assert_eq!(pass.cases_run, 150);
    Ok(())
}

// --- 3. Multi-sink fault-point sweeps ---

struct FaultySink {
    inner: Arc<MemoryAuditSink>,
    env: SimEnv,
    point: &'static str,
    is_store: bool,
}

impl AuditSink for FaultySink {
    fn acknowledges_delivery(&self) -> bool {
        self.is_store
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        if self.env.should_fail(self.point) {
            return Err(LogatoError::Storage(format!("fault at {}", self.point)));
        }
        self.inner.write_entry(entry)
    }
}

#[test]
fn fault_point_sweep_verifies_multi_sink_fanout_and_store_first_ordering() -> Result<(), String> {
    let signer = SigningKey::from_seed([0x55; 32]).map_err(|e| e.to_string())?;
    let enc_key = EncryptionKey::from_bytes([0x66; 32]);

    let pass = check_fault_points(7, &["store_a", "store_b", "display"], |env| {
        let store_a = Arc::new(MemoryAuditSink::new());
        let store_b = Arc::new(MemoryAuditSink::new());
        let display = Arc::new(MemoryAuditSink::new());

        let logger = AuditLogger::builder(LOG, signer.clone())
            .encrypted_with(enc_key.clone())
            .write_to(FaultySink {
                inner: store_a.clone(),
                env: env.clone(),
                point: "store_a",
                is_store: true,
            })
            .write_to(FaultySink {
                inner: store_b.clone(),
                env: env.clone(),
                point: "store_b",
                is_store: true,
            })
            .write_to(FaultySink {
                inner: display.clone(),
                env: env.clone(),
                point: "display",
                is_store: false,
            })
            .build()
            .map_err(|e| e.to_string())?;

        match logger.info("job.ran") {
            Ok(Some(_)) => {
                ensure!(
                    store_a.list_entries(LOG).map_err(|e| e.to_string())?.len() == 1
                        && store_b.list_entries(LOG).map_err(|e| e.to_string())?.len() == 1
                        && display.list_entries(LOG).map_err(|e| e.to_string())?.len() == 1,
                    "baseline must write to all 3 sinks"
                );
            }
            Err(LogatoError::PartialWrite {
                succeeded_sinks,
                failed_sinks,
                ..
            }) => {
                ensure!(
                    succeeded_sinks == 2 && failed_sinks == 1,
                    "expected 2 succeeded / 1 failed, got {succeeded_sinks}/{failed_sinks}"
                );
                ensure!(
                    logger.head_anchor().map_err(|e| e.to_string())?.seq == 1,
                    "tip must advance on partial write"
                );
            }
            other => return Err(format!("unexpected result: {other:?}")),
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    assert_eq!(pass.cases_run, 4);

    // When every durable store fails, the display sink must not receive the entry and tip stays 0.
    let env = SimEnv::seeded(1);
    env.fail_on("store_only");
    let store = Arc::new(MemoryAuditSink::new());
    let display = Arc::new(MemoryAuditSink::new());
    let logger = AuditLogger::builder(LOG, signer)
        .encrypted_with(enc_key)
        .write_to(FaultySink {
            inner: store,
            env: env.clone(),
            point: "store_only",
            is_store: true,
        })
        .write_to(FaultySink {
            inner: display.clone(),
            env,
            point: "display",
            is_store: false,
        })
        .build()
        .map_err(|e| e.to_string())?;
    assert!(logger.info("must.not.advance").is_err());
    assert_eq!(logger.head_anchor().map_err(|e| e.to_string())?.seq, 0);
    assert_eq!(
        display.list_entries(LOG).map_err(|e| e.to_string())?.len(),
        0
    );
    Ok(())
}

// --- 4. Exhaustive severity check + choice-tape codec & CLEF JSON fuzzing ---

/// One changed byte is refused, or it was never signed for.
fn check_one_changed_byte(
    entry: &SignedAuditEntry,
    vk: &VerifyingKey,
    tape: &mut Tape,
) -> Result<(), String> {
    let mut bytes = entry.to_canonical_bytes().map_err(|e| e.to_string())?;
    let last = bytes.len() as u64 - 1;
    let at = usize::try_from(tape.draw_u64(last).unwrap_or(0)).map_err(|e| e.to_string())?;
    bytes[at] ^= u8::try_from(tape.draw_range(1, 255).unwrap_or(1)).unwrap_or(1);
    if let Ok(changed) = SignedAuditEntry::from_canonical_bytes(&bytes) {
        let again = changed.to_canonical_bytes().map_err(|e| e.to_string())?;
        ensure!(again == bytes, "non-canonical entry accepted");
        ensure!(
            changed.verify(vk).is_err(),
            "the change of byte {at} was not noticed"
        );
    }
    Ok(())
}

#[test]
fn severities_codecs_and_clef_json_round_trip_cleanly() -> Result<(), String> {
    let pass = check(Config::default(), |kind: SeverityKind| {
        let sev = to_severity(kind);
        let ev = AuditEvent::new(sev, "sev.check");
        let bytes = ev.to_canonical_bytes().map_err(|e| e.to_string())?;
        let decoded = AuditEvent::from_canonical_bytes(&bytes).map_err(|e| e.to_string())?;
        ensure!(decoded == ev, "round-trip failed for {sev:?}");
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    assert!(pass.exhaustive);
    assert_eq!(pass.cases_run, 5);

    let signer = SigningKey::from_seed([0x77; 32]).map_err(|e| e.to_string())?;
    let enc_key = EncryptionKey::from_bytes([0x88; 32]);

    let pass = check_tape(Config::default().cases(250).seed(31415), |tape| {
        // 1. Arbitrary hostile bytes never crash canonical decoders.
        let garbage = tape.draw_bytes(96).unwrap_or_default();
        if let Ok(ev) = AuditEvent::from_canonical_bytes(&garbage) {
            let reencoded = ev.to_canonical_bytes().map_err(|e| e.to_string())?;
            ensure!(reencoded == garbage, "non-canonical AuditEvent accepted");
        }
        let _ = SignedAuditEntry::from_canonical_bytes(&garbage);
        let _ = AuditBundle::from_canonical_bytes(&garbage);

        // 2. Generated events round-trip through encryption and emit valid single-line CLEF JSON.
        let sev = match tape.draw_u64(4).unwrap_or(1) {
            0 => AuditSeverity::Debug,
            1 => AuditSeverity::Info,
            2 => AuditSeverity::Notice,
            3 => AuditSeverity::Warning,
            _ => AuditSeverity::Critical,
        };
        let action = tape.draw_ascii(24).unwrap_or_else(|| "a".to_owned());
        let mut event = AuditEvent::new(sev, action);
        if tape.draw_bool().unwrap_or(false) {
            event = event.with_target(
                tape.draw_ascii(8).unwrap_or_default(),
                tape.draw_ascii(8).unwrap_or_default(),
            );
        }
        let attr_count = tape.draw_range(0, 4).unwrap_or(0);
        for i in 0..attr_count {
            let key = format!("k{i}");
            let val = match tape.draw_u64(2).unwrap_or(0) {
                0 => AttrValue::Text(format!(
                    "{}\n\t\"\\",
                    tape.draw_ascii(12).unwrap_or_default()
                )),
                1 => AttrValue::Integer(i128::from(
                    tape.draw_i64_range(-10_000, 10_000).unwrap_or(0),
                )),
                _ => AttrValue::Bool(tape.draw_bool().unwrap_or(false)),
            };
            event = event.with_attr(key, val);
        }

        let seq = tape.draw_range(1, 10_000).unwrap_or(1);
        let ts = tape.draw_range(0, 2_000_000_000_000).unwrap_or(0);
        let entry =
            SignedAuditEntry::create(seq, LOG, ts, [0; 32], &event, Some(&enc_key), &signer)
                .map_err(|e| e.to_string())?;
        let reopened = entry
            .open_event(Some(&enc_key))
            .map_err(|e| e.to_string())?;
        ensure!(reopened == event, "decrypted event differs from original");

        check_one_changed_byte(&entry, &signer.verifying_key(), tape)?;
        let json = AuditRecord {
            entry,
            event: Some(reopened),
        }
        .to_json();
        ensure!(
            !json.contains('\n') && !json.contains('\r'),
            "CLEF spanned multiple lines"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&json).map_err(|e| format!("invalid JSON: {e}: {json}"))?;
        ensure!(parsed.get("seq").and_then(serde_json::Value::as_u64) == Some(seq));
        for (key, value) in &event.attributes {
            let expected = match value {
                AttrValue::Text(text) => serde_json::json!(text),
                AttrValue::Integer(number) => serde_json::json!(i64::try_from(*number).ok()),
                AttrValue::Bool(flag) => serde_json::json!(flag),
                other => return Err(format!("unexpected value: {other:?}")),
            };
            ensure!(
                parsed["attributes"][key] == expected,
                "{key} differs: {json}"
            );
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    assert_eq!(pass.cases_run, 250);
    Ok(())
}

// --- 5. Interrupted compaction faults + signed range thinning stateful oracle ---

/// Wraps `MemoryAuditSink` with named `prova::Faults` hooks on compaction commit paths.
struct FaultyHotStore {
    inner: Arc<MemoryAuditSink>,
    env: SimEnv,
}

impl AuditSink for FaultyHotStore {
    fn acknowledges_delivery(&self) -> bool {
        true
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        self.inner.write_entry(entry)
    }
}

impl HotAuditStore for FaultyHotStore {
    fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
        self.inner.latest_tip(log_id)
    }

    fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        self.inner.list_entries(log_id)
    }

    fn delete_entries_up_to(&self, log_id: LogId, up_to_seq: u64) -> Result<usize, LogatoError> {
        if self.env.should_fail("delete_hot_entries") {
            return Err(LogatoError::Storage(
                "injected crash before pruning hot rows".to_owned(),
            ));
        }
        self.inner.delete_entries_up_to(log_id, up_to_seq)
    }

    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), LogatoError> {
        self.inner.save_checkpoint(checkpoint)
    }

    fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError> {
        self.inner.latest_checkpoint(log_id)
    }

    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), LogatoError> {
        if self.env.should_fail("save_pruned_summary") {
            return Err(LogatoError::Storage(
                "injected crash while saving pruned summary".to_owned(),
            ));
        }
        self.inner.save_pruned_summary(summary)
    }

    fn list_pruned_summaries(&self, log_id: LogId) -> Result<Vec<PrunedRangeSummary>, LogatoError> {
        self.inner.list_pruned_summaries(log_id)
    }

    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, LogatoError> {
        if self.env.should_fail("commit_checkpoint") {
            return Err(LogatoError::Storage(
                "injected crash before committing checkpoint".to_owned(),
            ));
        }
        if self.env.should_fail("split_checkpoint_prune") {
            // Simulate a non-atomic crash after saving checkpoint but before deleting hot rows.
            self.inner.save_checkpoint(checkpoint)?;
            return Err(LogatoError::Storage(
                "injected crash between checkpoint and hot prune".to_owned(),
            ));
        }
        self.inner.commit_checkpoint(checkpoint)
    }
}

#[derive(Debug, Clone, Copy)]
enum CompactionAction {
    Record,
    AdvanceDays(u64),
    CompactClean,
    CompactFailBeforeCommit,
    CompactCrashMidCommit,
    CompactFailThinningSummary,
}

struct CompactionSut {
    env: SimEnv,
    hot: FaultyHotStore,
    cold: SimFsColdStore,
    logger: AuditLogger,
}

struct CompactionOracle {
    signer: SigningKey,
    enc_key: EncryptionKey,
}

impl CompactionOracle {
    fn build(&self) -> Result<CompactionSut, String> {
        let env = SimEnv::at(10 * DAY_MS, 1);
        let clock_env = env.clone();
        let inner = Arc::new(MemoryAuditSink::new());
        let hot = FaultyHotStore {
            inner: inner.clone(),
            env: env.clone(),
        };
        let cold = SimFsColdStore::new(env.clone(), true);
        let logger = AuditLogger::builder(LOG, self.signer.clone())
            .with_clock(move || clock_env.now_ms())
            .encrypted_with(self.enc_key.clone())
            .write_to(inner)
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(3)
                    .bundle_window_days(2)
                    .max_retention_days(40)
                    .allow_signed_range_thinning(true)
                    .build(),
            )
            .build()
            .map_err(|e| e.to_string())?;
        Ok(CompactionSut {
            env,
            hot,
            cold,
            logger,
        })
    }

    fn verify_clean_state(sut: &CompactionSut, expected_seq: u64) -> Result<(), String> {
        let vk = sut.logger.verifying_key();
        let resolve = |_role: SignerRole, kid| (kid == vk.key_id()).then_some(vk);
        let hot_entries = sut.hot.list_entries(LOG).map_err(|e| e.to_string())?;
        let cp = sut.hot.latest_checkpoint(LOG).map_err(|e| e.to_string())?;
        let pruned = sut
            .hot
            .list_pruned_summaries(LOG)
            .map_err(|e| e.to_string())?;
        let tip = verify_audit_chain(&hot_entries, cp.as_ref(), &pruned, resolve)
            .map_err(|e| e.to_string())?;
        ensure!(
            tip.tip_seq == expected_seq,
            "tip {} != expected {expected_seq}",
            tip.tip_seq
        );
        let loaded = load_verified_bundles(&sut.cold, LOG, resolve).map_err(|e| e.to_string())?;
        ensure!(
            loaded.rejected.is_empty() && loaded.unreadable == 0,
            "damaged cold archive after recovery"
        );
        verify_bundle_continuity(&loaded.bundles, &pruned, cp.as_ref(), resolve)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl Stateful for CompactionOracle {
    type Sut = CompactionSut;
    type Reference = (u64, bool);
    type Action = CompactionAction;

    fn init(&self) -> Result<(CompactionSut, (u64, bool)), String> {
        Ok((self.build()?, (0, false)))
    }

    fn draw_action(&self, _reference: &(u64, bool), tape: &mut Tape) -> Option<CompactionAction> {
        match tape.draw_u64(5)? {
            0 => Some(CompactionAction::Record),
            1 => Some(CompactionAction::AdvanceDays(tape.draw_range(1, 10)?)),
            2 => Some(CompactionAction::CompactClean),
            3 => Some(CompactionAction::CompactFailBeforeCommit),
            4 => Some(CompactionAction::CompactCrashMidCommit),
            _ => Some(CompactionAction::CompactFailThinningSummary),
        }
    }

    fn step(
        &self,
        sut: &mut CompactionSut,
        reference: &mut (u64, bool),
        action: &CompactionAction,
    ) -> Result<(), String> {
        match *action {
            CompactionAction::Record => {
                let seq = reference.0 + 1;
                let _ = sut
                    .logger
                    .log(&AuditEvent::info(format!("rec.{seq}")).with_attr("n", seq))
                    .map_err(|e| e.to_string())?;
                reference.0 = seq;
            }
            CompactionAction::AdvanceDays(days) => {
                sut.env.advance_ms(days.saturating_mul(DAY_MS));
            }
            CompactionAction::CompactClean => {
                sut.env.clear_faults();
                let report = sut
                    .logger
                    .compact_and_prune(&sut.hot, &sut.cold)
                    .map_err(|e| e.to_string())?;
                ensure!(
                    report.rejected_bundles.is_empty() && report.unreadable_bundles == 0,
                    "clean compact saw damaged bundles"
                );
                ensure!(
                    report.cold_continuity_error.is_none(),
                    "continuity error after clean compact: {:?}",
                    report.cold_continuity_error
                );
                reference.1 = false;
                Self::verify_clean_state(sut, reference.0)?;
            }
            CompactionAction::CompactFailBeforeCommit => {
                sut.env.clear_faults();
                sut.env.fail_on_hit("commit_checkpoint", 0);
                let _ = sut.logger.compact_and_prune(&sut.hot, &sut.cold);
                sut.env.clear_faults();
                reference.1 = true;
            }
            CompactionAction::CompactCrashMidCommit => {
                sut.env.clear_faults();
                sut.env.fail_on_hit("split_checkpoint_prune", 0);
                let _ = sut.logger.compact_and_prune(&sut.hot, &sut.cold);
                sut.env.clear_faults();
                reference.1 = true;
            }
            CompactionAction::CompactFailThinningSummary => {
                sut.env.clear_faults();
                sut.env.fail_on_hit("save_pruned_summary", 0);
                let _ = sut.logger.compact_and_prune(&sut.hot, &sut.cold);
                sut.env.clear_faults();
                reference.1 = true;
            }
        }
        Ok(())
    }

    fn check_invariant(&self, sut: &CompactionSut, reference: &(u64, bool)) -> Result<(), String> {
        let head = sut.logger.head_anchor().map_err(|e| e.to_string())?;
        ensure!(
            head.seq == reference.0,
            "head seq {} != {}",
            head.seq,
            reference.0
        );
        // After a clean compaction (no unrecovered crash), both hot and cold must verify cleanly.
        if !reference.1 {
            Self::verify_clean_state(sut, reference.0)?;
        }
        Ok(())
    }
}

#[test]
fn interrupted_compaction_and_signed_thinning_always_recover_cleanly() -> Result<(), String> {
    let oracle = CompactionOracle {
        signer: SigningKey::from_seed([0x99; 32]).map_err(|e| e.to_string())?,
        enc_key: EncryptionKey::from_bytes([0xaa; 32]),
    };
    let pass = check_stateful(Config::default().cases(150).seed(4242), 28, &oracle)
        .map_err(|e| e.to_string())?;
    assert_eq!(pass.cases_run, 150);
    Ok(())
}
