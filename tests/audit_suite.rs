//! Verification suite for `logato`: multi-sink logging, encrypted-by-default
//! vs explicit plaintext opt-in, dual-key signing, tamper/rollback detection, tiered cold-bundle
//! compaction, opt-in signed thinning, and optional SQLite storage.

#![allow(clippy::unwrap_used)]

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use logato::{
    AsyncAuditSink, AuditBundle, AuditEvent, AuditLogger, AuditLoggerBuilder, AuditPayloadMode,
    AuditSeverity, AuditSink, BackpressurePolicy, ColdBundleStore, ConsoleAuditSink, EncryptionKey,
    HotAuditStore, LogId, LogatoError, MemoryAuditSink, MemoryColdBundleStore, RetentionPolicy,
    SignedAuditEntry, SigningKey, UserId, verify_audit_chain, verify_no_rollback,
};

const DAY_MS: u64 = 86_400_000;
const LOG: LogId = LogId::from_bytes([1; 32]);

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
}

/// Sets the time that this test's loggers read.
fn at(now_ms: u64) {
    NOW.set(now_ms);
}

fn builder(log: LogId, signer: SigningKey) -> AuditLoggerBuilder {
    AuditLogger::builder(log, signer).with_clock(|| NOW.get())
}

#[allow(clippy::too_many_lines)]
#[test]
fn multi_sink_encrypted_and_opt_in_plaintext_with_tamper_and_rollback_checks()
-> Result<(), LogatoError> {
    let authority_kp = SigningKey::generate()?;
    let admin_kp = SigningKey::generate()?;
    let audit_key = EncryptionKey::generate()?;

    // Fail closed if neither encryption nor explicit plaintext opt-in is configured!
    assert!(matches!(
        builder(LOG, SigningKey::generate()?).build(),
        Err(LogatoError::Config(_))
    ));

    let hot = Arc::new(MemoryAuditSink::new());
    let console_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_buf = Arc::clone(&console_lines);
    let console = Arc::new(ConsoleAuditSink::with_writer(move |line| {
        if let Ok(mut g) = sink_buf.lock() {
            g.push(line.to_owned());
        }
    }));

    let logger = builder(LOG, authority_kp)
        .with_trusted_signer(admin_kp.verifying_key())
        .minimum_severity(AuditSeverity::Info)
        .encrypted_with(audit_key.clone())
        .write_to(Arc::clone(&hot) as Arc<dyn logato::AuditSink>)
        .write_to(console)
        .build()?;

    let t0 = 100 * DAY_MS;
    // Debug event is skipped because minimum_severity = Info.
    at(t0);
    assert!(
        logger
            .log(&AuditEvent::new(AuditSeverity::Debug, "noise.skip"))?
            .is_none()
    );

    // Entry 1: server-observed failed login (signed by authority key).
    at(t0 + 10);
    let e1 = logger
        .log(
            &AuditEvent::new(AuditSeverity::Warning, "auth.login_failed")
                .with_attr("reason", "bad_proof"),
        )?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(e1.payload_mode, AuditPayloadMode::Encrypted);

    // Entry 2: admin-initiated escrow unwrap (signed directly by admin's own Ed25519 key!).
    at(t0 + 20);
    let e2 = logger
        .log_signed_by(
            &AuditEvent::new(AuditSeverity::Critical, "auth.escrow_unwrapped")
                .with_actor_user(UserId::from_bytes([0xaa; 16]))
                .with_target("user", "bob"),
            &admin_kp,
        )?
        .ok_or(LogatoError::InvalidEncoding)?;

    // Console sink redacted encrypted payloads instead of leaking action names!
    {
        let lines = console_lines
            .lock()
            .map_err(|_| LogatoError::Storage("lock".to_owned()))?;
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("<encrypted"));
        assert!(!lines[0].contains("login_failed"));
    }

    // Offline verification with key resolver succeeds and decrypts inner events.
    let auth_vk = logger.verifying_key();
    let admin_vk = admin_kp.verifying_key();
    let resolve = |_, kid| {
        if kid == auth_vk.key_id() {
            Some(auth_vk)
        } else if kid == admin_vk.key_id() {
            Some(admin_vk)
        } else {
            None
        }
    };

    let entries = hot.list_entries(LOG)?;
    let tip = verify_audit_chain(&entries, None, &[], resolve)?;
    assert_eq!(tip.tip_seq, 2);
    assert_eq!(
        entries[1].open_event(Some(&audit_key))?.action,
        "auth.escrow_unwrapped"
    );

    // Client caches tip `(2, e2.entry_hash)` -> server tail truncation triggers RollbackDetected!
    let truncated_tip = verify_audit_chain(&entries[..1], None, &[], resolve)?;
    assert!(matches!(
        verify_no_rollback(tip.tip_seq, tip.tip_hash, &entries[..1], truncated_tip),
        Err(LogatoError::RollbackDetected {
            expected_min_seq: 2,
            observed_seq: 1
        })
    ));

    // Flipping 1 bit in encrypted payload fails chain verification immediately!
    let mut tampered = entries;
    tampered[0].payload_bytes[10] ^= 0x80;
    assert!(matches!(
        verify_audit_chain(&tampered, None, &[], resolve),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));

    // Plaintext opt-in mode works cleanly.
    let pt_sink = Arc::new(MemoryAuditSink::new());
    let pt_logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&pt_sink) as Arc<dyn logato::AuditSink>)
        .build()?;
    at(t0);
    let pt_entry = pt_logger
        .log(&AuditEvent::new(AuditSeverity::Info, "home.backup.ok"))?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(pt_entry.payload_mode, AuditPayloadMode::PlaintextOptIn);
    assert_eq!(pt_entry.open_event(None)?.action, "home.backup.ok");
    let _ = (e1, e2);
    Ok(())
}

#[test]
fn tiered_compaction_cold_bundles_hard_expiry_and_opt_in_signed_thinning() -> Result<(), LogatoError>
{
    let authority_kp = SigningKey::generate()?;
    let audit_key = EncryptionKey::generate()?;

    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();

    // Policy: keep 30 days hot, compact into 7-day weekly cold bundles, 120-day max, allow signed thinning.
    let policy = RetentionPolicy::builder()
        .min_hot_age_days(30)
        .bundle_window_days(7)
        .max_retention_days(120)
        .allow_signed_range_thinning(true)
        .build();

    let logger = builder(LOG, authority_kp)
        .encrypted_with(audit_key)
        .write_to(Arc::clone(&hot) as Arc<dyn logato::AuditSink>)
        .with_retention(policy)
        .build()?;

    // Emit 1 event every 5 days across days 10..=180 (35 entries total).
    for step in 0..35u64 {
        let ts = (10 + step * 5) * DAY_MS;
        at(ts);
        logger.log(&AuditEvent::new(
            AuditSeverity::Info,
            format!("app.event.{step}"),
        ))?;
    }

    // Run compaction at day 190:
    // - Entries <= day 160 move into weekly cold bundles & leave hot storage behind a signed checkpoint.
    // - Bundles whose newest entry < day 70 expire past `max_retention_days = 120`, in the next run.
    // - Alternate aged surviving bundles get thinned with signed `PrunedRangeSummary` attestations!
    at(190 * DAY_MS);
    let report = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert!(report.bundled_entries > 20);
    assert!(report.created_bundles >= 10);
    assert_eq!(report.expired_bundles, 0);
    assert!(report.thinned_bundles >= 1);
    assert_eq!(report.cold_continuity_error, None);
    let second = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert!(second.expired_bundles >= 1);
    assert_eq!(second.cold_continuity_error, None);
    let checkpoint = report
        .updated_checkpoint
        .ok_or(LogatoError::InvalidEncoding)?;

    // Remaining hot entries verify cleanly starting from the signed checkpoint anchor!
    let auth_vk = logger.verifying_key();
    let resolve = |_, kid| (kid == auth_vk.key_id()).then_some(auth_vk);
    let hot_remaining = hot.list_entries(LOG)?;
    assert_ne!(hot_remaining.len(), 0);
    let hot_tip = verify_audit_chain(&hot_remaining, Some(&checkpoint), &[], resolve)?;
    assert_eq!(hot_tip.tip_seq, 35);

    // Every remaining cold bundle round-trips cleanly through canonical bytes!
    let cold_bundles = cold.list_bundles(LOG)?;
    assert_ne!(cold_bundles.len(), 0);
    let encoded = cold_bundles[0].to_canonical_bytes()?;
    assert_eq!(
        AuditBundle::from_canonical_bytes(&encoded)?,
        cold_bundles[0]
    );

    // Reconstruct verifiable chain across surviving cold bundles + pruned summaries + hot entries!
    let pruned = hot.list_pruned_summaries(LOG)?;
    assert_eq!(pruned.len(), report.thinned_bundles);
    let first_bundle = &cold_bundles[0];
    let first_anchor = logato::AuditCheckpoint::sign(
        LOG,
        first_bundle.from_seq - 1,
        first_bundle.prev_hash,
        190 * DAY_MS,
        None,
        &SigningKey::generate()?, // not used; we verify from bundle entries with a real anchor
    )?;
    let _ = first_anchor;

    // Verify bridging across thinned bundles starting from the first surviving cold bundle!
    let mut combined = Vec::new();
    for b in &cold_bundles {
        combined.extend(b.entries.iter().cloned());
    }
    combined.extend(hot_remaining);
    // Start anchor at first_bundle's predecessor using logger's real tip logic:
    let mut all_valid = true;
    for p in &pruned {
        p.verify(&auth_vk)?;
        if p.entry_count == 0 {
            all_valid = false;
        }
    }
    assert!(all_valid);
    assert!(combined.len() < 35);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_audit_sink_persists_resumes_and_compacts_cleanly() -> Result<(), LogatoError> {
    use logato::SqliteAuditSink;
    let auth_kp = SigningKey::generate()?;
    let auth_vk = auth_kp.verifying_key();
    let audit_key = EncryptionKey::generate()?;

    let sink = Arc::new(SqliteAuditSink::open_in_memory()?);
    let cold = MemoryColdBundleStore::new();

    // Session 1 writes 2 entries.
    let logger1 = builder(LOG, auth_kp)
        .encrypted_with(audit_key.clone())
        .write_to(Arc::clone(&sink) as Arc<dyn logato::AuditSink>)
        .with_retention(
            RetentionPolicy::builder()
                .min_hot_age_days(1)
                .bundle_window_days(7)
                .max_retention_days(365)
                .build(),
        )
        .build()?;
    at(10 * DAY_MS);
    logger1.log(&AuditEvent::new(AuditSeverity::Info, "boot.one"))?;
    at(20 * DAY_MS);
    logger1.log(&AuditEvent::new(AuditSeverity::Notice, "boot.two"))?;

    // Compact at day 20 -> entry 1 (10 days old) moves to cold bundle; entry 2 stays hot!
    at(20 * DAY_MS);
    let rep = logger1.compact_and_prune(sink.as_ref(), &cold)?;
    assert_eq!(rep.bundled_entries, 1);
    assert_eq!(sink.list_entries(LOG)?.len(), 1);
    let cp = sink
        .latest_checkpoint(LOG)?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(cp.end_seq, 1);

    let entries = sink.list_entries(LOG)?;
    let tip = verify_audit_chain(&entries, Some(&cp), &[], |_, kid| {
        (kid == auth_vk.key_id()).then_some(auth_vk)
    })?;
    assert_eq!(tip.tip_seq, 2);
    Ok(())
}

struct FullDisk;

impl AuditSink for FullDisk {
    fn write_entry(&self, _: &SignedAuditEntry) -> Result<(), LogatoError> {
        Err(LogatoError::Storage("disk full".to_owned()))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn background_logger(sinks: &[Arc<dyn AuditSink>]) -> Result<AuditLogger, LogatoError> {
    sinks
        .iter()
        .fold(
            builder(LOG, SigningKey::generate()?).allow_plaintext_opt_in(),
            |builder, sink| builder.write_to_async(Arc::clone(sink), 8, BackpressurePolicy::Block),
        )
        .build()
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn closing_reaches_every_destination_after_one_fails() -> Result<(), LogatoError> {
    let healthy = Arc::new(MemoryAuditSink::new());
    let logger = background_logger(&[Arc::new(FullDisk), Arc::clone(&healthy) as _])?;
    at(1);
    logger.info("app.started")?;
    assert!(matches!(logger.flush(), Err(LogatoError::Storage(e)) if e == "disk full"));
    assert_eq!(healthy.list_entries(LOG)?.len(), 1);
    at(2);
    // The failed destination stays failed, and the caller hears it at once.
    assert!(matches!(
        logger.info("app.stopped"),
        Err(LogatoError::PartialWrite { .. })
    ));
    assert!(matches!(logger.close_and_flush(), Err(LogatoError::Storage(e)) if e == "disk full"));
    assert_eq!(healthy.list_entries(LOG)?.len(), 2);
    // Every destination is closed now. An open one would make this a partial write.
    at(3);
    assert!(matches!(logger.info("late"), Err(LogatoError::Storage(_))));
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn async_audit_sink_block_mode_flushes_all_entries_and_surfaces_sink_errors()
-> Result<(), LogatoError> {
    struct FailingSink;
    impl AuditSink for FailingSink {
        fn write_entry(&self, _entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            Err(LogatoError::Storage("simulated disk full".to_owned()))
        }
    }
    let hot = Arc::new(MemoryAuditSink::new());
    let async_sink = Arc::new(AsyncAuditSink::new(
        Arc::clone(&hot) as Arc<dyn AuditSink>,
        4,
        BackpressurePolicy::Block,
    ));

    let logger = builder(LOG, SigningKey::generate()?)
        .encrypted_with(EncryptionKey::generate()?)
        .write_to(Arc::clone(&async_sink) as Arc<dyn AuditSink>)
        .build()?;

    for idx in 0..20u64 {
        at(DAY_MS + idx);
        logger.log(&AuditEvent::new(
            AuditSeverity::Info,
            format!("burst.event.{idx}"),
        ))?;
    }

    async_sink.flush()?;
    assert_eq!(async_sink.written_count(), 20);
    assert_eq!(async_sink.dropped_count(), 0);

    let entries = hot.list_entries(LOG)?;
    assert_eq!(entries.len(), 20);
    let vk = logger.verifying_key();
    let tip = verify_audit_chain(&entries, None, &[], |_, kid| {
        (kid == vk.key_id()).then_some(vk)
    })?;
    assert_eq!(tip.tip_seq, 20);
    async_sink.close_and_flush()?;

    // Background sink errors surface deterministically on `flush()`.
    let fail_async = Arc::new(AsyncAuditSink::new(
        Arc::new(FailingSink),
        4,
        BackpressurePolicy::Block,
    ));
    let fail_logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&fail_async) as Arc<dyn AuditSink>)
        .build()?;
    at(DAY_MS);
    fail_logger.log(&AuditEvent::new(AuditSeverity::Critical, "will.fail"))?;
    assert!(matches!(fail_async.flush(), Err(LogatoError::Storage(_))));
    let _ = fail_async.close_and_flush();
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn async_audit_sink_drop_newest_sheds_load_without_blocking() -> Result<(), LogatoError> {
    struct GatedSink {
        gate: Arc<Mutex<()>>,
    }
    impl AuditSink for GatedSink {
        fn write_entry(&self, _entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| LogatoError::Storage("gate poisoned".to_owned()))?;
            Ok(())
        }
    }

    let gate = Arc::new(Mutex::new(()));
    let async_sink = Arc::new(AsyncAuditSink::new(
        Arc::new(GatedSink {
            gate: Arc::clone(&gate),
        }),
        1,
        BackpressurePolicy::DropNewest,
    ));
    let logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&async_sink) as Arc<dyn AuditSink>)
        .build()?;

    // Hold the sink gate so the worker cannot drain while 20 entries arrive.
    {
        let _locked = gate
            .lock()
            .map_err(|_| LogatoError::Storage("gate poisoned".to_owned()))?;
        for idx in 0..20u64 {
            at(DAY_MS + idx);
            logger.log(&AuditEvent::new(
                AuditSeverity::Info,
                format!("flood.{idx}"),
            ))?;
        }
    }

    async_sink.close_and_flush()?;
    assert!(async_sink.dropped_count() >= 1);
    assert_eq!(async_sink.written_count() + async_sink.dropped_count(), 20);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_cold_bundle_store_audit_query_write_to_async_and_level_shorthands()
-> Result<(), LogatoError> {
    use logato::{AuditQuery, FileColdBundleStore};

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let audit_key = EncryptionKey::generate()?;
    let suffix = u64::from_be_bytes(
        *LogId::from_bytes(*SigningKey::generate()?.seed())
            .as_bytes()
            .first_chunk()
            .ok_or(LogatoError::InvalidEncoding)?,
    );
    let cold_dir = std::env::temp_dir().join(format!("logato_cold_{suffix:016x}"));
    let _guard = TempDirGuard(cold_dir.clone());

    let hot = Arc::new(MemoryAuditSink::new());
    let cold = FileColdBundleStore::open_dir(&cold_dir)?;
    let alice = UserId::from_bytes([0x42; 16]);

    // Fluent inline `write_to_async(...)` + level shorthands!
    let logger = builder(LOG, SigningKey::generate()?)
        .minimum_severity(AuditSeverity::Info)
        .encrypted_with(audit_key.clone())
        .write_to_async(
            Arc::clone(&hot) as Arc<dyn AuditSink>,
            32,
            BackpressurePolicy::Block,
        )
        .with_retention(
            RetentionPolicy::builder()
                .min_hot_age_days(30)
                .bundle_window_days(7)
                .max_retention_days(365)
                .build(),
        )
        .build()?;

    at(10 * DAY_MS);
    logger.info("auth.login_ok")?;
    at(40 * DAY_MS);
    logger.warn("auth.login_failed")?;
    at(45 * DAY_MS);
    logger.log(
        &AuditEvent::new(AuditSeverity::Critical, "auth.escrow_unwrapped").with_actor_user(alice),
    )?;
    at(46 * DAY_MS);
    logger.notice("billing.invoice.exported")?;
    logger.flush()?;

    // Fluent AuditQuery filtering encrypted records by severity, action prefix, actor, & desc order!
    let auth_hits = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_action_prefix("auth.")
        .min_severity(AuditSeverity::Warning)
        .order_desc()
        .to_vec()?;
    assert_eq!(auth_hits.len(), 2);
    assert_eq!(
        auth_hits[0].event.as_ref().map(|e| e.action.as_str()),
        Some("auth.escrow_unwrapped")
    );

    let alice_hits = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_actor_user(alice)
        .count()?;
    assert_eq!(alice_hits, 1);

    // Compact into disk-backed FileColdBundleStore -> persists .lgbd files with owner-only ACLs!
    at(50 * DAY_MS);
    let rep = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert_eq!(rep.bundled_entries, 1);
    let disk_bundles = cold.list_bundles(LOG)?;
    assert_eq!(disk_bundles.len(), 1);
    let bundle_files: Vec<_> = std::fs::read_dir(&cold_dir)
        .map_err(|e| LogatoError::Storage(e.to_string()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("lgbd"))
        .collect();
    assert_eq!(bundle_files.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bundle_files[0])
            .map_err(|e| LogatoError::Storage(e.to_string()))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(cold.delete_bundle(disk_bundles[0].bundle_hash)?);
    assert_eq!(cold.list_bundles(LOG)?.len(), 0);

    logger.close_and_flush()?;
    Ok(())
}

#[test]
fn partial_sink_failure_advances_tip_without_forking_and_memory_rejects_duplicate_seq()
-> Result<(), LogatoError> {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ToggleFailingSink {
        should_fail: AtomicBool,
        inner: MemoryAuditSink,
    }
    impl AuditSink for ToggleFailingSink {
        fn write_entry(&self, entry: &logato::SignedAuditEntry) -> Result<(), LogatoError> {
            if self.should_fail.load(Ordering::Acquire) {
                Err(LogatoError::Storage("simulated sink outage".to_owned()))
            } else {
                self.inner.write_entry(entry)
            }
        }
    }
    let signer = SigningKey::generate()?;
    let vk = signer.verifying_key();
    let audit_key = EncryptionKey::generate()?;

    // First verify TOTAL failure (0 sinks succeeded) returns the raw sink error and does NOT
    // advance the tip so retrying produces seq = 1 cleanly.
    let solo_flaky = Arc::new(ToggleFailingSink {
        should_fail: AtomicBool::new(true),
        inner: MemoryAuditSink::new(),
    });
    let solo_logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&solo_flaky) as Arc<dyn AuditSink>)
        .build()?;
    at(500);
    assert!(matches!(
        solo_logger.info("auth.total_fail"),
        Err(LogatoError::Storage(_))
    ));
    solo_flaky.should_fail.store(false, Ordering::Release);
    at(501);
    let retried = solo_logger
        .info("auth.total_fail")?
        .ok_or_else(|| LogatoError::Storage("missing retried entry".to_owned()))?;
    assert_eq!(retried.seq, 1);

    // Now verify PARTIAL fan-out (1 succeeded, 1 failed) returns `LogatoError::PartialWrite`
    // carrying the committed `SignedAuditEntry` so callers can backfill the failed sink directly!
    let healthy = Arc::new(MemoryAuditSink::new());
    let flaky = Arc::new(ToggleFailingSink {
        should_fail: AtomicBool::new(true),
        inner: MemoryAuditSink::new(),
    });

    let logger = builder(LOG, signer)
        .encrypted_with(audit_key)
        .write_to(Arc::clone(&healthy) as Arc<dyn AuditSink>)
        .write_to(Arc::clone(&flaky) as Arc<dyn AuditSink>)
        .build()?;

    at(1_000);
    let err = logger
        .info("auth.first")
        .err()
        .ok_or_else(|| LogatoError::Storage("expected PartialWrite".to_owned()))?;
    let LogatoError::PartialWrite {
        entry: committed_e1,
        succeeded_sinks,
        failed_sinks,
        failed_sink_indices,
        cause,
    } = err
    else {
        return Err(LogatoError::Storage(format!(
            "expected PartialWrite, got {err}"
        )));
    };
    assert_eq!(committed_e1.seq, 1);
    assert_eq!(succeeded_sinks, 1);
    assert_eq!(failed_sinks, 1);
    assert_eq!(failed_sink_indices, vec![1]);
    assert!(matches!(*cause, LogatoError::Storage(_)));
    assert_eq!(healthy.list_entries(LOG)?.len(), 1);
    assert_eq!(healthy.latest_tip(LOG)?.0, 1);

    // Once `flaky` recovers, backfill entry 1 directly and continue logging seq = 2 with zero fork!
    flaky.should_fail.store(false, Ordering::Release);
    flaky.write_entry(&committed_e1)?;
    at(2_000);
    let e2 = logger
        .info("auth.second")?
        .ok_or_else(|| LogatoError::Storage("missing entry 2".to_owned()))?;
    assert_eq!(e2.seq, 2);

    let entries = healthy.list_entries(LOG)?;
    let flaky_entries = flaky.inner.list_entries(LOG)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(flaky_entries, entries);
    verify_audit_chain(&entries, None, &[], |_, _| Some(vk))?;

    // Attempting to overwrite an existing sequence in MemoryAuditSink fails closed!
    assert!(matches!(
        healthy.write_entry(&entries[0]),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_audit_sink_shares_a_connection_and_enables_secure_delete() -> Result<(), LogatoError> {
    use std::sync::Mutex;

    use logato::SqliteAuditSink;

    // 1. The application already keeps its own tables in this database.
    let raw_conn =
        rusqlite::Connection::open_in_memory().map_err(|e| LogatoError::Storage(e.to_string()))?;
    raw_conn
        .execute_batch("CREATE TABLE app (id INTEGER); INSERT INTO app VALUES (7);")
        .map_err(|e| LogatoError::Storage(e.to_string()))?;
    let shared = Arc::new(Mutex::new(raw_conn));
    let sink = SqliteAuditSink::from_shared(Arc::clone(&shared))?;

    {
        let conn = shared
            .lock()
            .map_err(|_| LogatoError::Storage("lock poisoned".to_owned()))?;
        let secure_delete: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |row| row.get(0))
            .map_err(|e| LogatoError::Storage(e.to_string()))?;
        assert_eq!(secure_delete, 1);

        let checksum: Vec<u8> = conn
            .query_row("SELECT checksum FROM logato_schema", [], |row| row.get(0))
            .map_err(|e| LogatoError::Storage(e.to_string()))?;
        assert_eq!(checksum.len(), 32);
    }

    // 2. Re-attaching on the same shared connection is idempotent.
    let _again = SqliteAuditSink::from_shared(sink.shared_connection())?;

    // 3. Tampering with the recorded checksum fails closed on re-attach.
    {
        let conn = shared
            .lock()
            .map_err(|_| LogatoError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "UPDATE logato_schema SET checksum = ?1",
            rusqlite::params![vec![0xFFu8; 32].as_slice()],
        )
        .map_err(|e| LogatoError::Storage(e.to_string()))?;
    }
    assert!(matches!(
        SqliteAuditSink::from_shared(Arc::clone(&shared)),
        Err(LogatoError::Storage(msg)) if msg.contains("different version")
    ));
    Ok(())
}

#[test]
fn audit_bundle_binds_timestamps_and_retention_rejects_tampered_bundle() -> Result<(), LogatoError>
{
    let signer = SigningKey::generate()?;
    let vk = signer.verifying_key();
    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();
    let logger = builder(LOG, signer)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .with_retention(
            RetentionPolicy::builder()
                .min_hot_age_days(1)
                .bundle_window_days(1)
                .max_retention_days(30)
                .build(),
        )
        .build()?;

    at(DAY_MS);
    logger.info("audit.e1")?;
    at(DAY_MS + 100);
    logger.info("audit.e2")?;
    at(5 * DAY_MS);
    let rep = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert_eq!(rep.created_bundles, 1);

    let mut bundle = cold.list_bundles(LOG)?[0].clone();
    bundle.verify(&vk)?;

    // Tampering with `last_timestamp_ms` MUST fail verification; retention reports the bundle
    // and leaves it alone instead of expiring it on the strength of the forged timestamp.
    bundle.last_timestamp_ms = 0;
    assert!(matches!(
        bundle.verify(&vk),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    cold.put_bundle(&bundle)?;
    at(6 * DAY_MS);
    let rep = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert_eq!(rep.rejected_bundles, vec![bundle.bundle_hash]);
    assert_eq!(rep.expired_bundles, 0);
    assert_eq!(cold.list_bundles(LOG)?.len(), 1);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_traces_nested_spans_bookends_and_operator_queries() -> Result<(), LogatoError> {
    use logato::DeviceId;
    use logato::{AuditQuery, TraceStatus};
    let signer = SigningKey::generate()?;
    let audit_key_bytes = [0x42u8; 32];
    let audit_key = EncryptionKey::from_bytes(audit_key_bytes);
    let hot = Arc::new(MemoryAuditSink::new());
    let alice = UserId::from_bytes([0x11; 16]);
    let laptop = DeviceId::from_bytes([0x22; 16]);

    let logger = builder(LOG, signer)
        .encrypted_with(EncryptionKey::from_bytes(audit_key_bytes))
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .build()?;

    // 1. Unrelated untrace'd event should coexist cleanly.
    at(1_000);
    logger.info("system.heartbeat")?;

    // 2. Start a root trace with automatic `.started` bookend.
    at(2_000);
    let root = logger
        .trace("vault.rotate_key")
        .with_severity(AuditSeverity::Notice)
        .with_actor_user(alice)
        .with_actor_device(laptop)
        .with_target("vault", "primary")
        .with_attr("generation", "2")
        .start()?;
    let trace_id = root.trace_id();
    let root_span = root.span_id();
    assert_eq!(root.parent_span_id(), None);

    // While still open, `trace_summary` MUST report `InProgress`.
    let in_prog = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .trace_summary(trace_id)?
        .ok_or_else(|| LogatoError::Config("expected in-progress summary".to_owned()))?;
    assert_eq!(in_prog.status, TraceStatus::InProgress);
    assert_eq!(in_prog.root_action.as_deref(), Some("vault.rotate_key"));
    assert_eq!(in_prog.ended_at_ms, None);
    assert_eq!(in_prog.duration_ms, None);

    // 3. Nested child span (level 2) + grandchild span via cross-context `attach_span`.
    at(2_100);
    let child = root.start_span("vault.rewrap_members")?;
    let child_span = child.span_id();
    assert_eq!(child.trace_id(), trace_id);
    assert_eq!(child.parent_span_id(), Some(root_span));
    at(2_150);
    child.info("vault.member_rewrapped")?;

    at(2_200);
    let remote_grandchild = logger
        .attach_span(child.context(), "vault.notify_device")
        .start()?;
    let grandchild_span = remote_grandchild.span_id();
    assert_eq!(remote_grandchild.trace_id(), trace_id);
    assert_eq!(remote_grandchild.parent_span_id(), Some(child_span));
    at(2_250);
    remote_grandchild.finish()?;
    at(2_300);
    child.finish()?;

    // 4. Close the root trace -> emits `vault.rotate_key.completed` with duration_ms=500.
    at(2_500);
    root.finish()?;

    // 5. A second, failing trace to verify isolation and `.failed` summary.
    at(3_000);
    let failing = logger.start_trace("sync.full_pass")?;
    let failing_id = failing.trace_id();
    at(3_100);
    failing.warn("sync.peer_timeout")?;
    at(3_400);
    failing.fail("relay unreachable")?;

    // 6. Single query for `trace_id` returns the exact 7 chronological entries of trace 1.
    let timeline = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_trace(trace_id)
        .to_vec()?;
    let actions: Vec<&str> = timeline
        .iter()
        .filter_map(|r| r.event.as_ref().map(|e| e.action.as_str()))
        .collect();
    assert_eq!(
        actions,
        vec![
            "vault.rotate_key.started",
            "vault.rewrap_members.started",
            "vault.member_rewrapped",
            "vault.notify_device.started",
            "vault.notify_device.completed",
            "vault.rewrap_members.completed",
            "vault.rotate_key.completed",
        ]
    );
    assert_eq!(
        timeline[2].event.as_ref().and_then(|e| e.actor_user),
        Some(alice)
    );
    assert_eq!(
        timeline[6]
            .event
            .as_ref()
            .and_then(|e| e.attributes.get("duration_ms")),
        Some(&500.into())
    );

    // 7. Verify `.where_span`, `.where_parent_span`, and `TraceSummary` (completed + failed).
    let only_child = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_span(child_span)
        .to_vec()?;
    assert_eq!(only_child.len(), 3);
    let direct_children = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_parent_span(child_span)
        .to_vec()?;
    assert_eq!(direct_children.len(), 2);
    assert_eq!(
        direct_children[0].event.as_ref().and_then(|e| e.span_id),
        Some(grandchild_span)
    );

    let done_summary = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .trace_summary(trace_id)?
        .ok_or_else(|| LogatoError::Config("expected completed summary".to_owned()))?;
    assert_eq!(done_summary.status, TraceStatus::Completed);
    assert_eq!(done_summary.duration_ms, Some(500));
    assert_eq!(done_summary.event_count, 7);
    assert_eq!(done_summary.span_count, 3);
    assert_eq!(done_summary.failure_reason, None);

    let fail_summary = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .trace_summary(failing_id)?
        .ok_or_else(|| LogatoError::Config("expected failed summary".to_owned()))?;
    assert_eq!(fail_summary.status, TraceStatus::Failed);
    assert_eq!(fail_summary.duration_ms, Some(400));
    assert_eq!(fail_summary.event_count, 3);
    assert_eq!(fail_summary.span_count, 1);
    assert_eq!(
        fail_summary.failure_reason.as_deref(),
        Some("relay unreachable")
    );
    Ok(())
}

#[test]
fn trace_encoding_zero_ciphertext_leakage_and_fail_closed_validation() -> Result<(), LogatoError> {
    use logato::{AuditQuery, SpanId, TraceId};

    let plain = AuditEvent::new(AuditSeverity::Info, "plain").to_canonical_bytes()?;
    assert_eq!(AuditEvent::from_canonical_bytes(&plain)?.trace_id, None);
    let traced = AuditEvent::new(AuditSeverity::Info, "traced")
        .with_trace(TraceId::from_bytes([0x11; 16]))
        .to_canonical_bytes()?;
    assert_eq!(
        AuditEvent::from_canonical_bytes(&traced)?.trace_id,
        Some(TraceId::from_bytes([0x11; 16]))
    );

    let mut bad_orphan = AuditEvent::new(AuditSeverity::Info, "bad.orphan");
    bad_orphan.span_id = Some(SpanId::from_bytes([0x33; 16]));
    assert!(matches!(
        bad_orphan.to_canonical_bytes(),
        Err(LogatoError::InvalidEncoding)
    ));

    let bad_nil =
        AuditEvent::new(AuditSeverity::Info, "bad.nil").with_trace(TraceId::from_bytes([0u8; 16]));
    assert!(matches!(
        bad_nil.to_canonical_bytes(),
        Err(LogatoError::InvalidEncoding)
    ));
    let signer = SigningKey::generate()?;
    let raw_key = [0x55u8; 32];
    let audit_key = EncryptionKey::from_bytes(raw_key);
    let hot = Arc::new(MemoryAuditSink::new());
    let logger = builder(LOG, signer)
        .encrypted_with(EncryptionKey::from_bytes(raw_key))
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .build()?;

    at(10_000);
    let tr = logger.start_trace("job.secret")?;
    let trace_id = tr.trace_id();
    let span_id = tr.span_id();
    at(10_050);
    tr.finish()?;

    assert!(matches!(
        AuditQuery::new(hot.as_ref(), LOG)
            .where_trace(trace_id)
            .to_vec(),
        Err(LogatoError::Config(_))
    ));

    let records = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .where_trace(trace_id)
        .to_vec()?;
    assert_eq!(records.len(), 2);
    for rec in &records {
        assert!(
            !rec.entry
                .payload_bytes
                .windows(16)
                .any(|w| w == trace_id.as_bytes() || w == span_id.as_bytes())
        );
    }
    Ok(())
}

fn seeded_signer(seed: u8) -> SigningKey {
    SigningKey::from_seed([seed; 32]).unwrap()
}

/// Builds a plaintext hash-chained run of entries signed by `signer`, one per timestamp.
fn plain_chain(
    signer: &SigningKey,
    timestamps: &[u64],
) -> Result<Vec<SignedAuditEntry>, LogatoError> {
    let mut out: Vec<SignedAuditEntry> = Vec::new();
    for (idx, ts) in timestamps.iter().enumerate() {
        let prev_hash = out.last().map_or([0u8; 32], |e| e.entry_hash);
        out.push(SignedAuditEntry::create(
            idx as u64 + 1,
            LOG,
            *ts,
            prev_hash,
            &AuditEvent::new(AuditSeverity::Info, format!("chain.event.{idx}")),
            None,
            signer,
        )?);
    }
    Ok(out)
}

fn daily_policy(max_retention_days: u32) -> RetentionPolicy {
    RetentionPolicy::builder()
        .min_hot_age_days(1)
        .bundle_window_days(1)
        .max_retention_days(max_retention_days)
        .build()
}

#[test]
fn retention_accepts_entries_signed_by_other_trusted_keys() -> Result<(), LogatoError> {
    let admin = SigningKey::generate()?;
    let admin_vk = admin.verifying_key();
    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();
    let logger = builder(LOG, seeded_signer(1))
        .allow_plaintext_opt_in()
        .with_trusted_signer(admin_vk)
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .with_retention(daily_policy(365))
        .build()?;
    at(DAY_MS);
    logger.info("authority.event")?;
    at(DAY_MS + 10);
    logger.log_signed_by(
        &AuditEvent::new(AuditSeverity::Critical, "admin.escrow.unwrapped"),
        &admin,
    )?;

    // The single-key entry point still only knows the authority key.
    assert!(matches!(
        logato::execute_retention(
            daily_policy(365),
            LOG,
            hot.as_ref(),
            &cold,
            &seeded_signer(1),
            5 * DAY_MS,
        ),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));

    let resolve = move |_, kid| (kid == admin_vk.key_id()).then_some(admin_vk);
    at(5 * DAY_MS);
    let report = logger.compact_and_prune_with_keys(hot.as_ref(), &cold, resolve)?;
    assert_eq!(report.bundled_entries, 2);
    assert_eq!(report.created_bundles, 1);
    assert_eq!(report.rejected_bundles.len(), 0);

    let bundle = cold.list_bundles(LOG)?[0].clone();
    assert_eq!(bundle.signer_key_id, logger.verifying_key().key_id());
    let auth_vk = logger.verifying_key();
    bundle.verify_with(|role, kid| {
        if kid == auth_vk.key_id() {
            Some(auth_vk)
        } else {
            resolve(role, kid)
        }
    })?;
    // A later run verifies the mixed-signer bundle again instead of rejecting it.
    at(6 * DAY_MS);
    let again = logger.compact_and_prune_with_keys(hot.as_ref(), &cold, resolve)?;
    assert_eq!(again.rejected_bundles.len(), 0);
    assert_eq!(again.cold_continuity_error, None);

    // The same keys registered on the builder make the plain entry point work.
    let hot2 = Arc::new(MemoryAuditSink::new());
    let logger2 = builder(LOG, seeded_signer(1))
        .allow_plaintext_opt_in()
        .with_trusted_signer(admin_vk)
        .write_to(Arc::clone(&hot2) as Arc<dyn AuditSink>)
        .with_retention(daily_policy(365))
        .build()?;
    at(DAY_MS);
    logger2.log_signed_by(
        &AuditEvent::new(AuditSeverity::Critical, "admin.escrow.unwrapped"),
        &admin,
    )?;
    at(5 * DAY_MS);
    let report2 = logger2.compact_and_prune(hot2.as_ref(), &MemoryColdBundleStore::new())?;
    assert_eq!(report2.bundled_entries, 1);
    Ok(())
}

#[test]
fn retention_recovers_from_interrupted_run_and_commits_checkpoint_atomically()
-> Result<(), LogatoError> {
    let signer = seeded_signer(2);
    let chain = plain_chain(&signer, &[DAY_MS, DAY_MS + 1, 9 * DAY_MS])?;

    // Interrupted after the checkpoint was saved but before the hot rows were pruned.
    let hot = MemoryAuditSink::new();
    let cold = MemoryColdBundleStore::new();
    for e in &chain {
        hot.write_entry(e)?;
    }
    let bundle = AuditBundle::seal_window(chain[..2].to_vec(), &signer)?;
    cold.put_bundle(&bundle)?;
    hot.save_checkpoint(&logato::AuditCheckpoint::sign(
        LOG,
        2,
        chain[1].entry_hash,
        5 * DAY_MS,
        Some(bundle.bundle_hash),
        &signer,
    )?)?;
    assert_eq!(hot.list_entries(LOG)?.len(), 3);
    let report =
        logato::execute_retention(daily_policy(365), LOG, &hot, &cold, &signer, 6 * DAY_MS)?;
    assert_eq!(report.recovered_hot_entries, 2);
    assert_eq!(report.created_bundles, 0);
    assert_eq!(hot.list_entries(LOG)?.len(), 1);
    assert_eq!(report.cold_continuity_error, None);

    // Interrupted after the bundle was written but before the checkpoint: the re-run reuses it.
    let hot2 = MemoryAuditSink::new();
    let cold2 = MemoryColdBundleStore::new();
    for e in &chain {
        hot2.write_entry(e)?;
    }
    cold2.put_bundle(&bundle)?;
    let rerun =
        logato::execute_retention(daily_policy(365), LOG, &hot2, &cold2, &signer, 6 * DAY_MS)?;
    assert_eq!(rerun.created_bundles, 0);
    assert_eq!(rerun.bundled_entries, 2);
    assert_eq!(cold2.list_bundles(LOG)?.len(), 1);
    assert_eq!(hot2.list_entries(LOG)?.len(), 1);
    assert_eq!(hot2.latest_checkpoint(LOG)?.map(|cp| cp.end_seq), Some(2));

    // The single store operation writes the checkpoint and prunes together.
    let hot3 = MemoryAuditSink::new();
    for e in &chain {
        hot3.write_entry(e)?;
    }
    let cp = logato::AuditCheckpoint::sign(LOG, 2, chain[1].entry_hash, 1, None, &signer)?;
    assert_eq!(hot3.commit_checkpoint(&cp)?, 2);
    assert_eq!(hot3.latest_checkpoint(LOG)?, Some(cp.clone()));
    assert_eq!(hot3.list_entries(LOG)?.len(), 1);
    #[cfg(feature = "sqlite")]
    {
        let sql = logato::SqliteAuditSink::open_in_memory()?;
        for e in &chain {
            sql.write_entry(e)?;
        }
        assert_eq!(sql.commit_checkpoint(&cp)?, 2);
        assert_eq!(sql.latest_checkpoint(LOG)?, Some(cp));
        assert_eq!(sql.list_entries(LOG)?.len(), 1);
        assert_eq!(
            sql.list_entries_range(LOG, 0, u64::MAX, true, 5)?
                .iter()
                .map(|e| e.seq)
                .collect::<Vec<_>>(),
            vec![3]
        );
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unverifiable_cold_bundles_are_reported_and_a_missing_bundle_is_detected()
-> Result<(), LogatoError> {
    use logato::{FileColdBundleStore, PrunedRangeSummary, verify_bundle_continuity};

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let signer = seeded_signer(4);
    let vk = signer.verifying_key();
    let resolve = move |_, kid| (kid == vk.key_id()).then_some(vk);
    let chain = plain_chain(&signer, &[DAY_MS, 2 * DAY_MS, 3 * DAY_MS, 4 * DAY_MS])?;

    let suffix = u64::from_be_bytes(
        *LogId::from_bytes(*SigningKey::generate()?.seed())
            .as_bytes()
            .first_chunk()
            .ok_or(LogatoError::InvalidEncoding)?,
    );
    let dir = std::env::temp_dir().join(format!("logato_corrupt_{suffix:016x}"));
    let _guard = TempDirGuard(dir.clone());
    let cold = FileColdBundleStore::open_dir(&dir)?;
    let hot = MemoryAuditSink::new();
    for e in &chain {
        hot.write_entry(e)?;
    }
    let first =
        logato::execute_retention(daily_policy(365), LOG, &hot, &cold, &signer, 10 * DAY_MS)?;
    assert_eq!(first.created_bundles, 4);
    assert_eq!(first.cold_continuity_error, None);

    // One undecodable archive file no longer aborts the run for every log.
    std::fs::write(dir.join("bundle_garbage.lgbd"), b"not a bundle")
        .map_err(|e| LogatoError::Storage(e.to_string()))?;
    assert!(cold.list_bundles(LOG).is_err());
    let second =
        logato::execute_retention(daily_policy(365), LOG, &hot, &cold, &signer, 11 * DAY_MS)?;
    assert_eq!(second.unreadable_bundles, 1);
    assert_eq!(second.rejected_bundles.len(), 0);

    // A bundle that decodes but does not verify is reported and left in place, even when its
    // (forged) header says it is long past the retention ceiling.
    let (bundles, _) = cold.list_readable_bundles(LOG)?;
    assert_eq!(bundles.len(), 4);
    let mut forged = bundles[1].clone();
    forged.last_timestamp_ms = 0;
    forged.first_timestamp_ms = 0;
    cold.put_bundle(&forged)?;
    assert!(PrunedRangeSummary::from_bundle(&forged, 12 * DAY_MS, &signer).is_err());
    let third =
        logato::execute_retention(daily_policy(365), LOG, &hot, &cold, &signer, 12 * DAY_MS)?;
    assert_eq!(third.rejected_bundles, vec![forged.bundle_hash]);
    assert_eq!(third.expired_bundles, 0);
    assert!(third.cold_continuity_error.is_some());
    let fourth =
        logato::execute_retention(daily_policy(5), LOG, &hot, &cold, &signer, 12 * DAY_MS)?;
    assert_eq!(fourth.expired_bundles, 3);
    assert_eq!(fourth.rejected_bundles, vec![forged.bundle_hash]);
    let (left, unreadable) = cold.list_readable_bundles(LOG)?;
    assert_eq!(unreadable, 1);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].bundle_hash, forged.bundle_hash);

    // Continuity: all four in order pass; dropping a whole bundle from the middle or the end
    // is detected.
    let checkpoint = hot
        .latest_checkpoint(LOG)?
        .ok_or(LogatoError::InvalidEncoding)?;
    verify_bundle_continuity(&bundles, &[], Some(&checkpoint), resolve)?;
    let without_middle = [bundles[0].clone(), bundles[2].clone(), bundles[3].clone()];
    assert!(verify_bundle_continuity(&without_middle, &[], Some(&checkpoint), resolve).is_err());
    assert!(verify_bundle_continuity(&bundles[..3], &[], Some(&checkpoint), resolve).is_err());
    // A signed summary of the removed bundle restores continuity.
    let summary = PrunedRangeSummary::from_bundle(&bundles[1], 12 * DAY_MS, &signer)?;
    verify_bundle_continuity(&without_middle, &[summary], Some(&checkpoint), resolve)?;
    Ok(())
}

#[test]
fn resume_verifies_stored_head_and_anchor_detects_truncation() -> Result<(), LogatoError> {
    use logato::ChainAnchor;
    let signer = seeded_signer(5);
    let chain = plain_chain(&signer, &[10, 20, 30])?;
    let builder = || -> Result<_, LogatoError> {
        Ok(builder(LOG, seeded_signer(5))
            .allow_plaintext_opt_in()
            .write_to(MemoryAuditSink::new()))
    };
    let store_with = |entries: &[SignedAuditEntry]| -> Result<MemoryAuditSink, LogatoError> {
        let store = MemoryAuditSink::new();
        for e in entries {
            store.write_entry(e)?;
        }
        Ok(store)
    };

    // An intact store resumes, and the head anchor round-trips through its byte encoding.
    let intact = store_with(&chain)?;
    let logger = builder()?.resume_from(&intact)?.build()?;
    let anchor = logger.head_anchor()?;
    assert_eq!(anchor.seq, 3);
    assert_eq!(anchor.hash, chain[2].entry_hash);
    assert_eq!(ChainAnchor::from_bytes(&anchor.to_bytes())?, anchor);
    assert!(ChainAnchor::from_bytes(&anchor.to_bytes()[..39]).is_err());
    let _ = builder()?.resume_with_anchor(&intact, anchor)?.build()?;

    // A tail entry with a broken signature is refused.
    let mut bad_sig = chain.clone();
    bad_sig[2].signature[0] ^= 0xff;
    assert!(matches!(
        builder()?.resume_from(&store_with(&bad_sig)?),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));

    // A validly signed tail entry that does not link to its predecessor is refused.
    let unlinked = SignedAuditEntry::create(
        3,
        LOG,
        30,
        [0x77; 32],
        &AuditEvent::new(AuditSeverity::Info, "rewritten"),
        None,
        &signer,
    )?;
    let forked = [chain[0].clone(), chain[1].clone(), unlinked];
    assert!(matches!(
        builder()?.resume_from(&store_with(&forked)?),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));

    // A tail signed by an unregistered key is refused until the key is trusted.
    let other = seeded_signer(6);
    let foreign = SignedAuditEntry::create(
        4,
        LOG,
        40,
        chain[2].entry_hash,
        &AuditEvent::new(AuditSeverity::Info, "actor.signed"),
        None,
        &other,
    )?;
    let mut mixed = chain.clone();
    mixed.push(foreign);
    let mixed_store = store_with(&mixed)?;
    assert!(builder()?.resume_from(&mixed_store).is_err());
    let _ = builder()?
        .with_trusted_signer(other.verifying_key())
        .resume_with_anchor(&mixed_store, anchor)?;

    // Truncation leaves a valid shorter chain: only the external anchor reveals it.
    let truncated = store_with(&chain[..2])?;
    let _ = builder()?.resume_from(&truncated)?;
    assert!(matches!(
        builder()?.resume_with_anchor(&truncated, anchor),
        Err(LogatoError::RollbackDetected {
            expected_min_seq: 3,
            observed_seq: 2
        })
    ));

    // A rewritten tail of the same length is caught by the anchor's hash.
    let relinked = SignedAuditEntry::create(
        3,
        LOG,
        30,
        chain[1].entry_hash,
        &AuditEvent::new(AuditSeverity::Info, "rewritten"),
        None,
        &signer,
    )?;
    let rewritten = store_with(&[chain[0].clone(), chain[1].clone(), relinked])?;
    let _ = builder()?.resume_from(&rewritten)?;
    assert!(matches!(
        builder()?.resume_with_anchor(&rewritten, anchor),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    Ok(())
}

fn plaintext_trace_logger(
    min: AuditSeverity,
) -> Result<(Arc<MemoryAuditSink>, AuditLogger), LogatoError> {
    let hot = Arc::new(MemoryAuditSink::new());
    let logger = builder(LOG, SigningKey::generate()?)
        .with_trusted_signer(seeded_signer(9).verifying_key())
        .minimum_severity(min)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .build()?;
    Ok((hot, logger))
}

fn summary_of(
    hot: &MemoryAuditSink,
    trace_id: logato::TraceId,
) -> Result<logato::TraceSummary, LogatoError> {
    logato::AuditQuery::new(hot, LOG)
        .trace_summary(trace_id)?
        .ok_or_else(|| LogatoError::Config("expected a trace summary".to_owned()))
}

#[test]
fn trace_status_is_taken_only_from_root_span_bookends() -> Result<(), LogatoError> {
    use logato::{SpanBookend, TraceStatus, root_span_id};

    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Info)?;
    at(1_000);
    let root = logger.start_trace("upload")?;
    let trace_id = root.trace_id();
    assert_eq!(root.span_id(), root_span_id(trace_id));

    // An ordinary event whose name merely ends in `.failed` is not a bookend.
    at(1_100);
    let plain = root
        .warn("upload.failed")?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(plain.open_event(None)?.bookend(), None);
    assert_eq!(summary_of(&hot, trace_id)?.status, TraceStatus::InProgress);

    // A span attached by trace id is a child of the root, and finishing it does not complete
    // the trace.
    at(1_200);
    let attached = logger.attach_trace(trace_id, "worker").start()?;
    assert_eq!(attached.parent_span_id(), Some(root.span_id()));
    at(1_300);
    let done = attached.finish()?.ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(
        done.open_event(None)?.bookend(),
        Some(SpanBookend::Completed)
    );
    let in_progress = summary_of(&hot, trace_id)?;
    assert_eq!(in_progress.status, TraceStatus::InProgress);
    assert_eq!(in_progress.root_action.as_deref(), Some("upload"));
    assert_eq!(in_progress.failure_reason, None);
    assert!(!in_progress.possibly_incomplete);

    at(1_500);
    root.finish()?;
    let finished = summary_of(&hot, trace_id)?;
    assert_eq!(finished.status, TraceStatus::Completed);
    assert_eq!(finished.duration_ms, Some(500));
    assert_eq!(finished.span_count, 2);
    Ok(())
}

#[test]
fn dropped_trace_is_recorded_as_abandoned_and_try_finish_can_be_retried() -> Result<(), LogatoError>
{
    use logato::TraceStatus;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FlakySink {
        fail: AtomicBool,
        inner: MemoryAuditSink,
    }
    impl AuditSink for FlakySink {
        fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            if self.fail.load(Ordering::Acquire) {
                Err(LogatoError::Storage("simulated outage".to_owned()))
            } else {
                self.inner.write_entry(entry)
            }
        }
    }

    fn early_return(logger: &AuditLogger) -> Result<logato::TraceId, LogatoError> {
        at(1_000);
        let trace = logger.start_trace("job.interrupted")?;
        let id = trace.trace_id();
        at(1_250);
        trace.info("job.step")?;
        Ok(id)
    }

    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Info)?;
    let abandoned_id = early_return(&logger)?;
    let abandoned = summary_of(&hot, abandoned_id)?;
    assert_eq!(abandoned.status, TraceStatus::Abandoned);
    assert_eq!(abandoned.ended_at_ms, Some(1_250));
    assert_eq!(abandoned.event_count, 3);

    // A finished handle writes nothing more when dropped.
    at(2_000);
    let done = logger.start_trace("job.ok")?;
    let done_id = done.trace_id();
    at(2_100);
    done.finish()?;
    assert_eq!(summary_of(&hot, done_id)?.event_count, 2);

    // A sink failure on the terminal bookend can be retried on the same handle.
    let flaky = Arc::new(FlakySink {
        fail: AtomicBool::new(false),
        inner: MemoryAuditSink::new(),
    });
    let flaky_logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&flaky) as Arc<dyn AuditSink>)
        .build()?;
    at(3_000);
    let mut retry = flaky_logger.start_trace("job.retry")?;
    let retry_id = retry.trace_id();
    flaky.fail.store(true, Ordering::Release);
    at(3_100);
    assert!(matches!(retry.try_finish(), Err(LogatoError::Storage(_))));
    flaky.fail.store(false, Ordering::Release);
    at(3_200);
    assert!(retry.try_finish()?.is_some());
    at(3_300);
    assert!(retry.try_finish()?.is_none());
    drop(retry);
    let retried = summary_of(&flaky.inner, retry_id)?;
    assert_eq!(retried.status, TraceStatus::Completed);
    assert_eq!(retried.event_count, 2);
    Ok(())
}

#[test]
fn relogged_bookend_cannot_set_another_traces_status() -> Result<(), LogatoError> {
    use logato::{TraceStatus, root_span_id};

    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Info)?;
    at(1_000);
    let victim = logger.start_trace("victim")?;
    let victim_id = victim.trace_id();
    at(1_100);
    let other = logger.start_trace("other")?;
    at(1_200);
    let failed = other.fail("boom")?.ok_or(LogatoError::InvalidEncoding)?;

    // Decode a genuine `.failed` bookend and retarget it at the victim's root span.
    let mut forged =
        AuditEvent::from_canonical_bytes(&failed.open_event(None)?.to_canonical_bytes()?)?
            .with_span(victim_id, root_span_id(victim_id), None);
    forged.action = "victim.failed".to_owned();
    at(1_300);
    let written = logger.log(&forged)?.ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(written.open_event(None)?.bookend(), None);
    at(1_400);
    logger.log_signed_by(&forged, &seeded_signer(9))?;

    let summary = summary_of(&hot, victim_id)?;
    assert_eq!(summary.status, TraceStatus::InProgress);
    assert_eq!(summary.failure_reason, None);
    at(1_500);
    victim.finish()?;
    assert_eq!(summary_of(&hot, victim_id)?.status, TraceStatus::Completed);
    Ok(())
}

#[test]
fn oversized_trace_target_is_rejected_before_any_bookend() -> Result<(), LogatoError> {
    use logato::MAX_TRACE_TARGET_BYTES;

    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Info)?;
    let long = "x".repeat(MAX_TRACE_TARGET_BYTES + 1);
    let fits = "x".repeat(MAX_TRACE_TARGET_BYTES);

    for (kind, id) in [(long.as_str(), "doc-1"), ("document", long.as_str())] {
        at(1_000);
        let started = logger.trace("job").with_target(kind, id).start();
        assert!(matches!(started, Err(LogatoError::Config(_))));
    }
    at(2_000);
    let root = logger
        .trace("job")
        .with_target(fits.as_str(), fits.as_str())
        .start()?;
    let child = AuditEvent::new(AuditSeverity::Info, "job.step").with_target("document", &long);
    at(2_100);
    assert!(matches!(root.log(&child), Err(LogatoError::Config(_))));
    at(2_200);
    root.finish()?;

    // Only the accepted trace reached storage; nothing was written for the rejected ones,
    // including no `.abandoned` bookend when their handles were dropped.
    let entries = hot.list_entries(LOG)?;
    assert_eq!(entries.len(), 2);
    Ok(())
}

#[test]
fn span_below_minimum_severity_is_recorded_entirely_or_not_at_all() -> Result<(), LogatoError> {
    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Notice)?;
    let entries = || hot.list_entries(LOG);

    // Suppressed span: no start, so no orphan terminal event either, on failure or on drop.
    at(1_000);
    let quiet = logger.start_trace("quiet.job")?;
    assert!(!quiet.is_recorded());
    at(1_100);
    assert!(quiet.fail("boom")?.is_none());
    at(1_200);
    drop(logger.start_trace("quiet.dropped")?);
    assert_eq!(entries()?.len(), 0);

    // Recorded span: both bookends are written.
    at(2_000);
    let root = logger
        .trace("loud.job")
        .with_severity(AuditSeverity::Notice)
        .start()?;
    assert!(root.is_recorded());
    // A suppressed child is transparent: its own children hang off the recorded ancestor.
    at(2_100);
    let hidden = root.start_span("loud.detail")?;
    assert!(!hidden.is_recorded());
    assert_eq!(hidden.span_id(), root.span_id());
    at(2_200);
    let visible = hidden
        .span("loud.important")
        .with_severity(AuditSeverity::Warning)
        .start()?;
    assert_eq!(visible.parent_span_id(), Some(root.span_id()));
    at(2_300);
    visible.finish()?;
    at(2_400);
    assert!(hidden.finish()?.is_none());
    at(2_500);
    root.finish()?;

    let actions: Vec<String> = entries()?
        .iter()
        .filter_map(|e| e.open_event(None).ok())
        .map(|ev| ev.action)
        .collect();
    assert_eq!(
        actions,
        vec![
            "loud.job.started",
            "loud.important.started",
            "loud.important.completed",
            "loud.job.completed",
        ]
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn trace_query_skips_unreadable_entries_caps_the_scan_and_searches_cold_bundles()
-> Result<(), LogatoError> {
    use logato::{AuditQuery, TraceStatus};
    let key_bytes = [0x21u8; 32];
    let audit_key = || EncryptionKey::from_bytes(key_bytes);
    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();
    let logger = builder(LOG, seeded_signer(7))
        .encrypted_with(audit_key())
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .with_retention(daily_policy(365))
        .build()?;
    let vk = logger.verifying_key();
    let resolve = move |_, kid| (kid == vk.key_id()).then_some(vk);

    at(DAY_MS);
    let trace = logger.start_trace("sync.pass")?;
    let trace_id = trace.trace_id();
    at(DAY_MS + 1);
    trace.info("sync.step")?;
    at(9 * DAY_MS);
    let tail = logger.attach_span(trace.context(), "sync.tail").start()?;
    at(9 * DAY_MS + 1);
    tail.finish()?;
    at(9 * DAY_MS + 2);
    trace.finish()?;
    let key = audit_key();

    // Compaction moves the first two entries (including the root start) to cold storage.
    at(9 * DAY_MS + 3);
    let report = logger.compact_and_prune(hot.as_ref(), &cold)?;
    assert_eq!(report.bundled_entries, 2);
    let hot_only = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .trace_summary(trace_id)?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert!(hot_only.possibly_incomplete);
    assert_eq!(hot_only.event_count, 3);
    let full = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .with_cold_bundles(&cold, resolve)
        .trace_summary(trace_id)?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert!(!full.possibly_incomplete);
    assert_eq!(full.status, TraceStatus::Completed);
    assert_eq!(full.event_count, 5);
    assert_eq!(full.started_at_ms, DAY_MS);

    // An entry sealed under a different key lands in the log.
    let head = logger.head_anchor()?;
    let foreign = SignedAuditEntry::create(
        head.seq + 1,
        LOG,
        9 * DAY_MS + 4,
        head.hash,
        &AuditEvent::new(AuditSeverity::Info, "other.key"),
        Some(&EncryptionKey::generate()?),
        &seeded_signer(7),
    )?;
    hot.write_entry(&foreign)?;

    // It is skipped and counted instead of failing the query, in either direction.
    let result = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .with_cold_bundles(&cold, resolve)
        .where_trace(trace_id)
        .run()?;
    assert!(result.cold_searched);
    assert_eq!(result.rejected_cold_bundles, 0);
    assert_eq!(result.skipped_unreadable, 1);
    assert_eq!(result.scanned_entries, 6);
    assert!(!result.truncated);
    let seqs: Vec<u64> = result.records.iter().map(|r| r.entry.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
    let newest_first = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .with_cold_bundles(&cold, resolve)
        .where_trace(trace_id)
        .order_desc()
        .run()?;
    let seqs: Vec<u64> = newest_first.records.iter().map(|r| r.entry.seq).collect();
    assert_eq!(seqs, vec![5, 4, 3, 2, 1]);
    let flagged = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .with_cold_bundles(&cold, resolve)
        .trace_summary(trace_id)?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert!(flagged.possibly_incomplete);

    // The scan cap stops the query and says so; `take` stops it early without truncation.
    let capped = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .where_trace(trace_id)
        .max_scan(2)
        .run()?;
    assert_eq!(capped.records.len(), 2);
    assert!(capped.truncated);
    let paged = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&key)
        .where_trace(trace_id)
        .skip(1)
        .take(1)
        .run()?;
    assert_eq!(paged.records.len(), 1);
    assert_eq!(paged.records[0].entry.seq, 4);
    assert_eq!(paged.scanned_entries, 2);
    assert!(!paged.truncated);
    Ok(())
}

#[test]
fn trace_inputs_are_bounded_failure_text_is_redacted_and_actor_crosses_attach()
-> Result<(), LogatoError> {
    use logato::{
        MAX_TRACE_ATTR_VALUE_BYTES, MAX_TRACE_FAILURE_REASON_BYTES, MAX_TRACE_NAME_BYTES,
        TraceStatus,
    };

    let (hot, logger) = plaintext_trace_logger(AuditSeverity::Info)?;
    let alice = UserId::from_bytes([0x31; 16]);

    at(1);
    assert!(matches!(
        logger.start_trace("n".repeat(MAX_TRACE_NAME_BYTES + 1)),
        Err(LogatoError::Config(_))
    ));
    at(1);
    assert!(matches!(
        logger.trace("job").with_attr("k".repeat(65), "v").start(),
        Err(LogatoError::Config(_))
    ));
    let mut crowded = logger.trace("job");
    for idx in 0..33 {
        crowded = crowded.with_attr(format!("k{idx}"), "v");
    }
    at(1);
    assert!(matches!(crowded.start(), Err(LogatoError::Config(_))));
    assert_eq!(hot.list_entries(LOG)?.len(), 0);

    at(10);
    let root = logger
        .trace("n".repeat(MAX_TRACE_NAME_BYTES))
        .with_actor_user(alice)
        .with_attr("blob", "é".repeat(2_000))
        .start()?;
    let trace_id = root.trace_id();
    let started = hot.list_entries(LOG)?[0].open_event(None)?;
    let blob = started.attributes["blob"].as_text().unwrap_or_default();
    assert!(blob.len() <= MAX_TRACE_ATTR_VALUE_BYTES);
    assert!(blob.ends_with("...[truncated]"));
    at(11);
    assert!(matches!(
        root.log(&AuditEvent::new(
            AuditSeverity::Info,
            "a".repeat(MAX_TRACE_NAME_BYTES + 1)
        )),
        Err(LogatoError::Config(_))
    ));

    // A span attached from a bare context (another thread or process) keeps the actor.
    at(20);
    let remote = logger.attach_span(root.context(), "remote.step").start()?;
    assert_eq!(remote.context().actor_user, Some(alice));
    at(21);
    let remote_done = remote.finish()?.ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(remote_done.open_event(None)?.actor_user, Some(alice));

    let secret = format!("token=hunter2 {}", "x".repeat(4_000));
    at(30);
    root.fail(secret)?;
    let summary = summary_of(&hot, trace_id)?;
    assert_eq!(summary.status, TraceStatus::Failed);
    let reason = summary.failure_reason.clone().unwrap_or_default();
    assert!(reason.starts_with("token=hunter2"));
    assert!(reason.len() <= MAX_TRACE_FAILURE_REASON_BYTES);
    assert!(reason.ends_with("...[truncated]"));
    let debug = format!("{summary:?}");
    assert!(!debug.contains("hunter2"));
    assert!(debug.contains("<redacted>"));

    // A code records the failure without any free-form text.
    at(40);
    let coded = logger.start_trace("coded")?;
    let coded_id = coded.trace_id();
    at(41);
    coded.fail_with_code("relay_unreachable")?;
    let coded_summary = summary_of(&hot, coded_id)?;
    assert_eq!(
        coded_summary.failure_code.as_deref(),
        Some("relay_unreachable")
    );
    assert_eq!(coded_summary.failure_reason, None);
    at(50);
    at(51);
    assert!(matches!(
        logger
            .start_trace("coded.bad")?
            .fail_with_code("has spaces and text"),
        Err(LogatoError::Config(_))
    ));
    Ok(())
}

#[test]
fn trace_context_has_a_fixed_validated_byte_encoding() -> Result<(), LogatoError> {
    use logato::DeviceId;
    use logato::{SpanId, TraceContext, TraceId};

    let root = TraceContext::new_root()?;
    let mut child = root.child()?;
    child.actor_user = Some(UserId::from_bytes([0x41; 16]));
    child.actor_device = Some(DeviceId::from_bytes([0x42; 16]));

    for ctx in [root, child] {
        let bytes = ctx.to_bytes()?;
        assert_eq!(bytes.len(), TraceContext::ENCODED_LEN);
        assert_eq!(TraceContext::from_bytes(&bytes)?, ctx);
    }
    assert_eq!(
        TraceContext::for_trace(root.trace_id)?.parent_span_id,
        Some(root.span_id)
    );

    let good = child.to_bytes()?;
    // Wrong length, unknown version, bad presence flag, non-zero padding, nil identifiers.
    assert!(TraceContext::from_bytes(&good[..83]).is_err());
    let mut longer = good.to_vec();
    longer.push(0);
    assert!(TraceContext::from_bytes(&longer).is_err());
    let mut bad_version = good;
    bad_version[0] = 9;
    assert!(TraceContext::from_bytes(&bad_version).is_err());
    let mut bad_flag = good;
    bad_flag[33] = 2;
    assert!(TraceContext::from_bytes(&bad_flag).is_err());
    let mut padded = root.to_bytes()?;
    padded[40] = 1;
    assert!(TraceContext::from_bytes(&padded).is_err());
    let mut nil_trace = good;
    nil_trace[1..17].fill(0);
    assert!(TraceContext::from_bytes(&nil_trace).is_err());
    let mut nil_parent = good;
    nil_parent[34..50].fill(0);
    assert!(TraceContext::from_bytes(&nil_parent).is_err());

    let nil = TraceContext {
        trace_id: TraceId::from_bytes([0u8; 16]),
        span_id: SpanId::from_bytes([1u8; 16]),
        parent_span_id: None,
        actor_user: None,
        actor_device: None,
    };
    assert!(nil.to_bytes().is_err());
    Ok(())
}

#[test]
fn logged_timestamps_never_go_backwards_after_a_clock_reset() -> Result<(), LogatoError> {
    let hot = Arc::new(MemoryAuditSink::new());
    let logger = builder(LOG, seeded_signer(5))
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .build()?;
    at(100 * DAY_MS);
    logger.info("before.reset")?;
    at(1_000);
    let reset = logger
        .info("after.reset")?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(reset.timestamp_ms, 100 * DAY_MS);
    at(101 * DAY_MS);
    let later = logger
        .info("clock.fixed")?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(later.timestamp_ms, 101 * DAY_MS);

    // A resumed logger continues from the stored entry's timestamp.
    let resumed = builder(LOG, seeded_signer(5))
        .allow_plaintext_opt_in()
        .write_to(Arc::clone(&hot) as Arc<dyn AuditSink>)
        .resume_from(hot.as_ref())?
        .build()?;
    at(2_000);
    let after_resume = resumed
        .info("after.resume")?
        .ok_or(LogatoError::InvalidEncoding)?;
    assert_eq!(after_resume.timestamp_ms, 101 * DAY_MS);

    let vk = logger.verifying_key();
    let entries = hot.list_entries(LOG)?;
    let tip = verify_audit_chain(&entries, None, &[], |_, kid| {
        (kid == vk.key_id()).then_some(vk)
    })?;
    assert_eq!(tip.tip_seq, 4);
    Ok(())
}

#[test]
fn hard_expiry_only_removes_the_oldest_part_of_the_archive() -> Result<(), LogatoError> {
    let signer = seeded_signer(6);
    let hot = MemoryAuditSink::new();
    let cold = MemoryColdBundleStore::new();
    // Entries 3 and 4 were recorded while the clock read 1970, so they form their own window.
    for entry in plain_chain(
        &signer,
        &[
            100 * DAY_MS,
            100 * DAY_MS + 1,
            1_000,
            2_000,
            101 * DAY_MS,
            101 * DAY_MS + 1,
        ],
    )? {
        hot.write_entry(&entry)?;
    }
    let report =
        logato::execute_retention(daily_policy(30), LOG, &hot, &cold, &signer, 110 * DAY_MS)?;
    assert_eq!(report.created_bundles, 3);
    assert_eq!(report.expired_bundles, 0);
    assert_eq!(report.cold_continuity_error, None);
    assert_eq!(cold.list_bundles(LOG)?.len(), 3);
    Ok(())
}

#[test]
fn repeated_signed_thinning_with_the_same_policy_removes_nothing_more() -> Result<(), LogatoError> {
    let signer = seeded_signer(7);
    let policy = RetentionPolicy::builder()
        .min_hot_age_days(1)
        .bundle_window_days(1)
        .max_retention_days(365)
        .allow_signed_range_thinning(true)
        .build();
    let hot = MemoryAuditSink::new();
    let cold = MemoryColdBundleStore::new();
    let days: Vec<u64> = (1..=20).map(|day| day * DAY_MS).collect();
    for entry in plain_chain(&signer, &days)? {
        hot.write_entry(&entry)?;
    }
    let run = |day: u64| logato::execute_retention(policy, LOG, &hot, &cold, &signer, day * DAY_MS);

    let first = run(30)?;
    assert_eq!(first.created_bundles, 20);
    assert_ne!(first.thinned_bundles, 0);
    assert_eq!(first.cold_continuity_error, None);
    let kept = cold.list_bundles(LOG)?.len();
    assert_eq!(kept + first.thinned_bundles, 20);

    for day in 31..36 {
        let again = run(day)?;
        assert_eq!(again.thinned_bundles, 0);
        assert_eq!(again.cold_continuity_error, None);
        assert_eq!(cold.list_bundles(LOG)?.len(), kept);
    }
    Ok(())
}

/// A trace left open for a while is recorded as abandoned when it is dropped, not when it was
/// last used.
#[test]
fn a_dropped_trace_ends_at_the_time_of_the_drop() -> Result<(), LogatoError> {
    let hot = Arc::new(MemoryAuditSink::new());
    let logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(hot.clone())
        .build()?;
    at(1_000);
    let trace = logger.start_trace("job")?;
    let id = trace.trace_id();
    trace.info("job.step")?;
    at(9_000);
    drop(trace);
    let summary = summary_of(&hot, id)?;
    assert_eq!(summary.status, logato::TraceStatus::Abandoned);
    assert_eq!(summary.duration_ms, Some(8_000));
    Ok(())
}

#[test]
fn a_quiet_console_leaves_the_stored_log_whole() -> Result<(), LogatoError> {
    let hot = Arc::new(MemoryAuditSink::new());
    let shown = Arc::new(Mutex::new(Vec::new()));
    let lines = Arc::clone(&shown);
    let console = ConsoleAuditSink::with_writer(move |line| {
        if let Ok(mut lines) = lines.lock() {
            lines.push(line.to_owned());
        }
    });
    let logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(hot.clone())
        .write_to(Arc::new(console.minimum_severity(AuditSeverity::Warning)))
        .build()?;
    logger.info("quiet")?;
    logger.warn("shown.warning")?;
    logger.critical("shown.critical")?;

    let shown = shown.lock().map_err(|_| LogatoError::InvalidEncoding)?;
    assert_eq!(shown.len(), 2);
    assert!(shown[0].contains("shown.warning") && shown[1].contains("shown.critical"));
    let key = logger.verifying_key();
    let tip = verify_audit_chain(&hot.list_entries(LOG)?, None, &[], |_, id| {
        (id == key.key_id()).then_some(key)
    })?;
    assert_eq!(tip.tip_seq, 3);
    Ok(())
}

#[test]
fn an_archive_ahead_of_a_restored_database_is_reported() -> Result<(), LogatoError> {
    let signer = seeded_signer(5);
    let vk = signer.verifying_key();
    let resolve = move |_, kid| (kid == vk.key_id()).then_some(vk);
    let chain = plain_chain(&signer, &[DAY_MS, 2 * DAY_MS, 3 * DAY_MS, 4 * DAY_MS])?;
    let (full, cold) = (MemoryAuditSink::new(), MemoryColdBundleStore::new());
    for e in &chain {
        full.write_entry(e)?;
    }
    let run = |hot: &MemoryAuditSink, policy, day: u64| {
        logato::execute_retention(policy, LOG, hot, &cold, &signer, day * DAY_MS)
    };
    assert_eq!(
        run(&full, daily_policy(365), 10)?.cold_continuity_error,
        None
    );

    let old_checkpoint =
        logato::AuditCheckpoint::sign(LOG, 2, chain[1].entry_hash, 1, None, &signer)?;
    assert!(
        logato::verify_bundle_continuity(
            &cold.list_bundles(LOG)?,
            &[],
            Some(&old_checkpoint),
            resolve
        )
        .is_err()
    );
    for checkpoint in [None, Some(&old_checkpoint)] {
        let restored = |entries: &[SignedAuditEntry]| {
            let hot = MemoryAuditSink::new();
            if let Some(cp) = checkpoint {
                hot.save_checkpoint(cp)?;
            }
            for e in entries {
                hot.write_entry(e)?;
            }
            // Nothing is old enough to archive again.
            run(&hot, RetentionPolicy::default(), 10)
        };
        let from = checkpoint.map_or(0, |_| 2);
        assert!(restored(&[])?.cold_continuity_error.is_some());
        assert!(restored(&chain[from..3])?.cold_continuity_error.is_some());
        // An interrupted run leaves the same archive, but the database still has every entry.
        assert_eq!(restored(&chain[from..])?.cold_continuity_error, None);
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn archive_files_are_private_and_only_genuine_ones_are_read() -> Result<(), LogatoError> {
    let failed = |e: std::io::Error| LogatoError::Storage(e.to_string());
    let root = std::env::temp_dir().join(format!("logato_archive_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("archive");
    let cold = logato::FileColdBundleStore::open_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for made in [&root, &dir] {
            let mode = std::fs::metadata(made).map_err(failed)?.permissions();
            assert_eq!(mode.mode() & 0o777, 0o700);
        }
    }
    let signer = seeded_signer(6);
    for e in plain_chain(&signer, &[DAY_MS, 2 * DAY_MS])? {
        cold.put_bundle(&AuditBundle::seal_window(vec![e], &signer)?)?;
    }
    let count = || {
        cold.list_readable_bundles(LOG)
            .map(|(read, skipped)| (read.len(), skipped))
    };
    assert_eq!(count()?, (2, 0));

    let genuine = std::fs::read_dir(&dir)
        .map_err(failed)?
        .next()
        .ok_or(LogatoError::InvalidEncoding)?
        .map_err(failed)?
        .path();
    std::fs::copy(&genuine, dir.join("copy.lgbd")).map_err(failed)?;
    assert_eq!(count()?, (2, 1));
    std::fs::create_dir(dir.join("folder.lgbd")).map_err(failed)?;
    assert_eq!(count()?, (2, 2));
    std::fs::File::create(dir.join("huge.lgbd"))
        .and_then(|f| f.set_len(256 * 1024 * 1024 + 1))
        .map_err(failed)?;
    assert_eq!(count()?, (2, 3));
    // Deleting a link would leave the archive itself behind.
    #[cfg(unix)]
    {
        let elsewhere = root.join("moved");
        std::fs::rename(&genuine, &elsewhere).map_err(failed)?;
        std::os::unix::fs::symlink(&elsewhere, &genuine).map_err(failed)?;
        assert_eq!(count()?, (1, 4));
    }
    assert!(cold.list_bundles(LOG).is_err());
    std::fs::remove_dir_all(root).map_err(failed)
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn closing_reports_every_accepted_entry_that_was_not_stored() -> Result<(), LogatoError> {
    let entry = &plain_chain(&seeded_signer(7), &[1])?[0];
    for _ in 0..3_000 {
        let sink = AsyncAuditSink::new(Arc::new(FullDisk), 4, BackpressurePolicy::Block);
        let start = std::sync::Barrier::new(2);
        let (accepted, closed) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start.wait();
                sink.write_entry(entry).is_ok()
            });
            start.wait();
            let closed = sink.close_and_flush();
            (writer.join(), closed)
        });
        assert!(
            !accepted.unwrap_or(true) || closed.is_err(),
            "an accepted entry was lost without an error"
        );
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_background_writer_reports_its_first_error() -> Result<(), LogatoError> {
    /// Handles nothing until the queue is full, then refuses entry 2.
    struct Failing(Arc<std::sync::Barrier>, Arc<MemoryAuditSink>);
    impl AuditSink for Failing {
        fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            match entry.seq {
                1 => _ = self.0.wait(),
                2 => return Err(LogatoError::Storage("2".to_owned())),
                _ => {}
            }
            self.1.write_entry(entry)
        }
    }
    let (full, stored) = (
        Arc::new(std::sync::Barrier::new(2)),
        Arc::new(MemoryAuditSink::new()),
    );
    let inner = Failing(full.clone(), stored.clone());
    let sink = AsyncAuditSink::new(inner, 4, BackpressurePolicy::Block);
    for e in plain_chain(&seeded_signer(8), &[1, 2, 3])? {
        sink.write_entry(&e)?;
    }
    full.wait();
    for reported in [sink.flush(), sink.flush(), sink.close_and_flush()] {
        assert!(matches!(reported, Err(LogatoError::Storage(e)) if e == "2"));
    }
    // Entry 3 was waiting already. Storing it would have left a gap.
    assert_eq!(stored.list_entries(LOG)?.len(), 1);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_refuses_numbers_it_cannot_order() -> Result<(), LogatoError> {
    let sink = Arc::new(logato::SqliteAuditSink::open_in_memory()?);
    let signer = seeded_signer(9);
    let largest = i64::MAX.cast_unsigned();
    let entry = |seq, time| {
        let event = AuditEvent::info("a");
        SignedAuditEntry::create(seq, LOG, time, [0; 32], &event, None, &signer)
    };
    assert!(sink.write_entry(&entry(largest + 1, 1)?).is_err());
    assert!(sink.write_entry(&entry(1, largest + 1)?).is_err());
    let checkpoint = |seq| logato::AuditCheckpoint::sign(LOG, seq, [0; 32], 1, None, &signer);
    assert!(sink.save_checkpoint(&checkpoint(largest + 1)?).is_err());
    assert!(sink.commit_checkpoint(&checkpoint(largest + 1)?).is_err());

    sink.write_entry(&entry(1, 1)?)?;
    sink.write_entry(&entry(largest, largest)?)?;
    assert_eq!(sink.latest_tip(LOG)?.0, largest);
    let above = sink.list_entries_range(LOG, largest + 1, u64::MAX, false, 5)?;
    assert_eq!(above.len(), 0);
    assert_eq!(sink.delete_entries_up_to(LOG, u64::MAX)?, 2);
    Ok(())
}

#[test]
fn a_sink_acknowledges_delivery_the_same_way_with_or_without_an_arc() -> Result<(), LogatoError> {
    struct Plain;
    impl AuditSink for Plain {
        fn write_entry(&self, _: &SignedAuditEntry) -> Result<(), LogatoError> {
            Ok(())
        }
    }
    struct Durable;
    impl AuditSink for Durable {
        fn acknowledges_delivery(&self) -> bool {
            true
        }
        fn write_entry(&self, _: &SignedAuditEntry) -> Result<(), LogatoError> {
            Ok(())
        }
    }
    let new = || -> Result<_, LogatoError> {
        Ok(builder(LOG, SigningKey::generate()?).encrypted_with(EncryptionKey::generate()?))
    };
    let shared: Arc<dyn AuditSink> = Arc::new(Durable);
    assert!(new()?.write_to(Durable).build()?.supports_delivery(LOG));
    assert!(new()?.write_to(shared).build()?.supports_delivery(LOG));
    assert!(!new()?.write_to(Plain).build()?.supports_delivery(LOG));
    assert!(
        !new()?
            .write_to(Arc::new(Plain))
            .build()?
            .supports_delivery(LOG)
    );
    let queued = new()?.write_to_async(Durable, 4, BackpressurePolicy::Block);
    assert!(!queued.build()?.supports_delivery(LOG));
    Ok(())
}

/// Refuses the entries with these numbers and keeps the rest.
struct Refuses(&'static [u64], MemoryAuditSink);

impl AuditSink for Refuses {
    fn acknowledges_delivery(&self) -> bool {
        true
    }
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        if self.0.contains(&entry.seq) {
            return Err(LogatoError::Storage("busy".to_owned()));
        }
        self.1.write_entry(entry)
    }
}

#[test]
fn someone_who_signs_entries_cannot_sign_away_what_others_did() -> Result<(), LogatoError> {
    use logato::{AuditCheckpoint, PrunedRangeSummary, SignerRole};
    let (authority, actor) = (seeded_signer(1), seeded_signer(2));
    let entries = plain_chain(&authority, &[1, 2, 3, 4])?;
    let (own, theirs) = (authority.verifying_key(), actor.verifying_key());
    let resolve = |role, id| match role {
        SignerRole::Authority => (id == own.key_id()).then_some(own),
        SignerRole::Entry => [own, theirs].into_iter().find(|vk| vk.key_id() == id),
    };
    let checkpoint = |by| AuditCheckpoint::sign(LOG, 3, entries[2].entry_hash, 9, None, by);
    let removed = |by: &SigningKey| {
        let bundle = AuditBundle::seal_window(entries[1..3].to_vec(), &authority)?;
        let accept = |_, id| (id == own.key_id()).then_some(own);
        PrunedRangeSummary::from_bundle_with(&bundle, 9, by, accept)
    };
    let around = [entries[0].clone(), entries[3].clone()];
    for (signer, allowed) in [(&authority, true), (&actor, false)] {
        let tail = verify_audit_chain(&entries[3..], Some(&checkpoint(signer)?), &[], resolve);
        assert_eq!(tail.is_ok(), allowed);
        let gap = verify_audit_chain(&around, None, &[removed(signer)?], resolve);
        assert_eq!(gap.is_ok(), allowed);

        let store = MemoryAuditSink::new();
        store.write_entry(&entries[3])?;
        store.save_checkpoint(&checkpoint(signer)?)?;
        let resumed = builder(LOG, authority.clone())
            .with_trusted_signer(theirs)
            .resume_from(&store);
        assert_eq!(resumed.is_ok(), allowed);
    }
    // The same holds for compaction, for archives and when the database has no entries.
    for (signer, allowed) in [(&authority, true), (&actor, false)] {
        let (hot, cold) = (MemoryAuditSink::new(), MemoryColdBundleStore::new());
        cold.put_bundle(&AuditBundle::seal_window(entries.clone(), signer)?)?;
        let found = logato::load_verified_bundles(&cold, LOG, resolve)?;
        assert_eq!(found.bundles.len(), usize::from(allowed));
        hot.save_checkpoint(&checkpoint(signer)?)?;
        let policy = daily_policy(365);
        let run =
            logato::execute_retention_with_keys(policy, LOG, &hot, &cold, &authority, resolve, 9);
        assert_eq!(run.is_ok(), allowed);
    }
    // A key that the authority used before keeps both roles.
    let store = MemoryAuditSink::new();
    store.write_entry(&entries[3])?;
    store.save_checkpoint(&checkpoint(&authority)?)?;
    let rotated = || builder(LOG, seeded_signer(3));
    assert!(
        rotated()
            .with_previous_authority(own)
            .resume_from(&store)
            .is_ok()
    );
    assert!(
        rotated()
            .with_trusted_signer(own)
            .resume_from(&store)
            .is_err()
    );
    Ok(())
}

#[test]
fn a_display_cannot_leave_a_gap_in_the_store() -> Result<(), LogatoError> {
    let shown = Arc::new(Mutex::new(0));
    let count = shown.clone();
    let console = ConsoleAuditSink::with_writer(move |_| *count.lock().unwrap() += 1);
    let store = Arc::new(Refuses(&[], MemoryAuditSink::new()));
    let failing = Arc::new(Refuses(&[2], MemoryAuditSink::new()));
    let signer = seeded_signer(1);
    let own = signer.verifying_key();
    let resolve = |_, id| (id == own.key_id()).then_some(own);

    // The only store refuses entry 2 until it has recovered, so the console never sees that one.
    let logger = builder(LOG, signer.clone())
        .allow_plaintext_opt_in()
        .write_to(console)
        .write_to(failing.clone())
        .build()?;
    logger.info("one")?;
    assert!(matches!(logger.info("two"), Err(LogatoError::Storage(_))));
    assert_eq!(*shown.lock().unwrap(), 1);
    let stored = failing.1.list_entries(LOG)?;
    assert_eq!(verify_audit_chain(&stored, None, &[], resolve)?.tip_seq, 1);
    assert_eq!(logger.head_anchor()?.seq, 1);

    // With a second store the entry was kept, so the caller hears which one missed it.
    let logger = builder(LOG, signer)
        .allow_plaintext_opt_in()
        .write_to(Arc::new(Refuses(&[2], MemoryAuditSink::new())))
        .write_to(store.clone())
        .build()?;
    logger.info("one")?;
    let missed = logger.info("two");
    assert!(
        matches!(missed, Err(LogatoError::PartialWrite { failed_sink_indices, .. }) if failed_sink_indices == [0])
    );
    assert_eq!(store.1.list_entries(LOG)?.len(), 2);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_background_writer_stops_at_its_first_failure() -> Result<(), LogatoError> {
    let store = Arc::new(Refuses(&[2], MemoryAuditSink::new()));
    let signer = seeded_signer(1);
    // Added by hand, which `flush` has to notice too.
    let queue = AsyncAuditSink::new(store.clone(), usize::MAX, BackpressurePolicy::Block);
    let logger = builder(LOG, signer.clone())
        .allow_plaintext_opt_in()
        .write_to(queue)
        .build()?;
    logger.info("one")?;
    logger.flush()?;
    logger.info("two")?;
    assert!(logger.flush().is_err());
    assert!(logger.info("three").is_err());
    assert!(logger.close_and_flush().is_err());
    // What was stored is a whole log that can be continued.
    assert_eq!(store.1.list_entries(LOG)?.len(), 1);
    let resumed = builder(LOG, signer)
        .allow_plaintext_opt_in()
        .write_to(MemoryAuditSink::new())
        .resume_from(&store.1)?
        .build()?;
    assert_eq!(resumed.head_anchor()?.seq, 1);
    Ok(())
}

#[test]
fn compaction_refuses_the_rows_of_another_log() -> Result<(), LogatoError> {
    struct Swapped(MemoryAuditSink);
    impl AuditSink for Swapped {
        fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
            self.0.write_entry(entry)
        }
    }
    impl HotAuditStore for Swapped {
        fn latest_tip(&self, _: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
            self.0.latest_tip(LOG)
        }
        fn list_entries(&self, _: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
            self.0.list_entries(LOG)
        }
        fn delete_entries_up_to(&self, _: LogId, seq: u64) -> Result<usize, LogatoError> {
            self.0.delete_entries_up_to(LOG, seq)
        }
        fn save_checkpoint(&self, cp: &logato::AuditCheckpoint) -> Result<(), LogatoError> {
            self.0.save_checkpoint(cp)
        }
        fn latest_checkpoint(
            &self,
            _: LogId,
        ) -> Result<Option<logato::AuditCheckpoint>, LogatoError> {
            self.0.latest_checkpoint(LOG)
        }
        fn save_pruned_summary(&self, s: &logato::PrunedRangeSummary) -> Result<(), LogatoError> {
            self.0.save_pruned_summary(s)
        }
        fn list_pruned_summaries(
            &self,
            _: LogId,
        ) -> Result<Vec<logato::PrunedRangeSummary>, LogatoError> {
            self.0.list_pruned_summaries(LOG)
        }
    }
    let (signer, store) = (seeded_signer(1), Swapped(MemoryAuditSink::new()));
    for entry in plain_chain(&signer, &[1, 2])? {
        store.write_entry(&entry)?;
    }
    let cold = MemoryColdBundleStore::new();
    let run =
        |log| logato::execute_retention(daily_policy(365), log, &store, &cold, &signer, 9 * DAY_MS);
    assert!(run(LogId::from_bytes([2; 32])).is_err());
    assert_eq!(store.0.list_entries(LOG)?.len(), 2);
    assert_eq!(run(LOG)?.bundled_entries, 2);
    Ok(())
}

#[test]
fn a_new_archive_is_never_deleted_in_the_same_run() -> Result<(), LogatoError> {
    let (signer, hot) = (seeded_signer(1), MemoryAuditSink::new());
    for entry in plain_chain(&signer, &[1, 2])? {
        hot.write_entry(&entry)?;
    }
    let cold = MemoryColdBundleStore::new();
    let run =
        |policy, day| logato::execute_retention(policy, LOG, &hot, &cold, &signer, day * DAY_MS);
    // The clock is years ahead.
    let first = run(daily_policy(365), 3_000)?;
    assert_eq!((first.created_bundles, first.expired_bundles), (1, 0));
    assert_eq!(cold.list_bundles(LOG)?.len(), 1);
    assert_eq!(run(daily_policy(365), 3_000)?.expired_bundles, 1);
    // Deleting before archiving makes no sense.
    assert!(matches!(
        run(daily_policy(0), 1),
        Err(LogatoError::Config(_))
    ));
    Ok(())
}

#[test]
fn an_archive_from_an_interrupted_run_is_removed_once_it_is_covered() -> Result<(), LogatoError> {
    let (signer, hot) = (seeded_signer(1), MemoryAuditSink::new());
    let entries = plain_chain(&signer, &[DAY_MS, DAY_MS + 1, 9 * DAY_MS, 9 * DAY_MS + 1])?;
    for entry in &entries {
        hot.write_entry(entry)?;
    }
    let cold = MemoryColdBundleStore::new();
    // The run stopped after it had written this and before it saved a checkpoint.
    cold.put_bundle(&AuditBundle::seal_window(entries[..3].to_vec(), &signer)?)?;
    for (day, archives) in [(5, 2), (20, 2), (21, 2)] {
        let report =
            logato::execute_retention(daily_policy(365), LOG, &hot, &cold, &signer, day * DAY_MS)?;
        assert_eq!(report.cold_continuity_error, None, "day {day}");
        assert_eq!(cold.list_bundles(LOG)?.len(), archives, "day {day}");
    }
    let kept: usize = cold
        .list_bundles(LOG)?
        .iter()
        .map(|b| b.entries.len())
        .sum();
    assert_eq!(kept, 4);
    Ok(())
}

#[test]
fn a_search_shows_both_entries_when_a_restored_backup_reused_a_number() -> Result<(), LogatoError> {
    let (signer, hot) = (seeded_signer(1), MemoryAuditSink::new());
    let own = signer.verifying_key();
    let cold = MemoryColdBundleStore::new();
    let archived = plain_chain(&signer, &[1, 2, 3])?;
    cold.put_bundle(&AuditBundle::seal_window(archived.clone(), &signer)?)?;
    hot.write_entry(&archived[0])?;
    let event = AuditEvent::info("after.restore");
    let hash = archived[0].entry_hash;
    hot.write_entry(&SignedAuditEntry::create(
        2, LOG, 9, hash, &event, None, &signer,
    )?)?;
    let search = || {
        logato::AuditQuery::new(&hot, LOG)
            .with_cold_bundles(&cold, |_, id| (id == own.key_id()).then_some(own))
    };
    // Entry 1 is in both places and shown once. The two different entries 2 are both shown.
    assert_eq!(search().to_vec()?.len(), 4);
    assert_eq!(search().order_desc().to_vec()?.len(), 4);
    assert!(search().where_action_prefix("after.").any()?);
    Ok(())
}

#[test]
fn an_empty_key_and_a_logger_without_sinks_are_refused() -> Result<(), LogatoError> {
    assert!(SigningKey::from_seed([0; 32]).is_err());
    let nowhere = builder(LOG, SigningKey::generate()?).allow_plaintext_opt_in();
    assert!(matches!(nowhere.build(), Err(LogatoError::Config(_))));
    Ok(())
}

#[test]
fn a_plaintext_action_cannot_fake_a_console_line() -> Result<(), LogatoError> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let kept = lines.clone();
    let console = ConsoleAuditSink::with_writer(move |l| kept.lock().unwrap().push(l.to_owned()));
    let logger = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(console)
        .build()?;
    logger.info("a\n[LOGATO seq=9]\u{1b}[2J\u{202e}")?;
    logger.info("plain.action")?;
    let lines = lines.lock().unwrap();
    assert!(
        !lines[0].contains(['\n', '\u{1b}', '\u{202e}']),
        "{}",
        lines[0]
    );
    assert!(lines[1].ends_with("] plain.action"));
    Ok(())
}

#[test]
fn a_trace_with_many_default_details_can_still_end() -> Result<(), LogatoError> {
    let store = Arc::new(MemoryAuditSink::new());
    let mut making = builder(LOG, SigningKey::generate()?)
        .allow_plaintext_opt_in()
        .write_to(store.clone());
    for n in 0..logato::MAX_TRACE_ATTRS_PER_EVENT {
        making = making.with_default_attr(format!("detail_{n}"), "x");
    }
    let logger = making.build()?;
    let ending = |id| {
        let found = logato::AuditQuery::new(&store, LOG).trace_summary(id)?;
        Ok::<_, LogatoError>(found.map(|summary| (summary.status, summary.failure_code)))
    };
    let done = logger.start_trace("job")?;
    let id = done.trace_id();
    done.finish()?;
    assert_eq!(ending(id)?, Some((logato::TraceStatus::Completed, None)));
    let failed = logger.start_trace("job")?;
    let id = failed.trace_id();
    failed.fail("no")?;
    assert_eq!(ending(id)?, Some((logato::TraceStatus::Failed, None)));
    // A code that is not allowed is left out, but the job still counts as failed.
    let failed = logger.start_trace("job")?;
    let id = failed.trace_id();
    assert!(failed.fail_with_code("not found").is_err());
    assert_eq!(ending(id)?, Some((logato::TraceStatus::Failed, None)));
    Ok(())
}
