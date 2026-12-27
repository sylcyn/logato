//! Several destinations, named loggers, entries signed by someone else and archiving. Run with
//! `cargo run --example pipeline`.

use std::sync::Arc;

use score::{
    AuditEvent, AuditQuery, AuditSeverity, AuditSink, BackpressurePolicy, ColdBundleStore,
    ConsoleAuditSink, EncryptionKey, HotAuditStore, LogId, MemoryAuditSink, MemoryColdBundleStore,
    RetentionPolicy, ScoreError, ScoreLogger, ScoreRegistry, SigningKey, UserId,
    verify_audit_chain,
};

fn main() -> Result<(), ScoreError> {
    const DAY_MS: u64 = 86_400_000;
    const LOG: LogId = LogId::from_bytes([1; 32]);
    let authority_kp = SigningKey::generate()?;
    let admin_kp = SigningKey::generate()?;
    let audit_key = EncryptionKey::generate()?;

    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();

    // 1. Configure fluent async multi-sink encrypted pipeline + tiered retention.
    let logger = Arc::new(
        ScoreLogger::builder(LOG, authority_kp)
            // Compaction verifies every entry, including the administrator's.
            .with_trusted_signer(admin_kp.verifying_key())
            .minimum_severity(AuditSeverity::Info)
            .encrypted_with(audit_key.clone())
            .write_to_async(
                Arc::clone(&hot) as Arc<dyn AuditSink>,
                64,
                BackpressurePolicy::Block,
            )
            .write_to(Arc::new(ConsoleAuditSink::stdout()))
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(30)
                    .bundle_window_days(7)
                    .max_retention_days(365)
                    .build(),
            )
            .build()?,
    );
    ScoreRegistry::register("ops", Arc::clone(&logger))?;

    // 2. Log via ambient ScoreRegistry, level shorthands, and admin-signed calls asynchronously.
    let _ = ScoreRegistry::log_named(
        "ops",
        &AuditEvent::new(AuditSeverity::Warning, "auth.login_failed").with_attr("attempts", "3"),
        10 * DAY_MS,
    )?;
    let _ = logger.log_signed_by(
        &AuditEvent::new(AuditSeverity::Critical, "escrow.unwrapped")
            .with_actor_user(UserId::from_bytes([0xaa; 16]))
            .with_target("user", "bob"),
        &admin_kp,
        12 * DAY_MS,
    )?;
    let _ = logger.notice("billing.invoice.exported", 55 * DAY_MS)?;
    ScoreRegistry::flush_all()?;

    // 3. Compact at day 56: entries older than 30 days move to immutable weekly cold bundles.
    let report = logger.compact_and_prune(hot.as_ref(), &cold, 56 * DAY_MS)?;
    assert_eq!(report.bundled_entries, 2);
    assert_eq!(hot.list_entries(LOG)?.len(), 1);
    println!(
        "Retention compacted {} entries into {} cold bundle(s); {} active hot entry remaining.",
        report.bundled_entries,
        cold.list_bundles(LOG)?.len(),
        hot.list_entries(LOG)?.len()
    );

    // 4. Query with fluent AuditQuery and verify hot chain from the signed compaction checkpoint.
    let latest = AuditQuery::new(hot.as_ref(), LOG)
        .with_decryption_key(&audit_key)
        .order_desc()
        .first_or_default()?;
    let auth_vk = logger.verifying_key();
    let admin_vk = admin_kp.verifying_key();
    let entries = hot.list_entries(LOG)?;
    let cp = hot.latest_checkpoint(LOG)?;
    let tip = verify_audit_chain(&entries, cp.as_ref(), &[], |kid| {
        if kid == auth_vk.key_id() {
            Some(auth_vk)
        } else if kid == admin_vk.key_id() {
            Some(admin_vk)
        } else {
            None
        }
    })?;
    println!(
        "Verified hot chain through seq {} and queried latest event: {:?}",
        tip.tip_seq,
        latest.and_then(|r| r.event).map(|e| e.action)
    );
    ScoreRegistry::close_and_flush_all()?;
    Ok(())
}
