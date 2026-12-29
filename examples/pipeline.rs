//! Several destinations, a clock, entries signed by someone else and archiving. Run with
//! `cargo run --example pipeline`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use logato::{
    AuditEvent, AuditLogger, AuditQuery, AuditSeverity, BackpressurePolicy, ColdBundleStore,
    ConsoleAuditSink, EncryptionKey, HotAuditStore, LogId, LogatoError, MemoryAuditSink,
    MemoryColdBundleStore, RetentionPolicy, SignerRole, SigningKey, UserId, verify_audit_chain,
};

fn main() -> Result<(), LogatoError> {
    const DAY_MS: u64 = 86_400_000;
    const LOG: LogId = LogId::from_bytes([1; 32]);
    let authority_kp = SigningKey::generate()?;
    let admin_kp = SigningKey::generate()?;
    let audit_key = EncryptionKey::generate()?;

    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();

    // 1. Write to memory from a background thread, and to the console. The clock is set by hand to
    // show several weeks. Leave out `with_clock` to use the system clock.
    let day = Arc::new(AtomicU64::new(10));
    let clock = Arc::clone(&day);
    let logger = AuditLogger::builder(LOG, authority_kp)
            // Compaction verifies every entry, including the administrator's.
            .with_trusted_signer(admin_kp.verifying_key())
            .minimum_severity(AuditSeverity::Info)
            .with_clock(move || clock.load(Ordering::Relaxed) * DAY_MS)
            .encrypted_with(audit_key.clone())
            .write_to_async(
                hot.clone(),
                64,
                BackpressurePolicy::Block,
            )
            .write_to(ConsoleAuditSink::stdout())
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(30)
                    .bundle_window_days(7)
                    .max_retention_days(365)
                    .build(),
            )
            .build()?;

    // 2. Log as the application, then as the administrator.
    logger.log(&AuditEvent::warn("auth.login_failed").with_attr("attempts", "3"))?;
    day.store(12, Ordering::Relaxed);
    logger.log_signed_by(
        &AuditEvent::critical("escrow.unwrapped")
            .with_actor_user(UserId::from_bytes([0xaa; 16]))
            .with_target("user", "bob"),
        &admin_kp,
    )?;
    day.store(55, Ordering::Relaxed);
    logger.notice("billing.invoice.exported")?;
    logger.flush()?;

    // 3. Compact at day 56: entries older than 30 days move to immutable weekly cold bundles.
    day.store(56, Ordering::Relaxed);
    let report = logger.compact_and_prune(hot.as_ref(), &cold)?;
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
    let tip = verify_audit_chain(&entries, cp.as_ref(), &[], |role, kid| {
        if kid == auth_vk.key_id() {
            Some(auth_vk)
        } else if role == SignerRole::Entry && kid == admin_vk.key_id() {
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
    logger.close_and_flush()
}
