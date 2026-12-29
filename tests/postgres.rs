//! These need a disposable PostgreSQL server. Start one and name it in `LOGATO_TEST_POSTGRES`, for
//! example `host=127.0.0.1 port=55432 user=postgres`, then run
//! `cargo test --features postgres --test postgres -- --ignored`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use logato::postgres::{self, Client, NoTls};
use logato::{
    AuditEvent, AuditLogger, AuditQuery, AuditSink, BackpressurePolicy, EncryptionKey,
    HotAuditStore, LogId, LogatoError, MemoryAuditSink, MemoryColdBundleStore, PostgresAuditSink,
    RetentionPolicy, SignedAuditEntry, SigningKey, verify_audit_chain,
};

type Outcome = Result<(), Box<dyn std::error::Error>>;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn server() -> String {
    std::env::var("LOGATO_TEST_POSTGRES").unwrap_or_default()
}

/// A schema of its own for each test, so that they can run at the same time.
fn database(schema: &str) -> Result<String, postgres::Error> {
    let mut admin = Client::connect(&server(), NoTls)?;
    admin.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}"
    ))?;
    Ok(format!(
        "{} application_name={schema} options='-c search_path={schema}'",
        server()
    ))
}

fn open(address: &str) -> Result<PostgresAuditSink, LogatoError> {
    let address = address.to_owned();
    PostgresAuditSink::open(move || Client::connect(&address, NoTls))
}

/// Entries of one log, signed but not stored anywhere yet.
fn entries(log: LogId, count: usize) -> Result<Vec<SignedAuditEntry>, LogatoError> {
    let memory = Arc::new(MemoryAuditSink::new());
    let logger = AuditLogger::builder(log, SigningKey::generate()?)
        .encrypted_with(EncryptionKey::generate()?)
        .write_to(memory.clone())
        .build()?;
    for _ in 0..count {
        logger.info("test.happened")?;
    }
    memory.list_entries(log)
}

fn disconnect_everyone(schema: &str) -> Outcome {
    let mut admin = Client::connect(&server(), NoTls)?;
    let cut = admin.execute(
        "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE application_name = $1",
        &[&schema],
    )?;
    assert!(cut > 0);
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn a_log_continues_after_a_restart_and_can_be_searched() -> Outcome {
    let address = database("restart")?;
    let (log, key) = (LogId::named("restart"), EncryptionKey::generate()?);
    let seed = SigningKey::generate()?;
    let authority = seed.verifying_key();
    for (signer, run) in [(seed.clone(), 1), (seed, 2)] {
        let store = Arc::new(open(&address)?);
        let logger = AuditLogger::builder(log, signer)
            .encrypted_with(key.clone())
            .write_to(store.clone())
            .resume_from(&store)?
            .build()?;
        assert!(logger.supports_delivery(log));
        logger.info("app.started")?;
        logger.log(&AuditEvent::warn("login.failed").with_attr("run", run))?;
    }
    let store = open(&address)?;
    let stored = store.list_entries(log)?;
    let known = |_, id| (id == authority.key_id()).then_some(authority);
    assert_eq!(verify_audit_chain(&stored, None, &[], known)?.tip_seq, 4);
    assert_eq!(store.latest_tip(log)?, (4, stored[3].entry_hash));
    let failed = AuditQuery::new(&store, log)
        .where_action_prefix("login.")
        .with_decryption_key(&key)
        .to_vec()?;
    assert_eq!(failed.len(), 2);
    // Another log in the same database stays separate.
    assert_eq!(store.latest_tip(LogId::named("other"))?, (0, [0; 32]));
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn ranges_match_the_memory_store() -> Outcome {
    let (postgres, memory) = (open(&database("ranges")?)?, MemoryAuditSink::new());
    let log = LogId::named("ranges");
    for entry in entries(log, 6)? {
        postgres.write_entry(&entry)?;
        memory.write_entry(&entry)?;
    }
    for (from, to) in [(0, u64::MAX), (2, 4), (5, 2), (7, 9), (u64::MAX, u64::MAX)] {
        for descending in [false, true] {
            for limit in [0, 1, 3, usize::MAX] {
                assert_eq!(
                    postgres.list_entries_range(log, from, to, descending, limit)?,
                    memory.list_entries_range(log, from, to, descending, limit)?,
                    "{from}..={to} descending {descending} limit {limit}"
                );
            }
        }
    }
    assert_eq!(postgres.delete_entries_up_to(log, 2)?, 2);
    assert_eq!(postgres.list_entries(log)?.len(), 4);
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn a_lost_connection_is_replaced() -> Outcome {
    let store = open(&database("reconnect")?)?;
    let log = LogId::named("reconnect");
    let all = entries(log, 3)?;
    store.write_entry(&all[0])?;
    disconnect_everyone("reconnect")?;
    store.write_entry(&all[1])?;
    disconnect_everyone("reconnect")?;
    assert_eq!(store.latest_tip(log)?.0, 2);
    // A repeat of the same entry is the retry after a lost answer. It is stored once.
    store.write_entry(&all[1])?;
    assert_eq!(store.list_entries(log)?, all[..2]);
    // Another entry with a used number means that the log is open somewhere else.
    let other = entries(log, 2)?;
    assert!(matches!(
        store.write_entry(&other[1]),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    // An ordinary refusal keeps the connection usable.
    store.write_entry(&all[2])?;
    assert_eq!(store.list_entries(log)?, all);
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn an_unreachable_server_is_an_error_and_later_calls_try_again() -> Outcome {
    let address = database("unreachable")?;
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let store = PostgresAuditSink::open(move || {
        // The second connection fails, as if the server were restarting.
        let port = if counted.fetch_add(1, Ordering::Relaxed) == 1 {
            " port=1"
        } else {
            ""
        };
        Client::connect(&format!("{address}{port}"), NoTls)
    })?;
    let log = LogId::named("unreachable");
    let all = entries(log, 1)?;
    disconnect_everyone("unreachable")?;
    assert!(matches!(
        store.write_entry(&all[0]),
        Err(LogatoError::Storage(_))
    ));
    store.write_entry(&all[0])?;
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert_eq!(store.list_entries(log)?, all);
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn old_entries_are_archived_and_their_numbers_stay_taken() -> Outcome {
    let store = Arc::new(open(&database("archive")?)?);
    let (log, cold) = (LogId::named("archive"), MemoryColdBundleStore::new());
    let day = Arc::new(AtomicU64::new(1));
    let clock = day.clone();
    let logger = AuditLogger::builder(log, SigningKey::generate()?)
        .encrypted_with(EncryptionKey::generate()?)
        .with_clock(move || clock.load(Ordering::Relaxed) * DAY_MS)
        .write_to(store.clone())
        .with_retention(
            RetentionPolicy::builder()
                .min_hot_age_days(30)
                .bundle_window_days(7)
                .max_retention_days(365)
                .build(),
        )
        .build()?;
    for _ in 0..3 {
        logger.info("old.event")?;
    }
    let old = store.list_entries(log)?;
    day.store(60, Ordering::Relaxed);
    logger.info("new.event")?;
    logger.compact_and_prune(&store, &cold)?;

    let left = store.list_entries(log)?;
    assert_eq!(left.iter().map(|e| e.seq).collect::<Vec<_>>(), [4]);
    let checkpoint = store.latest_checkpoint(log)?.ok_or("no checkpoint")?;
    assert_eq!(
        (checkpoint.end_seq, checkpoint.end_hash),
        (3, old[2].entry_hash)
    );
    assert!(checkpoint.bundle_hash.is_some());
    assert!(matches!(
        store.write_entry(&old[1]),
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    let mut stale = checkpoint;
    stale.end_seq = 2;
    assert!(store.commit_checkpoint(&stale).is_err());
    assert_eq!(store.list_entries(log)?.len(), 1);
    Ok(())
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn it_works_inside_an_async_runtime_and_from_a_background_writer() -> Outcome {
    let address = database("runtime")?;
    let log = LogId::named("runtime");
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let store = Arc::new(open(&address)?);
            let logger = AuditLogger::builder(log, SigningKey::generate()?)
                .encrypted_with(EncryptionKey::generate()?)
                .write_to_async(store.clone(), 16, BackpressurePolicy::Block)
                .build()?;
            for _ in 0..20 {
                logger.info("request.handled")?;
            }
            logger.close_and_flush()?;
            assert_eq!(store.latest_tip(log)?.0, 20);
            // Both are dropped here, still inside the runtime.
            Ok(())
        })
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn programs_can_open_the_same_new_database_at_once() -> Outcome {
    let address = database("together")?;
    let start = Barrier::new(6);
    std::thread::scope(|scope| {
        let all: Vec<_> = (0..6)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    open(&address).map(drop)
                })
            })
            .collect();
        for one in all {
            one.join().map_err(|_| "a thread panicked")??;
        }
        Ok(())
    })
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn answers_wait_for_the_disk_and_logging_needs_few_permissions() -> Outcome {
    let address = database("limited")?;
    drop(open(&address)?);
    let mut admin = Client::connect(&server(), NoTls)?;
    admin.batch_execute(
        "DROP ROLE IF EXISTS logato_writer;
         CREATE ROLE logato_writer LOGIN;
         ALTER ROLE logato_writer SET synchronous_commit = off;
         GRANT USAGE ON SCHEMA limited TO logato_writer;
         GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA limited TO logato_writer;",
    )?;
    let store = open(&format!("{address} dbname=postgres user=logato_writer"))?;
    let log = LogId::named("limited");
    let all = entries(log, 1)?;
    store.write_entry(&all[0])?;
    assert_eq!(store.latest_tip(log)?.0, 1);
    assert!(store.delete_entries_up_to(log, 1).is_err());

    admin.batch_execute("UPDATE limited.logato_schema SET version = 2")?;
    assert!(matches!(open(&address), Err(LogatoError::Storage(_))));
    Ok(())
}
