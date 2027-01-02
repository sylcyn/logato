//! The front door: `Logato` and `Keys`.
#![cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use logato::{
    ArchiveSettings, AttrValue, AuditBundle, AuditEvent, AuditLogger, AuditRecord, AuditSeverity,
    DeviceId, EncryptionKey, Keys, LogId, Logato, LogatoError, RetentionPolicy, Settings,
    SettingsLimits, SigningKey, SqliteAuditSink, TraceStatus, UserId,
};

/// A folder that is removed when the test ends.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("logato-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("audit.db")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sql(path: &Path, statement: &str) -> Result<(), LogatoError> {
    rusqlite::Connection::open(path)
        .and_then(|conn| conn.execute_batch(statement))
        .map_err(|e| LogatoError::Storage(e.to_string()))
}

#[test]
fn a_log_continues_after_reopening_with_saved_keys() -> Result<(), LogatoError> {
    let folder = Folder::new("reopen");
    let saved = Keys::generate()?.to_bytes();
    {
        let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
        log.info("app.started")?;
        log.record(
            &AuditEvent::new(AuditSeverity::Debug, "cache.miss")
                .with_actor_user(UserId::from_bytes([7; 16])),
        )?;
    }
    let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
    log.warn("login.failed")?;
    assert_eq!(log.verify()?.tip_seq, 3);
    let found = log.query().where_action_prefix("login.").to_vec()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entry.seq, 3);
    Ok(())
}

#[test]
fn nothing_readable_reaches_the_disk() -> Result<(), LogatoError> {
    let folder = Folder::new("disk");
    let log = Logato::open(folder.db(), "app-name-marker", Keys::generate()?)?;
    log.record(
        &AuditEvent::new(AuditSeverity::Info, "action-marker")
            .with_target("kind-marker", "id-marker")
            .with_attr("key-marker", "value-marker"),
    )?;
    let mut files = 0;
    for file in std::fs::read_dir(&folder.0).map_err(|e| LogatoError::Storage(e.to_string()))? {
        let path = file
            .map_err(|e| LogatoError::Storage(e.to_string()))?
            .path();
        let bytes = std::fs::read(path).map_err(|e| LogatoError::Storage(e.to_string()))?;
        assert!(!bytes.windows(6).any(|w| w == b"marker"));
        files += 1;
    }
    assert!(files > 0);
    Ok(())
}

#[test]
fn other_keys_can_neither_open_nor_continue_the_log() -> Result<(), LogatoError> {
    let folder = Folder::new("keys");
    Logato::open(folder.db(), "app", Keys::generate()?)?.info("first")?;
    assert!(Logato::open(folder.db(), "app", Keys::generate()?).is_err());
    Ok(())
}

#[test]
fn changed_and_removed_entries_are_noticed() -> Result<(), LogatoError> {
    let folder = Folder::new("tamper");
    let saved = Keys::generate()?.to_bytes();
    let open = || Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?);
    let log = open()?;
    for action in ["one", "two", "three"] {
        log.info(action)?;
    }
    let anchor = log.anchor()?;

    // While the log is open, removing the newest entry is noticed without a saved anchor.
    sql(
        &folder.db(),
        "DELETE FROM logato_audit_entries WHERE seq = 3",
    )?;
    assert!(log.verify().is_err());
    drop(log);

    // After a restart only the saved anchor can tell.
    open()?.verify()?;
    assert!(Logato::open_at(folder.db(), "app", Keys::from_bytes(&saved)?, anchor).is_err());

    // A gap is always noticed.
    sql(
        &folder.db(),
        "DELETE FROM logato_audit_entries WHERE seq = 1",
    )?;
    assert!(open().and_then(|log| log.verify()).is_err());
    Ok(())
}

#[test]
fn two_logs_share_a_file_without_mixing() -> Result<(), LogatoError> {
    let folder = Folder::new("two");
    let first = Logato::open(folder.db(), "first", Keys::generate()?)?;
    let second = Logato::open(folder.db(), "second", Keys::generate()?)?;
    first.info("a")?;
    second.info("b")?;
    first.info("c")?;
    assert_eq!(first.verify()?.tip_seq, 2);
    assert_eq!(second.verify()?.tip_seq, 1);
    assert_eq!(second.query().to_vec()?.len(), 1);
    Ok(())
}

#[test]
fn archiving_keeps_the_log_valid_and_open() -> Result<(), LogatoError> {
    let folder = Folder::new("archive");
    let saved = Keys::generate()?.to_bytes();
    // Two entries from long ago, then one from now.
    let (mut seed, mut key) = ([0; 32], [0; 32]);
    seed.copy_from_slice(&saved[..32]);
    key.copy_from_slice(&saved[32..]);
    let old = AuditLogger::builder(LogId::named("app"), SigningKey::from_seed(seed)?)
        .encrypted_with(EncryptionKey::from_bytes(key))
        .with_clock(|| 1_000)
        .write_to(SqliteAuditSink::open_file(folder.db())?)
        .build()?;
    old.info("old.one")?;
    old.info("old.two")?;
    drop(old);
    let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
    log.info("new")?;
    let policy = RetentionPolicy::builder()
        .min_hot_age_days(1)
        .max_retention_days(u32::MAX)
        .build();
    let report = log.compact(folder.0.join("archive"), policy)?;
    assert_eq!(report.bundled_entries, 2);
    assert_eq!(log.verify()?.tip_seq, 3);
    let anchor = log.anchor()?;
    drop(log);

    let log = Logato::open_at(folder.db(), "app", Keys::from_bytes(&saved)?, anchor)?;
    log.info("after")?;
    assert_eq!(log.verify()?.tip_seq, 4);
    Ok(())
}

#[test]
fn a_database_from_another_version_is_refused_unchanged() -> Result<(), LogatoError> {
    let folder = Folder::new("schema");
    drop(SqliteAuditSink::open_file(folder.db())?);
    sql(&folder.db(), "UPDATE logato_schema SET checksum = x'00'")?;
    assert!(matches!(
        SqliteAuditSink::open_file(folder.db()),
        Err(LogatoError::Storage(msg)) if msg.contains("different version")
    ));
    Ok(())
}

fn old_entries_leave_at_once() -> RetentionPolicy {
    RetentionPolicy::builder()
        .min_hot_age_days(0)
        .max_retention_days(u32::MAX)
        .build()
}

#[test]
fn an_unknown_signer_is_refused_instead_of_breaking_the_log() -> Result<(), LogatoError> {
    let folder = Folder::new("signer");
    let saved = Keys::generate()?.to_bytes();
    let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
    log.info("one")?;
    let event = AuditEvent::new(AuditSeverity::Info, "two");
    let stranger = SigningKey::generate()?;
    assert!(log.logger().log_signed_by(&event, &stranger).is_err());
    assert_eq!(log.verify()?.tip_seq, 1);
    drop(log);
    Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
    Ok(())
}

#[test]
fn a_second_copy_of_an_open_log_cannot_add_entries_out_of_place() -> Result<(), LogatoError> {
    let folder = Folder::new("second");
    let saved = Keys::generate()?.to_bytes();
    let open = || Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?);
    let first = open()?;
    first.info("one")?;
    let second = open()?;
    first.info("two")?;
    assert!(second.info("stale").is_err());
    // Archiving removes the rows, but their numbers stay taken.
    first.compact(folder.0.join("archive"), old_entries_leave_at_once())?;
    assert!(second.info("stale").is_err());
    first.info("three")?;
    assert_eq!(first.verify()?.tip_seq, 3);
    Ok(())
}

#[test]
fn threads_can_record_archive_and_verify_at_once() -> Result<(), LogatoError> {
    let folder = Folder::new("threads");
    let log = Logato::open(folder.db(), "app", Keys::generate()?)?;
    let archive = folder.0.join("archive");
    let results = std::thread::scope(|scope| {
        let mut work = Vec::new();
        for _ in 0..2 {
            work.push(scope.spawn(|| {
                (0..15).try_for_each(|_| {
                    let report = log.compact(&archive, old_entries_leave_at_once())?;
                    report
                        .cold_continuity_error
                        .map_or(Ok(()), |e| Err(LogatoError::Storage(e)))
                })
            }));
            work.push(scope.spawn(|| (0..40).try_for_each(|_| log.info("busy"))));
            work.push(scope.spawn(|| (0..40).try_for_each(|_| log.verify().map(drop))));
        }
        work.into_iter()
            .map(|w| w.join().unwrap_or(Err(LogatoError::InvalidEncoding)))
            .collect::<Vec<_>>()
    });
    for result in results {
        result?;
    }
    assert_eq!(log.verify()?.tip_seq, 80);
    Ok(())
}

#[test]
fn archives_survive_a_lost_database() -> Result<(), LogatoError> {
    let folder = Folder::new("lost");
    let saved = Keys::generate()?.to_bytes();
    let archive = folder.0.join("archive");
    let files = || {
        std::fs::read_dir(&archive)
            .map(Iterator::count)
            .map_err(|e| LogatoError::Storage(e.to_string()))
    };
    for (name, expected) in [("first.db", 1), ("second.db", 2)] {
        let log = Logato::open(folder.0.join(name), "app", Keys::from_bytes(&saved)?)?;
        log.info(name)?;
        let report = log.compact(&archive, old_entries_leave_at_once())?;
        assert_eq!(files()?, expected);
        assert_eq!(report.cold_continuity_error.is_some(), expected == 2);
    }
    Ok(())
}

#[test]
fn a_shared_connection_keeps_its_settings_and_refuses_open_transactions() -> Result<(), LogatoError>
{
    let storage = |e: rusqlite::Error| LogatoError::Storage(e.to_string());
    let folder = Folder::new("shared");
    std::fs::create_dir_all(&folder.0).map_err(|e| LogatoError::Storage(e.to_string()))?;
    let conn = rusqlite::Connection::open(folder.db()).map_err(storage)?;
    conn.execute_batch("PRAGMA synchronous = EXTRA; PRAGMA foreign_keys = OFF;")
        .map_err(storage)?;
    let sink = Arc::new(SqliteAuditSink::from_shared(Arc::new(Mutex::new(conn)))?);
    let shared = sink.shared_connection();
    let run = |statement: &str| {
        let conn = shared.lock().map_err(|_| LogatoError::InvalidEncoding)?;
        conn.execute_batch(statement).map_err(storage)
    };
    {
        let conn = shared.lock().map_err(|_| LogatoError::InvalidEncoding)?;
        for (name, expected) in [("synchronous", 3), ("foreign_keys", 0)] {
            let value: i64 = conn
                .pragma_query_value(None, name, |row| row.get(0))
                .map_err(storage)?;
            assert_eq!(value, expected, "{name}");
        }
    }
    let logger = AuditLogger::builder(LogId::named("app"), SigningKey::generate()?)
        .encrypted_with(EncryptionKey::generate()?)
        .write_to(sink)
        .build()?;
    run("BEGIN;")?;
    assert!(logger.info("inside").is_err());
    run("ROLLBACK;")?;
    logger.info("after")?;
    assert_eq!(logger.head_anchor()?.seq, 1);
    Ok(())
}

#[test]
fn entries_of_another_log_are_noticed() -> Result<(), LogatoError> {
    let folder = Folder::new("moved");
    let keys = Keys::generate()?;
    let empty = Logato::open(folder.db(), "empty", keys.clone())?;
    Logato::open(folder.db(), "full", keys)?.info("one")?;
    let rusqlite =
        rusqlite::Connection::open(folder.db()).map_err(|e| LogatoError::Storage(e.to_string()))?;
    rusqlite
        .execute(
            "UPDATE logato_audit_entries SET log_id = ?1",
            [LogId::named("empty").as_bytes().as_slice()],
        )
        .map_err(|e| LogatoError::Storage(e.to_string()))?;
    assert!(empty.verify().is_err());
    Ok(())
}

#[test]
fn oversized_events_and_cut_short_searches_are_errors() -> Result<(), LogatoError> {
    let log = Logato::in_memory("app", Keys::generate()?)?;
    let huge = AuditEvent::new(AuditSeverity::Info, "x".repeat(logato::MAX_EVENT_BYTES));
    assert!(matches!(log.record(&huge), Err(LogatoError::Config(_))));
    for _ in 0..3 {
        log.info("small")?;
    }
    assert!(log.query().max_scan(2).count().is_err());
    assert_eq!(log.query().max_scan(3).count()?, 3);
    assert!(log.query().max_scan(2).run()?.truncated);
    Ok(())
}

/// Several programs start at once and all open the same new file.
#[test]
fn several_programs_can_open_a_new_file_at_once() -> Result<(), LogatoError> {
    const NAME: &str = "LOGATO_TEST_OPEN";
    if let Some(path) = std::env::var_os(NAME) {
        return SqliteAuditSink::open_file(path).map(drop);
    }
    let folder = Folder::new("programs");
    let program = std::env::current_exe().map_err(|e| LogatoError::Storage(e.to_string()))?;
    for round in 0..8 {
        let path = folder.0.join(format!("{round}.db"));
        let running: Vec<_> = (0..4)
            .map(|_| {
                std::process::Command::new(&program)
                    .args(["--exact", "several_programs_can_open_a_new_file_at_once"])
                    .env(NAME, &path)
                    .stdout(std::process::Stdio::null())
                    .spawn()
            })
            .collect();
        for child in running {
            let status = child
                .and_then(|mut c| c.wait())
                .map_err(|e| LogatoError::Storage(e.to_string()))?;
            assert!(status.success(), "round {round}");
        }
    }
    Ok(())
}

fn settings_entries(log: &Logato) -> Result<Vec<AuditEvent>, LogatoError> {
    let found = log
        .query()
        .where_action_prefix("logato.settings")
        .to_vec()?;
    Ok(found.into_iter().filter_map(|r| r.event).collect())
}

#[test]
fn settings_are_followed_and_recorded_each_time() -> Result<(), LogatoError> {
    let folder = Folder::new("settings");
    let (keys, limits) = (Keys::generate()?, SettingsLimits::default());
    let mut settings = Settings::new(folder.db(), "app");
    let log = Logato::open_with(&settings, limits, keys.clone(), None)?;
    log.record(&AuditEvent::new(AuditSeverity::Debug, "cache.miss"))?;
    assert_eq!(log.verify()?.tip_seq, 2);
    let anchor = log.anchor()?;
    drop(log);

    settings.minimum_severity = AuditSeverity::Info;
    settings.archive = Some(ArchiveSettings {
        folder: folder.0.join("archive"),
        min_hot_age_days: 30,
        max_retention_days: 365,
    });
    let log = Logato::open_with(&settings, limits, keys.clone(), Some(anchor))?;
    log.record(&AuditEvent::new(AuditSeverity::Debug, "cache.miss"))?;
    log.info("app.started")?;
    assert_eq!(log.verify()?.tip_seq, 4);
    let recorded = settings_entries(&log)?;
    assert_eq!(recorded.len(), 2);
    let levels: Vec<_> = recorded
        .iter()
        .map(|event| event.attributes["minimum_severity"].as_text())
        .collect();
    assert_eq!(levels, [Some("Debug"), Some("Info")]);
    let days = &recorded[1].attributes["archive.max_retention_days"];
    assert_eq!(*days, AttrValue::Integer(365));
    if let Some(archive) = &settings.archive {
        log.compact(&archive.folder, archive.policy())?;
    }
    drop(log);

    // With an anchor, settings that point elsewhere cannot quietly start an empty log.
    let elsewhere = [
        Settings::new(folder.0.join("other.db"), "app"),
        Settings::new(folder.db(), "other"),
    ];
    for moved in elsewhere {
        let opened = Logato::open_with(&moved, limits, keys.clone(), Some(anchor));
        assert!(matches!(opened, Err(LogatoError::RollbackDetected { .. })));
    }
    Ok(())
}

#[test]
fn settings_cannot_weaken_the_log_past_the_limits() -> Result<(), LogatoError> {
    let folder = Folder::new("limits");
    let open = |settings: &Settings, limits| {
        Logato::open_with(settings, limits, Keys::generate()?, None).map(drop)
    };
    let archive = |max_retention_days| {
        Some(ArchiveSettings {
            folder: folder.0.join("archive"),
            min_hot_age_days: 1,
            max_retention_days,
        })
    };
    let good = Settings::new(folder.db(), "app");
    let refused = [
        Settings {
            minimum_severity: AuditSeverity::Notice,
            ..good.clone()
        },
        Settings {
            archive: archive(364),
            ..good.clone()
        },
        Settings {
            archive: archive(730).map(|archive| ArchiveSettings {
                min_hot_age_days: 731,
                ..archive
            }),
            ..good.clone()
        },
        Settings {
            archive: archive(730).map(|archive| ArchiveSettings {
                min_hot_age_days: 0,
                ..archive
            }),
            ..good.clone()
        },
        Settings::new(folder.db(), ""),
        Settings::new("", "app"),
    ];
    for settings in &refused {
        assert!(
            open(settings, SettingsLimits::default()).is_err(),
            "{settings:?}"
        );
    }
    assert!(
        !folder.db().exists(),
        "refused settings must not create a log"
    );

    // Code can allow more. Even then the settings themselves are always recorded.
    let quiet = Settings {
        minimum_severity: AuditSeverity::Critical,
        archive: archive(1),
        ..good
    };
    let limits = SettingsLimits {
        highest_minimum_severity: AuditSeverity::Critical,
        least_retention_days: 1,
    };
    let log = Logato::open_with(&quiet, limits, Keys::generate()?, None)?;
    log.warn("login.failed")?;
    assert_eq!(settings_entries(&log)?.len(), 1);
    assert_eq!(log.verify()?.tip_seq, 1);
    Ok(())
}

#[cfg(feature = "serde")]
#[test]
fn settings_files_are_read_strictly() {
    let read = |text: &str| serde_json::from_str::<Settings>(text);
    let full = r#"{
        "path": "data/audit.db",
        "name": "my-app",
        "minimum_severity": "info",
        "archive": {
            "folder": "data/archive",
            "min_hot_age_days": 30,
            "max_retention_days": 730
        }
    }"#;
    let expected = Settings {
        minimum_severity: AuditSeverity::Info,
        archive: Some(ArchiveSettings {
            folder: "data/archive".into(),
            min_hot_age_days: 30,
            max_retention_days: 730,
        }),
        ..Settings::new("data/audit.db", "my-app")
    };
    assert_eq!(read(full).ok(), Some(expected));
    assert_eq!(
        read(r#"{"path": "a.db", "name": "a"}"#).ok(),
        Some(Settings::new("a.db", "a"))
    );
    assert_eq!(
        read(r#"{"path": "a.db", "name": "a", "archive": null}"#).ok(),
        Some(Settings::new("a.db", "a"))
    );
    for (name, severity) in [
        ("debug", AuditSeverity::Debug),
        ("notice", AuditSeverity::Notice),
        ("warning", AuditSeverity::Warning),
        ("critical", AuditSeverity::Critical),
    ] {
        let read = read(&full.replacen("info", name, 1)).ok();
        assert_eq!(
            read.map(|settings| settings.minimum_severity),
            Some(severity)
        );
    }
    for (from, to) in [
        ("minimum_severity", "minimum_severty"),
        ("\"info\"", "\"Info\""),
        ("\"folder\": \"data/archive\",", ""),
        ("730", "730, \"max_retention_days\": 1"),
        ("730", "null"),
        ("730", "4294967296"),
        ("\"data/audit.db\"", "null"),
        ("min_hot_age_days", "min_hot_days"),
        ("\"info\"", "\"information\""),
        ("\"info\"", "2"),
        ("730", "-1"),
        ("\"name\": \"my-app\",", ""),
        (
            "\"name\": \"my-app\",",
            "\"name\": \"my-app\", \"name\": \"b\",",
        ),
        (
            "\"name\": \"my-app\",",
            "\"name\": \"my-app\", \"keys\": \"00\",",
        ),
    ] {
        let changed = full.replacen(from, to, 1);
        assert_ne!(changed, full);
        assert!(read(&changed).is_err(), "{changed}");
    }
}

#[test]
fn every_shorthand_records_its_severity_at_the_current_time() -> Result<(), LogatoError> {
    let log = Logato::in_memory("app", Keys::generate()?)?;
    let now = || {
        std::time::UNIX_EPOCH
            .elapsed()
            .map_or(0, |since| since.as_millis())
    };
    let before = now();
    log.debug("a")?;
    log.info("b")?;
    log.notice("c")?;
    log.warn("d")?;
    log.critical("e")?;
    let after = now();
    let records = log.query().to_vec()?;
    let recorded: Vec<_> = records
        .iter()
        .filter_map(|record| {
            Some((
                record.event.as_ref()?.severity,
                &*record.event.as_ref()?.action,
            ))
        })
        .collect();
    assert_eq!(
        recorded,
        [
            (AuditSeverity::Debug, "a"),
            (AuditSeverity::Info, "b"),
            (AuditSeverity::Notice, "c"),
            (AuditSeverity::Warning, "d"),
            (AuditSeverity::Critical, "e"),
        ]
    );
    for record in &records {
        let at = u128::from(record.entry.timestamp_ms);
        assert!(before <= at && at <= after);
    }

    let job = log.start_trace("import")?;
    let id = job.trace_id();
    job.info("import.file_read")?;
    job.finish()?;
    let summary = log.query().trace_summary(id)?;
    assert_eq!(summary.map(|s| s.status), Some(TraceStatus::Completed));
    Ok(())
}

#[test]
fn a_scope_adds_its_details_and_events_keep_their_own() -> Result<(), LogatoError> {
    let log = Logato::in_memory("app", Keys::generate()?)?;
    let (ada, sam) = (UserId::from_bytes([1; 16]), UserId::from_bytes([2; 16]));
    let (phone, laptop) = (DeviceId::from_bytes([3; 16]), DeviceId::from_bytes([4; 16]));
    let tenant = log.scope().with_attr("tenant", "acme");
    let request = tenant
        .clone()
        .with_attr("request", "r1")
        .with_actor_user(ada)
        .with_actor_device(phone);
    request.info("invoice.viewed")?;
    request.record(
        &AuditEvent::warn("invoice.deleted")
            .with_actor_user(sam)
            .with_actor_device(laptop)
            .with_attr("request", "own"),
    )?;
    tenant.info("report.sent")?;
    log.info("app.stopped")?;

    let records = log.query().to_vec()?;
    let details: Vec<_> = records
        .iter()
        .filter_map(|record| record.event.as_ref())
        .map(|event| {
            let attr = |key| event.attributes.get(key).and_then(AttrValue::as_text);
            (
                event.actor_user,
                event.actor_device,
                attr("tenant"),
                attr("request"),
            )
        })
        .collect();
    assert_eq!(
        details,
        [
            (Some(ada), Some(phone), Some("acme"), Some("r1")),
            (Some(sam), Some(laptop), Some("acme"), Some("own")),
            (None, None, Some("acme"), None),
            (None, None, None, None),
        ]
    );
    Ok(())
}

#[test]
fn a_record_is_one_line_of_json_that_its_own_text_cannot_fake() -> Result<(), LogatoError> {
    let parse = |line: &str| {
        serde_json::from_str::<serde_json::Value>(line).map_err(|_| LogatoError::InvalidEncoding)
    };
    let log = Logato::in_memory("app", Keys::generate()?)?;
    log.info("plain")?;
    let (user, device) = (UserId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]));
    let hostile = "a\",\"seq\":9}\r\n{\"@m\":\"forged\"";
    log.record(
        &AuditEvent::critical(hostile)
            .with_actor_user(user)
            .with_actor_device(device)
            .with_target(hostile, hostile)
            .with_attr("seq", "9")
            .with_attr("@t", "never")
            .with_attr("attempts", 3)
            .with_attr("largest", u64::MAX)
            .with_attr("remote", true)
            .with_attr(hostile, hostile),
    )?;
    let job = log.start_trace("job")?;
    let step = job.start_span("job.step")?;
    let (trace, span, parent) = (job.trace_id(), step.span_id(), job.span_id());
    step.finish()?;
    job.finish()?;

    let records = log.query().to_vec()?;
    let lines: Vec<_> = records.iter().map(AuditRecord::to_json).collect();
    assert!(lines.iter().all(|line| line.lines().count() == 1));

    let plain = parse(&lines[0])?;
    assert_eq!(plain["@m"], "plain");
    assert_eq!(plain["@l"], "Information");
    assert_eq!(plain["seq"], 1);
    assert_eq!(plain["log"], LogId::named("app").to_string());
    assert_eq!(plain["hash"].as_str().map(str::len), Some(64));
    assert_eq!(plain["signer"], records[0].entry.signer_key_id.to_string());
    assert_eq!(plain.as_object().map(serde_json::Map::len), Some(8));

    let full = parse(&lines[1])?;
    assert_eq!(full["@m"], hostile);
    assert_eq!(full["@l"], "Critical");
    assert_eq!(full["seq"], 2);
    assert_ne!(full["@t"], "never");
    assert_eq!(full["actor_user"], user.to_string());
    assert_eq!(full["actor_device"], device.to_string());
    assert_eq!(full["target_kind"], hostile);
    assert_eq!(full["target_id"], hostile);
    let attributes = serde_json::json!({
        "seq": "9", "@t": "never", hostile: hostile,
        "attempts": 3, "largest": u64::MAX, "remote": true,
    });
    assert_eq!(full["attributes"], attributes);

    let step = parse(&lines[3])?;
    assert_eq!(step["@tr"], trace.to_string());
    assert_eq!(step["span"], span.to_string());
    assert_eq!(step["parent_span"], parent.to_string());

    // Without the key there is nothing to read, and the line says so.
    let sealed = AuditRecord {
        event: None,
        ..records[1].clone()
    };
    let sealed = parse(&sealed.to_json())?;
    assert_eq!(sealed["@m"], "<encrypted>");
    assert_eq!(sealed.as_object().map(serde_json::Map::len), Some(7));
    Ok(())
}

#[test]
fn default_details_reach_every_entry_and_never_replace_its_own() -> Result<(), LogatoError> {
    let log = Logato::in_memory("app", Keys::generate()?)?
        .with_default_attr("version", "1.4.2")
        .with_default_attr("workers", 4);
    log.info("plain")?;
    log.scope().with_attr("version", "scope").info("scoped")?;
    log.scope()
        .with_attr("version", "scope")
        .record(&AuditEvent::info("own").with_attr("version", "event"))?;
    let job = log.start_trace("job")?;
    job.info("job.step")?;
    job.finish()?;
    drop(log.start_trace("dropped")?);

    let records = log.query().to_vec()?;
    let events: Vec<_> = records.iter().filter_map(|r| r.event.as_ref()).collect();
    let versions: Vec<_> = events
        .iter()
        .map(|event| event.attributes["version"].as_text())
        .collect();
    let mut expected = [Some("1.4.2"); 8];
    (expected[1], expected[2]) = (Some("scope"), Some("event"));
    assert_eq!(versions, expected);
    assert!(
        events
            .iter()
            .all(|event| event.attributes["workers"] == 4.into())
    );
    assert_eq!(log.verify()?.tip_seq, 8);
    Ok(())
}

#[test]
fn a_plaintext_file_copies_what_the_log_holds() -> Result<(), Box<dyn std::error::Error>> {
    let folder = Folder::new("plaintext");
    let copy = folder.0.join("dev/audit.jsonl");
    let saved = Keys::generate()?.to_bytes();
    let hostile = "line\nbreak \"}{";
    {
        let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
        log.info("before.copy")?;
        let log = log
            .with_plaintext_file(&copy)?
            .with_default_attr("version", "1.4.2");
        log.record(&AuditEvent::warn(hostile).with_attr("password", hostile))?;
        let job = log.start_trace("job")?;
        job.info("job.step")?;
        job.finish()?;
    }
    // A later run continues the same file.
    let log = Logato::open(folder.db(), "app", Keys::from_bytes(&saved)?)?;
    let log = log.with_plaintext_file(&copy)?;
    log.info("second.run")?;

    let expected: Vec<_> = log
        .query()
        .since_seq(2)
        .to_vec()?
        .iter()
        .map(AuditRecord::to_json)
        .collect();
    let copied = std::fs::read_to_string(&copy)?;
    assert_eq!(copied.lines().collect::<Vec<_>>(), expected);
    assert_eq!(expected.len(), 5);
    assert!(copied.contains(r#""version":"1.4.2""#));

    // The log itself stays encrypted.
    assert_eq!(log.verify()?.tip_seq, 6);
    for entry in std::fs::read_dir(&folder.0)? {
        let path = entry?.path();
        if path.is_file() {
            let bytes = std::fs::read(&path)?;
            assert!(!bytes.windows(10).any(|w| w == b"second.run"), "{path:?}");
        }
    }
    Ok(())
}

#[test]
fn a_plaintext_file_never_holds_an_entry_that_the_log_refused()
-> Result<(), Box<dyn std::error::Error>> {
    let folder = Folder::new("plaintext-refused");
    let copy = folder.0.join("audit.jsonl");
    let log = Logato::open(folder.db(), "app", Keys::generate()?)?.with_plaintext_file(&copy)?;
    // Working out this index fails for the first entry, so it cannot be written.
    sql(
        &folder.db(),
        "CREATE INDEX full ON logato_audit_entries (abs(seq - 2 - 9223372036854775807))",
    )?;
    assert!(log.info("refused").is_err());
    assert_eq!(std::fs::read(&copy)?, b"");
    sql(&folder.db(), "DROP INDEX full")?;
    log.info("accepted")?;
    assert_eq!(log.verify()?.tip_seq, 1);
    assert_eq!(std::fs::read_to_string(&copy)?.lines().count(), 1);

    // The database can't be overwritten by naming it as the copy.
    assert!(log.with_plaintext_file(folder.db()).is_err());
    Ok(())
}

#[test]
fn a_moved_entry_cannot_hide_others_from_a_search() -> Result<(), LogatoError> {
    let folder = Folder::new("moved-entry");
    let log = Logato::open(folder.db(), "app", Keys::generate()?)?;
    for _ in 0..300 {
        log.info("x")?;
    }
    // A search reads 256 entries at a time and goes on after the number of the last one.
    let mv = |from: u32, to: u32| {
        let blob = format!("SELECT entry_blob FROM logato_audit_entries WHERE seq = {from}");
        let change = format!("SET entry_blob = ({blob}) WHERE seq = {to}");
        sql(
            &folder.db(),
            &format!("UPDATE logato_audit_entries {change}"),
        )
    };
    for from in [1, 300] {
        mv(from, 256)?;
        let result = log.query().run();
        assert!(matches!(
            result,
            Err(LogatoError::ChainIntegrityViolation(_))
        ));
        assert!(log.verify().is_err());
    }
    Ok(())
}

#[test]
fn a_file_with_something_added_to_its_tables_is_refused() -> Result<(), LogatoError> {
    let rebuilt = |columns: &str| {
        format!(
            "ALTER TABLE logato_audit_entries RENAME TO old;
             CREATE TABLE logato_audit_entries ({columns}, PRIMARY KEY (log_id, seq));
             INSERT INTO logato_audit_entries (log_id, seq, timestamp_ms, entry_blob)
             SELECT * FROM old; DROP TABLE old;"
        )
    };
    let harm = [
        // Every new entry is deleted again.
        "CREATE TRIGGER gone AFTER INSERT ON logato_audit_entries
         BEGIN DELETE FROM logato_audit_entries WHERE seq = NEW.seq; END"
            .to_owned(),
        // An index that only searches use, and that lacks an entry without saying so.
        "CREATE INDEX hides ON Logato_Audit_Entries (log_id, seq, entry_blob) WHERE seq <> 1;
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = replace(sql, 'seq <> 1', 'seq NOT NULL')
         WHERE name = 'hides';"
            .to_owned(),
        // Every new entry replaces the one before it.
        rebuilt(
            "log_id BLOB NOT NULL UNIQUE ON CONFLICT REPLACE, seq INTEGER NOT NULL,
             timestamp_ms INTEGER NOT NULL, entry_blob BLOB NOT NULL",
        ),
        // Deleting something else deletes entries too.
        rebuilt(
            "log_id BLOB NOT NULL, seq INTEGER NOT NULL, timestamp_ms INTEGER NOT NULL,
             entry_blob BLOB NOT NULL, other INTEGER REFERENCES mine(id) ON DELETE CASCADE",
        ),
        // Reading this never ends.
        "ALTER TABLE logato_schema RENAME TO old;
         CREATE VIEW logato_schema AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT 1 FROM n)
         SELECT checksum FROM old, n WHERE i = 2;"
            .to_owned(),
    ];
    for (n, harm) in harm.iter().enumerate() {
        let folder = Folder::new(&format!("added-{n}"));
        let keys = Keys::generate()?;
        Logato::open(folder.db(), "app", keys.clone())?.info("one")?;
        // Other tables in the same file are none of our business.
        sql(
            &folder.db(),
            "CREATE TABLE mine (id INTEGER PRIMARY KEY); CREATE INDEX also_mine ON mine (id, id);",
        )?;
        Logato::open(folder.db(), "app", keys.clone())?.verify()?;
        sql(&folder.db(), harm)?;
        let shared =
            rusqlite::Connection::open(folder.db()).map_err(|_| LogatoError::InvalidEncoding)?;
        for result in [
            Logato::open(folder.db(), "app", keys).map(drop),
            SqliteAuditSink::from_shared(Arc::new(Mutex::new(shared))).map(drop),
        ] {
            assert!(
                matches!(&result, Err(LogatoError::Storage(msg)) if msg.contains("something was added")),
                "{harm}: {result:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn an_entry_of_another_log_does_not_show_up_in_a_search() -> Result<(), LogatoError> {
    let (folder, keys) = (Folder::new("other-log"), Keys::generate()?);
    for name in ["a", "b"] {
        let log = Logato::open(folder.db(), name, keys.clone())?;
        log.info(name)?;
        log.info(name)?;
        log.info(name)?;
    }
    let place = "logato_audit_entries WHERE seq = 1 AND log_id =";
    rusqlite::Connection::open(folder.db())
        .and_then(|conn| {
            conn.execute(
                &format!(
                    "UPDATE logato_audit_entries SET entry_blob = (SELECT entry_blob FROM {place} ?1)
                     WHERE seq = 1 AND log_id = ?2"
                ),
                ["a", "b"].map(|name| LogId::named(name).as_bytes().to_vec()),
            )
        })
        .map_err(|e| LogatoError::Storage(e.to_string()))?;
    assert_eq!(
        Logato::open(folder.db(), "a", keys.clone())?
            .query()
            .count()?,
        3
    );
    let found = Logato::open(folder.db(), "b", keys)?.query().count();
    assert!(matches!(
        found,
        Err(LogatoError::ChainIntegrityViolation(_))
    ));
    Ok(())
}

#[test]
fn saved_keys_that_are_half_empty_are_refused() -> Result<(), LogatoError> {
    let saved = Keys::generate()?.to_bytes();
    for half in [0..32, 32..64] {
        let mut bytes = *saved;
        bytes[half].fill(0);
        assert!(Keys::from_bytes(&bytes).is_err());
    }
    Ok(())
}

#[test]
fn an_anchor_is_not_met_by_an_edited_entry() -> Result<(), Box<dyn std::error::Error>> {
    let folder = Folder::new("edited-anchor");
    let (real, fork, keys) = (folder.db(), folder.0.join("fork.db"), Keys::generate()?);
    let record = |path: &Path, what: &str, times: usize| {
        let log = Logato::open(path, "app", keys.clone())?;
        (0..times).try_for_each(|_| log.info(what))?;
        log.anchor()
    };
    record(&real, "same", 3)?;
    std::fs::copy(&real, &fork)?;
    let anchor = record(&real, "real", 2)?;
    record(&fork, "fork", 5)?;
    assert!(Logato::open_at(&fork, "app", keys.clone(), anchor).is_err());

    // The fork's entry now shows the hash from the anchor, which is not its own.
    let conn = rusqlite::Connection::open(&fork)?;
    let at = "logato_audit_entries WHERE seq = 5";
    let blob: Vec<u8> = conn.query_row(&format!("SELECT entry_blob FROM {at}"), [], |row| {
        row.get(0)
    })?;
    let mut entry = logato::SignedAuditEntry::from_canonical_bytes(&blob)?;
    entry.entry_hash = anchor.hash;
    conn.execute(
        "UPDATE logato_audit_entries SET entry_blob = ?1 WHERE seq = 5",
        [entry.to_canonical_bytes()?],
    )?;
    assert!(Logato::open_at(&fork, "app", keys.clone(), anchor).is_err());

    // Now it is the genuine entry, but the fork's other entries do not follow from it.
    let genuine: Vec<u8> = rusqlite::Connection::open(&real)?.query_row(
        &format!("SELECT entry_blob FROM {at}"),
        [],
        |row| row.get(0),
    )?;
    conn.execute(
        "UPDATE logato_audit_entries SET entry_blob = ?1 WHERE seq = 5",
        [genuine],
    )?;
    assert!(Logato::open_at(&fork, "app", keys.clone(), anchor).is_err());

    // More entries than are read at once.
    record(&real, "later", 300)?;
    Logato::open_at(&real, "app", keys, anchor)?;
    Ok(())
}

#[test]
fn replaced_keys_still_read_the_past_but_cannot_continue_the_log() -> Result<(), LogatoError> {
    let folder = Folder::new("replaced-keys");
    let (first, second, third) = (Keys::generate()?, Keys::generate()?, Keys::generate()?);
    let record = |keys: Keys, what: &str| -> Result<_, LogatoError> {
        let log = Logato::open(folder.db(), "app", keys)?;
        log.info(what)?;
        log.anchor()
    };
    record(first.clone(), "one")?;
    record(first.clone(), "two")?;
    assert!(Logato::open(folder.db(), "app", second.clone()).is_err());
    let second = second.with_previous(&first);
    record(second.clone(), "three")?;
    let keys = third.with_previous(&second);
    let anchor = record(keys.clone(), "four")?;

    let log = Logato::open_at(folder.db(), "app", keys.clone(), anchor)?;
    let actions = |log: &Logato| -> Result<Vec<_>, LogatoError> {
        let found = log.query().to_vec()?.into_iter();
        Ok(found.filter_map(|r| Some(r.event?.action)).collect())
    };
    assert_eq!(actions(&log)?, ["one", "two", "three", "four"]);
    assert_eq!(log.query().where_action_prefix("t").count()?, 2);
    assert_eq!(log.verify()?.tip_seq, 4);
    // The saved bytes are those of the new keys alone.
    let alone = Keys::from_bytes(&keys.to_bytes())?;
    assert!(Logato::open(folder.db(), "app", alone).is_err());
    drop(log);

    // Someone with the old keys goes on with the log.
    let thief = first.with_previous(&keys);
    record(thief, "forged")?;
    let log = Logato::open(folder.db(), "app", keys)?;
    log.info("five")?;
    assert!(matches!(
        log.verify(),
        Err(LogatoError::ChainIntegrityViolation(message)) if message.contains("entry 5")
    ));
    Ok(())
}

#[test]
fn an_archive_from_before_the_keys_were_replaced_still_counts() -> Result<(), LogatoError> {
    let folder = Folder::new("replaced-archive");
    let (old, new) = (Keys::generate()?, Keys::generate()?);
    let archive = folder.0.join("archive");
    let policy = || RetentionPolicy::builder().min_hot_age_days(0).build();
    let keys = new.with_previous(&old);
    for (keys, what) in [(old, "old"), (keys.clone(), "new"), (keys, "newer")] {
        let log = Logato::open(folder.db(), "app", keys)?;
        log.info(what)?;
        std::thread::sleep(std::time::Duration::from_millis(5));
        log.info(what)?;
        let report = log.compact(&archive, policy())?;
        assert!(report.bundled_entries > 0);
        assert!(report.rejected_bundles.is_empty() && report.unreadable_bundles == 0);
        assert_eq!(report.cold_continuity_error, None);
        log.verify()?;
    }
    Ok(())
}

#[test]
fn an_archive_can_be_checked_without_changing_it() -> Result<(), LogatoError> {
    let folder = Folder::new("check-archive");
    let archive = folder.0.join("archive");
    let storage = |e: std::io::Error| LogatoError::Storage(e.to_string());
    let (old, new) = (Keys::generate()?, Keys::generate()?);
    let files = || -> Result<Vec<_>, LogatoError> {
        let mut files = Vec::new();
        for file in std::fs::read_dir(&archive).map_err(storage)? {
            let path = file.map_err(storage)?.path();
            files.push((std::fs::read(&path).map_err(storage)?, path));
        }
        files.sort();
        Ok(files)
    };
    let log = Logato::open(folder.db(), "app", old.clone())?;
    log.info("one")?;
    assert!(log.verify_archive(&archive).is_err());
    assert!(!archive.exists());
    // Each run makes one file.
    for next in ["two", "three", "four"] {
        log.compact(&archive, old_entries_leave_at_once())?;
        log.info(next)?;
    }
    drop(log);
    let log = Logato::open(folder.db(), "app", new.with_previous(&old))?;
    log.info("five")?;
    let before = files()?;
    assert_eq!(before.len(), 3);
    assert_eq!(log.verify_archive(&archive)?, Some(1));
    assert_eq!((files()?, log.query().count()?), (before.clone(), 2));

    // Which entry a file holds.
    let first = |path: &Path| -> Result<u64, LogatoError> {
        Ok(AuditBundle::from_canonical_bytes(&std::fs::read(path).map_err(storage)?)?.from_seq)
    };
    for (bytes, path) in &before {
        let seq = first(path)?;
        std::fs::remove_file(path).map_err(storage)?;
        let result = log.verify_archive(&archive);
        // Without the oldest it looks as if that one had expired.
        assert!(if seq == 1 {
            matches!(result, Ok(Some(2)))
        } else {
            result.is_err()
        });
        let mut damaged = bytes.clone();
        damaged[bytes.len() / 2] ^= 1;
        std::fs::write(path, damaged).map_err(storage)?;
        assert!(log.verify_archive(&archive).is_err());
        std::fs::write(path, bytes).map_err(storage)?;
    }
    assert_eq!(log.verify_archive(&archive)?, Some(1));

    // The same archive does not belong to a database that lost its entries.
    let empty = Logato::open(folder.0.join("empty.db"), "app", old)?;
    assert!(empty.verify_archive(&archive).is_err());
    Ok(())
}

#[test]
fn an_archived_entry_with_replaced_keys_is_found() -> Result<(), LogatoError> {
    let folder = Folder::new("forged-archive");
    let archive = folder.0.join("archive");
    let (old, new) = (Keys::generate()?, Keys::generate()?);
    let keys = new.with_previous(&old);
    Logato::open(folder.db(), "app", keys.clone())?.info("new")?;
    Logato::open(folder.db(), "app", old.with_previous(&keys))?.info("forged")?;
    let log = Logato::open(folder.db(), "app", keys)?;
    log.compact(&archive, old_entries_leave_at_once())?;
    log.info("newer")?;
    log.verify()?;
    assert!(matches!(
        log.verify_archive(&archive),
        Err(LogatoError::ChainIntegrityViolation(message)) if message.contains("entry 2")
    ));
    Ok(())
}
