//! Keeps a log in a file, reopens it and checks it. Run with
//! `cargo run --example quickstart`.

use score::{AuditEvent, AuditSeverity, Keys, Score, ScoreError};

fn main() -> Result<(), ScoreError> {
    let folder = std::env::temp_dir().join(format!("score-quickstart-{}", std::process::id()));
    let path = folder.join("audit.db");

    // Create the keys once and keep the bytes in a secret store, such as the system keychain.
    let saved = Keys::generate()?.to_bytes();

    let log = Score::open(&path, "my-app", Keys::from_bytes(&saved))?;
    log.info("app.started")?;
    log.record(
        &AuditEvent::new(AuditSeverity::Warning, "login.failed")
            .with_target("account", "sam")
            .with_attr("reason", "bad password"),
    )?;
    // Keep this somewhere other than the database.
    let anchor = log.anchor()?;
    drop(log);

    let log = Score::open_at(&path, "my-app", Keys::from_bytes(&saved), anchor)?;
    for record in log.query().where_action_prefix("login.").to_vec()? {
        if let Some(event) = record.event {
            println!(
                "{} {} {:?}",
                record.entry.seq, event.action, event.attributes
            );
        }
    }
    println!("{} entries checked", log.verify()?.verified_entries);

    drop(log);
    std::fs::remove_dir_all(folder).map_err(|e| ScoreError::Storage(e.to_string()))
}
