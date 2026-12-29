//! Keeps a log in a file, reopens it and checks it. Run with
//! `cargo run --example quickstart`.

use logato::{AuditEvent, Keys, Logato, LogatoError};

fn main() -> Result<(), LogatoError> {
    let folder = std::env::temp_dir().join(format!("logato-quickstart-{}", std::process::id()));
    let path = folder.join("audit.db");

    // Create the keys once and keep the bytes in a secret store, such as the system keychain.
    let saved = Keys::generate()?.to_bytes();

    let log = Logato::open(&path, "my-app", Keys::from_bytes(&saved)?)?;
    log.info("app.started")?;
    log.record(
        &AuditEvent::warn("login.failed")
            .with_target("account", "sam")
            .with_attr("reason", "bad password")
            .with_attr("attempts", 3),
    )?;
    // Keep this somewhere other than the database.
    let anchor = log.anchor()?;
    drop(log);

    let log = Logato::open_at(&path, "my-app", Keys::from_bytes(&saved)?, anchor)?;
    for record in log.query().where_action_prefix("login.").to_vec()? {
        println!("{}", record.to_json());
    }
    println!("{} entries checked", log.verify()?.verified_entries);

    drop(log);
    std::fs::remove_dir_all(folder).map_err(|e| LogatoError::Storage(e.to_string()))
}
