//! One log for the whole program, opened once at the start. Run with
//! `cargo run --example shared`.
//!
//! Passing `&Logato` to the code that needs it is easier to test. Use this when that is not
//! practical.

use std::sync::OnceLock;

use logato::{AuditEvent, Keys, Logato, LogatoError};

static AUDIT: OnceLock<Logato> = OnceLock::new();

/// The shared log. Using it before it is open is an error, so no entry is lost silently.
fn audit() -> Result<&'static Logato, LogatoError> {
    AUDIT
        .get()
        .ok_or_else(|| LogatoError::Config("the audit log is not open yet".to_owned()))
}

fn sign_in(user: &str) -> Result<(), LogatoError> {
    audit()?.record(&AuditEvent::info("login.succeeded").with_target("account", user))
}

fn main() -> Result<(), LogatoError> {
    assert!(sign_in("early").is_err());

    // A real program opens a file with `Logato::open` and keys from a secret store.
    let log = Logato::in_memory("my-app", Keys::generate()?)?;
    AUDIT
        .set(log)
        .map_err(|_| LogatoError::Config("the audit log is already open".to_owned()))?;

    std::thread::scope(|threads| {
        let jobs = ["ada", "sam"].map(|user| threads.spawn(move || sign_in(user)));
        jobs.into_iter()
            .map(|job| {
                job.join()
                    .unwrap_or(Err(LogatoError::Config("a job crashed".to_owned())))
            })
            .fold(Ok(()), Result::and)
    })?;
    println!("{} entries checked", audit()?.verify()?.verified_entries);
    Ok(())
}
