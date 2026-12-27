# Score

Score is an audit log for Rust applications. It records who did what and when, encrypts every
entry, and makes later changes to the log detectable.

- **Encrypted.** What happened, who did it and every detail are encrypted before they are stored.
- **Tamper-evident.** Entries are signed and linked, so changing or reordering them shows. See
  [Notice missing entries](#notice-missing-entries) for what removal needs.
- **Local.** One `SQLite` file, no server and no async runtime.

Score has not been independently audited.

## Install

Score is not on crates.io. Add it from GitHub and pin a commit:

```toml
[dependencies]
score = { git = "https://github.com/sylcyn/score", rev = "<commit>" }
```

It needs Rust 1.100.1 or later. `SQLite` is compiled in, so building needs a C compiler. Files are
supported on Windows and Unix systems.

## Use

```rust
use score::{AuditEvent, AuditSeverity, Keys, Score};

let keys = Keys::generate()?; // First run only. See "Keep the keys".
let log = Score::open("data/audit.db", "my-app", keys)?;

log.info("backup.completed")?;
log.record(
    &AuditEvent::new(AuditSeverity::Warning, "login.failed")
        .with_target("account", "sam")
        .with_attr("reason", "bad password"),
)?;

for record in log.query().where_action_prefix("login.").to_vec()? {
    println!("{:?}", record.event);
}

log.verify()?;
```

When `record` returns, the entry is on disk. Share one `Score` between threads, and open
each log only once at a time.

Run the full example with `cargo run --example quickstart`.

### Keep the keys

A log has two secrets, held together in `Keys`. Create them once and save the 64 bytes in a secret
store such as the system keychain, never beside the log:

```rust
// First run
let saved = Keys::generate()?.to_bytes();

// Every run
let log = Score::open("data/audit.db", "my-app", Keys::from_bytes(&saved))?;
```

Without the keys the log cannot be read or continued. There is no recovery.

### Notice missing entries

`verify` finds entries that were changed, reordered or removed from the middle. Someone who removes
the *newest* entries leaves a shorter log that is still valid. To notice that, keep the log's anchor
somewhere else and open the log with it:

```rust
let anchor = log.anchor()?; // `anchor.to_bytes()` gives 40 bytes to save
drop(log);

let log = Score::open_at("data/audit.db", "my-app", keys, anchor)?;
```

### Archive old entries

`compact` moves old entries into signed files in a folder and deletes archives past their age limit:

```rust
let policy = RetentionPolicy::builder()
    .min_hot_age_days(30)
    .max_retention_days(365)
    .build();
let report = log.compact("data/archive", policy)?;
```

Check the report after each run. `rejected_bundles` and `unreadable_bundles` show damaged archives,
which are never deleted. `cold_continuity_error` is set when an archive is missing from the middle or
the end. A missing *oldest* archive looks like an expired one and is not reported.

Searches cover the database only. Add `.with_cold_bundles(...)` to search the archive too.

### Follow one job through several steps

A trace links the entries of one job and records how it ended:

```rust
let job = log.logger().start_trace("import", now_ms)?;
job.info("import.file_read", now_ms)?;
job.finish(now_ms)?;
```

`log.query().where_trace(id)` returns its entries and `log.query().trace_summary(id)` its result.

## Go further

`ScoreLogger` is the full logger underneath. Use it to write to several destinations, let
several people sign their own entries, write from a background thread, use your own storage or set
timestamps yourself:

```rust
let logger = ScoreLogger::builder(LogId::named("my-app"), SigningKey::generate()?)
    .encrypted_with(EncryptionKey::generate()?)
    .write_to(Arc::new(MemoryAuditSink::new()))
    .build()?;
logger.info("worker.started", now_ms)?;
```

Implement `AuditSink` to send entries elsewhere, or `HotAuditStore` to store them in your own
database. `cargo run --example pipeline` shows these together.

Without the `sqlite` feature, Score has no C code and no `Score` type, only the full logger:

```toml
score = { git = "https://github.com/sylcyn/score", rev = "<commit>", default-features = false }
```

## Limits

- Anyone holding the keys can read the log and write a false one. If the application itself is
  taken over, Score cannot protect new entries.
- Anyone who can read the file can see each entry's time, severity, number and rough size. The log's
  name is stored as a hash, so a guessed name can be confirmed.
- On Windows, `SQLite`'s temporary files take the permissions of the folder. Use a folder that only
  the owner can read.
- Times come from the system clock. An event can hold up to 1 MiB.

Full reference: `cargo doc --open`.

## License

[Apache-2.0](LICENSE)
