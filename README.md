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
use score::{AuditEvent, Keys, Score};

let keys = Keys::generate()?; // First run only. See "Keep the keys".
let log = Score::open("data/audit.db", "my-app", keys)?;

log.info("backup.completed")?;
log.record(
    &AuditEvent::warn("login.failed")
        .with_target("account", "sam")
        .with_attr("reason", "bad password")
        .with_attr("attempts", 3),
)?;

for record in log.query().where_action_prefix("login.").to_vec()? {
    println!("{:?}", record.event);
}

log.verify()?;
```

When `record` returns, the entry is on disk. Share one `Score` between threads, and open
each log only once at a time.

The severities are `debug`, `info`, `notice`, `warn` and `critical`. Log only an action's name with
`log.warn(...)`, or add details with `AuditEvent::warn(...)` and `record`. A detail's value can be
text, a whole number or a `bool`.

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

### Add the same details to several events

A scope adds them to everything recorded through it:

```rust
let request = log.scope().with_attr("tenant", "acme").with_actor_user(user);
request.info("invoice.viewed")?;
request.record(&AuditEvent::warn("invoice.deleted").with_target("invoice", "42"))?;
```

Scopes do not apply to traces. For facts about the program itself, set them once and they are added
to every entry, including those of traces:

```rust
let log = Score::open("data/audit.db", "my-app", keys)?.with_default_attr("version", "1.4.2");
```

If a name repeats, the event's own detail wins, then the scope's, then the default.

### Share one log across the program

Pass `&log` to the code that needs it. When that is not practical, keep it in a `OnceLock`:

```rust
static AUDIT: OnceLock<Score> = OnceLock::new();
```

`cargo run --example shared` shows this, with an error for anything logged before the log is open.

### Read settings from a file

Turn on the `serde` feature and read `Settings` with any format it supports, such as JSON:

```json
{
  "path": "data/audit.db",
  "name": "my-app",
  "minimum_severity": "info",
  "archive": {
    "folder": "data/archive",
    "min_hot_age_days": 30,
    "max_retention_days": 730
  }
}
```

```rust
let settings: Settings = serde_json::from_str(&text)?;
let log = Score::open_with(&settings, SettingsLimits::default(), keys, Some(anchor))?;

if let Some(archive) = &settings.archive {
    log.compact(&archive.folder, archive.policy())?;
}
```

Only `path` and `name` are required. An unknown or misspelled setting is an error.

Whoever can edit this file can weaken the log, so:

- `SettingsLimits`, set in code, says how far it may go. By default a file can leave out only
  `debug` events and must keep archives for at least 365 days.
- Each `open_with` records the settings in the log as `score.settings`.
- Pass the last anchor. Without it, a changed `path` or `name` quietly starts an empty log.
- Keys and turning encryption off are never settings.

### Follow one job through several steps

A trace links the entries of one job and records how it ended:

```rust
let job = log.start_trace("import")?;
job.info("import.file_read")?;
job.finish()?;
```

`log.query().where_trace(id)` returns its entries and `log.query().trace_summary(id)` its result.

End every trace with `finish` or `fail`. One that is dropped early is recorded as abandoned, but if
that write fails you are not told.

### Export as JSON

`to_json` turns a record into one line of the Compact Log Event Format (CLEF), which Seq and other
log tools read:

```rust
log.verify()?;
for record in log.query().since_seq(last_exported + 1).to_vec()? {
    writeln!(file, "{}", record.to_json())?;
}
```

```json
{"@t":"2026-01-31T09:30:00.000Z","@l":"Warning","@m":"login.failed","log":"5d1c…","seq":2,"hash":"9f0a…","signer":"77be…","target_kind":"account","target_id":"sam","attributes":{"attempts":3,"reason":"bad password"}}
```

- The export is not encrypted, and nothing protects it from changes. Send it only where the log's
  contents may be read. The `seq` and `hash` of a line find its entry in the log, which is the proof.
- Run `verify` first. A search leaves out entries that are damaged.
- Export before you archive, or add `.with_cold_bundles(...)`.

## Go further

`ScoreLogger` is the full logger underneath. Use it to write to several destinations, let
several people sign their own entries, write from a background thread, or use your own storage or
clock:

```rust
let logger = ScoreLogger::builder(LogId::named("my-app"), SigningKey::generate()?)
    .encrypted_with(EncryptionKey::generate()?)
    .write_to(Arc::new(MemoryAuditSink::new()))
    .build()?;
logger.info("worker.started")?;
```

It reads the system clock. Set another with `with_clock`, for example in tests. A browser has no
system clock that Score can read, so `with_clock` is required there.

With `write_to_async`, a logging call returns before the entry is stored. Call `close_and_flush`
before the program ends and check its result. A logger that is only dropped still writes what is
waiting, but hides any error:

```rust
logger.close_and_flush()?;
```

`ConsoleAuditSink::stdout().minimum_severity(AuditSeverity::Warning)` prints only warnings and above
while the stored log keeps everything. Do not filter a stored log this way: `verify` cannot tell an
entry that was left out from one that was deleted.

Implement `AuditSink` to send entries elsewhere, or `HotAuditStore` to store them in your own
database. `cargo run --example pipeline` shows these together.

Without the `sqlite` feature, Score has no C code and no `Score` type, only the full logger:

```toml
score = { git = "https://github.com/sylcyn/score", rev = "<commit>", default-features = false }
```

## Proofs

[`src/proofs.rs`](src/proofs.rs) holds proofs that [Kani](https://github.com/model-checking/kani)
checks for every possible input up to the size each one names:

- Reading damaged or hostile bytes never crashes, and each value has only one accepted encoding.
- Hashes and signatures cover every field of an entry, checkpoint, archive and removed range.
- A stored entry reads back exactly as it was written.
- A log that passes has no gap, repeat, reordering or entry from another log. A gap passes only if a
  signed removed range covers all of it.

They take `BLAKE3`, `Ed25519` and `XChaCha20-Poly1305` as secure. They do not cover storage,
archiving or events' attributes, which the tests check instead. To run them on Linux or macOS with
Kani 0.69 and 16 GB of memory, which takes a few minutes:

```sh
cargo kani --no-default-features -Z stubbing -j 4 --output-format terse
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
