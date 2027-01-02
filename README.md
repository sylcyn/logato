<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/sylcyn/logato/main/.github/logato-white.svg">
    <img src="https://raw.githubusercontent.com/sylcyn/logato/main/.github/logato-black.svg" alt="" width="160">
  </picture>
  <br>
  Logato
</h1>

Logato is an encrypted, tamper-evident audit log for Rust applications. It records who did what and
when, and writes it to sinks that you configure: a local SQLite file, PostgreSQL or your own.

## Install

```sh
cargo add logato
```

It needs Rust 1.95 or later and a C compiler, which builds SQLite.

## Use

```rust
use logato::{AuditEvent, Keys, Logato};

let keys = Keys::generate()?; // First run only. See "Keep the keys".
let log = Logato::open("data/audit.db", "my-app", keys)?;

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

- When a call returns without an error, the entry is on disk.
- The severities are `debug`, `info`, `notice`, `warn` and `critical`.
- An attribute is text, a whole number or a `bool`.
- Share one `Logato` between threads. Do not open the same log twice at once.

For a full example, clone this repository and run `cargo run --example quickstart`.

### Keep the keys

Create the keys once and save their 64 bytes in a secret store such as the system keychain, never
beside the log:

```rust
// First run
let saved = Keys::generate()?.to_bytes();

// Every run
let log = Logato::open("data/audit.db", "my-app", Keys::from_bytes(&saved)?)?;
```

Without the keys the log cannot be read or continued. There is no recovery.

#### Replace the keys

If someone else may have seen the keys, continue the log with new ones. Save the new keys as well as the
old ones, and give both to every later start:

```rust
let keys = Keys::from_bytes(&new)?.with_previous(&Keys::from_bytes(&old)?);
let log = Logato::open("data/audit.db", "my-app", keys)?;
log.notice("keys.replaced")?;
save_elsewhere(log.anchor()?);
```

After another change, add the newest of the old keys first: `.with_previous(&second).with_previous(&first)`.

Older entries stay readable, and `verify` still checks them. It reports an entry with old keys that comes
after one with new keys. Only the [anchor](#notice-missing-entries) shows whether someone with the old keys
removed the new entries and went on from before. What the old keys encrypted stays readable to whoever has
them.

### Notice missing entries

`verify` finds entries that were changed, reordered or removed from the middle. If the *newest*
entries are removed, what is left is still a valid log. To notice that, save the log's anchor
somewhere else and open the log with it:

```rust
let anchor = log.anchor()?; // `anchor.to_bytes()` gives 40 bytes to save
drop(log);

let log = Logato::open_at("data/audit.db", "my-app", keys, anchor)?;
```

### Add details to several events

A scope adds its details to everything recorded through it, but not to traces. A default is added to
every entry, including those of traces:

```rust
let log = log.with_default_attr("version", "1.4.2");

let request = log.scope().with_attr("tenant", "acme").with_actor_user(user);
request.info("invoice.viewed")?;
request.record(&AuditEvent::warn("invoice.deleted").with_target("invoice", "42"))?;
```

If a name repeats, the event's own detail wins, then the scope's, then the default.

### Trace a job

A trace links the entries of one job and records how it ended:

```rust
let job = log.start_trace("import")?;
let id = job.trace_id();
job.info("import.file_read")?;
job.finish()?;

let summary = log.query().trace_summary(id)?;
```

End every trace with `finish` or `fail`. One that is only dropped is recorded as abandoned, and you
are not told if that write fails.

### Archive old entries

`compact` moves old entries into signed files and deletes archives past their age limit:

```rust
let policy = RetentionPolicy::builder()
    .min_hot_age_days(30)
    .max_retention_days(365)
    .build();
let report = log.compact("data/archive", policy)?;
```

Check the report each time. `rejected_bundles` and `unreadable_bundles` show damaged archives, which
are never deleted. `cold_continuity_error` shows a missing archive, or a database that was restored
from an old backup. It cannot show that the oldest archives are missing, even if that is all of them:
they look the same as expired ones.

To check the archive without changing it, use `verify_archive`. It also runs `verify`, fails if anything is
damaged or missing in between, and returns the number of the oldest entry that is still archived:

```rust
let oldest = log.verify_archive("data/archive")?;
```

Ages come from the clock. If it is far ahead, entries are archived and later deleted too early.

Searches leave out archived entries unless you add `.with_cold_bundles(...)`.

### Export as JSON

`to_json` turns a record into one line of the Compact Log Event Format, which Seq and other log tools
read:

```rust
log.verify()?; // A search does not check signatures.
for record in log.query().since_seq(last_exported + 1).to_vec()? {
    writeln!(file, "{}", record.to_json())?;
}
```

An export is neither encrypted nor protected from changes. Each line has the `seq` and `hash` of its
entry, so it can be checked against the log.

### Read the log while you develop

`with_plaintext_file` also writes each new entry to a file as readable JSON, so you can follow it live.
The log itself stays encrypted:

```rust
let mut log = Logato::open("data/audit.db", "my-app", keys)?;
if cfg!(debug_assertions) {
    log = log.with_plaintext_file("data/audit.dev.jsonl")?;
}
```

**Anyone who can read this file can read everything in it.** Keep it out of production and version
control, and delete it when you no longer need it.

- It is a copy, not proof. `verify` never reads it and `compact` never shortens it.
- A line that cannot be written is left out without an error, because the entry is already in the log.
- Logato makes a new file private to you. If the file already exists, check who can read it.
- A settings file cannot turn it on. In the full logger, `AuditLogger::builder` has it too.

### Read settings from a file

Turn on the `serde` feature by adding `features = ["serde"]` to the dependency. `Settings` can then be
read from JSON, TOML and similar formats. Only `path` and `name` are required, and an unknown setting
is an error:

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
let log = Logato::open_with(&settings, SettingsLimits::default(), keys, Some(anchor))?;

if let Some(archive) = &settings.archive {
    log.compact(&archive.folder, archive.policy())?;
}
```

Whoever can edit the file can weaken the log, so:

- `SettingsLimits`, set in code, says how far it may go. By default a file can leave out only `debug`
  events and must keep archives for at least 365 days.
- It also decides where archives go. If that matters, set `settings.archive` in code.
- Each opening records the settings in the log.
- Pass the last anchor. Without it, a changed `path` or `name` quietly starts an empty log.
- Keys never belong in the file, and it cannot turn encryption off.

### Share one log across the program

Pass `&log` to the code that needs it. When that is not practical, keep it in a `OnceLock`, as
`cargo run --example shared` shows.

## The full logger

`AuditLogger` writes to several sinks, lets several people sign their own entries, and accepts your own
storage and clock:

```rust
let logger = AuditLogger::builder(LogId::named("my-app"), SigningKey::generate()?)
    .encrypted_with(EncryptionKey::generate()?)
    .write_to(MemoryAuditSink::new())
    .write_to(ConsoleAuditSink::stdout().minimum_severity(AuditSeverity::Warning))
    .build()?;
logger.info("worker.started")?;
```

- **Other signers.** `with_trusted_signer` lets a person sign their own entries with `log_signed_by`.
  After you replace the logger's own key, add the old one with `with_previous_authority`. To search older
  entries, add their encryption key with `with_older_decryption_keys`.
- **Failures.** Sinks that store entries are written first. If none of them keeps an entry, it was not
  recorded and you get the error. `PartialWrite` means that some sinks missed it.
- **Restarting.** To continue a log that is already in a store, call `resume_from(&store)` before
  `build`. Use `resume_with_anchor` to notice missing entries as well.
- **Background writing.** With `write_to_async`, a call returns before the entry is stored. Call
  `close_and_flush` before the program ends and check its result. After a failure nothing more is
  written, so that the stored log stays valid. Every later call returns the error until you build a new
  logger.
- **Clock.** `with_clock` replaces the system clock, for example in tests. It is required in a browser.
- **Without SQLite.** Set `default-features = false` to build without C code. This leaves out `Logato`
  and keeps `AuditLogger`.

`cargo run --example pipeline` shows several of these together.

### Sinks

A sink is a place that receives entries. These are built in:

| Sink | Use |
| --- | --- |
| `SqliteAuditSink` | Keeps entries in an SQLite file. `Logato` uses it. |
| `MemoryAuditSink` | Keeps entries until the program ends, for tests. |
| `ConsoleAuditSink` | Prints one line per entry. Encrypted details stay hidden. |
| `PostgresAuditSink` | Stores entries in [PostgreSQL](#postgresql), for a program on several servers. |

For a readable file, use [`with_plaintext_file`](#read-the-log-while-you-develop). It is a copy, not a
sink.

To make your own, implement `AuditSink`. This one passes entries to another part of the program, such
as an uploader:

```rust
struct Forward(mpsc::Sender<Vec<u8>>);

impl AuditSink for Forward {
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        self.0
            .send(entry.to_canonical_bytes()?)
            .map_err(|e| LogatoError::Storage(e.to_string()))
    }
}
```

Add it with `.write_to(Forward(sender))`. To keep using a sink yourself, for example to search it, put
it in an `Arc` and pass a clone.

- Entries arrive signed, in order and, unless you turned it off, encrypted.
- Return an error if an entry was not accepted, so that the caller finds out.
- A sink that stores entries must keep every one. If it leaves some out, `verify_audit_chain` reports
  them as missing. Also return `true` from `acknowledges_delivery`, so that a display beside it cannot
  hide a failure.
- To search or archive entries in your own database, implement `HotAuditStore` as well.

### PostgreSQL

Turn on the `postgres` feature. Entries are encrypted before they are sent, unless you turned that
off.

```rust
use logato::postgres::{Client, NoTls};

let store = Arc::new(PostgresAuditSink::open(|| {
    Client::connect("host=localhost user=app connect_timeout=5", NoTls)
})?);
let logger = AuditLogger::builder(LogId::named("my-app/server-1"), signing_key)
    .encrypted_with(encryption_key)
    .write_to(store.clone())
    .resume_from(&store)?
    .build()?;
```

- **Connection.** `open` creates its tables the first time. It calls your function again if the
  connection is lost. Use `NoTls` only for a database on the same machine. For any other, pass a
  connector such as [`postgres-native-tls`](https://crates.io/crates/postgres-native-tls). Connect to
  PostgreSQL itself, not through a pooler that shares connections between transactions.
- **Several servers.** Give each one its own log name, as above. Two programs cannot write to the same
  log, but all logs can share one database.
- **Speed.** Each entry waits for the database, also in async programs. Use `write_to_async` when
  callers cannot wait.
- **Permissions.** Once the tables exist, logging only needs `SELECT` and `INSERT`. Archiving old
  entries also needs `UPDATE` and `DELETE`.

SQL can only see the log, number and time of an entry. Search with `AuditQuery::new(&store, log_id)`
and `with_decryption_key` instead.

## Proofs

[Kani](https://github.com/model-checking/kani) checks the proofs in [`src/proofs.rs`](src/proofs.rs)
for every possible input up to the size each one names:

- Reading a number, text or list from damaged bytes never crashes, and each value has only one
  accepted encoding.
- Hashes and signatures cover every field of an entry, checkpoint, archive and removed range.
- A stored entry reads back exactly as it was written.
- A log that passes has no gap, repeat, reordering or entry from another log, except where a signed
  removed range covers the gap.

They take the cryptography as secure. Tests cover storage, archiving and attributes instead. To run
the proofs you need Kani 0.69 and 16 GB of memory:

```sh
cargo kani --no-default-features -Z stubbing -j 4 --output-format terse
```
