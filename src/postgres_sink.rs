//! Keeps an audit log in PostgreSQL.

use std::error::Error as _;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

use postgres::error::Severity;
use postgres::types::{ToSql, Type};
use postgres::{Client, IsolationLevel, Row, Transaction};

use crate::domain::{AuditCheckpoint, PrunedRangeSummary, SignedAuditEntry};
use crate::error::LogatoError;
use crate::id::{KeyId, LogId};
use crate::sinks::{AuditSink, HotAuditStore};

/// Raise this when `SCHEMA` changes, so that an older build refuses the newer tables.
const SCHEMA_VERSION: i32 = 1;
const SCHEMA: &str = "
CREATE TABLE logato_schema (version INTEGER NOT NULL);
CREATE TABLE logato_audit_entries (
    log_id BYTEA NOT NULL,
    seq BIGINT NOT NULL,
    timestamp_ms BIGINT NOT NULL,
    entry_blob BYTEA NOT NULL,
    PRIMARY KEY (log_id, seq)
);
CREATE TABLE logato_audit_checkpoints (
    log_id BYTEA NOT NULL PRIMARY KEY,
    end_seq BIGINT NOT NULL,
    end_hash BYTEA NOT NULL,
    created_at_ms BIGINT NOT NULL,
    bundle_hash BYTEA,
    signer_key_id BYTEA NOT NULL,
    signature BYTEA NOT NULL
);
CREATE TABLE logato_pruned_ranges (
    log_id BYTEA NOT NULL,
    from_seq BIGINT NOT NULL,
    to_seq BIGINT NOT NULL,
    prev_hash BYTEA NOT NULL,
    end_hash BYTEA NOT NULL,
    entry_count BIGINT NOT NULL,
    bundle_hash BYTEA NOT NULL,
    pruned_at_ms BIGINT NOT NULL,
    signer_key_id BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    PRIMARY KEY (log_id, from_seq)
);";

/// Keeps two programs from creating the tables at once. Any fixed number works.
const SCHEMA_LOCK: i64 = 0x6c6f_6761_746f;

type Param<'a> = (&'a (dyn ToSql + Sync), Type);
type Connect = dyn Fn() -> Result<Client, postgres::Error> + Send + Sync;

/// Why a piece of work failed, and whether a new connection could help.
enum Failure {
    Database(postgres::Error),
    Refused(LogatoError),
}

impl From<postgres::Error> for Failure {
    fn from(e: postgres::Error) -> Self {
        Self::Database(e)
    }
}

impl From<LogatoError> for Failure {
    fn from(e: LogatoError) -> Self {
        Self::Refused(e)
    }
}

impl From<Failure> for LogatoError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused(e) => e,
            Failure::Database(e) => Self::Storage(e.source().map_or_else(
                || format!("PostgreSQL: {e}"),
                |cause| format!("PostgreSQL: {e}: {cause}"),
            )),
        }
    }
}

impl Failure {
    /// The server only answers with an ordinary error while the connection still works.
    fn lost_connection(&self) -> bool {
        match self {
            Self::Refused(_) => false,
            Self::Database(e) => e.as_db_error().is_none_or(|e| {
                matches!(e.parsed_severity(), Some(Severity::Fatal | Severity::Panic))
            }),
        }
    }
}

/// A [`HotAuditStore`] in PostgreSQL.
///
/// - **One writer per log.** Entries are linked, so two programs cannot write to the same log. Give
///   each server its own [`LogId`]. They can share the database.
/// - **Speed.** Each entry waits for the database. Use
///   [`write_to_async`](crate::AuditLoggerBuilder::write_to_async) when callers cannot wait.
/// - **Async programs.** Calls are safe inside an async runtime, but block the calling thread.
/// - **Lost connections.** A lost connection is opened again and the work is tried once more. If
///   that fails too, the entry may or may not have been stored. Entries after it are then refused
///   until the program builds a new logger with
///   [`resume_from`](crate::AuditLoggerBuilder::resume_from).
///
/// Connect to the server itself. A pooler that shares connections between transactions would lose
/// this connection's settings.
///
/// ```no_run
/// use std::sync::Arc;
///
/// use logato::postgres::{Client, NoTls};
/// use logato::{AuditLogger, EncryptionKey, LogId, PostgresAuditSink, SigningKey};
///
/// # fn main() -> Result<(), logato::LogatoError> {
/// # let (signing_key, encryption_key) = (SigningKey::generate()?, EncryptionKey::generate()?);
/// // `NoTls` is only for a database on the same machine.
/// let store = Arc::new(PostgresAuditSink::open(|| {
///     Client::connect("host=localhost user=app connect_timeout=5", NoTls)
/// })?);
/// let logger = AuditLogger::builder(LogId::named("my-app/server-1"), signing_key)
///     .encrypted_with(encryption_key)
///     .write_to(store.clone())
///     .resume_from(&store)?
///     .build()?;
/// logger.info("app.started")?;
/// # Ok(())
/// # }
/// ```
pub struct PostgresAuditSink {
    connect: Box<Connect>,
    client: Mutex<Option<Client>>,
}

impl fmt::Debug for PostgresAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresAuditSink").finish_non_exhaustive()
    }
}

impl Drop for PostgresAuditSink {
    fn drop(&mut self) {
        let slot = self
            .client
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = slot.take() {
            let _ = apart(move || {
                drop(client);
                Ok(())
            });
        }
    }
}

/// Runs `work` on its own thread, because the client panics inside an async runtime.
fn apart<T: Send>(work: impl FnOnce() -> Result<T, LogatoError> + Send) -> Result<T, LogatoError> {
    thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, work)
            .map_err(|e| LogatoError::Storage(format!("starting a thread failed: {e}")))?
            .join()
            .unwrap_or_else(|_| Err(LogatoError::Storage("the database client panicked".into())))
    })
}

impl PostgresAuditSink {
    /// Connects, and creates the tables if they do not exist yet.
    ///
    /// `connect` is called again whenever the connection is lost. Use TLS there unless the
    /// database is on the same machine, and set `connect_timeout` so that a missing server is an
    /// error instead of a long wait.
    ///
    /// Once the tables exist, the database user only needs `SELECT` and `INSERT` on them to log,
    /// and also `UPDATE` and `DELETE` to archive old entries.
    pub fn open(
        connect: impl Fn() -> Result<Client, postgres::Error> + Send + Sync + 'static,
    ) -> Result<Self, LogatoError> {
        let sink = Self {
            connect: Box::new(connect),
            client: Mutex::new(None),
        };
        sink.run(prepare)?;
        Ok(sink)
    }

    fn lock(&self) -> MutexGuard<'_, Option<Client>> {
        // A panic cannot leave a half-used client behind: `run` takes it out first.
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connected(&self) -> Result<Client, Failure> {
        let mut client = (self.connect)()?;
        // With `off`, an entry reported as stored could be lost when the server crashes.
        let row = client.query_typed_one("SELECT current_setting('synchronous_commit')", &[])?;
        if row.try_get::<_, &str>(0)? == "off" {
            client.batch_execute("SET synchronous_commit = on")?;
        }
        Ok(client)
    }

    /// Runs `work`, and once more on a new connection if the old one was lost. The first attempt
    /// may have been stored, so `work` must be safe to repeat.
    fn run<T: Send>(
        &self,
        work: impl Fn(&mut Client) -> Result<T, Failure> + Send,
    ) -> Result<T, LogatoError> {
        let mut guard = self.lock();
        let slot = &mut *guard;
        apart(move || {
            if let Some(mut client) = slot.take() {
                match work(&mut client) {
                    Err(e) if e.lost_connection() => {}
                    done => {
                        *slot = Some(client);
                        return Ok(done?);
                    }
                }
            }
            let mut client = self.connected()?;
            let done = work(&mut client);
            if !matches!(&done, Err(e) if e.lost_connection()) {
                *slot = Some(client);
            }
            Ok(done?)
        })
    }
}

fn prepare(client: &mut Client) -> Result<(), Failure> {
    let mut tx = begin(client, SCHEMA_LOCK)?;
    // Looked up first, because creating a table needs a permission that logging does not.
    let exists = tx.query_typed_one("SELECT to_regclass('logato_schema') IS NOT NULL", &[])?;
    if exists.try_get(0)? {
        let version = tx.query_typed_opt("SELECT version FROM logato_schema", &[])?;
        let version = version.map(|row| row.try_get::<_, i32>(0)).transpose()?;
        if version != Some(SCHEMA_VERSION) {
            return Err(Failure::Refused(LogatoError::Storage(
                "this database was made by a different version of logato".to_owned(),
            )));
        }
    } else {
        tx.batch_execute(SCHEMA)?;
        tx.execute_typed(
            "INSERT INTO logato_schema (version) VALUES ($1)",
            &[(&SCHEMA_VERSION, Type::INT4)],
        )?;
    }
    Ok(tx.commit()?)
}

/// Starts a transaction once nobody else holds `lock`. `READ COMMITTED` makes each statement after
/// that see what the previous holder stored.
fn begin(client: &mut Client, lock: i64) -> Result<Transaction<'_>, Failure> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .read_only(false)
        .start()?;
    tx.batch_execute(&format!("SELECT pg_advisory_xact_lock({lock})"))?;
    Ok(tx)
}

/// Writers and compactions of one log take turns, or a late writer could slip an entry in below a
/// new checkpoint.
fn lock_of(log_id: LogId) -> i64 {
    let mut first = [0; 8];
    first.copy_from_slice(&log_id.as_bytes()[..8]);
    i64::from_be_bytes(first)
}

fn int(value: u64) -> Result<i64, LogatoError> {
    i64::try_from(value)
        .map_err(|_| LogatoError::Storage(format!("{value} is too large for the database")))
}

fn number(row: &Row, column: usize) -> Result<u64, Failure> {
    u64::try_from(row.try_get::<_, i64>(column)?)
        .map_err(|_| Failure::Refused(LogatoError::InvalidEncoding))
}

fn bytes<const N: usize>(row: &Row, column: usize) -> Result<[u8; N], Failure> {
    row.try_get::<_, &[u8]>(column)?
        .try_into()
        .map_err(|_| Failure::Refused(LogatoError::InvalidEncoding))
}

fn entries(log_id: LogId, rows: &[Row]) -> Result<Vec<SignedAuditEntry>, Failure> {
    rows.iter()
        .map(|row| {
            Ok(SignedAuditEntry::from_row(
                log_id,
                row.try_get(0)?,
                row.try_get(1)?,
            )?)
        })
        .collect()
}

fn delete_up_to(tx: &mut Transaction<'_>, log: &[u8], up_to: i64) -> Result<usize, Failure> {
    let deleted = tx.execute_typed(
        "DELETE FROM logato_audit_entries WHERE log_id = $1 AND seq <= $2",
        &[(&log, Type::BYTEA), (&up_to, Type::INT8)],
    )?;
    Ok(usize::try_from(deleted).unwrap_or(usize::MAX))
}

fn upsert_checkpoint(tx: &mut Transaction<'_>, cp: &AuditCheckpoint) -> Result<(), Failure> {
    let bundle_hash = cp.bundle_hash.as_ref().map(<[u8; 32]>::as_slice);
    let changed = tx.execute_typed(
        "INSERT INTO logato_audit_checkpoints AS old (
            log_id, end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
         ) VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (log_id) DO UPDATE SET
            end_seq = excluded.end_seq,
            end_hash = excluded.end_hash,
            created_at_ms = excluded.created_at_ms,
            bundle_hash = excluded.bundle_hash,
            signer_key_id = excluded.signer_key_id,
            signature = excluded.signature
         WHERE excluded.end_seq >= old.end_seq",
        &[
            (&cp.log_id.as_bytes().as_slice(), Type::BYTEA),
            (&int(cp.end_seq)?, Type::INT8),
            (&cp.end_hash.as_slice(), Type::BYTEA),
            (&int(cp.created_at_ms)?, Type::INT8),
            (&bundle_hash, Type::BYTEA),
            (&cp.signer_key_id.as_bytes().as_slice(), Type::BYTEA),
            (&cp.signature.as_slice(), Type::BYTEA),
        ],
    )?;
    if changed == 0 {
        return Err(Failure::Refused(LogatoError::Storage(
            "another compaction of this log finished first".to_owned(),
        )));
    }
    Ok(())
}

impl AuditSink for PostgresAuditSink {
    fn acknowledges_delivery(&self) -> bool {
        true
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), LogatoError> {
        let blob = entry.to_canonical_bytes()?;
        let (seq, timestamp) = (int(entry.seq)?, int(entry.timestamp_ms)?);
        self.run(|client| {
            let log = entry.log_id.as_bytes().as_slice();
            let row: [Param<'_>; 4] = [
                (&log, Type::BYTEA),
                (&seq, Type::INT8),
                (&timestamp, Type::INT8),
                (&blob, Type::BYTEA),
            ];
            let mut tx = begin(client, lock_of(entry.log_id))?;
            // Entries at or below the checkpoint were archived, so their numbers are taken even
            // though their rows are gone.
            let added = tx.execute_typed(
                "INSERT INTO logato_audit_entries (log_id, seq, timestamp_ms, entry_blob)
                 SELECT $1, $2, $3, $4 WHERE NOT EXISTS (
                    SELECT 1 FROM logato_audit_checkpoints WHERE log_id = $1 AND end_seq >= $2
                 )
                 ON CONFLICT DO NOTHING",
                &row,
            )?;
            if added == 0 {
                // An earlier attempt may have stored this very entry before the connection broke.
                let same = tx.query_typed_opt(
                    "SELECT 1 FROM logato_audit_entries
                     WHERE log_id = $1 AND seq = $2 AND timestamp_ms = $3 AND entry_blob = $4",
                    &row,
                )?;
                if same.is_none() {
                    return Err(Failure::Refused(LogatoError::ChainIntegrityViolation(
                        format!(
                            "entry {} was already written: the log is open somewhere else",
                            entry.seq
                        ),
                    )));
                }
            }
            Ok(tx.commit()?)
        })
    }
}

impl HotAuditStore for PostgresAuditSink {
    fn latest_tip(&self, log_id: LogId) -> Result<(u64, [u8; 32]), LogatoError> {
        if let Some(entry) = self
            .list_entries_range(log_id, 0, u64::MAX, true, 1)?
            .first()
        {
            return Ok((entry.seq, entry.entry_hash));
        }
        Ok(self
            .latest_checkpoint(log_id)?
            .map_or((0, [0; 32]), |cp| (cp.end_seq, cp.end_hash)))
    }

    fn list_entries(&self, log_id: LogId) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        self.list_entries_range(log_id, 0, u64::MAX, false, usize::MAX)
    }

    fn list_entries_range(
        &self,
        log_id: LogId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, LogatoError> {
        let Ok(from) = int(from_seq) else {
            return Ok(Vec::new());
        };
        // No stored number is larger.
        let to = int(to_seq).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let order = if descending { "DESC" } else { "ASC" };
        self.run(|client| {
            entries(
                log_id,
                &client.query_typed(
                    &format!(
                        "SELECT seq, entry_blob FROM logato_audit_entries
                     WHERE log_id = $1 AND seq BETWEEN $2 AND $3
                     ORDER BY seq {order} LIMIT $4"
                    ),
                    &[
                        (&log_id.as_bytes().as_slice(), Type::BYTEA),
                        (&from, Type::INT8),
                        (&to, Type::INT8),
                        (&limit, Type::INT8),
                    ],
                )?,
            )
        })
    }

    fn delete_entries_up_to(&self, log_id: LogId, up_to_seq: u64) -> Result<usize, LogatoError> {
        let up_to = int(up_to_seq).unwrap_or(i64::MAX);
        self.run(|client| {
            let mut tx = begin(client, lock_of(log_id))?;
            let deleted = delete_up_to(&mut tx, log_id.as_bytes(), up_to)?;
            tx.commit()?;
            Ok(deleted)
        })
    }

    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), LogatoError> {
        self.run(|client| {
            let mut tx = begin(client, lock_of(checkpoint.log_id))?;
            upsert_checkpoint(&mut tx, checkpoint)?;
            Ok(tx.commit()?)
        })
    }

    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, LogatoError> {
        let end = int(checkpoint.end_seq)?;
        self.run(|client| {
            let mut tx = begin(client, lock_of(checkpoint.log_id))?;
            upsert_checkpoint(&mut tx, checkpoint)?;
            let deleted = delete_up_to(&mut tx, checkpoint.log_id.as_bytes(), end)?;
            tx.commit()?;
            Ok(deleted)
        })
    }

    fn latest_checkpoint(&self, log_id: LogId) -> Result<Option<AuditCheckpoint>, LogatoError> {
        self.run(|client| {
            let row = client.query_typed_opt(
                "SELECT end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
                 FROM logato_audit_checkpoints WHERE log_id = $1",
                &[(&log_id.as_bytes().as_slice(), Type::BYTEA)],
            )?;
            let Some(row) = row else {
                return Ok(None);
            };
            let archived = row.try_get::<_, Option<&[u8]>>(3)?.is_some();
            Ok(Some(AuditCheckpoint {
                log_id,
                end_seq: number(&row, 0)?,
                end_hash: bytes(&row, 1)?,
                created_at_ms: number(&row, 2)?,
                bundle_hash: archived.then(|| bytes(&row, 3)).transpose()?,
                signer_key_id: KeyId::from_bytes(bytes(&row, 4)?),
                signature: bytes(&row, 5)?,
            }))
        })
    }

    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), LogatoError> {
        let (from, to) = (int(summary.from_seq)?, int(summary.to_seq)?);
        let (count, pruned_at) = (int(summary.entry_count)?, int(summary.pruned_at_ms)?);
        self.run(|client| {
            client.execute_typed(
                "INSERT INTO logato_pruned_ranges (
                    log_id, from_seq, to_seq, prev_hash, end_hash, entry_count,
                    bundle_hash, pruned_at_ms, signer_key_id, signature
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 ON CONFLICT (log_id, from_seq) DO UPDATE SET
                    to_seq = excluded.to_seq,
                    prev_hash = excluded.prev_hash,
                    end_hash = excluded.end_hash,
                    entry_count = excluded.entry_count,
                    bundle_hash = excluded.bundle_hash,
                    pruned_at_ms = excluded.pruned_at_ms,
                    signer_key_id = excluded.signer_key_id,
                    signature = excluded.signature",
                &[
                    (&summary.log_id.as_bytes().as_slice(), Type::BYTEA),
                    (&from, Type::INT8),
                    (&to, Type::INT8),
                    (&summary.prev_hash.as_slice(), Type::BYTEA),
                    (&summary.end_hash.as_slice(), Type::BYTEA),
                    (&count, Type::INT8),
                    (&summary.bundle_hash.as_slice(), Type::BYTEA),
                    (&pruned_at, Type::INT8),
                    (&summary.signer_key_id.as_bytes().as_slice(), Type::BYTEA),
                    (&summary.signature.as_slice(), Type::BYTEA),
                ],
            )?;
            Ok(())
        })
    }

    fn list_pruned_summaries(&self, log_id: LogId) -> Result<Vec<PrunedRangeSummary>, LogatoError> {
        self.run(|client| {
            client
                .query_typed(
                    "SELECT from_seq, to_seq, prev_hash, end_hash, entry_count, bundle_hash,
                            pruned_at_ms, signer_key_id, signature
                     FROM logato_pruned_ranges WHERE log_id = $1 ORDER BY from_seq",
                    &[(&log_id.as_bytes().as_slice(), Type::BYTEA)],
                )?
                .iter()
                .map(|row| {
                    Ok(PrunedRangeSummary {
                        log_id,
                        from_seq: number(row, 0)?,
                        to_seq: number(row, 1)?,
                        prev_hash: bytes(row, 2)?,
                        end_hash: bytes(row, 3)?,
                        entry_count: number(row, 4)?,
                        bundle_hash: bytes(row, 5)?,
                        pruned_at_ms: number(row, 6)?,
                        signer_key_id: KeyId::from_bytes(bytes(row, 7)?),
                        signature: bytes(row, 8)?,
                    })
                })
                .collect()
        })
    }
}
