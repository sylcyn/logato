//! The front door: one encrypted, signed log in one `SQLite` file.

use core::fmt;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::crypto::{EncryptionKey, SigningKey, VerifyingKey};
use crate::domain::{
    AttrValue, AuditChainTip, AuditCheckpoint, AuditEvent, AuditSeverity, ChainAnchor,
    SignedAuditEntry, shorthands, verify_audit_chain, verify_no_rollback,
};
use crate::error::LogatoError;
use crate::id::{DeviceId, LogId, UserId};
use crate::logger::{AuditLogger, AuditLoggerBuilder, open_plaintext_file};
use crate::query::AuditQuery;
use crate::retention::{RetentionPolicy, RetentionReport, connected, load_verified_bundles};
use crate::settings::{Settings, SettingsLimits};
use crate::sinks::sqlite::SqliteAuditSink;
use crate::sinks::{FileColdBundleStore, HotAuditStore};
use crate::trace::AuditTrace;

type Checked = (
    AuditChainTip,
    Vec<SignedAuditEntry>,
    Option<AuditCheckpoint>,
);

/// Refuses an entry with replaced keys after one with newer keys. Keys may have been replaced because
/// someone else has them. `signers` starts with the newest.
fn in_order<'a>(
    signers: &[VerifyingKey],
    entries: impl IntoIterator<Item = &'a SignedAuditEntry>,
) -> Result<(), LogatoError> {
    let mut newest = signers.len();
    for entry in entries {
        let age = signers
            .iter()
            .position(|key| key.key_id() == entry.signer_key_id);
        let age = age.unwrap_or(signers.len());
        if age > newest {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "entry {} was signed with a key that had been replaced",
                entry.seq
            )));
        }
        newest = age;
    }
    Ok(())
}

/// The two secrets of a log: one signs entries, the other encrypts them.
///
/// Keep [`Keys::to_bytes`] in a secret store, never beside the log. Whoever holds the keys can
/// read the log and add to it. Without them the log cannot be read or continued.
#[derive(Clone, Debug)]
pub struct Keys {
    signing: SigningKey,
    encryption: EncryptionKey,
    /// Of replaced keys, newest first.
    previous_signers: Vec<VerifyingKey>,
    previous_encryption: Vec<EncryptionKey>,
}

impl Keys {
    /// Creates new random keys.
    pub fn generate() -> Result<Self, LogatoError> {
        Ok(Self {
            signing: SigningKey::generate()?,
            encryption: EncryptionKey::generate()?,
            previous_signers: Vec::new(),
            previous_encryption: Vec::new(),
        })
    }

    /// Continues a log that was written with `old`. New entries use the new keys, and the older ones can
    /// still be read and checked. To replace keys more than once, chain the calls with the newest of the
    /// old keys first, or give `old` its own predecessor. In another order, [`Logato::verify`] fails.
    ///
    /// ```
    /// # use logato::{Keys, Logato, LogatoError};
    /// # fn main() -> Result<(), LogatoError> {
    /// # let old = Keys::generate()?;
    /// let keys = Keys::generate()?.with_previous(&old);
    /// let log = Logato::in_memory("my-app", keys)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Save a new [`Logato::anchor`] after the first new entry. Whoever has the old keys could otherwise
    /// remove the new entries and continue the log from before the change.
    #[must_use]
    pub fn with_previous(mut self, old: &Self) -> Self {
        self.previous_signers.push(old.verifying_key());
        self.previous_signers.extend(&old.previous_signers);
        self.previous_encryption.push(old.encryption.clone());
        self.previous_encryption
            .extend_from_slice(&old.previous_encryption);
        self
    }

    /// The secret bytes to keep. They are wiped from memory when dropped.
    ///
    /// They leave out the keys given to [`Self::with_previous`]. Keep the bytes of those too, for as long
    /// as the log or its archives have entries from that time.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(self.signing.seed());
        out[32..].copy_from_slice(self.encryption.as_bytes());
        out
    }

    /// Restores keys saved with [`Self::to_bytes`]. An empty key, all zeros, is an error.
    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, LogatoError> {
        let (mut signing, mut encryption) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
        signing.copy_from_slice(&bytes[..32]);
        encryption.copy_from_slice(&bytes[32..]);
        if *encryption == [0; 32] {
            return Err(LogatoError::Crypto("the encryption key is empty"));
        }
        Ok(Self {
            signing: SigningKey::from_seed(*signing)?,
            encryption: EncryptionKey::from_bytes(*encryption),
            previous_signers: Vec::new(),
            previous_encryption: Vec::new(),
        })
    }

    /// The public key. Anyone holding it can check the log without being able to add to it.
    pub const fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// The key that encrypts entries, for use with the lower-level types.
    pub const fn encryption_key(&self) -> &EncryptionKey {
        &self.encryption
    }
}

/// A tamper-evident, encrypted log.
///
/// Changing, reordering or removing an earlier entry makes [`Logato::verify`] fail. Removing the
/// newest entries leaves a valid shorter log, so also keep [`Logato::anchor`] somewhere else and
/// open the log with [`Logato::open_at`].
///
/// Whoever holds the keys can read the log and add false entries. Whoever can read the file sees
/// each entry's time, severity, number and rough size, but not what happened. Keep the database in a
/// folder that only its owner can read. `Logato` makes the folders it creates private.
///
/// Open each log once at a time. Share one `Logato` between threads.
pub struct Logato {
    log: LogId,
    keys: Keys,
    store: Arc<SqliteAuditSink>,
    logger: AuditLogger,
}

impl Logato {
    /// Opens the log called `name` in the database at `path`, creating either if needed.
    ///
    /// Fails if the newest stored entry was not signed with `keys` or was changed.
    pub fn open(path: impl AsRef<Path>, name: &str, keys: Keys) -> Result<Self, LogatoError> {
        let store = SqliteAuditSink::open_file(path)?;
        Self::start(store, name, keys, None, AuditSeverity::Debug)
    }

    /// Like [`Self::open`], but fails if the log is shorter than when `anchor` was taken, or if
    /// the entry at `anchor` differs. An entry that was archived since is not compared.
    pub fn open_at(
        path: impl AsRef<Path>,
        name: &str,
        keys: Keys,
        anchor: ChainAnchor,
    ) -> Result<Self, LogatoError> {
        let store = SqliteAuditSink::open_file(path)?;
        Self::start(store, name, keys, Some(anchor), AuditSeverity::Debug)
    }

    /// Opens the log that `settings` describe, for settings that come from a file.
    ///
    /// Fails if they weaken the log further than `limits` allow. Records them as a
    /// `logato.settings` entry each time, so a later change to the file leaves a trace.
    ///
    /// Pass the last [`Self::anchor`] whenever there is one. Without it, settings that name
    /// another file or log quietly start an empty one.
    pub fn open_with(
        settings: &Settings,
        limits: SettingsLimits,
        keys: Keys,
        anchor: Option<ChainAnchor>,
    ) -> Result<Self, LogatoError> {
        settings.check(limits)?;
        let store = SqliteAuditSink::open_file(&settings.path)?;
        let minimum = settings.minimum_severity;
        let log = Self::start(store, &settings.name, keys, anchor, minimum)?;
        log.record(&settings.event())?;
        Ok(log)
    }

    /// A log that is gone when dropped, for tests.
    pub fn in_memory(name: &str, keys: Keys) -> Result<Self, LogatoError> {
        let store = SqliteAuditSink::open_in_memory()?;
        Self::start(store, name, keys, None, AuditSeverity::Debug)
    }

    fn start(
        store: SqliteAuditSink,
        name: &str,
        keys: Keys,
        anchor: Option<ChainAnchor>,
        minimum: AuditSeverity,
    ) -> Result<Self, LogatoError> {
        let (log, store) = (LogId::named(name), Arc::new(store));
        let builder = AuditLogger::builder(log, keys.signing.clone())
            .minimum_severity(minimum)
            .encrypted_with(keys.encryption.clone())
            .write_to(store.clone());
        let previous = keys.previous_signers.iter().copied();
        let builder = previous.fold(builder, AuditLoggerBuilder::with_previous_authority);
        let builder = match anchor {
            Some(anchor) => builder.resume_with_anchor(&*store, anchor)?,
            None => builder.resume_from(&*store)?,
        };
        Ok(Self {
            log,
            keys,
            logger: builder.build()?,
            store,
        })
    }

    /// Adds an attribute to every entry written from now on that does not have one named `key`,
    /// including those of traces. Use it for facts about the program, such as its version.
    ///
    /// Each entry stores a copy, so keep these few and short.
    #[must_use]
    pub fn with_default_attr(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Self {
        self.logger
            .default_attributes
            .insert(key.into(), value.into());
        self
    }

    /// Also writes every entry recorded from now on to the file at `path` as readable JSON, one per
    /// line. **Anyone who can read the file can read everything in it.** It is meant for
    /// development:
    ///
    /// ```no_run
    /// # use logato::{Keys, Logato};
    /// # fn main() -> Result<(), logato::LogatoError> {
    /// # let keys = Keys::generate()?;
    /// let mut log = Logato::open("data/audit.db", "my-app", keys)?;
    /// if cfg!(debug_assertions) {
    ///     log = log.with_plaintext_file("data/audit.dev.jsonl")?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The log itself stays encrypted. The file is only a copy: [`Self::verify`] and
    /// [`Self::query`] never read it and [`Self::compact`] never shortens it. A line that cannot
    /// be written is left out without an error, because the entry is already in the log.
    ///
    /// A new file is private to the current user. An existing one is continued, and must already
    /// be such a copy. On Windows it keeps its permissions.
    pub fn with_plaintext_file(mut self, path: impl AsRef<Path>) -> Result<Self, LogatoError> {
        let file = open_plaintext_file(path.as_ref())?;
        self.logger.plaintext_files.push(file);
        Ok(self)
    }

    /// Records `event` now. When this returns without an error, the entry is in the database. The
    /// one exception is an event that [`Settings::minimum_severity`] leaves out.
    pub fn record(&self, event: &AuditEvent) -> Result<(), LogatoError> {
        self.logger.log(event).map(drop)
    }

    shorthands!(record -> ());

    /// Starts recording one job, writing `<name>.started`. End it with
    /// [`AuditTrace::finish`] or [`AuditTrace::fail`].
    pub fn start_trace(&self, name: impl Into<String>) -> Result<AuditTrace<'_>, LogatoError> {
        self.logger.start_trace(name)
    }

    /// Starts a [`Scope`], which adds the same details to several events.
    pub const fn scope(&self) -> Scope<'_> {
        Scope {
            log: self,
            actor_user: None,
            actor_device: None,
            attributes: BTreeMap::new(),
        }
    }

    /// Searches the log. Results are decrypted.
    ///
    /// A search does not check entries, [`Self::verify`] does. Archived entries are searched only
    /// with [`AuditQuery::with_cold_bundles`].
    pub fn query(&self) -> AuditQuery<'_, SqliteAuditSink> {
        AuditQuery::new(&*self.store, self.log)
            .with_decryption_key(&self.keys.encryption)
            .with_older_decryption_keys(&self.keys.previous_encryption)
    }

    /// Checks every entry in the database: its content, signature and place in the chain, and
    /// that the log still reaches the newest entry this process wrote or found.
    ///
    /// After an entry with new keys, an entry with keys from before is an error, see
    /// [`Keys::with_previous`].
    ///
    /// Archived entries are not checked here, see [`Self::verify_archive`].
    pub fn verify(&self) -> Result<AuditChainTip, LogatoError> {
        let _steady = self.logger.pause_compaction();
        self.check().map(|(tip, ..)| tip)
    }

    /// Checks the database as [`Self::verify`] does and then every archive file in `folder`: its
    /// signature, its entries, and that no file is missing between the oldest one and the database. It
    /// changes nothing. A `folder` that does not exist is an error.
    ///
    /// Returns the number of the oldest archived entry, or `None` if nothing is archived. Compare it with
    /// what you expect: missing oldest archives look the same as expired ones, even if that is all of
    /// them.
    pub fn verify_archive(&self, folder: impl AsRef<Path>) -> Result<Option<u64>, LogatoError> {
        let folder = folder.as_ref();
        if !folder.is_dir() {
            return Err(LogatoError::Storage(format!(
                "there is no archive in {}",
                folder.display()
            )));
        }
        let _steady = self.logger.pause_compaction();
        let (_, entries, checkpoint) = self.check()?;
        let signers = self.signers();
        let resolve = |_, id| signers.iter().copied().find(|key| key.key_id() == id);
        let cold = FileColdBundleStore::open_dir(folder)?;
        let found = load_verified_bundles(&cold, self.log, resolve)?;
        let damaged = found.rejected.len() + found.unreadable;
        if damaged > 0 {
            return Err(LogatoError::ChainIntegrityViolation(format!(
                "{damaged} archive files are damaged or were signed with another key"
            )));
        }
        let pruned = self.store.list_pruned_summaries(self.log)?;
        let bundles = connected(
            found.bundles,
            &pruned,
            checkpoint.as_ref(),
            &entries,
            resolve,
        )?;
        let archived = bundles.iter().flat_map(|bundle| &bundle.entries);
        in_order(&signers, archived.chain(&entries))?;
        Ok(bundles.first().map(|bundle| bundle.from_seq))
    }

    /// The signing keys, newest first.
    fn signers(&self) -> Vec<VerifyingKey> {
        let mut signers = vec![self.keys.verifying_key()];
        signers.extend(&self.keys.previous_signers);
        signers
    }

    /// Checks the database and returns what is in it. Call it while compaction is paused.
    fn check(&self) -> Result<Checked, LogatoError> {
        let head = self.anchor()?;
        let signers = self.signers();
        let entries = self.store.list_entries(self.log)?;
        let checkpoint = self.store.latest_checkpoint(self.log)?;
        let tip = verify_audit_chain(&entries, checkpoint.as_ref(), &[], |_, id| {
            signers.iter().copied().find(|key| key.key_id() == id)
        })?;
        in_order(&signers, &entries)?;
        if entries.iter().any(|e| e.log_id != self.log)
            || checkpoint.as_ref().is_some_and(|cp| cp.log_id != self.log)
        {
            return Err(LogatoError::ChainIntegrityViolation(
                "the database holds an entry of another log".to_owned(),
            ));
        }
        verify_no_rollback(head.seq, head.hash, &entries, tip)?;
        Ok((tip, entries, checkpoint))
    }

    /// The newest entry's number and hash. Keep it away from the database to notice if the
    /// newest entries are removed. See [`Self::open_at`].
    pub fn anchor(&self) -> Result<ChainAnchor, LogatoError> {
        self.logger.head_anchor()
    }

    /// Moves old entries into signed archive files in `folder` and deletes expired archives,
    /// as `policy` says.
    ///
    /// Check the report. Archives that are damaged, unknown or missing from the middle are listed
    /// there and never deleted. A missing oldest archive looks like an expired one and is not
    /// reported.
    pub fn compact(
        &self,
        folder: impl AsRef<Path>,
        policy: RetentionPolicy,
    ) -> Result<RetentionReport, LogatoError> {
        self.logger.compact_as(
            policy,
            &*self.store,
            &FileColdBundleStore::open_dir(folder)?,
            |_, _| None,
        )
    }

    /// The full logger, for example for traces with details.
    pub const fn logger(&self) -> &AuditLogger {
        &self.logger
    }
}

/// A [`Logato`] that adds the same details to every event recorded through it, such as the
/// request or customer it belongs to.
///
/// An event's own actor and attributes win over the scope's.
#[derive(Clone, Debug)]
#[must_use = "a scope records nothing by itself"]
pub struct Scope<'a> {
    log: &'a Logato,
    actor_user: Option<UserId>,
    actor_device: Option<DeviceId>,
    attributes: BTreeMap<String, AttrValue>,
}

impl Scope<'_> {
    /// Adds an attribute to each event that does not have one named `key`.
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<AttrValue>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Names who acted, for each event that does not say.
    pub const fn with_actor_user(mut self, user: UserId) -> Self {
        self.actor_user = Some(user);
        self
    }

    /// Names the device used, for each event that does not say.
    pub const fn with_actor_device(mut self, device: DeviceId) -> Self {
        self.actor_device = Some(device);
        self
    }

    /// Records `event` with this scope's details. See [`Logato::record`].
    pub fn record(&self, event: &AuditEvent) -> Result<(), LogatoError> {
        let mut event = event.clone();
        event.actor_user = event.actor_user.or(self.actor_user);
        event.actor_device = event.actor_device.or(self.actor_device);
        event.fill_attributes(&self.attributes);
        self.log.record(&event)
    }

    shorthands!(record -> ());
}

impl fmt::Debug for Logato {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logato")
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}
