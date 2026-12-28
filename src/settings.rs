//! Settings that are safe to keep in a file, and how far they may go.

use std::path::PathBuf;

use crate::domain::{AuditEvent, AuditSeverity};
use crate::error::ScoreError;
use crate::retention::RetentionPolicy;

/// Where a log is kept and what it keeps, for [`Score::open_with`](crate::Score::open_with).
///
/// With the `serde` feature these can be read from JSON, TOML and similar files. An unknown or
/// misspelled setting is an error. Keys are never settings.
///
/// Whoever can edit the file can weaken the log, so give the file the same protection as the
/// application and set [`SettingsLimits`] in code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Settings {
    /// The database file. A relative path starts from the current folder.
    pub path: PathBuf,
    /// The log's name.
    pub name: String,
    /// Less severe events are not recorded. Everything is recorded by default.
    #[cfg_attr(feature = "serde", serde(default = "everything"))]
    pub minimum_severity: AuditSeverity,
    /// How to archive old entries. Nothing is archived or deleted by default.
    #[cfg_attr(feature = "serde", serde(default))]
    pub archive: Option<ArchiveSettings>,
}

/// How old entries are archived. The application still calls
/// [`Score::compact`](crate::Score::compact) with these when it suits.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ArchiveSettings {
    /// The folder that holds the archive files.
    pub folder: PathBuf,
    /// Entries stay in the database for this many days.
    pub min_hot_age_days: u32,
    /// Archives are deleted after this many days.
    pub max_retention_days: u32,
}

impl ArchiveSettings {
    /// The matching policy. Everything else keeps its default.
    #[must_use]
    pub const fn policy(&self) -> RetentionPolicy {
        RetentionPolicy::builder()
            .min_hot_age_days(self.min_hot_age_days)
            .max_retention_days(self.max_retention_days)
            .build()
    }
}

/// How far [`Settings`] may weaken a log. Set this in code, never from the same file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsLimits {
    /// The highest `minimum_severity` allowed. `Info` by default, so a file can leave out only
    /// `Debug` events.
    pub highest_minimum_severity: AuditSeverity,
    /// The lowest `max_retention_days` allowed. 365 by default.
    pub least_retention_days: u32,
}

impl Default for SettingsLimits {
    fn default() -> Self {
        Self {
            highest_minimum_severity: AuditSeverity::Info,
            least_retention_days: 365,
        }
    }
}

#[cfg(feature = "serde")]
const fn everything() -> AuditSeverity {
    AuditSeverity::Debug
}

impl Settings {
    /// Records everything in the log called `name` at `path`, and archives nothing.
    pub fn new(path: impl Into<PathBuf>, name: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            minimum_severity: AuditSeverity::Debug,
            archive: None,
        }
    }

    pub(crate) fn check(&self, limits: SettingsLimits) -> Result<(), ScoreError> {
        let refuse = |why: String| Err(ScoreError::Config(why));
        if self.name.is_empty() {
            return refuse("the log's name is empty".to_owned());
        }
        if self.minimum_severity > limits.highest_minimum_severity {
            return refuse(format!(
                "minimum_severity may be at most {:?}",
                limits.highest_minimum_severity
            ));
        }
        if let Some(archive) = &self.archive {
            if archive.folder.as_os_str().is_empty() {
                return refuse("the archive folder is empty".to_owned());
            }
            if archive.max_retention_days < limits.least_retention_days {
                return refuse(format!(
                    "max_retention_days must be at least {}",
                    limits.least_retention_days
                ));
            }
        }
        Ok(())
    }

    /// Severe enough that the settings themselves cannot leave it out.
    pub(crate) fn event(&self) -> AuditEvent {
        let severity = self.minimum_severity.max(AuditSeverity::Notice);
        let event = AuditEvent::new(severity, "score.settings")
            .with_attr("path", self.path.to_string_lossy())
            .with_attr("minimum_severity", format!("{:?}", self.minimum_severity));
        let Some(archive) = &self.archive else {
            return event;
        };
        event
            .with_attr("archive.folder", archive.folder.to_string_lossy())
            .with_attr(
                "archive.min_hot_age_days",
                archive.min_hot_age_days.to_string(),
            )
            .with_attr(
                "archive.max_retention_days",
                archive.max_retention_days.to_string(),
            )
    }
}
