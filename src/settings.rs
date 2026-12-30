//! Settings that are safe to keep in a file, and how far they may go.

use std::path::PathBuf;

use crate::domain::{AuditEvent, AuditSeverity};
use crate::error::LogatoError;
use crate::retention::RetentionPolicy;

/// Where a log is kept and what it keeps, for [`Logato::open_with`](crate::Logato::open_with).
///
/// With the `serde` feature these can be read from JSON, TOML and similar files. An unknown or
/// misspelled setting is an error. Keys are never settings.
///
/// Whoever can edit the file can weaken the log, so give the file the same protection as the
/// application and set [`SettingsLimits`] in code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The database file. A relative path starts from the current folder.
    pub path: PathBuf,
    /// The log's name.
    pub name: String,
    /// Less severe events are not recorded. Everything is recorded by default.
    pub minimum_severity: AuditSeverity,
    /// How to archive old entries. Nothing is archived or deleted by default.
    pub archive: Option<ArchiveSettings>,
}

/// How old entries are archived. The application still calls
/// [`Logato::compact`](crate::Logato::compact) with these when it suits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSettings {
    /// The folder that holds the archive files. No limit applies to it, so replace it in code if whoever
    /// can edit the settings must not decide where the entries go.
    pub folder: PathBuf,
    /// Entries stay in the database for this many days, at least 1.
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

    pub(crate) fn check(&self, limits: SettingsLimits) -> Result<(), LogatoError> {
        let refuse = |why: String| Err(LogatoError::Config(why));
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
            if archive.min_hot_age_days == 0 {
                return refuse("min_hot_age_days must be at least 1".to_owned());
            }
            if archive.max_retention_days < archive.min_hot_age_days {
                return refuse("max_retention_days is less than min_hot_age_days".to_owned());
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
        let event = AuditEvent::new(severity, "logato.settings")
            .with_attr("path", self.path.to_string_lossy())
            .with_attr("minimum_severity", format!("{:?}", self.minimum_severity));
        let Some(archive) = &self.archive else {
            return event;
        };
        event
            .with_attr("archive.folder", archive.folder.to_string_lossy())
            .with_attr("archive.min_hot_age_days", archive.min_hot_age_days)
            .with_attr("archive.max_retention_days", archive.max_retention_days)
    }
}

/// Written by hand so that the feature does not need the packages that `derive` brings in.
#[cfg(feature = "serde")]
mod read {
    use core::fmt;

    use serde_core::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};

    use super::{ArchiveSettings, AuditSeverity, Settings};

    /// Reads one value and refuses a second one for the same field.
    fn once<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
        map: &mut A,
        field: &'static str,
        slot: &mut Option<T>,
    ) -> Result<(), A::Error> {
        if slot.replace(map.next_value()?).is_some() {
            return Err(A::Error::duplicate_field(field));
        }
        Ok(())
    }

    impl<'de> Deserialize<'de> for AuditSeverity {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            const NAMES: &[&str] = &["debug", "info", "notice", "warning", "critical"];
            match String::deserialize(deserializer)?.as_str() {
                "debug" => Ok(Self::Debug),
                "info" => Ok(Self::Info),
                "notice" => Ok(Self::Notice),
                "warning" => Ok(Self::Warning),
                "critical" => Ok(Self::Critical),
                other => Err(D::Error::unknown_variant(other, NAMES)),
            }
        }
    }

    impl<'de> Deserialize<'de> for Settings {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            const FIELDS: &[&str] = &["path", "name", "minimum_severity", "archive"];
            struct Fields;
            impl<'de> Visitor<'de> for Fields {
                type Value = Settings;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("log settings")
                }

                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Settings, A::Error> {
                    let (mut path, mut name, mut severity, mut archive) = (None, None, None, None);
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "path" => once(&mut map, "path", &mut path)?,
                            "name" => once(&mut map, "name", &mut name)?,
                            "minimum_severity" => {
                                once(&mut map, "minimum_severity", &mut severity)?;
                            }
                            "archive" => once(&mut map, "archive", &mut archive)?,
                            other => return Err(A::Error::unknown_field(other, FIELDS)),
                        }
                    }
                    Ok(Settings {
                        path: path.ok_or_else(|| A::Error::missing_field("path"))?,
                        name: name.ok_or_else(|| A::Error::missing_field("name"))?,
                        minimum_severity: severity.unwrap_or(AuditSeverity::Debug),
                        archive: archive.flatten(),
                    })
                }
            }
            deserializer.deserialize_struct("Settings", FIELDS, Fields)
        }
    }

    impl<'de> Deserialize<'de> for ArchiveSettings {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            const FIELDS: &[&str] = &["folder", "min_hot_age_days", "max_retention_days"];
            struct Fields;
            impl<'de> Visitor<'de> for Fields {
                type Value = ArchiveSettings;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("archive settings")
                }

                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<ArchiveSettings, A::Error> {
                    let (mut folder, mut hot, mut kept) = (None, None, None);
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "folder" => once(&mut map, "folder", &mut folder)?,
                            "min_hot_age_days" => once(&mut map, "min_hot_age_days", &mut hot)?,
                            "max_retention_days" => {
                                once(&mut map, "max_retention_days", &mut kept)?;
                            }
                            other => return Err(A::Error::unknown_field(other, FIELDS)),
                        }
                    }
                    Ok(ArchiveSettings {
                        folder: folder.ok_or_else(|| A::Error::missing_field("folder"))?,
                        min_hot_age_days: hot
                            .ok_or_else(|| A::Error::missing_field("min_hot_age_days"))?,
                        max_retention_days: kept
                            .ok_or_else(|| A::Error::missing_field("max_retention_days"))?,
                    })
                }
            }
            deserializer.deserialize_struct("ArchiveSettings", FIELDS, Fields)
        }
    }
}
