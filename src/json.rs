//! Writes records as JSON lines in the Compact Log Event Format, which Seq and other tools read.

use core::fmt::{self, Write};

use crate::domain::{AttrValue, AuditSeverity};
use crate::query::AuditRecord;

const MS_PER_DAY: u64 = 86_400_000;

/// A quoted JSON string. Control characters are escaped, so it never spans two lines.
struct Quoted<T>(T);

impl<T: fmt::Display> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        write!(Escape(f), "{}", self.0)?;
        f.write_char('"')
    }
}

struct Escape<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl Write for Escape<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        text.chars().try_for_each(|c| match c {
            '"' | '\\' => write!(self.0, "\\{c}"),
            c if c.is_control() => write!(self.0, "\\u{:04x}", u32::from(c)),
            c => self.0.write_char(c),
        })
    }
}

/// Milliseconds since 1970 as an ISO 8601 time in UTC.
struct Timestamp(u64);

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (days, ms) = (self.0 / MS_PER_DAY, self.0 % MS_PER_DAY);
        // Years are counted from 1 March of year 0, which puts leap days last. The calendar
        // repeats every 146,097 days.
        let shifted = days + 719_468;
        let (era, day) = (shifted / 146_097, shifted % 146_097);
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let (month, next_year) = if month < 10 {
            (month + 3, 0)
        } else {
            (month - 9, 1)
        };
        write!(
            f,
            "{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
            era * 400 + year + next_year,
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1_000 % 60,
            ms % 1_000,
        )
    }
}

/// `Notice` and `Critical` have no exact match among the usual CLEF levels, so they keep their own
/// names. Tools may not highlight them.
const fn level(severity: AuditSeverity) -> &'static str {
    match severity {
        AuditSeverity::Debug => "Debug",
        AuditSeverity::Info => "Information",
        AuditSeverity::Notice => "Notice",
        AuditSeverity::Warning => "Warning",
        AuditSeverity::Critical => "Critical",
    }
}

impl AuditRecord {
    /// This record as one line of JSON in the Compact Log Event Format (CLEF), without a line
    /// break at the end.
    ///
    /// The action is the message. The event's attributes are grouped under `attributes`, so none
    /// can be mistaken for a field that Logato writes. A record that could not be decrypted has the
    /// message `<encrypted>`.
    ///
    /// The line is readable by anyone and nothing protects it from changes. `seq` and `hash`
    /// identify the entry in the log, which stays the proof.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        // Writing to a `String` cannot fail.
        let _ = self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) -> fmt::Result {
        let entry = &self.entry;
        let action = self.event.as_ref().map_or("<encrypted>", |e| &e.action);
        write!(
            out,
            r#"{{"@t":"{}","@l":"{}","@m":{},"log":"{}","seq":{},"hash":""#,
            Timestamp(entry.timestamp_ms),
            level(entry.severity),
            Quoted(action),
            entry.log_id,
            entry.seq,
        )?;
        for byte in entry.entry_hash {
            write!(out, "{byte:02x}")?;
        }
        write!(out, r#"","signer":"{}""#, entry.signer_key_id)?;
        let Some(event) = &self.event else {
            return out.write_char('}');
        };
        if let Some(trace) = event.trace_id {
            write!(out, r#","@tr":"{trace}""#)?;
        }
        // Not CLEF's `@sp` and `@ps`: tools expect 8 bytes there, and a `SpanId` has 16.
        if let Some(span) = event.span_id {
            write!(out, r#","span":"{span}""#)?;
        }
        if let Some(parent) = event.parent_span_id {
            write!(out, r#","parent_span":"{parent}""#)?;
        }
        if let Some(user) = event.actor_user {
            write!(out, r#","actor_user":"{user}""#)?;
        }
        if let Some(device) = event.actor_device {
            write!(out, r#","actor_device":"{device}""#)?;
        }
        if let Some(kind) = &event.target_kind {
            write!(out, r#","target_kind":{}"#, Quoted(kind))?;
        }
        if let Some(id) = &event.target_id {
            write!(out, r#","target_id":{}"#, Quoted(id))?;
        }
        out.push_str(r#","attributes":{"#);
        for (i, (key, value)) in event.attributes.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            write!(out, "{comma}{}:", Quoted(key))?;
            match value {
                AttrValue::Text(text) => write!(out, "{}", Quoted(text))?,
                AttrValue::Integer(_) | AttrValue::Bool(_) => write!(out, "{value}")?,
            }
        }
        out.write_str("}}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_character_survives_on_one_line() -> Result<(), serde_json::Error> {
        let all: String = ('\0'..=char::MAX).collect();
        let quoted = Quoted(&all).to_string();
        assert!(!quoted.chars().any(char::is_control));
        // Not `assert_eq`, which would print a million characters.
        let same = serde_json::from_str::<String>(&quoted)? == all;
        assert!(same);
        Ok(())
    }

    #[test]
    fn every_day_until_2401_has_the_right_date() {
        let (mut year, mut month, mut day) = (1970, 1, 1);
        let mut ms = 0;
        while year < 2401 {
            let expected = format!("{year:04}-{month:02}-{day:02}T00:00:00.000Z");
            assert_eq!(Timestamp(ms).to_string(), expected);
            ms += MS_PER_DAY;
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let days = match month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            day += 1;
            if day > days {
                (day, month) = (1, month + 1);
            }
            if month > 12 {
                (month, year) = (1, year + 1);
            }
        }
        assert_eq!(
            Timestamp(1_465_271_097_853).to_string(),
            "2016-06-07T03:44:57.853Z"
        );
        // An absurd clock gives an absurd year, not a crash.
        assert!(Timestamp(u64::MAX).to_string().ends_with('Z'));
    }
}
