//! Identifiers used by the log.

use core::fmt;

use crate::error::LogatoError;

fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

fn parse_hex<const N: usize>(hex: &str) -> Result<[u8; N], LogatoError> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if pairs.len() != N || !rest.is_empty() {
        return Err(LogatoError::InvalidEncoding);
    }
    let digit = |b: u8| (b as char).to_digit(16).ok_or(LogatoError::InvalidEncoding);
    let mut out = [0u8; N];
    for (slot, [high, low]) in out.iter_mut().zip(pairs) {
        *slot = u8::try_from(digit(*high)? << 4 | digit(*low)?)
            .map_err(|_| LogatoError::InvalidEncoding)?;
    }
    Ok(out)
}

macro_rules! define_id {
    ($name:ident, $len:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Creates an identifier from its raw bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Returns the raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Parses the hexadecimal form that `Display` writes.
            pub fn from_hex(hex: &str) -> Result<Self, LogatoError> {
                parse_hex(hex).map(Self)
            }

            /// Returns `true` if every byte is zero.
            pub fn is_nil(&self) -> bool {
                self.0 == [0; $len]
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_hex(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }
    };
}

define_id!(
    LogId,
    32,
    "Identifies one log. Entries of different logs can share a store and never mix."
);
define_id!(
    UserId,
    16,
    "The user who acted. Any 16 bytes, such as a UUID."
);
define_id!(
    DeviceId,
    16,
    "The device that acted. Any 16 bytes, such as a UUID."
);
define_id!(
    KeyId,
    16,
    "Public fingerprint of a signing or encryption key."
);
define_id!(
    TraceId,
    16,
    "Links the events of one job, request or session."
);
define_id!(SpanId, 16, "Identifies one step within a trace.");

impl LogId {
    /// The identifier for a log name. The same name always gives the same identifier.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self(blake3::derive_key("logato.v1.log-name", name.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_anything_else() -> Result<(), LogatoError> {
        let id = UserId::from_bytes(*b"\x00\x01\x7f\x80\xffabcdefghijk");
        assert_eq!(id.to_string().len(), 32);
        assert_eq!(UserId::from_hex(&id.to_string())?, id);
        assert_eq!(UserId::from_hex(&id.to_string().to_uppercase())?, id);
        for bad in [
            "",
            "00",
            &"0".repeat(31),
            &"0".repeat(33),
            &"g".repeat(32),
            &"é".repeat(16),
        ] {
            assert_eq!(UserId::from_hex(bad), Err(LogatoError::InvalidEncoding));
        }
        Ok(())
    }

    #[test]
    fn log_names_are_stable_and_distinct() {
        assert_eq!(LogId::named("shop"), LogId::named("shop"));
        assert_ne!(LogId::named("shop"), LogId::named("Shop"));
        assert!(!LogId::named("").is_nil());
    }
}
