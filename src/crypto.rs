//! Keys and payload encryption. The only module that uses the cryptography crates, apart from
//! [`LogId::named`].
//!
//! `BLAKE3` hashes, `Ed25519` signatures and `XChaCha20-Poly1305` encryption.

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::LogatoError;
use crate::id::{KeyId, LogId};

const KEY_ID_CONTEXT: &str = "logato.v1.key-id";
const PAYLOAD_KEY_CONTEXT: &str = "logato.v1.payload-key";
const NONCE_LEN: usize = 24;
/// Key ID, nonce and key check in front of the ciphertext.
const HEADER_LEN: usize = 16 + NONCE_LEN + 32;
/// Payloads are padded to a multiple of this, so storage sees only a rough size.
const BUCKET: usize = 256;

pub fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Constant-time comparison.
pub fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from_bytes(*a) == blake3::Hash::from_bytes(*b)
}

pub fn random<const N: usize>() -> Result<[u8; N], LogatoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)
        .map_err(|_| LogatoError::Crypto("the system has no secure random numbers"))?;
    Ok(out)
}

fn key_id(kind: &str, material: &[u8; 32]) -> KeyId {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(KEY_ID_CONTEXT));
    hasher.update(kind.as_bytes()).update(&[0]).update(material);
    let mut id = [0u8; 16];
    Zeroizing::new(hasher.finalize_xof()).fill(&mut id);
    KeyId::from_bytes(id)
}

/// Private key that signs entries. Wiped from memory when dropped.
#[derive(Clone)]
pub struct SigningKey {
    seed: Zeroizing<[u8; 32]>,
    // Wipes itself.
    secret: ed25519_compact::SecretKey,
    public: VerifyingKey,
}

impl SigningKey {
    /// Creates a new random key.
    pub fn generate() -> Result<Self, LogatoError> {
        Self::from_seed(*Zeroizing::new(random()?))
    }

    /// Restores a key from its 32-byte seed. All zeros is an error: it is not a key, but an empty
    /// record in a secret store.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, LogatoError> {
        let seed = Zeroizing::new(seed);
        if *seed == [0; 32] {
            return Err(LogatoError::Crypto("the signing key is empty"));
        }
        let pair = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
        Ok(Self {
            seed,
            public: VerifyingKey(*pair.pk),
            secret: pair.sk,
        })
    }

    /// The secret seed, for keeping in a secret store.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The matching public key.
    pub const fn verifying_key(&self) -> VerifyingKey {
        self.public
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        *self.secret.sign(message, None)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.public.key_id())
    }
}

/// Public key that checks entries signed by a [`SigningKey`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey([u8; 32]);

impl VerifyingKey {
    /// Restores a key from its raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// This key's public fingerprint.
    pub fn key_id(&self) -> KeyId {
        key_id("signing", &self.0)
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), LogatoError> {
        ed25519_compact::PublicKey::new(self.0)
            .verify(message, &ed25519_compact::Signature::new(*signature))
            .map_err(|_| LogatoError::Crypto("the signature does not match"))
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", self.key_id())
    }
}

/// Secret key that encrypts what an entry says. Wiped from memory when dropped.
#[derive(Clone)]
pub struct EncryptionKey {
    secret: Zeroizing<[u8; 32]>,
    id: KeyId,
}

impl EncryptionKey {
    /// Creates a new random key.
    pub fn generate() -> Result<Self, LogatoError> {
        Ok(Self::from_bytes(*Zeroizing::new(random()?)))
    }

    /// Restores a key from its raw bytes. Use 32 random bytes, never a password.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let secret = Zeroizing::new(bytes);
        let id = key_id("encryption", &secret);
        Self { secret, id }
    }

    /// The secret bytes, for keeping in a secret store.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// This key's public fingerprint.
    pub const fn key_id(&self) -> KeyId {
        self.id
    }

    /// The key for one payload and a check value. The check ties the payload to this key, so no
    /// payload opens under two different keys.
    fn payload_key(&self, nonce: &[u8; NONCE_LEN]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(PAYLOAD_KEY_CONTEXT));
        hasher.update(&*self.secret).update(nonce);
        let mut reader = Zeroizing::new(hasher.finalize_xof());
        let (mut key, mut check) = (Zeroizing::new([0u8; 32]), [0u8; 32]);
        reader.fill(&mut *key);
        reader.fill(&mut check);
        (key, check)
    }

    /// Encrypts `plain` for entry `seq` of `log`. It opens nowhere else.
    pub(crate) fn seal(&self, log: LogId, seq: u64, plain: &[u8]) -> Result<Vec<u8>, LogatoError> {
        let len = u32::try_from(plain.len()).map_err(|_| LogatoError::InvalidEncoding)?;
        let used = plain
            .len()
            .checked_add(4)
            .ok_or(LogatoError::InvalidEncoding)?;
        let size = used
            .checked_next_multiple_of(BUCKET)
            .ok_or(LogatoError::InvalidEncoding)?;
        let mut padded = Zeroizing::new(vec![0u8; size]);
        padded[..4].copy_from_slice(&len.to_be_bytes());
        padded[4..used].copy_from_slice(plain);

        let nonce = random::<NONCE_LEN>()?;
        let (key, check) = self.payload_key(&nonce);
        let sealed = XChaCha20Poly1305::new((&*key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &place(log, seq),
                },
            )
            .map_err(|_| LogatoError::Crypto("encryption failed"))?;
        let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
        out.extend_from_slice(self.key_id().as_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&check);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    pub(crate) fn open(
        &self,
        log: LogId,
        seq: u64,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LogatoError> {
        const FAILED: LogatoError = LogatoError::Crypto("wrong key or damaged payload");
        let (id, rest) = sealed.split_first_chunk::<16>().ok_or(FAILED)?;
        let (nonce, rest) = rest.split_first_chunk::<NONCE_LEN>().ok_or(FAILED)?;
        let (check, body) = rest.split_first_chunk::<32>().ok_or(FAILED)?;
        let (key, expected) = self.payload_key(nonce);
        if id != self.key_id().as_bytes() || !same(check, &expected) {
            return Err(FAILED);
        }
        let mut padded = Zeroizing::new(
            XChaCha20Poly1305::new((&*key).into())
                .decrypt(
                    &XNonce::from(*nonce),
                    Payload {
                        msg: body,
                        aad: &place(log, seq),
                    },
                )
                .map_err(|_| FAILED)?,
        );
        let len = padded.first_chunk::<4>().ok_or(FAILED)?;
        let end = usize::try_from(u32::from_be_bytes(*len))
            .ok()
            .and_then(|len| len.checked_add(4))
            .filter(|end| *end <= padded.len())
            .ok_or(FAILED)?;
        if padded.len() != end.next_multiple_of(BUCKET) || padded[end..].iter().any(|b| *b != 0) {
            return Err(FAILED);
        }
        padded.truncate(end);
        Ok(Zeroizing::new(padded[4..].to_vec()))
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncryptionKey({})", self.key_id())
    }
}

/// Binds a payload to its place, so it cannot be moved to another entry or log.
fn place(log: LogId, seq: u64) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(log.as_bytes());
    out[32..].copy_from_slice(&seq.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_open_only_with_their_key_and_in_their_place() -> Result<(), LogatoError> {
        let (key, log) = (EncryptionKey::generate()?, LogId::named("a"));
        for len in [0, 1, 251, 252, 253, 5000] {
            let plain = vec![7u8; len];
            let sealed = key.seal(log, 3, &plain)?;
            assert_eq!((sealed.len() - HEADER_LEN - 16) % BUCKET, 0);
            assert_eq!(*key.open(log, 3, &sealed)?, plain);
            assert!(key.open(log, 4, &sealed).is_err());
            assert!(key.open(LogId::named("b"), 3, &sealed).is_err());
            assert!(EncryptionKey::generate()?.open(log, 3, &sealed).is_err());
        }
        let sealed = key.seal(log, 3, b"secret")?;
        for at in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            assert!(key.open(log, 3, &damaged).is_err(), "byte {at}");
            assert!(key.open(log, 3, &sealed[..at]).is_err(), "length {at}");
        }
        Ok(())
    }

    /// RFC 8032, test 1.
    #[test]
    fn signatures_match_the_published_vector() -> Result<(), LogatoError> {
        let hex = |s: &str| LogId::from_hex(s).map(|id| *id.as_bytes());
        let key = SigningKey::from_seed(hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )?)?;
        assert_eq!(
            *key.verifying_key().as_bytes(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?
        );
        let signature = key.sign(b"");
        assert_eq!(
            signature[..32],
            hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155")?
        );
        key.verifying_key().verify(b"", &signature)?;
        assert!(key.verifying_key().verify(b"x", &signature).is_err());
        Ok(())
    }

    #[test]
    fn debug_output_hides_secrets() -> Result<(), LogatoError> {
        let signing = format!("{:?}", SigningKey::from_seed([0xab; 32])?);
        let encryption = format!("{:?}", EncryptionKey::from_bytes([0xab; 32]));
        assert!(!signing.contains("abab") && !encryption.contains("abab"));
        assert!(!signing.contains("171, 171") && !encryption.contains("171, 171"));
        Ok(())
    }
}
