//! Secret handling: versioned ChaCha20-Poly1305 encryption for credentials at
//! rest, redacted secret wrappers, and token generation/hashing.
//!
//! Encrypted blob format: `[key_version: u8][nonce: 12][ciphertext+tag]`.
//! AAD binds each record to its owner (e.g. `"<account_id>|google"`), so a
//! ciphertext copied to another row fails to decrypt.

use std::fmt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use sha2::{Digest, Sha256};

use crate::error::AppError;

pub const KEY_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// A secret string whose `Debug` output is always redacted. Deliberately not
/// `Serialize`; `Clone` is available because tokens must be handed to HTTP
/// builders, but every clone stays inside the process.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretText([redacted, len={}])", self.0.len())
    }
}

/// 32-byte master key for credential encryption. Redacted `Debug`.
pub struct MasterKey([u8; KEY_LEN]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterKey([redacted])")
    }
}

impl MasterKey {
    pub fn generate() -> Result<Self, AppError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| AppError::Crypto("rng failure"))?;
        Ok(Self(bytes))
    }

    pub fn from_base64(encoded: &str) -> Result<Self, AppError> {
        let bytes = B64
            .decode(encoded.trim())
            .map_err(|_| AppError::Crypto("secret key is not valid base64"))?;
        let key: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| AppError::Crypto("secret key must decode to 32 bytes"))?;
        Ok(Self(key))
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.0)
    }

    fn cipher(&self) -> Result<ChaCha20Poly1305, AppError> {
        let key = Key::try_from(&self.0[..]).map_err(|_| AppError::Crypto("invalid key length"))?;
        Ok(ChaCha20Poly1305::new(&key))
    }

    /// Encrypt `plaintext` bound to `aad`. Output carries version + nonce.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| AppError::Crypto("rng failure"))?;
        let ct = self
            .cipher()?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AppError::Crypto("encryption failed"))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(KEY_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, AppError> {
        let Some((&version, rest)) = blob.split_first() else {
            return Err(AppError::Crypto("empty ciphertext"));
        };
        if version != KEY_VERSION {
            return Err(AppError::Crypto("unsupported key version"));
        }
        if rest.len() < NONCE_LEN {
            return Err(AppError::Crypto("truncated ciphertext"));
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| AppError::Crypto("invalid nonce length"))?;
        self.cipher()?
            .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad })
            .map_err(|_| AppError::Crypto("decryption failed (wrong key or AAD)"))
    }

    /// Load the master key from `LUMEN_SECRET_KEY` if configured, else from the
    /// key file, creating it (0600) on first use.
    pub fn load_or_create(config_key: Option<&SecretText>, path: &Path) -> Result<Self, AppError> {
        if let Some(k) = config_key {
            return Self::from_base64(k.expose());
        }
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            return Self::from_base64(&raw);
        }
        let key = Self::generate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_secret_file(path, format!("{}\n", key.to_base64()).as_bytes())?;
        Ok(key)
    }
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// Random URL-safe token with `nbytes` of entropy (device tokens, codes).
pub fn random_token(nbytes: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; nbytes];
    getrandom::fill(&mut buf).map_err(|_| AppError::Crypto("rng failure"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// SHA-256 hex digest — how device tokens and pairing codes are stored.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality for token comparisons.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = MasterKey::generate().expect("key");
        let blob = key
            .encrypt(b"master-token-value", b"7|google")
            .expect("encrypt");
        assert_eq!(blob.first(), Some(&KEY_VERSION));
        let pt = key.decrypt(&blob, b"7|google").expect("decrypt");
        assert_eq!(pt, b"master-token-value");
    }

    #[test]
    fn wrong_aad_fails() {
        let key = MasterKey::generate().expect("key");
        let blob = key.encrypt(b"x", b"1|google").expect("encrypt");
        assert!(key.decrypt(&blob, b"2|google").is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = MasterKey::generate().expect("key");
        let mut blob = key.encrypt(b"x", b"aad").expect("encrypt");
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert!(key.decrypt(&blob, b"aad").is_err());
    }

    #[test]
    fn bad_version_and_truncation_fail() {
        let key = MasterKey::generate().expect("key");
        assert!(key.decrypt(&[], b"").is_err());
        assert!(key.decrypt(&[99, 1, 2, 3], b"").is_err());
        assert!(key.decrypt(&[KEY_VERSION, 1, 2], b"").is_err());
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = SecretText::new("super-secret-value");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super-secret"), "debug leaked: {dbg}");
        assert_eq!(s.len(), 18);
    }

    #[test]
    fn token_and_hash_shapes() {
        let t = random_token(32).expect("token");
        assert_eq!(t.len(), 43, "32 bytes url-safe no-pad is 43 chars");
        assert_eq!(sha256_hex(b"abc").len(), 64);
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
    }
}
