//! Secret handling: versioned ChaCha20-Poly1305 encryption for credentials at
//! rest, redacted secret wrappers, and token generation/hashing.
//!
//! Encrypted blob format: `[key_version: u8][nonce: 12][ciphertext+tag]`.
//! AAD binds each record to its owner (e.g. `"<account_id>|google"`), so a
//! ciphertext copied to another row fails to decrypt.

use std::convert::Infallible;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

use crate::error::AppError;

pub const KEY_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
/// Maximum size accepted for a master key file (a base64-encoded 32-byte key is
/// 44 ASCII bytes plus optional trailing whitespace).
const MAX_KEY_FILE_BYTES: usize = 1024;
const MAX_KEY_FILE_READ: u64 = 1025; // MAX_KEY_FILE_BYTES + 1

/// A secret string backed by [`secrecy::SecretString`], so its heap buffer is
/// zeroized on drop and its `Debug` output is always redacted without
/// disclosing the secret's length.
///
/// Zeroization overwrites this wrapper's buffer on drop, but cannot erase
/// copies already made before wrapping, OS swap, or core dumps — minimize
/// copies and keep secrets wrapped from ingress to sink.
///
/// Deliberately does not implement `Serialize`, `Display`, `PartialEq`, or
/// `Eq` (use [`Self::ct_eq`] for constant-time comparison). `Clone` is
/// available because tokens must be handed to HTTP builders; every clone is
/// also zeroized on drop.
///
/// ```compile_fail
/// use lumen_tv::crypto::SecretText;
/// let a = SecretText::new("token-a");
/// let b = SecretText::new("token-b");
/// let _ = a == b;
/// ```
#[derive(Clone)]
pub struct SecretText(SecretString);

impl SecretText {
    pub fn new(value: impl Into<String>) -> Self {
        Self(SecretString::from(value.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    pub fn len(&self) -> usize {
        self.0.expose_secret().len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }

    /// Constant-time equality over UTF-8 bytes.
    ///
    /// Note: `subtle::ConstantTimeEq` on variable-length slices checks length
    /// first, so differing lengths remain distinguishable via timing.
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(self.expose().as_bytes(), other.expose().as_bytes())
    }
}

impl FromStr for SecretText {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::new(s))
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([redacted])")
    }
}

/// 32-byte master key for credential encryption, backed by
/// [`secrecy::SecretBox`] so key bytes are zeroized on drop. Redacted `Debug`.
pub struct MasterKey(SecretBox<[u8; KEY_LEN]>);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([redacted])")
    }
}

impl MasterKey {
    pub fn generate() -> Result<Self, AppError> {
        let mut fill_res = Ok(());
        let key = SecretBox::init_with_mut(|bytes: &mut [u8; KEY_LEN]| {
            fill_res = getrandom::fill(bytes);
        });
        fill_res.map_err(|_| AppError::Crypto("rng failure"))?;
        Ok(Self(key))
    }

    pub fn from_base64(encoded: &str) -> Result<Self, AppError> {
        let decoded = SecretBox::new(Box::new(
            B64.decode(encoded.trim())
                .map_err(|_| AppError::Crypto("secret key is not valid base64"))?,
        ));
        let raw: &[u8; KEY_LEN] = decoded
            .expose_secret()
            .as_slice()
            .try_into()
            .map_err(|_| AppError::Crypto("secret key must decode to 32 bytes"))?;
        let key = SecretBox::init_with_mut(|bytes: &mut [u8; KEY_LEN]| {
            bytes.copy_from_slice(raw);
        });
        Ok(Self(key))
    }

    pub fn to_base64(&self) -> SecretText {
        SecretText::new(B64.encode(self.0.expose_secret()))
    }

    fn cipher(&self) -> Result<ChaCha20Poly1305, AppError> {
        let key = Key::try_from(&self.0.expose_secret()[..])
            .map_err(|_| AppError::Crypto("invalid key length"))?;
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

    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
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
        let plain = self
            .cipher()?
            .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad })
            .map_err(|_| AppError::Crypto("decryption failed (wrong key or AAD)"))?;
        Ok(Zeroizing::new(plain))
    }

    /// Derive an independent 32-byte HMAC-SHA256 subkey bound to `context`
    /// (domain separation so session cookies never reuse the AEAD key directly).
    pub fn derive_hmac_key(&self, context: &[u8]) -> HmacKey {
        let mut mac = match HmacSha256::new_from_slice(self.0.expose_secret()) {
            Ok(m) => m,
            // HMAC-SHA256 accepts keys of any length; this branch is
            // unreachable. Keep domain separation if it is ever reached:
            // hash master key together with `context`, never alone.
            Err(_) => {
                let mut hasher = Sha256::new();
                hasher.update(self.0.expose_secret());
                hasher.update(context);
                let derived = Zeroizing::new(<[u8; KEY_LEN]>::from(hasher.finalize()));
                return HmacKey(SecretBox::init_with_mut(|bytes: &mut [u8; KEY_LEN]| {
                    bytes.copy_from_slice(&*derived);
                }));
            }
        };
        mac.update(context);
        let derived = Zeroizing::new(<[u8; KEY_LEN]>::from(mac.finalize().into_bytes()));
        HmacKey(SecretBox::init_with_mut(|bytes: &mut [u8; KEY_LEN]| {
            bytes.copy_from_slice(&*derived);
        }))
    }

    /// Load the master key from `LUMEN_SECRET_KEY` if configured, else from the
    /// key file at `path`. Fails closed if the file is missing (never creates a
    /// key on disk).
    pub fn load(config_key: Option<&SecretText>, path: &Path) -> Result<Self, AppError> {
        if let Some(k) = config_key {
            return Self::from_base64(k.expose());
        }
        match try_read_key_file(path)? {
            Some(key) => Ok(key),
            None => Err(AppError::config(format!(
                "secret key not found at {} (run `lumen init` or set LUMEN_SECRET_KEY)",
                path.display()
            ))),
        }
    }

    /// Load the master key from `LUMEN_SECRET_KEY` if configured, else from the
    /// key file, atomically creating it (0600 on Unix) on first use. Intended
    /// only for `lumen init`; operational commands must use [`Self::load`].
    pub fn load_or_create(config_key: Option<&SecretText>, path: &Path) -> Result<Self, AppError> {
        if let Some(k) = config_key {
            return Self::from_base64(k.expose());
        }
        if let Some(key) = try_read_key_file(path)? {
            return Ok(key);
        }
        let key = Self::generate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = SecretText::new(format!("{}\n", key.to_base64().expose()));
        match write_secret_file(path, encoded.expose().as_bytes())? {
            WriteOutcome::Created => Ok(key),
            // Another process created the key first; read and return the winning key.
            WriteOutcome::AlreadyExists => Self::load(None, path),
        }
    }
}

enum WriteOutcome {
    Created,
    AlreadyExists,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // Best-effort cleanup of the temporary staging file.
        if let Err(err) = std::fs::remove_file(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %self.0.display(),
                error = %err,
                "failed removing temporary secret staging file"
            );
        }
    }
}

fn try_read_key_file(path: &Path) -> Result<Option<MasterKey>, AppError> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AppError::Io(err)),
    };
    let mut buf = Vec::new();
    file.take(MAX_KEY_FILE_READ).read_to_end(&mut buf)?;
    let buf = SecretBox::new(Box::new(buf));
    if buf.expose_secret().len() > MAX_KEY_FILE_BYTES {
        return Err(AppError::Crypto("secret key file is too large"));
    }
    let raw = std::str::from_utf8(buf.expose_secret())
        .map_err(|_| AppError::Crypto("secret key file is not valid UTF-8"))?;
    MasterKey::from_base64(raw).map(Some)
}

/// Atomically publish `bytes` to `path` with mode `0600` (on Unix) without
/// overwriting an existing file: stage to a `0600` temp file in the same
/// directory, enforce permissions on the open fd, `sync_all()`, and atomically
/// `hard_link` into place.
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<WriteOutcome, AppError> {
    write_secret_file_with_linker(path, bytes, |src, dst| std::fs::hard_link(src, dst))
}

fn write_secret_file_with_linker<F>(
    path: &Path,
    bytes: &[u8],
    hard_link: F,
) -> Result<WriteOutcome, AppError>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret.key");

    let (mut file, tmp_path) = {
        let mut attempt = 0u8;
        loop {
            let suffix = random_token(16)?;
            let candidate = dir.join(format!(".{file_name}.{}.tmp", suffix.expose()));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(f) => break (f, candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 4 => {
                    attempt += 1;
                }
                Err(err) => return Err(AppError::Io(err)),
            }
        }
    };
    let _cleanup = TempFileGuard(tmp_path.clone());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    match hard_link(&tmp_path, path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir_file) = std::fs::File::open(dir) {
                // Best-effort directory fsync so the new link entry is durable.
                if let Err(err) = dir_file.sync_all() {
                    tracing::debug!(
                        dir = %dir.display(),
                        error = %err,
                        "best-effort directory fsync failed"
                    );
                }
            }
            Ok(WriteOutcome::Created)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(WriteOutcome::AlreadyExists)
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            // Fallback for filesystems without hard-link support (e.g. vfat/exfat,
            // where Linux `link(2)` returns EPERM -> PermissionDenied).
            write_secret_file_direct(path, bytes)
        }
        Err(err) => Err(AppError::Io(err)),
    }
}

fn write_secret_file_direct(path: &Path, bytes: &[u8]) -> Result<WriteOutcome, AppError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(WriteOutcome::AlreadyExists);
        }
        Err(err) => return Err(AppError::Io(err)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(WriteOutcome::Created)
}

/// Random URL-safe token with `nbytes` of entropy (device tokens, codes).
/// Returned as [`SecretText`] so the raw token is zeroized on drop.
pub fn random_token(nbytes: usize) -> Result<SecretText, AppError> {
    let mut buf = vec![0u8; nbytes];
    getrandom::fill(&mut buf).map_err(|_| AppError::Crypto("rng failure"))?;
    let buf = SecretBox::new(Box::new(buf));
    Ok(SecretText::new(URL_SAFE_NO_PAD.encode(buf.expose_secret())))
}

/// SHA-256 hex digest — how device tokens and pairing codes are stored.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Returns `true` if `s` is a valid 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 32-byte HMAC-SHA256 key backed by [`secrecy::SecretBox`] (zeroized on drop,
/// redacted `Debug`). Used to sign expiring admin session cookies and perform
/// fixed-length constant-time password comparisons.
pub struct HmacKey(SecretBox<[u8; KEY_LEN]>);

impl fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacKey([redacted])")
    }
}

impl HmacKey {
    /// Generate a fresh random 32-byte HMAC key from the OS CSPRNG.
    pub fn generate() -> Result<Self, AppError> {
        let mut fill_res = Ok(());
        let key = SecretBox::init_with_mut(|bytes: &mut [u8; KEY_LEN]| {
            fill_res = getrandom::fill(bytes);
        });
        fill_res.map_err(|_| AppError::Crypto("rng failure"))?;
        Ok(Self(key))
    }

    /// Compute the 32-byte HMAC-SHA256 tag over `message`.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; KEY_LEN], AppError> {
        let mut mac = HmacSha256::new_from_slice(self.0.expose_secret())
            .map_err(|_| AppError::Crypto("invalid hmac key length"))?;
        mac.update(message);
        Ok(mac.finalize().into_bytes().into())
    }

    /// Verify `tag` against `message` in constant time.
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        let Ok(mut mac) = HmacSha256::new_from_slice(self.0.expose_secret()) else {
            return false;
        };
        mac.update(message);
        mac.verify_slice(tag).is_ok()
    }

    /// Constant-time comparison of two secrets via keyed fixed-length HMAC
    /// digests, avoiding even length leakage on variable-length passwords.
    pub fn verify_secret_text(&self, presented: &SecretText, expected: &SecretText) -> bool {
        let Ok(expected_tag) = self.sign(expected.expose().as_bytes()) else {
            return false;
        };
        self.verify(presented.expose().as_bytes(), &expected_tag)
    }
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
        assert_eq!(&*pt, b"master-token-value");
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
    fn secret_debug_is_redacted_without_length() {
        let value = "super-secret-value-12345";
        let s = SecretText::new(value);
        let dbg = format!("{s:?}");
        assert_eq!(dbg, "SecretText([redacted])");
        assert!(!dbg.contains("super-secret"), "debug leaked value: {dbg}");
        assert!(
            !dbg.contains(&value.len().to_string()),
            "debug leaked length: {dbg}"
        );
        assert_eq!(s.len(), value.len());
    }

    #[test]
    fn master_key_debug_is_redacted_without_value_or_length() {
        let key = MasterKey::generate().expect("key");
        let b64 = key.to_base64();
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "MasterKey([redacted])");
        assert!(
            !dbg.contains(b64.expose()),
            "debug leaked base64 key: {dbg}"
        );
        assert!(
            !dbg.contains(&KEY_LEN.to_string()),
            "debug leaked raw key length: {dbg}"
        );
        assert!(
            !dbg.contains(&b64.len().to_string()),
            "debug leaked base64 key length: {dbg}"
        );
        let b64_dbg = format!("{b64:?}");
        assert_eq!(b64_dbg, "SecretText([redacted])");
        assert!(!b64_dbg.contains(b64.expose()));
        assert!(!b64_dbg.contains(&b64.len().to_string()));
    }

    #[test]
    fn secret_ct_eq_and_from_str() {
        let a: SecretText = "token-alpha".parse().expect("infallible parse");
        let b = SecretText::new("token-alpha");
        let c = SecretText::new("token-bravo");
        let d = SecretText::new("short");
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        assert!(!a.ct_eq(&d));
    }

    #[test]
    fn token_and_hash_shapes() {
        let t = random_token(32).expect("token");
        assert_eq!(t.len(), 43, "32 bytes url-safe no-pad is 43 chars");
        let h = sha256_hex(b"abc");
        assert_eq!(h.len(), 64);
        assert!(is_sha256_hex(&h));
        assert!(!is_sha256_hex(&h.to_ascii_uppercase()));
        assert!(!is_sha256_hex(&h[..63]));
        assert!(!is_sha256_hex(&format!("{h}0")));
        assert!(!is_sha256_hex(&format!("g{}", &h[1..])));
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let mut raw = [0u8; 8];
            getrandom::fill(&mut raw).expect("rng");
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("lumen-crypto-test-{label}-{hex}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn load_fails_when_key_file_is_missing_and_creates_nothing() {
        let dir = TestDir::new("load-missing");
        let nested = dir.path().join("nested");
        let key_path = nested.join("secret.key");

        let err = MasterKey::load(None, &key_path).expect_err("missing key must fail closed");
        assert!(
            matches!(err, AppError::Config(_)),
            "expected config error, got {err:?}"
        );
        assert!(!key_path.exists(), "load must not create key file");
        assert!(!nested.exists(), "load must not create parent directory");
    }

    #[test]
    fn load_reads_existing_file_and_env_override() {
        let dir = TestDir::new("load-existing");
        let key_path = dir.path().join("secret.key");

        let created = MasterKey::load_or_create(None, &key_path).expect("create");
        let loaded = MasterKey::load(None, &key_path).expect("load");
        assert!(created.to_base64().ct_eq(&loaded.to_base64()));

        // Env override works even when the on-disk path does not exist and creates nothing.
        let env_key = MasterKey::generate().expect("env key");
        let env_secret = env_key.to_base64();
        let absent_path = dir.path().join("never-created/secret.key");
        let from_env = MasterKey::load(Some(&env_secret), &absent_path).expect("load from env");
        assert!(from_env.to_base64().ct_eq(&env_key.to_base64()));
        assert!(!absent_path.exists());
    }

    #[test]
    fn load_or_create_preserves_existing_file_without_overwriting() {
        let dir = TestDir::new("preserve-existing");
        let key_path = dir.path().join("secret.key");

        let original = MasterKey::generate().expect("original");
        std::fs::write(&key_path, format!("{}\n", original.to_base64().expose())).expect("seed");

        let loaded = MasterKey::load_or_create(None, &key_path).expect("load existing");
        assert!(loaded.to_base64().ct_eq(&original.to_base64()));
        let on_disk = std::fs::read_to_string(&key_path).expect("read");
        assert_eq!(on_disk.trim(), original.to_base64().expose());
    }

    #[test]
    fn load_or_create_creates_0600_file_and_leaves_no_temp_files() {
        let dir = TestDir::new("create-mode");
        let sub = dir.path().join("data");
        let key_path = sub.join("secret.key");

        let created = MasterKey::load_or_create(None, &key_path).expect("create");
        assert_eq!(
            std::fs::read_to_string(&key_path).expect("read").trim(),
            created.to_base64().expose()
        );

        let entries: Vec<_> = std::fs::read_dir(&sub)
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("secret.key")]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "secret.key must be 0600");
        }
    }

    #[test]
    fn load_or_create_rejects_corrupt_or_oversized_file_without_overwriting() {
        let dir = TestDir::new("corrupt-existing");
        let key_path = dir.path().join("secret.key");
        std::fs::write(&key_path, "not-valid-base64!!!").expect("write corrupt");

        let err = MasterKey::load_or_create(None, &key_path).expect_err("corrupt key must fail");
        assert!(matches!(err, AppError::Crypto(_)));
        assert_eq!(
            std::fs::read_to_string(&key_path).expect("read"),
            "not-valid-base64!!!"
        );

        let big_path = dir.path().join("big.key");
        std::fs::write(&big_path, vec![b'A'; MAX_KEY_FILE_BYTES + 16]).expect("write big");
        let err = MasterKey::load(None, &big_path).expect_err("oversized key must fail");
        assert!(matches!(err, AppError::Crypto(_)));
    }

    #[test]
    fn write_secret_file_returns_already_exists_without_overwriting() {
        let dir = TestDir::new("write-race");
        let key_path = dir.path().join("secret.key");
        std::fs::write(&key_path, b"original-key-bytes\n").expect("seed");

        let outcome =
            write_secret_file(&key_path, b"loser-key-bytes\n").expect("write_secret_file");
        assert!(matches!(outcome, WriteOutcome::AlreadyExists));
        assert_eq!(
            std::fs::read(&key_path).expect("read"),
            b"original-key-bytes\n"
        );
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("secret.key")]);
    }

    #[test]
    fn write_secret_file_falls_back_on_permission_denied_and_unsupported() {
        for (label, kind) in [
            ("eperm", std::io::ErrorKind::PermissionDenied),
            ("unsupported", std::io::ErrorKind::Unsupported),
        ] {
            let dir = TestDir::new(&format!("fallback-{label}"));
            let key_path = dir.path().join("secret.key");

            let outcome = write_secret_file_with_linker(&key_path, b"fat-key-bytes\n", |_, _| {
                Err(std::io::Error::new(kind, "no hard links"))
            })
            .expect("fallback must succeed");
            assert!(matches!(outcome, WriteOutcome::Created));
            assert_eq!(std::fs::read(&key_path).expect("read"), b"fat-key-bytes\n");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&key_path)
                    .expect("meta")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "fallback key must be 0600");
            }
            let entries: Vec<_> = std::fs::read_dir(dir.path())
                .expect("readdir")
                .map(|e| e.expect("entry").file_name())
                .collect();
            assert_eq!(entries, vec![std::ffi::OsString::from("secret.key")]);

            // Fallback must not overwrite an existing file.
            let second = write_secret_file_with_linker(&key_path, b"other-bytes\n", |_, _| {
                Err(std::io::Error::new(kind, "no hard links"))
            })
            .expect("existing file must yield AlreadyExists");
            assert!(matches!(second, WriteOutcome::AlreadyExists));
            assert_eq!(std::fs::read(&key_path).expect("read"), b"fat-key-bytes\n");
        }

        // Unrelated hard_link errors must still fail instead of falling back.
        let dir = TestDir::new("fallback-other-err");
        let key_path = dir.path().join("secret.key");
        let err = write_secret_file_with_linker(&key_path, b"bytes\n", |_, _| {
            Err(std::io::Error::other("unexpected link error"))
        })
        .err()
        .expect("unrelated link error must propagate");
        assert!(matches!(err, AppError::Io(_)));
        assert!(!key_path.exists());
    }

    #[test]
    fn load_or_create_concurrent_race_returns_single_consistent_key() {
        use std::sync::{Arc, Barrier};

        let dir = TestDir::new("concurrent-create");
        let key_path = Arc::new(dir.path().join("secret.key"));
        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));

        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let path = Arc::clone(&key_path);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    MasterKey::load_or_create(None, &path)
                        .expect("concurrent load_or_create must succeed")
                        .to_base64()
                })
            })
            .collect();

        let keys: Vec<SecretText> = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect();
        let on_disk = std::fs::read_to_string(key_path.as_ref())
            .expect("read")
            .trim()
            .to_string();
        for k in &keys {
            assert_eq!(
                k.expose(),
                &on_disk,
                "all racing callers must agree on winning key"
            );
        }
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("secret.key")]);
    }

    #[test]
    fn hmac_key_sign_verify_domain_separation_and_redaction() {
        let master = MasterKey::generate().expect("master");
        let k1 = master.derive_hmac_key(b"lumen-tv:admin-session:v1");
        let k2 = master.derive_hmac_key(b"lumen-tv:other-context:v1");

        let dbg = format!("{k1:?}");
        assert_eq!(dbg, "HmacKey([redacted])");

        let tag = k1.sign(b"payload").expect("sign");
        assert!(k1.verify(b"payload", &tag));
        assert!(!k1.verify(b"tampered", &tag));
        assert!(!k2.verify(b"payload", &tag), "domain separation must hold");

        let mut bad = tag;
        bad[0] ^= 0x01;
        assert!(!k1.verify(b"payload", &bad));
        assert!(!k1.verify(b"payload", &tag[..16]));

        let pw = SecretText::new("correct-horse-battery-staple");
        assert!(k1.verify_secret_text(&pw, &SecretText::new("correct-horse-battery-staple")));
        assert!(!k1.verify_secret_text(&SecretText::new("wrong"), &pw));
        assert!(!k1.verify_secret_text(&SecretText::new(""), &pw));
    }
}
