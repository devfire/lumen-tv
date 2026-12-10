//! Device and device-code pairing persistence.
//!
//! Security model (PLAN.md §Auth model):
//! - Pairing codes and device tokens are never persisted in plaintext: only
//!   their SHA-256 hex digests live in SQLite.
//! - The plaintext device token is minted **only** when the TV polls with its
//!   secret `device_code` after approval, and the pairing row is deleted in
//!   the same transaction (single-use claim). Between approval and claim the
//!   device row holds an unclaimable `"pending:<random>"` placeholder hash so
//!   no bearer token can match it.
//! - Failed `user_code` guesses increment `attempts` on all active unapproved
//!   pairings; once a pairing reaches [`PAIRING_MAX_ATTEMPTS`] (5), it is
//!   locked out permanently.

use sqlx::Row;

use crate::crypto::{SecretText, constant_time_eq, is_sha256_hex, random_token, sha256_hex};
use crate::db::accounts::AccountStatus;
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

use super::{Db, rollback_tx};

/// Default pairing lifetime: 10 minutes.
pub const PAIRING_TTL_SECS: u64 = 600;
pub const PAIRING_TTL_MS: i64 = PAIRING_TTL_SECS.cast_signed() * 1_000;
/// Recommended minimum polling interval for TV clients.
pub const PAIRING_POLL_INTERVAL_SECS: u64 = 5;
/// Maximum failed `user_code` attempts before a pairing is locked.
pub const PAIRING_MAX_ATTEMPTS: i64 = 5;
/// Cap on simultaneous unapproved pairings in SQLite.
pub const PAIRING_MAX_ACTIVE: i64 = 64;
/// Throttle `devices.last_seen` writes to once per minute.
const LAST_SEEN_THROTTLE_MS: i64 = 60_000;
/// Default device display name when none is supplied at approval time.
const DEFAULT_DEVICE_NAME: &str = "Lumen TV";
/// Maximum UTF-8 scalar length for a device name.
const MAX_DEVICE_NAME_CHARS: usize = 80;
/// Sentinel prefix for `devices.token_hash` on approved-but-unclaimed pairings.
const PENDING_TOKEN_PREFIX: &str = "pending:";

/// 31-symbol unambiguous alphabet (no `0`/`O`, no `1`/`I`/`L`).
/// Sampled with rejection (`byte < 248`, since `31 * 8 = 248`) for zero bias.
const USER_CODE_ALPHABET: &[u8; 31] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const USER_CODE_LEN: usize = 8;
const USER_CODE_REJECTION_LIMIT: u8 = 248; // 31 * 8

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: i64,
    pub name: String,
    pub slideshow_seed: u64,
    pub created_at: i64,
    pub last_seen: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAccountSummary {
    pub id: i64,
    pub provider: ProviderKind,
    pub email: Option<String>,
    pub status: AccountStatus,
}

/// Summary of a paired TV device for the web admin status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDashboardRow {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    pub account_count: i64,
}

/// Newly created pairing secrets handed back to the TV on `POST /v1/pair`.
#[derive(Debug)]
pub struct StartedPairing {
    pub device_code: SecretText,
    /// Human-readable `XXXX-XXXX` code shown on the TV screen.
    pub user_code: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub enum PollOutcome {
    Pending,
    Approved {
        device_id: i64,
        device_name: String,
        device_token: SecretText,
    },
}

/// Generate an 8-character unambiguous user code formatted as `XXXX-XXXX`.
pub fn generate_user_code() -> AppResult<String> {
    let mut out = String::with_capacity(USER_CODE_LEN + 1);
    let mut count = 0usize;
    let mut buf = [0u8; 16];
    while count < USER_CODE_LEN {
        getrandom::fill(&mut buf).map_err(|_| AppError::Crypto("rng failure"))?;
        for byte in buf {
            if byte >= USER_CODE_REJECTION_LIMIT {
                continue;
            }
            if count == 4 {
                out.push('-');
            }
            let idx = usize::from(byte % 31);
            let ch = USER_CODE_ALPHABET
                .get(idx)
                .copied()
                .ok_or(AppError::Crypto("user code alphabet index out of range"))?;
            out.push(char::from(ch));
            count += 1;
            if count == USER_CODE_LEN {
                break;
            }
        }
    }
    Ok(out)
}

/// Normalize user input for `user_code` lookup: strip ASCII whitespace and
/// hyphens, uppercase ASCII, and require exact length 8 over the unambiguous
/// alphabet.
pub fn normalize_user_code(input: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(USER_CODE_LEN);
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'-' {
            continue;
        }
        let up = b.to_ascii_uppercase();
        if !USER_CODE_ALPHABET.contains(&up) {
            return None;
        }
        if cleaned.len() >= USER_CODE_LEN {
            return None;
        }
        cleaned.push(char::from(up));
    }
    (cleaned.len() == USER_CODE_LEN).then_some(cleaned)
}

fn generate_slideshow_seed() -> AppResult<u64> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| AppError::Crypto("rng failure"))?;
    Ok(u64::from_le_bytes(raw))
}

fn sanitize_device_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return DEFAULT_DEVICE_NAME.to_string();
    }
    trimmed.chars().take(MAX_DEVICE_NAME_CHARS).collect()
}

fn device_from_row(row: &sqlx::sqlite::SqliteRow) -> AppResult<Device> {
    let seed_signed: i64 = row.try_get("slideshow_seed")?;
    Ok(Device {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        slideshow_seed: seed_signed.cast_unsigned(),
        created_at: row.try_get("created_at")?,
        last_seen: row.try_get("last_seen")?,
    })
}

async fn insert_device_accounts(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    device_id: i64,
    account_ids: &[i64],
) -> AppResult<()> {
    for &account_id in account_ids {
        // Target only the composite primary key so duplicate account_ids are
        // deduplicated without suppressing other constraint errors.
        sqlx::query(
            "INSERT INTO device_accounts (device_id, account_id) \
             VALUES (?, ?) \
             ON CONFLICT (device_id, account_id) DO NOTHING",
        )
        .bind(device_id)
        .bind(account_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

impl Db {
    /// Start a new device-code pairing, purging expired rows and enforcing
    /// [`PAIRING_MAX_ACTIVE`]. Only SHA-256 hashes of both codes are stored.
    pub async fn start_pairing(&self, now_ms: i64, ttl_ms: i64) -> AppResult<StartedPairing> {
        let device_code_raw = random_token(32)?;
        let user_code = generate_user_code()?;
        let normalized_user = normalize_user_code(&user_code)
            .ok_or(AppError::Crypto("generated invalid user code"))?;
        let device_code_hash = sha256_hex(device_code_raw.expose().as_bytes());
        let user_code_hash = sha256_hex(normalized_user.as_bytes());
        let expires_at = now_ms.saturating_add(ttl_ms);

        let mut tx = self.begin_immediate().await?;
        sqlx::query("DELETE FROM pairings WHERE expires_at <= ?")
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
        // Remove unclaimed `"pending:..."` device rows whose pairing has
        // expired or is no longer present; `device_accounts` cascades via FK.
        sqlx::query(
            "DELETE FROM devices \
             WHERE token_hash LIKE 'pending:%' \
               AND NOT EXISTS ( \
                   SELECT 1 FROM pairings p \
                   WHERE p.approved_device_id = devices.id \
               )",
        )
        .execute(&mut *tx)
        .await?;

        let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairings")
            .fetch_one(&mut *tx)
            .await?;
        if active >= PAIRING_MAX_ACTIVE {
            tx.commit().await?;
            return Err(AppError::RateLimited {
                retry_after_secs: PAIRING_POLL_INTERVAL_SECS,
            });
        }

        sqlx::query(
            "INSERT INTO pairings \
             (device_code_hash, user_code_hash, attempts, expires_at, approved_device_id, created_at) \
             VALUES (?, ?, 0, ?, NULL, ?)",
        )
        .bind(&device_code_hash)
        .bind(&user_code_hash)
        .bind(expires_at)
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(StartedPairing {
            device_code: device_code_raw,
            user_code,
            expires_at,
        })
    }

    /// Approve a pending pairing by its human-entered `user_code`, creating a
    /// device record linked to `account_ids`.
    ///
    /// Every bad guess increments `attempts` on all active unapproved pairings
    /// so brute-forcing locks out open pairings after [`PAIRING_MAX_ATTEMPTS`].
    pub async fn approve_pairing(
        &self,
        user_code: &str,
        device_name: &str,
        account_ids: &[i64],
        now_ms: i64,
    ) -> AppResult<Device> {
        let normalized = normalize_user_code(user_code);
        let mut tx = self.begin_immediate().await?;

        let row = match normalized.as_deref() {
            Some(code) => {
                let hash = sha256_hex(code.as_bytes());
                sqlx::query(
                    "SELECT device_code_hash, attempts, expires_at, approved_device_id \
                     FROM pairings WHERE user_code_hash = ?",
                )
                .bind(&hash)
                .fetch_optional(&mut *tx)
                .await?
            }
            None => None,
        };

        let Some(row) = row else {
            // Invalid user_code: count as an attempt against all active
            // unapproved pairings so brute force locks them out after 5 tries.
            sqlx::query(
                "UPDATE pairings SET attempts = attempts + 1 \
                 WHERE approved_device_id IS NULL AND expires_at > ?",
            )
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(AppError::NotFound);
        };

        let device_code_hash: String = row.try_get("device_code_hash")?;
        let attempts: i64 = row.try_get("attempts")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        let approved_device_id: Option<i64> = row.try_get("approved_device_id")?;

        if approved_device_id.is_some() {
            rollback_tx(tx).await;
            return Err(AppError::PairingAlreadyApproved);
        }
        if expires_at <= now_ms {
            rollback_tx(tx).await;
            return Err(AppError::PairingExpired);
        }
        if attempts >= PAIRING_MAX_ATTEMPTS {
            rollback_tx(tx).await;
            return Err(AppError::PairingLocked);
        }

        let seed = generate_slideshow_seed()?;
        let name = sanitize_device_name(device_name);
        // Unclaimable sentinel hash until the TV claims its real token via
        // `poll_pairing` (never matches any 64-hex SHA-256 digest).
        let placeholder_hash = format!("{PENDING_TOKEN_PREFIX}{}", random_token(32)?.expose());

        let device_id = sqlx::query(
            "INSERT INTO devices (name, token_hash, slideshow_seed, created_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(&name)
        .bind(&placeholder_hash)
        .bind(seed.cast_signed())
        .bind(now_ms)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();

        insert_device_accounts(&mut tx, device_id, account_ids).await?;

        let updated = sqlx::query(
            "UPDATE pairings SET approved_device_id = ? \
             WHERE device_code_hash = ? AND approved_device_id IS NULL",
        )
        .bind(device_id)
        .bind(&device_code_hash)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            rollback_tx(tx).await;
            return Err(AppError::PairingAlreadyApproved);
        }

        tx.commit().await?;

        Ok(Device {
            id: device_id,
            name,
            slideshow_seed: seed,
            created_at: now_ms,
            last_seen: None,
        })
    }

    /// Poll a pairing by the SHA-256 hex digest of its `device_code`.
    ///
    /// When approved, mints a fresh 32-byte device token, stores its SHA-256
    /// hash on the device row, and deletes the pairing row atomically
    /// (single-use claim).
    pub async fn poll_pairing(
        &self,
        device_code_hash: &str,
        now_ms: i64,
    ) -> AppResult<PollOutcome> {
        if !is_sha256_hex(device_code_hash) {
            return Err(AppError::NotFound);
        }
        let mut tx = self.begin_immediate().await?;
        let row = sqlx::query(
            "SELECT attempts, expires_at, approved_device_id \
             FROM pairings WHERE device_code_hash = ?",
        )
        .bind(device_code_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            rollback_tx(tx).await;
            return Err(AppError::NotFound);
        };
        let attempts: i64 = row.try_get("attempts")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        let approved_device_id: Option<i64> = row.try_get("approved_device_id")?;

        if expires_at <= now_ms {
            sqlx::query("DELETE FROM pairings WHERE device_code_hash = ?")
                .bind(device_code_hash)
                .execute(&mut *tx)
                .await?;
            if let Some(device_id) = approved_device_id {
                sqlx::query("DELETE FROM devices WHERE id = ? AND token_hash LIKE 'pending:%'")
                    .bind(device_id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            return Err(AppError::PairingExpired);
        }

        let Some(device_id) = approved_device_id else {
            if attempts >= PAIRING_MAX_ATTEMPTS {
                rollback_tx(tx).await;
                return Err(AppError::PairingLocked);
            }
            tx.rollback().await?;
            return Ok(PollOutcome::Pending);
        };

        let device_row = sqlx::query("SELECT name FROM devices WHERE id = ?")
            .bind(device_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(device_row) = device_row else {
            sqlx::query("DELETE FROM pairings WHERE device_code_hash = ?")
                .bind(device_code_hash)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(AppError::NotFound);
        };
        let device_name: String = device_row.try_get("name")?;

        let device_token_raw = random_token(32)?;
        let token_hash = sha256_hex(device_token_raw.expose().as_bytes());
        sqlx::query("UPDATE devices SET token_hash = ?, last_seen = ? WHERE id = ?")
            .bind(&token_hash)
            .bind(now_ms)
            .bind(device_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM pairings WHERE device_code_hash = ?")
            .bind(device_code_hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(PollOutcome::Approved {
            device_id,
            device_name,
            device_token: device_token_raw,
        })
    }

    /// Create a paired device directly with a freshly generated bearer token
    /// (used in tests and administrative tooling).
    pub async fn create_device_direct(
        &self,
        name: &str,
        account_ids: &[i64],
        now_ms: i64,
    ) -> AppResult<(Device, SecretText)> {
        let seed = generate_slideshow_seed()?;
        self.create_device_direct_with_seed(name, account_ids, now_ms, seed)
            .await
    }

    /// Create a paired device directly with an explicit deterministic
    /// `slideshow_seed` (useful in tests that assert slideshow behaviour).
    pub async fn create_device_direct_with_seed(
        &self,
        name: &str,
        account_ids: &[i64],
        now_ms: i64,
        slideshow_seed: u64,
    ) -> AppResult<(Device, SecretText)> {
        let token_raw = random_token(32)?;
        let token_hash = sha256_hex(token_raw.expose().as_bytes());
        let clean_name = sanitize_device_name(name);

        let mut tx = self.begin_immediate().await?;
        let device_id = sqlx::query(
            "INSERT INTO devices (name, token_hash, slideshow_seed, created_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(&clean_name)
        .bind(&token_hash)
        .bind(slideshow_seed.cast_signed())
        .bind(now_ms)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();

        insert_device_accounts(&mut tx, device_id, account_ids).await?;
        tx.commit().await?;

        Ok((
            Device {
                id: device_id,
                name: clean_name,
                slideshow_seed,
                created_at: now_ms,
                last_seen: None,
            },
            token_raw,
        ))
    }

    /// Authenticate a device from the SHA-256 hex digest of its bearer token.
    /// Throttles `last_seen` updates to once per minute.
    pub async fn authenticate_device(
        &self,
        token_hash: &str,
        now_ms: i64,
    ) -> AppResult<Option<Device>> {
        if !is_sha256_hex(token_hash) {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, name, token_hash, slideshow_seed, created_at, last_seen \
             FROM devices WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.read_pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let stored_hash: String = row.try_get("token_hash")?;
        if !constant_time_eq(stored_hash.as_bytes(), token_hash.as_bytes()) {
            return Ok(None);
        }

        let mut device = device_from_row(&row)?;
        let should_touch = match device.last_seen {
            None => true,
            Some(prev) => now_ms.saturating_sub(prev) >= LAST_SEEN_THROTTLE_MS,
        };
        if should_touch {
            sqlx::query("UPDATE devices SET last_seen = ? WHERE id = ?")
                .bind(now_ms)
                .bind(device.id)
                .execute(&self.pool)
                .await?;
            device.last_seen = Some(now_ms);
        }
        Ok(Some(device))
    }

    /// Accounts linked to a device (for `GET /v1/me`).
    pub async fn device_accounts(&self, device_id: i64) -> AppResult<Vec<DeviceAccountSummary>> {
        let rows = sqlx::query(
            "SELECT a.id, a.provider, a.email, a.status \
             FROM accounts a \
             INNER JOIN device_accounts da ON da.account_id = a.id \
             WHERE da.device_id = ? \
             ORDER BY a.id ASC",
        )
        .bind(device_id)
        .fetch_all(&self.read_pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let prov_raw: String = row.try_get("provider")?;
            let provider: ProviderKind = prov_raw.parse()?;
            let status_raw: String = row.try_get("status")?;
            let status: AccountStatus = status_raw.parse()?;
            out.push(DeviceAccountSummary {
                id: row.try_get("id")?,
                provider,
                email: row.try_get("email")?,
                status,
            });
        }
        Ok(out)
    }

    /// True if `account_id` is linked to `device_id`.
    pub async fn device_can_access_account(
        &self,
        device_id: super::DeviceId,
        account_id: super::AccountId,
    ) -> AppResult<bool> {
        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM device_accounts WHERE device_id = ? AND account_id = ?",
        )
        .bind(device_id.get())
        .bind(account_id.get())
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(exists.is_some())
    }

    /// Link additional accounts to an existing device.
    pub async fn link_device_accounts(&self, device_id: i64, account_ids: &[i64]) -> AppResult<()> {
        let mut tx = self.begin_immediate().await?;
        insert_device_accounts(&mut tx, device_id, account_ids).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Fetch a single claimed paired device by id. Unclaimed `"pending:..."`
    /// rows awaiting TV poll completion are excluded.
    pub async fn get_device(&self, device_id: i64) -> AppResult<Option<Device>> {
        let row = sqlx::query(
            "SELECT id, name, slideshow_seed, created_at, last_seen \
             FROM devices \
             WHERE id = ? AND token_hash NOT LIKE 'pending:%'",
        )
        .bind(device_id)
        .fetch_optional(&self.read_pool)
        .await?;
        row.as_ref().map(device_from_row).transpose()
    }

    /// Atomically replace the set of accounts linked to a claimed paired
    /// device. Returns [`AppError::NotFound`] if the device does not exist
    /// (or is still unclaimed).
    pub async fn set_device_accounts(&self, device_id: i64, account_ids: &[i64]) -> AppResult<()> {
        let mut tx = self.begin_immediate().await?;
        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM devices WHERE id = ? AND token_hash NOT LIKE 'pending:%'",
        )
        .bind(device_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            rollback_tx(tx).await;
            return Err(AppError::NotFound);
        }

        sqlx::query("DELETE FROM device_accounts WHERE device_id = ?")
            .bind(device_id)
            .execute(&mut *tx)
            .await?;
        insert_device_accounts(&mut tx, device_id, account_ids).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Grant every currently claimed paired device access to `account_id`.
    /// Returns the number of devices newly linked to `account_id`.
    pub async fn link_account_to_all_devices(&self, account_id: i64) -> AppResult<u64> {
        let mut tx = self.begin_immediate().await?;
        let res = sqlx::query(
            "INSERT INTO device_accounts (device_id, account_id) \
             SELECT d.id, ? \
             FROM devices d \
             WHERE d.token_hash NOT LIKE 'pending:%' \
             ON CONFLICT (device_id, account_id) DO NOTHING",
        )
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }

    /// Permanently revoke and delete a claimed paired device (and cascade its
    /// `device_accounts` links). Returns `true` if a device row was deleted.
    pub async fn revoke_device(&self, device_id: i64) -> AppResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let res =
            sqlx::query("DELETE FROM devices WHERE id = ? AND token_hash NOT LIKE 'pending:%'")
                .bind(device_id)
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// List all claimed paired devices ordered by creation id.
    /// Unclaimed `"pending:..."` rows awaiting TV poll completion are excluded.
    pub async fn list_devices(&self) -> AppResult<Vec<Device>> {
        let rows = sqlx::query(
            "SELECT id, name, slideshow_seed, created_at, last_seen \
             FROM devices \
             WHERE token_hash NOT LIKE 'pending:%' \
             ORDER BY id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.iter().map(device_from_row).collect()
    }

    /// Dashboard overview of claimed paired devices with linked-account counts.
    pub async fn list_device_dashboard(&self) -> AppResult<Vec<DeviceDashboardRow>> {
        let rows = sqlx::query(
            "SELECT \
                 d.id, d.name, d.created_at, d.last_seen, \
                 (SELECT COUNT(*) FROM device_accounts da WHERE da.device_id = d.id) AS account_count \
             FROM devices d \
             WHERE d.token_hash NOT LIKE 'pending:%' \
             ORDER BY d.id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DeviceDashboardRow {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                created_at: row.try_get("created_at")?,
                last_seen: row.try_get("last_seen")?,
                account_count: row.try_get("account_count")?,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup_db() -> (Db, i64) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let acct = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct")
        .last_insert_rowid();
        (db, acct)
    }

    #[test]
    fn pairing_ttl_constants_stay_in_sync() {
        assert_eq!(
            PAIRING_TTL_MS,
            i64::try_from(PAIRING_TTL_SECS).unwrap() * 1_000
        );
    }

    #[test]
    fn user_code_format_and_normalization() {
        for _ in 0..50 {
            let code = generate_user_code().expect("code");
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes()[4], b'-');
            assert!(!code.contains('0') && !code.contains('O'));
            assert!(!code.contains('1') && !code.contains('I') && !code.contains('L'));

            let norm = normalize_user_code(&code).expect("norm");
            assert_eq!(norm.len(), 8);
            assert_eq!(
                normalize_user_code(&format!("  {}  ", code.to_lowercase())).as_deref(),
                Some(norm.as_str())
            );
            assert_eq!(
                normalize_user_code(&code.replace('-', " ")).as_deref(),
                Some(norm.as_str())
            );
        }
        assert!(normalize_user_code("0000-0000").is_none());
        assert!(normalize_user_code("ABCD-EFG").is_none());
        assert!(normalize_user_code("ABCD-EFGHJ").is_none());
    }

    #[tokio::test]
    async fn pairing_happy_path_is_single_use_and_stores_only_hashes() {
        let (db, acct) = setup_db().await;
        let now = 1_700_000_000_000;
        let started = db
            .start_pairing(now, PAIRING_TTL_MS)
            .await
            .expect("start pairing");
        let dc_hash = sha256_hex(started.device_code.expose().as_bytes());

        // Plaintext codes must never appear in the pairings table.
        let stored: (String, String) =
            sqlx::query_as("SELECT device_code_hash, user_code_hash FROM pairings")
                .fetch_one(db.pool())
                .await
                .expect("row");
        assert_eq!(stored.0, dc_hash);
        assert_ne!(stored.0, started.device_code.expose());
        assert_ne!(stored.1, started.user_code);

        // Before approval: poll returns Pending.
        assert!(matches!(
            db.poll_pairing(&dc_hash, now + 1000).await.expect("poll"),
            PollOutcome::Pending
        ));

        // Approve using lowercase + spaces to verify normalization.
        let device = db
            .approve_pairing(
                &started.user_code.to_lowercase().replace('-', " "),
                "Living Room TV",
                &[acct],
                now + 5_000,
            )
            .await
            .expect("approve");
        assert_eq!(device.name, "Living Room TV");

        // Second approval of the same user_code must fail (single-use).
        let dup = db
            .approve_pairing(&started.user_code, "Other TV", &[acct], now + 6_000)
            .await
            .expect_err("single-use approve");
        assert_eq!(dup.code(), "pairing_already_approved");

        // Poll now yields a fresh device_token and deletes the pairing row.
        let outcome = db
            .poll_pairing(&dc_hash, now + 10_000)
            .await
            .expect("claim");
        let token = match outcome {
            PollOutcome::Approved {
                device_id,
                device_name,
                device_token,
            } => {
                assert_eq!(device_id, device.id);
                assert_eq!(device_name, "Living Room TV");
                assert_eq!(device_token.len(), 43);
                Some(device_token)
            }
            PollOutcome::Pending => None,
        }
        .expect("expected Approved outcome");

        // Second poll with the same device_code must fail (single-use claim).
        let replay = db
            .poll_pairing(&dc_hash, now + 11_000)
            .await
            .expect_err("single-use poll");
        assert_eq!(replay.code(), "not_found");

        // Authenticate with the returned token.
        let tok_hash = sha256_hex(token.expose().as_bytes());
        let authed = db
            .authenticate_device(&tok_hash, now + 15_000)
            .await
            .expect("auth")
            .expect("some device");
        assert_eq!(authed.id, device.id);
        assert_eq!(authed.slideshow_seed, device.slideshow_seed);
        assert!(
            db.device_can_access_account(
                crate::db::DeviceId(authed.id),
                crate::db::AccountId(acct)
            )
            .await
            .expect("access")
        );
    }

    #[tokio::test]
    async fn pairing_expires_and_brute_force_locks_out_after_five_attempts() {
        let (db, acct) = setup_db().await;
        let now = 1_700_000_000_000;

        // 1. Expiry test.
        let exp = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
        let exp_hash = sha256_hex(exp.device_code.expose().as_bytes());
        let err = db
            .approve_pairing(&exp.user_code, "TV", &[acct], now + PAIRING_TTL_MS)
            .await
            .expect_err("expired approve");
        assert_eq!(err.code(), "pairing_expired");
        let err = db
            .poll_pairing(&exp_hash, now + PAIRING_TTL_MS)
            .await
            .expect_err("expired poll");
        assert_eq!(err.code(), "pairing_expired");

        // 2. Brute-force lockout after 5 wrong guesses.
        let p = db
            .start_pairing(now + PAIRING_TTL_MS + 1, PAIRING_TTL_MS)
            .await
            .expect("start 2");
        let p_hash = sha256_hex(p.device_code.expose().as_bytes());
        let t = now + PAIRING_TTL_MS + 10;
        for _ in 0..PAIRING_MAX_ATTEMPTS {
            let err = db
                .approve_pairing("ZZZZ-ZZZZ", "Attacker", &[acct], t)
                .await
                .expect_err("bad guess");
            assert_eq!(err.code(), "not_found");
        }
        // Now even the real user_code is locked out.
        let err = db
            .approve_pairing(&p.user_code, "TV", &[acct], t + 1)
            .await
            .expect_err("locked approve");
        assert_eq!(err.code(), "pairing_locked");
        let err = db
            .poll_pairing(&p_hash, t + 1)
            .await
            .expect_err("locked poll");
        assert_eq!(err.code(), "pairing_locked");
    }

    #[tokio::test]
    async fn pending_device_placeholder_hash_cannot_authenticate() {
        let (db, acct) = setup_db().await;
        let now = 1_700_000_000_000;
        let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
        db.approve_pairing(&started.user_code, "TV", &[acct], now + 100)
            .await
            .expect("approve");
        let placeholder: String = sqlx::query_scalar("SELECT token_hash FROM devices")
            .fetch_one(db.pool())
            .await
            .expect("hash");
        assert!(placeholder.starts_with("pending:"));
        assert!(
            db.authenticate_device(&placeholder, now + 200)
                .await
                .expect("auth")
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_approved_pairing_purges_pending_device_on_start_and_poll() {
        let (db, acct) = setup_db().await;
        let t0 = 1_700_000_000_000;

        // A real claimed device that must never be deleted by pairing expiry cleanup.
        let (claimed, _tok) = db
            .create_device_direct("Existing TV", &[acct], t0)
            .await
            .expect("claimed");

        // Pairing 1: approved at t0+100, expires at t0+PAIRING_TTL_MS without being polled.
        let p1 = db.start_pairing(t0, PAIRING_TTL_MS).await.expect("start 1");
        let pending1 = db
            .approve_pairing(&p1.user_code, "Abandoned TV 1", &[acct], t0 + 100)
            .await
            .expect("approve 1");

        // Pairing 2: started later, still active when Pairing 1 expires.
        let t_mid = t0 + PAIRING_TTL_MS / 2;
        let p2 = db
            .start_pairing(t_mid, PAIRING_TTL_MS)
            .await
            .expect("start 2");
        let p2_hash = sha256_hex(p2.device_code.expose().as_bytes());
        let pending2 = db
            .approve_pairing(&p2.user_code, "Active TV 2", &[acct], t_mid + 100)
            .await
            .expect("approve 2");

        // Unclaimed pending devices must not appear in list_devices().
        let listed = db.list_devices().await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, claimed.id);

        // Advance past Pairing 1 expiry (while Pairing 2 is still valid) and trigger start_pairing cleanup.
        let t_after_p1 = t0 + PAIRING_TTL_MS + 1;
        let _p3 = db
            .start_pairing(t_after_p1, PAIRING_TTL_MS)
            .await
            .expect("start 3");

        let p1_exists: Option<i64> = sqlx::query_scalar("SELECT id FROM devices WHERE id = ?")
            .bind(pending1.id)
            .fetch_optional(db.pool())
            .await
            .expect("query p1");
        assert!(
            p1_exists.is_none(),
            "expired pending device 1 must be purged"
        );

        let p1_links: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts WHERE device_id = ?")
                .bind(pending1.id)
                .fetch_one(db.pool())
                .await
                .expect("links");
        assert_eq!(p1_links, 0, "device_accounts must cascade-delete");

        // Existing claimed device and still-active approved pairing 2 must remain intact.
        let listed = db.list_devices().await.expect("list after purge");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, claimed.id);
        let outcome2 = db
            .poll_pairing(&p2_hash, t_after_p1 + 10)
            .await
            .expect("claim p2");
        assert!(matches!(
            outcome2,
            PollOutcome::Approved { device_id, .. } if device_id == pending2.id
        ));

        // Now test expiry cleanup directly via poll_pairing on an approved pairing.
        let p4 = db
            .start_pairing(t_after_p1 + 20, PAIRING_TTL_MS)
            .await
            .expect("start 4");
        let p4_hash = sha256_hex(p4.device_code.expose().as_bytes());
        let pending4 = db
            .approve_pairing(&p4.user_code, "Abandoned TV 4", &[acct], t_after_p1 + 30)
            .await
            .expect("approve 4");

        let err = db
            .poll_pairing(&p4_hash, t_after_p1 + 20 + PAIRING_TTL_MS)
            .await
            .expect_err("expired poll");
        assert_eq!(err.code(), "pairing_expired");

        let pending_remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE token_hash LIKE 'pending:%'")
                .fetch_one(db.pool())
                .await
                .expect("pending count");
        assert_eq!(
            pending_remaining, 0,
            "no pending:... device row should remain after expiry"
        );
        let p4_links: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts WHERE device_id = ?")
                .bind(pending4.id)
                .fetch_one(db.pool())
                .await
                .expect("p4 links");
        assert_eq!(p4_links, 0);
    }

    fn assert_foreign_key_error(err: AppError) {
        let is_fk = matches!(
            &err,
            AppError::Db(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation()
        );
        assert!(
            is_fk,
            "expected AppError::Db(Database) FK violation, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn device_account_linking_rejects_missing_foreign_keys_and_rolls_back() {
        let (db, acct1) = setup_db().await;
        let acct2 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv2@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct2")
        .last_insert_rowid();
        let missing_acct = 999_999;
        let now = 1_700_000_000_000;

        // 1. approve_pairing with a nonexistent account must fail with FK error
        //    and roll back device creation + keep the pairing pending.
        let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
        let err = db
            .approve_pairing(&started.user_code, "Ghost TV", &[missing_acct], now + 50)
            .await
            .expect_err("approve with only missing account must fail");
        assert_foreign_key_error(err);

        let err = db
            .approve_pairing(
                &started.user_code,
                "Ghost TV",
                &[acct1, missing_acct],
                now + 100,
            )
            .await
            .expect_err("approve with mixed valid and missing account must fail");
        assert_foreign_key_error(err);

        let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(db.pool())
            .await
            .expect("device count");
        assert_eq!(
            device_count, 0,
            "failed approve_pairing must roll back device insert"
        );
        let link_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts")
            .fetch_one(db.pool())
            .await
            .expect("link count");
        assert_eq!(
            link_count, 0,
            "failed approve_pairing must roll back earlier valid account links"
        );
        let dc_hash = sha256_hex(started.device_code.expose().as_bytes());
        assert!(
            matches!(
                db.poll_pairing(&dc_hash, now + 150).await.expect("poll"),
                PollOutcome::Pending
            ),
            "pairing must remain pending after rolled-back approval"
        );

        // 2. create_device_direct with a nonexistent account must fail and roll back.
        let err = db
            .create_device_direct("Direct Ghost TV", &[acct1, missing_acct], now + 200)
            .await
            .expect_err("create_device_direct with missing account must fail");
        assert_foreign_key_error(err);
        let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(db.pool())
            .await
            .expect("device count");
        assert_eq!(
            device_count, 0,
            "failed create_device_direct must roll back device insert"
        );

        // The earlier pairing can still be approved once a valid account is provided.
        let approved = db
            .approve_pairing(&started.user_code, "Recovered TV", &[acct1], now + 250)
            .await
            .expect("approve with valid account after prior failure");
        let linked = db.device_accounts(approved.id).await.expect("linked");
        assert_eq!(linked.iter().map(|a| a.id).collect::<Vec<_>>(), vec![acct1]);

        // 3. link_device_accounts with a nonexistent account must fail and roll back
        //    any earlier valid accounts in the same call.
        let (device, _tok) = db
            .create_device_direct("Valid TV", &[acct1], now + 300)
            .await
            .expect("create valid device");
        let err = db
            .link_device_accounts(device.id, &[acct2, missing_acct])
            .await
            .expect_err("link_device_accounts with missing account must fail");
        assert_foreign_key_error(err);
        let linked = db.device_accounts(device.id).await.expect("linked");
        assert_eq!(
            linked.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![acct1],
            "failed link_device_accounts must roll back valid acct2"
        );

        // 4. link_device_accounts with a nonexistent device_id must also fail.
        let err = db
            .link_device_accounts(999_999, &[acct1])
            .await
            .expect_err("link_device_accounts with missing device must fail");
        assert_foreign_key_error(err);
    }

    #[tokio::test]
    async fn device_account_linking_deduplicates_duplicate_valid_account_ids() {
        let (db, acct1) = setup_db().await;
        let acct2 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv2@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct2")
        .last_insert_rowid();
        let now = 1_700_000_000_000;

        // 1. approve_pairing deduplicates repeated valid account IDs.
        let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
        let approved = db
            .approve_pairing(&started.user_code, "Paired TV", &[acct1, acct1], now + 100)
            .await
            .expect("approve with duplicate valid accounts");
        let linked = db.device_accounts(approved.id).await.expect("linked");
        assert_eq!(linked.iter().map(|a| a.id).collect::<Vec<_>>(), vec![acct1]);

        // 2. create_device_direct deduplicates repeated valid account IDs.
        let (direct, _tok) = db
            .create_device_direct("Direct TV", &[acct1, acct1, acct2, acct1], now + 200)
            .await
            .expect("create_device_direct with duplicate valid accounts");
        let linked = db.device_accounts(direct.id).await.expect("linked");
        assert_eq!(
            linked.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![acct1, acct2]
        );

        // 3. link_device_accounts ignores already-linked and repeated valid IDs.
        db.link_device_accounts(approved.id, &[acct1, acct2, acct2, acct1])
            .await
            .expect("link_device_accounts with duplicates");
        let linked = db.device_accounts(approved.id).await.expect("linked");
        assert_eq!(
            linked.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![acct1, acct2]
        );
    }

    #[tokio::test]
    async fn create_device_direct_with_seed_persists_exact_seed() {
        let (db, acct) = setup_db().await;
        // High bit set exercises the u64 <-> SQLite i64 cast roundtrip.
        let seed = 0xF00D_CAFE_DEAD_BEEFu64;
        let (device, tok) = db
            .create_device_direct_with_seed("Seeded TV", &[acct], 1_700_000_000_000, seed)
            .await
            .expect("create seeded device");
        assert_eq!(device.slideshow_seed, seed);

        let token_hash = sha256_hex(tok.expose().as_bytes());
        let authed = db
            .authenticate_device(&token_hash, 1_700_000_000_000)
            .await
            .expect("auth")
            .expect("device exists");
        assert_eq!(authed.slideshow_seed, seed);
    }

    #[tokio::test]
    async fn pairings_user_code_hash_enforces_unique_constraint() {
        let (db, _acct) = setup_db().await;
        let now = 1_700_000_000_000i64;
        let dc1 = sha256_hex(b"device-code-1");
        let dc2 = sha256_hex(b"device-code-2");
        let uc = sha256_hex(b"ABCD2345");

        sqlx::query(
            "INSERT INTO pairings (device_code_hash, user_code_hash, attempts, expires_at, created_at) \
             VALUES (?, ?, 0, ?, ?)",
        )
        .bind(&dc1)
        .bind(&uc)
        .bind(now + PAIRING_TTL_MS)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("first pairing insert");

        let dup = sqlx::query(
            "INSERT INTO pairings (device_code_hash, user_code_hash, attempts, expires_at, created_at) \
             VALUES (?, ?, 0, ?, ?)",
        )
        .bind(&dc2)
        .bind(&uc)
        .bind(now + PAIRING_TTL_MS)
        .bind(now)
        .execute(db.pool())
        .await;
        assert!(
            dup.is_err(),
            "duplicate pairings.user_code_hash must fail UNIQUE constraint"
        );
    }

    #[tokio::test]
    async fn set_device_accounts_replaces_links_and_rejects_missing_or_pending_device() {
        let (db, acct1) = setup_db().await;
        let acct2 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'two@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct2")
        .last_insert_rowid();

        let (dev, _tok) = db
            .create_device_direct("Den TV", &[], 1_000)
            .await
            .expect("create");
        assert!(db.device_accounts(dev.id).await.expect("empty").is_empty());

        db.set_device_accounts(dev.id, &[acct1, acct2])
            .await
            .expect("set both");
        let ids: Vec<i64> = db
            .device_accounts(dev.id)
            .await
            .expect("list")
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, vec![acct1, acct2]);

        db.set_device_accounts(dev.id, &[acct2])
            .await
            .expect("replace with acct2");
        let ids: Vec<i64> = db
            .device_accounts(dev.id)
            .await
            .expect("list")
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, vec![acct2]);

        db.set_device_accounts(dev.id, &[])
            .await
            .expect("clear all");
        assert!(
            db.device_accounts(dev.id)
                .await
                .expect("cleared")
                .is_empty()
        );

        // Missing device returns NotFound.
        let err = db
            .set_device_accounts(999_999, &[acct1])
            .await
            .expect_err("missing device");
        assert!(matches!(err, AppError::NotFound));

        // Unclaimed pending device is excluded from get_device & set_device_accounts.
        let started = db
            .start_pairing(2_000, PAIRING_TTL_MS)
            .await
            .expect("start");
        let pending = db
            .approve_pairing(&started.user_code, "Pending TV", &[], 2_500)
            .await
            .expect("approve");
        assert!(db.get_device(pending.id).await.expect("get").is_none());
        let err = db
            .set_device_accounts(pending.id, &[acct1])
            .await
            .expect_err("pending device");
        assert!(matches!(err, AppError::NotFound));
    }

    #[tokio::test]
    async fn link_account_to_all_devices_links_only_claimed_devices_idempotently() {
        let (db, acct1) = setup_db().await;
        let (dev1, _t1) = db
            .create_device_direct("TV 1", &[], 1_000)
            .await
            .expect("dev1");
        let (dev2, _t2) = db
            .create_device_direct("TV 2", &[acct1], 1_000)
            .await
            .expect("dev2");
        let started = db
            .start_pairing(1_000, PAIRING_TTL_MS)
            .await
            .expect("start");
        let pending = db
            .approve_pairing(&started.user_code, "Pending TV", &[], 1_100)
            .await
            .expect("approve");

        // dev1 gets linked; dev2 already has acct1; pending is ignored.
        let added = db
            .link_account_to_all_devices(acct1)
            .await
            .expect("link all");
        assert_eq!(added, 1);
        assert!(
            db.device_can_access_account(crate::db::DeviceId(dev1.id), crate::db::AccountId(acct1))
                .await
                .expect("dev1")
        );
        assert!(
            db.device_can_access_account(crate::db::DeviceId(dev2.id), crate::db::AccountId(acct1))
                .await
                .expect("dev2")
        );
        assert!(
            !db.device_can_access_account(
                crate::db::DeviceId(pending.id),
                crate::db::AccountId(acct1)
            )
            .await
            .expect("pending")
        );

        // Idempotent second call adds 0 rows.
        assert_eq!(
            db.link_account_to_all_devices(acct1)
                .await
                .expect("idempotent"),
            0
        );
    }

    #[tokio::test]
    async fn revoke_device_invalidates_bearer_token_and_cascades_accounts() {
        let (db, acct) = setup_db().await;
        let (dev, tok) = db
            .create_device_direct("Bedroom TV", &[acct], 1_000)
            .await
            .expect("create");
        let tok_hash = sha256_hex(tok.expose().as_bytes());
        assert!(
            db.authenticate_device(&tok_hash, 1_500)
                .await
                .expect("auth before")
                .is_some()
        );

        assert!(db.revoke_device(dev.id).await.expect("revoke"));
        assert!(
            !db.revoke_device(dev.id)
                .await
                .expect("second revoke returns false")
        );
        assert!(
            db.authenticate_device(&tok_hash, 2_000)
                .await
                .expect("auth after")
                .is_none()
        );
        assert!(
            db.device_accounts(dev.id)
                .await
                .expect("cascaded")
                .is_empty()
        );
    }
}
