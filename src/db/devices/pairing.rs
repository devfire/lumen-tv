//! Device-code pairing persistence (`start_pairing`, `approve_pairing`, `poll_pairing`).

use sqlx::Row;
use thiserror::Error;

use crate::crypto::{CryptoError, is_sha256_hex, random_token, sha256_hex};
use crate::db::error::DbError;
use crate::db::{Db, rollback_tx};

use super::{
    Device, PAIRING_MAX_ACTIVE, PAIRING_MAX_ATTEMPTS, PAIRING_POLL_INTERVAL_SECS, PollOutcome,
    StartedPairing, generate_slideshow_seed, generate_user_code, insert_device_accounts,
    normalize_user_code, sanitize_device_name,
};

/// Why a device-code pairing step was refused.
#[derive(Debug, Error)]
pub enum PairingError {
    #[error("not found")]
    NotFound,

    #[error("pairing code has expired")]
    Expired,

    #[error("pairing code locked after too many attempts")]
    Locked,

    #[error("pairing code has already been approved")]
    AlreadyApproved,

    #[error("too many requests; slow down")]
    RateLimited { retry_after_secs: u64 },

    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for PairingError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err.into())
    }
}

impl From<CryptoError> for PairingError {
    fn from(err: CryptoError) -> Self {
        Self::Db(err.into())
    }
}

impl Db {
    /// Start a new device-code pairing, purging expired rows and enforcing
    /// [`PAIRING_MAX_ACTIVE`]. Only SHA-256 hashes of both codes are stored.
    pub async fn start_pairing(
        &self,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<StartedPairing, PairingError> {
        let device_code_raw = random_token(32)?;
        let user_code = generate_user_code()?;
        let normalized_user = normalize_user_code(&user_code)
            .ok_or(CryptoError::Failed("generated invalid user code"))?;
        let device_code_hash = sha256_hex(device_code_raw.expose().as_bytes());
        let user_code_hash = sha256_hex(normalized_user.as_bytes());
        let expires_at = now_ms.saturating_add(ttl_ms);

        let mut tx = self.begin_immediate().await?;
        sqlx::query("DELETE FROM pairings WHERE expires_at <= ?")
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
        // Remove unclaimed device rows whose pairing has
        // expired or is no longer present; `device_accounts` cascades via FK.
        sqlx::query(
            "DELETE FROM devices \
             WHERE token_hash IS NULL \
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
            return Err(PairingError::RateLimited {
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
    ) -> Result<Device, PairingError> {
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
            return Err(PairingError::NotFound);
        };

        let device_code_hash: String = row.try_get("device_code_hash")?;
        let attempts: i64 = row.try_get("attempts")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        let approved_device_id: Option<i64> = row.try_get("approved_device_id")?;

        if approved_device_id.is_some() {
            rollback_tx(tx).await;
            return Err(PairingError::AlreadyApproved);
        }
        if expires_at <= now_ms {
            rollback_tx(tx).await;
            return Err(PairingError::Expired);
        }
        if attempts >= PAIRING_MAX_ATTEMPTS {
            rollback_tx(tx).await;
            return Err(PairingError::Locked);
        }

        let seed = generate_slideshow_seed()?;
        let name = sanitize_device_name(device_name);
        // `token_hash` stays NULL (unclaimed) until the TV claims its token
        // via `poll_pairing`.
        let device_id =
            sqlx::query("INSERT INTO devices (name, slideshow_seed, created_at) VALUES (?, ?, ?)")
                .bind(&name)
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
            return Err(PairingError::AlreadyApproved);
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
    ) -> Result<PollOutcome, PairingError> {
        if !is_sha256_hex(device_code_hash) {
            return Err(PairingError::NotFound);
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
            return Err(PairingError::NotFound);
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
                sqlx::query("DELETE FROM devices WHERE id = ? AND token_hash IS NULL")
                    .bind(device_id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            return Err(PairingError::Expired);
        }

        let Some(device_id) = approved_device_id else {
            if attempts >= PAIRING_MAX_ATTEMPTS {
                rollback_tx(tx).await;
                return Err(PairingError::Locked);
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
            return Err(PairingError::NotFound);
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
}
