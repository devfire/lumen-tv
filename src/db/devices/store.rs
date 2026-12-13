//! Paired device CRUD, bearer-token authentication, and device-account links.

use sqlx::Row;

use crate::crypto::{SecretText, constant_time_eq, is_sha256_hex, random_token, sha256_hex};
use crate::db::accounts::AccountStatus;
use crate::db::{AccountId, Db, DeviceId, rollback_tx};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

use super::{
    Device, DeviceAccountSummary, DeviceDashboardRow, LAST_SEEN_THROTTLE_MS, device_from_row,
    generate_slideshow_seed, insert_device_accounts, sanitize_device_name,
};

impl Db {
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
        device_id: DeviceId,
        account_id: AccountId,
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
