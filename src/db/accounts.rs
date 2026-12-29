//! Account persistence: Google accounts with encrypted master tokens.
//!
//! The master token is encrypted with the account's own AAD
//! (`"<account_id>|google"`), which forces a two-phase write inside one
//! transaction: insert the row to learn its id, then store the ciphertext.
//! Every link/relink persists the exact `android_id` under which the master
//! token was issued and increments `secret_generation` so stale in-flight
//! errors cannot clobber a fresher relink.

use std::str::FromStr;

use sqlx::Row;

use crate::crypto::{MasterKey, SecretText};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

use super::sync::PurgedCacheFile;
use super::{Db, now_ms, rollback_tx};

/// Smallest explicit per-account periodic resync interval, in seconds.
/// Mirrors the `sync.interval_secs >= 60` floor for the server default.
pub const MIN_RESYNC_INTERVAL_SECS: i64 = 60;
/// Stored sentinel for "never resync periodically; manual sync only".
pub const RESYNC_MANUAL_ONLY_SECS: i64 = 0;
/// Fallback default matching `SyncConfig::default()` (`sync.interval_secs`),
/// used when no sync worker (and therefore no configured default) is present.
pub const DEFAULT_RESYNC_INTERVAL_SECS: i64 = 1800;

/// Resolve a stored per-account interval (`NULL` = inherit `default_secs`,
/// `0` = manual-only) to the effective interval in seconds. Explicit values
/// and the default are clamped to [`MIN_RESYNC_INTERVAL_SECS`].
pub fn effective_resync_interval_secs(stored: Option<i64>, default_secs: i64) -> i64 {
    match stored {
        Some(RESYNC_MANUAL_ONLY_SECS) => RESYNC_MANUAL_ONLY_SECS,
        Some(secs) => secs.max(MIN_RESYNC_INTERVAL_SECS),
        None => default_secs.max(MIN_RESYNC_INTERVAL_SECS),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    Ok,
    Syncing,
    NeedsRelink,
}

impl AccountStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Syncing => "syncing",
            Self::NeedsRelink => "needs_relink",
        }
    }
}

impl FromStr for AccountStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ok" => Ok(Self::Ok),
            "syncing" => Ok(Self::Syncing),
            "needs_relink" => Ok(Self::NeedsRelink),
            other => Err(AppError::Internal(format!(
                "unknown account status {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Account {
    pub id: i64,
    pub provider: ProviderKind,
    pub email: Option<String>,
    pub secret_enc: Option<Vec<u8>>,
    pub android_id: Option<String>,
    pub status: AccountStatus,
    pub secret_generation: i64,
    /// Per-account periodic resync interval in seconds: `None` inherits the
    /// server default, `Some(0)` is manual-only, `Some(>=60)` is explicit.
    pub resync_interval_secs: Option<i64>,
    /// Last successful sync completion (`sync_state.last_sync_at`, ms).
    pub last_sync_at: Option<i64>,
    pub created_at: i64,
}

/// Result of deleting an account, including committed cache file paths that
/// were cascade-deleted from `cache_entries` and should be unlinked from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedAccount {
    pub id: i64,
    pub provider: ProviderKind,
    pub email: Option<String>,
    pub purged_cache_files: Vec<PurgedCacheFile>,
}

/// Summary row combining `accounts`, `sync_state`, and media counts for the
/// web admin status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDashboardRow {
    pub id: i64,
    pub provider: ProviderKind,
    pub email: Option<String>,
    pub status: AccountStatus,
    /// Stored per-account resync interval: `None` = inherit server default,
    /// `Some(0)` = manual-only, `Some(>=60)` = explicit seconds.
    pub resync_interval_secs: Option<i64>,
    pub sync_status: String,
    pub last_sync_at: Option<i64>,
    pub last_error: Option<String>,
    pub item_count: i64,
}

/// AAD binding an account's ciphertext to its row.
pub fn account_aad(account_id: i64, provider: ProviderKind) -> Vec<u8> {
    format!("{account_id}|{}", provider.as_str()).into_bytes()
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn account_from_row(row: &sqlx::sqlite::SqliteRow) -> AppResult<Account> {
    let provider_raw: String = row.try_get("provider")?;
    let provider: ProviderKind = provider_raw.parse()?;
    let status_raw: String = row.try_get("status")?;
    let status: AccountStatus = status_raw.parse()?;
    Ok(Account {
        id: row.try_get("id")?,
        provider,
        email: row.try_get("email")?,
        secret_enc: row.try_get("secret_enc")?,
        android_id: row.try_get("android_id")?,
        status,
        secret_generation: row.try_get("secret_generation")?,
        resync_interval_secs: row.try_get("resync_interval_secs")?,
        last_sync_at: row.try_get("last_sync_at")?,
        created_at: row.try_get("created_at")?,
    })
}

impl Account {
    /// Decrypt the stored master token. Fails if the row has no secret or
    /// the ciphertext belongs to a different account/key (AAD mismatch).
    pub fn master_token(&self, key: &MasterKey) -> AppResult<SecretText> {
        let blob = self
            .secret_enc
            .as_deref()
            .ok_or(AppError::Crypto("account has no stored secret"))?;
        let plain = key.decrypt(blob, &account_aad(self.id, self.provider))?;
        // Borrow as UTF-8 first so `plain` (Zeroizing) is zeroized on drop
        // on both success and error paths; never move it into String::from_utf8.
        let text = std::str::from_utf8(&plain)
            .map_err(|_| AppError::Crypto("stored secret is not valid UTF-8"))?;
        Ok(SecretText::new(text))
    }
}

impl Db {
    /// Insert or refresh the Google account for `email`, encrypting the
    /// master token under its row AAD and incrementing `secret_generation`.
    /// Always persists `android_id` (the device ID under which `master_token`
    /// was issued) so subsequent bearer mints match the exchange device ID.
    /// Returns the stored row.
    pub async fn upsert_google_account(
        &self,
        key: &MasterKey,
        email: &str,
        master_token: &SecretText,
        android_id: &str,
    ) -> AppResult<Account> {
        self.upsert_account_inner(
            ProviderKind::Google,
            key,
            email,
            master_token,
            Some(android_id),
        )
        .await
    }

    /// Insert or refresh an Amazon Photos account for `email`, encrypting the
    /// serialized cookie credentials under its row AAD and incrementing
    /// `secret_generation`. Returns the stored row.
    pub async fn upsert_amazon_account(
        &self,
        key: &MasterKey,
        email: &str,
        secret: &SecretText,
    ) -> AppResult<Account> {
        self.upsert_account_inner(ProviderKind::Amazon, key, email, secret, None)
            .await
    }

    async fn upsert_account_inner(
        &self,
        provider: ProviderKind,
        key: &MasterKey,
        email: &str,
        secret: &SecretText,
        android_id: Option<&str>,
    ) -> AppResult<Account> {
        let normalized_email = normalize_email(email);
        let mut tx = self.begin_immediate().await?;

        let existing =
            sqlx::query("SELECT id FROM accounts WHERE provider = ? AND email = ? COLLATE NOCASE")
                .bind(provider.as_str())
                .bind(&normalized_email)
                .fetch_optional(&mut *tx)
                .await?;

        let account_id = match existing {
            Some(row) => row.try_get("id")?,
            None => {
                let id = sqlx::query(
                    "INSERT INTO accounts (provider, email, secret_enc, android_id, status, created_at) \
                     VALUES (?, ?, NULL, ?, 'ok', ?)",
                )
                .bind(provider.as_str())
                .bind(&normalized_email)
                .bind(android_id)
                .bind(now_ms())
                .execute(&mut *tx)
                .await?
                .last_insert_rowid();
                sqlx::query(
                    "INSERT INTO sync_state (account_id, status) VALUES (?, 'uninitialized')",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                id
            }
        };

        let blob = key.encrypt(
            secret.expose().as_bytes(),
            &account_aad(account_id, provider),
        )?;
        sqlx::query(
            "UPDATE accounts \
             SET email = ?, secret_enc = ?, android_id = ?, status = 'ok', \
                 secret_generation = secret_generation + 1 \
             WHERE id = ?",
        )
        .bind(&normalized_email)
        .bind(&blob)
        .bind(android_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query(
            "SELECT a.id, a.provider, a.email, a.secret_enc, a.android_id, a.status, \
                    a.secret_generation, a.created_at, a.resync_interval_secs, s.last_sync_at \
             FROM accounts a \
             LEFT JOIN sync_state s ON s.account_id = a.id \
             WHERE a.id = ?",
        )
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;

        row.as_ref()
            .map(account_from_row)
            .transpose()?
            .ok_or(AppError::Internal(
                "account vanished after upsert".to_string(),
            ))
    }

    pub async fn get_account(&self, account_id: i64) -> AppResult<Option<Account>> {
        let row = sqlx::query(
            "SELECT a.id, a.provider, a.email, a.secret_enc, a.android_id, a.status, \
                    a.secret_generation, a.created_at, a.resync_interval_secs, s.last_sync_at \
             FROM accounts a \
             LEFT JOIN sync_state s ON s.account_id = a.id \
             WHERE a.id = ?",
        )
        .bind(account_id)
        .fetch_optional(&self.read_pool)
        .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    pub async fn list_accounts(&self) -> AppResult<Vec<Account>> {
        let rows = sqlx::query(
            "SELECT a.id, a.provider, a.email, a.secret_enc, a.android_id, a.status, \
                    a.secret_generation, a.created_at, a.resync_interval_secs, s.last_sync_at \
             FROM accounts a \
             LEFT JOIN sync_state s ON s.account_id = a.id \
             ORDER BY a.id",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.iter().map(account_from_row).collect()
    }

    /// Verify every account with stored encrypted credentials can be decrypted
    /// with `key`. Read-only; returns the count of accounts verified.
    pub async fn verify_account_credentials(&self, key: &MasterKey) -> AppResult<usize> {
        let accounts = self.list_accounts().await?;
        let mut verified = 0usize;
        for account in &accounts {
            if account.secret_enc.is_some() {
                let _token = account.master_token(key)?;
                verified += 1;
            }
        }
        Ok(verified)
    }

    pub async fn set_account_status(
        &self,
        account_id: i64,
        status: AccountStatus,
    ) -> AppResult<()> {
        sqlx::query("UPDATE accounts SET status = ? WHERE id = ?")
            .bind(status.as_str())
            .bind(account_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Set (or clear) the per-account periodic resync interval: `None`
    /// inherits the server default, `Some(0)` is manual-only, and any other
    /// value must be at least [`MIN_RESYNC_INTERVAL_SECS`] seconds. Returns
    /// `false` when no account with `account_id` exists.
    pub async fn set_account_resync_interval(
        &self,
        account_id: i64,
        interval_secs: Option<i64>,
    ) -> AppResult<bool> {
        if let Some(secs) = interval_secs
            && secs != RESYNC_MANUAL_ONLY_SECS
            && secs < MIN_RESYNC_INTERVAL_SECS
        {
            return Err(AppError::config(format!(
                "resync interval must be 0 (manual only) or >= {MIN_RESYNC_INTERVAL_SECS} seconds"
            )));
        }
        let res = sqlx::query("UPDATE accounts SET resync_interval_secs = ? WHERE id = ?")
            .bind(interval_secs)
            .bind(account_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Update `accounts.status` only if the account is still on
    /// `expected_generation`. Returns `true` if updated, or `false` if the
    /// account was relinked (or deleted) in the meantime.
    pub async fn set_account_status_if_generation(
        &self,
        account_id: i64,
        expected_generation: i64,
        status: AccountStatus,
    ) -> AppResult<bool> {
        let res =
            sqlx::query("UPDATE accounts SET status = ? WHERE id = ? AND secret_generation = ?")
                .bind(status.as_str())
                .bind(account_id)
                .bind(expected_generation)
                .execute(&self.pool)
                .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Reset any accounts left in [`AccountStatus::Syncing`] (for example after
    /// a crash, hard kill, or aborted shutdown drain) back to
    /// [`AccountStatus::Ok`]. Leaves `ok` and `needs_relink` untouched.
    pub async fn reset_stale_syncing_accounts(&self) -> AppResult<u64> {
        let res = sqlx::query("UPDATE accounts SET status = ? WHERE status = ?")
            .bind(AccountStatus::Ok.as_str())
            .bind(AccountStatus::Syncing.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Reset a single account from [`AccountStatus::Syncing`] back to
    /// [`AccountStatus::Ok`], leaving `ok` and `needs_relink` untouched.
    /// Returns `true` if the row was updated.
    pub async fn reset_account_status_if_syncing(&self, account_id: i64) -> AppResult<bool> {
        let res = sqlx::query("UPDATE accounts SET status = ? WHERE id = ? AND status = ?")
            .bind(AccountStatus::Ok.as_str())
            .bind(account_id)
            .bind(AccountStatus::Syncing.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Dashboard overview joining each account with its `sync_state` and media
    /// item count.
    pub async fn list_account_dashboard(&self) -> AppResult<Vec<AccountDashboardRow>> {
        let rows = sqlx::query(
            "SELECT \
                 a.id, a.provider, a.email, a.status, a.resync_interval_secs, \
                 COALESCE(s.status, 'uninitialized') AS sync_status, \
                 s.last_sync_at, s.last_error, \
                 (SELECT COUNT(*) FROM media_items m WHERE m.account_id = a.id) AS item_count \
             FROM accounts a \
             LEFT JOIN sync_state s ON s.account_id = a.id \
             ORDER BY a.id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let provider_raw: String = row.try_get("provider")?;
            let provider: ProviderKind = provider_raw.parse()?;
            let status_raw: String = row.try_get("status")?;
            let status: AccountStatus = status_raw.parse()?;
            out.push(AccountDashboardRow {
                id: row.try_get("id")?,
                provider,
                email: row.try_get("email")?,
                status,
                resync_interval_secs: row.try_get("resync_interval_secs")?,
                sync_status: row.try_get("sync_status")?,
                last_sync_at: row.try_get("last_sync_at")?,
                last_error: row.try_get("last_error")?,
                item_count: row.try_get("item_count")?,
            });
        }
        Ok(out)
    }

    /// Permanently unlink and delete an account, cascading `media_items`,
    /// `albums`, `sync_state`, `device_accounts`, and `cache_entries`.
    /// Returns `Ok(None)` if no account with `account_id` exists; otherwise
    /// returns the deleted account metadata and any committed cache file paths
    /// that callers should unlink from disk.
    pub async fn delete_account(&self, account_id: i64) -> AppResult<Option<DeletedAccount>> {
        let mut tx = self.begin_immediate().await?;
        let row = sqlx::query("SELECT provider, email FROM accounts WHERE id = ?")
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            rollback_tx(tx).await;
            return Ok(None);
        };
        let provider: ProviderKind = row.try_get::<String, _>("provider")?.parse()?;
        let email: Option<String> = row.try_get("email")?;

        let cache_rows = sqlx::query(
            "SELECT path, bytes FROM cache_entries \
             WHERE account_id = ? AND path IS NOT NULL",
        )
        .bind(account_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut purged_cache_files = Vec::with_capacity(cache_rows.len());
        for crow in cache_rows {
            let path: String = crow.try_get("path")?;
            let bytes_raw: i64 = crow.try_get("bytes")?;
            purged_cache_files.push(PurgedCacheFile {
                path,
                bytes: u64::try_from(bytes_raw.max(0)).unwrap_or(0),
            });
        }

        sqlx::query("DELETE FROM accounts WHERE id = ?")
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(Some(DeletedAccount {
            id: account_id,
            provider,
            email,
            purged_cache_files,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> (Db, MasterKey) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        (db, MasterKey::generate().expect("key"))
    }

    #[tokio::test]
    async fn upsert_roundtrip_decrypts_updates_android_id_and_bumps_generation() {
        let (db, key) = test_db().await;
        let first = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("master-1"), "android-first")
            .await
            .expect("insert");
        assert_eq!(
            first.master_token(&key).expect("decrypt").expose(),
            "master-1"
        );
        assert_eq!(first.android_id.as_deref(), Some("android-first"));
        assert_eq!(first.secret_generation, 1);

        // Relink: persists the new master token together with the android_id
        // under which it was issued, resets status to ok, and bumps generation.
        db.set_account_status(first.id, AccountStatus::NeedsRelink)
            .await
            .expect("mark relink");
        let second = db
            .upsert_google_account(
                &key,
                "a@b.c",
                &SecretText::new("master-2"),
                "android-second",
            )
            .await
            .expect("relink");
        assert_eq!(second.id, first.id);
        assert_eq!(second.android_id.as_deref(), Some("android-second"));
        assert_eq!(second.status, AccountStatus::Ok);
        assert_eq!(second.secret_generation, 2);
        assert_eq!(
            second.master_token(&key).expect("decrypt").expose(),
            "master-2"
        );

        // sync_state row created exactly once for the account.
        let state: String =
            sqlx::query_scalar("SELECT status FROM sync_state WHERE account_id = ?")
                .bind(first.id)
                .fetch_one(db.pool())
                .await
                .expect("state");
        assert_eq!(state, "uninitialized");
    }

    #[tokio::test]
    async fn ciphertext_from_another_account_fails_to_decrypt() {
        let (db, key) = test_db().await;
        let a = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("master-a"), "android-a")
            .await
            .expect("a");
        let b = db
            .upsert_google_account(&key, "b@b.c", &SecretText::new("master-b"), "android-b")
            .await
            .expect("b");
        let mut swapped = b.clone();
        swapped.secret_enc = a.secret_enc.clone();
        assert!(swapped.master_token(&key).is_err());
    }

    #[tokio::test]
    async fn account_status_roundtrip() {
        let (db, key) = test_db().await;
        let a = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("m"), "android-a")
            .await
            .expect("a");
        db.set_account_status(a.id, AccountStatus::NeedsRelink)
            .await
            .expect("set");
        let loaded = db.get_account(a.id).await.expect("get").expect("some");
        assert_eq!(loaded.status, AccountStatus::NeedsRelink);
    }

    #[tokio::test]
    async fn verify_account_credentials_checks_key_match() {
        let (db, key) = test_db().await;
        assert_eq!(db.verify_account_credentials(&key).await.expect("empty"), 0);

        db.upsert_google_account(&key, "a@b.c", &SecretText::new("master-a"), "android-a")
            .await
            .expect("insert");
        assert_eq!(
            db.verify_account_credentials(&key)
                .await
                .expect("right key"),
            1
        );

        let wrong_key = MasterKey::generate().expect("wrong key");
        let err = db
            .verify_account_credentials(&wrong_key)
            .await
            .expect_err("wrong key must fail decryption check");
        assert!(matches!(err, AppError::Crypto(_)));
    }

    #[tokio::test]
    async fn upsert_normalizes_email_and_enforces_unique_provider_email() {
        let (db, key) = test_db().await;
        let first = db
            .upsert_google_account(
                &key,
                "  Alice@Example.COM  ",
                &SecretText::new("master-1"),
                "android-1",
            )
            .await
            .expect("insert");
        assert_eq!(first.email.as_deref(), Some("alice@example.com"));

        // Different casing / surrounding whitespace updates the same account.
        let second = db
            .upsert_google_account(
                &key,
                "ALICE@example.com",
                &SecretText::new("master-2"),
                "android-2",
            )
            .await
            .expect("upsert existing");
        assert_eq!(second.id, first.id);
        assert_eq!(second.email.as_deref(), Some("alice@example.com"));
        assert_eq!(second.android_id.as_deref(), Some("android-2"));
        assert_eq!(second.secret_generation, 2);

        // Direct SQL insert of duplicate (provider, email) with different case
        // must be rejected by the UNIQUE index.
        let dup = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'Alice@Example.com', 1)",
        )
        .execute(db.pool())
        .await;
        assert!(
            dup.is_err(),
            "duplicate (provider, email) must fail UNIQUE constraint"
        );
    }

    #[tokio::test]
    async fn get_and_list_accounts_parse_provider_instead_of_hardcoding_google() {
        let (db, key) = test_db().await;
        let a = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("m"), "android-a")
            .await
            .expect("insert");

        // Bypass CHECK constraint to simulate a future/corrupt provider value.
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(db.pool())
            .await
            .expect("disable check");
        sqlx::query("UPDATE accounts SET provider = 'icloud' WHERE id = ?")
            .bind(a.id)
            .execute(db.pool())
            .await
            .expect("set unknown provider");
        sqlx::query("PRAGMA ignore_check_constraints = OFF")
            .execute(db.pool())
            .await
            .expect("enable check");

        let get_err = db
            .get_account(a.id)
            .await
            .expect_err("get_account must reject unknown provider");
        assert!(
            matches!(get_err, AppError::Internal(ref msg) if msg.contains("unknown provider")),
            "unexpected error: {get_err:?}"
        );

        let list_err = db
            .list_accounts()
            .await
            .expect_err("list_accounts must reject unknown provider");
        assert!(
            matches!(list_err, AppError::Internal(ref msg) if msg.contains("unknown provider")),
            "unexpected error: {list_err:?}"
        );
    }

    #[test]
    fn account_status_from_str_roundtrips_and_rejects_unknown() {
        for status in [
            AccountStatus::Ok,
            AccountStatus::Syncing,
            AccountStatus::NeedsRelink,
        ] {
            let parsed: AccountStatus = status.as_str().parse().expect("parse");
            assert_eq!(parsed, status);
        }
        let err = "bogus"
            .parse::<AccountStatus>()
            .expect_err("unknown status");
        assert!(matches!(err, AppError::Internal(_)));
    }

    #[tokio::test]
    async fn reset_stale_syncing_accounts_resets_only_syncing_rows() {
        let (db, key) = test_db().await;
        let ok_acct = db
            .upsert_google_account(&key, "ok@b.c", &SecretText::new("m1"), "android-1")
            .await
            .expect("ok");
        let syncing_acct = db
            .upsert_google_account(&key, "syncing@b.c", &SecretText::new("m2"), "android-2")
            .await
            .expect("syncing");
        let relink_acct = db
            .upsert_google_account(&key, "relink@b.c", &SecretText::new("m3"), "android-3")
            .await
            .expect("relink");

        db.set_account_status(syncing_acct.id, AccountStatus::Syncing)
            .await
            .expect("set syncing");
        db.set_account_status(relink_acct.id, AccountStatus::NeedsRelink)
            .await
            .expect("set relink");

        assert_eq!(db.reset_stale_syncing_accounts().await.expect("reset"), 1);
        assert_eq!(
            db.get_account(ok_acct.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::Ok
        );
        assert_eq!(
            db.get_account(syncing_acct.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::Ok
        );
        assert_eq!(
            db.get_account(relink_acct.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::NeedsRelink
        );
        assert_eq!(
            db.reset_stale_syncing_accounts().await.expect("idempotent"),
            0
        );

        // Single-account helper only updates rows currently in `syncing`.
        db.set_account_status(syncing_acct.id, AccountStatus::Syncing)
            .await
            .expect("set syncing again");
        assert!(
            db.reset_account_status_if_syncing(syncing_acct.id)
                .await
                .expect("reset single")
        );
        assert!(
            !db.reset_account_status_if_syncing(ok_acct.id)
                .await
                .expect("ok untouched")
        );
        assert!(
            !db.reset_account_status_if_syncing(relink_acct.id)
                .await
                .expect("relink untouched")
        );
        assert_eq!(
            db.get_account(relink_acct.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::NeedsRelink
        );
    }

    #[tokio::test]
    async fn set_account_status_if_generation_ignores_stale_generation() {
        let (db, key) = test_db().await;
        let v1 = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("m1"), "android-1")
            .await
            .expect("v1");
        let v2 = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("m2"), "android-2")
            .await
            .expect("v2");
        assert_eq!(v1.secret_generation, 1);
        assert_eq!(v2.secret_generation, 2);

        // Stale generation-1 NeedsRelink must be ignored.
        assert!(
            !db.set_account_status_if_generation(
                v1.id,
                v1.secret_generation,
                AccountStatus::NeedsRelink,
            )
            .await
            .expect("stale update")
        );
        assert_eq!(
            db.get_account(v1.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::Ok
        );

        // Matching generation-2 transition succeeds.
        assert!(
            db.set_account_status_if_generation(
                v2.id,
                v2.secret_generation,
                AccountStatus::NeedsRelink,
            )
            .await
            .expect("fresh update")
        );
        assert_eq!(
            db.get_account(v2.id)
                .await
                .expect("get")
                .expect("some")
                .status,
            AccountStatus::NeedsRelink
        );
    }

    #[tokio::test]
    async fn delete_account_cascades_related_rows_and_returns_purged_cache_files() {
        let (db, key) = test_db().await;
        let acct = db
            .upsert_google_account(&key, "del@example.com", &SecretText::new("m1"), "android-1")
            .await
            .expect("insert");
        let (dev, _tok) = db
            .create_device_direct("TV", &[acct.id], 1_000)
            .await
            .expect("dev");
        sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (?, 'google', 'MK1', 'DK1', 'photo')",
        )
        .bind(acct.id)
        .execute(db.pool())
        .await
        .expect("media");
        sqlx::query(
            "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                                 sync_generation, created_at, updated_at) \
             VALUES (?, 'ALB1', 'Trips', 1, 1, 1, 1, 1)",
        )
        .bind(acct.id)
        .execute(db.pool())
        .await
        .expect("album");
        sqlx::query(
            "INSERT INTO cache_entries (key, account_id, path, bytes, fetched_at, last_access) \
             VALUES ('k1', ?, 'aa/bb/k1-e1.jpg', 4096, 100, 100), \
                    ('k2_neg', ?, NULL, 0, 100, 100)",
        )
        .bind(acct.id)
        .bind(acct.id)
        .execute(db.pool())
        .await
        .expect("cache entries");

        let deleted = db
            .delete_account(acct.id)
            .await
            .expect("delete")
            .expect("existed");
        assert_eq!(deleted.id, acct.id);
        assert_eq!(deleted.email.as_deref(), Some("del@example.com"));
        assert_eq!(
            deleted.purged_cache_files,
            vec![PurgedCacheFile {
                path: "aa/bb/k1-e1.jpg".to_string(),
                bytes: 4096,
            }]
        );

        assert!(db.get_account(acct.id).await.expect("get").is_none());
        assert!(
            db.device_accounts(dev.id)
                .await
                .expect("dev accts")
                .is_empty()
        );
        let counts = db.counts().await.expect("counts");
        assert_eq!(counts.accounts, 0);
        assert_eq!(counts.media_items, 0);
        assert_eq!(counts.albums, 0);
        assert_eq!(counts.cache_entries, 0);

        assert!(
            db.delete_account(acct.id)
                .await
                .expect("second delete")
                .is_none()
        );
    }

    #[tokio::test]
    async fn set_account_resync_interval_roundtrips_validates_and_reports_missing() {
        let (db, key) = test_db().await;
        let acct = db
            .upsert_google_account(&key, "rr@example.com", &SecretText::new("m"), "a")
            .await
            .expect("insert");
        assert_eq!(acct.resync_interval_secs, None);
        assert_eq!(effective_resync_interval_secs(None, 1800), 1800);
        assert_eq!(effective_resync_interval_secs(Some(0), 1800), 0);
        assert_eq!(effective_resync_interval_secs(Some(30), 1800), 60);

        assert!(
            db.set_account_resync_interval(acct.id, Some(3600))
                .await
                .expect("set hourly")
        );
        assert_eq!(
            db.get_account(acct.id)
                .await
                .expect("get")
                .expect("some")
                .resync_interval_secs,
            Some(3600)
        );

        assert!(
            db.set_account_resync_interval(acct.id, Some(RESYNC_MANUAL_ONLY_SECS))
                .await
                .expect("set manual only")
        );
        assert_eq!(
            db.get_account(acct.id)
                .await
                .expect("get")
                .expect("some")
                .resync_interval_secs,
            Some(0)
        );

        assert!(
            db.set_account_resync_interval(acct.id, None)
                .await
                .expect("clear to default")
        );
        assert_eq!(
            db.get_account(acct.id)
                .await
                .expect("get")
                .expect("some")
                .resync_interval_secs,
            None
        );

        assert!(
            db.set_account_resync_interval(acct.id, Some(30))
                .await
                .is_err()
        );
        assert!(
            !db.set_account_resync_interval(999_999, Some(3600))
                .await
                .expect("missing account")
        );
    }
}
