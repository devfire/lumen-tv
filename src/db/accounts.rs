//! Account persistence: Google accounts with encrypted master tokens.
//!
//! The master token is encrypted with the account's own AAD
//! (`"<account_id>|google"`), which forces a two-phase write inside one
//! transaction: insert the row to learn its id, then store the ciphertext.
//! The `android_id` is generated once at first link and preserved across
//! relinks — Google must keep seeing the same device.

use std::str::FromStr;

use sqlx::Row;

use crate::crypto::{MasterKey, SecretText};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

use super::{Db, now_ms};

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
    pub created_at: i64,
}

/// Summary row combining `accounts`, `sync_state`, and media counts for the
/// web admin status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDashboardRow {
    pub id: i64,
    pub provider: ProviderKind,
    pub email: Option<String>,
    pub status: AccountStatus,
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
        let text = String::from_utf8(plain)
            .map_err(|_| AppError::Crypto("stored secret is not valid UTF-8"))?;
        Ok(SecretText::new(text))
    }
}

impl Db {
    /// Insert or refresh the Google account for `email`, encrypting the
    /// master token under its row AAD. An existing account keeps its
    /// original `android_id`; a fresh candidate is stored only for new
    /// accounts. Returns the stored row.
    pub async fn upsert_google_account(
        &self,
        key: &MasterKey,
        email: &str,
        master_token: &SecretText,
        candidate_android_id: &str,
    ) -> AppResult<Account> {
        let provider = ProviderKind::Google;
        let normalized_email = normalize_email(email);
        let mut tx = self.pool.begin().await?;

        let existing = sqlx::query(
            "SELECT id, android_id FROM accounts WHERE provider = ? AND email = ? COLLATE NOCASE",
        )
        .bind(provider.as_str())
        .bind(&normalized_email)
        .fetch_optional(&mut *tx)
        .await?;

        let (account_id, android_id) = match existing {
            Some(row) => {
                let id: i64 = row.try_get("id")?;
                let stored: Option<String> = row.try_get("android_id")?;
                let android_id = stored.unwrap_or_else(|| candidate_android_id.to_string());
                (id, android_id)
            }
            None => {
                let id = sqlx::query(
                    "INSERT INTO accounts (provider, email, secret_enc, android_id, status, created_at) \
                     VALUES (?, ?, NULL, ?, 'ok', ?)",
                )
                .bind(provider.as_str())
                .bind(&normalized_email)
                .bind(candidate_android_id)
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
                (id, candidate_android_id.to_string())
            }
        };

        let blob = key.encrypt(
            master_token.expose().as_bytes(),
            &account_aad(account_id, provider),
        )?;
        sqlx::query(
            "UPDATE accounts SET email = ?, secret_enc = ?, android_id = ?, status = 'ok' WHERE id = ?",
        )
        .bind(&normalized_email)
        .bind(&blob)
        .bind(&android_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        self.get_account(account_id)
            .await?
            .ok_or(AppError::Internal(
                "account vanished after upsert".to_string(),
            ))
    }

    pub async fn get_account(&self, account_id: i64) -> AppResult<Option<Account>> {
        let row = sqlx::query(
            "SELECT id, provider, email, secret_enc, android_id, status, created_at \
             FROM accounts WHERE id = ?",
        )
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    pub async fn list_accounts(&self) -> AppResult<Vec<Account>> {
        let rows = sqlx::query(
            "SELECT id, provider, email, secret_enc, android_id, status, created_at \
             FROM accounts ORDER BY id",
        )
        .fetch_all(&self.pool)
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
                 a.id, a.provider, a.email, a.status, \
                 COALESCE(s.status, 'uninitialized') AS sync_status, \
                 s.last_sync_at, s.last_error, \
                 (SELECT COUNT(*) FROM media_items m WHERE m.account_id = a.id) AS item_count \
             FROM accounts a \
             LEFT JOIN sync_state s ON s.account_id = a.id \
             ORDER BY a.id ASC",
        )
        .fetch_all(&self.pool)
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
                sync_status: row.try_get("sync_status")?,
                last_sync_at: row.try_get("last_sync_at")?,
                last_error: row.try_get("last_error")?,
                item_count: row.try_get("item_count")?,
            });
        }
        Ok(out)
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
    async fn upsert_roundtrip_decrypts_and_preserves_android_id() {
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

        // Relink: new master token, candidate android_id must NOT replace
        // the persisted one.
        let second = db
            .upsert_google_account(&key, "a@b.c", &SecretText::new("master-2"), "android-other")
            .await
            .expect("relink");
        assert_eq!(second.id, first.id);
        assert_eq!(second.android_id.as_deref(), Some("android-first"));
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
        assert_eq!(second.android_id.as_deref(), Some("android-1"));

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
        let err = "bogus".parse::<AccountStatus>().expect_err("unknown status");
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
}
