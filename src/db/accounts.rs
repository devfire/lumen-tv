//! Account persistence: Google accounts with encrypted master tokens.
//!
//! The master token is encrypted with the account's own AAD
//! (`"<account_id>|google"`), which forces a two-phase write inside one
//! transaction: insert the row to learn its id, then store the ciphertext.
//! The `android_id` is generated once at first link and preserved across
//! relinks — Google must keep seeing the same device.

use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::Row;

use crate::crypto::{MasterKey, SecretText};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

use super::Db;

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

    fn from_str(s: &str) -> AppResult<Self> {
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

/// AAD binding an account's ciphertext to its row.
pub fn account_aad(account_id: i64, provider: ProviderKind) -> Vec<u8> {
    format!("{account_id}|{}", provider.as_str()).into_bytes()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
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
        let mut tx = self.pool.begin().await?;

        let existing =
            sqlx::query("SELECT id, android_id FROM accounts WHERE provider = ? AND email = ?")
                .bind(provider.as_str())
                .bind(email)
                .fetch_optional(&mut *tx)
                .await?;

        let (account_id, android_id) = match existing {
            Some(row) => {
                let id: i64 = row.get("id");
                let stored: Option<String> = row.get("android_id");
                let android_id = stored.unwrap_or_else(|| candidate_android_id.to_string());
                (id, android_id)
            }
            None => {
                let id = sqlx::query(
                    "INSERT INTO accounts (provider, email, secret_enc, android_id, status, created_at) \
                     VALUES (?, ?, NULL, ?, 'ok', ?)",
                )
                .bind(provider.as_str())
                .bind(email)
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
            "UPDATE accounts SET secret_enc = ?, android_id = ?, status = 'ok' WHERE id = ?",
        )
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
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(Account {
                id: row.get("id"),
                provider: ProviderKind::Google,
                email: row.get("email"),
                secret_enc: row.get("secret_enc"),
                android_id: row.get("android_id"),
                status: AccountStatus::from_str(&row.get::<String, _>("status"))?,
                created_at: row.get("created_at"),
            })),
        }
    }

    pub async fn list_accounts(&self) -> AppResult<Vec<Account>> {
        let rows = sqlx::query(
            "SELECT id, provider, email, secret_enc, android_id, status, created_at \
             FROM accounts ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(Account {
                id: row.get("id"),
                provider: ProviderKind::Google,
                email: row.get("email"),
                secret_enc: row.get("secret_enc"),
                android_id: row.get("android_id"),
                status: AccountStatus::from_str(&row.get::<String, _>("status"))?,
                created_at: row.get("created_at"),
            });
        }
        Ok(out)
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
}
