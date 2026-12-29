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

use crate::crypto::SecretText;
use crate::db::DeviceId;
use crate::db::accounts::AccountStatus;
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;

mod pairing;
mod store;

#[cfg(test)]
mod tests;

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
pub const DEFAULT_DEVICE_NAME: &str = "Lumen TV";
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

impl Device {
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.id)
    }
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
