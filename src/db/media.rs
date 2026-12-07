//! Read-side lookup of synced media items by row id (image fetch, and the
//! Step 5 slideshow queries build on this record shape).

use sqlx::Row;

use crate::error::AppResult;

use super::Db;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRecord {
    pub id: i64,
    pub account_id: i64,
    pub provider: String,
    /// Provider-native item key (Google media_key).
    pub provider_key: String,
    pub dedup_key: String,
    pub kind: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub content_version: i64,
    pub taken_at: i64,
    pub location_name: Option<String>,
    pub is_trashed: bool,
    pub is_archived: bool,
    pub is_locked: bool,
}

fn record_from_row(row: &sqlx::sqlite::SqliteRow) -> MediaRecord {
    MediaRecord {
        id: row.get("id"),
        account_id: row.get("account_id"),
        provider: row.get("provider"),
        provider_key: row.get("provider_key"),
        dedup_key: row.get("dedup_key"),
        kind: row.get("kind"),
        width: row.get("width"),
        height: row.get("height"),
        content_version: row.get("content_version"),
        taken_at: row.get("taken_at"),
        location_name: row.get("location_name"),
        is_trashed: row.get::<i64, _>("is_trashed") != 0,
        is_archived: row.get::<i64, _>("is_archived") != 0,
        is_locked: row.get::<i64, _>("is_locked") != 0,
    }
}

impl Db {
    pub async fn get_media_item(&self, media_id: i64) -> AppResult<Option<MediaRecord>> {
        let row = sqlx::query(
            "SELECT id, account_id, provider, provider_key, dedup_key, kind, width, height, \
                    content_version, taken_at, location_name, is_trashed, is_archived, is_locked \
             FROM media_items WHERE id = ?",
        )
        .bind(media_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(record_from_row))
    }
}
