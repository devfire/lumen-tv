use crate::db::Db;
use crate::providers::MediaKind;
use crate::providers::model::MediaItem;

mod page;
mod resync;
mod validation;

pub(super) fn item(key: &str) -> MediaItem {
    MediaItem {
        media_key: key.to_string(),
        dedup_key: format!("dedup-{key}"),
        kind: MediaKind::Photo,
        file_name: format!("{key}.jpg"),
        width: Some(100),
        height: Some(80),
        utc_timestamp: 1_700_000_000_000,
        tz_offset: 0,
        size_bytes: 42,
        content_version: 1,
        is_trashed: false,
        is_archived: false,
        is_favorite: false,
        is_locked: false,
        location_name: None,
        collection_key: None,
    }
}

pub(super) async fn test_db() -> (Db, i64) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let id = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
    )
    .execute(db.pool())
    .await
    .expect("account")
    .last_insert_rowid();
    (db, id)
}
