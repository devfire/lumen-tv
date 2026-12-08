-- Albums (Google Photos collections, spike-verified 2026-12-07):
-- 1. `albums` mirrors provider collections arriving at page field `3`
--    (`1` key, `2.5` title, `2.7` provider item count, `2.8` type). Rows are
--    stamped with `sync_generation` like `media_items` and swept on full
--    resync completion, so albums deleted upstream disappear atomically.
-- 2. `media_items.collection_key` records the collection each item copy
--    belongs to (item `details.1.1`); album membership is exactly the set of
--    copies pointing at the album, deduplicated for slideshow playback.

CREATE TABLE albums (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider_key TEXT NOT NULL,
    title TEXT,
    item_count INTEGER NOT NULL DEFAULT 0,
    collection_type INTEGER NOT NULL DEFAULT 0,
    sync_generation INTEGER NOT NULL DEFAULT 0
        CHECK (sync_generation >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (account_id, provider_key)
);

CREATE INDEX idx_albums_account ON albums (account_id);
CREATE INDEX idx_albums_sync_generation ON albums (account_id, sync_generation);

ALTER TABLE media_items
    ADD COLUMN collection_key TEXT;

CREATE INDEX idx_media_collection ON media_items (account_id, collection_key);