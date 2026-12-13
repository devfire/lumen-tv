-- Drop write-only `cache_entries.provider` column (`account_id` + `provider_key`
-- already identifies the originating `media_items` row, and `accounts.provider`
-- holds the provider kind).
ALTER TABLE cache_entries DROP COLUMN provider;

-- Bump `library_generation` when `albums` rows or displayed metadata change so
-- the per-(device_id, library_generation) album summary cache invalidates on
-- renames, item_count/collection_type updates, inserts, and sweeps even when
-- `media_items` is untouched. Unchanged resync upserts that only touch
-- `sync_generation` / `updated_at` do not bump the counter.
CREATE TRIGGER trg_albums_insert_gen
AFTER INSERT ON albums
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_albums_delete_gen
AFTER DELETE ON albums
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_albums_update_gen
AFTER UPDATE OF id, account_id, provider_key, title, item_count, collection_type
ON albums
WHEN OLD.id IS NOT NEW.id
  OR OLD.account_id IS NOT NEW.account_id
  OR OLD.provider_key IS NOT NEW.provider_key
  OR OLD.title IS NOT NEW.title
  OR OLD.item_count IS NOT NEW.item_count
  OR OLD.collection_type IS NOT NEW.collection_type
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;
