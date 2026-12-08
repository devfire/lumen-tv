-- Monotonic library generation counter for O(1) slideshow cache invalidation.
--
-- Bumped atomically inside any SQLite transaction that changes slideshow
-- eligibility, deduplication winners, album membership, or device-account
-- links (including in-process sync, separate CLI processes, and direct SQL).
-- Unchanged resync upserts that only touch `sync_generation` / `updated_at`
-- do not bump the counter.

CREATE TABLE library_generation (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL DEFAULT 0
);
INSERT INTO library_generation (id, generation) VALUES (1, 0);

CREATE TRIGGER trg_media_items_insert_gen
AFTER INSERT ON media_items
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_media_items_delete_gen
AFTER DELETE ON media_items
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_media_items_update_gen
AFTER UPDATE OF id, account_id, provider_key, dedup_key, kind, width, height,
                content_version, is_trashed, is_archived, is_locked, collection_key
ON media_items
WHEN OLD.id IS NOT NEW.id
  OR OLD.account_id IS NOT NEW.account_id
  OR OLD.provider_key IS NOT NEW.provider_key
  OR OLD.dedup_key IS NOT NEW.dedup_key
  OR OLD.kind IS NOT NEW.kind
  OR OLD.width IS NOT NEW.width
  OR OLD.height IS NOT NEW.height
  OR OLD.content_version IS NOT NEW.content_version
  OR OLD.is_trashed IS NOT NEW.is_trashed
  OR OLD.is_archived IS NOT NEW.is_archived
  OR OLD.is_locked IS NOT NEW.is_locked
  OR OLD.collection_key IS NOT NEW.collection_key
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_device_accounts_insert_gen
AFTER INSERT ON device_accounts
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_device_accounts_delete_gen
AFTER DELETE ON device_accounts
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER trg_device_accounts_update_gen
AFTER UPDATE ON device_accounts
BEGIN
    UPDATE library_generation SET generation = generation + 1 WHERE id = 1;
END;
