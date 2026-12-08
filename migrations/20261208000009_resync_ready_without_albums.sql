-- Transition existing `ready` accounts that upgraded across 0006_albums.sql
-- without ever backfilling `albums` or `media_items.collection_key` to
-- `needs_resync`, so their next sync performs a full resync and populates
-- album metadata and collection links.
UPDATE sync_state
SET status = 'needs_resync',
    sync_token = NULL,
    resume_token = NULL,
    pending_sync_token = NULL,
    pending_trigger_next = 0,
    version = version + 1
WHERE status = 'ready'
  AND NOT EXISTS (
      SELECT 1 FROM albums a WHERE a.account_id = sync_state.account_id
  )
  AND EXISTS (
      SELECT 1 FROM media_items m
      WHERE m.account_id = sync_state.account_id
        AND m.collection_key IS NULL
  );
