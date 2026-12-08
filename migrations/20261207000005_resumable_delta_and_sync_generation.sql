-- Resumable delta sync cycles and mark-and-sweep full resync (#19):
-- 1. sync_state.pending_sync_token and pending_trigger_next persist in-progress
--    delta cycle metadata alongside resume_token so interrupted, cancelled, or
--    page-budgeted delta cycles resume instead of restarting from state(old).
-- 2. sync_state.sync_generation and media_items.sync_generation enable atomic
--    mark-and-sweep when init/NeedsResync completes, removing rows deleted
--    upstream while the sync token was invalid.

ALTER TABLE sync_state
    ADD COLUMN pending_sync_token TEXT;

ALTER TABLE sync_state
    ADD COLUMN pending_trigger_next INTEGER NOT NULL DEFAULT 0
    CHECK (pending_trigger_next IN (0, 1));

ALTER TABLE sync_state
    ADD COLUMN sync_generation INTEGER NOT NULL DEFAULT 0
    CHECK (sync_generation >= 0);

ALTER TABLE media_items
    ADD COLUMN sync_generation INTEGER NOT NULL DEFAULT 0
    CHECK (sync_generation >= 0);

CREATE INDEX idx_media_sync_generation
    ON media_items (account_id, sync_generation);
