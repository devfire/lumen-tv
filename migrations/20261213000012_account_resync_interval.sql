-- Per-account periodic resync interval (Settings page).
-- NULL inherits the server default (sync.interval_secs, 30 min by default);
-- 0 means manual-only (never resync periodically); any other value is an
-- explicit interval in seconds, at least 60.
ALTER TABLE accounts
    ADD COLUMN resync_interval_secs INTEGER
    CHECK (
        resync_interval_secs IS NULL
        OR resync_interval_secs = 0
        OR resync_interval_secs >= 60
    );
