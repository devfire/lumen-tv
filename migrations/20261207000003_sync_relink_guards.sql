-- Concurrency guards for sync and account relinking (#16):
-- 1. sync_state.version enables compare-and-swap on every page commit so
--    concurrent sync processes (e.g. CLI vs serve) cannot overwrite tokens
--    or inject ghost items from stale views.
-- 2. accounts.secret_generation increments on every credential upsert so
--    in-flight syncs or thumbnail fetches using a superseded master token
--    cannot overwrite a freshly relinked account back to needs_relink.

ALTER TABLE sync_state
    ADD COLUMN version INTEGER NOT NULL DEFAULT 0;

ALTER TABLE accounts
    ADD COLUMN secret_generation INTEGER NOT NULL DEFAULT 0;
