-- Track the originating provider media key on cache_entries so sync deletions,
-- sweeps, and transitions to trashed/archived/locked can purge cached rows and
-- disk files immediately instead of waiting for ttl + grace (37 days).
ALTER TABLE cache_entries ADD COLUMN provider TEXT;
ALTER TABLE cache_entries ADD COLUMN provider_key TEXT;
CREATE INDEX idx_cache_entries_account_provider_key
    ON cache_entries (account_id, provider_key);
