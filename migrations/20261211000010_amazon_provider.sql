-- no-transaction
-- Allow 'amazon' as a linked account provider alongside 'google'.
--
-- SQLite cannot alter a CHECK constraint in place, so we rebuild `accounts`
-- with foreign keys disabled outside the transaction (PRAGMA foreign_keys is
-- a no-op inside an active transaction) so ON DELETE CASCADE children
-- (media_items, sync_state, device_accounts, cache_entries, albums) are
-- preserved untouched.
PRAGMA foreign_keys = OFF;

BEGIN IMMEDIATE;

CREATE TABLE accounts_new (
    id                INTEGER PRIMARY KEY,
    provider          TEXT NOT NULL CHECK (provider IN ('google', 'amazon')),
    email             TEXT,
    secret_enc        BLOB,
    android_id        TEXT,
    status            TEXT NOT NULL DEFAULT 'ok'
                      CHECK (status IN ('ok', 'syncing', 'needs_relink')),
    created_at        INTEGER NOT NULL,
    secret_generation INTEGER NOT NULL DEFAULT 0
);

INSERT INTO accounts_new
    (id, provider, email, secret_enc, android_id, status, created_at, secret_generation)
SELECT id, provider, email, secret_enc, android_id, status, created_at, secret_generation
FROM accounts;

DROP TABLE accounts;
ALTER TABLE accounts_new RENAME TO accounts;

CREATE UNIQUE INDEX idx_accounts_provider_email
    ON accounts (provider, email COLLATE NOCASE);

COMMIT;

PRAGMA foreign_keys = ON;
PRAGMA foreign_key_check;
