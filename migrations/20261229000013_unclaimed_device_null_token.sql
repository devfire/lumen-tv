-- no-transaction
-- An approved-but-unclaimed device now has a NULL token_hash instead of a
-- 'pending:<random>' placeholder, and `claimed_devices` is the one definition
-- of "claimed". SQLite cannot drop NOT NULL in place, so `devices` is rebuilt
-- with foreign keys off (see the amazon_provider migration), which keeps the
-- device_accounts and pairings rows that reference it.
PRAGMA foreign_keys = OFF;

BEGIN IMMEDIATE;

CREATE TABLE devices_new (
    id             INTEGER PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',
    -- SHA-256 hex of the device token (the token itself is never stored);
    -- NULL until the TV claims it.
    token_hash     TEXT UNIQUE,
    slideshow_seed INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    last_seen      INTEGER
);

INSERT INTO devices_new (id, name, token_hash, slideshow_seed, created_at, last_seen)
SELECT id, name, CASE WHEN token_hash LIKE 'pending:%' THEN NULL ELSE token_hash END,
       slideshow_seed, created_at, last_seen
FROM devices;

DROP TABLE devices;
ALTER TABLE devices_new RENAME TO devices;

CREATE VIEW claimed_devices AS
SELECT id, name, token_hash, slideshow_seed, created_at, last_seen
FROM devices
WHERE token_hash IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;
PRAGMA foreign_key_check;
