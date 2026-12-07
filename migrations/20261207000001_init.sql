-- Lumen TV initial schema. All timestamps are milliseconds since epoch (UTC)
-- unless a column name says otherwise. Queries are runtime-checked (no .sqlx
-- offline cache); see src/db/mod.rs.

CREATE TABLE accounts (
    id          INTEGER PRIMARY KEY,
    provider    TEXT NOT NULL CHECK (provider IN ('google')),
    email       TEXT,
    -- Versioned ChaCha20-Poly1305 blob (see crypto.rs); never plaintext.
    secret_enc  BLOB,
    android_id  TEXT,
    status      TEXT NOT NULL DEFAULT 'ok'
                CHECK (status IN ('ok', 'syncing', 'needs_relink')),
    created_at  INTEGER NOT NULL
);

CREATE TABLE media_items (
    id              INTEGER PRIMARY KEY,
    account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,
    -- Provider-native item key (Google media_key). Unique per account.
    provider_key    TEXT NOT NULL,
    -- Content-derived grouping key: slideshow shows one item per dedup group.
    dedup_key       TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('photo', 'video', 'other')),
    file_name       TEXT NOT NULL DEFAULT '',
    width           INTEGER,
    height          INTEGER,
    size_bytes      INTEGER NOT NULL DEFAULT 0,
    -- taken_at is UTC ms; tz_offset is the capture timezone offset in ms.
    taken_at        INTEGER NOT NULL DEFAULT 0,
    tz_offset       INTEGER NOT NULL DEFAULT 0,
    content_version INTEGER NOT NULL DEFAULT 0,
    location_name   TEXT,
    is_trashed      INTEGER NOT NULL DEFAULT 0 CHECK (is_trashed IN (0, 1)),
    is_archived     INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
    is_locked       INTEGER NOT NULL DEFAULT 0 CHECK (is_locked IN (0, 1)),
    is_favorite     INTEGER NOT NULL DEFAULT 0 CHECK (is_favorite IN (0, 1)),
    updated_at      INTEGER NOT NULL DEFAULT 0,
    UNIQUE (account_id, provider_key)
);
CREATE INDEX idx_media_dedup ON media_items (account_id, dedup_key);
CREATE INDEX idx_media_slideshow ON media_items
    (account_id, kind, is_trashed, is_archived, is_locked, taken_at);

-- Explicit sync state machine: status replaces token+bool inference.
--   uninitialized -> initializing -> ready <-> needs_resync
CREATE TABLE sync_state (
    account_id    INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    status        TEXT NOT NULL DEFAULT 'uninitialized'
                  CHECK (status IN ('uninitialized', 'initializing', 'ready', 'needs_resync')),
    sync_token    TEXT,
    resume_token  TEXT,
    last_sync_at  INTEGER,
    last_error    TEXT
);

CREATE TABLE devices (
    id             INTEGER PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',
    -- SHA-256 hex of the device token; the token itself is never stored.
    token_hash     TEXT NOT NULL UNIQUE,
    slideshow_seed INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    last_seen      INTEGER
);

CREATE TABLE device_accounts (
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, account_id)
);

-- Device-code pairing. Only hashes stored; attempts capped by the handler.
CREATE TABLE pairings (
    device_code_hash   TEXT PRIMARY KEY,
    user_code_hash     TEXT NOT NULL,
    attempts           INTEGER NOT NULL DEFAULT 0,
    expires_at         INTEGER NOT NULL,
    approved_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    created_at         INTEGER NOT NULL
);

-- Committed cache entries. path IS NULL marks a negative (404) entry.
CREATE TABLE cache_entries (
    key          TEXT PRIMARY KEY,
    account_id   INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
    path         TEXT,
    bytes        INTEGER NOT NULL DEFAULT 0,
    content_type TEXT,
    etag         TEXT,
    fetched_at   INTEGER NOT NULL,
    last_access  INTEGER NOT NULL
);
CREATE INDEX idx_cache_last_access ON cache_entries (last_access);
