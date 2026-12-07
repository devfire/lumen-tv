-- Enforce uniqueness on accounts(provider, email) (case-insensitive) and
-- pairings(user_code_hash). Normalize any existing non-null account emails
-- before creating the unique index so upgrades succeed cleanly.
UPDATE accounts
SET email = LOWER(TRIM(email))
WHERE email IS NOT NULL;

CREATE UNIQUE INDEX idx_accounts_provider_email
    ON accounts (provider, email COLLATE NOCASE);

CREATE UNIQUE INDEX idx_pairings_user_code_hash
    ON pairings (user_code_hash);
