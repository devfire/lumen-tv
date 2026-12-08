-- Distinguish permanent origin rejections (too_large, invalid_content_type)
-- from origin 404s in negative cache entries (path IS NULL). Legacy negative
-- rows with negative_kind IS NULL continue to decode as not_found.
ALTER TABLE cache_entries
    ADD COLUMN negative_kind TEXT
    CHECK (
        negative_kind IS NULL
        OR negative_kind IN ('not_found', 'too_large', 'invalid_content_type')
    );
