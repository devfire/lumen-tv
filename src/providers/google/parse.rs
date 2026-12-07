//! Typed extraction from generic wire fields: library pages and media
//! items. Field paths transcribed from gpmc `db_update_parser.py` and
//! verified live by the spike.
//!
//! Item field map (details = field 2): `4` name, `7` utc_ts (ms),
//! `8` tz_offset (ms), `10` size, `13.1` dedup hash, `16.3` trash,
//! `26` content_version, `29.1` archived, `31.1` favorite, `39.1` locked.
//! Type/dimensions at field 5; location name at `17.5.2.1`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::wire::{
    WireResult, get_all_len, get_len, get_string, get_varint, nested_string, nested_varint,
    parse_fields, sub_fields,
};

pub use crate::providers::MediaKind;

fn media_kind_from_google_type(t: u64) -> MediaKind {
    match t {
        1 => MediaKind::Photo,
        2 => MediaKind::Video,
        _ => MediaKind::Other,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MediaItem {
    pub media_key: String,
    pub dedup_key: String,
    pub kind: MediaKind,
    pub file_name: String,
    pub width: Option<u64>,
    pub height: Option<u64>,
    pub utc_timestamp: u64,
    pub tz_offset: i64,
    pub size_bytes: u64,
    pub content_version: u64,
    pub is_trashed: bool,
    pub is_archived: bool,
    pub is_favorite: bool,
    pub is_locked: bool,
    pub location_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LibraryPage {
    pub resume_token: String,
    pub sync_token: String,
    /// Server asks for another delta cycle (`1.7 == 2`).
    pub trigger_next: bool,
    pub items: Vec<MediaItem>,
    pub items_skipped: usize,
    pub deletions: Vec<String>,
}

pub fn parse_media_item(raw: &[u8]) -> WireResult<MediaItem> {
    let item = parse_fields(raw)?;
    let media_key = get_string(&item, 1).ok_or(super::wire::WireError::MalformedItem)?;
    let mut out = MediaItem {
        media_key: media_key.clone(),
        dedup_key: media_key,
        kind: MediaKind::Other,
        file_name: String::new(),
        width: None,
        height: None,
        utc_timestamp: 0,
        tz_offset: 0,
        size_bytes: 0,
        content_version: 0,
        is_trashed: false,
        is_archived: false,
        is_favorite: false,
        is_locked: false,
        location_name: None,
    };
    if let Some(d2) = sub_fields(&item, 2, 1)? {
        out.file_name = get_string(&d2, 4).unwrap_or_default();
        out.utc_timestamp = get_varint(&d2, 7).unwrap_or(0);
        // Varint encodes the signed offset as two's-complement bits.
        out.tz_offset = get_varint(&d2, 8).unwrap_or(0).cast_signed();
        out.size_bytes = get_varint(&d2, 10).unwrap_or(0);
        out.content_version = get_varint(&d2, 26).unwrap_or(0);
        out.is_trashed = nested_varint(&d2, &[16, 3])?.unwrap_or(0) != 0;
        out.is_archived = nested_varint(&d2, &[29, 1])?.unwrap_or(0) == 1;
        out.is_favorite = nested_varint(&d2, &[31, 1])?.unwrap_or(0) == 1;
        out.is_locked = nested_varint(&d2, &[39, 1])?.unwrap_or(0) == 1;
        out.dedup_key = extract_dedup_key(&d2)?.unwrap_or_else(|| out.media_key.clone());
    }
    if let Some(d5) = sub_fields(&item, 5, 1)? {
        out.kind = media_kind_from_google_type(get_varint(&d5, 1).unwrap_or(0));
        // photo: 5.2.1.9.{1,2}; video: 5.3.4.{4,5}
        out.width = nested_varint(&d5, &[2, 1, 9, 1])?;
        out.height = nested_varint(&d5, &[2, 1, 9, 2])?;
        if out.width.is_none() {
            out.width = nested_varint(&d5, &[3, 4, 4])?;
            out.height = nested_varint(&d5, &[3, 4, 5])?;
        }
    }
    out.location_name = nested_string(&item, &[17, 5, 2, 1])?;
    Ok(out)
}

/// gpmc dedup logic: first string-ish value in `2.21` whose field number
/// starts with '1', else URL-safe base64 of the hash bytes at `2.13.1`,
/// else `None` (caller falls back to the media key).
fn extract_dedup_key(details: &super::wire::Fields) -> WireResult<Option<String>> {
    if let Some(container) = sub_fields(details, 21, 2)? {
        let mut candidates: Vec<(u32, String)> = container
            .iter()
            .filter(|(n, _)| n.to_string().starts_with('1'))
            .filter_map(|(n, v)| match v {
                super::wire::Wire::Len(raw) => String::from_utf8(raw.clone()).ok().map(|s| (*n, s)),
                super::wire::Wire::Varint(_)
                | super::wire::Wire::Fixed64(_)
                | super::wire::Wire::Fixed32(_) => None,
            })
            .collect();
        candidates.sort_by_key(|(n, _)| *n);
        if let Some((_, s)) = candidates.into_iter().next()
            && !s.is_empty()
        {
            return Ok(Some(s));
        }
    }
    if let Some(hash_msg) = sub_fields(details, 13, 2)?
        && let Some(hash) = get_len(&hash_msg, 1)
        && !hash.is_empty()
    {
        return Ok(Some(URL_SAFE_NO_PAD.encode(hash)));
    }
    Ok(None)
}

fn parse_deletion_key(raw: &[u8]) -> WireResult<Option<String>> {
    let d = parse_fields(raw)?;
    if nested_varint(&d, &[1, 1])?.unwrap_or(0) == 1 {
        return nested_string(&d, &[1, 2, 1]);
    }
    Ok(None)
}

/// `parse_db_update` equivalent: root `1.1` resume, `1.2` items, `1.6`
/// sync, `1.7` trigger (==2), `1.9` deletions (`1.1` type==1 -> `1.2.1` key).
pub fn parse_library_page(body: &[u8]) -> WireResult<LibraryPage> {
    let root = parse_fields(body)?;
    let inner = sub_fields(&root, 1, 0)?.ok_or(super::wire::WireError::MissingTemplateField)?;
    let mut page = LibraryPage {
        resume_token: get_string(&inner, 1).unwrap_or_default(),
        sync_token: get_string(&inner, 6).unwrap_or_default(),
        trigger_next: get_varint(&inner, 7) == Some(2),
        items: Vec::new(),
        items_skipped: 0,
        deletions: Vec::new(),
    };
    for raw in get_all_len(&inner, 2) {
        match parse_media_item(raw) {
            Ok(item) => page.items.push(item),
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparsable media item");
                page.items_skipped += 1;
            }
        }
    }
    for raw in get_all_len(&inner, 9) {
        match parse_deletion_key(raw) {
            Ok(Some(key)) => page.deletions.push(key),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparsable deletion entry");
            }
        }
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::super::wire::{Wire, encode_fields};
    use super::*;

    fn len_field(num: u32, raw: Vec<u8>) -> (u32, Wire) {
        (num, Wire::Len(raw))
    }

    fn var_field(num: u32, v: u64) -> (u32, Wire) {
        (num, Wire::Varint(v))
    }

    fn msg(fields: Vec<(u32, Wire)>) -> Vec<u8> {
        encode_fields(&fields)
    }

    #[test]
    fn parses_photo_item_fields() {
        let details = msg(vec![
            len_field(4, b"IMG_1.jpg".to_vec()),
            var_field(7, 1_700_000_000_000),
            var_field(8, (-18_000_000i64).cast_unsigned()),
            var_field(10, 12345),
            var_field(26, 7),
            len_field(31, msg(vec![var_field(1, 1)])),
        ]);
        let dims = msg(vec![var_field(1, 4032), var_field(2, 3024)]);
        let type_block = msg(vec![
            var_field(1, 1),
            len_field(2, msg(vec![len_field(1, msg(vec![len_field(9, dims)]))])),
        ]);
        let raw = msg(vec![
            len_field(1, b"KEY1".to_vec()),
            len_field(2, details),
            len_field(5, type_block),
        ]);
        let item = parse_media_item(&raw).expect("item");
        assert_eq!(item.media_key, "KEY1");
        assert_eq!(item.dedup_key, "KEY1"); // fallback: no dedup data
        assert_eq!(item.kind, MediaKind::Photo);
        assert_eq!(item.file_name, "IMG_1.jpg");
        assert_eq!(item.width, Some(4032));
        assert_eq!(item.height, Some(3024));
        assert_eq!(item.utc_timestamp, 1_700_000_000_000);
        assert_eq!(item.tz_offset, -18_000_000);
        assert_eq!(item.size_bytes, 12345);
        assert_eq!(item.content_version, 7);
        assert!(item.is_favorite);
        assert!(!item.is_trashed);
    }

    #[test]
    fn page_extracts_tokens_items_and_deletions() {
        let deletion = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 1),
                len_field(2, msg(vec![len_field(1, b"DEADKEY".to_vec())])),
            ]),
        )]);
        let inner = msg(vec![
            len_field(1, b"RESUME".to_vec()),
            len_field(6, b"SYNC".to_vec()),
            var_field(7, 2),
            len_field(9, deletion),
        ]);
        let body = msg(vec![len_field(1, inner)]);
        let page = parse_library_page(&body).expect("page");
        assert_eq!(page.resume_token, "RESUME");
        assert_eq!(page.sync_token, "SYNC");
        assert!(page.trigger_next);
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
    }

    #[test]
    fn truncated_page_never_panics() {
        let inner = msg(vec![len_field(1, b"R".to_vec())]);
        let body = msg(vec![len_field(1, inner)]);
        for end in 0..body.len() {
            drop(parse_library_page(&body[..end]));
        }
    }

    #[test]
    fn malformed_deletion_entries_are_skipped_consistently() {
        let valid_deletion = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 1),
                len_field(2, msg(vec![len_field(1, b"DEADKEY".to_vec())])),
            ]),
        )]);
        // Outer deletion bytes are truncated varint (invalid at top level).
        let bad_outer = vec![0x80];
        // Outer deletion has valid field 1, whose nested bytes are truncated.
        let bad_inner = msg(vec![len_field(1, vec![0x80])]);

        let inner = msg(vec![
            len_field(9, bad_outer),
            len_field(9, bad_inner),
            len_field(9, valid_deletion),
        ]);
        let body = msg(vec![len_field(1, inner)]);
        let page = parse_library_page(&body).expect("malformed deletions should not abort page");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
    }
}
