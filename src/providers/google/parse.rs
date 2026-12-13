//! Typed extraction from generic wire fields: library pages and media
//! items. Field paths transcribed from gpmc `db_update_parser.py` and
//! verified live by the spike.
//!
//! Item field map (details = field 2): `1.1` collection (album) key,
//! `4` name, `7` utc_ts (ms), `8` tz_offset (ms), `10` size, `13.1` dedup
//! hash, `16.3` trash, `26` content_version, `29.1` archived, `31.1`
//! favorite, `39.1` locked. Type/dimensions at field 5; location name at
//! `17.5.2.1`. Collections (albums) arrive at page field `3`: `1` key,
//! `2.5` title, `2.7` provider item count, `2.8` collection type.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::wire::{
    Fields, Wire, WireError, WireResult, get_all_len, get_len, get_string, get_varint,
    nested_string, nested_varint, parse_fields, sub_fields,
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
    /// Collection (album) this item copy belongs to (`details.1.1`); every
    /// item copy points at exactly one collection.
    pub collection_key: Option<String>,
}

/// One collection (album) entry from page field `3`.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionItem {
    pub collection_key: String,
    pub title: Option<String>,
    pub item_count: u64,
    pub collection_type: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LibraryPage {
    pub resume_token: String,
    pub sync_token: String,
    /// Server asks for another delta cycle (`1.7 == 2`).
    pub trigger_next: bool,
    pub items: Vec<MediaItem>,
    pub items_skipped: usize,
    pub collections: Vec<CollectionItem>,
    pub collections_skipped: usize,
    pub deletions: Vec<String>,
    pub collection_deletions: Vec<String>,
}

fn opt_sub_fields(fields: &Fields, num: u32, depth: usize, media_key: &str) -> Option<Fields> {
    match sub_fields(fields, num, depth) {
        Ok(sub) => sub,
        Err(e) => {
            // Optional sub-message has an unexpected wire shape; fall back to
            // defaults rather than dropping the entire media item.
            tracing::debug!(
                media_key,
                field = num,
                error = %e,
                "ignoring malformed optional media sub-message"
            );
            None
        }
    }
}

fn opt_nested_varint(fields: &Fields, path: &[u32], depth: usize, media_key: &str) -> Option<u64> {
    match nested_varint(fields, path, depth) {
        Ok(val) => val,
        Err(e) => {
            // Optional metadata path has an unexpected wire shape; ignore it
            // rather than dropping the entire media item.
            tracing::debug!(
                media_key,
                ?path,
                error = %e,
                "ignoring malformed optional media varint path"
            );
            None
        }
    }
}

fn opt_nested_string(
    fields: &Fields,
    path: &[u32],
    depth: usize,
    media_key: &str,
) -> Option<String> {
    match nested_string(fields, path, depth) {
        Ok(val) => val,
        Err(e) => {
            // Optional metadata path has an unexpected wire shape; ignore it
            // rather than dropping the entire media item.
            tracing::debug!(
                media_key,
                ?path,
                error = %e,
                "ignoring malformed optional media string path"
            );
            None
        }
    }
}

pub fn parse_media_item(raw: &[u8]) -> WireResult<MediaItem> {
    parse_media_item_at(raw, 0)
}

fn parse_media_item_at(raw: &[u8], depth: usize) -> WireResult<MediaItem> {
    let item = parse_fields(raw)?;
    let media_key = get_string(&item, 1)
        .filter(|k| !k.is_empty())
        .ok_or(WireError::MalformedItem)?;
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
        collection_key: None,
    };
    let child_depth = depth.saturating_add(1);
    if let Some(d2) = opt_sub_fields(&item, 2, child_depth, &out.media_key) {
        out.file_name = get_string(&d2, 4).unwrap_or_default();
        out.utc_timestamp = get_varint(&d2, 7).unwrap_or(0);
        // Varint encodes the signed offset as two's-complement bits.
        out.tz_offset = get_varint(&d2, 8).unwrap_or(0).cast_signed();
        out.size_bytes = get_varint(&d2, 10).unwrap_or(0);
        out.content_version = get_varint(&d2, 26).unwrap_or(0);
        out.is_trashed =
            opt_nested_varint(&d2, &[16, 3], child_depth, &out.media_key).unwrap_or(0) != 0;
        out.is_archived =
            opt_nested_varint(&d2, &[29, 1], child_depth, &out.media_key).unwrap_or(0) == 1;
        out.is_favorite =
            opt_nested_varint(&d2, &[31, 1], child_depth, &out.media_key).unwrap_or(0) == 1;
        out.is_locked =
            opt_nested_varint(&d2, &[39, 1], child_depth, &out.media_key).unwrap_or(0) == 1;
        out.dedup_key = extract_dedup_key(&d2, child_depth, &out.media_key)
            .unwrap_or_else(|| out.media_key.clone());
        out.collection_key =
            opt_nested_string(&d2, &[1, 1], child_depth, &out.media_key).filter(|k| !k.is_empty());
    }
    if let Some(d5) = opt_sub_fields(&item, 5, child_depth, &out.media_key) {
        out.kind = media_kind_from_google_type(get_varint(&d5, 1).unwrap_or(0));
        // photo: 5.2.1.9.{1,2}; video: 5.3.4.{4,5}
        out.width = opt_nested_varint(&d5, &[2, 1, 9, 1], child_depth, &out.media_key);
        out.height = opt_nested_varint(&d5, &[2, 1, 9, 2], child_depth, &out.media_key);
        if out.width.is_none() {
            out.width = opt_nested_varint(&d5, &[3, 4, 4], child_depth, &out.media_key);
            out.height = out
                .height
                .or_else(|| opt_nested_varint(&d5, &[3, 4, 5], child_depth, &out.media_key));
        }
    }
    out.location_name = opt_nested_string(&item, &[17, 5, 2, 1], depth, &out.media_key);
    Ok(out)
}

/// gpmc dedup logic: first string-ish value in `2.21` whose field number
/// starts with '1', else URL-safe base64 of the hash bytes at `2.13.1`,
/// else `None` (caller falls back to the media key).
fn extract_dedup_key(details: &Fields, depth: usize, media_key: &str) -> Option<String> {
    let child_depth = depth.saturating_add(1);
    if let Some(container) = opt_sub_fields(details, 21, child_depth, media_key) {
        // Field numbers starting with '1' are 1, 10..=19, 100.. etc.; check
        // the leading decimal digit without allocating a String per field.
        // Empty strings are filtered before picking the lowest field number
        // so an empty low field cannot shadow a non-empty higher one.
        let best = container
            .iter()
            .filter(|(n, _)| {
                let mut m = *n;
                while m >= 10 {
                    m /= 10;
                }
                m == 1
            })
            .filter_map(|(n, v)| match v {
                Wire::Len(raw) => std::str::from_utf8(raw).ok().map(|s| (*n, s)),
                Wire::Varint(_) | Wire::Fixed64(_) | Wire::Fixed32(_) => None,
            })
            .filter(|(_, s)| !s.is_empty())
            .min_by_key(|(n, _)| *n);
        if let Some((_, s)) = best {
            return Some(s.to_owned());
        }
    }
    if let Some(hash_msg) = opt_sub_fields(details, 13, child_depth, media_key)
        && let Some(hash) = get_len(&hash_msg, 1)
        && !hash.is_empty()
    {
        return Some(URL_SAFE_NO_PAD.encode(hash));
    }
    None
}

/// Collection (album) entry: `1` key, `2.5` title, `2.7` provider item
/// count, `2.8` collection type. Missing/empty key yields `None` (the caller
/// counts it as skipped rather than failing the page).
fn parse_collection_item(raw: &[u8], depth: usize) -> WireResult<Option<CollectionItem>> {
    let coll = parse_fields(raw)?;
    let Some(key) = get_string(&coll, 1).filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let details = opt_sub_fields(&coll, 2, depth.saturating_add(1), &key);
    let (title, item_count, collection_type) = match details.as_ref() {
        Some(d) => (
            get_string(d, 5).filter(|t| !t.is_empty()),
            get_varint(d, 7).unwrap_or(0),
            get_varint(d, 8).unwrap_or(0),
        ),
        None => (None, 0, 0),
    };
    Ok(Some(CollectionItem {
        collection_key: key,
        title,
        item_count,
        collection_type,
    }))
}

#[derive(Debug, PartialEq, Eq)]
enum Deletion {
    Media(String),
    Collection(String),
}

fn describe_wire_fields(fields: &Fields) -> String {
    let mut parts = Vec::with_capacity(fields.len());
    for (num, val) in fields {
        let desc = match val {
            Wire::Varint(_) => format!("{num}:varint"),
            Wire::Fixed64(_) => format!("{num}:fixed64"),
            Wire::Len(raw) => format!("{num}:len({})", raw.len()),
            Wire::Fixed32(_) => format!("{num}:fixed32"),
        };
        parts.push(desc);
    }
    parts.join(", ")
}

fn parse_deletion_key(raw: &[u8], depth: usize) -> WireResult<Option<Deletion>> {
    let d = parse_fields(raw).map_err(|e| WireError::MalformedDeletion(Box::new(e)))?;
    let Some(inner) = sub_fields(&d, 1, depth.saturating_add(1))
        .map_err(|e| WireError::MalformedDeletion(Box::new(e)))?
    else {
        return Ok(None);
    };
    let kind = get_varint(&inner, 1).unwrap_or(0);
    let target_depth = depth.saturating_add(2);
    match kind {
        1 | 2 => {
            let sub2 = sub_fields(&inner, 2, target_depth)
                .map_err(|e| WireError::MalformedDeletion(Box::new(e)))?;
            let key = sub2
                .as_ref()
                .and_then(|f| get_string(f, 1))
                .filter(|k| !k.is_empty());
            match (kind, key) {
                (1, Some(k)) => Ok(Some(Deletion::Media(k))),
                (2, Some(k)) => Ok(Some(Deletion::Collection(k))),
                _ => {
                    let inner_shape = describe_wire_fields(&inner);
                    let sub2_shape = sub2
                        .as_ref()
                        .map(describe_wire_fields)
                        .unwrap_or_default();
                    tracing::warn!(
                        kind,
                        inner_fields = %inner_shape,
                        sub2_fields = %sub2_shape,
                        "skipping deletion entry without key at field 1.2.1"
                    );
                    Ok(None)
                }
            }
        }
        _ => Ok(None),
    }
}

/// `parse_db_update` equivalent: root `1.1` resume, `1.2` items, `1.3`
/// collections, `1.6` sync, `1.7` trigger (==2), `1.9` deletions (`1.1`
/// type==1 -> media `1.2.1` key, type==2 -> collection `1.2.1` key).
///
/// Any wire-corrupt deletion entry fails the entire page so the caller does not
/// advance the sync token past a corrupt response; valid protobuf deletion
/// entries that lack a key at `1.2.1` are logged and skipped so sync cannot
/// wedge on alternate server schemas.
pub fn parse_library_page(body: &[u8]) -> WireResult<LibraryPage> {
    let root = parse_fields(body)?;
    let inner = sub_fields(&root, 1, 1)?.ok_or(WireError::MissingTemplateField)?;
    let mut page = LibraryPage {
        resume_token: get_string(&inner, 1).unwrap_or_default(),
        sync_token: get_string(&inner, 6).unwrap_or_default(),
        trigger_next: get_varint(&inner, 7) == Some(2),
        items: Vec::new(),
        items_skipped: 0,
        collections: Vec::new(),
        collections_skipped: 0,
        deletions: Vec::new(),
        collection_deletions: Vec::new(),
    };
    for raw in get_all_len(&inner, 3) {
        match parse_collection_item(raw, 2) {
            Ok(Some(coll)) => page.collections.push(coll),
            Ok(None) => page.collections_skipped += 1,
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparsable collection entry");
                page.collections_skipped += 1;
            }
        }
    }
    for raw in get_all_len(&inner, 2) {
        match parse_media_item_at(raw, 2) {
            Ok(item) => page.items.push(item),
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparsable media item");
                page.items_skipped += 1;
            }
        }
    }
    for raw in get_all_len(&inner, 9) {
        match parse_deletion_key(raw, 2)? {
            Some(Deletion::Media(key)) => page.deletions.push(key),
            Some(Deletion::Collection(key)) => page.collection_deletions.push(key),
            None => {}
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
    fn page_extracts_collections_and_item_collection_keys() {
        let coll_details = msg(vec![
            len_field(5, b"Tokyo".to_vec()),
            var_field(7, 86),
            var_field(8, 1),
        ]);
        let collection = msg(vec![
            len_field(1, b"ALB1".to_vec()),
            len_field(2, coll_details),
        ]);
        let item_details = msg(vec![
            len_field(1, msg(vec![len_field(1, b"ALB1".to_vec())])),
            len_field(4, b"A.jpg".to_vec()),
        ]);
        let item = msg(vec![
            len_field(1, b"ITEM1".to_vec()),
            len_field(2, item_details),
        ]);
        let keyless = msg(vec![len_field(2, msg(vec![len_field(5, b"X".to_vec())]))]);
        let inner = msg(vec![
            len_field(1, b"RESUME".to_vec()),
            len_field(2, item),
            len_field(3, collection),
            len_field(3, keyless),
        ]);
        let body = msg(vec![len_field(1, inner)]);
        let page = parse_library_page(&body).expect("page");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].collection_key.as_deref(), Some("ALB1"));
        assert_eq!(page.collections.len(), 1);
        assert_eq!(page.collections[0].collection_key, "ALB1");
        assert_eq!(page.collections[0].title.as_deref(), Some("Tokyo"));
        assert_eq!(page.collections[0].item_count, 86);
        assert_eq!(page.collections[0].collection_type, 1);
        assert_eq!(page.collections_skipped, 1);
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
    fn dedup_empty_low_field_does_not_shadow_nonempty_higher_field() {
        // Field 1 (starts with 1) is empty; field 12 must win instead of
        // the empty value shadowing it.
        let container = msg(vec![
            len_field(1, Vec::new()),
            len_field(12, b"DEDUP12".to_vec()),
        ]);
        let details = msg(vec![len_field(21, container)]);
        let fields = parse_fields(&details).expect("fields");
        assert_eq!(
            extract_dedup_key(&fields, 0, "KEY").as_deref(),
            Some("DEDUP12")
        );
    }

    #[test]
    fn malformed_optional_fields_do_not_drop_media_item() {
        // b"hello" triggers UnsupportedWireType(4) because 'l' (0x6c) has wire type 4.
        let bad_submsg = b"hello".to_vec();

        // Item with malformed location (field 17), trash (2.16), archived (2.29),
        // locked (2.39), and dedup container (2.21), plus a valid 2.13.1 hash.
        let details = msg(vec![
            len_field(4, b"VACATION.jpg".to_vec()),
            var_field(7, 1_700_000_000_000),
            len_field(13, msg(vec![len_field(1, b"\x01\x02\x03".to_vec())])),
            len_field(16, bad_submsg.clone()),
            len_field(21, bad_submsg.clone()),
            len_field(29, bad_submsg.clone()),
            len_field(31, msg(vec![var_field(1, 1)])),
            len_field(39, bad_submsg.clone()),
        ]);
        let dims = msg(vec![var_field(1, 1920), var_field(2, 1080)]);
        let type_block = msg(vec![
            var_field(1, 1),
            len_field(2, msg(vec![len_field(1, msg(vec![len_field(9, dims)]))])),
        ]);
        let raw = msg(vec![
            len_field(1, b"KEY_LOC".to_vec()),
            len_field(2, details),
            len_field(5, type_block),
            len_field(17, bad_submsg.clone()),
        ]);
        let item = parse_media_item(&raw).expect("malformed optional fields must not drop item");
        assert_eq!(item.media_key, "KEY_LOC");
        assert_eq!(item.dedup_key, URL_SAFE_NO_PAD.encode(b"\x01\x02\x03"));
        assert_eq!(item.file_name, "VACATION.jpg");
        assert_eq!(item.kind, MediaKind::Photo);
        assert_eq!(item.width, Some(1920));
        assert_eq!(item.height, Some(1080));
        assert!(item.is_favorite);
        assert!(!item.is_trashed);
        assert!(!item.is_archived);
        assert!(!item.is_locked);
        assert_eq!(item.location_name, None);

        // Video item where photo dims path (5.2) is malformed still extracts video dims (5.3.4).
        let video_type = msg(vec![
            var_field(1, 2),
            len_field(2, bad_submsg.clone()),
            len_field(
                3,
                msg(vec![len_field(
                    4,
                    msg(vec![var_field(4, 3840), var_field(5, 2160)]),
                )]),
            ),
        ]);
        let video_raw = msg(vec![
            len_field(1, b"KEY_VID".to_vec()),
            len_field(5, video_type),
        ]);
        let video = parse_media_item(&video_raw).expect("video item must parse");
        assert_eq!(video.kind, MediaKind::Video);
        assert_eq!(video.width, Some(3840));
        assert_eq!(video.height, Some(2160));

        // Even when details (field 2) and type (field 5) themselves are non-message bytes,
        // a valid media_key keeps the item with defaults.
        let minimal_bad = msg(vec![
            len_field(1, b"KEY_MIN".to_vec()),
            len_field(2, bad_submsg.clone()),
            len_field(5, bad_submsg),
        ]);
        let min_item =
            parse_media_item(&minimal_bad).expect("malformed details/type must not drop item");
        assert_eq!(min_item.media_key, "KEY_MIN");
        assert_eq!(min_item.dedup_key, "KEY_MIN");
        assert_eq!(min_item.kind, MediaKind::Other);
    }

    #[test]
    fn missing_empty_or_corrupt_media_item_is_skipped_and_counted() {
        let valid = msg(vec![len_field(1, b"OK1".to_vec())]);
        let missing_key = msg(vec![len_field(2, msg(vec![var_field(7, 42)]))]);
        let empty_key = msg(vec![len_field(1, Vec::new())]);
        let non_utf8_key = msg(vec![len_field(1, vec![0xff, 0xfe])]);
        let corrupt_top = vec![0x80];

        assert_eq!(
            parse_media_item(&missing_key),
            Err(WireError::MalformedItem)
        );
        assert_eq!(parse_media_item(&empty_key), Err(WireError::MalformedItem));
        assert_eq!(
            parse_media_item(&non_utf8_key),
            Err(WireError::MalformedItem)
        );
        assert!(parse_media_item(&corrupt_top).is_err());

        let inner = msg(vec![
            len_field(2, valid),
            len_field(2, missing_key),
            len_field(2, empty_key),
            len_field(2, non_utf8_key),
            len_field(2, corrupt_top),
        ]);
        let body = msg(vec![len_field(1, inner)]);
        let page = parse_library_page(&body).expect("page with bad items still parses valid items");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].media_key, "OK1");
        assert_eq!(page.items_skipped, 4);
    }

    #[test]
    fn malformed_deletion_entry_fails_entire_page() {
        let valid_deletion = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 1),
                len_field(2, msg(vec![len_field(1, b"DEADKEY".to_vec())])),
            ]),
        )]);
        let wrap = |deletions: Vec<Vec<u8>>| {
            let mut fields = vec![
                len_field(6, b"NEXT_SYNC".to_vec()),
                len_field(9, valid_deletion.clone()),
            ];
            for d in deletions {
                fields.push(len_field(9, d));
            }
            msg(vec![len_field(1, msg(fields))])
        };

        // 1. Outer deletion bytes are truncated varint.
        let err = parse_library_page(&wrap(vec![vec![0x80]]))
            .expect_err("truncated outer deletion must fail page");
        assert!(matches!(err, WireError::MalformedDeletion(_)), "{err:?}");

        // 2. Nested field 1 is truncated.
        let err = parse_library_page(&wrap(vec![msg(vec![len_field(1, vec![0x80])])]))
            .expect_err("truncated inner deletion must fail page");
        assert!(matches!(err, WireError::MalformedDeletion(_)), "{err:?}");

        // 3. Type==1 deletion whose 1.2 key container is non-message bytes ("hello").
        let bad_target = msg(vec![len_field(
            1,
            msg(vec![var_field(1, 1), len_field(2, b"hello".to_vec())]),
        )]);
        let err = parse_library_page(&wrap(vec![bad_target]))
            .expect_err("malformed deletion target must fail page");
        assert!(matches!(err, WireError::MalformedDeletion(_)), "{err:?}");

        // 4. Well-formed deletion entries without a key at 1.2.1 (missing or empty,
        // for either media=1 or collection=2) are skipped rather than wedging sync.
        let empty_key = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 1),
                len_field(2, msg(vec![len_field(1, Vec::new())])),
            ]),
        )]);
        let page =
            parse_library_page(&wrap(vec![empty_key])).expect("empty media deletion key is skipped");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
        assert!(page.collection_deletions.is_empty());

        let missing_media_key = msg(vec![len_field(1, msg(vec![var_field(1, 1)]))]);
        let page = parse_library_page(&wrap(vec![missing_media_key]))
            .expect("missing media deletion key is skipped");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
        assert!(page.collection_deletions.is_empty());

        let missing_coll_key = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 2),
                len_field(3, msg(vec![len_field(1, b"ALT_FIELD".to_vec())])),
            ]),
        )]);
        let page = parse_library_page(&wrap(vec![missing_coll_key]))
            .expect("collection deletion without 1.2.1 is skipped");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
        assert!(page.collection_deletions.is_empty());

        // 5. Unknown deletion kind (not media=1 or collection=2) is ignored even
        // if field 2 has unrelated bytes.
        let unknown_kind = msg(vec![len_field(
            1,
            msg(vec![var_field(1, 99), len_field(2, b"hello".to_vec())]),
        )]);
        let page =
            parse_library_page(&wrap(vec![unknown_kind])).expect("unknown deletion is ignored");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
        assert!(page.collection_deletions.is_empty());

        // 6. Collection deletion (type==2) extracts collection_key into collection_deletions,
        // and malformed/missing key fails the page.
        let coll_deletion = msg(vec![len_field(
            1,
            msg(vec![
                var_field(1, 2),
                len_field(2, msg(vec![len_field(1, b"DEADALB".to_vec())])),
            ]),
        )]);
        let page =
            parse_library_page(&wrap(vec![coll_deletion])).expect("collection deletion is parsed");
        assert_eq!(page.deletions, vec!["DEADKEY".to_string()]);
        assert_eq!(page.collection_deletions, vec!["DEADALB".to_string()]);

        let bad_coll_deletion = msg(vec![len_field(
            1,
            msg(vec![var_field(1, 2), len_field(2, b"hello".to_vec())]),
        )]);
        let err = parse_library_page(&wrap(vec![bad_coll_deletion]))
            .expect_err("malformed collection deletion must fail page");
        assert!(matches!(err, WireError::MalformedDeletion(_)), "{err:?}");
    }
}
