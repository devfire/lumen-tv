//! JSON response parser for Amazon Photos `/drive/v1/search`.
//!
//! Amazon's search payload is an evolving third-party wire format, so unknown
//! fields are intentionally ignored: rejecting them would break sync whenever
//! Amazon adds one.
//! Collection counts and node IDs are bounded and validated before mapping
//! into domain [`MediaItem`] records.

use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::providers::MediaKind;
use crate::providers::google::parse::MediaItem;

/// Maximum node ID length accepted from upstream (matches Google's key cap).
pub const MAX_NODE_ID_LEN: usize = 512;
/// Maximum items accepted in a single search page response.
pub const MAX_PAGE_ITEMS: usize = 1000;

/// Parsed page from `GET /drive/v1/search`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AmazonSearchPage {
    pub total_count: u64,
    /// Number of raw node entries returned by upstream (used to advance offset).
    pub raw_count: usize,
    pub items: Vec<MediaItem>,
    pub items_skipped: usize,
}

/// Validate an Amazon node ID for safe URL path interpolation (`[A-Za-z0-9_-]{1,512}`).
pub fn validate_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= MAX_NODE_ID_LEN
        && node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// Intentionally omits `deny_unknown_fields`: third-party Amazon Photos API
// evolves independently and adds metadata fields without notice.
//
// `count` and `data` are required: a 200 that lacks them is not an empty
// library, and reading it as one would sweep every synced row (#40).
#[derive(Deserialize)]
struct SearchResponseWire {
    count: u64,
    data: Vec<NodeWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeWire {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    is_favorite: bool,
    #[serde(default)]
    modified_date: Option<String>,
    #[serde(default)]
    content_properties: Option<ContentPropertiesWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContentPropertiesWire {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    md5: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    content_date: Option<String>,
    #[serde(default)]
    image: Option<ImagePropertiesWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImagePropertiesWire {
    #[serde(default)]
    width: Option<u64>,
    #[serde(default)]
    height: Option<u64>,
    #[serde(default)]
    date_time_original: Option<String>,
    #[serde(default)]
    location: Option<String>,
}

fn classify_kind(content_type: Option<&str>) -> MediaKind {
    let Some(raw) = content_type else {
        return MediaKind::Photo;
    };
    let lower = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if lower.starts_with("image/") {
        MediaKind::Photo
    } else if lower.starts_with("video/") {
        MediaKind::Video
    } else {
        MediaKind::Other
    }
}

/// Parse an ISO-8601 / RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM|-HH:MM]`)
/// into `(utc_ms, tz_offset_ms)`. Returns `None` on malformed dates.
pub fn parse_iso8601_ms(raw: &str) -> Option<(u64, i64)> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }

    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let minute: u32 = s.get(14..16)?.parse().ok()?;
    let second: u32 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let frac_str = after_dot.get(..frac_len)?;
        let mut digits = [0u32; 3];
        for (i, b) in frac_str.bytes().take(3).enumerate() {
            if let Some(slot) = digits.get_mut(i) {
                *slot = u32::from(b - b'0');
            }
        }
        millis = i64::from(digits[0] * 100 + digits[1] * 10 + digits[2]);
        rest = after_dot.get(frac_len..)?;
    }

    let tz_offset_ms: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else {
        let (sign, tz_rest) = match rest.as_bytes().first() {
            Some(b'+') => (1i64, rest.get(1..)?),
            Some(b'-') => (-1i64, rest.get(1..)?),
            _ => return None,
        };
        let (tz_h, tz_m): (u32, u32) =
            if tz_rest.len() == 5 && tz_rest.as_bytes().get(2) == Some(&b':') {
                (
                    tz_rest.get(0..2)?.parse().ok()?,
                    tz_rest.get(3..5)?.parse().ok()?,
                )
            } else if tz_rest.len() == 4 {
                (
                    tz_rest.get(0..2)?.parse().ok()?,
                    tz_rest.get(2..4)?.parse().ok()?,
                )
            } else {
                return None;
            };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign.checked_mul(
            i64::from(tz_h)
                .checked_mul(3_600_000)?
                .checked_add(i64::from(tz_m).checked_mul(60_000)?)?,
        )?
    };

    let days = days_from_civil(year, month, day)?;
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second.min(59)))?;
    let local_ms = local_secs.checked_mul(1000)?.checked_add(millis)?;
    let utc_ms = local_ms.checked_sub(tz_offset_ms)?;
    let utc_u64 = u64::try_from(utc_ms).ok()?;
    Some((utc_u64, tz_offset_ms))
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = if y >= 0 { y } else { y.checked_sub(399)? } / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m = i64::from(month);
    let d = i64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Parse a bounded `/drive/v1/search` JSON payload into [`AmazonSearchPage`].
pub fn parse_search_response(bytes: &[u8]) -> AppResult<AmazonSearchPage> {
    let wire: SearchResponseWire = serde_json::from_slice(bytes)
        .map_err(|e| AppError::Upstream(format!("malformed Amazon search JSON: {e}")))?;

    if wire.data.len() > MAX_PAGE_ITEMS {
        return Err(AppError::Upstream(format!(
            "Amazon search page returned {} items, exceeding cap of {MAX_PAGE_ITEMS}",
            wire.data.len()
        )));
    }

    let raw_count = wire.data.len();
    let mut items = Vec::with_capacity(raw_count);
    let mut items_skipped = 0usize;

    for node in wire.data {
        if !validate_node_id(&node.id) {
            tracing::debug!(node_id = %node.id, "skipping Amazon node with invalid id");
            items_skipped += 1;
            continue;
        }
        let cp = node.content_properties;
        let img = cp.as_ref().and_then(|c| c.image.as_ref());

        let dedup_key = cp
            .as_ref()
            .and_then(|c| c.md5.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&node.id)
            .to_string();

        let kind = classify_kind(cp.as_ref().and_then(|c| c.content_type.as_deref()));

        let date_str = cp
            .as_ref()
            .and_then(|c| c.content_date.as_deref())
            .or_else(|| img.and_then(|i| i.date_time_original.as_deref()))
            .or(node.modified_date.as_deref());
        let (utc_timestamp, tz_offset) = date_str.and_then(parse_iso8601_ms).unwrap_or((0, 0));

        let is_trashed = !node.status.is_empty() && !node.status.eq_ignore_ascii_case("AVAILABLE");
        let content_version = cp.as_ref().map(|c| c.version).unwrap_or(0).max(1);
        let size_bytes = cp.as_ref().map(|c| c.size).unwrap_or(0);
        let width = img.and_then(|i| i.width).filter(|&w| w > 0);
        let height = img.and_then(|i| i.height).filter(|&h| h > 0);
        let location_name = img
            .and_then(|i| i.location.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        items.push(MediaItem {
            media_key: node.id,
            dedup_key,
            kind,
            file_name: node.name,
            width,
            height,
            utc_timestamp,
            tz_offset,
            size_bytes,
            content_version,
            is_trashed,
            is_archived: false,
            is_locked: false,
            is_favorite: node.is_favorite,
            location_name,
            collection_key: None,
        });
    }

    Ok(AmazonSearchPage {
        total_count: wire.count,
        raw_count,
        items,
        items_skipped,
    })
}
