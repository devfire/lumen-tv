//! SPIKE (Step 0, throwaway — see PLAN.md): prove the reverse-engineered Google
//! Photos mobile API works from Rust before building anything on top of it.
//!
//!   LUMEN_OAUTH_TOKEN=<oauth_token cookie> cargo run --bin spike [-- --pages 3 --items 10 --thumb]
//!
//! Flow: oauth_token -> master token (android.clients.google.com/auth)
//!       -> bearer (android.googleapis.com/auth)
//!       -> get_library_state (+ get_library_page_init while resume_token non-empty)
//!          using committed gpmc request templates with token fields patched in
//!       -> generic protobuf decode -> print MediaItems.
//! Tokens are never printed (lengths only).

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

type BoxErr = Box<dyn Error + Send + Sync>;

// ---------------------------------------------------------------------------
// Constants transcribed from gotohp core/googleauth.go + core/api.go and
// gpmc gpmc/api.py. See PLAN.md "Reference sources".
// ---------------------------------------------------------------------------
const EMBEDDED_SETUP_AUTH_ENDPOINT: &str = "https://android.clients.google.com/auth";
const BEARER_ENDPOINT: &str = "https://android.googleapis.com/auth";
const LIBRARY_ENDPOINT: &str =
    "https://photosdata-pa.googleapis.com/6439526531001121323/18047484249733410717";
const GOOGLE_PLAY_SERVICES_SIG: &str = "38918a453d07199354f8b19af05ec6562ced5788";
const GOOGLE_PHOTOS_PACKAGE: &str = "com.google.android.apps.photos";
const GOOGLE_PHOTOS_SIG: &str = "24bb24c05e47e0aefa68a58a766179d9b613a600";
const GOOGLE_PHOTOS_SERVICE: &str = "oauth2:openid https://www.googleapis.com/auth/mobileapps.native https://www.googleapis.com/auth/photos.native";
const PHOTOS_USER_AGENT: &str = "com.google.android.apps.photos/49029607 (Linux; U; Android 9; en_US; Pixel XL; Build/PQ2A.190205.001; Cronet/127.0.6510.5) (gzip)";
const AUTH_USER_AGENT: &str = "GoogleAuth/1.4 (Pixel XL PQ2A.190205.001); gzip";

const MAX_AUTH_BODY: usize = 64 * 1024;
const MAX_LIBRARY_BODY: usize = 32 * 1024 * 1024;
const MAX_PROTO_DEPTH: usize = 8;

// ===========================================================================
// Generic protobuf wire codec (subset: wire types 0, 1, 2, 5).
// Responses are decoded generically because gpmc has no complete response
// typedef (LIB_STATE_RESPONSE_FIX only pins one field); requests are static
// templates whose token fields (1.4 resume / 1.6 sync) we patch.
// ===========================================================================

#[derive(Debug, Clone, PartialEq)]
enum Wire {
    Varint(u64),
    Fixed64([u8; 8]),
    Len(Vec<u8>),
    Fixed32([u8; 4]),
}

type Fields = Vec<(u32, Wire)>;

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, BoxErr> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let byte = *data.get(*pos).ok_or("truncated varint")?;
        *pos += 1;
        if i == 9 && byte > 1 {
            return Err("varint overflows u64".into());
        }
        result |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err("varint too long".into())
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Parse one message level. Never panics on malformed/truncated input.
fn parse_fields(data: &[u8]) -> Result<Fields, BoxErr> {
    let mut fields = Fields::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let (num, wire_type) = ((key >> 3) as u32, (key & 0x7) as u8);
        if num == 0 {
            return Err("field number 0".into());
        }
        let value = match wire_type {
            0 => Wire::Varint(read_varint(data, &mut pos)?),
            1 => {
                let end = pos.checked_add(8).ok_or("overflow")?;
                let raw: [u8; 8] = data.get(pos..end).ok_or("truncated fixed64")?.try_into()?;
                pos = end;
                Wire::Fixed64(raw)
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?)?;
                let end = pos.checked_add(len).ok_or("overflow")?;
                let raw = data.get(pos..end).ok_or("truncated length-delimited")?;
                pos = end;
                Wire::Len(raw.to_vec())
            }
            5 => {
                let end = pos.checked_add(4).ok_or("overflow")?;
                let raw: [u8; 4] = data.get(pos..end).ok_or("truncated fixed32")?.try_into()?;
                pos = end;
                Wire::Fixed32(raw)
            }
            other => return Err(format!("unsupported wire type {other} (groups/invalid)").into()),
        };
        fields.push((num, value));
    }
    Ok(fields)
}

fn encode_fields(fields: &Fields) -> Vec<u8> {
    let mut out = Vec::new();
    for (num, value) in fields {
        let wire_type: u64 = match value {
            Wire::Varint(_) => 0,
            Wire::Fixed64(_) => 1,
            Wire::Len(_) => 2,
            Wire::Fixed32(_) => 5,
        };
        write_varint(&mut out, (u64::from(*num) << 3) | wire_type);
        match value {
            Wire::Varint(v) => write_varint(&mut out, *v),
            Wire::Fixed64(raw) => out.extend_from_slice(raw),
            Wire::Len(raw) => {
                write_varint(&mut out, raw.len() as u64);
                out.extend_from_slice(raw);
            }
            Wire::Fixed32(raw) => out.extend_from_slice(raw),
        }
    }
    out
}

/// Replace (or insert, keeping field order) a length-delimited token field
/// inside the top-level field-1 message of a request template.
fn patch_token(template: &[u8], token_field: u32, token: &str) -> Result<Vec<u8>, BoxErr> {
    let mut top = parse_fields(template)?;
    let inner_idx = top
        .iter()
        .position(|(n, v)| *n == 1 && matches!(v, Wire::Len(_)))
        .ok_or("template missing field 1")?;
    let Wire::Len(inner_bytes) = &top[inner_idx].1 else {
        unreachable!()
    };
    let mut inner = parse_fields(inner_bytes)?;
    if let Some(existing) = inner.iter_mut().find(|(n, _)| *n == token_field) {
        existing.1 = Wire::Len(token.as_bytes().to_vec());
    } else {
        // Insert in field-number order (protobuf does not require it, keeps diffs sane).
        let at = inner.partition_point(|(n, _)| *n < token_field);
        inner.insert(at, (token_field, Wire::Len(token.as_bytes().to_vec())));
    }
    top[inner_idx].1 = Wire::Len(encode_fields(&inner));
    Ok(encode_fields(&top))
}

// --- typed accessors over generic fields -----------------------------------

fn get_len(fields: &Fields, num: u32) -> Option<&[u8]> {
    fields
        .iter()
        .find(|(n, _)| *n == num)
        .and_then(|(_, v)| match v {
            Wire::Len(raw) => Some(raw.as_slice()),
            _ => None,
        })
}

fn get_all_len(fields: &Fields, num: u32) -> Vec<&[u8]> {
    fields
        .iter()
        .filter(|(n, _)| *n == num)
        .filter_map(|(_, v)| match v {
            Wire::Len(raw) => Some(raw.as_slice()),
            _ => None,
        })
        .collect()
}

fn get_varint(fields: &Fields, num: u32) -> Option<u64> {
    fields
        .iter()
        .find(|(n, _)| *n == num)
        .and_then(|(_, v)| match v {
            Wire::Varint(x) => Some(*x),
            _ => None,
        })
}

fn get_string(fields: &Fields, num: u32) -> Option<String> {
    get_len(fields, num).and_then(|raw| String::from_utf8(raw.to_vec()).ok())
}

fn sub_fields(fields: &Fields, num: u32, depth: usize) -> Result<Option<Fields>, BoxErr> {
    if depth > MAX_PROTO_DEPTH {
        return Err("proto nesting too deep".into());
    }
    match get_len(fields, num) {
        Some(raw) => Ok(Some(parse_fields(raw)?)),
        None => Ok(None),
    }
}

fn nested_string(fields: &Fields, path: &[u32]) -> Result<Option<String>, BoxErr> {
    let mut current: Option<Fields> = None;
    for (i, num) in path.iter().enumerate() {
        let scope = match &current {
            Some(f) => f,
            None => fields,
        };
        if i + 1 == path.len() {
            return Ok(get_string(scope, *num));
        }
        current = sub_fields(scope, *num, i + 1)?;
        if current.is_none() {
            return Ok(None);
        }
    }
    Ok(None)
}

fn nested_varint(fields: &Fields, path: &[u32]) -> Result<Option<u64>, BoxErr> {
    let mut current: Option<Fields> = None;
    for (i, num) in path.iter().enumerate() {
        let scope = match &current {
            Some(f) => f,
            None => fields,
        };
        if i + 1 == path.len() {
            return Ok(get_varint(scope, *num));
        }
        current = sub_fields(scope, *num, i + 1)?;
        if current.is_none() {
            return Ok(None);
        }
    }
    Ok(None)
}

// ===========================================================================
// MediaItem extraction — paths transcribed from gpmc db_update_parser.py.
// ===========================================================================

#[derive(Debug, Default, Clone)]
struct MediaItem {
    media_key: String,
    dedup_key: String,
    is_canonical: bool,
    origin: u64,
    file_name: String,
    media_type: u64,
    width: Option<u64>,
    height: Option<u64>,
    utc_timestamp: u64,
    tz_offset: i64,
    size_bytes: u64,
    content_version: u64,
    is_trashed: bool,
    is_archived: bool,
    is_favorite: bool,
    is_locked: bool,
    location_name: Option<String>,
}

fn b64_urlsafe(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}

fn parse_media_item(raw: &[u8]) -> Result<MediaItem, BoxErr> {
    let item = parse_fields(raw)?;
    let media_key = get_string(&item, 1).ok_or("media item without media_key (field 1)")?;
    let mut out = MediaItem {
        media_key: media_key.clone(),
        is_canonical: true,
        ..Default::default()
    };
    if let Some(d2) = sub_fields(&item, 2, 1)? {
        out.file_name = get_string(&d2, 4).unwrap_or_default();
        out.utc_timestamp = get_varint(&d2, 7).unwrap_or(0);
        out.tz_offset = get_varint(&d2, 8).unwrap_or(0) as i64;
        out.size_bytes = get_varint(&d2, 10).unwrap_or(0);
        out.content_version = get_varint(&d2, 26).unwrap_or(0);
        out.is_trashed = nested_varint(&d2, &[16, 3])?.unwrap_or(0) != 0;
        out.is_archived = nested_varint(&d2, &[29, 1])?.unwrap_or(0) == 1;
        out.is_favorite = nested_varint(&d2, &[31, 1])?.unwrap_or(0) == 1;
        out.is_locked = nested_varint(&d2, &[39, 1])?.unwrap_or(0) == 1;
        out.origin = nested_varint(&d2, &[30, 1])?.unwrap_or(0);
        // is_canonical (gpmc): false iff any 2.5 property entry has field 1 == 27.
        for prop_raw in get_all_len(&d2, 5) {
            if let Ok(prop) = parse_fields(prop_raw)
                && get_varint(&prop, 1) == Some(27)
            {
                out.is_canonical = false;
            }
        }
        // dedup_key (gpmc): first string-ish value in 2.21 whose field number
        // starts with '1', else urlsafe-b64 of hash bytes at 2.13.1, else media_key.
        let mut dedup = String::new();
        if let Some(container) = sub_fields(&d2, 21, 2)? {
            let mut candidates: Vec<(u32, String)> = container
                .iter()
                .filter(|(n, _)| n.to_string().starts_with('1'))
                .filter_map(|(n, v)| match v {
                    Wire::Len(raw) => String::from_utf8(raw.clone()).ok().map(|s| (*n, s)),
                    _ => None,
                })
                .collect();
            candidates.sort_by_key(|(n, _)| *n);
            if let Some((_, s)) = candidates.into_iter().next() {
                dedup = s;
            }
        }
        if dedup.is_empty()
            && let Some(hash_msg) = sub_fields(&d2, 13, 2)?
            && let Some(hash) = get_len(&hash_msg, 1)
        {
            dedup = b64_urlsafe(hash);
        }
        out.dedup_key = if dedup.is_empty() { media_key } else { dedup };
    }
    if let Some(d5) = sub_fields(&item, 5, 1)? {
        out.media_type = get_varint(&d5, 1).unwrap_or(0);
        // photo: 5.2.1.9.{1,2}; video: 5.3.4.{4,5}
        if let Some(w) = nested_varint(&d5, &[2, 1, 9, 1])? {
            out.width = Some(w);
        }
        if let Some(h) = nested_varint(&d5, &[2, 1, 9, 2])? {
            out.height = Some(h);
        }
        if out.width.is_none() {
            out.width = nested_varint(&d5, &[3, 4, 4])?;
            out.height = nested_varint(&d5, &[3, 4, 5])?;
        }
    }
    out.location_name = nested_string(&item, &[17, 5, 2, 1])?;
    Ok(out)
}

#[derive(Debug, Default)]
struct LibraryPage {
    resume_token: String,
    sync_token: String,
    trigger_next: bool,
    items: Vec<MediaItem>,
    items_skipped: usize,
    deletions: Vec<String>,
}

/// parse_db_update equivalent: root 1.1 resume, 1.2 items, 1.6 sync,
/// 1.7 trigger (==2), 1.9 deletions (1.1 type==1 -> 1.2.1 key).
fn parse_library_page(body: &[u8]) -> Result<LibraryPage, BoxErr> {
    let root = parse_fields(body)?;
    let inner = sub_fields(&root, 1, 0)?.ok_or("response missing field 1")?;
    let mut page = LibraryPage {
        resume_token: get_string(&inner, 1).unwrap_or_default(),
        sync_token: get_string(&inner, 6).unwrap_or_default(),
        trigger_next: get_varint(&inner, 7) == Some(2),
        ..Default::default()
    };
    for raw in get_all_len(&inner, 2) {
        match parse_media_item(raw) {
            Ok(item) => page.items.push(item),
            Err(e) => {
                eprintln!("warning: skipping unparsable media item: {e}");
                page.items_skipped += 1;
            }
        }
    }
    for raw in get_all_len(&inner, 9) {
        let Ok(d) = parse_fields(raw) else { continue };
        if nested_varint(&d, &[1, 1])?.unwrap_or(0) == 1
            && let Some(key) = nested_string(&d, &[1, 2, 1])?
        {
            page.deletions.push(key);
        }
    }
    Ok(page)
}

// ===========================================================================
// Auth — transcribed from gotohp googleauth.go / api.go, gpmc api.py.
// ===========================================================================

fn generate_android_id() -> Result<String, BoxErr> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|e| format!("CSPRNG failure: {e}"))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

fn parse_kv_body(body: &str) -> BTreeMap<String, String> {
    body.lines()
        .filter_map(|line| line.trim().split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn google_auth_error(code: &str) -> BoxErr {
    match code {
        "BadAuthentication" => {
            "Google rejected the oauth_token (BadAuthentication); obtain a fresh cookie and try again".into()
        }
        "NeedsBrowser" => {
            "Google requires a fresh Embedded Setup sign-in (NeedsBrowser); account needs relink".into()
        }
        "MissingDroidguard" => "Google rejected the device verification data (MissingDroidguard)".into(),
        other => format!("Google authentication failed with {other}").into(),
    }
}

fn http_client() -> Result<reqwest::Client, BoxErr> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .build()?)
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn post_form(
    client: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    form: &[(&str, &str)],
) -> Result<BTreeMap<String, String>, BoxErr> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut req = client
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if bytes.len() > MAX_AUTH_BODY {
        return Err(format!("auth response too large: {} bytes", bytes.len()).into());
    }
    let values = parse_kv_body(&String::from_utf8_lossy(&bytes));
    // Google returns e.g. HTTP 403 with `Error=BadAuthentication` in the body:
    // the Error field is the authoritative signal, not the status code.
    if let Some(code) = values.get("Error").filter(|c| !c.is_empty()) {
        return Err(google_auth_error(code));
    }
    if !status.is_success() {
        return Err(format!("POST {url} returned HTTP {status}").into());
    }
    Ok(values)
}

/// oauth_token -> (email, master token). gotohp exchangeEmbeddedSetupToken.
async fn exchange_oauth_token(
    client: &reqwest::Client,
    oauth_token: &str,
    android_id: &str,
) -> Result<(String, String), BoxErr> {
    let oauth_token = oauth_token
        .trim()
        .strip_prefix("oauth_token=")
        .unwrap_or(oauth_token.trim());
    if oauth_token.len() < 16 || oauth_token.len() > 8192 || oauth_token.contains(['\r', '\n']) {
        return Err(
            "oauth_token looks invalid (expected the oauth_token cookie value, 16..8192 chars)"
                .into(),
        );
    }
    let form: &[(&str, &str)] = &[
        ("accountType", "HOSTED_OR_GOOGLE"),
        ("Email", "oauth-token@example.com"),
        ("has_permission", "1"),
        ("add_account", "1"),
        ("ACCESS_TOKEN", "1"),
        ("Token", oauth_token),
        ("service", "ac2dm"),
        ("source", "android"),
        ("androidId", android_id),
        ("device_country", "us"),
        ("operatorCountry", "us"),
        ("lang", "en"),
        ("sdk_version", "17"),
        ("google_play_services_version", "240913000"),
        ("client_sig", GOOGLE_PLAY_SERVICES_SIG),
        ("callerSig", GOOGLE_PLAY_SERVICES_SIG),
        ("droidguard_results", "dummy123"),
    ];
    let values = post_form(
        client,
        EMBEDDED_SETUP_AUTH_ENDPOINT,
        &[("User-Agent", AUTH_USER_AGENT)],
        form,
    )
    .await?;
    if let Some(code) = values.get("Error").filter(|c| !c.is_empty()) {
        return Err(google_auth_error(code));
    }
    let master = values
        .get("Token")
        .filter(|t| !t.is_empty())
        .ok_or("auth response did not contain a master token (Token)")?;
    let email = values
        .get("Email")
        .filter(|e| e.contains('@'))
        .ok_or("auth response did not contain a valid account email (Email)")?;
    Ok((email.clone(), master.clone()))
}

/// master token -> (bearer, expiry unix secs). gotohp getAuthToken /
/// buildGooglePhotosCredential fields; gpmc _get_auth_token headers.
async fn mint_bearer(
    client: &reqwest::Client,
    email: &str,
    master_token: &str,
    android_id: &str,
) -> Result<(String, i64), BoxErr> {
    let form: &[(&str, &str)] = &[
        ("androidId", android_id),
        ("app", GOOGLE_PHOTOS_PACKAGE),
        ("callerPkg", GOOGLE_PHOTOS_PACKAGE),
        ("callerSig", GOOGLE_PHOTOS_SIG),
        ("client_sig", GOOGLE_PHOTOS_SIG),
        ("device_country", "us"),
        ("Email", email),
        ("google_play_services_version", "240913000"),
        ("lang", "en_US"),
        ("oauth2_foreground", "1"),
        ("operatorCountry", "us"),
        ("sdk_version", "33"),
        ("service", GOOGLE_PHOTOS_SERVICE),
        ("source", "android"),
        ("Token", master_token),
    ];
    let values = post_form(
        client,
        BEARER_ENDPOINT,
        &[
            ("User-Agent", AUTH_USER_AGENT),
            ("app", GOOGLE_PHOTOS_PACKAGE),
            ("device", android_id),
        ],
        form,
    )
    .await?;
    if let Some(code) = values.get("Error").filter(|c| !c.is_empty()) {
        return Err(google_auth_error(code));
    }
    let bearer = values
        .get("Auth")
        .filter(|t| !t.is_empty())
        .ok_or("bearer response missing Auth")?;
    let expiry: i64 = values
        .get("Expiry")
        .ok_or("bearer response missing Expiry")?
        .parse()
        .map_err(|_| "bearer response Expiry not a unix timestamp")?;
    Ok((bearer.clone(), expiry))
}

async fn post_library(
    client: &reqwest::Client,
    bearer: &str,
    body: Vec<u8>,
) -> Result<LibraryPage, BoxErr> {
    let resp = client
        .post(LIBRARY_ENDPOINT)
        .header("accept-encoding", "gzip")
        .header("Accept-Language", "en_US")
        .header("content-type", "application/x-protobuf")
        .header("User-Agent", PHOTOS_USER_AGENT)
        .header("Authorization", format!("Bearer {bearer}"))
        .header("x-goog-ext-173412678-bin", "CgcIAhClARgC")
        .header("x-goog-ext-174067345-bin", "CgIIAg==")
        .body(body)
        .send()
        .await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if bytes.len() > MAX_LIBRARY_BODY {
        return Err(format!("library response too large: {} bytes", bytes.len()).into());
    }
    if !status.is_success() {
        return Err(format!(
            "library RPC returned HTTP {status} ({} bytes); token may be revoked or RPC shape changed",
            bytes.len()
        )
        .into());
    }
    parse_library_page(&bytes)
}

fn print_page(label: &str, page: &LibraryPage, show: usize) {
    println!(
        "[{label}] items={} skipped={} deletions={} resume_token_len={} sync_token_len={} trigger_next={}",
        page.items.len(),
        page.items_skipped,
        page.deletions.len(),
        page.resume_token.len(),
        page.sync_token.len(),
        page.trigger_next,
    );
    for item in page.items.iter().take(show) {
        println!(
            "  key={}… type={} {}x{} ts={} size={} cv={} canonical={} origin={} dedup={}… trashed={} fav={} name={:?}",
            item.media_key.chars().take(12).collect::<String>(),
            item.media_type,
            item.width
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".into()),
            item.height
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".into()),
            item.utc_timestamp,
            item.size_bytes,
            item.content_version,
            item.is_canonical,
            item.origin,
            item.dedup_key.chars().take(12).collect::<String>(),
            item.is_trashed,
            item.is_favorite,
            item.file_name,
        );
    }
}

fn print_summary(items: &[MediaItem]) {
    use std::collections::HashMap;
    let photos = items.iter().filter(|i| i.media_type == 1).count();
    let videos = items.iter().filter(|i| i.media_type == 2).count();
    let other = items.len().saturating_sub(photos + videos);
    let non_canonical = items.iter().filter(|i| !i.is_canonical).count();
    let trashed = items.iter().filter(|i| i.is_trashed).count();
    let mut by_dedup: HashMap<&str, usize> = HashMap::new();
    for i in items {
        *by_dedup.entry(i.dedup_key.as_str()).or_default() += 1;
    }
    let dup_groups = by_dedup.values().filter(|c| **c > 1).count();
    let dup_extra: usize = by_dedup.values().filter(|c| **c > 1).map(|c| c - 1).sum();
    // Same (name,size,ts) but different dedup_key would mean dedup_key fails to group copies.
    let mut by_fingerprint: HashMap<(&str, u64, u64), usize> = HashMap::new();
    for i in items {
        *by_fingerprint
            .entry((i.file_name.as_str(), i.size_bytes, i.utc_timestamp))
            .or_default() += 1;
    }
    let fp_groups = by_fingerprint.values().filter(|c| **c > 1).count();
    println!(
        "[summary] fetched={} photos(type1)={} videos(type2)={} other={} non_canonical={} trashed={} dedup_groups>1={} dup_extra_items={} same(name,size,ts)_groups>1={}",
        items.len(),
        photos,
        videos,
        other,
        non_canonical,
        trashed,
        dup_groups,
        dup_extra,
        fp_groups
    );
}

struct Args {
    oauth_token: Option<String>,
    pages: usize,
    items: usize,
    thumb: bool,
}

fn parse_args() -> Result<Args, BoxErr> {
    let mut args = Args {
        oauth_token: None,
        pages: 3,
        items: 10,
        thumb: false,
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--oauth-token" => {
                args.oauth_token = Some(it.next().ok_or("--oauth-token needs a value")?)
            }
            "--pages" => args.pages = it.next().ok_or("--pages needs a value")?.parse()?,
            "--items" => args.items = it.next().ok_or("--items needs a value")?.parse()?,
            "--thumb" => args.thumb = true,
            "-h" | "--help" => {
                println!(
                    "usage: spike [--oauth-token <cookie>] [--pages N] [--items N] [--thumb]\n  oauth token also via env LUMEN_OAUTH_TOKEN"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    Ok(args)
}

/// Spike-only credential cache: the EmbeddedSetup oauth_token is single-use, so
/// after a successful exchange we persist (email, master token, android_id) to a
/// 0600 file and reuse it on later runs. Production replaces this with the
/// encrypted accounts table (PLAN.md §Auth). Delete the file to force relink.
const STATE_FILE_DEFAULT: &str = ".spike-state";

struct SpikeCredential {
    email: String,
    master_token: String,
    android_id: String,
}

fn state_path() -> String {
    env::var("SPIKE_STATE").unwrap_or_else(|_| STATE_FILE_DEFAULT.to_string())
}

fn save_credential(cred: &SpikeCredential) -> Result<(), BoxErr> {
    let path = state_path();
    let body = format!(
        "email={}\nmaster_token={}\nandroid_id={}\n",
        cred.email, cred.master_token, cred.android_id
    );
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(body.as_bytes())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, body)?;
    println!("credential saved to {path} (0600, gitignored; delete it to force relink)");
    Ok(())
}

fn load_credential() -> Option<SpikeCredential> {
    let body = std::fs::read_to_string(state_path()).ok()?;
    let m = parse_kv_body(&body);
    Some(SpikeCredential {
        email: m.get("email")?.clone(),
        master_token: m.get("master_token")?.clone(),
        android_id: m.get("android_id")?.clone(),
    })
}

async fn run() -> Result<(), BoxErr> {
    let args = parse_args()?;
    let oauth_token = args
        .oauth_token
        .or_else(|| env::var("LUMEN_OAUTH_TOKEN").ok())
        .filter(|t| !t.trim().is_empty());

    let client = http_client()?;
    let cred = match (oauth_token, load_credential()) {
        (Some(token), _) => {
            let android_id = generate_android_id()?;
            let (email, master) = exchange_oauth_token(&client, &token, &android_id).await?;
            let cred = SpikeCredential {
                email,
                master_token: master,
                android_id,
            };
            println!(
                "master token OK: email={} master_token_len={} android_id={}",
                cred.email,
                cred.master_token.len(),
                cred.android_id
            );
            save_credential(&cred)?;
            cred
        }
        (None, Some(cred)) => {
            println!(
                "reusing saved credential: email={} android_id={} (no oauth_token needed)",
                cred.email, cred.android_id
            );
            cred
        }
        (None, None) => {
            return Err(
                "no oauth_token and no saved credential: pass --oauth-token <value> or set LUMEN_OAUTH_TOKEN\n\
                 (sign in at accounts.google.com/EmbeddedSetup, copy the oauth_token cookie;\n\
                  note the cookie is single-use — grab a fresh one if a previous run consumed it)"
                    .into(),
            );
        }
    };

    let (bearer, expiry) = mint_bearer(&client, &cred.email, &cred.master_token, &cred.android_id)
        .await
        .map_err(|e| -> BoxErr {
            format!("{e}\n(if the master token was revoked, delete {} and relink with a fresh oauth_token)", state_path()).into()
        })?;
    println!(
        "bearer token OK: bearer_len={} expiry={expiry}",
        bearer.len()
    );

    let state_template = include_bytes!("../../tests/fixtures/get_library_state.bin");
    let page_template = include_bytes!("../../tests/fixtures/get_library_page_init.bin");

    let mut page = post_library(&client, &bearer, patch_token(state_template, 6, "")?).await?;
    print_page("get_library_state", &page, args.items);
    let mut all_items = std::mem::take(&mut page.items);
    let mut resume = page.resume_token.clone();

    let mut fetched = 1usize;
    while !resume.is_empty() && fetched < args.pages.max(1) {
        let mut next =
            post_library(&client, &bearer, patch_token(page_template, 4, &resume)?).await?;
        fetched += 1;
        print_page("get_library_page_init", &next, args.items);
        all_items.append(&mut next.items);
        if next.resume_token == resume {
            return Err("resume_token did not advance; aborting (cycle guard)".into());
        }
        resume = next.resume_token;
    }
    if !resume.is_empty() {
        println!(
            "stopped at --pages={} with more pages pending (resume_token_len={})",
            args.pages,
            resume.len()
        );
    }
    print_summary(&all_items);
    let first_items = all_items;

    if args.thumb {
        let item = first_items
            .iter()
            .find(|i| i.width.is_some())
            .ok_or("--thumb: no item with dimensions on fetched pages")?;
        let mut url = format!(
            "https://ap2.googleusercontent.com/gpa/{}=k-sg-w{}-h{}-rj",
            item.media_key,
            item.width.unwrap_or(512),
            item.height.unwrap_or(512)
        );
        if item.content_version != 0 {
            url += &format!("-iv{}", item.content_version);
        }
        url += "-no";
        let resp = client
            .get(&url)
            .header("authorization", format!("Bearer {bearer}"))
            .header("user-agent", PHOTOS_USER_AGENT)
            .send()
            .await?;
        let status = resp.status();
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("?")
            .to_string();
        let bytes = resp.bytes().await?;
        let magic = if bytes.starts_with(&[0xff, 0xd8]) {
            "JPEG"
        } else if bytes.starts_with(b"\x89PNG") {
            "PNG"
        } else {
            "unknown"
        };
        println!(
            "thumbnail: HTTP {status} content-type={ctype} bytes={} magic={magic}",
            bytes.len()
        );
        if !status.is_success() {
            return Err("thumbnail fetch failed".into());
        }
    }

    println!("SPIKE OK: auth + library decode path verified against live account");
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("spike failed: {e}");
            ExitCode::FAILURE
        }
    }
}

// ===========================================================================
// Tests: template patch round-trip + truncation safety (no network).
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    const STATE: &[u8] = include_bytes!("../../tests/fixtures/get_library_state.bin");
    const PAGE_INIT: &[u8] = include_bytes!("../../tests/fixtures/get_library_page_init.bin");
    const PAGE: &[u8] = include_bytes!("../../tests/fixtures/get_library_page.bin");

    #[test]
    fn empty_token_patch_reproduces_fixture_byte_for_byte() {
        assert_eq!(patch_token(STATE, 6, "").unwrap(), STATE);
        assert_eq!(patch_token(PAGE_INIT, 4, "").unwrap(), PAGE_INIT);
        assert_eq!(patch_token(PAGE, 4, "").unwrap(), PAGE);
        assert_eq!(patch_token(PAGE, 6, "").unwrap(), PAGE);
    }

    #[test]
    fn patched_token_is_field_exact_and_others_preserved() {
        let patched = patch_token(PAGE_INIT, 4, "RESUME123").unwrap();
        let top = parse_fields(&patched).unwrap();
        let inner = sub_fields(&top, 1, 0).unwrap().unwrap();
        assert_eq!(get_string(&inner, 4).as_deref(), Some("RESUME123"));
        // Untouched fixture must not carry the token.
        let orig = parse_fields(PAGE_INIT).unwrap();
        let orig_inner = sub_fields(&orig, 1, 0).unwrap().unwrap();
        assert_eq!(get_string(&orig_inner, 4).as_deref(), Some(""));
        assert_ne!(patched, PAGE_INIT);
    }

    #[test]
    fn truncated_prefixes_never_panic() {
        for fixture in [STATE, PAGE_INIT, PAGE] {
            for end in 0..fixture.len() {
                let _ = parse_fields(&fixture[..end]);
                let _ = patch_token(&fixture[..end], 6, "x");
                let _ = parse_library_page(&fixture[..end]);
            }
        }
    }

    #[test]
    fn kv_body_and_error_mapping() {
        let m = parse_kv_body("Token=abc\nEmail=a%40b.c\nError=\n");
        assert_eq!(m.get("Token").map(String::as_str), Some("abc"));
        assert!(
            google_auth_error("BadAuthentication")
                .to_string()
                .contains("fresh cookie")
        );
        assert!(
            google_auth_error("NeedsBrowser")
                .to_string()
                .contains("relink")
        );
    }
}
