//! Shared response construction: security headers, HTML/plain rendering,
//! redirects, flash messages, and display formatting helpers.

use std::borrow::Cow;

use askama::Template;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use super::templates::DisabledTemplate;

const CSP_HEADER_VALUE: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Closed allowlist of flash notice keys (prevents reflecting untrusted query
/// strings into admin HTML).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FlashKind {
    Ok,
    Warn,
}

pub(super) fn flash_message(code: Option<&str>) -> Option<(FlashKind, &'static str)> {
    match code? {
        "logged_out" => Some((FlashKind::Ok, "Signed out.")),
        "account_linked" => Some((
            FlashKind::Ok,
            "Google account linked and background sync triggered.",
        )),
        "account_linked_sync_queued" => Some((
            FlashKind::Ok,
            "Google account linked; a fresh sync is queued behind the current run.",
        )),
        "account_linked_sync_running" => Some((
            FlashKind::Warn,
            "Google account linked, but a sync is already running; trigger a sync after it finishes.",
        )),
        "account_linked_sync_busy" => Some((
            FlashKind::Warn,
            "Google account linked, but the sync worker is busy; trigger a sync shortly.",
        )),
        "account_linked_shutting_down" => Some((
            FlashKind::Warn,
            "Google account linked, but the server is shutting down; sync will run on next startup.",
        )),
        "account_linked_sync_failed" => Some((
            FlashKind::Warn,
            "Google account linked, but triggering background sync failed; try Sync now.",
        )),
        "account_linked_no_sync" => Some((
            FlashKind::Warn,
            "Google account linked, but the background sync worker is not active on this server.",
        )),
        "device_approved" => Some((
            FlashKind::Ok,
            "TV approved. It will finish pairing on its next poll.",
        )),
        "device_accounts_updated" => Some((FlashKind::Ok, "TV account access updated.")),
        "resync_interval_updated" => Some((
            FlashKind::Ok,
            "Resync frequency saved. It takes effect from the next periodic tick.",
        )),
        "device_revoked" => Some((FlashKind::Ok, "TV device revoked.")),
        "account_unlinked" => Some((
            FlashKind::Ok,
            "Google account unlinked and cached files cleaned up.",
        )),
        "sync_started" => Some((FlashKind::Ok, "Background library sync started.")),
        "resync_started" => Some((FlashKind::Ok, "Background full resync started.")),
        "sync_already_running" => Some((FlashKind::Warn, "Sync is already running.")),
        "sync_skipped_relink" => Some((
            FlashKind::Warn,
            "Account needs relinking before sync can run.",
        )),
        "sync_busy" => Some((FlashKind::Warn, "Sync worker is busy; try again shortly.")),
        "sync_unavailable" => Some((
            FlashKind::Warn,
            "Background sync worker is not active on this server.",
        )),
        "sync_shutting_down" => Some((FlashKind::Warn, "Server is shutting down.")),
        _ => None,
    }
}

pub(super) fn apply_security_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
}

pub(super) fn render_html<T: Template>(status: StatusCode, tmpl: &T) -> Response {
    match tmpl.render() {
        Ok(html) => {
            let mut resp = (status, html).into_response();
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            apply_security_headers(&mut resp);
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to render HTML template");
            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

pub(super) fn render_disabled() -> Response {
    render_html(StatusCode::SERVICE_UNAVAILABLE, &DisabledTemplate)
}

pub(super) fn redirect_see_other(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, val);
    }
    apply_security_headers(&mut resp);
    resp
}

pub(super) fn plain_error(status: StatusCode, msg: impl Into<Cow<'static, str>>) -> Response {
    let mut resp = (status, msg.into()).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    resp
}

pub(super) fn csrf_forbidden() -> Response {
    plain_error(
        StatusCode::FORBIDDEN,
        "Invalid or missing CSRF token. Reload the page and try again.",
    )
}

pub(super) fn format_bytes(bytes: i64) -> String {
    let b = u64::try_from(bytes.max(0)).unwrap_or(0);
    format_bytes_u64(b)
}

pub(super) fn format_bytes_u64(b: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if b >= GIB {
        format!("{}.{} GiB", b / GIB, ((b % GIB) * 10) / GIB)
    } else if b >= MIB {
        format!("{}.{} MiB", b / MIB, ((b % MIB) * 10) / MIB)
    } else if b >= KIB {
        format!("{}.{} KiB", b / KIB, ((b % KIB) * 10) / KIB)
    } else {
        format!("{b} B")
    }
}

pub(super) fn format_speed_bps(bps: Option<u64>) -> String {
    match bps {
        Some(b) => format!("{}/s", format_bytes_u64(b)),
        None => "\u{2014}".to_string(),
    }
}

pub(super) fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        return "<1 ms".to_string();
    }
    if us < 1_000_000 {
        return format!("{} ms", us / 1_000);
    }
    let secs = us / 1_000_000;
    let tenths = (us % 1_000_000) / 100_000;
    format!("{secs}.{tenths} s")
}

pub(super) fn format_utc_hms(timestamp_ms: i64) -> String {
    let total_secs = timestamp_ms.div_euclid(1_000).rem_euclid(86_400);
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

pub(super) fn format_age(now_ms: i64, then_ms: i64) -> String {
    let delta_secs = now_ms.saturating_sub(then_ms).max(0) / 1000;
    if delta_secs < 60 {
        "just now".to_string()
    } else if delta_secs < 3600 {
        format!("{}m ago", delta_secs / 60)
    } else if delta_secs < 86_400 {
        format!("{}h ago", delta_secs / 3600)
    } else {
        format!("{}d ago", delta_secs / 86_400)
    }
}
