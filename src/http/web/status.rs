//! Status dashboard page, live image transfer log API, and dashboard script.

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::cache::CacheStatus;
use crate::db::accounts::AccountStatus;
use crate::http::AppState;
use crate::http::transfer_log::ImageTransferEntry;

use super::response::{
    FlashKind, flash_message, format_age, format_bytes, format_bytes_u64, format_duration_us,
    format_speed_bps, format_utc_hms, plain_error, render_html,
};
use super::session::AdminSession;
use super::templates::{
    AccountView, DeviceView, StatusQuery, StatusTemplate, TransferLogEntryView,
};

const STATUS_LOGS_JS: &str = include_str!("status_logs.js");

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageLogsQuery {
    pub(super) after: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ImageLogEntryDto {
    seq: u64,
    timestamp_ms: i64,
    device_id: i64,
    device_name: String,
    media_id: i64,
    size_bucket: &'static str,
    cache_status: &'static str,
    file_bytes: u64,
    bytes_sent: u64,
    size_human: String,
    duration_us: u64,
    duration_human: String,
    speed_bps: Option<u64>,
    speed_human: String,
    completed: bool,
}

#[derive(Debug, Serialize)]
struct ImageLogsResponse {
    latest_seq: u64,
    total_served: u64,
    window_count: usize,
    window_bytes: u64,
    window_bytes_human: String,
    avg_speed_bps: Option<u64>,
    avg_speed_human: String,
    entries: Vec<ImageLogEntryDto>,
}

fn cache_tag_class(status: CacheStatus) -> &'static str {
    match status {
        CacheStatus::Hit => "log-tag-ok",
        CacheStatus::Stale => "log-tag-warn",
        CacheStatus::Miss => "log-tag-miss",
    }
}

fn entry_to_view(entry: ImageTransferEntry) -> TransferLogEntryView {
    let display_bytes = if entry.completed {
        entry.file_bytes
    } else {
        entry.bytes_sent
    };
    TransferLogEntryView {
        seq: entry.seq,
        timestamp_ms: entry.timestamp_ms,
        time_label: format_utc_hms(entry.timestamp_ms),
        device_id: entry.device_id,
        device_name: entry.device_name,
        media_id: entry.media_id,
        size_bucket: entry.size_bucket.as_str(),
        cache_status: entry.cache_status.as_header_value(),
        cache_class: cache_tag_class(entry.cache_status),
        size_human: format_bytes_u64(display_bytes),
        speed_human: format_speed_bps(entry.speed_bps),
        duration_human: format_duration_us(entry.duration_us),
        completed: entry.completed,
    }
}

fn entry_to_dto(entry: ImageTransferEntry) -> ImageLogEntryDto {
    let display_bytes = if entry.completed {
        entry.file_bytes
    } else {
        entry.bytes_sent
    };
    ImageLogEntryDto {
        seq: entry.seq,
        timestamp_ms: entry.timestamp_ms,
        device_id: entry.device_id,
        device_name: entry.device_name,
        media_id: entry.media_id,
        size_bucket: entry.size_bucket.as_str(),
        cache_status: entry.cache_status.as_header_value(),
        file_bytes: entry.file_bytes,
        bytes_sent: entry.bytes_sent,
        size_human: format_bytes_u64(display_bytes),
        duration_us: entry.duration_us,
        duration_human: format_duration_us(entry.duration_us),
        speed_bps: entry.speed_bps,
        speed_human: format_speed_bps(entry.speed_bps),
        completed: entry.completed,
    }
}

pub(super) async fn get_status(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<StatusQuery>,
) -> Response {
    let now_ms = state.clock.now_ms();
    let accounts_raw = match state.db.list_account_dashboard().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let devices_raw = match state.db.list_device_dashboard().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let cache_summary = match state.db.cache_summary().await {
        Ok(summary) => summary,
        Err(err) => {
            tracing::error!(error = %err, "failed loading cache summary for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let total_media_items: i64 = accounts_raw.iter().map(|a| a.item_count).sum();
    let accounts = accounts_raw
        .into_iter()
        .map(|a| {
            let (status_label, status_class) = match a.status {
                AccountStatus::Ok => ("ok", "badge-ok"),
                AccountStatus::Syncing => ("syncing", "badge-warn"),
                AccountStatus::NeedsRelink => ("needs relink", "badge-err"),
            };
            AccountView {
                id: a.id,
                email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
                provider: a.provider.as_str(),
                status_label,
                status_class,
                sync_status: a.sync_status,
                item_count: a.item_count,
                last_sync_label: a.last_sync_at.map(|ts| format_age(now_ms, ts)),
                last_error: a.last_error,
            }
        })
        .collect();
    let devices = devices_raw
        .into_iter()
        .map(|d| DeviceView {
            id: d.id,
            name: d.name,
            account_count: d.account_count,
            last_seen_label: d.last_seen.map(|ts| format_age(now_ms, ts)),
        })
        .collect();

    let (notice, warning) = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => (Some(msg), None),
        Some((FlashKind::Warn, msg)) => (None, Some(msg)),
        None => (None, None),
    };

    let transfer_snap = state.transfer_log.snapshot(None);
    let transfer_entries = transfer_snap
        .entries
        .into_iter()
        .map(entry_to_view)
        .collect();

    render_html(
        StatusCode::OK,
        &StatusTemplate {
            csrf_token: session.csrf_token(),
            notice,
            warning,
            total_media_items,
            cache_entries: cache_summary.positive_entries,
            cache_size_human: format_bytes(cache_summary.total_bytes),
            sync_available: state.sync_worker.is_some(),
            accounts,
            devices,
            transfer_entries,
            transfer_latest_seq: transfer_snap.latest_seq,
            transfer_total_served: transfer_snap.total_served,
            transfer_window_bytes_human: format_bytes_u64(transfer_snap.window_bytes),
            transfer_avg_speed_human: format_speed_bps(transfer_snap.avg_speed_bps),
        },
    )
}

/// `GET /logs/images?after=<seq>` — authenticated JSON feed for the dashboard's
/// scrolling image transfer log.
pub(super) async fn get_image_logs(
    State(state): State<AppState>,
    _session: AdminSession,
    query: Result<Query<ImageLogsQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(err) => return plain_error(StatusCode::BAD_REQUEST, err.body_text()),
    };
    let snap = state.transfer_log.snapshot(query.after);
    let body = ImageLogsResponse {
        latest_seq: snap.latest_seq,
        total_served: snap.total_served,
        window_count: snap.window_count,
        window_bytes: snap.window_bytes,
        window_bytes_human: format_bytes_u64(snap.window_bytes),
        avg_speed_bps: snap.avg_speed_bps,
        avg_speed_human: format_speed_bps(snap.avg_speed_bps),
        entries: snap.entries.into_iter().map(entry_to_dto).collect(),
    };
    (StatusCode::OK, Json(body)).into_response()
}

/// `GET /assets/status-logs.js` — external script for live log polling on the
/// status dashboard (served as a same-origin asset so CSP never needs
/// `script-src 'unsafe-inline'`).
pub(super) async fn get_status_logs_js() -> Response {
    let mut resp = (StatusCode::OK, STATUS_LOGS_JS).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    resp
}
