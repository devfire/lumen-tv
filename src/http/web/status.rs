//! Status dashboard page.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::db::accounts::AccountStatus;
use crate::http::AppState;

use super::response::{FlashKind, flash_message, format_age, format_bytes, plain_error, render_html};
use super::session::AdminSession;
use super::templates::{AccountView, DeviceView, StatusQuery, StatusTemplate};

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
        },
    )
}