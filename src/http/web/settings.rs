//! Settings page: per-account preferences (currently the periodic resync
//! frequency for each linked account).

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::db::accounts::{
    AccountStatus, DEFAULT_RESYNC_INTERVAL_SECS, MIN_RESYNC_INTERVAL_SECS, RESYNC_MANUAL_ONLY_SECS,
    effective_resync_interval_secs,
};
use crate::http::AppState;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{
    FlashKind, csrf_forbidden, flash_message, format_age, plain_error, redirect_see_other,
    render_html,
};
use super::session::AdminSession;
use super::templates::{
    ResyncIntervalOptionView, SettingsAccountView, SettingsQuery, SettingsTemplate,
};

/// Explicit preset intervals (seconds) offered besides inherit/manual.
const PRESET_INTERVAL_SECS: &[i64] = &[300, 900, 1800, 3600, 21600, 43200, 86400, 604800];

fn format_interval(secs: i64) -> String {
    fn plural(n: i64, unit: &str) -> String {
        if n == 1 {
            format!("Every 1 {unit}")
        } else {
            format!("Every {n} {unit}s")
        }
    }
    if secs == RESYNC_MANUAL_ONLY_SECS {
        "Manual only".to_string()
    } else if secs % 604_800 == 0 {
        plural(secs / 604_800, "week")
    } else if secs % 86_400 == 0 {
        plural(secs / 86_400, "day")
    } else if secs % 3600 == 0 {
        plural(secs / 3600, "hour")
    } else if secs % 60 == 0 {
        plural(secs / 60, "minute")
    } else {
        format!("Every {secs} seconds")
    }
}

fn format_until(now_ms: i64, due_ms: i64) -> String {
    let delta_secs = due_ms.saturating_sub(now_ms) / 1000;
    if delta_secs <= 0 {
        "Due now".to_string()
    } else if delta_secs < 3600 {
        format!("in {}m", (delta_secs / 60).max(1))
    } else if delta_secs < 86_400 {
        format!("in {}h", delta_secs / 3600)
    } else {
        format!("in {}d", delta_secs / 86_400)
    }
}

fn default_interval_secs(state: &AppState) -> i64 {
    state
        .sync_worker
        .as_ref()
        .map(|worker| {
            i64::try_from(worker.default_interval().as_secs())
                .unwrap_or(DEFAULT_RESYNC_INTERVAL_SECS)
        })
        .unwrap_or(DEFAULT_RESYNC_INTERVAL_SECS)
        .max(MIN_RESYNC_INTERVAL_SECS)
}

fn interval_options(stored: Option<i64>, default_secs: i64) -> Vec<ResyncIntervalOptionView> {
    let mut options = vec![ResyncIntervalOptionView {
        value: String::new(),
        label: format!("Server default ({})", format_interval(default_secs)),
        selected: stored.is_none(),
    }];
    options.push(ResyncIntervalOptionView {
        value: "manual".to_string(),
        label: "Manual only (no periodic resync)".to_string(),
        selected: stored == Some(RESYNC_MANUAL_ONLY_SECS),
    });
    for secs in PRESET_INTERVAL_SECS {
        options.push(ResyncIntervalOptionView {
            value: secs.to_string(),
            label: format_interval(*secs),
            selected: stored == Some(*secs),
        });
    }
    options
}

/// Parse the submitted select value: outer `None` is invalid input, inner
/// `None` means inherit the server default.
fn parse_resync_interval(raw: Option<&str>) -> Option<Option<i64>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some(None),
        Some("manual") => Some(Some(RESYNC_MANUAL_ONLY_SECS)),
        Some(text) => {
            let secs: i64 = text.parse().ok()?;
            if secs == RESYNC_MANUAL_ONLY_SECS || PRESET_INTERVAL_SECS.contains(&secs) {
                Some(Some(secs))
            } else {
                None
            }
        }
    }
}

pub(super) async fn get_settings(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<SettingsQuery>,
) -> Response {
    let default_secs = default_interval_secs(&state);
    let now_ms = state.clock.now_ms();
    let rows = match state.db.list_account_dashboard().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for settings page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let accounts = rows
        .into_iter()
        .map(|row| {
            let effective = effective_resync_interval_secs(row.resync_interval_secs, default_secs);
            let effective_label = match row.resync_interval_secs {
                None => format!("Server default ({})", format_interval(effective)),
                Some(RESYNC_MANUAL_ONLY_SECS) => "Manual only".to_string(),
                Some(secs) => format_interval(secs),
            };
            let next_due_label = if effective == RESYNC_MANUAL_ONLY_SECS {
                "Never (manual only)".to_string()
            } else if row.status == AccountStatus::NeedsRelink {
                "After relinking".to_string()
            } else {
                match row.last_sync_at {
                    None => "Not synced yet".to_string(),
                    Some(last_sync_at) => format_until(
                        now_ms,
                        last_sync_at.saturating_add(effective.saturating_mul(1000)),
                    ),
                }
            };
            SettingsAccountView {
                id: row.id,
                email: row.email.unwrap_or_else(|| format!("account #{}", row.id)),
                provider: row.provider.as_str(),
                effective_label,
                last_sync_label: row.last_sync_at.map(|ts| format_age(now_ms, ts)),
                next_due_label,
                options: interval_options(row.resync_interval_secs, default_secs),
            }
        })
        .collect();
    let (notice, warning) = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => (Some(msg), None),
        Some((FlashKind::Warn, msg)) => (None, Some(msg)),
        None => (None, None),
    };
    render_html(
        StatusCode::OK,
        &SettingsTemplate {
            csrf_token: session.csrf_token(),
            notice,
            warning,
            default_interval_label: format_interval(default_secs),
            accounts,
        },
    )
}

pub(super) async fn post_resync_interval(
    State(state): State<AppState>,
    session: AdminSession,
    Path(account_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let interval_raw = form.take_unique("resync_interval_secs")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }
    let Some(interval_secs) = parse_resync_interval(interval_raw.as_deref()) else {
        return Ok(plain_error(
            StatusCode::BAD_REQUEST,
            "invalid resync interval",
        ));
    };
    Ok(
        match state
            .db
            .set_account_resync_interval(account_id, interval_secs)
            .await
        {
            Ok(true) => {
                if let Some(worker) = &state.sync_worker {
                    worker.notify_schedule_changed();
                }
                tracing::info!(
                    account_id,
                    interval_secs,
                    "updated account resync interval via settings page"
                );
                redirect_see_other("/settings?msg=resync_interval_updated")
            }
            Ok(false) => plain_error(StatusCode::NOT_FOUND, "account not found"),
            Err(err) => {
                tracing::error!(account_id, error = %err, "failed updating resync interval via settings page");
                plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_interval_accepts_only_presets_manual_and_default() {
        assert_eq!(parse_resync_interval(None), Some(None));
        assert_eq!(parse_resync_interval(Some("")), Some(None));
        assert_eq!(parse_resync_interval(Some("manual")), Some(Some(0)));
        assert_eq!(parse_resync_interval(Some("3600")), Some(Some(3600)));
        assert_eq!(parse_resync_interval(Some("61")), None);
        assert_eq!(parse_resync_interval(Some("-5")), None);
        assert_eq!(parse_resync_interval(Some("soon")), None);
    }

    #[test]
    fn format_interval_labels_each_unit() {
        assert_eq!(format_interval(0), "Manual only");
        assert_eq!(format_interval(300), "Every 5 minutes");
        assert_eq!(format_interval(3600), "Every 1 hour");
        assert_eq!(format_interval(86_400), "Every 1 day");
        assert_eq!(format_interval(604_800), "Every 1 week");
    }
}
