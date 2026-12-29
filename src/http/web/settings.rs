//! Settings page: per-account preferences (currently the periodic resync
//! frequency for each linked account).

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::config::DEFAULT_SYNC_INTERVAL_SECS;
use crate::db::accounts::AccountStatus;
use crate::db::resync::{MIN_RESYNC_INTERVAL, ResyncPolicy};
use crate::http::AppState;

use super::accounts::account_label;
use super::error::{InternalContext, WebError};
use super::forms::VerifiedForm;
use super::response::{FlashKind, flash_message, format_age, redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::{
    ResyncIntervalOptionView, SettingsAccountView, SettingsQuery, SettingsTemplate,
};

/// Explicit preset intervals (seconds) offered besides inherit/manual.
const PRESET_INTERVAL_SECS: &[u64] = &[300, 900, 1800, 3600, 21600, 43200, 86400, 604800];

fn format_interval(period: Duration) -> String {
    fn plural(n: u64, unit: &str) -> String {
        if n == 1 {
            format!("Every 1 {unit}")
        } else {
            format!("Every {n} {unit}s")
        }
    }
    let secs = period.as_secs();
    if secs.is_multiple_of(604_800) {
        plural(secs / 604_800, "week")
    } else if secs.is_multiple_of(86_400) {
        plural(secs / 86_400, "day")
    } else if secs.is_multiple_of(3600) {
        plural(secs / 3600, "hour")
    } else if secs.is_multiple_of(60) {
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

fn default_interval(state: &AppState) -> Duration {
    state
        .sync_worker
        .as_ref()
        .map_or(Duration::from_secs(DEFAULT_SYNC_INTERVAL_SECS), |worker| {
            worker.default_interval()
        })
        .max(MIN_RESYNC_INTERVAL)
}

fn interval_options(stored: ResyncPolicy, default: Duration) -> Vec<ResyncIntervalOptionView> {
    let mut options = vec![ResyncIntervalOptionView {
        value: String::new(),
        label: format!("Server default ({})", format_interval(default)),
        selected: stored == ResyncPolicy::Inherit,
    }];
    options.push(ResyncIntervalOptionView {
        value: "manual".to_string(),
        label: "Manual only (no periodic resync)".to_string(),
        selected: stored == ResyncPolicy::ManualOnly,
    });
    for &secs in PRESET_INTERVAL_SECS {
        let period = Duration::from_secs(secs);
        options.push(ResyncIntervalOptionView {
            value: secs.to_string(),
            label: format_interval(period),
            selected: stored == ResyncPolicy::Every(period),
        });
    }
    options
}

/// Parse the submitted select value; `None` is invalid input.
fn parse_resync_policy(raw: Option<&str>) -> Option<ResyncPolicy> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some(ResyncPolicy::Inherit),
        Some("manual") => Some(ResyncPolicy::ManualOnly),
        Some(text) => {
            let secs: u64 = text.parse().ok()?;
            PRESET_INTERVAL_SECS
                .contains(&secs)
                .then(|| ResyncPolicy::Every(Duration::from_secs(secs)))
        }
    }
}

pub(super) async fn get_settings(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<SettingsQuery>,
) -> Result<Response, WebError> {
    let default = default_interval(&state);
    let now_ms = state.clock.now_ms();
    let rows = state
        .db
        .list_account_dashboard()
        .await
        .internal("failed loading accounts for settings page")?;
    let accounts = rows
        .into_iter()
        .map(|row| {
            let period = row.resync_policy.period(default);
            let effective_label = match row.resync_policy {
                ResyncPolicy::Inherit => {
                    format!("Server default ({})", format_interval(default))
                }
                ResyncPolicy::ManualOnly => "Manual only".to_string(),
                ResyncPolicy::Every(every) => format_interval(every),
            };
            let next_due_label = match period {
                None => "Never (manual only)".to_string(),
                Some(_) if row.status == AccountStatus::NeedsRelink => {
                    "After relinking".to_string()
                }
                Some(period) => match row.last_sync_at {
                    None => "Not synced yet".to_string(),
                    Some(last_sync_at) => {
                        let period_ms = i64::try_from(period.as_millis()).unwrap_or(i64::MAX);
                        format_until(now_ms, last_sync_at.saturating_add(period_ms))
                    }
                },
            };
            SettingsAccountView {
                id: row.id,
                email: account_label(row.id, row.email),
                provider: row.provider.as_str(),
                effective_label,
                last_sync_label: row.last_sync_at.map(|ts| format_age(now_ms, ts)),
                next_due_label,
                options: interval_options(row.resync_policy, default),
            }
        })
        .collect();
    let (notice, warning) = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => (Some(msg), None),
        Some((FlashKind::Warn, msg)) => (None, Some(msg)),
        None => (None, None),
    };
    Ok(render_html(
        StatusCode::OK,
        &SettingsTemplate {
            csrf_token: session.csrf_token(),
            notice,
            warning,
            default_interval_label: format_interval(default),
            accounts,
        },
    ))
}

pub(super) async fn post_resync_interval(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    VerifiedForm { mut fields, .. }: VerifiedForm,
) -> Result<Response, WebError> {
    let interval_raw = fields.take_unique("resync_interval_secs")?;
    fields.finish()?;
    let policy = parse_resync_policy(interval_raw.as_deref())
        .ok_or_else(|| WebError::bad_request("invalid resync interval"))?;

    let updated = state
        .db
        .set_account_resync_policy(account_id, policy)
        .await
        .internal("failed updating resync interval via settings page")?;
    if !updated {
        return Err(WebError::NotFound("account not found"));
    }
    if let Some(worker) = &state.sync_worker {
        worker.notify_schedule_changed();
    }
    tracing::info!(
        account_id,
        ?policy,
        "updated account resync interval via settings page"
    );
    Ok(redirect_see_other("/settings?msg=resync_interval_updated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_policy_accepts_only_presets_manual_and_default() {
        assert_eq!(parse_resync_policy(None), Some(ResyncPolicy::Inherit));
        assert_eq!(parse_resync_policy(Some("")), Some(ResyncPolicy::Inherit));
        assert_eq!(
            parse_resync_policy(Some("manual")),
            Some(ResyncPolicy::ManualOnly)
        );
        assert_eq!(
            parse_resync_policy(Some("3600")),
            Some(ResyncPolicy::Every(Duration::from_secs(3600)))
        );
        for invalid in ["0", "61", "-5", "soon"] {
            assert_eq!(parse_resync_policy(Some(invalid)), None, "{invalid}");
        }
    }

    #[test]
    fn format_interval_labels_each_unit() {
        let label = |secs| format_interval(Duration::from_secs(secs));
        assert_eq!(label(300), "Every 5 minutes");
        assert_eq!(label(3600), "Every 1 hour");
        assert_eq!(label(86_400), "Every 1 day");
        assert_eq!(label(604_800), "Every 1 week");
    }
}
