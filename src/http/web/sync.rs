//! Account unlink and background sync trigger handlers.

use axum::extract::{Path, State};
use axum::response::Response;

use crate::error::AppError;
use crate::http::AppState;
use crate::sync_worker::TriggerOutcome;

use super::error::{InternalContext, WebError};
use super::forms::VerifiedForm;
use super::response::redirect_see_other;

pub(super) async fn post_account_unlink(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    VerifiedForm { fields, .. }: VerifiedForm,
) -> Result<Response, WebError> {
    fields.finish()?;

    let deleted = state
        .db
        .delete_account(account_id)
        .await
        .internal("failed unlinking account via web")?
        .ok_or(WebError::NotFound("account not found"))?;
    if let Some(auth_cache) = &state.auth_cache {
        auth_cache.invalidate_account(account_id);
    }
    if let Some(worker) = &state.sync_worker {
        worker.forget_account(account_id);
    }
    let purged = state.cache.purge_files(&deleted.purged_cache_files).await;
    if let Err(err) = state.cache.gc().await {
        tracing::warn!(
            account_id,
            error = %err,
            "cache gc after account unlink failed"
        );
    }
    tracing::info!(
        provider = deleted.provider.as_str(),
        account_id,
        purged_cache_files = purged,
        "unlinked account via admin web UI"
    );
    Ok(redirect_see_other("/?msg=account_unlinked"))
}

pub(super) async fn post_sync(
    State(state): State<AppState>,
    VerifiedForm { mut fields, .. }: VerifiedForm,
) -> Result<Response, WebError> {
    let account_id_raw = fields.take_unique("account_id")?;
    let mode_raw = fields.take_unique("mode")?;
    fields.finish()?;

    let full_resync = match mode_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("delta") => false,
        Some("full") => true,
        Some(_) => return Err(WebError::bad_request("invalid sync mode")),
    };
    let started_msg = if full_resync {
        "/?msg=resync_started"
    } else {
        "/?msg=sync_started"
    };

    let Some(worker) = &state.sync_worker else {
        return Ok(redirect_see_other("/?msg=sync_unavailable"));
    };

    let location = match account_id_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_id) => {
            let account_id: i64 = raw_id
                .parse()
                .map_err(|_| WebError::bad_request("invalid account_id"))?;
            let outcome = if full_resync {
                worker.trigger_account_resync(account_id).await
            } else {
                worker.trigger_account(account_id).await
            };
            match outcome {
                Ok(TriggerOutcome::Started | TriggerOutcome::Queued) => started_msg,
                Ok(TriggerOutcome::AlreadyRunning) => "/?msg=sync_already_running",
                Ok(TriggerOutcome::Busy) => "/?msg=sync_busy",
                Ok(TriggerOutcome::ShuttingDown) => "/?msg=sync_shutting_down",
                Err(AppError::NotFound) => {
                    return Err(WebError::NotFound("account not found"));
                }
                Err(err) => {
                    return Err(WebError::internal(
                        format!("web sync trigger failed for account {account_id}"),
                        err,
                    ));
                }
            }
        }
        None => {
            let summary = if full_resync {
                worker.trigger_all_eligible_resync().await
            } else {
                worker.trigger_all_eligible().await
            }
            .internal("web sync-all trigger failed")?;
            if summary.shutting_down {
                "/?msg=sync_shutting_down"
            } else if summary.started > 0 {
                started_msg
            } else if summary.already_running > 0 {
                "/?msg=sync_already_running"
            } else if summary.skipped_needs_relink > 0 {
                "/?msg=sync_skipped_relink"
            } else if summary.busy > 0 {
                "/?msg=sync_busy"
            } else {
                "/"
            }
        }
    };
    Ok(redirect_see_other(location))
}
