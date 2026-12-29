//! Account unlink and background sync trigger handlers.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::error::AppError;
use crate::http::AppState;
use crate::sync_worker::TriggerOutcome;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other};
use super::session::AdminSession;

pub(super) async fn post_account_unlink(
    State(state): State<AppState>,
    session: AdminSession,
    Path(account_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    match state.db.delete_account(account_id).await {
        Ok(Some(deleted)) => {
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
        Ok(None) => Ok(plain_error(StatusCode::NOT_FOUND, "account not found")),
        Err(err) => {
            tracing::error!(account_id, error = %err, "failed unlinking account via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

pub(super) async fn post_sync(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let account_id_raw = form.take_unique("account_id")?;
    let mode_raw = form.take_unique("mode")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let full_resync = match mode_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("delta") => false,
        Some("full") => true,
        Some(_) => return Ok(plain_error(StatusCode::BAD_REQUEST, "invalid sync mode")),
    };
    let started_msg = if full_resync {
        "/?msg=resync_started"
    } else {
        "/?msg=sync_started"
    };

    let Some(worker) = &state.sync_worker else {
        return Ok(redirect_see_other("/?msg=sync_unavailable"));
    };

    Ok(
        match account_id_raw
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_id) => {
                let Ok(account_id) = raw_id.parse::<i64>() else {
                    return Ok(plain_error(StatusCode::BAD_REQUEST, "invalid account_id"));
                };
                let outcome = if full_resync {
                    worker.trigger_account_resync(account_id).await
                } else {
                    worker.trigger_account(account_id).await
                };
                match outcome {
                    Ok(TriggerOutcome::Started | TriggerOutcome::Queued) => {
                        redirect_see_other(started_msg)
                    }
                    Ok(TriggerOutcome::AlreadyRunning) => {
                        redirect_see_other("/?msg=sync_already_running")
                    }
                    Ok(TriggerOutcome::Busy) => redirect_see_other("/?msg=sync_busy"),
                    Ok(TriggerOutcome::ShuttingDown) => {
                        redirect_see_other("/?msg=sync_shutting_down")
                    }
                    Err(AppError::NotFound) => {
                        plain_error(StatusCode::NOT_FOUND, "account not found")
                    }
                    Err(err) => {
                        tracing::error!(account_id, error = %err, "web sync trigger failed");
                        plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                    }
                }
            }
            None => {
                let outcome = if full_resync {
                    worker.trigger_all_eligible_resync().await
                } else {
                    worker.trigger_all_eligible().await
                };
                match outcome {
                    Ok(summary) if summary.shutting_down => {
                        redirect_see_other("/?msg=sync_shutting_down")
                    }
                    Ok(summary) if summary.started > 0 => redirect_see_other(started_msg),
                    Ok(summary) if summary.already_running > 0 => {
                        redirect_see_other("/?msg=sync_already_running")
                    }
                    Ok(summary) if summary.skipped_needs_relink > 0 => {
                        redirect_see_other("/?msg=sync_skipped_relink")
                    }
                    Ok(summary) if summary.busy > 0 => redirect_see_other("/?msg=sync_busy"),
                    Ok(_) => redirect_see_other("/"),
                    Err(err) => {
                        tracing::error!(error = %err, "web sync-all trigger failed");
                        plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                    }
                }
            }
        },
    )
}
