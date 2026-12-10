//! Google account linking page and submission handler.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::error::AppError;
use crate::http::AppState;
use crate::sync_worker::TriggerOutcome;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::LinkTemplate;

pub(super) async fn get_link(State(state): State<AppState>, session: AdminSession) -> Response {
    let paired_device_count = match state.db.list_devices().await {
        Ok(devices) => devices.len(),
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for link page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    render_html(
        StatusCode::OK,
        &LinkTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            linker_available: state.account_linker.is_some(),
            paired_device_count,
        },
    )
}

pub(super) async fn post_link(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let oauth_token = form.take_secret("oauth_token")?;
    let link_all_devices_raw = form.take_unique("link_all_devices")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let grant_all_devices = match link_all_devices_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => false,
        Some("1" | "on" | "true") => true,
        Some(_) => {
            return Ok(plain_error(
                StatusCode::BAD_REQUEST,
                "invalid link_all_devices value",
            ));
        }
    };

    let paired_device_count = match state.db.list_devices().await {
        Ok(devices) => devices.len(),
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for link submission");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };

    let Some(linker) = &state.account_linker else {
        return Ok(render_html(
            StatusCode::SERVICE_UNAVAILABLE,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Google account linking is not configured on this server."),
                linker_available: false,
                paired_device_count,
            },
        ));
    };

    let Some(token) = oauth_token.filter(|t| !t.expose().trim().is_empty()) else {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Please paste a non-empty oauth_token cookie."),
                linker_available: true,
                paired_device_count,
            },
        ));
    };

    Ok(match linker.link_google(&token).await {
        Ok(account) => {
            tracing::info!(
                account_id = account.id,
                "linked Google account via admin web UI"
            );
            if grant_all_devices {
                match state.db.link_account_to_all_devices(account.id).await {
                    Ok(linked_devices) => {
                        tracing::info!(
                            account_id = account.id,
                            linked_devices,
                            "granted existing paired TVs access to newly linked account"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_id = account.id,
                            error = %err,
                            "failed granting existing paired TVs access to newly linked account"
                        );
                    }
                }
            }
            let flash_location = if let Some(worker) = &state.sync_worker {
                match worker.trigger_account_after_relink(account.id).await {
                    Ok(TriggerOutcome::Started) => "/?msg=account_linked",
                    Ok(TriggerOutcome::Queued) => {
                        tracing::info!(
                            account_id = account.id,
                            "queued post-relink sync behind in-flight account sync"
                        );
                        "/?msg=account_linked_sync_queued"
                    }
                    Ok(TriggerOutcome::AlreadyRunning) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: already running"
                        );
                        "/?msg=account_linked_sync_running"
                    }
                    Ok(TriggerOutcome::Busy) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: worker busy"
                        );
                        "/?msg=account_linked_sync_busy"
                    }
                    Ok(TriggerOutcome::ShuttingDown) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: server shutting down"
                        );
                        "/?msg=account_linked_shutting_down"
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_id = account.id,
                            error = %err,
                            "failed to trigger initial sync after web link"
                        );
                        "/?msg=account_linked_sync_failed"
                    }
                }
            } else {
                "/?msg=account_linked_no_sync"
            };
            redirect_see_other(flash_location)
        }
        Err(err) => {
            let (status, msg) = match &err {
                AppError::BadRequest(_) => (
                    StatusCode::BAD_REQUEST,
                    "Invalid oauth_token input. Copy the full cookie value and try again.",
                ),
                AppError::NeedsRelink => (
                    StatusCode::BAD_GATEWAY,
                    "Google rejected the credential. Obtain a fresh single-use oauth_token cookie and try again.",
                ),
                AppError::Upstream(_) => (
                    StatusCode::BAD_GATEWAY,
                    "Google authentication failed. Because the oauth_token cookie is single-use, obtain a fresh cookie before retrying.",
                ),
                AppError::Config(_)
                | AppError::Db(_)
                | AppError::Migrate(_)
                | AppError::Io(_)
                | AppError::Crypto(_)
                | AppError::Forbidden(_)
                | AppError::Unauthorized(_)
                | AppError::NotFound
                | AppError::MethodNotAllowed
                | AppError::PayloadTooLarge(_)
                | AppError::UnsupportedMediaType(_)
                | AppError::SyncConflict
                | AppError::SyncTokenRejected(_)
                | AppError::Cancelled
                | AppError::CacheLocked
                | AppError::PairingExpired
                | AppError::PairingLocked
                | AppError::PairingAlreadyApproved
                | AppError::RateLimited { .. }
                | AppError::Internal(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal error while linking account. Check server logs.",
                ),
            };
            tracing::warn!(error_code = err.code(), "web Google link failed");
            render_html(
                status,
                &LinkTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some(msg),
                    linker_available: true,
                    paired_device_count,
                },
            )
        }
    })
}