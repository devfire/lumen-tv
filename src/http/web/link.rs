//! Account linking page and submission handlers (Google Photos and Amazon Photos).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::crypto::SecretText;
use crate::error::AppError;
use crate::http::AppState;
use crate::providers::amazon::auth::AmazonRegion;
use crate::sync_worker::TriggerOutcome;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::LinkTemplate;

fn parse_link_all_devices(raw: Option<&str>) -> Result<bool, Response> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(false),
        Some("1" | "on" | "true") => Ok(true),
        Some(_) => Err(plain_error(
            StatusCode::BAD_REQUEST,
            "invalid link_all_devices value",
        )),
    }
}

async fn load_paired_device_count(state: &AppState) -> Result<usize, Response> {
    state
        .db
        .list_devices()
        .await
        .map(|d| d.len())
        .map_err(|err| {
            tracing::error!(error = %err, "failed loading devices for link page");
            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })
}

async fn finish_link_redirect(
    state: &AppState,
    account_id: i64,
    grant_all_devices: bool,
) -> Response {
    if grant_all_devices {
        match state.db.link_account_to_all_devices(account_id).await {
            Ok(linked_devices) => {
                tracing::info!(
                    account_id,
                    linked_devices,
                    "granted existing paired TVs access to newly linked account"
                );
            }
            Err(err) => {
                tracing::warn!(
                    account_id,
                    error = %err,
                    "failed granting existing paired TVs access to newly linked account"
                );
            }
        }
    }
    let flash_location = if let Some(worker) = &state.sync_worker {
        match worker.trigger_account_after_relink(account_id).await {
            Ok(TriggerOutcome::Started) => "/?msg=account_linked",
            Ok(TriggerOutcome::Queued) => {
                tracing::info!(
                    account_id,
                    "queued post-relink sync behind in-flight account sync"
                );
                "/?msg=account_linked_sync_queued"
            }
            Ok(TriggerOutcome::AlreadyRunning) => {
                tracing::info!(account_id, "post-link sync skipped: already running");
                "/?msg=account_linked_sync_running"
            }
            Ok(TriggerOutcome::Busy) => {
                tracing::info!(account_id, "post-link sync skipped: worker busy");
                "/?msg=account_linked_sync_busy"
            }
            Ok(TriggerOutcome::ShuttingDown) => {
                tracing::info!(account_id, "post-link sync skipped: server shutting down");
                "/?msg=account_linked_shutting_down"
            }
            Err(err) => {
                tracing::warn!(
                    account_id,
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

pub(super) async fn get_link(State(state): State<AppState>, session: AdminSession) -> Response {
    let paired_device_count = match load_paired_device_count(&state).await {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    render_html(
        StatusCode::OK,
        &LinkTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            amazon_error: None,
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

    let grant_all_devices = match parse_link_all_devices(link_all_devices_raw.as_deref()) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let paired_device_count = match load_paired_device_count(&state).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };

    let Some(linker) = &state.account_linker else {
        return Ok(render_html(
            StatusCode::SERVICE_UNAVAILABLE,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Google account linking is not configured on this server."),
                amazon_error: None,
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
                amazon_error: None,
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
            finish_link_redirect(&state, account.id, grant_all_devices).await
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
                    amazon_error: None,
                    linker_available: true,
                    paired_device_count,
                },
            )
        }
    })
}

pub(super) async fn post_link_amazon(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let email = form.take_unique("email")?;
    let session_id = form.take_secret("session_id")?;
    let ubid = form.take_secret("ubid")?;
    let at = form.take_secret("at")?;
    let tld = form.take_unique("tld")?;
    let link_all_devices_raw = form.take_unique("link_all_devices")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let grant_all_devices = match parse_link_all_devices(link_all_devices_raw.as_deref()) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let paired_device_count = match load_paired_device_count(&state).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };

    let Some(linker) = &state.account_linker else {
        return Ok(render_html(
            StatusCode::SERVICE_UNAVAILABLE,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: None,
                amazon_error: Some("Account linking is not configured on this server."),
                linker_available: false,
                paired_device_count,
            },
        ));
    };

    let Some(email) = email
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: None,
                amazon_error: Some("Please enter an email or label for this Amazon account."),
                linker_available: true,
                paired_device_count,
            },
        ));
    };

    let sid_val = session_id
        .as_ref()
        .map(|s| s.expose().trim())
        .filter(|s| !s.is_empty());
    let ubid_val = ubid
        .as_ref()
        .map(|s| s.expose().trim())
        .filter(|s| !s.is_empty());
    let at_val = at
        .as_ref()
        .map(|s| s.expose().trim())
        .filter(|s| !s.is_empty());

    let (Some(sid_val), Some(ubid_val), Some(at_val)) = (sid_val, ubid_val, at_val) else {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: None,
                amazon_error: Some(
                    "Please fill in all three Amazon cookies: session-id, ubid, and at.",
                ),
                linker_available: true,
                paired_device_count,
            },
        ));
    };

    let region = match tld.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => AmazonRegion::Com,
        Some(raw) => match AmazonRegion::parse_tld(raw) {
            Some(r) => r,
            None => {
                return Ok(render_html(
                    StatusCode::BAD_REQUEST,
                    &LinkTemplate {
                        csrf_token: session.csrf_token(),
                        error: None,
                        amazon_error: Some("Unsupported Amazon region selected."),
                        linker_available: true,
                        paired_device_count,
                    },
                ));
            }
        },
    };
    let (ubid_name, at_name) = region.cookie_names();
    let combined_cookies = SecretText::new(format!(
        "session-id={sid_val}; {ubid_name}={ubid_val}; {at_name}={at_val}"
    ));

    Ok(
        match linker
            .link_amazon(&email, &combined_cookies, Some(region.as_tld()))
            .await
        {
            Ok(account) => {
                tracing::info!(
                    account_id = account.id,
                    "linked Amazon Photos account via admin web UI"
                );
                finish_link_redirect(&state, account.id, grant_all_devices).await
            }
            Err(err) => {
                let (status, msg) = match &err {
                    AppError::BadRequest(_) => (
                        StatusCode::BAD_REQUEST,
                        "Invalid Amazon cookie input or TLD. Include session-id, ubid-main (or ubid-acb*), and at-main (or at-acb*).",
                    ),
                    AppError::NeedsRelink => (
                        StatusCode::BAD_GATEWAY,
                        "Amazon rejected the session cookies. Sign in to Amazon Photos again and paste fresh cookies.",
                    ),
                    AppError::Upstream(_) => (
                        StatusCode::BAD_GATEWAY,
                        "Amazon Photos verification failed. Check your network and try again.",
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
                        "Internal error while linking Amazon account. Check server logs.",
                    ),
                };
                tracing::warn!(error_code = err.code(), "web Amazon link failed");
                render_html(
                    status,
                    &LinkTemplate {
                        csrf_token: session.csrf_token(),
                        error: None,
                        amazon_error: Some(msg),
                        linker_available: true,
                        paired_device_count,
                    },
                )
            }
        },
    )
}
