//! Device pairing approval page and handler.

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::db::Db;
use crate::error::{AppError, AppResult};
use crate::http::AppState;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::{PairAccountOption, PairQuery, PairTemplate};

pub(super) async fn get_pair(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<PairQuery>,
) -> Response {
    let accounts = match load_pair_account_options(&state.db).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for pair page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let prefill_code = sanitize_prefill_code(query.code.as_deref());
    render_html(
        StatusCode::OK,
        &PairTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            prefill_code,
            device_name: "Lumen TV".to_string(),
            accounts,
        },
    )
}

pub(super) async fn post_pair(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let user_code = form.take_unique("user_code")?;
    let device_name = form.take_unique("device_name")?;
    let raw_account_ids = form.take_all("account_id");
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let accounts = match load_pair_account_options(&state.db).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for pair approval");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };
    let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();

    let mut selected_account_ids = Vec::with_capacity(raw_account_ids.len());
    for raw_id in &raw_account_ids {
        let Ok(id) = raw_id.trim().parse::<i64>() else {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Invalid account selection."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            ));
        };
        if !valid_ids.contains(&id) {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Selected account does not exist."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            ));
        }
        selected_account_ids.push(id);
    }

    let code_str = user_code.unwrap_or_default();
    let name_str = device_name.unwrap_or_else(|| "Lumen TV".to_string());
    if code_str.trim().is_empty() {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &PairTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Enter the 8-character code displayed on your TV."),
                prefill_code: String::new(),
                device_name: name_str,
                accounts,
            },
        ));
    }

    let now_ms = state.clock.now_ms();
    Ok(
        match state
            .db
            .approve_pairing(&code_str, &name_str, &selected_account_ids, now_ms)
            .await
        {
            Ok(device) => {
                tracing::info!(
                    device_id = device.id,
                    "approved TV pairing via admin web UI"
                );
                redirect_see_other("/?msg=device_approved")
            }
            Err(err) => {
                let (status, msg) = match err {
                    AppError::NotFound => (
                        StatusCode::NOT_FOUND,
                        "Pairing code not found. Double-check the code on your TV and try again.",
                    ),
                    AppError::PairingExpired => (
                        StatusCode::GONE,
                        "This pairing code has expired. Start pairing again on your TV.",
                    ),
                    AppError::PairingLocked => (
                        StatusCode::GONE,
                        "This pairing code was locked after too many invalid attempts. Start pairing again on your TV.",
                    ),
                    AppError::PairingAlreadyApproved => (
                        StatusCode::CONFLICT,
                        "This pairing code has already been approved.",
                    ),
                    AppError::BadRequest(_) => {
                        (StatusCode::BAD_REQUEST, "Invalid pairing request.")
                    }
                    AppError::Config(_)
                    | AppError::Db(_)
                    | AppError::Migrate(_)
                    | AppError::Io(_)
                    | AppError::Crypto(_)
                    | AppError::Forbidden(_)
                    | AppError::Unauthorized(_)
                    | AppError::MethodNotAllowed
                    | AppError::PayloadTooLarge(_)
                    | AppError::UnsupportedMediaType(_)
                    | AppError::NeedsRelink
                    | AppError::SyncConflict
                    | AppError::SyncTokenRejected(_)
                    | AppError::Cancelled
                    | AppError::CacheLocked
                    | AppError::RateLimited { .. }
                    | AppError::Upstream(_)
                    | AppError::Internal(_) => {
                        tracing::error!(error = %err, "unexpected error approving pairing via web");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Internal error while approving TV.",
                        )
                    }
                };
                render_html(
                    status,
                    &PairTemplate {
                        csrf_token: session.csrf_token(),
                        error: Some(msg),
                        prefill_code: sanitize_prefill_code(Some(&code_str)),
                        device_name: name_str,
                        accounts,
                    },
                )
            }
        },
    )
}

async fn load_pair_account_options(db: &Db) -> AppResult<Vec<PairAccountOption>> {
    let accounts = db.list_accounts().await?;
    Ok(accounts
        .into_iter()
        .map(|a| PairAccountOption {
            id: a.id,
            email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
            provider: a.provider.as_str(),
        })
        .collect())
}

fn sanitize_prefill_code(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let trimmed = s.trim();
    if trimmed.len() <= 16
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b' ')
    {
        trimmed.to_ascii_uppercase()
    } else {
        String::new()
    }
}
