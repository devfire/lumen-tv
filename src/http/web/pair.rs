//! Device pairing approval page and handler.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::db::devices::DEFAULT_DEVICE_NAME;
use crate::error::AppError;
use crate::http::AppState;

use super::accounts::{load_account_options, parse_account_selection};
use super::error::{InternalContext, WebError};
use super::forms::VerifiedForm;
use super::response::{redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::{PairQuery, PairTemplate};

pub(super) async fn get_pair(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<PairQuery>,
) -> Result<Response, WebError> {
    let accounts = load_account_options(&state.db, None)
        .await
        .internal("failed loading accounts for pair page")?;
    Ok(render_html(
        StatusCode::OK,
        &PairTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            prefill_code: sanitize_prefill_code(query.code.as_deref()),
            device_name: DEFAULT_DEVICE_NAME.to_owned(),
            accounts,
        },
    ))
}

pub(super) async fn post_pair(
    State(state): State<AppState>,
    VerifiedForm {
        session,
        mut fields,
    }: VerifiedForm,
) -> Result<Response, WebError> {
    let user_code = fields.take_unique("user_code")?;
    let device_name = fields.take_unique("device_name")?;
    let raw_account_ids = fields.take_all("account_id");
    fields.finish()?;

    let accounts = load_account_options(&state.db, None)
        .await
        .internal("failed loading accounts for pair approval")?;
    let code_str = user_code.unwrap_or_default();
    let name_str = device_name.unwrap_or_else(|| DEFAULT_DEVICE_NAME.to_owned());

    let (status, msg) = match parse_account_selection(&raw_account_ids, &accounts) {
        Err(msg) => (StatusCode::BAD_REQUEST, msg),
        Ok(_) if code_str.trim().is_empty() => (
            StatusCode::BAD_REQUEST,
            "Enter the 8-character code displayed on your TV.",
        ),
        Ok(account_ids) => {
            let now_ms = state.clock.now_ms();
            match state
                .db
                .approve_pairing(&code_str, &name_str, &account_ids, now_ms)
                .await
            {
                Ok(device) => {
                    tracing::info!(
                        device_id = device.id,
                        "approved TV pairing via admin web UI"
                    );
                    return Ok(redirect_see_other("/?msg=device_approved"));
                }
                Err(err) => match err {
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
                },
            }
        }
    };
    Ok(render_html(
        status,
        &PairTemplate {
            csrf_token: session.csrf_token(),
            error: Some(msg),
            prefill_code: sanitize_prefill_code(Some(&code_str)),
            device_name: name_str,
            accounts,
        },
    ))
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
