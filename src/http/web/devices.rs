//! Device management: account assignment and revocation.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;

use crate::db::Db;
use crate::db::devices::Device;
use crate::error::AppError;
use crate::http::AppState;

use super::accounts::{load_account_options, parse_account_selection};
use super::error::{InternalContext, WebError};
use super::forms::VerifiedForm;
use super::response::{redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::{AccountOption, DeviceAccountsTemplate};

const DEVICE_NOT_FOUND: WebError = WebError::NotFound("device not found");

async fn load_device_and_accounts(
    db: &Db,
    device_id: i64,
) -> Result<(Device, Vec<AccountOption>), WebError> {
    let device = db
        .get_device(device_id)
        .await
        .internal("failed loading device")?
        .ok_or(DEVICE_NOT_FOUND)?;
    let accounts = load_account_options(db, Some(device_id))
        .await
        .internal("failed loading accounts for device")?;
    Ok((device, accounts))
}

pub(super) async fn get_device_accounts(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
) -> Result<Response, WebError> {
    let (device, accounts) = load_device_and_accounts(&state.db, device_id).await?;
    Ok(render_html(
        StatusCode::OK,
        &DeviceAccountsTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            device_id: device.id,
            device_name: device.name,
            accounts,
        },
    ))
}

pub(super) async fn post_device_accounts(
    State(state): State<AppState>,
    Path(device_id): Path<i64>,
    VerifiedForm {
        session,
        mut fields,
    }: VerifiedForm,
) -> Result<Response, WebError> {
    let raw_account_ids = fields.take_all("account_id");
    fields.finish()?;

    let (device, accounts) = load_device_and_accounts(&state.db, device_id).await?;
    let selected_account_ids = match parse_account_selection(&raw_account_ids, &accounts) {
        Ok(ids) => ids,
        Err(msg) => {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &DeviceAccountsTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some(msg),
                    device_id: device.id,
                    device_name: device.name,
                    accounts,
                },
            ));
        }
    };

    match state
        .db
        .set_device_accounts(device_id, &selected_account_ids)
        .await
    {
        Ok(()) => {
            tracing::info!(
                device_id,
                account_count = selected_account_ids.len(),
                "updated device accounts via admin web UI"
            );
            Ok(redirect_see_other("/?msg=device_accounts_updated"))
        }
        Err(AppError::NotFound) => Err(DEVICE_NOT_FOUND),
        Err(err) => Err(WebError::internal(
            "failed updating device accounts via web",
            err,
        )),
    }
}

pub(super) async fn post_device_revoke(
    State(state): State<AppState>,
    Path(device_id): Path<i64>,
    VerifiedForm { fields, .. }: VerifiedForm,
) -> Result<Response, WebError> {
    fields.finish()?;

    let revoked = state
        .db
        .revoke_device(device_id)
        .await
        .internal("failed revoking device via web")?;
    if !revoked {
        return Err(DEVICE_NOT_FOUND);
    }
    tracing::info!(device_id, "revoked TV device via admin web UI");
    Ok(redirect_see_other("/?msg=device_revoked"))
}
