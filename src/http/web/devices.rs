//! Device management: account assignment and revocation.

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::db::Db;
use crate::error::{AppError, AppResult};
use crate::http::AppState;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other, render_html};
use super::session::AdminSession;
use super::templates::{DeviceAccountOption, DeviceAccountsTemplate};

pub(super) async fn get_device_accounts(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
) -> Response {
    let device = match state.db.get_device(device_id).await {
        Ok(Some(dev)) => dev,
        Ok(None) => return plain_error(StatusCode::NOT_FOUND, "device not found"),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading device for accounts page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let accounts = match load_device_account_options(&state.db, device_id).await {
        Ok(opts) => opts,
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading accounts for device page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    render_html(
        StatusCode::OK,
        &DeviceAccountsTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            device_id: device.id,
            device_name: device.name,
            accounts,
        },
    )
}

pub(super) async fn post_device_accounts(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let raw_account_ids = form.take_all("account_id");
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let device = match state.db.get_device(device_id).await {
        Ok(Some(dev)) => dev,
        Ok(None) => return Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading device for account update");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };
    let accounts = match load_device_account_options(&state.db, device_id).await {
        Ok(opts) => opts,
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading accounts for device update");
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
                &DeviceAccountsTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Invalid account selection."),
                    device_id: device.id,
                    device_name: device.name,
                    accounts,
                },
            ));
        };
        if !valid_ids.contains(&id) {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &DeviceAccountsTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Selected account does not exist."),
                    device_id: device.id,
                    device_name: device.name,
                    accounts,
                },
            ));
        }
        selected_account_ids.push(id);
    }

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
        Err(AppError::NotFound) => Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed updating device accounts via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

pub(super) async fn post_device_revoke(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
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

    match state.db.revoke_device(device_id).await {
        Ok(true) => {
            tracing::info!(device_id, "revoked TV device via admin web UI");
            Ok(redirect_see_other("/?msg=device_revoked"))
        }
        Ok(false) => Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed revoking device via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

async fn load_device_account_options(
    db: &Db,
    device_id: i64,
) -> AppResult<Vec<DeviceAccountOption>> {
    let accounts = db.list_accounts().await?;
    let linked_ids: HashSet<i64> = db
        .device_accounts(device_id)
        .await?
        .into_iter()
        .map(|a| a.id)
        .collect();
    Ok(accounts
        .into_iter()
        .map(|a| DeviceAccountOption {
            id: a.id,
            email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
            provider: a.provider.as_str(),
            linked: linked_ids.contains(&a.id),
        })
        .collect())
}
