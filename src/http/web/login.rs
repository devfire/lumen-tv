//! Login and logout handlers.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::header::{RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

use crate::http::{AppState, PeerIp};

use super::forms::{FormFields, check_authenticated_post_request, check_login_post_request};
use super::response::{
    FlashKind, csrf_forbidden, flash_message, plain_error, redirect_see_other, render_disabled,
    render_html,
};
use super::session::{
    SessionStatus, extract_session_cookies, inspect_session_cookies, now_secs, sanitize_next_path,
    session_set_cookie_header,
};
use super::templates::{LoginQuery, LoginTemplate};

pub(super) async fn get_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let Some(admin_auth) = &state.admin_auth else {
        return render_disabled();
    };
    let next_path = sanitize_next_path(query.next.as_deref());
    let now = now_secs(&state);
    if extract_session_cookies(&headers)
        .any(|cookie| admin_auth.verify_session(cookie, now).is_some())
    {
        return redirect_see_other(next_path.unwrap_or("/"));
    }
    let notice = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => Some(msg),
        _ => None,
    };
    render_html(
        StatusCode::OK,
        &LoginTemplate {
            notice,
            error: None,
            next_path,
        },
    )
}

pub(super) async fn post_login(
    State(state): State<AppState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let Some(admin_auth) = &state.admin_auth else {
        return Ok(render_disabled());
    };
    check_login_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let password = form.take_secret("password")?;
    let next_raw = form.take_unique("next")?;
    form.finish()?;
    let next_path = sanitize_next_path(next_raw.as_deref());

    let now_ms = state.clock.now_ms();
    let attempt = match state.admin_login_limiter.try_acquire(peer_ip, now_ms) {
        Ok(guard) => guard,
        Err(retry_after) => {
            let mut resp = render_html(
                StatusCode::TOO_MANY_REQUESTS,
                &LoginTemplate {
                    notice: None,
                    error: Some(
                        "Too many failed login attempts. Please wait a moment and try again.",
                    ),
                    next_path,
                },
            );
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return Ok(resp);
        }
    };

    let valid = password
        .as_ref()
        .is_some_and(|candidate| admin_auth.verify_password(candidate));
    if !valid {
        attempt.record_failure();
        tracing::warn!(%peer_ip, "admin login rejected: invalid password");
        return Ok(render_html(
            StatusCode::UNAUTHORIZED,
            &LoginTemplate {
                notice: None,
                error: Some("Invalid password."),
                next_path,
            },
        ));
    }

    attempt.record_success();
    let issued = match admin_auth.issue_session(now_ms / 1000) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to issue admin session");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };

    let mut resp = redirect_see_other(next_path.unwrap_or("/"));
    if let Some(val) = session_set_cookie_header(issued.cookie_value.expose(), issued.max_age_secs)
    {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    Ok(resp)
}

fn logout_redirect_clearing_cookie() -> Response {
    let mut resp = redirect_see_other("/login?msg=logged_out");
    if let Some(val) = session_set_cookie_header("", 0) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

pub(super) async fn post_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let Some(admin_auth) = &state.admin_auth else {
        return Ok(render_disabled());
    };
    check_authenticated_post_request(&headers)?;
    let now = now_secs(&state);
    let Some(session_status) = inspect_session_cookies(admin_auth, &headers, now) else {
        return Ok(plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ));
    };
    if matches!(session_status, SessionStatus::Invalid) {
        return Ok(plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ));
    }

    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    form.finish()?;

    Ok(match session_status {
        SessionStatus::Valid(session) => {
            if !session.verify_csrf(csrf.as_ref()) {
                return Ok(csrf_forbidden());
            }
            if let Err(err) = admin_auth.revoke_session(&session, now) {
                tracing::error!(error = %err, "failed to revoke admin session on logout");
                return Ok(plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error",
                ));
            }
            logout_redirect_clearing_cookie()
        }
        SessionStatus::Expired | SessionStatus::Revoked => {
            // Session is already inactive; clear the stale browser cookie and
            // redirect cleanly instead of returning a raw 401.
            logout_redirect_clearing_cookie()
        }
        SessionStatus::Invalid => plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ),
    })
}
