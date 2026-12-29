//! Login and logout handlers.

use axum::extract::{Query, State};
use axum::http::header::{RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

use crate::http::{AppState, PeerIp};

use super::error::{InternalContext, WebError};
use super::forms::{LoginForm, LogoutForm};
use super::response::{FlashKind, flash_message, redirect_see_other, render_disabled, render_html};
use super::session::{
    extract_session_cookies, now_secs, sanitize_next_path, session_set_cookie_header,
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
    LoginForm { password, next }: LoginForm,
) -> Result<Response, WebError> {
    let Some(admin_auth) = &state.admin_auth else {
        return Ok(render_disabled());
    };
    let next_path = sanitize_next_path(next.as_deref());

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
    let issued = admin_auth
        .issue_session(now_ms / 1000)
        .internal("failed to issue admin session")?;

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
    form: LogoutForm,
) -> Result<Response, WebError> {
    // A stale session is already inactive; only its cookie needs clearing.
    if let LogoutForm::Live(session) = form {
        let Some(admin_auth) = &state.admin_auth else {
            return Ok(render_disabled());
        };
        admin_auth
            .revoke_session(&session, now_secs(&state))
            .internal("failed to revoke admin session on logout")?;
    }
    Ok(logout_redirect_clearing_cookie())
}
