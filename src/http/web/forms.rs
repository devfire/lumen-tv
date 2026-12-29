//! Extractors for admin POST bodies. They are the only way to read a form, and
//! each runs its request checks before a handler sees any field.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use zeroize::Zeroizing;

use crate::crypto::SecretText;
use crate::http::{AppState, has_content_type, is_cross_origin_browser_request};

use super::error::WebError;
use super::response::render_disabled;
use super::session::{AdminSession, SessionStatus, inspect_session_cookies, now_secs};

/// Maximum number of `key=value` form fields parsed per POST.
pub(super) const MAX_FORM_FIELDS: usize = 64;

/// Form of an authenticated POST. Extracting it proves the request carries a
/// live admin session and that session's `csrf_token`. An `Origin`/`Host`
/// mismatch must not override a valid token, or legitimate LAN browsers behind
/// proxies or on dotted/underscore hostnames can never approve a TV.
pub(super) struct VerifiedForm {
    pub(super) session: AdminSession,
    pub(super) fields: FormFields,
}

impl FromRequest<AppState> for VerifiedForm {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        let (mut parts, body) = request.into_parts();
        let session = AdminSession::from_request_parts(&mut parts, state).await?;
        let mut fields = FormFields::read(Request::from_parts(parts, body), state).await?;
        fields.verify_csrf(&session)?;
        Ok(Self { session, fields })
    }
}

/// The logout form. Unlike [`VerifiedForm`] it also accepts an inactive
/// session, so the browser's stale cookie can be cleared without a raw `401`.
pub(super) enum LogoutForm {
    /// Live session whose `csrf_token` was verified.
    Live(AdminSession),
    /// Expired or revoked session: there is nothing left to revoke.
    Stale,
}

impl FromRequest<AppState> for LogoutForm {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        let Some(admin_auth) = &state.admin_auth else {
            return Err(render_disabled());
        };
        check_form_content_type(request.headers())?;
        let form = match inspect_session_cookies(admin_auth, request.headers(), now_secs(state)) {
            Some(SessionStatus::Valid(session)) => Self::Live(session),
            Some(SessionStatus::Expired | SessionStatus::Revoked) => Self::Stale,
            Some(SessionStatus::Invalid) | None => return Err(WebError::Unauthorized.into()),
        };
        let mut fields = FormFields::read(request, state).await?;
        match &form {
            Self::Live(session) => fields.verify_csrf(session)?,
            // Nothing to verify against; the token is only an expected field.
            Self::Stale => drop(fields.take_secret("csrf_token")?),
        }
        fields.finish()?;
        Ok(form)
    }
}

/// The pre-auth login form. No session or CSRF token exists yet, so
/// cross-origin browser POSTs (`Sec-Fetch-Site: cross-site`, or mismatched
/// `Origin` when no `same-origin` fetch metadata overrides it) are rejected
/// before they can consume the per-IP login failure budget.
pub(super) struct LoginForm {
    pub(super) password: Option<SecretText>,
    pub(super) next: Option<String>,
}

impl FromRequest<AppState> for LoginForm {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        if state.admin_auth.is_none() {
            return Err(render_disabled());
        }
        check_same_origin(request.headers())?;
        let mut fields = FormFields::read(request, state).await?;
        let password = fields.take_secret("password")?;
        let next = fields.take_unique("next")?;
        fields.finish()?;
        Ok(Self { password, next })
    }
}

/// Logged (header values only, never credentials) so a legitimate admin hitting
/// this can be diagnosed from server logs.
fn check_same_origin(headers: &HeaderMap) -> Result<(), WebError> {
    if is_cross_origin_browser_request(headers) {
        tracing::warn!(
            origin = ?headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            host = ?headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "rejected cross-origin admin login POST"
        );
        return Err(WebError::CrossOrigin);
    }
    Ok(())
}

fn check_form_content_type(headers: &HeaderMap) -> Result<(), WebError> {
    if !has_content_type(headers, "application/x-www-form-urlencoded") {
        return Err(WebError::UnsupportedMediaType);
    }
    Ok(())
}

#[must_use = "call finish() to reject unknown form fields"]
pub(super) struct FormFields {
    fields: HashMap<String, Vec<Zeroizing<String>>>,
}

impl FormFields {
    async fn read(request: Request, state: &AppState) -> Result<Self, Response> {
        check_form_content_type(request.headers())?;
        let body = Bytes::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self::parse(&body)?)
    }

    /// Parse an `application/x-www-form-urlencoded` body, capping the total
    /// number of `key=value` pairs at [`MAX_FORM_FIELDS`]. Overall body size is
    /// enforced by `DefaultBodyLimit` on the admin web router.
    fn parse(body: &Bytes) -> Result<Self, WebError> {
        let mut fields: HashMap<String, Vec<Zeroizing<String>>> = HashMap::new();
        for (count, (k, v)) in form_urlencoded::parse(body).enumerate() {
            if count >= MAX_FORM_FIELDS {
                return Err(WebError::bad_request("too many form fields"));
            }
            fields
                .entry(k.into_owned())
                .or_default()
                .push(Zeroizing::new(v.into_owned()));
        }
        Ok(Self { fields })
    }

    /// Consume the `csrf_token` field and compare it with the session's token.
    fn verify_csrf(&mut self, session: &AdminSession) -> Result<(), WebError> {
        let token = self.take_secret("csrf_token")?;
        if !session.verify_csrf(token.as_ref()) {
            return Err(WebError::CsrfMismatch);
        }
        Ok(())
    }

    fn take_raw_unique(
        &mut self,
        name: &'static str,
    ) -> Result<Option<Zeroizing<String>>, WebError> {
        let Some(mut vals) = self.fields.remove(name) else {
            return Ok(None);
        };
        if vals.len() > 1 {
            return Err(WebError::bad_request(format!("duplicate field: {name}")));
        }
        Ok(vals.pop())
    }

    pub(super) fn take_unique(&mut self, name: &'static str) -> Result<Option<String>, WebError> {
        Ok(self.take_raw_unique(name)?.map(|v| v.as_str().to_owned()))
    }

    pub(super) fn take_secret(
        &mut self,
        name: &'static str,
    ) -> Result<Option<SecretText>, WebError> {
        Ok(self
            .take_raw_unique(name)?
            .map(|v| SecretText::new(v.as_str())))
    }

    pub(super) fn take_all(&mut self, name: &str) -> Vec<String> {
        self.fields
            .remove(name)
            .map(|vals| vals.into_iter().map(|v| v.as_str().to_owned()).collect())
            .unwrap_or_default()
    }

    pub(super) fn finish(self) -> Result<(), WebError> {
        if !self.fields.is_empty() {
            return Err(WebError::bad_request("unknown form field"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_fields_extracts_unique_secret_multi_and_rejects_duplicates_unknown_and_cap() {
        let mut form = FormFields::parse(&Bytes::from_static(
            b"csrf_token=tok1&user_code=ABCD-EFGH&account_id=1&account_id=2",
        ))
        .expect("parse valid form");
        assert_eq!(
            form.take_secret("csrf_token")
                .expect("csrf")
                .expect("some")
                .expose(),
            "tok1"
        );
        assert_eq!(
            form.take_unique("user_code").expect("code").as_deref(),
            Some("ABCD-EFGH")
        );
        assert_eq!(form.take_all("account_id"), vec!["1", "2"]);
        form.finish().expect("no leftover fields");

        // Duplicate unique/secret fields -> 400 Bad Request.
        let mut dup =
            FormFields::parse(&Bytes::from_static(b"password=a&password=b")).expect("parse dup");
        let dup_err = dup
            .take_secret("password")
            .expect_err("duplicate password must fail");
        assert!(matches!(dup_err, WebError::BadRequest(_)));

        // Unknown leftover field -> 400 Bad Request from finish().
        let mut extra =
            FormFields::parse(&Bytes::from_static(b"csrf_token=tok&smuggled=1")).expect("parse");
        let _ = extra.take_secret("csrf_token").expect("csrf");
        let extra_err = extra.finish().expect_err("unknown field must fail");
        assert!(matches!(extra_err, WebError::BadRequest(_)));

        // Field count above MAX_FORM_FIELDS -> 400 Bad Request.
        let too_many = (0..=MAX_FORM_FIELDS)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let cap_err = FormFields::parse(&Bytes::from(too_many))
            .err()
            .expect("over field cap must fail");
        assert!(matches!(cap_err, WebError::BadRequest(_)));
    }
}
