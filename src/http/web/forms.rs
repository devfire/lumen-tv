//! Form parsing and request-shape gates for admin POST handlers.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use zeroize::Zeroizing;

use crate::crypto::SecretText;
use crate::http::{has_content_type, is_cross_origin_browser_request};

use super::response::plain_error;

/// Maximum number of `key=value` form fields parsed per POST.
pub(super) const MAX_FORM_FIELDS: usize = 64;

/// Reject cross-origin browser login POSTs (`Sec-Fetch-Site: cross-site`, or
/// mismatched `Origin` when no `same-origin` fetch metadata overrides it) and
/// non-form `Content-Type` headers before any rate-limit or state-changing
/// work runs. Pre-auth only: no session/CSRF
/// token exists yet, and cross-site spam must not consume the per-IP login
/// failure budget. Logged (header values only, never credentials) so a
/// legitimate admin hitting this can be diagnosed from server logs.
pub(super) fn check_login_post_request(headers: &HeaderMap) -> Result<(), Response> {
    if is_cross_origin_browser_request(headers) {
        tracing::warn!(
            origin = ?headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            host = ?headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "rejected cross-origin admin login POST"
        );
        return Err(plain_error(
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.",
        ));
    }
    check_form_content_type(headers)
}

/// Gate for authenticated mutating POSTs: form `Content-Type` only. CSRF is
/// enforced by each handler's session-bound `csrf_token` verification before
/// any state change (see module docs); an `Origin`/`Host` mismatch must not
/// override a valid token, or legitimate LAN browsers behind proxies or on
/// dotted/underscore hostnames can never approve a TV.
pub(super) fn check_authenticated_post_request(headers: &HeaderMap) -> Result<(), Response> {
    check_form_content_type(headers)
}

fn check_form_content_type(headers: &HeaderMap) -> Result<(), Response> {
    if !has_content_type(headers, "application/x-www-form-urlencoded") {
        return Err(plain_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/x-www-form-urlencoded.",
        ));
    }
    Ok(())
}

#[must_use = "call finish() to reject unknown form fields"]
pub(super) struct FormFields {
    fields: HashMap<String, Vec<Zeroizing<String>>>,
}

impl FormFields {
    /// Parse an `application/x-www-form-urlencoded` body, capping the total
    /// number of `key=value` pairs at [`MAX_FORM_FIELDS`]. Overall body size is
    /// enforced by `DefaultBodyLimit` on the admin web router.
    pub(super) fn parse(body: &Bytes) -> Result<Self, Response> {
        let mut fields: HashMap<String, Vec<Zeroizing<String>>> = HashMap::new();
        for (count, (k, v)) in form_urlencoded::parse(body).enumerate() {
            if count >= MAX_FORM_FIELDS {
                return Err(plain_error(StatusCode::BAD_REQUEST, "too many form fields"));
            }
            fields
                .entry(k.into_owned())
                .or_default()
                .push(Zeroizing::new(v.into_owned()));
        }
        Ok(Self { fields })
    }

    pub(super) fn take_raw_unique(
        &mut self,
        name: &'static str,
    ) -> Result<Option<Zeroizing<String>>, Response> {
        let Some(mut vals) = self.fields.remove(name) else {
            return Ok(None);
        };
        if vals.len() > 1 {
            return Err(plain_error(
                StatusCode::BAD_REQUEST,
                format!("duplicate field: {name}"),
            ));
        }
        Ok(vals.pop())
    }

    pub(super) fn take_unique(&mut self, name: &'static str) -> Result<Option<String>, Response> {
        Ok(self.take_raw_unique(name)?.map(|v| v.as_str().to_owned()))
    }

    pub(super) fn take_secret(
        &mut self,
        name: &'static str,
    ) -> Result<Option<SecretText>, Response> {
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

    pub(super) fn finish(self) -> Result<(), Response> {
        if !self.fields.is_empty() {
            return Err(plain_error(StatusCode::BAD_REQUEST, "unknown form field"));
        }
        Ok(())
    }
}
