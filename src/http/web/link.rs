//! Account linking page and submission handlers (Google Photos and Amazon Photos).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::crypto::SecretText;
use crate::db::accounts::Account;
use crate::error::{AppError, AppResult};
use crate::http::AppState;
use crate::providers::ProviderKind;
use crate::providers::amazon::auth::AmazonRegion;
use crate::sync_worker::TriggerOutcome;

use super::forms::{FormFields, check_authenticated_post_request};
use super::response::{csrf_forbidden, plain_error, redirect_see_other, render_html};
use super::session::{AccountLinker, AdminSession};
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

/// The parts of the link page that do not depend on how a submission ended.
struct LinkPage<'a> {
    csrf_token: &'a str,
    linker_available: bool,
    paired_device_count: usize,
}

impl<'a> LinkPage<'a> {
    async fn load(state: &AppState, session: &'a AdminSession) -> Result<Self, Response> {
        Ok(Self {
            csrf_token: session.csrf_token(),
            linker_available: state.account_linker.is_some(),
            paired_device_count: load_paired_device_count(state).await?,
        })
    }

    /// Render the page, showing `failure` on the card of its provider.
    fn render(&self, status: StatusCode, failure: Option<(ProviderKind, &str)>) -> Response {
        let (error, amazon_error) = match failure {
            None => (None, None),
            Some((ProviderKind::Google, msg)) => (Some(msg), None),
            Some((ProviderKind::Amazon, msg)) => (None, Some(msg)),
        };
        render_html(
            status,
            &LinkTemplate {
                csrf_token: self.csrf_token,
                error,
                amazon_error,
                linker_available: self.linker_available,
                paired_device_count: self.paired_device_count,
            },
        )
    }
}

/// Provider-specific fields of a link submission, as posted.
enum LinkForm {
    Google {
        oauth_token: Option<SecretText>,
    },
    Amazon {
        email: Option<String>,
        session_id: Option<SecretText>,
        ubid: Option<SecretText>,
        at: Option<SecretText>,
        tld: Option<String>,
    },
}

/// Validated input, ready for the [`AccountLinker`].
enum LinkCredentials {
    Google {
        oauth_token: SecretText,
    },
    Amazon {
        email: String,
        cookies: SecretText,
        region: AmazonRegion,
    },
}

fn non_blank(value: &Option<SecretText>) -> Option<&str> {
    value
        .as_ref()
        .map(|s| s.expose().trim())
        .filter(|s| !s.is_empty())
}

impl LinkForm {
    fn take(provider: ProviderKind, form: &mut FormFields) -> Result<Self, Response> {
        Ok(match provider {
            ProviderKind::Google => Self::Google {
                oauth_token: form.take_secret("oauth_token")?,
            },
            ProviderKind::Amazon => Self::Amazon {
                email: form.take_unique("email")?,
                session_id: form.take_secret("session_id")?,
                ubid: form.take_secret("ubid")?,
                at: form.take_secret("at")?,
                tld: form.take_unique("tld")?,
            },
        })
    }

    /// Check the fields, returning the message to show the admin on failure.
    fn validate(self) -> Result<LinkCredentials, &'static str> {
        match self {
            Self::Google { oauth_token } => oauth_token
                .filter(|t| !t.expose().trim().is_empty())
                .map(|oauth_token| LinkCredentials::Google { oauth_token })
                .ok_or("Please paste a non-empty oauth_token cookie."),
            Self::Amazon {
                email,
                session_id,
                ubid,
                at,
                tld,
            } => {
                let email = email
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or("Please enter an email or label for this Amazon account.")?;
                let (Some(session_id), Some(ubid), Some(at)) =
                    (non_blank(&session_id), non_blank(&ubid), non_blank(&at))
                else {
                    return Err(
                        "Please fill in all three Amazon cookies: session-id, ubid, and at.",
                    );
                };
                let region = match tld.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    None => AmazonRegion::Com,
                    Some(raw) => {
                        AmazonRegion::parse_tld(raw).ok_or("Unsupported Amazon region selected.")?
                    }
                };
                let (ubid_name, at_name) = region.cookie_names();
                let cookies = SecretText::new(format!(
                    "session-id={session_id}; {ubid_name}={ubid}; {at_name}={at}"
                ));
                Ok(LinkCredentials::Amazon {
                    email,
                    cookies,
                    region,
                })
            }
        }
    }
}

impl LinkCredentials {
    async fn link(&self, linker: &dyn AccountLinker) -> AppResult<Account> {
        match self {
            Self::Google { oauth_token } => linker.link_google(oauth_token).await,
            Self::Amazon {
                email,
                cookies,
                region,
            } => {
                linker
                    .link_amazon(email, cookies, Some(region.as_tld()))
                    .await
            }
        }
    }
}

/// Status and admin-facing message for a failed link attempt.
fn link_failure(provider: ProviderKind, err: &AppError) -> (StatusCode, &'static str) {
    match err {
        AppError::BadRequest(_) => (
            StatusCode::BAD_REQUEST,
            match provider {
                ProviderKind::Google => {
                    "Invalid oauth_token input. Copy the full cookie value and try again."
                }
                ProviderKind::Amazon => {
                    "Invalid Amazon cookie input or TLD. Include session-id, ubid-main (or ubid-acb*), and at-main (or at-acb*)."
                }
            },
        ),
        AppError::NeedsRelink => (
            StatusCode::BAD_GATEWAY,
            match provider {
                ProviderKind::Google => {
                    "Google rejected the credential. Obtain a fresh single-use oauth_token cookie and try again."
                }
                ProviderKind::Amazon => {
                    "Amazon rejected the session cookies. Sign in to Amazon Photos again and paste fresh cookies."
                }
            },
        ),
        AppError::Upstream(_) => (
            StatusCode::BAD_GATEWAY,
            match provider {
                ProviderKind::Google => {
                    "Google authentication failed. Because the oauth_token cookie is single-use, obtain a fresh cookie before retrying."
                }
                ProviderKind::Amazon => {
                    "Amazon Photos verification failed. Check your network and try again."
                }
            },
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
    }
}

/// Request checks, linking and rendering shared by both provider forms.
async fn submit_link(
    provider: ProviderKind,
    state: &AppState,
    session: &AdminSession,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(headers)?;
    let mut form = FormFields::parse(body)?;
    let csrf = form.take_secret("csrf_token")?;
    let fields = LinkForm::take(provider, &mut form)?;
    let link_all_devices_raw = form.take_unique("link_all_devices")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let grant_all_devices = parse_link_all_devices(link_all_devices_raw.as_deref())?;
    let page = LinkPage::load(state, session).await?;

    let Some(linker) = &state.account_linker else {
        return Ok(page.render(
            StatusCode::SERVICE_UNAVAILABLE,
            Some((
                provider,
                "Account linking is not configured on this server.",
            )),
        ));
    };
    let credentials = match fields.validate() {
        Ok(credentials) => credentials,
        Err(msg) => return Ok(page.render(StatusCode::BAD_REQUEST, Some((provider, msg)))),
    };

    Ok(match credentials.link(linker.as_ref()).await {
        Ok(account) => {
            tracing::info!(
                provider = provider.as_str(),
                account_id = account.id,
                "linked account via admin web UI"
            );
            finish_link_redirect(state, account.id, grant_all_devices).await
        }
        Err(err) => {
            tracing::warn!(
                provider = provider.as_str(),
                error_code = err.code(),
                "web account link failed"
            );
            let (status, msg) = link_failure(provider, &err);
            page.render(status, Some((provider, msg)))
        }
    })
}

pub(super) async fn get_link(State(state): State<AppState>, session: AdminSession) -> Response {
    match LinkPage::load(&state, &session).await {
        Ok(page) => page.render(StatusCode::OK, None),
        Err(resp) => resp,
    }
}

pub(super) async fn post_link(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    submit_link(ProviderKind::Google, &state, &session, &headers, &body).await
}

pub(super) async fn post_link_amazon(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    submit_link(ProviderKind::Amazon, &state, &session, &headers, &body).await
}
