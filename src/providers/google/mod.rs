//! Google Photos (unofficial mobile API) provider.
//!
//! Step 2 adds `auth` (EmbeddedSetup -> master -> bearer); Step 3 adds `wire`,
//! `api`, `parse` and `sync`, ported from the verified Step 0 spike; Step 4 adds
//! [`GoogleImageOrigin`] implementing
//! [`ImageOrigin`] over per-account bearer caches and streaming thumbnail
//! fetches. All Google-specific wire knowledge stays in this subtree so the
//! core never learns RPC ids or field numbers.

pub mod api;
pub mod auth;
pub mod parse;
pub mod sync;
pub mod wire;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::AsyncWrite;

use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::error::{AppError, AppResult};
use crate::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};

use self::api::GoogleApi;
use self::auth::{AccountAuth, AuthError, GoogleAuth, generate_android_id};

fn map_exchange_error(err: AuthError) -> AppError {
    match err {
        AuthError::Malformed(_) | AuthError::BadAuthentication | AuthError::NeedsBrowser => {
            AppError::BadRequest(err.to_string())
        }
        AuthError::MissingDroidguard
        | AuthError::OtherCode(_)
        | AuthError::Http(_)
        | AuthError::TooLarge
        | AuthError::Transport(_) => AppError::Upstream(err.to_string()),
    }
}

/// Exchange a single-use EmbeddedSetup `oauth_token` cookie, persist the
/// encrypted master token together with the exact `android_id` it was issued
/// under, and validate the stored credential by minting a bearer token.
///
/// Shared by the CLI (`lumen google link`) and the Web admin (`POST /link`).
pub async fn link_google_account(
    db: &Db,
    key: &MasterKey,
    auth: &GoogleAuth,
    oauth_token: &SecretText,
) -> AppResult<Account> {
    let trimmed = oauth_token.expose().trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "oauth_token must not be empty".to_string(),
        ));
    }
    let clean_token = SecretText::new(trimmed);
    let android_id = generate_android_id()?;
    let cred = auth
        .exchange_oauth_token(&clean_token, &android_id)
        .await
        .map_err(map_exchange_error)?;
    let account = db
        .upsert_google_account(key, &cred.email, &cred.master_token, &android_id)
        .await?;

    if let Err(e) = auth
        .mint_bearer(&cred.email, &cred.master_token, &android_id)
        .await
    {
        if e.is_relink() {
            let updated = db
                .set_account_status_if_generation(
                    account.id,
                    account.secret_generation,
                    AccountStatus::NeedsRelink,
                )
                .await?;
            if !updated {
                tracing::info!(
                    account_id = account.id,
                    secret_generation = account.secret_generation,
                    "skipping needs_relink update after concurrent relink"
                );
            }
        }
        return Err(AppError::from(e));
    }
    Ok(account)
}

struct CachedAccountAuth {
    /// Generation of the persisted account credential so a relink invalidates
    /// the cached bearer provider and stale `NeedsRelink` errors cannot
    /// clobber a fresher relink.
    secret_generation: i64,
    /// Fingerprint of the encrypted master token blob as defense-in-depth.
    secret_fingerprint: String,
    auth: Arc<AccountAuth>,
}

/// Production [`ImageOrigin`] backed by Google Photos' mobile thumbnail
/// endpoint and per-account single-flight bearer caches.
pub struct GoogleImageOrigin {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    api: GoogleApi,
    accounts: Mutex<HashMap<i64, CachedAccountAuth>>,
}

impl GoogleImageOrigin {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        Self {
            db,
            master_key,
            auth,
            api,
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// Drop any cached bearer provider for `account_id` (e.g. after relink).
    pub fn invalidate_account(&self, account_id: i64) {
        if let Ok(mut map) = self.accounts.lock() {
            map.remove(&account_id);
        }
    }

    /// Drop the cached bearer provider for `account_id` only if it still
    /// corresponds to `expected_generation`.
    fn invalidate_account_if_generation(&self, account_id: i64, expected_generation: i64) {
        if let Ok(mut map) = self.accounts.lock()
            && map
                .get(&account_id)
                .is_some_and(|cached| cached.secret_generation == expected_generation)
        {
            map.remove(&account_id);
        }
    }

    async fn account_auth(&self, account_id: i64) -> Result<(Arc<AccountAuth>, i64), OriginError> {
        let account = self
            .db
            .get_account(account_id)
            .await
            .map_err(|e| {
                OriginError::Upstream(format!("failed loading account {account_id}: {e}"))
            })?
            .ok_or(OriginError::NotFound)?;

        if account.status == AccountStatus::NeedsRelink {
            return Err(OriginError::NeedsRelink);
        }

        let secret_generation = account.secret_generation;
        let secret_blob = account
            .secret_enc
            .as_deref()
            .ok_or(OriginError::NeedsRelink)?;
        let fingerprint = sha256_hex(secret_blob);

        // Short critical section: never hold std::sync::Mutex across .await.
        {
            let map = self.accounts.lock().map_err(|_| {
                OriginError::Upstream("account auth cache lock poisoned".to_string())
            })?;
            if let Some(cached) = map.get(&account_id)
                && cached.secret_generation == secret_generation
                && cached.secret_fingerprint == fingerprint
            {
                return Ok((Arc::clone(&cached.auth), secret_generation));
            }
        }

        let email = account
            .email
            .clone()
            .filter(|e| !e.is_empty())
            .ok_or_else(|| OriginError::Upstream("stored account has no email".to_string()))?;
        let android_id = account
            .android_id
            .clone()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| OriginError::Upstream("stored account has no android_id".to_string()))?;
        let master = account
            .master_token(&self.master_key)
            .map_err(|e| OriginError::Upstream(format!("failed decrypting account secret: {e}")))?;

        let fresh = Arc::new(AccountAuth::new(
            self.auth.clone(),
            email,
            master,
            android_id,
        ));

        let mut map = self
            .accounts
            .lock()
            .map_err(|_| OriginError::Upstream("account auth cache lock poisoned".to_string()))?;
        // Double-check so concurrent first fetches for the same account share
        // the exact same AccountAuth (and thus its single-flight bearer mutex).
        if let Some(cached) = map.get(&account_id)
            && cached.secret_generation == secret_generation
            && cached.secret_fingerprint == fingerprint
        {
            return Ok((Arc::clone(&cached.auth), secret_generation));
        }
        map.insert(
            account_id,
            CachedAccountAuth {
                secret_generation,
                secret_fingerprint: fingerprint,
                auth: Arc::clone(&fresh),
            },
        );
        Ok((fresh, secret_generation))
    }
}

#[async_trait]
impl ImageOrigin for GoogleImageOrigin {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchMeta, OriginError> {
        let (account_auth, secret_generation) = self.account_auth(item.account_id).await?;
        let (width, height) = size.dimensions_for(item.width, item.height);
        let result = self
            .api
            .fetch_thumbnail_to(
                &account_auth,
                &item.provider_key,
                width,
                height,
                item.content_version,
                max_bytes,
                out,
            )
            .await;
        if matches!(result, Err(OriginError::NeedsRelink)) {
            self.invalidate_account_if_generation(item.account_id, secret_generation);
            match self
                .db
                .set_account_status_if_generation(
                    item.account_id,
                    secret_generation,
                    AccountStatus::NeedsRelink,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        account_id = item.account_id,
                        secret_generation,
                        "ignoring stale needs_relink from image fetch after concurrent relink"
                    );
                }
                Err(db_err) => {
                    tracing::warn!(
                        account_id = item.account_id,
                        error = %db_err,
                        "failed to persist needs_relink status after image fetch"
                    );
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tokio::sync::Notify;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::api::{ApiEndpoints, GoogleApi, RetryPolicy};
    use super::auth::{AuthEndpoints, GoogleAuth, http_client};
    use super::*;

    const FUTURE_EXPIRY: i64 = 4_102_444_800;

    fn form_param(req: &Request, key: &str) -> Option<String> {
        form_urlencoded::parse(&req.body)
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    #[tokio::test]
    async fn relink_persists_and_uses_exchange_android_id_for_mint_bearer() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = MasterKey::generate().expect("key");

        // Pre-existing account linked under an older android_id.
        let existing = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-old"),
                "0000000000000001",
            )
            .await
            .expect("seed");
        assert_eq!(existing.secret_generation, 1);

        let server = MockServer::start().await;
        let exchange_android_id = Arc::new(StdMutex::new(None::<String>));
        let bearer_android_id = Arc::new(StdMutex::new(None::<String>));
        let bearer_device_header = Arc::new(StdMutex::new(None::<String>));

        let ex_cap = Arc::clone(&exchange_android_id);
        Mock::given(method("POST"))
            .and(path("/embedded"))
            .respond_with(move |req: &Request| {
                *ex_cap.lock().expect("lock") = form_param(req, "androidId");
                ResponseTemplate::new(200)
                    .set_body_string("Email=alice@example.com\nToken=master-new\n")
            })
            .expect(1)
            .mount(&server)
            .await;

        let br_id_cap = Arc::clone(&bearer_android_id);
        let br_hdr_cap = Arc::clone(&bearer_device_header);
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(move |req: &Request| {
                *br_id_cap.lock().expect("lock") = form_param(req, "androidId");
                *br_hdr_cap.lock().expect("lock") = req
                    .headers
                    .get("device")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=bearer-new\nExpiry={FUTURE_EXPIRY}\n"))
            })
            .expect(1)
            .mount(&server)
            .await;

        let auth = GoogleAuth::with_parts(
            http_client().expect("client"),
            AuthEndpoints::under_base(&server.uri()),
        );
        let relinked = link_google_account(
            &db,
            &key,
            &auth,
            &SecretText::new("oauth2_4/0123456789abcdef"),
        )
        .await
        .expect("relink must succeed");

        let exchanged = exchange_android_id
            .lock()
            .expect("lock")
            .clone()
            .expect("exchange androidId");
        let minted_param = bearer_android_id
            .lock()
            .expect("lock")
            .clone()
            .expect("bearer androidId");
        let minted_header = bearer_device_header
            .lock()
            .expect("lock")
            .clone()
            .expect("bearer device header");

        assert_eq!(relinked.id, existing.id);
        assert_eq!(relinked.secret_generation, 2);
        assert_eq!(relinked.android_id.as_deref(), Some(exchanged.as_str()));
        assert_eq!(minted_param, exchanged);
        assert_eq!(minted_header, exchanged);
    }

    #[tokio::test]
    async fn stale_image_fetch_needs_relink_does_not_clobber_fresh_relink() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));

        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-v1"),
                "1111111111111111",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        let in_flight_entered = Arc::new(Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        struct GatedBearerResponder {
            entered: Arc<Notify>,
            release_rx: StdMutex<std::sync::mpsc::Receiver<()>>,
        }
        impl Respond for GatedBearerResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let token = form_param(req, "Token").unwrap_or_default();
                if token == "master-v1" {
                    self.entered.notify_waiters();
                    // Wait until the test finishes relinking to generation 2.
                    self.release_rx
                        .lock()
                        .expect("lock")
                        .recv()
                        .expect("release");
                    ResponseTemplate::new(403).set_body_string("Error=BadAuthentication\n")
                } else {
                    ResponseTemplate::new(200)
                        .set_body_string(format!("Auth=bearer-v2\nExpiry={FUTURE_EXPIRY}\n"))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(GatedBearerResponder {
                entered: Arc::clone(&in_flight_entered),
                release_rx: StdMutex::new(release_rx),
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/gpa/KEY1=k-sg-w1280-h720-rj-no"))
            .and(header("authorization", "Bearer bearer-v2"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"\xff\xd8\xff\xe0fresh-jpg".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        )
        .with_retry_policy(RetryPolicy {
            max_attempts: 1,
            use_jitter: false,
            ..RetryPolicy::default()
        });
        let origin = Arc::new(GoogleImageOrigin::new(
            db.clone(),
            Arc::clone(&key),
            auth,
            api,
        ));
        let media = MediaRef {
            media_id: 1,
            account_id: acct.id,
            provider: crate::providers::ProviderKind::Google,
            provider_key: "KEY1".to_string(),
            content_version: 0,
            width: Some(1280),
            height: Some(720),
        };

        // Start a generation-1 fetch; wait until its /bearer call is in flight.
        let entered_fut = in_flight_entered.notified();
        let origin_bg = Arc::clone(&origin);
        let media_bg = media.clone();
        let old_fetch = tokio::spawn(async move {
            let mut out = Vec::new();
            origin_bg
                .fetch_image(&media_bg, SizeBucket::P720, 1024, &mut out)
                .await
        });
        entered_fut.await;

        // Relink the account to generation 2 while generation-1 fetch is in flight.
        let relinked = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-v2"),
                "2222222222222222",
            )
            .await
            .expect("relink");
        assert_eq!(relinked.secret_generation, 2);
        origin.invalidate_account(acct.id);

        // Release generation-1's BadAuthentication response.
        release_tx.send(()).expect("release");
        let old_res = old_fetch.await.expect("join");
        assert!(
            matches!(old_res, Err(OriginError::NeedsRelink)),
            "expected stale fetch to fail with NeedsRelink, got {old_res:?}"
        );

        // Fresh generation-2 account must remain Ok, and a subsequent fetch succeeds!
        let stored = db.get_account(acct.id).await.expect("get").expect("some");
        assert_eq!(stored.status, AccountStatus::Ok);
        let mut fresh_out = Vec::new();
        let meta = origin
            .fetch_image(&media, SizeBucket::P720, 1024, &mut fresh_out)
            .await
            .expect("fresh fetch with generation-2 creds must succeed");
        assert_eq!(meta.content_type, "image/jpeg");
        assert_eq!(fresh_out, b"\xff\xd8\xff\xe0fresh-jpg");
    }

    #[tokio::test]
    async fn link_google_account_maps_exchange_user_errors_to_bad_request() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = MasterKey::generate().expect("key");
        let server = MockServer::start().await;
        let auth = GoogleAuth::with_parts(
            http_client().expect("client"),
            AuthEndpoints::under_base(&server.uri()),
        );

        // Malformed oauth_token (too short) -> BadRequest without hitting upstream.
        let err = link_google_account(&db, &key, &auth, &SecretText::new("short"))
            .await
            .expect_err("malformed cookie must fail");
        assert!(
            matches!(err, AppError::BadRequest(_)),
            "expected BadRequest for malformed token, got {err:?}"
        );

        // BadAuthentication from exchange (e.g. consumed/invalid cookie) -> BadRequest.
        for code in ["BadAuthentication", "NeedsBrowser"] {
            let s = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/embedded"))
                .respond_with(ResponseTemplate::new(403).set_body_string(format!("Error={code}\n")))
                .expect(1)
                .mount(&s)
                .await;
            let a = GoogleAuth::with_parts(
                http_client().expect("client"),
                AuthEndpoints::under_base(&s.uri()),
            );
            let err =
                link_google_account(&db, &key, &a, &SecretText::new("oauth2_4/0123456789abcdef"))
                    .await
                    .expect_err("rejected cookie must fail");
            assert!(
                matches!(err, AppError::BadRequest(_)),
                "expected BadRequest for {code}, got {err:?}"
            );
        }

        // Upstream/transient errors remain AppError::Upstream.
        for (status, body) in [(500, ""), (403, "Error=MissingDroidguard\n")] {
            let s = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/embedded"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .expect(1)
                .mount(&s)
                .await;
            let a = GoogleAuth::with_parts(
                http_client().expect("client"),
                AuthEndpoints::under_base(&s.uri()),
            );
            let err =
                link_google_account(&db, &key, &a, &SecretText::new("oauth2_4/0123456789abcdef"))
                    .await
                    .expect_err("upstream failure must fail");
            assert!(
                matches!(err, AppError::Upstream(_)),
                "expected Upstream for status={status} body={body:?}, got {err:?}"
            );
        }
    }
}
