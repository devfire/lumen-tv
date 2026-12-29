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
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWrite;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::error::{AppError, AppResult};
use crate::providers::{
    ByteRangeHeader, FetchMeta, ImageOrigin, MediaRef, OriginError, ProviderKind, SizeBucket,
    VideoOrigin, VideoResponse,
};

use self::api::{GoogleApi, SignedVideoUrl, VideoStreamAttempt};
use self::auth::{AccountAuth, AuthError, GoogleAuth, generate_android_id};
use self::sync::AccountCredentials;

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

/// Shared, `secret_generation`-aware per-account [`AccountAuth`] registry.
///
/// Shared by [`GoogleImageOrigin`], [`crate::sync_worker::GoogleAccountSyncer`],
/// and [`crate::http::web::ProviderAccountLinker`] so library syncs and thumbnail
/// fetches reuse cached bearer tokens with single-flight refresh, and
/// relink / `NeedsRelink` invalidations take effect immediately across all
/// callers.
pub struct GoogleAuthCache {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    accounts: Mutex<HashMap<i64, CachedAccountAuth>>,
}

impl GoogleAuthCache {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth) -> Self {
        Self {
            db,
            master_key,
            auth,
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// Drop any cached bearer provider for `account_id` (e.g. after relink or
    /// account removal).
    pub fn invalidate_account(&self, account_id: i64) {
        if let Ok(mut map) = self.accounts.lock() {
            map.remove(&account_id);
        }
    }

    /// Drop the cached bearer provider for `account_id` only if it still
    /// corresponds to `expected_generation`.
    pub fn invalidate_account_if_generation(&self, account_id: i64, expected_generation: i64) {
        if let Ok(mut map) = self.accounts.lock()
            && map
                .get(&account_id)
                .is_some_and(|cached| cached.secret_generation == expected_generation)
        {
            map.remove(&account_id);
        }
    }

    /// Returns the cached `secret_generation` for `account_id`, if any.
    pub fn cached_generation(&self, account_id: i64) -> Option<i64> {
        self.accounts
            .lock()
            .ok()
            .and_then(|map| map.get(&account_id).map(|cached| cached.secret_generation))
    }

    /// Return a cached [`AccountAuth`] for `account_id` matching `creds`, or
    /// construct and cache one if absent or superseded by a newer generation.
    pub fn get_or_insert_with_credentials(
        &self,
        account_id: i64,
        creds: AccountCredentials,
    ) -> AppResult<Arc<AccountAuth>> {
        let secret_generation = creds.secret_generation;
        let fingerprint = creds.secret_fingerprint;

        {
            let map = self
                .accounts
                .lock()
                .map_err(|_| AppError::Internal("account auth cache lock poisoned".to_string()))?;
            if let Some(cached) = map.get(&account_id)
                && cached.secret_generation == secret_generation
                && cached.secret_fingerprint == fingerprint
            {
                return Ok(Arc::clone(&cached.auth));
            }
        }

        let fresh = Arc::new(AccountAuth::new(
            self.auth.clone(),
            creds.email,
            creds.master_token,
            creds.android_id,
        ));

        let mut map = self
            .accounts
            .lock()
            .map_err(|_| AppError::Internal("account auth cache lock poisoned".to_string()))?;
        if let Some(cached) = map.get(&account_id)
            && cached.secret_generation == secret_generation
            && cached.secret_fingerprint == fingerprint
        {
            return Ok(Arc::clone(&cached.auth));
        }
        map.insert(
            account_id,
            CachedAccountAuth {
                secret_generation,
                secret_fingerprint: fingerprint,
                auth: Arc::clone(&fresh),
            },
        );
        Ok(fresh)
    }

    /// Load an active account from SQLite (rejecting missing or `NeedsRelink`
    /// accounts and evicting any stale cached entry) and return its shared
    /// [`AccountAuth`] alongside its `secret_generation`.
    pub async fn get_active_account(
        &self,
        account_id: i64,
    ) -> Result<(Arc<AccountAuth>, i64), OriginError> {
        let Some(account) = self.db.get_account(account_id).await.map_err(|e| {
            OriginError::Upstream(format!("failed loading account {account_id}: {e}"))
        })?
        else {
            self.invalidate_account(account_id);
            return Err(OriginError::NotFound);
        };

        if account.status == AccountStatus::NeedsRelink {
            self.invalidate_account_if_generation(account_id, account.secret_generation);
            return Err(OriginError::NeedsRelink);
        }

        let secret_generation = account.secret_generation;
        let Some(secret_blob) = account.secret_enc.as_deref() else {
            self.invalidate_account_if_generation(account_id, secret_generation);
            return Err(OriginError::NeedsRelink);
        };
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

        let auth = self
            .get_or_insert_with_credentials(
                account_id,
                AccountCredentials {
                    email,
                    master_token: master,
                    android_id,
                    secret_generation,
                    secret_fingerprint: fingerprint,
                },
            )
            .map_err(|e| OriginError::Upstream(e.to_string()))?;
        Ok((auth, secret_generation))
    }

    /// Persist `NeedsRelink` for `account_id` at `secret_generation` and evict
    /// the cached bearer, unless a concurrent relink superseded it.
    pub async fn handle_needs_relink(
        &self,
        account_id: i64,
        secret_generation: i64,
        context: &str,
    ) {
        self.invalidate_account_if_generation(account_id, secret_generation);
        match self
            .db
            .set_account_status_if_generation(
                account_id,
                secret_generation,
                AccountStatus::NeedsRelink,
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(
                    account_id,
                    secret_generation,
                    "ignoring stale needs_relink from {context} after concurrent relink"
                );
            }
            Err(db_err) => {
                tracing::warn!(
                    account_id,
                    error = %db_err,
                    "failed to persist needs_relink status after {context}"
                );
            }
        }
    }
}

/// Production [`ImageOrigin`] backed by Google Photos' mobile thumbnail
/// endpoint and per-account single-flight bearer caches.
pub struct GoogleImageOrigin {
    auth_cache: Arc<GoogleAuthCache>,
    api: GoogleApi,
}

impl GoogleImageOrigin {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), master_key, auth));
        Self::with_auth_cache(auth_cache, api)
    }

    pub fn with_auth_cache(auth_cache: Arc<GoogleAuthCache>, api: GoogleApi) -> Self {
        Self { auth_cache, api }
    }

    /// Drop any cached bearer provider for `account_id` (e.g. after relink).
    pub fn invalidate_account(&self, account_id: i64) {
        self.auth_cache.invalidate_account(account_id);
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
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        let (account_auth, secret_generation) =
            self.auth_cache.get_active_account(item.account_id).await?;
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
                cancel,
            )
            .await;
        if matches!(result, Err(OriginError::NeedsRelink)) {
            self.auth_cache
                .handle_needs_relink(item.account_id, secret_generation, "image fetch")
                .await;
        }
        result
    }
}

/// Maximum number of resolved signed Google video CDN URLs kept in memory.
const MAX_CACHED_VIDEO_URLS: usize = 128;
/// How long a resolved `*.googlevideo.com` URL is reused across consecutive
/// `Range` requests (well below Google's ~2h `expire` window).
const VIDEO_URL_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VideoUrlCacheKey {
    account_id: i64,
    provider_key: String,
    content_version: u64,
}

struct CachedVideoUrl {
    signed_url: SignedVideoUrl,
    secret_generation: i64,
    expires_at: Instant,
    last_used: Instant,
}

/// Production [`VideoOrigin`] backed by Google Photos' transcoded MP4 stream
/// endpoint (`=k-sg-m{37|22|18}-iv{cv}`), picking the highest available
/// resolution and caching resolved CDN URLs in memory for fast `Range` seeks.
pub struct GoogleVideoOrigin {
    auth_cache: Arc<GoogleAuthCache>,
    api: GoogleApi,
    url_cache: Mutex<HashMap<VideoUrlCacheKey, CachedVideoUrl>>,
}

impl GoogleVideoOrigin {
    pub fn with_auth_cache(auth_cache: Arc<GoogleAuthCache>, api: GoogleApi) -> Self {
        Self {
            auth_cache,
            api,
            url_cache: Mutex::new(HashMap::new()),
        }
    }

    fn get_cached_url(
        &self,
        key: &VideoUrlCacheKey,
        expected_generation: Option<i64>,
    ) -> Option<SignedVideoUrl> {
        let now = Instant::now();
        let mut map = self.url_cache.lock().ok()?;
        let entry = map.get_mut(key)?;
        if entry.expires_at <= now || expected_generation != Some(entry.secret_generation) {
            map.remove(key);
            return None;
        }
        entry.last_used = now;
        Some(entry.signed_url.clone())
    }

    /// Drop every cached signed URL for an account (relink, removal, or
    /// NeedsRelink) so a stale credential cannot serve its CDN URLs.
    fn evict_cached_urls_for_account(&self, account_id: i64) {
        if let Ok(mut map) = self.url_cache.lock() {
            map.retain(|key, _| key.account_id != account_id);
        }
    }

    fn insert_cached_url(
        &self,
        key: VideoUrlCacheKey,
        signed_url: SignedVideoUrl,
        secret_generation: i64,
    ) {
        let now = Instant::now();
        let Ok(mut map) = self.url_cache.lock() else {
            return;
        };
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_CACHED_VIDEO_URLS
            && !map.contains_key(&key)
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(
            key,
            CachedVideoUrl {
                signed_url,
                secret_generation,
                expires_at: now + VIDEO_URL_CACHE_TTL,
                last_used: now,
            },
        );
    }

    fn remove_cached_url(&self, key: &VideoUrlCacheKey) {
        if let Ok(mut map) = self.url_cache.lock() {
            map.remove(key);
        }
    }

    async fn resolve_and_cache(
        &self,
        item: &MediaRef,
        cache_key: &VideoUrlCacheKey,
        cancel: &CancellationToken,
    ) -> Result<SignedVideoUrl, OriginError> {
        let (account_auth, secret_generation) =
            match self.auth_cache.get_active_account(item.account_id).await {
                Ok(pair) => pair,
                Err(err) => {
                    if matches!(err, OriginError::NeedsRelink | OriginError::NotFound) {
                        self.evict_cached_urls_for_account(item.account_id);
                    }
                    return Err(err);
                }
            };
        let result = self
            .api
            .resolve_video_stream_url(
                &account_auth,
                &item.provider_key,
                item.width,
                item.height,
                item.content_version,
                cancel,
            )
            .await;
        if matches!(result, Err(OriginError::NeedsRelink)) {
            self.evict_cached_urls_for_account(item.account_id);
            self.auth_cache
                .handle_needs_relink(item.account_id, secret_generation, "video resolve")
                .await;
        }
        let (signed_url, quality) = result?;
        tracing::debug!(
            media_id = item.media_id,
            account_id = item.account_id,
            quality = quality.itag(),
            "resolved Google video stream URL"
        );
        self.insert_cached_url(cache_key.clone(), signed_url.clone(), secret_generation);
        Ok(signed_url)
    }
}

#[async_trait]
impl VideoOrigin for GoogleVideoOrigin {
    async fn stream_video(
        &self,
        item: &MediaRef,
        range: Option<&ByteRangeHeader>,
        cancel: &CancellationToken,
    ) -> Result<VideoResponse, OriginError> {
        if item.provider != ProviderKind::Google {
            return Err(OriginError::NotFound);
        }
        let cache_key = VideoUrlCacheKey {
            account_id: item.account_id,
            provider_key: item.provider_key.clone(),
            content_version: item.content_version,
        };

        let expected_generation = self.auth_cache.cached_generation(item.account_id);
        if let Some(cached_url) = self.get_cached_url(&cache_key, expected_generation) {
            match self
                .api
                .open_video_stream(&cached_url, range, cancel)
                .await?
            {
                VideoStreamAttempt::Stream(stream) => return Ok(stream),
                VideoStreamAttempt::ExpiredOrMissing => {
                    self.remove_cached_url(&cache_key);
                }
            }
        }

        let signed_url = self.resolve_and_cache(item, &cache_key, cancel).await?;
        match self
            .api
            .open_video_stream(&signed_url, range, cancel)
            .await?
        {
            VideoStreamAttempt::Stream(stream) => Ok(stream),
            VideoStreamAttempt::ExpiredOrMissing => {
                self.remove_cached_url(&cache_key);
                Err(OriginError::NotFound)
            }
        }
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
            client.clone(),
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
            let cancel = CancellationToken::new();
            origin_bg
                .fetch_image(&media_bg, SizeBucket::P720, 1024, &mut out, &cancel)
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
        let cancel = CancellationToken::new();
        let meta = origin
            .fetch_image(&media, SizeBucket::P720, 1024, &mut fresh_out, &cancel)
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

    fn minimal_library_page_bytes(sync_token: &str) -> Vec<u8> {
        use super::wire::{Wire, encode_fields};
        let inner = encode_fields(&vec![(6, Wire::Len(sync_token.as_bytes().to_vec()))]);
        encode_fields(&vec![(1, Wire::Len(inner))])
    }

    #[tokio::test]
    async fn shared_auth_cache_reuses_bearer_between_syncer_and_image_origin() {
        use crate::sync_worker::{AccountSyncer, GoogleAccountSyncer};

        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));
        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-shared"),
                "1111111111111111",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        // Expect exactly ONE bearer mint across both library sync and image fetch.
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=shared-bearer\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .and(header("authorization", "Bearer shared-bearer"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(minimal_library_page_bytes("sync-1")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gpa/KEY1=k-sg-w1280-h720-rj-no"))
            .and(header("authorization", "Bearer shared-bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"\xff\xd8\xff\xe0shared-jpg".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client.clone(),
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        );
        let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), Arc::clone(&key), auth));
        let syncer = GoogleAccountSyncer::with_auth_cache(
            db.clone(),
            Arc::clone(&key),
            Arc::clone(&auth_cache),
            api.clone(),
        );
        let origin = GoogleImageOrigin::with_auth_cache(Arc::clone(&auth_cache), api);

        let cancel = CancellationToken::new();
        let report = syncer
            .sync_account(acct.id, cancel.clone())
            .await
            .expect("sync must succeed");
        assert_eq!(report.pages, 1);
        assert_eq!(auth_cache.cached_generation(acct.id), Some(1));

        let media = MediaRef {
            media_id: 1,
            account_id: acct.id,
            provider: crate::providers::ProviderKind::Google,
            provider_key: "KEY1".to_string(),
            content_version: 0,
            width: Some(1280),
            height: Some(720),
        };
        let mut out = Vec::new();
        let meta = origin
            .fetch_image(&media, SizeBucket::P720, 1024, &mut out, &cancel)
            .await
            .expect("image fetch must reuse cached bearer");
        assert_eq!(meta.content_type, "image/jpeg");
        assert_eq!(out, b"\xff\xd8\xff\xe0shared-jpg");
        server.verify().await;
    }

    #[tokio::test]
    async fn syncer_needs_relink_evicts_shared_auth_cache_entry() {
        use crate::sync_worker::{AccountSyncer, GoogleAccountSyncer};

        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));
        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-revoked"),
                "1111111111111111",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        // First bearer mint succeeds (populates cache via image fetch).
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=tok-v1\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        // Second bearer mint (triggered by 401 refresh during sync) returns BadAuthentication.
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Error=BadAuthentication\n"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gpa/KEY1=k-sg-w1280-h720-rj-no"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"\xff\xd8\xff\xe0img".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;
        // Library call returns 401 to force a bearer refresh on the shared AccountAuth.
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client.clone(),
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        );
        let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), Arc::clone(&key), auth));
        let origin = GoogleImageOrigin::with_auth_cache(Arc::clone(&auth_cache), api.clone());
        let syncer = GoogleAccountSyncer::with_auth_cache(
            db.clone(),
            Arc::clone(&key),
            Arc::clone(&auth_cache),
            api,
        );

        let media = MediaRef {
            media_id: 1,
            account_id: acct.id,
            provider: crate::providers::ProviderKind::Google,
            provider_key: "KEY1".to_string(),
            content_version: 0,
            width: Some(1280),
            height: Some(720),
        };
        let cancel = CancellationToken::new();
        let mut out = Vec::new();
        origin
            .fetch_image(&media, SizeBucket::P720, 1024, &mut out, &cancel)
            .await
            .expect("initial image fetch populates shared cache");
        assert_eq!(auth_cache.cached_generation(acct.id), Some(1));

        let err = syncer
            .sync_account(acct.id, cancel)
            .await
            .expect_err("revoked master token must surface NeedsRelink");
        assert!(matches!(err, AppError::NeedsRelink), "unexpected: {err:?}");
        assert_eq!(
            auth_cache.cached_generation(acct.id),
            None,
            "NeedsRelink from syncer must immediately evict cached AccountAuth"
        );
        let stored = db.get_account(acct.id).await.expect("get").expect("some");
        assert_eq!(stored.status, AccountStatus::NeedsRelink);
        server.verify().await;
    }

    #[tokio::test]
    async fn pass_through_cache_drain_cancels_in_flight_google_retry_backoff() {
        use crate::cache::PassThroughCache;
        use crate::config::CacheConfig;
        use std::time::Duration;

        struct NotifyRetryAfter {
            notified: Arc<Notify>,
        }
        impl Respond for NotifyRetryAfter {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.notified.notify_one();
                ResponseTemplate::new(503).insert_header("retry-after", "30")
            }
        }

        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));
        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-drain"),
                "1111111111111111",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=tok\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .expect(1)
            .mount(&server)
            .await;
        let seen = Arc::new(Notify::new());
        Mock::given(method("GET"))
            .respond_with(NotifyRetryAfter {
                notified: Arc::clone(&seen),
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client.clone(),
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        )
        .with_retry_policy(RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(30),
            per_attempt_timeout: Duration::from_secs(18),
            overall_deadline: Duration::from_secs(60),
            use_jitter: false,
        });
        let origin = Arc::new(GoogleImageOrigin::new(
            db.clone(),
            Arc::clone(&key),
            auth,
            api,
        ));
        struct TempCacheDir(std::path::PathBuf);
        impl TempCacheDir {
            fn new() -> Self {
                let mut raw = [0u8; 8];
                getrandom::fill(&mut raw).expect("random");
                let suffix = u64::from_le_bytes(raw);
                let path = std::env::temp_dir().join(format!(
                    "lumen-google-drain-test-{}-{suffix:016x}",
                    std::process::id()
                ));
                std::fs::create_dir_all(&path).expect("create temp dir");
                Self(path)
            }
        }
        impl Drop for TempCacheDir {
            fn drop(&mut self) {
                drop(std::fs::remove_dir_all(&self.0));
            }
        }

        let tmp_dir = TempCacheDir::new();
        let cache = PassThroughCache::new(
            db.clone(),
            origin,
            tmp_dir.0.clone(),
            CacheConfig::default(),
        );

        let media = MediaRef {
            media_id: 1,
            account_id: acct.id,
            provider: crate::providers::ProviderKind::Google,
            provider_key: "KEY1".to_string(),
            content_version: 0,
            width: Some(1280),
            height: Some(720),
        };
        let cache_bg = cache.clone();
        let fetch_task =
            tokio::spawn(async move { cache_bg.get_or_fetch(&media, SizeBucket::P720).await });

        seen.notified().await;
        tokio::task::yield_now().await;

        let started = std::time::Instant::now();
        let report = cache.drain(Duration::from_secs(5)).await;
        assert!(
            !report.timed_out,
            "cache drain must complete without timing out"
        );
        assert_eq!(report.aborted, 0, "fetch task must exit cleanly, not abort");
        assert!(
            report.completed >= 1,
            "expected completed fetch task, got {report:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cache drain took too long: {:?}",
            started.elapsed()
        );
        let fetch_err = fetch_task
            .await
            .expect("join")
            .expect_err("cancelled fetch must return error");
        assert!(
            matches!(fetch_err, crate::cache::CacheError::Upstream(_)),
            "unexpected error: {fetch_err:?}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn sync_unknown_auth_error_code_persists_sanitized_last_error() {
        use crate::sync_worker::{AccountSyncer, GoogleAccountSyncer};

        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));
        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-tok"),
                "0123456789abcdef",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        let raw_code = format!("Evil\x1b[2J\t\x00Code{}", "A".repeat(128));
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(ResponseTemplate::new(403).set_body_string(format!("Error={raw_code}\n")))
            .expect(1)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client.clone(),
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        );
        let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), Arc::clone(&key), auth));
        let syncer = GoogleAccountSyncer::with_auth_cache(
            db.clone(),
            Arc::clone(&key),
            Arc::clone(&auth_cache),
            api,
        );

        let err = syncer
            .sync_account(acct.id, CancellationToken::new())
            .await
            .expect_err("auth error must fail sync");
        assert!(matches!(err, AppError::Upstream(_)), "unexpected: {err:?}");

        let last_error: Option<String> =
            sqlx::query_scalar("SELECT last_error FROM sync_state WHERE account_id = ?")
                .bind(acct.id)
                .fetch_one(db.pool())
                .await
                .expect("last_error");
        let last_error = last_error.expect("last_error must be recorded");
        assert!(
            !last_error.chars().any(char::is_control),
            "stored last_error must not contain control characters: {last_error:?}"
        );
        assert!(
            last_error.contains("Evil__2J__Code"),
            "expected sanitized error code in last_error, got: {last_error:?}"
        );
        assert!(
            last_error.len() < 160,
            "stored last_error must be truncated, got len {}",
            last_error.len()
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn video_url_cache_evicts_after_auth_cache_invalidation() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = Arc::new(MasterKey::generate().expect("key"));
        let acct = db
            .upsert_google_account(
                &key,
                "alice@example.com",
                &SecretText::new("master-tok"),
                "0123456789abcdef",
            )
            .await
            .expect("seed");

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=bearer-1\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cdn_url = format!("{}/cdn/video.mp4?sig=abc", server.uri());
        Mock::given(method("GET"))
            .and(path("/gpa/VID1=k-sg-m22"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", cdn_url.as_str()))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/cdn/video.mp4"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "video/mp4")
                    .set_body_bytes(b"mp4-bytes".to_vec()),
            )
            .expect(2)
            .mount(&server)
            .await;

        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let api = GoogleApi::with_parts(
            client.clone(),
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        );
        let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), Arc::clone(&key), auth));
        let origin = GoogleVideoOrigin::with_auth_cache(Arc::clone(&auth_cache), api);

        let media = MediaRef {
            media_id: 1,
            account_id: acct.id,
            provider: ProviderKind::Google,
            provider_key: "VID1".to_string(),
            content_version: 0,
            width: Some(1280),
            height: Some(720),
        };
        let cancel = CancellationToken::new();

        // First call resolves the 302 redirect and caches the signed CDN URL.
        origin
            .stream_video(&media, None, &cancel)
            .await
            .expect("initial stream");
        // Second call hits the URL cache without re-resolving (302 mock expects 1).
        origin
            .stream_video(&media, None, &cancel)
            .await
            .expect("cached stream");

        // Invalidate the account in auth_cache and mark it NeedsRelink in DB
        // (matching relink/removal/NeedsRelink invalidation).
        db.set_account_status_if_generation(
            acct.id,
            acct.secret_generation,
            AccountStatus::NeedsRelink,
        )
        .await
        .expect("mark needs_relink");
        auth_cache.invalidate_account(acct.id);

        // Must NOT serve the stale cached CDN URL (CDN mock expects exactly 2).
        let err = origin
            .stream_video(&media, None, &cancel)
            .await
            .err()
            .expect("invalidated account must not serve cached video URL");
        assert!(
            matches!(err, OriginError::NeedsRelink),
            "expected NeedsRelink after invalidation, got {err:?}"
        );
        server.verify().await;
    }
}
