//! Unit, wiremock, and sync state-machine tests for the Amazon Photos provider.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::crypto::{MasterKey, SecretText};
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::db::sync::SyncState;
use crate::model::{MediaKind, ProviderKind};
use crate::providers::error::{LinkError, SyncError, SyncResult};
use crate::providers::http::{Jitter, RetryPolicy};
use crate::providers::{ImageOrigin, MediaRef, OriginError, SizeBucket};

use super::api::AmazonApi;
use super::auth::{AmazonCookies, AmazonRegion, MAX_COOKIES_INPUT_BYTES};
use super::parse::{AmazonSearchPage, parse_iso8601_ms, parse_search_response};
use super::sync::{AmazonLibrarySource, sync_amazon_account, sync_amazon_lifecycle};
use super::{AmazonImageOrigin, link_amazon_account};

const SAMPLE_COOKIES: &str = "session-id=133-1111111-2222222; ubid-main=133-3333333-4444444; at-main=Atza|secret-token-xyz; extra=ignored";

fn fast_retry_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        per_attempt_timeout: Duration::from_secs(5),
        overall_deadline: Duration::from_secs(15),
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
        jitter: Jitter::Disabled,
    }
}

async fn test_db() -> (Db, MasterKey) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    (db, MasterKey::generate().expect("key"))
}

fn wiremock_api(server: &MockServer) -> AmazonApi {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    AmazonApi::with_base_url(client, server.uri()).with_retry_policy(fast_retry_policy())
}

#[test]
fn cookies_parse_header_json_regional_and_redact_debug() {
    let parsed = AmazonCookies::parse(&SecretText::new(SAMPLE_COOKIES), None).expect("header");
    assert_eq!(parsed.region(), AmazonRegion::Com);
    assert_eq!(
        parsed.to_cookie_header().expose(),
        "session-id=133-1111111-2222222; ubid-main=133-3333333-4444444; at-main=Atza|secret-token-xyz"
    );

    let dbg = format!("{parsed:?}");
    assert!(
        !dbg.contains("133-1111111-2222222"),
        "session leaked: {dbg}"
    );
    assert!(!dbg.contains("Atza|secret-token-xyz"), "at leaked: {dbg}");
    assert!(dbg.contains("<redacted>"));

    // Storage round-trip
    let stored = parsed.to_storage_secret().expect("serialize");
    let reloaded = AmazonCookies::from_storage_secret(&stored).expect("deserialize");
    assert_eq!(reloaded.region(), AmazonRegion::Com);
    assert_eq!(
        reloaded.to_cookie_header().expose(),
        parsed.to_cookie_header().expose()
    );

    // JSON + regional Canadian cookies
    let json = r#"{"session-id":"133-1-2","ubid-acbca":"133-3-4","at-acbca":"Atza|ca-tok"}"#;
    let ca = AmazonCookies::parse(&SecretText::new(json), None).expect("ca json");
    assert_eq!(ca.region(), AmazonRegion::Ca);
    assert_eq!(ca.region().base_url(), "https://www.amazon.ca");
    assert_eq!(
        ca.region().cdproxy_base_url(),
        "https://content-na.drive.amazonaws.com/cdproxy"
    );
    assert_eq!(
        AmazonRegion::De.cdproxy_base_url(),
        "https://content-eu.drive.amazonaws.com/cdproxy"
    );
    assert_eq!(
        AmazonRegion::CoJp.cdproxy_base_url(),
        "https://content-fe.drive.amazonaws.com/cdproxy"
    );

    // Underscore cookie keys (amazon_photos convention) normalize to hyphenated wire names.
    let underscores = r#"{"session_id":"133-9-8","ubid_main":"133-7-6","at_main":"Atza|us-tok"}"#;
    let us = AmazonCookies::parse(&SecretText::new(underscores), None).expect("underscores");
    assert_eq!(
        us.to_cookie_header().expose(),
        "session-id=133-9-8; ubid-main=133-7-6; at-main=Atza|us-tok"
    );
}

#[test]
fn cookies_reject_injection_mismatch_ssrf_tld_and_oversize() {
    // Header injection via CRLF
    let crlf = "session-id=133-1-2; ubid-main=133-3-4; at-main=Atza|bad\r\nX-Evil: 1";
    assert!(AmazonCookies::parse(&SecretText::new(crlf), None).is_err());

    // Mismatched regional cookies
    let mismatch = "session-id=133-1-2; ubid-main=133-3-4; at-acbca=Atza|tok";
    assert!(AmazonCookies::parse(&SecretText::new(mismatch), None).is_err());

    // Arbitrary TLD (SSRF attempt)
    assert!(AmazonCookies::parse(&SecretText::new(SAMPLE_COOKIES), Some("evil.example")).is_err());

    // Oversize cookie payload
    let huge = "a".repeat(MAX_COOKIES_INPUT_BYTES + 1);
    assert!(AmazonCookies::parse(&SecretText::new(huge), None).is_err());
}

#[test]
fn parse_iso8601_and_search_payload_skips_malicious_node_ids() {
    let (utc, tz) = parse_iso8601_ms("2024-06-15T18:30:00.250Z").expect("utc");
    assert_eq!(utc, 1_718_476_200_250);
    assert_eq!(tz, 0);

    let (utc_off, tz_off) = parse_iso8601_ms("2024-06-15T14:30:00-04:00").expect("offset");
    assert_eq!(utc_off, 1_718_476_200_000);
    assert_eq!(tz_off, -14_400_000);

    let json = br#"{
        "count": 3,
        "unknownFutureField": true,
        "data": [
            {
                "id": "node_good_1",
                "name": "beach.jpg",
                "status": "AVAILABLE",
                "isFavorite": true,
                "contentProperties": {
                    "version": 4,
                    "size": 98765,
                    "md5": "deadbeef",
                    "contentType": "image/jpeg",
                    "contentDate": "2024-06-15T18:30:00Z",
                    "image": { "width": 4000, "height": 3000, "location": "Seattle" }
                }
            },
            {
                "id": "../../etc/passwd",
                "name": "evil.jpg",
                "status": "AVAILABLE"
            },
            {
                "id": "node_trashed_2",
                "name": "old.png",
                "status": "TRASH",
                "contentProperties": { "contentType": "image/png" }
            }
        ]
    }"#;

    assert!(parse_search_response(br#"{"message":"temporarily unavailable"}"#).is_err());

    let page = parse_search_response(json).expect("parse");
    assert_eq!(page.total_count, 3);
    assert_eq!(page.raw_count, 3);
    assert_eq!(page.items_skipped, 1);
    assert_eq!(page.items.len(), 2);

    let first = &page.items[0];
    assert_eq!(first.media_key, "node_good_1");
    assert_eq!(first.dedup_key, "deadbeef");
    assert_eq!(first.kind, MediaKind::Photo);
    assert_eq!(first.width, Some(4000));
    assert_eq!(first.height, Some(3000));
    assert_eq!(first.content_version, 4);
    assert!(first.is_favorite);
    assert!(!first.is_trashed);
    assert_eq!(first.location_name.as_deref(), Some("Seattle"));

    let trashed = &page.items[1];
    assert_eq!(trashed.media_key, "node_trashed_2");
    assert_eq!(trashed.dedup_key, "node_trashed_2");
    assert!(trashed.is_trashed);
}

#[tokio::test]
async fn link_amazon_account_verifies_persists_and_rejects_expired_or_redirect() {
    let (db, key) = test_db().await;
    let server = MockServer::start().await;
    let api = wiremock_api(&server);

    Mock::given(method("GET"))
        .and(path("/drive/v1/account/usage"))
        .and(header("accept", "application/json"))
        .and(header("x-amzn-sessionid", "133-1111111-2222222"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"photo":{"total":{"count":10}}}"#),
        )
        .expect(1)
        .mount(&server)
        .await;

    let acct = link_amazon_account(
        &db,
        &key,
        &api,
        "  User@Example.COM ",
        &SecretText::new(SAMPLE_COOKIES),
        None,
    )
    .await
    .expect("link");
    assert_eq!(acct.provider, ProviderKind::Amazon);
    assert_eq!(acct.email.as_deref(), Some("user@example.com"));
    assert!(acct.android_id.is_none());
    assert_eq!(acct.secret_generation, 1);

    // 302 redirect to Amazon sign-in must NOT be followed and must map to NeedsRelink.
    let server_redir = MockServer::start().await;
    let api_redir = wiremock_api(&server_redir);
    Mock::given(method("GET"))
        .and(path("/drive/v1/account/usage"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "https://www.amazon.com/ap/signin"),
        )
        .mount(&server_redir)
        .await;
    let err = link_amazon_account(
        &db,
        &key,
        &api_redir,
        "user@example.com",
        &SecretText::new(SAMPLE_COOKIES),
        None,
    )
    .await
    .expect_err("302 must fail");
    assert!(matches!(err, LinkError::Rejected));
}

#[tokio::test]
async fn search_retries_503_and_image_origin_streams_validates_and_marks_relink() {
    let (db, key) = test_db().await;
    let key = Arc::new(key);
    let server = MockServer::start().await;
    let api = wiremock_api(&server);

    let cookies = AmazonCookies::parse(&SecretText::new(SAMPLE_COOKIES), None).expect("cookies");
    let acct = db
        .upsert_amazon_account(
            &key,
            "photo@example.com",
            &cookies.to_storage_secret().expect("ser"),
        )
        .await
        .expect("upsert");

    // Search: 503 with Retry-After then 200
    Mock::given(method("GET"))
        .and(path("/drive/v1/search"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/search"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"count":1,"data":[{"id":"N1","name":"a.jpg","status":"AVAILABLE","contentProperties":{"contentType":"image/jpeg"}}]}"#,
        ))
        .mount(&server)
        .await;

    let cancel = CancellationToken::new();
    let page = api
        .search_photos(&cookies, 0, 200, &cancel)
        .await
        .expect("search");
    assert_eq!(page.items.len(), 1);

    // Image origin: 200 JPEG via regional cdproxy `/nodes/{id}/content`
    Mock::given(method("GET"))
        .and(path("/nodes/N1/content"))
        .and(query_param("viewBox", "1920,1080"))
        .and(header("x-amzn-sessionid", "133-1111111-2222222"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"fake-jpeg-bytes".to_vec()),
        )
        .mount(&server)
        .await;

    let origin = AmazonImageOrigin::new(db.clone(), Arc::clone(&key), api.clone());
    let media_ref = MediaRef {
        media_id: 1,
        account_id: acct.id,
        provider: ProviderKind::Amazon,
        provider_key: "N1".to_string(),
        content_version: 1,
        width: Some(3840),
        height: Some(2160),
    };
    let mut out = Vec::new();
    let meta = origin
        .fetch_image(&media_ref, SizeBucket::P1080, 1024, &mut out, &cancel)
        .await
        .expect("fetch jpeg");
    assert_eq!(meta.content_type, "image/jpeg");
    assert_eq!(meta.bytes, 15);
    assert_eq!(out, b"fake-jpeg-bytes");

    // Reject SVG
    Mock::given(method("GET"))
        .and(path("/nodes/N_SVG/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/svg+xml")
                .set_body_bytes(b"<svg/>".to_vec()),
        )
        .mount(&server)
        .await;
    let mut svg_ref = media_ref.clone();
    svg_ref.provider_key = "N_SVG".to_string();
    let err = origin
        .fetch_image(&svg_ref, SizeBucket::P1080, 1024, &mut Vec::new(), &cancel)
        .await
        .expect_err("svg rejected");
    assert!(matches!(err, OriginError::InvalidContentType(_)));

    // 403 on a single image is a per-item upstream failure, not an account relink (#41).
    Mock::given(method("GET"))
        .and(path("/nodes/N_FORBIDDEN/content"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let mut forbidden_ref = media_ref.clone();
    forbidden_ref.provider_key = "N_FORBIDDEN".to_string();
    let err = origin
        .fetch_image(
            &forbidden_ref,
            SizeBucket::P1080,
            1024,
            &mut Vec::new(),
            &cancel,
        )
        .await
        .expect_err("403 per-item");
    assert!(
        matches!(err, OriginError::Upstream(_)),
        "unexpected: {err:?}"
    );
    let after_403 = db.get_account(acct.id).await.expect("get").expect("some");
    assert_ne!(after_403.status, AccountStatus::NeedsRelink);

    // 401 marks account NeedsRelink
    Mock::given(method("GET"))
        .and(path("/nodes/N_AUTH/content"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let mut auth_ref = media_ref;
    auth_ref.provider_key = "N_AUTH".to_string();
    let err = origin
        .fetch_image(&auth_ref, SizeBucket::P1080, 1024, &mut Vec::new(), &cancel)
        .await
        .expect_err("401 relink");
    assert_eq!(err, OriginError::NeedsRelink);
    let updated = db.get_account(acct.id).await.expect("get").expect("some");
    assert_eq!(updated.status, AccountStatus::NeedsRelink);
}

struct ScriptedAmazonSource {
    pages: Mutex<HashMap<u64, SyncResult<AmazonSearchPage>>>,
}

#[async_trait]
impl AmazonLibrarySource for ScriptedAmazonSource {
    async fn search_page(
        &self,
        offset: u64,
        _limit: u64,
        _cancel: &CancellationToken,
    ) -> SyncResult<AmazonSearchPage> {
        self.pages
            .lock()
            .expect("lock")
            .remove(&offset)
            .unwrap_or_else(|| Ok(AmazonSearchPage::default()))
    }
}

fn dummy_item(key: &str) -> crate::model::MediaItem {
    crate::model::MediaItem {
        media_key: key.to_string(),
        dedup_key: format!("md5-{key}"),
        kind: MediaKind::Photo,
        file_name: format!("{key}.jpg"),
        width: Some(1920),
        height: Some(1080),
        utc_timestamp: 1_700_000_000_000,
        tz_offset: 0,
        size_bytes: 1000,
        content_version: 1,
        is_trashed: false,
        is_archived: false,
        is_locked: false,
        is_favorite: false,
        location_name: None,
        collection_key: None,
    }
}

#[tokio::test]
async fn sync_resumes_after_failure_writes_amazon_provider_and_sweeps_deleted() {
    let (db, key) = test_db().await;
    let cookies = AmazonCookies::parse(&SecretText::new(SAMPLE_COOKIES), None).expect("cookies");
    let acct = db
        .upsert_amazon_account(
            &key,
            "sync@example.com",
            &cookies.to_storage_secret().expect("ser"),
        )
        .await
        .expect("upsert");

    // Run 1: page 0 succeeds (full page of 200 items), page 200 fails transiently.
    let page0_items: Vec<_> = (0..200).map(|i| dummy_item(&format!("K{i}"))).collect();
    let mut map1 = HashMap::new();
    map1.insert(
        0,
        Ok(AmazonSearchPage {
            total_count: 201,
            raw_count: 200,
            items: page0_items,
            items_skipped: 0,
        }),
    );
    // The second page starts on the first one's last item.
    map1.insert(199, Err(SyncError::Upstream("blip".to_string())));
    let src1 = ScriptedAmazonSource {
        pages: Mutex::new(map1),
    };
    let cancel = CancellationToken::new();
    let err = sync_amazon_account(&db, &src1, acct.id, &cancel, None)
        .await
        .expect_err("mid-sync failure");
    assert!(matches!(err, SyncError::Upstream(_)));

    // Cursor persisted at offset 200.
    let cursor = db.load_sync_cursor(acct.id).await.expect("cursor");
    assert!(matches!(
        cursor.state,
        SyncState::Initializing { ref resume_token, .. } if resume_token == "200"
    ));

    // Run 2: resumes at offset 200 and finishes to Ready.
    let mut map2 = HashMap::new();
    map2.insert(
        200,
        Ok(AmazonSearchPage {
            total_count: 201,
            raw_count: 1,
            items: vec![dummy_item("K200")],
            items_skipped: 0,
        }),
    );
    let src2 = ScriptedAmazonSource {
        pages: Mutex::new(map2),
    };
    let rep2 = sync_amazon_lifecycle(&db, acct.id, &key, |_| {
        sync_amazon_account(&db, &src2, acct.id, &cancel, None)
    })
    .await
    .expect("resume");
    assert_eq!(rep2.pages, 1);
    assert_eq!(rep2.items, 1);
    assert_eq!(rep2.state, "ready");
    assert_eq!(db.counts().await.expect("counts").media_items, 201);

    // Verify media_items.provider is 'amazon' (not hardcoded 'google').
    let provider: String =
        sqlx::query_scalar("SELECT provider FROM media_items WHERE account_id = ? LIMIT 1")
            .bind(acct.id)
            .fetch_one(db.pool())
            .await
            .expect("provider");
    assert_eq!(provider, "amazon");

    // Run 3: resync from Ready with only K0 remaining -> sweeps K1..=K200.
    let mut map3 = HashMap::new();
    map3.insert(
        0,
        Ok(AmazonSearchPage {
            total_count: 1,
            raw_count: 1,
            items: vec![dummy_item("K0")],
            items_skipped: 0,
        }),
    );
    let src3 = ScriptedAmazonSource {
        pages: Mutex::new(map3),
    };
    let rep3 = sync_amazon_account(&db, &src3, acct.id, &cancel, None)
        .await
        .expect("sweep");
    assert_eq!(rep3.items, 1);
    assert_eq!(db.counts().await.expect("counts").media_items, 1);
}

fn listing_page(total_count: u64, keys: &[&str]) -> SyncResult<AmazonSearchPage> {
    Ok(AmazonSearchPage {
        total_count,
        raw_count: keys.len(),
        items: keys.iter().map(|key| dummy_item(key)).collect(),
        items_skipped: 0,
    })
}

#[tokio::test]
async fn sync_sweeps_only_after_a_whole_unshifted_listing() {
    let (db, key) = test_db().await;
    let id = db
        .upsert_amazon_account(&key, "sweep@example.com", &SecretText::new("s"))
        .await
        .expect("upsert")
        .id;
    let cancel = CancellationToken::new();
    let run = |pages: Vec<(u64, SyncResult<AmazonSearchPage>)>| {
        let source = ScriptedAmazonSource {
            pages: Mutex::new(pages.into_iter().collect()),
        };
        let (db, cancel) = (&db, &cancel);
        async move { sync_amazon_account(db, &source, id, cancel, None).await }
    };
    let stored = || async { db.counts().await.expect("counts").media_items };

    // A short page short of `total_count` is not the last one.
    let report = run(vec![
        (0, listing_page(4, &["A", "B"])),
        (1, listing_page(4, &["B", "C", "D"])),
    ])
    .await
    .expect("short page");
    assert_eq!((report.items, stored().await), (4, 4));

    // A deleted and E added mid-run: same count, but C moved across the boundary.
    let report = run(vec![
        (0, listing_page(4, &["A", "B"])),
        (1, listing_page(4, &["C", "D", "E"])),
    ])
    .await
    .expect("shifted listing");
    assert_eq!((report.deletions, stored().await), (0, 5));

    // An empty page short of `total_count` fails and restarts from offset 0.
    let err = run(vec![
        (0, listing_page(4, &["A", "B"])),
        (1, listing_page(4, &[])),
    ])
    .await
    .expect_err("stalled listing");
    assert!(matches!(err, SyncError::Upstream(_)));
    assert_eq!(stored().await, 5);
    let state = db.load_sync_cursor(id).await.expect("state").state;
    assert_eq!(state, SyncState::NeedsResync);

    // A resumed run has not seen the whole listing itself.
    run(vec![
        (0, listing_page(3, &["A", "B"])),
        (1, Err(SyncError::Upstream("blip".to_string()))),
    ])
    .await
    .expect_err("interrupted");
    let report = run(vec![(2, listing_page(3, &["C"]))])
        .await
        .expect("resumed");
    assert_eq!((report.deletions, stored().await), (0, 5));

    let report = run(vec![(0, listing_page(1, &["A"]))])
        .await
        .expect("complete");
    assert_eq!((report.deletions, stored().await), (4, 1));
}

#[tokio::test]
async fn shutdown_pauses_the_sync_without_recording_an_error() {
    let (db, key) = test_db().await;
    let secret = AmazonCookies::parse(&SecretText::new(SAMPLE_COOKIES), None)
        .expect("cookies")
        .to_storage_secret()
        .expect("ser");
    let id = db
        .upsert_amazon_account(&key, "stop@example.com", &secret)
        .await
        .expect("upsert")
        .id;
    let source = ScriptedAmazonSource {
        pages: Mutex::new(HashMap::new()),
    };
    let cancel = CancellationToken::new();
    cancel.cancel();

    let report = sync_amazon_lifecycle(&db, id, &key, |_| {
        sync_amazon_account(&db, &source, id, &cancel, None)
    })
    .await
    .expect("shutdown is not a failure");

    assert_eq!(report.state, "paused (shutdown)");
    let errors: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sync_state WHERE last_error IS NOT NULL")
            .fetch_one(db.pool())
            .await
            .expect("last_error");
    assert_eq!(errors, 0);
}

#[tokio::test]
async fn migration_allows_amazon_and_rejects_unknown_provider() {
    let (db, key) = test_db().await;
    let g = db
        .upsert_google_account(&key, "g@example.com", &SecretText::new("m"), "aid")
        .await
        .expect("google");
    let a = db
        .upsert_amazon_account(&key, "a@example.com", &SecretText::new("s"))
        .await
        .expect("amazon");
    assert_eq!(g.provider, ProviderKind::Google);
    assert_eq!(a.provider, ProviderKind::Amazon);

    let bad = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('icloud', 'x@example.com', 1)",
    )
    .execute(db.pool())
    .await;
    assert!(
        bad.is_err(),
        "CHECK constraint must reject unknown providers"
    );
}
