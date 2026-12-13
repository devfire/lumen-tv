use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::Clock;
use lumen_tv::crypto::SecretText;
use lumen_tv::http::router;
use serde_json::Value;
use tower::ServiceExt;

use crate::harness::{
    assert_web_security_headers, body_string, form_post, login_and_get_cookie_and_csrf, make_state,
};

#[tokio::test]
async fn end_to_end_web_pairing_approval_and_tv_poll() {
    let (state, clock, key, _dir) = make_state("pair-web", Some("pw-pair")).await;
    let acct = state
        .db
        .upsert_google_account(
            &key,
            "family@example.com",
            &SecretText::new("master-tok"),
            "android-1",
        )
        .await
        .expect("acct");

    // 1. TV starts pairing.
    let start_resp = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(HOST, "192.168.1.42:8080")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json: Value = serde_json::from_str(&body_string(start_resp).await).expect("json");
    let user_code = start_json["user_code"].as_str().unwrap().to_string();
    let device_code = start_json["device_code"].as_str().unwrap().to_string();
    assert_eq!(start_json["verify_url"], "http://192.168.1.42:8080/pair");

    // 2. Admin signs in, opens `/pair?code=...`, and submits approval.
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-pair").await;
    let get_pair = router(state.clone())
        .oneshot(
            Request::get(format!("/pair?code={user_code}"))
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get pair");
    assert_eq!(get_pair.status(), StatusCode::OK);
    let pair_html = body_string(get_pair).await;
    assert!(pair_html.contains(&user_code));
    assert!(pair_html.contains("family@example.com"));

    // Bogus account_id is rejected cleanly with 400.
    let bad_acct = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!("csrf_token={csrf}&user_code={user_code}&device_name=TV&account_id=9999"),
        ))
        .await
        .expect("bad acct");
    assert_eq!(bad_acct.status(), StatusCode::BAD_REQUEST);

    // Valid approval redirects to `/?msg=device_approved`.
    let approve = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!(
                "csrf_token={csrf}&user_code={user_code}&device_name=Kitchen+TV&account_id={}",
                acct.id
            ),
        ))
        .await
        .expect("approve");
    assert_eq!(approve.status(), StatusCode::SEE_OTHER);
    assert_eq!(approve.headers()[LOCATION], "/?msg=device_approved");

    // Second approval attempt returns 409 Conflict.
    let dup = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!(
                "csrf_token={csrf}&user_code={user_code}&device_name=Other+TV&account_id={}",
                acct.id
            ),
        ))
        .await
        .expect("dup approve");
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 3. TV polls and receives its bearer token.
    clock.advance_secs(5);
    let poll = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"device_code":"{device_code}"}}"#)))
                .expect("req"),
        )
        .await
        .expect("poll");
    assert_eq!(poll.status(), StatusCode::OK);
    let poll_json: Value = serde_json::from_str(&body_string(poll).await).expect("json");
    assert_eq!(poll_json["status"], "approved");
    assert_eq!(poll_json["device_name"], "Kitchen TV");
    assert!(poll_json["device_token"].as_str().unwrap().len() >= 32);
}

#[tokio::test]
async fn pair_approval_with_valid_csrf_is_not_blocked_by_origin_host_mismatch() {
    // Regression: an admin who reached the UI under a different name/port
    // than the browser-computed Origin (emulator verify URL `10.0.2.2`,
    // dotted/underscore LAN hostname, forwarded port) got
    // `403 Cross-origin request rejected.` on Approve TV despite a valid
    // session + CSRF token. The session-bound CSRF token is the gate for
    // authenticated POSTs; the Origin heuristic must not override it.
    let (state, _clock, _key, _dir) = make_state("pair-origin", Some("pw-origin")).await;
    let start_resp = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(HOST, "10.0.2.2:8080")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json: Value = serde_json::from_str(&body_string(start_resp).await).expect("json");
    let user_code = start_json["user_code"].as_str().unwrap().to_string();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-origin").await;
    let mismatched_post = |csrf_token: &str| {
        Request::post("/pair")
            .header(HOST, "192.168.1.42:8080")
            .header(ORIGIN, "http://10.0.2.2:8080")
            .header("sec-fetch-site", "cross-site")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(COOKIE, &cookie)
            .body(Body::from(format!(
                "csrf_token={csrf_token}&user_code={user_code}&device_name=Porch+TV"
            )))
            .expect("req")
    };

    // Wrong CSRF is still rejected (403) under the same mismatched headers.
    let bad_csrf = router(state.clone())
        .oneshot(mismatched_post("wrong"))
        .await
        .expect("bad csrf");
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Valid CSRF approves despite the Origin/Host mismatch + cross-site
    // fetch metadata that previously produced the reported 403.
    let approve = router(state)
        .oneshot(mismatched_post(&csrf))
        .await
        .expect("approve");
    assert_eq!(approve.status(), StatusCode::SEE_OTHER);
    assert_eq!(approve.headers()[LOCATION], "/?msg=device_approved");
}

#[tokio::test]
async fn web_device_accounts_management_and_csrf_guards() {
    let (state, clock, key, _dir) = make_state("device-accts", Some("pw-dev")).await;
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-dev").await;

    // Pair a TV BEFORE linking any Google account (0 accounts).
    let (device, tv_token) = state
        .db
        .create_device_direct("Kitchen TV", &[], clock.now_ms())
        .await
        .expect("create tv");

    // Status page renders the stranded TV with "no accounts" badge and manage/revoke actions.
    let status_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_html = body_string(status_resp).await;
    assert!(status_html.contains("no accounts"));
    assert!(status_html.contains(&format!("/devices/{}/accounts", device.id)));
    assert!(status_html.contains(&format!("/devices/{}/revoke", device.id)));

    // Link two accounts afterwards.
    let acct1 = state
        .db
        .upsert_google_account(&key, "alice@example.com", &SecretText::new("m1"), "a1")
        .await
        .expect("acct1");
    let acct2 = state
        .db
        .upsert_google_account(&key, "bob@example.com", &SecretText::new("m2"), "a2")
        .await
        .expect("acct2");

    // GET /devices/{id}/accounts lists both accounts.
    let page = router(state.clone())
        .oneshot(
            Request::get(format!("/devices/{}/accounts", device.id))
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get device accounts");
    assert_eq!(page.status(), StatusCode::OK);
    assert_web_security_headers(&page);
    let html = body_string(page).await;
    assert!(html.contains("Kitchen TV"));
    assert!(html.contains("alice@example.com"));
    assert!(html.contains("bob@example.com"));

    // POST without valid CSRF is rejected with 403.
    let bad_csrf = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token=wrong&account_id={}", acct1.id),
        ))
        .await
        .expect("bad csrf");
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    assert!(
        state
            .db
            .device_accounts(device.id)
            .await
            .expect("accts")
            .is_empty()
    );

    // POST with unknown account_id is rejected with 400.
    let unknown = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id=999999"),
        ))
        .await
        .expect("unknown acct");
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    // POST attaching acct1 succeeds and immediately reflects in TV `/v1/me`.
    let attach = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct1.id),
        ))
        .await
        .expect("attach");
    assert_eq!(attach.status(), StatusCode::SEE_OTHER);
    assert_eq!(attach.headers()[LOCATION], "/?msg=device_accounts_updated");

    let me = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("me req"),
        )
        .await
        .expect("me");
    assert_eq!(me.status(), StatusCode::OK);
    let me_json: Value = serde_json::from_str(&body_string(me).await).expect("json");
    assert_eq!(me_json["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(me_json["accounts"][0]["email"], "alice@example.com");

    // POST replacing acct1 with acct2 updates atomically.
    let replace = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct2.id),
        ))
        .await
        .expect("replace");
    assert_eq!(replace.status(), StatusCode::SEE_OTHER);
    let linked: Vec<i64> = state
        .db
        .device_accounts(device.id)
        .await
        .expect("linked")
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(linked, vec![acct2.id]);

    // POST with no account_id clears linked accounts back to 0.
    let clear = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("clear");
    assert_eq!(clear.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .db
            .device_accounts(device.id)
            .await
            .expect("cleared")
            .is_empty()
    );
}

#[tokio::test]
async fn web_device_revoke_invalidates_tv_bearer_token_immediately() {
    let (state, clock, _key, _dir) = make_state("device-revoke", Some("pw-rev")).await;
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-rev").await;
    let (tv, tv_token) = state
        .db
        .create_device_direct("Patio TV", &[], clock.now_ms())
        .await
        .expect("create tv");

    // Token works before revocation.
    let before = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("before");
    assert_eq!(before.status(), StatusCode::OK);

    // Bad CSRF does not revoke.
    let bad = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            "csrf_token=invalid",
        ))
        .await
        .expect("bad csrf");
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);

    // Valid CSRF revokes and redirects.
    let revoked = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("revoke");
    assert_eq!(revoked.status(), StatusCode::SEE_OTHER);
    assert_eq!(revoked.headers()[LOCATION], "/?msg=device_revoked");

    // Bearer token is immediately rejected with 401.
    let after = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("after");
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);

    // Revoking again returns 404.
    let second = router(state)
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("second");
    assert_eq!(second.status(), StatusCode::NOT_FOUND);
}
