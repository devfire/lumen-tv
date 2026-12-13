use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, LOCATION, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{Request, StatusCode};
use lumen_tv::http::router;
use lumen_tv::http::web::SESSION_COOKIE_NAME;
use tower::ServiceExt;

use crate::harness::{
    body_string, extract_cookie_pair, extract_csrf_token, form_post, login_and_get_cookie_and_csrf,
    make_state,
};

#[tokio::test]
async fn admin_ui_fails_closed_when_password_is_not_configured() {
    let (state, _clock, _key, _dir) = make_state("disabled", None).await;

    for uri in ["/", "/login", "/pair", "/link"] {
        let resp = router(state.clone())
            .oneshot(Request::get(uri).body(Body::empty()).expect("req"))
            .await
            .expect("get");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "GET {uri} must fail closed with 503"
        );
        assert!(resp.headers().get(SET_COOKIE).is_none());
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()[X_FRAME_OPTIONS], "DENY");
        assert!(resp.headers().get(CONTENT_SECURITY_POLICY).is_some());
    }

    for uri in ["/login", "/logout", "/pair", "/link", "/sync"] {
        let resp = router(state.clone())
            .oneshot(form_post(uri, None, "password=anything"))
            .await
            .expect("post");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "POST {uri} must fail closed with 503"
        );
        assert!(resp.headers().get(SET_COOKIE).is_none());
    }
}

#[tokio::test]
async fn login_session_expiry_tamper_open_redirect_and_logout() {
    let (state, clock, _key, _dir) = make_state("session", Some("household-secret")).await;

    // Unauthenticated GET redirects to /login (preserving safe next path).
    let r_root = router(state.clone())
        .oneshot(Request::get("/").body(Body::empty()).expect("req"))
        .await
        .expect("get /");
    assert_eq!(r_root.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_root.headers()[LOCATION], "/login");

    let r_pair = router(state.clone())
        .oneshot(Request::get("/pair").body(Body::empty()).expect("req"))
        .await
        .expect("get /pair");
    assert_eq!(r_pair.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_pair.headers()[LOCATION], "/login?next=/pair");

    // Unauthenticated POST returns 401 (never redirects).
    for uri in ["/logout", "/link", "/pair", "/sync"] {
        let r = router(state.clone())
            .oneshot(form_post(uri, None, "csrf_token=abc"))
            .await
            .expect("post");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "POST {uri}");
    }

    // Wrong password returns 401 and does not reflect submitted secret.
    let bad_pw = "wrong-pw-unique-999";
    let r_bad = router(state.clone())
        .oneshot(form_post("/login", None, &format!("password={bad_pw}")))
        .await
        .expect("bad login");
    assert_eq!(r_bad.status(), StatusCode::UNAUTHORIZED);
    assert!(r_bad.headers().get(SET_COOKIE).is_none());
    let bad_html = body_string(r_bad).await;
    assert!(!bad_html.contains(bad_pw));

    // Open redirect attempt in `next` is ignored and lands on `/`.
    let r_open = router(state.clone())
        .oneshot(form_post(
            "/login",
            None,
            "password=household-secret&next=//evil.example/steal",
        ))
        .await
        .expect("login open redirect");
    assert_eq!(r_open.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_open.headers()[LOCATION], "/");

    // Valid safe `next=/pair` is honoured.
    let r_next = router(state.clone())
        .oneshot(form_post(
            "/login",
            None,
            "password=household-secret&next=/pair",
        ))
        .await
        .expect("login next=/pair");
    assert_eq!(r_next.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_next.headers()[LOCATION], "/pair");
    let cookie = extract_cookie_pair(r_next.headers()[SET_COOKIE].to_str().unwrap());

    // Tampered cookie is rejected.
    let tampered = format!("{cookie}X");
    let r_tamper = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &tampered)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("tamper");
    assert_eq!(r_tamper.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_tamper.headers()[LOCATION], "/login");

    // Fetch CSRF token from `/`, then verify logout clears the cookie.
    let status_html = body_string(
        router(state.clone())
            .oneshot(
                Request::get("/")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status"),
    )
    .await;
    let csrf = extract_csrf_token(&status_html);

    let r_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("logout");
    assert_eq!(r_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_logout.headers()[LOCATION], "/login?msg=logged_out");
    let clear = r_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(clear.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(clear.contains("Max-Age=0"));

    // Session expires once clock advances past TTL (3600s).
    clock.advance_secs(3601);
    let r_exp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("expired");
    assert_eq!(r_exp.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_exp.headers()[LOCATION], "/login");
}

#[tokio::test]
async fn logout_revokes_session_server_side_and_expired_logout_clears_cookie() {
    let (state, clock, _key, _dir) = make_state("logout-revoke", Some("pw-logout")).await;
    let (cookie_a, csrf_a) = login_and_get_cookie_and_csrf(&state, "pw-logout").await;
    let (cookie_b, csrf_b) = login_and_get_cookie_and_csrf(&state, "pw-logout").await;

    // Wrong CSRF on POST /logout returns 403 and does NOT revoke the session.
    let r_bad_csrf = router(state.clone())
        .oneshot(form_post("/logout", Some(&cookie_a), "csrf_token=wrong"))
        .await
        .expect("bad csrf");
    assert_eq!(r_bad_csrf.status(), StatusCode::FORBIDDEN);
    let r_still_valid = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("still valid");
    assert_eq!(r_still_valid.status(), StatusCode::OK);

    // Valid logout clears cookie and immediately revokes cookie_a server-side.
    let r_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("logout a");
    assert_eq!(r_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_logout.headers()[LOCATION], "/login?msg=logged_out");
    let set_cookie = r_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(set_cookie.contains("Max-Age=0"));

    // Replaying the stolen/copied cookie_a BEFORE TTL expiry is rejected everywhere.
    let r_replay_get = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("replay get");
    assert_eq!(r_replay_get.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_replay_get.headers()[LOCATION], "/login");

    let r_replay_post = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("replay post");
    assert_eq!(r_replay_post.status(), StatusCode::UNAUTHORIZED);

    // Sibling session cookie_b remains active.
    let r_sibling = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_b)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("sibling ok");
    assert_eq!(r_sibling.status(), StatusCode::OK);

    // Double-clicking logout with already-revoked cookie_a clears cookie cleanly instead of 401.
    let r_double_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("double logout");
    assert_eq!(r_double_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_double_logout.headers()[LOCATION], "/login?msg=logged_out");
    assert!(
        r_double_logout.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // Expire cookie_b, then POST /logout: must clear the stale cookie and redirect (not 401).
    clock.advance_secs(3601);
    let r_expired_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_b),
            &format!("csrf_token={csrf_b}"),
        ))
        .await
        .expect("expired logout");
    assert_eq!(r_expired_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r_expired_logout.headers()[LOCATION],
        "/login?msg=logged_out"
    );
    let expired_clear = r_expired_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(expired_clear.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(expired_clear.contains("Max-Age=0"));

    // Tampered cookie or missing cookie on POST /logout still returns 401.
    let tampered = format!("{cookie_b}X");
    let r_tampered = router(state)
        .oneshot(form_post(
            "/logout",
            Some(&tampered),
            &format!("csrf_token={csrf_b}"),
        ))
        .await
        .expect("tampered logout");
    assert_eq!(r_tampered.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn multi_cookie_stale_prefix_does_not_shadow_valid_session_or_logout() {
    let (state, clock, _key, _dir) = make_state("multi-cookie", Some("pw-multi")).await;
    let (valid_cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-multi").await;
    let shadowed = format!("{SESSION_COOKIE_NAME}=stale-subpath-token; {valid_cookie}");

    // 1. GET / succeeds instead of redirecting into a /login loop.
    let status_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &shadowed)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(status_resp.status(), StatusCode::OK);

    // 2. GET /login recognizes the valid session and redirects to `/`.
    let login_resp = router(state.clone())
        .oneshot(
            Request::get("/login")
                .header(COOKIE, &shadowed)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(login_resp.headers()[LOCATION], "/");

    // 3. POST /logout finds the valid session, revokes it, and clears the cookie.
    let logout_resp = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&shadowed),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("logout");
    assert_eq!(logout_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(logout_resp.headers()[LOCATION], "/login?msg=logged_out");
    assert!(
        logout_resp.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // After logout, the valid cookie is revoked; even when preceded by garbage,
    // POST /logout falls back to Revoked and clears the cookie cleanly.
    let after_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &valid_cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("after logout");
    assert_eq!(after_resp.status(), StatusCode::SEE_OTHER);

    let fallback_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&format!("{SESSION_COOKIE_NAME}=garbage; {valid_cookie}")),
            "",
        ))
        .await
        .expect("fallback logout");
    assert_eq!(fallback_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(fallback_logout.headers()[LOCATION], "/login?msg=logged_out");

    // Also check expired fallback when preceded by garbage.
    let (exp_cookie, _) = login_and_get_cookie_and_csrf(&state, "pw-multi").await;
    clock.advance_secs(3601);
    let exp_logout = router(state)
        .oneshot(form_post(
            "/logout",
            Some(&format!("{SESSION_COOKIE_NAME}=garbage; {exp_cookie}")),
            "",
        ))
        .await
        .expect("expired logout");
    assert_eq!(exp_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(exp_logout.headers()[LOCATION], "/login?msg=logged_out");
}
