//! Unit tests for admin session auth, login rate limiting, and form/display
//! helpers.

use std::net::IpAddr;

use axum::body::Bytes;
use axum::http::StatusCode;

use crate::crypto::{MasterKey, SecretText};

use super::forms::{FormFields, MAX_FORM_FIELDS};
use super::response::{
    FlashKind, flash_message, format_age, format_bytes, format_duration_us, format_speed_bps,
    format_utc_hms,
};
use super::session::{sanitize_next_path, session_set_cookie_header};
use super::*;

#[test]
fn session_cookie_sign_verify_expiry_tamper_and_password_rotation() {
    let master = MasterKey::generate().expect("master");
    let auth = AdminAuth::from_master_key(&master, SecretText::new("super-secret-pw"))
        .expect("auth")
        .with_session_ttl(3600);

    let now = 1_700_000_000;
    let issued = auth.issue_session(now).expect("issue");
    let verified = auth
        .verify_session(issued.cookie_value.expose(), now + 10)
        .expect("valid session");
    assert_eq!(verified.issued_at, now);
    assert_eq!(verified.expires_at, now + 3600);
    assert!(verified.verify_csrf(Some(&issued.csrf_token)));
    assert!(!verified.verify_csrf(Some(&SecretText::new("wrong-csrf"))));
    assert!(!verified.verify_csrf(None));

    // Expired at exp boundary.
    assert!(
        auth.verify_session(issued.cookie_value.expose(), now + 3600)
            .is_none()
    );

    // Tampered payload fails MAC check.
    let tampered = issued.cookie_value.expose().replacen("v1.", "v2.", 1);
    assert!(auth.verify_session(&tampered, now + 10).is_none());

    // Rotating admin password invalidates all prior sessions.
    let rotated =
        AdminAuth::from_master_key(&master, SecretText::new("new-password")).expect("auth");
    assert!(
        rotated
            .verify_session(issued.cookie_value.expose(), now + 10)
            .is_none()
    );

    // Debug redaction never leaks password, cookie value, or CSRF token.
    let dbg_auth = format!("{auth:?}");
    assert!(!dbg_auth.contains("super-secret-pw"));
    let dbg_issued = format!("{issued:?}");
    assert!(!dbg_issued.contains(issued.cookie_value.expose()));
    assert!(!dbg_issued.contains(issued.csrf_token.expose()));
    let dbg_session = format!("{verified:?}");
    assert!(!dbg_session.contains(issued.csrf_token.expose()));
}

#[test]
fn next_path_allowlist_blocks_open_redirects() {
    assert_eq!(sanitize_next_path(Some("/")), Some("/"));
    assert_eq!(sanitize_next_path(Some("/pair")), Some("/pair"));
    assert_eq!(sanitize_next_path(Some("/link")), Some("/link"));
    assert_eq!(sanitize_next_path(Some("//evil.example")), None);
    assert_eq!(sanitize_next_path(Some("https://evil.example/pair")), None);
    assert_eq!(sanitize_next_path(Some("/pair?x=1")), None);
    assert_eq!(sanitize_next_path(Some("/\\evil.example")), None);
}

#[test]
fn login_rate_limiter_locks_and_recovers_after_window() {
    let limiter = AdminLoginRateLimiter::with_limits(3, 5, 60_000);
    let t0 = 1_000_000;
    let ip_a = IpAddr::from([192, 168, 1, 10]);
    let ip_b = IpAddr::from([192, 168, 1, 20]);
    let ip_c = IpAddr::from([192, 168, 1, 30]);

    for i in 0..3 {
        let guard = limiter.try_acquire(ip_a, t0 + i * 1000).expect("allowed");
        guard.record_failure();
    }
    let wait = limiter.try_acquire(ip_a, t0 + 5000).expect_err("locked");
    assert!((55..=56).contains(&wait));

    // Another IP is NOT locked out when ip_a hits its per-IP limit.
    let ok_guard = limiter
        .try_acquire(ip_b, t0 + 5000)
        .expect("other IP unaffected");
    ok_guard.record_success();

    // Successful login from ip_b cleared its slot without wiping ip_a's
    // failures from the global backstop (still 3). Two more failures from
    // ip_b hit the global backstop of 5.
    limiter
        .try_acquire(ip_b, t0 + 6000)
        .expect("global 4")
        .record_failure();
    limiter
        .try_acquire(ip_b, t0 + 7000)
        .expect("global 5")
        .record_failure();
    let global_wait = limiter
        .try_acquire(ip_c, t0 + 8000)
        .expect_err("global backstop");
    assert!((52..=53).contains(&global_wait));

    // Window expiry frees both ip_a and global slots.
    limiter
        .try_acquire(ip_a, t0 + 60_000)
        .expect("window expired")
        .record_success();
}

#[test]
fn session_revocation_invalidates_cookie_and_epoch_fallback_bounds_memory() {
    let master = MasterKey::generate().expect("master");
    let auth = AdminAuth::from_master_key(&master, SecretText::new("pw-revoke"))
        .expect("auth")
        .with_session_ttl(3600);
    let now = 1_700_000_000;

    let s1 = auth.issue_session(now).expect("s1");
    let s2 = auth.issue_session(now).expect("s2");
    let v1 = auth
        .verify_session(s1.cookie_value.expose(), now + 10)
        .expect("v1 valid");
    auth.revoke_session(&v1, now + 10).expect("revoke s1");

    // Revoked session is rejected immediately; sibling session stays valid.
    assert!(matches!(
        auth.inspect_session(s1.cookie_value.expose(), now + 11),
        SessionStatus::Revoked
    ));
    assert!(
        auth.verify_session(s1.cookie_value.expose(), now + 11)
            .is_none()
    );
    assert!(
        auth.verify_session(s2.cookie_value.expose(), now + 11)
            .is_some()
    );

    // Filling the revocation set past MAX_REVOKED_SESSIONS bumps the epoch
    // and clears the map without resurrecting previously revoked cookies.
    for i in 0..MAX_REVOKED_SESSIONS {
        let issued = auth
            .issue_session(now + i64::try_from(i).unwrap())
            .expect("issue");
        let verified = auth
            .verify_session(
                issued.cookie_value.expose(),
                now + i64::try_from(i).unwrap(),
            )
            .expect("valid");
        auth.revoke_session(&verified, now + i64::try_from(i).unwrap())
            .expect("revoke");
    }
    assert!(
        auth.revocation_count() <= MAX_REVOKED_SESSIONS,
        "revocation map must remain bounded"
    );
    assert!(
        auth.session_epoch() >= 1,
        "epoch must bump when revocation cap is exceeded"
    );
    assert!(matches!(
        auth.inspect_session(s1.cookie_value.expose(), now + 2000),
        SessionStatus::Revoked
    ));
    // Newly issued session on the bumped epoch works normally.
    let fresh = auth.issue_session(now + 2000).expect("fresh");
    assert!(
        auth.verify_session(fresh.cookie_value.expose(), now + 2001)
            .is_some()
    );
}

#[test]
fn revoked_session_stays_revoked_after_restart() {
    let master = MasterKey::generate().expect("master");
    let auth = AdminAuth::from_master_key(&master, SecretText::new("pw-restart"))
        .expect("auth")
        .with_session_ttl(3600);
    let now = 1_700_000_000;
    let issued = auth.issue_session(now).expect("issue");
    let verified = auth
        .verify_session(issued.cookie_value.expose(), now + 10)
        .expect("valid before logout");
    auth.revoke_session(&verified, now + 10).expect("revoke");

    // A restart rebuilds AdminAuth from the same master key and password;
    // the revoked cookie must not become valid again.
    let restarted = AdminAuth::from_master_key(&master, SecretText::new("pw-restart"))
        .expect("auth")
        .with_session_ttl(3600);
    assert!(
        restarted
            .verify_session(issued.cookie_value.expose(), now + 11)
            .is_none()
    );
}

#[test]
fn format_bytes_and_age() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1536), "1.5 KiB");
    assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
    assert_eq!(format_age(100_000, 70_000), "just now");
    assert_eq!(format_age(200_000, 20_000), "3m ago");
}

#[test]
fn post_link_flash_codes_map_to_expected_kinds() {
    assert_eq!(
        flash_message(Some("account_linked")).map(|(k, _)| k),
        Some(FlashKind::Ok)
    );
    assert_eq!(
        flash_message(Some("account_linked_sync_queued")).map(|(k, _)| k),
        Some(FlashKind::Ok)
    );
    for warn_code in [
        "account_linked_sync_running",
        "account_linked_sync_busy",
        "account_linked_shutting_down",
        "account_linked_sync_failed",
        "account_linked_no_sync",
    ] {
        let (kind, msg) = flash_message(Some(warn_code)).expect(warn_code);
        assert_eq!(kind, FlashKind::Warn, "code={warn_code}");
        assert!(
            !msg.contains("background sync triggered"),
            "warning flash must not falsely claim sync was triggered: {msg}"
        );
    }
    // These notices are shared by both providers, so they must not name one.
    for code in [
        "account_linked",
        "account_linked_sync_queued",
        "account_linked_sync_running",
        "account_linked_sync_busy",
        "account_linked_shutting_down",
        "account_linked_sync_failed",
        "account_linked_no_sync",
        "account_unlinked",
    ] {
        let (_, msg) = flash_message(Some(code)).expect(code);
        assert!(!msg.contains("Google"), "code={code}: {msg}");
    }
}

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
    let dup_resp = dup
        .take_secret("password")
        .expect_err("duplicate password must fail");
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

    // Unknown leftover field -> 400 Bad Request from finish().
    let mut extra =
        FormFields::parse(&Bytes::from_static(b"csrf_token=tok&smuggled=1")).expect("parse");
    let _ = extra.take_secret("csrf_token").expect("csrf");
    let extra_resp = extra.finish().expect_err("unknown field must fail");
    assert_eq!(extra_resp.status(), StatusCode::BAD_REQUEST);

    // Field count above MAX_FORM_FIELDS -> 400 Bad Request.
    let too_many = (0..=MAX_FORM_FIELDS)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    let cap_resp = FormFields::parse(&Bytes::from(too_many))
        .err()
        .expect("over field cap must fail");
    assert_eq!(cap_resp.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn session_set_cookie_header_builds_set_and_clear_headers() {
    let set = session_set_cookie_header("signed-val", 3600).expect("set cookie");
    assert_eq!(
        set.to_str().expect("str"),
        format!("{SESSION_COOKIE_NAME}=signed-val; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600")
    );
    let clear = session_set_cookie_header("", 0).expect("clear cookie");
    assert_eq!(
        clear.to_str().expect("str"),
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    );
}

#[test]
fn transfer_display_formatters_cover_speed_duration_and_time() {
    assert_eq!(format_speed_bps(None), "\u{2014}");
    assert_eq!(format_speed_bps(Some(512)), "512 B/s");
    assert_eq!(format_speed_bps(Some(2 * 1024)), "2.0 KiB/s");
    assert_eq!(format_speed_bps(Some(15 * 1024 * 1024 / 2)), "7.5 MiB/s");

    assert_eq!(format_duration_us(0), "<1 ms");
    assert_eq!(format_duration_us(999), "<1 ms");
    assert_eq!(format_duration_us(42_500), "42 ms");
    assert_eq!(format_duration_us(1_350_000), "1.3 s");

    // 1970-01-01 01:02:03 UTC = 3723_000 ms
    assert_eq!(format_utc_hms(3_723_000), "01:02:03");
}
