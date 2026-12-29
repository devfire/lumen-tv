use std::time::Duration;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::crypto::SecretText;
use crate::providers::google::auth::{AccountAuth, AuthEndpoints, GoogleAuth};
use crate::providers::google::wire::{Wire, encode_fields};

use crate::providers::http::{Jitter, RetryPolicy, api_client};

use super::{ApiEndpoints, GoogleApi};

mod body;
mod cancel;
mod library;
mod thumbnail;

pub(super) const FUTURE_EXPIRY: i64 = 4_102_444_800;

pub(super) async fn setup_api(
    server: &MockServer,
    policy: RetryPolicy,
) -> (GoogleApi, AccountAuth) {
    let client = api_client().expect("client");
    let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
    let account_auth = AccountAuth::new(
        auth,
        "a@b.c".to_string(),
        SecretText::new("master"),
        "0123456789abcdef".to_string(),
    );
    let api = GoogleApi::with_parts(
        client.clone(),
        client,
        ApiEndpoints {
            library: format!("{}/library", server.uri()),
            thumbnail_base: format!("{}/gpa", server.uri()),
        },
    )
    .with_retry_policy(policy);
    (api, account_auth)
}

pub(super) fn fast_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
        per_attempt_timeout: Duration::from_secs(2),
        overall_deadline: Duration::from_secs(5),
        jitter: Jitter::Disabled,
    }
}

pub(super) async fn mount_bearer(server: &MockServer, token: &str, times: u64) {
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("Auth={token}\nExpiry={FUTURE_EXPIRY}\n")),
        )
        .up_to_n_times(times)
        .mount(server)
        .await;
}

pub(super) fn minimal_library_page_bytes(sync_token: &str) -> Vec<u8> {
    let inner = encode_fields(&vec![(6, Wire::Len(sync_token.as_bytes().to_vec()))]);
    encode_fields(&vec![(1, Wire::Len(inner))])
}
