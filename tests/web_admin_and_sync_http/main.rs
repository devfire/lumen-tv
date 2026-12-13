//! End-to-end HTTP integration, security, and resilience tests for Step 6:
//! - Web admin fail-closed behavior when `LUMEN_ADMIN_PASSWORD` is unset
//! - Admin login, constant-time password check, signed expiring `HttpOnly; SameSite=Lax`
//!   session cookies, open-redirect blocking, and logout
//! - Sliding-window login rate limiting (`429` + `Retry-After`)
//! - CSRF token enforcement, unknown-field rejection, and body caps on all POSTs
//! - Web TV pairing approval (`/pair`) integrated with `/v1/pair` + `/v1/pair/poll`
//! - Web Google linking (`/link`) + automatic background sync trigger + secret non-reflection
//! - Status dashboard (`/`), stored-XSS escaping, CSP headers, and on-demand `/sync`
//! - Real-server graceful shutdown draining both HTTP and `SyncWorker`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "../common/mod.rs"]
mod common;

mod account_link_and_unlink;
mod auth_session;
mod harness;
mod pairing_and_devices;
mod rate_limit_and_security;
mod status_sync_and_shutdown;
