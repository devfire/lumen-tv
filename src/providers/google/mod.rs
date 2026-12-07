//! Google Photos (unofficial mobile API) provider.
//!
//! Step 2 adds `auth` (EmbeddedSetup -> master -> bearer); Step 3 adds `wire`,
//! `api`, `parse` and `sync`, ported from the verified spike in
//! `src/bin/spike.rs`. All Google-specific wire knowledge stays in this
//! subtree so the core never learns RPC ids or field numbers.

pub mod api;
pub mod auth;
pub mod parse;
pub mod sync;
pub mod wire;
