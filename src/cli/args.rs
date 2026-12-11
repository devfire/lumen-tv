//! CLI argument definitions (`clap`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use lumen_tv::crypto::SecretText;

#[derive(Parser)]
#[command(name = "lumen", about = "Lumen TV photo slideshow backend")]
pub(super) struct Cli {
    /// Path to the TOML config file.
    #[arg(long, global = true, env = "LUMEN_CONFIG")]
    pub(super) config: Option<PathBuf>,

    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Create the data directory, default config, secret key and database.
    Init,
    /// Verify configuration and database, then print row counts.
    Doctor,
    /// Run the HTTP server (TV API, pairing, image proxy, health probes).
    Serve,
    /// Probe the running server's `/readyz` endpoint (Docker HEALTHCHECK;
    /// replaces curl in the runtime image). Exit 0 only on HTTP 200.
    Healthcheck,
    /// TV device pairing commands.
    Pair {
        #[command(subcommand)]
        action: PairCommand,
    },
    /// Google Photos account commands.
    Google {
        #[command(subcommand)]
        action: GoogleCommand,
    },
    /// Local image cache maintenance commands.
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
}

#[derive(Subcommand)]
pub(super) enum PairCommand {
    /// Approve a pending TV pairing code and link it to household accounts.
    Approve {
        /// The 8-character user code displayed on the TV (e.g. ABCD-EFGH).
        user_code: String,
        /// Friendly name for the TV device.
        #[arg(long, default_value = "Lumen TV")]
        name: String,
        /// Account id(s) to link (default: all linked accounts).
        #[arg(long = "account-id")]
        account_ids: Vec<i64>,
    },
    /// List all paired TV devices and their linked accounts.
    List,
    /// Permanently revoke a paired TV device and invalidate its bearer token.
    Revoke {
        /// Device id to revoke (see `lumen pair list`).
        device_id: i64,
    },
    /// Replace the set of linked accounts for an existing paired TV device.
    SetAccounts {
        /// Device id to update (see `lumen pair list`).
        device_id: i64,
        /// Account id(s) to grant this TV access to (repeat for multiple).
        #[arg(long = "account-id")]
        account_ids: Vec<i64>,
        /// Unlink all accounts from this TV device.
        #[arg(long, conflicts_with = "account_ids")]
        clear: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum CacheCommand {
    /// Remove expired entries, LRU-evict over cache.max_bytes, and reap orphans.
    Gc,
}

#[derive(Subcommand)]
pub(super) enum GoogleCommand {
    /// Link a Google account from a single-use EmbeddedSetup oauth_token
    /// cookie (see README/PLAN.md for how to obtain it). The token is
    /// exchanged exactly once; prefer LUMEN_OAUTH_TOKEN over the flag so
    /// the secret does not land in shell history.
    Link {
        #[arg(long, env = "LUMEN_OAUTH_TOKEN", hide_env_values = true)]
        oauth_token: Option<SecretText>,
        /// Grant all existing paired TV devices access to this account.
        #[arg(long)]
        link_devices: bool,
    },
    /// Permanently unlink a Google account and remove its synced metadata and
    /// cached images.
    Unlink {
        /// Account id to unlink.
        account_id: i64,
    },
    /// Sync linked Google accounts (init or delta) and print counts.
    /// Resumes from the last committed page after a crash.
    Sync {
        /// Only sync this account id (default: all linked accounts).
        #[arg(long)]
        account_id: Option<i64>,
        /// Force a full mark-and-sweep resync (transitions Ready/Initializing
        /// accounts to needs_resync before syncing).
        #[arg(long, alias = "full")]
        resync: bool,
    },
}
