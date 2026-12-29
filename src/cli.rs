//! CLI argument parsing and subcommand dispatch.

mod amazon;
mod args;
mod cache;
mod doctor;
mod google;
mod healthcheck;
mod init;
mod pair;
mod serve;
mod shared;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use clap::Parser;
use thiserror::Error;

use args::{Cli, Command};

fn default_config_path() -> PathBuf {
    PathBuf::from("data").join("config.toml")
}

/// A command's own refusals; failures from the library pass through unchanged.
#[derive(Debug, Error)]
enum CliError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("not found")]
    NotFound,

    #[error("{0} account(s) failed to sync")]
    SyncFailed(usize),
}

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub async fn run() -> CliResult {
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);

    match cli.command {
        Command::Healthcheck => healthcheck::run(),
        Command::Init => init::run(&config_path).await,
        Command::Doctor => doctor::run(&config_path).await,
        Command::Serve => serve::run(&config_path).await,
        Command::Pair { action } => pair::run(action, &config_path).await,
        Command::Google { action } => google::run(action, &config_path).await,
        Command::Amazon { action } => amazon::run(action, &config_path).await,
        Command::Cache { action } => cache::run(action, &config_path).await,
    }
}
