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
use lumen_tv::error::AppError;

use args::{Cli, Command};

fn default_config_path() -> PathBuf {
    PathBuf::from("data").join("config.toml")
}

pub async fn run() -> Result<(), AppError> {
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
