//! Errors of the storage layer.

use thiserror::Error;

use crate::crypto::CryptoError;
use crate::model::UnknownVariant;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sql(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// The database is missing, or not in a state this binary can use.
    #[error("configuration error: {0}")]
    Config(String),

    /// A stored or about-to-be-stored value breaks an invariant.
    #[error("internal error: {0}")]
    Internal(String),
}

impl DbError {
    /// Stable machine-readable code, shared by logs and the TV error envelope.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Sql(_) | Self::Migrate(_) => "db_error",
            Self::Io(_) => "io_error",
            Self::Crypto(_) => "crypto_error",
            Self::Config(_) => "config_error",
            Self::Internal(_) => "internal_error",
        }
    }
}

impl From<UnknownVariant> for DbError {
    fn from(err: UnknownVariant) -> Self {
        Self::Internal(err.to_string())
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// Why a compare-and-swap write of an account's sync state was not applied.
#[derive(Debug, Error)]
pub enum CommitError {
    /// Another sync process concurrently modified this account's sync state
    /// or credentials.
    #[error("sync conflict: account state changed concurrently")]
    Conflict,

    /// The account was deleted while the sync was in flight.
    #[error("not found")]
    AccountGone,

    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for CommitError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err.into())
    }
}
