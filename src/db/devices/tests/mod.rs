use crate::db::Db;
use crate::error::AppError;

mod pairing;
mod store;

pub(super) async fn setup_db() -> (Db, i64) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct")
    .last_insert_rowid();
    (db, acct)
}

pub(super) fn assert_foreign_key_error(err: AppError) {
    let is_fk = matches!(
        &err,
        AppError::Db(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation()
    );
    assert!(
        is_fk,
        "expected AppError::Db(Database) FK violation, got: {err:?}"
    );
}
