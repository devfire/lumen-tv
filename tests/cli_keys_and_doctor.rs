//! End-to-end CLI tests verifying fail-closed master key loading in
//! `doctor`/`serve`/`google sync`/`google link` and read-only `lumen doctor`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lumen-cli-test-{label}-{hex}"));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn lumen_cmd(config_path: &Path, data_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lumen"));
    cmd.arg("--config")
        .arg(config_path)
        .env("LUMEN_DATA_DIR", data_dir)
        .env_remove("LUMEN_SECRET_KEY")
        .env_remove("LUMEN_CONFIG")
        .env_remove("LUMEN_OAUTH_TOKEN");
    cmd
}

#[test]
fn doctor_fails_closed_without_creating_files_when_uninitialized() {
    let dir = TestDir::new("doctor-uninit");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let out = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        !out.status.success(),
        "doctor must fail when uninitialized; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!data_dir.exists(), "doctor must not create data_dir");
    assert!(
        !data_dir.join("secret.key").exists(),
        "doctor must not create secret.key"
    );
    assert!(
        !data_dir.join("lumen.db").exists(),
        "doctor must not create lumen.db"
    );
    assert!(!config_path.exists(), "doctor must not create config.toml");
}

#[test]
fn doctor_is_read_only_and_does_not_migrate_unmigrated_db() {
    let dir = TestDir::new("doctor-unmigrated");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("mkdir");

    let key = MasterKey::generate().expect("key");
    std::fs::write(
        data_dir.join("secret.key"),
        format!("{}\n", key.to_base64().expose()),
    )
    .expect("write key");
    let db_path = data_dir.join("lumen.db");
    std::fs::write(&db_path, b"").expect("write empty db");

    let out = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        !out.status.success(),
        "doctor must fail on an unmigrated db"
    );
    assert_eq!(
        std::fs::metadata(&db_path).expect("meta").len(),
        0,
        "doctor must not run migrations or mutate lumen.db"
    );
}

#[tokio::test]
async fn doctor_succeeds_after_init_and_verifies_account_credentials() {
    let dir = TestDir::new("doctor-init");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let init = lumen_cmd(&config_path, &data_dir)
        .arg("init")
        .output()
        .expect("run init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(data_dir.join("secret.key").exists());
    assert!(data_dir.join("lumen.db").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data_dir.join("secret.key"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "init must create secret.key with 0600");
    }

    // Snapshot DB and key bytes before running doctor to verify doctor is read-only.
    let db_bytes_before = std::fs::read(data_dir.join("lumen.db")).expect("read db before");
    let key_bytes_before = std::fs::read(data_dir.join("secret.key")).expect("read key before");

    // Doctor passes on freshly initialized data dir without mutating DB or key.
    let doc1 = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        doc1.status.success(),
        "doctor failed after init: {}",
        String::from_utf8_lossy(&doc1.stderr)
    );
    let doc1_stdout = String::from_utf8_lossy(&doc1.stdout);
    assert!(doc1_stdout.contains("config OK"));
    assert!(doc1_stdout.contains("db OK:"));
    assert!(doc1_stdout.contains("verified_credentials=0"));
    assert_eq!(
        std::fs::read(data_dir.join("lumen.db")).expect("read db after"),
        db_bytes_before,
        "doctor must not modify lumen.db"
    );
    assert_eq!(
        std::fs::read(data_dir.join("secret.key")).expect("read key after"),
        key_bytes_before,
        "doctor must not modify secret.key"
    );

    // Store an account encrypted under the initialized master key.
    let key = MasterKey::load(None, &data_dir.join("secret.key")).expect("load key");
    let db = Db::open(&data_dir.join("lumen.db")).await.expect("open db");
    db.upsert_google_account(
        &key,
        "doctor-test@example.com",
        &SecretText::new("master-token-value"),
        "0123456789abcdef",
    )
    .await
    .expect("upsert account");
    db.close().await;

    // Doctor passes with the matching key and reports 1 verified credential.
    let doc2 = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor with account");
    assert!(
        doc2.status.success(),
        "doctor failed with valid account: {}",
        String::from_utf8_lossy(&doc2.stderr)
    );
    let doc2_stdout = String::from_utf8_lossy(&doc2.stdout);
    assert!(doc2_stdout.contains("verified_credentials=1"));

    // Doctor fails when LUMEN_SECRET_KEY cannot decrypt the stored account.
    let wrong_key = MasterKey::generate().expect("wrong key");
    let doc_wrong = lumen_cmd(&config_path, &data_dir)
        .env("LUMEN_SECRET_KEY", wrong_key.to_base64().expose())
        .arg("doctor")
        .output()
        .expect("run doctor with wrong key");
    assert!(
        !doc_wrong.status.success(),
        "doctor must fail when master key cannot decrypt stored accounts"
    );
    let doc_wrong_stdout = String::from_utf8_lossy(&doc_wrong.stdout);
    assert!(
        !doc_wrong_stdout.contains("db OK"),
        "doctor must not print db OK when decryption fails"
    );
}

#[test]
fn serve_sync_and_link_fail_closed_without_creating_secret_key() {
    for (label, args) in [
        ("serve", vec!["serve"]),
        ("google-sync", vec!["google", "sync"]),
        (
            "google-link",
            vec!["google", "link", "--oauth-token", "dummy-cookie"],
        ),
    ] {
        let dir = TestDir::new(label);
        let config_path = dir.path().join("config.toml");
        let data_dir = dir.path().join("data");

        let out = lumen_cmd(&config_path, &data_dir)
            .args(&args)
            .output()
            .expect("run subcommand");
        assert!(
            !out.status.success(),
            "`lumen {}` must fail closed when secret.key is missing",
            args.join(" ")
        );
        assert!(
            !data_dir.join("secret.key").exists(),
            "`lumen {}` must not create secret.key",
            args.join(" ")
        );
        assert!(
            !data_dir.join("lumen.db").exists(),
            "`lumen {}` must not create lumen.db before key loads",
            args.join(" ")
        );
        assert!(
            !data_dir.exists(),
            "`lumen {}` must not create data_dir before key loads",
            args.join(" ")
        );
    }
}

#[test]
fn init_does_not_persist_env_overrides_into_config_toml() {
    let dir = TestDir::new("init-no-env-persist");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("override-data");

    let out = lumen_cmd(&config_path, &data_dir)
        .env("LUMEN_BIND", "0.0.0.0:9099")
        .arg("init")
        .output()
        .expect("run init");
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(data_dir.join("secret.key").exists());
    assert!(data_dir.join("lumen.db").exists());
    assert!(config_path.exists());

    // The written config.toml must reflect pure defaults, not the transient
    // LUMEN_DATA_DIR / LUMEN_BIND env overrides used during init.
    let written = lumen_tv::config::Config::load_file(&config_path)
        .expect("parse generated config.toml")
        .expect("config.toml must exist");
    let defaults = lumen_tv::config::Config::default();
    assert_eq!(written.data_dir, defaults.data_dir);
    assert_eq!(written.server.bind, defaults.server.bind);
}

#[cfg(unix)]
#[test]
fn doctor_and_init_fail_on_unreadable_config_instead_of_using_defaults() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("unreadable-config");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");
    std::fs::write(&config_path, "data_dir = \"custom\"\n").expect("write config");
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o000))
        .expect("chmod 000");

    // Skip assertions only if running as root where chmod 000 is still readable.
    if std::fs::File::open(&config_path).is_err() {
        let init_out = lumen_cmd(&config_path, &data_dir)
            .arg("init")
            .output()
            .expect("run init");
        assert!(
            !init_out.status.success(),
            "init must fail on unreadable config.toml"
        );
        assert!(
            !data_dir.exists(),
            "init must not create data_dir when config.toml is unreadable"
        );

        let doc_out = lumen_cmd(&config_path, &data_dir)
            .arg("doctor")
            .output()
            .expect("run doctor");
        assert!(
            !doc_out.status.success(),
            "doctor must fail on unreadable config.toml"
        );
    }

    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore permissions");
}

#[test]
fn pair_approve_and_cache_gc_fail_closed_without_creating_files_when_uninitialized() {
    for (label, args) in [
        ("pair-approve", vec!["pair", "approve", "ABCD-EFGH"]),
        ("cache-gc", vec!["cache", "gc"]),
    ] {
        let dir = TestDir::new(label);
        let config_path = dir.path().join("config.toml");
        let data_dir = dir.path().join("data");

        let out = lumen_cmd(&config_path, &data_dir)
            .args(&args)
            .output()
            .expect("run subcommand");
        assert!(
            !out.status.success(),
            "`lumen {}` must fail closed when uninitialized; stdout={} stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !data_dir.exists(),
            "`lumen {}` must not create data_dir",
            args.join(" ")
        );
        assert!(
            !data_dir.join("lumen.db").exists(),
            "`lumen {}` must not create lumen.db",
            args.join(" ")
        );
    }
}

#[test]
fn operational_commands_fail_closed_when_env_key_set_but_db_missing() {
    let key = MasterKey::generate().expect("key");
    let key_b64 = key.to_base64();
    for (label, args) in [
        ("serve-no-db", vec!["serve"]),
        ("sync-no-db", vec!["google", "sync"]),
        (
            "link-no-db",
            vec!["google", "link", "--oauth-token", "dummy-cookie"],
        ),
    ] {
        let dir = TestDir::new(label);
        let config_path = dir.path().join("config.toml");
        let data_dir = dir.path().join("data");

        let out = lumen_cmd(&config_path, &data_dir)
            .env("LUMEN_SECRET_KEY", key_b64.expose())
            .args(&args)
            .output()
            .expect("run subcommand");
        assert!(
            !out.status.success(),
            "`lumen {}` must fail closed when lumen.db is missing",
            args.join(" ")
        );
        assert!(
            !data_dir.exists(),
            "`lumen {}` must not create data_dir when db is missing",
            args.join(" ")
        );
    }
}

#[tokio::test]
async fn pair_approve_rejects_unknown_account_id_with_bad_request() {
    use lumen_tv::db::devices::PAIRING_TTL_MS;

    let dir = TestDir::new("pair-unknown-acct");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let init = lumen_cmd(&config_path, &data_dir)
        .arg("init")
        .output()
        .expect("run init");
    assert!(init.status.success());

    let db = Db::open_existing(&data_dir.join("lumen.db"))
        .await
        .expect("open db");
    let now_ms = lumen_tv::db::now_ms();
    let started = db
        .start_pairing(now_ms, PAIRING_TTL_MS)
        .await
        .expect("start pairing");
    db.close().await;

    let out = lumen_cmd(&config_path, &data_dir)
        .args([
            "pair",
            "approve",
            &started.user_code,
            "--name",
            "Kitchen TV",
            "--account-id",
            "999",
        ])
        .output()
        .expect("run pair approve");
    assert!(
        !out.status.success(),
        "pair approve with unknown account id must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("bad request") && stderr.contains("999"),
        "expected clear bad request error mentioning 999, got: {stderr}"
    );
    assert!(
        !stderr.contains("FOREIGN KEY"),
        "must not leak raw SQLite FK error: {stderr}"
    );
}

#[tokio::test]
async fn doctor_fails_on_pending_migrations_without_mutating_db() {
    let dir = TestDir::new("doctor-pending-mig");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let init = lumen_cmd(&config_path, &data_dir)
        .arg("init")
        .output()
        .expect("run init");
    assert!(init.status.success());

    // Remove the latest migration row from _sqlx_migrations to simulate an older schema.
    let db_path = data_dir.join("lumen.db");
    let db = Db::open_existing(&db_path).await.expect("open db");
    sqlx::query(
        "DELETE FROM _sqlx_migrations WHERE version = (SELECT MAX(version) FROM _sqlx_migrations)",
    )
    .execute(db.pool())
    .await
    .expect("remove latest migration row");
    db.close().await;

    let bytes_before = std::fs::read(&db_path).expect("read db before");
    let out = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        !out.status.success(),
        "doctor must fail when migrations are pending"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("db OK"), "stdout must not claim db OK");
    assert!(
        stderr.contains("pending migration"),
        "stderr must report pending migration(s), got: {stderr}"
    );
    assert_eq!(
        std::fs::read(&db_path).expect("read db after"),
        bytes_before,
        "doctor must not mutate lumen.db"
    );
}

#[tokio::test]
async fn doctor_reports_albums_excludes_pending_devices_and_warns_unhealthy_accounts() {
    use lumen_tv::db::devices::PAIRING_TTL_MS;

    let dir = TestDir::new("doctor-health");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let init = lumen_cmd(&config_path, &data_dir)
        .arg("init")
        .output()
        .expect("run init");
    assert!(init.status.success());

    let key = MasterKey::load(None, &data_dir.join("secret.key")).expect("load key");
    let db = Db::open_existing(&data_dir.join("lumen.db"))
        .await
        .expect("open db");
    let acct = db
        .upsert_google_account(
            &key,
            "broken@example.com",
            &SecretText::new("master-token-value"),
            "0123456789abcdef",
        )
        .await
        .expect("upsert account");

    sqlx::query("UPDATE accounts SET status = 'needs_relink' WHERE id = ?")
        .bind(acct.id)
        .execute(db.pool())
        .await
        .expect("mark needs_relink");
    sqlx::query(
        "UPDATE sync_state SET status = 'ready', last_error = 'upstream 401 token revoked' \
         WHERE account_id = ?",
    )
    .bind(acct.id)
    .execute(db.pool())
    .await
    .expect("seed sync_state error");
    sqlx::query(
        "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                             sync_generation, created_at, updated_at) \
         VALUES (?, 'ALB1', 'Vacation', 5, 1, 1, 1, 1)",
    )
    .bind(acct.id)
    .execute(db.pool())
    .await
    .expect("seed album");

    // 1 claimed device + 1 unclaimed pending placeholder -> doctor should report devices=1.
    db.create_device_direct("Living Room TV", &[acct.id], 1_000)
        .await
        .expect("create claimed device");
    let started = db
        .start_pairing(1_000, PAIRING_TTL_MS)
        .await
        .expect("start pairing");
    db.approve_pairing(&started.user_code, "Pending TV", &[acct.id], 1_500)
        .await
        .expect("approve pending");
    db.close().await;

    let out = lumen_cmd(&config_path, &data_dir)
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("albums=1"),
        "expected albums=1 in: {stdout}"
    );
    assert!(
        stdout.contains("devices=1"),
        "expected devices=1 (excluding pending:%) in: {stdout}"
    );
    assert!(
        stdout.contains("account warning:"),
        "expected account warning in: {stdout}"
    );
    assert!(
        stdout.contains("status=needs_relink"),
        "expected needs_relink status in: {stdout}"
    );
    assert!(
        stdout.contains("upstream 401 token revoked"),
        "expected last_error in: {stdout}"
    );
}

#[tokio::test]
async fn cli_pair_list_set_accounts_revoke_and_google_unlink_lifecycle() {
    let dir = TestDir::new("cli-lifecycle");
    let config_path = dir.path().join("config.toml");
    let data_dir = dir.path().join("data");

    let init = lumen_cmd(&config_path, &data_dir)
        .arg("init")
        .output()
        .expect("run init");
    assert!(init.status.success());

    let key = MasterKey::load(None, &data_dir.join("secret.key")).expect("load key");
    let db = Db::open_existing(&data_dir.join("lumen.db"))
        .await
        .expect("open db");
    let acct1 = db
        .upsert_google_account(&key, "one@example.com", &SecretText::new("m1"), "aid-1")
        .await
        .expect("acct1");
    let acct2 = db
        .upsert_google_account(&key, "two@example.com", &SecretText::new("m2"), "aid-2")
        .await
        .expect("acct2");
    let (dev, _tok) = db
        .create_device_direct("Office TV", &[], 1_000)
        .await
        .expect("create dev");

    // Seed a cached file for acct1 to verify `lumen google unlink` purges it.
    let rel_path = "11/22/1111111111111111111111111111111111111111111111111111111111111111-2222222222222222222222222222222222222222222222222222222222222222.jpg";
    let full_cache_file = data_dir.join("cache").join(rel_path);
    std::fs::create_dir_all(full_cache_file.parent().unwrap()).expect("mkdir cache");
    std::fs::write(&full_cache_file, b"\xff\xd8\xff\xe0img").expect("write cache");
    sqlx::query(
        "INSERT INTO cache_entries (key, account_id, path, bytes, fetched_at, last_access) \
         VALUES ('1111111111111111111111111111111111111111111111111111111111111111', ?, ?, 7, 100, 100)",
    )
    .bind(acct1.id)
    .bind(rel_path)
    .execute(db.pool())
    .await
    .expect("seed cache");
    db.close().await;

    // 1. `lumen pair list` shows the device with empty accounts.
    let list = lumen_cmd(&config_path, &data_dir)
        .args(["pair", "list"])
        .output()
        .expect("pair list");
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("Office TV") && list_out.contains("accounts=[]"));

    // 2. `lumen pair set-accounts` rejects unknown --account-id cleanly.
    let bad_set = lumen_cmd(&config_path, &data_dir)
        .args([
            "pair",
            "set-accounts",
            &dev.id.to_string(),
            "--account-id",
            "9999",
        ])
        .output()
        .expect("bad set-accounts");
    assert!(!bad_set.status.success());
    assert!(String::from_utf8_lossy(&bad_set.stderr).contains("9999"));

    // 3. `lumen pair set-accounts` attaches both accounts.
    let set_ok = lumen_cmd(&config_path, &data_dir)
        .args([
            "pair",
            "set-accounts",
            &dev.id.to_string(),
            "--account-id",
            &acct1.id.to_string(),
            "--account-id",
            &acct2.id.to_string(),
        ])
        .output()
        .expect("set-accounts");
    assert!(
        set_ok.status.success(),
        "set-accounts failed: {}",
        String::from_utf8_lossy(&set_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&set_ok.stdout).contains("linked_accounts=2"));

    // 4. `lumen pair set-accounts --clear` clears all accounts.
    let clear_ok = lumen_cmd(&config_path, &data_dir)
        .args(["pair", "set-accounts", &dev.id.to_string(), "--clear"])
        .output()
        .expect("clear");
    assert!(clear_ok.status.success());
    assert!(String::from_utf8_lossy(&clear_ok.stdout).contains("linked_accounts=0"));

    // 5. `lumen pair revoke` removes the device.
    let revoke = lumen_cmd(&config_path, &data_dir)
        .args(["pair", "revoke", &dev.id.to_string()])
        .output()
        .expect("revoke");
    assert!(revoke.status.success());
    let list_after = lumen_cmd(&config_path, &data_dir)
        .args(["pair", "list"])
        .output()
        .expect("pair list after");
    assert!(String::from_utf8_lossy(&list_after.stdout).contains("no paired devices"));

    // 6. `lumen google unlink` deletes the account and purges its cached file from disk.
    let unlink = lumen_cmd(&config_path, &data_dir)
        .args(["google", "unlink", &acct1.id.to_string()])
        .output()
        .expect("unlink");
    assert!(
        unlink.status.success(),
        "unlink failed: {}",
        String::from_utf8_lossy(&unlink.stderr)
    );
    let unlink_out = String::from_utf8_lossy(&unlink.stdout);
    assert!(unlink_out.contains("one@example.com"));
    assert!(unlink_out.contains("purged_cache_files=1"));
    // CLI unlink must also trigger cache GC (like the web unlink path) so
    // orphaned cache files are reaped promptly, not only row-listed files.
    assert!(
        unlink_out.contains("cache_gc_orphans="),
        "unlink must report cache GC outcome: {unlink_out}"
    );
    assert!(
        !full_cache_file.exists(),
        "cache file must be purged on unlink"
    );
}
