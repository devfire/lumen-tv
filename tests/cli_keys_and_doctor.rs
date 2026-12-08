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
