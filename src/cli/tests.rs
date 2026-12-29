use clap::Parser;

use super::args::{Cli, Command, GoogleCommand, PairCommand};

#[test]
fn google_link_cli_wraps_oauth_token_in_redacted_secret_text() {
    let secret = "oauth2-single-use-cookie-value-98765";
    let cli = Cli::try_parse_from(["lumen", "google", "link", "--oauth-token", secret])
        .expect("parse google link");
    let token = if let Command::Google {
        action: GoogleCommand::Link { oauth_token, .. },
    } = cli.command
    {
        oauth_token
    } else {
        None
    }
    .expect("expected GoogleCommand::Link with oauth_token");
    assert_eq!(token.expose(), secret);
    let dbg = format!("{token:?}");
    assert_eq!(dbg, "SecretText([redacted])");
    assert!(!dbg.contains(secret));
    assert!(!dbg.contains(&secret.len().to_string()));
}

#[test]
fn google_sync_cli_accepts_resync_and_full_alias() {
    let parse = |args: &[&str]| {
        let cli = Cli::try_parse_from(args).expect("parse google sync");
        if let Command::Google {
            action: GoogleCommand::Sync { resync, .. },
        } = cli.command
        {
            Some(resync)
        } else {
            None
        }
        .expect("expected GoogleCommand::Sync")
    };
    assert!(!parse(&["lumen", "google", "sync"]));
    assert!(parse(&["lumen", "google", "sync", "--resync"]));
    assert!(parse(&["lumen", "google", "sync", "--full"]));
}

#[test]
fn pair_and_google_lifecycle_cli_subcommands_parse() {
    let list = Cli::try_parse_from(["lumen", "pair", "list"]).expect("pair list");
    assert!(matches!(
        list.command,
        Command::Pair {
            action: PairCommand::List
        }
    ));

    let revoke = Cli::try_parse_from(["lumen", "pair", "revoke", "42"]).expect("pair revoke");
    assert!(matches!(
        revoke.command,
        Command::Pair {
            action: PairCommand::Revoke { device_id: 42 }
        }
    ));

    let set_accts = Cli::try_parse_from([
        "lumen",
        "pair",
        "set-accounts",
        "7",
        "--account-id",
        "1",
        "--account-id",
        "2",
    ])
    .expect("pair set-accounts");
    assert!(matches!(
        set_accts.command,
        Command::Pair {
            action: PairCommand::SetAccounts {
                device_id: 7,
                ref account_ids,
                clear: false,
            }
        } if account_ids == &[1, 2]
    ));

    let clear_accts =
        Cli::try_parse_from(["lumen", "pair", "set-accounts", "7", "--clear"]).expect("clear");
    assert!(matches!(
        clear_accts.command,
        Command::Pair {
            action: PairCommand::SetAccounts {
                device_id: 7,
                ref account_ids,
                clear: true,
            }
        } if account_ids.is_empty()
    ));

    assert!(
        Cli::try_parse_from([
            "lumen",
            "pair",
            "set-accounts",
            "7",
            "--account-id",
            "1",
            "--clear",
        ])
        .is_err(),
        "--clear must conflict with --account-id"
    );

    let link_devs = Cli::try_parse_from([
        "lumen",
        "google",
        "link",
        "--oauth-token",
        "tok",
        "--link-devices",
    ])
    .expect("google link --link-devices");
    assert!(matches!(
        link_devs.command,
        Command::Google {
            action: GoogleCommand::Link {
                link_devices: true,
                ..
            }
        }
    ));

    let unlink = Cli::try_parse_from(["lumen", "google", "unlink", "9"]).expect("google unlink");
    assert!(matches!(
        unlink.command,
        Command::Google {
            action: GoogleCommand::Unlink { account_id: 9 }
        }
    ));

    let amz_link = Cli::try_parse_from([
        "lumen",
        "amazon",
        "link",
        "--email",
        "a@example.com",
        "--cookies",
        "session-id=1; ubid-main=2; at-main=3",
        "--tld",
        "ca",
        "--link-devices",
    ])
    .expect("amazon link");
    assert!(matches!(
        amz_link.command,
        Command::Amazon {
            action: super::args::AmazonCommand::Link {
                ref email,
                tld: Some(ref tld),
                link_devices: true,
                ..
            }
        } if email == "a@example.com" && tld == "ca"
    ));

    let amz_sync =
        Cli::try_parse_from(["lumen", "amazon", "sync", "--resync"]).expect("amazon sync");
    assert!(matches!(
        amz_sync.command,
        Command::Amazon {
            action: super::args::AmazonCommand::Sync {
                account_id: None,
                resync: true,
            }
        }
    ));

    let amz_unlink =
        Cli::try_parse_from(["lumen", "amazon", "unlink", "12"]).expect("amazon unlink");
    assert!(matches!(
        amz_unlink.command,
        Command::Amazon {
            action: super::args::AmazonCommand::Unlink { account_id: 12 }
        }
    ));
}

#[tokio::test]
async fn unlink_rejects_account_of_other_provider() {
    use super::CliError;
    use lumen_tv::db::Db;
    use lumen_tv::model::ProviderKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, format!("data_dir = {data_dir:?}\n")).expect("write config");

    let db_path = data_dir.join("lumen.db");
    let db = Db::open(&db_path).await.expect("open db");
    db.migrate().await.expect("migrate");
    let insert = |provider: &'static str, email: &'static str| {
        let db = &db;
        async move {
            sqlx::query("INSERT INTO accounts (provider, email, created_at) VALUES (?, ?, 0)")
                .bind(provider)
                .bind(email)
                .execute(db.pool())
                .await
                .expect("insert account")
                .last_insert_rowid()
        }
    };
    let google_id = insert("google", "g@example.com").await;
    let amazon_id = insert("amazon", "a@example.com").await;
    db.close().await;

    // Each provider's unlink must refuse the other provider's account.
    for (provider, other_id) in [
        (ProviderKind::Google, amazon_id),
        (ProviderKind::Amazon, google_id),
    ] {
        let err = super::shared::unlink(&config_path, provider, other_id)
            .await
            .expect_err("unlink must refuse the other provider's account");
        assert!(matches!(
            err.downcast_ref::<CliError>(),
            Some(CliError::BadRequest(_))
        ));
    }

    let db = Db::open_existing(&db_path).await.expect("reopen db");
    assert!(
        db.get_account(google_id)
            .await
            .expect("get google")
            .is_some()
    );
    assert!(
        db.get_account(amazon_id)
            .await
            .expect("get amazon")
            .is_some()
    );
    db.close().await;
}
