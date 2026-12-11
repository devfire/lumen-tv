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
}
