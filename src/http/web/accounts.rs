//! Linked accounts as the admin pages name, list and select them.

use std::collections::HashSet;

use crate::db::Db;
use crate::error::AppResult;

use super::templates::AccountOption;

/// How an account is shown in the admin UI.
pub(super) fn account_label(id: i64, email: Option<String>) -> String {
    email.unwrap_or_else(|| format!("account #{id}"))
}

/// Every linked account as a form checkbox. `linked` marks those `device_id`
/// can see; without a device none are marked.
pub(super) async fn load_account_options(
    db: &Db,
    device_id: Option<i64>,
) -> AppResult<Vec<AccountOption>> {
    let accounts = db.list_accounts().await?;
    let linked_ids: HashSet<i64> = match device_id {
        Some(id) => db
            .device_accounts(id)
            .await?
            .into_iter()
            .map(|a| a.id)
            .collect(),
        None => HashSet::new(),
    };
    Ok(accounts
        .into_iter()
        .map(|a| AccountOption {
            id: a.id,
            email: account_label(a.id, a.email),
            provider: a.provider.as_str(),
            linked: linked_ids.contains(&a.id),
        })
        .collect())
}

/// Parse submitted `account_id` values, each of which must be one of
/// `options`. The error is the message to show the admin.
pub(super) fn parse_account_selection(
    raw_ids: &[String],
    options: &[AccountOption],
) -> Result<Vec<i64>, &'static str> {
    raw_ids
        .iter()
        .map(|raw| {
            let id: i64 = raw
                .trim()
                .parse()
                .map_err(|_| "Invalid account selection.")?;
            if !options.iter().any(|option| option.id == id) {
                return Err("Selected account does not exist.");
            }
            Ok(id)
        })
        .collect()
}
