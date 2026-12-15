//! Askama template structs, page view models, and query-string structs.

use askama::Template;
use serde::Deserialize;

#[derive(Template)]
#[template(path = "disabled.html")]
pub(super) struct DisabledTemplate;

#[derive(Template)]
#[template(path = "login.html")]
pub(super) struct LoginTemplate<'a> {
    pub(super) notice: Option<&'a str>,
    pub(super) error: Option<&'a str>,
    pub(super) next_path: Option<&'a str>,
}

pub(super) struct AccountView {
    pub(super) id: i64,
    pub(super) email: String,
    pub(super) provider: &'static str,
    pub(super) status_label: &'static str,
    pub(super) status_class: &'static str,
    pub(super) sync_status: String,
    pub(super) item_count: i64,
    pub(super) last_sync_label: Option<String>,
    pub(super) last_error: Option<String>,
}

pub(super) struct DeviceView {
    pub(super) id: i64,
    pub(super) name: String,
    pub(super) account_count: i64,
    pub(super) last_seen_label: Option<String>,
}

pub(super) struct TransferLogEntryView {
    pub(super) seq: u64,
    pub(super) timestamp_ms: i64,
    pub(super) time_label: String,
    pub(super) device_id: i64,
    pub(super) device_name: String,
    pub(super) media_id: i64,
    pub(super) size_bucket: &'static str,
    pub(super) cache_status: &'static str,
    pub(super) cache_class: &'static str,
    pub(super) size_human: String,
    pub(super) speed_human: String,
    pub(super) duration_human: String,
    pub(super) completed: bool,
}

#[derive(Template)]
#[template(path = "status.html")]
pub(super) struct StatusTemplate<'a> {
    pub(super) csrf_token: &'a str,
    pub(super) notice: Option<&'a str>,
    pub(super) warning: Option<&'a str>,
    pub(super) total_media_items: i64,
    pub(super) cache_entries: i64,
    pub(super) cache_size_human: String,
    pub(super) sync_available: bool,
    pub(super) accounts: Vec<AccountView>,
    pub(super) devices: Vec<DeviceView>,
    pub(super) transfer_entries: Vec<TransferLogEntryView>,
    pub(super) transfer_latest_seq: u64,
    pub(super) transfer_total_served: u64,
    pub(super) transfer_window_bytes_human: String,
    pub(super) transfer_avg_speed_human: String,
}

#[derive(Template)]
#[template(path = "link.html")]
pub(super) struct LinkTemplate<'a> {
    pub(super) csrf_token: &'a str,
    pub(super) error: Option<&'a str>,
    pub(super) amazon_error: Option<&'a str>,
    pub(super) linker_available: bool,
    pub(super) paired_device_count: usize,
}

pub(super) struct DeviceAccountOption {
    pub(super) id: i64,
    pub(super) email: String,
    pub(super) provider: &'static str,
    pub(super) linked: bool,
}

#[derive(Template)]
#[template(path = "device_accounts.html")]
pub(super) struct DeviceAccountsTemplate<'a> {
    pub(super) csrf_token: &'a str,
    pub(super) error: Option<&'a str>,
    pub(super) device_id: i64,
    pub(super) device_name: String,
    pub(super) accounts: Vec<DeviceAccountOption>,
}

pub(super) struct PairAccountOption {
    pub(super) id: i64,
    pub(super) email: String,
    pub(super) provider: &'static str,
}

#[derive(Template)]
#[template(path = "pair.html")]
pub(super) struct PairTemplate<'a> {
    pub(super) csrf_token: &'a str,
    pub(super) error: Option<&'a str>,
    pub(super) prefill_code: String,
    pub(super) device_name: String,
    pub(super) accounts: Vec<PairAccountOption>,
}

pub(super) struct ResyncIntervalOptionView {
    pub(super) value: String,
    pub(super) label: String,
    pub(super) selected: bool,
}

pub(super) struct SettingsAccountView {
    pub(super) id: i64,
    pub(super) email: String,
    pub(super) provider: &'static str,
    pub(super) effective_label: String,
    pub(super) last_sync_label: Option<String>,
    pub(super) next_due_label: String,
    pub(super) options: Vec<ResyncIntervalOptionView>,
}

#[derive(Template)]
#[template(path = "settings.html")]
pub(super) struct SettingsTemplate<'a> {
    pub(super) csrf_token: &'a str,
    pub(super) notice: Option<&'a str>,
    pub(super) warning: Option<&'a str>,
    pub(super) default_interval_label: String,
    pub(super) accounts: Vec<SettingsAccountView>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct LoginQuery {
    pub(super) next: Option<String>,
    pub(super) msg: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct StatusQuery {
    pub(super) msg: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PairQuery {
    pub(super) code: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct SettingsQuery {
    pub(super) msg: Option<String>,
}
