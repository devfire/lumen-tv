//! Photo providers. One concrete implementation per source; linking flows stay
//! provider-specific, while synced items land in the shared `media_items`
//! table keyed by `(provider, provider_key)`.
//!
//! No registry/factory: with a single provider (Google) a direct type is
//! simpler. The `PhotoProvider` trait arrives with the Google implementation
//! in Step 3, shaped by its real sync/fetch signatures.

pub mod google;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Google,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
        }
    }
}
