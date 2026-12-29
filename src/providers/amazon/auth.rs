//! Amazon Photos cookie credentials, regional domain allowlist, and
//! secret-safe serialization for encrypted storage in `accounts.secret_enc`.
//!
//! Security model (cookies and TLD are user-pasted, untrusted input):
//! - Only a closed allowlist of official Amazon Photos TLDs ([`AmazonRegion`])
//!   is accepted so user-supplied cookie/TLD input can never steer outbound
//!   requests to arbitrary hosts (SSRF).
//! - Cookie names and values are strictly validated (printable ASCII without
//!   `;` or control characters) to prevent HTTP header injection.
//! - Secret cookie values live in [`SecretText`] and are redacted in `Debug`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::SecretText;

/// Maximum accepted raw cookie input length (16 KiB).
pub const MAX_COOKIES_INPUT_BYTES: usize = 16 * 1024;
/// Maximum accepted single cookie value length (2 KiB).
const MAX_COOKIE_VALUE_LEN: usize = 2048;
/// Maximum JSON map entries inspected when parsing cookie JSON.
const MAX_COOKIE_MAP_ENTRIES: usize = 128;

/// Closed allowlist of Amazon Photos regional domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AmazonRegion {
    #[serde(rename = "com")]
    Com,
    #[serde(rename = "ca")]
    Ca,
    #[serde(rename = "co.uk")]
    CoUk,
    #[serde(rename = "de")]
    De,
    #[serde(rename = "fr")]
    Fr,
    #[serde(rename = "it")]
    It,
    #[serde(rename = "es")]
    Es,
    #[serde(rename = "co.jp")]
    CoJp,
    #[serde(rename = "com.au")]
    ComAu,
}

impl AmazonRegion {
    pub fn as_tld(self) -> &'static str {
        match self {
            Self::Com => "com",
            Self::Ca => "ca",
            Self::CoUk => "co.uk",
            Self::De => "de",
            Self::Fr => "fr",
            Self::It => "it",
            Self::Es => "es",
            Self::CoJp => "co.jp",
            Self::ComAu => "com.au",
        }
    }

    pub fn base_url(self) -> String {
        format!("https://www.amazon.{}", self.as_tld())
    }

    /// Wire cookie names `(ubid_name, at_name)` for this Amazon region.
    pub fn cookie_names(self) -> (&'static str, &'static str) {
        match self {
            Self::Com => ("ubid-main", "at-main"),
            Self::Ca => ("ubid-acbca", "at-acbca"),
            Self::CoUk => ("ubid-acbuk", "at-acbuk"),
            Self::De => ("ubid-acbde", "at-acbde"),
            Self::Fr => ("ubid-acbfr", "at-acbfr"),
            Self::It => ("ubid-acbit", "at-acbit"),
            Self::Es => ("ubid-acbes", "at-acbes"),
            Self::CoJp => ("ubid-acbjp", "at-acbjp"),
            Self::ComAu => ("ubid-acbau", "at-acbau"),
        }
    }

    /// Regional `cdproxy` content-delivery host for node image downloads
    /// (NA / EU / FE routing, matching `trevorhobenshield/amazon_photos`).
    pub fn cdproxy_base_url(self) -> &'static str {
        match self {
            Self::Com | Self::Ca => "https://content-na.drive.amazonaws.com/cdproxy",
            Self::CoUk | Self::De | Self::Fr | Self::It | Self::Es => {
                "https://content-eu.drive.amazonaws.com/cdproxy"
            }
            Self::CoJp | Self::ComAu => "https://content-fe.drive.amazonaws.com/cdproxy",
        }
    }

    pub fn parse_tld(raw: &str) -> Option<Self> {
        let normalized = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        match normalized.as_str() {
            "com" | "us" => Some(Self::Com),
            "ca" => Some(Self::Ca),
            "co.uk" | "uk" => Some(Self::CoUk),
            "de" => Some(Self::De),
            "fr" => Some(Self::Fr),
            "it" => Some(Self::It),
            "es" => Some(Self::Es),
            "co.jp" | "jp" => Some(Self::CoJp),
            "com.au" | "au" => Some(Self::ComAu),
            _ => None,
        }
    }

    /// Infer the region from an Amazon cookie suffix (`main`, `acbca`,
    /// `acbuk`, `acbde`, `acbfr`, `acbit`, `acbes`, `acbjp`, `acbau`).
    pub fn from_cookie_suffix(suffix: &str) -> Option<Self> {
        match suffix.to_ascii_lowercase().as_str() {
            "main" | "acbus" => Some(Self::Com),
            "acbca" => Some(Self::Ca),
            "acbuk" => Some(Self::CoUk),
            "acbde" => Some(Self::De),
            "acbfr" => Some(Self::Fr),
            "acbit" => Some(Self::It),
            "acbes" => Some(Self::Es),
            "acbjp" => Some(Self::CoJp),
            "acbau" => Some(Self::ComAu),
            _ => None,
        }
    }
}

/// Validated Amazon Photos session cookie set.
///
/// Fields are private so unvalidated cookie values cannot be constructed.
pub struct AmazonCookies {
    region: AmazonRegion,
    session_id: SecretText,
    ubid_name: String,
    ubid_value: SecretText,
    at_name: String,
    at_value: SecretText,
}

impl fmt::Debug for AmazonCookies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            region,
            session_id: _,
            ubid_name,
            ubid_value: _,
            at_name,
            at_value: _,
        } = self;
        f.debug_struct("AmazonCookies")
            .field("region", region)
            .field("session_id", &"<redacted>")
            .field("ubid_name", ubid_name)
            .field("ubid_value", &"<redacted>")
            .field("at_name", at_name)
            .field("at_value", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredAmazonCookies {
    region: AmazonRegion,
    session_id: String,
    ubid_name: String,
    ubid_value: String,
    at_name: String,
    at_value: String,
}

/// Why a set of Amazon cookies cannot be used.
#[derive(Debug, Error)]
pub enum CookieError {
    /// The cookies are missing, malformed or inconsistent.
    #[error("bad request: {0}")]
    Invalid(String),

    /// The stored form cannot be written or read back.
    #[error("internal error: {0}")]
    Storage(String),
}

fn validate_cookie_value(name: &str, value: &str) -> Result<(), CookieError> {
    if value.is_empty() || value.len() > MAX_COOKIE_VALUE_LEN {
        return Err(CookieError::Invalid(format!(
            "Amazon cookie {name:?} has invalid length"
        )));
    }
    if !value
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b';')
    {
        return Err(CookieError::Invalid(format!(
            "Amazon cookie {name:?} contains disallowed characters"
        )));
    }
    Ok(())
}

fn parse_raw_pairs(input: &str) -> Result<BTreeMap<String, String>, CookieError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CookieError::Invalid(
            "Amazon cookies input must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_COOKIES_INPUT_BYTES {
        return Err(CookieError::Invalid(format!(
            "Amazon cookies input exceeds {MAX_COOKIES_INPUT_BYTES} bytes"
        )));
    }

    if trimmed.starts_with('{') {
        let map: BTreeMap<String, String> = serde_json::from_str(trimmed).map_err(|_| {
            CookieError::Invalid("invalid JSON object for Amazon cookies".to_string())
        })?;
        if map.len() > MAX_COOKIE_MAP_ENTRIES {
            return Err(CookieError::Invalid(
                "Amazon cookies JSON has too many entries".to_string(),
            ));
        }
        return Ok(map);
    }

    // Accept standard `Cookie:` header syntax (`a=1; b=2`) or line-separated
    // `.env` style (`a=1\nb=2`), optionally prefixed with `Cookie:`.
    // When `;` is present we treat the input as a single HTTP header line so
    // embedded CR/LF characters cannot smuggle extra headers.
    let body = trimmed
        .strip_prefix("Cookie:")
        .or_else(|| trimmed.strip_prefix("cookie:"))
        .unwrap_or(trimmed);

    let mut pairs = BTreeMap::new();
    let segments: Vec<&str> = if body.contains(';') {
        if body.contains('\r') || body.contains('\n') {
            return Err(CookieError::Invalid(
                "Amazon Cookie header must not contain newline characters".to_string(),
            ));
        }
        body.split(';').collect()
    } else {
        body.lines().collect()
    };
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((k, v)) = segment.split_once('=') else {
            return Err(CookieError::Invalid(
                "malformed Amazon cookie entry (expected key=value)".to_string(),
            ));
        };
        let k = k.trim();
        let v = v.trim().trim_matches('"');
        if !k.is_empty() && pairs.len() < MAX_COOKIE_MAP_ENTRIES {
            pairs.insert(k.to_string(), v.to_string());
        }
    }
    Ok(pairs)
}

impl AmazonCookies {
    /// Parse and validate Amazon Photos cookies from either a browser `Cookie`
    /// header string, newline-separated `key=value` pairs, or a JSON object.
    pub fn parse(raw: &SecretText, explicit_tld: Option<&str>) -> Result<Self, CookieError> {
        let pairs = parse_raw_pairs(raw.expose())?;

        // Accept both hyphenated (`session-id`, `ubid-main`, `at-main`) and
        // underscore (`session_id`, `ubid_main`, `at_main`) keys as used in
        // `trevorhobenshield/amazon_photos`, normalizing wire names to hyphens.
        let session_id = pairs
            .get("session-id")
            .or_else(|| pairs.get("session_id"))
            .ok_or_else(|| {
                CookieError::Invalid("missing required Amazon cookie `session-id`".to_string())
            })?
            .clone();
        validate_cookie_value("session-id", &session_id)?;

        let (ubid_name, ubid_value, ubid_region) = pairs
            .iter()
            .find_map(|(k, v)| {
                let suffix = k
                    .strip_prefix("ubid-")
                    .or_else(|| k.strip_prefix("ubid_"))?;
                let region = AmazonRegion::from_cookie_suffix(suffix)?;
                Some((
                    format!("ubid-{}", suffix.to_ascii_lowercase()),
                    v.clone(),
                    region,
                ))
            })
            .ok_or_else(|| {
                CookieError::Invalid(
                    "missing required Amazon cookie `ubid-main` (or regional `ubid-acb*`)"
                        .to_string(),
                )
            })?;
        validate_cookie_value(&ubid_name, &ubid_value)?;

        let (at_name, at_value, at_region) = pairs
            .iter()
            .find_map(|(k, v)| {
                let suffix = k.strip_prefix("at-").or_else(|| k.strip_prefix("at_"))?;
                let region = AmazonRegion::from_cookie_suffix(suffix)?;
                Some((
                    format!("at-{}", suffix.to_ascii_lowercase()),
                    v.clone(),
                    region,
                ))
            })
            .ok_or_else(|| {
                CookieError::Invalid(
                    "missing required Amazon cookie `at-main` (or regional `at-acb*`)".to_string(),
                )
            })?;
        validate_cookie_value(&at_name, &at_value)?;

        if ubid_region != at_region {
            return Err(CookieError::Invalid(format!(
                "mismatched Amazon cookie regions: {ubid_name} vs {at_name}"
            )));
        }

        let region = match explicit_tld.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tld) => AmazonRegion::parse_tld(tld).ok_or_else(|| {
                CookieError::Invalid(format!(
                    "unsupported Amazon TLD {tld:?} (expected com, ca, co.uk, de, fr, it, es, co.jp, or com.au)"
                ))
            })?,
            None => at_region,
        };

        Ok(Self {
            region,
            session_id: SecretText::new(session_id),
            ubid_name,
            ubid_value: SecretText::new(ubid_value),
            at_name,
            at_value: SecretText::new(at_value),
        })
    }

    pub fn region(&self) -> AmazonRegion {
        self.region
    }

    pub fn session_id(&self) -> &SecretText {
        &self.session_id
    }

    /// Format the validated cookies as a single `Cookie` HTTP header value.
    pub fn to_cookie_header(&self) -> SecretText {
        SecretText::new(format!(
            "session-id={}; {}={}; {}={}",
            self.session_id.expose(),
            self.ubid_name,
            self.ubid_value.expose(),
            self.at_name,
            self.at_value.expose(),
        ))
    }

    /// Serialize into a JSON [`SecretText`] suitable for encrypted storage in
    /// `accounts.secret_enc`.
    pub fn to_storage_secret(&self) -> Result<SecretText, CookieError> {
        let wire = StoredAmazonCookies {
            region: self.region,
            session_id: self.session_id.expose().to_string(),
            ubid_name: self.ubid_name.clone(),
            ubid_value: self.ubid_value.expose().to_string(),
            at_name: self.at_name.clone(),
            at_value: self.at_value.expose().to_string(),
        };
        let json = serde_json::to_string(&wire)
            .map_err(|e| CookieError::Storage(format!("failed serializing Amazon cookies: {e}")))?;
        Ok(SecretText::new(json))
    }

    /// Deserialize and re-validate cookies decrypted from `accounts.secret_enc`.
    pub fn from_storage_secret(secret: &SecretText) -> Result<Self, CookieError> {
        if secret.expose().len() > MAX_COOKIES_INPUT_BYTES {
            return Err(CookieError::Storage(
                "stored Amazon cookies exceed size cap".to_string(),
            ));
        }
        let wire: StoredAmazonCookies = serde_json::from_str(secret.expose())
            .map_err(|_| CookieError::Storage("stored Amazon cookies are malformed".to_string()))?;
        validate_cookie_value("session-id", &wire.session_id)?;
        if !wire
            .ubid_name
            .strip_prefix("ubid-")
            .is_some_and(|s| AmazonRegion::from_cookie_suffix(s).is_some())
        {
            return Err(CookieError::Storage(
                "stored Amazon ubid cookie name is invalid".to_string(),
            ));
        }
        if !wire
            .at_name
            .strip_prefix("at-")
            .is_some_and(|s| AmazonRegion::from_cookie_suffix(s).is_some())
        {
            return Err(CookieError::Storage(
                "stored Amazon at cookie name is invalid".to_string(),
            ));
        }
        validate_cookie_value(&wire.ubid_name, &wire.ubid_value)?;
        validate_cookie_value(&wire.at_name, &wire.at_value)?;
        Ok(Self {
            region: wire.region,
            session_id: SecretText::new(wire.session_id),
            ubid_name: wire.ubid_name,
            ubid_value: SecretText::new(wire.ubid_value),
            at_name: wire.at_name,
            at_value: SecretText::new(wire.at_value),
        })
    }
}
