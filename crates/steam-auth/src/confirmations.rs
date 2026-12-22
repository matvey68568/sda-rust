//! Port of `Confirmation.cs` and the confirmation related methods of
//! `SteamGuardAccount.cs`: fetching, accepting and denying mobile
//! confirmations.

use crate::error::{Error, Result};
use crate::guard::SteamGuardAccount;
use crate::util::{de_u64_lenient, de_u64_lenient as de_creator_lenient};
use crate::web::{self, MOBILE_APP_USER_AGENT};
use reqwest::header::{CONTENT_TYPE, COOKIE, ORIGIN, USER_AGENT};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

pub const COMMUNITY_BASE: &str = "https://steamcommunity.com";

/// `Confirmation.EMobileConfirmationType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfirmationType {
    #[default]
    Invalid,
    Test,
    Trade,
    MarketListing,
    FeatureOptOut,
    PhoneNumberChange,
    AccountRecovery,
}

impl ConfirmationType {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfirmationType::Invalid => "Invalid",
            ConfirmationType::Test => "Test",
            ConfirmationType::Trade => "Trade",
            ConfirmationType::MarketListing => "MarketListing",
            ConfirmationType::FeatureOptOut => "FeatureOptOut",
            ConfirmationType::PhoneNumberChange => "PhoneNumberChange",
            ConfirmationType::AccountRecovery => "AccountRecovery",
        }
    }

    fn from_str_lenient(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "test" => ConfirmationType::Test,
            "trade" => ConfirmationType::Trade,
            "marketlisting" | "market_listing" => ConfirmationType::MarketListing,
            "featureoptout" => ConfirmationType::FeatureOptOut,
            "phonenumberchange" => ConfirmationType::PhoneNumberChange,
            "accountrecovery" => ConfirmationType::AccountRecovery,
            _ => ConfirmationType::Invalid,
        }
    }

    fn from_i64(v: i64) -> Self {
        match v {
            1 => ConfirmationType::Test,
            2 => ConfirmationType::Trade,
            3 => ConfirmationType::MarketListing,
            4 => ConfirmationType::FeatureOptOut,
            5 => ConfirmationType::PhoneNumberChange,
            6 => ConfirmationType::AccountRecovery,
            _ => ConfirmationType::Invalid,
        }
    }
}

impl Serialize for ConfirmationType {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ConfirmationType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(match value {
            serde_json::Value::String(s) => ConfirmationType::from_str_lenient(&s),
            serde_json::Value::Number(n) => {
                ConfirmationType::from_i64(n.as_i64().unwrap_or(0))
            }
            _ => ConfirmationType::Invalid,
        })
    }
}

/// A single pending confirmation returned by `mobileconf/getlist`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Confirmation {
    #[serde(deserialize_with = "de_u64_lenient")]
    pub id: u64,

    /// The C# class calls this `Key`; Steam's JSON calls it `nonce`.
    #[serde(rename = "nonce", deserialize_with = "de_u64_lenient")]
    pub nonce: u64,

    #[serde(rename = "creator_id", deserialize_with = "de_creator_lenient")]
    pub creator_id: u64,

    #[serde(default)]
    pub headline: String,

    #[serde(default)]
    pub summary: Vec<String>,

    #[serde(default)]
    pub accept: String,

    #[serde(default)]
    pub cancel: String,

    #[serde(default)]
    pub icon: String,

    #[serde(rename = "type", default)]
    pub conf_type: ConfirmationType,
}

impl Confirmation {
    pub fn is_trade(&self) -> bool {
        self.conf_type == ConfirmationType::Trade
    }

    pub fn is_market_listing(&self) -> bool {
        self.conf_type == ConfirmationType::MarketListing
    }
}

#[derive(Debug, Deserialize)]
struct ConfirmationsResponse {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    needauth: bool,
    #[serde(rename = "conf", default)]
    confirmations: Option<Vec<Confirmation>>,
}

#[derive(Debug, Deserialize)]
struct SendConfirmationResponse {
    #[serde(default)]
    success: bool,
}

impl SteamGuardAccount {
    /// Builds the `mobileconf/getlist` URL with all signature parameters.
    pub fn generate_confirmation_url(&self, tag: &str) -> Result<String> {
        let mut url = Url::parse(&format!("{COMMUNITY_BASE}/mobileconf/getlist"))
            .map_err(|e| Error::Other(format!("invalid URL: {e}")))?;
        {
            let mut query = url.query_pairs_mut();
            for (key, value) in self.confirmation_query_params(tag)? {
                query.append_pair(key, &value);
            }
        }
        Ok(url.into())
    }

    fn confirmation_cookie(&self) -> Result<String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::Unauthorized("No session for this account".into()))?;
        if session.access_token.as_deref().unwrap_or("").is_empty() {
            return Err(Error::Unauthorized("Access token is empty".into()));
        }
        Ok(session.cookie_header())
    }

    /// Fetches pending confirmations.
    pub fn fetch_confirmations(&self) -> Result<Vec<Confirmation>> {
        let url = self.generate_confirmation_url("conf")?;
        let cookie = self.confirmation_cookie()?;
        let response = web::get_text(&url, Some(&cookie))?;
        self.parse_confirmations_response(&response)
    }

    fn parse_confirmations_response(&self, response: &str) -> Result<Vec<Confirmation>> {
        let parsed: ConfirmationsResponse = serde_json::from_str(response)
            .map_err(|e| Error::Confirmation(format!("invalid confirmation response: {e}")))?;

        if !parsed.success {
            return Err(Error::Confirmation(
                parsed
                    .message
                    .unwrap_or_else(|| "Confirmation request failed".into()),
            ));
        }
        if parsed.needauth {
            return Err(Error::Unauthorized("Needs Authentication".into()));
        }
        Ok(parsed.confirmations.unwrap_or_default())
    }

    /// Accepts one confirmation (`op=allow`).
    pub fn accept_confirmation(&self, conf: &Confirmation) -> Result<bool> {
        self.send_confirmation_ajax(conf, "allow")
    }

    /// Denies one confirmation (`op=cancel`).
    pub fn deny_confirmation(&self, conf: &Confirmation) -> Result<bool> {
        self.send_confirmation_ajax(conf, "cancel")
    }

    /// Accepts several confirmations in one request (`multiajaxop`).
    pub fn accept_multiple_confirmations(&self, confs: &[Confirmation]) -> Result<bool> {
        self.send_multi_confirmation_ajax(confs, "allow")
    }

    /// Denies several confirmations in one request (`multiajaxop`).
    pub fn deny_multiple_confirmations(&self, confs: &[Confirmation]) -> Result<bool> {
        self.send_multi_confirmation_ajax(confs, "cancel")
    }

    fn send_confirmation_ajax(&self, conf: &Confirmation, op: &str) -> Result<bool> {
        // The `tag` differs from `op` since Steam updated the endpoints.
        let tag = if op == "allow" { "accept" } else { "reject" };
        let params = self.confirmation_query_params(tag)?;
        let cookie = self.confirmation_cookie()?;

        let mut url = Url::parse(&format!("{COMMUNITY_BASE}/mobileconf/ajaxop"))
            .map_err(|e| Error::Other(format!("invalid URL: {e}")))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("op", op);
            for (key, value) in &params {
                query.append_pair(key, value);
            }
            query.append_pair("cid", &conf.id.to_string());
            query.append_pair("ck", &conf.nonce.to_string());
        }

        let response = web::get_text(url.as_str(), Some(&cookie))?;
        if response.trim().is_empty() {
            return Ok(false);
        }
        let parsed: SendConfirmationResponse = serde_json::from_str(&response)
            .map_err(|e| Error::Confirmation(format!("invalid ajaxop response: {e}")))?;
        Ok(parsed.success)
    }

    fn send_multi_confirmation_ajax(&self, confs: &[Confirmation], op: &str) -> Result<bool> {
        let tag = if op == "allow" { "accept" } else { "reject" };
        let params = self.confirmation_query_params(tag)?;
        let cookie = self.confirmation_cookie()?;

        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("op", op);
        for (key, value) in &params {
            serializer.append_pair(key, value);
        }
        for conf in confs {
            serializer.append_pair("cid[]", &conf.id.to_string());
            serializer.append_pair("ck[]", &conf.nonce.to_string());
        }
        let body = serializer.finish();

        let response = web::http()
            .post(format!("{COMMUNITY_BASE}/mobileconf/multiajaxop"))
            .header(USER_AGENT, MOBILE_APP_USER_AGENT)
            .header(ORIGIN, COMMUNITY_BASE)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded; charset=UTF-8")
            .header(COOKIE, cookie)
            .body(body)
            .send()?;

        let status = response.status();
        let text = response.text()?;
        if !status.is_success() {
            return Err(Error::Confirmation(format!(
                "multiajaxop failed with HTTP {}: {}",
                status.as_u16(),
                text.chars().take(200).collect::<String>()
            )));
        }
        if text.trim().is_empty() {
            return Ok(false);
        }
        let parsed: SendConfirmationResponse = serde_json::from_str(&text)
            .map_err(|e| Error::Confirmation(format!("invalid multiajaxop response: {e}")))?;
        Ok(parsed.success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_confirmation_list_with_string_and_number_ids() {
        let json = r#"{
            "success": true,
            "needauth": false,
            "conf": [
                {
                    "id": "1234567890123456789",
                    "nonce": "9876543210987654321",
                    "creator_id": "76561198000000000",
                    "headline": "Trade with someone",
                    "summary": ["Item A", "Item B"],
                    "accept": "Accept",
                    "cancel": "Cancel",
                    "icon": "https://example.invalid/icon.jpg",
                    "type": "Trade"
                },
                {
                    "id": 42,
                    "nonce": 43,
                    "creator_id": 44,
                    "headline": "Sell item",
                    "summary": [],
                    "accept": "Accept",
                    "cancel": "Cancel",
                    "type": "MarketListing"
                }
            ]
        }"#;
        let parsed: ConfirmationsResponse = serde_json::from_str(json).unwrap();
        assert!(parsed.success);
        let confs = parsed.confirmations.unwrap();
        assert_eq!(confs.len(), 2);
        assert_eq!(confs[0].id, 1234567890123456789);
        assert_eq!(confs[0].nonce, 9876543210987654321);
        assert_eq!(confs[0].creator_id, 76561198000000000);
        assert!(confs[0].is_trade());
        assert_eq!(confs[0].summary, vec!["Item A", "Item B"]);
        assert_eq!(confs[1].id, 42);
        assert!(confs[1].is_market_listing());
        assert_eq!(confs[1].conf_type.as_str(), "MarketListing");
    }

    #[test]
    fn confirmation_type_roundtrip() {
        for t in [
            ConfirmationType::Invalid,
            ConfirmationType::Test,
            ConfirmationType::Trade,
            ConfirmationType::MarketListing,
            ConfirmationType::FeatureOptOut,
            ConfirmationType::PhoneNumberChange,
            ConfirmationType::AccountRecovery,
        ] {
            let json = serde_json::to_string(&t).unwrap();
            let back: ConfirmationType = serde_json::from_str(&json).unwrap();
            assert_eq!(t, back);
        }
        let from_unknown: ConfirmationType = serde_json::from_str("\"Whatever\"").unwrap();
        assert_eq!(from_unknown, ConfirmationType::Invalid);
    }

    #[test]
    fn build_confirmation_url_contains_signature_params() {
        // Avoid hitting Steam's time API from a unit test.
        crate::time::set_steam_time_offset(0);
        let account = SteamGuardAccount {
            identity_secret: Some("cnVubmluZy1pZGVudGl0eS1zZWNyZXQtdGVzdA==".into()),
            device_id: Some("android:test-device".into()),
            session: Some(crate::session::SessionData {
                steam_id: 76561198000000000,
                access_token: Some("ACCESS".into()),
                refresh_token: Some("REFRESH".into()),
                session_id: Some("00112233445566778899AABBCCDDEEFF".into()),
            }),
            ..Default::default()
        };
        let url = account.generate_confirmation_url("conf").unwrap();
        assert!(url.starts_with("https://steamcommunity.com/mobileconf/getlist?"));
        assert!(url.contains("p=android%3Atest-device"));
        assert!(url.contains("a=76561198000000000"));
        assert!(url.contains("m=react"));
        assert!(url.contains("tag=conf"));
        assert!(url.contains("&t="));
        assert!(url.contains("&k="));
    }

    #[test]
    fn error_responses_are_reported() {
        let account = SteamGuardAccount::default();
        let err = account
            .parse_confirmations_response(r#"{"success":false,"message":"Invalid authenticator","needauth":false}"#)
            .unwrap_err();
        assert!(matches!(err, Error::Confirmation(ref m) if m == "Invalid authenticator"));

        let err = account
            .parse_confirmations_response(r#"{"success":true,"needauth":true}"#)
            .unwrap_err();
        assert!(matches!(err, Error::Unauthorized(_)));
    }
}
