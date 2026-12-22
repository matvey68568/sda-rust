//! Port of `SteamGuardAccount.cs`. This is the data stored in a `.maFile`
//! plus the Steam Guard code generator, the confirmation hash generator and
//! the "remove authenticator" API call.

use crate::error::{Error, Result};
use crate::session::SessionData;
use crate::time;
use crate::util::{de_i32_lenient, de_i64_lenient};
use crate::web;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// Alphabet used by Steam Guard codes (base 26).
pub const STEAM_GUARD_CODE_CHARSET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

pub const REMOVE_AUTHENTICATOR_URL: &str =
    "https://api.steampowered.com/ITwoFactorService/RemoveAuthenticator/v1";

/// A mobile authenticator account, serialized to `<steamid>.maFile`.
/// Field names match the C# `JsonProperty` attributes exactly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SteamGuardAccount {
    #[serde(rename = "shared_secret", default)]
    pub shared_secret: Option<String>,

    #[serde(rename = "serial_number", default)]
    pub serial_number: Option<String>,

    #[serde(rename = "revocation_code", default)]
    pub revocation_code: Option<String>,

    #[serde(rename = "uri", default)]
    pub uri: Option<String>,

    #[serde(rename = "server_time", default, deserialize_with = "de_i64_lenient")]
    pub server_time: i64,

    #[serde(rename = "account_name", default)]
    pub account_name: Option<String>,

    #[serde(rename = "token_gid", default)]
    pub token_gid: Option<String>,

    #[serde(rename = "identity_secret", default)]
    pub identity_secret: Option<String>,

    #[serde(rename = "secret_1", default)]
    pub secret_1: Option<String>,

    #[serde(rename = "status", default, deserialize_with = "de_i32_lenient")]
    pub status: i32,

    #[serde(rename = "device_id", default)]
    pub device_id: Option<String>,

    #[serde(rename = "phone_number_hint", default)]
    pub phone_number_hint: Option<String>,

    #[serde(rename = "confirm_type", default, deserialize_with = "de_i32_lenient")]
    pub confirm_type: i32,

    /// Set to true if the authenticator has actually been applied to the account.
    #[serde(rename = "fully_enrolled", default)]
    pub fully_enrolled: bool,

    #[serde(rename = "Session", default)]
    pub session: Option<SessionData>,
}

impl SteamGuardAccount {
    pub fn account_name_str(&self) -> &str {
        self.account_name.as_deref().unwrap_or("")
    }

    /// Steam Guard code for the current Steam time.
    pub fn generate_steam_guard_code(&self) -> String {
        self.generate_steam_guard_code_for_time(time::get_steam_time())
    }

    /// Steam Guard code for a specific unix timestamp (seconds).
    pub fn generate_steam_guard_code_for_time(&self, time: i64) -> String {
        match &self.shared_secret {
            Some(secret) if !secret.is_empty() => {
                generate_code(secret, time).unwrap_or_default()
            }
            _ => String::new(),
        }
    }

    /// Base64 HMAC-SHA1 of `time || tag` keyed with the identity secret.
    /// This is the `k` parameter of the mobile confirmation endpoints.
    pub fn generate_confirmation_hash_for_time(&self, time: i64, tag: &str) -> Result<String> {
        let identity_secret = self
            .identity_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidInput("Identity secret is not present".into()))?;
        generate_confirmation_hash(identity_secret, time, Some(tag))
    }

    /// Query parameters shared by every mobile confirmation request.
    pub fn confirmation_query_params(&self, tag: &str) -> Result<Vec<(&'static str, String)>> {
        let device_id = self
            .device_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidInput("Device ID is not present".into()))?;
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::Unauthorized("No session for this account".into()))?;

        let time = time::get_steam_time();
        let hash = self.generate_confirmation_hash_for_time(time, tag)?;

        Ok(vec![
            ("p", device_id.to_string()),
            ("a", session.steam_id.to_string()),
            ("k", hash),
            ("t", time.to_string()),
            ("m", "react".to_string()),
            ("tag", tag.to_string()),
        ])
    }

    /// Removes Steam Guard from the account.
    ///
    /// `scheme`: 1 = return to email codes, 2 = remove completely.
    pub fn deactivate_authenticator(&self, scheme: i32) -> Result<bool> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::Unauthorized("No session for this account".into()))?;
        let access_token = session
            .access_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Unauthorized("Access token is empty".into()))?;

        let url = format!("{REMOVE_AUTHENTICATOR_URL}?access_token={access_token}");
        let form = [
            (
                "revocation_code",
                self.revocation_code.clone().unwrap_or_default(),
            ),
            ("revocation_reason", "1".to_string()),
            ("steamguard_scheme", scheme.to_string()),
        ];
        let body = web::post_form_json(&url, &form, None)?;
        let success = body
            .pointer("/response/success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(success)
    }
}

/// Generates a Steam Guard code from a base64 shared secret and unix time.
pub fn generate_code(shared_secret_b64: &str, time: i64) -> Result<String> {
    let secret = decode_base64_field(shared_secret_b64, "shared secret")?;
    let counter = (time / 30) as u64;
    let mut time_array = [0u8; 8];
    time_array.copy_from_slice(&counter.to_be_bytes());

    let hashed = hmac_sha1(&secret, &time_array);

    // Dynamic truncation: low nibble of byte 19 selects a 4-byte window,
    // then the value is expressed in base 26 using Steam's alphabet.
    let b = (hashed[19] & 0x0F) as usize;
    let mut code_point: u32 = ((hashed[b] & 0x7F) as u32) << 24
        | (hashed[b + 1] as u32) << 16
        | (hashed[b + 2] as u32) << 8
        | (hashed[b + 3] as u32);

    let mut code = String::with_capacity(5);
    for _ in 0..5 {
        code.push(STEAM_GUARD_CODE_CHARSET[(code_point % 26) as usize] as char);
        code_point /= 26;
    }
    Ok(code)
}

/// Generates the base64 confirmation key (`k` parameter) for a timestamp and
/// tag, exactly like `_generateConfirmationHashForTime` in the C# library.
pub fn generate_confirmation_hash(
    identity_secret_b64: &str,
    time: i64,
    tag: Option<&str>,
) -> Result<String> {
    let key = decode_base64_field(identity_secret_b64, "identity secret")?;
    let tag_bytes = tag.map(|t| t.as_bytes()).unwrap_or(&[]);
    let tag_len = tag_bytes.len().min(32);

    let mut data = Vec::with_capacity(8 + tag_len);
    data.extend_from_slice(&(time as u64).to_be_bytes());
    data.extend_from_slice(&tag_bytes[..tag_len]);

    let hashed = hmac_sha1(&key, &data);
    Ok(STANDARD.encode(hashed))
}

/// Generates a random device id in the same format as SteamAuth:
/// `android:<uuid4>`.
pub fn generate_device_id() -> String {
    format!("android:{}", uuid::Uuid::new_v4())
}

fn decode_base64_field(value: &str, name: &str) -> Result<Vec<u8>> {
    let cleaned = value.trim();
    STANDARD
        .decode(cleaned)
        .map_err(|e| Error::InvalidInput(format!("invalid base64 in {name}: {e}")))
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors generated with the npm `steam-totp` package.
    const SECRET: &str = "Y25WdWJtbHVaeTF6WldOeVpYUXRabTl5TFhSbGMzUT0=";
    const IDENTITY: &str = "cnVubmluZy1pZGVudGl0eS1zZWNyZXQtdGVzdA==";

    #[test]
    fn guard_code_matches_reference_implementation() {
        assert_eq!(generate_code(SECRET, 1_700_000_000).unwrap(), "MQG8X");
        assert_eq!(generate_code(SECRET, 1_234_567_890).unwrap(), "NXXKF");
        assert_eq!(generate_code(SECRET, 1_600_000_000).unwrap(), "3H5GG");
        assert_eq!(generate_code(SECRET, 1_750_000_000).unwrap(), "H6GB3");
    }

    #[test]
    fn account_code_generation() {
        let account = SteamGuardAccount {
            shared_secret: Some(SECRET.to_string()),
            ..Default::default()
        };
        assert_eq!(
            account.generate_steam_guard_code_for_time(1_700_000_000),
            "MQG8X"
        );
        let empty = SteamGuardAccount::default();
        assert_eq!(empty.generate_steam_guard_code_for_time(1_700_000_000), "");
    }

    #[test]
    fn confirmation_hash_matches_reference_implementation() {
        assert_eq!(
            generate_confirmation_hash(IDENTITY, 1_700_000_000, Some("conf")).unwrap(),
            "XqKGOMseQUVnVS7gX+4C84qcZSk="
        );
        assert_eq!(
            generate_confirmation_hash(IDENTITY, 1_700_000_000, Some("accept")).unwrap(),
            "zqT2XIBOTPKiQS6i5xaa0idMZF8="
        );
        assert_eq!(
            generate_confirmation_hash(IDENTITY, 1_234_567_890, Some("reject")).unwrap(),
            "8c6XsQedq3RGVz6H1O7h/UY3axE="
        );
    }

    #[test]
    fn confirmation_hash_truncates_long_tags() {
        let long_tag = "x".repeat(64);
        let truncated = "x".repeat(32);
        assert_eq!(
            generate_confirmation_hash(IDENTITY, 1_700_000_000, Some(&long_tag)).unwrap(),
            generate_confirmation_hash(IDENTITY, 1_700_000_000, Some(&truncated)).unwrap()
        );
    }

    #[test]
    fn device_id_format() {
        let id = generate_device_id();
        assert!(id.starts_with("android:"));
        assert_eq!(id.len(), "android:".len() + 36);
    }

    #[test]
    fn mafile_json_uses_csharp_property_names() {
        let json = r#"{
            "shared_secret": "c2VjcmV0",
            "serial_number": "12345",
            "revocation_code": "R12345",
            "uri": "otpauth://totp/Steam:user?secret=c2VjcmV0&issuer=Steam",
            "server_time": 1700000000,
            "account_name": "user",
            "token_gid": "abcdef",
            "identity_secret": "aWRlbnRpdHk=",
            "secret_1": "c2VjcmV0MQ==",
            "status": 1,
            "device_id": "android:5c9df5a2-d7de-1e2c-8fc8-766523ca130f",
            "phone_number_hint": "***45",
            "confirm_type": 0,
            "fully_enrolled": true,
            "Session": {
                "SteamID": 76561198000000000,
                "AccessToken": "aaa.bbb.ccc",
                "RefreshToken": "ddd.eee.fff"
            }
        }"#;
        let acc: SteamGuardAccount = serde_json::from_str(json).unwrap();
        assert_eq!(acc.account_name_str(), "user");
        assert_eq!(acc.server_time, 1_700_000_000);
        assert!(acc.fully_enrolled);
        assert_eq!(acc.session.as_ref().unwrap().steam_id, 76561198000000000);

        let out = serde_json::to_value(&acc).unwrap();
        assert_eq!(out["shared_secret"], "c2VjcmV0");
        assert_eq!(out["Session"]["SteamID"], 76561198000000000u64);
        assert!(out.get("account_name").is_some());
    }
}
