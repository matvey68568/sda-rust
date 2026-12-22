//! Port of `SessionData.cs`. The session stores the two JWTs returned by
//! Steam's modern login flow. Both are JWT strings whose payload contains an
//! `exp` claim (unix seconds), which is used to detect expiry without asking
//! Steam.

use crate::error::{Error, Result};
use crate::time::now_unix;
use crate::util::de_u64_lenient;
use crate::web;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};

const GENERATE_ACCESS_TOKEN_URL: &str =
    "https://api.steampowered.com/IAuthenticationService/GenerateAccessTokenForApp/v1/";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionData {
    #[serde(rename = "SteamID", default, deserialize_with = "de_u64_lenient")]
    pub steam_id: u64,
    #[serde(rename = "AccessToken", default)]
    pub access_token: Option<String>,
    #[serde(rename = "RefreshToken", default)]
    pub refresh_token: Option<String>,
    #[serde(rename = "SessionID", default)]
    pub session_id: Option<String>,
}

impl SessionData {
    /// Decodes the `exp` claim of a JWT. Returns `None` if the token is not a
    /// decodable JWT.
    pub fn token_expiration(token: &str) -> Option<i64> {
        let mut parts = token.split('.');
        let _header = parts.next()?;
        let payload = parts.next()?;
        // Convert base64url to standard base64 and pad it, like the C# code.
        let mut b64 = payload.replace('-', "+").replace('_', "/");
        while b64.len() % 4 != 0 {
            b64.push('=');
        }
        let bytes = STANDARD.decode(b64).ok()?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let exp = value.get("exp")?;
        exp.as_i64()
            .or_else(|| exp.as_f64().map(|f| f as i64))
            .or_else(|| exp.as_str().and_then(|s| s.parse().ok()))
    }

    pub fn access_token_expiration(&self) -> Option<i64> {
        self.access_token.as_deref().and_then(Self::token_expiration)
    }

    pub fn refresh_token_expiration(&self) -> Option<i64> {
        self.refresh_token.as_deref().and_then(Self::token_expiration)
    }

    /// True when the access token is missing or its `exp` claim is in the past.
    pub fn is_access_token_expired(&self) -> bool {
        match &self.access_token {
            None => true,
            Some(t) if t.is_empty() => true,
            Some(t) => match Self::token_expiration(t) {
                Some(exp) => now_unix() > exp,
                // A token we cannot decode is treated as expired so callers
                // refresh it instead of using something invalid.
                None => true,
            },
        }
    }

    /// True when the refresh token is missing or expired.
    pub fn is_refresh_token_expired(&self) -> bool {
        match &self.refresh_token {
            None => true,
            Some(t) if t.is_empty() => true,
            Some(t) => match Self::token_expiration(t) {
                Some(exp) => now_unix() > exp,
                None => true,
            },
        }
    }

    /// True if the refresh token expires within the next 24 hours.
    pub fn is_refresh_token_about_to_expire(&self) -> bool {
        if self.is_refresh_token_expired() {
            return true;
        }
        match self.refresh_token_expiration() {
            Some(exp) => now_unix() + 24 * 60 * 60 > exp,
            None => true,
        }
    }

    /// Refreshes the access token using the refresh token. With
    /// `allow_renewal` Steam may also return a new refresh token, which
    /// replaces the stored one — the caller must persist the maFile again.
    pub fn refresh_access_token(&mut self, allow_renewal: bool) -> Result<()> {
        let refresh_token = match &self.refresh_token {
            Some(t) if !t.is_empty() => t.clone(),
            _ => return Err(Error::Login("Refresh token is empty".into())),
        };
        if self.is_refresh_token_expired() {
            return Err(Error::SessionExpired("Refresh token is expired".into()));
        }

        let form = [
            ("refresh_token", refresh_token),
            ("steamid", self.steam_id.to_string()),
            (
                "renewal_type",
                if allow_renewal { "1" } else { "0" }.to_string(),
            ),
        ];
        let body = web::post_form_json(GENERATE_ACCESS_TOKEN_URL, &form, None)
            .map_err(|e| Error::Login(format!("Failed to refresh token: {e}")))?;

        let response = body
            .get("response")
            .ok_or_else(|| Error::Login("Failed to refresh token: missing response".into()))?;
        let access = response
            .get("access_token")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if access.is_empty() {
            return Err(Error::Login(
                "Failed to refresh token: empty access token".into(),
            ));
        }
        self.access_token = Some(access);

        if let Some(new_refresh) = response.get("refresh_token").and_then(|v| v.as_str()) {
            if !new_refresh.is_empty() {
                self.refresh_token = Some(new_refresh.to_string());
            }
        }
        Ok(())
    }

    /// The value of the `steamLoginSecure` cookie: `steamid%7C%7C<access token>`.
    pub fn steam_login_secure(&self) -> String {
        format!(
            "{}%7C%7C{}",
            self.steam_id,
            self.access_token.as_deref().unwrap_or_default()
        )
    }

    fn session_id_or_random(&self) -> String {
        match &self.session_id {
            Some(s) if !s.is_empty() => s.clone(),
            _ => generate_session_id(),
        }
    }

    /// Cookie header matching `SessionData.GetCookies()` in the C# library.
    pub fn cookie_header(&self) -> String {
        format!(
            "steamLoginSecure={}; sessionid={}; mobileClient=android; mobileClientVersion=777777 3.6.4",
            self.steam_login_secure(),
            self.session_id_or_random()
        )
    }

    /// Ensures a session id exists (generated on first call).
    pub fn ensure_session_id(&mut self) -> &str {
        if self.session_id.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
            self.session_id = Some(generate_session_id());
        }
        self.session_id.as_deref().unwrap_or_default()
    }
}

fn generate_session_id() -> String {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(32);
    for b in buf {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_jwt(exp: i64) -> String {
        let header = STANDARD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let payload = STANDARD.encode(format!(r#"{{"exp":{exp},"sub":"76561198000000000"}}"#));
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn decodes_jwt_expiration() {
        let token = fake_jwt(1_700_000_000);
        assert_eq!(SessionData::token_expiration(&token), Some(1_700_000_000));
        assert_eq!(SessionData::token_expiration("not-a-jwt"), None);
    }

    #[test]
    fn expiry_detection() {
        let mut s = SessionData::default();
        assert!(s.is_access_token_expired());
        assert!(s.is_refresh_token_expired());

        s.access_token = Some(fake_jwt(now_unix() + 3600));
        s.refresh_token = Some(fake_jwt(now_unix() + 86400 * 30));
        assert!(!s.is_access_token_expired());
        assert!(!s.is_refresh_token_expired());
        assert!(!s.is_refresh_token_about_to_expire());

        s.access_token = Some(fake_jwt(now_unix() - 10));
        assert!(s.is_access_token_expired());
    }

    #[test]
    fn cookie_header_matches_csharp() {
        let s = SessionData {
            steam_id: 76561198000000000,
            access_token: Some("ACCESS".into()),
            refresh_token: None,
            session_id: Some("ABCDEF0123456789ABCDEF0123456789".into()),
        };
        assert_eq!(
            s.cookie_header(),
            "steamLoginSecure=76561198000000000%7C%7CACCESS; sessionid=ABCDEF0123456789ABCDEF0123456789; mobileClient=android; mobileClientVersion=777777 3.6.4"
        );
    }
}
