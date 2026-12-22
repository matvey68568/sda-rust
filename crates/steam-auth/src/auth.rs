//! Steam login (`IAuthenticationService` over HTTPS).
//!
//! The C# app delegates this to SteamKit2's `CredentialsAuthSession`
//! (`LoginForm.cs`). SteamKit2 talks protobuf over a CM WebSocket; the same
//! service is also exposed on `api.steampowered.com` and accepts
//! `input_protobuf_encoded=<base64 protobuf>` as a form field. This module
//! implements the three calls needed to log in with a username/password:
//!
//! 1. `GetPasswordRSAPublicKey` (JSON, GET) – RSA key for the password.
//! 2. `BeginAuthSessionViaCredentials` (protobuf) – starts the session and
//!    lists the Steam Guard confirmations the account supports.
//! 3. `UpdateAuthSessionWithSteamGuardCode` (protobuf) – submits an email or
//!    device code when one is required.
//! 4. `PollAuthSessionStatus` (protobuf) – polls until Steam hands out the
//!    access/refresh token pair.
//!
//! The resulting tokens are stored in [`crate::SessionData`] exactly like
//! `LoginForm.cs` does with SteamKit2's `AuthPollResult`.

use crate::error::{Error, Result};
use crate::proto::*;
use crate::web;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use prost::Message;
use reqwest::header::{HeaderValue, ACCEPT, COOKIE, USER_AGENT};
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};
use std::time::{Duration, Instant};
use url::Url;

pub const API_BASE: &str = "https://api.steampowered.com";
const GET_RSA_KEY_URL: &str =
    "https://api.steampowered.com/IAuthenticationService/GetPasswordRSAPublicKey/v1/";
const BEGIN_AUTH_URL: &str =
    "https://api.steampowered.com/IAuthenticationService/BeginAuthSessionViaCredentials/v1/";
const UPDATE_GUARD_URL: &str =
    "https://api.steampowered.com/IAuthenticationService/UpdateAuthSessionWithSteamGuardCode/v1/";
const POLL_URL: &str =
    "https://api.steampowered.com/IAuthenticationService/PollAuthSessionStatus/v1/";

/// `EAuthTokenPlatformType.k_EAuthTokenPlatformType_MobileApp`
pub const PLATFORM_MOBILE_APP: i32 = 3;
/// `ESessionPersistence.k_ESessionPersistence_Ephemeral` (not persistent, like
/// `IsPersistentSession = false` in the C# login form).
pub const PERSISTENCE_EPHEMERAL: i32 = 0;
/// `ESessionPersistence.k_ESessionPersistence_Persistent`
pub const PERSISTENCE_PERSISTENT: i32 = 1;
/// `EOSType.AndroidUnknown`
pub const OS_TYPE_ANDROID_UNKNOWN: i32 = -500;
/// `EAuthTokenAppType.k_EAuthTokenAppType_Mobile_SteamApp`
pub const APP_TYPE_MOBILE_STEAM_APP: i32 = 1;
/// Gaming device type value the Android app sends.
pub const GAMING_DEVICE_TYPE_MOBILE: u32 = 528;

/// `EAuthSessionGuardType`
pub const GUARD_TYPE_NONE: i32 = 1;
pub const GUARD_TYPE_EMAIL_CODE: i32 = 2;
pub const GUARD_TYPE_DEVICE_CODE: i32 = 3;
pub const GUARD_TYPE_DEVICE_CONFIRMATION: i32 = 4;
pub const GUARD_TYPE_EMAIL_CONFIRMATION: i32 = 5;
pub const GUARD_TYPE_MACHINE_TOKEN: i32 = 6;

pub const DEVICE_FRIENDLY_NAME: &str = "Steam Desktop Authenticator";

/// RSA public key returned by `GetPasswordRSAPublicKey`.
#[derive(Debug, Clone)]
pub struct RsaKey {
    pub modulus_hex: String,
    pub exponent_hex: String,
    pub timestamp: u64,
}

/// A confirmation method offered by Steam for this login attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedConfirmationInfo {
    pub confirmation_type: i32,
    pub associated_message: String,
}

impl AllowedConfirmationInfo {
    pub fn is_email_code(&self) -> bool {
        self.confirmation_type == GUARD_TYPE_EMAIL_CODE
    }

    pub fn is_device_code(&self) -> bool {
        self.confirmation_type == GUARD_TYPE_DEVICE_CODE
    }

    pub fn is_device_confirmation(&self) -> bool {
        self.confirmation_type == GUARD_TYPE_DEVICE_CONFIRMATION
    }

    pub fn is_email_confirmation(&self) -> bool {
        self.confirmation_type == GUARD_TYPE_EMAIL_CONFIRMATION
    }

    pub fn is_none(&self) -> bool {
        self.confirmation_type == GUARD_TYPE_NONE
    }
}

/// Result of a successful login: the token pair from `PollAuthSessionStatus`.
#[derive(Debug, Clone)]
pub struct LoginResult {
    pub steam_id: u64,
    pub access_token: String,
    pub refresh_token: String,
    pub account_name: String,
    pub had_remote_interaction: bool,
}

/// Outcome of a single poll.
#[derive(Debug, Clone)]
pub enum PollOutcome {
    Pending,
    Confirmed(LoginResult),
}

/// An in-progress credential login.
#[derive(Clone)]
pub struct AuthSession {
    pub client_id: u64,
    pub request_id: Vec<u8>,
    pub interval: f32,
    pub allowed_confirmations: Vec<AllowedConfirmationInfo>,
    pub steam_id: u64,
    pub account_name: String,
}

struct RawApiResponse {
    eresult: i32,
    error_message: String,
    body: Vec<u8>,
}

fn json_u64(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_f64().map(|f| f as u64)),
        serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn decode_hex_biguint(hex_str: &str) -> Result<BigUint> {
    let trimmed = hex_str.trim();
    let normalized = if trimmed.len() % 2 == 1 {
        format!("0{trimmed}")
    } else {
        trimmed.to_string()
    };
    let bytes = hex::decode(&normalized)
        .map_err(|e| Error::Crypto(format!("invalid hex in RSA key: {e}")))?;
    Ok(BigUint::from_bytes_be(&bytes))
}

/// Fetches the RSA public key Steam uses to encrypt the password.
pub fn get_password_rsa_public_key(account_name: &str) -> Result<RsaKey> {
    let mut url =
        Url::parse(GET_RSA_KEY_URL).map_err(|e| Error::Other(format!("invalid URL: {e}")))?;
    url.query_pairs_mut().append_pair("account_name", account_name);

    let body = web::get_json(url.as_str(), None)?;
    let response = body
        .get("response")
        .ok_or_else(|| Error::Login("GetPasswordRSAPublicKey: missing response".into()))?;

    let modulus_hex = response
        .get("publickey_mod")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Login("GetPasswordRSAPublicKey: account not found".into()))?
        .to_string();
    let exponent_hex = response
        .get("publickey_exp")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Login("GetPasswordRSAPublicKey: missing exponent".into()))?
        .to_string();
    let timestamp = response
        .get("timestamp")
        .and_then(json_u64)
        .ok_or_else(|| Error::Login("GetPasswordRSAPublicKey: missing timestamp".into()))?;

    Ok(RsaKey {
        modulus_hex,
        exponent_hex,
        timestamp,
    })
}

/// Encrypts the password with RSA PKCS#1 v1.5 and returns base64.
pub fn encrypt_password(password: &str, key: &RsaKey) -> Result<String> {
    let n = decode_hex_biguint(&key.modulus_hex)?;
    let e = decode_hex_biguint(&key.exponent_hex)?;
    let public_key =
        RsaPublicKey::new(n, e).map_err(|e| Error::Crypto(format!("invalid RSA key: {e}")))?;
    let mut rng = rand::rngs::OsRng;
    let encrypted = public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, password.as_bytes())
        .map_err(|e| Error::Crypto(format!("RSA encryption failed: {e}")))?;
    Ok(STANDARD.encode(encrypted))
}

fn webapi_post_proto(url: &str, message: &impl Message) -> Result<RawApiResponse> {
    let encoded = STANDARD.encode(message.encode_to_vec());
    let response = web::http()
        .post(url)
        .header(USER_AGENT, HeaderValue::from_static("okhttp/4.9.2"))
        .header(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        )
        .header(
            COOKIE,
            HeaderValue::from_static("mobileClientVersion=777777 3.6.4; mobileClient=android"),
        )
        .form(&[("input_protobuf_encoded", encoded)])
        .send()?;

    let status = response.status();
    let eresult = response
        .headers()
        .get("x-eresult")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok());
    let error_message = response
        .headers()
        .get("x-error_message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = response.bytes()?.to_vec();

    if !status.is_success() {
        return Err(Error::Other(format!(
            "Steam WebAPI returned HTTP {}",
            status.as_u16()
        )));
    }
    Ok(RawApiResponse {
        eresult: eresult.unwrap_or(1),
        error_message,
        body,
    })
}

/// Starts a username/password login session.
///
/// On success the returned [`AuthSession`] lists the allowed Steam Guard
/// confirmations. Submit a code with [`AuthSession::submit_code`] if needed
/// and then poll with [`AuthSession::poll_once`] /
/// [`AuthSession::wait_for_result`].
pub fn begin_credentials_auth(account_name: &str, password: &str) -> Result<AuthSession> {
    if account_name.is_empty() {
        return Err(Error::InvalidInput("Username is empty".into()));
    }
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty".into()));
    }

    let rsa_key = get_password_rsa_public_key(account_name)?;
    let encrypted_password = encrypt_password(password, &rsa_key)?;

    let device_details = DeviceDetails {
        device_friendly_name: Some(DEVICE_FRIENDLY_NAME.to_string()),
        platform_type: Some(PLATFORM_MOBILE_APP),
        os_type: Some(OS_TYPE_ANDROID_UNKNOWN),
        gaming_device_type: Some(GAMING_DEVICE_TYPE_MOBILE),
        client_count: None,
        machine_id: None,
        app_type: Some(APP_TYPE_MOBILE_STEAM_APP),
    };
    let request = BeginAuthSessionViaCredentialsRequest {
        device_friendly_name: Some(DEVICE_FRIENDLY_NAME.to_string()),
        account_name: Some(account_name.to_string()),
        encrypted_password: Some(encrypted_password),
        encryption_timestamp: Some(rsa_key.timestamp),
        remember_login: Some(false),
        platform_type: Some(PLATFORM_MOBILE_APP),
        persistence: Some(PERSISTENCE_EPHEMERAL),
        website_id: Some("Mobile".to_string()),
        device_details: Some(device_details),
        guard_data: None,
        language: None,
        qos_level: None,
    };

    let raw = webapi_post_proto(BEGIN_AUTH_URL, &request)?;
    let decoded = BeginAuthSessionViaCredentialsResponse::decode(raw.body.as_slice())
        .map_err(|e| Error::Login(format!("failed to decode auth response: {e}")))?;

    if raw.eresult != 1 {
        let detail = decoded.extended_error_message.unwrap_or_default();
        let message = if !detail.is_empty() {
            detail
        } else {
            raw.error_message
        };
        return Err(Error::api(raw.eresult, message));
    }

    let client_id = decoded.client_id.unwrap_or(0);
    let request_id = decoded.request_id.unwrap_or_default();
    if client_id == 0 || request_id.is_empty() {
        let detail = decoded.extended_error_message.unwrap_or_default();
        return Err(Error::Login(if detail.is_empty() {
            "Steam did not return an auth session".into()
        } else {
            detail
        }));
    }

    let allowed_confirmations = decoded
        .allowed_confirmations
        .into_iter()
        .map(|c| AllowedConfirmationInfo {
            confirmation_type: c.confirmation_type.unwrap_or(0),
            associated_message: c.associated_message.unwrap_or_default(),
        })
        .collect();

    Ok(AuthSession {
        client_id,
        request_id,
        interval: decoded.interval.unwrap_or(5.0),
        allowed_confirmations,
        steam_id: decoded.steamid.unwrap_or(0),
        account_name: account_name.to_string(),
    })
}

impl AuthSession {
    /// True if Steam requires no further action besides polling.
    pub fn requires_no_guard_action(&self) -> bool {
        self.allowed_confirmations.is_empty()
            || self
                .allowed_confirmations
                .iter()
                .any(|c| c.is_none() || c.is_device_confirmation() || c.is_email_confirmation())
    }

    pub fn allows_email_code(&self) -> bool {
        self.allowed_confirmations.iter().any(|c| c.is_email_code())
    }

    pub fn allows_device_code(&self) -> bool {
        self.allowed_confirmations.iter().any(|c| c.is_device_code())
    }

    /// The email domain hint Steam attaches to the EmailCode confirmation.
    pub fn email_domain_hint(&self) -> Option<&str> {
        self.allowed_confirmations
            .iter()
            .find(|c| c.is_email_code())
            .map(|c| c.associated_message.as_str())
            .filter(|s| !s.is_empty())
    }

    /// Submits an email or device (Steam Guard) code.
    pub fn submit_code(&self, code: &str, code_type: i32) -> Result<()> {
        let request = UpdateAuthSessionWithSteamGuardCodeRequest {
            client_id: Some(self.client_id),
            steamid: Some(self.steam_id),
            code: Some(code.trim().to_string()),
            code_type: Some(code_type),
        };
        let raw = webapi_post_proto(UPDATE_GUARD_URL, &request)?;
        if raw.eresult != 1 {
            return Err(Error::api(raw.eresult, raw.error_message));
        }
        Ok(())
    }

    /// Performs one poll request.
    pub fn poll_once(&mut self) -> Result<PollOutcome> {
        let request = PollAuthSessionStatusRequest {
            client_id: Some(self.client_id),
            request_id: Some(self.request_id.clone()),
            token_to_revoke: None,
        };
        let raw = webapi_post_proto(POLL_URL, &request)?;
        let decoded = PollAuthSessionStatusResponse::decode(raw.body.as_slice())
            .map_err(|e| Error::Login(format!("failed to decode poll response: {e}")))?;

        if raw.eresult != 1 {
            return Err(Error::api(raw.eresult, raw.error_message));
        }

        if let Some(new_client_id) = decoded.new_client_id {
            if new_client_id != 0 {
                self.client_id = new_client_id;
            }
        }

        let refresh_token = decoded.refresh_token.unwrap_or_default();
        if refresh_token.is_empty() {
            return Ok(PollOutcome::Pending);
        }
        let access_token = decoded.access_token.unwrap_or_default();
        if access_token.is_empty() {
            return Ok(PollOutcome::Pending);
        }
        Ok(PollOutcome::Confirmed(LoginResult {
            steam_id: self.steam_id,
            access_token,
            refresh_token,
            account_name: decoded
                .account_name
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.account_name.clone()),
            had_remote_interaction: decoded.had_remote_interaction.unwrap_or(false),
        }))
    }

    fn poll_interval(&self) -> Duration {
        let secs = if self.interval.is_finite() && self.interval > 0.0 {
            self.interval as f64
        } else {
            5.0
        };
        Duration::from_secs_f64(secs.clamp(1.0, 5.0))
    }

    /// Polls until Steam hands out tokens or `timeout` elapses.
    pub fn wait_for_result(&mut self, timeout: Duration) -> Result<LoginResult> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.poll_once() {
                Ok(PollOutcome::Confirmed(result)) => return Ok(result),
                Ok(PollOutcome::Pending) => {}
                // EResult 27 (Expired) can show up while Steam rotates the
                // challenge; SteamKit2 keeps polling in that case.
                Err(Error::Api { eresult: 27, .. }) => {}
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Err(Error::Login(
                    "Timed out waiting for login confirmation".into(),
                ));
            }
            std::thread::sleep(self.poll_interval());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_encrypt_decrypt_roundtrip() {
        use rsa::traits::PublicKeyParts;
        use rsa::RsaPrivateKey;

        let mut rng = rand::rngs::OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let public_key = RsaPublicKey::from(&private_key);
        assert_eq!(public_key.size(), 128);

        let key = RsaKey {
            modulus_hex: hex::encode(public_key.n().to_bytes_be()),
            exponent_hex: hex::encode(public_key.e().to_bytes_be()),
            timestamp: 1,
        };
        let encrypted = encrypt_password("hunter2-пароль", &key).unwrap();
        let ciphertext = STANDARD.decode(encrypted).unwrap();
        assert_eq!(ciphertext.len(), 128);
        let decrypted = private_key
            .decrypt(Pkcs1v15Encrypt, &ciphertext)
            .unwrap();
        assert_eq!(String::from_utf8(decrypted).unwrap(), "hunter2-пароль");
    }

    #[test]
    fn json_u64_accepts_strings_and_numbers() {
        assert_eq!(json_u64(&serde_json::json!("481086050000")), Some(481086050000));
        assert_eq!(json_u64(&serde_json::json!(481086050000u64)), Some(481086050000));
        assert_eq!(json_u64(&serde_json::json!(null)), None);
    }

    #[test]
    fn odd_length_hex_is_accepted() {
        assert_eq!(decode_hex_biguint("abc").unwrap(), BigUint::from(0x0abc_u32));
    }
}
