use thiserror::Error;

/// Errors returned by the steam-auth crate.
#[derive(Debug, Error)]
pub enum Error {
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Steam WebAPI error, carried in the `X-eresult` response header.
    #[error("steam api error: {eresult_name} (EResult {eresult}){detail}", eresult_name = eresult_name(*.eresult), detail = if .message.is_empty() { String::new() } else { format!(": {}", .message) })]
    Api { eresult: i32, message: String },
    #[error("session expired: {0}")]
    SessionExpired(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("confirmation error: {0}")]
    Confirmation(String),
    #[error("login error: {0}")]
    Login(String),
    #[error("manifest error: {0}")]
    Manifest(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn api(eresult: i32, message: impl Into<String>) -> Self {
        Error::Api {
            eresult,
            message: message.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Human readable name for the EResult codes that the login / authenticator
/// flows can realistically return. Unknown codes are rendered as `Unknown`.
pub fn eresult_name(code: i32) -> &'static str {
    match code {
        1 => "OK",
        2 => "Fail",
        3 => "NoConnection",
        5 => "InvalidPassword",
        6 => "LoggedInElsewhere",
        7 => "InvalidProtocolVer",
        8 => "InvalidParam",
        9 => "FileNotFound",
        10 => "Busy",
        11 => "InvalidState",
        12 => "InvalidName",
        13 => "InvalidEmail",
        14 => "DuplicateName",
        15 => "AccessDenied",
        16 => "Timeout",
        17 => "Banned",
        18 => "AccountNotFound",
        19 => "InvalidSteamID",
        20 => "ServiceUnavailable",
        21 => "NotLoggedOn",
        22 => "Pending",
        23 => "EncryptionFailure",
        24 => "InsufficientPrivilege",
        25 => "LimitExceeded",
        26 => "Revoked",
        27 => "Expired",
        28 => "AlreadyRedeemed",
        29 => "DuplicateRequest",
        30 => "AlreadyOwned",
        65 => "InvalidLoginAuthCode",
        84 => "RateLimitExceeded",
        85 => "AccountLoginDeniedNeedTwoFactor",
        88 => "TwoFactorCodeMismatch",
        89 => "TwoFactorActivationCodeMismatch",
        _ => "Unknown",
    }
}
