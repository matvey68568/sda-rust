//! Port of `AuthenticatorLinker.cs`: adding a mobile authenticator to an
//! account (and, when needed, verifying a phone number first).

use crate::error::{Error, Result};
use crate::guard::{generate_device_id, SteamGuardAccount};
use crate::session::SessionData;
use crate::time;
use crate::web;
use serde_json::Value;
use std::time::Duration;

const ADD_AUTHENTICATOR_URL: &str =
    "https://api.steampowered.com/ITwoFactorService/AddAuthenticator/v1/";
const FINALIZE_ADD_AUTHENTICATOR_URL: &str =
    "https://api.steampowered.com/ITwoFactorService/FinalizeAddAuthenticator/v1/";

const GET_USER_COUNTRY_URL: &str =
    "https://api.steampowered.com/IUserAccountService/GetUserCountry/v1";
const ACCOUNT_PHONE_STATUS_URL: &str =
    "https://api.steampowered.com/IPhoneService/AccountPhoneStatus/v1";
const SET_ACCOUNT_PHONE_NUMBER_URL: &str =
    "https://api.steampowered.com/IPhoneService/SetAccountPhoneNumber/v1";
const VERIFY_PHONE_WITH_CODE_URL: &str =
    "https://api.steampowered.com/IPhoneService/VerifyAccountPhoneWithCode/v1/";
const IS_WAITING_FOR_EMAIL_URL: &str =
    "https://api.steampowered.com/IPhoneService/IsAccountWaitingForEmailConfirmation/v1";
const SEND_PHONE_VERIFICATION_CODE_URL: &str =
    "https://api.steampowered.com/IPhoneService/SendPhoneVerificationCode/v1";

/// `AuthenticatorLinker.LinkResult`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkResult {
    /// No phone number on the account.
    MustProvidePhoneNumber,
    /// A phone number is already on the account.
    MustRemovePhoneNumber,
    /// User needs to click the link from the confirmation email.
    MustConfirmEmail,
    /// Must provide an SMS code to finalize.
    AwaitingFinalization,
    GeneralFailure,
    AuthenticatorPresent,
    FailureAddingPhone,
}

/// `AuthenticatorLinker.PhoneLinkResult`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneLinkResult {
    MustProvidePhoneNumber,
    MustConfirmEmail,
    FailureAddingPhone,
    PhoneAdded,
    MustConfirmSms,
}

/// `AuthenticatorLinker.FinalizeResult`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeResult {
    BadSmsCode,
    UnableToGenerateCorrectCodes,
    Success,
    GeneralFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhoneLinkStep {
    None,
    ConfirmationEmailSent,
    SmsCodeSent,
}

/// Handles the linking process for a new mobile authenticator.
pub struct AuthenticatorLinker {
    /// Session for an access token generated with the MobileApp platform type.
    pub session: SessionData,
    /// Phone number to register when linking (with country code, e.g. `+1...`).
    pub phone_number: Option<String>,
    /// Country code for `phone_number`; if `None` the account's country is used.
    pub phone_country_code: Option<String>,
    /// SMS code received while verifying the phone number.
    pub phone_sms_code: Option<String>,
    /// Randomly generated device id, created once per linker.
    pub device_id: String,
    /// After the first step this holds the authenticator data. Persist it!
    pub linked_account: Option<SteamGuardAccount>,
    /// True once the authenticator has been fully finalized.
    pub finalized: bool,
    /// Email address a confirmation mail was sent to when adding a phone.
    pub confirmation_email_address: Option<String>,
    phone_link_step: PhoneLinkStep,
}

impl AuthenticatorLinker {
    pub fn new(session: SessionData) -> Self {
        Self {
            session,
            phone_number: None,
            phone_country_code: None,
            phone_sms_code: None,
            device_id: generate_device_id(),
            linked_account: None,
            finalized: false,
            confirmation_email_address: None,
            phone_link_step: PhoneLinkStep::None,
        }
    }

    fn access_token(&self) -> Result<&str> {
        self.session
            .access_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Error::Unauthorized("Access token is empty".into()))
    }

    /// First step in adding a mobile authenticator to an account.
    pub fn add_authenticator(&mut self) -> Result<LinkResult> {
        let token = self.access_token()?.to_string();
        let url = format!("{ADD_AUTHENTICATOR_URL}?access_token={token}");
        let form = [
            ("steamid", self.session.steam_id.to_string()),
            ("authenticator_type", "1".to_string()),
            ("device_identifier", self.device_id.clone()),
            ("sms_phone_id", "1".to_string()),
            ("version", "2".to_string()),
        ];
        let body = web::post_form_json(&url, &form, None)?;

        let response = match body.get("response") {
            Some(r) if r.is_object() => r.clone(),
            _ => return Ok(LinkResult::GeneralFailure),
        };

        let account: SteamGuardAccount = match serde_json::from_value(response) {
            Ok(a) => a,
            Err(_) => return Ok(LinkResult::GeneralFailure),
        };

        // Status 2 means no phone number is on the account.
        if account.status == 2 {
            return Ok(LinkResult::MustProvidePhoneNumber);
        }
        if account.status == 29 {
            return Ok(LinkResult::AuthenticatorPresent);
        }
        if account.status != 1 {
            return Ok(LinkResult::GeneralFailure);
        }

        let mut account = account;
        account.device_id = Some(self.device_id.clone());
        account.session = Some(self.session.clone());
        self.linked_account = Some(account);
        Ok(LinkResult::AwaitingFinalization)
    }

    /// Finalizes adding the authenticator with the SMS code Steam sent.
    /// Mirrors the retry loop of the C# implementation (Steam may ask for
    /// several consecutive codes with `want_more`).
    pub fn finalize_add_authenticator(&mut self, sms_code: &str) -> Result<FinalizeResult> {
        let token = self.access_token()?.to_string();
        let mut tries = 0;
        while tries <= 10 {
            let code = self
                .linked_account
                .as_ref()
                .ok_or_else(|| Error::Login("Authenticator has not been linked yet".into()))?
                .generate_steam_guard_code();
            let now = time::get_steam_time();
            let url = format!("{FINALIZE_ADD_AUTHENTICATOR_URL}?access_token={token}");
            let form = [
                ("steamid", self.session.steam_id.to_string()),
                ("authenticator_code", code),
                ("authenticator_time", now.to_string()),
                ("activation_code", sms_code.to_string()),
                ("validate_sms_code", "1".to_string()),
            ];
            let body = web::post_form_json(&url, &form, None)?;
            let response = match body.get("response") {
                Some(r) if r.is_object() => r,
                _ => return Ok(FinalizeResult::GeneralFailure),
            };

            let success = response
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let want_more = response
                .get("want_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let status = response
                .get("status")
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
                .unwrap_or(0) as i32;

            if status == 89 {
                return Ok(FinalizeResult::BadSmsCode);
            }
            if status == 88 && tries >= 10 {
                return Ok(FinalizeResult::UnableToGenerateCorrectCodes);
            }
            if !success {
                return Ok(FinalizeResult::GeneralFailure);
            }
            if want_more {
                tries += 1;
                continue;
            }

            if let Some(account) = self.linked_account.as_mut() {
                account.fully_enrolled = true;
            }
            self.finalized = true;
            return Ok(FinalizeResult::Success);
        }
        Ok(FinalizeResult::GeneralFailure)
    }

    /// Multi-step phone number verification used before linking when the
    /// account has no verified phone number yet.
    pub fn add_phone_number(&mut self) -> Result<PhoneLinkResult> {
        match self.phone_link_step {
            PhoneLinkStep::None => {
                // Check if the account already has a phone number.
                if self.get_account_phone_status()?.verified_phone {
                    return Ok(PhoneLinkResult::PhoneAdded);
                }
                let phone_number = match &self.phone_number {
                    Some(p) if !p.is_empty() => p.clone(),
                    _ => return Ok(PhoneLinkResult::MustProvidePhoneNumber),
                };
                // If no country code is given, use the one from the account.
                let country_code = match &self.phone_country_code {
                    Some(c) if !c.is_empty() => c.clone(),
                    _ => self.get_user_country()?,
                };
                if let Some(email) = self.set_account_phone_number(&phone_number, &country_code)? {
                    self.confirmation_email_address = Some(email);
                    self.phone_link_step = PhoneLinkStep::ConfirmationEmailSent;
                    return Ok(PhoneLinkResult::MustConfirmEmail);
                }
                Ok(PhoneLinkResult::FailureAddingPhone)
            }
            PhoneLinkStep::ConfirmationEmailSent => {
                if self.is_account_waiting_for_email_confirmation()? {
                    return Ok(PhoneLinkResult::MustConfirmEmail);
                }
                self.send_phone_verification_code()?;
                // This takes time on Steam's side, wait a bit like the C# code.
                std::thread::sleep(Duration::from_secs(2));
                self.phone_link_step = PhoneLinkStep::SmsCodeSent;
                Ok(PhoneLinkResult::MustConfirmSms)
            }
            PhoneLinkStep::SmsCodeSent => {
                let code = match &self.phone_sms_code {
                    Some(c) if !c.is_empty() => c.clone(),
                    _ => return Ok(PhoneLinkResult::MustConfirmSms),
                };
                self.verify_phone_with_code(&code)?;
                self.phone_link_step = PhoneLinkStep::None;
                Ok(PhoneLinkResult::PhoneAdded)
            }
        }
    }

    fn post_json(&self, base_url: &str, form: &[(&str, String)]) -> Result<Value> {
        let token = self.access_token()?;
        let url = format!("{base_url}?access_token={token}");
        web::post_form_json(&url, form, None)
    }

    fn get_user_country(&self) -> Result<String> {
        let body = self.post_json(
            GET_USER_COUNTRY_URL,
            &[("steamid", self.session.steam_id.to_string())],
        )?;
        body.pointer("/response/country")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Login("GetUserCountry: missing country".into()))
    }

    fn get_account_phone_status(&self) -> Result<AccountPhoneStatus> {
        let body = self.post_json(ACCOUNT_PHONE_STATUS_URL, &[])?;
        Ok(AccountPhoneStatus {
            verified_phone: body
                .pointer("/response/verified_phone")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    fn set_account_phone_number(
        &self,
        phone_number: &str,
        country_code: &str,
    ) -> Result<Option<String>> {
        let body = self.post_json(
            SET_ACCOUNT_PHONE_NUMBER_URL,
            &[
                ("phone_number", phone_number.to_string()),
                ("phone_country_code", country_code.to_string()),
            ],
        )?;
        Ok(body
            .pointer("/response/confirmation_email_address")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    }

    fn verify_phone_with_code(&self, code: &str) -> Result<()> {
        let _ = self.post_json(VERIFY_PHONE_WITH_CODE_URL, &[("code", code.to_string())])?;
        Ok(())
    }

    fn is_account_waiting_for_email_confirmation(&self) -> Result<bool> {
        let body = self.post_json(IS_WAITING_FOR_EMAIL_URL, &[])?;
        Ok(body
            .pointer("/response/awaiting_email_confirmation")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn send_phone_verification_code(&self) -> Result<()> {
        let _ = self.post_json(SEND_PHONE_VERIFICATION_CODE_URL, &[])?;
        Ok(())
    }
}

struct AccountPhoneStatus {
    verified_phone: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_generated_per_linker() {
        let a = AuthenticatorLinker::new(SessionData::default());
        let b = AuthenticatorLinker::new(SessionData::default());
        assert!(a.device_id.starts_with("android:"));
        assert_ne!(a.device_id, b.device_id);
        assert!(!a.finalized);
        assert!(a.linked_account.is_none());
    }

    #[test]
    fn missing_access_token_is_reported() {
        let mut linker = AuthenticatorLinker::new(SessionData::default());
        let err = linker.add_authenticator().unwrap_err();
        assert!(matches!(err, Error::Unauthorized(_)));
    }
}
