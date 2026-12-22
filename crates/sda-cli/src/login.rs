//! Interactive Steam login flows: adding a new authenticator (the
//! `LoginForm` "Initial" mode), refreshing a session ("Refresh") and logging
//! in while importing an maFile ("Import").

use crate::common::{prompt_line, prompt_secret, prompt_yes_no};
use steam_auth::auth;
use steam_auth::linker::{AuthenticatorLinker, FinalizeResult, LinkResult, PhoneLinkResult};
use steam_auth::{Error, Manifest, Result, SessionData, SteamGuardAccount};
use std::time::Duration;

/// Result of a successful login.
pub struct LoginOutcome {
    pub session: SessionData,
    pub account_name: String,
}

/// Runs `BeginAuthSessionViaCredentials` and drives the Steam Guard step.
/// If `existing_account` is given, a device code is generated from its
/// shared secret automatically when Steam asks for one.
pub fn perform_login(
    username: &str,
    password: &str,
    existing_account: Option<&SteamGuardAccount>,
) -> Result<LoginOutcome> {
    let mut session = auth::begin_credentials_auth(username, password)?;

    let allows_device_code = session.allows_device_code();
    let allows_email_code = session.allows_email_code();
    let allows_remote = session
        .allowed_confirmations
        .iter()
        .any(|c| c.is_device_confirmation() || c.is_email_confirmation());

    if allows_device_code || allows_email_code {
        let mut submitted = false;

        // Prefer an automatically generated code from a known authenticator.
        if allows_device_code {
            if let Some(account) = existing_account {
                if account
                    .shared_secret
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
                {
                    let code = account.generate_steam_guard_code();
                    println!("Using Steam Guard code from the existing authenticator: {code}");
                    match session.submit_code(&code, auth::GUARD_TYPE_DEVICE_CODE) {
                        Ok(()) => submitted = true,
                        Err(e) => eprintln!("Automatic code submission failed: {e}"),
                    }
                }
            }
        }

        if !submitted {
            let (code_type, prompt) = if allows_device_code {
                (
                    auth::GUARD_TYPE_DEVICE_CODE,
                    "Enter the Steam Guard code from your authenticator: ".to_string(),
                )
            } else {
                let prompt = match session.email_domain_hint() {
                    Some(domain) => {
                        format!("Enter the code sent to your email (…@{domain}): ")
                    }
                    None => "Enter the code sent to your email: ".to_string(),
                };
                (auth::GUARD_TYPE_EMAIL_CODE, prompt)
            };

            let mut attempts = 0;
            loop {
                let code = prompt_line(&prompt)?;
                if code.is_empty() {
                    return Err(Error::InvalidInput("No code entered.".into()));
                }
                match session.submit_code(&code, code_type) {
                    Ok(()) => break,
                    Err(Error::Api { eresult, .. })
                        if eresult == 65 || eresult == 88 || eresult == 89 =>
                    {
                        attempts += 1;
                        eprintln!("The code you provided was invalid. Try again.");
                        if attempts >= 5 {
                            return Err(Error::Login(
                                "Too many invalid Steam Guard codes.".into(),
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    } else if allows_remote {
        println!("Approve the login in your Steam mobile app or via the confirmation email.");
        println!("Waiting for confirmation...");
    } else if !session.requires_no_guard_action() {
        println!("Waiting for Steam to confirm the login...");
    }

    let result = session.wait_for_result(Duration::from_secs(300))?;
    Ok(LoginOutcome {
        session: SessionData {
            steam_id: result.steam_id,
            access_token: Some(result.access_token),
            refresh_token: Some(result.refresh_token),
            session_id: None,
        },
        account_name: result.account_name,
    })
}

/// The passkey to use when saving a freshly linked account. Mirrors
/// `LoginForm.HandleManifest` / `Manifest.PromptSetupPassKey`.
fn passkey_for_new_account(manifest: &Manifest, key: Option<&str>) -> Result<Option<String>> {
    if manifest.entries.is_empty() {
        println!(
            "Please enter an encryption passkey. Leave blank to not encrypt (VERY INSECURE)."
        );
        let new_key = prompt_secret("New passkey (blank = no encryption): ")?;
        if new_key.is_empty() {
            eprintln!(
                "WARNING: You chose to not encrypt your files. Doing so imposes a security risk \
                 for yourself. If an attacker were to gain access to your computer, they could \
                 completely lock you out of your account and steal all your items."
            );
            return Ok(None);
        }
        let confirm = prompt_secret("Confirm new passkey: ")?;
        if confirm != new_key {
            eprintln!("Passkeys do not match.");
            return Ok(None);
        }
        return Ok(Some(new_key));
    }

    if manifest.encrypted {
        if let Some(k) = key.filter(|k| !k.is_empty()) {
            if manifest.verify_passkey(k) {
                return Ok(Some(k.to_string()));
            }
        }
        loop {
            let k = prompt_secret("Please enter your current encryption passkey: ")?;
            if k.is_empty() {
                return Err(Error::InvalidInput(
                    "A passkey is required to add an account to an encrypted manifest.".into(),
                ));
            }
            if manifest.verify_passkey(&k) {
                return Ok(Some(k));
            }
            eprintln!(
                "That passkey is invalid. Please enter the same passkey you used for your other accounts."
            );
        }
    }

    Ok(None)
}

/// Prompts for the phone number and drives `AuthenticatorLinker::add_phone_number`.
fn link_phone_number(linker: &mut AuthenticatorLinker) -> Result<()> {
    if linker.phone_number.is_none() {
        let phone = prompt_line("Phone number in international format (e.g. +15551234567): ")?;
        if phone.is_empty() {
            return Err(Error::InvalidInput("A phone number is required.".into()));
        }
        if !phone.starts_with('+') {
            eprintln!("Warning: the phone number should start with '+' and the country code.");
        }
        linker.phone_number = Some(phone);
        let country = prompt_line("Country code (blank = detect from account): ")?;
        if !country.is_empty() {
            linker.phone_country_code = Some(country);
        }
    }

    loop {
        match linker.add_phone_number()? {
            PhoneLinkResult::PhoneAdded => {
                println!("Phone number verified.");
                return Ok(());
            }
            PhoneLinkResult::MustProvidePhoneNumber => {
                let phone = prompt_line("Phone number in international format: ")?;
                if phone.is_empty() {
                    return Err(Error::InvalidInput("A phone number is required.".into()));
                }
                linker.phone_number = Some(phone);
            }
            PhoneLinkResult::MustConfirmEmail => {
                let email = linker
                    .confirmation_email_address
                    .clone()
                    .unwrap_or_else(|| "your email".into());
                println!("Please check your email ({email}), click the link Steam sent you, then press Enter.");
                let _ = prompt_line("Press Enter when done: ")?;
            }
            PhoneLinkResult::MustConfirmSms => {
                let code = prompt_line("Enter the SMS code sent to your phone: ")?;
                if code.is_empty() {
                    return Err(Error::InvalidInput("SMS code is required.".into()));
                }
                linker.phone_sms_code = Some(code);
            }
            PhoneLinkResult::FailureAddingPhone => {
                return Err(Error::Login(
                    "Failed to add your phone number. Please try again or use a different phone number."
                        .into(),
                ));
            }
        }
    }
}

/// "Login" from the main window: logs in and links this app as the mobile
/// authenticator of the account.
pub fn add_authenticator_flow(manifest: &mut Manifest, key: Option<&str>) -> Result<()> {
    let username = match prompt_line("Steam username: ")? {
        u if u.is_empty() => return Err(Error::InvalidInput("Username is empty.".into())),
        u => u,
    };
    let password = prompt_secret("Steam password: ")?;
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty.".into()));
    }

    println!("Logging in to Steam...");
    let outcome = perform_login(&username, &password, None)?;
    println!(
        "Steam account login succeeded ({}).",
        if outcome.account_name.is_empty() {
            username.as_str()
        } else {
            outcome.account_name.as_str()
        }
    );

    if !prompt_yes_no(
        "Press OK to continue adding SDA as your authenticator",
        true,
    )? {
        eprintln!("Adding authenticator aborted.");
        return Ok(());
    }

    let mut linker = AuthenticatorLinker::new(outcome.session);

    // Step 1: AddAuthenticator, adding a phone number first when Steam asks.
    loop {
        match linker.add_authenticator()? {
            LinkResult::AwaitingFinalization => break,
            LinkResult::MustProvidePhoneNumber => {
                println!("This account has no phone number. Steam requires one for the mobile authenticator.");
                link_phone_number(&mut linker)?;
            }
            LinkResult::MustConfirmEmail => {
                println!("Please check your email and click the link Steam sent you, then try again.");
                let _ = prompt_line("Press Enter when done: ")?;
            }
            LinkResult::MustRemovePhoneNumber => {
                eprintln!("A phone number is already attached to the account; clear the phone number and try again.");
                linker.phone_number = None;
            }
            LinkResult::AuthenticatorPresent => {
                return Err(Error::Login(
                    "This account already has an authenticator linked. You must remove that \
                     authenticator to add SDA as your authenticator."
                        .into(),
                ));
            }
            LinkResult::FailureAddingPhone => {
                eprintln!(
                    "Failed to add your phone number. Please try again or use a different phone number."
                );
                linker.phone_number = None;
            }
            LinkResult::GeneralFailure => {
                return Err(Error::Login("Error adding your authenticator.".into()));
            }
        }
    }

    let mut linked_account = linker
        .linked_account
        .clone()
        .ok_or_else(|| Error::Login("Error adding your authenticator.".into()))?;

    let passkey = passkey_for_new_account(manifest, key)?;

    // Save the file immediately; losing this would be bad.
    if !manifest.save_account(&linked_account, passkey.is_some(), passkey.as_deref())? {
        let _ = manifest.remove_account(&linked_account, true);
        return Err(Error::Manifest(
            "Unable to save mobile authenticator file. The mobile authenticator has not been linked."
                .into(),
        ));
    }

    let revocation_code = linked_account
        .revocation_code
        .clone()
        .unwrap_or_default();
    println!();
    println!("================================================================");
    println!("The Mobile Authenticator has NOT yet been linked.");
    println!("Write down your revocation code: {revocation_code}");
    println!("================================================================");
    println!();

    // Step 2: FinalizeAddAuthenticator with the SMS code.
    loop {
        let sms_code = prompt_line("Please input the SMS code sent to your phone (blank if none): ")?;
        let confirm = prompt_line("Please re-enter your revocation code to ensure you've saved it: ")?;
        if !confirm.eq_ignore_ascii_case(&revocation_code) {
            let _ = manifest.remove_account(&linked_account, true);
            return Err(Error::Login(
                "Revocation code incorrect; the authenticator has not been linked.".into(),
            ));
        }

        match linker.finalize_add_authenticator(&sms_code)? {
            FinalizeResult::Success => break,
            FinalizeResult::BadSmsCode => {
                eprintln!("That SMS code is incorrect. Try again.");
            }
            FinalizeResult::UnableToGenerateCorrectCodes => {
                let _ = manifest.remove_account(&linked_account, true);
                return Err(Error::Login(format!(
                    "Unable to generate the proper codes to finalize this authenticator. The \
                     authenticator should not have been linked. In the off-chance it was, please \
                     write down your revocation code, as this is the last chance to see it: {revocation_code}"
                )));
            }
            FinalizeResult::GeneralFailure => {
                let _ = manifest.remove_account(&linked_account, true);
                return Err(Error::Login(format!(
                    "Unable to finalize this authenticator. The authenticator should not have \
                     been linked. In the off-chance it was, please write down your revocation \
                     code, as this is the last chance to see it: {revocation_code}"
                )));
            }
        }
    }

    // Linked, finally. Re-save with FullyEnrolled = true.
    if let Some(account) = linker.linked_account.clone() {
        linked_account = account;
    }
    linked_account.fully_enrolled = true;
    manifest.save_account(&linked_account, passkey.is_some(), passkey.as_deref())?;

    println!("Mobile authenticator successfully linked.");
    println!("Please write down your revocation code: {revocation_code}");
    Ok(())
}

/// Re-logs in to an existing account to refresh its access/refresh tokens.
pub fn refresh_login(
    manifest: &mut Manifest,
    passkey: Option<&str>,
    account_name: &str,
) -> Result<()> {
    let accounts = manifest.get_all_accounts(passkey, -1)?;
    let mut account = accounts
        .iter()
        .find(|a| a.account_name_str().eq_ignore_ascii_case(account_name))
        .cloned()
        .ok_or_else(|| Error::InvalidInput(format!("Account '{account_name}' was not found.")))?;

    let username = account.account_name.clone().unwrap_or_default();
    if username.is_empty() {
        return Err(Error::InvalidInput("Account has no name to log in with.".into()));
    }
    println!("Your Steam credentials have expired. Logging in as {username}...");
    let password = prompt_secret("Steam password: ")?;
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty.".into()));
    }

    let outcome = perform_login(&username, &password, Some(&account))?;
    account.fully_enrolled = true;
    account.session = Some(outcome.session);

    if !manifest.save_account(&account, manifest.encrypted, passkey)? {
        return Err(Error::Manifest("Unable to save the refreshed session.".into()));
    }
    println!("Your session was refreshed.");
    Ok(())
}

/// Logs in so that an imported maFile gets a fresh session.
pub fn import_login(account: &mut SteamGuardAccount) -> Result<()> {
    let username = match account.account_name.clone().filter(|s| !s.is_empty()) {
        Some(name) => name,
        None => prompt_line("Steam username: ")?,
    };
    println!("Please login to your Steam account to import it.");
    let password = prompt_secret("Steam password: ")?;
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty.".into()));
    }
    let outcome = perform_login(&username, &password, Some(account))?;
    account.session = Some(outcome.session);
    Ok(())
}
