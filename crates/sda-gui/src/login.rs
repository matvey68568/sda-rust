//! The login dialog: a small state machine that mirrors `LoginForm.cs`
//! (add authenticator / refresh session / import account) and drives the
//! blocking network calls on background threads.

use crate::{BgResult, SdaApp};
use eframe::egui;
use std::sync::mpsc::Sender;
use std::time::Duration;
use steam_auth::auth::{self, AuthSession};
use steam_auth::linker::{AuthenticatorLinker, FinalizeResult, LinkResult, PhoneLinkResult};
use steam_auth::{SessionData, SteamGuardAccount};

#[derive(Clone)]
pub enum LoginMode {
    Initial,
    Refresh { account_name: String },
    Import,
}

#[derive(Clone, PartialEq, Eq)]
pub enum LoginStage {
    Credentials,
    Beginning,
    GuardCode,
    SubmittingCode,
    Polling,
    AddConfirm,
    AddingAuthenticator,
    RetryAdd,
    PhoneNumber,
    PhoneWorking,
    PhoneEmailWait,
    PhoneSmsCode,
    PasskeyNew,
    PasskeyCurrent,
    ShowRevocation,
    FinalizeInput,
    Finalizing,
    Success,
    Failed,
}

pub struct LoginFlow {
    pub mode: LoginMode,
    pub stage: LoginStage,
    pub username: String,
    pub password: String,
    pub code: String,
    pub hint: String,
    pub code_type: i32,
    pub phone: String,
    pub country_code: String,
    pub sms_code: String,
    pub revocation_input: String,
    pub new_passkey: String,
    pub confirm_passkey: String,
    pub current_passkey: String,
    pub error: String,
    pub message: String,
    pub revocation_code: String,
    pub session: Option<AuthSession>,
    pub linker: Option<AuthenticatorLinker>,
    pub session_data: Option<SessionData>,
    pub pending_import: Option<SteamGuardAccount>,
    pub saved_account: Option<SteamGuardAccount>,
    pub saved_encrypted: bool,
    pub saved_passkey: Option<String>,
}

impl LoginFlow {
    pub fn new(mode: LoginMode, username: Option<String>) -> Self {
        Self {
            mode,
            stage: LoginStage::Credentials,
            username: username.unwrap_or_default(),
            password: String::new(),
            code: String::new(),
            hint: String::new(),
            code_type: 0,
            phone: String::new(),
            country_code: String::new(),
            sms_code: String::new(),
            revocation_input: String::new(),
            new_passkey: String::new(),
            confirm_passkey: String::new(),
            current_passkey: String::new(),
            error: String::new(),
            message: String::new(),
            revocation_code: String::new(),
            session: None,
            linker: None,
            session_data: None,
            pending_import: None,
            saved_account: None,
            saved_encrypted: false,
            saved_passkey: None,
        }
    }

    pub fn new_import(account: SteamGuardAccount) -> Self {
        let username = account.account_name.clone().unwrap_or_default();
        let mut flow = Self::new(LoginMode::Import, Some(username));
        flow.pending_import = Some(account);
        flow
    }

    pub fn is_busy(&self) -> bool {
        matches!(
            self.stage,
            LoginStage::Beginning
                | LoginStage::SubmittingCode
                | LoginStage::Polling
                | LoginStage::AddingAuthenticator
                | LoginStage::PhoneWorking
                | LoginStage::Finalizing
        )
    }
}

fn friendly_code_error(err: String) -> String {
    if err.contains("InvalidLoginAuthCode")
        || err.contains("TwoFactorCodeMismatch")
        || err.contains("TwoFactorActivationCodeMismatch")
    {
        "The code you provided was invalid. Try again.".into()
    } else {
        err
    }
}

fn spawn_begin(tx: &Sender<BgResult>, flow: &mut LoginFlow) {
    let username = flow.username.trim().to_string();
    let password = flow.password.clone();
    if username.is_empty() {
        flow.error = "Enter your Steam username.".into();
        return;
    }
    if password.is_empty() {
        flow.error = "Enter your Steam password.".into();
        return;
    }
    flow.error.clear();
    flow.stage = LoginStage::Beginning;
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = auth::begin_credentials_auth(&username, &password).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::LoginBegin(result));
    });
}

fn spawn_submit_code(tx: &Sender<BgResult>, flow: &mut LoginFlow) {
    let code = flow.code.trim().to_string();
    if code.is_empty() {
        flow.error = "Enter the code.".into();
        return;
    }
    let Some(session) = flow.session.clone() else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: no auth session.".into();
        return;
    };
    let code_type = flow.code_type;
    flow.error.clear();
    flow.stage = LoginStage::SubmittingCode;
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = session.submit_code(&code, code_type).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::LoginCodeSubmitted(result));
    });
}

fn spawn_poll(tx: &Sender<BgResult>, flow: &mut LoginFlow) {
    let Some(session) = flow.session.clone() else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: no auth session.".into();
        return;
    };
    flow.stage = LoginStage::Polling;
    flow.error.clear();
    let tx = tx.clone();
    std::thread::spawn(move || {
        let mut session = session;
        let result = session
            .wait_for_result(Duration::from_secs(300))
            .map_err(|e| e.to_string());
        let _ = tx.send(BgResult::LoginPoll(result));
    });
}

fn spawn_add_authenticator(tx: &Sender<BgResult>, flow: &mut LoginFlow) {
    let Some(mut linker) = flow.linker.take() else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: authenticator linker is missing.".into();
        return;
    };
    flow.error.clear();
    flow.stage = LoginStage::AddingAuthenticator;
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = linker
            .add_authenticator()
            .map(|r| (linker, r))
            .map_err(|e| e.to_string());
        let _ = tx.send(BgResult::AddAuthenticator(result));
    });
}

fn spawn_phone_step(tx: &Sender<BgResult>, flow: &mut LoginFlow) {
    let Some(mut linker) = flow.linker.take() else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: authenticator linker is missing.".into();
        return;
    };
    let phone = flow.phone.trim().to_string();
    let country = flow.country_code.trim().to_string();
    if !phone.is_empty() {
        linker.phone_number = Some(phone);
    }
    if !country.is_empty() {
        linker.phone_country_code = Some(country);
    }
    if flow.stage == LoginStage::PhoneSmsCode {
        linker.phone_sms_code = Some(flow.sms_code.trim().to_string());
    }
    flow.error.clear();
    flow.stage = LoginStage::PhoneWorking;
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = linker
            .add_phone_number()
            .map(|r| (linker, r))
            .map_err(|e| e.to_string());
        let _ = tx.send(BgResult::PhoneStep(result));
    });
}

fn remove_saved_account(app: &mut SdaApp, flow: &mut LoginFlow) {
    if let Some(acc) = flow.saved_account.take() {
        let _ = app.manifest.remove_account(&acc, true);
        app.reload_accounts();
    }
}

fn save_linked_account(
    app: &mut SdaApp,
    flow: &mut LoginFlow,
    encrypt: bool,
    passkey: Option<String>,
) {
    let Some(account) = flow
        .linker
        .as_ref()
        .and_then(|l| l.linked_account.clone())
    else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: no linked account.".into();
        return;
    };
    match app
        .manifest
        .save_account(&account, encrypt, passkey.as_deref())
    {
        Ok(true) => {
            if encrypt {
                app.passkey = passkey.clone();
            }
            flow.saved_encrypted = encrypt;
            flow.saved_passkey = passkey;
            flow.saved_account = Some(account.clone());
            flow.revocation_code = account.revocation_code.clone().unwrap_or_default();
            flow.revocation_input.clear();
            flow.sms_code.clear();
            flow.error.clear();
            flow.stage = LoginStage::ShowRevocation;
            app.reload_accounts();
        }
        _ => {
            let _ = app.manifest.remove_account(&account, true);
            flow.stage = LoginStage::Failed;
            flow.error = "Unable to save mobile authenticator file. The mobile authenticator has not been linked.".into();
        }
    }
}

fn try_finalize(app: &mut SdaApp, flow: &mut LoginFlow) {
    if !flow
        .revocation_input
        .trim()
        .eq_ignore_ascii_case(&flow.revocation_code)
    {
        remove_saved_account(app, flow);
        flow.stage = LoginStage::Failed;
        flow.error = "Revocation code incorrect; the authenticator has not been linked.".into();
        return;
    }
    let Some(mut linker) = flow.linker.take() else {
        flow.stage = LoginStage::Failed;
        flow.error = "Internal error: authenticator linker is missing.".into();
        return;
    };
    let sms_code = flow.sms_code.trim().to_string();
    flow.error.clear();
    flow.stage = LoginStage::Finalizing;
    let tx = app.tx.clone();
    std::thread::spawn(move || {
        let result = linker
            .finalize_add_authenticator(&sms_code)
            .map(|r| (linker, r))
            .map_err(|e| e.to_string());
        let _ = tx.send(BgResult::FinalizeStep(result));
    });
}

// ----------------------------------------------------------------------
// Background result handlers
// ----------------------------------------------------------------------

pub fn on_login_begin(app: &mut SdaApp, result: std::result::Result<AuthSession, String>) {
    let existing = {
        let Some(flow) = app.login.as_ref() else { return };
        match &flow.mode {
            LoginMode::Refresh { account_name } => app.find_account(account_name),
            LoginMode::Import => flow.pending_import.clone(),
            LoginMode::Initial => None,
        }
    };
    let steam_time = app.steam_time();
    let tx = app.tx.clone();
    let Some(mut flow) = app.login.take() else { return };

    match result {
        Err(e) => {
            flow.stage = LoginStage::Credentials;
            flow.error = e;
            app.login = Some(flow);
        }
        Ok(session) => {
            // Automatically use the existing authenticator's code when possible.
            if session.allows_device_code() {
                if let Some(acc) = existing.as_ref().filter(|a| {
                    a.shared_secret
                        .as_deref()
                        .map(|s| !s.is_empty())
                        .unwrap_or(false)
                }) {
                    let code = acc.generate_steam_guard_code_for_time(steam_time);
                    match session.submit_code(&code, auth::GUARD_TYPE_DEVICE_CODE) {
                        Ok(()) => {
                            flow.session = Some(session);
                            spawn_poll(&tx, &mut flow);
                            app.login = Some(flow);
                            return;
                        }
                        Err(e) => {
                            flow.error = format!("Automatic code submission failed: {e}");
                        }
                    }
                }
            }

            if session.allows_device_code() || session.allows_email_code() {
                flow.code_type = if session.allows_device_code() {
                    auth::GUARD_TYPE_DEVICE_CODE
                } else {
                    auth::GUARD_TYPE_EMAIL_CODE
                };
                flow.hint = if session.allows_device_code() {
                    "Enter the Steam Guard code from your authenticator:".into()
                } else {
                    match session.email_domain_hint() {
                        Some(domain) => format!("Enter the code sent to your email (…@{domain}):"),
                        None => "Enter the code sent to your email:".into(),
                    }
                };
                flow.code.clear();
                flow.error.clear();
                flow.session = Some(session);
                flow.stage = LoginStage::GuardCode;
            } else {
                if session
                    .allowed_confirmations
                    .iter()
                    .any(|c| c.is_device_confirmation() || c.is_email_confirmation())
                {
                    flow.message = "Approve the login in your Steam mobile app or via the confirmation email.".into();
                } else {
                    flow.message = "Waiting for Steam...".into();
                }
                flow.session = Some(session);
                spawn_poll(&tx, &mut flow);
            }
            app.login = Some(flow);
        }
    }
}

pub fn on_code_submitted(app: &mut SdaApp, result: std::result::Result<(), String>) {
    let tx = app.tx.clone();
    let Some(mut flow) = app.login.take() else { return };
    match result {
        Ok(()) => {
            spawn_poll(&tx, &mut flow);
            app.login = Some(flow);
        }
        Err(e) => {
            flow.stage = LoginStage::GuardCode;
            flow.error = friendly_code_error(e);
            flow.code.clear();
            app.login = Some(flow);
        }
    }
}

pub fn on_login_poll(app: &mut SdaApp, result: std::result::Result<auth::LoginResult, String>) {
    let Some(mut flow) = app.login.take() else { return };
    match result {
        Err(e) => {
            flow.stage = LoginStage::Failed;
            flow.error = e;
            app.login = Some(flow);
        }
        Ok(login) => {
            let session = SessionData {
                steam_id: login.steam_id,
                access_token: Some(login.access_token),
                refresh_token: Some(login.refresh_token),
                session_id: None,
            };
            match flow.mode.clone() {
                LoginMode::Refresh { account_name } => {
                    if let Some(mut acc) = app.find_account(&account_name) {
                        acc.fully_enrolled = true;
                        acc.session = Some(session);
                        app.persist_account(&acc);
                        app.status = "Your session was refreshed.".into();
                        app.push_notice("Steam Login", "Your session was refreshed.", false);
                    } else {
                        flow.stage = LoginStage::Failed;
                        flow.error = "Account not found in the manifest.".into();
                        app.login = Some(flow);
                    }
                }
                LoginMode::Import => {
                    if let Some(mut acc) = flow.pending_import.clone() {
                        acc.session = Some(session);
                        match app.manifest.save_account(&acc, false, None) {
                            Ok(true) => {
                                app.reload_accounts();
                                app.push_notice("Account Import", "Account Imported!", false);
                            }
                            _ => {
                                flow.stage = LoginStage::Failed;
                                flow.error = "Unable to save the imported account.".into();
                                app.login = Some(flow);
                            }
                        }
                    }
                }
                LoginMode::Initial => {
                    flow.session_data = Some(session);
                    flow.stage = LoginStage::AddConfirm;
                    flow.error.clear();
                    app.login = Some(flow);
                }
            }
        }
    }
}

pub fn on_add_authenticator(
    app: &mut SdaApp,
    result: std::result::Result<(AuthenticatorLinker, LinkResult), String>,
) {
    let Some(mut flow) = app.login.take() else { return };
    match result {
        Err(e) => {
            flow.stage = LoginStage::Failed;
            flow.error = e;
            app.login = Some(flow);
        }
        Ok((linker, link_result)) => {
            flow.linker = Some(linker);
            match link_result {
                LinkResult::AwaitingFinalization => {
                    flow.error.clear();
                    if app.manifest.entries.is_empty() {
                        flow.new_passkey.clear();
                        flow.confirm_passkey.clear();
                        flow.stage = LoginStage::PasskeyNew;
                        app.login = Some(flow);
                    } else if app.manifest.encrypted {
                        flow.current_passkey.clear();
                        flow.stage = LoginStage::PasskeyCurrent;
                        app.login = Some(flow);
                    } else {
                        save_linked_account(app, &mut flow, false, None);
                        if flow.stage != LoginStage::Failed {
                            app.login = Some(flow);
                        }
                    }
                }
                LinkResult::MustProvidePhoneNumber => {
                    flow.stage = LoginStage::PhoneNumber;
                    flow.error =
                        "This account has no phone number. Steam requires one for the mobile authenticator."
                            .into();
                    app.login = Some(flow);
                }
                LinkResult::MustConfirmEmail => {
                    flow.message =
                        "Please check your email, and click the link Steam sent you before continuing."
                            .into();
                    flow.stage = LoginStage::RetryAdd;
                    flow.error.clear();
                    app.login = Some(flow);
                }
                LinkResult::AuthenticatorPresent => {
                    flow.stage = LoginStage::Failed;
                    flow.error = "This account already has an authenticator linked. You must remove that authenticator to add SDA as your authenticator.".into();
                    app.login = Some(flow);
                }
                LinkResult::FailureAddingPhone => {
                    flow.stage = LoginStage::PhoneNumber;
                    flow.error = "Failed to add your phone number. Please try again or use a different phone number.".into();
                    app.login = Some(flow);
                }
                LinkResult::MustRemovePhoneNumber => {
                    flow.stage = LoginStage::Failed;
                    flow.error = "A phone number is already attached to the account. Remove it on Steam and try again.".into();
                    app.login = Some(flow);
                }
                LinkResult::GeneralFailure => {
                    flow.stage = LoginStage::Failed;
                    flow.error = "Error adding your authenticator.".into();
                    app.login = Some(flow);
                }
            }
        }
    }
}

pub fn on_phone_step(
    app: &mut SdaApp,
    result: std::result::Result<(AuthenticatorLinker, PhoneLinkResult), String>,
) {
    let tx = app.tx.clone();
    let Some(mut flow) = app.login.take() else { return };
    match result {
        Err(e) => {
            flow.stage = LoginStage::Failed;
            flow.error = e;
            app.login = Some(flow);
        }
        Ok((linker, phone_result)) => {
            flow.linker = Some(linker);
            match phone_result {
                PhoneLinkResult::PhoneAdded => {
                    spawn_add_authenticator(&tx, &mut flow);
                    app.login = Some(flow);
                }
                PhoneLinkResult::MustProvidePhoneNumber => {
                    flow.stage = LoginStage::PhoneNumber;
                    flow.error = "Enter a phone number in international format (e.g. +15551234567).".into();
                    app.login = Some(flow);
                }
                PhoneLinkResult::MustConfirmEmail => {
                    let email = flow
                        .linker
                        .as_ref()
                        .and_then(|l| l.confirmation_email_address.clone())
                        .unwrap_or_else(|| "your email".into());
                    flow.message = format!(
                        "Please check your email ({email}), and click the link Steam sent you before continuing."
                    );
                    flow.stage = LoginStage::PhoneEmailWait;
                    flow.error.clear();
                    app.login = Some(flow);
                }
                PhoneLinkResult::MustConfirmSms => {
                    flow.stage = LoginStage::PhoneSmsCode;
                    flow.sms_code.clear();
                    flow.error.clear();
                    app.login = Some(flow);
                }
                PhoneLinkResult::FailureAddingPhone => {
                    flow.stage = LoginStage::PhoneNumber;
                    flow.error = "Failed to add your phone number. Please try again or use a different phone number.".into();
                    app.login = Some(flow);
                }
            }
        }
    }
}

pub fn on_finalize_step(
    app: &mut SdaApp,
    result: std::result::Result<(AuthenticatorLinker, FinalizeResult), String>,
) {
    let Some(mut flow) = app.login.take() else { return };
    match result {
        Err(e) => {
            flow.stage = LoginStage::Failed;
            flow.error = e;
            app.login = Some(flow);
        }
        Ok((linker, finalize_result)) => {
            flow.linker = Some(linker);
            match finalize_result {
                FinalizeResult::Success => {
                    let Some(mut acc) = flow
                        .linker
                        .as_ref()
                        .and_then(|l| l.linked_account.clone())
                    else {
                        flow.stage = LoginStage::Failed;
                        flow.error = "Internal error: no linked account.".into();
                        app.login = Some(flow);
                        return;
                    };
                    acc.fully_enrolled = true;
                    match app.manifest.save_account(
                        &acc,
                        flow.saved_encrypted,
                        flow.saved_passkey.as_deref(),
                    ) {
                        Ok(true) => {
                            flow.saved_account = Some(acc);
                            app.reload_accounts();
                            flow.message = format!(
                                "Mobile authenticator successfully linked. Please write down your revocation code: {}",
                                flow.revocation_code
                            );
                            flow.error.clear();
                            flow.stage = LoginStage::Success;
                            app.login = Some(flow);
                        }
                        _ => {
                            flow.stage = LoginStage::Failed;
                            flow.error = "Unable to save the linked authenticator.".into();
                            app.login = Some(flow);
                        }
                    }
                }
                FinalizeResult::BadSmsCode => {
                    flow.stage = LoginStage::FinalizeInput;
                    flow.error = "That SMS code is incorrect. Try again.".into();
                    flow.sms_code.clear();
                    app.login = Some(flow);
                }
                FinalizeResult::UnableToGenerateCorrectCodes => {
                    let code = flow.revocation_code.clone();
                    remove_saved_account(app, &mut flow);
                    flow.stage = LoginStage::Failed;
                    flow.error = format!(
                        "Unable to generate the proper codes to finalize this authenticator. The authenticator should not have been linked. In the off-chance it was, please write down your revocation code, as this is the last chance to see it: {code}"
                    );
                    app.login = Some(flow);
                }
                FinalizeResult::GeneralFailure => {
                    let code = flow.revocation_code.clone();
                    remove_saved_account(app, &mut flow);
                    flow.stage = LoginStage::Failed;
                    flow.error = format!(
                        "Unable to finalize this authenticator. The authenticator should not have been linked. In the off-chance it was, please write down your revocation code, as this is the last chance to see it: {code}"
                    );
                    app.login = Some(flow);
                }
            }
        }
    }
}

// ----------------------------------------------------------------------
// UI
// ----------------------------------------------------------------------

pub fn show_login_dialog(app: &mut SdaApp, ctx: &egui::Context) {
    let Some(mut flow) = app.login.take() else {
        return;
    };
    let mut close = false;
    let mut close_and_remove = false;
    let red = egui::Color32::from_rgb(230, 90, 90);

    let title = match &flow.mode {
        LoginMode::Initial => "Steam Login",
        LoginMode::Refresh { .. } => "Steam Login - Refresh Session",
        LoginMode::Import => "Steam Login - Import Account",
    };

    egui::Window::new(title)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            ui.set_min_width(430.0);
            ui.set_max_width(460.0);

            match &flow.mode {
                LoginMode::Refresh { .. } => {
                    ui.label("Your Steam credentials have expired. For trade and market confirmations to work properly, please login again.");
                    ui.add_space(6.0);
                }
                LoginMode::Import => {
                    ui.label("Please login to your Steam account to import it.");
                    ui.add_space(6.0);
                }
                LoginMode::Initial => {}
            }

            match flow.stage.clone() {
                LoginStage::Credentials => {
                    ui.label("Steam username:");
                    let username_enabled =
                        !matches!(flow.mode, LoginMode::Refresh { .. } | LoginMode::Import);
                    ui.add_enabled(
                        username_enabled,
                        egui::TextEdit::singleline(&mut flow.username)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Password:");
                    let pw = ui.add(
                        egui::TextEdit::singleline(&mut flow.password)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    let enter =
                        pw.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Login").clicked() || enter {
                            let tx = app.tx.clone();
                            spawn_begin(&tx, &mut flow);
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::Beginning => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Logging in...");
                    });
                }
                LoginStage::GuardCode => {
                    ui.label(&flow.hint);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut flow.code)
                            .desired_width(f32::INFINITY),
                    );
                    let enter =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Submit").clicked() || enter {
                            let tx = app.tx.clone();
                            spawn_submit_code(&tx, &mut flow);
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::SubmittingCode => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Submitting code...");
                    });
                }
                LoginStage::Polling => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(if flow.message.is_empty() {
                            "Waiting for Steam to confirm the login..."
                        } else {
                            &flow.message
                        });
                    });
                    ui.add_space(6.0);
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                }
                LoginStage::AddConfirm => {
                    ui.label("Steam account login succeeded. Press OK to continue adding SDA as your authenticator.");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            if let Some(session) = flow.session_data.clone() {
                                flow.linker = Some(AuthenticatorLinker::new(session));
                                let tx = app.tx.clone();
                                spawn_add_authenticator(&tx, &mut flow);
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                            app.push_notice(
                                "Steam Login",
                                "Adding authenticator aborted.",
                                true,
                            );
                        }
                    });
                }
                LoginStage::AddingAuthenticator => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Adding your authenticator...");
                    });
                }
                LoginStage::RetryAdd => {
                    ui.label(&flow.message);
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Retry").clicked() {
                            let tx = app.tx.clone();
                            spawn_add_authenticator(&tx, &mut flow);
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::PhoneNumber => {
                    ui.label("Steam needs a phone number on this account to enable the mobile authenticator.");
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.label("Phone number (international format, e.g. +15551234567):");
                    ui.add(
                        egui::TextEdit::singleline(&mut flow.phone)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Country code (blank = detect from account):");
                    ui.add(
                        egui::TextEdit::singleline(&mut flow.country_code)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Continue").clicked() {
                            if flow.phone.trim().is_empty() {
                                flow.error = "Enter a phone number.".into();
                            } else {
                                let tx = app.tx.clone();
                                spawn_phone_step(&tx, &mut flow);
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::PhoneWorking => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Working on your phone number...");
                    });
                }
                LoginStage::PhoneEmailWait => {
                    ui.label(&flow.message);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("I've clicked the link").clicked() {
                            let tx = app.tx.clone();
                            spawn_phone_step(&tx, &mut flow);
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::PhoneSmsCode => {
                    ui.label("Enter the SMS code sent to your phone:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut flow.sms_code)
                            .desired_width(f32::INFINITY),
                    );
                    let enter =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Submit").clicked() || enter {
                            if flow.sms_code.trim().is_empty() {
                                flow.error = "Enter the SMS code.".into();
                            } else {
                                let tx = app.tx.clone();
                                spawn_phone_step(&tx, &mut flow);
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::PasskeyNew => {
                    ui.label("Please enter an encryption passkey. Leave blank to not encrypt (VERY INSECURE).");
                    ui.label("New passkey:");
                    ui.add(
                        egui::TextEdit::singleline(&mut flow.new_passkey)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Confirm new passkey:");
                    ui.add(
                        egui::TextEdit::singleline(&mut flow.confirm_passkey)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    if flow.new_passkey.is_empty() {
                        ui.colored_label(
                            egui::Color32::from_rgb(230, 170, 60),
                            "WARNING: You chose to not encrypt your files. Doing so imposes a security risk for yourself.",
                        );
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Continue").clicked() {
                            if flow.new_passkey.is_empty() {
                                app.push_notice(
                                    "Steam Login",
                                    "WARNING: You chose to not encrypt your files. Doing so imposes a security risk for yourself. If an attacker were to gain access to your computer, they could completely lock you out of your account and steal all your items.",
                                    true,
                                );
                                save_linked_account(app, &mut flow, false, None);
                                if flow.stage == LoginStage::Failed {
                                    // stay on the failed screen
                                }
                            } else if flow.new_passkey != flow.confirm_passkey {
                                flow.error = "Passkeys do not match.".into();
                            } else {
                                let key = flow.new_passkey.clone();
                                save_linked_account(app, &mut flow, true, Some(key));
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::PasskeyCurrent => {
                    ui.label("Please enter your current encryption passkey.");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut flow.current_passkey)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    let enter =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() || enter {
                            let key = flow.current_passkey.clone();
                            if !app.manifest.verify_passkey(&key) {
                                flow.error = "That passkey is invalid. Please enter the same passkey you used for your other accounts.".into();
                            } else {
                                save_linked_account(app, &mut flow, true, Some(key));
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                }
                LoginStage::ShowRevocation => {
                    ui.label("The Mobile Authenticator has not yet been linked. Before finalizing the authenticator, please write down your revocation code:");
                    ui.add_space(4.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new(&flow.revocation_code)
                                .size(28.0)
                                .monospace()
                                .strong(),
                        );
                    });
                    ui.add_space(6.0);
                    if ui.button("I have written down my revocation code").clicked() {
                        flow.stage = LoginStage::FinalizeInput;
                        flow.error.clear();
                        flow.sms_code.clear();
                        flow.revocation_input.clear();
                    }
                }
                LoginStage::FinalizeInput => {
                    ui.label("Please input the SMS code sent to your phone (leave blank if none):");
                    ui.add(
                        egui::TextEdit::singleline(&mut flow.sms_code)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Please enter your revocation code to ensure you've saved it:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut flow.revocation_input)
                            .desired_width(f32::INFINITY),
                    );
                    let enter =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !flow.error.is_empty() {
                        ui.colored_label(red, &flow.error);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Finalize").clicked() || enter {
                            try_finalize(app, &mut flow);
                        }
                        if ui.button("Cancel").clicked() {
                            close_and_remove = true;
                        }
                    });
                }
                LoginStage::Finalizing => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Finalizing authenticator...");
                    });
                }
                LoginStage::Success => {
                    ui.label(&flow.message);
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                }
                LoginStage::Failed => {
                    ui.colored_label(red, &flow.error);
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                }
            }
        });

    if close_and_remove {
        remove_saved_account(app, &mut flow);
        close = true;
    }
    if !close {
        app.login = Some(flow);
    }
}
