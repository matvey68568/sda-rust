//! `sda-gui` – egui port of the Steam Desktop Authenticator main window,
//! dialogs and windows.
//!
//! Layout mirrors `MainForm.cs`: account list with search on the left, the
//! Steam Guard code with countdown in the middle, the four action buttons at
//! the bottom, menus on top, plus dialogs for login, import, settings,
//! encryption, deactivation, welcome/import-config, passkey unlock and trade
//! confirmations.

mod confirmations;
mod login;

use eframe::egui;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};
use steam_auth::linker::AuthenticatorLinker;
use steam_auth::manifest::{ma_dir, ManifestError};
use steam_auth::time;
use steam_auth::{auth, Confirmation, Manifest, SteamGuardAccount};

/// Result of a background (network) task.
pub enum BgResult {
    TimeSynced(std::result::Result<i64, String>),
    ConfirmationsFetched {
        account_name: String,
        account: SteamGuardAccount,
        result: std::result::Result<Vec<Confirmation>, String>,
    },
    ConfirmationAction {
        account_name: String,
        confirmation_id: u64,
        label: String,
        result: std::result::Result<bool, String>,
    },
    PeriodicCheck {
        updated_accounts: Vec<SteamGuardAccount>,
        confirmations: Vec<(String, Confirmation)>,
        errors: Vec<String>,
    },
    TokenRefreshed {
        account_name: String,
        account: Option<SteamGuardAccount>,
        error: Option<String>,
    },
    LoginBegin(std::result::Result<auth::AuthSession, String>),
    LoginCodeSubmitted(std::result::Result<(), String>),
    LoginPoll(std::result::Result<auth::LoginResult, String>),
    AddAuthenticator(
        std::result::Result<(AuthenticatorLinker, steam_auth::LinkResult), String>,
    ),
    PhoneStep(
        std::result::Result<(AuthenticatorLinker, steam_auth::PhoneLinkResult), String>,
    ),
    FinalizeStep(
        std::result::Result<(AuthenticatorLinker, steam_auth::FinalizeResult), String>,
    ),
    Deactivated {
        account_name: String,
        scheme: i32,
        result: std::result::Result<bool, String>,
    },
}

#[derive(Clone)]
pub struct Notice {
    pub title: String,
    pub message: String,
    pub error: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    RemoveFromManifest,
    EnableAutoTrades,
    EnableAutoMarket,
}

pub struct ConfirmDialog {
    pub title: String,
    pub message: String,
    pub kind: ConfirmKind,
}

#[derive(Clone)]
pub enum InputAction {
    DeactivateConfirm { scheme: i32, code: String },
    ImportWithKey { path: PathBuf },
}

pub struct InputDialog {
    pub title: String,
    pub message: String,
    pub value: String,
    pub password: bool,
    pub action: InputAction,
}

pub struct UnlockState {
    pub passkey: String,
    pub error: String,
}

#[derive(Clone, Default)]
pub struct SettingsDraft {
    pub periodic: bool,
    pub interval: i32,
    pub check_all: bool,
    pub auto_market: bool,
    pub auto_trades: bool,
}

pub struct ConfirmationsWindow {
    pub open: bool,
    pub account_name: String,
    pub items: Vec<Confirmation>,
    pub error: Option<String>,
    pub loading: bool,
}

pub struct PopupState {
    pub open: bool,
    pub items: Vec<(String, Confirmation)>,
    pub status: String,
    pub pending: Option<(String, u64, bool)>, // account, id, accept
}

pub struct SdaApp {
    pub manifest: Manifest,
    pub passkey: Option<String>,
    pub accounts: Vec<SteamGuardAccount>,
    pub selected: usize,
    pub search: String,
    pub status: String,

    pub notices: VecDeque<Notice>,
    pub notice: Option<Notice>,
    pub confirm: Option<ConfirmDialog>,
    pub input_dialog: Option<InputDialog>,
    pub show_welcome: bool,
    pub unlock: Option<UnlockState>,

    pub show_settings: bool,
    pub settings: SettingsDraft,
    pub show_encryption: bool,
    pub enc_current: String,
    pub enc_new: String,
    pub enc_confirm: String,
    pub enc_error: String,

    pub show_deactivate_choice: bool,
    pub pending_deactivate_after_refresh: bool,

    pub confirmations: ConfirmationsWindow,
    pub popup: PopupState,
    pub login: Option<login::LoginFlow>,

    pub tx: Sender<BgResult>,
    pub rx: Receiver<BgResult>,

    pub last_periodic_check: Instant,
    pub periodic_running: bool,
    pub version: String,
    pub quit_requested: bool,
}

fn load_startup_manifest() -> (Manifest, Option<Notice>) {
    match Manifest::get() {
        Ok(m) => (m, None),
        Err(ManifestError::Parse) => {
            let notice = Notice {
                title: "Steam Desktop Authenticator".into(),
                message: "Your settings were unexpectedly corrupted and were reset to defaults."
                    .into(),
                error: false,
            };
            match Manifest::generate_new_manifest(true) {
                Ok(m) => (m, Some(notice)),
                Err(ManifestError::MaFileEncrypted) => (
                    Manifest::default(),
                    Some(Notice {
                        title: "Steam Desktop Authenticator".into(),
                        message: "Sorry, but SDA was unable to recover your accounts since you used encryption.\nYou'll need to recover your Steam accounts by removing the authenticator.".into(),
                        error: true,
                    }),
                ),
                Err(e) => (
                    Manifest::default(),
                    Some(Notice {
                        title: "Steam Desktop Authenticator".into(),
                        message: format!("Unable to read your settings: {e}"),
                        error: true,
                    }),
                ),
            }
        }
        Err(e) => (
            Manifest::default(),
            Some(Notice {
                title: "Steam Desktop Authenticator".into(),
                message: format!("Unable to read your settings: {e}"),
                error: true,
            }),
        ),
    }
}

impl SdaApp {
    fn new(cc: &eframe::CreationContext<'_>, key: Option<String>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());

        let (mut manifest, manifest_notice) = load_startup_manifest();
        let first_run_welcome = manifest.first_run && manifest.entries.is_empty();
        if !first_run_welcome {
            manifest.first_run = false;
            let _ = manifest.save();
        }

        let mut passkey = key.filter(|k| !k.is_empty());
        let mut unlock = None;
        if manifest.encrypted {
            match &passkey {
                Some(k) if manifest.verify_passkey(k) => {}
                Some(_) => {
                    passkey = None;
                    unlock = Some(UnlockState {
                        passkey: String::new(),
                        error: "That passkey is invalid.".into(),
                    });
                }
                None => {
                    unlock = Some(UnlockState {
                        passkey: String::new(),
                        error: String::new(),
                    });
                }
            }
        }

        let (tx, rx) = channel();
        let mut notices = VecDeque::new();
        if let Some(n) = manifest_notice {
            notices.push_back(n);
        }

        let mut app = SdaApp {
            manifest,
            passkey,
            accounts: Vec::new(),
            selected: 0,
            search: String::new(),
            status: String::new(),
            notices,
            notice: None,
            confirm: None,
            input_dialog: None,
            show_welcome: first_run_welcome,
            unlock,
            show_settings: false,
            settings: SettingsDraft::default(),
            show_encryption: false,
            enc_current: String::new(),
            enc_new: String::new(),
            enc_confirm: String::new(),
            enc_error: String::new(),
            show_deactivate_choice: false,
            pending_deactivate_after_refresh: false,
            confirmations: ConfirmationsWindow {
                open: false,
                account_name: String::new(),
                items: Vec::new(),
                error: None,
                loading: false,
            },
            popup: PopupState {
                open: false,
                items: Vec::new(),
                status: String::new(),
                pending: None,
            },
            login: None,
            tx,
            rx,
            last_periodic_check: Instant::now(),
            periodic_running: false,
            version: env!("CARGO_PKG_VERSION").to_string(),
            quit_requested: false,
        };
        app.reload_accounts();

        // Align the clock with Steam in the background.
        let tx = app.tx.clone();
        std::thread::spawn(move || {
            let result = time::align_time().map_err(|e| e.to_string());
            let _ = tx.send(BgResult::TimeSynced(result));
        });

        app
    }

    pub fn spawn<F>(&self, f: F)
    where
        F: FnOnce() -> BgResult + Send + 'static,
    {
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
    }

    pub fn push_notice(&mut self, title: &str, message: impl Into<String>, error: bool) {
        self.notices.push_back(Notice {
            title: title.to_string(),
            message: message.into(),
            error,
        });
    }

    pub fn reload_accounts(&mut self) {
        match self.manifest.get_all_accounts(self.passkey.as_deref(), -1) {
            Ok(mut accounts) => {
                accounts.sort_by(|a, b| {
                    a.account_name_str()
                        .to_lowercase()
                        .cmp(&b.account_name_str().to_lowercase())
                });
                self.accounts = accounts;
                self.selected = 0;
            }
            Err(e) => {
                self.accounts.clear();
                self.status = format!("Failed to load accounts: {e}");
            }
        }
    }

    pub fn selected_account(&self) -> Option<&SteamGuardAccount> {
        self.accounts.get(self.selected)
    }

    /// Saves an updated account copy (e.g. refreshed tokens) to memory and disk.
    pub fn persist_account(&mut self, account: &SteamGuardAccount) {
        if let Some(idx) = self
            .accounts
            .iter()
            .position(|a| a.account_name_str() == account.account_name_str())
        {
            self.accounts[idx] = account.clone();
        }
        if let Err(e) = self.manifest.save_account(
            account,
            self.manifest.encrypted,
            self.passkey.as_deref(),
        ) {
            self.status = format!("Failed to save account: {e}");
        }
    }

    pub fn find_account(&self, name: &str) -> Option<SteamGuardAccount> {
        self.accounts
            .iter()
            .find(|a| a.account_name_str().eq_ignore_ascii_case(name))
            .cloned()
    }

    /// Current Steam time without triggering a network call.
    pub fn steam_time(&self) -> i64 {
        time::now_unix() + time::current_offset()
    }

    // ------------------------------------------------------------------
    // Background results
    // ------------------------------------------------------------------

    fn handle_bg(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgResult::TimeSynced(Ok(_)) => {
                    self.status.clear();
                }
                BgResult::TimeSynced(Err(e)) => {
                    self.status = format!("Could not align time with Steam ({e}); using local clock.");
                }
                BgResult::ConfirmationsFetched {
                    account_name,
                    account,
                    result,
                } => {
                    let changed = self
                        .find_account(&account_name)
                        .map(|old| {
                            old.session.as_ref().map(|s| s.access_token.clone())
                                != account.session.as_ref().map(|s| s.access_token.clone())
                        })
                        .unwrap_or(false);
                    if changed {
                        self.persist_account(&account);
                    }
                    if self.confirmations.account_name == account_name {
                        self.confirmations.loading = false;
                        match result {
                            Ok(items) => {
                                self.confirmations.items = items;
                                self.confirmations.error = None;
                            }
                            Err(e) => {
                                self.confirmations.items.clear();
                                self.confirmations.error = Some(e);
                            }
                        }
                    }
                }
                BgResult::ConfirmationAction {
                    account_name,
                    confirmation_id,
                    label,
                    result,
                } => {
                    let success = matches!(result, Ok(true));
                    match result {
                        Ok(true) => {
                            self.status = format!("{label} confirmed.");
                            if self.popup.open {
                                self.popup
                                    .items
                                    .retain(|(n, c)| !(n == &account_name && c.id == confirmation_id));
                                self.popup.status.clear();
                            }
                        }
                        Ok(false) => {
                            self.status = format!("Steam refused: {label}.");
                            if self.popup.open {
                                self.popup.status = "Steam refused the request.".into();
                            }
                        }
                        Err(e) => {
                            self.status = format!("{label} failed: {e}");
                            if self.popup.open {
                                self.popup.status = format!("Failed: {e}");
                            }
                        }
                    }
                    if self.popup.open {
                        self.popup.pending = None;
                        if self.popup.items.is_empty() {
                            self.popup.open = false;
                        }
                    }
                    if success
                        && self.confirmations.open
                        && self.confirmations.account_name == account_name
                    {
                        self.refresh_confirmations_window();
                    }
                }
                BgResult::PeriodicCheck {
                    updated_accounts,
                    confirmations,
                    errors,
                } => {
                    self.periodic_running = false;
                    for acc in &updated_accounts {
                        self.persist_account(acc);
                    }
                    if !errors.is_empty() {
                        self.status = format!("Confirmation check: {}", errors.join("; "));
                    }
                    if !confirmations.is_empty() {
                        self.popup.items.extend(confirmations);
                        self.popup.open = true;
                        self.popup.status.clear();
                    }
                }
                BgResult::TokenRefreshed {
                    account_name,
                    account,
                    error,
                } => {
                    if let Some(acc) = account {
                        self.persist_account(&acc);
                    }
                    if let Some(e) = error {
                        self.push_notice("Deactivate Authenticator Error", e, true);
                        self.pending_deactivate_after_refresh = false;
                    } else if self.pending_deactivate_after_refresh {
                        self.pending_deactivate_after_refresh = false;
                        let _ = account_name;
                        self.show_deactivate_choice = true;
                    }
                }
                BgResult::LoginBegin(result) => login::on_login_begin(self, result),
                BgResult::LoginCodeSubmitted(result) => login::on_code_submitted(self, result),
                BgResult::LoginPoll(result) => login::on_login_poll(self, result),
                BgResult::AddAuthenticator(result) => login::on_add_authenticator(self, result),
                BgResult::PhoneStep(result) => login::on_phone_step(self, result),
                BgResult::FinalizeStep(result) => login::on_finalize_step(self, result),
                BgResult::Deactivated {
                    account_name,
                    scheme,
                    result,
                } => match result {
                    Ok(true) => {
                        let message = format!(
                            "Steam Guard {}. maFile will be deleted after hitting okay.",
                            if scheme == 2 {
                                "removed completely"
                            } else {
                                "switched to emails"
                            }
                        );
                        if let Some(acc) = self.find_account(&account_name) {
                            self.manifest.remove_account(&acc, true);
                        }
                        self.reload_accounts();
                        self.push_notice("Deactivate Authenticator", message, false);
                    }
                    Ok(false) => self.push_notice(
                        "Deactivate Authenticator",
                        "Steam Guard failed to deactivate.",
                        true,
                    ),
                    Err(e) => self.push_notice("Deactivate Authenticator Error", e, true),
                },
            }
        }
        if self.notice.is_none() {
            if let Some(n) = self.notices.pop_front() {
                self.notice = Some(n);
            }
        }
        // Keep repainting while background work may be in flight.
        if !self.rx_is_empty_hint() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn rx_is_empty_hint(&self) -> bool {
        // `try_recv` already drained the channel; wake up periodically while
        // something is running so results are picked up promptly.
        self.confirmations.loading
            || self.periodic_running
            || self.popup.pending.is_some()
            || self
                .login
                .as_ref()
                .map(|l| l.is_busy())
                .unwrap_or(false)
    }

    // ------------------------------------------------------------------
    // Periodic confirmation checking (MainForm.timerTradesPopup_Tick)
    // ------------------------------------------------------------------

    fn tick(&mut self, ctx: &egui::Context) {
        ctx.request_repaint_after(Duration::from_millis(250));

        if !self.manifest.periodic_checking || self.periodic_running {
            return;
        }
        if self.passkey.is_none() && self.manifest.encrypted {
            return;
        }
        let interval = Duration::from_secs(self.manifest.periodic_checking_interval.max(1) as u64);
        if self.last_periodic_check.elapsed() < interval {
            return;
        }
        if self.accounts.is_empty() {
            return;
        }
        self.last_periodic_check = Instant::now();

        let accounts: Vec<SteamGuardAccount> = if self.manifest.check_all_accounts {
            self.accounts.clone()
        } else {
            match self.selected_account() {
                Some(acc) => vec![acc.clone()],
                None => return,
            }
        };
        let auto_trades = self.manifest.auto_confirm_trades;
        let auto_market = self.manifest.auto_confirm_market_transactions;
        let encrypted = self.manifest.encrypted;
        let passkey = self.passkey.clone();

        self.periodic_running = true;
        self.status = "Checking confirmations...".into();
        self.spawn(move || {
            let mut updated_accounts = Vec::new();
            let mut manual = Vec::new();
            let mut errors = Vec::new();

            for mut acc in accounts {
                let name = acc.account_name_str().to_string();
                let session = match acc.session.clone() {
                    Some(s) => s,
                    None => {
                        errors.push(format!("{name}: no session"));
                        continue;
                    }
                };
                if session.is_refresh_token_expired() {
                    errors.push(format!("{name}: session expired"));
                    continue;
                }
                if session.is_access_token_expired() {
                    let mut refreshed = session.clone();
                    if let Err(e) = refreshed.refresh_access_token(false) {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                    acc.session = Some(refreshed);
                    updated_accounts.push(acc.clone());
                }

                let confs = match acc.fetch_confirmations() {
                    Ok(c) => c,
                    Err(e) => {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                };

                let mut auto_accept = Vec::new();
                for conf in confs {
                    let auto = (conf.is_market_listing() && auto_market)
                        || (conf.is_trade() && auto_trades);
                    if auto {
                        auto_accept.push(conf);
                    } else {
                        manual.push((name.clone(), conf));
                    }
                }
                if !auto_accept.is_empty() {
                    match acc.accept_multiple_confirmations(&auto_accept) {
                        Ok(true) => {}
                        Ok(false) => errors.push(format!("{name}: Steam refused auto-confirm")),
                        Err(e) => errors.push(format!("{name}: auto-confirm failed: {e}")),
                    }
                }
            }

            // Persist refreshed sessions even if we also need the manifest.
            let _ = (encrypted, passkey);
            BgResult::PeriodicCheck {
                updated_accounts,
                confirmations: manual,
                errors,
            }
        });
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    fn menu_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("menu_bar").show(ctx, |ui| {
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Import Account…").clicked() {
                        ui.close_menu();
                        self.start_import_dialog();
                    }
                    if ui.button("Settings").clicked() {
                        ui.close_menu();
                        self.open_settings();
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        ui.close_menu();
                        self.quit_requested = true;
                    }
                });
                ui.menu_button("Selected Account", |ui| {
                    let has_account = self.selected_account().is_some();
                    if ui
                        .add_enabled(has_account, egui::Button::new("Login Again"))
                        .clicked()
                    {
                        ui.close_menu();
                        self.start_refresh_login();
                    }
                    if ui
                        .add_enabled(has_account, egui::Button::new("Deactivate Authenticator"))
                        .clicked()
                    {
                        ui.close_menu();
                        self.start_deactivate();
                    }
                    if ui
                        .add_enabled(has_account, egui::Button::new("Remove from Manifest"))
                        .clicked()
                    {
                        ui.close_menu();
                        self.start_remove_from_manifest();
                    }
                });
                ui.menu_button("Encryption", |ui| {
                    let label = if self.manifest.encrypted {
                        "Manage Encryption"
                    } else {
                        "Setup Encryption"
                    };
                    if ui
                        .add_enabled(!self.accounts.is_empty() || self.manifest.encrypted, egui::Button::new(label))
                        .clicked()
                    {
                        ui.close_menu();
                        self.open_encryption_dialog();
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("About").clicked() {
                        ui.close_menu();
                        self.push_notice(
                            "About",
                            format!(
                                "Steam Desktop Authenticator {} (Rust port)\n\nA desktop implementation of Steam's mobile authenticator app.\nNot affiliated with Steam or Scrap.TF in any way!",
                                self.version
                            ),
                            false,
                        );
                    }
                });
            });
        });
    }

    fn accounts_panel(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("accounts_panel")
            .resizable(true)
            .default_width(210.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Search:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("account name")
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.separator();

                let filter = self.search.trim().to_lowercase();
                let mut clicked: Option<usize> = None;
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if self.accounts.is_empty() {
                        ui.add_space(8.0);
                        if self.manifest.encrypted && self.passkey.is_none() {
                            ui.label(egui::RichText::new("Locked (passkey required)").weak());
                        } else {
                            ui.label(egui::RichText::new("No accounts").weak());
                        }
                    }
                    for (i, acc) in self.accounts.iter().enumerate() {
                        let name = acc.account_name_str();
                        if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                            continue;
                        }
                        if ui
                            .selectable_label(self.selected == i, name)
                            .clicked()
                        {
                            clicked = Some(i);
                        }
                    }
                });
                if let Some(i) = clicked {
                    self.selected = i;
                }
            });
    }

    fn central_panel(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            let steam_time = self.steam_time();
            let seconds_left = 30 - steam_time.rem_euclid(30);
            let elapsed = (30 - seconds_left) as f32 / 30.0;

            if let Some(acc) = self.accounts.get(self.selected).cloned() {
                let code = acc.generate_steam_guard_code_for_time(steam_time);
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.heading(format!("Account: {}", acc.account_name_str()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Copy").clicked() {
                            ctx.copy_text(code.clone());
                            self.status = "Copied to clipboard.".into();
                        }
                    });
                });
                ui.add_space(18.0);

                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(if code.is_empty() { "-----" } else { &code })
                            .size(64.0)
                            .monospace()
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(elapsed)
                            .desired_width(260.0)
                            .text(format!("Next code in {seconds_left}s")),
                    );
                    ui.add_space(10.0);
                    let sid = acc.session.as_ref().map(|s| s.steam_id).unwrap_or(0);
                    ui.label(egui::RichText::new(format!("SteamID: {sid}")).weak().small());
                    let session_ok = acc
                        .session
                        .as_ref()
                        .map(|s| !s.is_refresh_token_expired())
                        .unwrap_or(false);
                    if !session_ok {
                        ui.colored_label(
                            egui::Color32::from_rgb(230, 160, 60),
                            "Session expired — use Selected Account → Login Again",
                        );
                    } else if acc
                        .session
                        .as_ref()
                        .map(|s| s.is_access_token_expired())
                        .unwrap_or(false)
                    {
                        ui.colored_label(
                            egui::Color32::from_rgb(230, 160, 60),
                            "Access token expired — it will be refreshed when needed",
                        );
                    }
                });
            } else {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(
                            "No account selected.\nUse File → Import Account or the Login button to add one.",
                        )
                        .weak(),
                    );
                });
            }

            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(&self.status).small());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(egui::RichText::new(format!("v{}", self.version)).weak().small());
                    });
                });
            });
        });
    }

    fn bottom_buttons(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("buttons_panel").show(ctx, |ui| {
            ui.add_space(4.0);
            let width = (ui.available_width() - 24.0) / 4.0;
            ui.horizontal(|ui| {
                if ui
                    .add_sized([width, 32.0], egui::Button::new("Login / Add Account"))
                    .clicked()
                {
                    self.start_initial_login();
                }
                let has_account = self.selected_account().is_some();
                if ui
                    .add_enabled_ui(has_account, |ui| {
                        ui.add_sized([width, 32.0], egui::Button::new("Trade Confirmations"))
                    })
                    .inner
                    .clicked()
                {
                    self.open_confirmations_window();
                }
                let enc_label = if self.manifest.encrypted {
                    "Manage Encryption"
                } else {
                    "Setup Encryption"
                };
                if ui
                    .add_enabled(
                        !self.accounts.is_empty() || self.manifest.encrypted,
                        egui::Button::new(enc_label).min_size(egui::vec2(width, 32.0)),
                    )
                    .clicked()
                {
                    self.open_encryption_dialog();
                }
                if ui
                    .add_sized([width, 32.0], egui::Button::new("Settings"))
                    .clicked()
                {
                    self.open_settings();
                }
            });
            ui.add_space(4.0);
        });
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = self.show_settings;
        egui::Window::new("Settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.set_min_width(360.0);
                ui.checkbox(&mut self.settings.periodic, "Periodic confirmation checking");
                ui.add_enabled_ui(self.settings.periodic, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Check interval (seconds):");
                        ui.add(
                            egui::DragValue::new(&mut self.settings.interval)
                                .range(1..=3600)
                                .speed(1.0),
                        );
                    });
                    ui.checkbox(&mut self.settings.check_all, "Check all accounts");
                    let r = ui.checkbox(
                        &mut self.settings.auto_market,
                        "Automatically confirm market transactions",
                    );
                    if r.changed() && self.settings.auto_market {
                        self.settings.auto_market = false;
                        self.confirm = Some(ConfirmDialog {
                            title: "Warning!".into(),
                            message: "Warning: enabling this will severely reduce the security of your items! Use of this option is at your own risk. Would you like to continue?".into(),
                            kind: ConfirmKind::EnableAutoMarket,
                        });
                    }
                    let r = ui.checkbox(
                        &mut self.settings.auto_trades,
                        "Automatically confirm trades",
                    );
                    if r.changed() && self.settings.auto_trades {
                        self.settings.auto_trades = false;
                        self.confirm = Some(ConfirmDialog {
                            title: "Warning!".into(),
                            message: "Warning: enabling this will severely reduce the security of your items! Use of this option is at your own risk. Would you like to continue?".into(),
                            kind: ConfirmKind::EnableAutoTrades,
                        });
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        self.manifest.periodic_checking = self.settings.periodic;
                        self.manifest.periodic_checking_interval = self.settings.interval.max(1);
                        self.manifest.check_all_accounts = self.settings.check_all;
                        self.manifest.auto_confirm_market_transactions = self.settings.auto_market;
                        self.manifest.auto_confirm_trades = self.settings.auto_trades;
                        if self.manifest.save().unwrap_or(false) {
                            self.status = "Settings saved.".into();
                            self.show_settings = false;
                        } else {
                            self.push_notice(
                                "Settings",
                                "Unable to save manifest.json.",
                                true,
                            );
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_settings = false;
                    }
                });
            });
        if !open {
            self.show_settings = false;
        }
    }

    fn encryption_window(&mut self, ctx: &egui::Context) {
        if !self.show_encryption {
            return;
        }
        let encrypted = self.manifest.encrypted;
        let mut open = self.show_encryption;
        let mut close_after = false;
        let title = if encrypted {
            "Manage Encryption"
        } else {
            "Setup Encryption"
        };
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.set_min_width(380.0);
                if encrypted {
                    ui.label("Enter current passkey");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.enc_current)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                }
                ui.label(if encrypted {
                    "Enter new passkey, or leave blank to remove encryption."
                } else {
                    "Enter a new passkey for your files."
                });
                ui.add(
                    egui::TextEdit::singleline(&mut self.enc_new)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Confirm new passkey");
                ui.add(
                    egui::TextEdit::singleline(&mut self.enc_confirm)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                if !self.enc_error.is_empty() {
                    ui.colored_label(egui::Color32::from_rgb(230, 90, 90), &self.enc_error);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let action_label = if encrypted {
                        if self.enc_new.is_empty() {
                            "Remove Encryption"
                        } else {
                            "Change Passkey"
                        }
                    } else {
                        "Set Passkey"
                    };
                    if ui.button(action_label).clicked() {
                        if encrypted {
                            let current = self.enc_current.clone();
                            if !self.manifest.verify_passkey(&current) {
                                self.enc_error = "That passkey is invalid.".into();
                            } else if self.enc_new != self.enc_confirm {
                                self.enc_error = "Passkeys do not match.".into();
                            } else if self.enc_new.is_empty() {
                                match self.manifest.change_encryption_key(Some(&current), None) {
                                    Ok(true) => {
                                        self.passkey = None;
                                        self.enc_current.clear();
                                        self.enc_new.clear();
                                        self.enc_confirm.clear();
                                        self.enc_error.clear();
                                        self.reload_accounts();
                                        self.push_notice(
                                            "Manage Encryption",
                                            "Passkey successfully removed.",
                                            false,
                                        );
                                        close_after = true;
                                    }
                                    Ok(false) | Err(_) => {
                                        self.enc_error = "Unable to remove passkey.".into()
                                    }
                                }
                            } else {
                                match self.manifest.change_encryption_key(
                                    Some(&current),
                                    Some(&self.enc_new),
                                ) {
                                    Ok(true) => {
                                        self.passkey = Some(self.enc_new.clone());
                                        self.enc_current.clear();
                                        self.enc_new.clear();
                                        self.enc_confirm.clear();
                                        self.enc_error.clear();
                                        self.reload_accounts();
                                        self.push_notice(
                                            "Manage Encryption",
                                            "Passkey successfully changed.",
                                            false,
                                        );
                                        close_after = true;
                                    }
                                    Ok(false) | Err(_) => {
                                        self.enc_error = "Unable to change passkey.".into()
                                    }
                                }
                            }
                        } else {
                            // Setup encryption for the first time.
                            if self.enc_new.is_empty() {
                                self.push_notice(
                                    "Setup Encryption",
                                    "WARNING: You chose to not encrypt your files. Doing so imposes a security risk for yourself. If an attacker were to gain access to your computer, they could completely lock you out of your account and steal all your items.",
                                    true,
                                );
                            } else if self.enc_new != self.enc_confirm {
                                self.enc_error = "Passkeys do not match.".into();
                            } else {
                                match self.manifest.change_encryption_key(None, Some(&self.enc_new))
                                {
                                    Ok(true) => {
                                        self.passkey = Some(self.enc_new.clone());
                                        self.enc_new.clear();
                                        self.enc_confirm.clear();
                                        self.enc_error.clear();
                                        self.reload_accounts();
                                        self.push_notice(
                                            "Setup Encryption",
                                            "Passkey successfully set.",
                                            false,
                                        );
                                        close_after = true;
                                    }
                                    Ok(false) | Err(_) => {
                                        self.enc_error = "Unable to set passkey.".into()
                                    }
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        close_after = true;
                    }
                });
            });
        if !open || close_after {
            self.show_encryption = false;
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        // 1. Notice (modal, one at a time).
        if let Some(notice) = self.notice.clone() {
            let mut ok = false;
            egui::Window::new(notice.title.clone())
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(440.0);
                    if notice.error {
                        ui.colored_label(egui::Color32::from_rgb(230, 90, 90), &notice.message);
                    } else {
                        ui.label(&notice.message);
                    }
                    ui.add_space(8.0);
                    ui.vertical_centered(|ui| {
                        if ui.button("OK").clicked() {
                            ok = true;
                        }
                    });
                });
            if ok {
                self.notice = None;
            }
            return;
        }

        // 2. Confirm dialog (Yes/No).
        if let Some(confirm) = self.confirm.take() {
            let mut answer: Option<bool> = None;
            egui::Window::new(confirm.title.clone())
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(440.0);
                    ui.label(&confirm.message);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Yes").clicked() {
                            answer = Some(true);
                        }
                        if ui.button("No").clicked() {
                            answer = Some(false);
                        }
                    });
                });
            match answer {
                Some(true) => self.confirm_yes(confirm.kind),
                Some(false) => {}
                None => self.confirm = Some(confirm),
            }
            return;
        }

        // 3. Input dialog.
        if let Some(mut dialog) = self.input_dialog.take() {
            let mut submit = false;
            let mut cancel = false;
            egui::Window::new(dialog.title.clone())
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(440.0);
                    ui.label(&dialog.message);
                    let edit = egui::TextEdit::singleline(&mut dialog.value)
                        .desired_width(f32::INFINITY);
                    let edit = if dialog.password { edit.password(true) } else { edit };
                    let resp = ui.add(edit);
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            submit = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if submit {
                self.input_dialog_submit(dialog);
            } else if !cancel {
                self.input_dialog = Some(dialog);
            }
            return;
        }

        // 4. Welcome / first run.
        if self.show_welcome {
            let mut just_start = false;
            let mut import_config = false;
            egui::Window::new("Welcome to Steam Desktop Authenticator")
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(460.0);
                    ui.label(
                        "It looks like this is your first time running SDA. You can start fresh, \
                         or import an existing SDA installation (accounts and settings).",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Just Start").clicked() {
                            just_start = true;
                        }
                        if ui.button("Import Config…").clicked() {
                            import_config = true;
                        }
                    });
                });
            if just_start {
                self.show_welcome = false;
                self.manifest.first_run = false;
                let _ = self.manifest.save();
            } else if import_config {
                self.import_config_from_folder();
            }
            return;
        }

        // 5. Unlock dialog.
        if let Some(mut unlock) = self.unlock.take() {
            let mut submit = false;
            let mut quit = false;
            egui::Window::new("Steam Desktop Authenticator")
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(380.0);
                    ui.label("Please enter your encryption passkey.");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut unlock.passkey)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    if !unlock.error.is_empty() {
                        ui.colored_label(egui::Color32::from_rgb(230, 90, 90), &unlock.error);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Unlock").clicked() {
                            submit = true;
                        }
                        if ui.button("Quit").clicked() {
                            quit = true;
                        }
                    });
                });
            if submit {
                if self.manifest.verify_passkey(&unlock.passkey) {
                    self.passkey = Some(unlock.passkey);
                    self.reload_accounts();
                } else {
                    unlock.passkey.clear();
                    unlock.error = "That passkey is invalid.".into();
                    self.unlock = Some(unlock);
                }
            } else if quit {
                self.quit_requested = true;
            } else {
                self.unlock = Some(unlock);
            }
            return;
        }

        // 6. Deactivate choice (Yes/No/Cancel).
        if self.show_deactivate_choice {
            let account_name = self
                .selected_account()
                .map(|a| a.account_name_str().to_string())
                .unwrap_or_default();
            let mut choice: Option<i32> = None;
            let mut cancel = false;
            egui::Window::new(format!("Deactivate Authenticator: {account_name}"))
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(460.0);
                    ui.label(
                        "Would you like to remove Steam Guard completely?\n\
                         Yes - Remove Steam Guard completely.\n\
                         No - Switch back to Email authentication.",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Yes (remove completely)").clicked() {
                            choice = Some(2);
                        }
                        if ui.button("No (switch to email)").clicked() {
                            choice = Some(1);
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if let Some(scheme) = choice {
                self.show_deactivate_choice = false;
                if let Some(acc) = self.selected_account() {
                    let code = acc.generate_steam_guard_code_for_time(self.steam_time());
                    let name = acc.account_name_str().to_string();
                    self.input_dialog = Some(InputDialog {
                        title: "Deactivate Authenticator".into(),
                        message: format!(
                            "Removing Steam Guard from {name}. Enter this confirmation code: {code}"
                        ),
                        value: String::new(),
                        password: false,
                        action: InputAction::DeactivateConfirm { scheme, code },
                    });
                }
            } else if cancel {
                self.show_deactivate_choice = false;
                self.push_notice(
                    "Deactivate Authenticator",
                    "Steam Guard was not removed. No action was taken.",
                    false,
                );
            }
            return;
        }

        // 7. Login flow.
        if self.login.is_some() {
            login::show_login_dialog(self, ctx);
        }
    }

    fn confirm_yes(&mut self, kind: ConfirmKind) {
        match kind {
            ConfirmKind::EnableAutoTrades => self.settings.auto_trades = true,
            ConfirmKind::EnableAutoMarket => self.settings.auto_market = true,
            ConfirmKind::RemoveFromManifest => {
                if let Some(acc) = self.selected_account().cloned() {
                    self.manifest.remove_account(&acc, false);
                    self.reload_accounts();
                    self.push_notice(
                        "Remove from manifest",
                        "Account removed from manifest.\nYou can now move its maFile to another computer and import it using the File menu.",
                        false,
                    );
                }
            }
        }
    }

    fn input_dialog_submit(&mut self, dialog: InputDialog) {
        match dialog.action {
            InputAction::DeactivateConfirm { scheme, code } => {
                if !dialog.value.trim().eq_ignore_ascii_case(&code) {
                    self.push_notice(
                        "Deactivate Authenticator",
                        "Confirmation codes do not match. Steam Guard not removed.",
                        true,
                    );
                    return;
                }
                if let Some(acc) = self.selected_account().cloned() {
                    let name = acc.account_name_str().to_string();
                    self.spawn(move || {
                        let result = acc
                            .deactivate_authenticator(scheme)
                            .map_err(|e| e.to_string());
                        BgResult::Deactivated {
                            account_name: name,
                            scheme,
                            result,
                        }
                    });
                }
            }
            InputAction::ImportWithKey { path } => {
                let key = dialog.value.trim().to_string();
                self.import_mafile_with_key(&path, &key);
            }
        }
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    fn open_settings(&mut self) {
        self.settings = SettingsDraft {
            periodic: self.manifest.periodic_checking,
            interval: self.manifest.periodic_checking_interval,
            check_all: self.manifest.check_all_accounts,
            auto_market: self.manifest.auto_confirm_market_transactions,
            auto_trades: self.manifest.auto_confirm_trades,
        };
        self.show_settings = true;
    }

    fn open_encryption_dialog(&mut self) {
        self.enc_current.clear();
        self.enc_new.clear();
        self.enc_confirm.clear();
        self.enc_error.clear();
        self.show_encryption = true;
    }

    fn start_initial_login(&mut self) {
        self.login = Some(login::LoginFlow::new(login::LoginMode::Initial, None));
    }

    fn start_refresh_login(&mut self) {
        let Some(acc) = self.selected_account() else {
            return;
        };
        let name = acc.account_name_str().to_string();
        self.login = Some(login::LoginFlow::new(
            login::LoginMode::Refresh { account_name: name.clone() },
            Some(name),
        ));
    }

    fn start_remove_from_manifest(&mut self) {
        if self.manifest.encrypted {
            self.push_notice(
                "Remove from manifest",
                "You cannot remove accounts from the manifest file while it is encrypted.",
                true,
            );
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Remove from manifest".into(),
            message: "This will remove the selected account from the manifest file.\nUse this to move a maFile to another computer.\nThis will NOT delete your maFile.".into(),
            kind: ConfirmKind::RemoveFromManifest,
        });
    }

    fn start_deactivate(&mut self) {
        let Some(acc) = self.selected_account().cloned() else {
            return;
        };
        let session = match acc.session.clone() {
            Some(s) => s,
            None => {
                self.push_notice(
                    "Deactivate Authenticator",
                    "Your session has expired. Use the login again button under the selected account menu.",
                    true,
                );
                return;
            }
        };
        if session.is_refresh_token_expired() {
            self.push_notice(
                "Deactivate Authenticator",
                "Your session has expired. Use the login again button under the selected account menu.",
                true,
            );
            return;
        }
        if session.is_access_token_expired() {
            self.pending_deactivate_after_refresh = true;
            self.status = "Refreshing session...".into();
            let name = acc.account_name_str().to_string();
            self.spawn(move || {
                let mut updated = acc.clone();
                let mut s = session.clone();
                match s.refresh_access_token(false) {
                    Ok(()) => {
                        updated.session = Some(s);
                        BgResult::TokenRefreshed {
                            account_name: name,
                            account: Some(updated),
                            error: None,
                        }
                    }
                    Err(e) => BgResult::TokenRefreshed {
                        account_name: name,
                        account: None,
                        error: Some(e.to_string()),
                    },
                }
            });
        } else {
            self.show_deactivate_choice = true;
        }
    }

    fn import_config_from_folder(&mut self) {
        let Some(folder) = rfd::FileDialog::new()
            .set_title("Select the folder of your old Steam Desktop Authenticator install")
            .pick_folder()
        else {
            return;
        };

        let source = if folder.join("maFiles").is_dir() {
            folder.join("maFiles")
        } else if folder.join("manifest.json").is_file() {
            folder.clone()
        } else {
            self.push_notice(
                "Error",
                "This folder does not contain either a manifest.json or an maFiles folder.\nPlease select the location where you had Steam Desktop Authenticator installed.",
                true,
            );
            return;
        };

        let target = ma_dir();
        if let Err(e) = std::fs::create_dir_all(&target) {
            self.push_notice("Import accounts", format!("Unable to create maFiles: {e}"), true);
            return;
        }
        if let Err(e) = copy_dir_contents(&source, &target) {
            self.push_notice("Import accounts", format!("Unable to copy files: {e}"), true);
            return;
        }

        // Reload the manifest from the imported directory.
        Manifest::invalidate_cache();
        match Manifest::get_force() {
            Ok(mut m) => {
                m.first_run = false;
                let _ = m.save();
                self.manifest = m;
            }
            Err(ManifestError::Parse) => {
                self.push_notice(
                    "Steam Desktop Authenticator",
                    "Your settings were unexpectedly corrupted and were reset to defaults.",
                    false,
                );
                match Manifest::generate_new_manifest(true) {
                    Ok(m) => self.manifest = m,
                    Err(ManifestError::MaFileEncrypted) => {
                        self.push_notice(
                            "Steam Desktop Authenticator",
                            "Sorry, but SDA was unable to recover your accounts since you used encryption.\nYou'll need to recover your Steam accounts by removing the authenticator.",
                            true,
                        );
                        self.show_welcome = false;
                        return;
                    }
                    Err(e) => {
                        self.push_notice("Steam Desktop Authenticator", e.to_string(), true);
                        self.show_welcome = false;
                        return;
                    }
                }
            }
            Err(e) => {
                self.push_notice("Steam Desktop Authenticator", e.to_string(), true);
                self.show_welcome = false;
                return;
            }
        }

        self.show_welcome = false;
        self.passkey = None;
        if self.manifest.encrypted {
            self.unlock = Some(UnlockState {
                passkey: String::new(),
                error: String::new(),
            });
        } else {
            self.reload_accounts();
        }
        self.push_notice(
            "Import accounts",
            "All accounts and settings have been imported! Click OK to continue.",
            false,
        );
    }

    fn start_import_dialog(&mut self) {
        if self.manifest.encrypted {
            self.push_notice(
                "Account Import",
                "You can't import an .maFile because the existing account in the app is encrypted.\nDecrypt it and try again.",
                true,
            );
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .set_title("Open maFile")
            .add_filter("maFiles (.maFile)", &["maFile"])
            .add_filter("All Files", &["*"])
            .pick_file()
        else {
            return;
        };

        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                self.push_notice("Account Import", format!("Unable to read file: {e}"), true);
                return;
            }
        };

        match serde_json::from_str::<SteamGuardAccount>(&contents) {
            Ok(account) => self.finish_import_account(account),
            Err(_) => {
                // Possibly an encrypted maFile from another install: ask for
                // the source passkey.
                self.input_dialog = Some(InputDialog {
                    title: "Account Import".into(),
                    message: "This maFile is not plaintext JSON. If it comes from an encrypted SDA install, enter that install's encryption passkey (leave blank to cancel):".into(),
                    value: String::new(),
                    password: true,
                    action: InputAction::ImportWithKey { path },
                });
            }
        }
    }

    fn import_mafile_with_key(&mut self, path: &Path, key: &str) {
        if key.is_empty() {
            return;
        }
        let file_name = match path.file_name() {
            Some(n) => n.to_string_lossy().to_string(),
            None => return,
        };
        let contents = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                self.push_notice("Account Import", format!("Unable to read file: {e}"), true);
                return;
            }
        };
        let source_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let manifest_path = source_dir.join("manifest.json");
        if !manifest_path.exists() {
            self.push_notice("Account Import", "manifest.json is missing!\nImport Failed.", true);
            return;
        }
        let source_manifest: Manifest = match std::fs::read_to_string(&manifest_path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
            Ok(m) => m,
            Err(_) => {
                self.push_notice(
                    "Account Import",
                    "Invalid content inside manifest.json!\nImport Failed.",
                    true,
                );
                return;
            }
        };
        let Some(entry) = source_manifest.entries.iter().find(|e| e.filename == file_name) else {
            self.push_notice(
                "Account Import",
                "Account not found inside manifest.json.\nImport Failed.",
                true,
            );
            return;
        };
        let (Some(salt), Some(iv)) = (
            entry.salt.as_deref().filter(|s| !s.is_empty()),
            entry.iv.as_deref().filter(|s| !s.is_empty()),
        ) else {
            self.push_notice(
                "Account Import",
                "manifest.json does not contain encryption data for this account.\nYour account may be unencrypted!\nImport Failed.",
                true,
            );
            return;
        };
        let plaintext = match steam_auth::crypto::decrypt_data(key, salt, iv, &contents) {
            Ok(p) => p,
            Err(_) => {
                self.push_notice("Account Import", "Decryption Failed.\nImport Failed.", true);
                return;
            }
        };
        match serde_json::from_str::<SteamGuardAccount>(&plaintext) {
            Ok(account) => self.finish_import_account(account),
            Err(_) => self.push_notice(
                "Account Import",
                "This file is not a valid SteamAuth maFile.\nImport Failed.",
                true,
            ),
        }
    }

    fn finish_import_account(&mut self, account: SteamGuardAccount) {
        let needs_login = match &account.session {
            None => true,
            Some(s) => s.steam_id == 0 || s.is_access_token_expired(),
        };
        if needs_login {
            let username = account.account_name.clone().filter(|s| !s.is_empty());
            self.login = Some(login::LoginFlow::new_import(account));
            if let Some(l) = self.login.as_mut() {
                if let Some(u) = username {
                    l.username = u;
                }
            }
            return;
        }
        match self.manifest.save_account(&account, false, None) {
            Ok(true) => {
                self.reload_accounts();
                self.push_notice(
                    "Account Import",
                    "Account Imported!",
                    false,
                );
            }
            _ => self.push_notice("Account Import", "Import Failed.", true),
        }
    }

    fn open_confirmations_window(&mut self) {
        let Some(acc) = self.selected_account() else {
            return;
        };
        let name = acc.account_name_str().to_string();
        self.confirmations = ConfirmationsWindow {
            open: true,
            account_name: name.clone(),
            items: Vec::new(),
            error: None,
            loading: true,
        };
        self.refresh_confirmations_window();
    }

    pub fn refresh_confirmations_window(&mut self) {
        let name = self.confirmations.account_name.clone();
        let Some(acc) = self.find_account(&name) else {
            self.confirmations.loading = false;
            self.confirmations.error = Some("Account not found.".into());
            return;
        };
        let session = match acc.session.clone() {
            Some(s) => s,
            None => {
                self.confirmations.loading = false;
                self.confirmations.error =
                    Some("Your session has expired. Use the login again button under the selected account menu.".into());
                return;
            }
        };
        if session.is_refresh_token_expired() {
            self.confirmations.loading = false;
            self.confirmations.error =
                Some("Your session has expired. Use the login again button under the selected account menu.".into());
            return;
        }
        self.confirmations.loading = true;
        self.confirmations.error = None;
        self.spawn(move || {
            let mut updated = acc.clone();
            let mut result: std::result::Result<Vec<Confirmation>, String>;
            if session.is_access_token_expired() {
                let mut refreshed = session.clone();
                match refreshed.refresh_access_token(false) {
                    Ok(()) => {
                        updated.session = Some(refreshed);
                        result = updated.fetch_confirmations().map_err(|e| e.to_string());
                    }
                    Err(e) => result = Err(e.to_string()),
                }
            } else {
                result = updated.fetch_confirmations().map_err(|e| e.to_string());
            }
            // Keep the error text readable; the UI layer decides what to show.
            if let Err(ref mut e) = result {
                if e.is_empty() {
                    *e = "Something went wrong.".into();
                }
            }
            BgResult::ConfirmationsFetched {
                account_name: name,
                account: updated,
                result,
            }
        });
    }

    pub fn confirmation_action(&mut self, account_name: &str, conf: &Confirmation, accept: bool) {
        let Some(acc) = self.find_account(account_name) else {
            return;
        };
        let conf = conf.clone();
        let name = account_name.to_string();
        let confirmation_id = conf.id;
        let label = format!(
            "{} {}",
            if accept { "Accept" } else { "Deny" },
            conf.headline
        );
        self.spawn(move || {
            let result = if accept {
                acc.accept_confirmation(&conf)
            } else {
                acc.deny_confirmation(&conf)
            }
            .map_err(|e| e.to_string());
            BgResult::ConfirmationAction {
                account_name: name,
                confirmation_id,
                label,
                result,
            }
        });
    }
}

fn copy_dir_contents(from: &Path, to: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let path = entry.path();
        let dest = to.join(entry.file_name());
        if path.is_dir() {
            std::fs::create_dir_all(&dest)?;
            copy_dir_contents(&path, &dest)?;
        } else {
            std::fs::copy(&path, &dest)?;
        }
    }
    Ok(())
}

impl eframe::App for SdaApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_bg(ctx);
        self.tick(ctx);

        self.menu_bar(ctx);
        self.bottom_buttons(ctx);
        self.accounts_panel(ctx);
        self.central_panel(ctx);

        self.settings_window(ctx);
        self.encryption_window(ctx);
        confirmations::show_confirmations_window(self, ctx);
        confirmations::show_popup_window(self, ctx);
        self.dialogs(ctx);

        if self.quit_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

fn parse_gui_args() -> (Option<String>, bool) {
    // Compatible with the C# CommandLineOptions: -k/--encryption-key, -s/--silent.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut key = None;
    let mut silent = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-k" | "--encryption-key" => {
                if i + 1 < args.len() {
                    key = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "-s" | "--silent" => silent = true,
            _ => {}
        }
        i += 1;
    }
    (key, silent)
}

/// Decodes `assets/icon-64.png` into the RGBA buffer eframe wants for the
/// window / taskbar icon. Returns `None` (leaving the platform default) if the
/// asset is missing or unreadable, so a bad icon never blocks startup.
fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/icon-64.png");
    match image::load_from_memory_with_format(bytes, image::ImageFormat::Png) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            Some(egui::IconData {
                rgba: rgba.into_raw(),
                width: w,
                height: h,
            })
        }
        Err(e) => {
            eprintln!("warning: could not decode window icon: {e}");
            None
        }
    }
}

fn main() -> eframe::Result {
    let (key, silent) = parse_gui_args();
    if silent {
        eprintln!("Note: start-minimized (-s) is not supported by the Rust port; starting normally.");
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([780.0, 520.0])
        .with_min_inner_size([620.0, 400.0])
        .with_title("Steam Desktop Authenticator");
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Steam Desktop Authenticator",
        options,
        Box::new(move |cc| Ok(Box::new(SdaApp::new(cc, key)))),
    )
}
