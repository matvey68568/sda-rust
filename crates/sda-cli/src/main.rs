//! `sda` – command line port of Steam Desktop Authenticator.

mod args;
mod common;
mod login;

use args::Options;
use common::{
    align_time_best_effort, ensure_access_token, load_accounts, load_manifest, prompt_line,
    resolve_passkey, seconds_until_next_code, select_account,
};
use serde_json::json;
use steam_auth::manifest::ma_dir;
use steam_auth::{crypto, time, Confirmation, Error, Manifest, Result, SteamGuardAccount};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let options = match Options::parse(&raw_args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Run `sda help` for usage.");
            return ExitCode::from(2);
        }
    };

    if options.help {
        print_help();
        return ExitCode::SUCCESS;
    }
    let command = match options.command.clone() {
        Some(c) => c,
        None => {
            print_help();
            return ExitCode::from(2);
        }
    };

    common::apply_global_options(&options);

    let result = match command.as_str() {
        "list" | "ls" => cmd_list(&options),
        "code" => cmd_code(&options),
        "time" => cmd_time(&options),
        "confirmations" | "conf" => cmd_confirmations(&options),
        "import" => cmd_import(&options),
        "login" => cmd_login(&options),
        "deactivate" => cmd_deactivate(&options),
        "encrypt" => cmd_encrypt(&options),
        "decrypt" => cmd_decrypt(&options),
        "settings" => cmd_settings(&options),
        "help" => {
            print_help();
            Ok(())
        }
        other => Err(Error::InvalidInput(format!(
            "unknown command '{other}' (try `sda help`)"
        ))),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_help() {
    println!(
        r#"sda {version} – Steam Desktop Authenticator (Rust port, CLI)

USAGE:
    sda [GLOBAL OPTIONS] <COMMAND> [OPTIONS]

GLOBAL OPTIONS:
    -k, --key <PASSKEY>     Encryption passkey of the local manifest
        --ma-dir <DIR>      Use this maFiles directory instead of ./maFiles
                            (same as setting SDA_MAFILES_DIR)
    -a, --account <NAME>    Account name (or steamid) to operate on
        --json              Machine readable output where supported
    -h, --help              Show this help

COMMANDS:
    list                    List accounts with their current Steam Guard code
    code                    Print the Steam Guard code for one account
                              --watch    keep refreshing with a countdown
    time                    Show local time, Steam time and the clock offset
    confirmations           List pending trade/market confirmations
                              --accept-all | --deny-all
                              --accept <ID> | --deny <ID>   (repeatable)
    import <FILE.maFile>    Import an maFile (see IMPORT below)
    login                   Log in and link this app as mobile authenticator
                              --refresh   re-login an existing account to
                                          refresh its session
    deactivate              Remove Steam Guard from an account
                              --scheme 1  switch back to email codes
                              --scheme 2  remove Steam Guard completely
    encrypt                 Enable or change file encryption
                              --new-key <PASSKEY>  new passkey to set
                              -k <PASSKEY>         current passkey, if any
    decrypt                 Remove file encryption (-k <PASSKEY>)
    settings                Show or change manifest settings
                              --periodic on|off      periodic confirmation checks
                              --interval <SECONDS>   check interval (default 5)
                              --check-all on|off     check all accounts
                              --auto-trades on|off   auto-accept trades
                              --auto-market on|off   auto-accept market listings

IMPORT:
    sda import path/to/123.maFile
        Imports a plaintext maFile into the local maFiles directory.
    sda import --import-key <PASSKEY> path/to/123.maFile
        Imports an encrypted maFile from another SDA install; the source
        manifest.json next to the maFile is used to read its salt/IV. The
        account is stored unencrypted in the local (unencrypted) manifest.
        If the maFile has no valid session you are asked to log in to Steam.
        Use --no-login to fail instead of prompting.

The maFiles directory defaults to `maFiles` next to the executable
({default_dir}).
"#,
        version = env!("CARGO_PKG_VERSION"),
        default_dir = ma_dir().display()
    );
}

fn select_account_index(accounts: &[SteamGuardAccount], name: Option<&str>) -> Result<usize> {
    let selected = select_account(accounts, name)?;
    Ok(accounts
        .iter()
        .position(|a| std::ptr::eq(a, selected))
        .unwrap_or(0))
}

fn account_status(account: &SteamGuardAccount) -> &'static str {
    match &account.session {
        None => "no session",
        Some(s) => {
            if s.is_refresh_token_expired() {
                "session expired"
            } else if s.is_access_token_expired() {
                "token needs refresh"
            } else {
                "ok"
            }
        }
    }
}

fn cmd_list(o: &Options) -> Result<()> {
    align_time_best_effort();
    let manifest = load_manifest()?;
    let passkey = resolve_passkey(&manifest, o.key.as_deref())?;
    let accounts = load_accounts(&manifest, passkey.as_deref())?;
    let steam_time = time::get_steam_time();

    if o.json {
        let items: Vec<_> = accounts
            .iter()
            .map(|a| {
                json!({
                    "account_name": a.account_name_str(),
                    "steamid": a.session.as_ref().map(|s| s.steam_id).unwrap_or(0),
                    "code": a.generate_steam_guard_code_for_time(steam_time),
                    "seconds_until_next_code": seconds_until_next_code(steam_time),
                    "fully_enrolled": a.fully_enrolled,
                    "status": account_status(a),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }

    if accounts.is_empty() {
        println!(
            "No accounts found in {} (encrypted: {}).",
            ma_dir().display(),
            manifest.encrypted
        );
        return Ok(());
    }

    println!("{:<24} {:<19} {:<7} STATUS", "ACCOUNT", "STEAMID", "CODE");
    for a in &accounts {
        println!(
            "{:<24} {:<19} {:<7} {}",
            a.account_name_str(),
            a.session.as_ref().map(|s| s.steam_id).unwrap_or(0),
            a.generate_steam_guard_code_for_time(steam_time),
            account_status(a)
        );
    }
    Ok(())
}

fn cmd_code(o: &Options) -> Result<()> {
    align_time_best_effort();
    let manifest = load_manifest()?;
    let passkey = resolve_passkey(&manifest, o.key.as_deref())?;
    let accounts = load_accounts(&manifest, passkey.as_deref())?;
    let account = select_account(&accounts, o.account.as_deref())?;
    let name = account.account_name_str().to_string();

    if o.watch {
        loop {
            let now = time::get_steam_time();
            let code = account.generate_steam_guard_code_for_time(now);
            let left = seconds_until_next_code(now);
            if o.json {
                println!(
                    "{}",
                    json!({
                        "account_name": name,
                        "code": code,
                        "seconds_until_next_code": left,
                        "steam_time": now,
                    })
                );
                let _ = std::io::stdout().flush();
            } else {
                print!("\r{name}: {code}  (next code in {left:>2}s)   ");
                let _ = std::io::stdout().flush();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    let now = time::get_steam_time();
    let code = account.generate_steam_guard_code_for_time(now);
    if o.json {
        println!(
            "{}",
            json!({
                "account_name": name,
                "code": code,
                "seconds_until_next_code": seconds_until_next_code(now),
                "steam_time": now,
            })
        );
    } else {
        println!("{code}");
        println!("({name}, valid for {} more seconds)", seconds_until_next_code(now));
    }
    Ok(())
}

fn cmd_time(o: &Options) -> Result<()> {
    let local_before = time::now_unix();
    let server_time = time::align_time()?;
    let offset = server_time - local_before;
    if o.json {
        println!(
            "{}",
            json!({
                "local_time": local_before,
                "steam_time": server_time,
                "offset_seconds": offset,
            })
        );
    } else {
        println!("Local time: {local_before}");
        println!("Steam time: {server_time}");
        println!("Offset:     {offset:+} seconds");
    }
    Ok(())
}

fn print_confirmations(account: &SteamGuardAccount, confs: &[Confirmation]) {
    if confs.is_empty() {
        println!("Nothing to confirm/cancel for {}.", account.account_name_str());
        return;
    }
    println!(
        "Pending confirmations for {} ({}):",
        account.account_name_str(),
        confs.len()
    );
    for (i, c) in confs.iter().enumerate() {
        println!(
            "  {:>2}. [{}] {} ({})",
            i,
            c.id,
            c.headline,
            c.conf_type.as_str()
        );
        if !c.summary.is_empty() {
            println!("      {}", c.summary.join(" | "));
        }
    }
}

fn cmd_confirmations(o: &Options) -> Result<()> {
    align_time_best_effort();
    let mut manifest = load_manifest()?;
    let passkey = resolve_passkey(&manifest, o.key.as_deref())?;
    let accounts = load_accounts(&manifest, passkey.as_deref())?;
    let index = select_account_index(&accounts, o.account.as_deref())?;
    let mut account = accounts[index].clone();

    ensure_access_token(&mut manifest, &mut account, passkey.as_deref())?;

    let confs = account.fetch_confirmations()?;
    let mut accepted = Vec::new();
    let mut denied = Vec::new();
    let mut did_action = false;

    if o.accept_all {
        did_action = true;
        if !confs.is_empty() {
            let ok = account.accept_multiple_confirmations(&confs)?;
            if ok {
                accepted.extend(confs.iter().map(|c| c.id));
            } else {
                eprintln!("Steam refused to accept the confirmations.");
            }
        }
    }
    if o.deny_all {
        did_action = true;
        if !confs.is_empty() {
            let ok = account.deny_multiple_confirmations(&confs)?;
            if ok {
                denied.extend(confs.iter().map(|c| c.id));
            } else {
                eprintln!("Steam refused to deny the confirmations.");
            }
        }
    }
    for id in &o.accept {
        did_action = true;
        let conf = confs.iter().find(|c| c.id == *id).ok_or_else(|| {
            Error::Confirmation(format!("Confirmation {id} is not pending."))
        })?;
        let ok = account.accept_confirmation(conf)?;
        if ok {
            accepted.push(*id);
        } else {
            eprintln!("Steam refused to accept confirmation {id}.");
        }
    }
    for id in &o.deny {
        did_action = true;
        let conf = confs.iter().find(|c| c.id == *id).ok_or_else(|| {
            Error::Confirmation(format!("Confirmation {id} is not pending."))
        })?;
        let ok = account.deny_confirmation(conf)?;
        if ok {
            denied.push(*id);
        } else {
            eprintln!("Steam refused to deny confirmation {id}.");
        }
    }

    if did_action {
        let remaining = account.fetch_confirmations().unwrap_or_default();
        if o.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "accepted": accepted,
                    "denied": denied,
                    "remaining": remaining,
                }))?
            );
        } else {
            if !accepted.is_empty() {
                println!("Accepted: {:?}", accepted);
            }
            if !denied.is_empty() {
                println!("Denied: {:?}", denied);
            }
            print_confirmations(&account, &remaining);
        }
        return Ok(());
    }

    if o.json {
        println!("{}", serde_json::to_string_pretty(&confs)?);
    } else {
        print_confirmations(&account, &confs);
    }
    Ok(())
}

fn cmd_import(o: &Options) -> Result<()> {
    let path_arg = o.positional.first().ok_or_else(|| {
        Error::InvalidInput("usage: sda import [--import-key <PASSKEY>] <file.maFile>".into())
    })?;
    let mut manifest = load_manifest()?;

    if manifest.encrypted {
        return Err(Error::Manifest(
            "You can't import an .maFile because the existing account in the app is encrypted.\n\
             Decrypt it and try again."
                .into(),
        ));
    }

    let file_path = PathBuf::from(path_arg);
    let file_name = file_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| Error::InvalidInput("invalid maFile path".into()))?;
    let file_contents = std::fs::read_to_string(&file_path).map_err(|e| {
        Error::Other(format!("unable to read {}: {e}", file_path.display()))
    })?;

    // Decrypt with the source install's manifest when --import-key is given.
    let plaintext = if let Some(import_key) = &o.import_key {
        let source_dir = file_path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let source_manifest_path = source_dir.join("manifest.json");
        if !source_manifest_path.exists() {
            return Err(Error::Manifest("manifest.json is missing!\nImport Failed.".into()));
        }
        let source_manifest_contents = std::fs::read_to_string(&source_manifest_path)?;
        let source_manifest: Manifest = serde_json::from_str(&source_manifest_contents)
            .map_err(|_| Error::Manifest("Invalid content inside manifest.json!\nImport Failed.".into()))?;
        let entry = source_manifest
            .entries
            .iter()
            .find(|e| e.filename == file_name)
            .ok_or_else(|| Error::Manifest("Account not found inside manifest.json.\nImport Failed.".into()))?;
        let salt = entry
            .salt
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Manifest("manifest.json does not contain: encryption_salt\nImport Failed.".into()))?;
        let iv = entry
            .iv
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Manifest("manifest.json does not contain: encryption_iv\nImport Failed.".into()))?;
        crypto::decrypt_data(import_key, salt, iv, &file_contents)
            .map_err(|_| Error::Manifest("Decryption Failed.\nImport Failed.".into()))?
    } else {
        file_contents
    };

    let mut account: SteamGuardAccount = serde_json::from_str(&plaintext)
        .map_err(|_| Error::Manifest("This file is not a valid SteamAuth maFile.\nImport Failed.".into()))?;

    let needs_login = match &account.session {
        None => true,
        Some(s) => s.steam_id == 0 || s.is_access_token_expired(),
    };
    if needs_login {
        if o.no_login {
            return Err(Error::Login(
                "The imported account has no valid session; run without --no-login to log in to Steam."
                    .into(),
            ));
        }
        login::import_login(&mut account)?;
    }

    if !manifest.save_account(&account, false, None)? {
        return Err(Error::Manifest("Import Failed: unable to save the account.".into()));
    }
    if o.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "imported": true,
                "account_name": account.account_name_str(),
                "steamid": account.session.as_ref().map(|s| s.steam_id).unwrap_or(0),
            }))?
        );
    } else {
        println!("Account Imported! ({})", account.account_name_str());
    }
    Ok(())
}

fn cmd_login(o: &Options) -> Result<()> {
    align_time_best_effort();
    let mut manifest = load_manifest()?;
    if o.refresh {
        let passkey = resolve_passkey(&manifest, o.key.as_deref())?;
        let name = o
            .account
            .clone()
            .or_else(|| o.positional.first().cloned())
            .ok_or_else(|| {
                Error::InvalidInput("usage: sda login --refresh -a <account> [-k <passkey>]".into())
            })?;
        login::refresh_login(&mut manifest, passkey.as_deref(), &name)
    } else {
        // Like LoginForm, the passkey is requested only after the
        // authenticator has been added.
        login::add_authenticator_flow(&mut manifest, o.key.as_deref())
    }
}

fn cmd_deactivate(o: &Options) -> Result<()> {
    align_time_best_effort();
    let mut manifest = load_manifest()?;
    let passkey = resolve_passkey(&manifest, o.key.as_deref())?;
    let accounts = load_accounts(&manifest, passkey.as_deref())?;
    let mut account = select_account(&accounts, o.account.as_deref())?.clone();

    let scheme = o.scheme.unwrap_or(0);
    if scheme != 1 && scheme != 2 {
        return Err(Error::InvalidInput(
            "usage: sda deactivate -a <account> --scheme <1|2> (1 = email codes, 2 = remove completely)"
                .into(),
        ));
    }

    ensure_access_token(&mut manifest, &mut account, passkey.as_deref())?;

    let conf_code = account.generate_steam_guard_code();
    println!(
        "Removing Steam Guard from {} ({}).",
        account.account_name_str(),
        if scheme == 2 {
            "remove completely"
        } else {
            "switch to email codes"
        }
    );
    let entered = prompt_line(&format!(
        "Enter this confirmation code to proceed: {conf_code}\n> "
    ))?;
    if !entered.eq_ignore_ascii_case(&conf_code) {
        return Err(Error::Login(
            "Confirmation codes do not match. Steam Guard not removed.".into(),
        ));
    }

    let success = account.deactivate_authenticator(scheme)?;
    if success {
        manifest.remove_account(&account, true);
        println!(
            "Steam Guard {}. The maFile was deleted.",
            if scheme == 2 {
                "removed completely"
            } else {
                "switched to emails"
            }
        );
        Ok(())
    } else {
        Err(Error::Login("Steam Guard failed to deactivate.".into()))
    }
}

fn cmd_encrypt(o: &Options) -> Result<()> {
    let mut manifest = load_manifest()?;
    let new_key = o.new_key.clone().ok_or_else(|| {
        Error::InvalidInput(
            "usage: sda encrypt --new-key <passkey> [-k <current passkey>]".into(),
        )
    })?;
    if new_key.is_empty() {
        return Err(Error::InvalidInput("The new passkey must not be empty.".into()));
    }
    let old_key = if manifest.encrypted {
        resolve_passkey(&manifest, o.key.as_deref())?
    } else {
        None
    };
    if manifest.change_encryption_key(old_key.as_deref(), Some(&new_key))? {
        println!("Passkey successfully set.");
        Ok(())
    } else {
        Err(Error::Manifest("Unable to set passkey.".into()))
    }
}

fn cmd_decrypt(o: &Options) -> Result<()> {
    let mut manifest = load_manifest()?;
    if !manifest.encrypted {
        println!("Encryption is not enabled.");
        return Ok(());
    }
    let old_key = resolve_passkey(&manifest, o.key.as_deref())?
        .ok_or_else(|| Error::InvalidInput("Passkey is required.".into()))?;
    if manifest.change_encryption_key(Some(&old_key), None)? {
        println!("Passkey successfully removed. Files are no longer encrypted.");
        Ok(())
    } else {
        Err(Error::Manifest("Unable to remove passkey.".into()))
    }
}

fn cmd_settings(o: &Options) -> Result<()> {
    let mut manifest = load_manifest()?;
    let mut changed = false;

    if let Some(v) = o.periodic {
        manifest.periodic_checking = v;
        changed = true;
    }
    if let Some(v) = o.interval {
        if v <= 0 {
            return Err(Error::InvalidInput("--interval must be positive".into()));
        }
        manifest.periodic_checking_interval = v;
        changed = true;
    }
    if let Some(v) = o.check_all {
        manifest.check_all_accounts = v;
        changed = true;
    }
    if let Some(v) = o.auto_trades {
        manifest.auto_confirm_trades = v;
        changed = true;
    }
    if let Some(v) = o.auto_market {
        manifest.auto_confirm_market_transactions = v;
        changed = true;
    }

    if changed && !manifest.save()? {
        return Err(Error::Manifest("Unable to save manifest.json.".into()));
    }

    let on_off = |b: bool| if b { "on" } else { "off" };
    if o.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "periodic_checking": manifest.periodic_checking,
                "periodic_checking_interval": manifest.periodic_checking_interval,
                "periodic_checking_checkall": manifest.check_all_accounts,
                "auto_confirm_market_transactions": manifest.auto_confirm_market_transactions,
                "auto_confirm_trades": manifest.auto_confirm_trades,
            }))?
        );
    } else {
        println!(
            "Periodic checking:  {}",
            on_off(manifest.periodic_checking)
        );
        println!(
            "Check interval:     {} seconds",
            manifest.periodic_checking_interval
        );
        println!(
            "Check all accounts: {}",
            on_off(manifest.check_all_accounts)
        );
        println!(
            "Auto-confirm trades:          {}",
            on_off(manifest.auto_confirm_trades)
        );
        println!(
            "Auto-confirm market listings: {}",
            on_off(manifest.auto_confirm_market_transactions)
        );
        if changed {
            println!("Settings saved.");
        }
    }
    Ok(())
}
