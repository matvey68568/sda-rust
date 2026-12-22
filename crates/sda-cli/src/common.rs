//! Shared helpers for the CLI: prompts, passkey resolution, account lookup
//! and session maintenance.

use crate::args::Options;
use steam_auth::manifest::ManifestError;
use steam_auth::{time, Error, Manifest, Result, SessionData, SteamGuardAccount};
use std::io::{BufRead, IsTerminal, Write};

/// Loads the manifest, recovering from a corrupted one exactly like
/// `Program.cs` does (scan `maFiles` for maFiles, give up if they are
/// encrypted).
pub fn load_manifest() -> Result<Manifest> {
    match Manifest::get() {
        Ok(m) => Ok(m),
        Err(ManifestError::Parse) => {
            // A directory without manifest.json and without any maFiles is a
            // fresh install, not a corrupted one.
            let has_mafiles = std::fs::read_dir(steam_auth::manifest::ma_dir())
                .map(|rd| {
                    rd.flatten().any(|e| {
                        e.path().extension().and_then(|x| x.to_str()) == Some("maFile")
                    })
                })
                .unwrap_or(false);
            if !has_mafiles {
                return Manifest::generate_new_manifest(false)
                    .map_err(|e| Error::Manifest(e.to_string()));
            }
            eprintln!("Your settings were unexpectedly corrupted and were reset to defaults.");
            match Manifest::generate_new_manifest(true) {
                Ok(m) => Ok(m),
                Err(ManifestError::MaFileEncrypted) => Err(Error::Manifest(
                    "Sorry, but SDA was unable to recover your accounts since you used encryption.\n\
                     You'll need to recover your Steam accounts by removing the authenticator."
                        .into(),
                )),
                Err(e) => Err(Error::Manifest(e.to_string())),
            }
        }
        Err(e) => Err(Error::Manifest(e.to_string())),
    }
}

pub fn apply_global_options(options: &Options) {
    if let Some(dir) = &options.ma_dir {
        std::env::set_var(steam_auth::manifest::MA_FILES_DIR_ENV, dir);
    }
}

/// Aligns the clock with Steam, falling back to the local clock if Steam is
/// unreachable (so offline commands such as `list` do not hang).
pub fn align_time_best_effort() {
    if time::is_aligned() {
        return;
    }
    match time::align_time() {
        Ok(_) => {}
        Err(e) => {
            eprintln!("Warning: could not align time with Steam ({e}); using the local clock.");
            time::set_steam_time_offset(0);
        }
    }
}

fn require_terminal() -> Result<()> {
    if std::io::stdin().is_terminal() {
        Ok(())
    } else {
        Err(Error::InvalidInput(
            "interactive input is required, but stdin is not a terminal".into(),
        ))
    }
}

/// Prints a prompt and reads one line from stdin.
pub fn prompt_line(prompt: &str) -> Result<String> {
    require_terminal()?;
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    let n = std::io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        return Err(Error::InvalidInput("unexpected end of input".into()));
    }
    Ok(line.trim().to_string())
}

/// Prints a prompt and reads a hidden line (password / passkey).
pub fn prompt_secret(prompt: &str) -> Result<String> {
    require_terminal()?;
    rpassword::prompt_password(prompt).map_err(|e| Error::Other(format!("failed to read input: {e}")))
}

/// Asks a yes/no question; `default_yes` picks the answer for an empty line.
pub fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let answer = prompt_line(&format!("{prompt} {hint}: "))?;
    if answer.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(
        answer.to_ascii_lowercase().as_str(),
        "y" | "yes" | "ok" | "1"
    ))
}

/// Resolves the passkey for an encrypted manifest. Uses `-k` when given and
/// valid, otherwise prompts on the terminal.
pub fn resolve_passkey(manifest: &Manifest, key: Option<&str>) -> Result<Option<String>> {
    if !manifest.encrypted {
        return Ok(None);
    }
    if let Some(k) = key.filter(|k| !k.is_empty()) {
        if manifest.verify_passkey(k) {
            return Ok(Some(k.to_string()));
        }
        return Err(Error::InvalidInput("That passkey is invalid.".into()));
    }
    for _ in 0..5 {
        let k = prompt_secret("Please enter your encryption passkey: ")?;
        if k.is_empty() {
            break;
        }
        if manifest.verify_passkey(&k) {
            return Ok(Some(k));
        }
        eprintln!("That passkey is invalid.");
    }
    Err(Error::InvalidInput(
        "Passkey is required for an encrypted manifest (use -k <passkey>).".into(),
    ))
}

/// Loads all accounts, decrypting them if the manifest is encrypted.
pub fn load_accounts(manifest: &Manifest, passkey: Option<&str>) -> Result<Vec<SteamGuardAccount>> {
    if manifest.encrypted && passkey.is_none() {
        return Err(Error::InvalidInput(
            "Manifest is encrypted; a passkey is required.".into(),
        ));
    }
    manifest.get_all_accounts(passkey, -1)
}

/// Picks an account by name (case-insensitive) or steamid. Without a name,
/// the only account is used; with several accounts a name is required.
pub fn select_account<'a>(
    accounts: &'a [SteamGuardAccount],
    name: Option<&str>,
) -> Result<&'a SteamGuardAccount> {
    if accounts.is_empty() {
        return Err(Error::InvalidInput("No accounts found in the manifest.".into()));
    }
    match name {
        Some(name) => {
            let needle = name.trim();
            if let Some(acc) = accounts
                .iter()
                .find(|a| a.account_name_str().eq_ignore_ascii_case(needle))
            {
                return Ok(acc);
            }
            let sid = needle.parse::<u64>().ok();
            if let Some(sid) = sid {
                if let Some(acc) = accounts
                    .iter()
                    .find(|a| a.session.as_ref().map(|s| s.steam_id) == Some(sid))
                {
                    return Ok(acc);
                }
            }
            Err(Error::InvalidInput(format!(
                "Account '{needle}' was not found. Available: {}",
                accounts
                    .iter()
                    .map(|a| a.account_name_str().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
        }
        None => {
            if accounts.len() == 1 {
                Ok(&accounts[0])
            } else {
                Err(Error::InvalidInput(format!(
                    "Several accounts are available, choose one with -a <name>: {}",
                    accounts
                        .iter()
                        .map(|a| a.account_name_str().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )))
            }
        }
    }
}

/// Ensures the account has a valid access token, refreshing it if needed and
/// persisting the refreshed session back to the maFile.
pub fn ensure_access_token(
    manifest: &mut Manifest,
    account: &mut SteamGuardAccount,
    passkey: Option<&str>,
) -> Result<()> {
    let session = account
        .session
        .as_ref()
        .ok_or_else(|| Error::Unauthorized("This account has no session; log in again.".into()))?;
    if session.is_refresh_token_expired() {
        return Err(Error::SessionExpired(format!(
            "Your session for account {} has expired. Refresh it with: sda login --refresh -a {}",
            account.account_name_str(),
            account.account_name_str()
        )));
    }
    if session.is_access_token_expired() {
        let mut new_session: SessionData = session.clone();
        new_session.refresh_access_token(false)?;
        account.session = Some(new_session);
        if !manifest.save_account(account, manifest.encrypted, passkey)? {
            return Err(Error::Manifest(
                "Unable to save the refreshed session to the maFile.".into(),
            ));
        }
    }
    Ok(())
}

/// Seconds until the next Steam Guard code.
pub fn seconds_until_next_code(steam_time: i64) -> i64 {
    30 - (steam_time.rem_euclid(30))
}
