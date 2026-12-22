//! Port of `Manifest.cs`: the `maFiles` directory with `manifest.json` and
//! the `*.maFile` account files (optionally encrypted).

use crate::crypto;
use crate::error::{Error, Result};
use crate::guard::SteamGuardAccount;
use crate::util::de_u64_lenient;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

/// Environment variable that overrides the location of the `maFiles`
/// directory. By default it is `maFiles` next to the executable, like in the
/// C# app (`GetExecutableDir() + "/maFiles/"`).
pub const MA_FILES_DIR_ENV: &str = "SDA_MAFILES_DIR";

/// One entry of `manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    #[serde(rename = "encryption_iv", default)]
    pub iv: Option<String>,

    #[serde(rename = "encryption_salt", default)]
    pub salt: Option<String>,

    #[serde(rename = "filename", default)]
    pub filename: String,

    #[serde(rename = "steamid", default, deserialize_with = "de_u64_lenient")]
    pub steam_id: u64,
}

/// `manifest.json`. Field names and defaults match the C# class.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    #[serde(rename = "encrypted")]
    pub encrypted: bool,

    #[serde(rename = "first_run")]
    pub first_run: bool,

    #[serde(rename = "entries")]
    pub entries: Vec<ManifestEntry>,

    #[serde(rename = "periodic_checking")]
    pub periodic_checking: bool,

    #[serde(rename = "periodic_checking_interval")]
    pub periodic_checking_interval: i32,

    #[serde(rename = "periodic_checking_checkall")]
    pub check_all_accounts: bool,

    #[serde(rename = "auto_confirm_market_transactions")]
    pub auto_confirm_market_transactions: bool,

    #[serde(rename = "auto_confirm_trades")]
    pub auto_confirm_trades: bool,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            encrypted: false,
            first_run: true,
            entries: Vec::new(),
            periodic_checking: false,
            periodic_checking_interval: 5,
            check_all_accounts: false,
            auto_confirm_market_transactions: false,
            auto_confirm_trades: false,
        }
    }
}

/// Errors of the manifest operations. The two named variants mirror the
/// exception types `ManifestParseException` and `MaFileEncryptedException`
/// from the C# app.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest.json is corrupted or unreadable")]
    Parse,
    #[error("an maFile is encrypted and cannot be scanned")]
    MaFileEncrypted,
    #[error(transparent)]
    Other(#[from] Error),
}

/// Location of the `maFiles` directory.
pub fn ma_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(MA_FILES_DIR_ENV) {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("maFiles")
}

/// Full path of `manifest.json`.
pub fn manifest_file() -> PathBuf {
    ma_dir().join("manifest.json")
}

static CACHE: Mutex<Option<Manifest>> = Mutex::new(None);

impl Manifest {
    /// Returns the manifest, loading it from disk on first use (like
    /// `Manifest.GetManifest(false)`).
    pub fn get() -> std::result::Result<Manifest, ManifestError> {
        Self::get_internal(false)
    }

    /// Reloads the manifest from disk (like `Manifest.GetManifest(true)`).
    pub fn get_force() -> std::result::Result<Manifest, ManifestError> {
        Self::get_internal(true)
    }

    fn get_internal(force: bool) -> std::result::Result<Manifest, ManifestError> {
        if !force {
            if let Some(cached) = CACHE.lock().unwrap().clone() {
                return Ok(cached);
            }
        }

        let dir = ma_dir();
        let file = manifest_file();

        // No config dir at all: generate a fresh manifest.
        if !dir.exists() {
            return Self::generate_new_manifest(false);
        }
        // Directory exists but manifest is missing: corrupted.
        if !file.exists() {
            return Err(ManifestError::Parse);
        }

        let contents = fs::read_to_string(&file).map_err(|_| ManifestError::Parse)?;
        let mut manifest: Manifest =
            serde_json::from_str(&contents).map_err(|_| ManifestError::Parse)?;

        if manifest.encrypted && manifest.entries.is_empty() {
            manifest.encrypted = false;
            let _ = manifest.save();
        }

        manifest.recompute_existing_entries();
        *CACHE.lock().unwrap() = Some(manifest.clone());
        Ok(manifest)
    }

    /// Creates a fresh manifest. With `scan_dir` the existing `*.maFile`
    /// files are scanned and added as entries (used to recover a corrupted
    /// manifest); encrypted maFiles cause [`ManifestError::MaFileEncrypted`].
    pub fn generate_new_manifest(scan_dir: bool) -> std::result::Result<Manifest, ManifestError> {
        let mut manifest = Manifest::default();

        if scan_dir {
            let dir = ma_dir();
            if dir.exists() {
                let read_dir = fs::read_dir(&dir).map_err(|e| ManifestError::Other(e.into()))?;
                for entry in read_dir.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("maFile") {
                        continue;
                    }
                    let contents = fs::read_to_string(&path)
                        .map_err(|_| ManifestError::MaFileEncrypted)?;
                    let account: SteamGuardAccount = serde_json::from_str(&contents)
                        .map_err(|_| ManifestError::MaFileEncrypted)?;
                    manifest.entries.push(ManifestEntry {
                        iv: None,
                        salt: None,
                        filename: path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default(),
                        steam_id: account.session.as_ref().map(|s| s.steam_id).unwrap_or(0),
                    });
                }
            }
        }

        if !manifest.save().map_err(ManifestError::Other)? {
            return Err(ManifestError::Other(Error::Manifest(
                "Unable to save manifest.json".into(),
            )));
        }
        Ok(manifest)
    }

    /// Stores a copy of this manifest in the process-wide cache.
    pub fn cache(&self) {
        *CACHE.lock().unwrap() = Some(self.clone());
    }

    /// Drops the cached manifest so the next [`Manifest::get`] reloads it.
    pub fn invalidate_cache() {
        *CACHE.lock().unwrap() = None;
    }

    /// Writes `manifest.json` to disk.
    pub fn save(&self) -> Result<bool> {
        let dir = ma_dir();
        if !dir.exists() && fs::create_dir_all(&dir).is_err() {
            return Ok(false);
        }
        let contents = match serde_json::to_string(self) {
            Ok(c) => c,
            Err(_) => return Ok(false),
        };
        match fs::write(manifest_file(), contents) {
            Ok(_) => {
                self.cache();
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    /// Drops entries whose maFile no longer exists. Disables encryption when
    /// no entries remain.
    pub fn recompute_existing_entries(&mut self) {
        let dir = ma_dir();
        self.entries.retain(|e| dir.join(&e.filename).exists());
        if self.entries.is_empty() {
            self.encrypted = false;
        }
    }

    /// Loads and decrypts all accounts. When the manifest is encrypted and
    /// no passkey is supplied, an empty list is returned. A wrong passkey
    /// also yields an empty list (same as the C# implementation).
    pub fn get_all_accounts(
        &self,
        pass_key: Option<&str>,
        limit: i32,
    ) -> Result<Vec<SteamGuardAccount>> {
        if pass_key.is_none() && self.encrypted {
            return Ok(Vec::new());
        }
        let dir = ma_dir();
        let mut accounts = Vec::new();
        for entry in &self.entries {
            let path = dir.join(&entry.filename);
            let mut file_text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            if self.encrypted {
                let key = pass_key.unwrap_or("");
                let salt = entry.salt.as_deref().unwrap_or("");
                let iv = entry.iv.as_deref().unwrap_or("");
                match crypto::decrypt_data(key, salt, iv, &file_text) {
                    Ok(decrypted) => file_text = decrypted,
                    Err(_) => return Ok(Vec::new()),
                }
            }
            let account: SteamGuardAccount = match serde_json::from_str(&file_text) {
                Ok(a) => a,
                Err(_) => continue,
            };
            accounts.push(account);
            if limit >= 0 && accounts.len() >= limit as usize {
                break;
            }
        }
        Ok(accounts)
    }

    /// True when the passkey decrypts at least one maFile. Always true when
    /// the manifest is not encrypted or has no entries.
    pub fn verify_passkey(&self, passkey: &str) -> bool {
        if !self.encrypted || self.entries.is_empty() {
            return true;
        }
        match self.get_all_accounts(Some(passkey), 1) {
            Ok(accounts) => accounts.len() == 1,
            Err(_) => false,
        }
    }

    /// Re-encrypts all maFiles with a new passkey. `new_key = None` removes
    /// encryption. `old_key` is required when the manifest is encrypted.
    pub fn change_encryption_key(&mut self, old_key: Option<&str>, new_key: Option<&str>) -> Result<bool> {
        if self.encrypted {
            let old = old_key.unwrap_or("");
            if !self.verify_passkey(old) {
                return Ok(false);
            }
        }
        let to_encrypt = match new_key {
            Some("") => return Ok(false),
            Some(_) => true,
            None => false,
        };

        let dir = ma_dir();
        for i in 0..self.entries.len() {
            let filename = dir.join(&self.entries[i].filename);
            if !filename.exists() {
                continue;
            }
            let mut file_contents = fs::read_to_string(&filename)?;
            if self.encrypted {
                let old = old_key.unwrap_or("");
                let salt = self.entries[i].salt.as_deref().unwrap_or("");
                let iv = self.entries[i].iv.as_deref().unwrap_or("");
                file_contents = crypto::decrypt_data(old, salt, iv, &file_contents)?;
            }

            let mut new_salt = None;
            let mut new_iv = None;
            let mut to_write = file_contents.clone();
            if to_encrypt {
                let key = new_key.unwrap_or("");
                let salt = crypto::get_random_salt();
                let iv = crypto::get_initialization_vector();
                to_write = crypto::encrypt_data(key, &salt, &iv, &file_contents)?;
                new_salt = Some(salt);
                new_iv = Some(iv);
            }

            fs::write(&filename, to_write)?;
            self.entries[i].iv = new_iv;
            self.entries[i].salt = new_salt;
        }

        self.encrypted = to_encrypt;
        self.save()?;
        Ok(true)
    }

    /// Removes an account from the manifest (optionally deleting its maFile).
    pub fn remove_account(&mut self, account: &SteamGuardAccount, delete_ma_file: bool) -> bool {
        let steam_id = account.session.as_ref().map(|s| s.steam_id).unwrap_or(0);
        let index = match self.entries.iter().position(|e| e.steam_id == steam_id) {
            Some(i) => i,
            None => return true,
        };
        let entry = self.entries.remove(index);

        if self.entries.is_empty() {
            self.encrypted = false;
        }

        let saved = self.save().unwrap_or(false);
        if !saved {
            return false;
        }
        if delete_ma_file {
            return fs::remove_file(ma_dir().join(&entry.filename)).is_ok();
        }
        true
    }

    /// Saves an account as `<steamid>.maFile` and updates the manifest.
    pub fn save_account(
        &mut self,
        account: &SteamGuardAccount,
        encrypt: bool,
        pass_key: Option<&str>,
    ) -> Result<bool> {
        if encrypt && pass_key.map(|k| k.is_empty()).unwrap_or(true) {
            return Ok(false);
        }
        if !encrypt && self.encrypted {
            return Ok(false);
        }

        let mut salt = None;
        let mut iv = None;
        let mut json_account = serde_json::to_string(account)?;

        if encrypt {
            let key = pass_key.unwrap_or("");
            let new_salt = crypto::get_random_salt();
            let new_iv = crypto::get_initialization_vector();
            let encrypted = match crypto::encrypt_data(key, &new_salt, &new_iv, &json_account) {
                Ok(e) => e,
                Err(_) => return Ok(false),
            };
            json_account = encrypted;
            salt = Some(new_salt);
            iv = Some(new_iv);
        }

        let steam_id = account.session.as_ref().map(|s| s.steam_id).unwrap_or(0);
        let filename = format!("{steam_id}.maFile");
        let new_entry = ManifestEntry {
            iv,
            salt,
            filename: filename.clone(),
            steam_id,
        };

        if let Some(existing) = self.entries.iter_mut().find(|e| e.steam_id == steam_id) {
            *existing = new_entry;
        } else {
            self.entries.push(new_entry);
        }

        let was_encrypted = self.encrypted;
        self.encrypted = encrypt || self.encrypted;
        if !self.save()? {
            self.encrypted = was_encrypted;
            return Ok(false);
        }

        let dir = ma_dir();
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
        }
        Ok(fs::write(dir.join(&filename), json_account).is_ok())
    }

    /// Moves an entry (used by Ctrl+Up / Ctrl+Down in the account list).
    pub fn move_entry(&mut self, from: usize, to: isize) -> bool {
        if from >= self.entries.len() || to < 0 || to as usize >= self.entries.len() {
            return false;
        }
        let entry = self.entries.remove(from);
        self.entries.insert(to as usize, entry);
        self.save().unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SessionData;
    use std::sync::Mutex as StdMutex;

    // SDA_MAFILES_DIR is process-wide; serialise the manifest tests.
    static ENV_LOCK: StdMutex<()> = StdMutex::new(());

    fn temp_ma_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "steam-auth-test-{}-{}-{}",
            name,
            std::process::id(),
            crate::time::now_unix()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_account(steam_id: u64, name: &str) -> SteamGuardAccount {
        SteamGuardAccount {
            shared_secret: Some("Y25WdWJtbHVaeTF6WldOeVpYUXRabTl5TFhSbGMzUT0=".into()),
            identity_secret: Some("cnVubmluZy1pZGVudGl0eS1zZWNyZXQtdGVzdA==".into()),
            account_name: Some(name.into()),
            device_id: Some("android:test".into()),
            fully_enrolled: true,
            session: Some(SessionData {
                steam_id,
                access_token: Some("a.b.c".into()),
                refresh_token: Some("d.e.f".into()),
                session_id: None,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn manifest_lifecycle_plain_and_encrypted() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_ma_dir("manifest");
        std::env::set_var(MA_FILES_DIR_ENV, &dir);
        Manifest::invalidate_cache();

        // Directory exists but no manifest.json -> parse error, like the C# app.
        assert!(matches!(Manifest::get(), Err(ManifestError::Parse)));

        // Fresh manifest is created when the directory does not exist.
        fs::remove_dir_all(&dir).unwrap();
        let mut manifest = Manifest::get().unwrap();
        assert!(manifest.first_run);
        assert_eq!(manifest.periodic_checking_interval, 5);
        assert!(manifest_file().exists());
        assert!(manifest.entries.is_empty());

        // Save two accounts unencrypted.
        let acc1 = sample_account(76561198000000001, "alice");
        let acc2 = sample_account(76561198000000002, "bob");
        assert!(manifest.save_account(&acc1, false, None).unwrap());
        assert!(manifest.save_account(&acc2, false, None).unwrap());
        assert_eq!(manifest.entries.len(), 2);
        assert!(dir.join("76561198000000001.maFile").exists());

        let loaded = Manifest::get_force().unwrap();
        assert_eq!(loaded.entries.len(), 2);
        let accounts = loaded.get_all_accounts(None, -1).unwrap();
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[0].account_name.as_deref(), Some("alice"));

        // limit = 1 returns a single account.
        assert_eq!(loaded.get_all_accounts(None, 1).unwrap().len(), 1);

        // Enable encryption with "secret-key".
        let mut manifest = loaded;
        assert!(manifest.change_encryption_key(None, Some("secret-key")).unwrap());
        assert!(manifest.encrypted);
        let raw = fs::read_to_string(dir.join("76561198000000001.maFile")).unwrap();
        assert!(!raw.contains("shared_secret"));
        assert!(manifest.verify_passkey("secret-key"));
        assert!(!manifest.verify_passkey("wrong-key"));
        assert!(manifest.get_all_accounts(None, -1).unwrap().is_empty());
        assert!(manifest.get_all_accounts(Some("wrong-key"), -1).unwrap().is_empty());
        let decrypted = manifest.get_all_accounts(Some("secret-key"), -1).unwrap();
        assert_eq!(decrypted.len(), 2);
        assert_eq!(decrypted[0].account_name.as_deref(), Some("alice"));

        // Change key.
        assert!(manifest.change_encryption_key(Some("secret-key"), Some("new-key")).unwrap());
        assert!(manifest.verify_passkey("new-key"));
        assert!(!manifest.verify_passkey("secret-key"));

        // Wrong old key must fail.
        assert!(!manifest.change_encryption_key(Some("bad"), Some("x")).unwrap());

        // Saving an unencrypted account while encrypted is refused.
        assert!(!manifest.save_account(&acc1, false, None).unwrap());

        // Save a new account while encrypted.
        let acc3 = sample_account(76561198000000003, "carol");
        assert!(manifest.save_account(&acc3, true, Some("new-key")).unwrap());
        assert_eq!(manifest.get_all_accounts(Some("new-key"), -1).unwrap().len(), 3);

        // Remove encryption.
        assert!(manifest.change_encryption_key(Some("new-key"), None).unwrap());
        assert!(!manifest.encrypted);
        assert_eq!(manifest.get_all_accounts(None, -1).unwrap().len(), 3);
        let entry = &manifest.entries[0];
        assert!(entry.iv.is_none() && entry.salt.is_none());

        // Move entries.
        let first_id = manifest.entries[0].steam_id;
        assert!(manifest.move_entry(0, 2));
        assert_eq!(manifest.entries[2].steam_id, first_id);
        assert!(!manifest.move_entry(0, 99));

        // Remove an account and its maFile.
        let to_remove = manifest.get_all_accounts(None, -1).unwrap().remove(0);
        let removed_id = to_remove.session.as_ref().unwrap().steam_id;
        assert!(manifest.remove_account(&to_remove, true));
        assert!(!dir.join(format!("{removed_id}.maFile")).exists());
        assert_eq!(manifest.entries.len(), 2);

        // Removing everything disables encryption flag semantics.
        let remaining = manifest.get_all_accounts(None, -1).unwrap();
        for acc in &remaining {
            assert!(manifest.remove_account(acc, true));
        }
        assert!(manifest.entries.is_empty());
        assert!(!manifest.encrypted);

        let _ = fs::remove_dir_all(&dir);
        std::env::remove_var(MA_FILES_DIR_ENV);
        Manifest::invalidate_cache();
    }

    #[test]
    fn corrupted_manifest_and_scan_recovery() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_ma_dir("recovery");
        std::env::set_var(MA_FILES_DIR_ENV, &dir);
        Manifest::invalidate_cache();

        // Write an maFile without a manifest, then a corrupted manifest.
        let acc = sample_account(76561198000000009, "dave");
        fs::write(
            dir.join("76561198000000009.maFile"),
            serde_json::to_string(&acc).unwrap(),
        )
        .unwrap();
        fs::write(manifest_file(), "{not valid json").unwrap();

        assert!(matches!(Manifest::get(), Err(ManifestError::Parse)));

        // GenerateNewManifest(true) scans the directory.
        let recovered = Manifest::generate_new_manifest(true).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].filename, "76561198000000009.maFile");
        assert_eq!(recovered.entries[0].steam_id, 76561198000000009);

        // Encrypted maFile without manifest cannot be scanned.
        fs::remove_file(manifest_file()).unwrap();
        fs::write(dir.join("76561198000000009.maFile"), "ENCRYPTEDBLOB").unwrap();
        assert!(matches!(
            Manifest::generate_new_manifest(true),
            Err(ManifestError::MaFileEncrypted)
        ));

        let _ = fs::remove_dir_all(&dir);
        std::env::remove_var(MA_FILES_DIR_ENV);
        Manifest::invalidate_cache();
    }

    #[test]
    fn manifest_json_field_names_match_csharp() {
        let manifest = Manifest::default();
        let value = serde_json::to_value(&manifest).unwrap();
        for key in [
            "encrypted",
            "first_run",
            "entries",
            "periodic_checking",
            "periodic_checking_interval",
            "periodic_checking_checkall",
            "auto_confirm_market_transactions",
            "auto_confirm_trades",
        ] {
            assert!(value.get(key).is_some(), "missing key {key}");
        }
        assert_eq!(value["first_run"], true);
        assert_eq!(value["periodic_checking_interval"], 5);

        let parsed: Manifest = serde_json::from_str(
            r#"{"encrypted":true,"first_run":false,"entries":[{"encryption_iv":"iv","encryption_salt":"salt","filename":"1.maFile","steamid":76561198000000000}],"periodic_checking":true,"periodic_checking_interval":10,"periodic_checking_checkall":true,"auto_confirm_market_transactions":true,"auto_confirm_trades":true}"#,
        )
        .unwrap();
        assert!(parsed.encrypted);
        assert!(!parsed.first_run);
        assert!(parsed.periodic_checking && parsed.check_all_accounts);
        assert!(parsed.auto_confirm_market_transactions && parsed.auto_confirm_trades);
        assert_eq!(parsed.periodic_checking_interval, 10);
        assert_eq!(parsed.entries[0].steam_id, 76561198000000000);
        assert_eq!(parsed.entries[0].iv.as_deref(), Some("iv"));
    }
}
