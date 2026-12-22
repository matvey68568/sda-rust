//! Port of `FileEncryptor.cs`.
//!
//! Passwords are passed through 50 000 rounds of PBKDF2-HMAC-SHA1 with a
//! random 8-byte salt; the derived 32-byte key is used for AES-256-CBC
//! (PKCS#7 padding) with a random 16-byte IV. Salt and IV are stored base64
//! encoded, the ciphertext is returned base64 encoded. This is byte-for-byte
//! compatible with the C# implementation, so existing `maFiles` keep working.

use crate::error::{Error, Result};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;

pub const PBKDF2_ITERATIONS: u32 = 50_000;
pub const SALT_LENGTH: usize = 8;
pub const KEY_SIZE_BYTES: usize = 32;
pub const IV_LENGTH: usize = 16;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Returns an 8-byte cryptographically random salt in base64 encoding.
pub fn get_random_salt() -> String {
    let mut salt = [0u8; SALT_LENGTH];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    STANDARD.encode(salt)
}

/// Returns a 16-byte cryptographically random initialization vector in
/// base64 encoding.
pub fn get_initialization_vector() -> String {
    let mut iv = [0u8; IV_LENGTH];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    STANDARD.encode(iv)
}

fn decode_field(value: &str, name: &str) -> Result<Vec<u8>> {
    if value.is_empty() {
        return Err(Error::InvalidInput(format!("{name} is empty")));
    }
    STANDARD
        .decode(value)
        .map_err(|e| Error::Crypto(format!("invalid base64 in {name}: {e}")))
}

/// Generates an encryption key derived from a password, a base64 salt and
/// 50 000 rounds of PBKDF2-HMAC-SHA1.
fn get_encryption_key(password: &str, salt_b64: &str) -> Result<[u8; KEY_SIZE_BYTES]> {
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty".into()));
    }
    let salt = decode_field(salt_b64, "Salt")?;
    let mut key = [0u8; KEY_SIZE_BYTES];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    Ok(key)
}

/// Encrypts a string given a password, salt and initialization vector, then
/// returns the ciphertext as base64.
pub fn encrypt_data(
    password: &str,
    password_salt_b64: &str,
    iv_b64: &str,
    plaintext: &str,
) -> Result<String> {
    if plaintext.is_empty() {
        return Err(Error::InvalidInput("Plaintext data is empty".into()));
    }
    let key = get_encryption_key(password, password_salt_b64)?;
    let iv = decode_field(iv_b64, "Initialization Vector")?;
    if iv.len() != IV_LENGTH {
        return Err(Error::Crypto("Initialization Vector has invalid length".into()));
    }

    let mut buf = plaintext.as_bytes().to_vec();
    let msg_len = buf.len();
    // PKCS#7 always adds at least one byte, so reserve a whole block.
    buf.resize(msg_len + 16, 0);

    let encryptor = Aes256CbcEnc::new_from_slices(&key, &iv)
        .map_err(|e| Error::Crypto(format!("invalid key/iv: {e}")))?;
    let ciphertext = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buf, msg_len)
        .map_err(|e| Error::Crypto(format!("encryption failed: {e}")))?;

    Ok(STANDARD.encode(ciphertext))
}

/// Tries to decrypt and return data given an encrypted base64 string. Must
/// use the same password, salt, IV and ciphertext that were used during the
/// original encryption. Returns an error for a wrong password (bad padding /
/// invalid UTF-8).
pub fn decrypt_data(
    password: &str,
    password_salt_b64: &str,
    iv_b64: &str,
    encrypted_data: &str,
) -> Result<String> {
    if password.is_empty() {
        return Err(Error::InvalidInput("Password is empty".into()));
    }
    let key = get_encryption_key(password, password_salt_b64)?;
    let iv = decode_field(iv_b64, "Initialization Vector")?;
    if iv.len() != IV_LENGTH {
        return Err(Error::Crypto("Initialization Vector has invalid length".into()));
    }
    let mut buf = decode_field(encrypted_data, "Encrypted data")?;

    let decryptor = Aes256CbcDec::new_from_slices(&key, &iv)
        .map_err(|e| Error::Crypto(format!("invalid key/iv: {e}")))?;
    let plaintext = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| Error::Crypto("decryption failed (wrong passkey or corrupted data)".into()))?;

    String::from_utf8(plaintext.to_vec())
        .map_err(|_| Error::Crypto("decrypted data is not valid UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_dotnet_implementation() {
        // Vector produced with the exact algorithm of FileEncryptor.cs
        // (PBKDF2-HMAC-SHA1, 50k iterations, AES-256-CBC/PKCS7).
        let salt = "AQIDBAUGBwg=";
        let iv = "EBESExQVFhcYGRobHB0eHw==";
        let expected = "PFwjwZMOikJkp4fcxQfx5x1dujcq5D2P8ro0Y7bXucM=";
        let plaintext = r#"{"hello":"world"}"#;

        let encrypted = encrypt_data("testpass", salt, iv, plaintext).unwrap();
        assert_eq!(encrypted, expected);
        assert_eq!(decrypt_data("testpass", salt, iv, expected).unwrap(), plaintext);

        // Wrong password must fail, not return garbage.
        assert!(decrypt_data("wrongpass", salt, iv, expected).is_err());
    }

    #[test]
    fn roundtrip_with_random_salt_and_iv() {
        let salt = get_random_salt();
        let iv = get_initialization_vector();
        assert_eq!(STANDARD.decode(&salt).unwrap().len(), SALT_LENGTH);
        assert_eq!(STANDARD.decode(&iv).unwrap().len(), IV_LENGTH);

        let plaintext = "{\"shared_secret\":\"abc\",\"unicode\":\"привет\"}";
        let encrypted = encrypt_data("p@ssw0rd", &salt, &iv, plaintext).unwrap();
        assert_ne!(encrypted, plaintext);
        assert_eq!(decrypt_data("p@ssw0rd", &salt, &iv, &encrypted).unwrap(), plaintext);
    }

    #[test]
    fn rejects_empty_inputs() {
        assert!(encrypt_data("", "AQIDBAUGBwg=", "EBESExQVFhcYGRobHB0eHw==", "x").is_err());
        assert!(decrypt_data("pw", "", "EBESExQVFhcYGRobHB0eHw==", "x").is_err());
        assert!(encrypt_data("pw", "AQIDBAUGBwg=", "", "x").is_err());
        assert!(encrypt_data("pw", "AQIDBAUGBwg=", "EBESExQVFhcYGRobHB0eHw==", "").is_err());
    }
}
