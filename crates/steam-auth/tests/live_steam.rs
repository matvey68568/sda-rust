//! Network tests against the real Steam WebAPI. They do not need an account
//! and do not change any state; run them explicitly with
//! `cargo test -p steam-auth --test live_steam -- --ignored`.

use steam_auth::{auth, time, Error};

#[test]
#[ignore = "requires network access to api.steampowered.com"]
fn time_alignment_works() {
    let server_time = time::align_time().expect("QueryTime should succeed");
    let local = time::now_unix();
    assert!(
        (server_time - local).abs() < 120,
        "server time {server_time} differs too much from local time {local}"
    );
    assert!(time::get_steam_time() > 1_600_000_000);
}

#[test]
#[ignore = "requires network access to api.steampowered.com"]
fn rsa_key_is_fetched_and_encryption_roundtrips() {
    let key = auth::get_password_rsa_public_key("gaben").expect("RSA key request should succeed");
    assert!(!key.modulus_hex.is_empty());
    assert!(!key.exponent_hex.is_empty());
    assert!(key.timestamp > 0);

    // A 2048-bit modulus gives a 256-byte ciphertext.
    let encrypted = auth::encrypt_password("not-the-password", &key).unwrap();
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &encrypted,
    )
    .unwrap();
    assert_eq!(raw.len(), key.modulus_hex.len() / 2);
}

#[test]
#[ignore = "requires network access to api.steampowered.com"]
fn begin_auth_with_wrong_password_reports_invalid_password() {
    // Deliberately wrong credentials: Steam should decrypt our RSA payload,
    // parse the protobuf request and answer EResult 5 (InvalidPassword).
    let result = auth::begin_credentials_auth("gaben", "definitely-not-the-password-12345");
    match result {
        Err(Error::Api { eresult, .. }) => {
            assert_eq!(eresult, 5, "expected InvalidPassword, got EResult {eresult}");
        }
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("login unexpectedly succeeded"),
    }
}

#[test]
#[ignore = "requires network access to api.steampowered.com"]
fn nonexistent_account_does_not_start_a_session() {
    let result = auth::begin_credentials_auth(
        "sda_rust_nonexistent_account_000000",
        "definitely-not-the-password-12345",
    );
    assert!(result.is_err(), "login must not succeed for a nonexistent account");
}
