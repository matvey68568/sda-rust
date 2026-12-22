//! Port of `TimeAligner.cs`: keeps a cached offset between the local clock
//! and Steam's clock. Steam Guard codes are time based, so an inaccurate
//! system clock would produce invalid codes.

use crate::error::{Error, Result};
use crate::web;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TWO_FACTOR_TIME_QUERY: &str =
    "https://api.steampowered.com/ITwoFactorService/QueryTime/v0001";

static ALIGNED: AtomicBool = AtomicBool::new(false);
static TIME_DIFFERENCE: AtomicI64 = AtomicI64::new(0);

/// Seconds since the Unix epoch according to the local clock.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Current Steam time in seconds since the Unix epoch. Aligns with Steam on
/// first use (like the C# `TimeAligner.GetSteamTime`).
pub fn get_steam_time() -> i64 {
    if !ALIGNED.load(Ordering::SeqCst) {
        let _ = align_time();
    }
    now_unix() + TIME_DIFFERENCE.load(Ordering::SeqCst)
}

/// Queries the Steam server time and caches the offset. Returns the Steam
/// server time reported by the API.
pub fn align_time() -> Result<i64> {
    let current_time = now_unix();
    let body = web::post_form_json(TWO_FACTOR_TIME_QUERY, &[("steamid", "0".to_string())], None)?;
    let server_time = parse_server_time(&body)?;
    TIME_DIFFERENCE.store(server_time - current_time, Ordering::SeqCst);
    ALIGNED.store(true, Ordering::SeqCst);
    Ok(server_time)
}

/// Forces a re-alignment with Steam.
pub fn realign() -> Result<i64> {
    ALIGNED.store(false, Ordering::SeqCst);
    align_time()
}

/// Sets the cached offset directly and marks the clock as aligned. Mostly
/// useful for tests and for callers that obtained Steam time elsewhere.
pub fn set_steam_time_offset(offset_seconds: i64) {
    TIME_DIFFERENCE.store(offset_seconds, Ordering::SeqCst);
    ALIGNED.store(true, Ordering::SeqCst);
}

fn parse_server_time(body: &serde_json::Value) -> Result<i64> {
    let response = body
        .get("response")
        .ok_or_else(|| Error::Other("QueryTime: missing 'response' object".into()))?;
    let st = response
        .get("server_time")
        .ok_or_else(|| Error::Other("QueryTime: missing 'server_time'".into()))?;
    if let Some(s) = st.as_str() {
        s.trim()
            .parse::<i64>()
            .map_err(|e| Error::Other(format!("QueryTime: invalid server_time '{s}': {e}")))
    } else if let Some(n) = st.as_i64() {
        Ok(n)
    } else if let Some(f) = st.as_f64() {
        Ok(f as i64)
    } else {
        Err(Error::Other("QueryTime: invalid server_time".into()))
    }
}

/// Offset in seconds that is currently applied to the local clock.
pub fn current_offset() -> i64 {
    TIME_DIFFERENCE.load(Ordering::SeqCst)
}

/// True once the time has been aligned with Steam at least once.
pub fn is_aligned() -> bool {
    ALIGNED.load(Ordering::SeqCst)
}
