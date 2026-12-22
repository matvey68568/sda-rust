//! Port of `SteamWeb.cs`: thin blocking HTTP helpers with the mobile app
//! user agent. A single pooled `reqwest::blocking::Client` is reused.

use crate::error::{Error, Result};
use reqwest::blocking::{Client, Response};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, COOKIE, USER_AGENT};
use std::sync::OnceLock;
use std::time::Duration;

/// User agent used by the official Android app; Steam expects it on the
/// mobile confirmation endpoints and on `ITwoFactorService` calls.
pub const MOBILE_APP_USER_AGENT: &str =
    "Dalvik/2.1.0 (Linux; U; Android 9; Valve Steam App Version/3)";

static CLIENT: OnceLock<Client> = OnceLock::new();

/// Shared HTTP client.
pub fn http() -> &'static Client {
    CLIENT.get_or_init(|| {
        Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(15))
            .user_agent(MOBILE_APP_USER_AGENT)
            .build()
            .expect("failed to build HTTP client")
    })
}

fn headers(cookie: Option<&str>) -> Result<HeaderMap> {
    let mut h = HeaderMap::new();
    h.insert(USER_AGENT, HeaderValue::from_static(MOBILE_APP_USER_AGENT));
    if let Some(c) = cookie {
        h.insert(
            COOKIE,
            HeaderValue::from_str(c)
                .map_err(|e| Error::InvalidInput(format!("invalid cookie header: {e}")))?,
        );
    }
    Ok(h)
}

fn ensure_success(resp: Response) -> Result<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().unwrap_or_default();
    Err(Error::Other(format!(
        "HTTP {} from Steam: {}",
        status.as_u16(),
        body.chars().take(300).collect::<String>()
    )))
}

/// GET a URL and return the response body as text.
pub fn get_text(url: &str, cookie: Option<&str>) -> Result<String> {
    let resp = http()
        .get(url)
        .headers(headers(cookie)?)
        .send()?;
    Ok(ensure_success(resp)?.text()?)
}

/// GET a URL and parse the response body as JSON.
pub fn get_json(url: &str, cookie: Option<&str>) -> Result<serde_json::Value> {
    let resp = http()
        .get(url)
        .headers(headers(cookie)?)
        .header(ACCEPT, "application/json")
        .send()?;
    let text = ensure_success(resp)?.text()?;
    serde_json::from_str(&text).map_err(|e| {
        Error::Other(format!(
            "invalid JSON from Steam ({e}): {}",
            text.chars().take(200).collect::<String>()
        ))
    })
}

/// POST an `application/x-www-form-urlencoded` body and return the body as text.
pub fn post_form_text(url: &str, form: &[(&str, String)], cookie: Option<&str>) -> Result<String> {
    let resp = http()
        .post(url)
        .headers(headers(cookie)?)
        .form(form)
        .send()?;
    Ok(ensure_success(resp)?.text()?)
}

/// POST an `application/x-www-form-urlencoded` body and parse the response as JSON.
pub fn post_form_json(
    url: &str,
    form: &[(&str, String)],
    cookie: Option<&str>,
) -> Result<serde_json::Value> {
    let resp = http()
        .post(url)
        .headers(headers(cookie)?)
        .header(ACCEPT, "application/json")
        .form(form)
        .send()?;
    let text = ensure_success(resp)?.text()?;
    serde_json::from_str(&text).map_err(|e| {
        Error::Other(format!(
            "invalid JSON from Steam ({e}): {}",
            text.chars().take(200).collect::<String>()
        ))
    })
}
