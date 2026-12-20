//! On systems without the Linux pairing agent, use device or token login.
#[path = "credentials.rs"]
pub mod credentials;
#[path = "token.rs"]
mod token;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
pub fn running() -> Result<bool> {
    Ok(false)
}
pub fn request(message: Value) -> Result<Value> {
    let session = match token::environment()? {
        Some(session) => session,
        None => credentials::saved()?.context("run wh auth login first")?,
    };
    session.request(&message)
}
pub(crate) fn safe_origin(hub: &str) -> Result<()> {
    let url = url::Url::parse(hub)?;
    ensure!(
        url.scheme() == "https" && url.origin().ascii_serialization() == hub,
        "use a canonical HTTPS origin without path or trailing slash"
    );
    Ok(())
}
