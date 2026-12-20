use super::{safe_origin, token};
use crate::accounts::{self, Store};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, IsTerminal},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

// Only called for user-visible codes. The device secret and token never leave wh.
pub(super) fn copy_code(code: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    #[cfg(target_os = "linux")]
    let helpers: &[(&str, &[&str])] = if env::var_os("WAYLAND_DISPLAY").is_some() {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    } else {
        &[
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    };
    #[cfg(target_os = "macos")]
    let helpers: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(windows)]
    let helpers: &[(&str, &[&str])] = &[("clip.exe", &[])];
    for (program, args) in helpers {
        let Ok(mut helper) = Command::new(program)
            .args(*args)
            .env_remove("WH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        let sent = helper
            .stdin
            .take()
            .is_some_and(|mut stream| stream.write_all(code.as_bytes()).is_ok());
        if helper.wait().is_ok_and(|s| s.success()) && sent {
            return;
        }
    }
    println!("Clipboard unavailable. Enter the printed one-time code manually.");
}
fn device(hub: &str, open: bool, clipboard: bool) -> Result<String> {
    let ca = env::var_os("WH_CA_FILE").map(PathBuf::from);
    let agent = crate::network::agent(ca.as_deref())?;
    let post = |action: &str, body: Value| -> Result<Value> {
        let mut response = agent
            .post(format!("{hub}/v1/identity/devices/{action}"))
            .header("Content-Type", "application/json")
            .send(serde_json::to_vec(&body)?.as_slice())
            .with_context(|| format!("Hub device {action} failed"))?;
        ensure!(response.status() == 200, "unexpected device response");
        Ok(serde_json::from_slice(
            &response
                .body_mut()
                .with_config()
                .limit(16384)
                .read_to_vec()?,
        )?)
    };
    let start = post("start", json!({"version":1}))?;
    let code = start["userCode"].as_str().context("no user code")?;
    let device = start["deviceCode"].as_str().context("no device code")?;
    ensure!(
        code.len() == 12
            && code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && device.len() == 43
            && start["interval"] == 5
            && start["expiresIn"] == 300,
        "invalid device response"
    );
    let url = format!("{hub}/account/credentials/tokens");
    eprintln!(
        "Open {url} on a trusted device. Choose 'Authorize wh on another device'.\nDevice code: {}-{}-{} (5 minutes)\nSelect the workspace, operations and expiry there.",
        &code[..4],
        &code[4..8],
        &code[8..]
    );
    if clipboard {
        copy_code(code);
    }
    if open {
        if let Err(e) = crate::cli::open_url(&url) {
            eprintln!("{e}")
        }
    }
    let deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_secs(5));
        let reply = post("exchange", json!({"deviceCode":device}))?;
        match reply["state"].as_str() {
            Some("authorized") => {
                return Ok(reply["secret"]
                    .as_str()
                    .context("missing credential")?
                    .to_owned());
            }
            Some("pending") => continue,
            Some("expired") => break,
            _ => bail!("unexpected device response"),
        }
    }
    bail!("device approval expired; run login again")
}
pub(super) fn saved() -> Result<Option<token::Session>> {
    let Some((_, p)) = accounts::active()? else {
        return Ok(None);
    };
    if let Ok(h) = env::var("WH_HUB") {
        ensure!(h == p.hub, "WH_HUB differs from the active profile");
    }
    Ok(Some(token::Session::saved(
        &p.hub,
        p.secret()?,
        p.principal,
    )?))
}
pub fn profile_status(name: &str, expected: Option<&str>) -> Result<Value> {
    let p = accounts::profile(name)?;
    ensure!(
        expected.is_none_or(|h| h == p.hub),
        "profile belongs to a different Hub"
    );
    let session = token::Session::saved(&p.hub, p.secret()?, p.principal)?;
    let mut status = session.request(&json!({"kind":"status"}))?;
    status["body"]["profile"] = json!(name);
    Ok(status)
}
pub fn idle() -> Result<()> {
    ensure!(env::var_os("WH_TOKEN").is_none(), "unset WH_TOKEN first");
    #[cfg(target_os = "linux")]
    ensure!(
        !super::running()?,
        "disconnect the running agent first with wh auth logout"
    );
    Ok(())
}
pub fn refresh(
    profile: Option<&str>,
    hub: Option<&str>,
    with_token: bool,
    clipboard: bool,
) -> Result<()> {
    idle()?;
    let (name, p) = accounts::selected(profile, hub)?;
    let secret = if with_token {
        token::read_token(&p.hub)?
    } else {
        device(&p.hub, false, clipboard)?
    };
    persist(&p.hub, secret, name, p.store(), true)
}
fn persist(hub: &str, secret: String, name: String, store: Store, refresh: bool) -> Result<()> {
    let session = token::Session::new(hub, secret.clone())?;
    let (id, expires) = session.identity()?;
    accounts::save(&name, hub, &id, &expires, store, &secret, refresh)?;
    println!("Connected to {hub} as {id} (profile {name})");
    Ok(())
}
pub fn login(args: crate::web::Login) -> Result<()> {
    let crate::web::Login {
        hub,
        hostname,
        clipboard,
        web,
        with_token,
        no_open,
        foreground,
        device: remote,
        store,
        profile,
    } = args;
    let hub = accounts::hub(hub.or(hostname))?;
    safe_origin(&hub)?;
    if env::var_os("WH_TOKEN").is_some() {
        ensure!(
            !remote
                && !clipboard
                && store.is_none()
                && profile.is_none()
                && !web
                && !with_token
                && !no_open
                && !foreground,
            "unset WH_TOKEN to start another login"
        );
        token::environment()?.unwrap().verify(&hub)?;
        return Ok(());
    }
    let store = store.unwrap_or(if profile.is_some() || !cfg!(target_os = "linux") {
        Store::Keyring
    } else {
        Store::Memory
    });
    let desktop = ["DISPLAY", "WAYLAND_DISPLAY", "WH_BROWSER"]
        .iter()
        .any(|n| env::var_os(n).is_some_and(|v| !v.is_empty()));
    let open =
        web || (!with_token && !no_open && !remote && (desktop || !cfg!(target_os = "linux")));
    let remote = remote || (clipboard && !open && !no_open);
    #[cfg(target_os = "linux")]
    if !remote && store == Store::Memory {
        ensure!(profile.is_none(), "--profile requires persistent storage");
        let token = if !open && !no_open {
            ensure!(
                with_token || io::stdin().is_terminal(),
                "no display; use --with-token < token-file, WH_HUB and WH_TOKEN, or --device for approval on another device"
            );
            Some(token::read_token(&hub)?)
        } else {
            None
        };
        return super::start(&hub, token, no_open, foreground, clipboard);
    }
    ensure!(!no_open, "use --device for cross-device authorization");
    if store != Store::Memory {
        ensure!(!foreground, "--foreground is for temporary sessions");
        idle()?;
        accounts::available(profile.as_deref().unwrap_or("default"))?;
    } else {
        ensure!(profile.is_none(), "--profile requires persistent storage");
        ensure!(
            cfg!(target_os = "linux"),
            "choose persistent storage or set WH_HUB and WH_TOKEN"
        );
        idle()?;
    }
    let secret = if remote || open {
        device(&hub, open, clipboard)?
    } else {
        ensure!(
            with_token || io::stdin().is_terminal(),
            "use --with-token for redirected input"
        );
        token::read_token(&hub)?
    };
    if store == Store::Memory {
        #[cfg(target_os = "linux")]
        return super::start(&hub, Some(secret), false, foreground, false);
        #[cfg(not(target_os = "linux"))]
        bail!("choose persistent storage or set WH_HUB and WH_TOKEN")
    }
    persist(
        &hub,
        secret,
        profile.unwrap_or_else(|| "default".into()),
        store,
        false,
    )
}
