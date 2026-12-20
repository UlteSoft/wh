//! Saved profiles are scoped to their canonical Hub and principal. The only
//! plaintext store is an explicit choice in a private directory on Unix.
use crate::schema::{new_id, uuid};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone, Copy, Debug, clap::ValueEnum, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Store {
    Memory,
    Keyring,
    #[cfg(unix)]
    File,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub hub: String,
    pub principal: String,
    pub expires_at: String,
    store: Store,
    id: String,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    active: Option<String>,
    accounts: BTreeMap<String, Profile>,
    settings: BTreeMap<String, String>,
    aliases: BTreeMap<String, Vec<String>>,
}
fn root() -> Option<PathBuf> {
    env::var_os("WH_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| env::var_os("XDG_CONFIG_HOME").map(|s| PathBuf::from(s).join("wh")))
        .or_else(|| {
            env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" })
                .map(|s| PathBuf::from(s).join(if cfg!(windows) { "wh" } else { ".config/wh" }))
        })
}
fn private(dir: &Path) -> Result<()> {
    ensure!(
        dir.is_absolute(),
        "expected absolute configuration directory"
    );
    let m = dir.symlink_metadata()?;
    ensure!(m.is_dir(), "invalid profile directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            m.mode() & 0o077 == 0,
            "wh configuration directory must be private (0700)"
        );
        #[cfg(target_os = "linux")]
        ensure!(
            m.uid() == fs::metadata("/proc/self")?.uid(),
            "wrong configuration owner"
        );
    }
    Ok(())
}
fn load() -> Result<Settings> {
    let Some(dir) = root() else {
        return Ok(Settings::default());
    };
    let path = dir.join("profiles.json");
    if !path.try_exists()? {
        return Ok(Settings::default());
    }
    private(&dir)?;
    ensure!(path.symlink_metadata()?.is_file(), "invalid profiles file");
    serde_json::from_slice(&crate::schema::read(&path, 1024 * 1024)?)
        .context("invalid wh profiles file")
}
fn update<F: FnOnce(&mut Settings, &Path) -> Result<()>>(apply: F) -> Result<()> {
    let dir = root().context("set WH_CONFIG_DIR")?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    private(&dir)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("profiles.lock"))?;
    lock.try_lock().context("wh config is busy")?;
    let mut cfg = load()?;
    apply(&mut cfg, &dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    ensure!(bytes.len() <= 1024 * 1024, "configuration too large");
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join("profiles.json"))
        .context("cannot save wh configuration")?;
    Ok(())
}
fn keyring(id: &str, action: &str, value: Option<&str>) -> Result<String> {
    uuid(id)?;
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut c = Command::new("secret-tool");
        c.arg(action);
        if action == "store" {
            c.arg("--label=wh personal access token");
        }
        c.args(["application", "wh", "entry", id]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("security");
        if action == "store" {
            c.arg("-i");
        } else {
            c.args([
                if action == "lookup" {
                    "find-generic-password"
                } else {
                    "delete-generic-password"
                },
                "-s",
                "wh",
                "-a",
                id,
            ]);
            if action == "lookup" {
                c.arg("-w");
            }
        }
        c
    };
    #[cfg(windows)]
    let mut command = {
        // Protect data in the logged-in Windows account. Keep input out of argv.
        let file = root().context("missing profile path")?.join(id);
        let mut c = Command::new("powershell.exe");
        c.env("WH_PROFILE_FILE",file).args(["-NonInteractive","-NoProfile","-Command",match action{
            "store"=>r#"$ErrorActionPreference='Stop';[Console]::In.ReadLine() | ConvertTo-SecureString -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $env:WH_PROFILE_FILE"#,
            "lookup"=>r#"$ErrorActionPreference='Stop';$s=Get-Content -LiteralPath $env:WH_PROFILE_FILE | ConvertTo-SecureString;[Console]::Write((New-Object System.Net.NetworkCredential('', $s)).Password)"#,
            _=>r#"$ErrorActionPreference='Stop';Remove-Item -LiteralPath $env:WH_PROFILE_FILE"#}]);
        c
    };
    let mut child = command
        .env_remove("WH_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("system credential helper unavailable")?;
    if let Some(secret) = value {
        let mut stdin = child.stdin.take().unwrap();
        #[cfg(target_os = "macos")]
        writeln!(stdin, "add-generic-password -s wh -a {id} -w {secret}")?;
        #[cfg(not(target_os = "macos"))]
        writeln!(stdin, "{secret}")?;
    }
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "system credential helper failed");
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
fn erase(dir: &Path, p: &Profile) -> Result<()> {
    #[cfg(windows)]
    let _ = dir;
    uuid(&p.id)?;
    match p.store {
        #[cfg(unix)]
        Store::File => fs::remove_file(dir.join(&p.id))?,
        Store::Keyring => {
            keyring(&p.id, "clear", None)?;
        }
        Store::Memory => bail!("invalid saved profile"),
    }
    Ok(())
}
pub fn save(
    name: &str,
    hub: &str,
    principal: &str,
    expires_at: &str,
    store: Store,
    secret: &str,
    refresh: bool,
) -> Result<()> {
    check_name(name)?;
    let id = new_id()?;
    let mut old = None;
    update(|cfg, dir| {
        #[cfg(windows)]
        let _ = dir;
        if let Some(p) = cfg.accounts.get(name) {
            ensure!(
                refresh && p.hub == hub && p.principal == principal,
                "profile already exists or identity changed; choose another --profile"
            );
        } else {
            ensure!(!refresh, "profile not found");
        }
        match store {
            Store::Keyring => {
                keyring(&id, "store", Some(secret))?;
                ensure!(
                    keyring(&id, "lookup", None)? == secret,
                    "credential was not saved"
                );
            }
            #[cfg(unix)]
            Store::File => crate::target::save(&dir.join(&id), secret.as_bytes())?,
            Store::Memory => bail!("cannot persist temporary profile"),
        }
        old = cfg.accounts.insert(
            name.into(),
            Profile {
                hub: hub.into(),
                principal: principal.into(),
                expires_at: expires_at.into(),
                store,
                id,
            },
        );
        if !refresh {
            cfg.active = Some(name.into());
        }
        Ok(())
    })?;
    if let Some(p) = old {
        erase(&root().unwrap(), &p)
            .context("profile updated, could not remove previous local credential")?;
    }
    Ok(())
}
fn check_name(name: &str) -> Result<()> {
    ensure!(
        (1..=80).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "invalid profile or alias name"
    );
    Ok(())
}
pub fn available(name: &str) -> Result<()> {
    check_name(name)?;
    ensure!(
        !load()?.accounts.contains_key(name),
        "profile exists; use wh auth refresh or choose another name"
    );
    Ok(())
}
pub fn profile(name: &str) -> Result<Profile> {
    let p = load()?.accounts.remove(name).context("unknown profile")?;
    uuid(&p.id)?;
    Ok(p)
}
pub fn active() -> Result<Option<(String, Profile)>> {
    let mut cfg = load()?;
    let Some(name) = cfg.active else {
        return Ok(None);
    };
    let p = cfg.accounts.remove(&name).context("profile not found")?;
    uuid(&p.id)?;
    Ok(Some((name, p)))
}
impl Profile {
    pub fn store(&self) -> Store {
        self.store
    }
    pub fn secret(&self) -> Result<String> {
        match self.store {
            #[cfg(unix)]
            Store::File => {
                use std::os::unix::fs::MetadataExt;
                let file = root()
                    .context("missing configuration directory")?
                    .join(&self.id);
                let meta = file.symlink_metadata()?;
                ensure!(
                    meta.is_file() && meta.mode() & 0o077 == 0,
                    "private token file required"
                );
                Ok(String::from_utf8(crate::schema::read(&file, 45)?)?)
            }
            Store::Keyring => keyring(&self.id, "lookup", None),
            Store::Memory => bail!("invalid profile"),
        }
    }
}
pub fn list(hub: Option<&str>) -> Result<()> {
    let mut c = load()?;
    if let Some(hub) = hub {
        c.accounts.retain(|_, p| p.hub == hub);
        c.active = c.active.filter(|name| c.accounts.contains_key(name));
    }
    // Credential store identifiers are internal to this computer.
    let accounts: BTreeMap<_,_> = c.accounts.into_iter().map(|(name,p)| {
        (name, serde_json::json!({"hub":p.hub,"principal":p.principal,"expires_at":p.expires_at,"store":p.store}))
    }).collect();
    println!(
        "{}",
        crate::cli::format(&serde_json::json!({"active":c.active,"accounts":accounts}))?
    );
    Ok(())
}
impl Settings {
    fn select(&self, name: Option<&str>, hub: Option<&str>, switch: bool) -> Result<String> {
        let matches = |p: &Profile| hub.is_none_or(|h| p.hub == h);
        if let Some(name) = name {
            let p = self.accounts.get(name).context("unknown profile")?;
            ensure!(matches(p), "profile belongs to a different Hub");
            return Ok(name.to_owned());
        }
        let active = self
            .active
            .as_ref()
            .and_then(|n| self.accounts.get_key_value(n));
        if !switch {
            if let Some((n, _)) = active.filter(|(_, p)| matches(p)) {
                return Ok(n.clone());
            }
            ensure!(hub.is_some(), "no active saved profile");
        }
        // An implicit switch stays on the active Hub. Do not guess between
        // several alternative profiles or choose another site's credential.
        let scope = hub.or_else(|| active.map(|(_, p)| p.hub.as_str()));
        let choices: Vec<_> = self
            .accounts
            .iter()
            .filter(|(n, p)| Some(*n) != self.active.as_ref() && scope.is_none_or(|h| h == p.hub))
            .map(|(n, _)| n.as_str())
            .collect();
        match choices.as_slice() {
            [only] => Ok((*only).to_owned()),
            [] => bail!("no matching alternative profile; check wh auth status --all"),
            _ => bail!("choose --user from: {}", choices.join(", ")),
        }
    }
}
pub fn selected(name: Option<&str>, hub: Option<&str>) -> Result<(String, Profile)> {
    let mut cfg = load()?;
    let name = cfg.select(name, hub, false)?;
    let p = cfg.accounts.remove(&name).context("profile not found")?;
    uuid(&p.id)?;
    Ok((name, p))
}
pub fn switch(name: Option<&str>, hub: Option<&str>) -> Result<()> {
    update(|cfg, _| {
        cfg.active = Some(cfg.select(name, hub, true)?);
        Ok(())
    })
}
pub fn remove(name: Option<&str>, hub: Option<&str>) -> Result<()> {
    update(|cfg, dir| {
        let name = cfg.select(name, hub, false)?;
        let p = cfg.accounts.remove(&name).context("unknown profile")?;
        uuid(&p.id)?;
        erase(dir, &p)?;
        if cfg.active.as_ref() == Some(&name) {
            cfg.active = None;
        }
        Ok(())
    })
}
pub fn get(name: &str) -> Result<Option<String>> {
    Ok(load()?.settings.remove(name))
}
pub fn hub(value: Option<String>) -> Result<String> {
    let v = value
        .or_else(|| env::var("WH_HUB").ok())
        .or(get("hub")?)
        .or(active()?.map(|(_, p)| p.hub))
        .context("provide --hub or configure a default Hub")?;
    crate::agent::safe_origin(&v)?;
    Ok(v)
}
pub fn alias(args: &mut Vec<String>) -> Result<()> {
    if args.len() < 2 || args[1].starts_with('-') || crate::cli::reserved(&args[1]) {
        return Ok(());
    }
    if let Some(a) = load()?.aliases.get(&args[1]) {
        args.splice(1..2, a.clone());
    }
    Ok(())
}
pub fn configure(alias: bool, op: &str, name: Option<String>, values: Vec<String>) -> Result<()> {
    if op == "list" {
        let c = load()?;
        println!(
            "{}",
            if alias {
                serde_json::to_string_pretty(&c.aliases)?
            } else {
                serde_json::to_string_pretty(&c.settings)?
            }
        );
        return Ok(());
    }
    let name = name.context("provide a name")?;
    check_name(&name)?;
    if op == "get" {
        let c = load()?;
        println!(
            "{}",
            if alias {
                c.aliases.get(&name).context("unknown alias")?.join(" ")
            } else {
                c.settings.get(&name).context("unset")?.clone()
            }
        );
        return Ok(());
    }
    update(|cfg, _| {
        match (alias, op) {
            (true, "set") => {
                ensure!(
                    !crate::cli::reserved(&name)
                        && !values.is_empty()
                        && crate::cli::reserved(&values[0]),
                    "alias must name an existing command and cannot replace one"
                );
                cfg.aliases.insert(name, values);
            }
            (false, "set") => {
                ensure!(values.len() == 1, "expected one value");
                let v = &values[0];
                match name.as_str() {
                    "hub" => crate::agent::safe_origin(v)?,
                    "repo" => ensure!(
                        !v.is_empty() && !v.contains(['/', ':', '?', '#']),
                        "expected a repository ID"
                    ),
                    "organization" | "workspace" | "project" => uuid(v)?,
                    _ => bail!("expected hub, organization, workspace, project or repo"),
                }
                cfg.settings.insert(name, v.clone());
            }
            (true, "delete" | "unset") => {
                cfg.aliases.remove(&name);
            }
            (false, "unset" | "delete") => {
                cfg.settings.remove(&name);
            }
            _ => bail!("use set, get, list or unset"),
        }
        Ok(())
    })
}

pub fn directory(name: &str) -> Result<PathBuf> {
    let base = root().context("set WH_CONFIG_DIR")?;
    let dir = base.join(name);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&base)?;
    private(&base)?;
    builder.create(&dir)?;
    private(&dir)?;
    Ok(dir)
}
