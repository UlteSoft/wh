//! Only explicitly installed local programs may be run, and only by an explicit command.
use crate::{
    accounts, cli,
    schema::{hash, read},
    target::save,
};
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Subcommand)]
pub enum Extension {
    /// Show installed local extensions with their SHA-256 digests.
    List,
    /// Copy a trusted executable into your private configuration directory.
    Install {
        name: String,
        file: PathBuf,
        #[arg(long)]
        sha256: String,
    },
    /// Explicitly run a local extension. WH_TOKEN is not forwarded.
    Exec {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    Remove {
        name: String,
    },
}
fn executable(dir: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "invalid extension name"
    );
    Ok(dir.join(format!("wh-{name}{}", std::env::consts::EXE_SUFFIX)))
}
const LIMIT: usize = 64 * 1024 * 1024;
impl Extension {
    pub fn run(self) -> Result<()> {
        let dir = accounts::directory("extensions")?;
        match self {
            Self::List => {
                let mut out = Vec::new();
                for entry in fs::read_dir(&dir)? {
                    let f = entry?;
                    let filename = f.file_name();
                    let Some(name) = filename
                        .to_str()
                        .and_then(|s| s.strip_prefix("wh-"))
                        .and_then(|s| s.strip_suffix(std::env::consts::EXE_SUFFIX))
                    else {
                        continue;
                    };
                    if f.file_type()?.is_file() && executable(&dir, name).is_ok() {
                        out.push(json!({"name":name,"sha256":hash(&read(&f.path(),LIMIT)?)}))
                    }
                }
                out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                println!("{}", cli::format(&json!(out))?);
            }
            Self::Install { name, file, sha256 } => {
                let path = executable(&dir, &name)?;
                let data = read(&file, LIMIT)?;
                ensure!(
                    !data.is_empty() && hash(&data) == sha256,
                    "extension digest mismatch"
                );
                save(&path, &data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                }
            }
            Self::Remove { name } => fs::remove_file(executable(&dir, &name)?)?,
            Self::Exec { name, args } => {
                let path = executable(&dir, &name)?;
                ensure!(
                    path.symlink_metadata()
                        .context("extension not installed")?
                        .is_file(),
                    "invalid extension path"
                );
                ensure!(
                    Command::new(path)
                        .args(args)
                        .env_remove("WH_TOKEN")
                        .status()?
                        .success(),
                    "extension exited unsuccessfully"
                )
            }
        }
        Ok(())
    }
}
