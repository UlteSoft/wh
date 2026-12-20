//! Managed assistant distribution. The web server supplies bytes, never the trust decision.
use crate::{
    accounts, network,
    schema::{hash, read},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(target_os = "linux")]
pub mod admission;
#[cfg(target_os = "linux")]
pub mod native;

const VERSION: &str = "0.7.0";
const LIMIT: usize = 64 << 20;

struct Release {
    platform: &'static str,
    bytes: usize,
    sha: &'static str,
}

fn release(os: &str, arch: &str) -> Result<Release> {
    // UlteSoft/wasmros-deploy-assistant v0.7.0, manifest.json executable digests.
    let (platform, bytes, sha) = match (os, arch) {
        ("linux", "x86_64") => (
            "linux-x86_64",
            28672126,
            "c4d7fa63145b11b319d2b0ed3900a89370ee7f8b08e602c9804eb5811266bf9a",
        ),
        ("linux", "aarch64") => (
            "linux-aarch64",
            24576126,
            "5bba2e74490e39c2111c8a76933f6aef715f164fb9384ccdaa7869164c4664a7",
        ),
        ("macos", "x86_64") => (
            "macos-x86_64",
            21681168,
            "7c97bc830686423fbf15d3714c5fbe379f83434062a341f91ac39023292536db",
        ),
        ("macos", "aarch64") => (
            "macos-aarch64",
            22143650,
            "34dcc58f44bb58d7b8a510808a34bca375ee0ec240f18288247b486304c301b4",
        ),
        ("windows", "x86_64") => (
            "windows-x86_64",
            19175424,
            "e3298c4bfb85a4f92b97e68071745dae5650ab6561b7412ea991fea925d75ac3",
        ),
        _ => bail!("No reviewed deployment assistant for {os}/{arch}"),
    };
    Ok(Release {
        platform,
        bytes,
        sha,
    })
}

impl Release {
    fn verify(&self, data: &[u8]) -> Result<()> {
        ensure!(
            data.len() == self.bytes && data.len() <= LIMIT && hash(data) == self.sha,
            "assistant length or SHA-256 mismatch ({})",
            self.platform
        );
        Ok(())
    }

    fn check(&self, path: &Path) -> Result<()> {
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file() && meta.len() == self.bytes as u64,
            "unexpected assistant cache entry"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o777 == 0o700,
                "expected private executable assistant"
            );
        }
        self.verify(&read(path, self.bytes)?)
    }

    fn install(&self, origin: Option<String>, ca: Option<&Path>) -> Result<PathBuf> {
        let name = format!("wros-assist-{VERSION}-{}", self.platform);
        let dir = accounts::directory("assistants")?;
        let path = dir.join(format!("{name}-{}{}", self.sha, env::consts::EXE_SUFFIX));
        match path.symlink_metadata() {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let hub = accounts::hub(origin)?;
                let url = format!("{hub}/assets/{name}.bin");
                // No bearer tokens, browser session or redirects on the distribution channel.
                let mut res = network::agent(ca)?
                    .get(&url)
                    .call()
                    .context("download the pinned assistant from the Hub")?;
                ensure!(
                    res.status().as_u16() == 200,
                    "unexpected assistant HTTP status"
                );
                let body = res
                    .body_mut()
                    .with_config()
                    .limit(self.bytes as u64 + 1)
                    .read_to_vec()?;
                self.verify(&body)?;
                let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
                tmp.write_all(&body)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    tmp.as_file()
                        .set_permissions(std::fs::Permissions::from_mode(0o700))?;
                }
                tmp.as_file().sync_all()?;
                if let Err(err) = tmp.persist_noclobber(&path)
                    && err.error.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(err.error.into());
                }
                eprintln!("Installed wros-assist {VERSION} for {}", self.platform);
            }
            Err(e) => return Err(e.into()),
        }
        self.check(&path)
            .with_context(|| format!("Check the local assistant at {}", path.display()))?;
        Ok(path)
    }
}

pub fn command(origin: Option<String>, ca: Option<&Path>) -> Result<Command> {
    let override_ca = env::var_os("WH_CA_FILE").map(PathBuf::from);
    let path = release(env::consts::OS, env::consts::ARCH)?
        .install(origin, ca.or(override_ca.as_deref()))?;
    let mut cmd = Command::new(path);
    cmd.env_remove("WH_TOKEN");
    Ok(cmd)
}

pub fn run(origin: Option<String>, args: Vec<String>) -> Result<()> {
    let status = command(origin, None)?.args(args).status()?;
    ensure!(status.success(), "assistant exited with {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn exact_arch_and_digest_only() {
        for (os, arch) in [
            ("linux", "x86_64"),
            ("linux", "aarch64"),
            ("macos", "aarch64"),
            ("macos", "x86_64"),
            ("windows", "x86_64"),
        ] {
            let r = release(os, arch).unwrap();
            assert_eq!(r.platform, format!("{os}-{arch}"));
            assert_eq!(r.sha.len(), 64);
            assert!(r.bytes < LIMIT);
        }
        assert!(release("windows", "aarch64").is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bin");

        let r = Release {
            platform: "fixture",
            bytes: 4,
            sha: "770e607624d689265ca6c44884d0807d9b054d23c473c106c72be9de08b7376c",
        };
        fs::write(&path, b"evil").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(r.check(&path).is_err());
        fs::write(&path, b"good").unwrap();
        r.check(&path).unwrap();
        #[cfg(unix)]
        {
            let symlink = dir.path().join("symlink");
            std::os::unix::fs::symlink(path, &symlink).unwrap();
            assert!(r.check(&symlink).is_err());
        }
    }
}
