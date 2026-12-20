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

const VERSION: &str = "0.6.0";
const LIMIT: usize = 64 << 20;

struct Release {
    platform: &'static str,
    bytes: usize,
    sha: &'static str,
}

fn release(os: &str, arch: &str) -> Result<Release> {
    // UlteSoft/wasmros-deploy-assistant v0.6.0, manifest.json executable digests.
    let (platform, bytes, sha) = match (os, arch) {
        ("linux", "x86_64") => (
            "linux-x86_64",
            28586110,
            "6cb517b4b69a76f3f108ec875732c680368cda25d04fcd63fbbbce8b88c083d9",
        ),
        ("linux", "aarch64") => (
            "linux-aarch64",
            24510590,
            "cc177bbd9c1e47f27f17d5349a1f6cd08d78fab70a715ad223645a59a9b79ae9",
        ),
        ("macos", "x86_64") => (
            "macos-x86_64",
            21595152,
            "511a2ae1013be8bdc4ae0869f309d9a4fc340133ed9e61eaab7aead9d018a67e",
        ),
        ("macos", "aarch64") => (
            "macos-aarch64",
            22061090,
            "d7a19bb26712ac2d11f90d45c5a1e71576c40da78d398b2f0426fdf2829b37f7",
        ),
        ("windows", "x86_64") => (
            "windows-x86_64",
            19089408,
            "0d170fba7aae6d25a15d3d98539475531d2f9238b17a90e118cb104121fcb3ea",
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
