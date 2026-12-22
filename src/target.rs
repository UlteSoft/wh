use crate::schema::*;
use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey, EncodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub fn private_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o077 == 0,
        "{} must be a private file (0600)",
        path.display()
    );
    read(path, limit)
}
pub fn save(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .with_context(|| format!("save {}", path.display()))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
pub fn keygen(path: &Path) -> Result<()> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("{e}"))?;
    let key = SigningKey::from_bytes(&seed);
    let private = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| anyhow::anyhow!("encode key"))?;
    save(path, private.as_bytes())?;
    print!(
        "{}",
        key.verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| anyhow::anyhow!("encode public key"))?
    );
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub path: PathBuf,
    pub sha256: String,
}
impl Tool {
    pub fn check(&self) -> Result<()> {
        ensure!(
            self.path.is_absolute() && self.path.symlink_metadata()?.is_file(),
            "expected absolute tool file"
        );
        let mut f = File::open(&self.path)?;
        ensure!(
            f.metadata()?.permissions().mode() & 0o022 == 0,
            "writable tool {}",
            self.path.display()
        );
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h)?;
        ensure!(
            format!("{:x}", h.finalize()) == self.sha256,
            "tool digest mismatch: {}",
            self.path.display()
        );
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Supervision {
    pub uid: u32,
    pub gid: u32,
    pub cgroup_parent: PathBuf,
    pub runtime_elf_signer: Tool,
    pub elf_verifier: Tool,
    pub allowed_wasi_operations: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Target {
    pub version: u8,
    pub hub: String,
    pub region: String,
    pub target_id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub ca_file: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub key_file: PathBuf,
    pub state_dir: PathBuf,
    pub policy_root: PathBuf,
    pub policy_digest: String,
    pub checks_sha256: String,
    pub vm_sha256: String,
    pub deployer: Tool,
    pub runtime: Tool,
    pub cosign: Tool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supervision: Option<Supervision>,
}
impl Target {
    pub fn load(path: &Path) -> Result<Self> {
        let t: Self = serde_json::from_slice(&private_file(path, 65536)?)?;
        ensure!(
            t.version == 1 && ["CN", "INTL", "EU"].contains(&t.region.as_str()),
            "invalid target version or region"
        );
        uuid(&t.project_id)?;
        uuid(&t.workspace_id)?;
        let url = url::Url::parse(&t.hub)?;
        ensure!(
            url.scheme() == "https" && url.origin().ascii_serialization() == t.hub,
            "Hub must be a canonical HTTPS origin without trailing slash"
        );
        ensure!(
            !t.target_id.is_empty()
                && t.target_id.len() <= 128
                && t.target_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)),
            "invalid target ID"
        );
        for p in [&t.state_dir, &t.key_file, &t.policy_root]
            .into_iter()
            .chain(t.ca_file.iter())
            .chain(t.token_file.iter())
        {
            ensure!(p.is_absolute(), "configuration paths must be absolute");
        }
        let state = fs::symlink_metadata(&t.state_dir)?;
        ensure!(
            state.is_dir() && state.permissions().mode() & 0o077 == 0,
            "stateDir must be a private directory (0700)"
        );
        Ok(t)
    }
    pub fn key(&self) -> Result<SigningKey> {
        let raw = private_file(&self.key_file, 4096)?;
        SigningKey::from_pkcs8_pem(std::str::from_utf8(&raw)?)
            .map_err(|_| anyhow::anyhow!("invalid PKCS#8 Ed25519 key"))
    }
    pub fn bind(&self, h: &Handoff) -> Result<()> {
        ensure!(
            self.target_id == h.trace.target_id
                && self.region == h.region
                && self.workspace_id == h.workspace_id
                && self.project_id == h.project_id
                && self.policy_digest == h.trace.policy_digest,
            "handoff is for a different target, project or policy"
        );
        Ok(())
    }
    pub fn supervision(&self) -> Result<&Supervision> {
        let s=self.supervision.as_ref().context("signed deployment requires supervision, runtimeElfSigner, elfVerifier and cgroupParent")?;
        ensure!(
            s.uid > 0
                && s.gid > 0
                && s.uid < u32::MAX
                && s.gid < u32::MAX
                && s.cgroup_parent.starts_with("/sys/fs/cgroup")
                && s.cgroup_parent != Path::new("/sys/fs/cgroup")
                && s.cgroup_parent.canonicalize()? == s.cgroup_parent,
            "invalid delegated cgroup or workload identity"
        );
        Ok(s)
    }
    pub fn check(&self) -> Result<()> {
        let s = self.supervision()?;
        s.runtime_elf_signer.check()?;
        s.elf_verifier.check()?;
        for tool in [&self.deployer, &self.runtime, &self.cosign] {
            tool.check()?;
        }
        for (name, pin) in [
            (
                "policy",
                self.policy_digest
                    .strip_prefix("sha256:")
                    .context("invalid policy digest")?,
            ),
            ("checks.policy", &self.checks_sha256),
            ("vm.policy", &self.vm_sha256),
        ] {
            ensure!(
                hash(&read(&self.policy_root.join(name), 1024 * 1024)?) == pin,
                "policy mismatch: {name}"
            );
        }
        Ok(())
    }
}
