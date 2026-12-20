//! Bind one local, read-only robot_state observation to a signed Hub guest.
use crate::{
    schema::{hash, hex, read},
    target::{Target, Tool},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

#[derive(Debug, PartialEq)]
pub struct Native {
    pub release: String,
    pub quota: u64,
    config: PathBuf,
    profile: String,
    report: Value,
}

fn uid(v: &Value) -> Result<u32> {
    let id = u32::try_from(v.as_u64().context("missing driver identity")?)?;
    ensure!(id > 0 && id < u32::MAX, "invalid native UID");
    Ok(id)
}

fn identifier(v: &str) -> bool {
    (1..=128).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl Native {
    pub fn parse(
        t: &Target,
        config: &Path,
        profile: &Value,
        report: Value,
        release: &str,
        quota: u64,
    ) -> Result<Self> {
        let spec = &report["spec"];
        ensure!(
            hash(field(&report, "contract")?.as_bytes()) == field(&report, "contractSha256")?,
            "missing or changed native contract"
        );
        let cfg = t.supervision()?;
        let driver = uid(&spec["uid"])?;
        let peer = uid(&spec["peerUid"])?;
        ensure!(
            driver != peer && ![driver, peer].contains(&cfg.uid),
            "use separate VM, site and driver identities"
        );
        ensure!(
            report["version"] == 1
                && spec == &profile["target"]["native"]
                && spec["maxRisk"] == 6
                && spec["release"] == release
                && release.strip_suffix("@1.0.0").is_some_and(identifier)
                && identifier(field(spec, "hardwareId")?)
                && hex(field(&report, "contractSha256")?, 64)
                && hex(field(&report, "binding")?, 64),
            "unexpected native binding"
        );
        let signer: Tool = serde_json::from_value(spec["elfSigner"].clone())?;
        ensure!(
            signer.path.parent() == Some(t.policy_root.as_path())
                && signer
                    .path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .is_some_and(|v| v.strip_suffix(".pem").is_some_and(identifier)),
            "use a pinned PEM certificate in the target policy root"
        );
        signer.check()?;
        let provider: Tool = serde_json::from_value(spec["provider"].clone())?;
        provider.check()?;
        if spec.get("sitePeer").is_some() {
            ensure!(
                report["site"]["profile"] == release
                    && report["site"]["publisher"] == spec["publisher"]
                    && report["site"]["joints"]
                        .as_array()
                        .is_some_and(|a| (1..=128).contains(&a.len())),
                "missing live joint binding"
            );
        }
        Ok(Self {
            release: release.into(),
            quota,
            config: config.into(),
            profile: field(profile, "id")?.into(),
            report,
        })
    }

    pub fn contract(&self) -> &[u8] {
        self.report["contract"]
            .as_str()
            .expect("validated contract")
            .as_bytes()
    }
    pub fn binding(&self) -> &Value {
        &self.report["binding"]
    }
    pub fn describe(&self) {
        println!(
            "Signed observation {} for {}. Driver SHA256 {}. Local risk ceiling 6/10.",
            self.release,
            self.report["spec"]["hardwareId"],
            self.report["spec"]["provider"]["sha256"]
        );
        if !self.report["site"].is_null() {
            println!("Local joint binding {}", self.report["site"]);
        }
    }

    pub fn bind(&self, xml: &mut String) -> Result<Vec<u8>> {
        let s = &self.report["spec"];
        let provider: Tool = serde_json::from_value(s["provider"].clone())?;
        let bytes = read(&provider.path, 256 * 1024 * 1024)?;
        ensure!(
            hash(&bytes) == provider.sha256,
            "driver changed during staging"
        );
        let signer: Tool = serde_json::from_value(s["elfSigner"].clone())?;
        let cert = signer
            .path
            .file_name()
            .and_then(|v| v.to_str())
            .context("invalid signer")?;
        let id = uid(&s["uid"])?;
        let driver = format!(
            concat!(
                r#"<driver id="observer" file="provider" sha256="{}" kind="executable" vendor-version="1.0.0" hardware-id="{}" elf-signer="{}">"#,
                r#"<attachment vm="guest" alias="joint-state" sandbox="driver" uid="{}" gid="{}" pids="32" "#,
                r#"memory-bytes="268435456" cpu-micros="{}" contract-sha256="{}" request-bytes="4096" response-bytes="4096" "#,
                r#"robot-state-peer-uid="{}" robot-state-route="{}:read:/state" robot-state-frame-bytes="15381"/>"#,
                "</driver></deployment>"
            ),
            provider.sha256,
            field(s, "hardwareId")?,
            cert,
            id,
            id,
            self.quota,
            field(&self.report, "contractSha256")?,
            uid(&s["peerUid"])?,
            self.release
        );
        *xml = xml
            .replacen(
                "<vm ",
                &format!(r#"<vm robot-state-version="{}" "#, self.release),
                1,
            )
            .replacen("</deployment>", &driver, 1);
        Ok(bytes)
    }

    pub fn stage(&self, t: &Target, dir: &Path, bytes: &[u8]) -> Result<()> {
        let path = dir.join("bundle/provider");
        std::fs::write(dir.join("bundle/contract.json"), self.contract())?;
        std::fs::write(&path, bytes)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500))?;
        let signer: Tool = serde_json::from_value(self.report["spec"]["elfSigner"].clone())?;
        signer.check()?;
        let status = Command::new(&t.supervision()?.elf_verifier.path)
            .env_clear()
            .current_dir(dir)
            .stdin(Stdio::null())
            .args(["--verify-elf-driver", "executable"])
            .arg(path)
            .arg(signer.path)
            .status()?;
        ensure!(status.success(), "provider ELF verification failed");
        Ok(())
    }

    pub fn configure(&self, cmd: &mut Command) -> Result<()> {
        cmd.arg("--driver-root")
            .arg(field(&self.report["spec"], "driverRoot")?)
            .args(["--max-risk", "6"]);
        Ok(())
    }

    pub fn start(&self, t: &Target) -> Result<Option<Peer>> {
        if self.report["spec"].get("sitePeer").is_none() {
            return Ok(None);
        }
        let child = super::command(Some(t.hub.clone()), t.ca_file.as_deref())?
            .args(["native-peer", "--config"])
            .arg(&self.config)
            .arg("--profile")
            .arg(&self.profile)
            .arg("--binding")
            .arg(field(&self.report, "binding")?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut peer = Peer(child);
        let mut line = String::new();
        BufReader::new(peer.0.stdout.take().unwrap()).read_line(&mut line)?;
        ensure!(
            line == "READY\n",
            "assistant could not start the approved SDK peer"
        );
        Ok(Some(peer))
    }

    pub fn matches(&self, drivers: &[Value]) -> bool {
        drivers
            == [serde_json::json!({"id":"observer","vm":"guest",
              "grant":format!("driver/joint-state/{}:read:/state",self.release),
              "sha256":self.report["spec"]["provider"]["sha256"],"observation_delivered":true})]
    }
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .with_context(|| format!("missing native {key}"))
}

pub struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}
