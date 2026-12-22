use crate::assistant::native::Native;
use crate::permissions::Decisions;
use crate::{bundle::Bundle, journal::Journal, network::Hub, schema::*, target::Target};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
    process::{Command, Stdio},
};
use time::OffsetDateTime;

fn command(t: &Target, dir: &Path, mode: &str) -> Command {
    let mut c = Command::new(&t.deployer.path);
    c.current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .arg(mode)
        .arg(dir.join("bundle/deployment.xml"))
        .arg("--policy-root")
        .arg(&t.policy_root)
        .arg("--runtime")
        .arg(&t.runtime.path)
        .arg("--cosign")
        .arg(&t.cosign.path)
        .arg("--scratch-directory")
        .arg(dir.join("scratch"));
    c
}

fn signed_command(t: &Target, dir: &Path, native: Option<&Native>) -> Result<Command> {
    let cfg = t.supervision()?;
    let mut c = command(t, dir, "deploy");
    c.arg("--require-signed")
        .arg("--runtime-elf-signer")
        .arg(&cfg.runtime_elf_signer.path)
        .arg("--elf-verifier")
        .arg(&cfg.elf_verifier.path)
        .arg("--cgroup-parent")
        .arg(&cfg.cgroup_parent);
    if let Some(n) = native {
        n.configure(&mut c)?;
    }
    Ok(c)
}
fn preview(t: &Target, dir: &Path, native: Option<&Native>) -> Result<String> {
    let cfg = t.supervision()?;
    // The deployer's fingerprint-only mode does not verify native signatures.
    let elf = Command::new(&cfg.elf_verifier.path)
        .env_clear()
        .current_dir(dir)
        .stdin(Stdio::null())
        .arg("--verify-elf-driver")
        .arg("executable")
        .arg(&t.runtime.path)
        .arg(&cfg.runtime_elf_signer.path)
        .status()?;
    ensure!(elf.success(), "runtime ELF verification failed");
    let output = signed_command(t, dir, native)?
        .arg("--print-approval")
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(
        output.status.success(),
        "native deployment approval unavailable"
    );
    let report = String::from_utf8(output.stdout)?;
    let mut approvals = report
        .lines()
        .filter_map(|line| line.strip_prefix("APPROVAL wh="));
    let digest = approvals.next().context("missing native approval")?;
    ensure!(
        hex(digest, 64) && approvals.next().is_none(),
        "invalid native approval"
    );
    print!("{report}");
    Ok(digest.to_owned())
}

#[derive(Deserialize)]
struct Audit {
    schema: String,
    status: String,
    stage: String,
    approval_sha256: String,
    supervised: bool,
    require_signed: bool,
    runtime_elf_verified: bool,
    anti_ros1_ros2_bypass: bool,
    cgroup: AuditCgroup,
    #[serde(default)]
    observations_verified: usize,
    #[serde(default)]
    driver_elfs_verified: usize,
    drivers: Vec<serde_json::Value>,
    deployment_id: String,
    manifest_sha256: String,
    runtime_sha256: String,
    deployer_attestation_enforced: bool,
    security_warnings: Vec<serde_json::Value>,
    vms: Vec<Vm>,
}
#[derive(Deserialize)]
struct AuditCgroup {
    memory_max: u64,
    memory_swap_max: u64,
}
#[derive(Deserialize)]
struct Vm {
    id: String,
    wasm_sha256: String,
    libraries_count: usize,
    permissions_count: usize,
    unassessed_count: usize,
    exit_code: i32,
    seccomp_enforced: bool,
}
fn audit(
    path: &Path,
    manifest: &str,
    approved: &str,
    b: &Bundle,
    runtime: &str,
    decisions: &Decisions,
    native: Option<&Native>,
) -> Result<()> {
    let a: Audit = serde_json::from_slice(&read(path, 1024 * 1024)?)?;
    ensure!(
        a.schema == "wros-deploy/2"
            && a.status == "PASS"
            && a.stage == "complete"
            && a.approval_sha256 == approved
            && a.supervised
            && a.require_signed
            && a.runtime_elf_verified
            && a.anti_ros1_ros2_bypass
            && a.cgroup.memory_max > 0
            && a.cgroup.memory_swap_max == 0
            && a.observations_verified == a.drivers.len()
            && a.driver_elfs_verified == a.drivers.len()
            && native.map_or_else(|| a.drivers.is_empty(), |n| n.matches(&a.drivers))
            && a.deployment_id == "wh"
            && a.manifest_sha256 == manifest
            && a.runtime_sha256 == runtime
            && a.deployer_attestation_enforced
            && a.security_warnings.is_empty(),
        "unexpected deployment audit"
    );
    let [vm] = a.vms.as_slice() else {
        anyhow::bail!("expected one VM")
    };
    ensure!(
        vm.id == "guest"
            && vm.wasm_sha256 == b.manifest.files[0].sha256
            && vm.libraries_count == b.images.len() - 1
            && vm.permissions_count == decisions.len()
            && vm.unassessed_count == 0
            && vm.exit_code == 0
            && vm.seccomp_enforced,
        "unexpected VM result"
    );
    Ok(())
}

pub fn run(
    hub: &Hub,
    h: &Handoff,
    b: &Bundle,
    plan_only: bool,
    approval: Option<&str>,
    target_path: &Path,
    assistant: &crate::assistant::admission::Options,
) -> Result<()> {
    let t = hub.target;
    t.bind(h)?;
    h.check(OffsetDateTime::now_utc())?;
    b.manifest.bind(h)?;
    ensure!(
        format!("sha256:{}", b.sha256) == h.trace.bundle_digest,
        "handoff digest mismatch"
    );
    let cfg = t.supervision()?;
    let facts = assistant.inspect(target_path, t, true)?;
    let native = facts.as_ref().and_then(|s| s.native.as_ref());
    let decisions = Decisions::review_native(
        b,
        h,
        &cfg.allowed_wasi_operations,
        native.map(|n| n.release.as_str()),
    )?;
    let mut xml = b.xml_with_quota(Some((cfg.uid, cfg.gid)), facts.as_ref().map(|s| s.quota))?;
    let provider = native.map(|n| n.bind(&mut xml)).transpose()?;
    if let Some(snapshot) = &facts {
        snapshot.bind_xml(&mut xml);
    }
    let rights = decisions.xml();
    let (xml, lock) = b.locked_with_driver(
        &xml,
        &rights,
        provider.as_deref().zip(native.map(Native::contract)),
    );
    let manifest = hash(xml.as_bytes());
    t.check()?;
    // Native approval includes the paths. Use an exclusive, deterministic
    // staging directory for plan/deploy of this exact attempt; never reuse it.
    let tmp = tempfile::Builder::new()
        .prefix(&format!(".stage-{}", h.trace.attempt_id))
        .rand_bytes(0)
        .tempdir_in(&t.state_dir)?;
    let dir = tmp.path();
    std::fs::create_dir(dir.join("bundle"))?;
    b.stage(&dir.join("bundle"), &xml)?;
    std::fs::write(dir.join("bundle/rights.xml"), &rights)?;
    std::fs::write(dir.join("bundle/deployment.lock"), lock)?;
    std::fs::create_dir(dir.join("scratch"))?;
    std::fs::set_permissions(
        dir.join("scratch"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let mut verify = command(t, dir, "verify");
    if let (Some(n), Some(data)) = (native, provider.as_ref()) {
        n.stage(t, dir, data)?;
        verify.arg("--elf-verifier").arg(&cfg.elf_verifier.path);
    }
    drop(provider);
    let status = verify.status().context("start wros-deployer verify")?;
    ensure!(
        status.success(),
        "deployer rejected module signatures or plan"
    );
    println!("Target {}  attempt {}", t.target_id, h.trace.attempt_id);
    b.describe();
    println!("{xml}\n{}", decisions.xml());
    let pin = preview(t, dir, native)?;
    println!("Deployment SHA256 {pin}");
    if let Some(expected) = approval {
        ensure!(
            expected == pin,
            "approval does not match native execution inputs"
        );
    }
    if plan_only {
        return Ok(());
    }
    if approval.is_none() {
        ensure!(
            io::stdin().is_terminal(),
            "review with plan, then supply --approve <deployment SHA256>"
        );
        print!("Enter the deployment SHA256 to authorize one local run: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        ensure!(answer.trim() == pin, "deployment cancelled");
    }
    if facts.is_some() {
        ensure!(assistant.inspect(target_path, t, false)? == facts,
            "assistant target or capacity changed while awaiting approval; review a new plan");
    }
    // Hub checks the canonical handoff, registered target key and policy before execution.
    h.check(OffsetDateTime::now_utc())?;
    let mut log = Journal::create(hub, h, &decisions)?;
    log.record("preparing", None)?;
    log.record("downloaded", None)?;
    let review = format!("sha256:{pin}");
    log.record("waiting_local_approval", Some(&review))?;
    t.check()?;
    h.check(OffsetDateTime::now_utc())?;
    log.record("deploying", Some(&review))?;
    let receipt = log.audit();
    let result = (|| -> Result<()> {
        h.check(OffsetDateTime::now_utc())?;
        let _peer = native.map(|n| n.start(t)).transpose()?;
        h.check(OffsetDateTime::now_utc())?;
        let status = signed_command(t, dir, native)?
            .arg("--confirm-manifest")
            .arg(format!("wh={pin}"))
            .arg("--audit-output")
            .arg(&receipt)
            .status()
            .context("start wros-deployer deploy")?;
        ensure!(
            status.success(),
            "deployment failed; inspect {}",
            receipt.display()
        );
        audit(
            &receipt,
            &manifest,
            &pin,
            b,
            &t.runtime.sha256,
            &decisions,
            native,
        )
    })();
    if let Err(e) = result {
        if let Err(post) = log.record("failed_needs_recovery", None) {
            eprintln!("{post:#}");
        }
        return Err(e);
    }
    log.record("stopped", None)?;
    println!("Completed, audit {}", receipt.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn successful_exit_cannot_replace_signed_supervision_and_a_complete_audit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.json");
        let (b, h) = crate::bundle::tests::declared_chain();
        let decisions = Decisions::review(&b, &h, &["sched_yield".into()]).unwrap();
        let manifest = hash(b"test manifest");
        let approval = hash(b"test approval");
        let runtime = hash(b"test runtime");
        let sample = json!({
          "schema":"wros-deploy/2","status":"PASS","stage":"complete","deployment_id":"wh",
          "manifest_sha256":manifest,"approval_sha256":approval,"runtime_sha256":runtime,
          "supervised":true,"require_signed":true,"runtime_elf_verified":true,"anti_ros1_ros2_bypass":true,
          "deployer_attestation_enforced":true,"drivers":[],"security_warnings":[],
          "cgroup":{"memory_max":1073741824,"memory_swap_max":0},
          "vms":[{"id":"guest","wasm_sha256":b.manifest.files[0].sha256,"libraries_count":2,
          "permissions_count":2,"unassessed_count":0,"exit_code":0,"seccomp_enforced":true}]
        });
        let accepts = |value: &serde_json::Value| {
            std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
            audit(&path, &manifest, &approval, &b, &runtime, &decisions,None).is_ok()
        };
        assert!(accepts(&sample));
        for (pointer, value) in [
            ("/require_signed", json!(false)),
            ("/runtime_elf_verified", json!(false)),
            ("/supervised", json!(false)),
            ("/deployer_attestation_enforced", json!(false)),
            ("/approval_sha256", json!(hash(b"unrelated"))),
            ("/cgroup/memory_swap_max", json!(1)),
            ("/vms/0/libraries_count", json!(1)),
            ("/vms/0/permissions_count", json!(0)),
            ("/vms/0/unassessed_count", json!(1)),
            ("/vms/0/exit_code", json!(1)),
            ("/vms/0/seccomp_enforced", json!(false)),
        ] {
            let mut changed = sample.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(!accepts(&changed), "{pointer}");
        }
    }
}
