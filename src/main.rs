#![forbid(unsafe_code)]
mod agent;
mod bundle;
mod deploy;
mod journal;
mod network;
mod permissions;
mod schema;
#[cfg(target_os = "linux")]
mod signing;
mod target;
mod web;

use anyhow::{Result, ensure};
use bundle::Bundle;
use clap::{Args, Parser, Subcommand};
use network::Hub;
use schema::{Handoff, MAX_ARCHIVE, read};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use target::{Target, save};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Sign in with a browser or personal access token, check status or sign out.
    #[command(subcommand)]
    Auth(web::Auth),
    /// List, describe and call registered ROS Hub operations.
    Api(web::Api),
    /// Show your ROS Hub identity.
    Whoami,
    #[cfg(target_os = "linux")]
    /// Manage personal and organization signing devices.
    #[command(subcommand)]
    Signing(signing::Command),
    #[cfg(target_os = "linux")]
    /// Approve a pending Hub signing request against a trusted local artifact.
    Sign {
        operation: String,
        file: Option<PathBuf>,
    },
    /// Create a private Ed25519 PKCS#8 key and print its public SPKI PEM.
    Keygen { key: PathBuf },
    /// Inspect the internal file digests and imports, without executing anything.
    Inspect { archive: PathBuf },
    /// Download a fixed public release and obtain a fresh, target-bound handoff.
    Pull {
        target: PathBuf,
        resource: String,
        release: String,
        #[arg(short, long)]
        output: PathBuf,
        /// Trusted, local HTTPS source lock for external byte ranges.
        #[arg(long)]
        sources: Option<PathBuf>,
        /// Use the paired browser instead of a token file; confirm the handoff there.
        #[arg(long)]
        web: bool,
    },
    /// Stage and verify a deployment, display the plan and its approval digest.
    Plan(Package),
    /// Verify and run once, after local approval and Hub acknowledgement.
    Deploy {
        #[command(flatten)]
        package: Package,
        /// Approve this exact reviewed deployment approval SHA256, otherwise prompt on a terminal.
        #[arg(long)]
        approve: Option<String>,
    },
    /// Resend signed receipts for one attempt without launching the VM.
    Sync { target: PathBuf, attempt: String },
}
#[derive(Args)]
struct Package {
    target: PathBuf,
    handoff: PathBuf,
    /// If omitted, fetch the package from the configured Hub.
    archive: Option<PathBuf>,
    /// Trusted local lock for sourcing external byte ranges during downloads.
    #[arg(long, conflicts_with = "archive")]
    sources: Option<PathBuf>,
    /// Download through the paired browser instead of a token file.
    #[arg(long, conflicts_with = "archive")]
    web: bool,
}

fn execute(p: Package, plan: bool, approval: Option<&str>) -> Result<()> {
    let t = Target::load(&p.target)?;
    let h: Handoff = serde_json::from_slice(&read(&p.handoff, 262144)?)?;
    h.check(time::OffsetDateTime::now_utc())?;
    t.bind(&h)?;
    let hub = Hub::new(&t)?.with_web(p.web);
    let data = match p.archive {
        Some(path) => read(&path, MAX_ARCHIVE)?,
        None => hub.download(
            &h.resource_id,
            &h.trace.release_id,
            p.sources.as_deref(),
            Some(&h),
        )?,
    };
    let bundle = Bundle::parse(&data, Some(&h))?;
    drop(data);
    deploy::run(&hub, &h, &bundle, plan, approval)
}
fn pull(
    t: Target,
    resource: &str,
    release: &str,
    out: &Path,
    lock: Option<&Path>,
    web: bool,
) -> Result<()> {
    ensure!(!out.try_exists()?, "output must be a new directory");
    if web {
        let session = web::exchange(serde_json::json!({"kind":"status","hub":t.hub}))?;
        ensure!(
            session["body"]["write"] == true,
            "pull requires an approved handoff; connect with write requests enabled"
        );
    }
    let hub = Hub::new(&t)?.with_web(web);
    let archive = hub.download(resource, release, lock, None)?;
    let b = Bundle::parse(&archive, None)?;
    let _ = b.plan()?;
    b.describe();
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".pull-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    save(&stage.path().join("release.tar"), &archive)?;
    let h = hub.handoff(&b)?;
    save(&stage.path().join("handoff.json"), &serde_json::to_vec(&h)?)?;
    ensure!(!out.try_exists()?, "output appeared during download");
    std::fs::rename(stage.path(), out)?;
    let _ = stage.keep();
    println!(
        "Saved {}  attempt {}  expires {}",
        out.display(),
        h.trace.attempt_id,
        h.expires_at
    );
    Ok(())
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Action::Auth(cmd) => web::auth(cmd),
        Action::Api(cmd) => web::api(cmd),
        Action::Whoami => web::whoami(),
        #[cfg(target_os = "linux")]
        Action::Signing(cmd) => signing::manage(cmd),
        #[cfg(target_os = "linux")]
        Action::Sign { operation, file } => signing::sign(operation, file),
        Action::Keygen { key } => target::keygen(&key),
        Action::Inspect { archive } => {
            let b = Bundle::parse(&read(&archive, MAX_ARCHIVE)?, None)?;
            b.describe();
            println!("Internal digests only. Run plan to verify trusted signatures.");
            Ok(())
        }
        Action::Pull {
            target,
            resource,
            release,
            output,
            sources,
            web,
        } => pull(
            Target::load(&target)?,
            &resource,
            &release,
            &output,
            sources.as_deref(),
            web,
        ),
        Action::Plan(p) => execute(p, true, None),
        Action::Deploy { package, approve } => execute(package, false, approve.as_deref()),
        Action::Sync { target, attempt } => {
            journal::sync(&Hub::new(&Target::load(&target)?)?, &attempt)
        }
    }
}
