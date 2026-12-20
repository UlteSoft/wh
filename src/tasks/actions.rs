//! Operations that require a paired browser or project-specific context.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::{IsTerminal, Read};

pub fn browse(repo_id: Option<String>, print: bool) -> Result<()> {
    let hub = origin()?;
    let id = repo(repo_id)?;
    let meta = get("repositories.get", json!({"repositoryId":id}), json!({}))?;
    ensure!(
        meta["id"] == id || meta["urlId"] == id,
        "unexpected repository"
    );
    let mut url = hub;
    for (part, key) in [("w", "workspaceId"), ("p", "projectId"), ("repos", "id")] {
        let value = meta[key].as_str().context("missing repository metadata")?;
        uuid(value)?;
        url.push_str(&format!("/{part}/{value}"))
    }
    println!("{url}");
    if !print {
        crate::cli::open_url(&url)?
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum SshKey {
    List(Listing),
    /// Register a public key with your paired account.
    Add {
        file: PathBuf,
        #[arg(long, short = 't')]
        title: String,
        #[arg(long)]
        write: bool,
    },
    Delete {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        write: bool,
    },
}
impl SshKey {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List(l) => l.list("identity.ssh-keys.list", json!({}), json!({})),
            Self::Add {
                file,
                title,
                write: w,
            } => {
                required(w)?;
                let key = read(&file, 1024 * 1024)?;
                let public = std::str::from_utf8(&key)
                    .context("expected an OpenSSH public key")?
                    .trim();
                let mut fields = public.split_whitespace();
                let kind = fields.next().context("empty public key")?;
                ensure!(
                    public.lines().count() == 1
                        && (kind.starts_with("ssh-")
                            || kind.starts_with("ecdsa-")
                            || kind.starts_with("sk-")),
                    "use the .pub file"
                );
                let decoded = STANDARD.decode(fields.next().context("invalid public key")?)?;
                ensure!(
                    decoded.len() > 4 + kind.len() && decoded[4..].starts_with(kind.as_bytes()),
                    "invalid public key"
                );
                write(
                    "identity.ssh-keys.register",
                    json!({}),
                    json!({"name":title,"publicBase64":STANDARD.encode(key)}),
                )
            }
            Self::Delete {
                id,
                revision,
                write: w,
            } => {
                required(w)?;
                uuid(&id)?;
                write(
                    "identity.ssh-keys.revoke",
                    json!({"sshKeyId":id}),
                    json!({"expectedRevision":revision}),
                )
            }
        }
    }
}
#[derive(Args)]
pub struct SecretScope {
    #[arg(long)]
    workspace: Option<String>,
    /// Explicit project ID. Omit for a workspace secret.
    #[arg(long)]
    project: Option<String>,
}
impl SecretScope {
    fn params(&self) -> Result<Value> {
        let ws = context("workspace", self.workspace.clone())?.context("provide --workspace")?;
        uuid(&ws)?;
        if let Some(id) = &self.project {
            uuid(id)?
        }
        Ok(json!({"workspaceId":ws}))
    }
}
#[derive(Subcommand)]
pub enum Secret {
    List {
        #[command(flatten)]
        scope: SecretScope,
        #[command(flatten)]
        list: Listing,
    },
    /// Read a value from stdin or hidden terminal input. Omit --revision to create.
    Set {
        name: String,
        #[command(flatten)]
        scope: SecretScope,
        #[arg(long)]
        revision: Option<u64>,
        #[arg(long)]
        write: bool,
    },
    Delete {
        name: String,
        #[command(flatten)]
        scope: SecretScope,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        write: bool,
    },
}
impl Secret {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List { scope, list } => {
                let mut query = json!({});
                if let Some(project) = &scope.project {
                    query["projectId"] = json!(project)
                }
                list.list("execution.secrets.list", scope.params()?, query)
            }
            Self::Set {
                name,
                scope,
                revision,
                write: w,
            } => {
                required(w)?;
                let mut params = scope.params()?;
                params["secretName"] = json!(name);
                let status = web::exchange(json!({"kind":"status"}))?;
                ensure!(
                    status["body"]["write"] == true && status["body"]["mode"] != "token",
                    "this operation requires a paired browser with write approval"
                );
                let value = if std::io::stdin().is_terminal() {
                    rpassword::prompt_password("Secret (hidden): ")?
                } else {
                    let mut s = String::new();
                    std::io::stdin().take(65537).read_to_string(&mut s)?;
                    ensure!(s.len() <= 65536, "input too long");
                    if s.ends_with('\n') {
                        s.pop();
                        if s.ends_with('\r') {
                            s.pop();
                        }
                    }
                    s
                };
                ensure!(!value.is_empty(), "expected a value");
                write(
                    "execution.secrets.upsert",
                    params,
                    json!({"projectId":scope.project,"expectedRevision":revision,"value":value}),
                )
            }
            Self::Delete {
                name,
                scope,
                revision,
                write: w,
            } => {
                required(w)?;
                let mut params = scope.params()?;
                params["secretName"] = json!(name);
                write(
                    "execution.secrets.delete",
                    params,
                    json!({"projectId":scope.project,"expectedRevision":revision}),
                )
            }
        }
    }
}

#[derive(Args)]
pub struct ReleaseTarget {
    #[arg(long)]
    project: Option<String>,
    #[arg(long)]
    resource: String,
    #[arg(long)]
    release: String,
}
impl ReleaseTarget {
    fn request(self) -> Result<Value> {
        uuid(&self.resource)?;
        uuid(&self.release)?;
        Ok(
            json!({"projectId":project(self.project)?,"resourceId":self.resource,"pinnedReleaseId":self.release}),
        )
    }
}
#[derive(Subcommand)]
pub enum ReleasePr {
    List {
        #[command(flatten)]
        target: ReleaseTarget,
        #[command(flatten)]
        list: Listing,
    },
    Create {
        #[command(flatten)]
        target: ReleaseTarget,
        #[arg(long)]
        revision: u64,
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        body: String,
        #[arg(long)]
        write: bool,
    },
    Close {
        id: String,
        #[command(flatten)]
        target: ReleaseTarget,
        #[arg(long)]
        write: bool,
    },
}
impl ReleasePr {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List { target, list } => {
                list.list("community.release-pulls.list", json!({}), target.request()?)
            }
            Self::Create {
                target,
                revision,
                title,
                body,
                write: w,
            } => {
                required(w)?;
                let mut input = target.request()?;
                input["revision"] = json!(revision);
                input["title"] = json!(title);
                input["body"] = json!(body);
                write("community.release-pulls.create", json!({}), input)
            }
            Self::Close {
                id,
                target,
                write: w,
            } => {
                required(w)?;
                uuid(&id)?;
                write(
                    "community.release-pulls.close",
                    json!({"pullId":id}),
                    target.request()?,
                )
            }
        }
    }
}

// Resolve both tips in one consistent generation, across all reference pages.
pub(super) fn branches(id: &str, source: &str, base: &str) -> Result<(String, String)> {
    let mut q = json!({"namespace":"branch"});
    let mut cursor = std::collections::HashSet::new();
    let mut head = None;
    let mut target = None;
    loop {
        let page = get(
            "repositories.references",
            json!({"repositoryId":id}),
            q.clone(),
        )?;
        ensure!(
            page["repositoryId"] == id
                && page["generation"].is_string()
                && (q["generation"].is_null() || q["generation"] == page["generation"]),
            "branch generation changed"
        );
        q["generation"] = page["generation"].clone();
        for item in page["items"].as_array().context("missing branches")? {
            if item["name"] == format!("refs/heads/{source}") {
                head = item["oid"].as_str().map(str::to_owned)
            }
            if item["name"] == format!("refs/heads/{base}") {
                target = item["oid"].as_str().map(str::to_owned)
            }
        }
        if head.is_some() && target.is_some() || page["next"].is_null() {
            break;
        }
        let next = page["next"].as_str().context("invalid branch cursor")?;
        ensure!(
            cursor.len() < 1000 && cursor.insert(next.to_owned()),
            "invalid branch cursor"
        );
        q["after"] = json!(next);
    }
    Ok((
        head.context("source branch not found")?,
        target.context("base branch not found")?,
    ))
}
pub(super) fn workflow(pid: &str, name: &str) -> Result<(String, u64)> {
    let response = call(
        "execution.workflows.list",
        json!({"params":{"projectId":pid},"query":{}}),
        false,
        true,
    )?;
    let mut matches = response["body"]["items"]
        .as_array()
        .context("missing workflows")?
        .iter()
        .filter(|w| w["name"] == name);
    let found = matches.next().context("workflow not found")?;
    ensure!(
        matches.next().is_none(),
        "ambiguous workflow name; provide --workflow-id"
    );
    ensure!(
        found["projectId"] == pid && found["enabled"] == true,
        "workflow is not enabled in this project"
    );
    Ok((
        found["id"]
            .as_str()
            .context("missing workflow ID")?
            .to_owned(),
        found["latestValidRevision"]
            .as_u64()
            .context("no valid workflow revision")?,
    ))
}
#[cfg(target_os = "linux")]
pub(super) fn checkout(repo: Option<String>, number: u64, directory: PathBuf) -> Result<()> {
    use std::io::Write;
    ensure!(!directory.try_exists()?, "provide a new directory");
    let id = repository(repo)?;
    let pr = get(
        "repositories.pulls.get",
        json!({"repositoryId":id,"number":number.to_string()}),
        json!({}),
    )?;
    ensure!(
        pr["repositoryId"] == id && pr["item"]["number"] == number,
        "pull request mismatch"
    );
    let head = &pr["item"]["head"];
    let source = pr
        .pointer("/source/repositoryId")
        .and_then(Value::as_str)
        .unwrap_or(&id);
    uuid(source)?;
    let meta = get(
        "repositories.get",
        json!({"repositoryId":source}),
        json!({}),
    )?;
    ensure!(
        meta["id"] == source && head.is_string(),
        "pull source mismatch"
    );
    let bytes = transfers::bundle(&meta, head, get)?;
    let mut tmp = tempfile::NamedTempFile::new()?;
    tmp.write_all(&bytes)?;
    std::fs::create_dir(&directory)?;
    let path = directory.canonicalize()?;
    ensure!(
        git().arg("init").arg(&path).status()?.success(),
        "wasm-git init failed"
    );
    ensure!(
        git()
            .arg("unbundle")
            .arg(&path)
            .arg(tmp.path())
            .arg("main")
            .status()?
            .success(),
        "could not import PR bundle"
    );
    let out = git().arg("branch").arg(&path).arg("--json").output()?;
    ensure!(
        out.status.success() && &serde_json::from_slice::<Value>(&out.stdout)?["head_tip"] == head,
        "imported branch differs from PR head"
    );
    ensure!(
        git()
            .arg("restore")
            .arg(&path)
            .args(["--source", "HEAD", "--staged", "--worktree"])
            .status()?
            .success(),
        "could not restore the checkout"
    );
    Ok(())
}
