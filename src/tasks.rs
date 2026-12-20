//! Typed commands use the same authenticated endpoint catalog as wh api.
pub mod actions;
mod body;
mod filters;
pub mod links;
mod pulls;
mod repos;
mod workflows;
use crate::{
    accounts, agent,
    schema::{read, uuid},
    transfers, web,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::{env, path::PathBuf, process::Command, thread, time::Duration};

fn call(id: &str, input: Value, write: bool, paginate: bool) -> Result<Value> {
    web::pages(
        json!({"kind":"call","operation":id,"input":input,"write":write}),
        paginate,
    )
}
fn get(id: &str, params: Value, query: Value) -> Result<Value> {
    Ok(call(id, json!({"params":params,"query":query}), false, false)?["body"].take())
}
fn show(id: &str, params: Value, query: Value) -> Result<()> {
    web::output(
        call(id, json!({"params":params,"query":query}), false, false)?,
        None,
    )
}
fn write(id: &str, params: Value, body: Value) -> Result<()> {
    web::output(
        call(id, json!({"params":params,"body":body}), true, false)?,
        None,
    )
}
fn required(write: bool) -> Result<()> {
    ensure!(write, "changes require --write");
    Ok(())
}
fn context(name: &str, arg: Option<String>) -> Result<Option<String>> {
    Ok(arg
        .or_else(|| env::var(format!("WH_{}", name.to_ascii_uppercase())).ok())
        .or(accounts::get(name)?))
}
fn project(id: Option<String>) -> Result<String> {
    let id = context("project", id)?.context("provide --project or set WH_PROJECT")?;
    uuid(&id)?;
    Ok(id)
}
fn origin() -> Result<String> {
    let status = web::exchange(json!({"kind":"status"}))?;
    let hub = status
        .get("hub")
        .unwrap_or(&status["body"]["hub"])
        .as_str()
        .context("missing session origin")?;
    agent::safe_origin(hub)?;
    Ok(hub.to_owned())
}
fn git() -> Command {
    let mut cmd = Command::new("wasm-git");
    cmd.env_remove("WH_TOKEN");
    cmd
}
fn selected_remote(remotes: &Value) -> Result<&Value> {
    let entries = remotes.as_array().context("invalid wasm-git remotes")?;
    entries
        .iter()
        .find(|r| r["name"] == "origin")
        .or_else(|| {
            if entries.len() == 1 {
                entries.first()
            } else {
                None
            }
        })
        .context("provide -R or configure origin")
}
fn remote(remotes: &Value, hub: &str) -> Result<String> {
    let r = selected_remote(remotes)?;
    let url = r["url"].as_str().context("missing remote URL")?;
    let name = url
        .strip_prefix(hub)
        .and_then(|s| s.strip_prefix('/'))
        .context("origin belongs to another Hub")?;
    repo_name(name)?;
    Ok(name.to_owned())
}
fn repo_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "expected repository UUID or URL identifier"
    );
    Ok(())
}
fn repo(arg: Option<String>) -> Result<String> {
    if let Some(id) = context("repo", arg)? {
        repo_name(&id)?;
        return Ok(id);
    }
    let out = git()
        .args(["remote", ".", "-v"])
        .output()
        .context("provide -R or install wasm-git")?;
    ensure!(
        out.status.success(),
        "provide -R or run inside a wasm-git repository"
    );
    remote(&serde_json::from_slice(&out.stdout)?, &origin()?)
}
fn repository(arg: Option<String>) -> Result<String> {
    let name = repo(arg)?;
    if uuid(&name).is_ok() {
        return Ok(name);
    }
    let meta = get("repositories.get", json!({"repositoryId":name}), json!({}))?;
    ensure!(meta["urlId"] == name, "unexpected repository");
    let id = meta["id"].as_str().context("missing repository ID")?;
    uuid(id)?;
    Ok(id.into())
}
#[derive(Args)]
pub struct Listing {
    #[arg(short='L',long,value_parser=clap::value_parser!(u32).range(1..=100))]
    limit: Option<u32>,
    #[arg(long)]
    paginate: bool,
}
impl Listing {
    fn list(self, id: &str, params: Value, mut query: Value) -> Result<()> {
        if let Some(limit) = self.limit {
            query["limit"] = json!(limit)
        }
        web::output(
            call(
                id,
                json!({"params":params,"query":query}),
                false,
                self.paginate,
            )?,
            None,
        )
    }
    pub fn status(self) -> Result<()> {
        self.list(
            "notifications.inbox.list",
            json!({}),
            json!({"unreadOnly":true}),
        )
    }
}
#[derive(Args)]
pub struct Search {
    query: String,
    #[arg(long)]
    workspace: Option<String>,
    #[arg(long, conflicts_with = "workspace")]
    all: bool,
    #[command(flatten)]
    list: Listing,
}
impl Search {
    pub fn run(self) -> Result<()> {
        let mut query = json!({"q":self.query,"scope":if self.all{"all"}else{"public"}});
        if let Some(w) = self.workspace {
            uuid(&w)?;
            query["scope"] = json!("workspace");
            query["workspaceId"] = json!(w)
        }
        self.list.list("search.query", json!({}), query)
    }
}
#[derive(Subcommand)]
pub enum Org {
    List(Listing),
}
impl Org {
    pub fn run(self) -> Result<()> {
        let Self::List(l) = self;
        l.list("identity.organizations.list", json!({}), json!({}))
    }
}
#[derive(Subcommand)]
pub enum Workspace {
    List {
        #[arg(long)]
        organization: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
}
impl Workspace {
    pub fn run(self) -> Result<()> {
        let Self::List { organization, list } = self;
        let mut query = json!({});
        if let Some(o) = context("organization", organization)? {
            uuid(&o)?;
            query["organizationId"] = json!(o)
        }
        list.list("access.workspaces.list", json!({}), query)
    }
}
#[derive(Subcommand)]
pub enum Project {
    List {
        #[arg(long)]
        workspace: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
}
impl Project {
    pub fn run(self) -> Result<()> {
        let Self::List { workspace, list } = self;
        let w = context("workspace", workspace)?.context("provide --workspace")?;
        uuid(&w)?;
        list.list("access.projects.list", json!({"workspaceId":w}), json!({}))
    }
}
#[derive(Subcommand)]
pub enum Repo {
    /// Pull from the current repository's HTTPS origin.
    #[cfg(target_os = "linux")]
    Sync,
    List {
        #[arg(long)]
        project: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
    View {
        #[command(flatten)]
        page: links::Page,
        repository: Option<String>,
    },
    Create {
        name: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        write: bool,
    },
    /// Fork a verified generation of an existing repository.
    Fork(repos::Fork),
    /// Change the display name using the current metadata revision.
    Rename(repos::Rename),
    /// Archive a named repository.
    Archive(repos::Management),
    /// Delete a repository. Requires both --write and the full repository UUID.
    Delete {
        #[command(flatten)]
        management: repos::Management,
        #[arg(long, value_name = "UUID")]
        confirm: String,
    },
    /// Inspect or wait for a previously submitted repository operation.
    Operation(repos::Operation),
    /// Save, inspect or clear the configured default repository.
    SetDefault {
        #[arg(required_unless_present_any=["view","unset"])]
        repository: Option<String>,
        #[arg(short='v',long,conflicts_with_all=["repository","unset"])]
        view: bool,
        #[arg(long, conflicts_with = "repository")]
        unset: bool,
    },
    #[cfg(target_os = "linux")]
    Clone {
        repository: String,
        directory: Option<PathBuf>,
    },
}
impl Repo {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List { project: p, list } => list.list(
                "repositories.list",
                json!({"projectId":project(p)?}),
                json!({}),
            ),
            Self::View { repository, page } if page.requested() => page.repo(repository, None),
            Self::View { repository, .. } => show(
                "repositories.get",
                json!({"repositoryId":repo(repository)?}),
                json!({}),
            ),
            Self::SetDefault { view: true, .. } => {
                println!("{}", repo(None)?);
                Ok(())
            }
            Self::SetDefault { unset: true, .. } => {
                accounts::configure(false, "unset", Some("repo".into()), vec![])
            }
            Self::SetDefault { repository, .. } => {
                let name = repository.context("provide a repository")?;
                repo_name(&name)?;
                accounts::configure(false, "set", Some("repo".into()), vec![name])
            }
            Self::Fork(fork) => fork.run(),
            Self::Rename(rename) => rename.run(),
            Self::Archive(management) => management.run(None),
            Self::Delete {
                management,
                confirm,
            } => management.run(Some(confirm)),
            Self::Operation(operation) => operation.run(),
            Self::Create {
                project: p,
                name,
                write: w,
            } => {
                required(w)?;
                write(
                    "repositories.create",
                    json!({"projectId":project(p)?}),
                    json!({"name":name,"fork":null}),
                )
            }
            #[cfg(target_os = "linux")]
            Self::Sync => {
                let remotes = git().args(["remote", ".", "-v"]).output()?;
                ensure!(remotes.status.success(), "run inside a wasm-git repository");
                let hub = origin()?;
                let entries: Value = serde_json::from_slice(&remotes.stdout)?;
                remote(&entries, &hub)?;
                // wasm-git pull takes a configured remote name, not an HTTPS URL.
                let name = selected_remote(&entries)?["name"]
                    .as_str()
                    .context("missing remote name")?;
                repo_name(name)?;
                ensure!(
                    env::var_os("WASM_GIT_REMOTE_TOKEN").is_none(),
                    "unset WASM_GIT_REMOTE_TOKEN first"
                );
                agent::ensure_git()?;
                ensure!(
                    git()
                        .args(["pull", ".", name, "--ff-only"])
                        .status()?
                        .success(),
                    "wasm-git pull failed"
                );
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Self::Clone {
                repository,
                directory,
            } => {
                let hub = origin()?;
                let name = if repository.starts_with("https://") {
                    remote(&json!([{"url":repository}]), &hub)?
                } else {
                    repository
                };
                repo_name(&name)?;
                let target = directory.unwrap_or_else(|| name.clone().into());
                ensure!(
                    env::var_os("WASM_GIT_REMOTE_TOKEN").is_none(),
                    "unset WASM_GIT_REMOTE_TOKEN to use the Hub provider"
                );
                agent::ensure_git()?;
                ensure!(
                    git()
                        .arg("clone")
                        .arg(format!("{hub}/{name}"))
                        .arg(target)
                        .status()?
                        .success(),
                    "wasm-git clone failed"
                );
                Ok(())
            }
        }
    }
}
#[derive(Args)]
pub struct Pull {
    number: u64,
    #[arg(short = 'R', long)]
    repo: Option<String>,
    #[arg(long)]
    write: bool,
    /// Reject the mutation if the pull has changed since review.
    #[arg(long)]
    revision: Option<u64>,
    #[arg(long)]
    head: Option<String>,
}
impl Pull {
    fn mutate(self, mut body: Value) -> Result<()> {
        required(self.write)?;
        let id = repository(self.repo)?;
        let current = pulls::current(&id, self.number)?;
        let p = &current["item"];
        if let Some(v) = self.revision {
            ensure!(p["revision"] == v, "pull request revision changed")
        }
        if let Some(v) = self.head {
            ensure!(p["head"] == v, "pull request head changed")
        }
        if body["kind"] == "refresh" {
            ensure!(
                current["source"]["repositoryId"] == id,
                "refresh shared captures in the Hub after reviewing the target audience"
            );
            let (head, base) = actions::branches(
                &id,
                p["sourceBranch"]
                    .as_str()
                    .context("missing source branch")?,
                p["baseBranch"].as_str().context("missing base branch")?,
            )?;
            ensure!(
                head != p["head"] || base != p["base"],
                "pull request is already up to date"
            );
            body["newHead"] = json!(head);
            body["newBase"] = json!(base);
        }
        for k in ["number", "revision", "head", "base"] {
            body[k] = p[k].clone()
        }
        write(
            "repositories.pulls.mutate",
            json!({"repositoryId":id}),
            body,
        )
    }
}
#[derive(Subcommand)]
pub enum Pr {
    /// Import this PR's pinned head into a new isolated directory.
    #[cfg(target_os = "linux")]
    Checkout {
        number: u64,
        directory: PathBuf,
        #[arg(short = 'R', long)]
        repo: Option<String>,
    },
    List(filters::Pulls),
    View {
        #[command(flatten)]
        target: pulls::Target,
        #[command(flatten)]
        page: links::Page,
        #[arg(short='c',long,conflicts_with_all=["web","print_url"])]
        comments: bool,
    },
    /// Show reported checks for the current head and base. Pending exits with 8.
    Checks {
        #[command(flatten)]
        target: pulls::Target,
        #[arg(long)]
        watch: bool,
        #[arg(long, requires = "watch")]
        fail_fast: bool,
        #[arg(short='i',long,default_value_t=10,value_parser=clap::value_parser!(u64).range(1..=300))]
        interval: u64,
    },
    /// Compare captured files or request native Wasm analysis of a single path.
    Diff {
        #[command(flatten)]
        target: pulls::Target,
        #[arg(long, conflicts_with = "path")]
        name_only: bool,
        #[arg(long)]
        path: Option<String>,
    },
    /// Preview the merge and conflicts without changing the pull request.
    Preview(pulls::Target),
    /// Edit only the supplied fields.
    Edit {
        #[command(flatten)]
        pull: Pull,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[command(flatten)]
        body: body::Body,
    },
    /// Recapture both tips of a same-repository pull request.
    Refresh(Pull),
    Create {
        #[arg(short = 'R', long)]
        repo: Option<String>,
        #[arg(long)]
        source_branch: String,
        #[arg(long)]
        base_branch: String,
        #[arg(long)]
        head: Option<String>,
        #[arg(long)]
        base: Option<String>,
        #[arg(short = 't', long)]
        title: String,
        #[command(flatten)]
        body: body::Body,
        #[arg(long)]
        draft: bool,
        #[arg(long)]
        write: bool,
    },
    Review {
        #[command(flatten)]
        pull: Pull,
        #[command(flatten)]
        body: body::Body,
        #[arg(short='a',long,conflicts_with_all=["request_changes","comment"])]
        approve: bool,
        #[arg(short = 'r', long, conflicts_with = "comment")]
        request_changes: bool,
        /// Leave a comment without approving or requesting changes.
        #[arg(short = 'c', long)]
        comment: bool,
    },
    Merge {
        #[command(flatten)]
        pull: Pull,
        #[arg(long)]
        message: String,
        #[arg(long,value_parser=["Merge","FastForward","Squash"],default_value="Merge")]
        method: String,
    },
    Comment {
        #[command(flatten)]
        pull: Pull,
        #[command(flatten)]
        body: body::Body,
    },
    Close(Pull),
    Reopen(Pull),
    Ready {
        #[command(flatten)]
        pull: Pull,
        /// Convert an open pull request back to a draft.
        #[arg(long)]
        undo: bool,
    },
}
impl Pr {
    pub fn run(self) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Checkout {
                number,
                directory,
                repo,
            } => actions::checkout(repo, number, directory),
            Self::List(list) => list.run(),
            Self::View { target, page, .. } if page.requested() => target.link(page),
            Self::View {
                target, comments, ..
            } => target.view(comments),
            Self::Checks {
                target,
                watch,
                interval,
                fail_fast,
            } => target.checks(watch, interval, fail_fast),
            Self::Preview(target) => target.preview(),
            Self::Diff {
                target,
                name_only,
                path,
            } => target.diff(name_only, path),
            Self::Refresh(pull) => pull.mutate(json!({"kind":"refresh"})),
            Self::Edit { pull, title, body } => {
                let body = body.pull(pull.write)?;
                ensure!(
                    title.is_some() || body.is_some(),
                    "supply --title, --body or --body-file"
                );
                let mut input = json!({"kind":"update"});
                if let Some(title) = title {
                    input["title"] = json!(title);
                }
                if let Some(body) = body {
                    input["body"] = json!(body);
                }
                pull.mutate(input)
            }
            Self::Create {
                repo,
                source_branch,
                base_branch,
                head,
                base,
                title,
                body,
                draft,
                write: w,
            } => {
                let body = body.pull(w)?.unwrap_or_default();
                let id = repository(repo)?;
                let (head, base) = match (head, base) {
                    (Some(h), Some(b)) => (h, b),
                    (None, None) => actions::branches(&id, &source_branch, &base_branch)?,
                    _ => anyhow::bail!("specify both --head and --base or leave both out"),
                };
                let data = json!({"kind":"create","sourceBranch":source_branch,"baseBranch":base_branch,
                    "head":head,"base":base,"title":title,"body":body,"draft":draft});
                write(
                    "repositories.pulls.mutate",
                    json!({"repositoryId":id}),
                    data,
                )
            }
            Self::Review {
                pull,
                body,
                approve,
                request_changes,
                comment,
            } => {
                let body = body.pull(pull.write)?.unwrap_or_default();
                ensure!(
                    !comment || !body.trim().is_empty(),
                    "provide a review comment"
                );
                let decision = if approve {
                    "Approve"
                } else if request_changes {
                    "RequestChanges"
                } else {
                    "Comment"
                };
                pull.mutate(json!({"kind":"review","body":body,"decision":decision}))
            }
            Self::Merge {
                pull,
                method,
                message,
            } => pull.mutate(json!({"kind":"merge","method":method,"message":message})),
            Self::Comment { pull, body } => {
                let body = body
                    .pull(pull.write)?
                    .context("provide --body or --body-file")?;
                ensure!(!body.trim().is_empty(), "empty comment");
                pull.mutate(json!({"kind":"comment","body":body}))
            }
            Self::Close(p) => p.mutate(json!({"kind":"close"})),
            Self::Reopen(p) => p.mutate(json!({"kind":"reopen"})),
            Self::Ready { pull, undo } => {
                pull.mutate(json!({"kind":if undo{"draft"}else{"ready"}}))
            }
        }
    }
}
#[derive(Args)]
pub struct Subject {
    #[arg(short = 'R', long, conflicts_with = "resource")]
    repo: Option<String>,
    #[arg(long)]
    resource: Option<String>,
}
impl Subject {
    fn input(self) -> Result<Value> {
        if let Some(r) = self.resource {
            uuid(&r)?;
            Ok(json!({"subjectKind":"resource","subjectId":r}))
        } else {
            Ok(json!({"subjectKind":"repository","subjectId":repository(self.repo)?}))
        }
    }
}
#[derive(Args)]
pub struct IssueChange {
    issue: String,
    /// Require this revision in addition to the revision checked by Hub.
    #[arg(long)]
    revision: Option<u64>,
    #[arg(long)]
    write: bool,
}
impl IssueChange {
    fn update(self, mut changes: Value, add: Vec<String>, remove: Vec<String>) -> Result<()> {
        required(self.write)?;
        uuid(&self.issue)?;
        let labels_changed = !add.is_empty() || !remove.is_empty();
        ensure!(
            labels_changed || changes != json!({}),
            "provide an issue change"
        );
        ensure!(
            !add.iter().any(|label| remove.contains(label)),
            "cannot both add and remove a label"
        );
        let params = json!({"issueId":self.issue});
        let current = get("community.issues.get", params.clone(), json!({}))?;
        ensure!(
            current["id"] == self.issue && current["revision"].is_u64(),
            "unexpected issue"
        );
        if let Some(revision) = self.revision {
            ensure!(current["revision"] == revision, "issue revision changed");
        }
        changes["expectedRevision"] = current["revision"].clone();
        if labels_changed {
            let mut labels: Vec<String> = serde_json::from_value(current["labels"].clone())?;
            labels.retain(|label| !remove.contains(label));
            for label in add {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            changes["labels"] = json!(labels);
        }
        write("community.issues.update", params, changes)
    }
}
#[derive(Subcommand)]
pub enum Issue {
    Close(IssueChange),
    Reopen(IssueChange),
    Edit {
        #[command(flatten)]
        change: IssueChange,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[command(flatten)]
        body: body::Body,
        #[arg(long, value_delimiter = ',')]
        add_label: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        remove_label: Vec<String>,
    },
    List(filters::Issues),
    View {
        #[command(flatten)]
        page: links::Page,
        issue: String,
    },
    Create {
        #[command(flatten)]
        subject: Subject,
        #[arg(short = 't', long)]
        title: String,
        #[command(flatten)]
        body: body::Body,
        #[arg(short = 'l', long, value_delimiter = ',')]
        label: Vec<String>,
        #[arg(long, requires = "project")]
        workspace: Option<String>,
        #[arg(long, requires = "workspace")]
        project: Option<String>,
        #[arg(long)]
        write: bool,
    },
    Comment {
        issue: String,
        #[command(flatten)]
        body: body::Body,
        #[arg(long)]
        write: bool,
    },
}
impl Issue {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Close(change) => change.update(json!({"status":"closed"}), vec![], vec![]),
            Self::Reopen(change) => change.update(json!({"status":"open"}), vec![], vec![]),
            Self::Edit {
                change,
                title,
                body,
                add_label,
                remove_label,
            } => {
                let body = body.issue(change.write)?;
                let mut changes = json!({});
                if let Some(title) = title {
                    changes["title"] = json!(title);
                }
                if let Some(body) = body {
                    changes["body"] = json!(body);
                }
                change.update(changes, add_label, remove_label)
            }
            Self::List(list) => list.run(),
            Self::View { issue, page } if page.requested() => page.issue(&issue),
            Self::View { issue, .. } => {
                show("community.issues.get", json!({"issueId":issue}), json!({}))
            }
            Self::Create {
                subject,
                title,
                body,
                label,
                workspace,
                project,
                write: w,
            } => {
                let body = body.issue(w)?.context("provide --body or --body-file")?;
                let mut input = subject.input()?;
                input["title"] = json!(title);
                input["body"] = json!(body);
                if !label.is_empty() {
                    input["labels"] = json!(label);
                }
                if let Some(ws) = workspace {
                    input["workspaceId"] = json!(ws);
                    input["projectId"] = json!(project)
                }
                write("community.issues.create", json!({}), input)
            }
            Self::Comment {
                issue,
                body,
                write: w,
            } => {
                let body = body.issue(w)?.context("provide --body or --body-file")?;
                write(
                    "community.issues.comments.create",
                    json!({"issueId":issue}),
                    json!({"body":body}),
                )
            }
        }
    }
}

#[derive(Subcommand)]
pub enum Workflow {
    List {
        #[arg(long)]
        project: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
    /// Read one workflow revision, optionally returning only its YAML.
    View(workflows::View),
    /// List the saved revisions of a workflow.
    Revisions {
        id: String,
        #[arg(long)]
        project: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
    /// Enable a workflow at the reviewed revision.
    Enable(workflows::Toggle),
    /// Disable a workflow at the reviewed revision.
    Disable(workflows::Toggle),
    /// Pin a resource version and revision, verifying the snapshot before starting.
    Run {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        version_id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long, requires = "workflow_revision")]
        workflow_id: Option<String>,
        /// Resolve an enabled workflow by exact name and pin its latest valid revision.
        #[arg(long,conflicts_with_all=["workflow_id","workflow_revision"])]
        name: Option<String>,
        #[arg(long)]
        workflow_revision: Option<u64>,
        #[arg(long)]
        scenario: Option<PathBuf>,
        #[arg(long)]
        write: bool,
    },
}
fn trigger(
    pid: &str,
    mut input: Value,
    scenario: Option<PathBuf>,
    expected: Option<&Value>,
) -> Result<()> {
    let params = json!({"projectId":pid});
    let mut q = json!({"resourceVersionId":input["resourceVersionId"],"revision":input["expectedRevision"]});
    let preview = if let Some(file) = scenario {
        let selection: Value = serde_json::from_slice(&read(&file, 1024 * 1024)?)?;
        q["scenario"] = selection.clone();
        let response = call(
            "execution.scenario-inputs.preview",
            json!({"params":params,"body":q}),
            false,
            false,
        )?;
        let p = &response["body"];
        ensure!(
            p["jobSha256"].is_string() && expected.is_none_or(|hash| hash == &p["jobSha256"]),
            "scenario differs from the original run"
        );
        input["scenario"] = selection;
        input["expectedScenarioJobSha256"] = p["jobSha256"].clone();
        if let Some(quote) = p.pointer("/quote/reservedStandardSeconds") {
            input["expectedReservedStandardSeconds"] = quote.clone()
        }
        p.clone()
    } else {
        ensure!(
            expected.is_none(),
            "provide the original --scenario selection file"
        );
        get("execution.workflow-inputs.preview", params.clone(), q)?
    };
    ensure!(
        preview["snapshotSha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64),
        "missing snapshot digest"
    );
    input["expectedSnapshotSha256"] = preview["snapshotSha256"].clone();
    write("execution.workflow-runs.create", params, input)
}
impl Workflow {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List { project: p, list } => list.list(
                "execution.workflows.list",
                json!({"projectId":project(p)?}),
                json!({}),
            ),
            Self::View(view) => view.run(),
            Self::Revisions {
                id,
                project: p,
                list,
            } => list.list(
                "execution.workflows.revisions",
                json!({"projectId":project(p)?,"workflowId":id}),
                json!({}),
            ),
            Self::Enable(change) => change.run(true),
            Self::Disable(change) => change.run(false),
            Self::Run {
                project: p,
                version_id,
                revision,
                workflow_id,
                name,
                workflow_revision,
                scenario,
                write: w,
            } => {
                required(w)?;
                uuid(&version_id)?;
                let mut body = json!({"resourceVersionId":version_id,"expectedRevision":revision});
                let pid = project(p)?;
                if let Some(name) = name {
                    let (id, revision) = actions::workflow(&pid, &name)?;
                    body["workflowId"] = json!(id);
                    body["workflowRevision"] = json!(revision);
                }
                if let Some(id) = workflow_id {
                    body["workflowId"] = json!(id)
                }
                if let Some(rev) = workflow_revision {
                    body["workflowRevision"] = json!(rev)
                }
                trigger(&pid, body, scenario, None)
            }
        }
    }
}
#[derive(Subcommand)]
pub enum Run {
    List(filters::Runs),
    /// Show run details or retrieve the available log across all pages.
    View(workflows::RunView),
    Watch {
        id: String,
        #[arg(long,default_value_t=3,value_parser=clap::value_parser!(u64).range(1..=300))]
        interval: u64,
    },
    Rerun {
        id: String,
        #[arg(long)]
        scenario: Option<PathBuf>,
        #[arg(long)]
        write: bool,
    },
    Cancel {
        id: String,
        #[arg(long)]
        write: bool,
    },
}
fn run_info(id: &str) -> Result<Value> {
    uuid(id)?;
    let r = get(
        "execution.workflow-runs.get",
        json!({"runId":id}),
        json!({}),
    )?;
    ensure!(
        r["id"] == id && r["projectId"].is_string(),
        "unexpected workflow run"
    );
    Ok(r)
}
impl Run {
    pub fn run(self) -> Result<()> {
        match self {
            Self::List(list) => list.run(),
            Self::View(view) => view.run(),
            Self::Watch { id, interval } => {
                let r = run_info(&id)?;
                let params = json!({"runId":id,"projectId":r["projectId"]});
                let mut query = json!({});
                loop {
                    let result = get("execution.runs.logs.poll", params.clone(), query.clone())?;
                    let entries = result["entries"]
                        .as_array()
                        .context("missing log entries")?;
                    for line in entries {
                        eprintln!("{line}")
                    }
                    if result["finished"] == true {
                        let run = run_info(&id)?;
                        web::output(json!({"body":run}), None)?;
                        ensure!(
                            run["state"] == "succeeded",
                            "run finished with state {}",
                            run["state"]
                        );
                        return Ok(());
                    }
                    if !entries.is_empty() {
                        ensure!(
                            result["nextSeq"].is_u64() && result["nextSeq"] != query["afterSeq"],
                            "invalid log cursor"
                        );
                        query["afterSeq"] = result["nextSeq"].clone();
                    }
                    thread::sleep(Duration::from_secs(interval))
                }
            }
            Self::Cancel { id, write: w } => {
                required(w)?;
                let r = run_info(&id)?;
                write(
                    "execution.workflow-runs.cancel",
                    json!({"runId":id}),
                    json!({"expectedRevision":r["revision"]}),
                )
            }
            Self::Rerun {
                id,
                scenario,
                write: w,
            } => {
                required(w)?;
                let r = run_info(&id)?;
                let mut body = json!({"sourceRunId":id,"resourceVersionId":r["resourceVersionId"],"expectedRevision":r["resourceRevision"],"workflowRevision":r["workflowRevision"]});
                for k in ["workflowId", "pullRequest", "externalBuildProof"] {
                    if let Some(v) = r.get(k) {
                        body[k] = v.clone()
                    }
                }
                ensure!(
                    scenario.is_none() || r.get("scenarioJobSha256").is_some(),
                    "original run has no scenario"
                );
                trigger(
                    r["projectId"].as_str().unwrap(),
                    body,
                    scenario,
                    r.get("scenarioJobSha256"),
                )
            }
        }
    }
}
#[derive(Subcommand)]
pub enum Release {
    /// Start a version draft. Publication still requires release checks.
    Create {
        resource: String,
        version: String,
        #[arg(long)]
        write: bool,
    },
    /// Discuss changes to a pinned release.
    #[command(subcommand)]
    Pr(actions::ReleasePr),
    List {
        #[arg(long)]
        resource: Option<String>,
        #[command(flatten)]
        list: Listing,
    },
    View {
        resource: String,
        #[arg(long)]
        release: Option<String>,
    },
    Download {
        resource: String,
        release: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
        /// Save partial ranges privately and resume after interruption.
        #[arg(long)]
        resume: bool,
    },
    /// Upload a file for review and registration. Publishing is a separate operation.
    Upload {
        file: PathBuf,
        #[arg(long)]
        project: Option<String>,
        #[arg(long,default_value="artifact-record",value_parser=["artifact-record","module"])]
        kind: String,
        #[arg(long)]
        write: bool,
    },
}
impl Release {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Create {
                resource,
                version,
                write: w,
            } => {
                required(w)?;
                uuid(&resource)?;
                write(
                    "resources.drafts.create",
                    json!({"resourceId":resource}),
                    json!({"version":version}),
                )
            }
            Self::Pr(pr) => pr.run(),
            Self::List { resource, list } => {
                let mut q = json!({});
                if let Some(id) = resource {
                    q["resourceId"] = json!(id)
                }
                list.list("resources.catalog.list", json!({}), q)
            }
            Self::View { resource, release } => {
                let mut q = json!({});
                if let Some(id) = release {
                    q["releaseId"] = json!(id)
                }
                show("resources.catalog.get", json!({"resourceId":resource}), q)
            }
            Self::Download {
                resource,
                release,
                project: p,
                output,
                resume,
            } => transfers::download(&resource, &release, &project(p)?, &output, resume),
            Self::Upload {
                file,
                project: p,
                kind,
                write: w,
            } => {
                required(w)?;
                let data = read(&file, transfers::MAX)?;
                let name = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .context("invalid filename")?;
                let receipt = transfers::upload(&project(p)?, name, &kind, &data, web::exchange)?;
                web::output(json!({"body":receipt}), None)
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_must_match_session() {
        let hub = "https://hub.test";
        assert_eq!(
            remote(&json!([{"url":"https://hub.test/program"}]), hub).unwrap(),
            "program"
        );
        for url in [
            "https://hub.test.example/program",
            "https://other.test/program",
            "https://hub.test/a/b",
            "https://hub.test/..",
        ] {
            assert!(remote(&json!([{"url":url}]), hub).is_err())
        }
    }
}
