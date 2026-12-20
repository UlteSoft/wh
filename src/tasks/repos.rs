//! Repository mutations use the revision owned by the affected resource.
use super::*;

#[derive(Args)]
pub struct Fork {
    /// Source repository UUID or URL identifier.
    source: String,
    #[arg(long)]
    project: Option<String>,
    /// Name in the destination project. Defaults to the source name.
    #[arg(long)]
    name: Option<String>,
    /// Require the reviewed source reference generation.
    #[arg(long)]
    generation: Option<String>,
    #[arg(long)]
    write: bool,
}

pub(super) fn metadata(name: String) -> Result<Value> {
    repo_name(&name)?;
    let meta = get("repositories.get", json!({"repositoryId":name}), json!({}))?;
    ensure!(
        meta["id"] == name || meta["urlId"] == name,
        "repository lookup mismatch"
    );
    uuid(meta["id"].as_str().context("missing repository ID")?)?;
    Ok(meta)
}
impl Fork {
    pub(super) fn run(self) -> Result<()> {
        required(self.write)?;
        let dest = project(self.project)?;
        let meta = metadata(self.source)?;
        let refs = get(
            "repositories.references",
            json!({"repositoryId":meta["id"]}),
            json!({"namespace":"branch"}),
        )?;
        ensure!(
            ["storage_region", "source_region"]
                .iter()
                .all(|k| meta[k] == refs[k])
                && refs["repositoryId"] == meta["id"],
            "wrong fork source"
        );
        let generation = refs["generation"]
            .as_str()
            .context("missing source generation")?;
        ensure!(
            self.generation
                .is_none_or(|expected| expected == generation),
            "source generation changed"
        );
        let name = self
            .name
            .map(Value::String)
            .unwrap_or_else(|| meta["name"].clone());
        write(
            "repositories.create",
            json!({"projectId":dest}),
            json!({"name":name,"fork":{"repositoryId":meta["id"],"generation":generation}}),
        )
    }
}

#[derive(Args)]
pub struct Rename {
    name: String,
    #[arg(short = 'R', long)]
    repo: Option<String>,
    /// Require this repository metadata revision.
    #[arg(long)]
    revision: Option<u64>,
    #[arg(long)]
    write: bool,
}

impl Rename {
    pub(super) fn run(self) -> Result<()> {
        required(self.write)?;
        let meta = metadata(repo(self.repo)?)?;
        let revision = meta["revision"]
            .as_u64()
            .context("repository metadata revision unavailable")?;
        ensure!(
            self.revision.is_none_or(|r| r == revision),
            "repository revision changed"
        );
        ensure!(
            !self.name.trim().is_empty() && self.name != meta["name"],
            "provide a new repository name"
        );
        write(
            "repositories.rename",
            json!({"repositoryId":meta["id"]}),
            json!({"name":self.name,"expectedRevision":revision}),
        )
    }
}

#[derive(Args)]
pub struct Management {
    /// Explicit repository UUID or URL identifier.
    repository: String,
    /// Require this hosting revision.
    #[arg(long)]
    revision: Option<u64>,
    #[arg(long)]
    write: bool,
}
impl Management {
    pub(super) fn run(self, confirm_delete: Option<String>) -> Result<()> {
        required(self.write)?;
        let id = repository(Some(self.repository))?;
        let action = if let Some(confirm) = confirm_delete {
            ensure!(confirm == id, "--confirm must be the exact repository UUID");
            "delete"
        } else {
            "archive"
        };
        let params = json!({"repositoryId":id});
        let settings = get("repositories.settings.get", params.clone(), json!({}))?;
        ensure!(
            settings["repositoryId"] == id
                && settings["canManage"] == true
                && settings["pending"] == false,
            "repository is not manageable or another change is pending"
        );
        let hosting = &settings["hosting"];
        let revision = hosting["revision"]
            .as_u64()
            .context("missing hosting revision")?;
        ensure!(
            self.revision.is_none_or(|r| r == revision),
            "hosting revision changed"
        );
        ensure!(
            hosting["state"] == "active" || (action == "delete" && hosting["state"] == "archived"),
            "invalid repository state"
        );
        write(
            "repositories.settings.set",
            params,
            json!({"change":action,"expectedRevision":revision}),
        )
    }
}

#[derive(Args)]
pub struct Operation {
    id: String,
    /// Follow this operation until the owner reports a terminal state.
    #[arg(long)]
    watch: bool,
    #[arg(long,short='i',default_value_t=3,value_parser=clap::value_parser!(u64).range(1..=300))]
    interval: u64,
}
impl Operation {
    pub(super) fn run(self) -> Result<()> {
        uuid(&self.id)?;
        let mut repository_id = None;
        loop {
            let reply = call(
                "repositories.operations.get",
                json!({"params":{"operationId":self.id},"headers":{"x-hub-creation-details":"1"}}),
                false,
                false,
            )?;
            let op = &reply["body"];
            let id = op["repositoryId"]
                .as_str()
                .context("missing repository ID")?;
            uuid(id)?;
            ensure!(
                op["operationId"] == self.id
                    && repository_id
                        .as_ref()
                        .is_none_or(|expected: &String| expected == id),
                "operation receipt mismatch"
            );
            repository_id = Some(id.to_owned());
            if !self.watch || op["state"] != "pending" {
                let completed = op["state"] == "completed";
                web::output(reply, None)?;
                ensure!(
                    !self.watch || completed,
                    "operation did not complete successfully"
                );
                return Ok(());
            }
            let delay = op
                .pointer("/creationQueue/retryAfterMs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(60000);
            thread::sleep(Duration::from_millis(delay.max(self.interval * 1000)));
        }
    }
}
