//! Hub list operations accept a cursor and a page size. Filtering is local.
use super::*;

impl Listing {
    fn matches(
        self,
        id: &str,
        params: Value,
        mut query: Value,
        default_limit: usize,
        mut filter: impl FnMut(&mut Value) -> Result<()>,
    ) -> Result<()> {
        let max = if self.paginate {
            query["limit"] = json!(self.limit.unwrap_or(100));
            None
        } else {
            Some(self.limit.map_or(default_limit, |n| n as usize))
        };
        let request = json!({"kind":"call","operation":id,"input":{"params":params,"query":query},"write":false});
        web::output(web::collect_pages(request, max, &mut filter)?, None)
    }
}

fn actor(input: Option<String>) -> Result<Option<String>> {
    if input.as_deref() != Some("@me") {
        return Ok(input);
    }
    let me = web::exchange(json!({"kind":"whoami"}))?;
    let id = me["body"]["principal"]["id"]
        .as_str()
        .context("missing current account")?;
    uuid(id)?;
    Ok(Some(id.to_owned()))
}

fn contains_any(row: &Value, fields: &[&str], search: &Option<String>) -> bool {
    search.as_ref().is_none_or(|q| {
        fields.iter().any(|key| {
            row[*key]
                .as_str()
                .is_some_and(|s| s.to_lowercase().contains(q))
        })
    })
}

fn equal(value: &Value, expected: &Option<String>) -> bool {
    expected.as_ref().is_none_or(|s| value == s)
}

fn rows(page: &mut Value) -> Result<&mut Vec<Value>> {
    page["items"].as_array_mut().context("missing list entries")
}

#[derive(Args)]
pub struct Pulls {
    #[arg(short = 'R', long)]
    repo: Option<String>,
    #[arg(short='s',long,value_parser=["open","closed","merged","draft","merging","all"])]
    state: Option<String>,
    #[arg(short = 'd', long)]
    draft: bool,
    /// Author identifier or @me.
    #[arg(short = 'A', long)]
    author: Option<String>,
    #[arg(short = 'B', long)]
    base: Option<String>,
    #[arg(short = 'H', long)]
    head: Option<String>,
    /// Case-insensitive text in the title, branch names or commit IDs.
    #[arg(short = 'S', long)]
    search: Option<String>,
    #[command(flatten)]
    list: Listing,
}
impl Pulls {
    pub(super) fn run(self) -> Result<()> {
        let state = if self.draft {
            ensure!(
                matches!(self.state.as_deref(), None | Some("open" | "draft" | "all")),
                "--draft conflicts with this state"
            );
            "draft"
        } else {
            self.state.as_deref().unwrap_or("all")
        };
        let id = repository(self.repo)?;
        let params = json!({"repositoryId":id});
        let op = "repositories.pulls.list";
        if state == "all"
            && self.author.is_none()
            && self.base.is_none()
            && self.head.is_none()
            && self.search.is_none()
        {
            return self.list.list(op, params, json!({}));
        }
        let author = actor(self.author)?;
        let search = self.search.map(|s| s.to_lowercase());
        self.list.matches(op, params, json!({}), 30, |page| {
            ensure!(page["repositoryId"] == id, "pull list repository changed");
            rows(page)?.retain(|r| {
                let matches = match state {
                    "all" => true,
                    "open" => matches!(r["state"].as_str(), Some("Open" | "Draft" | "Merging")),
                    other => r["state"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(other)),
                };
                matches
                    && equal(&r["author"], &author)
                    && equal(&r["sourceBranch"], &self.head)
                    && equal(&r["baseBranch"], &self.base)
                    && contains_any(
                        r,
                        &["title", "sourceBranch", "baseBranch", "head", "base"],
                        &search,
                    )
            });
            Ok(())
        })
    }
}

#[derive(Args)]
pub struct Issues {
    #[command(flatten)]
    subject: Subject,
    #[arg(short='s',long,value_parser=["open","closed","all"])]
    state: Option<String>,
    /// Match every specified label.
    #[arg(short = 'l', long = "label", value_delimiter = ',')]
    labels: Vec<String>,
    /// Author principal ID or @me.
    #[arg(short = 'A', long)]
    author: Option<String>,
    /// Case-insensitive text in the issue title or body.
    #[arg(short = 'S', long)]
    search: Option<String>,
    #[command(flatten)]
    list: Listing,
}
impl Issues {
    pub(super) fn run(self) -> Result<()> {
        let query = self.subject.input()?;
        let op = "community.issues.list";
        let state = self.state.filter(|s| s != "all");
        if state.is_none()
            && self.labels.is_empty()
            && self.author.is_none()
            && self.search.is_none()
        {
            return self.list.list(op, json!({}), query);
        }
        let author = actor(self.author)?;
        let search = self.search.map(|s| s.to_lowercase());
        self.list.matches(op, json!({}), query.clone(), 30, |page| {
            let items = rows(page)?;
            ensure!(
                items.iter().all(|i| i["subjectId"] == query["subjectId"]
                    && i["subjectKind"] == query["subjectKind"]),
                "issue subject changed"
            );
            items.retain(|i| {
                equal(&i["status"], &state)
                    && equal(&i["authorPrincipalId"], &author)
                    && self.labels.iter().all(|label| {
                        i["labels"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == label))
                    })
                    && contains_any(i, &["title", "body"], &search)
            });
            Ok(())
        })
    }
}

#[derive(Args)]
pub struct Runs {
    #[arg(long)]
    project: Option<String>,
    /// Workflow identifier.
    #[arg(short = 'w', long)]
    workflow: Option<String>,
    /// Actor principal ID or @me.
    #[arg(short = 'u', long)]
    user: Option<String>,
    /// Head commit of a pull request run.
    #[arg(short = 'c', long)]
    commit: Option<String>,
    #[arg(short='s',long,value_parser=["preparing","queued","starting","running","in_progress","cancelling","closing","completed","success","succeeded","failure","failed","cancelled","timed_out","interrupted"])]
    status: Option<String>,
    #[command(flatten)]
    list: Listing,
}
fn status_matches(state: &Value, status: Option<&str>) -> bool {
    match status {
        None => true,
        Some("in_progress") => state == "running",
        Some("completed") => matches!(
            state.as_str(),
            Some("succeeded" | "failed" | "cancelled" | "timed_out" | "interrupted")
        ),
        Some("success") => state == "succeeded",
        Some("failure") => state == "failed",
        Some(value) => state == value,
    }
}
impl Runs {
    pub(super) fn run(self) -> Result<()> {
        let pid = project(self.project)?;
        let params = json!({"projectId":pid});
        let op = "execution.workflow-runs.list";
        if self.workflow.is_none()
            && self.status.is_none()
            && self.user.is_none()
            && self.commit.is_none()
        {
            return self.list.list(op, params, json!({}));
        }
        let user = actor(self.user)?;
        self.list.matches(op, params, json!({}), 20, |page| {
            let items = rows(page)?;
            ensure!(
                items.iter().all(|r| r["projectId"] == pid),
                "run project changed"
            );
            items.retain(|r| {
                equal(&r["actorId"], &user)
                    && equal(&r["workflowId"], &self.workflow)
                    && equal(&r["pullRequest"]["headCommit"], &self.commit)
                    && status_matches(&r["state"], self.status.as_deref())
            });
            Ok(())
        })
    }
}
