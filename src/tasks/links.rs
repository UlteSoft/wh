//! Build Hub links from the authenticated origin and resource owner metadata.
use super::*;

#[derive(Args, Default)]
pub struct Page {
    /// Open this page on the authenticated Hub.
    #[arg(short='w',long,conflicts_with_all=["print_url","json","jq","template","table"])]
    web: bool,
    /// Print the page URL without opening a browser.
    #[arg(long,conflicts_with_all=["json","jq","template","table"])]
    print_url: bool,
}

fn project_url(resource: &Value) -> Result<String> {
    let wid = resource["workspaceId"]
        .as_str()
        .context("workspace unavailable for this link")?;
    let pid = resource["projectId"]
        .as_str()
        .context("project unavailable for this link")?;
    uuid(wid)?;
    uuid(pid)?;
    Ok(format!("{}/w/{wid}/p/{pid}", origin()?))
}
fn show_url(url: String, print_only: bool) -> Result<()> {
    println!("{url}");
    if !print_only {
        crate::cli::open_url(&url)?;
    }
    Ok(())
}

impl Page {
    pub(super) fn requested(&self) -> bool {
        self.web || self.print_url
    }
    pub(super) fn repo(self, name: Option<String>, number: Option<u64>) -> Result<()> {
        Browse {
            repo: name,
            print: self.print_url,
            target: Destination {
                number,
                ..Default::default()
            },
        }
        .run()
    }
    pub(super) fn issue(self, id: &str) -> Result<()> {
        uuid(id)?;
        let issue = get("community.issues.get", json!({"issueId":id}), json!({}))?;
        ensure!(issue["id"] == id, "issue lookup mismatch");
        show_url(
            format!("{}/issues/{id}", project_url(&issue)?),
            self.print_url,
        )
    }
    pub(super) fn run(self, run: &Value) -> Result<()> {
        let id = run["id"].as_str().context("missing run ID")?;
        uuid(id)?;
        show_url(format!("{}/runs/{id}", project_url(run)?), self.print_url)
    }
    pub(super) fn workflow(self, workflow: &Value) -> Result<()> {
        let id = workflow["workflowId"]
            .as_str()
            .context("missing workflow identifier")?;
        repo_name(id)?;
        ensure!(id.len() <= 128 && id != "new", "invalid workflow link");
        let rev = workflow["revision"]
            .as_u64()
            .context("missing workflow revision")?;
        show_url(
            format!("{}/workflows/{id}?revision={rev}", project_url(workflow)?),
            self.print_url,
        )
    }
}

#[derive(Args)]
pub struct Browse {
    #[arg(short = 'R', long)]
    repo: Option<String>,
    /// Only print the URL.
    #[arg(short = 'n', long, visible_alias = "no-browser")]
    print: bool,
    #[command(flatten)]
    target: Destination,
}

#[derive(Args, Default)]
#[group(multiple = false)]
struct Destination {
    /// Pull request number in this repository.
    #[arg(value_parser=clap::value_parser!(u64).range(1..))]
    number: Option<u64>,
    /// Open a commit by its full object ID.
    #[arg(short = 'c', long)]
    commit: Option<String>,
    #[arg(long)]
    commits: bool,
    #[arg(short = 's', long)]
    settings: bool,
    #[arg(long)]
    branches: bool,
    #[arg(long)]
    tags: bool,
    #[arg(short = 'p', long)]
    pulls: bool,
    #[arg(short = 'i', long)]
    issues: bool,
    /// Open the project's workflow runs.
    #[arg(short = 'a', long)]
    actions: bool,
}
impl Browse {
    pub fn run(self) -> Result<()> {
        let t = self.target;
        if let Some(commit) = &t.commit {
            ensure!(
                commit.len() == 64
                    && commit
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "use the full lowercase commit ID"
            );
        }
        if let Some(number) = t.number {
            ensure!(
                (1..=9_007_199_254_740_991).contains(&number),
                "invalid pull request number"
            );
        }
        let meta = repos::metadata(repo(self.repo)?)?;
        let project = project_url(&meta)?;
        let rid = meta["id"].as_str().context("missing repository ID")?;
        let root = format!("{project}/repos/{rid}");
        let url = if let Some(number) = t.number {
            format!("{project}/pulls/{number}?repoId={rid}")
        } else if t.pulls {
            format!("{project}/pulls?repoId={rid}")
        } else if t.issues {
            format!("{project}/issues?subjectKind=repository&subjectId={rid}")
        } else if t.actions {
            format!("{project}/runs")
        } else if t.settings {
            format!("{root}/settings")
        } else if t.branches {
            format!("{root}?tab=branches")
        } else if t.tags {
            format!("{root}?tab=tags")
        } else if t.commits {
            format!("{root}/commits")
        } else if let Some(commit) = t.commit {
            format!("{root}/commits/{commit}")
        } else {
            root
        };
        show_url(url, self.print)
    }
}
