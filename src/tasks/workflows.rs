//! Workflow definitions and archived execution logs have separate revisions and cursors.
use super::*;
use std::io::{self, IsTerminal, Write};

#[derive(Args)]
pub struct View {
    #[command(flatten)]
    page: links::Page,
    id: String,
    #[arg(long)]
    project: Option<String>,
    #[arg(long, value_parser=clap::value_parser!(u64).range(1..))]
    revision: Option<u64>,
    #[arg(short = 'y', long, conflicts_with_all=["json","table","jq","template","web","print_url"])]
    yaml: bool,
}
impl View {
    pub(super) fn run(self) -> Result<()> {
        let pid = project(self.project)?;
        let mut query = json!({});
        if let Some(r) = self.revision {
            query["revision"] = json!(r);
        }
        let result = get(
            "execution.workflows.get",
            json!({"projectId":pid,"workflowId":self.id}),
            query,
        )?;
        ensure!(
            result["workflowId"] == self.id
                && result["projectId"] == pid
                && self.revision.is_none_or(|r| result["revision"] == r),
            "workflow revision or project changed"
        );
        if self.page.requested() {
            return self.page.workflow(&result);
        }
        if !self.yaml {
            return web::output(json!({"body":result}), None);
        }
        let text = result["yaml"].as_str().context("missing workflow YAML")?;
        let mut out = io::stdout().lock();
        ensure!(
            !out.is_terminal()
                || !text
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')),
            "workflow contains control characters, redirect YAML to a file"
        );
        out.write_all(text.as_bytes())?;
        Ok(())
    }
}

#[derive(Args)]
pub struct Toggle {
    id: String,
    #[arg(long)]
    project: Option<String>,
    /// Current workflow revision, as returned by workflow list.
    #[arg(long, value_parser=clap::value_parser!(u64).range(1..))]
    revision: u64,
    #[arg(long)]
    write: bool,
}
impl Toggle {
    pub(super) fn run(self, enabled: bool) -> Result<()> {
        required(self.write)?;
        write(
            "execution.workflows.toggle",
            json!({"projectId":project(self.project)?,"workflowId":self.id}),
            json!({"enabled":enabled,"expectedRevision":self.revision}),
        )
    }
}

#[derive(Args)]
pub struct RunView {
    #[command(flatten)]
    page: links::Page,
    id: String,
    /// Fetch the logs of this run.
    #[arg(long, conflicts_with_all=["web","print_url"])]
    log: bool,
    #[arg(long, requires = "log")]
    step: Option<String>,
    /// Filter log text on the server.
    #[arg(long, requires = "log")]
    search: Option<String>,
    /// Return a nonzero exit code unless this run succeeded.
    #[arg(long)]
    exit_status: bool,
}
impl RunView {
    pub(super) fn run(self) -> Result<()> {
        let run = run_info(&self.id)?;
        let state = run["state"]
            .as_str()
            .context("missing run state")?
            .to_owned();
        if self.page.requested() {
            self.page.run(&run)?;
        } else if self.log {
            let mut query = json!({"offset":0,"limit":100});
            if let Some(step) = self.step {
                query["stepId"] = json!(step);
            }
            if let Some(q) = self.search {
                query["q"] = json!(q);
            }
            let result = call(
                "execution.runs.logs",
                json!({"params":{"runId":self.id,"projectId":run["projectId"]},"query":query}),
                false,
                true,
            )?;
            let body = &result["body"];
            if body["availability"] == "partial" || body["truncated"] == true {
                eprintln!("Warning: run logs are partial or truncated.");
            }
            if crate::cli::formatted() {
                web::output(result, None)?;
            } else {
                let mut out = io::stdout().lock();
                for row in body["items"].as_array().context("missing log entries")? {
                    let step = row["stepId"].as_str().context("missing step")?;
                    let stream = row["stream"].as_str().context("missing stream")?;
                    let text = row["text"].as_str().context("missing log text")?;
                    // Do not pass terminal escape sequences from a runner through to the console.
                    writeln!(
                        out,
                        "{}\t{}\t{}",
                        step.escape_debug(),
                        stream.escape_debug(),
                        text.escape_debug()
                    )?;
                }
            }
        } else {
            web::output(json!({"body":run}), None)?;
        }
        ensure!(
            !self.exit_status || state == "succeeded",
            "run state is {state}"
        );
        Ok(())
    }
}
