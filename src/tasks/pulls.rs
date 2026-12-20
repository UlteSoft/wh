//! PR observations are bound to the repository and captured commit pair.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Args)]
pub struct Target {
    number: u64,
    #[arg(short = 'R', long)]
    repo: Option<String>,
}

pub(super) fn current(id: &str, number: u64) -> Result<Value> {
    let current = get(
        "repositories.pulls.get",
        json!({"repositoryId":id, "number":number.to_string()}),
        json!({}),
    )?;
    let p = &current["item"];
    ensure!(
        current["repositoryId"] == id
            && p["number"] == number
            && p["revision"].is_u64()
            && p["head"].is_string()
            && p["base"].is_string(),
        "unexpected pull request"
    );
    Ok(current)
}

fn same_revision(pr: &Value, reply: &Value) -> Result<()> {
    ensure!(
        [
            "repositoryId",
            "source_region",
            "storage_region",
            "execution_region",
            "delivery_destination"
        ]
        .iter()
        .all(|k| pr[k] == reply[k])
            && ["number", "revision"]
                .iter()
                .all(|k| pr["item"][k] == reply[k]),
        "pull request revision or scope changed"
    );
    Ok(())
}

fn history(pr: &Value) -> Result<Vec<Value>> {
    let item = &pr["item"];
    let params = json!({"repositoryId":pr["repositoryId"], "number":item["number"].to_string()});
    let mut after = 0;
    let mut events = Vec::new();
    loop {
        let mut page = get(
            "repositories.pulls.events",
            params.clone(),
            json!({"revision":item["revision"],"after":after}),
        )?;
        same_revision(pr, &page)?;
        let entries = page["items"].take();
        let Value::Array(mut entries) = entries else {
            anyhow::bail!("missing pull events")
        };
        let count = entries.len();
        for entry in &entries {
            let pos = entry["position"]
                .as_u64()
                .context("invalid event position")?;
            ensure!(pos > after && pos <= 4096, "out-of-order pull events");
            after = pos;
        }
        events.append(&mut entries);
        if page.get("next") == Some(&Value::Null) {
            return Ok(events);
        }
        ensure!(
            count == 16 && page["next"] == after,
            "invalid pull event cursor"
        );
    }
}

fn latest_checks(item: &Value, events: Vec<Value>) -> Result<Vec<Value>> {
    let mut checks = BTreeMap::new();
    for event in events {
        if event["kind"] != "Check"
            || event["head"] != item["head"]
            || event["base"] != item["base"]
        {
            continue;
        }
        let name = event["context"]
            .as_str()
            .context("missing check context")?
            .to_owned();
        ensure!(
            matches!(
                event["state"].as_str(),
                Some("Success" | "Pending" | "Failure")
            ),
            "unexpected check state"
        );
        checks.insert(name, event);
    }
    Ok(checks.into_values().collect())
}

fn files(id: &str, commit: &Value) -> Result<BTreeMap<String, Value>> {
    let mut snapshot = get(
        "repositories.snapshot",
        json!({"repositoryId":id}),
        json!({"commit":commit}),
    )?;
    ensure!(
        snapshot["repositoryId"] == id && snapshot["commit"] == *commit,
        "snapshot does not match the captured commit"
    );
    let mut files = BTreeMap::new();
    let Value::Array(rows) = snapshot["files"].take() else {
        anyhow::bail!("missing snapshot files")
    };
    for file in rows {
        let path = file["path"].as_str().context("missing file path")?;
        ensure!(
            !path.chars().any(char::is_control) && file["oid"].is_string() && file["size"].is_u64(),
            "invalid file metadata"
        );
        ensure!(
            files.insert(path.to_owned(), file).is_none(),
            "duplicate file path"
        );
    }
    Ok(files)
}

fn changes(before: &BTreeMap<String, Value>, after: &BTreeMap<String, Value>) -> Vec<Value> {
    before
        .keys()
        .chain(after.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|path| {
            let (old, new) = (before.get(path), after.get(path));
            let state = match (old, new) {
                (Some(a), Some(b)) if a["oid"] == b["oid"] => return None,
                (Some(_), Some(_)) => "modified",
                (Some(_), None) => "removed",
                _ => "added",
            };
            Some(json!({"path":path,"status":state,"before":old,"after":new}))
        })
        .collect()
}

impl Target {
    pub(super) fn link(self, page: links::Page) -> Result<()> {
        page.repo(self.repo, Some(self.number))
    }
    fn load(self) -> Result<(String, Value)> {
        let id = repository(self.repo)?;
        let pr = current(&id, self.number)?;
        Ok((id, pr))
    }
    pub(super) fn view(self, comments: bool) -> Result<()> {
        let (_, mut pr) = self.load()?;
        if comments {
            pr["comments"] = json!(
                history(&pr)?
                    .into_iter()
                    .filter(|e| matches!(e["kind"].as_str(), Some("Review" | "Comment")))
                    .collect::<Vec<_>>()
            );
        }
        web::output(json!({"body":pr}), None)
    }
    pub(super) fn preview(self) -> Result<()> {
        let (id, pr) = self.load()?;
        let p = &pr["item"];
        let result = get(
            "repositories.pulls.preview",
            json!({"repositoryId":id,"number":p["number"].to_string()}),
            json!({"head":p["head"],"base":p["base"],"revision":p["revision"]}),
        )?;
        same_revision(&pr, &result)?;
        ensure!(
            result["head"] == p["head"] && result["base"] == p["base"],
            "merge preview refers to another commit pair"
        );
        web::output(json!({"body":result}), None)
    }
    pub(super) fn checks(self, watch: bool, interval: u64, fail_fast: bool) -> Result<()> {
        let number = self.number;
        let (id, mut pr) = self.load()?;
        let (base, head) = (pr["item"]["base"].clone(), pr["item"]["head"].clone());
        loop {
            let p = &pr["item"];
            ensure!(
                p["base"] == base && p["head"] == head,
                "reviewed commits changed while watching"
            );
            let rows = latest_checks(p, history(&pr)?)?;
            let failed = rows.iter().any(|r| r["state"] == "Failure");
            let pending = rows.iter().any(|r| r["state"] == "Pending");
            if !watch || !pending || (failed && fail_fast) {
                web::output(
                    json!({"body":{"repositoryId":id,"number":number,"head":head,"base":base,"revision":p["revision"],"items":rows}}),
                    None,
                )?;
                ensure!(!rows.is_empty(), "no checks reported for this commit pair");
                ensure!(!failed, "one or more checks failed");
                if pending {
                    return Err(crate::cli::ChecksPending.into());
                }
                return Ok(());
            }
            eprintln!(
                "{} pending checks",
                rows.iter().filter(|r| r["state"] == "Pending").count()
            );
            thread::sleep(Duration::from_secs(interval));
            pr = current(&id, number)?;
        }
    }
    pub(super) fn diff(self, name_only: bool, path: Option<String>) -> Result<()> {
        let (id, pr) = self.load()?;
        let p = &pr["item"];
        let before = files(&id, &p["base"])?;
        let after = files(&id, &p["head"])?;
        if let Some(path) = path {
            let a = before.get(&path).context("path missing from base")?;
            let b = after.get(&path).context("path missing from head")?;
            let input = json!({"baseCommit":p["base"],"basePath":path,"targetCommit":p["head"],"targetPath":path});
            let result = get(
                "repositories.diff",
                json!({"repositoryId":id}),
                input.clone(),
            )?;
            ensure!(
                result["repositoryId"] == id
                    && result["input"] == input
                    && result["baseOid"] == a["oid"]
                    && result["targetOid"] == b["oid"],
                "diff does not match the selected files"
            );
            return web::output(json!({"body":result}), None);
        }
        let rows = changes(&before, &after);
        if name_only {
            for row in rows {
                println!("{}", row["path"].as_str().context("missing path")?);
            }
            return Ok(());
        }
        web::output(
            json!({"body":{"repositoryId":id,"number":p["number"],"revision":p["revision"],"head":p["head"],"base":p["base"],"items":rows}}),
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_are_specific_to_both_commits_and_keep_the_last_observation() {
        let check = |base: &str, head: &str, state: &str| json!({"kind":"Check","base":base,"head":head,"context":"test","state":state});
        let rows = latest_checks(
            &json!({"base":"a","head":"b"}),
            vec![
                check("a", "b", "Success"),
                check("a", "b", "Pending"),
                check("old", "b", "Failure"),
                check("a", "old", "Success"),
            ],
        )
        .unwrap();
        assert_eq!(rows, vec![check("a", "b", "Pending")]);
    }
    #[test]
    fn file_changes_include_additions_removals_and_modifications_in_order() {
        let file = |path: &str, oid: &str| (path.to_owned(), json!({"oid":oid}));
        let a = BTreeMap::from([file("z", "a"), file("b", "b"), file("c", "c")]);
        let b = BTreeMap::from([file("a", "d"), file("b", "e"), file("c", "c")]);
        let rows = changes(&a, &b);
        assert_eq!(
            rows.iter()
                .map(|r| r["status"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["added", "modified", "removed"]
        );
    }
}
