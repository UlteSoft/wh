//! Shared CLI presentation. Aliases are argument vectors, never shell scripts.
use crate::accounts;
use anyhow::{Context, Result, ensure};
use clap::{Args, CommandFactory, Subcommand};
use serde_json::{Map, Value};
use std::{
    process::{Command, Stdio},
    sync::OnceLock,
};

#[derive(Args, Default)]
pub struct Format {
    /// Select comma-separated fields of each result.
    #[arg(long, global = true, value_name = "FIELDS")]
    json: Option<String>,
    /// Apply a local jq filter to the result.
    #[arg(long, global = true, conflicts_with = "table")]
    jq: Option<String>,
    /// Display records as a tab-separated table.
    #[arg(long, global = true)]
    table: bool,
}
static FORMAT: OnceLock<Format> = OnceLock::new();
pub fn use_format(f: Format) -> Result<()> {
    if let Some(names) = &f.json {
        ensure!(names.split(',').all(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')),"invalid --json field list")
    }
    FORMAT.set(f).ok().context("output already configured")
}
fn records(v: &Value) -> &Value {
    v.get("items").filter(|v| v.is_array()).unwrap_or(v)
}
fn select(v: &Value, fields: &str) -> Result<Value> {
    let pick = |row: &Value| -> Result<Value> {
        let mut out = Map::new();
        for field in fields.split(',') {
            out.insert(
                field.into(),
                row.get(field)
                    .with_context(|| format!("unknown output field {field}"))?
                    .clone(),
            );
        }
        Ok(Value::Object(out))
    };
    match records(v) {
        Value::Array(rows) => Ok(Value::Array(rows.iter().map(pick).collect::<Result<_>>()?)),
        item => pick(item),
    }
}
pub fn format(value: &Value) -> Result<String> {
    let default = Format::default();
    let options = FORMAT.get().unwrap_or(&default);
    let filtered;
    let v = if let Some(fields) = &options.json {
        filtered = select(value, fields)?;
        &filtered
    } else {
        value
    };
    if let Some(filter) = &options.jq {
        // Use a seekable private file so filters with large output cannot block the writer.
        use std::io::Seek;
        let mut input = tempfile::tempfile()?;
        serde_json::to_writer(&mut input, v)?;
        input.rewind()?;
        let out = Command::new("jq")
            .env_remove("WH_TOKEN")
            .args(["-r", "--", filter])
            .stdin(input)
            .stderr(Stdio::inherit())
            .output()
            .context("install jq to use --jq")?;
        ensure!(out.status.success(), "jq failed");
        return Ok(String::from_utf8(out.stdout)?
            .trim_end_matches('\n')
            .to_owned());
    }
    if options.table {
        let rows = match records(v) {
            Value::Array(a) => a.as_slice(),
            row => std::slice::from_ref(row),
        };
        if rows.is_empty() {
            return Ok(String::new());
        }
        let keys: Vec<_> = if let Some(fields) = &options.json {
            fields.split(',').collect()
        } else {
            rows[0]
                .as_object()
                .context("expected records")?
                .keys()
                .map(String::as_str)
                .collect()
        };
        let mut out = keys.join("\t");
        for row in rows {
            out.push(char::from(10));
            out.push_str(
                &keys
                    .iter()
                    .map(|k| match &row[k] {
                        Value::Null => String::new(),
                        Value::String(s) => s
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .collect(),
                        v => v.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("\t"),
            )
        }
        return Ok(out);
    }
    Ok(serde_json::to_string_pretty(v)?)
}
pub fn exit_code(e: &anyhow::Error) -> u8 {
    let text = format!("{e:#}");
    if matches!(
        e.downcast_ref::<ureq::Error>(),
        Some(ureq::Error::StatusCode(401))
    ) || [
        "no browser connection",
        "Hub 401",
        "run wh auth login",
        "no active saved profile",
        "requires a paired browser",
        "token expired",
    ]
    .iter()
    .any(|s| text.contains(s))
    {
        4
    } else {
        1
    }
}
pub fn reserved(name: &str) -> bool {
    name == "help" || crate::Cli::command().find_subcommand(name).is_some()
}
pub fn open_url(url: &str) -> Result<()> {
    let mut c = if let Some(cmd) = std::env::var_os("WH_BROWSER").filter(|s| !s.is_empty()) {
        Command::new(cmd)
    } else {
        #[cfg(target_os = "macos")]
        let c = Command::new("open");
        #[cfg(windows)]
        let c = {
            let mut c = Command::new("rundll32.exe");
            c.arg("url.dll,FileProtocolHandler");
            c
        };
        #[cfg(target_os = "linux")]
        let c = Command::new("xdg-open");
        c
    };
    c.env_remove("WH_TOKEN")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .context("open the printed URL or use --device")?;
    Ok(())
}
#[derive(Args)]
pub struct Config {
    #[arg(value_parser=["list","get","set","unset","delete"])]
    action: String,
    name: Option<String>,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    values: Vec<String>,
}
#[derive(Subcommand)]
pub enum Tools {
    /// Manage default hub, organization, workspace, project and repo.
    Config(Config),
    /// Manage command aliases (argument vectors).
    Alias(Config),
    /// Generate shell completions.
    Completion {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}
pub fn dispatch(cmd: Tools) -> Result<()> {
    use Tools::*;
    match cmd {
        Config(c) => accounts::configure(false, &c.action, c.name, c.values),
        Alias(c) => accounts::configure(true, &c.action, c.name, c.values),
        Completion { shell } => {
            clap_complete::generate(
                shell,
                &mut crate::Cli::command(),
                "wh",
                &mut std::io::stdout(),
            );
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cli_valid() {
        crate::Cli::command().debug_assert();
    }
    #[test]
    fn selection() {
        let input = serde_json::json!({"items":[{"id":1,"extra":2}]});
        assert_eq!(select(&input, "id").unwrap(), serde_json::json!([{"id":1}]));
        assert!(select(&input, "missing").is_err());
    }
}
