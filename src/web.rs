//! User commands authenticated by browser pairing or a scoped Hub token.
use crate::{
    agent,
    schema::{read, uuid},
    target::save,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::PathBuf,
};

#[derive(Subcommand)]
pub enum Auth {
    /// Sign in using a browser or a ROS Hub personal access token.
    ///
    /// Without a display, an interactive terminal prompts for a hidden token.
    /// For automation, set WH_HUB and WH_TOKEN for each command instead.
    /// Use WH_CA_FILE for a private HTTPS certificate authority.
    Login(Login),
    /// Verify a session or list local profiles.
    Status {
        #[arg(long,conflicts_with_all=["require_web","write","profile"])]
        all: bool,
        #[arg(long)]
        require_web: bool,
        #[arg(long)]
        hub: Option<String>,
        /// Match this HTTPS hostname, with an optional port.
        #[arg(long, conflicts_with="hub", value_parser=hostname)]
        hostname: Option<String>,
        /// Verify a saved account without switching the active profile.
        #[arg(long, short='u', visible_alias="user", conflicts_with_all=["write","require_web"])]
        profile: Option<String>,
        #[arg(long)]
        write: bool,
    },
    /// Switch to a saved account and Hub.
    Switch {
        /// Profile name. Omit to switch to the only other profile on this Hub.
        profile: Option<String>,
        #[arg(
            short = 'u',
            long,
            visible_alias = "profile",
            conflicts_with = "profile",
            value_name = "PROFILE"
        )]
        user: Option<String>,
        #[arg(long, value_parser=hostname)]
        hostname: Option<String>,
    },
    /// Renew a saved credential for the same account.
    Refresh {
        /// Renew this saved profile without changing the active one.
        #[arg(long, short = 'u', visible_alias = "user")]
        profile: Option<String>,
        #[arg(long, value_parser=hostname)]
        hostname: Option<String>,
        #[arg(short = 'c', long, conflicts_with = "with_token")]
        clipboard: bool,
        #[arg(long)]
        with_token: bool,
    },
    /// Enable the local wasm-git HTTPS provider. Write access is opt-in.
    #[cfg(target_os = "linux")]
    SetupGit {
        #[arg(long)]
        write: bool,
    },
    /// Disconnect an agent or delete a saved credential.
    Logout {
        #[arg(long, conflicts_with = "profile")]
        web: bool,
        #[arg(long, short = 'u', visible_alias = "user")]
        profile: Option<String>,
        #[arg(long, value_parser=hostname)]
        hostname: Option<String>,
    },
    /// Request an interactive, scope-specific verification on the website.
    Reauth {
        #[arg(long, value_enum)]
        scope: Scope,
        /// Project, organization or workspace UUID for that scope.
        #[arg(long)]
        id: Option<String>,
    },
}
#[derive(Args)]
pub struct Login {
    /// Canonical HTTPS origin, defaults to WH_HUB or configured Hub.
    #[arg(long)]
    pub hub: Option<String>,
    /// Hub hostname with an optional port. Always uses HTTPS.
    #[arg(long, conflicts_with="hub", value_parser=hostname)]
    pub hostname: Option<String>,
    /// Copy only the one-time pairing or device code to the clipboard.
    #[arg(short = 'c', long, conflicts_with = "with_token")]
    pub clipboard: bool,
    /// Open the browser for approval.
    #[arg(short='w',long,conflicts_with_all=["with_token","no_open","device"])]
    pub web: bool,
    /// Read a personal access token from standard input.
    #[arg(long,conflicts_with_all=["no_open","device"])]
    pub with_token: bool,
    /// Print a same-computer browser pairing URL.
    #[arg(long, conflicts_with = "device")]
    pub no_open: bool,
    /// Approve on another device with a one-time code.
    #[arg(long)]
    pub device: bool,
    /// Keep the temporary agent in this terminal.
    #[arg(long)]
    pub foreground: bool,
    /// Choose credential storage. File storage is plaintext, mode 0600.
    #[arg(long, value_enum)]
    pub store: Option<crate::accounts::Store>,
    /// Name a persistent profile. Defaults to system credential storage.
    #[arg(long)]
    pub profile: Option<String>,
}
fn hostname(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.contains(['/', '\\', '@', '#', '?'])
        || value.chars().any(char::is_whitespace)
    {
        return Err(
            "provide just the hostname and optional port, or use --hub for an HTTPS origin".into(),
        );
    }
    let url = url::Url::parse(&format!("https://{value}")).map_err(|_| "invalid hostname")?;
    Ok(url.origin().ascii_serialization())
}
#[derive(ValueEnum, Clone)]
pub enum Scope {
    AccountSecurity,
    ProjectAccess,
    OrganizationGovernance,
    WorkspaceGovernance,
    PlatformOperations,
}
impl Scope {
    fn body(self, id: Option<String>) -> Result<Value> {
        let mut body = json!({"purpose":self.to_possible_value().unwrap().get_name()});
        let key = match self {
            Self::ProjectAccess => "projectId",
            Self::OrganizationGovernance => "organizationId",
            Self::WorkspaceGovernance => "workspaceId",
            _ => {
                ensure!(id.is_none(), "this scope takes no --id");
                return Ok(body);
            }
        };
        let id = id.context("missing --id for this scope")?;
        uuid(&id)?;
        body[key] = json!(id);
        Ok(body)
    }
}
pub fn auth(cmd: Auth) -> Result<()> {
    use crate::accounts;
    let req = match cmd {
        Auth::Login(args) => return agent::credentials::login(args),
        Auth::Switch {
            profile,
            user,
            hostname,
        } => {
            agent::credentials::idle()?;
            return accounts::switch(profile.or(user).as_deref(), hostname.as_deref());
        }
        Auth::Refresh {
            profile,
            hostname,
            with_token,
            clipboard,
        } => {
            return agent::credentials::refresh(
                profile.as_deref(),
                hostname.as_deref(),
                with_token,
                clipboard,
            );
        }
        #[cfg(target_os = "linux")]
        Auth::SetupGit { write } => return agent::setup_git(write),
        Auth::Status {
            all: true,
            hub,
            hostname,
            ..
        } => return accounts::list(hub.or(hostname).as_deref()),
        Auth::Status {
            require_web,
            hub,
            hostname,
            profile,
            write,
            ..
        } => {
            let hub = hub.or(hostname);
            let value = if let Some(name) = profile {
                agent::credentials::profile_status(&name, hub.as_deref())?
            } else {
                exchange(json!({"kind":"status"}))?
            };
            let b = &value["body"];
            if let Some(expected) = hub {
                ensure!(
                    value["hub"] == expected || b["hub"] == expected,
                    "connected to a different Hub; select the correct profile"
                )
            }
            if require_web {
                ensure!(
                    value["hub"].is_string() && b["mode"] != "token",
                    "this operation requires a paired browser; disconnect the token agent or unset WH_TOKEN before --web"
                )
            }
            if write {
                ensure!(
                    b["write"] == true,
                    "connect with browser write requests enabled"
                )
            }
            return output(value, None);
        }
        Auth::Logout {
            web,
            profile,
            hostname,
        } => {
            if !web
                && (profile.is_some()
                    || (!agent::running()?
                        && (hostname.is_some() || accounts::active()?.is_some())))
            {
                agent::credentials::idle()?;
                return accounts::remove(profile.as_deref(), hostname.as_deref());
            }
            if web {
                let mut msg = json!({"kind":"signout","write":true});
                if let Some(hub) = hostname {
                    msg["hub"] = json!(hub);
                }
                msg
            } else if let Some(hub) = hostname {
                // An older agent must not silently ignore a scoped logout.
                json!({"kind":"logout_at","hub":hub})
            } else {
                json!({"kind":"logout"})
            }
        }
        Auth::Reauth { scope, id } => json!({"kind":"reauth","scope":scope.body(id)?}),
    };
    output(exchange(req)?, None)
}
#[derive(Args)]
pub struct Api {
    /// Follow cursor pagination for GET list endpoints.
    #[arg(long)]
    paginate: bool,
    /// Typed field such as params.projectId=UUID or body.draft=true.
    #[arg(short = 'F', long = "field")]
    fields: Vec<String>,
    /// Literal string field.
    #[arg(short = 'f', long = "raw-field")]
    raw_fields: Vec<String>,
    /// list [prefix], describe <endpoint>, or a Hub endpoint ID.
    #[arg(default_value = "list")]
    operation: String,
    name: Option<String>,
    /// A JSON object with params, query, headers, body. Use - for stdin.
    #[arg(long, short)]
    input: Option<PathBuf>,
    /// Raw request body for a binary endpoint.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Save a result to a new private file. Required for binary results.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Request a change. Browser sessions also require approval on the website.
    #[arg(long)]
    write: bool,
}
const MAX: usize = 32 * 1024 * 1024;
pub fn input(path: Option<PathBuf>) -> Result<Value> {
    let Some(path) = path else {
        return Ok(json!({}));
    };
    let bytes = if path.as_os_str() == "-" {
        let mut data = Vec::new();
        io::stdin().take((MAX + 1) as u64).read_to_end(&mut data)?;
        ensure!(data.len() <= MAX, "input too large");
        data
    } else {
        read(&path, MAX)?
    };
    let data: Value = serde_json::from_slice(&bytes).context("expected a JSON request")?;
    ensure!(
        data.as_object().is_some_and(|v| v
            .keys()
            .all(|k| matches!(k.as_str(), "params" | "query" | "headers" | "body"))),
        "expected an object with params, query, headers or body"
    );
    Ok(data)
}
pub fn api(cmd: Api) -> Result<()> {
    if let Some(path) = &cmd.output {
        ensure!(!path.try_exists()?, "output file already exists")
    }
    let req = match cmd.operation.as_str() {
        "describe" | "list" => {
            ensure!(
                !cmd.write
                    && cmd.file.is_none()
                    && cmd.input.is_none()
                    && !cmd.paginate
                    && cmd.fields.is_empty()
                    && cmd.raw_fields.is_empty(),
                "list and describe take no request input"
            );
            if cmd.operation == "describe" {
                ensure!(cmd.name.is_some(), "expected endpoint ID")
            }
            json!({"kind":cmd.operation,"operation":cmd.name.unwrap_or_default()})
        }
        op => {
            ensure!(cmd.name.is_none(), "use --input for parameters");
            let mut data = input(cmd.input)?;
            for (fields, raw) in [(cmd.fields, false), (cmd.raw_fields, true)] {
                for field in fields {
                    let (key, value) = field.split_once('=').context("expected key=value")?;
                    let (part, key) = key.split_once('.').unwrap_or(("body", key));
                    ensure!(
                        matches!(part, "params" | "query" | "headers" | "body") && !key.is_empty(),
                        "expected params, query, headers or body"
                    );
                    if data.get(part).is_none() {
                        data[part] = json!({});
                    }
                    let map = data[part]
                        .as_object_mut()
                        .context("field conflicts with non-object")?;
                    ensure!(!map.contains_key(key), "duplicate field");
                    map.insert(
                        key.into(),
                        if raw || part == "params" || part == "headers" {
                            json!(value)
                        } else {
                            serde_json::from_str(value).unwrap_or_else(|_| json!(value))
                        },
                    );
                }
            }
            let mut req = json!({"kind":"call","operation":op,"input":data,"write":cmd.write,"download":cmd.output.is_some()});
            if let Some(path) = cmd.file {
                ensure!(
                    cmd.write && req["input"].get("body").is_none(),
                    "--file requires --write and replaces body"
                );
                req["binary"] = json!(STANDARD.encode(read(&path, MAX)?));
            }
            req
        }
    };
    output(pages(req, cmd.paginate)?, cmd.output)
}
// A filtered log page may be empty even when there is more to read. The
// continuation points to the next entry itself, not to the last one returned.
#[derive(Default)]
struct LogPages {
    partial: bool,
    truncated: bool,
    bytes: usize,
}
impl LogPages {
    fn check(&mut self, input: &Value, page: &mut Value) -> Result<()> {
        let params = &input["params"];
        ensure!(
            page["projectId"].is_string()
                && page["runId"].is_string()
                && page["projectId"] == params["projectId"]
                && page["runId"] == params["runId"],
            "log scope changed"
        );
        let query = &input["query"];
        let start = query["offset"].as_u64().unwrap_or(0);
        let mut lower = start;
        for item in page["items"].as_array().context("missing log entries")? {
            let pos = item["offset"].as_u64().context("missing log offset")?;
            ensure!(
                pos >= lower && (query["stepId"].is_null() || item["stepId"] == query["stepId"]),
                "unexpected log entry"
            );
            lower = pos.checked_add(1).context("invalid log offset")?;
            self.bytes += item["text"].as_str().context("missing log text")?.len();
            ensure!(
                self.bytes <= 32 * 1024 * 1024,
                "log exceeds 32 MiB, narrow the filter"
            );
        }
        if !page["nextOffset"].is_null() {
            ensure!(
                page["nextOffset"]
                    .as_u64()
                    .is_some_and(|n| n > start && n >= lower),
                "invalid log continuation"
            );
        }
        match page["availability"].as_str() {
            Some("partial") => self.partial = true,
            Some("available") if self.partial => page["availability"] = json!("partial"),
            Some("available") => (),
            Some("unavailable") => anyhow::bail!("run logs unavailable"),
            _ => anyhow::bail!("missing log availability"),
        }
        self.truncated |= page["truncated"] == true;
        page["truncated"] = json!(self.truncated);
        Ok(())
    }
}
pub fn pages(request: Value, paginate: bool) -> Result<Value> {
    if !paginate {
        return exchange(request);
    }
    collect_pages(request, None, |_| Ok(()))
}

/// Apply a per-page filter before counting matches. Request only the remaining
/// capacity so that a continuation never skips unconsumed matching records.
pub fn collect_pages(
    mut request: Value,
    max: Option<usize>,
    mut filter: impl FnMut(&mut Value) -> Result<()>,
) -> Result<Value> {
    ensure!(
        request["write"] != true && request["binary"].is_null(),
        "pagination is for list reads only"
    );
    let meta = exchange(json!({"kind":"describe","operation":request["operation"]}))?;
    ensure!(meta["body"]["method"] == "GET", "pagination requires GET");
    let mut seen = std::collections::HashSet::new();
    let mut items = Vec::new();
    let mut logs = (request["operation"] == "execution.runs.logs").then(LogPages::default);
    loop {
        if let Some(n) = max {
            request["input"]["query"]["limit"] = json!((n - items.len()).min(100));
        }
        let mut response = exchange(request.clone())?;
        let body = &mut response["body"];
        if let Some(state) = &mut logs {
            state.check(&request["input"], body)?;
        }
        filter(body)?;
        let page = body
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .context("expected paginated items")?;
        items.append(page);
        ensure!(items.len() <= 100_000, "pagination exceeds 100000 items");
        let (key, next) = if logs.is_some() {
            (
                "offset",
                body.get("nextOffset").context("missing log continuation")?,
            )
        } else if body.get("nextCursor").is_some() {
            ("cursor", &body["nextCursor"])
        } else {
            (
                "after",
                body.get("next")
                    .context("unsupported pagination contract")?,
            )
        };
        ensure!(
            max.is_none_or(|n| items.len() <= n),
            "server exceeded requested limit"
        );
        if next.is_null() || max == Some(items.len()) {
            body["items"] = Value::Array(items);
            return Ok(response);
        }
        ensure!(next.is_string() || next.is_u64(), "unsupported cursor");
        let cursor = next
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| next.to_string());
        ensure!(
            !cursor.is_empty() && seen.len() < 1000 && seen.insert(cursor.to_owned()),
            "invalid pagination cursor"
        );
        ensure!(
            request["input"]["query"].is_null() || request["input"]["query"].is_object(),
            "invalid query"
        );
        request["input"]["query"][key] = next.clone();
    }
}
pub fn whoami() -> Result<()> {
    output(exchange(json!({"kind":"whoami"}))?, None)
}
pub fn exchange(req: Value) -> Result<Value> {
    if req["kind"] == "reauth" {
        eprintln!("Approve in ROS Hub, then follow the verification link in the approval tab.");
    } else if req["write"] == true {
        eprintln!("If paired with a browser, review the request in the ROS Hub approval tab.");
    }
    let reply = agent::request(req)?;
    if reply.get("error").is_some() || !matches!(reply["status"].as_u64(), Some(200..=299)) {
        let op = if reply["operationId"].is_null() {
            String::new()
        } else {
            format!(" (operation ID {})", reply["operationId"])
        };
        bail!("Hub {}: {}{op}", reply["status"], reply["error"])
    }
    Ok(reply)
}
pub fn binary(reply: &Value) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(
        reply["binary"]
            .as_str()
            .context("missing binary response")?,
    )?)
}
pub fn output(reply: Value, path: Option<PathBuf>) -> Result<()> {
    if !reply["operationId"].is_null() {
        eprintln!("Operation ID: {}", reply["operationId"])
    }
    if reply.get("binary").is_some() {
        return save(&path.context("use -o for binary data")?, &binary(&reply)?);
    }
    let mut value = reply["body"].clone();
    if value["connected"] == true && reply.get("hub").is_some() {
        value["hub"] = reply["hub"].clone();
        value["remainingSeconds"] = reply["remainingSeconds"].clone();
        value["idleTimeoutSeconds"] = reply["idleTimeoutSeconds"].clone();
    }
    let body = crate::cli::format(&value)?;
    if let Some(path) = path {
        save(&path, body.as_bytes())?
    } else {
        println!("{body}")
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scopes_have_exact_targets() {
        let id = "b816e5b9-855b-4cce-96b7-6825273ceeeb";
        assert_eq!(
            Scope::ProjectAccess.body(Some(id.into())).unwrap(),
            json!({"purpose":"project-access","projectId":id})
        );
        assert!(Scope::AccountSecurity.body(Some(id.into())).is_err());
        assert!(Scope::WorkspaceGovernance.body(None).is_err());
        assert!(
            Scope::OrganizationGovernance
                .body(Some("not-a-uuid".into()))
                .is_err()
        );
    }
}
