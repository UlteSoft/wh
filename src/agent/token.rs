//! Headless login. A personal token is bound to one HTTPS origin and is never
//! sent over the local request socket or written to the runtime directory.
use super::safe_origin;
#[cfg(target_os = "linux")]
use super::{Bound, IDLE, SESSION, provider, recv, send};
use crate::{
    network,
    schema::{new_id, uuid},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
};
#[cfg(target_os = "linux")]
use std::{
    thread,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use ureq::http::Request;
use url::Url;

const MAX: u64 = 32 * 1024 * 1024;
const CURRENT: &str = "/v1/identity/personal-token";

fn check(secret: &str) -> Result<()> {
    ensure!(
        secret.len() == 43
            && !secret.starts_with("wrt_")
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
        "expected one ROS Hub personal access token without a Bearer prefix"
    );
    Ok(())
}

pub(super) fn read_token(hub: &str) -> Result<String> {
    let secret = if io::stdin().is_terminal() {
        rpassword::prompt_password(format!("Personal access token for {hub} (hidden): "))?
    } else {
        let mut input = String::new();
        io::stdin().take(46).read_to_string(&mut input)?;
        let line = input.strip_suffix('\n').unwrap_or(&input);
        line.strip_suffix('\r').unwrap_or(line).to_owned()
    };
    check(&secret)?;
    Ok(secret)
}

pub(super) fn environment() -> Result<Option<Session>> {
    if env::var_os("WH_TOKEN").is_none() {
        return Ok(None);
    }
    let hub = env::var("WH_HUB").context("set WH_HUB to the HTTPS origin for WH_TOKEN")?;
    let secret = env::var("WH_TOKEN").map_err(|_| anyhow::anyhow!("invalid WH_TOKEN"))?;
    Ok(Some(Session::new(&hub, secret)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Current {
    version: u8,
    principal_id: String,
    expires_at: String,
    scopes: Vec<Value>,
    endpoints: Vec<Endpoint>,
}

#[derive(Deserialize, serde::Serialize)]
struct Endpoint {
    id: String,
    method: String,
    path: String,
    headers: Vec<String>,
    binary: bool,
    #[serde(
        default,
        rename = "readOnly",
        skip_serializing_if = "std::ops::Not::not"
    )]
    read_only: bool,
}

pub(super) struct Session {
    expected: Option<String>,
    hub: String,
    secret: String,
    agent: ureq::Agent,
}

impl Session {
    pub(super) fn new(hub: &str, secret: String) -> Result<Self> {
        safe_origin(hub)?;
        check(&secret)?;
        let ca = env::var_os("WH_CA_FILE").map(PathBuf::from);
        Ok(Self {
            hub: hub.into(),
            expected: None,
            secret,
            agent: network::agent(ca.as_deref())?,
        })
    }

    pub(super) fn saved(hub: &str, secret: String, principal: String) -> Result<Self> {
        let mut session = Self::new(hub, secret)?;
        session.expected = Some(principal);
        Ok(session)
    }
    pub(super) fn identity(&self) -> Result<(String, String)> {
        let info = self.current()?;
        Ok((info.principal_id, info.expires_at))
    }
    #[cfg(target_os = "linux")]
    pub(super) fn into_parts(self) -> (String, String) {
        (self.hub, self.secret)
    }
    fn current(&self) -> Result<Current> {
        let mut response = self
            .agent
            .get(format!("{}{CURRENT}", self.hub))
            .header("Authorization", format!("Bearer {}", self.secret))
            .call()
            .map_err(http_error)?;
        ensure!(response.status() == 200, "unexpected Hub login response");
        let raw = response
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()?;
        let current: Current = serde_json::from_slice(&raw)
            .map_err(|_| anyhow::anyhow!("invalid Hub token response"))?;
        uuid(&current.principal_id)?;
        ensure!(
            self.expected
                .as_ref()
                .is_none_or(|id| id == &current.principal_id),
            "saved identity changed"
        );
        ensure!(
            current.version == 1
                && !current.scopes.is_empty()
                && OffsetDateTime::parse(&current.expires_at, &Rfc3339)?
                    > OffsetDateTime::now_utc(),
            "invalid or expired personal access token"
        );
        Ok(current)
    }

    pub(super) fn verify(&self, hub: &str) -> Result<OffsetDateTime> {
        ensure!(self.hub == hub, "--hub differs from WH_HUB");
        let current = self.current()?;
        println!(
            "Connected to {hub} as {} (personal access token)",
            current.principal_id
        );
        io::stdout().flush()?;
        Ok(OffsetDateTime::parse(&current.expires_at, &Rfc3339)?)
    }

    pub(super) fn request(&self, req: &Value) -> Result<Value> {
        ensure!(
            req.get("hub").is_none(),
            "this command requires a paired browser"
        );
        let kind = req["kind"].as_str().unwrap_or("");
        ensure!(
            kind != "logout",
            "unset WH_TOKEN to stop using the environment token"
        );
        ensure!(
            matches!(kind, "status" | "whoami" | "call" | "list" | "describe"),
            "this command requires a paired browser"
        );
        let current = self.current()?;
        let op = req["operation"].as_str().unwrap_or("");
        // These public v1 reads are anonymous. Never attach a bearer credential
        // to the public catalog or use a public search for a private query.
        let public = match op {
            "resources.catalog.list" => Some("/v1/public/resources"),
            "resources.catalog.get" => Some("/v1/public/resources/:resourceId"),
            "search.query" if kind == "describe" || req["input"]["query"]["scope"] == "public" => {
                Some("/v1/search")
            }
            _ => None,
        };
        if let Some(path) = public.filter(|_| matches!(kind, "call" | "describe")) {
            let endpoint = Endpoint {
                id: op.into(),
                method: "GET".into(),
                path: path.into(),
                headers: vec![],
                binary: false,
                read_only: false,
            };
            if kind == "describe" {
                return Ok(json!({"status":200,"body":endpoint}));
            }
            return self.call(&endpoint, req, false);
        }
        let body = match kind {
            "status" => json!({"connected":true,"mode":"token","hub":self.hub,
                "principal":current.principal_id,"sessionExpiresAt":current.expires_at,
                "endpoints":current.endpoints.len(),"repositoryHttps":false}),
            "list" => json!(
                current
                    .endpoints
                    .iter()
                    .filter(|e| e.id.starts_with(op))
                    .map(|e| json!({"id":e.id,"method":e.method,"write":e.method!="GET"&&!e.read_only}))
                    .collect::<Vec<_>>()
            ),
            "whoami" => json!({"principal":{"id":current.principal_id},
                "expiresAt":current.expires_at,"scopes":current.scopes}),
            _ => {
                let endpoint = current
                    .endpoints
                    .iter()
                    .find(|e| e.id == op)
                    .context("operation unavailable for this personal access token")?;
                if kind == "call" {
                    return self.call(endpoint, req,true);
                }
                json!(endpoint)
            }
        };
        Ok(json!({"status":200,"body":body}))
    }

    fn call(&self, endpoint: &Endpoint, req: &Value, authenticated: bool) -> Result<Value> {
        let input = &req["input"];
        let write = endpoint.method != "GET" && !endpoint.read_only;
        ensure!(!write || req["write"] == true, "changes require --write");
        let url = endpoint.url(&self.hub, input)?;
        let mut request = Request::builder()
            .method(endpoint.method.as_str())
            .uri(url.as_str());
        if authenticated {
            request = request.header("Authorization", format!("Bearer {}", self.secret));
        }
        let mut operation_id = None;
        if let Some(values) = input.get("headers") {
            for (name, value) in values.as_object().context("expected a headers object")? {
                ensure!(
                    endpoint.headers.contains(name)
                        && (name.starts_with("x-hub-")
                            || matches!(
                                name.as_str(),
                                "range" | "if-range" | "if-match" | "if-none-match"
                            )),
                    "unexpected business header"
                );
                let value = value.as_str().context("expected a string header")?;
                if name == "x-hub-operation-id" {
                    uuid(value)?;
                    operation_id = Some(value.to_owned());
                }
                request = request.header(name, value);
            }
        }
        if operation_id.is_none() && endpoint.headers.iter().any(|h| h == "x-hub-operation-id") {
            let id = new_id()?;
            request = request.header("x-hub-operation-id", &id);
            operation_id = Some(id);
        }
        let data = if endpoint.binary {
            request = request.header("content-type", "application/octet-stream");
            STANDARD.decode(
                req["binary"]
                    .as_str()
                    .context("use --file for this endpoint")?,
            )?
        } else {
            ensure!(req.get("binary").is_none(), "unexpected --file");
            if let Some(body) = input.get("body") {
                ensure!(endpoint.method != "GET", "unexpected GET body");
                request = request.header("content-type", "application/json");
                serde_json::to_vec(body)?
            } else {
                Vec::new()
            }
        };
        let mut response = self
            .agent
            .run(request.body(data.as_slice())?)
            .map_err(http_error)
            .with_context(|| {
                operation_id
                    .as_ref()
                    .map_or("Hub call failed".into(), |id| {
                        format!("check operation {id} before retrying")
                    })
            })?;
        let status = response.status();
        ensure!(status.is_success(), "unexpected Hub response");
        let binary = response
            .headers()
            .get("content-type")
            .is_some_and(|v| v.as_bytes().starts_with(b"application/octet-stream"));
        let content_range = response
            .headers()
            .get("content-range")
            .map(|h| h.to_str())
            .transpose()?
            .map(str::to_owned);
        let data = response.body_mut().with_config().limit(MAX).read_to_vec()?;
        let mut reply = json!({"status":status.as_u16(),"operationId":operation_id});
        if binary {
            if let Some(range) = content_range {
                reply["headers"] = json!({"content-range":range});
            }
            reply["binary"] = json!(STANDARD.encode(data));
        } else if !data.is_empty() {
            reply["body"] = serde_json::from_slice(&data).context("expected JSON from Hub")?;
        }
        Ok(reply)
    }
}

fn http_error(error: ureq::Error) -> anyhow::Error {
    match error {
        ureq::Error::StatusCode(code) => anyhow::Error::new(error).context(if code == 401 {
            "Hub rejected the personal access token".to_owned()
        } else {
            format!("Hub returned HTTP {code}")
        }),
        _ => anyhow::anyhow!("HTTPS request failed; check connectivity and the Hub CA"),
    }
}

impl Endpoint {
    fn url(&self, hub: &str, input: &Value) -> Result<Url> {
        ensure!(
            self.path.starts_with("/v1/") && !self.path.starts_with("/v1/internal/"),
            "expected a public Hub route"
        );
        let mut url = Url::parse(hub)?;
        let mut params = input.get("params").cloned().unwrap_or(json!({}));
        let params = params.as_object_mut().context("expected a params object")?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid origin"))?;
            for segment in self.path[1..].split('/') {
                let param;
                let value = if let Some(key) = segment.strip_prefix(':') {
                    param = params.remove(key).context("missing path parameter")?;
                    param.as_str().context("expected a string path parameter")?
                } else {
                    segment
                };
                ensure!(
                    !matches!(value, "" | "." | "..") && !value.contains(['/', '\\']),
                    "invalid path segment"
                );
                path.push(value);
            }
        }
        ensure!(params.is_empty(), "unknown path parameter");
        if let Some(query) = input.get("query") {
            for (key, value) in query.as_object().context("expected a query object")? {
                let value = match value {
                    Value::Bool(_) | Value::Number(_) => value.to_string(),
                    Value::String(s) => s.clone(),
                    _ => bail!("expected scalar query values"),
                };
                url.query_pairs_mut().append_pair(key, &value);
            }
        }
        Ok(url)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn serve(hub: &str, secret: String) -> Result<()> {
    let bound = Bound::open()?;
    let session = Session::new(hub, secret)?;
    let expires = session.verify(hub)?;
    let end = Instant::now()
        + SESSION.min(
            (expires - OffsetDateTime::now_utc())
                .try_into()
                .unwrap_or_default(),
        );
    let mut git: Option<provider::Provider> = None;
    let mut last = Instant::now();
    while Instant::now() < end && last.elapsed() < IDLE && OffsetDateTime::now_utc() < expires {
        let mut client = match bound.token_listener().accept() {
            Ok((client, _)) => client,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(provider) = &git {
                    if provider.poll(&session, hub).unwrap_or(false) {
                        last = Instant::now();
                        continue;
                    }
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.set_write_timeout(Some(Duration::from_secs(10)))?;
        let req = recv(&mut client)?;
        let id = req["id"].as_str().context("missing request ID")?;
        uuid(id)?;
        if super::wrong_logout_hub(&mut client, &req, hub)? {
            continue;
        }
        if matches!(req["kind"].as_str(), Some("logout" | "logout_at")) {
            drop(git);
            drop(bound);
            send(
                &mut client,
                &json!({"id":id,"status":200,"body":{"connected":false}}),
            )?;
            return Ok(());
        }
        let result = if req["kind"] == "setup_git" {
            (|| -> Result<Value> {
                session.identity()?;
                let write = req["write"] == true;
                if let Some(provider) = &mut git {
                    provider.write = write
                } else {
                    git = Some(provider::Provider::bind(hub, write)?)
                }
                Ok(json!({"status":200,"body":{"hub":hub,"write":write}}))
            })()
        } else {
            session.request(&req)
        };
        let mut reply = match result {
            Ok(reply) => reply,
            Err(error) => {
                let status = match error.downcast_ref::<ureq::Error>() {
                    Some(ureq::Error::StatusCode(code)) => *code,
                    _ => 400,
                };
                json!({"status":status,"error":format!("{error:#}")})
            }
        };
        reply["id"] = json!(id);
        if req["kind"] == "status" && reply["status"] == 200 {
            if let Some(provider) = &git {
                reply["body"]["repositoryHttps"] = json!(1);
                reply["body"]["write"] = json!(provider.write);
            }
            reply["body"]["remainingSeconds"] =
                json!(end.saturating_duration_since(Instant::now()).as_secs());
            reply["body"]["idleTimeoutSeconds"] = json!(IDLE.as_secs());
        }
        send(&mut client, &reply)?;
        last = Instant::now();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn api_paths_stay_on_the_authenticated_hub() {
        let hub = "https://hub.example:9443";
        let mut e = Endpoint {
            id: "repositories.get".into(),
            method: "GET".into(),
            path: "/v1/repositories/repositories/:repositoryId".into(),
            headers: vec![],
            binary: false,
            read_only: false,
        };
        let input = json!({"params":{"repositoryId":"robot"},"query":{"ref":"#branch&other"}});
        assert_eq!(
            e.url(hub, &input).unwrap().as_str(),
            "https://hub.example:9443/v1/repositories/repositories/robot?ref=%23branch%26other"
        );
        for bad in ["", ".", "..", "//outside.example/test", "a/b"] {
            assert!(e.url(hub, &json!({"params":{"repositoryId":bad}})).is_err());
        }
        for path in [
            "/v1/internal/test",
            "//other.example",
            "https://other.example",
        ] {
            e.path = path.into();
            assert!(e.url(hub, &json!({})).is_err());
        }
    }
}
