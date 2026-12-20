//! Linux wasm-git HTTPS provider v1 for scoped token sessions.
use super::{recv, send, token::Session};
use crate::{
    schema::{hash, hex, uuid},
    transfers::{self, MAX},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File},
    io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::PathBuf,
    time::Duration,
};

pub(super) struct Provider {
    path: PathBuf,
    listener: UnixListener,
    _lock: File,
    pub write: bool,
}
impl Drop for Provider {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
impl Provider {
    pub fn bind(hub: &str, write: bool) -> Result<Self> {
        let dir = if let Some(base) = env::var_os("XDG_RUNTIME_DIR") {
            PathBuf::from(base).join("wasm-git")
        } else {
            PathBuf::from(env::var_os("HOME").context("no runtime directory")?)
                .join(".local/state/wasm-git")
        };
        ensure!(dir.is_absolute(), "invalid provider directory");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
        let meta = dir.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == fs::metadata("/proc/self")?.uid()
                && meta.mode() & 0o077 == 0,
            "expected a private wasm-git directory"
        );
        let name = &hash(hub.as_bytes())[..24];
        let path = dir.join(name);
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{name}.lock")))?;
        lock.try_lock()
            .context("another provider is active for this Hub")?;
        if let Ok(m) = path.symlink_metadata() {
            ensure!(m.file_type().is_socket(), "unexpected provider path");
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            path,
            listener,
            _lock: lock,
            write,
        })
    }
    pub fn poll(&self, session: &Session, hub: &str) -> Result<bool> {
        let mut client = match self.listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        client.set_read_timeout(Some(Duration::from_secs(10)))?;
        client.set_write_timeout(Some(Duration::from_secs(10)))?;
        let req = recv(&mut client)?;
        let id = req["id"].as_str().context("missing request id")?;
        uuid(id)?;
        let mut reply = execute(session, hub, self.write, &req)
            .unwrap_or_else(|e| json!({"status":400,"error":format!("{e:#}")}));
        reply["id"] = json!(id);
        reply["version"] = json!(1);
        send(&mut client, &reply)?;
        Ok(true)
    }
}
fn execute(session: &Session, hub: &str, write: bool, req: &Value) -> Result<Value> {
    ensure!(
        req["version"] == 1 && req["origin"] == hub,
        "incorrect provider origin or version"
    );
    let op = req["operation"].as_str().unwrap_or("");
    match op {
        "advertise" | "fetch" => (),
        "push" => ensure!(write, "enable pushes with wh auth setup-git --write"),
        _ => bail!("unsupported provider request"),
    }
    let name = req["repository"].as_str().context("missing repository")?;
    ensure!(
        !name.is_empty() && !name.contains(['/', ':', '#', '?']),
        "expected a single repository identifier"
    );
    let read = |operation: &str, params: Value, query: Value| -> Result<Value> {
        Ok(session.request(
            &json!({"kind":"call","operation":operation,"input":{"params":params,"query":query}}),
        )?["body"]
            .take())
    };
    let meta = read("repositories.get", json!({"repositoryId":name}), json!({}))?;
    let id = meta["id"].as_str().context("no repository ID")?;
    uuid(id)?;
    ensure!(id == name || meta["urlId"] == name, "repository changed");
    let params = json!({"repositoryId":id});
    if op == "push" {
        let branch = req["branch"].as_str().context("missing branch")?;
        let expected = req
            .get("expectedCommit")
            .context("missing expected commit")?;
        let commit = req["commit"].as_str().context("missing commit")?;
        ensure!(
            meta["archived"] != true && req["repositoryId"] == id && hex(commit, 64),
            "unexpected push target"
        );
        let check = || -> Result<()> {
            let v = read(
                "repositories.submission-options.get",
                params.clone(),
                json!({}),
            )?;
            ensure!(
                v["canStartBundle"] == true
                    && v["repositoryId"] == id
                    && v["branch"] == branch
                    && &v["commit"] == expected,
                "destination has changed or is unavailable; fetch and review before retrying"
            );
            Ok(())
        };
        let bytes = STANDARD.decode(req["binary"].as_str().context("missing bundle")?)?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX && hash(&bytes) == req["sha256"],
            "invalid bundle"
        );
        check()?;
        if expected == commit {
            return Ok(
                json!({"status":200,"body":{"repository":name,"repositoryId":id,"branch":branch,"state":"unchanged","commit":commit}}),
            );
        }
        let file = transfers::upload(
            meta["projectId"].as_str().context("missing project")?,
            "part-1-program.wgb",
            "repository-pack-part",
            &bytes,
            |r| session.request(&r),
        )?;
        ensure!(
            file["workspaceId"] == meta["workspaceId"],
            "unexpected destination workspace"
        );
        check()?;
        let mut reply=session.request(&json!({"kind":"call","operation":"repositories.submit","write":true,
            "input":{"params":params,"body":{"kind":"bundle","fileIds":[file["id"]],"expectedCommit":expected,"sha256":req["sha256"],"size":bytes.len()}}}))?;
        let body = &mut reply["body"];
        ensure!(
            body["repositoryId"] == id
                && (body["state"] != "completed" || body["commit"] == commit),
            "unexpected submission result; check {} before retrying",
            body["operationId"]
        );
        body["repository"] = json!(name);
        body["branch"] = json!(branch);
        return Ok(reply);
    }
    let snapshot = read("repositories.snapshot", params.clone(), json!({}))?;
    let commit = &snapshot["commit"];
    ensure!(
        snapshot["repositoryId"] == id
            && snapshot["branch"].is_string()
            && snapshot.get("commit").is_some(),
        "invalid repository snapshot"
    );
    let mut reply = json!({"status":200,"body":{"repositoryId":id,"branch":snapshot["branch"],"commit":commit,"maxBundleBytes":MAX}});
    if op == "advertise" || commit.is_null() {
        return Ok(reply);
    }
    let mut bytes = Vec::new();
    let mut size = None;
    let mut digest = Value::Null;
    loop {
        let mut q = json!({"commit":commit,"offset":bytes.len()});
        if size.is_some() {
            q["expected"] = digest.clone()
        }
        let chunk = read("repositories.program-bundle.get", params.clone(), q)?;
        let n = chunk["size"].as_u64().context("missing bundle length")?;
        ensure!(
            n <= MAX as u64
                && size.is_none_or(|s| s == n && digest == chunk["sha256"])
                && chunk["offset"] == bytes.len()
                && chunk["repositoryId"] == id
                && &chunk["commit"] == commit,
            "bundle changed or exceeds 32 MiB"
        );
        for key in [
            "source_region",
            "storage_region",
            "execution_region",
            "delivery_destination",
        ] {
            ensure!(chunk[key] == meta[key], "unexpected region")
        }
        size = Some(n);
        digest = chunk["sha256"].clone();
        let data = STANDARD.decode(
            chunk["contentBase64"]
                .as_str()
                .context("missing bundle data")?,
        )?;
        ensure!(
            !data.is_empty() && bytes.len() + data.len() <= n as usize,
            "invalid bundle length"
        );
        bytes.extend_from_slice(&data);
        if bytes.len() == n as usize {
            break;
        }
    }
    ensure!(hash(&bytes) == digest, "bundle digest mismatch");
    reply["body"]["sha256"] = digest;
    reply["binary"] = json!(STANDARD.encode(bytes));
    Ok(reply)
}
