//! Check scope, version, ranges and digest before accepting file bytes.
use crate::{
    schema::{hash, uuid},
    web,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Write, path::Path};

const PART: usize = 8 * 1024 * 1024;
pub const MAX: usize = 4 * PART;
pub fn upload(
    project: &str,
    name: &str,
    kind: &str,
    bytes: &[u8],
    send: impl Fn(Value) -> Result<Value>,
) -> Result<Value> {
    uuid(project)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX,
        "expected 1 byte to 32 MiB"
    );
    let digest = hash(bytes);
    let parts: Vec<_> = bytes
        .chunks(PART)
        .map(|p| json!({"size":p.len(),"sha256":hash(p)}))
        .collect();
    let request = |op: &str,
                   params: Value,
                   body: Option<Value>,
                   binary: Option<&[u8]>|
     -> Result<Value> {
        let mut r = json!({"kind":"call","operation":format!("artifacts.uploads.{op}"),"input":{"params":params},"write":true});
        if let Some(b) = body {
            r["input"]["body"] = b
        }
        if let Some(b) = binary {
            r["binary"] = json!(STANDARD.encode(b))
        }
        let mut reply = send(r)?;
        let status = &reply["status"];
        ensure!(
            *status == 200 || *status == 201,
            "check upload operation {} in Hub before retrying",
            reply["operationId"]
        );
        let v = reply["body"].take();
        ensure!(
            v["projectId"] == project
                && v["size"] == bytes.len()
                && v["sha256"] == digest
                && v["kind"] == kind
                && v["name"] == name,
            "upload receipt mismatch"
        );
        Ok(v)
    };
    let mut upload = request(
        "create",
        json!({"projectId":project}),
        Some(json!({"name":name,"size":bytes.len(),"sha256":digest,"kind":kind,"parts":parts})),
        None,
    )?;
    let id = upload["id"]
        .as_str()
        .context("missing upload id")?
        .to_owned();
    uuid(&id)?;
    let workspace = upload["workspaceId"].clone();
    let check = |v: &Value| -> Result<()> {
        ensure!(
            v["id"] == id
                && v["workspaceId"] == workspace
                && v["parts"] == json!(parts)
                && v["revision"].is_u64(),
            "upload changed"
        );
        Ok(())
    };
    check(&upload)?;
    for (i, b) in bytes.chunks(PART).enumerate() {
        ensure!(upload["state"] == "receiving", "check upload {id} in Hub");
        upload = request(
            "put-part",
            json!({"uploadId":id,"partNumber":i.to_string()}),
            None,
            Some(b),
        )?;
        check(&upload)?;
    }
    let params = json!({"uploadId":id});
    upload = request(
        "complete",
        params.clone(),
        Some(json!({"expectedRevision":upload["revision"]})),
        None,
    )?;
    check(&upload)?;
    ensure!(
        upload["state"] == "staged" && upload["scan"]["state"] == "clean",
        "upload {id} requires review in Hub"
    );
    let file = request(
        "accept",
        params,
        Some(json!({"expectedRevision":upload["revision"]})),
        None,
    )?;
    ensure!(
        file["uploadId"] == id && file["workspaceId"] == workspace,
        "incorrect registration"
    );
    uuid(file["id"].as_str().context("missing registered file id")?)?;
    Ok(file)
}
pub fn download(
    resource: &str,
    release: &str,
    project: &str,
    path: &Path,
    resume: bool,
) -> Result<()> {
    uuid(resource)?;
    uuid(release)?;
    uuid(project)?;
    ensure!(!path.try_exists()?, "output exists");
    let input = json!({"params":{"resourceId":resource,"releaseId":release},"query":{"targetProjectId":project}});
    let meta = web::exchange(
        json!({"kind":"call","operation":"artifacts.release-file.manifest","input":input}),
    )?;
    let file = &meta["body"];
    ensure!(
        file["resourceId"] == resource && file["releaseId"] == release,
        "release changed"
    );
    let n = file["bytes"].as_u64().context("missing size")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut digest = Sha256::new();
    let cache = if resume {
        let dir = crate::accounts::directory("downloads")?;
        let path = dir.join(hash(&serde_json::to_vec(file)?));
        let mut options = std::fs::File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.create(true).read(true).append(true).open(&path)?;
        f.try_lock().context("another download is in progress")?;
        let len = f.metadata()?.len();
        ensure!(len <= n, "partial file exceeds manifest size");
        let stored = if len == n {
            len
        } else {
            len / PART as u64 * PART as u64
        };
        f.set_len(stored)?;
        std::io::copy(&mut f, &mut tmp)?;
        use std::io::Seek;
        tmp.rewind()?;
        std::io::copy(&mut tmp, &mut digest)?;
        Some((path, f))
    } else {
        None
    };
    let mut cache = cache;
    let offset = tmp.as_file().metadata()?.len();
    for first in (offset..n).step_by(PART) {
        let last = first.saturating_add(PART as u64).min(n) - 1;
        let mut query = input.clone();
        query["headers"] = json!({"range":format!("bytes={first}-{last}")});
        let r = web::exchange(
            json!({"kind":"call","operation":"artifacts.release-file.range","input":query,"download":true}),
        )?;
        ensure!(
            r["status"] == 206
                && r["headers"]["content-range"] == format!("bytes {first}-{last}/{n}"),
            "incorrect content range"
        );
        let data = web::binary(&r)?;
        ensure!(
            data.len() as u64 == last - first + 1,
            "incorrect range length"
        );
        digest.update(&data);
        tmp.write_all(&data)?;
        if let Some((_, f)) = &mut cache {
            f.write_all(&data)?;
            f.sync_data()?;
        }
    }
    if let Some((path, f)) = cache {
        drop(f);
        std::fs::remove_file(path)?;
    }
    ensure!(
        file["sha256"] == format!("{:x}", digest.finalize()),
        "release digest mismatch"
    );
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .context("cannot save download")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn bundle(
    meta: &Value,
    commit: &Value,
    read: impl Fn(&str, Value, Value) -> Result<Value>,
) -> Result<Vec<u8>> {
    let id = meta["id"].as_str().context("missing repository id")?;
    let params = json!({"repositoryId":id});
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
    Ok(bytes)
}
