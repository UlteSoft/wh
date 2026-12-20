//! Check scope, version, ranges and digest before accepting file bytes.
use crate::schema::{hash, uuid};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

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
