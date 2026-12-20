//! Map the standalone wasm-git HTTPS provider protocol to the paired Hub.
//! The client cannot choose a different site, principal, API route or verb.
use crate::schema::hash;
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};

pub fn socket_name(origin: &str) -> String {
    hash(origin.as_bytes())[..24].to_string()
}

pub fn command(mut request: Value, origin: &str, principal: &str) -> Result<Value> {
    ensure!(
        request["version"] == 1 && request["origin"] == origin,
        "wrong HTTPS provider version or origin"
    );
    let mut command = json!({"id":request["id"],"hub":origin,"input":{"body":{"repository":request["repository"]}}});
    match request["operation"].as_str() {
        Some("advertise" | "fetch") => {
            command["kind"] = json!("repository.read");
            command["write"] = json!(false);
            command["input"]["body"]["fetch"] = json!(request["operation"] == "fetch");
        }
        Some("push") => {
            ensure!(
                request.get("expectedCommit").is_some(),
                "missing expected branch tip"
            );
            command["kind"] = json!("repository.push");
            command["write"] = json!(true);
            command["binary"] = request["binary"].take();
            let body = &mut command["input"]["body"];
            body["principal"] = json!(principal);
            body["commit"] = request["commit"].take();
            body["sha256"] = request["sha256"].take();
            body["target"] = json!({"repositoryId":request["repositoryId"],"branch":request["branch"],"expectedCommit":request["expectedCommit"]});
        }
        _ => bail!("unsupported HTTPS provider operation"),
    }
    Ok(command)
}

pub fn response(mut result: Value) -> Value {
    let mut output = json!({"version":1});
    for key in ["id", "status", "body", "error", "binary", "operationId"] {
        if let Some(value) = result.get_mut(key) {
            output[key] = value.take();
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_is_origin_scoped_and_does_not_forward_arbitrary_commands() {
        let origin = "https://hub.example";
        let request = json!({"version":1,"operation":"fetch","repository":"program","kind":"logout","origin":origin});
        assert!(command(request.clone(), "https://other.example", "alice").is_err());
        let read = command(request, origin, "alice").unwrap();
        assert_eq!(read["kind"], "repository.read");
        assert_eq!(read["write"], false);
        assert!(
            command(
                json!({"version":1,"origin":origin,"operation":"call"}),
                origin,
                "alice"
            )
            .is_err()
        );
        let reply = response(json!({"id":"123","principal":"alice","hub":origin,"status":200}));
        assert_eq!(reply, json!({"id":"123","version":1,"status":200}));
    }
}
