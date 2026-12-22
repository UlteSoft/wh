//! Published requests are upper bounds. Lower only operations that the native
//! profile can enforce without broadening their scope.
use crate::{bundle::Bundle, schema::Handoff};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use wasmparser::{Parser, Payload};

pub const WASI: &str = "wasi_snapshot_preview1";

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema: String,
    module: String,
    interfaces: Vec<Interface>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Interface {
    interface: String,
    availability: String,
    operations: Vec<Operation>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Operation {
    operation: String,
    resources: Vec<Value>,
}

const ROS: &str = "uwvm_ros_v2";
const STATE: &str = "uwvm_ros_v2.platform_extension.robot_state.v1";
pub fn host(namespace: &str) -> bool {
    matches!(namespace, WASI | ROS | STATE)
}
const IPC: [&str; 5] = [
    "capability.open",
    "driver.connect",
    "driver.submit",
    "driver.result",
    "driver.disconnect",
];

fn native_op(ns: &str, name: &str) -> Result<Option<String>> {
    let op = match (ns, name) {
        (ROS, op) if IPC.contains(&op) || matches!(op, "clock.create" | "clock.read") => op,
        (STATE, "feedback.submit") => "driver.submit",
        (STATE, "feedback.take") => "driver.result",
        (STATE, "version" | "profile") => return Ok(None),
        (STATE, "wire.encode" | "wire.decode") => "robot_state.codec",
        _ => bail!("unsupported native import {ns}.{name}"),
    };
    Ok(Some(op.to_owned()))
}

impl Request {
    pub fn matches(&self, name: &str) -> bool {
        self.schema == "wros.module-permissions.v1" && self.module == name
    }
    fn calls(&self) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
        let mut seen = BTreeSet::new();
        let mut fields = BTreeSet::new();
        let mut native = BTreeSet::new();
        for api in &self.interfaces {
            ensure!(
                seen.insert(&api.interface),
                "duplicate interface declaration for {}",
                self.module
            );
            if api.availability == "unavailable" && api.operations.is_empty() {
                continue;
            }
            ensure!(
                matches!(api.interface.as_str(), "wasi" | "robot_state")
                    && api.availability == "callable"
                    && !api.operations.is_empty(),
                "unsupported or ambiguous permission for module {}",
                self.module
            );
            for op in &api.operations {
                ensure!(
                    op.resources.is_empty(),
                    "resource limits cannot be enforced by this profile"
                );
                let set = if api.interface == "wasi" {
                    &mut fields
                } else {
                    &mut native
                };
                ensure!(set.insert(op.operation.clone()), "duplicate operation");
            }
        }
        Ok((fields, native))
    }
}

#[derive(Default, Debug)]
pub struct Decisions(BTreeMap<String, bool>);

fn grant(name: &str) -> Result<&'static str> {
    Ok(match name {
        "sched_yield" => "sched-yield",
        "args_get" | "args_sizes_get" => "args",
        "environ_get" | "environ_sizes_get" => "environ",
        "random_get" => "random",
        "proc_exit" => "proc-exit",
        _ => bail!("unsupported WASI operation"),
    })
}

impl Decisions {
    #[cfg(test)]
    pub fn review(b: &Bundle, h: &Handoff, allowed: &[String]) -> Result<Self> {
        Self::review_native(b, h, allowed, None)
    }
    pub fn review_native(
        b: &Bundle,
        h: &Handoff,
        allowed: &[String],
        release: Option<&str>,
    ) -> Result<Self> {
        let requests = h.permission_requests.as_deref().unwrap_or_default();
        ensure!(
            requests.len() == b.images.len() && requests.len() == b.manifest.files.len(),
            "each signed module needs its own permission declaration"
        );
        let mut rights = Self::default();
        for (index, ((file, bytes), row)) in b
            .manifest
            .files
            .iter()
            .zip(&b.images)
            .zip(requests)
            .enumerate()
        {
            ensure!(
                row.matches(&file.name),
                "permission order or module mismatch"
            );
            let (calls, declared) = row.calls()?;
            let mut native = BTreeSet::new();
            let mut actual = BTreeSet::new();
            for part in Parser::new(0).parse_all(bytes) {
                if let Payload::ImportSection(imports) = part? {
                    for f in imports.into_imports() {
                        let f = f?;
                        if f.module == WASI {
                            actual.insert(f.name.to_owned());
                        }
                        if matches!(f.module, ROS | STATE) {
                            ensure!(
                                index == 0 && release.is_some(),
                                "native imports require an approved main guest and --assist-native"
                            );
                            if let Some(op) = native_op(f.module, f.name)? {
                                native.insert(op);
                            }
                        }
                    }
                }
            }
            if let Some(version) = release.filter(|_| index == 0) {
                ensure!(
                    IPC.iter().all(|op| native.contains(*op)),
                    "missing read-only driver IPC imports"
                );
                let request = format!("read/{}", version.replace('@', ":"));
                for op in &native {
                    rights.0.insert(op.clone(), true);
                    if op.starts_with("clock.") {
                        rights
                            .0
                            .insert(format!("local/clock.steady/steady/{op}"), true);
                    }
                }
                native.insert(request);
                rights
                    .0
                    .insert(format!("driver/joint-state/{version}:read:/state"), true);
            }
            ensure!(
                native == declared,
                "robot_state imports, local release and signed permission request must match"
            );
            ensure!(
                actual == calls,
                "WASI imports and declaration differ for {}",
                file.name
            );
            ensure!(
                index == 0 || calls.is_empty(),
                "host grants cannot be shared with a preload"
            );
            println!("Module {}: declared WASI operations {:?}", file.name, calls);
            for op in calls {
                let key = grant(&op)?;
                let yes = allowed.contains(&op);
                rights.0.insert(format!("wasip1.startup.{op}"), yes);
                rights
                    .0
                    .entry(format!("wasip1.grant.{key}"))
                    .and_modify(|v| *v |= yes)
                    .or_insert(yes);
            }
        }
        Ok(rights)
    }
    pub fn xml(&self) -> String {
        let mut out = String::from("<recommendations>");
        for (key, allow) in &self.0 {
            let decision = if *allow { "allow" } else { "deny" };
            if let Some(name) = key.strip_prefix("wasip1.startup.") {
                out += &format!(r#"<wasip1-startup name="{name}" expose="{decision}"/>"#);
            } else if let Some(name) = key.strip_prefix("wasip1.grant.") {
                out += &format!(r#"<wasip1-grant name="{name}" access="{decision}"/>"#);
            } else if let Some(route) = key.strip_prefix("driver/joint-state/") {
                out += &format!(
                    r#"<driver-resource alias="joint-state" operation="{route}" access="{decision}"/>"#
                );
            } else if let Some(op) = key.strip_prefix("local/clock.steady/steady/") {
                out += &format!(
                    r#"<local-resource type="clock.steady" alias="steady" operation="{op}" access="{decision}"/>"#
                );
            } else {
                out += &format!(r#"<interface name="{key}" expose="{decision}"/>"#);
            }
        }
        out + "</recommendations>"
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn proposed(&self) -> Value {
        json!(self.0.iter().map(|(name,allowed)| json!({"vm":"guest","name":name,"allowed":allowed,"previousAllowed":null})).collect::<Vec<_>>())
    }
    pub fn effective(&self) -> Value {
        json!(
            self.0
                .iter()
                .filter(|(_, v)| **v)
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        )
    }
}
