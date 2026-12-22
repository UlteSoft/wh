use crate::schema::*;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, io::Read, path::Path};
use wasmparser::{Encoding, Parser, Payload, TypeRef};

pub struct Bundle {
    pub manifest: Manifest,
    pub sha256: String,
    pub images: Vec<Vec<u8>>,
    pub imports: Vec<BTreeSet<String>>,
}
fn imports(data: &[u8]) -> Result<BTreeSet<String>> {
    let mut imports = BTreeSet::new();
    for p in Parser::new(0).parse_all(data) {
        match p? {
            Payload::Version { encoding, .. } => {
                ensure!(encoding == Encoding::Module, "expected core Wasm")
            }
            Payload::ImportSection(section) => {
                for imp in section.into_imports() {
                    let i = imp?;
                    ensure!(
                        matches!(i.ty, TypeRef::Func(_)),
                        "only function imports supported"
                    );
                    imports.insert(i.module.to_owned());
                }
            }
            _ => {}
        }
    }
    Ok(imports)
}

fn entry(e: tar::Entry<'_, &[u8]>, path: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(
        e.header().entry_type().is_file()
            && e.path_bytes().as_ref() == path.as_bytes()
            && e.size() <= max as u64,
        "expected regular file {path}"
    );
    let size = e.size() as usize;
    let mut out = Vec::new();
    e.take(max as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() == size, "truncated entry");
    Ok(out)
}
impl Bundle {
    pub fn parse(data: &[u8], handoff: Option<&Handoff>) -> Result<Self> {
        ensure!(
            data.len() <= MAX_ARCHIVE && data.len() % 512 == 0 && data.ends_with(&[0; 1024]),
            "invalid tar framing"
        );
        let sha256 = hash(data);
        if let Some(h) = handoff {
            ensure!(
                h.trace.bundle_digest == format!("sha256:{sha256}"),
                "release tar digest mismatch"
            );
        }
        let mut archive = tar::Archive::new(data);
        let mut entries = archive.entries()?.raw(true);
        let first = entries.next().context("empty tar")??;
        let manifest: Manifest =
            serde_json::from_slice(&entry(first, "manifest.json", 1024 * 1024)?)?;
        manifest.validate()?;
        if let Some(h) = handoff {
            manifest.bind(h)?;
        }
        let mut images = Vec::new();
        let mut graph = Vec::new();
        let mut end = 0;
        for m in &manifest.files {
            let item = entries.next().context("missing module")??;
            end = item.raw_file_position() as usize + m.bytes.next_multiple_of(512);
            let bytes = entry(item, &m.path, m.bytes)?;
            ensure!(
                bytes.len() == m.bytes && hash(&bytes) == m.sha256,
                "module digest mismatch: {}",
                m.name
            );
            let required = imports(&bytes).with_context(|| format!("parse module {}", m.name))?;
            graph.push(required);
            images.push(bytes);
        }
        ensure!(
            entries.next().is_none()
                && end + 1024 <= data.len()
                && data[end..].iter().all(|&b| b == 0),
            "extra tar data"
        );
        Ok(Self {
            manifest,
            sha256,
            images,
            imports: graph,
        })
    }
    pub fn describe(&self) {
        println!(
            "Release {}  sha256:{}",
            self.manifest.release_id, self.sha256
        );
        for (m, deps) in self.manifest.files.iter().zip(&self.imports) {
            println!(
                "{} {} ({} bytes) imports {:?}",
                m.role, m.name, m.bytes, deps
            );
        }
    }
    // Host imports must match declarations before the native plan is built.
    // Dependency order is the signed preload order, not alphabetical order.
    pub fn plan(&self) -> Result<String> {
        self.xml(None)
    }
    pub fn xml(&self, identity: Option<(u32, u32)>) -> Result<String> {
        self.xml_with_quota(identity, None)
    }
    pub fn xml_with_quota(&self, identity: Option<(u32, u32)>, quota: Option<u64>) -> Result<String> {
        let quota = quota.map(|value| format!(r#"cpu-micros="{value}" "#)).unwrap_or_default();
        let files = &self.manifest.files;
        ensure!(
            files.iter().all(|m| !crate::permissions::host(&m.name)),
            "reserved host namespace"
        );
        let mut signed = BTreeSet::new();
        ensure!(
            files.iter().all(|f| f
                .signed_module_id
                .as_ref()
                .is_some_and(|id| signed.insert(id))),
            "unique signed module IDs required"
        );
        let mut visited = BTreeSet::new();
        let mut stack = vec![0];
        while let Some(index) = stack.pop() {
            if !visited.insert(index) {
                continue;
            }
            for name in &self.imports[index] {
                if crate::permissions::host(name) {
                    ensure!(index == 0, "preload cannot use main VM authority");
                    continue;
                }
                let idx = files
                    .iter()
                    .position(|m| &m.name == name)
                    .context("unresolved import or unsupported host permission")?;
                ensure!(
                    idx > 0 && (index == 0 || idx < index),
                    "invalid preload order or cyclic dependency"
                );
                stack.push(idx);
            }
        }
        ensure!(
            visited.len() == files.len(),
            "archive contains unused libraries"
        );
        let mut xml = String::from("<deployment id=\"wh\">");
        for (i, m) in files.iter().enumerate() {
            let id = m
                .signed_module_id
                .as_ref()
                .context("signed module ID required")?;
            let attr = format!(
                r#"module="{i}.wasm" module-id="{id}" sha256="{}" policy="checks.policy" vm-policy="vm.policy""#,
                m.sha256
            );
            if i == 0 {
                let supervision = identity
                    .map(|(uid, gid)| {
                        format!(r#"uid="{uid}" gid="{gid}" recommendations="rights.xml" "#)
                    })
                    .unwrap_or_default();
                xml += &format!(
                    r#"<vm {attr} id="guest" {supervision}{quota}memory-bytes="536870912" pids="16" start-on-boot="false" restart-on-crash="false">"#
                );
            } else {
                xml += &format!(r#"<library {attr} namespace="{}">"#, m.name);
            }
            for dep in &self.imports[i] {
                if crate::permissions::host(dep) {
                    continue;
                }
                xml += &format!(r#"<requires module="{dep}"/>"#);
            }
            if i > 0 {
                xml += "</library>";
            }
        }
        xml += "</vm></deployment>";
        Ok(xml)
    }
    // Bind every staged input before asking the deployer for its approval digest.
    // Generation 1 is the initial local policy floor. Never infer a newer security
    // generation from an untrusted Hub version, timestamp or probe result.
    #[cfg(test)]
    pub fn locked(&self, xml: &str, rights: &str) -> (String, String) {
        self.locked_with_driver(xml, rights, None)
    }
    pub fn locked_with_driver(
        &self,
        xml: &str,
        rights: &str,
        provider: Option<(&[u8], &[u8])>,
    ) -> (String, String) {
        let mut lock = String::from(r#"<lock version="1">"#);
        let mut add = |name: &str, bytes: &[u8]| {
            lock += &format!(
                r#"<object file="{name}" size="{}" sha256="{}"/>"#,
                bytes.len(), hash(bytes)
            );
        };
        for (i, bytes) in self.images.iter().enumerate() {
            add(&format!("{i}.wasm"), bytes);
        }
        add("rights.xml", rights.as_bytes());
        if let Some((bytes, contract)) = provider {
            add("provider", bytes);
            add("contract.json", contract);
        }
        lock += "</lock>";
        let binding = format!(
            r#"><lockfile file="deployment.lock" size="{}" sha256="{}" security-generation="1"/>"#,
            lock.len(), hash(lock.as_bytes())
        );
        (xml.replacen('>', &binding, 1), lock)
    }
    pub fn stage(&self, dir: &Path, xml: &str) -> Result<()> {
        for (i, b) in self.images.iter().enumerate() {
            std::fs::write(dir.join(format!("{i}.wasm")), b)?;
        }
        std::fs::write(dir.join("deployment.xml"), xml)?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn declared_chain() -> (Bundle, Handoff) {
        let mut b = chain();
        b.images = vec![b"\0asm\x01\0\0\0".to_vec(); 3];
        b.images[0].extend_from_slice(b"\x01\x05\x01\x60\x00\x01\x7f\x02\x26\x01\x16wasi_snapshot_preview1\x0bsched_yield\x00\x00");
        b.imports[0].insert(crate::permissions::WASI.to_owned());
        let mut h = crate::schema::tests::sample();
        h.permission_requests=Some(serde_json::from_value(serde_json::json!([
           {"schema":"wros.module-permissions.v1","module":"main","interfaces":[{"interface":"wasi","availability":"callable","operations":[{"operation":"sched_yield","resources":[]}]}]},
           {"schema":"wros.module-permissions.v1","module":"leaf","interfaces":[]},
           {"schema":"wros.module-permissions.v1","module":"calc","interfaces":[]}
        ])).unwrap());
        (b, h)
    }

    #[test]
    fn wasm_and_target_both_constrain_grants() {
        use crate::permissions::Decisions;
        let (b, h) = declared_chain();
        let deny = Decisions::review(&b, &h, &[]).unwrap();
        assert_eq!(deny.effective(), serde_json::json!([]));
        assert_eq!(deny.proposed().as_array().unwrap().len(), 2);
        assert!(!deny.xml().contains("allow"));
        let allow =
            Decisions::review(&b, &h, &["sched_yield".into(), "random_get".into()]).unwrap();
        assert_eq!(
            allow.effective(),
            serde_json::json!(["wasip1.grant.sched-yield", "wasip1.startup.sched_yield"])
        );
        let xml = b.xml(Some((24101, 24101))).unwrap();
        assert!(xml.contains("recommendations=\"rights.xml\""));
        assert!(!xml.contains("<requires module=\"wasi_snapshot_preview1\""));
    }

    #[test]
    fn declarations_cannot_be_omitted_reordered_or_shared() {
        use crate::permissions::Decisions;
        let (mut b, mut h) = declared_chain();
        let rows = h.permission_requests.as_mut().unwrap();
        rows.swap(1, 2);
        assert!(Decisions::review(&b, &h, &[]).is_err());
        h.permission_requests.as_mut().unwrap().pop();
        assert!(Decisions::review(&b, &h, &[]).is_err());
        h.permission_requests = None;
        assert!(Decisions::review(&b, &h, &[]).is_err());
        b.manifest.files[2].signed_module_id = b.manifest.files[1].signed_module_id.clone();
        assert!(b.plan().is_err());
    }

    #[test]
    fn missing_import_unenforced_scope_and_preload_authority_are_rejected() {
        use crate::permissions::Decisions;
        let (mut b, mut h) = declared_chain();
        let mut rows = serde_json::to_value(h.permission_requests.as_ref().unwrap()).unwrap();
        rows[0]["interfaces"][0]["operations"][0]["resources"] =
            serde_json::json!([{"resource":"clock","unit":"calls","limit":1}]);
        h.permission_requests = Some(serde_json::from_value(rows.clone()).unwrap());
        assert!(Decisions::review(&b, &h, &["sched_yield".into()]).is_err());
        rows[0]["interfaces"][0]["operations"][0]["resources"] = serde_json::json!([]);
        rows[1]["interfaces"] = rows[0]["interfaces"].clone();
        h.permission_requests = Some(serde_json::from_value(rows).unwrap());
        assert!(Decisions::review(&b, &h, &[]).is_err());
        b.images[1] = b.images[0].clone();
        assert!(Decisions::review(&b, &h, &[]).is_err());
    }

    #[test]
    fn driver_requires_exact_release_and_imports_and_locks_every_input() {
        use crate::permissions::Decisions;
        use serde_json::json;
        let (mut b, mut h) = declared_chain();
        let mut data = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0".to_vec();
        let mut calls = vec![
            "capability.open",
            "driver.connect",
            "driver.submit",
            "driver.result",
            "driver.disconnect",
        ];
        let mut section = vec![calls.len() as u8];
        for op in &calls {
            for text in ["uwvm_ros_v2", *op] {
                section.push(text.len() as u8);
                section.extend_from_slice(text.as_bytes());
            }
            section.extend_from_slice(&[0, 0]);
        }
        data.extend_from_slice(&[2, section.len() as u8 | 0x80, 1]);
        data.extend_from_slice(&section);
        b.images[0] = data;
        b.imports[0].remove(crate::permissions::WASI);
        b.imports[0].insert("uwvm_ros_v2".into());
        calls.push("read/tesla-optimus-site:1.0.0");
        let ops: Vec<_> = calls
            .iter()
            .map(|op| json!({"operation":op,"resources":[]}))
            .collect();
        h.permission_requests.as_mut().unwrap()[0] = serde_json::from_value(json!({
            "schema":"wros.module-permissions.v1","module":"main","interfaces":[
                {"interface":"robot_state","availability":"callable","operations":ops}
            ]
        }))
        .unwrap();
        assert!(Decisions::review(&b, &h, &[]).is_err());
        assert!(Decisions::review_native(&b, &h, &[], Some("agility-digit-site@1.0.0")).is_err());
        let allowed =
            Decisions::review_native(&b, &h, &[], Some("tesla-optimus-site@1.0.0")).unwrap();
        assert_eq!(allowed.len(), 6);
        assert!(
            allowed
                .xml()
                .contains("tesla-optimus-site@1.0.0:read:/state")
        );
        let xml = b.plan().unwrap();
        assert!(!xml.contains("uwvm_ros_v2"));
        let lock = |provider: &[u8], contract: &[u8]| {
            b.locked_with_driver(&xml, &allowed.xml(), Some((provider, contract)))
                .0
        };
        assert_ne!(lock(b"a", b"b"), lock(b"a", b"c"));
        assert_ne!(lock(b"a", b"b"), lock(b"d", b"b"));
    }

    #[test]
    fn lock_binds_libraries_and_recommendations() {
        let mut b = chain();
        b.images = vec![vec![1], vec![2], vec![3]];
        let xml = b.plan().unwrap();
        let (bound, lock) = b.locked(&xml, "allow");
        assert_eq!(lock.matches("<object ").count(), 4);
        assert!(bound.contains(&hash(lock.as_bytes())));
        assert!(lock.contains(&hash(&[3])));
        assert_ne!(bound, b.locked(&xml, "deny").0);
        b.images[1][0] = 4;
        assert_ne!(bound, b.locked(&xml, "allow").0);
    }

    fn chain() -> Bundle {
        let id = new_id().unwrap();
        let files = ["main", "leaf", "calc"]
            .iter()
            .enumerate()
            .map(|(i, name)| Module {
                name: name.to_string(),
                path: format!("modules/{i}.wasm"),
                role: if i == 0 { "main" } else { "preload" }.into(),
                signed_module_id: Some(format!("example.{name}")),
                resource_version_id: id.clone(),
                resource_version_revision: 1,
                bytes: 8,
                sha256: hash(b"module"),
            })
            .collect();
        Bundle {
            manifest: Manifest {
                version: 1,
                resource_id: id.clone(),
                release_id: id,
                files,
            },
            imports: vec![
                BTreeSet::from(["calc".into()]),
                BTreeSet::new(),
                BTreeSet::from(["leaf".into()]),
            ],
            images: vec![],
            sha256: hash(b"tar"),
        }
    }

    #[test]
    fn dependency_order_is_the_approved_order() {
        let mut b = chain();
        b.manifest.validate().unwrap();
        let xml = b.plan().unwrap();
        assert!(
            xml.find(r#"namespace="leaf""#).unwrap() < xml.find(r#"namespace="calc""#).unwrap()
        );
        assert!(xml.contains(r#"<requires module="leaf"/>"#));
        b.manifest.files.swap(1, 2);
        b.imports.swap(1, 2);
        assert!(b.plan().is_err());
    }

    #[test]
    fn rejects_cycles_host_imports_unused_and_unsigned_modules() {
        let mut b = chain();
        b.imports[1].insert("calc".into());
        assert!(b.plan().is_err());
        let mut b = chain();
        b.imports[1].insert("wasi_snapshot_preview1".into());
        assert!(b.plan().is_err());
        let mut b = chain();
        b.imports[2].clear();
        assert!(b.plan().is_err());
        let mut b = chain();
        b.manifest.files[1].signed_module_id = None;
        assert!(b.plan().is_err());
    }
}
