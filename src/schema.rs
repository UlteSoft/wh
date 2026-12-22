use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const MAX_ARCHIVE: usize = 257 * 1024 * 1024;
pub const MAX_MODULE: usize = 32 * 1024 * 1024;
pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hash(bytes))
}

pub fn hex(s: &str, size: usize) -> bool {
    s.len() == size
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn uuid(s: &str) -> Result<()> {
    ensure!(
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            }),
        "invalid UUID"
    );
    Ok(())
}
pub fn new_id() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("{e}"))?;
    b[6] = b[6] & 15 | 64;
    b[8] = b[8] & 63 | 128;
    let h = format!("{:032x}", u128::from_be_bytes(b));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
pub fn identifier(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let f =
        std::fs::File::open(path).map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit as u64,
        "not a bounded regular file: {}",
        path.display()
    );
    let mut b = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "file too large");
    Ok(b)
}

// Declaration order is the canonical Hub schema order used for signed receipt digests.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    pub release_id: String,
    pub bundle_digest: String,
    pub deployment_id: String,
    pub attempt_id: String,
    pub target_id: String,
    pub policy_digest: String,
    pub trace_id: String,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub name: String,
    pub sha256: String,
    pub role: String,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Handoff {
    pub version: u8,
    pub workspace_id: String,
    pub project_id: String,
    pub principal_id: String,
    pub resource_id: String,
    pub region: String,
    pub trace: Trace,
    pub files: Vec<Binding>,
    pub created_at: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolated_development: Option<bool>,
    pub requires_local_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_requests: Option<Vec<crate::permissions::Request>>,
}
impl Handoff {
    // A newly issued handoff may reach a target whose clock is slightly
    // behind. Wait for its actual start, without extending either boundary.
    pub fn issuance_delay(&self, now: OffsetDateTime) -> Result<std::time::Duration> {
        let start = OffsetDateTime::parse(&self.created_at, &Rfc3339)?;
        let delay = start - now;
        ensure!(
            delay <= time::Duration::seconds(5),
            "handoff is in the future; synchronize the target clock and retry"
        );
        Ok(delay.max(time::Duration::ZERO).unsigned_abs())
    }

    pub fn check(&self, now: OffsetDateTime) -> Result<()> {
        let t = &self.trace;
        ensure!(
            self.version == 1
                && self.requires_local_approval
                && self.isolated_development.is_none(),
            "only v1 handoffs with local approval and without isolation requirements are supported"
        );
        for id in [
            &self.workspace_id,
            &self.project_id,
            &self.principal_id,
            &self.resource_id,
            &t.release_id,
            &t.attempt_id,
            &t.deployment_id,
        ] {
            uuid(id)?;
        }
        for d in [&t.bundle_digest, &t.policy_digest] {
            ensure!(
                d.strip_prefix("sha256:").is_some_and(|s| hex(s, 64)),
                "invalid digest"
            );
        }
        ensure!(
            hex(&t.trace_id, 32) && t.trace_id != "0".repeat(32),
            "invalid trace"
        );
        ensure!((1..=8).contains(&self.files.len()), "invalid file count");
        let rows = self.permission_requests.as_deref().unwrap_or_default();
        ensure!(
            rows.len() == self.files.len()
                && rows
                    .iter()
                    .zip(&self.files)
                    .all(|(r, f)| r.matches(&f.name)),
            "missing or incomplete per-module permission declarations"
        );
        let start = OffsetDateTime::parse(&self.created_at, &Rfc3339)?;
        let end = OffsetDateTime::parse(&self.expires_at, &Rfc3339)?;
        ensure!(
            start <= now && now < end,
            "handoff expired or not yet valid"
        );
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Module {
    pub path: String,
    pub role: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_module_id: Option<String>,
    pub resource_version_id: String,
    pub resource_version_revision: u64,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub version: u8,
    pub resource_id: String,
    pub release_id: String,
    pub files: Vec<Module>,
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1 && (1..=8).contains(&self.files.len()),
            "unsupported release manifest"
        );
        uuid(&self.resource_id)?;
        uuid(&self.release_id)?;
        let mut names = std::collections::BTreeSet::new();
        for (i, f) in self.files.iter().enumerate() {
            uuid(&f.resource_version_id)?;
            ensure!(
                f.path == format!("modules/{i}.wasm")
                    && f.role == if i == 0 { "main" } else { "preload" },
                "unexpected archive layout"
            );
            ensure!(
                f.resource_version_revision > 0
                    && (1..=MAX_MODULE).contains(&f.bytes)
                    && hex(&f.sha256, 64),
                "invalid module metadata"
            );
            ensure!(
                identifier(&f.name) && names.insert(&f.name),
                "invalid or duplicate runtime name"
            );
            ensure!(
                f.signed_module_id.as_deref().is_none_or(identifier),
                "invalid signed identity"
            );
        }
        Ok(())
    }
    pub fn bind(&self, h: &Handoff) -> Result<()> {
        ensure!(
            self.resource_id == h.resource_id
                && self.release_id == h.trace.release_id
                && h.files.len() == self.files.len(),
            "handoff is for a different release"
        );
        for (m, b) in self.files.iter().zip(&h.files) {
            ensure!(
                m.name == b.name && m.role == b.role && m.sha256 == b.sha256,
                "module order, identity or digest differs from handoff"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> Handoff {
        let id = new_id().unwrap();
        serde_json::from_value(serde_json::json!({
            "version":1, "workspaceId": id, "projectId": id, "principalId": id,
            "resourceId":id, "region":"CN", "requiresLocalApproval":true,
            "trace": {
                "release_id": id, "bundle_digest":digest(b"bundle"), "deployment_id":id,
                "attempt_id":id, "target_id":"local/guest", "policy_digest":digest(b"policy"),
                "trace_id":"a".repeat(32)
            },
            "files":[{"role":"main", "name":"main", "sha256": hash(b"module")}],
            "permissionRequests":[{"schema":"wros.module-permissions.v1","module":"main","interfaces":[]}],
            "createdAt":"2026-01-01T00:00:00Z", "expiresAt":"2026-01-01T00:10:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn a_fresh_handoff_waits_for_the_real_start_without_extending_expiry() {
        let h = sample();
        let start = OffsetDateTime::parse(&h.created_at, &Rfc3339).unwrap();
        let early = start - time::Duration::milliseconds(650);
        assert!(h.check(early).is_err());
        assert_eq!(h.issuance_delay(early).unwrap().as_millis(), 650);
        assert!(h.issuance_delay(start - time::Duration::seconds(6)).is_err());
        assert!(h.issuance_delay(start).unwrap().is_zero());
        let end = OffsetDateTime::parse(&h.expires_at, &Rfc3339).unwrap();
        assert!(h.issuance_delay(end).unwrap().is_zero());
        assert!(h.check(end).is_err());
    }

    #[test]
    fn requires_current_handoff_and_local_approval() {
        let mut h = sample();
        let now = OffsetDateTime::parse(&h.created_at, &Rfc3339).unwrap();
        assert!(h.check(now).is_ok());
        let rows = h.permission_requests.take();
        assert!(h.check(now).is_err());
        h.permission_requests = rows;
        assert!(h.check(now - time::Duration::SECOND).is_err());
        assert!(h.check(now + time::Duration::minutes(10)).is_err());
        h.requires_local_approval = false;
        assert!(h.check(now).is_err());
        h.requires_local_approval = true;
        h.isolated_development = Some(true);
        assert!(h.check(now).is_err());
    }

    #[test]
    fn binds_exact_module_and_release() {
        let mut h = sample();
        let m = Manifest {
            version: 1,
            resource_id: h.resource_id.clone(),
            release_id: h.trace.release_id.clone(),
            files: vec![Module {
                name: "main".into(),
                sha256: hash(b"module"),
                role: "main".into(),
                resource_version_id: new_id().unwrap(),
                resource_version_revision: 1,
                signed_module_id: Some("example.main".into()),
                bytes: 6,
                path: "modules/0.wasm".into(),
            }],
        };
        m.validate().unwrap();
        m.bind(&h).unwrap();
        let d = h.digest().unwrap();
        h.files[0].sha256 = hash(b"another");
        assert!(m.bind(&h).is_err());
        assert_ne!(h.digest().unwrap(), d);
        h.files[0].sha256 = hash(b"module");
        h.trace.release_id = new_id().unwrap();
        assert!(m.bind(&h).is_err());
    }
}
