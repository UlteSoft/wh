use crate::{
    bundle::Bundle,
    schema::*,
    target::{self, Target},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::json;
use std::{path::Path, time::Duration};
use ureq::{
    Agent,
    tls::{Certificate, RootCerts, TlsConfig},
};
use url::Url;

const CHUNK: usize = 8 * 1024 * 1024;
pub(crate) fn agent(ca: Option<&Path>) -> Result<Agent> {
    let mut cfg = Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(90)));
    if let Some(file) = ca {
        let cert = Certificate::from_pem(&read(file, 1024 * 1024)?)?;
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&[cert]))
            .build();
        cfg = cfg.proxy(None).tls_config(tls);
    }
    Ok(cfg.build().into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Sources {
    version: u8,
    bundle_sha256: String,
    parts: Vec<Part>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    offset: usize,
    bytes: usize,
    url: String,
    sha256: String,
}
impl Sources {
    fn check(&self, sha: &str, len: usize) -> Result<()> {
        ensure!(
            self.version == 1 && self.bundle_sha256 == sha && self.parts.len() <= 32,
            "source lock not for this release"
        );
        let mut end = 0;
        for part in &self.parts {
            let url = Url::parse(&part.url)?;
            ensure!(
                url.scheme() == "https"
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "expected HTTPS source without user information"
            );
            ensure!(
                part.offset >= end
                    && part.bytes > 0
                    && part.bytes <= MAX_MODULE
                    && hex(&part.sha256, 64),
                "invalid source size, digest or order"
            );
            end = part
                .offset
                .checked_add(part.bytes)
                .context("part overflow")?;
            ensure!(end <= len, "source part outside bundle");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteManifest {
    version: u8,
    format: String,
    resource_id: String,
    release_id: String,
    bytes: usize,
    sha256: String,
    files: Vec<Module>,
}
pub struct Hub<'a> {
    pub target: &'a Target,
    client: Agent,
    web: bool,
}
impl<'a> Hub<'a> {
    pub fn new(target: &'a Target) -> Result<Self> {
        Ok(Self {
            target,
            web: false,
            client: agent(target.ca_file.as_deref())?,
        })
    }
    pub fn with_web(mut self, enabled: bool) -> Self {
        self.web = enabled;
        self
    }
    fn browser(
        &self,
        op: &str,
        resource: &str,
        release: &str,
        mut input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        input["params"]["resourceId"] = json!(resource);
        input["params"]["releaseId"] = json!(release);
        input["query"] = json!({"mode":"public","targetProjectId":self.target.project_id});
        crate::web::exchange(
            json!({"kind":"call","operation":op,"input":input,"hub":self.target.hub,
            "download":op=="artifacts.package.range","write":op=="artifacts.package.handoff"}),
        )
    }
    fn token(&self) -> Result<String> {
        let p = self
            .target
            .token_file
            .as_deref()
            .context("tokenFile required for Hub downloads")?;
        let t = String::from_utf8(target::private_file(p, 16384)?)
            .map_err(|_| anyhow::anyhow!("invalid token file"))?;
        let t = t.trim();
        ensure!(
            !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()),
            "invalid bearer token"
        );
        Ok(format!("Bearer {t}"))
    }
    fn base(&self, resource: &str, release: &str) -> Result<String> {
        uuid(resource)?;
        uuid(release)?;
        Ok(format!(
            "{}/v1/artifacts/resources/{resource}/releases/{release}/package",
            self.target.hub
        ))
    }
    fn query(&self) -> String {
        format!("mode=public&targetProjectId={}", self.target.project_id)
    }
    fn ranges(
        &self,
        package: &str,
        data: &mut Vec<u8>,
        until: usize,
        size: usize,
        release: &Manifest,
    ) -> Result<()> {
        while data.len() < until {
            let lo = data.len();
            let hi = until.min(lo + CHUNK) - 1;
            let range = format!("bytes={lo}-{hi}");
            let expected = format!("bytes {lo}-{hi}/{size}");
            let chunk = if self.web {
                let reply = self.browser(
                    "artifacts.package.range",
                    &release.resource_id,
                    &release.release_id,
                    json!({"headers":{"range":range}}),
                )?;
                ensure!(
                    reply["status"] == 206 && reply["headers"]["content-range"] == expected,
                    "unexpected Hub range"
                );
                crate::web::binary(&reply)?
            } else {
                let mut r = self
                    .client
                    .get(package)
                    .header("Authorization", self.token()?)
                    .header("Accept-Encoding", "identity")
                    .header("Range", range)
                    .call()?;
                ensure!(
                    r.status() == 206
                        && r.headers()
                            .get("content-range")
                            .is_some_and(|v| v == expected.as_str()),
                    "unexpected Hub range"
                );
                r.body_mut()
                    .with_config()
                    .limit((hi + 1 - lo) as u64)
                    .read_to_vec()?
            };
            ensure!(chunk.len() == hi + 1 - lo, "short Hub range");
            data.extend_from_slice(&chunk);
            eprintln!("Hub bytes {lo}-{hi}/{size}");
        }
        Ok(())
    }
    pub fn download(
        &self,
        resource: &str,
        release: &str,
        lock: Option<&Path>,
        expected: Option<&Handoff>,
    ) -> Result<Vec<u8>> {
        let base = self.base(resource, release)?;
        let query = self.query();
        let m: RemoteManifest = if self.web {
            let reply = self.browser(
                "artifacts.package.manifest",
                resource,
                release,
                json!({"headers":{}}),
            )?;
            ensure!(reply["status"] == 200, "unexpected manifest response");
            serde_json::from_value(reply["body"].clone())?
        } else {
            let mut res = self
                .client
                .get(format!("{base}/manifest?{query}"))
                .header("Authorization", self.token()?)
                .call()?;
            ensure!(res.status() == 200, "unexpected manifest response");
            serde_json::from_slice(
                &res.body_mut()
                    .with_config()
                    .limit(1024 * 1024)
                    .read_to_vec()?,
            )?
        };
        ensure!(
            m.version == 1
                && m.format == "tar"
                && m.release_id == release
                && m.resource_id == resource
                && (1..=MAX_ARCHIVE).contains(&m.bytes)
                && hex(&m.sha256, 64),
            "invalid Hub manifest"
        );
        let manifest = Manifest {
            version: m.version,
            files: m.files,
            resource_id: m.resource_id,
            release_id: m.release_id,
        };
        manifest.validate()?;
        if let Some(h) = expected {
            manifest.bind(h)?;
            ensure!(
                format!("sha256:{}", m.sha256) == h.trace.bundle_digest,
                "unexpected release digest"
            );
        }
        let mut data = Vec::new();
        let package = format!("{base}?{query}");
        if let Some(path) = lock {
            let sources: Sources = serde_json::from_slice(&read(path, 65536)?)?;
            sources.check(&m.sha256, m.bytes)?;
            // External objects never share a client, CA override or Authorization with the Hub.
            let external = agent(None)?;
            for part in sources.parts {
                self.ranges(&package, &mut data, part.offset, m.bytes, &manifest)?;
                let mut r = external
                    .get(&part.url)
                    .header("Accept-Encoding", "identity")
                    .call()?;
                ensure!(r.status() == 200, "expected full external object");
                let bytes = r
                    .body_mut()
                    .with_config()
                    .limit(part.bytes as u64)
                    .read_to_vec()?;
                ensure!(
                    bytes.len() == part.bytes && hash(&bytes) == part.sha256,
                    "external object length or digest mismatch"
                );
                eprintln!("External {} bytes sha256:{}", part.bytes, part.sha256);
                data.extend_from_slice(&bytes);
            }
        }
        self.ranges(&package, &mut data, m.bytes, m.bytes, &manifest)?;
        ensure!(hash(&data) == m.sha256, "assembled release digest mismatch");
        ensure!(
            Bundle::parse(&data, expected)?.manifest == manifest,
            "Hub and tar manifests differ"
        );
        Ok(data)
    }

    pub fn handoff(&self, b: &Bundle) -> Result<Handoff> {
        let base = self.base(&b.manifest.resource_id, &b.manifest.release_id)?;
        let deployment = new_id()?;
        let attempt = new_id()?;
        let body = json!({"deploymentId":deployment,"targetId":self.target.target_id,"bundleDigest":format!("sha256:{}",b.sha256)});
        #[derive(Deserialize)]
        struct View {
            handoff: Handoff,
        }
        let View { handoff: h } = if self.web {
            let reply = self.browser(
                "artifacts.package.handoff",
                &b.manifest.resource_id,
                &b.manifest.release_id,
                json!({"params":{"attemptId":attempt},"body":body}),
            )?;
            ensure!(reply["status"] == 200, "unexpected handoff response");
            serde_json::from_value(reply["body"].clone())?
        } else {
            let mut res = self
                .client
                .put(format!("{base}/attempts/{attempt}?{}", self.query()))
                .header("Authorization", self.token()?)
                .header("Content-Type", "application/json")
                .send(serde_json::to_vec(&body)?)?;
            ensure!(res.status() == 200, "unexpected handoff response");
            serde_json::from_slice(&res.body_mut().with_config().limit(262144).read_to_vec()?)?
        };
        let delay = h.issuance_delay(time::OffsetDateTime::now_utc())?;
        if !delay.is_zero() {
            eprintln!("Waiting {} ms for the handoff to become valid", delay.as_millis());
            std::thread::sleep(delay);
        }
        h.check(time::OffsetDateTime::now_utc())?;
        self.target.bind(&h)?;
        b.manifest.bind(&h)?;
        ensure!(
            h.trace.attempt_id == attempt
                && h.trace.deployment_id == deployment
                && h.trace.bundle_digest == body["bundleDigest"],
            "handoff binding mismatch"
        );
        Ok(h)
    }
    pub fn post(&self, attempt: &str, seq: usize, bytes: &[u8]) -> Result<()> {
        uuid(attempt)?;
        let mut res = self
            .client
            .post(format!(
                "{}/v1/deployments/attempts/{attempt}/receipts",
                self.target.hub
            ))
            .header("Content-Type", "application/json")
            .send(bytes)?;
        ensure!(res.status() == 200, "unexpected receipt response");
        let reply: serde_json::Value =
            serde_json::from_slice(&res.body_mut().with_config().limit(65536).read_to_vec()?)?;
        ensure!(
            reply["attemptId"] == attempt && reply["sequence"] == seq,
            "invalid receipt acknowledgement"
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_wrong_origin_or_extent() {
        let mut lock = Sources {
            version: 1,
            bundle_sha256: "a".repeat(64),
            parts: vec![Part {
                url: "https://example.org/model".into(),
                offset: 1,
                bytes: 10,
                sha256: "b".repeat(64),
            }],
        };
        let sha = lock.bundle_sha256.clone();
        assert!(lock.check(&sha, 11).is_ok());
        assert!(lock.check(&sha, 10).is_err());
        assert!(lock.check("other", 11).is_err());
        for url in [
            "http://example.org/model",
            "file:///etc/hosts",
            "https://user:pass@example.org/",
        ] {
            lock.parts[0].url = url.into();
            assert!(lock.check(&sha, 11).is_err());
        }
    }
}
