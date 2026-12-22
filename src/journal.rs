use crate::{network::Hub, schema::*, target::save};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    payload: String,
    signature: String,
}
impl Envelope {
    fn signed(event: &Value, key: &SigningKey) -> Result<Self> {
        let raw = serde_json::to_vec(event)?;
        Ok(Self {
            version: 1,
            payload: STANDARD.encode(&raw),
            signature: STANDARD.encode(key.sign(&raw).to_bytes()),
        })
    }
    fn check(&self, key: &SigningKey) -> Result<Value> {
        ensure!(self.version == 1, "invalid receipt version");
        let raw = STANDARD.decode(&self.payload)?;
        let sig = Signature::from_slice(&STANDARD.decode(&self.signature)?)?;
        key.verifying_key().verify_strict(&raw, &sig)?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

fn reserve(root: &Path, h: &Handoff) -> Result<PathBuf> {
    uuid(&h.trace.attempt_id)?;
    let dir = root.join(&h.trace.attempt_id);
    fs::DirBuilder::new().mode(0o700).create(&dir).context("cannot reserve attempt; never relaunch a used attempt, use sync or request a fresh handoff")?;
    save(&dir.join("handoff.json"), &serde_json::to_vec(h)?)?;
    fs::File::open(root)?.sync_all()?;
    Ok(dir)
}

pub struct Journal<'a> {
    dir: PathBuf,
    hub: &'a Hub<'a>,
    h: &'a Handoff,
    key: SigningKey,
    seq: usize,
    decisions: &'a crate::permissions::Decisions,
}
impl<'a> Journal<'a> {
    pub fn create(
        hub: &'a Hub,
        h: &'a Handoff,
        decisions: &'a crate::permissions::Decisions,
    ) -> Result<Self> {
        let key = hub.target.key()?;
        let dir = reserve(&hub.target.state_dir, h)?;
        Ok(Self {
            dir,
            hub,
            h,
            key,
            seq: 0,
            decisions,
        })
    }
    pub fn audit(&self) -> PathBuf {
        self.dir.join("audit.json")
    }
    pub fn record(&mut self, state: &str, review: Option<&str>) -> Result<()> {
        let sequence = self.seq + 1;
        let mut event = json!({
            "version": 2,
            "trace": self.h.trace,
            "handoffDigest": self.h.digest()?,
            "sequence": sequence,
            "state": state,
            "observedAt": OffsetDateTime::now_utc().format(&Rfc3339)?
        });
        if let Some(digest) = review {
            event["localReviewDigest"] = json!(digest);
            let kind = if state == "waiting_local_approval" {
                "proposed"
            } else {
                "effective"
            };
            let permissions = if kind == "proposed" {
                self.decisions.proposed()
            } else {
                self.decisions.effective()
            };
            event["plan"] =
                json!({"kind":kind,"compatibility":"compatible","permissions":permissions});
        }
        let bytes = serde_json::to_vec(&Envelope::signed(&event, &self.key)?)?;
        save(&self.dir.join(format!("{sequence}.json")), &bytes)?;
        self.seq = sequence;
        self.hub
            .post(&self.h.trace.attempt_id, sequence, &bytes)
            .with_context(|| {
                format!(
                    "receipt {sequence} saved; use sync for attempt {}",
                    self.h.trace.attempt_id
                )
            })?;
        eprintln!("Hub accepted receipt {sequence}: {state}");
        Ok(())
    }
}

pub fn sync(hub: &Hub, id: &str) -> Result<()> {
    uuid(id)?;
    let key = hub.target.key()?;
    let dir = hub.target.state_dir.join(id);
    let h: Handoff = serde_json::from_slice(&read(&dir.join("handoff.json"), 262144)?)?;
    hub.target.bind(&h)?;
    ensure!(h.trace.attempt_id == id, "journal attempt mismatch");
    let mut count = 0;
    for seq in 1..=16 {
        let file = dir.join(format!("{seq}.json"));
        if !file.try_exists()? {
            break;
        }
        let bytes = read(&file, 100_000)?;
        let env: Envelope = serde_json::from_slice(&bytes)?;
        let e = env.check(&key)?;
        ensure!(
            e["sequence"] == seq
                && e["trace"] == json!(h.trace)
                && e["handoffDigest"] == h.digest()?,
            "journal binding mismatch"
        );
        hub.post(id, seq, &bytes)?;
        count += 1;
    }
    ensure!(count > 0, "no receipts to sync");
    println!("Acknowledged {count} receipts for {id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_reserved_attempt_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let mut h = crate::schema::tests::sample();
        let dir = reserve(tmp.path(), &h).unwrap();
        let original = fs::read(dir.join("handoff.json")).unwrap();
        h.trace.deployment_id = new_id().unwrap();
        assert!(reserve(tmp.path(), &h).is_err());
        assert_eq!(fs::read(dir.join("handoff.json")).unwrap(), original);
        h.trace.attempt_id = new_id().unwrap();
        assert!(reserve(tmp.path(), &h).is_ok());
    }
    #[test]
    fn signatures_cover_exact_bytes() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let mut e = Envelope::signed(&json!({"sequence":1}), &key).unwrap();
        assert_eq!(e.check(&key).unwrap()["sequence"], 1);
        e.payload = STANDARD.encode(b"{}");
        assert!(e.check(&key).is_err());
    }
}
