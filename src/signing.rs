//! Signing is separate from login, deployment keygen and the browser relay.
//! Only a sealed seed, public registration and signatures may cross the relay.
use crate::{
    agent,
    schema::{hash, hex, identifier, new_id, read, uuid},
};
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Subcommand;
use ed25519_dalek::{Signer, SigningKey, pkcs8::EncodePublicKey};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::{Zeroize, Zeroizing};

const HOST: &str = "55cc88a4-452e-4d77-b398-faa63992d3dd";
const FORMAT: &str = "wh-argon2id-aes256gcm-v1";

#[derive(Subcommand)]
pub enum Command {
    /// Generate a new signing key completely offline. No Hub or network required.
    Generate {
        #[arg(long)]
        name: Option<String>,
    },
    /// Register this device for a resource's actual owner. Generates locally unless --key is given.
    Setup {
        resource: String,
        #[arg(long, conflicts_with = "key")]
        name: Option<String>,
        #[arg(long)]
        key: Option<String>,
    },
    /// Show active signing keys available in the resource's workspace.
    List { resource: String },
    /// Revoke a specific signing key and erase the online envelope.
    Revoke { resource: String, key: String },
}

fn check_id(id: &str) -> Result<()> {
    uuid(id)?;
    ensure!(
        id.bytes().all(|b| !b.is_ascii_uppercase()),
        "noncanonical ID"
    );
    Ok(())
}
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().context("incomplete signing response")
}
fn id<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    let s = field(value, name)?;
    check_id(s)?;
    Ok(s)
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut v = [0; N];
    getrandom::fill(&mut v).map_err(|_| anyhow!("secure random source unavailable"))?;
    Ok(v)
}
fn line(prompt: &str) -> Result<String> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "interactive terminal required"
    );
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_owned())
}
fn confirm(value: &str) -> Result<()> {
    let expected = &value[value.len() - 6..];
    ensure!(
        line(&format!(
            "Confirm the details above. Type {expected} to approve: "
        ))? == expected,
        "cancelled"
    );
    Ok(())
}
// Hide input *before* displaying either prompt. A paste or a very fast
// terminal can otherwise be echoed while the password reader opens /dev/tty.
struct PrivatePrompt {
    tty: File,
    original: rustix::termios::Termios,
}
impl PrivatePrompt {
    fn start() -> Result<Self> {
        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
        let tty = File::options().read(true).write(true).open("/dev/tty")?;
        let original = tcgetattr(&tty)?;
        let guard = Self { tty, original };
        let mut hidden = guard.original.clone();
        let echo = LocalModes::ECHO | LocalModes::ECHONL;
        hidden.local_modes.remove(echo);
        tcsetattr(&guard.tty, OptionalActions::Flush, &hidden)?;
        ensure!(
            !tcgetattr(&guard.tty)?.local_modes.intersects(echo),
            "cannot hide terminal input"
        );
        Ok(guard)
    }
}
impl Drop for PrivatePrompt {
    fn drop(&mut self) {
        use rustix::termios::{OptionalActions, tcsetattr};
        let _ = tcsetattr(&self.tty, OptionalActions::Flush, &self.original);
    }
}

fn password(new: bool) -> Result<Zeroizing<String>> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "interactive terminal required"
    );
    let _prompt = PrivatePrompt::start()?;
    let p = Zeroizing::new(rpassword::prompt_password(if new {
        "New local signing passphrase (at least 14 characters, never reuse your Hub password): "
    } else {
        "Local signing passphrase: "
    })?);
    if new {
        ensure!(
            p.trim().chars().count() >= 14,
            "use a long, unique signing passphrase"
        );
        let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        ensure!(p == again, "passphrases do not match");
    }
    Ok(p)
}

fn store_path(binding: &str) -> Result<PathBuf> {
    check_id(binding)?;
    let home = PathBuf::from(std::env::var_os("HOME").context("missing HOME")?);
    ensure!(home.is_absolute(), "absolute HOME required");
    let dir = home.join(".wh-signing");
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    private(&dir, true)?;
    Ok(dir.join(binding))
}
fn private(path: &Path, dir: bool) -> Result<()> {
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.uid() == fs::metadata("/proc/self")?.uid()
            && info.mode() & 0o077 == 0
            && (if dir {
                info.is_dir()
            } else {
                info.is_file() && info.nlink() == 1
            }),
        "expected a private, user-owned signing directory (0700) or device file (0600)"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    version: u8,
    binding: String,
    name: String,
    public: String,
    salt: [u8; 16],
    secret: [u8; 32],
    // Only present during initial provisioning, never a plaintext signing key.
    pending: Option<String>,
    pin: Option<String>,
}
impl Drop for Device {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn spki(key: &SigningKey) -> Result<String> {
    Ok(STANDARD.encode(key.verifying_key().to_public_key_der()?.as_bytes()))
}
fn fingerprint(public: &str) -> Result<String> {
    Ok(hash(&STANDARD.decode(public)?))
}
fn decode(value: &str, bytes: usize) -> Result<Vec<u8>> {
    ensure!(hex(value, bytes * 2), "invalid sealed object");
    (0..bytes)
        .map(|i| Ok(u8::from_str_radix(&value[2 * i..2 * i + 2], 16)?))
        .collect()
}
impl Device {
    fn save(&self, create: bool) -> Result<()> {
        let path = store_path(&self.binding)?;
        let parent = path.parent().unwrap();
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer(&mut file, self)?;
        file.as_file().sync_all()?;
        if create {
            file.persist_noclobber(&path)?;
        } else {
            private(&path, false)?;
            file.persist(&path)?;
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }
    fn load(binding: &str) -> Result<Self> {
        let path = store_path(binding)?;
        private(&path, false).context("key unavailable on this device")?;
        let data = Zeroizing::new(read(&path, 4096)?);
        let d: Self =
            serde_json::from_slice(&data).map_err(|_| anyhow!("invalid local device record"))?;
        ensure!(
            d.version == 1 && d.binding == binding && identifier(&d.name) && d.name.len() <= 40,
            "invalid device binding"
        );
        Ok(d)
    }
    fn aead(&self, pass: &str) -> Result<LessSafeKey> {
        // RFC 9106, second recommended Argon2id profile. Additional input is
        // an independent random local secret, never the Hub login credential.
        let params =
            Params::new(65536, 3, 4, Some(32)).map_err(|_| anyhow!("invalid Argon2 parameters"))?;
        let kdf =
            Argon2::new_with_secret(&self.secret, Algorithm::Argon2id, Version::V0x13, params)
                .map_err(|_| anyhow!("cannot initialize Argon2id"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        kdf.hash_password_into(pass.as_bytes(), &self.salt, key.as_mut())
            .map_err(|_| anyhow!("cannot derive key"))?;
        Ok(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, key.as_ref())
                .map_err(|_| anyhow!("cannot initialize encryption"))?,
        ))
    }
    fn aad(&self) -> Vec<u8> {
        json!([FORMAT, self.binding, self.name, self.public])
            .to_string()
            .into_bytes()
    }
    fn create(name: Option<String>, pass: &str) -> Result<(Self, SigningKey)> {
        let binding = new_id()?;
        let name = name.unwrap_or_else(|| format!("wh-{}", &binding[..8]));
        ensure!(
            identifier(&name) && name.len() <= 40,
            "use a short key name with letters, digits, dot, dash or underscore"
        );
        let seed = Zeroizing::new(random::<32>()?);
        let key = SigningKey::from_bytes(&seed);
        let mut d = Self {
            version: 1,
            binding,
            name,
            public: spki(&key)?,
            secret: random()?,
            salt: random()?,
            pending: None,
            pin: None,
        };
        // A fresh salt, device secret and nonce for every key. No re-encryption or nonce reuse.
        let nonce = random::<12>()?;
        let mut buf = Zeroizing::new(Vec::with_capacity(48));
        buf.extend_from_slice(seed.as_ref());
        d.aead(pass)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(d.aad()),
                &mut *buf,
            )
            .map_err(|_| anyhow!("could not seal signing key"))?;
        d.pending = Some(
            nonce
                .iter()
                .chain(buf.iter())
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
        Ok((d, key))
    }
    fn unlock(&self, wrapped: &str, pass: &str) -> Result<SigningKey> {
        let mut buf = Zeroizing::new(decode(wrapped, 60)?);
        let (iv, body) = buf.split_at_mut(12);
        let nonce = Nonce::try_assume_unique_for_key(iv).map_err(|_| anyhow!("invalid nonce"))?;
        let seed = self
            .aead(pass)?
            .open_in_place(nonce, Aad::from(self.aad()), body)
            .map_err(|_| anyhow!("unlock failed; check your device, passphrase and key"))?;
        let key = SigningKey::from_bytes((&*seed).try_into()?);
        ensure!(spki(&key)? == self.public, "public key mismatch");
        Ok(key)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Owner {
    kind: String,
    id: String,
}
impl Owner {
    fn verify(&self, principal: &str) -> Result<()> {
        check_id(&self.id)?;
        ensure!(
            self.kind == "organization" || (self.kind == "personal" && self.id == principal),
            "unexpected owner"
        );
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    format: String,
    owner: Owner,
    workspace_id: String,
    #[serde(rename = "storage_region")]
    region: String,
    key_binding_id: String,
    name: String,
    public_key_spki: String,
    wrapped: String,
    proof: String,
}
impl Registration {
    fn bytes(&self) -> Vec<u8> {
        format!(
            "wasmros-hub/online-key/v1\n{}",
            json!([
                self.format,
                self.owner.kind,
                self.owner.id,
                self.workspace_id,
                self.region,
                self.key_binding_id,
                self.name,
                self.public_key_spki,
                self.wrapped
            ])
        )
        .into_bytes()
    }
    fn pin(&self, hub: &str) -> String {
        hash(&[hub.as_bytes(), b"\n", &self.bytes()].concat())
    }
}

struct Session {
    hub: String,
    principal: String,
}
impl Session {
    fn current() -> Result<Self> {
        let reply = agent::request(json!({"kind":"status"}))
            .map_err(|_| anyhow!("run wh auth login first"))?;
        let body = &reply["body"];
        let hub = reply["hub"]
            .as_str()
            .context("use wh auth login --web for signing")?;
        let url = url::Url::parse(hub)?;
        ensure!(
            reply["status"] == 200
                && body["connected"] == true
                && url.scheme() == "https"
                && url.origin().ascii_serialization() == hub,
            "invalid authenticated site"
        );
        Ok(Self {
            hub: hub.into(),
            principal: id(body, "principal")?.into(),
        })
    }
    fn call(&self, op: &str, mut input: Value, command: Option<&str>) -> Result<Value> {
        if let Some(v) = command {
            check_id(v)?;
            input["headers"] = json!({"x-hub-operation-id":v});
            eprintln!("If paired with a browser, approve the operation in the Hub tab.");
        }
        let mut reply=agent::request(json!({"kind":"call","hub":self.hub,"operation":op,"input":input,"write":command.is_some()}))
            .map_err(|_|anyhow!("cannot reach the authenticated Hub"))?;
        ensure!(
            reply["status"] == 200
                && reply.get("error").is_none()
                && reply["principal"] == self.principal
                && reply["hub"] == self.hub,
            "{op} was not accepted ({}). Check login, scope and key status.",
            reply["status"].as_u64().unwrap_or(0)
        );
        Ok(reply["body"].take())
    }
    fn scope(&self, resource: &str) -> Result<(Value, Owner, String, bool, Vec<Value>)> {
        check_id(resource)?;
        let r = self.call(
            "resources.get",
            json!({"params":{"resourceId":resource}}),
            None,
        )?;
        ensure!(id(&r, "id")? == resource, "wrong resource");
        let region = field(&r, "storage_region")?;
        ensure!(matches!(region, "CN" | "EU" | "INTL"), "invalid region");
        let project = id(&r, "projectId")?;
        let workspace = id(&r, "workspaceId")?;
        let scope = json!({"resourceId":resource,"workspaceId":workspace,"projectId":project});
        let mut query = scope.clone();
        query["purpose"] = json!(if r["kind"] == "application" {
            "release_manifest"
        } else {
            "release_module"
        });
        query["limit"] = json!(100);
        let mut keys = Vec::new();
        let mut access = None;
        loop {
            let response = self.call("signing.options.list", json!({"query":query}), None)?;
            let current = &response["online"];
            ensure!(
                current.is_object(),
                "online signing unavailable for this workspace"
            );
            ensure!(
                access.as_ref().is_none_or(|a| a == current),
                "ownership changed"
            );
            access = Some(current.clone());
            keys.extend(
                response["items"]
                    .as_array()
                    .context("missing keys")?
                    .iter()
                    .filter(|k| k["hostId"] == HOST && k["custody"] == "online")
                    .cloned(),
            );
            if response["next"].is_null() {
                break;
            }
            let next = id(&response, "next")?;
            ensure!(
                query["after"].as_str().is_none_or(|old| next > old),
                "invalid page cursor"
            );
            query["after"] = json!(next);
        }
        let access = access.context("missing access")?;
        let owner: Owner = serde_json::from_value(access["owner"].clone())?;
        owner.verify(&self.principal)?;
        eprintln!(
            "Hub {}\nAccount {}\nOwner {} {}\nWorkspace {} · {}\nProject {}\nResource {}",
            self.hub, self.principal, owner.kind, owner.id, workspace, region, project, resource
        );
        Ok((
            scope,
            owner,
            region.into(),
            access["canManage"] == true,
            keys,
        ))
    }
}

fn print_key(key: &Value) -> Result<()> {
    let binding = id(key, "keyBindingId")?;
    let name = field(key, "name")?;
    let fp = field(key, "keyFingerprint")?;
    ensure!(
        hex(fp, 64) && identifier(name) && name.len() <= 40,
        "invalid key metadata"
    );
    println!("{name}  {binding}  SHA-256 {fp}");
    Ok(())
}

pub fn manage(cmd: Command) -> Result<()> {
    let (resource, name, existing) = match cmd {
        Command::Generate { name } => {
            let (d, _) = Device::create(name, &password(true)?)?;
            d.save(true)?;
            println!(
                "Offline key {} · SHA-256 {}\nRegister with wh signing setup <resource> --key {}",
                d.binding,
                fingerprint(&d.public)?,
                d.binding
            );
            return Ok(());
        }
        Command::List { resource } => {
            for k in Session::current()?.scope(&resource)?.4 {
                print_key(&k)?;
            }
            return Ok(());
        }
        Command::Revoke { resource, key } => {
            check_id(&key)?;
            let session = Session::current()?;
            let (scope, _, _, manage, keys) = session.scope(&resource)?;
            ensure!(manage, "workspace management permission required");
            print_key(
                keys.iter()
                    .find(|k| k["keyBindingId"] == key)
                    .context("no matching active key")?,
            )?;
            eprintln!("Revocation blocks new publications and erases the sealed online copy.");
            confirm(&key)?;
            let result = session.call(
                "signing.online.revoke",
                json!({"params":{"keyBindingId":key},"body":scope}),
                Some(&new_id()?),
            )?;
            ensure!(
                result["keyBindingId"] == key && result["state"] == "revoked",
                "check revocation status"
            );
            println!("Revoked {key}");
            return Ok(());
        }
        Command::Setup {
            resource,
            name,
            key,
        } => (resource, name, key),
    };
    let session = Session::current()?;
    let (mut body, owner, region, manage, _) = session.scope(&resource)?;
    ensure!(manage, "workspace management permission required");
    eprintln!("Check the owner and workspace independently before enrolling.");
    confirm(&owner.id)?;
    let (mut device, key) = if let Some(binding) = existing {
        let d = Device::load(&binding)?;
        let wrapped = d.pending.as_deref().context("key already registered")?;
        let key = d.unlock(wrapped, &password(false)?)?;
        (d, key)
    } else {
        let pair = Device::create(name, &password(true)?)?;
        pair.0.save(true)?;
        pair
    };
    let mut reg = Registration {
        format: FORMAT.into(),
        owner,
        region,
        workspace_id: id(&body, "workspaceId")?.into(),
        key_binding_id: device.binding.clone(),
        name: device.name.clone(),
        public_key_spki: device.public.clone(),
        wrapped: device.pending.clone().context("missing sealed key")?,
        proof: String::new(),
    };
    let pin = reg.pin(&session.hub);
    ensure!(
        device.pin.as_ref().is_none_or(|p| p == &pin),
        "this key already belongs to another scope"
    );
    device.pin = Some(pin);
    device.save(false)?;
    reg.proof = STANDARD.encode(key.sign(&reg.bytes()).to_bytes());
    drop(key);
    body["key"] = serde_json::to_value(&reg)?;
    let fp = fingerprint(&device.public)?;
    eprintln!("Key {} · SHA-256 {fp}", device.name);
    let result = session
        .call(
            "signing.online.enroll",
            json!({"body":body}),
            Some(&device.binding),
        )
        .with_context(|| {
            format!(
                "Check registration before retrying with wh signing setup {resource} --key {}",
                device.binding
            )
        })?;
    ensure!(
        result["keyBindingId"] == device.binding
            && result["keyFingerprint"] == fp
            && result["hostId"] == HOST
            && result["workspaceId"] == reg.workspace_id
            && result["publicKeySpki"] == device.public,
        "unexpected registration result"
    );
    device.pending = None;
    device.save(false)?;
    println!("Registered {} · {}", device.name, device.binding);
    Ok(())
}

fn material_hash(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    ensure!(f.metadata()?.is_file(), "select a local regular file");
    let mut h = Sha256::new();
    let mut block = [0u8; 65536];
    loop {
        let n = f.read(&mut block)?;
        if n == 0 {
            break;
        }
        h.update(&block[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn deadline(request: &Value) -> Result<()> {
    let expires = OffsetDateTime::parse(field(request, "expiresAt")?, &Rfc3339)?;
    let remaining = (expires - OffsetDateTime::now_utc()).whole_seconds();
    ensure!(
        (1..=901).contains(&remaining),
        "request expired or clock mismatch"
    );
    Ok(())
}

fn payload_bytes(p: &Value) -> Result<Vec<u8>> {
    ensure!(
        p.as_object().is_some_and(|m| m.len() == 12)
            && p["version"] == 1
            && p["hostId"] == HOST
            && p["draftRevision"]
                .as_u64()
                .is_some_and(|n| n <= 9_007_199_254_740_991)
            && matches!(field(p, "purpose")?, "release_module" | "release_manifest")
            && matches!(field(p, "storage_region")?, "CN" | "EU" | "INTL")
            && hex(field(p, "artifactDigest")?, 64)
            && hex(field(p, "keyFingerprint")?, 64),
        "invalid signing payload"
    );
    let parts = json!([
        1,
        id(p, "operationId")?,
        id(p, "workspaceId")?,
        id(p, "projectId")?,
        id(p, "resourceId")?,
        p["draftRevision"],
        p["artifactDigest"],
        id(p, "keyBindingId")?,
        p["purpose"],
        HOST,
        p["keyFingerprint"],
        p["storage_region"]
    ]);
    Ok(format!("wasmros-hub/signing-payload/v1\n{parts}").into_bytes())
}

pub fn sign(operation: String, file: Option<PathBuf>) -> Result<()> {
    check_id(&operation)?;
    let session = Session::current()?;
    let request = session.call(
        "signing.online.challenge",
        json!({"params":{"operationId":operation}}),
        None,
    )?;
    deadline(&request)?;
    ensure!(
        id(&request, "initiatorId")? == session.principal,
        "different signing initiator"
    );
    let p = &request["payload"];
    let data = payload_bytes(p)?;
    let reg: Registration = serde_json::from_value(request["key"].clone())
        .map_err(|_| anyhow!("invalid registration"))?;
    reg.owner.verify(&session.principal)?;
    ensure!(
        reg.format == FORMAT
            && p["operationId"] == operation
            && p["workspaceId"] == reg.workspace_id
            && p["storage_region"] == reg.region
            && p["keyBindingId"] == reg.key_binding_id,
        "wrong request scope"
    );
    let d = Device::load(&reg.key_binding_id)?;
    ensure!(
        d.pending.is_none()
            && d.pin.as_ref() == Some(&reg.pin(&session.hub))
            && d.public == reg.public_key_spki
            && d.name == reg.name
            && p["keyFingerprint"] == fingerprint(&d.public)?,
        "device, key or ownership does not match"
    );
    let file = match file {
        Some(f) => f,
        None => PathBuf::from(line(
            "Path to independently obtained module or canonical manifest: ",
        )?),
    };
    let digest = material_hash(&file)?;
    ensure!(
        p["artifactDigest"] == digest,
        "local file differs from frozen material"
    );
    eprintln!(
        "Hub {}\nAccount {}\nOwner {} {}\nWorkspace {} · {}\nProject {}\nResource {} · revision {}\nPurpose {}\nFile {:?}\nSHA-256 {digest}\nKey {} · {}\nOperation {operation}",
        session.hub,
        session.principal,
        reg.owner.kind,
        reg.owner.id,
        reg.workspace_id,
        reg.region,
        p["projectId"],
        p["resourceId"],
        p["draftRevision"],
        p["purpose"],
        file,
        d.name,
        p["keyFingerprint"]
    );
    confirm(&operation)?;
    let key = d.unlock(&reg.wrapped, &password(false)?)?;
    deadline(&request)?;
    ensure!(
        material_hash(&file)? == digest,
        "file changed during approval"
    );
    let signature = STANDARD.encode(key.sign(&data).to_bytes());
    drop(key);
    let result = session.call(
        "signing.online.answer",
        json!({"params":{"operationId":operation},
        "body":{"operationId":operation,"signature":signature}}),
        Some(&operation),
    )?;
    ensure!(
        result["state"] == "signed"
            && result["operationId"] == operation
            && result["receipt"]["signature"] == signature
            && result["receipt"]["artifactDigest"] == digest,
        "verify original signing operation in Hub"
    );
    println!("Signed {operation}. Check the receipt and confirm publication separately in Hub.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_key_needs_this_device_and_its_passphrase() -> Result<()> {
        let pass = "offline signing test fixture";
        let (mut d, original) = Device::create(None, pass)?;
        let wrap = d.pending.clone().unwrap();
        assert_eq!(
            d.unlock(&wrap, pass)?.verifying_key(),
            original.verifying_key()
        );
        assert!(d.unlock(&wrap, "other passphrase").is_err());
        d.secret[1] ^= 1;
        assert!(d.unlock(&wrap, pass).is_err());
        d.secret[1] ^= 1;
        let mut tampered = wrap.clone();
        tampered.replace_range(0..1, if &wrap[..1] == "0" { "1" } else { "0" });
        assert!(d.unlock(&tampered, pass).is_err());
        d.name = "another-device".into();
        assert!(d.unlock(&wrap, pass).is_err());
        Ok(())
    }
}
