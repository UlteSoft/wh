//! Short-lived local sessions. Browser credentials stay on the Hub page.
//! A token session keeps its scoped credential in agent memory only.
pub mod credentials;
mod provider;
mod token;
use crate::repository;
use crate::schema::{hash, new_id, uuid};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tungstenite::{
    Message, WebSocket,
    handshake::server::{ErrorResponse, Request, Response},
    protocol::WebSocketConfig,
};

const LIMIT: usize = 48 * 1024 * 1024;
const PAIR: Duration = Duration::from_secs(300);
const SESSION: Duration = Duration::from_secs(3600);
const IDLE: Duration = Duration::from_secs(900);
const COMMAND: Duration = Duration::from_secs(300);
fn directory(https: bool) -> Result<PathBuf> {
    let dir = if let Some(p) = std::env::var_os("WH_RUNTIME_DIR").filter(|_| !https) {
        PathBuf::from(p)
    } else if let Some(p) = std::env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(p).join(if https { "wasm-git" } else { "wh" })
    } else {
        PathBuf::from(std::env::var_os("HOME").context("no runtime directory")?).join(if https {
            ".local/state/wasm-git"
        } else {
            ".local/state/wh-agent"
        })
    };
    ensure!(dir.is_absolute(), "expected an absolute runtime directory");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir)?;
    let m = fs::symlink_metadata(&dir)?;
    ensure!(
        m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == fs::metadata("/proc/self")?.uid(),
        "wh runtime directory must be private (0700)"
    );
    Ok(dir)
}
fn local_path() -> Result<PathBuf> {
    Ok(directory(false)?.join("client.sock"))
}
struct Socket {
    listener: UnixListener,
    path: PathBuf,
    _lock: File,
}
impl Drop for Socket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
impl Socket {
    fn bind(dir: PathBuf, name: &str, lock_name: &str) -> Result<Self> {
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(lock_name))?;
        lock.try_lock().context(
            "wh is already connecting or signed in; use wh auth status or wh auth logout",
        )?;
        let path = dir.join(name);
        if let Ok(meta) = path.symlink_metadata() {
            ensure!(meta.file_type().is_socket(), "unexpected wh socket file");
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path,
            _lock: lock,
        })
    }
}
struct Bound {
    client: Socket,
    https: Option<Socket>,
}
impl Bound {
    fn open() -> Result<Self> {
        Ok(Self {
            client: Socket::bind(directory(false)?, "client.sock", "agent.lock")?,
            https: None,
        })
    }
    fn register(&mut self, origin: &str) -> Result<()> {
        let name = repository::socket_name(origin);
        self.https = Some(
            Socket::bind(directory(true)?, &name, &format!("{name}.lock"))
                .context("cannot register wasm-git HTTPS access")?,
        );
        Ok(())
    }
    fn accept(&self) -> io::Result<(UnixStream, bool)> {
        match self.client.listener.accept() {
            Ok((client, _)) => Ok((client, false)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let Some(https) = &self.https else {
                    return Err(e);
                };
                https.listener.accept().map(|(s, _)| (s, true))
            }
            Err(e) => Err(e),
        }
    }
}
impl Bound {
    fn token_listener(&self) -> &UnixListener {
        &self.client.listener
    }
}
fn recv(s: &mut UnixStream) -> Result<Value> {
    let mut len = [0; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    ensure!((1..=LIMIT).contains(&n), "invalid local message length");
    let mut bytes = vec![0; n];
    s.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn send(s: &mut UnixStream, data: &Value) -> Result<()> {
    let b = serde_json::to_vec(data)?;
    ensure!(b.len() <= LIMIT, "local message too large");
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(&b)?;
    Ok(())
}
pub fn running() -> Result<bool> {
    let path = local_path()?;
    if !path.exists() {
        return Ok(false);
    }
    let lock = File::options()
        .write(true)
        .open(path.with_file_name("agent.lock"))?;
    Ok(lock.try_lock().is_err())
}
pub fn request(message: Value) -> Result<Value> {
    if let Some(session) = token::environment()? {
        return session.request(&message);
    }
    if !running()? {
        if let Some(session) = credentials::saved()? {
            return session.request(&message);
        }
    }
    local_request(message)
}
pub fn ensure_git() -> Result<()> {
    if running()? {
        let status = local_request(json!({"kind":"status"}))?;
        if status["body"]["repositoryHttps"] == 1 {
            ensure!(
                std::env::var_os("WH_TOKEN").is_none(),
                "unset WH_TOKEN to use the running provider"
            );
            return Ok(());
        }
    }
    setup_git(false)
}
pub fn setup_git(write: bool) -> Result<()> {
    if !running()? {
        let session = match token::environment()? {
            Some(s) => s,
            None => credentials::saved()?.context("run wh auth login first")?,
        };
        session.identity()?;
        let (hub, secret) = session.into_parts();
        start(&hub, Some(secret), false, false, false)?;
    } else {
        ensure!(
            std::env::var_os("WH_TOKEN").is_none(),
            "unset WH_TOKEN or disconnect the existing agent first"
        );
        let s = local_request(json!({"kind":"status"}))?;
        if s["body"]["mode"] != "token" {
            ensure!(
                s["body"]["repositoryHttps"] == 1 && (!write || s["body"]["write"] == true),
                "pair with browser repository support and the requested permissions"
            );
            return Ok(());
        }
    }
    let r = local_request(json!({"kind":"setup_git","write":write}))?;
    ensure!(
        r["status"] == 200,
        "could not register wasm-git provider: {}",
        r["error"]
    );
    eprintln!(
        "wasm-git provider active for {}. Unset WH_TOKEN if set, then use wh auth logout to disconnect.",
        r["body"]["hub"]
    );
    Ok(())
}
fn local_request(mut message: Value) -> Result<Value> {
    let mut s = UnixStream::connect(local_path()?).context(
        "no browser connection or token session; run wh auth login --hub https://your-hub",
    )?;
    s.set_read_timeout(Some(COMMAND + Duration::from_secs(15)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let id = new_id()?;
    message["id"] = json!(id);
    send(&mut s, &message)?;
    let reply = recv(&mut s)
        .context("wh disconnected; check the operation in ROS Hub before retrying a write")?;
    ensure!(reply["id"] == id, "invalid response ID");
    Ok(reply)
}
pub(crate) fn safe_origin(hub: &str) -> Result<()> {
    let url = url::Url::parse(hub)?;
    ensure!(
        url.scheme() == "https" && url.origin().ascii_serialization() == hub,
        "use a canonical HTTPS origin without path or trailing slash"
    );
    Ok(())
}
fn resource(path: &str, hub: &str) -> Option<(&'static str, String)> {
    Some(match path {
        "/" => (
            "text/html; charset=utf-8",
            include_str!("relay.html").into(),
        ),
        "/relay.js" => (
            "text/javascript; charset=utf-8",
            format!(
                "const hubOrigin = {};\n{}",
                serde_json::to_string(hub).ok()?,
                include_str!("relay.js")
            ),
        ),
        "/relay.css" => ("text/css", include_str!("relay.css").into()),
        _ => return None,
    })
}
fn http(mut tcp: TcpStream, host: &str, hub: &str) -> Result<()> {
    let mut buf = Vec::new();
    let mut stream = BufReader::new((&tcp).take(16384));
    while stream.read_until(b'\n', &mut buf)? != 0 && !buf.ends_with(b"\r\n\r\n") {}
    let req = std::str::from_utf8(&buf)?;
    let mut lines = req.lines();
    let mut path = lines.next().unwrap_or("").split_whitespace();
    ensure!(path.next() == Some("GET"), "expected GET");
    let (mime, body) = resource(path.next().unwrap_or(""), hub).context("unknown path")?;
    let hosts: Vec<_> = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .collect();
    ensure!(
        hosts == [host] && req.ends_with("\r\n\r\n"),
        "unexpected host"
    );
    write!(
        tcp,
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src ws://{host}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}
fn exact_origin(req: &Request, host: &str) -> bool {
    let unique = |key: &str, want: &str| {
        let mut h = req.headers().get_all(key).iter();
        h.next().is_some_and(|v| v == want) && h.next().is_none()
    };
    req.uri().to_string() == "/v1"
        && unique("host", host)
        && unique("origin", &format!("http://{host}"))
}
fn accept_client(
    tcp: TcpStream,
    host: &str,
    hub: &str,
    code: &str,
) -> Result<(WebSocket<TcpStream>, String)> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(LIMIT))
        .max_frame_size(Some(LIMIT));
    let mut ws = tungstenite::accept_hdr_with_config(
        tcp,
        |req: &Request, res: Response| {
            if exact_origin(req, host) {
                Ok(res)
            } else {
                let mut err = ErrorResponse::new(None);
                *err.status_mut() = tungstenite::http::StatusCode::FORBIDDEN;
                Err(err)
            }
        },
        Some(config),
    )
    .map_err(|_| anyhow::anyhow!("invalid browser handshake"))?;
    let msg = ws.read()?;
    ensure!(msg.is_text() && msg.len() < 2048, "invalid pairing");
    let v: Value = serde_json::from_str(msg.to_text()?)?;
    let who = v["principal"].as_str().context("missing identity")?;
    uuid(who)?;
    let proof = v["code"].as_str().unwrap_or("");
    ensure!(
        v["kind"] == "authorize"
            && v["origin"] == hub
            && bool::from(code.as_bytes().ct_eq(proof.as_bytes())),
        "pairing failed"
    );
    Ok((ws, who.into()))
}
// Local logout must also work while a token is revoked or the Hub is offline.
fn wrong_logout_hub(client: &mut UnixStream, req: &Value, hub: &str) -> Result<bool> {
    if req["kind"] == "logout_at" && req["hub"] != hub {
        send(
            client,
            &json!({"id":req["id"],"status":400,"error":"connected to a different Hub"}),
        )?;
        return Ok(true);
    }
    Ok(false)
}
// A second command cannot queue a write to run under a later account.
// Logout is also available during pairing and while a dialog is open.
fn interrupted(bound: &Bound, hub: &str) -> Result<bool> {
    let (mut stream, https) = match bound.accept() {
        Ok(pair) => pair,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let req = recv(&mut stream)?;
    let id = req["id"].as_str().context("invalid request ID")?;
    uuid(id)?;
    if !https && wrong_logout_hub(&mut stream, &req, hub)? {
        return Ok(false);
    }
    if !https && matches!(req["kind"].as_str(), Some("logout" | "logout_at")) {
        send(
            &mut stream,
            &json!({"id":id,"status":200,"body":{"connected":false}}),
        )?;
        return Ok(true);
    }
    send(
        &mut stream,
        &json!({"version":1,"id":id,"status":409,"error":"pairing or another command is pending"}),
    )?;
    Ok(false)
}

fn pair(
    bound: &Bound,
    listener: TcpListener,
    hub: &str,
    code: &str,
) -> Result<(WebSocket<TcpStream>, String)> {
    let host = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;
    let end = Instant::now() + PAIR;
    let mut failures = 0;
    while Instant::now() < end && failures < 5 {
        ensure!(!interrupted(bound, hub)?, "pairing cancelled");
        match listener.accept() {
            Ok((tcp, _)) => {
                tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
                tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut buf = [0; 8];
                if tcp.peek(&mut buf).ok() == Some(buf.len()) && &buf == b"GET /v1 " {
                    if let Ok(ok) = accept_client(tcp, &host, hub, code) {
                        return Ok(ok);
                    }
                    failures += 1;
                } else {
                    let _ = http(tcp, &host, hub);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e.into()),
        }
    }
    bail!("browser approval expired or was refused")
}
fn send_ws(ws: &mut WebSocket<TcpStream>, v: Value) -> Result<()> {
    let raw = serde_json::to_string(&v)?;
    ensure!(raw.len() <= LIMIT, "message too large");
    ws.send(Message::Text(raw.into()))?;
    Ok(())
}
fn serve_client(
    bound: &Bound,
    mut client: UnixStream,
    https: bool,
    ws: &mut WebSocket<TcpStream>,
    hub: &str,
    who: &str,
    end: Instant,
) -> Result<bool> {
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;
    let req = recv(&mut client)?;
    let req = if https {
        let id = req["id"].clone();
        match repository::command(req, hub, who) {
            Ok(command) => command,
            Err(e) => {
                send(
                    &mut client,
                    &json!({"version":1,"id":id,"status":400,"error":e.to_string()}),
                )?;
                return Ok(true);
            }
        }
    } else {
        req
    };
    let id = req["id"].as_str().context("invalid request ID")?;
    uuid(id)?;
    if !https && wrong_logout_hub(&mut client, &req, hub)? {
        return Ok(true);
    }
    if !https && matches!(req["kind"].as_str(), Some("logout" | "logout_at")) {
        send(
            &mut client,
            &json!({"id":id,"status":200,"body":{"connected":false}}),
        )?;
        return Ok(false);
    }
    if req["hub"].as_str().is_some_and(|expected| expected != hub) {
        send(
            &mut client,
            &json!({"id":id,"status":400,"error":"target origin differs from the connected Hub"}),
        )?;
        return Ok(true);
    }
    let deadline = end.min(Instant::now() + COMMAND);
    if req["kind"] == "whoami" {
        send_ws(
            ws,
            json!({"id":id,"kind":"call","operation":"identity.self","input":{}}),
        )?;
    } else {
        send_ws(ws, req.clone())?;
    }
    // Cancel outstanding consent on terminal exit or explicit logout.
    client.set_nonblocking(true)?;
    ws.get_mut().set_nonblocking(true)?;
    loop {
        if Instant::now() >= deadline || interrupted(bound, hub)? {
            return Ok(false);
        }
        match client.read(&mut [0u8; 1]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            _ => return Ok(false),
        }
        match ws.get_ref().peek(&mut [0; 1]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30))
            }
            Ok(0) => return Ok(false),
            Ok(_) => break,
            Err(e) => return Err(e.into()),
        }
    }
    client.set_nonblocking(false)?;
    ws.get_mut().set_nonblocking(false)?;
    ws.get_mut()
        .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
    let msg = ws.read()?;
    ensure!(msg.is_text(), "browser disconnected");
    let mut result: Value = serde_json::from_str(msg.to_text()?)?;
    ensure!(
        result["id"] == id && result["principal"] == who,
        "browser identity changed"
    );
    result["hub"] = json!(hub);
    if req["kind"] == "status" {
        result["remainingSeconds"] = json!(end.saturating_duration_since(Instant::now()).as_secs());
        result["idleTimeoutSeconds"] = json!(IDLE.as_secs());
    }
    let active = result["disconnect"] != true;
    if https {
        result = repository::response(result);
    }
    send(&mut client, &result)?;
    Ok(active)
}
fn run(mut bound: Bound, mut ws: WebSocket<TcpStream>, hub: &str, principal: &str) -> Result<()> {
    bound.register(hub)?;
    let now = Instant::now();
    let end = now + SESSION;
    let mut last = now;
    ws.get_mut()
        .set_write_timeout(Some(Duration::from_secs(10)))?;
    send_ws(
        &mut ws,
        json!({"kind":"connected","lifetime":SESSION.as_secs(),"idle":IDLE.as_secs()}),
    )?;
    println!("Connected to {hub} as {principal}");
    io::stdout().flush()?;
    while Instant::now() < end && last.elapsed() < IDLE {
        match bound.accept() {
            Ok((client, https)) => {
                if !serve_client(&bound, client, https, &mut ws, hub, principal, end)? {
                    break;
                }
                last = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                ws.get_ref().set_nonblocking(true)?;
                let idle = matches!(ws.get_ref().peek(&mut [0;1]),Err(ref e) if e.kind()==io::ErrorKind::WouldBlock);
                ws.get_ref().set_nonblocking(false)?;
                if !idle {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let _ = ws.close(None);
    Ok(())
}
fn serve(hub: &str, open: bool, clipboard: bool) -> Result<()> {
    safe_origin(hub)?;
    let bound = Bound::open()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
    let code: String = random
        .iter()
        .map(|v| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(v % 32) as usize] as char)
        .collect();
    let challenge = hash(format!("wh-v1\n{hub}\n{port}\n{code}").as_bytes());
    let url = format!("{hub}/auth/login#wh={port}.{challenge}");
    println!("Open {url}\nPairing code: {code}");
    io::stdout().flush()?;
    if clipboard {
        credentials::copy_code(&code);
    }
    if open {
        let browser = std::env::var_os("WH_BROWSER").unwrap_or_else(|| "xdg-open".into());
        match Command::new(browser)
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(_) => println!(
                "Could not start a browser. Open the URL on this computer or use --with-token."
            ),
        }
    }
    let (ws, who) = pair(&bound, listener, hub, &code)?;
    run(bound, ws, hub, &who)
}
pub(super) fn start(
    hub: &str,
    secret: Option<String>,
    no_open: bool,
    foreground: bool,
    clipboard: bool,
) -> Result<()> {
    let token_login = secret.is_some();
    if foreground {
        return match secret {
            Some(secret) => token::serve(hub, secret),
            None => serve(hub, !no_open, clipboard),
        };
    }
    let mut broker = Command::new(std::env::current_exe()?);
    broker
        .env_remove("WH_TOKEN")
        .args(["auth", "login", "--foreground", "--hub", hub]);
    if token_login {
        broker.arg("--with-token").stdin(Stdio::piped());
    } else {
        broker
            .arg(if no_open { "--no-open" } else { "--web" })
            .stdin(Stdio::null());
    }
    if clipboard {
        broker.arg("--clipboard");
    }
    let mut child = broker
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(secret) = secret {
        child.stdin.take().unwrap().write_all(secret.as_bytes())?;
    }
    let mut output = BufReader::new(child.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        if output.read_line(&mut line)? == 0 {
            let result = child.wait_with_output()?;
            let reason = String::from_utf8_lossy(&result.stderr);
            if !reason.is_empty() {
                bail!("login failed: {}", reason.trim());
            }
            bail!("login failed; check wh auth status or retry with --foreground");
        }
        if line.starts_with("Connected to ") {
            print!("{line}");
            return Ok(());
        }
        eprint!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_loopback_origin() {
        let req = |host: &str, origin: &str, path: &str| {
            Request::builder()
                .uri(path)
                .header("host", host)
                .header("origin", origin)
                .body(())
                .unwrap()
        };
        let host = "127.0.0.1:18888";
        let origin = "http://127.0.0.1:18888";
        assert!(exact_origin(&req(host, origin, "/v1"), host));
        assert!(!exact_origin(
            &req(host, "https://other.example", "/v1"),
            host
        ));
        assert!(!exact_origin(&req("localhost", origin, "/v1"), host));
        assert!(!exact_origin(&req(host, origin, "/v1?other"), host));
    }
    #[test]
    fn login_requires_https_and_canonical_origin() {
        assert!(safe_origin("https://hub.example").is_ok());
        for origin in [
            "http://hub.example",
            "https://u@hub.example",
            "https://hub.example/login",
            "https://hub.example/#fragment",
        ] {
            assert!(safe_origin(origin).is_err())
        }
    }
}
