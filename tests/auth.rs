use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn cli(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wh"));
    cmd.env_clear().env("WH_RUNTIME_DIR", dir.path());
    cmd
}
fn private() -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}
#[test]
fn cannot_grant_access_without_pairing() {
    let tmp = private();
    for args in [
        &["whoami"][..],
        &["api", "list"],
        &["auth", "status"],
        &["auth", "reauth", "--scope", "project-access"],
    ] {
        assert!(!cli(&tmp).args(args).output().unwrap().status.success());
    }
}
#[test]
fn refuses_shared_runtime_directory() {
    let tmp = private();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let res = cli(&tmp)
        .args([
            "auth",
            "login",
            "--foreground",
            "--no-open",
            "--hub",
            "https://hub.example",
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("private"));
}
#[test]
fn can_cancel_pending_browser_pairing() {
    let tmp = private();
    let mut agent = cli(&tmp)
        .args([
            "auth",
            "login",
            "--foreground",
            "--no-open",
            "--hub",
            "https://hub.example",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(agent.stdout.take().unwrap()).lines();
    let url = lines.next().unwrap().unwrap();
    let line = lines.next().unwrap().unwrap();
    let code = line.strip_prefix("Pairing code: ").unwrap();
    assert!(url.starts_with("Open https://hub.example/auth/login#wh="));
    assert!(!url.contains(code));
    assert_eq!(code.len(), 12);
    let path = tmp.path().join("client.sock");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let read = cli(&tmp).arg("whoami").output().unwrap();
    assert!(!read.status.success());
    assert!(String::from_utf8_lossy(&read.stderr).contains("409"));
    let wrong = cli(&tmp)
        .args(["auth", "logout", "--hostname", "other.example"])
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("different Hub"));
    assert!(path.exists());
    assert!(
        cli(&tmp)
            .args(["auth", "logout", "--hostname", "hub.example"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!agent.wait().unwrap().success());
    assert!(!path.exists());
}

#[test]
fn headless_login_requires_explicit_stdin_and_keeps_secrets_out_of_errors() {
    let tmp = private();
    let login = ["auth", "login", "--hub", "https://hub.example"];
    let result = cli(&tmp).args(login).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--with-token"));
    for conflict in ["--web", "--no-open"] {
        let result = cli(&tmp)
            .args(login)
            .args(["--with-token", conflict])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
    }
    for token in [
        "private-value",
        "wrt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let result = cli(&tmp)
            .env("WH_TOKEN", token)
            .env("WH_HUB", "https://hub.example")
            .args(login)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(token));
    }
    let token = "p".repeat(43);
    let result = cli(&tmp)
        .env("WH_TOKEN", &token)
        .env("WH_HUB", "https://other.example")
        .args(login)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("differs from WH_HUB"));
    assert!(!tmp.path().join("client.sock").exists());
}

#[test]
fn default_desktop_and_explicit_web_launch_the_pairing_url() {
    use std::time::Duration;
    for desktop in [true, false] {
        let tmp = private();
        let opener = tmp.path().join("xdg-open");
        fs::write(
            &opener,
            "#!/bin/sh\nprintf '%s' \"$1\" > \"$WH_RUNTIME_DIR/opened\"\n",
        )
        .unwrap();
        fs::set_permissions(&opener, fs::Permissions::from_mode(0o700)).unwrap();
        let mut login = cli(&tmp);
        login.env("PATH", tmp.path()).args([
            "auth",
            "login",
            "--foreground",
            "--hub",
            "https://hub.example",
        ]);
        if desktop {
            login.env("DISPLAY", ":1");
        } else {
            login.arg("-w");
        }
        let mut agent = login
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(agent.stdout.take().unwrap()).lines();
        let url = lines.next().unwrap().unwrap();
        let code = lines.next().unwrap().unwrap();
        let path = tmp.path().join("opened");
        for _ in 0..100 {
            if fs::read_to_string(&path).is_ok_and(|v| !v.is_empty()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = cli(&tmp).args(["auth", "logout"]).output().unwrap();
        assert!(out.status.success());
        assert!(!agent.wait().unwrap().success());
        let opened = fs::read_to_string(path).unwrap();
        assert!(opened.starts_with("https://hub.example/auth/login#wh="));
        assert_eq!(url, format!("Open {opened}"));
        assert!(!opened.contains(code.strip_prefix("Pairing code: ").unwrap()));
    }
}

#[test]
fn clipboard_is_opt_in_and_receives_only_the_one_time_code() {
    let tmp = private();
    let helper = tmp.path().join("xclip");
    fs::write(&helper, "#!/bin/sh\n/bin/cat > \"$WH_RUNTIME_DIR/clip\"\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut agent = cli(&tmp)
        .env("PATH", tmp.path())
        .args([
            "auth",
            "login",
            "--hostname",
            "Hub.EXAMPLE:8443",
            "--no-open",
            "--foreground",
            "--clipboard",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(agent.stdout.take().unwrap()).lines();
    assert!(
        lines
            .next()
            .unwrap()
            .unwrap()
            .starts_with("Open https://hub.example:8443/auth/login#wh=")
    );
    let code = lines.next().unwrap().unwrap();
    let out = cli(&tmp).args(["auth", "logout"]).output().unwrap();
    assert!(out.status.success());
    assert!(!agent.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(tmp.path().join("clip")).unwrap(),
        code.strip_prefix("Pairing code: ").unwrap()
    );
    for arg in [
        "http://hub.example",
        "x@y",
        "localhost/path",
        "hub.example?test",
    ] {
        assert_eq!(
            cli(&tmp)
                .args(["auth", "login", "--hostname", arg])
                .output()
                .unwrap()
                .status
                .code(),
            Some(2)
        );
    }
    assert_eq!(
        cli(&tmp)
            .args(["auth", "login", "--clipboard", "--with-token"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}
