use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;
fn invoke(home: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wh"))
        .env_clear()
        .env("WH_CONFIG_DIR", home.path().join("config"))
        .env("WH_RUNTIME_DIR", home.path().join("runtime"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn command_aliases_do_not_replace_commands_or_evaluate_shell_code() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["config", "set", "hub", "https://hub.example"][..],
        &["alias", "set", "prs", "pr", "list", "--limit", "10"],
        &["alias", "set", "hello", "search", "$(echo hello)"],
        &["prs", "--help"],
    ] {
        let r = invoke(&home, args);
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    }
    let cfg = fs::read(home.path().join("config/profiles.json")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&cfg).unwrap();
    assert_eq!(value["aliases"]["hello"][1], "$(echo hello)");
    assert!(
        !invoke(&home, &["alias", "set", "auth", "pr"])
            .status
            .success()
    );
    assert!(
        !invoke(&home, &["alias", "set", "oops", "sh", "-c"])
            .status
            .success()
    );
    assert!(
        !invoke(&home, &["config", "set", "hub", "http://example"])
            .status
            .success()
    );
    assert!(invoke(&home, &["config", "unset", "hub"]).status.success());
    assert!(!invoke(&home, &["config", "get", "hub"]).status.success());
}
#[test]
fn command_help_and_completion() {
    let home = tempfile::tempdir().unwrap();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let output = invoke(&home, &["completion", shell]);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("workflow"))
    }
    for group in [
        "repo",
        "pr",
        "issue",
        "release",
        "workflow",
        "run",
        "auth",
        "config",
        "alias",
        "org",
        "workspace",
        "project",
        "status",
        "search",
    ] {
        assert!(
            invoke(&home, &[group, "--help"]).status.success(),
            "{group}"
        )
    }
}
#[test]
fn writes_and_ambiguous_login_fail_before_network_access() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["pr", "review", "1", "--approve"][..],
        &["repo", "create", "test"],
        &["repo", "fork", "test"],
        &["repo", "rename", "new"],
        &["repo", "archive", "test"],
        &["repo", "delete", "test", "--confirm", "bad"],
        &["workflow", "enable", "checks", "--revision", "1"],
        &["workflow", "disable", "checks", "--revision", "1"],
        &["run", "rerun", "bad"],
        &["issue", "comment", "bad", "--body", "text"],
        &["issue", "edit", "bad", "--add-label", "bug"],
        &["issue", "close", "bad"],
        &["issue", "reopen", "bad"],
    ] {
        let result = invoke(&home, args);
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains("--write"));
    }
    assert_eq!(
        invoke(&home, &["auth", "login", "--device", "--web"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(invoke(&home, &["auth", "status"]).status.code(), Some(4));
}
#[cfg(unix)]
#[test]
fn extension_requires_a_matching_digest_and_an_explicit_invocation() {
    use sha2::{Digest, Sha256};
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("command");
    let script = b"#!/bin/sh\nprintf '%s' \"$1\"\n";
    fs::write(&file, script).unwrap();
    let digest = format!("{:x}", Sha256::digest(script));
    let install = |name: &str, expected: &str| {
        invoke(
            &home,
            &[
                "extension",
                "install",
                name,
                file.to_str().unwrap(),
                "--sha256",
                expected,
            ],
        )
    };
    assert!(!install("../escape", &digest).status.success());
    assert!(!install("print", "wrong").status.success());
    assert!(install("print", &digest).status.success());
    assert!(!install("print", &digest).status.success());
    assert_eq!(
        invoke(&home, &["extension", "list", "--template", "{{.name}}"]).stdout,
        b"print\n"
    );
    assert_eq!(
        invoke(&home, &["extension", "exec", "print", "--hello"]).stdout,
        b"--hello"
    );
    assert!(
        invoke(&home, &["extension", "remove", "print"])
            .status
            .success()
    );
}

#[test]
fn inspect_and_clear_default_repo_and_require_delete_confirmation() {
    let h = tempfile::tempdir().unwrap();
    assert!(
        invoke(&h, &["repo", "set-default", "navigation"])
            .status
            .success()
    );
    assert_eq!(
        invoke(&h, &["repo", "set-default", "--view"]).stdout,
        b"navigation\n"
    );
    assert!(
        invoke(&h, &["repo", "set-default", "--unset"])
            .status
            .success()
    );
    assert!(!invoke(&h, &["config", "get", "repo"]).status.success());
    assert_eq!(
        invoke(&h, &["repo", "delete", "test", "--write"])
            .status
            .code(),
        Some(2)
    );
}
