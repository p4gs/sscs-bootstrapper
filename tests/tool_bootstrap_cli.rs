//! CLI smoke tests for the user's real opt-out entry point. No upstream
//! downloads, real tool executions, or real repositories are involved.

use assert_cmd::Command;
use std::{fs, path::Path, process};

fn fixture() -> (tempfile::TempDir, tempfile::TempDir) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    assert!(process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(repo.path())
        .status()
        .unwrap()
        .success());
    (repo, home)
}

fn cli(repo: &Path, home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sscsb").unwrap();
    cmd.current_dir(repo)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env_remove("SSCSB_NO_AUTO_TOOLS");
    cmd
}

#[test]
fn flag_opt_out_keeps_init_and_never_creates_tool_cache() {
    let (repo, home) = fixture();
    cli(repo.path(), home.path())
        .args(["init", "--no-auto-tools"])
        .assert()
        .success();
    assert!(repo.path().join(".sscsb/config.toml").is_file());
    assert!(!home.path().join(".sscsb-tool-cache").exists());
}

#[test]
fn env_opt_out_keeps_init_and_never_creates_tool_cache() {
    let (repo, home) = fixture();
    cli(repo.path(), home.path())
        .env("SSCSB_NO_AUTO_TOOLS", "1")
        .arg("init")
        .assert()
        .success();
    assert!(repo.path().join(".sscsb/config.toml").is_file());
    assert!(!home.path().join(".sscsb-tool-cache").exists());
}

#[test]
fn persistent_opt_out_cannot_be_overridden_by_false_env() {
    let (repo, home) = fixture();
    fs::create_dir(repo.path().join(".sscsb")).unwrap();
    let config = repo.path().join(".sscsb/config.toml");
    let contents = "[general]\nauto_install_tools = false\n";
    fs::write(&config, contents).unwrap();
    cli(repo.path(), home.path())
        .env("SSCSB_NO_AUTO_TOOLS", "false")
        .arg("init")
        .assert()
        .success();
    assert_eq!(fs::read_to_string(config).unwrap(), contents);
    assert!(!home.path().join(".sscsb-tool-cache").exists());
}

#[test]
fn invalid_env_fails_before_installing_or_writing_config() {
    let (repo, home) = fixture();
    cli(repo.path(), home.path())
        .env("SSCSB_NO_AUTO_TOOLS", "mistyped")
        .arg("init")
        .assert()
        .code(2)
        .stderr(predicates::str::contains(
            "SSCSB_NO_AUTO_TOOLS must be a boolean",
        ));
    assert!(!repo.path().join(".sscsb/config.toml").exists());
    assert!(!home.path().join(".sscsb-tool-cache").exists());
}

#[test]
fn unknown_sync_id_fails_before_installing_valid_tool() {
    let (repo, home) = fixture();
    cli(repo.path(), home.path())
        .args(["tools", "sync", "gitleaks", "unknown-sscsb-tool"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("unknown registered tool"));
    assert!(!home.path().join(".sscsb-tool-cache").exists());
}
