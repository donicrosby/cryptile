// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! Boundary tests for `cryptile run`: process shape, env-file handling and
//! the child-environment boundary. Every test drives the real binary; cases
//! with no references need no vault.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::path::Path;

/// The binary under test, run from `dir` so auto-discovery of `./.env` never
/// picks up a file from the crate checkout.
fn run_in(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("cryptile").unwrap();
    cmd.current_dir(dir);
    cmd.env_remove("XDG_CONFIG_HOME");
    cmd
}

#[test]
fn run_program_not_found_is_exit_127() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--", "cryptile-program-that-does-not-exist"])
        .assert()
        .failure()
        .code(127)
        .stderr(
            predicate::str::contains("cannot start").and(predicate::str::contains(
                "cryptile-program-that-does-not-exist",
            )),
        );
}

#[cfg(unix)]
#[test]
fn run_program_not_executable_is_exit_127() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let prog = tmp.path().join("not-executable");
    fs::write(&prog, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o644)).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--")
        .arg(&prog)
        .assert()
        .failure()
        .code(127)
        .stderr(predicate::str::contains("cannot start"));
}

#[test]
fn run_child_exit_code_propagates() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--", "sh", "-c", "exit 7"])
        .assert()
        .code(7);
}

#[cfg(unix)]
#[test]
fn run_child_signal_is_128_plus_signal() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--", "sh", "-c", "kill -TERM $$"])
        .assert()
        .code(143);
}

#[test]
fn run_stdio_inherited_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let assert = run_in(tmp.path())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "read line; printf 'OUT:%s' \"$line\"; printf 'ERR' >&2",
        ])
        .write_stdin("hello\n")
        .assert()
        .success();
    let output = assert.get_output();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "OUT:hello",
        "stdout passes through untouched"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "ERR",
        "stderr passes through untouched"
    );
}

#[test]
fn run_passphrase_var_stripped_from_child() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = run_in(tmp.path());
    cmd.env("CRYPTILE_TEST_PASS", "shell-set-secret")
        .args([
            "run",
            "--passphrase-env",
            "CRYPTILE_TEST_PASS",
            "--",
            "sh",
            "-c",
            "printf '%s' \"${CRYPTILE_TEST_PASS-unset}\"",
        ])
        .assert()
        .success()
        .stdout("unset");
}

#[test]
fn run_file_set_passphrase_var_stripped() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("vars.env");
    fs::write(&env_file, "CRYPTILE_TEST_PASS=file-secret\nPRESENT=yes\n").unwrap();
    let mut cmd = run_in(tmp.path());
    cmd.env_remove("CRYPTILE_TEST_PASS")
        .arg("run")
        .arg("--env-file")
        .arg(&env_file)
        .arg("--passphrase-env")
        .arg("CRYPTILE_TEST_PASS")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("printf '%s|%s' \"${CRYPTILE_TEST_PASS-unset}\" \"${PRESENT-unset}\"")
        .assert()
        .success()
        .stdout("unset|yes");
}
