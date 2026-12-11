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

// --- shape: argv and usage errors -----------------------------------------

#[test]
fn run_program_args_passthrough() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "printf '%s|' \"$@\"",
            "sh",
            "--flag",
            "-x",
        ])
        .assert()
        .success()
        .stdout("--flag|-x|");
}

#[test]
fn run_without_double_dash_is_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("never-loaded.env");
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&missing)
        .args(["sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        // A usage error, not the env-file read failure: the named file was
        // never opened (its path appears in no diagnostic).
        .stderr(predicate::str::contains(path_text(&missing)).not());
}

#[test]
fn run_empty_program_is_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--"])
        .assert()
        .failure()
        .code(2);
}

#[test]
fn run_shell_flag_is_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--shell", "--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("--shell"));
}

#[test]
fn run_env_file_flags_mutually_exclusive() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("vars.env");
    fs::write(&env_file, "A=1\n").unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&env_file)
        .arg("--no-env-file")
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        // clap's conflict, not a file read: the flags never reach the loader.
        .stderr(predicate::str::contains("cannot be used with"));
}

// --- discovery ------------------------------------------------------------

#[test]
fn run_explicit_env_file_loaded() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("vars.env");
    fs::write(&env_file, "FILE_ONLY=value\n").unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&env_file)
        .args(["--", "sh", "-c", &child_prints("FILE_ONLY")])
        .assert()
        .success()
        .stdout("value");
}

#[test]
fn run_multiple_env_files_later_wins() {
    let tmp = tempfile::tempdir().unwrap();
    let first = tmp.path().join("first.env");
    let second = tmp.path().join("second.env");
    fs::write(&first, "A=first\n").unwrap();
    fs::write(&second, "A=second\n").unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&first)
        .arg("--env-file")
        .arg(&second)
        .args(["--", "sh", "-c", &child_prints("A")])
        .assert()
        .success()
        .stdout("second");
}

#[test]
fn run_auto_discovery_loads_dotenv() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join(".env"), "AUTO_VAR=hello\n").unwrap();
    run_in(tmp.path())
        .args(["run", "--", "sh", "-c", &child_prints("AUTO_VAR")])
        .assert()
        .success()
        .stdout("hello")
        .stderr(predicate::str::contains(
            "run: loaded ./.env (auto-discovered)",
        ));
}

#[test]
fn run_auto_discovery_absent_is_silent() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--", "sh", "-c", &child_prints("AUTO_VAR")])
        .assert()
        .success()
        .stdout("unset")
        .stderr("");
}

#[test]
fn run_no_env_file_disables_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join(".env"), "AUTO_VAR=hello\n").unwrap();
    run_in(tmp.path())
        .args([
            "run",
            "--no-env-file",
            "--",
            "sh",
            "-c",
            &child_prints("AUTO_VAR"),
        ])
        .assert()
        .success()
        .stdout("unset")
        .stderr("");
}

#[cfg(unix)]
#[test]
fn run_missing_or_unreadable_explicit_file_is_exit_2() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing.env");
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&missing)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&missing)));

    let unreadable = tmp.path().join("unreadable.env");
    fs::write(&unreadable, "A=1\n").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&unreadable)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&unreadable)));
}

#[test]
fn run_auto_discovery_unreadable_dotenv_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let dotenv = tmp.path().join(".env");
    fs::create_dir(&dotenv).unwrap();
    run_in(tmp.path())
        .args(["run", "--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        // Discovery names the path as given (`./.env` relative), never a
        // silent skip.
        .stderr(predicate::str::contains("env file .env:"));
}

// --- input limits and file types -----------------------------------------

#[test]
fn run_env_file_over_cap_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("over.env");
    let mut body = b"A=".to_vec();
    body.extend(std::iter::repeat(b'x').take(CAP));
    body.push(b'\n');
    assert!(body.len() > CAP);
    fs::write(&path, &body).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&path)).and(predicate::str::contains("cap")));
}

#[cfg(unix)]
#[test]
fn run_env_file_dev_zero_is_exit_2_and_terminates() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg("/dev/zero")
        .args(["--", "sh", "-c", "true"])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("/dev/zero").and(predicate::str::contains("cap")));
}

#[test]
fn run_env_file_exactly_cap_parsed() {
    // Exactly 1 MiB of file content, split across variables: a single value
    // that large would exceed the kernel's per-string exec limit rather than
    // exercise the file cap the scenario is about.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("exact.env");
    let mut body = String::new();
    for index in 1..=16 {
        body.push_str(&format!("K{index:02}="));
        body.push_str(&"x".repeat(60_000));
        body.push('\n');
    }
    let marker = "EXACT_END=reached\n";
    let remaining = CAP - body.len() - marker.len();
    assert!(remaining > "K00=\n".len());
    let value_len = remaining - "K00=\n".len();
    body.push_str(&format!("K00={}\n", "y".repeat(value_len)));
    body.push_str(marker);
    assert_eq!(body.len(), CAP);
    fs::write(&path, &body).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args([
            "--",
            "sh",
            "-c",
            "printf '%s|%s' \"${#K00}\" \"$EXACT_END\"",
        ])
        .assert()
        .success()
        .stdout(format!("{value_len}|reached"));
}

#[cfg(unix)]
#[test]
fn run_env_file_fifo_parsed() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("pipe.env");
    mkfifo(&fifo);
    let writer_path = fifo.clone();
    std::thread::spawn(move || {
        use std::io::Write as _;
        if let Ok(mut writer) = fs::OpenOptions::new().write(true).open(&writer_path) {
            let _ = writer.write_all(b"FIFO_VAR=through-the-pipe\n");
        }
    });
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&fifo)
        .args(["--", "sh", "-c", &child_prints("FIFO_VAR")])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .success()
        .stdout("through-the-pipe");
}

#[cfg(unix)]
#[test]
fn run_env_file_fifo_over_cap_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("pipe-over.env");
    mkfifo(&fifo);
    let writer_path = fifo.clone();
    std::thread::spawn(move || {
        use std::io::Write as _;
        if let Ok(mut writer) = fs::OpenOptions::new().write(true).open(&writer_path) {
            let mut body = b"A=".to_vec();
            body.extend(std::iter::repeat(b'y').take(CAP - 1));
            assert_eq!(body.len(), CAP + 1);
            let _ = writer.write_all(&body);
        }
    });
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&fifo)
        .args(["--", "sh", "-c", "true"])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("cap"));
}

#[cfg(unix)]
#[test]
fn run_env_file_dev_stdin_parsed() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg("/dev/stdin")
        .args(["--", "sh", "-c", &child_prints("STDIN_VAR")])
        .write_stdin("STDIN_VAR=piped-in\n")
        .assert()
        .success()
        .stdout("piped-in");
}

#[cfg(unix)]
#[test]
fn run_env_file_process_substitution_parsed() {
    // Process substitution is a bash feature (`sh` here is dash), so the
    // shell supplying the substitution is bash; the binary runs by absolute
    // path exactly as the user would invoke it.
    let tmp = tempfile::tempdir().unwrap();
    let bin = assert_cmd::cargo::cargo_bin("cryptile");
    let script = format!(
        "'{}' run --env-file <(printf 'PROC_VAR=from-substitution\\n') -- sh -c 'printf %s \"$PROC_VAR\"'",
        bin.display()
    );
    let output = std::process::Command::new("bash")
        .arg("-c")
        .arg(&script)
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "bash failed ({:?}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "from-substitution");
}

#[test]
fn run_env_file_directory_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("envdir");
    fs::create_dir(&dir).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&dir)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&dir)));
}

#[cfg(unix)]
#[test]
fn run_env_file_symlink_to_directory_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("real-dir");
    fs::create_dir(&dir).unwrap();
    let link = tmp.path().join("link.env");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&link)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&link)));
}

#[test]
fn run_env_file_invalid_utf8_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bad-utf8.env");
    fs::write(&path, [b'A', b'=', 0xff, b'\n']).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(path_text(&path)).and(predicate::str::contains("UTF-8")));
}

#[test]
fn run_env_file_nul_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("nul.env");
    fs::write(&path, b"SAFE=1\nBROKEN=VISIBLE_LITERAL_MARKER\0tail\n").unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(
            predicate::str::contains(path_text(&path))
                .and(predicate::str::contains("line 2"))
                .and(predicate::str::contains("NUL"))
                .and(predicate::str::contains("VISIBLE_LITERAL_MARKER").not()),
        );
}

#[test]
fn run_grammar_error_names_file_and_line() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("grammar.env");
    fs::write(&path, "GOOD=1\nBAD LINE=VISIBLE_LITERAL_MARKER\n").unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(2)
        .stderr(
            predicate::str::contains(path_text(&path))
                .and(predicate::str::contains("line 2"))
                .and(predicate::str::contains("'='"))
                .and(predicate::str::contains("VISIBLE_LITERAL_MARKER").not()),
        );
}

// --- shared helpers -------------------------------------------------------

/// The hard cap the env-file reader enforces (1 MiB).
const CAP: usize = 1_048_576;

/// A child-side `sh` snippet printing the named variable, or `unset`.
fn child_prints(name: &str) -> String {
    format!("printf '%s' \"${{{name}-unset}}\"")
}

/// A path as the stderr diagnostic renders it.
fn path_text(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}
