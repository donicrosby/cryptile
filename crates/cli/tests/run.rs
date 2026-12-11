// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! Boundary tests for `cryptile run`: process shape, env-file handling and
//! the child-environment boundary. Every test drives the real binary; cases
//! with no references need no vault.

use assert_cmd::Command;
use cryptile_core::provider::Provider;
use predicates::prelude::*;
use std::fs;
use std::path::Path;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
    cmd.env("RUST_LOG", "cryptile=info")
        .env("CRYPTILE_TEST_PASS", "shell-set-secret")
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
        .stdout("unset")
        // No env file exists here: the span counts loaded files only.
        .stderr(predicate::str::contains("run{files=0"));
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

#[cfg(unix)]
#[test]
fn run_non_utf8_inherited_var_passes_through() {
    use std::os::unix::ffi::OsStringExt;

    let tmp = tempfile::tempdir().unwrap();
    let weird_value = std::ffi::OsString::from_vec(vec![0xff, 0xfe, b'a', b'b', b'c']);

    // A non-UTF-8 value under an ASCII key reaches the child byte for byte.
    let value_out = tmp.path().join("value.bin");
    run_in(tmp.path())
        .env("WEIRD_UTF8_VAR", &weird_value)
        .args([
            "run",
            "--",
            "sh",
            "-c",
            &format!(
                "printf '%s' \"$WEIRD_UTF8_VAR\" > '{}'",
                value_out.display()
            ),
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read(&value_out).unwrap(),
        vec![0xff, 0xfe, b'a', b'b', b'c'],
        "a non-UTF-8 value passes through byte for byte"
    );

    // A minimal-set key keeps its non-UTF-8 value in minimal mode too.
    let minimal_out = tmp.path().join("minimal.bin");
    run_in(tmp.path())
        .env("TZ", &weird_value)
        .arg("run")
        .arg("--no-inherit-env")
        .args([
            "--",
            "sh",
            "-c",
            &format!("printf '%s' \"$TZ\" > '{}'", minimal_out.display()),
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read(&minimal_out).unwrap(),
        vec![0xff, 0xfe, b'a', b'b', b'c'],
        "a minimal-set key keeps its non-UTF-8 value"
    );

    // A non-UTF-8 key reaches the child with its bytes intact.
    let mut weird_key = b"WEIRD_UTF8_KEY_".to_vec();
    weird_key.extend([0xff, 0xfe]);
    let weird_key = std::ffi::OsString::from_vec(weird_key);
    let assert = run_in(tmp.path())
        .env(&weird_key, "kept")
        .args(["run", "--", "/usr/bin/env"])
        .assert()
        .success();
    let stdout = &assert.get_output().stdout;
    let needle = [
        b"WEIRD_UTF8_KEY_".as_slice(),
        &[0xff, 0xfe],
        b"=kept\n".as_slice(),
    ]
    .concat();
    assert!(
        stdout.windows(needle.len()).any(|window| window == needle),
        "a non-UTF-8 key reaches the child byte for byte"
    );

    // The passphrase strip still removes the named variable when its value is
    // not valid UTF-8.
    let assert = run_in(tmp.path())
        .env(PASS_VAR, &weird_value)
        .arg("run")
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "/usr/bin/env"])
        .assert()
        .success();
    let stdout = &assert.get_output().stdout;
    let needle = [PASS_VAR.as_bytes(), b"="].concat();
    assert!(
        !stdout.windows(needle.len()).any(|window| window == needle),
        "a non-UTF-8-valued passphrase variable was not stripped"
    );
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

#[test]
fn run_env_file_output_over_cap_is_exit_2() {
    // A file far under the read cap whose interpolated output crosses 1 MiB:
    // one 60,000-byte value referenced by many lines. B is line 1; K001..K018
    // are lines 2..19; the 17th reference (line 18) is the one that crosses.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("amplified.env");
    let mut body = format!("B=TOPSECRETTOKEN{}\n", "x".repeat(60_000 - 15));
    for index in 1..=18 {
        body.push_str(&format!("K{index:03}=$B\n"));
    }
    assert!(body.len() < CAP, "the file stays under the read cap");
    fs::write(&path, &body).unwrap();
    let marker = tmp.path().join("started-marker");
    let started = std::time::Instant::now();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure()
        .code(2)
        .stderr(
            predicate::str::contains(path_text(&path))
                .and(predicate::str::contains("line 18"))
                .and(predicate::str::contains(
                    "expanded variables exceed the 1048576-byte cap",
                ))
                .and(predicate::str::contains("TOPSECRETTOKEN").not()),
        );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the amplified value must be refused without grinding"
    );
    assert_never_started(&marker);
}

#[test]
fn run_env_file_output_at_cap_ok() {
    // Keys plus expanded values sum to exactly the cap: a 60,000-byte value
    // referenced by 16 lines, plus a literal tail that fills the remainder.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("at-cap.env");
    let mut body = format!("B={}\n", "x".repeat(60_000));
    for index in 1..=16 {
        body.push_str(&format!("K{index:03}=$B\n"));
    }
    body.push_str(&format!("TAIL={}\n", "y".repeat(28_507)));
    let sum = 1 + 60_000 + 16 * (4 + 60_000) + 4 + 28_507;
    assert_eq!(sum, CAP, "the file's yield sums to the cap exactly");
    fs::write(&path, &body).unwrap();
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&path)
        .args([
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"${#B}\" \"${#K016}\" \"${#TAIL}\"",
        ])
        .assert()
        .success()
        .stdout("60000|60000|28507");
}

#[test]
fn run_env_file_output_cap_is_per_file() {
    // Two explicit files each yield 600,030 bytes — under the cap on their
    // own, together 1,200,060: both load and run proceeds.
    let tmp = tempfile::tempdir().unwrap();
    let value = "a".repeat(60_000);
    let mut first = String::new();
    for index in 1..=10 {
        first.push_str(&format!("A{index:02}={value}\n"));
    }
    let mut second = String::new();
    for index in 1..=10 {
        second.push_str(&format!("B{index:02}={value}\n"));
    }
    let first = env_file(tmp.path(), "first.env", &first);
    let second = env_file(tmp.path(), "second.env", &second);
    let per_file = 10 * (3 + value.len());
    assert!(per_file <= CAP, "each file yields at most the cap");
    assert!(per_file * 2 > CAP, "together they exceed the cap");
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&first)
        .arg("--env-file")
        .arg(&second)
        .args(["--", "sh", "-c", "printf '%s|%s' \"${#A10}\" \"${#B10}\""])
        .assert()
        .success()
        .stdout("60000|60000");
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

// --- environment precedence and classification ----------------------------

#[test]
fn run_shell_value_wins_over_file() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "ORDER=from-file\n");
    run_in(tmp.path())
        .env("ORDER", "from-shell")
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("ORDER")])
        .assert()
        .success()
        .stdout("from-shell");
}

#[test]
fn run_shell_value_shadows_file_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(
        tmp.path(),
        "vars.env",
        "SHADOW=vw://shared/no-such-item#password\n",
    );
    // No vault: the shell literal wins before classification, so the
    // shadowed file reference is never resolved (or even looked at).
    run_in(tmp.path())
        .env("SHADOW", "literal-wins")
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("SHADOW")])
        .assert()
        .success()
        .stdout("literal-wins");
}

#[test]
fn run_embedded_reference_left_literal_with_note() {
    let tmp = tempfile::tempdir().unwrap();
    let literal = "prefix vw://shared/smtp#password suffix";
    let file = env_file(tmp.path(), "vars.env", &format!("EMBEDDED={literal}\n"));
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("EMBEDDED")])
        .assert()
        .success()
        .stdout(literal)
        .stderr(predicate::str::contains(
            "run: note: EMBEDDED embeds a reference; value left literal",
        ));
}

#[test]
fn run_malformed_reference_is_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "BAD=vw://\n");
    let marker = tmp.path().join("started-marker");
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(2)
        // The scenario names the key and the parse error (a ref, not the file).
        .stderr(
            predicate::str::contains("BAD")
                .and(predicate::str::contains("locus must not be empty")),
        );
    assert_never_started(&marker);
}

#[test]
fn run_unknown_scheme_value_is_literal() {
    let tmp = tempfile::tempdir().unwrap();
    let url = "https://example.com/health";
    let file = env_file(tmp.path(), "vars.env", &format!("URL={url}\n"));
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("URL")])
        .assert()
        .success()
        .stdout(url)
        .stderr("");
}

#[test]
fn run_padded_quoted_reference_left_literal() {
    let tmp = tempfile::tempdir().unwrap();
    let padded = " vw://shared/smtp#password ";
    let file = env_file(tmp.path(), "vars.env", &format!("PADDED=\"{padded}\"\n"));
    run_in(tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("PADDED")])
        .assert()
        .success()
        .stdout(padded)
        .stderr(predicate::str::contains(
            "run: note: PADDED embeds a reference; value left literal",
        ));
}

// --- no references, no vault ---------------------------------------------

#[test]
fn run_no_refs_no_vault_access() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("never-created-state");
    let file = env_file(tmp.path(), "vars.env", "PLAIN=value\n");
    run_in(tmp.path())
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("PLAIN")])
        .assert()
        .success()
        .stdout("value");
    assert!(!state.exists(), "a no-reference run created state");
}

#[test]
fn run_no_refs_ignores_missing_passphrase_var() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "PLAIN=value\n");
    run_in(tmp.path())
        .env_remove("CRYPTILE_RUN_UNSET")
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg("CRYPTILE_RUN_UNSET")
        .args(["--", "sh", "-c", &child_prints("PLAIN")])
        .assert()
        .success()
        .stdout("value");
}

#[test]
fn run_refresh_cache_no_refs_is_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("never-created-state");
    let file = env_file(tmp.path(), "vars.env", "PLAIN=value\n");
    run_in(tmp.path())
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--refresh-cache")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("PLAIN")])
        .assert()
        .success()
        .stdout("value");
    assert!(!state.exists(), "a no-reference run created state");
}

// --- auth and passphrase paths -------------------------------------------

#[test]
fn run_not_logged_in_is_exit_3() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("empty-state");
    fs::create_dir_all(&state).unwrap();
    let file = env_file(
        tmp.path(),
        "vars.env",
        "PASSWORD=vw://shared/smtp#password\n",
    );
    let marker = tmp.path().join("started-marker");
    run_in(tmp.path())
        .env(PASS_VAR, PASSPHRASE)
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(3)
        .stderr(
            predicate::str::contains("not logged in")
                .and(predicate::str::contains("cryptile login")),
        );
    assert_never_started(&marker);
}

#[test]
fn run_no_passphrase_path_is_exit_3() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    seeded_state(&state, "http://127.0.0.1:1", "{}", PASSPHRASE);
    let file = env_file(
        tmp.path(),
        "vars.env",
        "PASSWORD=vw://shared/smtp#password\n",
    );
    let marker = tmp.path().join("started-marker");
    run_in(tmp.path())
        .env_remove(PASS_VAR)
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(3)
        .stderr(predicate::str::contains("no passphrase path"));
    assert_never_started(&marker);
}

#[test]
fn run_passphrase_var_unset_is_exit_3() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    seeded_state(&state, "http://127.0.0.1:1", "{}", PASSPHRASE);
    let file = env_file(
        tmp.path(),
        "vars.env",
        "PASSWORD=vw://shared/smtp#password\n",
    );
    let marker = tmp.path().join("started-marker");
    run_in(tmp.path())
        .env_remove(PASS_VAR)
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(3)
        .stderr(predicate::str::contains("is not set").and(predicate::str::contains(PASS_VAR)));
    assert_never_started(&marker);
}

#[test]
fn run_wrong_passphrase_is_exit_3() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    seeded_state(&state, "http://127.0.0.1:1", "{}", PASSPHRASE);
    let file = env_file(
        tmp.path(),
        "vars.env",
        "PASSWORD=vw://shared/smtp#password\n",
    );
    let marker = tmp.path().join("started-marker");
    run_in(tmp.path())
        .env(PASS_VAR, "definitely-not-the-passphrase")
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(3)
        .stderr(predicate::str::contains(
            "wrong passphrase or corrupted keyring",
        ));
    assert_never_started(&marker);
}

#[test]
fn run_passphrase_var_not_interpolatable() {
    let tmp = tempfile::tempdir().unwrap();
    for (key, form) in [
        ("WRAP_DOLLAR", "$CRYPTILE_TEST_PASS"),
        ("WRAP_BRACED", "${CRYPTILE_TEST_PASS}"),
    ] {
        let file = env_file(
            tmp.path(),
            &format!("{key}.env"),
            &format!("{key}={form}\n"),
        );
        let marker = tmp.path().join(format!("started-{key}"));
        run_in(tmp.path())
            .env(PASS_VAR, PASSPHRASE)
            .arg("run")
            .arg("--env-file")
            .arg(&file)
            .arg("--passphrase-env")
            .arg(PASS_VAR)
            .args(["--", "sh", "-c", &marker_program(&marker)])
            .assert()
            .failure()
            .code(2)
            .stderr(
                predicate::str::contains(path_text(&file))
                    .and(predicate::str::contains("line 1"))
                    .and(predicate::str::contains(key))
                    .and(predicate::str::contains("passphrase variable")),
            );
        assert_never_started(&marker);
    }
}

// --- passphrase interpolation opt-in -------------------------------------

#[test]
fn run_allow_passphrase_interpolation_permits_reference() {
    let tmp = tempfile::tempdir().unwrap();
    // Auto-discovered ./.env: the scenario's exact shape. The file also
    // defines the passphrase variable; the process-environment value wins.
    fs::write(
        tmp.path().join(".env"),
        "CRYPTILE_TEST_PASS=file-copy-loses\nWRAP_PW=${CRYPTILE_TEST_PASS}\n",
    )
    .unwrap();
    run_in(tmp.path())
        .env(PASS_VAR, "shell-pass-wins")
        .arg("run")
        .arg("--allow-passphrase-interpolation")
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("WRAP_PW")])
        .assert()
        .success()
        .stdout("shell-pass-wins")
        // Nothing besides the discovery note may print when the allowance is
        // exercised: the flag on the command line is the record.
        .stderr(predicate::eq("run: loaded ./.env (auto-discovered)\n"));
}

#[test]
fn run_allow_passphrase_interpolation_still_strips_named_var() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(
        tmp.path(),
        "vars.env",
        "CRYPTILE_TEST_PASS=file-secret\nKEEP=yes\n",
    );
    for no_inherit in [false, true] {
        let mut cmd = run_in(tmp.path());
        cmd.env(PASS_VAR, PASSPHRASE)
            .arg("run")
            .arg("--allow-passphrase-interpolation")
            .arg("--passphrase-env")
            .arg(PASS_VAR)
            .arg("--env-file")
            .arg(&file);
        if no_inherit {
            cmd.arg("--no-inherit-env");
        }
        cmd.args([
            "--",
            "sh",
            "-c",
            "printf '%s|%s' \"${CRYPTILE_TEST_PASS-unset}\" \"${KEEP-unset}\"",
        ])
        .assert()
        .success()
        .stdout("unset|yes");
    }
}

#[test]
fn run_allow_passphrase_interpolation_minimal_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "WRAP_MIN=${CRYPTILE_TEST_PASS}\n");
    run_in(tmp.path())
        .env(PASS_VAR, "shell-value")
        .arg("run")
        .arg("--no-inherit-env")
        .arg("--allow-passphrase-interpolation")
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("WRAP_MIN")])
        .assert()
        .success()
        .stdout("shell-value");
}

#[test]
fn run_allow_passphrase_interpolation_without_passphrase_env_is_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "PLAIN=value\n");
    run_in(tmp.path())
        .arg("run")
        .arg("--allow-passphrase-interpolation")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("PLAIN")])
        .assert()
        .success()
        .stdout("value")
        .stderr("");
}

// --- minimal child environment -------------------------------------------

#[cfg(unix)]
#[test]
fn run_no_inherit_env_minimal_set() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "FILE_KEY=file-set\n");
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
    let mut cmd = Command::cargo_bin("cryptile").unwrap();
    let assert = cmd
        .current_dir(tmp.path())
        .env_clear()
        .env("PATH", &path)
        .env("HOME", "/run/home-test")
        .env("LC_TEST", "kept")
        .env("CRYPTILE_DROP_ME", "dropped")
        .env(PASS_VAR, PASSPHRASE)
        .arg("--state-dir")
        .arg(tmp.path().join("absent-state"))
        .arg("run")
        .arg("--no-inherit-env")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "/usr/bin/env"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let mut keys: Vec<&str> = stdout
        .lines()
        .map(|line| line.split_once('=').map(|(k, _)| k).unwrap_or(line))
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["FILE_KEY", "HOME", "LC_TEST", "PATH"],
        "child environment was not the exact minimal set:\n{stdout}"
    );
    assert!(
        !stdout.contains("CRYPTILE_DROP_ME"),
        "an inherited key outside the minimal set reached the child:\n{stdout}"
    );
    assert!(
        !stdout.contains(PASS_VAR),
        "the passphrase variable reached the child:\n{stdout}"
    );
}

#[test]
fn run_no_inherit_env_file_value_wins_for_dropped_shell_key() {
    let tmp = tempfile::tempdir().unwrap();
    let file = env_file(tmp.path(), "vars.env", "OUTSIDE_KEY=file-value\n");
    run_in(tmp.path())
        .env("OUTSIDE_KEY", "shell-value")
        .arg("run")
        .arg("--no-inherit-env")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "sh", "-c", &child_prints("OUTSIDE_KEY")])
        .assert()
        .success()
        .stdout("file-value");
}

// --- program lookup through the child PATH -------------------------------

#[cfg(unix)]
#[test]
fn run_program_resolved_through_child_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let bindir = tmp.path().join("child-bin");
    fs::create_dir(&bindir).unwrap();
    let program = bindir.join("run-child-prog");
    fs::write(&program, "#!/bin/sh\nprintf child-path-ok\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let file = env_file(
        tmp.path(),
        "vars.env",
        &format!("PATH={}\n", bindir.display()),
    );
    // The parent has no PATH, so the file's PATH is the one the child gets;
    // the bare program name resolves through it.
    run_in(tmp.path())
        .env_remove("PATH")
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .args(["--", "run-child-prog"])
        .assert()
        .success()
        .stdout("child-path-ok");
}

// --- help and state-dir ---------------------------------------------------

#[test]
fn run_help_no_inherit_env_not_a_sandbox() {
    let tmp = tempfile::tempdir().unwrap();
    run_in(tmp.path())
        .args(["run", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("does not create a sandbox"));
}

/// The opt-in flag's warning is pinned wording: the full description must
/// reach `run --help`, so a softened or truncated warning fails the suite.
#[test]
fn run_help_allow_passphrase_interpolation_warns() {
    const PINNED: &str = concat!(
        "Allow the keyring passphrase variable to be interpolated into env-file values, ",
        "handing the passphrase to the program under another key. Any env file, including ",
        "an auto-discovered ./.env, can do this while the flag is set. The passphrase ",
        "variable itself is still removed from the child. Off by default; without ",
        "--passphrase-env this flag has no effect."
    );
    let tmp = tempfile::tempdir().unwrap();
    let assert = run_in(tmp.path())
        .args(["run", "--help"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    // clap wraps help text to the terminal width; collapse whitespace so the
    // comparison is still on the pinned characters, not the wrapping.
    let collapsed = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        collapsed.contains(PINNED),
        "run --help must carry the pinned --allow-passphrase-interpolation warning"
    );
}

#[test]
fn run_state_dir_override_honored() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    // A well-formed sealed session pointed at a dead local port: using the
    // override reaches the transport (exit 4); ignoring it means the default
    // (empty) state dir is "not logged in" (exit 3).
    let handle = r#"{"access_token":"t","user_key_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}"#;
    seeded_state(&state, "http://127.0.0.1:1", handle, PASSPHRASE);
    let file = env_file(
        tmp.path(),
        "vars.env",
        "PASSWORD=vw://shared/smtp#password\n",
    );
    run_in(tmp.path())
        .env(PASS_VAR, PASSPHRASE)
        .env("HOME", tmp.path().join("no-default-state"))
        .arg("--state-dir")
        .arg(&state)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(PASS_VAR)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(4)
        .stderr(predicate::str::contains("not logged in").not());
}

// --- wiremock end-to-end --------------------------------------------------
//
// In-process VW (wiremock + the shared crypto fixture), the CLI state seeded
// by a real provider login exactly as export.rs does: no container, no live
// server, no TTY.

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../vaultwarden/tests/wiremock_fixture.json"
    ))
    .unwrap()
}

const E2E_PASS_VAR: &str = "CRYPTILE_E2E_PASS";
const E2E_PASS: &str = "run-e2e-keyring-pass";

/// Refs are built through constants so no env-file line in this file can be
/// mistaken for a real assignment by anything scanning test sources.
const SMTP_PW_REF: &str = "vw://shared/smtp#password";
const SMTP_NOTES_REF: &str = "vw://shared/smtp#notes";
const LEASE_KEY_REF: &str = "vw://shared/lease-key";
const MISSING_REF: &str = "vw://shared/no-such-item#password";
const MISSING_FIELD_REF: &str = "vw://shared/smtp#no-such-field";
const INTERPOLATED_REF: &str = "vw://${TARGET}#password";
const OP_REF: &str = "op://Private/github";

fn token_body(access: &str, refresh: &str, fx: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": 7200,
        "key": fx["protected_user_key"],
        "Kdf": 0,
        "KdfIterations": fx["iterations"],
    })
}

fn sync_body(fx: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "profile": {
            "id": "u1",
            "email": fx["email"],
            "key": fx["protected_user_key"],
            "privateKey": fx["protected_private_key"],
            "organizations": [{
                "id": fx["org"]["org_id"],
                "key": fx["org_key"],
            }],
        },
        "ciphers": [
            {
                "id": fx["org"]["id"],
                "name": fx["org"]["name"],
                "organizationId": fx["org"]["org_id"],
                "collectionIds": [fx["org"]["collection"]],
                "login": {"password": fx["org"]["password"]},
                "notes": fx["org"]["notes"],
            },
            {
                "id": fx["note"]["id"],
                "name": fx["note"]["name"],
                "organizationId": fx["org"]["org_id"],
                "collectionIds": [fx["org"]["collection"]],
                "notes": fx["note"]["notes"],
                "type": 2,
            },
        ],
    })
}

fn org_cipher(fx: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "id": fx["org"]["id"],
        "name": fx["org"]["name"],
        "organizationId": fx["org"]["org_id"],
        "collectionIds": [fx["org"]["collection"]],
        "login": {"password": fx["org"]["password"]},
        "notes": fx["org"]["notes"],
    })
}

fn collections_body(fx: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "data": [{
            "id": fx["org"]["collection"],
            "organizationId": fx["org"]["org_id"],
            "name": fx["org"]["coll_name"],
        }],
        "object": "list",
    })
}

async fn mount_prelogin(server: &MockServer, fx: &serde_json::Value) {
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "kdf": 0,
            "kdfIterations": fx["iterations"],
        })))
        .mount(server)
        .await;
}

async fn mount_token(server: &MockServer, body: serde_json::Value) {
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

/// Sync, collections and the warm-path single-cipher fetch, all keyed on the
/// bearer the child session must carry.
async fn mount_vw(server: &MockServer, fx: &serde_json::Value, bearer: &str) {
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("Authorization", format!("Bearer {bearer}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body(fx)))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/collections"))
        .and(header("Authorization", format!("Bearer {bearer}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(collections_body(fx)))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{}",
            fx["org"]["id"].as_str().unwrap()
        )))
        .and(header("Authorization", format!("Bearer {bearer}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_cipher(fx)))
        .mount(server)
        .await;
}

/// Real provider login + state seeding, no TTY. Returns the state dir and
/// the login handle (so a test can age the session).
async fn login_and_seed(
    server: &MockServer,
    fx: &serde_json::Value,
    tmp: &Path,
) -> (std::path::PathBuf, String) {
    let provider = cryptile_vaultwarden::VaultwardenProvider::new(&server.uri()).unwrap();
    let session = provider
        .login(cryptile_core::LoginParams {
            account: fx["email"].as_str().unwrap().into(),
            secret: secrecy::SecretString::from(fx["password"].as_str().unwrap()),
            second_factor: None,
            pin_source: None,
        })
        .await
        .unwrap();
    let state = tmp.join("state");
    seeded_state(&state, &server.uri(), &session.handle, E2E_PASS);
    (state, session.handle)
}

/// Rewrite the sealed session as stale: a different access token expiring
/// inside (or outside) the proactive-refresh margin.
fn age_session(state: &Path, handle: &str, access: &str, expires_in_secs: i64) {
    let mut value: serde_json::Value = serde_json::from_str(handle).unwrap();
    value["access_token"] = serde_json::json!(access);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    value["expires_at"] = serde_json::json!(now + expires_in_secs);
    let line =
        cryptile_core::keyring::seal(&value.to_string(), &secrecy::SecretString::from(E2E_PASS))
            .unwrap();
    fs::write(state.join("keyring"), line).unwrap();
}

/// The CLI under test pointed at a seeded state dir, the passphrase in its
/// environment, no TTY.
fn run_e2e(state: &Path, dir: &Path) -> Command {
    let mut cmd = run_in(dir);
    cmd.env(E2E_PASS_VAR, E2E_PASS)
        .env_remove("RUST_LOG")
        .arg("--state-dir")
        .arg(state);
    cmd
}

fn e2e_stdout(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn e2e_stderr(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

/// Warm the sealed sync cache with an ordinary `get`, as a user would.
fn warm_cache(state: &Path, dir: &Path) {
    run_in(dir)
        .env(E2E_PASS_VAR, E2E_PASS)
        .arg("--state-dir")
        .arg(state)
        .arg("get")
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .arg("--")
        .arg(SMTP_PW_REF)
        .assert()
        .success();
}

async fn count_path(server: &MockServer, wanted: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == wanted)
        .count()
}

async fn count_token_grants(server: &MockServer, grant: &str) -> usize {
    let needle = format!("grant_type={grant}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/identity/connect/token")
        .filter(|r| String::from_utf8_lossy(&r.body).contains(&needle))
        .count()
}

async fn sync_bearers(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/sync")
        .filter_map(|r| {
            r.headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .collect()
}

#[tokio::test]
async fn run_whole_value_reference_resolved() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(
        got == want,
        "the child must receive the resolved plaintext, not the reference"
    );
}

#[tokio::test]
async fn run_uppercase_scheme_reference_resolved() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let upper = SMTP_PW_REF.replacen("vw", "VW", 1);
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={upper}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
}

#[tokio::test]
async fn run_interpolated_whole_value_reference_resolved() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let body = format!("TARGET=shared/smtp\nPASSWORD={INTERPOLATED_REF}\n");
    let file = env_file(tmp.path(), "vars.env", &body);
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(
        got == want,
        "interpolation produces a whole-value reference, which resolves"
    );
}

#[tokio::test]
async fn run_shell_reference_wins_over_file_literal() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", "PASSWORD=literal-from-file\n");
    let assert = run_e2e(&state, tmp.path())
        .env("PASSWORD", SMTP_PW_REF)
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(
        got == want,
        "the inherited reference wins and resolves over the file literal"
    );
}

#[tokio::test]
async fn run_inherited_reference_resolved() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let assert = run_e2e(&state, tmp.path())
        .env("PASSWORD", SMTP_PW_REF)
        .arg("run")
        .arg("--no-env-file")
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
}

#[tokio::test]
async fn run_unlinked_known_scheme_is_exit_2() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("OP_REF={OP_REF}\n"));
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("no backend linked for 'op'"));
    assert_never_started(&marker);
}

#[tokio::test]
async fn run_two_fields_of_one_item_cost_one_cipher_fetch() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    warm_cache(&state, tmp.path());
    let cipher_path = format!("/api/ciphers/{}", fx["org"]["id"].as_str().unwrap());
    let sync_before = count_path(&server, "/api/sync").await;
    let cipher_before = count_path(&server, &cipher_path).await;
    let body = format!("PASSWORD={SMTP_PW_REF}\nNOTES={SMTP_NOTES_REF}\n");
    let file = env_file(tmp.path(), "vars.env", &body);
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args([
            "--",
            "sh",
            "-c",
            "printf '%s|%s' \"${PASSWORD-unset}\" \"${NOTES-unset}\"",
        ])
        .assert()
        .success();
    let password = fx["expect"]["org_item_password"].as_str().unwrap();
    let notes = fx["expect"]["org_item_notes"].as_str().unwrap();
    let got = e2e_stdout(&assert);
    assert!(
        got == format!("{password}|{notes}"),
        "both fields of one item must resolve"
    );
    assert_eq!(
        count_path(&server, &cipher_path).await,
        cipher_before + 1,
        "two fields of one item must cost ONE cipher fetch"
    );
    assert_eq!(
        count_path(&server, "/api/sync").await,
        sync_before,
        "a warm cache must not trigger a full sync"
    );
}

#[tokio::test]
async fn run_explicit_field_honored() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("NOTES={SMTP_NOTES_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("NOTES")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_notes"].as_str().unwrap();
    assert!(
        got == want,
        "an explicit #notes must be honoured as written"
    );
}

#[tokio::test]
async fn run_fragmentless_ref_walks_primary_chain() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("NOTES={LEASE_KEY_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("NOTES")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["note_notes"].as_str().unwrap();
    assert!(
        got == want,
        "a fragment-less secure-note ref walks PRIMARY_FIELD_CHAIN to notes"
    );
}

#[tokio::test]
async fn run_proactively_refreshes_near_expiry_session() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("fresh-at", "rt2", &fx)).await;
    mount_vw(&server, &fx, "fresh-at").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, handle) = login_and_seed(&server, &fx, tmp.path()).await;
    // Expiry inside the 300-second margin, and a token no mock answers.
    age_session(&state, &handle, "stale-at", 60);
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
    let bearers = sync_bearers(&server).await;
    assert_eq!(bearers.len(), 1, "one sync after the proactive refresh");
    assert_eq!(
        bearers[0], "Bearer fresh-at",
        "the stale token must never reach a backend call"
    );
    assert_eq!(
        count_token_grants(&server, "refresh_token").await,
        1,
        "exactly one proactive refresh"
    );
}

#[tokio::test]
async fn run_refreshes_once_on_auth_expired() {
    use wiremock::matchers::body_string_contains;

    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    // Login yields at-token; the refresh grant yields renewed-at.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(token_body(
            "renewed-at",
            "rt2",
            &fx,
        )))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(token_body("at-token", "rt-token", &fx)),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    // First sync call gets a 401 (AuthExpired); the retry passes.
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("Authorization", "Bearer renewed-at"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body(&fx)))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/collections"))
        .and(header("Authorization", "Bearer renewed-at"))
        .respond_with(ResponseTemplate::new(200).set_body_json(collections_body(&fx)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{}",
            fx["org"]["id"].as_str().unwrap()
        )))
        .and(header("Authorization", "Bearer renewed-at"))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_cipher(&fx)))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
    assert_eq!(
        count_path(&server, "/api/sync").await,
        2,
        "one failed call + exactly one retry"
    );
    assert_eq!(
        count_token_grants(&server, "refresh_token").await,
        1,
        "one refresh, no loop"
    );
}

#[tokio::test]
async fn run_refresh_failure_is_exit_3_with_hint() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(wiremock::matchers::body_string_contains(
            "grant_type=refresh_token",
        ))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(serde_json::json!({"error": "invalid_grant"})),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(token_body("at-token", "rt-token", &fx)),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, handle) = login_and_seed(&server, &fx, tmp.path()).await;
    age_session(&state, &handle, "stale-at", 60);
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(3)
        .stderr(
            predicate::str::contains("refresh failed")
                .and(predicate::str::contains("cryptile login")),
        );
    assert_never_started(&marker);
    assert!(
        count_token_grants(&server, "refresh_token").await <= 2,
        "the refresh failure must not loop"
    );
}

#[tokio::test]
async fn run_refresh_cache_forces_full_sync() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    warm_cache(&state, tmp.path());
    let cipher_path = format!("/api/ciphers/{}", fx["org"]["id"].as_str().unwrap());
    let sync_before = count_path(&server, "/api/sync").await;
    let cipher_before = count_path(&server, &cipher_path).await;
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--refresh-cache")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
    assert_eq!(
        count_path(&server, "/api/sync").await,
        sync_before + 1,
        "--refresh-cache deletes the cache, forcing a full sync"
    );
    assert_eq!(
        count_path(&server, &cipher_path).await,
        cipher_before,
        "a forced refresh must not take the warm single-cipher path"
    );
    assert!(
        state.join("cache").join("cipher-index").is_file(),
        "the full sync must rewrite the cache"
    );
}

#[tokio::test]
async fn run_refreshed_session_is_persisted() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("fresh-at", "rt2", &fx)).await;
    mount_vw(&server, &fx, "fresh-at").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, handle) = login_and_seed(&server, &fx, tmp.path()).await;
    age_session(&state, &handle, "stale-at", 60);
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .success();
    let raw = fs::read_to_string(state.join("keyring")).unwrap();
    let unsealed =
        cryptile_core::keyring::open(&raw, &secrecy::SecretString::from(E2E_PASS)).unwrap();
    let persisted: serde_json::Value = serde_json::from_str(&unsealed).unwrap();
    assert!(
        persisted["access_token"] == "fresh-at",
        "the refreshed session must be re-sealed and persisted"
    );
    assert!(persisted["refresh_token"] == "rt2");
}

#[cfg(unix)]
#[tokio::test]
async fn run_session_persist_failure_warns_and_proceeds() {
    use std::os::unix::fs::PermissionsExt;

    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("fresh-at", "rt2", &fx)).await;
    mount_vw(&server, &fx, "fresh-at").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, handle) = login_and_seed(&server, &fx, tmp.path()).await;
    age_session(&state, &handle, "stale-at", 60);
    // No write permission on the state dir: creating the keyring temp file
    // fails, so re-sealing the refreshed session cannot persist.
    fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want, "the run must proceed past the persist failure");
    assert!(
        e2e_stderr(&assert).contains("warn: could not re-seal refreshed session"),
        "the persist failure must be a warning"
    );
}

#[tokio::test]
async fn run_fail_closed_no_partial_start() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let body = format!("A_PASSWORD={SMTP_PW_REF}\nB_MISSING={MISSING_REF}\n");
    let file = env_file(tmp.path(), "vars.env", &body);
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(5)
        .stderr(predicate::str::contains("no-such-item"));
    assert_never_started(&marker);
}

#[tokio::test]
async fn run_missing_item_is_exit_5() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={MISSING_REF}\n"));
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(5)
        .stderr(predicate::str::contains("no-such-item"));
    assert_never_started(&marker);
}

#[tokio::test]
async fn run_missing_field_is_exit_5() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(
        tmp.path(),
        "vars.env",
        &format!("PASSWORD={MISSING_FIELD_REF}\n"),
    );
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(5)
        .stderr(predicate::str::contains("no-such-field"));
    assert_never_started(&marker);
}

#[tokio::test]
async fn run_transport_failure_is_exit_4() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let handle = r#"{"access_token":"t","user_key_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}"#;
    seeded_state(&state, "http://127.0.0.1:1", handle, E2E_PASS);
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let marker = tmp.path().join("started-marker");
    run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &marker_program(&marker)])
        .assert()
        .failure()
        .code(4);
    assert_never_started(&marker);
}

#[tokio::test]
async fn run_passphrase_env_unseals_without_tty() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(tmp.path(), "vars.env", &format!("PASSWORD={SMTP_PW_REF}\n"));
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", &child_prints("PASSWORD")])
        .assert()
        .success();
    let got = e2e_stdout(&assert);
    let want = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(got == want);
}

#[tokio::test]
async fn run_failure_stderr_carries_no_values() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    // A_PASSWORD resolves; B_MISSING aborts the batch; NOTE_TEXT earns a
    // key-naming note during classification.
    let body = format!(
        "A_PASSWORD={SMTP_PW_REF}\nB_MISSING={MISSING_REF}\nNOTE_TEXT=see {SMTP_PW_REF} inside\n"
    );
    let file = env_file(tmp.path(), "vars.env", &body);
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .failure()
        .code(5);
    let stderr = e2e_stderr(&assert);
    assert!(stderr.contains("NOTE_TEXT"), "keys may be named");
    assert!(stderr.contains("no-such-item"), "refs may be named");
    let resolved = fx["expect"]["org_item_password"].as_str().unwrap();
    assert!(
        !stderr.contains(resolved),
        "a failure diagnostic carried a resolved value"
    );
    assert!(
        !stderr.contains(E2E_PASS),
        "a failure diagnostic carried the passphrase"
    );
}

#[tokio::test]
async fn run_tracing_leaks_nothing() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(
        tmp.path(),
        "vars.env",
        &format!("SMTP_SECRET={SMTP_PW_REF}\n"),
    );
    let assert = run_e2e(&state, tmp.path())
        .env("RUST_LOG", "cryptile=trace")
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .success();
    let stderr = e2e_stderr(&assert);
    let stdout = e2e_stdout(&assert);
    assert!(
        stderr.contains("cli_total") || stderr.contains("run{"),
        "tracing must be wired under RUST_LOG"
    );
    let resolved = fx["expect"]["org_item_password"].as_str().unwrap();
    for stream in [&stdout, &stderr] {
        assert!(
            !stream.contains(resolved),
            "tracing leaked the resolved secret"
        );
        assert!(!stream.contains(E2E_PASS), "tracing leaked the passphrase");
        assert!(
            !stream.contains("SMTP_SECRET"),
            "tracing leaked the env variable name of a resolved reference"
        );
    }
}

#[tokio::test]
async fn run_tracing_silent_without_rust_log() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_prelogin(&server, &fx).await;
    mount_token(&server, token_body("at-token", "rt-token", &fx)).await;
    mount_vw(&server, &fx, "at-token").await;
    let tmp = tempfile::tempdir().unwrap();
    let (state, _handle) = login_and_seed(&server, &fx, tmp.path()).await;
    let file = env_file(
        tmp.path(),
        "vars.env",
        &format!("SMTP_SECRET={SMTP_PW_REF}\n"),
    );
    let assert = run_e2e(&state, tmp.path())
        .arg("run")
        .arg("--env-file")
        .arg(&file)
        .arg("--passphrase-env")
        .arg(E2E_PASS_VAR)
        .args(["--", "sh", "-c", "true"])
        .assert()
        .success();
    let stderr = e2e_stderr(&assert);
    assert_eq!(stderr, "", "no tracing without RUST_LOG: {stderr}");
}

// --- shared helpers -------------------------------------------------------

/// The passphrase variable the opt-in tests drive, and its test value.
const PASS_VAR: &str = "CRYPTILE_TEST_PASS";
const PASSPHRASE: &str = "run-boundary-test-passphrase";

/// The hard cap the env-file reader enforces (1 MiB).
const CAP: usize = 1_048_576;

/// Write an env file under `dir` and return its path.
fn env_file(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    path
}

/// A child-side `sh` snippet that creates `marker` when the program starts.
fn marker_program(marker: &Path) -> String {
    format!("touch '{}'", marker.display())
}

/// A failed run must never have started the program.
fn assert_never_started(marker: &Path) {
    assert!(
        !marker.exists(),
        "the program started even though the run failed"
    );
}

/// Seed a state dir with a config and a sealed session (no server needed).
fn seeded_state(dir: &Path, server: &str, handle: &str, passphrase: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("config.json"),
        serde_json::json!({"server": server, "account": "svc@test"}).to_string(),
    )
    .unwrap();
    let line =
        cryptile_core::keyring::seal(handle, &secrecy::SecretString::from(passphrase)).unwrap();
    fs::write(dir.join("keyring"), line).unwrap();
}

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
