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
        .stderr(predicate::str::contains("is not set"));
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
        .stderr(predicate::str::contains(
            "run: loaded ./.env (auto-discovered)",
        ));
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
