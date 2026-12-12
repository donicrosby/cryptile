// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! `cryptile agent` end-to-end: the real binary, a real unix socket, the
//! full four-endpoint VW mock, and ssh-agent-lib's client as the independent
//! protocol oracle. Covers the daemon lifecycle (usage error before any
//! vault access, fail-closed load errors and their exit codes, default
//! socket paths, live-socket refusal, dead-socket reclaim, files that are
//! not sockets left alone, 0600 under any umask, clean shutdown on
//! SIGINT/SIGTERM/SIGHUP, core dumps disabled) and the wire contract
//! (identities, sign+verify, refusal-on-unknown, FAILURE-not-disconnect on
//! unimplemented messages).

use std::path::Path;

use assert_cmd::Command;
use cryptile_core::provider::Provider as _;
use signature::Verifier as _;
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::message::{PublicCredential, SignRequest};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Workspace-local tempdir: /tmp is a small shared tmpfs in the sandbox
/// (and the repo's own noexec-tmp lesson says target is the sanctioned
/// scratch space), so temp state dirs live under CARGO_TARGET_TMPDIR.
fn workspace_tmp(tag: &str) -> tempfile::TempDir {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-state");
    let dir = base.join(tag);
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::tempdir_in(dir).unwrap()
}

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../vaultwarden/tests/wiremock_fixture.json"
    ))
    .unwrap()
}

/// Same four-endpoint VW mock the export e2e uses (prelogin, token, sync
/// with the full cipher set, collections).
async fn mount_vw(server: &MockServer, fx: &serde_json::Value) {
    let email = fx["email"].as_str().unwrap();
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "kdf": 0,
            "kdfIterations": fx["iterations"],
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "at-token",
            "refresh_token": "rt-token",
            "expires_in": 7200,
            "key": fx["protected_user_key"],
            "Kdf": 0,
            "KdfIterations": fx["iterations"],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "profile": {
                "id": "u1",
                "email": email,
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
                    "id": fx["sshkey"]["id"],
                    "name": fx["sshkey"]["name"],
                    "organizationId": fx["org"]["org_id"],
                    "collectionIds": [fx["org"]["collection"]],
                    "sshKey": {
                        "privateKey": fx["sshkey"]["private_key"],
                        "publicKey": fx["sshkey"]["public_key"],
                        "keyFingerprint": fx["sshkey"]["key_fingerprint"],
                    },
                    "type": 5,
                },
            ],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/collections"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{
                "id": fx["org"]["collection"],
                "organizationId": fx["org"]["org_id"],
                "name": fx["org"]["coll_name"],
            }],
            "object": "list",
        })))
        .mount(server)
        .await;
}

/// Seed CLI state exactly as `cryptile login` would.
async fn seed_state(
    server: &MockServer,
    fx: &serde_json::Value,
) -> (tempfile::TempDir, std::path::PathBuf) {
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

    let tmp = workspace_tmp("seed");
    let dir = tmp.path().join("state");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.json"),
        serde_json::json!({"server": server.uri(), "account": fx["email"]}).to_string(),
    )
    .unwrap();
    let pw = secrecy::SecretString::from("keyring-pass");
    let line = cryptile_core::keyring::seal(&session.handle, &pw).unwrap();
    std::fs::write(dir.join("keyring"), line).unwrap();
    (tmp, dir)
}

/// Where a spawned daemon is told to put its socket: the three shapes
/// the socket path can take.
enum SocketAt<'a> {
    /// `--socket PATH`
    Flag(&'a Path),
    /// no flag, `$XDG_RUNTIME_DIR` = this directory
    RuntimeDir(&'a Path),
    /// no flag, no runtime directory, `$TMPDIR` = this directory
    TempDir(&'a Path),
}

/// A spawned `cryptile agent`: where its socket is (or would be) and
/// where its output was captured.
struct Daemon {
    child: std::process::Child,
    socket: std::path::PathBuf,
    output_stem: std::path::PathBuf,
    stopped: bool,
}

impl Daemon {
    /// Everything the daemon wrote to stdout.
    fn stdout(&self) -> Vec<u8> {
        std::fs::read(self.output_stem.with_extension("stdout")).unwrap_or_default()
    }

    /// Everything the daemon wrote to stderr.
    fn stderr(&self) -> String {
        std::fs::read_to_string(self.output_stem.with_extension("stderr")).unwrap_or_default()
    }

    /// Deliver a signal, reap, and report how the daemon exited.
    fn stop(&mut self, signal: libc::c_int) -> std::process::ExitStatus {
        self.stopped = true;
        // SAFETY: kill(2) reads two integers; the pid is our own child.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, signal);
        }
        self.child.wait().expect("reaping the daemon")
    }

    /// Wait for an exit the daemon is expected to reach by itself.
    fn wait_exit(&mut self) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().expect("polling the daemon") {
                self.stopped = true;
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = self.stop(libc::SIGKILL);
                panic!("daemon did not exit on its own; stderr:\n{}", self.stderr());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if !self.stopped {
            self.stop(libc::SIGTERM);
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Spawn `cryptile agent` as a real child. `tag` names its captured
/// output files under the workspace temp dir.
fn spawn_daemon_as(dir: &Path, socket: SocketAt<'_>, allow: &str, tag: &str) -> Daemon {
    let output_stem =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agentd-{tag}"));
    let capture = |extension: &str| {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(output_stem.with_extension(extension))
            .unwrap()
    };
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("cryptile"));
    cmd.env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("TMPDIR")
        .arg("--state-dir")
        .arg(dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg(allow)
        .stdout(capture("stdout"))
        .stderr(capture("stderr"));
    let socket_path = match socket {
        SocketAt::Flag(path) => {
            cmd.arg("--socket").arg(path);
            path.to_path_buf()
        }
        SocketAt::RuntimeDir(runtime_dir) => {
            cmd.env("XDG_RUNTIME_DIR", runtime_dir);
            runtime_dir.join("cryptile-agent.sock")
        }
        SocketAt::TempDir(temp_dir) => {
            cmd.env("TMPDIR", temp_dir);
            temp_dir.join("cryptile-agent.sock")
        }
    };
    Daemon {
        child: cmd.spawn().unwrap(),
        socket: socket_path,
        output_stem,
        stopped: false,
    }
}

fn spawn_daemon(dir: &Path, socket: &Path, allow: &str, tag: &str) -> Daemon {
    spawn_daemon_as(dir, SocketAt::Flag(socket), allow, tag)
}

/// Wait until the socket accepts connections (daemon startup signal).
fn wait_for_socket(socket: &std::path::Path, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

async fn connect_client(socket: &std::path::Path) -> Client<tokio::net::UnixStream> {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    Client::new(stream)
}

#[tokio::test]
async fn agent_daemon_lists_signs_and_verifies_over_real_socket() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-main.sock");
    let _ = std::fs::remove_file(&socket);

    let ssh_name = "bootstrap-node"; // fixture's plaintext sshkey item name
    let daemon = spawn_daemon(
        &dir,
        &socket,
        &format!("vw://shared/{ssh_name}#private_key"),
        "main",
    );
    assert!(
        wait_for_socket(&socket, std::time::Duration::from_secs(15)),
        "daemon never became connectable"
    );

    // Startup is complete once the socket accepts: keys were loaded first.
    // One stderr line names the socket and the key count; stdout is silent.
    // (A sandbox that refuses the dumpable flag adds one warning line,
    // which is reported rather than counted as startup output.)
    let startup_requests = server.received_requests().await.unwrap().len();
    let stderr = daemon.stderr();
    let startup_lines: Vec<&str> = stderr
        .lines()
        .filter(|line| !line.contains("warning:"))
        .collect();
    assert_eq!(
        startup_lines.len(),
        1,
        "exactly one startup line on stderr: {stderr}"
    );
    assert!(
        stderr.contains(&socket.display().to_string()) && stderr.contains("serving 1 key"),
        "startup line names the socket path and the key count: {stderr}"
    );
    assert_eq!(
        daemon.stdout(),
        Vec::<u8>::new(),
        "the daemon writes nothing to stdout"
    );

    let mut client = connect_client(&socket).await;
    let identities = client.request_identities().await.unwrap();
    assert_eq!(identities.len(), 1, "exactly the allowlisted key is listed");
    assert_eq!(identities[0].comment, ssh_name);

    // The listed key IS the vault item's key: it equals the public key the
    // Python oracle derived from the private key it sealed into the fixture.
    let oracle_pub =
        ssh_key::PublicKey::from_openssh(fx["expect"]["sshkey_public_key"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        identities[0].credential.key_data(),
        oracle_pub.key_data(),
        "listed public key differs from the fixture's"
    );
    assert_eq!(
        oracle_pub.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
        fx["expect"]["sshkey_key_fingerprint"].as_str().unwrap()
    );

    // Sign through the socket; verify against the LISTED public blob (not
    // anything local) — the wire round trip is the assertion.
    let blob = identities[0].credential.key_data().clone();
    let sig = client
        .sign(SignRequest {
            credential: PublicCredential::Key(blob.clone()),
            data: b"cross-check payload".to_vec(),
            flags: 0,
        })
        .await
        .expect("agent signs");
    blob.verify(b"cross-check payload", &sig)
        .expect("signature verifies against the listed public key");

    // A sign request for a key that was never listed is refused.
    let stranger = ssh_key::private::Ed25519Keypair::random(&mut ssh_key::rand_core::OsRng);
    let stranger_pub = ssh_key::PrivateKey::from(stranger.clone())
        .public_key()
        .key_data()
        .clone();
    let stranger_req = SignRequest {
        credential: PublicCredential::Key(stranger_pub),
        data: b"payload".to_vec(),
        flags: 0,
    };
    assert!(
        client.sign(stranger_req).await.is_err(),
        "signing with a non-allowlisted key must fail"
    );

    // Known-but-unimplemented message → failure, connection stays usable.
    let add = ssh_agent_lib::proto::message::AddIdentity {
        credential: ssh_agent_lib::proto::message::PrivateCredential::Key {
            privkey: ssh_key::private::KeypairData::Ed25519(stranger),
            comment: "injected".into(),
        },
    };
    assert!(
        client.add_identity(add).await.is_err(),
        "add_identity must be refused (read-only agent)"
    );
    // Same connection: identities unchanged, signing still works.
    let after = client.request_identities().await.unwrap();
    assert_eq!(after.len(), 1, "no key was injected");
    let again = client
        .sign(SignRequest {
            credential: PublicCredential::Key(blob.clone()),
            data: b"post-refusal payload".to_vec(),
            flags: 0,
        })
        .await
        .expect("signing still works on the same connection");
    blob.verify(b"post-refusal payload", &again)
        .expect("post-refusal signature verifies");

    // The vault saw nothing while serving: key loading happened once at
    // startup, and every request above was answered from memory.
    let serving_requests = server.received_requests().await.unwrap().len();
    assert_eq!(
        serving_requests, startup_requests,
        "serving must not touch the vault"
    );
    assert_eq!(
        daemon.stdout(),
        Vec::<u8>::new(),
        "the daemon writes nothing to stdout while serving"
    );
    drop(client);
    drop(daemon);
    drop(state_tmp);
}

/// The socket is owner-only from the moment it exists. The child inherits
/// this test's umask: under 000, a socket created without a 077 mask would
/// come into the world 0777 and stay that way until a later chmod.
#[tokio::test]
async fn agent_socket_is_0600_whatever_the_umask() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-umask.sock");
    let _ = std::fs::remove_file(&socket);

    let mut daemon = {
        // SAFETY: umask(2) reads one integer and writes nothing.
        let previous = unsafe { libc::umask(0o000) };
        let daemon = spawn_daemon(
            &dir,
            &socket,
            "vw://shared/bootstrap-node#private_key",
            "umask",
        );
        // SAFETY: as above; puts the test process's own mask back.
        unsafe { libc::umask(previous) };
        daemon
    };
    assert!(wait_for_socket(&socket, std::time::Duration::from_secs(15)));

    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "socket must be owner-only even under umask 000"
    );

    // Clean shutdown: exit 0, and the socket file is unlinked.
    assert_eq!(daemon.stop(libc::SIGTERM).code(), Some(0));
    assert!(!socket.exists(), "SIGTERM path must unlink the socket file");
}

/// SIGINT, SIGTERM and SIGHUP (a closing terminal) all end in a clean
/// shutdown: exit 0, no socket file left behind.
#[tokio::test]
async fn agent_shuts_down_cleanly_on_sigterm_sigint_and_sighup() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    for (signal, tag) in [
        (libc::SIGTERM, "term"),
        (libc::SIGINT, "int"),
        (libc::SIGHUP, "hup"),
    ] {
        let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("agentd-e2e-{tag}.sock"));
        let _ = std::fs::remove_file(&socket);
        let mut daemon = spawn_daemon(&dir, &socket, "vw://shared/bootstrap-node#private_key", tag);
        assert!(
            wait_for_socket(&socket, std::time::Duration::from_secs(15)),
            "{tag}: daemon never became connectable"
        );
        let status = daemon.stop(signal);
        assert_eq!(
            status.code(),
            Some(0),
            "{tag}: the daemon exits 0 on a shutdown signal, got {status}"
        );
        assert!(
            !socket.exists(),
            "{tag}: the socket file is unlinked on shutdown"
        );
    }
}

/// A shutdown signal that arrives the instant the socket accepts a
/// connection is still a clean shutdown.
///
/// Regression. The signal handlers used to be registered only after the
/// bind, so a signal in that window kept its default meaning: it killed the
/// daemon and left the socket file behind. That failed once on a loaded CI
/// runner in about sixty signals and never on a fast machine, so this
/// repeats the earliest signal a client can send, with nothing between the
/// connect and the kill: `wait_for_socket` IS the connect.
#[tokio::test]
async fn agent_catches_a_signal_the_instant_the_socket_exists() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    for attempt in 0..16 {
        let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("agentd-e2e-instant-{attempt}.sock"));
        let _ = std::fs::remove_file(&socket);
        let mut daemon = spawn_daemon(
            &dir,
            &socket,
            "vw://shared/bootstrap-node#private_key",
            &format!("instant-{attempt}"),
        );
        assert!(
            wait_for_socket(&socket, std::time::Duration::from_secs(15)),
            "attempt {attempt}: daemon never became connectable"
        );
        let status = daemon.stop(libc::SIGTERM);
        assert_eq!(
            status.code(),
            Some(0),
            "attempt {attempt}: the daemon must exit 0 on a signal, got {status}"
        );
        assert!(
            !socket.exists(),
            "attempt {attempt}: the socket file must be unlinked on shutdown"
        );
    }
}

/// Core dumps are disabled before any key is loaded, and — where the
/// kernel allows it — the process is not dumpable, which also keeps
/// same-user processes out of its memory.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn agent_holds_no_core_dump_and_is_not_dumpable() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-core.sock");
    let _ = std::fs::remove_file(&socket);

    let mut daemon = spawn_daemon(
        &dir,
        &socket,
        "vw://shared/bootstrap-node#private_key",
        "core",
    );
    assert!(wait_for_socket(&socket, std::time::Duration::from_secs(15)));
    let pid = daemon.child.id();

    // RLIMIT_CORE is 0/0: no crash of this process can write its memory
    // to a core file.
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core_limit: Vec<&str> = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .map(|rest| rest.split_whitespace().collect())
        .unwrap_or_else(|| panic!("no core file size line in:\n{limits}"));
    assert_eq!(
        &core_limit[..2],
        &["0", "0"],
        "core dump limit must be 0/0:\n{limits}"
    );

    // The dumpable flag, once cleared, keeps same-user processes out of
    // this one's memory: /proc/<pid>/environ (which holds the keyring
    // passphrase) and /maps stop being readable. A sandbox may refuse the
    // flag; that is reported on stderr and leaves the core-dump limit in
    // force.
    if daemon
        .stderr()
        .contains("could not clear the dumpable flag")
    {
        eprintln!("dumpable flag refused in this environment; the core-dump limit still holds");
    } else {
        // SAFETY: geteuid(2) reads nothing.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            // This test is the daemon's parent and runs as the same user,
            // and still may not read the daemon's environment or maps.
            for file in ["environ", "maps"] {
                match std::fs::read(format!("/proc/{pid}/{file}")) {
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                    Err(e) => panic!("unexpected error reading /proc/<pid>/{file}: {e}"),
                    Ok(_) => {
                        panic!("/proc/<pid>/{file} stayed readable by a same-user process")
                    }
                }
            }
        }
    }
    assert_eq!(daemon.stop(libc::SIGTERM).code(), Some(0));
}

/// Shared body of the two default-path tests: seed a vault, spawn with
/// the given default-path environment, and prove the socket is where the
/// rule says, serving, and cleanly removed.
async fn assert_default_socket(socket_at: SocketAt<'_>, tag: &str) {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    let mut daemon = spawn_daemon_as(
        &dir,
        socket_at,
        "vw://shared/bootstrap-node#private_key",
        tag,
    );
    let socket = daemon.socket.clone();
    assert!(
        wait_for_socket(&socket, std::time::Duration::from_secs(15)),
        "daemon never became connectable at {}",
        socket.display()
    );
    let stderr = daemon.stderr();
    assert!(
        stderr.contains(&socket.display().to_string()),
        "startup line names the default path: {stderr}"
    );
    let mut client = connect_client(&socket).await;
    assert_eq!(client.request_identities().await.unwrap().len(), 1);
    assert_eq!(daemon.stop(libc::SIGTERM).code(), Some(0));
    assert!(!socket.exists());
}

/// No `--socket` and `$XDG_RUNTIME_DIR` set: the socket lands in the
/// runtime directory.
#[tokio::test]
async fn agent_default_socket_lives_in_the_runtime_directory() {
    let runtime = workspace_tmp("xdg-runtime");
    assert_default_socket(SocketAt::RuntimeDir(runtime.path()), "xdg").await;
}

/// No `--socket`, no runtime directory: the socket lands in the system
/// temp directory.
#[tokio::test]
async fn agent_default_socket_falls_back_to_the_temp_directory() {
    let temp = workspace_tmp("tmp-fallback");
    assert_default_socket(SocketAt::TempDir(temp.path()), "tmp").await;
}

#[tokio::test]
async fn agent_refuses_to_steal_a_live_socket() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-steal.sock");
    let _ = std::fs::remove_file(&socket);

    let _first = spawn_daemon(
        &dir,
        &socket,
        "vw://shared/bootstrap-node#private_key",
        "steal-first",
    );
    assert!(wait_for_socket(&socket, std::time::Duration::from_secs(15)));

    // Second daemon on the same path must exit nonzero, naming the path,
    // and the first keeps serving.
    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .env_remove("XDG_RUNTIME_DIR")
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg("vw://shared/bootstrap-node#private_key")
        .arg("--socket")
        .arg(&socket)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "second daemon must refuse to steal the live socket"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("steal") && stderr.contains(&socket.display().to_string()),
        "refusal should name the socket path: {stderr}"
    );
    // First daemon still answers.
    let mut client = connect_client(&socket).await;
    assert_eq!(client.request_identities().await.unwrap().len(), 1);
}

/// A listener whose backlog is full neither accepts nor refuses a
/// connection. It is live all the same: the daemon must refuse to take
/// its path, and the startup probe must not hang on it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn agent_refuses_a_listener_with_a_full_backlog() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-backlog.sock");
    let _ = std::fs::remove_file(&socket);

    // A raw listener with an empty backlog ...
    use std::os::unix::ffi::OsStrExt as _;
    let path = socket.as_os_str().as_bytes();
    let listener = unsafe {
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        assert!(
            path.len() < addr.sun_path.len(),
            "socket path too long for a raw bind in this environment"
        );
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in addr.sun_path.iter_mut().zip(path) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: socket(2) takes only flags; bind(2) and listen(2) read
        // the initialised address through the given pointer.
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket(2) failed");
        let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
        assert_eq!(
            libc::bind(fd, (&addr as *const libc::sockaddr_un).cast(), len),
            0,
            "bind(2) failed"
        );
        assert_eq!(libc::listen(fd, 0), 0, "listen(2) failed");
        fd
    };
    // ... plus one queued connection: every further connect blocks
    // instead of being refused.
    let queued = std::os::unix::net::UnixStream::connect(&socket).unwrap();

    let mut daemon = spawn_daemon(
        &dir,
        &socket,
        "vw://shared/bootstrap-node#private_key",
        "backlog",
    );
    assert!(
        !daemon.wait_exit().success(),
        "the daemon must not take the path of a listener it cannot rule out"
    );
    let stderr = daemon.stderr();
    assert!(
        stderr.contains("refusing to steal") && stderr.contains(&socket.display().to_string()),
        "the refusal names the path: {stderr}"
    );

    drop(queued);
    // SAFETY: closes the raw listener created above, exactly once.
    unsafe {
        libc::close(listener);
    }
}

/// A path that is not a socket at all — a key file, a config file that a
/// mistyped `--socket` landed on. connect(2) is refused here too, so the
/// dead-socket heuristic alone would have deleted it. The daemon must
/// refuse instead, and the file must survive.
#[tokio::test]
async fn agent_leaves_a_file_that_is_not_a_socket_alone() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-notsocket.sock");
    let _ = std::fs::remove_file(&socket);

    let contents = b"a file a mistyped --socket must not destroy";
    std::fs::write(&socket, contents).unwrap();

    let mut daemon = spawn_daemon(
        &dir,
        &socket,
        "vw://shared/bootstrap-node#private_key",
        "notsocket",
    );
    assert_eq!(
        daemon.wait_exit().code(),
        Some(4),
        "an unusable socket path is an operational failure"
    );
    let stderr = daemon.stderr();
    assert!(
        stderr.contains(&socket.display().to_string()) && stderr.contains("not a socket"),
        "the error names the path and the reason: {stderr}"
    );
    assert_eq!(
        std::fs::read(&socket).unwrap(),
        contents,
        "the file at the mistyped path is untouched"
    );
}

/// A socket file nobody listens on (a listener that bound, then went
/// away): the daemon reclaims the path and serves on it.
#[tokio::test]
async fn agent_dead_socket_is_reclaimed() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-dead.sock");
    let _ = std::fs::remove_file(&socket);
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(
        socket.exists(),
        "a bound-then-dropped listener leaves its file"
    );

    let mut daemon = spawn_daemon(
        &dir,
        &socket,
        "vw://shared/bootstrap-node#private_key",
        "dead",
    );
    assert!(
        wait_for_socket(&socket, std::time::Duration::from_secs(15)),
        "daemon must reclaim the dead socket file"
    );
    // What listens now is the daemon itself.
    let mut client = connect_client(&socket).await;
    assert_eq!(client.request_identities().await.unwrap().len(), 1);
    assert_eq!(daemon.stop(libc::SIGTERM).code(), Some(0));
}

/// No `--allow`: exit 2 before any vault request and before any socket
/// is created.
#[tokio::test]
async fn agent_empty_allowlist_is_a_usage_error_before_any_vault_access() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let runtime = workspace_tmp("xdg-empty");
    let before = server.received_requests().await.unwrap().len();

    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "usage error is exit 2");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--allow"),
        "usage error names the mandatory flag: {stderr}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before,
        "no vault request before the usage error"
    );
    assert!(
        !runtime.path().join("cryptile-agent.sock").exists(),
        "no socket is created"
    );
}

/// An allowlisted value that is not an SSH private key (here a password):
/// startup fails, names the ref, and binds nothing.
#[tokio::test]
async fn agent_allowlist_fails_closed_on_unparseable_key() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let runtime = workspace_tmp("xdg-unparseable");
    let ref_spec = "vw://shared/smtp#password";

    let mut daemon = spawn_daemon_as(
        &dir,
        SocketAt::RuntimeDir(runtime.path()),
        ref_spec,
        "unparseable",
    );
    assert_eq!(
        daemon.wait_exit().code(),
        Some(2),
        "non-key allowlist entry is a fail-closed startup error"
    );
    let stderr = daemon.stderr();
    assert!(
        stderr.contains("not an SSH private key") && stderr.contains(ref_spec),
        "the error names the reason and the ref: {stderr}"
    );
    assert!(!daemon.socket.exists(), "no socket is created");
}

/// An allowlisted ref that names no item: startup fails with the
/// not-found code, names the ref, and binds nothing.
#[tokio::test]
async fn agent_allowlist_fails_closed_on_missing_item() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let runtime = workspace_tmp("xdg-missing");
    let ref_spec = "vw://shared/no-such-item#private_key";

    let mut daemon = spawn_daemon_as(
        &dir,
        SocketAt::RuntimeDir(runtime.path()),
        ref_spec,
        "missing",
    );
    assert_eq!(daemon.wait_exit().code(), Some(5), "not-found is exit 5");
    let stderr = daemon.stderr();
    assert!(stderr.contains("no-such-item"), "{stderr}");
    assert!(!daemon.socket.exists(), "no socket is created");
}

/// A wrong keyring passphrase is an auth error (3) — the code `get` and
/// `list` return for it — not the transport class (4) that callers read
/// as "retry".
#[tokio::test]
async fn agent_wrong_passphrase_is_an_auth_error() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-badpass.sock");

    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "not-the-keyring-passphrase")
        .env_remove("XDG_RUNTIME_DIR")
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg("vw://shared/bootstrap-node#private_key")
        .arg("--socket")
        .arg(&socket)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "a wrong keyring passphrase is an auth error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unsealing keyring"), "{stderr}");
    assert!(!socket.exists(), "no socket is created");
}

/// Off a TTY with no `--passphrase-env` there is no way to get the
/// passphrase: an auth error too, and it says what to do about it.
#[tokio::test]
async fn agent_without_a_passphrase_path_off_a_tty_is_an_auth_error() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-nopass.sock");

    // `.output()` hands the child no terminal on stdin.
    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env_remove("CRYPTILE_PASSPHRASE")
        .env_remove("XDG_RUNTIME_DIR")
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--allow")
        .arg("vw://shared/bootstrap-node#private_key")
        .arg("--socket")
        .arg(&socket)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "no passphrase path off a TTY is an auth error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no passphrase path") && stderr.contains("--passphrase-env"),
        "the error says what to do: {stderr}"
    );
    assert!(!socket.exists(), "no socket is created");
}

/// A relative socket path is a usage error: ssh clients resolve
/// `SSH_AUTH_SOCK` from their own working directory.
#[tokio::test]
async fn agent_rejects_a_relative_socket_path() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let cwd = workspace_tmp("relative-socket");

    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .current_dir(cwd.path())
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg("vw://shared/bootstrap-node#private_key")
        .arg("--socket")
        .arg("cryptile-agent.sock")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "a relative socket path is a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not absolute"), "{stderr}");
    assert!(!cwd.path().join("cryptile-agent.sock").exists());
}
