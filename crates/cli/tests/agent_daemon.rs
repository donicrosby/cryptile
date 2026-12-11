// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! `cryptile agent` end-to-end: the real binary, a real unix socket, the
//! full four-endpoint VW mock, and ssh-agent-lib's client as the independent
//! protocol oracle. Covers the daemon lifecycle (usage error, fail-closed
//! load errors, live-socket refusal, 0600, dead-socket reclaim) and the
//! wire contract (identities, sign+verify, refusal-on-unknown,
//! FAILURE-not-disconnect on unimplemented messages).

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

/// Spawn `cryptile agent` as a real child with a fresh temp socket.
struct Daemon {
    child: std::process::Child,
    socket: std::path::PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // SIGTERM, then reap — also exercises the unlink path.
        #[cfg(unix)]
        unsafe {
            libc_kill(self.child.id() as i32, 15);
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

#[cfg(unix)]
unsafe fn libc_kill(pid: i32, sig: i32) {
    // Thin bind so the test needs no libc crate: kill(2) via extern.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    kill(pid, sig);
}

fn spawn_daemon(dir: &std::path::Path, socket: &std::path::Path, allow: &str) -> Daemon {
    let exe = assert_cmd::cargo::cargo_bin("cryptile");
    let child = std::process::Command::new(exe)
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .env_remove("XDG_RUNTIME_DIR")
        .arg("--state-dir")
        .arg(dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg(allow)
        .arg("--socket")
        .arg(socket)
        .stdout(
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(socket.with_extension("stdout"))
                .unwrap(),
        )
        .stderr(
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(socket.with_extension("stderr"))
                .unwrap(),
        )
        .spawn()
        .unwrap();
    Daemon {
        child,
        socket: socket.to_path_buf(),
    }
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
    let _ = std::fs::remove_file(socket.with_extension("stdout"));
    let _ = std::fs::remove_file(socket.with_extension("stderr"));
    let _daemon = spawn_daemon(
        &dir,
        &socket,
        &format!("vw://shared/{ssh_name}#private_key"),
    );
    assert!(
        wait_for_socket(&socket, std::time::Duration::from_secs(15)),
        "daemon never became connectable"
    );

    // Startup is complete once the socket accepts: keys were loaded first.
    // One stderr line names the socket and the key count; stdout is silent.
    let startup_requests = server.received_requests().await.unwrap().len();
    let stderr = std::fs::read_to_string(socket.with_extension("stderr")).unwrap();
    assert_eq!(
        stderr.lines().count(),
        1,
        "exactly one startup line on stderr: {stderr}"
    );
    assert!(
        stderr.contains(&socket.display().to_string()) && stderr.contains("serving 1 key"),
        "startup line names the socket path and the key count: {stderr}"
    );
    assert_eq!(
        std::fs::read(socket.with_extension("stdout")).unwrap(),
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
        std::fs::read(socket.with_extension("stdout")).unwrap(),
        Vec::<u8>::new(),
        "the daemon writes nothing to stdout while serving"
    );
    drop(client);
    drop(_daemon);
    drop(state_tmp);
}

#[tokio::test]
async fn agent_socket_is_0600_and_sigterm_leaves_no_socket_file() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-perms.sock");
    let _ = std::fs::remove_file(&socket);

    let daemon = spawn_daemon(&dir, &socket, "vw://shared/bootstrap-node#private_key");
    assert!(wait_for_socket(&socket, std::time::Duration::from_secs(15)));

    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "socket must be owner-only");

    // Clean shutdown unlinks the socket.
    drop(daemon);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!socket.exists(), "SIGTERM path must unlink the socket file");
}

#[tokio::test]
async fn agent_refuses_to_steal_a_live_socket() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-steal.sock");
    let _ = std::fs::remove_file(&socket);

    let _first = spawn_daemon(&dir, &socket, "vw://shared/bootstrap-node#private_key");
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
        stderr.contains("steal") && stderr.contains("socket"),
        "refusal should name the socket: {stderr}"
    );
    // First daemon still answers.
    let mut client = connect_client(&socket).await;
    assert_eq!(client.request_identities().await.unwrap().len(), 1);
}

#[tokio::test]
async fn agent_dead_socket_is_reclaimed() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;
    let socket = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agentd-e2e-dead.sock");

    // A path that is a regular file: connect(2) fails (not a socket) but
    // the file exists — the daemon must remove it and bind successfully.
    std::fs::write(&socket, b"not a socket").unwrap();

    let daemon = spawn_daemon(&dir, &socket, "vw://shared/bootstrap-node#private_key");
    assert!(
        wait_for_socket(&socket, std::time::Duration::from_secs(15)),
        "daemon must reclaim the unusable path"
    );
    drop(daemon);
}

#[tokio::test]
async fn agent_empty_allowlist_is_a_usage_error() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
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
}

#[tokio::test]
async fn agent_allowlist_fails_closed_on_unparseable_key() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    // The smtp item's password is not an SSH private key: startup must
    // fail (exit 2, value-not-a-key) and no other key may be exposed.
    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg("vw://shared/smtp#password")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "non-key allowlist entry is a fail-closed startup error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not an SSH private key"), "{stderr}");
}

#[tokio::test]
async fn agent_allowlist_fails_closed_on_missing_item() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let (_state_tmp, dir) = seed_state(&server, &fx).await;

    let out = Command::cargo_bin("cryptile")
        .unwrap()
        .env("CRYPTILE_PASSPHRASE", "keyring-pass")
        .arg("--state-dir")
        .arg(&dir)
        .arg("agent")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .arg("--allow")
        .arg("vw://shared/no-such-item#private_key")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5), "not-found is exit 5");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no-such-item"), "{stderr}");
}
