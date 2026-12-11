// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! CLI-level sync-cache persistence e2e: the real `cryptile` binary with a
//! temp `--state-dir` must leave the sealed cache at
//! `<state-dir>/cache/cipher-index` after a bare `list`. Regression lock for
//! the bare `list` path, which full-synced but dropped the cache write; the
//! namespace-list control pins that the `--state-dir` wiring itself was
//! never broken. Wire shape mirrors crates/vaultwarden/tests/cache_e2e.rs.

use assert_cmd::Command;
use cryptile_core::Provider as _;
use predicates::str::contains;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../vaultwarden/tests/wiremock_fixture.json"
    ))
    .unwrap()
}

/// Per-test root under the sanctioned scratch space (never bare `/tmp`: the
/// shared tmpfs fills mid-suite).
fn temp_dir_for(tag: &str) -> tempfile::TempDir {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-cache-persist")
        .join(format!("{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(&base).unwrap()
}

/// Mock VW: prelogin + token + full sync (personal + org cipher) +
/// collections. Wire shape mirrors crates/vaultwarden/tests/cache_e2e.rs.
async fn mock_vw() -> MockServer {
    let fx = fixture();
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": fx["iterations"],
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at-token",
            "refresh_token": "rt-token",
            "expires_in": 7200,
            "key": fx["protected_user_key"],
            "Kdf": 0,
            "KdfIterations": fx["iterations"],
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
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
                    "id": fx["personal"]["id"],
                    "name": fx["personal"]["name"],
                    "login": {"password": fx["personal"]["password"]},
                    "collectionIds": null,
                },
                {
                    "id": fx["org"]["id"],
                    "name": fx["org"]["name"],
                    "login": {"password": fx["org"]["password"]},
                    "organizationId": fx["org"]["org_id"],
                    "collectionIds": [fx["org"]["collection"]],
                },
            ],
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/collections"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "id": fx["org"]["collection"],
                "organizationId": fx["org"]["org_id"],
                "name": fx["org"]["coll_name"],
            }],
            "object": "list",
        })))
        .mount(&server)
        .await;

    server
}

/// Seed a logged-in state dir: config.json + keyring sealed around a REAL
/// session handle (library login against the mock, so the sealed
/// `user_key_b64` genuinely decrypts the vault the CLI then syncs).
async fn seed_login(dir: &std::path::Path, server: &MockServer) {
    let fx = fixture();
    let provider = cryptile_vaultwarden::VaultwardenProvider::new(&server.uri()).unwrap();
    let session = provider
        .login(cryptile_core::LoginParams {
            account: fx["email"].as_str().unwrap().into(),
            secret: cryptile_core::SecretString::from(fx["password"].as_str().unwrap()),
            second_factor: None,
            pin_source: None,
        })
        .await
        .unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("config.json"),
        json!({"server": server.uri(), "account": fx["email"]}).to_string(),
    )
    .unwrap();
    let line = cryptile_core::keyring::seal(
        &session.handle,
        &cryptile_core::SecretString::from("test-passphrase"),
    )
    .unwrap();
    std::fs::write(dir.join("keyring"), line).unwrap();
}

fn cryptile(state_dir: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("cryptile").unwrap();
    c.env_remove("XDG_CONFIG_HOME");
    c.env("CRYPTILE_PASSPHRASE", "test-passphrase");
    c.arg("--state-dir").arg(state_dir);
    c
}

/// THE REPRO (red before the fix): bare `cryptile list` full-syncs (the
/// mock serves /sync) and must ALSO leave the sealed cache at
/// `<state-dir>/cache/cipher-index`. Before the fix the run exited 0 and
/// the file was absent, so a later `get` always rode a cold cache.
#[tokio::test]
async fn list_persists_cipher_cache_under_state_dir() {
    let server = mock_vw().await;
    let tmp = temp_dir_for("bare-list");
    let state_dir = tmp.path().join("state");
    seed_login(&state_dir, &server).await;

    cryptile(&state_dir)
        .arg("list")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .assert()
        .success()
        .stdout(contains("shared"))
        .stdout(contains("personal"));

    // The full sync really happened (so the cache, if written, is fresh).
    let reqs = server.received_requests().await.unwrap();
    assert!(
        reqs.iter().any(|q| q.url.path() == "/api/sync"),
        "bare list must full-sync first"
    );

    let cache = state_dir.join("cache").join("cipher-index");
    assert!(
        cache.is_file(),
        "bare list must persist the sealed cache under the configured state dir"
    );
    let line = std::fs::read_to_string(&cache).unwrap();
    assert!(
        line.starts_with("crc1."),
        "cache must be the sealed crc1 format"
    );
}

/// Control (green before AND after the fix): `list <namespace>` through the
/// exact same `--state-dir` -> `with_cache_path` wiring DOES persist the
/// cache — pinning that the divergence lived inside the library's
/// `list_namespaces`, not the CLI plumbing.
#[tokio::test]
async fn list_namespace_persists_cipher_cache_under_state_dir() {
    let fx = fixture();
    let server = mock_vw().await;
    let tmp = temp_dir_for("namespace-list");
    let state_dir = tmp.path().join("state");
    seed_login(&state_dir, &server).await;

    cryptile(&state_dir)
        .arg("list")
        .arg(fx["expect"]["coll_name"].as_str().unwrap())
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .assert()
        .success();

    let cache = state_dir.join("cache").join("cipher-index");
    assert!(
        cache.is_file(),
        "list <namespace> persists the cache through the same CLI wiring"
    );
}

/// Best effort at the CLI: a cache that cannot be written must not fail
/// the listing. `<state-dir>/cache` is a regular file, so the cache's
/// parent directory cannot be created and the store fails.
#[tokio::test]
async fn unwritable_cache_still_exits_zero() {
    let server = mock_vw().await;
    let tmp = temp_dir_for("unwritable");
    let state_dir = tmp.path().join("state");
    seed_login(&state_dir, &server).await;
    std::fs::write(state_dir.join("cache"), b"not a directory").unwrap();

    cryptile(&state_dir)
        .arg("list")
        .arg("--passphrase-env")
        .arg("CRYPTILE_PASSPHRASE")
        .assert()
        .success()
        .stdout(contains("shared"))
        .stdout(contains("personal"));

    assert_eq!(
        std::fs::read(state_dir.join("cache")).unwrap(),
        b"not a directory",
        "the file in the cache directory's place is left as it was"
    );
}
