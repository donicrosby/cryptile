// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! Namespace-list cache persistence e2e against a wiremock VW
//! (Python-oracle fixture): a lone `list_namespaces` performs a full sync
//! and must leave a sealed sync cache that a FRESH provider instance loads
//! warm, exactly like the other full-sync paths. Wire shape mirrors
//! `cache_e2e.rs`.

use cryptile_core::provider::{LoginParams, Provider};
use cryptile_core::{ExposeSecret, Ref, SecretString};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use cryptile_vaultwarden::VaultwardenProvider;

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("wiremock_fixture.json")).unwrap()
}

/// Per-test root under the sanctioned scratch space, keyed by pid + test
/// tag (never bare `/tmp`: the shared tmpfs fills mid-suite).
fn temp_dir_for(tag: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("vw-cache-list")
        .join(format!("{}-{tag}", std::process::id()))
}

fn count(reqs: &[wiremock::Request], exact: &str) -> usize {
    reqs.iter().filter(|q| q.url.path() == exact).count()
}

fn count_prefix(reqs: &[wiremock::Request], prefix: &str) -> usize {
    reqs.iter()
        .filter(|q| q.url.path().starts_with(prefix))
        .count()
}

/// prelogin + token + full sync (personal + org cipher) + collections + the
/// targeted single-cipher fetch a warm `get` makes.
async fn mount_vw(server: &MockServer, fx: &serde_json::Value) {
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": fx["iterations"],
        })))
        .mount(server)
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
        .mount(server)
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
        .mount(server)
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
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{}",
            fx["org"]["id"].as_str().unwrap()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": fx["org"]["id"],
            "name": fx["org"]["name"],
            "login": {"password": fx["org"]["password"]},
            "organizationId": fx["org"]["org_id"],
            "collectionIds": [fx["org"]["collection"]],
        })))
        .mount(server)
        .await;
}

async fn login(provider: &VaultwardenProvider, fx: &serde_json::Value) -> cryptile_core::Session {
    provider
        .login(LoginParams {
            account: fx["email"].as_str().unwrap().into(),
            secret: SecretString::new(fx["password"].as_str().unwrap().into()),
            second_factor: None,
            pin_source: None,
        })
        .await
        .unwrap()
}

/// A lone namespace listing against a cold state directory: one full sync,
/// and the cache it should have left is loadable by a provider instance
/// that never synced — the next `get` makes one targeted cipher request and
/// no second full sync.
#[tokio::test]
async fn list_alone_leaves_a_cache_a_fresh_provider_loads_warm() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let dir = temp_dir_for("list_alone");
    let cache = dir.join("cache").join("cipher-index");

    let mut provider = VaultwardenProvider::new(&server.uri()).unwrap();
    provider = provider.with_cache_path(&cache);
    let session = login(&provider, &fx).await;
    assert!(
        !cache.is_file(),
        "login alone must not write the sync cache"
    );

    let ns = provider.list_namespaces(&session).await.unwrap();
    let names: Vec<&str> = ns.iter().map(|n| n.name.as_str()).collect();
    assert!(names.contains(&fx["expect"]["coll_name"].as_str().unwrap()));
    assert!(names.contains(&"personal"));

    assert!(
        cache.is_file(),
        "a lone list must leave the sealed sync cache behind"
    );
    let line = std::fs::read_to_string(&cache).unwrap();
    assert!(
        line.starts_with("crc1."),
        "cache must be the sealed crc1 format"
    );

    // A FRESH provider instance (a new process, in effect) loads it warm.
    let mut fresh = VaultwardenProvider::new(&server.uri()).unwrap();
    fresh = fresh.with_cache_path(&cache);
    let r = Ref::parse("vw://shared/smtp#password").unwrap();
    let s = fresh.get_secret(&session, &r).await.unwrap();
    assert!(!s.field("password").unwrap().expose_secret().is_empty());

    let reqs = server.received_requests().await.unwrap();
    assert_eq!(
        count(&reqs, "/api/sync"),
        1,
        "the warm get must not sync again"
    );
    assert_eq!(
        count_prefix(&reqs, "/api/ciphers/"),
        1,
        "the warm get must be exactly one targeted fetch"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Control, green before and after the change: the namespace secret listing
/// was already one of the full-sync paths that write the cache.
#[tokio::test]
async fn listing_a_namespace_still_writes_the_cache() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let dir = temp_dir_for("list_namespace");
    let cache = dir.join("cache").join("cipher-index");

    let mut provider = VaultwardenProvider::new(&server.uri()).unwrap();
    provider = provider.with_cache_path(&cache);
    let session = login(&provider, &fx).await;

    let ns = namespace_named(
        &provider,
        &session,
        fx["expect"]["coll_name"].as_str().unwrap(),
    )
    .await;
    // Finding the namespace above went through `list_namespaces`, which
    // now writes the cache too. Clear it, or this test would pass on
    // that write alone and say nothing about `list_secrets`.
    let _ = std::fs::remove_file(&cache);
    assert!(
        !cache.exists(),
        "precondition: no cache before the namespace listing"
    );

    let _ = provider.list_secrets(&session, &ns).await.unwrap();

    assert!(
        cache.is_file(),
        "list <namespace> persists the cache through the same provider wiring"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

async fn namespace_named(
    provider: &VaultwardenProvider,
    session: &cryptile_core::Session,
    name: &str,
) -> cryptile_core::Namespace {
    provider
        .list_namespaces(session)
        .await
        .unwrap()
        .into_iter()
        .find(|n| n.name == name)
        .expect("the mock's org collection is listed as a namespace")
}

/// Best effort: a cache that cannot be written (its directory path is
/// occupied by a regular file) must not fail or truncate the listing.
#[tokio::test]
async fn unwritable_cache_does_not_fail_the_listing() {
    let fx = fixture();
    let server = MockServer::start().await;
    mount_vw(&server, &fx).await;
    let dir = temp_dir_for("unwritable");
    std::fs::create_dir_all(&dir).unwrap();
    // `<dir>/cache` is a regular FILE: the cache's parent directory cannot
    // be created, so the store fails.
    std::fs::write(dir.join("cache"), b"not a directory").unwrap();
    let cache = dir.join("cache").join("cipher-index");

    let mut provider = VaultwardenProvider::new(&server.uri()).unwrap();
    provider = provider.with_cache_path(&cache);
    let session = login(&provider, &fx).await;

    let ns = provider
        .list_namespaces(&session)
        .await
        .expect("an unwritable cache must not fail the listing");
    let names: Vec<&str> = ns.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names.len(), 2, "every namespace is still listed");
    assert!(names.contains(&fx["expect"]["coll_name"].as_str().unwrap()));
    assert!(names.contains(&"personal"));
    assert_eq!(
        std::fs::read(dir.join("cache")).unwrap(),
        b"not a directory",
        "the squatter file is left alone"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
