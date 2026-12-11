# Proposal: list-persists-sync-cache

## Why

A bare `cryptile list` (the namespace listing) performs a full vault sync on every run and
then discards the result: the provider binds the organization keys to `_`, ends with
`let _ = &sync;`, and leaves the sealed sync cache untouched. The other three full-sync paths
(listing a namespace's secrets, fetching a namespace secret, a cold `get`) all rewrite the
cache from the same sync. So on a fresh state directory the first command an operator or a
script runs warms nothing, and the `get` that follows it pays for a second full sync.

## What Changes

- The Vaultwarden backend's namespace listing writes the sealed sync cache from the full sync
  it already performs, exactly as the other full-sync paths do. It uses the sync payload and
  the organization keys that the listing already had in hand.
- The write keeps the existing best-effort contract: a cache that cannot be written never
  fails the listing.
- Tests: at the provider level, a lone namespace listing against a cold state directory
  leaves a cache a fresh provider instance loads warm, and the following `get` resolves with
  one targeted cipher request and no second sync; a listing whose cache cannot be written
  still succeeds. At the CLI level, `cryptile list` creates the cache file under the state
  directory.

## Impact

**Affected specs:** `foundation` — one ADDED requirement, `Namespace list persists the sync
cache`. `Sealed sync cache` and `Sync cache recovery` are unchanged.

**Affected code:** `crates/vaultwarden/src/provider.rs` (`list_namespaces`),
`crates/vaultwarden/tests/cache_list.rs` (new), `crates/cli/tests/cache_persist.rs` (new),
`README.md` (one sentence in the `run` section, and the at-rest bullet, which said "no
caches" although a sealed sync cache has existed since September, now says "no plaintext
caches").

**Non-goals:** changing which commands perform a full sync (the listing still syncs every
time; only its by-product is kept); any change to the cache format, its sealing or its
recovery; any change to `--refresh-cache`.
