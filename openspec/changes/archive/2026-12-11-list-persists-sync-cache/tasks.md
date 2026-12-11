# Tasks: list-persists-sync-cache

- [x] 1. Provider, test first: add `crates/vaultwarden/tests/cache_list.rs`, watch it fail
      against the unchanged provider, then make `list_namespaces` write the sealed sync
      cache from its full sync (bind the organization keys, call `write_cache`) and watch it
      pass. The failing run happened before the provider change and is not preserved in
      history; what the gate verifies is the passing state. Tests: a lone listing leaves a
      cache a fresh provider instance loads warm and the next `get` makes one targeted cipher
      request with no second sync; a namespace listing writes the cache on its own; a listing
      whose cache cannot be written still succeeds. Gate: `cargo test -p cryptile-vaultwarden
      --test cache_list`.
- [x] 2. CLI: add `crates/cli/tests/cache_persist.rs`: `cryptile list` creates the cache file
      under the state directory, `cryptile list <namespace>` still does, and a listing whose
      cache cannot be written still exits 0. Gate: `cargo test -p cryptile --test
      cache_persist`.
- [x] 3. README: say that a bare `list` also warms the sync cache.
- [x] 4. Full gate suite on the final tip: fmt, fmt check, clippy with all features, the three
      test legs, the fidoh-pcsc leg, the release build with no pcsclite, cargo deny, strict
      spec validation. Passed on the landed head: 1106 tests across the four legs, none
      failed.
- [x] 5. Commit (conventional), land through a pull request with CI green on the exact head,
      archive the change. Pull request #23, CI green on its head, `main` fast-forwarded to
      that same commit; archived with the commit that ticks this task.
