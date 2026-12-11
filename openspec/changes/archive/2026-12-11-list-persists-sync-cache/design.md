# list-persists-sync-cache — Design

## The change

`list_namespaces` already calls `sync_and_keys`, which returns the sync payload, the
organization keys and the collection list. Today it binds the organization keys to `_` and
ends with `let _ = &sync;`. The change binds the organization keys and calls the existing
`write_cache(&sess, &user_key, &sync, &org_keys, &collections)` at the same point
`list_secrets` does.

Nothing about the cache changes: same format, same sealing key and label, same path under the
state directory, same recovery rules. `write_cache` stays best effort (it logs and swallows
write errors), so an unwritable state directory degrades to today's behavior.

## Alternatives considered

- **Serve `list` from the warm cache instead of syncing:** a different and larger behavior
  change. Namespace names would go stale until some cold `get` refreshed the cache, and the
  listing is the operator's "what is there right now" command. Discarded: this change only
  keeps a by-product the listing has already paid for.
- **Delete the cache on `list` so nothing goes stale:** safe but strictly worse. It would turn
  a fresh state directory into a permanently cold one for every `list`-then-`get` script.
- **Write the cache after the process exits, or in the background:** adds ordering and
  failure surface for no benefit. The write is one small sealed file and the other three
  paths write it inline.

## Risks

- The listing now performs a file write under the state directory. It is the same write the
  other full-sync paths perform, and a failed one is logged, not surfaced (a test pins that
  the listing still succeeds when the cache cannot be written).
