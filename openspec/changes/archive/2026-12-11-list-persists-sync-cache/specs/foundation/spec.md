# foundation — Spec Delta

## ADDED Requirements

### Requirement: Namespace list persists the sync cache

The Vaultwarden backend's namespace listing (a bare `cryptile list`) SHALL perform a full
sync and SHALL write the sealed sync cache from that sync, exactly as the other full-sync
paths do, so that a following secret fetch resolves from a warm cache. The cache write SHALL
be best effort: a write that fails SHALL NOT fail the listing.

#### Scenario: a lone list leaves a warm cache

- **WHEN** `cryptile list` completes against a state directory that holds no sync cache
- **THEN** the sealed cache file exists under the state directory afterwards
- **AND** a following `get` for a listed namespace's secret resolves with one targeted
  cipher request and no second full sync

#### Scenario: listing a namespace still writes the cache

- **WHEN** `cryptile list <namespace>` completes against a state directory that holds no
  sync cache
- **THEN** the sealed cache file exists under the state directory afterwards

#### Scenario: an unwritable cache does not fail the listing

- **WHEN** the sync cache cannot be written
- **THEN** the listing still returns every namespace and exits 0
