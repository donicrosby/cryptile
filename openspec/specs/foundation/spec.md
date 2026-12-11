# foundation Specification

## Purpose
Defines the cross-backend contract cryptile depends on: the `Provider` facade trait (auth, refresh, namespaces, items, values), scoped machine access semantics, at-rest session sealing, and CLI-visible behaviors (exit codes, redaction-free output, export key mangling) that every backend must satisfy.

## Requirements

### Requirement: Provider facade trait

The system SHALL expose a single async, object-safe `Provider` trait in `cryptile-core`
that every backend implements, such that CLI, config, and future integrations (Hermes
plugin) consume backends through one uniform interface.

#### Scenario: dispatch by ref scheme
- WHEN a ref with scheme `vw` is resolved
- THEN the registry selects the vaultwarden `Provider` implementation without CLI-level
  backend-specific branching

#### Scenario: new backend without CLI changes
- WHEN a new backend crate implementing `Provider` is added to the registry
- THEN existing CLI subcommands resolve refs of the new scheme with no CLI code changes

### Requirement: Normalized reference format

The system SHALL parse and display refs of the form `scheme://locus[#field]` with
`password` as the default field, as the single cross-backend addressing currency in CLI
arguments, configuration, and integration maps.

#### Scenario: default field
- WHEN a ref omits the fragment
- THEN resolution treats the field selector as `password`

#### Scenario: field selection
- WHEN a ref specifies `#field`
- THEN only that field's value is returned, never the whole field bag

### Requirement: Zero-plaintext-at-rest

The CLI SHALL NOT write secret values to disk in plaintext under any circumstances.
Persisted credentials (tokens) SHALL be encrypted with a key derived from a
passphrase via Argon2id.

#### Scenario: export writes stdout only
- WHEN `export` or `get` produces values
- THEN values are written to stdout only and no file on disk receives plaintext

#### Scenario: keyring at rest
- WHEN credentials are persisted
- THEN the credential file is encrypted (Argon2id-derived key) and mode 0600 in a
  user-owned directory

### Requirement: Vaultwarden machine access via service account

The vaultwarden backend SHALL authenticate as a dedicated service-account user whose
vault contains only organization-granted collections, using the public Bitwarden client
API (prelogin, password grant, sync), with scoping enforced server-side by
organization/collection ACLs.

#### Scenario: scoped vault
- WHEN the service account authenticates and syncs
- THEN only ciphers in collections granted to the service account's organization are
  visible to the backend

#### Scenario: no master password storage
- WHEN login completes
- THEN only derived tokens (access/refresh) are persisted, never the account password
  or master key

### Requirement: Token lifecycle

The backend SHALL cache access tokens, record their expiry, refresh them
silently before expiry (within a 300-second margin) or on a 401 response,
and on refresh failure SHALL surface a remediation hint rather than retry
loops.

#### Scenario: silent refresh

- WHEN a token expires mid-session and a valid refresh token exists
- THEN the next request succeeds without user interaction

#### Scenario: proactive refresh within margin

- WHEN a sealed session's access token expires within the 300-second margin
- THEN the next command refreshes the token via the refresh grant before
  issuing backend requests and persists the rotated session on success

#### Scenario: refresh failure

- WHEN the refresh token is revoked or invalid
- THEN the CLI exits non-zero with a remediation hint naming the re-login
  command and performs no further network retries

#### Scenario: legacy sealed session

- WHEN a sealed session predates expiry tracking and records no expiry
- THEN commands proceed without proactive refresh and remain covered by the
  401-triggered refresh path

### Requirement: Export command

The CLI SHALL provide `export --namespace <name>` as the bulk raw-value
surface, emitting one `KEY=value` line per field on stdout with keys mangled
to `[A-Z0-9_]+` (collision suffix `__1`), values newline/backslash escaped,
NUL refused, and renames reported to stderr.

#### Scenario: export emits env lines

- WHEN `cryptile export --namespace hermes` runs with a valid sealed session
- THEN stdout contains one `KEY=value` line per field of every item in the
  namespace and no item or namespace names

#### Scenario: newline escaping

- WHEN a field value contains a newline
- THEN the emitted line escapes it as `\n` and the line count stays correct

#### Scenario: NUL refusal

- WHEN a field value contains a NUL byte
- THEN export fails with a nonzero exit and no partial output

### Requirement: Non-interactive keyring passphrase

The CLI SHALL support `--passphrase-env VAR` on `get`, `list`, `export`,
`login`, `run` and `agent` to read the keyring passphrase from an environment
variable for non-TTY contexts, and SHALL fail with a remediation hint when
neither that flag nor a TTY is available, never reading stdin blindly. The
live integration harness SHALL exercise this env-var path end-to-end against a
live Vaultwarden.

#### Scenario: agent bootstrap

- **WHEN** `--passphrase-env CRYPTILE_PASSPHRASE` is given and the var is set
- **THEN** the keyring unseals without any TTY prompt

#### Scenario: no passphrase path

- **WHEN** no `--passphrase-env` is given and stdin is not a TTY
- **THEN** the command fails with a remediation hint and nonzero exit

#### Scenario: live proof of the env-var path

- **WHEN** the live integration harness runs `export --passphrase-env` against a
  live Vaultwarden
- **THEN** the unseal succeeds using only the environment variable

### Requirement: Structural redaction

The system SHALL redact secret values in all log output, debug formatting,
and error messages. Secret values SHALL carry no `Display` implementation;
their `Debug` output SHALL show a placeholder. Raw values SHALL leave the
process only at explicit output boundaries: the stdout output boundary of
`get` and `export`, and, for `run`, the child process environment assembled
at the `Command::env` call. There SHALL be no flag or configuration that
weakens these boundaries.

#### Scenario: redaction by default

- WHEN a `SecretValue` is formatted via Debug or Display in a non-TTY context
- THEN the output shows a placeholder, not the underlying value

#### Scenario: no display path

- WHEN library code outside the CLI stdout boundary attempts to print a
  secret value
- THEN no such code path compiles, because the value type exposes no
  Display and requires an explicit expose call

#### Scenario: run egress only through the child environment

- WHEN `run` starts a program with resolved references
- THEN their values leave the process only through the child environment,
  never through a log, note or error message

### Requirement: Live integration harness

The repository SHALL provide a docker-compose-based harness that boots a real
Vaultwarden server, provisions a service account, organization, collection,
and seeded ciphers entirely through the public Bitwarden-compatible API, and
runs the released `cryptile` binary against it.

#### Scenario: full happy path against live Vaultwarden

- **WHEN** the harness orchestrator is run against a freshly started stack
- **THEN** `cryptile login`, `get`, `list`, and `export` (env and json) all
  succeed against the live server
- **AND** the value returned by `get vw:shared/<item>:password` equals the
  plaintext sealed by the harness at provision time

#### Scenario: failure paths

- **WHEN** the keyring passphrase is wrong
- **THEN** export exits 3 and does not leak the vault
- **WHEN** the referenced item does not exist
- **THEN** get exits 5 (not-found) without stack trace

#### Scenario: reproducible teardown

- **WHEN** the orchestrator finishes (pass or fail)
- **THEN** compose `down -v` removes the server, network, and volume
- **AND** no plaintext secret appears in harness stdout/stderr

### Requirement: Hermes secret source plugin

A Hermes directory plugin under `integrations/hermes/` SHALL register a
mapped secret source named `cryptile` (scheme `vw`) that resolves each
`env: {VAR: vw://...}` binding by invoking `cryptile get` with an
allowlisted environment and stdin closed, translating the CLI's typed exit
codes onto Hermes' `ErrorKind` taxonomy (2→REF_INVALID, 3→AUTH_FAILED,
4→NETWORK, 5→EMPTY_VALUE). The plugin SHALL NOT implement Vaultwarden
protocol or keyring logic itself.

#### Scenario: mapped binding resolves

- WHEN `secrets.cryptile.env` binds `VAR` to `vw://collection/item#field`
  and the sealed session is valid
- THEN `fetch()` returns the field's plaintext under `VAR` without
  prompting or raising, using only the allowlisted passphrase env var in
  the child process

#### Scenario: auth failure maps to AUTH_FAILED

- WHEN `cryptile get` exits 3 (stale or wrong passphrase / no session)
- THEN `fetch()` reports `error_kind=AUTH_FAILED` with a remediation hint
  pointing at `cryptile login`

#### Scenario: missing item maps to EMPTY_VALUE

- WHEN `cryptile get` exits 5 for a bound ref
- THEN `fetch()` reports `error_kind=EMPTY_VALUE` and contributes no value
  for that var

#### Scenario: conformance

- WHEN the conformance kit from the Hermes repository runs against the
  plugin source
- THEN all contract checks pass (never-raises, no-prompt, disabled by
  default, identity attrs, orchestrator round trip)

#### Scenario: live end-to-end proof

- WHEN the live harness runs with a provisioned Vaultwarden, a real
  `cryptile login`, the plugin registered, and `apply_all()` invoked
- THEN the bound env var holds the seeded plaintext and the value's
  provenance names the cryptile source

### Requirement: Live-harness bench stage

The live integration harness SHALL provide a bench stage that, after
correctness stages pass, times N end-to-end `get` fetches (and login)
against the provisioned Vaultwarden fixture and reports p50/p95/pmax
wall-clock per phase to the stage log and summary JSON. The stage SHALL
be skippable (`SKIP_BENCH=1`) and its sample count configurable
(`CRYPTILE_BENCH_N`). Baseline numbers from a prior run on the same host
SHALL be displayed as a delta when present.

#### Scenario: bench stage reports latency percentiles

- **WHEN** the harness runs with the bench stage enabled
- **THEN** the log contains per-phase p50/p95/pmax for login and get
- **AND** those numbers are folded into the harness summary JSON

#### Scenario: bench baseline delta

- **WHEN** `integration/.run/bench-baseline.json` exists from a prior run
- **THEN** the stage prints per-phase deltas against that baseline
- **AND** the baseline file is never committed to the repository

#### Scenario: skip

- **WHEN** `SKIP_BENCH=1` is set
- **THEN** the harness skips the bench stage with a notice and overall
  pass/fail is unaffected

### Requirement: Phase tracing without secret leakage

The CLI SHALL emit phase-duration spans (ref parse, keyring unlock,
backend request per endpoint, decrypt, total) via the `tracing` crate,
gated at runtime by `RUST_LOG`, disabled by default with negligible cost
when disabled. Spans and events SHALL carry only counts, durations, byte
lengths, and endpoint paths — never secret values, keys, or passphrase
material — and a test SHALL capture subscriber output and assert the
absence of fixture secrets.

#### Scenario: spans appear when enabled

- **WHEN** `RUST_LOG=cryptile=debug` is set during a `get` against the
  live fixture
- **THEN** stderr shows per-phase durations (parse, unlock, request,
  total) for the run

#### Scenario: silence when disabled

- **WHEN** `RUST_LOG` is unset
- **THEN** a `get` produces no trace output beyond normal CLI output

#### Scenario: no secret material in spans

- **WHEN** a fetch runs with tracing enabled against the fixture
- **THEN** captured subscriber output contains neither the passphrase
  nor any seeded plaintext value

### Requirement: Criterion micro-benchmarks

The workspace SHALL include criterion benches for keyring seal/unseal
(Argon2id t=3/m=64MiB/p=4 + AES-256-CBC+HMAC) and EncString type-2
decrypt, tuned so the full suite runs in roughly two minutes on commodity
hardware. Benches SHALL NOT run in CI; results SHALL be recorded in
`BENCHMARKS.md` alongside harness-stage baselines with rerun
instructions.

#### Scenario: local bench run

- **WHEN** `cargo bench` is run in the workspace
- **THEN** criterion executes the keyring and EncString benches and
  completes within ~2 minutes
- **AND** CI runs unchanged (no bench jobs)

#### Scenario: recorded baselines

- **WHEN** a meaningful hot-path change lands
- **THEN** `BENCHMARKS.md` gains or updates rows with date, host, and
  measured numbers

### Requirement: Sealed sync cache

The Vaultwarden backend SHALL maintain a sealed on-disk cache of the
vault index (collection and cipher names → ids, org keys) under the CLI
state directory, sealed with a key derived from the account's user key
via HKDF-SHA256 under the label `cryptile-sync-cache-v1`, so that secret
fetches can resolve refs via a single targeted cipher request instead of
a full-vault sync. The cache SHALL contain no access tokens and no
cipher field values.

#### Scenario: warm hit resolves with one round-trip

- **WHEN** `get` runs and the cache resolves the ref's collection and
  item name to a cipher id
- **THEN** the backend issues `GET /api/ciphers/<uuid>` only, verifies
  the decrypted cipher name matches the requested item, and returns the
  secret without calling `/sync`

#### Scenario: cache file is sealed at rest

- **WHEN** the cache file is inspected
- **THEN** it is a `crc1.<salt>.<iv>.<ct>.<mac>` line whose plaintext
  contains org keys and names but no tokens and no cipher field values,
  and a wrong user key fails the MAC indistinguishably from corruption

### Requirement: Sync cache recovery

A corrupt, foreign-account, or missing cache SHALL be treated as a cold
cache and rebuilt, never surfaced to the user as an error.

#### Scenario: cold miss does full sync and writes the cache

- **WHEN** the cache is absent, corrupt, sealed for another account, or
  fails to resolve the ref (unknown name, stale after rename/delete)
- **THEN** the backend falls back to today's full sync + collections
  fetch, serves the secret, and writes a fresh cache; cache write
  failures are non-fatal

#### Scenario: login rotates the cache correctly

- **WHEN** `login` is run for a different account than the cache holds
- **THEN** the cache file is deleted before any rebuild; re-login for
  the same account keeps it

### Requirement: Type-aware default field resolution

When a ref carries no field fragment, the system SHALL resolve the value by
walking a fixed fallback chain over the resolved secret's field bag —
`password`, then `notes`, then `private_key`, then `number` — returning the
first present non-empty field. Explicitly selected fields SHALL NOT fall back.

#### Scenario: Secure note via bare ref
- WHEN a ref names a Secure Note item without a fragment
- THEN the value returned is the item's `notes` field

#### Scenario: Card via bare ref
- WHEN a ref names a Card item without a fragment and the item has no
  password or notes
- THEN the value returned is the item's `number` field

#### Scenario: Explicit field keeps exact semantics
- WHEN a ref selects `#password` on an item that has no password field
- THEN resolution fails with the field-not-present error, exactly as before

#### Scenario: Empty fields are skipped
- WHEN the first chain field exists but is empty
- THEN resolution moves to the next chain field rather than returning empty

### Requirement: Bitwarden client identification headers

The vaultwarden backend SHALL send `Bitwarden-Client-Name: web` and
`Bitwarden-Client-Version: 2024.12.0` on every HTTP request it issues to the
server, including requests from in-crate debug tooling, because servers gate
sync payload completeness (notably type-5 SSH-key ciphers) on a minimum client
version. The version value SHALL be a single named constant with a rationale
comment citing the sanctioned gold source (rbw) that pins it.

#### Scenario: every request carries the headers

- **WHEN** any request is issued through the provider's HTTP client, including
  identity token calls, sync, cipher get, and collection list
- **THEN** the request carries both client identification headers

#### Scenario: version-gated ciphers are delivered

- **WHEN** the server's sync payload omits type-5 (SSH key) ciphers for
  unversioned clients
- **THEN** the same server includes them in the payload for cryptile's requests,
  and `get` on a shared SSH-key item succeeds end-to-end

#### Scenario: debug tooling inherits the headers

- **WHEN** an in-crate debug example issues a raw request outside the provider
  client
- **THEN** it uses a client built by the crate's helper so the captured wire
  state matches what the provider itself sees

#### Scenario: header regression fails the suite

- **WHEN** the wiremock e2e mock for a request class receives a call missing
  either client identification header
- **THEN** the match fails and the test suite reports the regression

### Requirement: SSH agent hand-off on get

The CLI SHALL accept an opt-in `--agent` flag on `get` that offers the
fetched value to the user's running ssh-agent (via `ssh-add` reading
standard input) when and only when the value is an SSH private key.

#### Scenario: key piped to agent without disk contact

- WHEN `get --agent` resolves a ref whose value is an SSH private key and
  `SSH_AUTH_SOCK` is set with a reachable agent
- THEN the key is piped to `ssh-add` over stdin (never written to a file)
  and the fetched value still prints on stdout unchanged

#### Scenario: non-key values are never offered

- WHEN `get --agent` resolves a ref whose value is not an SSH private key
- THEN no child process is spawned and the value prints as usual

#### Scenario: best-effort degradation

- WHEN the agent is absent, unreachable, or refuses the key
- THEN the fetch still succeeds with its normal exit code and the value
  still prints, with at most a one-line stderr note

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
