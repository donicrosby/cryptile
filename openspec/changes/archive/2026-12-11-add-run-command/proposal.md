# Proposal: add-run-command

## Why

Consumers of cryptile secrets today pipe `get` output by hand or write plaintext
`.env` files: every program that needs credentials re-implements the
fetch-and-export dance, and the secret touches disk or shell history along the
way. `op run` and `bws run` show the established shape — resolve references
into a child process environment and exec the program — and cryptile's audience
(agents and humans running real programs against Vaultwarden-backed secrets)
needs the same thing without leaving the CLI's typed, fail-closed contract.

## What Changes

- New subcommand `cryptile run [flags] -- <program> [args...]`: reads env files
  and the inherited environment, replaces whole-value `vw://` references with
  resolved secrets, and starts the program directly (no implicit shell) with
  the result in its environment.
- Flags: repeatable `--env-file FILE` (later files win), `--no-env-file`
  (mutually exclusive with `--env-file`), auto-discovered `./.env` announced on
  stderr, `--no-inherit-env` (minimal child set, not a sandbox),
  `--refresh-cache`, `--passphrase-env VAR`, `--allow-passphrase-interpolation`
  (opt-in, off by default), global `--state-dir`.
- Env file grammar: the documented `op` env-file rules implemented in-house
  (std only), with deliberate deviations: optional `export ` prefix,
  case-sensitive keys, no `${VAR:-default}`. `$VAR`/`${VAR}` interpolation
  against the merged view (shell first, then file variables in order).
- Env file input limits: a 1 MiB size cap on any file type, enforced without
  seeking — FIFOs, `/dev/stdin` and process substitution work; `/dev/zero`
  stops at the cap. Unreadable paths, invalid UTF-8 and NUL bytes are exit 2
  naming the path (and the line for a NUL).
- Precedence: the inherited shell value wins over the env-file value;
  references resolve wherever they appear in the merged environment, shell
  included.
- Batched resolution: one cipher fetch per distinct item; field selection
  identical to `get`; the existing refresh semantics kept.
- Fail closed: every reference resolves before the program starts; any failure
  aborts with the typed code and the program never starts. No references means
  no vault access at all — a plain dotenv runner.
- Exit codes: the existing 0/2/3/4/5/6 table unchanged, plus 127 (the program
  cannot be started) and child-status propagation (the child's code;
  `128 + signal` on unix).
- The passphrase variable named by `--passphrase-env` never reaches the child;
  interpolating it is refused by default (exit 2) but permitted under
  `--allow-passphrase-interpolation`, which still removes the named variable and
  allows only a copy under another key; resolved values exist as `SecretString`
  until the `Command::env` boundary;
  notes, errors and tracing carry keys, counts and refs, never values.

## Impact

- Affected specs: the new capability `run-command` (this delta) and a MODIFIED
  `foundation` delta (`specs/foundation/spec.md`). The foundation contract is
  extended, not weakened: one explicit egress boundary added (the child
  environment) and the `--passphrase-env` surface widened to `run`, keeping
  foundation's compiled statements true — see design.md D29.
- Affected code: `crates/cli` only — new `src/envfile.rs`, new `src/run.rs`, a
  multi-reference fetch in `src/ops.rs`, `main.rs` wiring. `cryptile-core` and
  `cryptile-vaultwarden` untouched; no new dependencies.
- Tests: in-module parser unit tests (one per grammar and interpolation rule),
  boundary tests and wiremock e2e in `crates/cli/tests/run.rs`, a tracing
  no-leak test. The existing test baseline must not lose a test.
- Docs: a README section and `--help` text.

## Non-goals

- Output masking — child stdout/stderr pass through untouched; masking is a
  follow-up change.
- `--namespace` / `--environment` bag injection (a whole collection or
  environment without an env file).
- `inject` and templating with embedded references — whole-value references
  only here.
- `--shell` shell-string execution — use `run -- sh -c '...'`.
- `${VAR:-default}` default-value expansion.
- Env-file discovery outside the current directory (no parent-dir walk, no
  home-dir lookup).
- Any change to `get` / `list` / `export`.
- Windows verification of `--no-inherit-env` — the Windows minimal list is an
  assumption; unix is the verified surface.
- A stdin alias (`--env-file -`) — `/dev/stdin` needs no alias; the alias is a
  later change.
- Version bump, deployment, push — steps outside this change; never push from
  implementation work.
