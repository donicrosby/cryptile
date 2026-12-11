# Design: add-run-command

## Context

The CLI today exposes `login`, `get`, `list`, `export`, `parse`, `backends`
(`crates/cli/src/main.rs:36-100`); there is no `run`. Values reach the outside
world only at the stdout boundary of `get`/`export`, and the exit-code contract
is typed: 2 usage/bad-ref, 3 auth/state, 4 transport/server/crypto, 5 not-found
(`crates/cli/src/main.rs:109-118`), plus 6 for NUL refusal in `export`
(`crates/cli/src/main.rs:509-514`). `ops::get`
(`crates/cli/src/ops.rs:131-167`) already pairs proactive refresh inside a
300-second margin (`:32`, `:45-56`) with one refresh-and-retry on `AuthExpired`
and a re-login hint (`:60-95` shows the same shape on `export`). Field selection
is explicit-`#field`-as-written vs `PRIMARY_FIELD_CHAIN` for fragment-less refs
(`crates/cli/src/ops.rs:148-154`, `crates/core/src/model.rs:54-65`).
`Provider::get_secret` returns the whole field bag of one item per call
(`crates/core/src/provider.rs:116`), and the registry links only `vw`
(`crates/cli/src/registry.rs:11-33`). Secrets are `SecretString` with no
`Display` and a redacting `Debug` (`crates/core/src/value.rs:16`).

`run` adds a child-process environment as a second explicit egress boundary:
env files plus the inherited environment are merged, whole-value references are
resolved in one batch, and the user's program is exec'd with the result. The
reference products are 1Password `op run` (S1, S2) and Bitwarden `bws run`
(S3, S4) — behavior models from vendor documentation, never implementation
source (clean-room rule in `openspec/config.yaml`).

## Decisions

Each decision below is a design decision of this change, with its reason.

### D1: Direct exec, no implicit shell

`run` executes the program directly (the `op` model), never via an implicit
`sh -c`. `cryptile run -- sh -c 'a && b'` is the way to get a shell; there is no
`--shell` flag. Reason: an implicit shell turns every environment value into
shell code (an injection surface) and adds a quoting layer between the user and
their program; direct exec keeps argv exactly what the user wrote.

### D2: The bootstrap credential never reaches the child

The env var named by `--passphrase-env` is removed from the child's environment
ALWAYS — whatever set it (shell, env file, both). The removal has no opt-out;
the interpolation refusal (D21, D22) has one: `--allow-passphrase-interpolation`
permits a copy of the passphrase under another key, never the named variable
itself. Reason: the
child is a consumer of resolved secrets, not of the bootstrap credential; a
child holding the passphrase can re-unseal the whole keyring, which defeats the
scoped-access model. Precedent: `bws` strips `BWS_ACCESS_TOKEN` from the child
env in both inherit modes (S4, a secondary third-party summary); the decision
stands on its own security merit regardless of that precedent. The strip is by
name: a second variable holding the same value that the user exported passes
to the child — the guarantee is about the variable `--passphrase-env` names.

### D3: Fail closed before start; the exit-code table

Every reference resolves and every value validates BEFORE the program starts.
Any failure aborts with the typed code and the program never starts. The table:

| Code | Meaning |
|---|---|
| 0 | child exited 0 (or a no-reference run succeeded) |
| 2 | usage: flags, missing `--`, empty program; env-file errors (missing/unreadable path, over-cap, invalid UTF-8, NUL, grammar); reference-like value that fails to parse; known scheme with no linked backend |
| 3 | auth/state: not logged in, no passphrase path, unset passphrase var, wrong passphrase, refresh-failure re-login hint |
| 4 | transport/server/crypto |
| 5 | item or field not found |
| 6 | NUL in a resolved value (the `export` precedent) |
| 127 | the program itself cannot be started (not found / not executable) — NEW |
| 128+N | child killed by signal N (unix) |
| other | the child's own exit code, propagated |

Reason: a partially-resolved environment is a footgun — the program would run
with missing credentials and fail in confusing ways far from the cause. 127
follows the shell convention (local probe: an unknown command exits 127); the
shell's 126/127 split is deliberately collapsed to one code for both not-found
and not-executable, keeping the contract small. The typed codes stay derived
from `ProviderError` exactly as `die_provider` does today. The `128 + signal`
arm is `#[cfg(unix)]`; on Windows `ExitStatus::code()` is always set and the
child's code is propagated. A child that itself exits 2, 3, 4, 5 or 6 is
indistinguishable from a cryptile pre-start failure; a script that must tell
them apart should have its program exit outside that range or write a marker.

### D4: Child status and stdio

The child's exit code becomes cryptile's; a child killed by a signal exits
`128 + signal` on unix (local probes: SIGTERM → 143, SIGKILL → 137).
stdin/stdout/stderr are inherited untouched — no wrapping, filtering or masking
(masking is a follow-up change). No signal forwarding is implemented: on a TTY
the child shares the foreground process group, so terminal signals reach both
processes; cryptile adds nothing to the child's stdout. If cryptile alone is
killed by a signal while waiting, it dies on that signal, the child keeps
running unsupervised, and its status is never propagated; signal forwarding
is a deliberate non-goal of this change.

### D5: Whole-value references only

A value is a reference iff the ENTIRE value (after interpolation) parses with
`Ref::parse`. A value that merely contains a reference inside a larger string
passes through literally, with one stderr note naming the env KEY (never the
value). Reference-like values that fail to parse are an error (exit 2), not a
passthrough. Reason: partial-string templating is a different feature
(`inject`) with different failure modes; whole-value classification is
unambiguous, and the note keeps silent passthrough from hiding a likely mistake.

### D6: No references means no vault

If the merged environment holds no references, `run` touches no state, needs no
login and no passphrase, and is a plain dotenv runner. Reason: `run` must work
as a zero-dependency env runner for files without secrets; touching state would
break that and couple unrelated runs to login state. `--refresh-cache` with no
references is a no-op for the same reason.

### D7: Env file discovery

`--env-file FILE` is repeatable, applied in command-line order (later files
override earlier ones for the same key). With no `--env-file`, `./.env` in the
current directory is loaded and announced on stderr exactly as
`run: loaded ./.env (auto-discovered)`; absent means nothing loads, silently.
`--no-env-file` disables discovery and is mutually exclusive with `--env-file`
(exit 2). An explicitly named file that is missing or unreadable is exit 2
naming the path — never a silent skip. Reason: explicit files plus
dotenv-style auto-discovery cover both workflows; the announcement makes
implicit loading visible; an explicit path the user named must never be
silently ignored (fail-closed).

### D8: Precedence — shell wins, later file wins

For each key: the inherited shell value if the key exists in the inherited
environment, otherwise the env-file value; among env files, later wins.
Precedence applies BEFORE reference classification, so a shadowed env-file
value is parsed for well-formedness but never resolved. References resolve
wherever they appear in the merged environment — shell included. The same
merged view (shell first, then file variables defined so far in file order) is
what `$VAR` interpolation looks up. Reason: the dotenv convention —
`FOO=bar cryptile run -- ...` is an override, and exported refs always take
effect. Resolving shadowed references would waste fetches and could abort a run
over a value the child never sees. This is a deliberate deviation from `op`'s
documented precedence (S2: env-file > shell).

### D9: `--no-inherit-env` minimal set

The child starts from a minimal set drawn from the inherited environment
instead of the full environment; the minimal set also replaces the inherited
environment for interpolation lookup. Unix keys: `PATH HOME USER LOGNAME SHELL
TMPDIR TMP TEMP TERM COLORTERM LANG LANGUAGE LC_* TZ` (`LC_*` is a prefix).
Windows keys (ASSUMED — see Facts): `SYSTEMROOT WINDIR COMSPEC PATHEXT TEMP TMP
USERPROFILE HOMEDRIVE HOMEPATH APPDATA LOCALAPPDATA USERNAME`. Env-file
variables and resolved references are added on top; the passphrase variable is
still removed. It is not a sandbox, and the help text says so. Reason:
bws-style hygiene (S3) without pretending isolation — the child still has the
same user-level system access as any other process.

### D10: Env file grammar — documented op rules, in-house, three deviations

The grammar implements the rules 1Password documents for `op run` env files
(S1): UTF-8; blank lines skipped; `#` as the first non-whitespace character is
a full-line comment; `KEY=VALUE`; values concatenate unquoted, double-quoted
and single-quoted segments; unquoted values trimmed, inline comment at a `#`
preceded by whitespace; backslash escapes in unquoted and double-quoted values;
quoted values may span lines; inner quotes kept literally; single-quoted values
fully literal (no escapes, no interpolation); `$NAME`/`${NAME}` interpolation in
unquoted and double-quoted segments; `KEY=` is the empty string. Deliberate
deviations, each with its reason:

- An optional leading `export ` before KEY is accepted — shell-exported lines
  paste straight into a file.
- Variable names are case-sensitive (POSIX convention; `op`'s template-syntax
  page is reported to treat them case-insensitively — that comparison is
  ASSUMED, not re-verified here; the decision stands on POSIX regardless).
- `${VAR:-default}` is NOT supported — it stays literal. Default-value
  expansion is shell semantics, out of scope for a dotenv parser.

Rules S1 does not pin are design decisions of this change, not claims about
`op`: leading BOM skipped; CRLF accepted (normalized to LF everywhere, inside
quoted values too); KEY is `[A-Za-z_][A-Za-z0-9_]*` and anything else is exit 2
with file and line; the escape set `\n \r \t \\ \$ \" \'` with any other `\x`
becoming `x`; an undefined NAME interpolates to the empty string; a `$` not
followed by a name start stays literal; an unterminated `${` stays literal; a
duplicate KEY in one file: last wins; an unterminated quote is exit 2 with file
and line.

### D11: No new dependencies — std-only parser

The parser is in-house, std only (~150–250 lines expected), with a unit test
per rule. The dotenv crate family strips quotes before the consumer can see
them, so "no interpolation inside single quotes" cannot be built on top of it.
If the std-only parser exceeds ~300 lines, implementation STOPS and reports the
size instead of adding a crate. Reason: quote-sensitive interpolation needs raw
segment visibility, and a new dependency for ~200 lines of parsing is not worth
the audit surface. The size cap likewise needs no dependency:
`std::io::Read::take` suffices (D19).

### D12: Layout — CLI crate only

`crates/cli/src/envfile.rs` (read + parse + interpolate, unit tests in-module)
and `crates/cli/src/run.rs` (discovery, merge, classify, resolve, spawn).
`crates/cli/src/ops.rs` gains a multi-reference fetch that de-duplicates by
`(scheme, locus)` — two fields of one item cost one cipher fetch — keeping the
existing refresh semantics. `cryptile-core` and `cryptile-vaultwarden` are
untouched. The CLI never names a backend type (backend-neutral seam,
`AGENTS.md`); dispatch stays through `registry::open` on the ref scheme.
Reason: `Provider::get_secret` already returns the whole field bag, so batching
is a CLI-side dedup, not a protocol change.

### D13: Secret handling

Resolved values exist as `SecretString` until the `Command::env` boundary — no
`String` plumbing of secret values beyond what `ops::get` already does at its
stdout boundary. Stderr notes, error messages and tracing fields carry keys,
counts and refs — never a resolved value. A NUL in a resolved value is exit 6
(the `export` precedent, `crates/cli/src/main.rs:509-514`). Reason: the
structural-redaction guarantee extends to the new boundary without weakening
it; refs and keys are not secret material (they already appear in CLI args).

### D14: Parity flags and `--`

`run` accepts `--passphrase-env VAR` (TTY prompt otherwise, same refusal rules
as `get`), `--refresh-cache` (same effect as on `get`: cache file deleted before
the fetch), and the global `--state-dir`. `--allow-passphrase-interpolation`
is cryptile-specific: neither `op` nor `bws` documents an equivalent, and none
is claimed. `--` ends cryptile's own arguments;
everything after it is the program and its arguments, hyphens included; an
empty program is exit 2. `--` is required: a program-looking argument before
it is a usage error, because ownership of the remaining argv must be
unambiguous (the `op run` form, S2). Reason: machine-path parity with the
existing CLI contract; clap's `last = true` positional gives the `--`
semantics for free.

### D15: Spec home

A NEW capability `run-command`, delta under `openspec/changes/add-run-command/`,
starting with a `## Purpose` section (the archive copies it into the main
spec). The capability's requirements live in `run-command`, not `foundation`:
`run` is a new CLI capability, not a change to the cross-backend contract.
The change also carries a MODIFIED `foundation` delta (D29) that only keeps
foundation's two compiled statements true — the egress enumeration and the
passphrase command list. The openspec CLI is pinned
`@fission-ai/openspec@2.2.0` (strict fails on warnings there; the gate checks
the output text too).

### D16: Tracing

Same posture as the rest of the CLI: spans exist only under `RUST_LOG`, name
counts (files, variables, references) and durations — never a resolved value,
key material, an environment variable name, or passphrase material. Notes and
error messages carry keys, counts and refs, never a resolved value. One test
runs `run` with `RUST_LOG=cryptile=trace` against the wiremock fixture and
asserts the resolved secret, the passphrase and the environment variable name
of a resolved reference appear in neither stream. Reason: the foundation
tracing requirement already pins this posture; `run` inherits it.

### D17: No version bump, no deploy, no push in this change

Version bump, deployment and push are steps outside this change; landing
(merge to main) is a separate step, and implementation work never pushes. The
version stays where it is (`Cargo.toml:6`, 0.3.1) per the repo's version
policy. Reason: this change is documents-then-code on a lane branch, and
deployment is not a spec step.

### D18: Nothing is removed

Pure addition: no existing flag, exit code, output or test changes. The
`cargo test` baseline must not lose a test. Reason: the existing CLI contract
is pinned by tests and by the Hermes plugin's exit-code map; an additive change
keeps both intact.

### D19: Env file input limits — 1 MiB size cap on any file type

Every env file, explicit or auto-discovered, is read through a size cap of
1 MiB (1,048,576 bytes), whatever its type. More than 1 MiB is exit 2 naming the
path. The cap is enforced WITHOUT seeking to the end first (a pipe is not
seekable): open the path and read through `std::io::Read::take(cap + 1)`; if
`cap + 1` bytes arrive, the input is over the cap. That is what bounds the read:
`--env-file /dev/zero` stops at the cap and exits 2. There is NO regular-file
requirement — a FIFO, `/dev/stdin` and process substitution
(`--env-file <(sops -d prod.env)`) are read like any other file. A path that
cannot be read (a directory — the read fails with EISDIR — a missing file, a
permission error) is exit 2 naming the path, never a panic. The bytes must be
valid UTF-8 and contain no NUL byte: either is exit 2 with the path (and the
line for a NUL). Auto-discovery follows the same rules. A stdin alias
(`--env-file -`) is a later change; `/dev/stdin` needs no alias. Reason: the
cap, not the file type, is what bounds the read; a regular-file gate would
forbid legitimate streaming sources (a decryptor's process substitution, a
FIFO fed by another tool) while adding nothing to safety. Local probes confirm
the mechanics: a bounded read of `/dev/zero` terminates, a FIFO with a writer
reads like a file, and reading a directory fails with a typed I/O error.

The same 1 MiB number bounds each file's EXPANDED output: the byte lengths of
the keys and expanded values it defines, summed while it is parsed, must not
exceed 1,048,576. Past it `run` exits 2 naming the path and the line that
crossed it, refused before the expanded value is built. Reason: the read cap
bounds the input, but interpolation can multiply it — one 500 KB value
referenced by thousands of lines would otherwise demand about 128 GB from a
legal 1 MiB file, an allocator abort outside the typed-error contract. Each
file is bounded on its own; inherited variables are not counted, because they
are not that file's yield.

## Additional design decisions (details the rulings leave open)

### D20: Classification algorithm, exactly

On each merged value, after interpolation: (1) the whole value parses with
`Ref::parse` → reference, resolve; (2) else the value starts with
`<known-scheme>://` (scheme compared ASCII-case-insensitively, matching
`Ref::parse`) → exit 2 naming the key and the parse error; (3) else the value
contains a known-scheme `://` marker at a position other than the start
(case-insensitive) → literal passthrough plus one stderr note naming the key;
(4) else literal, silent. No trimming before classification: quoted whitespace
is intentional per the grammar, so a padded reference is case (3), not a
resolution. Unknown schemes (`https`, `kp`, …) are ordinary strings — that keeps
URLs usable as env values. Known schemes come from `KNOWN_SCHEMES`
(`crates/core/src/reference.rs:40`): `vw`, `op`, `vault`.

### D21: Merge order

Parse and interpolate each file in order against the running lookup view
(inherited environment first, then file variables defined so far). The
variable named by `--passphrase-env` is excluded from that lookup view, shell
and file alike — cryptile still reads the real variable from the process
environment to unseal; a value interpolating it is refused (D22). The caller
(`run.rs`) supplies the excluded name from `--passphrase-env` when it builds
the lookup view for a file (D24). Under `--allow-passphrase-interpolation`,
`run.rs` instead passes `excluded: None` (the allowed path, D24), making the
named variable an ordinary interpolation source; with `--no-inherit-env` it
also adds the named variable's process-environment value to the lookup base so
the substitution is not empty. The child-side strip is unchanged. Overlay the
inherited environment onto the
accumulated file map (inherited wins); classify
the merged view; resolve references; strip the passphrase variable; build the
child environment; spawn. A shadowed file value is parsed for well-formedness
but neither looked up by later interpolation nor resolved.

### D22: Interpolation substitutes raw values

Resolution happens after the merge, so `$VAR` never yields a resolved secret:
it substitutes the variable's raw pre-resolution text. A value built from an
interpolated reference is then either a whole-value reference (resolved) or an
embedded one (literal + note). This keeps resolved secrets out of parser text
entirely. By default the variable named by `--passphrase-env` is excluded from
the interpolation lookup view (D21): a value that interpolates it — `$NAME` or
`${NAME}` in an unquoted or double-quoted segment — is exit 2 naming the file,
line and key, and the program never starts. `--allow-passphrase-interpolation`
lifts that refusal for the named variable (D21); the child-side strip stays.
Single-quoted text stays literal
(nothing interpolates there). Reason: without the exclusion, a file line such
as `EXFIL=${CRYPTILE_PASSPHRASE}` would substitute the real passphrase under
another name before the by-name strip, and the child would receive it; in an
auto-discovered file that copy is attacker-written, so the refusal is
fail-closed.

### D23: Value segment model, exactly

After `=`, skip leading whitespace, then read segments to end of line: a quoted
segment runs to its closing quote and may span lines; an unquoted run preserves
internal whitespace and ends at end-of-line, at a `#` preceded by whitespace
(inline comment — the rest of the line is discarded), or at the next quote
character (which starts a new segment). The concatenated value is trimmed of
trailing whitespace. Escapes and interpolation are processed in one
left-to-right pass over unquoted and double-quoted text: `\x` emits the escaped
character literally (no re-processing, so `\$` cannot interpolate), `$` attempts
interpolation. CRLF normalizes to LF everywhere, including inside quoted values.
An unterminated `${` emits `${` literally and parsing continues; a `$` not
followed by a name start is literal. Single-quoted segments are copied verbatim.

### D24: Module contracts

- `envfile::load(path: &Path, base: &BTreeMap<String, String>, excluded:
  Option<&str>) -> Result<BTreeMap<String, String>, EnvFileError>` —
  `File::open`, read through `take(ENV_FILE_CAP + 1)` with `ENV_FILE_CAP:
  usize = 1_048_576`, over-cap → error naming the path; then `parse_bytes`,
  passing `excluded` through. Open/read errors name the path.
- `envfile::parse_bytes(bytes: &[u8], origin: &Path, base: &BTreeMap<String,
  String>, excluded: Option<&str>)` — the pure entry unit tests use: UTF-8
  validation, BOM skip, NUL scan with line number, grammar, interpolation;
  duplicate keys last-wins. `excluded` is the variable name supplied by
  `--passphrase-env`, `None` when the flag is absent or
  `--allow-passphrase-interpolation` is set; interpolation treats
  that name as absent from every lookup source, shell and file alike, and a
  value interpolating it — `$NAME` or `${NAME}` in an unquoted or
  double-quoted segment — is an error raised by `parse_bytes` carrying
  origin, line, key and reason. Errors carry origin + line (where the rule
  has a line) + reason; the interpolation refusal additionally carries the
  key. The reason names the rule violated, never the line's content (D27).
  The expanded-output refusal additionally carries the line where a
  variable's bytes crossed the cap — the path and line, never the value or
  any fragment of it. The CLI boundary maps them to exit 2.
- `ops::get_many(provider: &dyn Provider, session: Session, refs: &[Ref]) ->
  Result<(Session, Vec<SecretString>), ProviderError>` — values in input order;
  one `get_secret` per distinct `(scheme, locus)`; field selection identical to
  `ops::get`; `ensure_fresh` up front and ONE whole-batch refresh-and-retry on
  `AuthExpired`, then the re-login hint (D28).
- `run.rs` owns discovery, merge, classification, resolution, child
  construction and status propagation. Under `--allow-passphrase-interpolation`
  it passes `excluded: None`; with `--no-inherit-env` it adds the named variable
  to the lookup base (D21). `main.rs` adds `Command::Run` with the
  program vector as a clap positional `last = true, required = true,
  allow_hyphen_values = true, num_args = 1..` — `--` required, empty program
  rejected, both exit 2 via clap; `required = true` is what makes `run --` a
  usage error.

### D25: Child construction

`Command::new(program).args(rest).env_clear()` then `.env(k, v)` per merged key
— resolved values are exposed only here, via `expose_secret()`. stdio inherited
by default. A bare program name is looked up through the PATH the child will
get (the merged environment) — the `env` convention, never a separately
captured parent PATH. Consequence: an env file's `PATH=` reaches the child
only when the parent has no PATH, in both modes — the inherited environment,
full or minimal, carries the parent's PATH whenever the parent sets one, and
the inherited value wins. When the parent sets PATH, the child's PATH is the
parent's PATH.
After the async resolution completes, spawn and wait with std's blocking
`.status()` (nothing else runs concurrently). Spawn error → stderr note naming
the program + exit 127. `ExitStatus::code()` → that code; `None` → unix
`signal()` → `128 + signal`. This change uses no `unsafe`. Tests that rely on
permission denial (not-executable program, unreadable file) assume an
unprivileged runner, as CI and the development sandbox run; guard them if ever
run as root.

### D26: Discovery read semantics

No metadata type gate: `load` attempts open + capped read on the path as given.
Env files get no permission or ownership check — they hold references, not
secrets.
Explicit path: any open/read error (missing, permission, directory EISDIR,
over-cap) → exit 2 naming the path. Auto `./.env`: an open error of kind
`NotFound` (including a broken symlink) → absent, silent; any other error →
exit 2 naming the path. Symlinks are followed by open: a symlink to a readable
file loads; a symlink to a directory fails on read. Note: opening a FIFO blocks
until a writer appears — that is FIFO semantics, not a cryptile wait loop; the
cap bounds the read once opened.

### D27: Diagnostic strings (pinned)

All on stderr; cryptile adds nothing to the child's stdout.

- auto-discovery: `run: loaded ./.env (auto-discovered)`
- embedded reference: `run: note: <KEY> embeds a reference; value left literal`
- env-file errors: `error: env file <path>: <reason>` — grammar and NUL add
  `line <n>`; over-cap names the path and the cap. The reason names the rule
  violated — never the line's content
- expanded-output refusal: `error: env file <path>: line <n>: expanded
  variables exceed the 1048576-byte cap` — the line that crossed the cap,
  never the value
- NUL in a resolved value: `error: value for <KEY> contains NUL; refusing to
  start` (exit 6)
- spawn failure: `error: cannot start <program>: <io error>` (exit 127)
- `--allow-passphrase-interpolation` help description (pinned; `--help` output, not a stderr diagnostic): `Allow the keyring passphrase variable to be interpolated into env-file values, handing the passphrase to the program under another key. Any env file, including an auto-discovered ./.env, can do this while the flag is set. The passphrase variable itself is still removed from the child. Off by default; without --passphrase-env this flag has no effect.`

### D28: Batch retry granularity

On `AuthExpired` mid-batch, refresh once and retry the WHOLE batch (mirrors
`ops::export`'s proven shape, `crates/cli/src/ops.rs:60-95`). Already-fetched
items may be fetched again — acceptable on the rare refresh path, and
fail-closed means partial results are never used anyway. A refreshed session
is re-sealed and persisted as `get`/`export` do
(`crates/cli/src/main.rs:585-594`); a persist failure is a warning and the run
proceeds.

### D29: Relationship to the foundation spec

Foundation's `Structural redaction` (`openspec/specs/foundation/spec.md:147`)
enumerates the stdout boundary of `get`/`export` as the sole egress; `run` adds
one explicit boundary — the child environment at `Command::env` — with the same
structural guarantees (no `Display`, redacting `Debug`, no flag or config
weakens it). The `Non-interactive keyring passphrase` requirement
(`openspec/specs/foundation/spec.md:122`) gains `run` as another
`--passphrase-env` surface with identical refusal rules, plus the stronger
child-side guarantee of D2. Decision: this change carries a MODIFIED
foundation delta (`specs/foundation/spec.md`) restating both requirements in
full — the egress enumeration extended to the `run` child environment, `run`
added to the passphrase command list, every existing scenario carried
verbatim — so the compiled foundation stays true once `run` lands. The
capability's requirements live in `run-command`; the foundation delta only
keeps foundation's two compiled statements true. The opt-in flag (D2) permits a
copy of the passphrase under another key, but that copy still egresses only at
the child-environment boundary enumerated here; it adds no egress path and
weakens neither foundation statement.

## Alternatives considered

- **The bws `sh -c` model** (S3): rejected. An implicit shell turns every value
  into shell code and adds quoting confusion; the reference model for this
  change is `op`. `run -- sh -c '...'` keeps shell strings available explicitly.
- **The dotenvy/dotenv crate family**: rejected. It strips quotes before the
  consumer sees them, so single-quote-no-interpolation cannot be expressed on
  top; a std-only parser keeps the dependency audit surface unchanged (D11).
- **File-wins precedence** (op's documented order, S2): rejected. The dotenv
  convention treats `FOO=bar cmd` as an override; shell-wins matches user
  expectation for a runner invoked from a shell. Deliberate, documented
  deviation (D8).
- **Masking in this change**: deferred. Masking child output needs a
  wrapping/filtering layer over stdio (and a `--no-masking` escape) — its own
  change with its own failure modes. This change inherits stdio untouched.
- **A regular-file gate on env files**: rejected. It forbids legitimate
  streaming sources (FIFOs, `/dev/stdin`, a decryptor's process substitution)
  while a size cap already bounds the read on every file type, seekable or not
  (D19).
- **Per-reference fetch without dedup**: rejected. N fields of one item would
  cost N cipher fetches; the Provider already returns the whole field bag, so
  dedup by `(scheme, locus)` is free (D12).
- **Taint-tracking the passphrase through interpolation**: rejected in favour
  of excluding the passphrase variable from the interpolation lookup view
  (D21, D22). Tracking copies after the fact would still let a file line such
  as `EXFIL=${CRYPTILE_PASSPHRASE}` substitute the real passphrase under
  another name before the by-name strip; in an auto-discovered `./.env` that
  copy is attacker-written, not a deliberate user act, so the exclusion
  refuses it at parse time (exit 2) instead. The child is trusted code running
  as the same user — env is not a security boundary against the child itself
  (S1's same-user warning applies to every env-injection tool); the strip
  itself stays by name (D2). The default stays refuse because an auto-discovered
  `./.env` is attacker-writable; `--allow-passphrase-interpolation` is the
  explicit, deliberate opt-in for a user who wants the copy, and it never lifts
  the by-name removal — the copy still egresses only at the child-environment
  boundary, so the foundation redaction contract is unchanged (D29).
- **Trimming values before classification**: rejected. Quoted whitespace is
  intentional per the grammar; trimming would silently resolve padded
  references the user quoted literally. Padded references get the embedded
  note instead (D20).

## What this removes

Nothing. Pure addition: no existing flag, exit code, output or test changes.

## Deployment impact

None — a new subcommand, no default flips, one new exit code (127). No version
bump and no deploy step in this change; the deployed binary is untouched until
a separate landing.

## Facts ledger

### VERIFIED — external sources, re-fetched 2026-12-11

- **S1** — 1Password, "Load secrets into the environment"
  (https://www.1password.dev/cli/secrets-environment-variables), read
  2026-12-11. Establishes: `op run` loads secrets and runs the command in a
  subprocess with the values available only for the process's duration; the
  env-file rules listed in D10 (KEY=VALUE, multi-line quoted values, blank
  lines, full-line and inline comments, empty values, quote stripping, inner
  quotes kept, `$VAR`/`${VAR}` substitution, later references to earlier
  variables, `\` escapes with the `\$` example, no substitution in single
  quotes, whitespace trimming around KEY/VALUE, quoted whitespace preserved,
  UTF-8); `--env-file` usage; references exported on the command line are
  resolved; the same-user environment-visibility warning; the subshell
  expansion caveat. It does NOT pin: BOM, CRLF, the `export ` prefix, case
  sensitivity, the full escape set, the inline-comment whitespace condition,
  undefined-name behavior, unterminated-`${` behavior, duplicate-key policy,
  unterminated-quote error behavior — those are design decisions (D10, D23).
- **S2** — 1Password CLI reference, `run`
  (https://developer.1password.com/docs/cli/reference/commands/run), read
  2026-12-11. Establishes: the form `op run -- <command>...`; flags
  `--env-file stringArray`, `--environment strings`, `--no-masking`; masking on
  by default; precedence Environments > env-file > shell env; last env-file
  wins; references scanned in environment variables and files.
- **S3** — Bitwarden, "Secrets Manager CLI"
  (https://bitwarden.com/help/secrets-manager-cli/), read 2026-12-11.
  Establishes: `bws run -- 'command'` shell-string model; default shell `sh`
  (Linux/macOS) / PowerShell (Windows) with `--shell` override;
  `--no-inherit-env` always keeps PATH and "does not create a sandbox";
  `--project-id`; `--uuids-as-keynames` (+ `BWS_UUIDS_AS_KEYNAMES`);
  `BWS_ACCESS_TOKEN` / `--access-token` auth; `-o/--output` incl. `env`;
  `--profile`, `--config-file`, server config; the POSIX env-name convention.
  The run section lists no `--env-file`/`--file` flags.
- **S4** — DeepWiki summary of bitwarden/sdk-sm, "Run Command and Secret
  Injection" (https://deepwiki.com/bitwarden/sdk-sm/5.3-run-command-and-secret-injection),
  read 2026-12-11. SECONDARY: a third-party summary, not vendor text.
  Establishes (as summary): `BWS_ACCESS_TOKEN` is explicitly removed from the
  subprocess environment in both inherit and no-inherit modes; exit-code
  propagation from the child. Used ONLY as the precedent cited in D2; no
  wire-level detail is taken from it, and the ruling stands on its own security
  merit.
- **S5** — 1Password CLI reference, global flags
  (https://developer.1password.com/docs/cli/reference/), read 2026-12-11.
  Establishes: global flags `--account`, `--cache`, `--config`, `--debug`,
  `--encoding`, `--format`, `--iso-timestamps`, `--no-color`, `--session`; the
  command surface includes `run`, `read`, `inject`, `whoami`, `signout`,
  `completion`, `environment` (the parity gaps recorded as follow-ups).

### VERIFIED — local probes, 2026-12-11 (development sandbox)

- `sh -c 'exit 7'` → rc 7; an unknown command → rc 127; `sh -c 'kill -TERM $$'`
  → the shell reports 143; SIGKILL → 137. Establishes the child-code, 127 and
  128+signal conventions D3/D4 rely on.
- 1 MiB = 1,048,576 bytes; cap+1 = 1,048,577. A bounded read of `/dev/zero`
  returns `cap + 1` zero-filled bytes and terminates — which is the over-cap
  condition. A FIFO with a writer reads like a file.
  bash process substitution `<(printf ...)` is readable. Reading a directory
  fails with EISDIR (errno 21) — a typed I/O error, not a panic. Establishes the
  D19 mechanics.
- clap 4.6.10 with `last = true, required = true, allow_hyphen_values = true,
  num_args = 1..` rejects `run --` (MissingRequiredArgument, exit 2) and passes
  hyphen-led program arguments after `--` verbatim; without `required = true`,
  `run --` parses as an empty program vector. Establishes D24's attribute set.
- A bare program name passed to `Command` resolves through the CHILD
  environment's PATH after `env_clear()`/`.env()` (probed both directions:
  the child PATH wins when it holds the program and the parent PATH lacks it;
  the reverse fails with not-found). The `env` binary on the development
  sandbox (uutils coreutils 0.10.0; GNU env not probed) resolves the same way.
  Establishes D25's lookup convention.

### VERIFIED — repository, read on this change's base tree (97a28ef)

- `crates/cli/src/main.rs:9-12` modules; `:24-33` `Cli` + global `--state-dir`;
  `:36-100` `Command` enum (no `run`); `:109-118` `die_provider` 2/3/4/5 map;
  `:243-255` `init_tracing` (RUST_LOG-gated); `:402-404` `get --refresh-cache`
  deletes the cache file; `:509-514` export NUL refusal exit 6; `:555-583`
  `load_state_for` (not-logged-in / no-passphrase-path errors); `:585-594`
  `reseal` only on session change.
- `crates/cli/src/ops.rs:32` `REFRESH_MARGIN_SECS = 300`; `:45-56`
  `ensure_fresh`; `:60-95` `export` refresh-and-retry shape; `:131-167` `get`;
  `:148-154` field selection; `:155-165` field-not-present error; `:166`
  exposes to `String` at the stdout boundary.
- `crates/cli/src/registry.rs:11-33` `open` — only `vw` linked; any other
  scheme is an error string (mapped to exit 2 by the caller).
- `crates/cli/src/state.rs:16-20` `StateConfig`; `:60-62` `cache_path`;
  `:64-67` `logged_in`; `:108-119` `load_session`.
- `crates/core/src/reference.rs:40` `KNOWN_SCHEMES = ["vw","op","vault"]`;
  `:62` `DEFAULT_FIELD = "password"`; `:65-87` `Ref::parse` (scheme lowercased,
  fragment after `#`, `field_explicit` flag).
- `crates/core/src/model.rs:36-41` `Secret` field bag
  (`BTreeMap<String, SecretString>`); `:54-61` `primary_value`; `:65`
  `PRIMARY_FIELD_CHAIN`.
- `crates/core/src/provider.rs:10-35` `ProviderError`; `:116` `get_secret` —
  one item per call, whole field bag returned.
- `crates/core/src/value.rs:16` `SecretString` = `secrecy` re-export; redacting
  `Debug`, no `Display`, `expose_secret()` the only raw access.
- `crates/cli/tests/export.rs:23-83` `mount_vw` (wiremock + real crypto
  fixture); `:88-160` in-process login + state seeding + `--passphrase-env`
  run, no TTY; `:250-370` the proactive-refresh idiom (stale sealed session,
  mocks keyed on the fresh bearer).
- `crates/cli/tests/cli.rs:116-128` `state_with_sealed_keyring` (boundary tests
  without a server).
- `crates/cli/tests/tracing_gates.rs:58-91` the RUST_LOG on/off no-leak pattern.
- `crates/vaultwarden/tests/wiremock_fixture.json` — collection `shared`, item
  `smtp` (fields `password`, `notes`), secure note `lease-key`;
  `expect.org_item_password` is `" hunter2-org"` (LEADING SPACE),
  `expect.org_item_notes` is `line1\nline2\\tail`. Item names generated in
  `crates/vaultwarden/tests/oracle_fixture.py:85` (`smtp`), `:91` (`lease-key`).
  Refs used by existing e2e: `vw://shared/smtp#password`
  (`crates/vaultwarden/tests/provider_e2e.rs:217`), `vw://shared/lease-key#notes`
  (`:251`).
- `Cargo.toml:6` version 0.3.1; `:8` `rust-version = "1.75"` (MSRV — no APIs
  newer than 1.75; `std::io::IsTerminal` already used, `ExitCode::from(u8)`
  fine, `std::io::Read::take` ancient).
- `crates/cli/Cargo.toml:30` `default = ["fidoh"]`; `:43-48` dev-deps
  assert_cmd, predicates, tempfile, base64, wiremock; tests spawn the real
  binary via `Command::cargo_bin("cryptile")`.
- `.pre-commit-config.yaml:4-9` conventional-pre-commit commit-msg hook.
- `.github/workflows/ci.yml:12-32` `check` (fmt, clippy default features, test,
  release build + ldd-no-pcsclite); `:38-58` `check-featured` matrix
  (fidoh | webauthn,fidoh | fidoh-pcsc); `:60-64` `deny`.
- `openspec/specs/foundation/spec.md:37` Zero-plaintext-at-rest; `:99` Export
  command (NUL precedent); `:122` Non-interactive keyring passphrase; `:147`
  Structural redaction; `:267` Phase tracing without secret leakage; `:317`
  Sealed sync cache; `:358` Type-aware default field resolution.

### ASSUMED — and who validates

- **The Windows `--no-inherit-env` list (D9).** No Windows host is available to
  this change. Validated by: a future Windows smoke run; until then the README
  states the list is verified on unix only. The spec pins the unix behavior,
  which is what the tests prove.
- **op's template-syntax case-insensitivity** (the comparison behind D10's
  case-sensitivity deviation): that page was not re-fetched. Validated by:
  nobody — the decision stands on POSIX convention regardless of op's behavior.
- **op's exact behavior when a value fails to resolve mid-file** (partial env
  vs abort): not verified. D3's fail-closed abort is this change's design
  decision, not an op-parity claim.
- **Whether current `bws run` has `--env-file`/`--file` flags**: S3's run
  section does not list them; implementation source must not be read. Unknown,
  and this change does not rely on it.

## Test posture

`run` does not exist on the base tree — `cryptile run` is an unknown subcommand
(clap exit 2) — so EVERY scenario in the delta fails on today's code by
construction; each names the unit or CLI test that will prove it. Implementation
follows the tests-first protocol: write the test, record the RED run, then the
code. Parser rules get one in-module unit test each (`envfile.rs`); command
behavior gets boundary tests and wiremock e2e in `crates/cli/tests/run.rs`,
reusing the `export.rs` idioms (`mount_vw`, in-process login + state seeding,
`--passphrase-env`, no TTY). The NUL refusal is proved by a `run.rs` unit test
with a synthetic value — the shared fixture carries no NUL plaintext and this
change must not regenerate it (CLI crate only). The `/dev/zero` test uses
assert_cmd's timeout to prove termination; the FIFO test creates the pipe with
`mkfifo` and feeds it from a writer thread; the process-substitution test runs
under bash (both are unix-only tests).

## Open questions

None blocking. The Windows minimal set stays ASSUMED until a Windows run. The
127 code and the direct-exec model are design decisions — changing either is a
spec revision, not an implementation choice.
