# cryptile

One CLI, many secret backends. Scoped machine access to your password vault for
agents and humans — without handing anyone your master password.

`cryptile` gives non-human consumers (your agent, CI, scripts) a narrow,
server-enforced window into a password manager: one dedicated service account,
one collection, values that exist only in memory and stdout. Built open source
from day one, with a facade so every backend speaks the same shape.

## Why

Bitwarden Secrets Manager does exactly this, but its server-side code is
licensed (not FOSS) and [Vaultwarden will never implement it][vw-sm]. Rather
than port licensed code, cryptile is a clean-room client of the public
Bitwarden/Vaultwarden API: a dedicated service account whose vault contains
only what an organization collection grants. Scoping is enforced by the
server's ACLs, not by promises in a client.

[vw-sm]: https://github.com/dani-garcia/vaultwarden/discussions/3368

## Design in one breath

- **Rust, one workspace.** `cryptile-core` (model + refs + redaction), backend
  crates (`cryptile-vaultwarden` first; 1Password and OpenBao shaped by the
  same facade), `cryptile` CLI.
- **One reference format.** `vw://collection/item#field` today, `op://vault/item`,
  `vault://mount/path` tomorrow. Refs are the currency everywhere: CLI args,
  config, agent secret maps.
- **Values are wrapped, logs are redacted.** Secret material leaves the
  process only at the stdout boundary of `get`/`export`, or the child
  environment `run` assembles; `Debug`/`Display` print `<redacted>`.
  `--no-redact` requires an interactive TTY on both ends.
- **Nothing plaintext at rest.** Tokens are encrypted under an Argon2id-derived
  key in a 0600 keyring file. No plaintext caches, no dumps, no master password
  stored.

## Status

Pre-alpha. The core crate (refs, redaction, model) and CLI skeleton exist; the
Vaultwarden backend is under active development — see `openspec/changes/`.

Spec-driven: every feature lands as an OpenSpec change proposal before code.
`openspec/` in this repo is the source of truth for what cryptile is becoming.

## Field names by item type

`vw://collection/item#field` — every item type maps into one flat field bag.
Custom fields join the bag under their own (decrypted) name. Items sealed
under a cipher-level key (servers with per-cipher encryption) are unwrapped
transparently.

A ref with no fragment resolves to the item's primary value by walking a
fixed chain over the field bag — the bag's shape stands in for the item
type: `password → notes → private_key → number`, first non-empty hit wins.

| Bare ref resolves to | Item shape |
|---|---|
| `password` | Login (any item that has one) |
| `notes` | Secure Note; anything whose payload lives in notes |
| `private_key` | SSH Key |
| `number` | Card |

An explicit `#field` is honored exactly as written — no substitution, a
missing field fails with the field-not-present error.

| Item type | Fields |
|---|---|
| Login | `username`, `password`, `totp`, `uri`, `uris` (newline-joined when >1) |
| Secure Note | `notes` |
| Card | `cardholder_name`, `brand`, `number`, `exp_month`, `exp_year`, `code` |
| Identity | `title`, `first_name`, `middle_name`, `last_name`, `address1`–`address3`, `city`, `state`, `postal_code`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passport_number`, `license_number` |
| SSH Key | `private_key`, `public_key`, `key_fingerprint` |
| any | `notes`, custom fields |

## SSH agent hand-off

```sh
cryptile get vw://shared/Deploy Key#private_key --agent
```

`--agent` pipes a fetched SSH private key to a running ssh-agent
(`ssh-add -` over stdin — the key never touches disk). Only values that
look like SSH private keys are offered; passwords and other fields are
never piped anywhere. Best effort by design: no agent, a dead socket, or
a refusal never fails the fetch — the value still prints, with at most a
one-line stderr note. `--no-print` (only valid with `--agent`) keeps the
value off stdout when the hand-off succeeded — meaning `ssh-add` exited 0;
the agent's acknowledgement is trusted, the key is not re-checked for; when
the hand-off was skipped, the value still prints, with a stderr note saying
why.

## SSH agent daemon (agent)

```sh
cryptile agent --allow 'vw://shared/Deploy Key#private_key' --socket ~/vault-agent.sock &
export SSH_AUTH_SOCK=~/vault-agent.sock
ssh -T git@example.com
```

`agent` is the agent: a long-lived process that serves the ssh-agent
protocol on a local unix socket, so `ssh`, `git`, `rsync` and `sftp` can sign
with vault keys. It exposes exactly the refs named with `--allow`
(repeatable) and nothing else; with no `--allow` it exits 2 without touching
the network. Every allowlisted ref must resolve, decrypt and parse as an
unencrypted OpenSSH private key — and prove it can sign — before the socket
is created, otherwise the daemon exits nonzero naming the ref, never the key.

- Keys are decrypted once at startup and held in memory; core dumps are
  disabled first, so not even a crash writes one to disk. The keyring
  passphrase, the vault session and the provider are dropped before serving,
  so the daemon makes no vault request and holds no token while it runs;
  rotate a key by restarting.
- The socket is created owner-only (0600, whatever the umask) at an absolute
  `--socket PATH`, or at `$XDG_RUNTIME_DIR/cryptile-agent.sock` (the system
  temp directory when that variable is unset). A socket that already accepts
  connections is never stolen; a dead socket file is replaced; any other file
  at the path is left alone. SIGINT, SIGTERM or SIGHUP removes the socket.
- Signatures: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-256`,
  `rsa-sha2-512`. SHA-1 `ssh-rsa` is refused, and so is an RSA key under
  2048 bits.
- Nothing is written to stdout. One stderr line names the socket and the key
  count at startup.
- Exit codes: 2 usage (no `--allow`, a relative socket path); 3 keyring and
  state failures (not logged in, wrong passphrase, no passphrase path off a
  TTY); 4 socket and server failures; 5 an allowlisted ref that names no item.

## Running programs with secrets (run)

```sh
cryptile run --env-file prod.env -- ./deploy.sh --verbose
```

`run` resolves secret references in the child process's environment and starts
your program with the result. The shape is
`cryptile run [flags] -- <program> [args...]`: `--` ends cryptile's own
arguments, and everything after it passes to the program verbatim, hyphens
included.

It accepts `--env-file FILE` (repeatable; later files win), `--no-env-file`,
`--no-inherit-env`, `--passphrase-env VAR`, `--refresh-cache`, and
`--allow-passphrase-interpolation`; the global `--state-dir` applies as it
does to every command. `--refresh-cache` deletes the sync cache before the
fetch, forcing a full sync and rewrite, as it does on `get`. Every full sync
rewrites that sealed cache, so a bare `cryptile list` on a fresh state
directory warms it for the `get` that follows.

A value is a reference only when the whole value is one
(`vw://collection/item#field`); a value that merely embeds a reference inside
a larger string passes through literally, with one stderr note naming the
key, and a value that starts with a known scheme's `://` but fails to parse
is exit 2. The program is executed directly — there is no implicit shell, so
`cryptile run -- sh -c 'echo "$PASSWORD"'` is the way to get shell syntax.
stdio passes through untouched.

### Env files

`--env-file FILE` loads an env file and is repeatable; later files win over
earlier ones for the same key. With neither `--env-file` nor `--no-env-file`,
`./.env` in the current directory is loaded when present, and stderr says
`run: loaded ./.env (auto-discovered)`. An explicit path that is missing or
unreadable is exit 2 naming the path — never a silent skip. `--no-env-file`
disables discovery and conflicts with `--env-file`.

Env files are read through a 1 MiB cap whatever their type — a FIFO,
`/dev/stdin` or process substitution (`--env-file <(sops -d prod.env)`) works
like a regular file. Content must be valid UTF-8 with no NUL byte. Each file's
expanded output is capped at 1 MiB too — the keys and interpolated values it
defines, summed while it is parsed; past that is exit 2 naming the path and
the line. A `./.env` that is a FIFO makes `run` wait at open until a writer
appears. Env files get no permission or ownership check — they hold
references, not secrets.

The grammar follows 1Password's documented `op run` env-file rules:
`KEY=VALUE`, an optional leading `export `, blank lines and `#` comments,
quoted segments that concatenate and may span lines, backslash escapes in
unquoted and double-quoted text, `$NAME`/`${NAME}` interpolation,
single-quoted text fully literal, `KEY=` for an empty value, and duplicate
keys last-wins. Three deliberate deviations: the `export ` prefix is
accepted, names are case-sensitive, and `${VAR:-default}` stays literal —
there is no default-value expansion.

Precedence follows the shell: for each key the inherited value wins,
otherwise the env-file value, and among env files the later one wins. That
applies before references are classified, so a shadowed file reference is
parsed but never resolved. References resolve wherever they appear, the
inherited environment included. Interpolation looks names up shell-first,
then variables defined earlier in file order.

### The passphrase never reaches the child

The variable named by `--passphrase-env` is removed from the child's
environment in every mode, whatever set it. The strip is by name: a second
variable holding the same value that you exported passes to the child.

By default an env file may not interpolate the passphrase variable — a line
like `WRAP_PW=${CRYPTILE_PASSPHRASE}` is exit 2 naming the file, line and
key, so a hostile auto-discovered `./.env` cannot copy the passphrase into
the child. `--allow-passphrase-interpolation` (off by default) is the
explicit opt-in: it permits an env file to interpolate the passphrase
variable, handing the passphrase to the program under another key. Any env
file, `./.env` included, can do so while the flag is set; the named variable
itself is still removed from the child.

### What the child inherits

By default every non-reference inherited variable passes to the child
unchanged — your exported secrets included; `run` overlays references on top
of the environment it was started with. `--no-inherit-env` starts the child
from a minimal set instead: `PATH HOME USER LOGNAME SHELL TMPDIR TMP TEMP
TERM COLORTERM LANG LANGUAGE LC_* TZ`, plus env-file variables and resolved
references. It is not a sandbox — the child still has the same user-level
access as any other process. The minimal set is verified on unix only; the
Windows key list is assumed.

A bare program name is looked up through the PATH the child will get, so an
env file's `PATH=` reaches the child only when the parent has no PATH, in
both inherit modes. The inherited environment, full or minimal, carries the
parent's PATH whenever the parent sets one, and the inherited value wins.

With no references in the merged environment, `run` touches no state: no
login, no passphrase, no cache — a plain env-file runner.

### Exit codes

`run` exits with the child's own status. Its pre-start failures use the
CLI's typed codes:

| Code | Meaning |
|---|---|
| 0 | child exited 0 (or a no-reference run succeeded) |
| 2 | usage: flags, missing `--`, empty program; env-file errors (unreadable, over 1 MiB, invalid UTF-8, NUL, grammar); a malformed reference-like value; a known scheme with no linked backend |
| 3 | auth/state: not logged in, no passphrase path, unset or wrong passphrase, refresh failure |
| 4 | transport, server or crypto failure |
| 5 | item or field not found |
| 6 | NUL in a resolved value |
| 127 | the program itself cannot be started (not found or not executable) |
| 128 + N | the child was killed by signal N (unix) |
| other | the child's own exit code |

A child that itself exits 2, 3, 4, 5 or 6 is indistinguishable from a cryptile
pre-start failure — a wrapper that must tell them apart should have its
program exit outside that range or write a marker.

If cryptile alone is killed by a signal while it waits, it dies on that
signal; the child keeps running unsupervised, and its status is never
propagated.

## Development

```sh
cargo test --workspace
pip install pre-commit && pre-commit install --hook-type commit-msg
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org),
enforced by the commit-msg hook above.

## Hermes integration (tier 2)

Give an agent scoped, decrypt-capable access to exactly one collection
without it ever seeing your master password:

1. On the Vaultwarden server: org + collection (e.g. `hermes` / `shared`),
   dedicated service account invited to that collection only. The ACL is the
   real boundary — the account physically cannot sync anything else.
2. On the agent host: `cryptile login --server ... --account ...` once,
   with a keyring passphrase (agent contexts: keep it in the agent's `.env`
   as the bootstrap credential).
3. Hermes secret source (command type), runs at startup:

```yaml
secrets:
  command:
    - name: cryptile
      command: cryptile export --namespace shared --passphrase-env CRYPTILE_PASSPHRASE
      format: env
```

Values land in the agent process env (tier 2): available to tools, never in
conversation. Rotating the service-account password does not invalidate the
agent (refresh-token grant survives it).

### Rotation runbook

- Service-account password: rotate in VW, then `cryptile login` again on the
  agent host. The keyring passphrase does not need to change.
- Keyring passphrase: `cryptile export > /dev/null` to verify the current one,
  then re-run `cryptile login` (fresh seal) with the new passphrase and update
  `CRYPTILE_PASSPHRASE` in the agent `.env`.

## Two-factor logins

`login` handles servers that require a second factor. The server decides what
is required — cryptile does not guess. Both stage types are supported where
your build supports them:

**Authenticator (TOTP).** Export the code through the environment, never as an
argv flag:

```sh
read -rs CRYPTILE_TOTP_CODE   # or any TOTP source you trust
cryptile login --server https://vw.internal --account you@corp.com \
    --passphrase-env CRYPTILE_PASSPHRASE \
    --master-password-env CRYPTILE_MASTER_PASSWORD \
    --2fa-env CRYPTILE_TOTP_CODE
```

If the server answers a plain login with a two-factor challenge, cryptile
exits `3` (the auth-error code), prints the required stage type(s), and
names the missing flag — so scripts and agents can react instead of hanging. Supplying the code completes
the login; the response's `TwoFactorToken` is reused automatically for
subsequent `get`/`list`/`export` calls in that session, and one automatic
resubmit handles servers that require re-presenting the token on the very
next request.

**FIDO2 / WebAuthn (hardware keys).** Available only when cryptile was built
with the `webauthn` cargo feature (off by default; the legacy escape
hatch, see below; usb + nfc transports). The
feature needs `pkg-config` and `libudev` headers to build (`apt install
pkg-config libudev-dev` on Debian/Ubuntu). A challenge of type `webauthn`
with the feature built in runs a CTAP2 assertion against your plugged-in
key — touch it when it blinks:

```sh
cryptile login --server https://vw.internal --account you@corp.com \
    --passphrase-env CRYPTILE_PASSPHRASE \
    --master-password-env CRYPTILE_MASTER_PASSWORD \
    --2fa-provider webauthn
```

Without either CTAP2 backend (a `--no-default-features` build), the same
challenge fails with a remediation hint. Soft tokens are deliberately not supported: no browser pops up,
no phone app is consulted.

**CTAP2 hardware stack (default, `fidoh` feature).** The default build
(`cargo build` / `cargo install`, no feature flags) serves the provider-7
ceremony through the owner's cleanroom CTAP2.1 client
([github.com/donicrosby/fidoh](https://github.com/donicrosby/fidoh),
rev-pinned). It honors the server-requested user-verification posture,
acquires the key PIN on the tty only when the ceremony demands it
(headless runs fail typed instead of prompting), and carries an explicit
60 s ceremony budget: a wedged key or a touch never given fails with a
typed "budget expired" error (exit 4, with a remediation hint) instead
of an unbounded wait. The default build serves USB HID only and links no
pcsc library, so it runs on any host — where pcsclite is absent it fails
typed (exit 4) instead of dying at exec, and discovery reports the pcsc
transport as not linked. CCID/NFC (PC/SC) rides the opt-in `fidoh-pcsc`
feature (`cargo install --features fidoh-pcsc`): the build needs
`pkg-config` + `libpcsclite-dev` headers, and hosts without the pcsclite
runtime library cannot exec the resulting binary. No-device and transport
failures map to exit 4 rather than exit 3.

**Legacy escape hatch (`webauthn` feature).** The replaced
`webauthn-authenticator-rs` stack stays reachable one more cycle: build
with `--no-default-features --features webauthn` (it needs `pkg-config`
and `libudev` headers). Its provider-7 wire shape is identical and it
keeps the hardcoded discouraged posture; a later change deletes it and
unifies the paths' exit codes. Bare `--no-default-features --features
fidoh` also remains a valid way to opt in explicitly.

## License

Apache-2.0. No Bitwarden code, no `bitwarden-sdk` (GPLv3) — crypto implemented
from the public Bitwarden security whitepaper, cross-checked against
independent MIT-licensed clients (rbw, goldwarden). Same clean-room
position Vaultwarden itself took.
