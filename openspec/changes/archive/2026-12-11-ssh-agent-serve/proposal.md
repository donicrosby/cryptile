# Proposal: ssh-agent-serve

## Why

`get --agent` hands a fetched SSH private key to an ssh-agent that is already
running (via `ssh-add -`), and it still prints the key to stdout. On headless
hosts (CI runners, VMs, servers) there is no agent to hand to, so every fetch
either leaks the key to stdout or is useless for signing.

cryptile already holds the decrypted private key in memory at fetch time; it
can be the agent. A `cryptile agent` daemon that speaks the ssh-agent protocol
on a local unix socket gives any OpenSSH client (`ssh`, `git`, `rsync`,
`sftp`) signature access to allowlisted vault keys, with the private key
material never touching disk and never being printed. `get --agent --no-print`
completes the fetch side for hosts that do run an agent.

The change was designed in September 2026 and its implementation was kept
back, uncommitted. This landing ports that implementation onto the current
`main` and states the behavior as built.

## What Changes

- New `cryptile agent` subcommand: a long-lived ssh-agent-protocol server on a
  local unix socket, answering identities and sign requests for an explicit,
  mandatory allowlist of vault refs. Nothing is exposed unless the operator
  names it; any allowlisted ref that fails to resolve, decrypt or parse is a
  fatal startup error.
- Key material is decrypted once at startup, parsed with `ssh-key`, held in
  memory, never written to disk, never logged. A stored key loads whatever
  its PEM line width; a passphrase-protected key is refused at startup.
- Signature surface: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-256`,
  `rsa-sha2-512`. SHA-1 `ssh-rsa` requests are refused, and so is any RSA key
  shorter than 2048 bits.
- New `get --no-print` flag, meaningful only with `--agent`.
- Socket lifecycle: mode 0600, default path under `$XDG_RUNTIME_DIR` (fallback
  the system temp directory), never steal a live socket, reclaim a dead one,
  unlink on SIGINT or SIGTERM.
- New dependencies, exact-pinned per the 0.x policy: `ssh-agent-lib =0.6.0`
  (server transport and the test client) and `ssh-key =0.6.7`.

## Impact

**Affected specs:** new capability `ssh-agent-serve`. In `foundation`,
`Non-interactive keyring passphrase` gains `agent`, which takes
`--passphrase-env` like every other command. `SSH agent hand-off on get` and
`Structural redaction` are unchanged: the daemon emits signatures, never a
raw key value.

**Affected code:** `crates/cli` (`agentd.rs`, new: key store, session handler
and socket lifecycle; `main.rs`: the `Agent` subcommand and `get --no-print`),
`crates/cli/Cargo.toml`, the workspace manifest and lock (the new
dependencies), tests (`agent_daemon.rs`, new; `ssh_agent.rs`, extended),
`README.md`. The test fixture: `crates/vaultwarden/tests/oracle_fixture.py`
now seals a real throwaway OpenSSH key into the vault item, and the tests
that used to compare the key's plaintext (`provider_e2e.rs`, `ssh_agent.rs`)
compare its digest instead.

**Non-goals:** proxying or multiplexing another agent; a per-signature
confirmation prompt; writing socket paths into shell profiles; the
add-identity, lock and extension message families beyond a typed failure;
SHA-1 `ssh-rsa` signatures; hardware-backed (FIDO2/SK) keys, which a vault
cannot store; Windows named pipes; PEM and PKCS#8 private key formats (only
OpenSSH-format keys parse, anything else is refused as unparseable); an
automated exercise through the system `ssh` client (the end-to-end tests use
the library's own client as the oracle).
