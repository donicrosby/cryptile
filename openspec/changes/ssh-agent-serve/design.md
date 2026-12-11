# ssh-agent-serve — Design

## Protocol surface

The ssh-agent protocol (draft-miller-ssh-agent) is served through
`ssh-agent-lib =0.6.0` (exact pin per the 0.x dependency policy; MIT OR
Apache-2.0; MSRV 1.75). It provides the `Session` trait (`request_identities`
and `sign`), the socket listener (`agent::listen` over a
`tokio::net::UnixListener`), draft-compliant `SSH_AGENT_FAILURE` handling for
message codes the session does not implement, with the connection left usable,
and a client implementation used as the independent end-to-end test oracle.

cryptile's own code implements only the `Session` trait against the in-memory
key store. Signature building uses `ssh-key =0.6.7`'s `Signer` and `Verifier`
implementations (ed25519 and ECDSA nistp256 sign natively; RSA rides
`rsa::pkcs1v15::SigningKey` over the workspace's `rsa` crate), wrapped as a
`ssh_key::Signature` with the algorithm the request's flags demand
(`SSH_AGENT_RSA_SHA2_256` = 2, `SSH_AGENT_RSA_SHA2_512` = 4). SHA-1 `ssh-rsa`
requests are refused.

## Key pipeline

At daemon startup: open the provider, fetch each allowlisted ref, sniff the
value for an SSH private-key body (`agent::looks_like_ssh_private_key`),
unwrap its PEM armor and parse it with `ssh_key::PrivateKey::from_bytes`,
and build the in-memory store: one `KeyEntry { comment, public, signer }`
per ref, the comment being the item's name.

- ed25519 and ECDSA nistp256 sign natively through ssh-key's `Signer`.
- RSA is assembled into `rsa::RsaPrivateKey` once, at load, and validated
  there; it signs through `rsa::pkcs1v15::SigningKey::<Sha256 or Sha512>`,
  chosen by the request flags, on the blocking pool so one client cannot
  stall the single runtime thread. The `ssh_key::Signature` carries
  `Algorithm::Rsa { hash }`.
- Every key signs a fixed trial message at load and the signature is checked
  against the key's own public half. A key that cannot do that — an RSA key
  shorter than 2048 bits, a hardware-backed `sk-` key, a key ssh-key has no
  signer for, a file whose halves disagree — is refused at startup, naming
  the ref. The signing path refuses an undersized RSA key again on its own.

As built, only the OpenSSH private-key format parses. A PEM or PKCS#8 body
passes the sniff (its first line carries a recognized marker) and is then
refused as unparseable: fail closed, with the ref named. An allowlisted value
must hold exactly one key: anything but whitespace after the PEM armor is
refused the same way.

Any allowlisted entry that fails to fetch, decrypt, parse or prove it can
sign is fatal at startup. The store never exposes the private scalar except
through signing.

## The ssh-key 0.6.7 RSA conversion bug

`TryFrom<&RsaKeypair> for rsa::RsaPrivateKey` in ssh-key 0.6.7 feeds
`from_components` a duplicate of the first prime in place of the second, so
the mandatory validation fails and every conversion errors. The daemon does
not call it: it assembles the RSA private key from the real components
(modulus, public exponent, private exponent, both primes) and lets
`from_components` validate that.

## Server shape

- Serving is `ssh_agent_lib::agent::listen` over a `tokio::net::UnixListener`
  cryptile binds itself, so socket-path resolution, permissions, the
  live-socket probe and unlink-on-shutdown remain cryptile's own code.
- Socket path: `--socket PATH` (absolute; a relative path is a usage error)
  overrides; otherwise `$XDG_RUNTIME_DIR/cryptile-agent.sock`, falling back
  to `cryptile-agent.sock` in the system temp directory when that variable
  is unset or empty.
- The socket is created owner-only from its first moment: the bind runs
  under a 077 umask, so the inode is never group- or world-accessible, not
  even between `bind(2)` and a later `chmod`.
- A path that already exists is probed with a bounded connection: a path that
  accepts, or that neither accepts nor refuses within the bound, means abort
  (never steal, whether a live agent, a squatter or a full backlog). Only a
  socket file whose connection is refused is unlinked and rebound; any other
  file at the path is left untouched and startup fails.
- Shutdown: SIGINT, SIGTERM or SIGHUP unlinks the socket and exits 0. A
  drop guard removes the socket file on every other exit after the bind.
- stdout stays empty; a single stderr line names the socket path and the key
  count at startup.

## Security posture

- The allowlist is mandatory: `agent` with no `--allow` ref is a usage error.
- Private keys live only in the daemon's process memory, in zeroizing types;
  `Debug` on the store types lists the comment and the fingerprint only.
  Each connection shares the one store by handle; no private key is copied
  per connection.
- The daemon writes no secret to disk. Before any key is loaded it sets its
  core-dump limit to 0 and clears the dumpable flag (best effort where a
  sandbox refuses it, and reported), so neither a crash nor another
  same-user process can get at the keys or at the passphrase in its
  environment.
- Refusal responses and error strings carry no key material.
- Keys are decrypted at startup and held for the daemon's lifetime. Fetching
  again per signature buys nothing (the key must be plaintext in memory to
  sign anyway) and costs a vault round trip per signature.

## Session handling

The daemon unseals the keyring passphrase once at startup (the same
`--passphrase-env` contract as every other subcommand; a TTY prompt when
interactive), fetches and decrypts every allowlisted key, and then drops the
session. The whole load phase is one scope: the passphrase copy, the config,
the provider and the session are all gone before the socket is bound. It
performs no vault I/O after startup, so no token is held beyond the load
phase; key rotation is picked up by restarting the daemon.

As built, the provider is opened without a sync-cache path, so each
allowlisted ref is a cold fetch. Startup cost therefore scales with the
allowlist size and is paid once.

## CLI surface

```
cryptile agent --allow 'vw://shared/Deploy Key#private_key' [--allow REF ...]
               [--socket PATH] [--passphrase-env VAR]
cryptile get --agent --no-print ...
```

`--no-print` suppresses the stdout value print only when the agent hand-off
succeeded; when the hand-off was skipped or refused, the value prints as
today with a stderr note explaining why it is still being printed. Without
`--agent`, `--no-print` is a usage error: a secrets CLI has no business having
a flag that reads a secret and prints nothing. The hand-off counts as
successful when `ssh-add` exits 0; cryptile does not re-check that the agent
kept the key.

Startup failures map to the CLI's exit-code classes: flag misuse to 2;
keyring and state failures (not logged in, no passphrase path, wrong
passphrase, unreadable config) to 3, exactly as `get` and `list` report
them; an allowlisted ref that names no item to 5; and operational failures
(socket lifecycle, server, hardening) to 4.

## Discarded alternatives

- **Proxy to the real ssh-agent:** multiplexing, lock state and confirmation
  callbacks of another agent are a second protocol implementation for no
  operator need.
- **Spawn a real sshd, or unix-socket forwarding tricks:** a worse trust
  boundary than being the agent itself.
- **Per-signature confirmation:** needs an interactive channel the daemon does
  not have on headless hosts; the mandatory allowlist is the operator's
  confirmation. A possible later extension.
- **A hand-rolled wire codec:** the original design, replaced once
  `ssh-agent-lib` surfaced. Maintained, draft-faithful, and its client doubles
  as the end-to-end oracle; owning framing bought nothing but regression risk.
- **`russh` or `agent-client-protocol`:** heavyweight, or client-direction
  crates; a two-message server surface does not justify them.

## Hardening after independent review

An adversarial review of the first cut found no critical or high issue and
several that deserved fixing before merge. Each is in the code and under
test:

- **The socket was briefly reachable by group or other.** `bind(2)` creates
  the inode with `0777 & ~umask` and listens at once; the `chmod 600` came
  after. Under a permissive umask in a shared directory that was a race
  window. The bind now runs under a 077 umask.
- **A crash could write keys to disk.** Core dumps are disabled and the
  dumpable flag is cleared before any key is loaded.
- **A mistyped `--socket` deleted the file it named.** The dead-socket
  reclaim keyed on a refused connection, which any regular file produces.
  Only a socket file is reclaimed now.
- **A listed key could be unable to sign.** The trial signature at load
  closes the whole class, not only the passphrase-protected case.
- **The keyring passphrase outlived the load phase.** The load is its own
  scope.
- **A wrong passphrase exited 4.** Callers read 4 as "transport, retry".
- **Trailing data after the armor was ignored.** A second key in a field is
  not what the operator named.
- Also: the startup probe on an existing socket path is bounded (a full
  backlog no longer hangs startup), SIGHUP shuts down cleanly, the socket
  file is removed on every exit after the bind, RSA is assembled once at
  load and signs on the blocking pool, and the Base64 body buffer is
  pre-sized so no reallocated copy of key material escapes the wipe.

Known and accepted, with reasons:

- `--no-print` trusts `ssh-add`'s exit status. Re-checking custody could
  make cryptile print a key exactly when the user asked it not to.
- The protocol framing belongs to `ssh-agent-lib`: an accepted connection
  is a task with an unbounded frame buffer, and an accept error ends the
  daemon. Reachable only by a client that may already connect.
- `curve25519-dalek 4.1.3` carries an advisory (AVX-512 scalar
  multiplication). The faulty backend is compiled only on a nightly
  toolchain, and the patched line is not reachable through the pinned
  `ssh-agent-lib`; see `deny.toml`.

## As built on landing

The implementation was written against a September `main` and ported to the
current one. Where the September design and the code differ, the spec states
the code:

- Only OpenSSH-format private keys load; PEM and PKCS#8 bodies are refused.
- An RSA key shorter than 2048 bits is refused at load (by the trial
  signature) and again at sign time.
- No automated stage drives the system `ssh` client; the end-to-end tests use
  the library's client as the oracle.
- The default socket path falls back to the system temp directory, which
  honors `TMPDIR`.

Three things the recovery itself surfaced, each fixed here and covered by a
test:

- **The key parser rejected most valid keys.** The pinned `ssh-key` decoder
  accepts a PEM body only when it is wrapped at exactly the width its own
  encoder writes (70 columns, the `ssh-keygen` width). A key wrapped at 64
  columns (OpenSSL, Python, most editors) failed with a misleading Base64
  error, and the recovered unit tests never noticed because they built keys
  in memory and never called the parser. The daemon now unwraps the armor
  itself and hands the decoder the raw bytes; the structure check is
  unchanged.
- **A passphrase-protected key was listed, not refused.** Such a key parses
  into a placeholder with a readable public half and no secret, so it would
  have been offered to clients and refused every signature. It now aborts
  startup like any other unusable ref.
- **The test fixture held a placeholder key.** The Python oracle now seals a
  real throwaway ed25519 key into the vault item, with the public key line
  and the fingerprint derived from the same key and cross-checked against
  the library. The private key's plaintext is never written to the committed
  fixture: tests compare a SHA-256 of the decrypted value, so no key
  material, even a throwaway, lives in the repository.
