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
parse it with `ssh_key::PrivateKey::from_openssh`, and build the in-memory
store: one `KeyEntry { comment, private }` per ref, the comment being the
item's name.

- ed25519 and ECDSA nistp256 sign natively through ssh-key's `Signer`.
- RSA signs through `rsa::pkcs1v15::SigningKey::<Sha256 or Sha512>`, chosen by
  the request flags; the `ssh_key::Signature` carries `Algorithm::Rsa { hash }`.
- An RSA key shorter than 2048 bits is refused at sign time.

As built, only the OpenSSH private-key format parses. A PEM or PKCS#8 body
passes the sniff (its first line carries a recognized marker) and is then
refused as unparseable: fail closed, with the ref named.

Any allowlisted entry that fails to fetch, decrypt or parse is fatal at
startup. The store never exposes the private scalar except through signing.

## The ssh-key 0.6.7 RSA conversion bug

`TryFrom<&RsaKeypair> for rsa::RsaPrivateKey` in ssh-key 0.6.7 feeds
`from_components` a duplicate of the first prime in place of the second, so
the mandatory validation fails and every conversion errors. The daemon does
not call it: it assembles the RSA private key from the real components
(modulus, public exponent, private exponent, both primes) and lets
`from_components` validate that.

## Server shape

- Serving is `ssh_agent_lib::agent::listen` over a `tokio::net::UnixListener`
  cryptile binds itself, so socket-path resolution, 0600 permissions, the
  live-socket probe and unlink-on-shutdown remain cryptile's own code.
- Socket path: `--socket PATH` overrides; otherwise
  `$XDG_RUNTIME_DIR/cryptile-agent.sock`, falling back to
  `cryptile-agent.sock` in the system temp directory. Created with mode 0600.
  A path that already exists is probed with a plain connection: a path that
  accepts means abort (never steal, whether a live agent or a squatter), a
  refused connection means unlink and rebind.
- Shutdown: SIGINT or SIGTERM unlinks the socket and exits 0.
- stdout stays empty; a single stderr line names the socket path and the key
  count at startup.

## Security posture

- The allowlist is mandatory: `agent` with no `--allow` ref is a usage error.
- Private keys live only in ssh-key's zeroizing types; `Debug` on the store
  types lists the comment and the fingerprint only.
- The daemon writes no secret to disk.
- Refusal responses and error strings carry no key material.
- Keys are decrypted at startup and held for the daemon's lifetime. Fetching
  again per signature buys nothing (the key must be plaintext in memory to
  sign anyway) and costs a vault round trip per signature.

## Session handling

The daemon unseals the keyring passphrase once at startup (the same
`--passphrase-env` contract as every other subcommand; a TTY prompt when
interactive), fetches and decrypts every allowlisted key, and then drops the
session. It performs no vault I/O after startup, so no token is held beyond
the load phase; key rotation is picked up by restarting the daemon.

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
a flag that reads a secret and prints nothing.

Startup failures map to the CLI's exit-code classes: flag misuse to 2,
provider-shaped failures (state, passphrase, missing item) to their classified
codes, and operational failures (socket lifecycle, server) to 4.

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

## As built on landing

The implementation was written against a September `main` and ported to the
current one. Where the September design and the code differ, the spec states
the code:

- Only OpenSSH-format private keys load; PEM and PKCS#8 bodies are refused.
- An RSA key shorter than 2048 bits is refused at sign time.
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
