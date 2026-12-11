# ssh-agent-serve — Spec Delta

## Purpose

The `cryptile agent` daemon: a long-lived ssh-agent-protocol server over an
explicit allowlist of vault keys, and its companion fetch-side flag `get
--no-print`. It states which keys are exposed and how they are loaded (fail
closed), which signatures are produced and which are refused, the socket
lifecycle, what the daemon may touch after startup, and how the daemon is
tested. Private key material never reaches disk or stdout.

## ADDED Requirements

### Requirement: ssh-agent socket server

The CLI SHALL provide a `cryptile agent` subcommand that serves the ssh-agent
protocol (draft-miller-ssh-agent) on a local unix socket. It SHALL answer
`SSH_AGENTC_REQUEST_IDENTITIES` with exactly the allowlisted keys' public
keys, each with its item name as the comment, and `SSH_AGENTC_SIGN_REQUEST`
with a signature over the caller's data. The protocol transport SHALL come
from the pinned `ssh-agent-lib` crate, not from cryptile-owned framing.

#### Scenario: identities list matches the allowlist

- **WHEN** the daemon starts with `--allow` naming one vault ref and a client
  sends `SSH_AGENTC_REQUEST_IDENTITIES`
- **THEN** the answer carries exactly that key's public key, with the item
  name as its comment, and no other key

#### Scenario: signature verifies against the listed public key

- **WHEN** a client sends `SSH_AGENTC_SIGN_REQUEST` over test data for a
  listed ed25519 key
- **THEN** the response's signature verifies against the public key the
  identities answer listed, under the algorithm the key announced

### Requirement: Signature algorithms

The daemon SHALL sign with `ssh-ed25519`, `ecdsa-sha2-nistp256`,
`rsa-sha2-256` and `rsa-sha2-512`. For an RSA key the request's flag bits
SHALL select the hash (`SSH_AGENT_RSA_SHA2_256`, `SSH_AGENT_RSA_SHA2_512`). A
request for an RSA key that carries neither flag (SHA-1 `ssh-rsa`), and any
request for an RSA key shorter than 2048 bits, SHALL be refused with
`SSH_AGENT_FAILURE`. A request naming a key that is not on the allowlist
SHALL be refused the same way.

#### Scenario: rsa flags select the hash

- **WHEN** a sign request for an RSA key carries `SSH_AGENT_RSA_SHA2_512`
  (flags = 4)
- **THEN** the response signature algorithm is `rsa-sha2-512` and the
  signature verifies as an RSA-SHA-512 signature
- **AND** the same request with `SSH_AGENT_RSA_SHA2_256` (flags = 2) yields a
  signature that verifies as `rsa-sha2-256`

#### Scenario: legacy ssh-rsa refused

- **WHEN** a sign request for an RSA key carries flags 0 (SHA-1 `ssh-rsa`)
- **THEN** the daemon answers `SSH_AGENT_FAILURE` and does not sign

#### Scenario: undersized RSA key refused

- **WHEN** an allowlisted RSA key is shorter than 2048 bits and a client asks
  it to sign
- **THEN** the daemon answers `SSH_AGENT_FAILURE` and does not sign

#### Scenario: key types served

- **WHEN** the allowlisted refs resolve to ed25519, RSA and ECDSA nistp256
  private keys respectively
- **THEN** each signs over a test payload and each signature verifies under
  its announced algorithm

#### Scenario: unknown key refused

- **WHEN** a sign request names a public key that is not on the allowlist
- **THEN** the daemon answers `SSH_AGENT_FAILURE` and signs nothing

### Requirement: Fail-closed allowlist

The `agent` subcommand SHALL require at least one `--allow` ref. Before the
socket is created it SHALL resolve, decrypt and parse every allowlisted ref
into a usable signing key. A ref that fails to resolve or decrypt, or whose
value is not an unencrypted OpenSSH-format private key, SHALL abort startup
with a nonzero exit and an error naming the ref, never key material. An
OpenSSH key SHALL parse whatever its PEM line width. Keys that are not on the
allowlist SHALL never be listed or served.

#### Scenario: empty allowlist is a usage error

- **WHEN** `cryptile agent` runs with no `--allow` ref
- **THEN** the CLI exits 2 with a usage error before touching the network or
  creating a socket

#### Scenario: unresolvable ref aborts startup

- **WHEN** an allowlisted ref names no existing item
- **THEN** the daemon exits nonzero, the error names the ref, and no socket
  is created

#### Scenario: unparseable key aborts startup

- **WHEN** an allowlisted ref resolves but its value is not a parseable
  OpenSSH private key
- **THEN** the daemon exits nonzero with the ref named and no socket created

#### Scenario: passphrase-protected key aborts startup

- **WHEN** an allowlisted ref resolves to an OpenSSH private key that is
  protected by a passphrase
- **THEN** the daemon exits nonzero with the ref named and no socket created

#### Scenario: line width does not decide parseability

- **WHEN** an allowlisted ref holds a valid OpenSSH private key whose PEM
  body is wrapped at 64 columns, at another width, on a single line, or with
  CRLF line endings
- **THEN** the key loads and the daemon starts

#### Scenario: non-allowlisted keys stay hidden

- **WHEN** the vault holds SSH keys the allowlist does not name
- **THEN** the identities answer lists exactly the allowlisted keys

### Requirement: Startup-only vault access

The daemon SHALL unseal the keyring and load every allowlisted key once, at
startup, and SHALL then drop its vault session. While serving it SHALL make
no vault request and hold no access token; a rotated key is picked up only by
restarting the daemon.

#### Scenario: no vault traffic while serving

- **WHEN** the daemon is serving and a client lists identities and requests
  signatures
- **THEN** the vault receives no request after the startup load

### Requirement: Private keys stay in memory

Private key material SHALL exist only in memory for the daemon's lifetime,
zeroized on drop, and SHALL never be written to disk or printed. The `Debug`
output of a loaded key SHALL show its comment and its fingerprint only.

#### Scenario: debug output leaks no key material

- **WHEN** a loaded key is formatted with `Debug`
- **THEN** the output names the comment and the SHA-256 fingerprint and
  carries no private key bytes

### Requirement: Unimplemented messages fail without disconnect

A message code a conformant client can emit that the daemon does not serve
(the add, remove, lock and extension families) SHALL receive
`SSH_AGENT_FAILURE`, the connection SHALL stay usable for a later request,
and the served identities SHALL be unchanged.

#### Scenario: unimplemented message gets failure, not disconnect

- **WHEN** a client sends a known-but-unimplemented message code (for example
  17, `SSH_AGENTC_ADD_IDENTITY`)
- **THEN** the daemon answers `SSH_AGENT_FAILURE`
- **AND** the same connection serves a subsequent valid request and the
  served identities are unchanged afterwards

### Requirement: Socket path and permissions

The daemon SHALL create its unix socket with mode 0600 at `--socket PATH` or,
by default, at `cryptile-agent.sock` under `$XDG_RUNTIME_DIR`, falling back to
the system temp directory when that variable is unset.

#### Scenario: socket mode is 0600

- **WHEN** the daemon binds its socket
- **THEN** the path's mode is 0600 (owner read/write only)

#### Scenario: default path follows the runtime directory

- **WHEN** no `--socket` is given and `$XDG_RUNTIME_DIR` is set
- **THEN** the socket path is `cryptile-agent.sock` inside that directory
- **AND** without `$XDG_RUNTIME_DIR` the path is `cryptile-agent.sock` in the
  system temp directory

### Requirement: Live sockets are never stolen

Before binding, a socket at the target path SHALL be probed. A path that
accepts a connection SHALL abort startup with an error naming the path,
leaving the existing socket in place. A path whose connection is refused
SHALL be unlinked and rebound.

#### Scenario: connectable socket never stolen

- **WHEN** the target socket path accepts a connection, whether it answers as
  a working agent or sits unresponsive
- **THEN** the daemon exits nonzero with an error naming the path, and the
  pre-existing socket keeps serving

#### Scenario: refused-connection socket reclaimed

- **WHEN** the target path exists but connecting to it is refused
- **THEN** the daemon unlinks it, binds a fresh socket, and serves

### Requirement: Clean shutdown and quiet output

The daemon SHALL write nothing to stdout. At startup it SHALL print one
stderr line naming the socket path and the number of keys served. On SIGINT
or SIGTERM it SHALL unlink the socket and exit 0.

#### Scenario: clean shutdown unlinks

- **WHEN** the daemon receives SIGINT or SIGTERM
- **THEN** the socket file is removed and the process exits 0

#### Scenario: startup line names the socket

- **WHEN** the daemon has loaded its keys and bound its socket
- **THEN** it has printed one stderr line carrying the socket path and the
  key count, and nothing on stdout

### Requirement: Quiet hand-off suppression on get

The CLI SHALL accept `--no-print` on `get` only together with `--agent`;
without `--agent` it SHALL be a usage error. When the hand-off succeeded the
fetched value SHALL NOT be printed to stdout. When the hand-off was skipped
or refused the value SHALL print exactly as without the flag, with a one-line
stderr note saying why. The best-effort contract of `--agent` is unchanged.

#### Scenario: successful hand-off suppresses the print

- **WHEN** `get --agent --no-print` runs with a reachable agent and the value
  is an SSH private key
- **THEN** nothing is printed to stdout, the exit code is 0, and the agent
  lists the key

#### Scenario: skipped hand-off still prints

- **WHEN** `get --agent --no-print` runs with no agent reachable
- **THEN** the value prints on stdout as usual, with a one-line stderr note,
  and the exit code is 0

#### Scenario: bare no-print is rejected

- **WHEN** `get --no-print` runs without `--agent`
- **THEN** the CLI exits 2 with a usage error naming both flags

### Requirement: Protocol oracle and test doubles

The agent tests SHALL generate throwaway keys in process, with no key
fixtures on disk. Protocol fidelity SHALL come from the pinned `ssh-agent-lib`
(server transport and an independent client), end-to-end coverage SHALL drive
the daemon over a real unix socket through that client, and signature
correctness SHALL be asserted by verifying each returned signature against
the listed public key with `ssh-key`'s `Verifier` implementations.

#### Scenario: end-to-end over a real socket via the library client

- **WHEN** a test using the `ssh-agent-lib` client connects to the daemon's
  socket, lists identities, signs and verifies
- **THEN** identities match the allowlist, the signature verifies against the
  listed public key under the announced algorithm, an unimplemented request
  fails without breaking the connection, and a sign request for an unknown
  key fails

#### Scenario: rsa flag semantics

- **WHEN** a sign request for an RSA key carries flags 4
  (`SSH_AGENT_RSA_SHA2_512`)
- **THEN** the returned signature verifies as `rsa-sha2-512`, and a flags-0
  (SHA-1 `ssh-rsa`) request yields failure instead of a signature
