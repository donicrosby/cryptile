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
into a usable signing key. A ref that fails to resolve or decrypt, whose
value is not an unencrypted OpenSSH-format private key, or that cannot
produce a signature its own public half verifies, SHALL abort startup with a
nonzero exit and an error naming the ref, never key material.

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

#### Scenario: unusable key aborts startup

- **WHEN** an allowlisted ref resolves to a key that cannot produce a
  signature its own public half verifies, such as an RSA key shorter than
  2048 bits
- **THEN** the daemon exits nonzero with the ref named and no socket created

### Requirement: Exactly the allowlisted keys

An allowlisted value SHALL hold exactly one key: an OpenSSH key SHALL parse
whatever its PEM line width, and anything but whitespace after its PEM armor
SHALL abort startup naming the ref. Keys that are not on the allowlist SHALL
never be listed or served.

#### Scenario: line width does not decide parseability

- **WHEN** an allowlisted ref holds a valid OpenSSH private key whose PEM
  body is wrapped at 64 columns, at another width, on a single line, or with
  CRLF line endings
- **THEN** the key loads and the daemon starts

#### Scenario: trailing data is refused

- **WHEN** an allowlisted value carries a second key or any non-whitespace
  data after its PEM armor
- **THEN** the daemon exits nonzero with the ref named and no socket created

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

Private key material SHALL exist only in the daemon's process memory, zeroized
on drop; the daemon SHALL write none to disk and print none. Before any key
is loaded it SHALL disable core dumps, so that a crash cannot write one
either, and SHALL clear the dumpable flag where the kernel allows it,
reporting on stderr when it cannot. The `Debug` output of a loaded key SHALL
show its comment and its fingerprint only.

#### Scenario: core dumps are disabled

- **WHEN** the daemon is serving
- **THEN** its core-dump limit is 0
- **AND** where the dumpable flag could be cleared, a same-user process
  cannot read the daemon's memory or environment through `/proc`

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

The daemon SHALL create its unix socket owner-only from its first moment,
whatever the umask it was started under, at an absolute `--socket PATH` or,
by default, at `cryptile-agent.sock` under `$XDG_RUNTIME_DIR`, falling back to
the system temp directory when that variable is unset or empty. A relative
socket path SHALL be a usage error.

#### Scenario: socket mode is 0600

- **WHEN** the daemon binds its socket under a permissive umask
- **THEN** the path's mode is 0600 (owner read/write only)

#### Scenario: relative socket path refused

- **WHEN** `--socket` names a relative path
- **THEN** the CLI exits 2 without creating a socket

#### Scenario: default path follows the runtime directory

- **WHEN** no `--socket` is given and `$XDG_RUNTIME_DIR` is set
- **THEN** the socket path is `cryptile-agent.sock` inside that directory
- **AND** with `$XDG_RUNTIME_DIR` unset or empty the path is
  `cryptile-agent.sock` in the system temp directory

### Requirement: Live sockets are never stolen

Before binding, an existing socket path SHALL be probed. A path that accepts a
connection, or that neither accepts nor refuses within a bounded time, SHALL
abort startup with an error naming the path, leaving it in place. Only a
socket file whose connection is refused SHALL be unlinked and rebound; any
other file at the path SHALL be left untouched and startup SHALL abort.

#### Scenario: connectable socket never stolen

- **WHEN** the target socket path accepts a connection
- **THEN** the daemon exits nonzero with an error naming the path, and the
  pre-existing socket keeps serving

#### Scenario: unresponsive socket never stolen

- **WHEN** the target socket path neither accepts nor refuses a connection,
  as with a listener whose backlog is full
- **THEN** the daemon exits nonzero with an error naming the path, without
  hanging

#### Scenario: refused-connection socket reclaimed

- **WHEN** the target path holds a socket file and connecting to it is refused
- **THEN** the daemon unlinks it, binds a fresh socket, and serves

#### Scenario: a file that is not a socket is left alone

- **WHEN** the target path holds a regular file
- **THEN** the daemon exits nonzero with an error naming the path, and the
  file is unchanged

### Requirement: Clean shutdown and quiet output

The daemon SHALL write nothing to stdout. At startup it SHALL print one
stderr line naming the socket path and the number of keys served (and one
warning line more only when the dumpable flag could not be cleared). On
SIGINT, SIGTERM or SIGHUP it SHALL unlink the socket and exit 0; a failure
after the socket is bound SHALL not leave the socket file behind.

#### Scenario: clean shutdown unlinks

- **WHEN** the daemon receives SIGINT, SIGTERM or SIGHUP
- **THEN** the socket file is removed and the process exits 0

#### Scenario: startup line names the socket

- **WHEN** the daemon has loaded its keys and bound its socket
- **THEN** it has printed one stderr line carrying the socket path and the
  key count, and nothing on stdout

### Requirement: Quiet hand-off suppression on get

The CLI SHALL accept `--no-print` on `get` only together with `--agent`;
without `--agent` it SHALL be a usage error. The hand-off SHALL count as
successful when `ssh-add` exits 0; the CLI SHALL NOT re-check that the agent
retained the key. When the hand-off succeeded the fetched value SHALL NOT be
printed to stdout. When it was skipped or refused the value SHALL print as
without the flag, with a one-line stderr note saying why. The best-effort
contract of `--agent` is unchanged.

#### Scenario: successful hand-off suppresses the print

- **WHEN** `get --agent --no-print` runs with `SSH_AUTH_SOCK` set, an
  `ssh-add` that accepts the key from stdin and exits 0, and the value is an
  SSH private key
- **THEN** nothing is printed to stdout and the exit code is 0

#### Scenario: skipped hand-off still prints

- **WHEN** `get --agent --no-print` runs with no agent reachable
- **THEN** the value prints on stdout as usual, with a one-line stderr note,
  and the exit code is 0

#### Scenario: bare no-print is rejected

- **WHEN** `get --no-print` runs without `--agent`
- **THEN** the CLI exits 2 with a usage error naming both flags

### Requirement: Protocol oracle and test doubles

Unit tests SHALL generate throwaway keys in process. End-to-end tests SHALL
use a fixture the oracle seals from a throwaway key, with no key plaintext
committed. Protocol fidelity SHALL come from the pinned `ssh-agent-lib`,
end-to-end coverage SHALL drive the daemon over a real unix socket through
its client, and signature correctness SHALL be asserted by verifying each
returned signature against the listed public key with `ssh-key`'s
`Verifier` implementations.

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

### Requirement: Startup failure exit codes

A missing passphrase path, a wrong keyring passphrase and an unreadable
config SHALL exit 3, as the other keyring-reading subcommands do; a socket
or server failure SHALL exit 4; an allowlisted ref that names no item SHALL
exit 5.

#### Scenario: wrong passphrase is an auth error

- **WHEN** the daemon is started with a `--passphrase-env` variable holding
  the wrong keyring passphrase
- **THEN** the CLI exits 3 without creating a socket

#### Scenario: no passphrase path is an auth error

- **WHEN** the daemon is started off a TTY without `--passphrase-env`
- **THEN** the CLI exits 3, naming the flag, without creating a socket
