# Tasks: ssh-agent-serve

- [x] 1. Dependencies: pin `ssh-agent-lib =0.6.0` and `ssh-key =0.6.7` in
      `crates/cli` (exact pins per the 0.x dependency policy) and use the
      workspace `rsa`, `signature`, `base64` and `zeroize` crates beside them,
      plus `libc` for the process hardening. Gate: `cargo deny check` (the
      advisory exception for `curve25519-dalek` is recorded in `deny.toml`).
- [x] 2. Key store (`agentd::KeyEntry`, `load_keys`, `parse_openssh_key`):
      resolve each allowlisted ref through the provider, sniff it, parse the
      OpenSSH form at any PEM line width, refuse a value with trailing data,
      refuse a passphrase-protected key and any key that cannot sign at
      startup, sign per key type and RSA flag, refuse SHA-1, undersized RSA
      and unknown keys, and keep `Debug` to the comment and the fingerprint.
      Unit tests generate throwaway keys in process. Gate: `cargo test -p
      cryptile --bin cryptile agentd`.
- [x] 3. Socket server (`agentd::run`, `bind_socket`): owner-only socket
      under any umask, default paths (runtime directory, then the system
      temp directory), relative path refused, bounded live-socket probe,
      dead-socket reclaim that leaves non-socket files alone, serving through
      `ssh-agent-lib`, clean shutdown (exit 0, socket unlinked) on SIGINT,
      SIGTERM and SIGHUP, core dumps disabled, one stderr line at startup,
      nothing on stdout, vault access at startup only. Gates: `cargo test -p
      cryptile --bin cryptile agentd` and `cargo test -p cryptile --test
      agent_daemon`.
- [x] 4. End-to-end over a real unix socket through the library's client:
      identities match the allowlist and equal the fixture's public key, the
      signature verifies against the listed public key, an unknown-key sign is
      refused, an unimplemented message fails without breaking the
      connection, 0600 mode under a permissive umask, both default paths,
      steal refusal (live and unresponsive), non-socket files left alone,
      dead-path reclaim, the usage and fail-closed exit codes (2, 3, 5) with
      no socket created, clean shutdown on three signals with exit 0, core
      dumps disabled, one startup line on stderr and nothing on stdout, and
      no vault traffic while serving. Gate: `cargo test -p cryptile --test
      agent_daemon`.
- [x] 5. `get --no-print`: suppress the print on a successful hand-off
      (stdout empty), print with a one-line stderr note otherwise, usage error
      without `--agent` naming both flags. Gate: `cargo test -p cryptile
      --test ssh_agent`.
- [x] 6. Test fixture: the Python oracle seals a real throwaway OpenSSH key
      into the vault item, derives the public key line and the fingerprint
      from the same key and cross-checks both, and writes no key plaintext
      into the committed fixture; the tests that read the key compare its
      digest. Gate: `python3 crates/vaultwarden/tests/oracle_fixture.py &&
      cargo test -p cryptile-vaultwarden`.
- [x] 7. README: the daemon (usage, socket path, security posture, exit
      codes) and `get --no-print`.
- [x] 8. Full gate suite on the final tip: fmt, clippy with all features, the
      three test legs, the fidoh-pcsc leg, the release build with no pcsclite,
      cargo deny, strict spec validation. Passed on the landed head: 1106
      tests across the four legs, none failed.
- [x] 9. Commit (conventional), land through a pull request with CI green on
      the exact head, archive the change. Pull request #23, CI green on its
      head, `main` fast-forwarded to that same commit; archived with the
      commit that ticks this task.
- Not tasks, outside this change: a live-harness signing round trip through a
  real `ssh` client against the harness server (it needs the live harness),
  and deployment of the binary.
