# Tasks: ssh-agent-serve

- [ ] 1. Dependencies: pin `ssh-agent-lib =0.6.0` and `ssh-key =0.6.7` in
      `crates/cli` (exact pins per the 0.x dependency policy) and use the
      workspace `rsa`, `signature`, `base64` and `zeroize` crates beside them.
      Gate: `cargo deny check`.
- [ ] 2. Key store (`agentd::KeyEntry`, `load_keys`, `parse_openssh_key`):
      resolve each allowlisted ref through the provider, sniff it, parse the
      OpenSSH form at any PEM line width, refuse a passphrase-protected key at
      startup, sign per key type and RSA flag, refuse SHA-1, undersized RSA
      and unknown keys, and keep `Debug` to the comment and the fingerprint.
      Unit tests generate throwaway keys in process. Gate: `cargo test -p
      cryptile --bin cryptile agentd`.
- [ ] 3. Socket server (`agentd::run`, `bind_socket`): mode 0600, default
      path, live-socket probe, dead-socket reclaim, serving through
      `ssh-agent-lib`, unlink and exit 0 on SIGINT or SIGTERM, one stderr line
      at startup, nothing on stdout, vault access at startup only. Gate:
      `cargo test -p cryptile --test agent_daemon`.
- [ ] 4. End-to-end over a real unix socket through the library's client:
      identities match the allowlist and equal the fixture's public key, the
      signature verifies against the listed public key, an unknown-key sign is
      refused, an unimplemented message fails without breaking the
      connection, 0600 mode, steal refusal, dead-path reclaim, the usage and
      fail-closed exit codes, one startup line on stderr and nothing on
      stdout, and no vault traffic while serving. Gate: `cargo test -p
      cryptile --test agent_daemon`.
- [ ] 5. `get --no-print`: suppress the print on a successful hand-off, print
      with a stderr note otherwise, usage error without `--agent`. Gate:
      `cargo test -p cryptile --test ssh_agent`.
- [ ] 6. Test fixture: the Python oracle seals a real throwaway OpenSSH key
      into the vault item, derives the public key line and the fingerprint
      from the same key and cross-checks both, and writes no key plaintext
      into the committed fixture; the tests that read the key compare its
      digest. Gate: `python3 crates/vaultwarden/tests/oracle_fixture.py &&
      cargo test -p cryptile-vaultwarden`.
- [ ] 7. README: the daemon (usage, socket path, security posture) and
      `get --no-print`.
- [ ] 8. Full gate suite on the final tip: fmt, clippy with all features, the
      three test legs, the fidoh-pcsc leg, the release build with no pcsclite,
      cargo deny, strict spec validation.
- [ ] 9. Commit (conventional), land through a pull request with CI green on
      the exact head, archive the change.
- Not tasks, outside this change: a live-harness signing round trip through a
  real `ssh` client against the harness server (it needs the live harness),
  and deployment of the binary.
