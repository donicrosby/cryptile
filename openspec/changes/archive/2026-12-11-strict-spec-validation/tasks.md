# Tasks: strict-spec-validation

- Spec text only: no source file changes, so the cargo gates must report
  exactly what they report on the commit before this change.
- Tick only the boxes whose work actually landed.

- [x] 1.1 Delta specs for `foundation`, `cipher-field-mapping` and `two-factor-login` under `specs/`: every requirement text at most 500 characters, each with at least one scenario, and each origin block keeping every scenario it has (the archive refuses to drop one). Gate: `openspec validate strict-spec-validation --strict` exits 0.
- [x] 2.1 Archive with `openspec archive strict-spec-validation --yes`, then remove the scenario blocks that are now exact copies of blocks under the split-off requirement, and move each split-off requirement to directly follow its origin. Gate: `openspec validate --specs --strict` reports exactly the three Purpose warnings and nothing else.
- [x] 2.2 Replace the three placeholder `## Purpose` sections. Gate: `openspec validate --specs --strict` exits 0 and prints no warning.
- [x] 2.3 Prove the wording is unchanged, per spec: the multiset of words over all requirement texts equals the pre-change multiset apart from the declared edits; every changed requirement equals its intended text character for character, whitespace aside; every requirement the change does not touch is identical before and after; every pre-change scenario block appears exactly once, byte for byte, and the only added block is the declared scenario. Gate: the comparison passes for all five specs, and each of the seven deliberate corruptions listed in `design.md` is rejected.
- [x] 3.1 Cargo gates on the commit: `cargo fmt --all`; `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `cargo test --workspace`; `cargo test --workspace --features cryptile-vaultwarden/fidoh`; `cargo test --workspace --features cryptile-vaultwarden/webauthn,fidoh`. Gate: every rc 0, 946 tests passed and 0 failed across the three test legs, as on the commit before this change.
- [x] 3.2 Commit with a conventional subject. Push and the CI watch are landing steps outside this change.
