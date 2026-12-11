# Proposal: strict-spec-validation

## Why

`openspec validate <spec> --strict` fails for four of the five compiled specs,
with twelve findings: nine requirement texts longer than 500 characters and
three `## Purpose` sections that still hold the placeholder sentence
`openspec archive` writes. Every finding is a WARNING, which non-strict
validation tolerates, so they accumulated unnoticed. Until they are gone,
strict validation cannot gate a landing or CI.

## What Changes

- Spec text only. No code, flag, exit code, output or dependency changes.
- Nine over-long requirements become 26 requirements. Each new requirement is
  assembled from consecutive sentences of its origin, word for word, and every
  existing scenario ends up unchanged under the requirement that states the
  behavior it tests:
  - `foundation`: Sealed sync cache (2 requirements)
  - `cipher-field-mapping`: Sync payload tolerates null collections and fields
    (2)
  - `two-factor-login`: WebAuthn second factor via CTAP2 hardware (4), CLI
    second-factor flag surface (3), Licensing for CTAP2 dependency (2),
    fidoh-backed WebAuthn ceremony provider (6), fidoh ceremony budget and
    hang-freedom (2), fidoh ceremony error mapping (3), fidoh path honors the
    server-requested user verification posture (2)
- The three placeholder Purpose sections (`two-factor-login`,
  `cipher-field-mapping`, `cipher-key-unwrap`) are replaced by a statement of
  what each capability is for. A delta cannot carry that edit for a capability
  that already exists, so those three sections are edited in the main specs
  directly, as the validator instructs.
- Three edits are not word-for-word moves, and they are the only new text in
  any requirement:
  1. The first sentence of `fidoh-backed WebAuthn ceremony provider` is itself
     longer than 500 characters, so it is cut at its colon and the colon
     becomes a period.
  2. `Members that are absent keep the existing empty default` becomes its own
     requirement, and a requirement of its own needs an RFC 2119 keyword, so
     it gains `SHALL`: "Members that are absent SHALL keep the existing empty
     default."
  3. `Hardware answer path carries no code source` has no scenario of its own
     among the five its origin carried, so it gains one scenario that restates
     its own sentence as WHEN/THEN.

## Non-goals

- No requirement is reworded beyond the three edits above, and none is
  weakened, strengthened, renamed or removed. No existing scenario text
  changes.
- Archived changes with unticked tasks (`openspec validate --archived`) are
  history records and are left as they are.
- CI is not wired to strict validation here; this change only makes that
  possible.
