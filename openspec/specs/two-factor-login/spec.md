# two-factor-login Specification

## Purpose

Defines second-factor login against Vaultwarden: the backend detects the
identity endpoint's two-factor challenge as a typed error, completes the
password grant with an authenticator or email code, and answers the WebAuthn
(provider 7) challenge with a CTAP2 hardware ceremony through the fidoh
library (the `webauthn-authenticator-rs` path remains as a legacy escape
hatch). It also fixes what surrounds those paths: the CLI flag surface that
selects and supplies the factor, the dependency licensing, the ceremony
budget and error mapping, the user-verification posture handling, and the
exec-safe default build.

## Requirements

### Requirement: Two-factor challenge detection

The vaultwarden backend SHALL detect the identity endpoint's two-factor
rejection (HTTP 400, `invalid_grant`, error description `"Two factor
required."`, with offered providers in both the `TwoFactorProviders` array
and `TwoFactorProviders2` map spellings and either key casing) and surface
it to the CLI as a typed `TwoFactorRequired { providers }` error carrying
the decoded provider kinds, never as a generic AUTH failure.

#### Scenario: challenge surfaces typed

- WHEN the password grant is rejected with the two-factor challenge body
- THEN the provider returns `TwoFactorRequired` listing the offered
  providers as core-level tags (totp, email, webauthn, unknown(n))
- AND no retry is attempted by the provider

#### Scenario: unknown provider id decodes safely

- WHEN the challenge body lists a provider id outside the supported set
- THEN the provider decodes it as `unknown(n)` and login fails with a
  remediation hint listing what the CLI supports, without panicking or
  failing to parse the body

#### Scenario: no second factor configured

- WHEN the account has no 2FA enabled and the password grant succeeds
- THEN login completes exactly as before this change, with no new request
  fields sent

### Requirement: Code-based second factor resubmission

The backend SHALL complete login by resubmitting the password grant with
`twoFactorToken` set to the operator-supplied code and `twoFactorProvider`
set to the matching numeric provider id (0 authenticator, 1 email), exactly
once per login attempt, mapping failure to the existing AUTH error class.

#### Scenario: resubmit succeeds

- WHEN `LoginParams` carries a second factor and the resubmitted grant is
  accepted
- THEN the session is sealed with access/refresh tokens and the user key
  exactly as a plain password login

#### Scenario: wrong code fails typed

- WHEN the resubmitted code is rejected
- THEN login fails with the AUTH-class error and exit code 3 and a
  remediation hint naming `--2fa-provider`, `--2fa-code`, and `--2fa-env`
- AND no further resubmission is attempted

### Requirement: WebAuthn second factor via CTAP2 hardware

When built with the `webauthn` cargo feature, the backend SHALL answer a
provider-7 challenge by parsing `challenge` and `allowCredentials` from
the providers2 map entry, deriving RP ID and origin from the configured
server base URL, assembling clientDataJSON per W3C WebAuthn L3,
obtaining a CTAP2 assertion over USB or NFC from a hardware
authenticator (never a software passkey), and submitting the assertion
JSON as `twoFactorToken` with `twoFactorProvider=7`.

#### Scenario: challenge decodes

- WHEN a provider-7 challenge carries `challenge` and `allowCredentials`
- THEN the webauthn module decodes both, derives RP ID and origin from the
  configured server base URL, and assembles clientDataJSON matching the
  W3C WebAuthn L3 shape captured in the pre-implementation fixture

#### Scenario: malformed challenge fails typed

- WHEN the provider-7 map entry lacks `challenge` or `allowCredentials`
- THEN login fails with the AUTH-class error and a remediation hint,
  without panicking

### Requirement: Webauthn feature is off by default

The feature SHALL be off by default and the crate SHALL build and test
identically with and without it; device I/O itself is exercised only by
the manual hardware runbook, not CI.

#### Scenario: feature-off build unaffected

- WHEN the crate builds without the `webauthn` feature and the account
  offers only provider 7
- THEN the CLI fails with a remediation hint stating the build lacks
  hardware-key support, and all other login paths behave identically

### Requirement: WebAuthn ceremony completes inside one login call

Round-trip budget: a `login()` call carrying a webauthn second factor
MAY send the password grant bare (to obtain the live challenge) but
SHALL then run the ceremony and resubmit the assertion
**within that same call**. Net wire: exactly two token-endpoint calls
per successful webauthn login (bare grant → challenge, assertion
resubmit → session), all inside one `login()` invocation.

#### Scenario: webauthn resubmit completes inside one login call

- WHEN `login()` is called with a webauthn second factor and the bare
  password grant returns a provider-7 challenge
- THEN the provider runs the ceremony (or the test seam's stand-in),
  resubmits with `twoFactorProvider=7` and the assertion as
  `twoFactorToken`, and returns a sealed session
- AND the token endpoint sees exactly two calls: the first without 2FA
  fields, the second carrying provider 7 and the token
- AND no `TwoFactorRequired` is returned to the caller for that challenge

### Requirement: Primed webauthn challenge is never re-surfaced

The caller (CLI) has a single-resubmit budget and SHALL never see a
`TwoFactorRequired` for a webauthn challenge it already primed the
provider to answer.

#### Scenario: assertion rejected fails typed, not re-challenged

- WHEN the assertion resubmit is rejected with a fresh two-factor challenge
  (e.g. ceremony answered with the wrong credential or a stale challenge)
- THEN login fails with the typed AUTH error identifying the webauthn
  provider leg
- AND no further resubmission is attempted

### Requirement: CLI second-factor flag surface

The CLI SHALL provide `login --2fa-provider totp|email|webauthn`,
`--2fa-code CODE`, and `--2fa-env VAR` such that: an interactive TTY is
prompted for the code; a non-TTY context with no resolution path fails
with exit 3 and a remediation hint naming the flags; selection of
`webauthn` requires no code flag; and the provider choice falls back to
the preference order webauthn → totp → email when unspecified and
offered.

#### Scenario: interactive prompt

- WHEN a challenge arrives during interactive `cryptile login` with no
  flags
- THEN the CLI prompts for the code on the TTY, resubmits once, and
  either seals a session or fails with the typed AUTH error

#### Scenario: non-TTY without resolution

- WHEN a challenge arrives in a non-TTY context with neither
  `--2fa-code` nor `--2fa-env`, and no offered provider is a
  code-carrying factor the build can answer
- THEN the CLI exits 3 with a remediation hint naming the flags
- AND no network resubmission occurs

#### Scenario: machine path

- WHEN `--2fa-env TOTP_CODE` is set and the var holds a valid code
- THEN login completes without any TTY prompt

#### Scenario: provider selection

- WHEN multiple providers are offered and `--2fa-provider` is absent
- THEN the CLI selects webauthn over totp over email when the linked
  backend answers each

### Requirement: WebAuthn answerability is probed, not named

Whether an offered `webauthn` tag is answerable SHALL be decided by
asking the linked backend (a backend-neutral capability probe on the
`Provider` trait), never by the CLI naming a backend feature matrix or
backend concrete type; a build linked to a backend with no CTAP2 support
keeps the skip-and-remediate behavior for hardware offers.

#### Scenario: answerability is probed, not named

- WHEN the resolver evaluates an offered `webauthn` tag in any build
  (default fidoh, legacy webauthn, or neither backend)
- THEN the decision comes from the backend capability probe and the
  CLI source names no backend feature or type in that decision

### Requirement: Hardware answer path carries no code source

The hardware answer path SHALL carry no code source: when the probe
answers yes, the CLI produces the webauthn second factor without
consulting `--2fa-code`, `--2fa-env`, or the tty.

#### Scenario: hardware answer consults no code source

- WHEN the capability probe answers yes for an offered `webauthn` tag
- THEN the CLI produces the webauthn second factor without consulting
  `--2fa-code`, `--2fa-env`, or the tty

### Requirement: Live two-factor proof stage

The live integration harness SHALL provide a stage that enables
authenticator 2FA on the provisioned service account through the public API
(pyotp-generated seed, never printed beyond length+sha12), proves
`login --2fa-env` end-to-end against the live server, restores the fixture
by disabling 2FA and re-proving plain login, and degrades to a noticed
skip (`SKIP_2FA_LIVE=1`, or server-side rejection of harness enablement)
rather than failing or fabricating a pass.

#### Scenario: live 2FA login

- WHEN the stage runs against the live provisioned Vaultwarden
- THEN `cryptile login --2fa-env` seals a session whose get/export results
  match the plain-login fixture
- AND teardown disables 2FA and plain login works again

#### Scenario: skip path

- WHEN `SKIP_2FA_LIVE=1` is set or the server rejects harness enablement
- THEN the stage logs a notice and overall pass/fail is unaffected

### Requirement: Licensing for CTAP2 dependency

The workspace SHALL keep the CTAP2 client dependency
(`webauthn-authenticator-rs`, MPL-2.0) gated behind the `webauthn` cargo
feature (the legacy escape hatch after default-fidoh-backend), pin its
version exactly per the 0.x dependency policy, and keep the MPL-2.0
allowance with rationale in `deny.toml`, such that
`cargo deny check licenses` passes with the feature enabled.

#### Scenario: featured build license-checked

- WHEN the webauthn feature is enabled and `cargo deny check licenses`
  runs
- THEN the check passes with the recorded MPL-2.0 clarification

### Requirement: Default builds pull no MPL-2.0 code

The default CLI build SHALL pull the fidoh stack (Apache-2.0, already
allow-listed from add-fidoh-ceremony-provider) and no MPL-2.0 code; the
default vaultwarden-library build SHALL pull neither CTAP2 stack.

#### Scenario: default build unchanged

- WHEN the vaultwarden crate builds with its own default features
- THEN no MPL-2.0 code is compiled in and the license manifest is
  unchanged from before this change

### Requirement: fidoh-backed WebAuthn ceremony provider

When built with the `fidoh` cargo feature — now the CLI binary's default
— the vaultwarden backend SHALL serve the provider-7 CTAP2 ceremony
through the fidoh library (getAssertion-only v1) instead of
`webauthn-authenticator-rs`.

#### Scenario: parity against the default path at the ceremony seam

- WHEN the wiremock e2e suite runs the same provider-7 challenge
  through the legacy path and the fidoh path (each standing in for the
  ceremony at the `with_assertion_hook` debug-only seam)
- THEN both paths emit the same exact two form fields
  (`twoFactorProvider=7`, `twoFactorToken`) on the assertion resubmit,
  with the token-endpoint call count pinned at exactly two inside one
  `login()` and no `TwoFactorRequired` surfaced to the caller

#### Scenario: default build is the fidoh build

- WHEN the CLI binary is built with plain `cargo build` /
  `cargo install` (no feature flags)
- THEN the fidoh path is compiled in and answers provider-7
  challenges, per the capability probe
- AND a non-hardware login (no challenge, or code-based factors) is
  wire- and exit-code-identical to the pre-flip default build

### Requirement: Division of labor between cryptile and fidoh

cryptile SHALL retain only provider-7 challenge decoding, RP ID/origin
derivation, clientDataJSON assembly, and VW wire-shape assembly of the
assertion token, handing fidoh a clientDataHash and receiving typed
results; device selection, transport handling, keepalives, and touch
semantics SHALL live inside fidoh. The no-soft-token policy carries
over: the product feature enables hardware transports only, never
fidoh's soft-token transport.

#### Scenario: fidoh feature serves provider-7 with identical wire shape

- WHEN the crate is built with `--features fidoh` and `login()` is
  called with a webauthn second factor against a provider-7 challenge
- THEN the assertion resubmit carries exactly `twoFactorProvider=7`
  and `twoFactorToken` in the same web-vault connector token-JSON form
  the default path produces (per the CAPTURES.md / gauntlet wire
  contract)
- AND the challenge decode, origin derivation, and clientDataJSON are
  byte-identical to the legacy path's

### Requirement: fidoh feature matrix and legacy escape hatch

The feature SHALL be self-sufficient (buildable with or without the
legacy `webauthn` feature) and, when both are enabled, the fidoh path
SHALL be authoritative. The legacy `webauthn` feature and
`webauthn-authenticator-rs` path SHALL remain available as the escape
hatch (`--no-default-features --features webauthn` for the CLI binary),
byte-identical while fidoh is off, pending its named deletion follow-up.

#### Scenario: feature matrix builds

- WHEN the crate builds with `--features fidoh` alone, with
  `--features webauthn,fidoh`, and with default features
- THEN all three configurations compile and test green
- AND the vaultwarden library's default build still pulls no fidoh
  code (the library's own default features stay empty; only the CLI
  binary opts in by default)

#### Scenario: legacy escape hatch builds and stays byte-identical

- WHEN the CLI binary is built with
  `--no-default-features --features webauthn`
- THEN the legacy `webauthn-authenticator-rs` ceremony is the provider-7
  path, byte-identical to the pre-flip opt-in builds
- AND the CLI feature list still carries bare `fidoh` as a working
  passthrough (`--no-default-features --features fidoh`)

### Requirement: CLI never names fidoh

The CLI SHALL never name fidoh or backend concrete types — fidoh rides
inside cryptile-vaultwarden only, and the CLI learns CTAP2 answerability
only through the backend-neutral capability probe.

#### Scenario: CLI never names fidoh

- WHEN the workspace builds with the `fidoh` feature enabled
- THEN `crates/cli` contains no reference to fidoh or any backend
  concrete type and resolves webauthn logins through the object-safe
  `Provider` trait exactly as before

### Requirement: fidoh PIN provider threading

With fidoh beta.1 (add-client-pin), the provider SHALL accept an
optional PIN provider (`fidoh_core::pin::PinProviderHandle`) on the
assertion entry point and thread it into the ceremony input; the
vaultwarden library itself SHALL NOT perform I/O to obtain a PIN. A
default-CLI (fidoh) build changes none of this: the CLI supplies the PIN
source from the tty when interactive, `None` when headless — exactly as
the opt-in builds already did.

#### Scenario: provider threads into the ceremony input

- WHEN the fidoh path builds the beta.1 `GetAssertionExchange`
- THEN the optional PIN provider field carries the caller-supplied
  handle (or `None`), and the raw pinUvAuth fields stay `None`
  (acquisition is fidoh's job; protocol preference order is the
  authenticator's)

### Requirement: PIN provider invocation and failure

The provider SHALL be invoked only when the ceremony's clientPIN
acquisition demands it (server-requested verification with a PIN-set
key); flows that never acquire a PIN (`Discouraged` posture, PIN-less
keys) SHALL NOT invoke it. When no provider is supplied and acquisition
is demanded, the ceremony SHALL fail typed (`PinRequired`) rather than
degrade to an unverified assertion.

#### Scenario: provider is lazy

- WHEN the server's challenge says `discouraged`, or the plugged key
  advertises no PIN capability
- THEN the provider closure is never invoked and no prompt appears

#### Scenario: no provider and PIN demanded fails typed

- WHEN clientPIN acquisition is demanded and no provider is wired
  (headless run on the default-CLI build)
- THEN login fails with the AUTH-class error and a remediation hint
  naming `PinRequired` (set a key PIN, or run interactively)

### Requirement: fidoh ceremony budget and hang-freedom

Every fidoh ceremony invocation SHALL carry an explicit, finite budget
(fidoh's single ceremony Deadline) handed in by the cryptile side; the
provider SHALL NOT wrap the ceremony in an indefinite wait. The
unbounded-keepalive hang class of the replaced dependency SHALL be a
spec violation of the fidoh path: there is no code path in which the
ceremony waits without bound.

#### Scenario: budget consumes, not extends

- WHEN the ceremony spans multiple fidoh hops (device selection,
  keepalives, touch wait)
- THEN the hops consume the single handed-in budget's remainder
- AND no hop may wait longer than the budget that remains, so total
  ceremony time is bounded by the cryptile-supplied budget

#### Scenario: successful ceremony unaffected

- WHEN the device completes the assertion well within the budget
- THEN the ceremony behaves identically to an unbudgeted one and the
  assertion is submitted as normal

### Requirement: Wedged device fails within the ceremony budget

A device that wedges — never answers, never completes touch — SHALL
exhaust the budget and surface as a typed error within that budget,
never as an indefinite hang.

#### Scenario: wedged device fails typed within budget

- WHEN a ceremony starts against a device that never completes (no
  touch, no response) and the ceremony budget elapses
- THEN the fidoh path returns a typed timeout error mapped to the
  transport class (exit 4) with a remediation hint naming the budget
- AND the call returns within a bounded interval, never hanging the CLI

### Requirement: fidoh ceremony error mapping

Fidoh ceremony outcomes SHALL map onto cryptile's exit-code classes:
user decline / user-presence rejection / wrong-credential mismatch and
cryptile-side challenge-decode failures map to the AUTH class (exit 3);
no device found, transport open/enumeration/I-O failure, and ceremony
budget expiry map to the TRANSPORT class (exit 4); internal assembly
failure and ceremony-thread panic map to the SERVER class (exit 4); a
successful assertion maps to exit 0.

#### Scenario: user decline maps to auth

- WHEN the fidoh ceremony returns a user-decline outcome (touch refused,
  UP rejected, or the credential in the allowList does not match the
  plugged key)
- THEN login fails with the AUTH-class error (exit 3) and a remediation
  hint naming the expected credential

#### Scenario: device and timeout failures map to transport

- WHEN the fidoh ceremony returns no-device-found, a transport I/O
  error, or budget expiry
- THEN login fails with the TRANSPORT-class error (exit 4) and a
  remediation hint distinguishing missing key from dead key where the
  typed outcome allows

#### Scenario: internal failure maps to server

- WHEN the ceremony thread panics or the assertion blob fails VW
  wire-shape assembly after a successful CTAP2 result
- THEN login fails with the SERVER-class error (exit 4) — never AUTH,
  since credentials and device state were not at fault

### Requirement: Scope of the fidoh error mapping

The mapping SHALL be total over fidoh's typed ceremony errors — no fidoh
error surfaces as an unclassified string without an exit-code class. The
server's rejection of the assertion resubmit remains AUTH class per the
existing resubmission requirement, unchanged by this mapping.

#### Scenario: mapping is total

- WHEN any fidoh typed ceremony error variant reaches the provider
- THEN the provider maps it to exactly one exit-code class per the
  mapping above, with no variant falling through to an unclassified
  error

### Requirement: PIN outcome mapping

With fidoh beta.1's clientPIN work, user-side PIN outcomes SHALL map to
the AUTH class with remediation hints: `PinRequired`, `PinNotSet`,
`PinTooLong`, `IncorrectPin` with a spent retry counter, `PinBlocked`,
and `PinAuthBlocked`. `PinProviderFailed` (caller-side I/O failure, not
a user-authentication outcome) SHALL map to the TRANSPORT class.

#### Scenario: user-side PIN failures map to auth

- WHEN the ceremony returns `PinRequired`, `PinNotSet`, `PinTooLong`,
  a spent `IncorrectPin` retry counter, `PinBlocked`, or `PinAuthBlocked`
- THEN login fails with the AUTH-class error (exit 3) and the message
  names the specific condition (PIN not set / wrong PIN with remaining
  retries / retry counter exhausted / authenticator PIN locked)

#### Scenario: provider I-O failure maps to transport

- WHEN the ceremony returns `PinProviderFailed`
- THEN login fails with the TRANSPORT-class error (exit 4)

### Requirement: fidoh path honors the server-requested user verification posture

When built with the `fidoh` feature, the backend SHALL parse
`userVerification` from the provider-7 challenge entry (absent →
`discouraged`; accepted values `discouraged`, `preferred`, `required`,
matched case-insensitively) and carry it on the decoded challenge, and
the fidoh getAssertion exchange SHALL map `discouraged` to
`UvPolicy::Discouraged` and `preferred`/ `required` to
`UvPolicy::Preferred`.

#### Scenario: challenge posture decodes

- WHEN a provider-7 challenge carries
  `"userVerification": "preferred"` (or `"required"`)
- THEN the decoded challenge carries the Preferred posture and the fidoh
  exchange requests it
- WHEN the entry carries no `userVerification`
- THEN the decoded challenge carries Discouraged exactly as before this
  requirement

#### Scenario: discouraged posture keeps wire parity

- WHEN the provider-7 challenge says `"userVerification": "discouraged"`
- THEN the fidoh exchange uses `UvPolicy::Discouraged` and the assertion
  resubmit wire shape is unchanged (the parity e2e stays green)

### Requirement: Allowed posture degradation and unchanged legacy path

Fidoh MAY degrade `Preferred` to the `Discouraged` wire shape when the
device's getInfo probe advertises no `uv` capability, per fidoh's own
degradation contract. The legacy path SHALL keep its current hardcoded
posture unchanged. No PIN acquisition SHALL be wired by this requirement
— `Preferred` with a verifier key is fidoh's graceful degradation
contract, with the full clientPIN flow arriving in a later fidoh
revision.

#### Scenario: legacy path byte-identical

- WHEN any provider-7 challenge is answered on the default (`webauthn`
  feature) path
- THEN the request options carry the same hardcoded
  `"userVerification": "discouraged"` as before this requirement

### Requirement: Exec-safe default build (no pcsclite link)

The default CLI build SHALL NOT link `libpcsclite`: its ELF SHALL carry
no pcsclite `DT_NEEDED` entry, so it execs and operates on hosts without
pcsclite, failing typed (exit codes 3/4/5) instead of the loader's 127.
CCID/NFC support SHALL remain available through the opt-in `fidoh-pcsc`
feature, whose flavor is behavior-identical to the pre-decoupling
default.

#### Scenario: exec-compat default binary

- **WHEN** the workspace is built with default features and `ldd` is
  applied to the produced CLI binary
- **THEN** no `libpcsclite` entry appears in its NEEDED list
- **AND** the binary executes successfully on a host without pcsclite

#### Scenario: packager flavor unchanged

- **WHEN** the CLI is built with `--features fidoh-pcsc` on a host with
  pcsclite dev headers
- **THEN** the build succeeds and the binary links pcsclite with CCID/NFC
  transport enabled, behavior-identical to the pre-decoupling default

#### Scenario: exec-compat-pcsc-diagnostic

- **WHEN** a default (no-binding) build runs a CTAP2 ceremony and no USB
  HID key is attached
- **THEN** the discovery diagnostics name the pcsc transport unavailable
  by its own cause (not linked into this build) alongside the HID
  result
- **AND** the exit is the typed transport error (exit 4), never a
  missing-library abort
