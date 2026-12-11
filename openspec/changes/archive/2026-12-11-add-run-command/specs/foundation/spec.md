## MODIFIED Requirements

### Requirement: Structural redaction

The system SHALL redact secret values in all log output, debug formatting,
and error messages. Secret values SHALL carry no `Display` implementation;
their `Debug` output SHALL show a placeholder. Raw values SHALL leave the
process only at explicit output boundaries: the stdout output boundary of
`get` and `export`, and, for `run`, the child process environment assembled
at the `Command::env` call. There SHALL be no flag or configuration that
weakens these boundaries.

#### Scenario: redaction by default

- WHEN a `SecretValue` is formatted via Debug or Display in a non-TTY context
- THEN the output shows a placeholder, not the underlying value

#### Scenario: no display path

- WHEN library code outside the CLI stdout boundary attempts to print a
  secret value
- THEN no such code path compiles, because the value type exposes no
  Display and requires an explicit expose call

#### Scenario: run egress only through the child environment

- WHEN `run` starts a program with resolved references
- THEN their values leave the process only through the child environment,
  never through a log, note or error message

### Requirement: Non-interactive keyring passphrase

The CLI SHALL support `--passphrase-env VAR` on `get`, `list`, `export`,
`login` and `run` to read the keyring passphrase from an environment variable
for non-TTY contexts, and SHALL fail with a remediation hint when neither
that flag nor a TTY is available, never reading stdin blindly. The live
integration harness SHALL exercise this env-var path end-to-end against a
live Vaultwarden.

#### Scenario: agent bootstrap

- WHEN `--passphrase-env CRYPTILE_PASSPHRASE` is given and the var is set
- THEN the keyring unseals without any TTY prompt

#### Scenario: no passphrase path

- WHEN no `--passphrase-env` is given and stdin is not a TTY
- THEN the command fails with a remediation hint and nonzero exit

#### Scenario: live proof of the env-var path

- WHEN the live integration harness runs `export --passphrase-env` against a
  live Vaultwarden
- THEN the unseal succeeds using only the environment variable
