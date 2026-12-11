# foundation — Spec Delta

## MODIFIED Requirements

### Requirement: Non-interactive keyring passphrase

The CLI SHALL support `--passphrase-env VAR` on `get`, `list`, `export`,
`login`, `run` and `agent` to read the keyring passphrase from an environment
variable for non-TTY contexts, and SHALL fail with a remediation hint when
neither that flag nor a TTY is available, never reading stdin blindly. The
live integration harness SHALL exercise this env-var path end-to-end against a
live Vaultwarden.

#### Scenario: agent bootstrap

- **WHEN** `--passphrase-env CRYPTILE_PASSPHRASE` is given and the var is set
- **THEN** the keyring unseals without any TTY prompt

#### Scenario: no passphrase path

- **WHEN** no `--passphrase-env` is given and stdin is not a TTY
- **THEN** the command fails with a remediation hint and nonzero exit

#### Scenario: live proof of the env-var path

- **WHEN** the live integration harness runs `export --passphrase-env` against a
  live Vaultwarden
- **THEN** the unseal succeeds using only the environment variable
