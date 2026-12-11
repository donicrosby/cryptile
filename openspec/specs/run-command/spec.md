# run-command Specification

## Purpose

`cryptile run` injects resolved secrets into a child process's environment: it reads env files (explicit or auto-discovered `./.env`) and the inherited environment, replaces whole-value secret references with the values they name, and starts the user's program with the result — applications consume credentials as ordinary environment variables, without plaintext `.env` files or per-secret `get` pipelines. It adds one explicit egress boundary to the CLI's redaction contract: the child environment assembled at `Command::env`, where resolved values exist as `SecretString` until that point and the bootstrap passphrase variable never arrives.

## Requirements

### Requirement: Run command shape

The CLI SHALL provide `cryptile run [flags] -- <program> [args...]`, executing the program directly without an implicit shell. `--` SHALL end cryptile's own arguments; everything after it SHALL pass to the program verbatim, hyphens included. An empty program SHALL be a usage error.

#### Scenario: program and arguments pass through verbatim
- **WHEN** `run -- sh -c 'printf "%s|" "$@"' sh --flag -x` runs
- **THEN** the child receives exactly `--flag -x` as arguments and stdout is `--flag|-x|`
- **AND** proved by run_program_args_passthrough

#### Scenario: missing separator is a usage error
- **WHEN** `run` is invoked with a program argument but no `--`
- **THEN** cryptile exits 2 before loading any env file or touching state
- **AND** proved by run_without_double_dash_is_usage_error

#### Scenario: empty program is a usage error
- **WHEN** `run --` carries no program after the separator
- **THEN** cryptile exits 2
- **AND** proved by run_empty_program_is_usage_error

#### Scenario: shell semantics are explicit
- **WHEN** the user wants a shell string
- **THEN** `run -- sh -c '<string>'` is the way to get one
- **AND** proved by run_child_exit_code_propagates

#### Scenario: no shell flag
- **WHEN** `run` is given `--shell` before `--`
- **THEN** cryptile exits 2 as an unknown argument
- **AND** proved by run_shell_flag_is_usage_error

### Requirement: Env file selection flags

`run` SHALL accept a repeatable `--env-file FILE`, applied in command-line order, and `--no-env-file`, which disables env-file loading. The two flags SHALL be mutually exclusive. With neither flag, discovery applies.

#### Scenario: explicit file loads
- **WHEN** `--env-file` names a readable file
- **THEN** its variables reach the child environment
- **AND** proved by run_explicit_env_file_loaded

#### Scenario: later file wins
- **WHEN** two `--env-file` flags define the same key
- **THEN** the later file's value reaches the child
- **AND** proved by run_multiple_env_files_later_wins

#### Scenario: mutually exclusive flags
- **WHEN** both `--env-file` and `--no-env-file` are given
- **THEN** cryptile exits 2 before any file is read
- **AND** proved by run_env_file_flags_mutually_exclusive

#### Scenario: no-env-file disables discovery
- **WHEN** `--no-env-file` is given and `./.env` exists
- **THEN** nothing loads from it and no discovery announcement prints
- **AND** proved by run_no_env_file_disables_discovery

### Requirement: Env file discovery

With no `--env-file` and no `--no-env-file`, `run` SHALL load `./.env` in the current directory and announce it on stderr exactly as `run: loaded ./.env (auto-discovered)`. An absent `./.env` SHALL load nothing, silently. An explicitly named file that is missing or unreadable SHALL exit 2 naming the path, never a silent skip. A `./.env` that is a FIFO blocks at open until a writer appears.

#### Scenario: auto-discovered file loads and announces
- **WHEN** a readable `./.env` exists and no env-file flag is given
- **THEN** its variables reach the child and stderr contains `run: loaded ./.env (auto-discovered)`
- **AND** proved by run_auto_discovery_loads_dotenv

#### Scenario: absent file is silent
- **WHEN** no `./.env` exists and no env-file flag is given
- **THEN** nothing loads and no announcement prints
- **AND** proved by run_auto_discovery_absent_is_silent

#### Scenario: missing explicit file names the path
- **WHEN** an explicitly named env file is missing or unreadable
- **THEN** cryptile exits 2 naming the path, never a silent skip
- **AND** proved by run_missing_or_unreadable_explicit_file_is_exit_2

#### Scenario: auto-discovered unreadable file is rejected
- **WHEN** `./.env` exists but cannot be read, for example a directory named `.env`
- **THEN** cryptile exits 2 naming the path
- **AND** proved by run_auto_discovery_unreadable_dotenv_is_exit_2

### Requirement: Env file input limits

Every env file, explicit or auto-discovered, SHALL be read through a 1 MiB size cap whatever its type: more than 1 MiB SHALL exit 2 naming the path. The cap SHALL be enforced without seeking, so pipes and devices are bounded too. A path that cannot be read SHALL exit 2 naming the path, never a panic. Content SHALL be valid UTF-8 with no NUL byte; either violation SHALL exit 2 naming the path, and the line for a NUL.

#### Scenario: over-cap file rejected
- **WHEN** an env file holds more than 1 MiB
- **THEN** cryptile exits 2 naming the path
- **AND** proved by run_env_file_over_cap_is_exit_2

#### Scenario: device read is bounded and terminates
- **WHEN** `--env-file /dev/zero` is given
- **THEN** the read stops at the cap and cryptile exits 2 naming the path, terminating
- **AND** proved by run_env_file_dev_zero_is_exit_2_and_terminates

#### Scenario: exactly-cap file parsed
- **WHEN** an env file holds exactly 1 MiB of valid content
- **THEN** it parses and its variables reach the child
- **AND** proved by run_env_file_exactly_cap_parsed

#### Scenario: FIFO parsed
- **WHEN** `--env-file` names a FIFO fed valid content
- **THEN** it is read like any other file and its variables reach the child
- **AND** proved by run_env_file_fifo_parsed

#### Scenario: FIFO over cap
- **WHEN** more than 1 MiB is fed through a FIFO
- **THEN** cryptile exits 2 naming the path and terminates
- **AND** proved by run_env_file_fifo_over_cap_is_exit_2

#### Scenario: dev/stdin parsed
- **WHEN** `--env-file /dev/stdin` is given and valid content is piped to cryptile's stdin
- **THEN** its variables reach the child
- **AND** proved by run_env_file_dev_stdin_parsed

#### Scenario: process substitution parsed
- **WHEN** a shell supplies `--env-file <(command)` output (process substitution)
- **THEN** it is read like any other file and its variables reach the child
- **AND** proved by run_env_file_process_substitution_parsed

#### Scenario: directory rejected on read
- **WHEN** `--env-file` names a directory
- **THEN** the read fails and cryptile exits 2 naming the path, never a panic
- **AND** proved by run_env_file_directory_is_exit_2

#### Scenario: symlink to a directory rejected on read
- **WHEN** `--env-file` names a symlink resolving to a directory
- **THEN** cryptile exits 2 naming the path
- **AND** proved by run_env_file_symlink_to_directory_is_exit_2

#### Scenario: invalid UTF-8 rejected
- **WHEN** an env file's bytes are not valid UTF-8
- **THEN** cryptile exits 2 naming the path
- **AND** proved by run_env_file_invalid_utf8_is_exit_2

#### Scenario: NUL rejected with line number
- **WHEN** an env file contains a NUL byte
- **THEN** cryptile exits 2 naming the path and the line holding the NUL
- **AND** proved by run_env_file_nul_is_exit_2

### Requirement: Env file output cap

Each env file's yield SHALL be bounded: the byte lengths of the keys and expanded values it defines, summed while it is parsed, SHALL NOT exceed 1 MiB (1,048,576 bytes). Past it `run` SHALL exit 2 naming the path and the line that crossed it, before the expanded value is built. Each file is bounded on its own; inherited variables are not counted.

#### Scenario: expanded output over the cap is exit 2
- **WHEN** an env file under the read cap defines variables whose keys and expanded values sum to more than 1 MiB (one large value referenced by many lines)
- **THEN** cryptile exits 2 naming the path and the line that crossed the cap, the message carries no value, and the program never starts
- **AND** proved by run_env_file_output_over_cap_is_exit_2

#### Scenario: expanded output at the cap is accepted
- **WHEN** the sum equals the cap exactly
- **THEN** the file loads and run proceeds
- **AND** proved by run_env_file_output_at_cap_ok

#### Scenario: each file bounded on its own
- **WHEN** two explicit env files each yield at most 1 MiB
- **THEN** both load although together they exceed 1 MiB
- **AND** proved by run_env_file_output_cap_is_per_file

### Requirement: Env file grammar

The parser SHALL read `KEY=VALUE` statements, KEY matching `[A-Za-z_][A-Za-z0-9_]*` and case-sensitive, with an optional leading `export `. A VALUE SHALL be a concatenation of unquoted, double-quoted and single-quoted segments. A malformed line, invalid key or unterminated quote SHALL exit 2 naming the file and line.

#### Scenario: basic statement
- **WHEN** a line is `KEY=VALUE`
- **THEN** the variable KEY holds VALUE
- **AND** proved by parses_key_value

#### Scenario: whitespace around equals trimmed
- **WHEN** a line is `KEY = VALUE`
- **THEN** it parses as KEY=VALUE with the unquoted value trimmed
- **AND** proved by trims_unquoted_whitespace

#### Scenario: blank lines skipped
- **WHEN** a line is empty or whitespace-only
- **THEN** it is skipped
- **AND** proved by skips_blank_lines

#### Scenario: full-line comments
- **WHEN** the first non-whitespace character of a line is `#`
- **THEN** the line is skipped
- **AND** proved by skips_full_line_comments

#### Scenario: inline comments
- **WHEN** an unquoted value is followed by whitespace and `#`
- **THEN** the value ends before that whitespace and the rest of the line is ignored
- **AND** proved by strips_inline_comments

#### Scenario: hash without preceding whitespace kept
- **WHEN** `#` appears in an unquoted value with no preceding whitespace
- **THEN** it is literal content
- **AND** proved by keeps_hash_without_preceding_whitespace

#### Scenario: export prefix accepted
- **WHEN** a line begins `export KEY=VALUE`
- **THEN** it parses as KEY=VALUE
- **AND** proved by accepts_export_prefix

#### Scenario: invalid keys and lines rejected
- **WHEN** a key breaks the name grammar or a non-comment line has no `=`
- **THEN** the parse fails naming the file and line, and `run` exits 2
- **AND** proved by rejects_invalid_key_names

#### Scenario: surrounding quotes stripped
- **WHEN** a value is wholly double- or single-quoted
- **THEN** the outer quotes do not appear in the value
- **AND** proved by strips_surrounding_quotes

#### Scenario: quoted whitespace preserved
- **WHEN** a quoted value carries leading or trailing whitespace inside the quotes
- **THEN** the whitespace is kept
- **AND** proved by preserves_quoted_whitespace

#### Scenario: segments concatenate
- **WHEN** unquoted and quoted segments are adjacent in one value
- **THEN** their contents concatenate in order
- **AND** proved by concatenates_segments

#### Scenario: inner quotes kept literally
- **WHEN** quotes appear inside a value of the other kind, or unquoted
- **THEN** they are literal content
- **AND** proved by double_quoted_keeps_inner_quotes

#### Scenario: empty value
- **WHEN** a line is `KEY=`
- **THEN** KEY holds the empty string
- **AND** proved by empty_value_is_empty_string

#### Scenario: duplicate key last wins
- **WHEN** one file defines the same KEY twice
- **THEN** the last definition wins
- **AND** proved by duplicate_key_last_wins

#### Scenario: multi-line double-quoted value
- **WHEN** a double-quoted segment spans lines
- **THEN** the newlines are kept in the value
- **AND** proved by multiline_double_quoted_value

#### Scenario: multi-line single-quoted value
- **WHEN** a single-quoted segment spans lines
- **THEN** the newlines are kept in the value
- **AND** proved by multiline_single_quoted_value

#### Scenario: single-quoted values fully literal
- **WHEN** a single-quoted segment contains backslashes or `$NAME`
- **THEN** both stay literal — no escapes, no interpolation
- **AND** proved by single_quoted_is_fully_literal

#### Scenario: escapes in unquoted values
- **WHEN** an unquoted value contains `\n \r \t \\ \$ \" \'`
- **THEN** each becomes its control character or literal, and any other `\x` becomes `x`
- **AND** proved by unquoted_escapes

#### Scenario: escapes in double-quoted values
- **WHEN** a double-quoted value contains `\n \r \t \\ \$ \" \'`
- **THEN** each becomes its control character or literal, and any other `\x` becomes `x`
- **AND** proved by double_quoted_escapes

#### Scenario: unterminated quote rejected
- **WHEN** a quoted segment never closes
- **THEN** the parse fails naming the file and the line where the quote opened, and `run` exits 2
- **AND** proved by unterminated_quote_is_error

#### Scenario: BOM skipped
- **WHEN** the file starts with a UTF-8 BOM
- **THEN** it is skipped before parsing
- **AND** proved by bom_skipped

#### Scenario: CRLF accepted
- **WHEN** line endings are CRLF
- **THEN** parsing matches the LF form, inside quoted values too
- **AND** proved by crlf_accepted

#### Scenario: case-sensitive keys
- **WHEN** a file defines `FOO` and `Foo`
- **THEN** they are distinct variables
- **AND** proved by case_sensitive_names

#### Scenario: grammar errors surface as exit 2
- **WHEN** an env file holds a malformed line whose content holds a recognizable literal
- **THEN** `run` exits 2 with a message naming the file and line and the rule violated, and the message does not contain the literal
- **AND** proved by run_grammar_error_names_file_and_line

### Requirement: Env file interpolation

Unquoted and double-quoted segments SHALL interpolate `$NAME`/`${NAME}` (NAME `[A-Za-z_][A-Za-z0-9_]*`) against the merged view: inherited environment first, then file variables defined so far in file order. The variable named by `--passphrase-env` SHALL be excluded from that view, shell and file alike; interpolating it SHALL exit 2 naming file, line and key, and the program SHALL never start. Single-quoted segments SHALL NOT interpolate. Substitution SHALL use raw pre-resolution values only.

#### Scenario: dollar form
- **WHEN** an unquoted or double-quoted segment contains `$NAME` and NAME is defined
- **THEN** NAME's value is substituted
- **AND** proved by interpolates_dollar_name

#### Scenario: braced form
- **WHEN** a segment contains `${NAME}` and NAME is defined
- **THEN** NAME's value is substituted
- **AND** proved by interpolates_braced_name

#### Scenario: shell-first lookup
- **WHEN** a key exists in both the inherited environment and the file variables
- **THEN** interpolation uses the inherited value
- **AND** proved by interpolation_sees_shell_first

#### Scenario: earlier definitions visible
- **WHEN** a value references a variable defined earlier in the same file or in an earlier file
- **THEN** that variable's value is substituted
- **AND** proved by interpolation_sees_earlier_file_vars

#### Scenario: undefined name is empty
- **WHEN** NAME is undefined
- **THEN** the substitution is the empty string
- **AND** proved by undefined_name_is_empty

#### Scenario: forward reference is empty
- **WHEN** a value interpolates a name that only a later line defines
- **THEN** the substitution is the empty string
- **AND** proved by forward_reference_is_empty

#### Scenario: dollar without a name stays literal
- **WHEN** `$` is not followed by a name start
- **THEN** the `$` stays literal
- **AND** proved by dollar_without_name_is_literal

#### Scenario: unterminated brace stays literal
- **WHEN** `${` is not followed by NAME and `}`
- **THEN** the text stays literal
- **AND** proved by unterminated_brace_is_literal

#### Scenario: escaped dollar stays literal
- **WHEN** `\$` precedes a name
- **THEN** the `$` is literal and no interpolation happens
- **AND** proved by escaped_dollar_is_literal

#### Scenario: no interpolation in single quotes
- **WHEN** a single-quoted segment contains `$NAME` or `${NAME}`
- **THEN** the text stays literal
- **AND** proved by no_interpolation_in_single_quotes

#### Scenario: default syntax unsupported
- **WHEN** a value contains `${VAR:-default}`
- **THEN** it stays literal — no default-value expansion
- **AND** proved by default_syntax_stays_literal

#### Scenario: raw values only
- **WHEN** a variable holds a reference and a later value interpolates it
- **THEN** the substitution is the reference text, not the resolved secret
- **AND** proved by interpolation_uses_raw_values

#### Scenario: passphrase variable is not interpolatable
- **WHEN** an env file value interpolates the variable named by `--passphrase-env`
- **THEN** cryptile exits 2 naming the file, line and key, and the program never starts
- **AND** proved by run_passphrase_var_not_interpolatable

#### Scenario: interpolated whole-value reference resolves
- **WHEN** interpolation produces a value that is exactly a reference
- **THEN** it is classified and resolved like any whole-value reference
- **AND** proved by run_interpolated_whole_value_reference_resolved

### Requirement: Passphrase interpolation opt-in flag

`run` SHALL accept `--allow-passphrase-interpolation`, off by default. It lifts the default refusal: with it, the `--passphrase-env` variable SHALL be an ordinary interpolation source in any env file — explicit `--env-file` or auto-discovered `./.env` — in both inherit modes, joining the lookup view under `--no-inherit-env`. The variable SHALL still be removed from the child. Without `--passphrase-env` it SHALL have no effect and not be an error. Nothing extra SHALL print when exercised.

#### Scenario: opt-in permits interpolating the passphrase variable
- **WHEN** `--allow-passphrase-interpolation` and `--passphrase-env` are given and an env file value interpolates the named variable (the auto-discovered `./.env` holding `WRAP_PW=${CRYP...SE}`)
- **THEN** the real value is substituted and the child receives it under `WRAP_PW`; the process-environment value wins over a same-name file variable
- **AND** proved by run_allow_passphrase_interpolation_permits_reference

#### Scenario: opt-in resolves the named variable in minimal mode
- **WHEN** `--no-inherit-env` and `--allow-passphrase-interpolation` are given with `--passphrase-env` naming a set variable, and an env file value interpolates that variable
- **THEN** the substitution is the shell's value for the variable, not the empty string
- **AND** proved by run_allow_passphrase_interpolation_minimal_mode

#### Scenario: opt-in without passphrase-env is a no-op
- **WHEN** `--allow-passphrase-interpolation` is given without `--passphrase-env`
- **THEN** `run` proceeds and the flag has no effect; it is not an error
- **AND** proved by run_allow_passphrase_interpolation_without_passphrase_env_is_noop

#### Scenario: help warns about the opt-in
- **WHEN** `run --help` is printed
- **THEN** the `--allow-passphrase-interpolation` description states it hands the keyring passphrase to the program under another key and that any env file, `./.env` included, can do so while the flag is set
- **AND** proved by run_help_allow_passphrase_interpolation_warns

### Requirement: Environment precedence

For each key the child environment SHALL take the inherited shell value when the key exists in the inherited environment, otherwise the env-file value; among env files the later file wins. Precedence SHALL apply before reference classification, so a shadowed env-file value is parsed but never resolved. References SHALL resolve wherever they appear in the merged environment, shell included. This holds byte for byte for variables that are not valid UTF-8.

#### Scenario: shell value wins
- **WHEN** a key exists in both the inherited environment and an env file
- **THEN** the child receives the inherited value
- **AND** proved by run_shell_value_wins_over_file

#### Scenario: shadowed file reference never resolved
- **WHEN** the shell holds a literal for a key whose env-file value is a reference to a nonexistent item
- **THEN** the child receives the shell literal and run succeeds
- **AND** proved by run_shell_value_shadows_file_reference

#### Scenario: shell reference wins over file literal
- **WHEN** the inherited value is a whole-value reference and the env file holds a literal for the same key
- **THEN** the child receives the resolved secret
- **AND** proved by run_shell_reference_wins_over_file_literal

#### Scenario: inherited reference resolved
- **WHEN** an inherited shell variable's value is a whole-value reference
- **THEN** the child receives the resolved secret
- **AND** proved by run_inherited_reference_resolved

#### Scenario: inherited non-UTF-8 variable passed through
- **WHEN** the inherited environment holds a variable whose key or value is not valid UTF-8
- **THEN** the child receives it byte for byte, in both inherit modes when its key is in the minimal set
- **AND** proved by run_non_utf8_inherited_var_passes_through

### Requirement: Minimal child environment

`--no-inherit-env` SHALL start the child from a minimal set drawn from the inherited environment instead of the full environment; the minimal set also replaces the inherited environment for interpolation lookup. Under `--allow-passphrase-interpolation` the named variable joins that lookup view. Env-file variables and resolved references are added on top; the passphrase variable is still removed. It is not a sandbox, and the help text SHALL say so.

#### Scenario: unix minimal set
- **WHEN** `--no-inherit-env` is given on unix
- **THEN** the child environment holds only the inherited keys PATH HOME USER LOGNAME SHELL TMPDIR TMP TEMP TERM COLORTERM LANG LANGUAGE LC_* TZ (those present in the parent), plus env-file keys; other inherited keys are absent
- **AND** proved by run_no_inherit_env_minimal_set

#### Scenario: env file value wins for a dropped shell key
- **WHEN** `--no-inherit-env` is given and the shell sets a key outside the minimal set that an env file also defines
- **THEN** the child receives the env file's value
- **AND** proved by run_no_inherit_env_file_value_wins_for_dropped_shell_key

#### Scenario: help says not a sandbox
- **WHEN** `run --help` is printed
- **THEN** the `--no-inherit-env` description states it does not create a sandbox
- **AND** proved by run_help_no_inherit_env_not_a_sandbox

### Requirement: Whole-value reference classification

A merged value SHALL be a secret reference if and only if the entire value, after interpolation, parses with `Ref::parse`. A value embedding a known-scheme reference inside a larger string SHALL pass through literally with one stderr note naming the env key, never the value. A reference-like value — one starting with a known scheme's `://` — that fails to parse SHALL exit 2.

#### Scenario: whole value resolved
- **WHEN** a merged value is exactly a valid reference
- **THEN** the child receives the resolved plaintext, not the reference text
- **AND** proved by run_whole_value_reference_resolved

#### Scenario: scheme case-insensitive
- **WHEN** a value starts `VW://` in mixed case
- **THEN** it parses and resolves like the lowercase form
- **AND** proved by run_uppercase_scheme_reference_resolved

#### Scenario: embedded reference left literal
- **WHEN** a value contains a known-scheme reference inside a larger string
- **THEN** the value passes through literally and one stderr note names the env key, never the value
- **AND** proved by run_embedded_reference_left_literal_with_note

#### Scenario: malformed reference-like value rejected
- **WHEN** a value starts with a known scheme's `://` but fails `Ref::parse`
- **THEN** cryptile exits 2 naming the key and the parse error
- **AND** proved by run_malformed_reference_is_exit_2

#### Scenario: unknown scheme is an ordinary string
- **WHEN** a value is an ordinary URL or an unknown-scheme string
- **THEN** it passes through literally and silently
- **AND** proved by run_unknown_scheme_value_is_literal

#### Scenario: known but unlinked scheme
- **WHEN** a whole-value reference names a known scheme with no linked backend
- **THEN** cryptile exits 2 naming the scheme
- **AND** proved by run_unlinked_known_scheme_is_exit_2

#### Scenario: padded quoted value is not a whole reference
- **WHEN** a quoted value pads a reference with whitespace
- **THEN** it is not a whole-value reference; it passes through literally with the embedded note
- **AND** proved by run_padded_quoted_reference_left_literal

### Requirement: Batched reference resolution

`run` SHALL fetch each distinct `(scheme, locus)` once, so two fields of one item cost one cipher fetch. Field selection SHALL match `get`: an explicit `#field` honoured as written, a fragment-less ref walking `PRIMARY_FIELD_CHAIN`. Refresh SHALL keep the existing semantics: proactive refresh inside the 300-second margin, one refresh-and-retry on `AuthExpired`, then the re-login hint.

#### Scenario: two fields of one item cost one fetch
- **WHEN** two references select different fields of one item and the cache is warm
- **THEN** the backend issues one cipher fetch and no full sync, and both values reach the child
- **AND** proved by run_two_fields_of_one_item_cost_one_cipher_fetch

#### Scenario: explicit field honoured
- **WHEN** a reference carries an explicit `#field`
- **THEN** exactly that field's value is returned, as `get` does
- **AND** proved by run_explicit_field_honored

#### Scenario: fragment-less ref walks the chain
- **WHEN** a reference names a Secure Note item without a fragment
- **THEN** the value is the item's `notes` field via `PRIMARY_FIELD_CHAIN`
- **AND** proved by run_fragmentless_ref_walks_primary_chain

#### Scenario: proactive refresh within margin
- **WHEN** the sealed session's token expires within the 300-second margin
- **THEN** run refreshes before backend calls and succeeds
- **AND** proved by run_proactively_refreshes_near_expiry_session

#### Scenario: one refresh-and-retry on AuthExpired
- **WHEN** a backend call returns `AuthExpired`
- **THEN** run refreshes once, retries once, and succeeds or surfaces the hint
- **AND** proved by run_refreshes_once_on_auth_expired

#### Scenario: refresh failure hints re-login
- **WHEN** the refresh token is rejected
- **THEN** cryptile exits 3 with the re-login hint and no retry loop
- **AND** proved by run_refresh_failure_is_exit_3_with_hint

#### Scenario: refresh-cache forces full sync
- **WHEN** `--refresh-cache` is given with references present
- **THEN** the cache file is deleted before the fetch, forcing a full sync and rewrite
- **AND** proved by run_refresh_cache_forces_full_sync

#### Scenario: a refreshed session is persisted
- **WHEN** a refresh rotates the session during a run
- **THEN** the refreshed session is re-sealed and persisted, as `get` and `export` do
- **AND** proved by run_refreshed_session_is_persisted

#### Scenario: persist failure is a warning
- **WHEN** re-sealing the refreshed session fails to persist
- **THEN** cryptile prints a warning and the run proceeds and succeeds
- **AND** proved by run_session_persist_failure_warns_and_proceeds

### Requirement: Fail-closed start

Every reference SHALL resolve and every value validate before the program starts; any failure SHALL abort with the typed exit code and the program SHALL never start. With no references in the merged environment, `run` SHALL touch no state, need no login or passphrase, and act as a plain dotenv runner.

#### Scenario: partial failure never starts the program
- **WHEN** one reference resolves and another fails
- **THEN** the program never runs and cryptile exits with the failure's typed code
- **AND** proved by run_fail_closed_no_partial_start

#### Scenario: not logged in
- **WHEN** references exist and no login is present in the state dir
- **THEN** cryptile exits 3 with the login hint and the program never starts
- **AND** proved by run_not_logged_in_is_exit_3

#### Scenario: no passphrase path
- **WHEN** references exist and neither `--passphrase-env` nor a TTY is available
- **THEN** cryptile exits 3 with the remediation hint
- **AND** proved by run_no_passphrase_path_is_exit_3

#### Scenario: unset passphrase variable
- **WHEN** `--passphrase-env` names a variable that is not set
- **THEN** cryptile exits 3 naming the variable
- **AND** proved by run_passphrase_var_unset_is_exit_3

#### Scenario: wrong passphrase
- **WHEN** the passphrase variable holds the wrong value
- **THEN** cryptile exits 3 and the program never starts
- **AND** proved by run_wrong_passphrase_is_exit_3

#### Scenario: missing item
- **WHEN** a reference names an item the vault does not hold
- **THEN** cryptile exits 5 and the program never starts
- **AND** proved by run_missing_item_is_exit_5

#### Scenario: missing field
- **WHEN** a reference selects a field the item does not carry
- **THEN** cryptile exits 5 with the field-not-present error, as `get` does
- **AND** proved by run_missing_field_is_exit_5

#### Scenario: transport failure
- **WHEN** the server is unreachable
- **THEN** cryptile exits 4 and the program never starts
- **AND** proved by run_transport_failure_is_exit_4

#### Scenario: no references, no vault access
- **WHEN** the merged environment holds no references
- **THEN** run succeeds without a state dir, login or passphrase, and creates no state
- **AND** proved by run_no_refs_no_vault_access

#### Scenario: no references ignores a missing passphrase variable
- **WHEN** no references exist and `--passphrase-env` names an unset variable
- **THEN** run still succeeds
- **AND** proved by run_no_refs_ignores_missing_passphrase_var

#### Scenario: refresh-cache without references is a no-op
- **WHEN** `--refresh-cache` is given and no references exist
- **THEN** no state is touched and run succeeds
- **AND** proved by run_refresh_cache_no_refs_is_noop

### Requirement: Exit status propagation

Once the program starts, and unless cryptile itself is killed by a signal while it waits, cryptile's exit status SHALL be the child's: its exit code, or `128 + signal` on unix when a signal kills the child. A program that cannot be started — not found or not executable — SHALL exit 127, the one new code. Codes 2/3/4/5/6 remain cryptile's own pre-start failures.

#### Scenario: child exit code propagates
- **WHEN** the child exits with a nonzero code
- **THEN** cryptile exits with that same code
- **AND** proved by run_child_exit_code_propagates

#### Scenario: child killed by signal
- **WHEN** a signal kills the child on unix
- **THEN** cryptile exits `128 + signal`
- **AND** proved by run_child_signal_is_128_plus_signal

#### Scenario: program not found
- **WHEN** the program does not exist
- **THEN** cryptile exits 127 naming the program
- **AND** proved by run_program_not_found_is_exit_127

#### Scenario: program not executable
- **WHEN** the program exists but cannot be executed
- **THEN** cryptile exits 127 naming the program
- **AND** proved by run_program_not_executable_is_exit_127

#### Scenario: program resolved through the child's PATH
- **WHEN** an env file prepends a directory holding the program to PATH and the parent environment has no PATH (the test removes PATH from cryptile's own environment)
- **THEN** `run -- <program>` starts that program
- **AND** proved by run_program_resolved_through_child_path

#### Scenario: stdio inherited untouched
- **WHEN** the child reads stdin and writes stdout and stderr
- **THEN** the streams pass through inherited, unfiltered and unmasked, and cryptile adds nothing to the child's stdout
- **AND** proved by run_stdio_inherited_untouched

### Requirement: Child-environment secret boundary

Resolved values SHALL exist as `SecretString` until the `Command::env` boundary — the sole place `run` exposes them, adding one explicit egress boundary to the CLI's redaction contract. The env var named by `--passphrase-env` SHALL never reach the child, whatever set it. A NUL in a resolved value SHALL exit 6 before start. With `--allow-passphrase-interpolation` the named variable is still removed from the child in both inherit modes; only a copy under another key can pass.

#### Scenario: passphrase variable stripped, shell-set
- **WHEN** the shell sets the variable named by `--passphrase-env`
- **THEN** the child environment does not contain it
- **AND** proved by run_passphrase_var_stripped_from_child

#### Scenario: passphrase variable stripped, file-set
- **WHEN** an env file also defines the passphrase variable
- **THEN** it still never reaches the child
- **AND** proved by run_file_set_passphrase_var_stripped

#### Scenario: passphrase variable stripped even under the opt-in
- **WHEN** `--allow-passphrase-interpolation` is given with `--passphrase-env` naming a set variable
- **THEN** the child environment does not contain the named variable, in either inherit mode
- **AND** proved by run_allow_passphrase_interpolation_still_strips_named_var

#### Scenario: values redacted until the boundary
- **WHEN** the merged environment holding resolved values is debug-formatted
- **THEN** the output shows placeholders, not values
- **AND** proved by merged_env_debug_redacts

#### Scenario: NUL in a resolved value
- **WHEN** a resolved value contains a NUL byte
- **THEN** cryptile exits 6 before the program starts, the `export` precedent
- **AND** proved by nul_in_resolved_value_is_exit_6

#### Scenario: failure diagnostics carry no values
- **WHEN** run fails after resolving at least one secret
- **THEN** stderr names keys and refs but contains no resolved value
- **AND** proved by run_failure_stderr_carries_no_values

### Requirement: Tracing counts only

`run` SHALL emit tracing spans only under `RUST_LOG`, carrying counts — files, variables, references — and durations, never a resolved value, key material, an environment variable name, or passphrase material. Notes and error messages SHALL carry keys, counts and refs, never a resolved value.

#### Scenario: trace leaks nothing
- **WHEN** run executes against the fixture with `RUST_LOG=cryptile=trace`
- **THEN** spans appear and neither stream contains the resolved secret, the passphrase, or the environment variable name of a resolved reference
- **AND** proved by run_tracing_leaks_nothing

#### Scenario: silent without RUST_LOG
- **WHEN** `RUST_LOG` is unset
- **THEN** run produces no trace output
- **AND** proved by run_tracing_silent_without_rust_log

### Requirement: Vault access flags

`run` SHALL accept `--passphrase-env VAR` with the same TTY-refusal rules as `get`, `--refresh-cache` with the same effect as on `get`, and the global `--state-dir`.

#### Scenario: passphrase env unseals without a TTY
- **WHEN** `--passphrase-env` names a set variable holding the right passphrase
- **THEN** the keyring unseals and references resolve with no TTY prompt
- **AND** proved by run_passphrase_env_unseals_without_tty

#### Scenario: state dir override honoured
- **WHEN** the global `--state-dir` names a directory holding a sealed session
- **THEN** run uses that state dir for login state and cache
- **AND** proved by run_state_dir_override_honored
