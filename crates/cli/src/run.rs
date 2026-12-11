// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! `cryptile run`: resolve secret references from env files and the inherited
//! environment into a child process's environment.
//!
//! The child environment is the CLI's second explicit egress boundary: values
//! stay in [`SecretString`] through discovery, merge, classification and
//! resolution and leave the process only at `Command::env`. Discovery, merge,
//! classification, fail-closed resolution and status propagation live here;
//! env-file parsing lives in [`crate::envfile`].

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, ExitStatus};

use cryptile_core::reference::KNOWN_SCHEMES;
use cryptile_core::{ExposeSecret, ParseRefError, Ref, SecretString};

use crate::envfile::{self, EnvFileError};
use crate::ops;
use crate::registry;
use crate::state::State;

/// Auto-discovered env file, relative to the working directory.
const AUTO_ENV_FILE: &str = ".env";

/// Discovery announcement; a pinned diagnostic, stderr only.
const AUTO_DISCOVERED_NOTE: &str = "run: loaded ./.env (auto-discovered)";

/// Unix keys kept by `--no-inherit-env`; `LC_*` matches as a prefix.
const MINIMAL_UNIX_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TMP",
    "TEMP",
    "TERM",
    "COLORTERM",
    "LANG",
    "LANGUAGE",
    "TZ",
];

/// Windows keys kept by `--no-inherit-env` (assumed; the unix list is the one
/// the tests verify).
#[cfg(windows)]
const MINIMAL_WINDOWS_KEYS: &[&str] = &[
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
];

/// True when `key` survives the `--no-inherit-env` minimal set.
#[cfg(not(windows))]
fn minimal_key(key: &str) -> bool {
    MINIMAL_UNIX_KEYS.contains(&key) || key.starts_with("LC_")
}

/// True when `key` survives the `--no-inherit-env` minimal set.
#[cfg(windows)]
fn minimal_key(key: &str) -> bool {
    MINIMAL_WINDOWS_KEYS.contains(&key)
}

/// True when a raw key survives the minimal set. A key that is not valid
/// UTF-8 cannot name one of the ASCII minimal keys, so it is dropped there
/// (and passes untouched in the default mode).
fn minimal_key_os(key: &OsStr) -> bool {
    key.to_str().is_some_and(minimal_key)
}

/// Everything `main` hands over after clap parsed the command line.
pub struct Options {
    pub env_files: Vec<PathBuf>,
    pub no_env_file: bool,
    pub no_inherit_env: bool,
    pub refresh_cache: bool,
    pub passphrase_env: Option<String>,
    pub allow_passphrase_interpolation: bool,
    pub program: Vec<String>,
}

/// One child-environment value. Inherited values pass through as opaque
/// `OsString`s; env-file text and resolved secrets stay in [`SecretString`]
/// so only an explicit `expose_secret()` at the `Command::env` boundary can
/// print them.
#[derive(Clone)]
enum EnvValue {
    Inherited(OsString),
    Text(SecretString),
}

impl fmt::Debug for EnvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl EnvValue {
    /// The value as UTF-8 text, when it has one (a non-UTF-8 inherited value
    /// cannot be a reference and is never parsed).
    fn as_text(&self) -> Option<&str> {
        match self {
            Self::Inherited(value) => value.to_str(),
            Self::Text(secret) => Some(secret.expose_secret()),
        }
    }
}

/// The merged environment after precedence: file variables first, then the
/// inherited view on top (the shell wins). `Debug` renders keys and
/// placeholders only — never a value.
#[derive(Debug, Default)]
struct MergedEnv {
    vars: BTreeMap<OsString, EnvValue>,
}

impl MergedEnv {
    fn insert_text(&mut self, key: String, value: String) {
        self.vars.insert(
            OsString::from(key),
            EnvValue::Text(SecretString::from(value)),
        );
    }

    fn insert_inherited(&mut self, key: OsString, value: OsString) {
        self.vars.insert(key, EnvValue::Inherited(value));
    }

    fn set_resolved(&mut self, key: &OsStr, value: SecretString) {
        self.vars.insert(key.to_os_string(), EnvValue::Text(value));
    }

    fn remove_name(&mut self, name: &str) {
        self.vars.remove(OsStr::new(name));
    }

    fn len(&self) -> usize {
        self.vars.len()
    }

    fn iter(&self) -> impl Iterator<Item = (&OsString, &EnvValue)> {
        self.vars.iter()
    }
}

/// A merged value that starts with a known scheme but does not parse as a
/// reference (exit 2, naming the key and the parse error).
struct MalformedReference {
    key: String,
    error: ParseRefError,
}

/// The inherited view used for env-file interpolation and merge precedence:
/// the full environment, or the minimal set under `--no-inherit-env`. Under
/// `--allow-passphrase-interpolation` with `--no-inherit-env` the named
/// variable joins the view so the substitution is not silently empty.
/// Non-UTF-8 pairs take no part here; they cannot be interpolated (env-file
/// names are ASCII) and the child environment gets them from
/// [`inherited_pairs`] instead.
fn inherited_view(
    no_inherit: bool,
    allow_passphrase_interpolation: bool,
    passphrase_env: Option<&str>,
) -> BTreeMap<String, String> {
    let mut view = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let (Some(key), Some(value)) = (key.into_string().ok(), value.into_string().ok()) else {
            continue;
        };
        if no_inherit && !minimal_key(&key) {
            continue;
        }
        view.insert(key, value);
    }
    if no_inherit && allow_passphrase_interpolation {
        if let Some(name) = passphrase_env {
            if let Ok(value) = std::env::var(name) {
                view.insert(name.to_string(), value);
            }
        }
    }
    view
}

/// The inherited half of the child environment: every process-environment
/// pair, or the minimal set under `--no-inherit-env`, kept as raw
/// `OsString`s so a pair that is not valid UTF-8 arrives byte for byte. The
/// passphrase strip runs later, on the merged map, by name.
fn inherited_pairs(no_inherit: bool) -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(key, _)| !no_inherit || minimal_key_os(key))
        .collect()
}

/// Read the env files in command-line order. Each file interpolates against
/// the inherited view overlaid onto the variables defined so far (inherited
/// wins over earlier files, later files win among themselves).
fn load_env_files(
    paths: &[PathBuf],
    inherited: &BTreeMap<String, String>,
    excluded: Option<&str>,
) -> Result<BTreeMap<String, String>, EnvFileError> {
    let mut accumulated: BTreeMap<String, String> = BTreeMap::new();
    for path in paths {
        let mut base = accumulated.clone();
        base.extend(inherited.iter().map(|(k, v)| (k.clone(), v.clone())));
        let vars = envfile::load(path, &base, excluded)?;
        accumulated.extend(vars);
    }
    Ok(accumulated)
}

/// Apply precedence: file variables first, then the inherited pairs on top.
fn merged_environment(
    files: &BTreeMap<String, String>,
    inherited: &[(OsString, OsString)],
) -> MergedEnv {
    let mut merged = MergedEnv::default();
    for (key, value) in files {
        merged.insert_text(key.clone(), value.clone());
    }
    for (key, value) in inherited {
        merged.insert_inherited(key.clone(), value.clone());
    }
    merged
}

/// True when `text` starts with `<known-scheme>://`, case-insensitively.
fn starts_with_known_scheme(text: &str) -> bool {
    KNOWN_SCHEMES.iter().any(|scheme| {
        text.get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
            && text
                .get(scheme.len()..)
                .is_some_and(|rest| rest.starts_with("://"))
    })
}

/// Byte offset of the first known-scheme `://` marker in `text`, if any.
fn known_scheme_marker_at(text: &str) -> Option<usize> {
    text.char_indices().find_map(|(index, _)| {
        KNOWN_SCHEMES.iter().find_map(|scheme| {
            let prefix = text.get(index..index + scheme.len())?;
            let rest = text.get(index + scheme.len()..)?;
            (prefix.eq_ignore_ascii_case(scheme) && rest.starts_with("://")).then_some(index)
        })
    })
}

/// True when a known-scheme `://` marker sits anywhere past the start.
fn embeds_known_scheme(text: &str) -> bool {
    matches!(known_scheme_marker_at(text), Some(index) if index > 0)
}

/// Classify each merged value: whole-value reference, malformed reference-like
/// value (exit 2), embedded reference (literal + one note) or plain literal.
fn classify(env: &MergedEnv) -> Result<Vec<(OsString, Ref)>, MalformedReference> {
    let mut references = Vec::new();
    for (key, value) in env.iter() {
        let Some(text) = value.as_text() else {
            continue; // non-UTF-8 inherited value: cannot be a reference
        };
        match Ref::parse(text) {
            Ok(reference) => references.push((key.clone(), reference)),
            Err(error) => {
                if starts_with_known_scheme(text) {
                    return Err(MalformedReference {
                        key: key.to_string_lossy().into_owned(),
                        error,
                    });
                }
                if embeds_known_scheme(text) {
                    eprintln!(
                        "run: note: {} embeds a reference; value left literal",
                        key.to_string_lossy()
                    );
                }
            }
        }
    }
    Ok(references)
}

/// True when the env-file failure is an absent path (`NotFound`, including a
/// broken symlink): the only auto-discovery outcome that is silent.
fn is_not_found(error: &EnvFileError) -> bool {
    use std::error::Error as _;
    error
        .source()
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
}

/// The key whose value carries a NUL byte, if any (a resolved value is the
/// only source that can introduce one).
fn nul_key(env: &MergedEnv) -> Option<String> {
    env.iter().find_map(|(key, value)| match value {
        EnvValue::Text(secret) if secret.expose_secret().contains('\0') => {
            Some(key.to_string_lossy().into_owned())
        }
        _ => None,
    })
}

/// Pair each reference's key with its resolved value. The count check makes
/// the cross-module contract explicit: `get_many` promises one value per
/// reference in input order, and a short list must fail closed rather than
/// leave reference text in the child environment.
fn pair_values(
    references: &[(OsString, Ref)],
    values: Vec<SecretString>,
) -> Result<Vec<(OsString, SecretString)>, (usize, usize)> {
    if references.len() != values.len() {
        return Err((references.len(), values.len()));
    }
    Ok(references
        .iter()
        .map(|(key, _)| key.clone())
        .zip(values)
        .collect())
}

/// The final stage: NUL guard, child construction at `Command::env`, spawn and
/// wait. Returns cryptile's exit code: 6 on a NUL value, 127 when the program
/// cannot be started, the child's code otherwise (`128 + signal` on unix).
fn start(env: &MergedEnv, program: &str, args: &[String]) -> u8 {
    if let Some(key) = nul_key(env) {
        eprintln!("error: value for {key} contains NUL; refusing to start");
        return 6;
    }
    let mut command = Command::new(program);
    command.args(args).env_clear();
    for (key, value) in env.iter() {
        match value {
            EnvValue::Inherited(raw) => {
                command.env(key, raw);
            }
            EnvValue::Text(secret) => {
                command.env(key, secret.expose_secret());
            }
        }
    }
    match command.status() {
        Ok(status) => exit_status_code(status),
        Err(error) => {
            eprintln!("error: cannot start {program}: {error}");
            127
        }
    }
}

#[cfg(unix)]
fn exit_status_code(status: ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => code as u8,
        (None, Some(signal)) => 128u8.saturating_add(signal as u8),
        (None, None) => 1,
    }
}

#[cfg(not(unix))]
fn exit_status_code(status: ExitStatus) -> u8 {
    status.code().unwrap_or(1) as u8
}

/// `cryptile run`: build and start the child process.
pub async fn run(state: &State, opts: Options) -> ExitCode {
    let (program, rest) = opts
        .program
        .split_first()
        .expect("clap `required = true` guarantees a program after `--`");

    let excluded = if opts.allow_passphrase_interpolation {
        None
    } else {
        opts.passphrase_env.as_deref()
    };
    let inherited = inherited_view(
        opts.no_inherit_env,
        opts.allow_passphrase_interpolation,
        opts.passphrase_env.as_deref(),
    );
    let inherited_pairs = inherited_pairs(opts.no_inherit_env);

    let mut file_count = 0usize;
    let mut accumulated: BTreeMap<String, String> = BTreeMap::new();
    if !opts.no_env_file {
        if opts.env_files.is_empty() {
            let path = PathBuf::from(AUTO_ENV_FILE);
            match envfile::load(&path, &inherited, excluded) {
                Ok(vars) => {
                    eprintln!("{AUTO_DISCOVERED_NOTE}");
                    accumulated = vars;
                    file_count = 1;
                }
                Err(error) if is_not_found(&error) => {}
                Err(error) => return crate::die(error.to_string(), 2),
            }
        } else {
            match load_env_files(&opts.env_files, &inherited, excluded) {
                Ok(vars) => accumulated = vars,
                Err(error) => return crate::die(error.to_string(), 2),
            }
            file_count = opts.env_files.len();
        }
    }

    let mut merged = merged_environment(&accumulated, &inherited_pairs);
    let references = match classify(&merged) {
        Ok(references) => references,
        Err(malformed) => {
            return crate::die(format!("{}: {}", malformed.key, malformed.error), 2);
        }
    };

    let span = tracing::info_span!(
        "run",
        files = file_count,
        variables = merged.len(),
        references = references.len()
    );
    let _guard = span.enter();

    if !references.is_empty() {
        if opts.refresh_cache {
            std::fs::remove_file(state.cache_path()).ok();
        }
        let (config, passphrase, session) =
            match crate::load_state_for(state, opts.passphrase_env.as_deref()) {
                Ok(loaded) => loaded,
                Err(message) => return crate::die(message, 3),
            };
        let provider = match registry::open(
            &session.provider,
            Some(&config.server),
            Some(&state.cache_path()),
        ) {
            Ok(provider) => provider,
            Err(message) => return crate::die(message, 2),
        };
        for (_, reference) in &references {
            if reference.scheme == session.provider {
                continue;
            }
            match registry::open(
                &reference.scheme,
                Some(&config.server),
                Some(&state.cache_path()),
            ) {
                // No linked backend: exit 2, naming the scheme.
                Err(message) => return crate::die(message, 2),
                Ok(_) => {
                    return crate::die(
                        format!(
                            "no session for scheme '{}'; run `cryptile login`",
                            reference.scheme
                        ),
                        3,
                    )
                }
            }
        }
        let wanted: Vec<Ref> = references.iter().map(|(_, r)| r.clone()).collect();
        let handle_before = session.handle.clone();
        let (session, values) = match ops::get_many(provider.as_ref(), session, &wanted).await {
            Ok(resolved) => resolved,
            Err(error) => return crate::die_provider(error),
        };
        crate::reseal(state, &session, &passphrase, &handle_before);
        let paired = match pair_values(&references, values) {
            Ok(paired) => paired,
            Err((expected, actual)) => {
                return crate::die(
                    format!(
                        "{expected} references but {actual} resolved values; refusing to start"
                    ),
                    4,
                )
            }
        };
        for (key, value) in paired {
            merged.set_resolved(&key, value);
        }
    }

    // The bootstrap credential never reaches the child, whatever set it.
    if let Some(name) = opts.passphrase_env.as_deref() {
        merged.remove_name(name);
    }

    ExitCode::from(start(&merged, program, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    #[test]
    fn merged_env_debug_redacts() {
        let mut env = MergedEnv::default();
        env.insert_text("API_TOKEN".to_string(), "hunter2-literal".to_string());
        env.set_resolved(OsStr::new("PASSWORD"), SecretString::from("s3cret"));
        let debug = format!("{env:?}");
        assert!(
            !debug.contains("hunter2-literal") && !debug.contains("s3cret"),
            "Debug prints a value: {debug}"
        );
        assert!(
            debug.contains("API_TOKEN"),
            "keys stay inspectable: {debug}"
        );
    }

    #[test]
    fn nul_in_resolved_value_is_exit_6() {
        let mut env = MergedEnv::default();
        env.set_resolved(OsStr::new("BROKEN"), SecretString::from("before\u{0}after"));
        // If the NUL guard did not run, the child below would exit 42; the
        // guard must win and never start it.
        let code = start(&env, "sh", &["-c".to_string(), "exit 42".to_string()]);
        assert_eq!(code, 6, "a NUL in a resolved value is the export precedent");
    }

    #[test]
    fn pairing_refuses_a_value_count_mismatch() {
        let references = vec![
            (
                OsString::from("A"),
                Ref::parse("vw://shared/smtp#password").expect("ref parses"),
            ),
            (
                OsString::from("B"),
                Ref::parse("vw://shared/smtp#notes").expect("ref parses"),
            ),
        ];
        let mismatch = match pair_values(&references, vec![SecretString::from("one")]) {
            Ok(_) => panic!("a short value list must be refused"),
            Err(counts) => counts,
        };
        assert_eq!(mismatch, (2, 1), "both counts are reported");
        let paired = pair_values(
            &references,
            vec![SecretString::from("one"), SecretString::from("two")],
        )
        .expect("equal lengths pair in order");
        assert_eq!(paired.len(), 2);
        assert_eq!(paired[0].0, OsString::from("A"));
        assert_eq!(paired[1].0, OsString::from("B"));
    }
}
