// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! cryptile CLI.
//!
//! MVP surface: login (TTY-gated), get, list, parse, backends. Values reach
//! stdout only in `get` (single field), and never in logs. Sessions persist
//! passphrase-sealed in the keyring; tokens rotate silently on 401 (4.5).

mod agent;
mod agentd;
mod envfile;
mod ops;
mod registry;
mod run;
mod state;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use cryptile_core::{ExposeSecret, Keyring, ProviderError, Ref};
use secrecy::SecretString as SecStr;

use state::{State, StateConfig};

/// Redacted by default; raw values only at the stdout boundary under policy.
#[derive(Parser)]
#[command(name = "cryptile", version, about, verbatim_doc_comment)]
struct Cli {
    /// State dir override (default: $XDG_CONFIG_HOME/cryptile or ~/.config/cryptile)
    #[arg(long, global = true)]
    state_dir: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to the Vaultwarden server and store a sealed session
    Login {
        /// Server base URL, e.g. https://vault.example.com
        #[arg(long)]
        server: String,
        /// Account email
        #[arg(long)]
        account: String,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Read the master password from this env var (agent contexts)
        #[arg(long)]
        master_password_env: Option<String>,
        /// Prefer this two-factor provider (totp|email|webauthn); default is
        /// the strongest one the server offers (webauthn > totp > email)
        #[arg(long = "2fa-provider")]
        twofa_provider: Option<String>,
        /// Two-factor code supplied directly (agent contexts)
        #[arg(long = "2fa-code")]
        twofa_code: Option<String>,
        /// Read the two-factor code from this env var (agent contexts)
        #[arg(long = "2fa-env")]
        twofa_env: Option<String>,
    },
    /// Print one secret field value (vw://collection/item#field)
    Get {
        r#ref: String,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Ignore the sync cache for this fetch (full sync, rewrite cache)
        #[arg(long)]
        refresh_cache: bool,
        /// Add the fetched key to a running ssh-agent when the value is an
        /// SSH private key (best effort; never fails the fetch)
        #[arg(long)]
        agent: bool,
        /// Suppress the stdout value print when the --agent hand-off
        /// succeeded (ssh-add exited 0; the agent is not re-checked).
        /// Prints with a stderr note otherwise. Requires --agent.
        #[arg(long)]
        no_print: bool,
    },
    /// Serve vault SSH keys over the ssh-agent protocol (daemon)
    Agent {
        /// Vault ref to expose for signing, e.g.
        /// 'vw://shared/Deploy Key#private_key' (repeatable; mandatory —
        /// no keys are exposed unless named)
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Socket path, absolute (default: cryptile-agent.sock under
        /// $XDG_RUNTIME_DIR, else under the system temp directory)
        #[arg(long)]
        socket: Option<String>,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// List namespaces, or items in one namespace (metadata only)
    List {
        /// Namespace (collection) name; omit to list namespaces
        namespace: Option<String>,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Export all values in a namespace as KEY=value (or JSON)
    Export {
        /// Namespace (collection) name
        #[arg(long)]
        namespace: String,
        /// Output format: env (default) or json
        #[arg(long, default_value = "env")]
        format: String,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Validate a reference and show how it parses
    Parse { r#ref: String },
    /// Run a program with resolved secret references in its environment
    ///
    /// Loads env files (the explicit `--env-file` list, or `./.env` when
    /// present), resolves whole-value references from the merged environment,
    /// and starts the program with the result. The program is executed
    /// directly, with no implicit shell — `run -- sh -c '<command>'` is how to
    /// run a shell string. `--` separates cryptile's own flags from the
    /// program and its arguments.
    Run {
        /// Load variables from this env file (repeatable; later files win)
        #[arg(long = "env-file", value_name = "FILE", conflicts_with = "no_env_file")]
        env_file: Vec<PathBuf>,
        /// Do not load any env file (disables ./.env discovery)
        #[arg(long)]
        no_env_file: bool,
        /// Keep only a minimal set of inherited variables (PATH, HOME, ...);
        /// this does not create a sandbox
        #[arg(long)]
        no_inherit_env: bool,
        /// Read the keyring passphrase from this env var (agent contexts)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Ignore the sync cache for this run (full sync, rewrite cache)
        #[arg(long)]
        refresh_cache: bool,
        /// Allow the keyring passphrase variable to be interpolated into env-file values, handing the passphrase to the program under another key. Any env file, including an auto-discovered ./.env, can do this while the flag is set. The passphrase variable itself is still removed from the child. Off by default; without --passphrase-env this flag has no effect.
        #[arg(long, verbatim_doc_comment)]
        allow_passphrase_interpolation: bool,
        /// The program and its arguments (requires `--` before the program)
        #[arg(
            last = true,
            required = true,
            allow_hyphen_values = true,
            num_args = 1..,
            value_name = "PROGRAM"
        )]
        program: Vec<String>,
    },
    /// List registered backends
    Backends,
}

fn die(msg: String, code: u8) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(code)
}

/// Derive exit code from the typed provider error:
/// 2 usage/bad ref, 3 auth/state, 4 transport/server/crypto, 5 not found.
fn die_provider(e: cryptile_core::ProviderError) -> ExitCode {
    use cryptile_core::ProviderError::*;
    let code = match e {
        BadRef(_) => 2,
        Auth(_) | AuthExpired | NoSession | Forbidden(_) | TwoFactorRequired { .. } => 3,
        Transport(_) | Server(_) | Crypto(_) => 4,
        NotFound(_) => 5,
    };
    die(e.to_string(), code)
}

fn read_passphrase(prompt: &str) -> Result<SecStr, String> {
    if !std::io::stdin().is_terminal() {
        return Err("refusing to read keyring passphrase from non-TTY stdin".into());
    }
    let p1 = rpassword::prompt_password(prompt).map_err(|e| e.to_string())?;
    let p2 = rpassword::prompt_password("confirm passphrase: ").map_err(|e| e.to_string())?;
    if p1 != p2 {
        return Err("passphrases did not match".into());
    }
    Ok(SecStr::from(p1))
}

fn read_secret(prompt: &str) -> Result<SecStr, String> {
    if !std::io::stdin().is_terminal() {
        return Err("refusing to read secret from non-TTY stdin".into());
    }
    rpassword::prompt_password(prompt)
        .map(SecStr::from)
        .map_err(|e| e.to_string())
}

/// Hardware-key PIN source for interactive logins: prompts on the tty,
/// only when the ceremony's clientPIN acquisition actually demands a PIN
/// (server-requested verification + PIN-set key). Headless runs get
/// `None` — acquisition then fails typed instead of hanging on an
/// unreadable prompt. Backend-neutral by design: no fidoh types here.
fn pin_source_for_login() -> Option<cryptile_core::provider::PinSource> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    Some(Box::new(move || {
        rpassword::prompt_password("YubiKey PIN: ")
            .map(|pin| pin.into_bytes())
            .map_err(|_e| ())
    }))
}

/// `hardware_capable` is the linked backend's answerability probe
/// result (`Provider::answers_two_factor`), computed by the caller.
/// Choose the second factor for a challenge: explicit `--2fa-provider`
/// overrides the preference order webauthn → totp → email; a tag the
/// backend offered but we cannot answer (e.g. webauthn without the
/// compile-time feature) is skipped. Code resolution order:
/// `--2fa-code`, then `--2fa-env`, then TTY prompt. No code source in a
/// non-interactive context → error naming the flags (exit 3 upstream).
fn resolve_second_factor(
    offered: &[String],
    provider_pref: Option<&str>,
    code_flag: Option<String>,
    code_env: Option<&str>,
    hardware_capable: bool,
) -> Result<cryptile_core::provider::SecondFactor, String> {
    let answerable = |tag: &str| match tag {
        "totp" | "email" => true,
        // Hardware keys need no code source; the CTAP2 ceremony in the
        // provider is the answer. Without the compile-time feature the tag
        // is unanswerable and gets skipped (and named in the failure hint).
        "webauthn" => hardware_capable,
        _ => false,
    };
    let pick = || -> Result<String, String> {
        if let Some(p) = provider_pref {
            if !offered.iter().any(|t| t == p) {
                return Err(format!(
                    "server did not offer two-factor provider '{p}' (offered: {})",
                    offered.join(", ")
                ));
            }
            if p == "webauthn" && !hardware_capable {
                return Err(
                    "this build lacks security-key (webauthn) support; rebuild with \
                     --features webauthn"
                        .into(),
                );
            }
            return Ok(p.to_string());
        }
        offered
            .iter()
            .find(|t| answerable(t))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no answerable two-factor provider in: {}; \
                     build with --features webauthn for security-key support",
                    offered.join(", ")
                )
            })
    };
    let provider_tag = pick()?;
    // WebAuthn carries no operator-supplied code: the provider runs the
    // device ceremony against the live challenge. The empty secret is a
    // placeholder the provider replaces with the assertion blob.
    // Reachable only when the probe said the linked backend can answer
    // provider 7, so no compile-time feature gate is needed here: the
    // hardware factor carries no operator code (empty placeholder the
    // provider replaces with the assertion blob).
    if provider_tag == "webauthn" {
        return Ok(cryptile_core::provider::SecondFactor {
            provider_tag,
            code: SecStr::from(String::new()),
        });
    }
    let code: SecStr = if let Some(c) = code_flag {
        SecStr::from(c)
    } else if let Some(var) = code_env {
        match std::env::var(var) {
            Ok(v) if !v.is_empty() => SecStr::from(v),
            _ => return Err(format!("env var '{var}' (2FA code) is not set")),
        }
    } else if std::io::stdin().is_terminal() {
        read_secret(&format!("{provider_tag} code: "))?
    } else {
        return Err("two-factor required; re-run with --2fa-code <code>, \
             --2fa-env VAR, or interactively to prompt"
            .into());
    };
    Ok(cryptile_core::provider::SecondFactor { provider_tag, code })
}

/// Install a tracing subscriber only when RUST_LOG asks for one. Default
/// off: no env var, no subscriber, no per-span cost worth mentioning.
/// Never called from tests (assert_cmd children read RUST_LOG themselves).
fn init_tracing() {
    use tracing_subscriber::fmt::format::FmtSpan;
    use tracing_subscriber::EnvFilter;
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_target(false)
            .with_ansi(false)
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    init_tracing();
    let _total = tracing::info_span!("cli_total").entered();
    let cli = Cli::parse();
    let state = match &cli.state_dir {
        Some(d) => State::with_dir(d),
        None => State::open(),
    };

    match cli.command {
        Command::Parse { r#ref } => match Ref::parse(&r#ref) {
            Ok(p) => {
                println!("scheme={}\nlocus={}\nfield={}", p.scheme, p.locus, p.field);
                ExitCode::SUCCESS
            }
            Err(e) => die(format!("{e}"), 2),
        },
        Command::Backends => {
            for b in registry::backends() {
                println!("{b}");
            }
            ExitCode::SUCCESS
        }
        Command::Login {
            server,
            account,
            passphrase_env,
            master_password_env,
            twofa_provider,
            twofa_code,
            twofa_env,
        } => {
            if twofa_code.is_some() && twofa_env.is_some() {
                return die("--2fa-code and --2fa-env are mutually exclusive".into(), 2);
            }
            if let Some(p) = &twofa_provider {
                if !matches!(p.as_str(), "totp" | "email" | "webauthn") {
                    return die(
                        format!("invalid --2fa-provider '{p}' (totp|email|webauthn)"),
                        2,
                    );
                }
            }
            let passphrase = match passphrase_env {
                Some(var) => match std::env::var(&var) {
                    Ok(v) => SecStr::from(v),
                    Err(_) => {
                        return die(
                            format!("env var '{var}' (keyring passphrase) is not set"),
                            2,
                        )
                    }
                },
                None => match read_passphrase("keyring passphrase: ") {
                    Ok(p) => p,
                    Err(e) => return die(e, 2),
                },
            };
            let secret = match master_password_env {
                Some(var) => match std::env::var(&var) {
                    Ok(v) => SecStr::from(v),
                    Err(_) => {
                        return die(format!("env var '{var}' (master password) is not set"), 2)
                    }
                },
                None => match read_secret("master password: ") {
                    Ok(p) => p,
                    Err(e) => return die(e, 2),
                },
            };
            let provider = match registry::open("vw", Some(&server), None) {
                Ok(p) => p,
                Err(e) => return die(e, 2),
            };
            // Single resubmit, never a loop: the first grant may come back
            // challenged; the retry carries the resolved second factor. A
            // second challenge after that is a hard stop (exit 3).
            let session = {
                let params = |second: Option<cryptile_core::provider::SecondFactor>| {
                    cryptile_core::LoginParams {
                        account: account.clone(),
                        secret: secret.clone(),
                        second_factor: second,
                        pin_source: pin_source_for_login(),
                    }
                };
                match provider.login(params(None)).await {
                    Ok(s) => s,
                    Err(ProviderError::TwoFactorRequired { providers }) => {
                        // Ask the linked backend (default build: fidoh
                        // inside the VW provider) whether a hardware
                        // offer can be answered; no feature matrix here.
                        let hardware_capable = provider.answers_two_factor("webauthn");
                        let second = match resolve_second_factor(
                            &providers,
                            twofa_provider.as_deref(),
                            twofa_code.clone(),
                            twofa_env.as_deref(),
                            hardware_capable,
                        ) {
                            Ok(s) => s,
                            Err(msg) => return die(msg, 3),
                        };
                        match provider.login(params(Some(second))).await {
                            Ok(s) => s,
                            Err(ProviderError::TwoFactorRequired { .. }) => {
                                return die(
                                    "server still demands a second factor after the \
                                     resubmit; refusing to retry"
                                        .into(),
                                    3,
                                )
                            }
                            Err(e) => return die_provider(e),
                        }
                    }
                    Err(e) => return die_provider(e),
                }
            };
            // Cache rotation: keep only when re-logging into the same
            // account; a different account's cache cannot be unsealed
            // anyway, but delete to avoid leaving data behind.
            if let Ok(old) = state.load_config() {
                if old.account != account {
                    std::fs::remove_file(state.cache_path()).ok();
                }
            }
            let cfg = StateConfig { server, account };
            if let Err(e) = state.save_login(&cfg, &session.handle, &passphrase) {
                return die(format!("saving state: {e}"), 5);
            }
            println!("logged in; session sealed in {}", state.dir().display());
            ExitCode::SUCCESS
        }
        Command::Get {
            r#ref,
            passphrase_env,
            refresh_cache,
            agent: add_to_agent,
            no_print,
        } => {
            if no_print && !add_to_agent {
                return die(
                    "--no-print requires --agent (a secrets CLI must not have a \
                     silent fetch mode)"
                        .into(),
                    2,
                );
            }
            let r = match Ref::parse(&r#ref) {
                Ok(r) => r,
                Err(e) => return die(format!("{e}"), 2),
            };
            if refresh_cache {
                std::fs::remove_file(state.cache_path()).ok();
            }
            let (cfg, passphrase, session) = match load_state_for(&state, passphrase_env.as_deref())
            {
                Ok(v) => v,
                Err(msg) => return die(msg, 3),
            };
            let provider =
                match registry::open(&r.scheme, Some(&cfg.server), Some(&state.cache_path())) {
                    Ok(p) => p,
                    Err(e) => return die(e, 2),
                };
            let handle_before = session.handle.clone();
            let item_label = r.locus.rsplit('/').next().unwrap_or("").to_string();
            match ops::get(provider.as_ref(), session, &r).await {
                Ok((sess, value)) => {
                    reseal(&state, &sess, &passphrase, &handle_before);
                    let mut handed_off = false;
                    if add_to_agent {
                        // Refusal is not fatal: see the --no-print branch
                        // below for how a skip surfaces.
                        handed_off = agent::add_to_agent(&value, &item_label).unwrap_or(false);
                    }
                    if no_print && handed_off {
                        // Key lives in the agent now; stdout stays clean.
                        return ExitCode::SUCCESS;
                    }
                    if no_print {
                        eprintln!(
                            "note: --no-print set but the agent hand-off did not \
                             succeed; printing the value"
                        );
                    }
                    println!("{value}");
                    ExitCode::SUCCESS
                }
                Err(e) => die_provider(e),
            }
        }
        Command::Run {
            env_file,
            no_env_file,
            no_inherit_env,
            passphrase_env,
            refresh_cache,
            allow_passphrase_interpolation,
            program,
        } => {
            let opts = run::Options {
                env_files: env_file,
                no_env_file,
                no_inherit_env,
                refresh_cache,
                passphrase_env,
                allow_passphrase_interpolation,
                program,
            };
            run::run(&state, opts).await
        }
        Command::Agent {
            allow,
            socket,
            passphrase_env,
        } => match agentd::run(&state, &allow, socket, passphrase_env).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(agentd::StartError::Usage(msg)) => die(msg, 2),
            Err(agentd::StartError::State(msg)) => die(msg, 3),
            Err(agentd::StartError::Provider(e)) => die_provider(e),
            Err(agentd::StartError::Fatal(msg)) => die(msg, 4),
        },
        Command::List {
            namespace,
            passphrase_env,
        } => {
            let (cfg, passphrase, session) = match load_state_for(&state, passphrase_env.as_deref())
            {
                Ok(v) => v,
                Err(msg) => return die(msg, 3),
            };
            let provider = match registry::open(
                &session.provider,
                Some(&cfg.server),
                Some(&state.cache_path()),
            ) {
                Ok(p) => p,
                Err(e) => return die(e, 2),
            };
            let handle_before = session.handle.clone();
            match ops::list(provider.as_ref(), session, namespace).await {
                Ok((sess, names)) => {
                    reseal(&state, &sess, &passphrase, &handle_before);
                    for n in names {
                        println!("{n}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => die_provider(e),
            }
        }
        Command::Export {
            namespace,
            format,
            passphrase_env,
        } => {
            if format != "env" && format != "json" {
                return die(format!("unknown format '{format}' (env|json)"), 2);
            }
            let (cfg, passphrase, session) = match load_state_for(&state, passphrase_env.as_deref())
            {
                Ok(v) => v,
                Err(msg) => return die(msg, 3),
            };
            let provider = match registry::open(
                &session.provider,
                Some(&cfg.server),
                Some(&state.cache_path()),
            ) {
                Ok(p) => p,
                Err(e) => return die(e, 2),
            };
            let handle_before = session.handle.clone();
            match ops::export(provider.as_ref(), session, &namespace).await {
                Ok((sess, secrets)) => {
                    reseal(&state, &sess, &passphrase, &handle_before);
                    match format.as_str() {
                        "json" => {
                            let mut obj = serde_json::Map::new();
                            for s in &secrets {
                                for (k, v) in &s.fields {
                                    obj.insert(
                                        k.clone(),
                                        serde_json::Value::String(v.expose_secret().to_string()),
                                    );
                                }
                            }
                            println!("{}", serde_json::Value::Object(obj));
                        }
                        _ => {
                            let mut mangling = Vec::new();
                            let mut seen: std::collections::BTreeMap<String, String> =
                                Default::default();
                            for s in &secrets {
                                for (k, v) in &s.fields {
                                    let env_key = mangle_env_key(k, &mut seen);
                                    if env_key != *k {
                                        mangling.push(format!("{env_key} <- {k}"));
                                    }
                                    let val = v.expose_secret();
                                    if val.contains('\0') {
                                        return die(
                                            format!("field '{k}' contains NUL; refusing to export"),
                                            6,
                                        );
                                    }
                                    println!("{env_key}={}", escape_env_value(val));
                                }
                            }
                            for m in mangling {
                                eprintln!("note: key mangled: {m}");
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => die_provider(e),
            }
        }
    }
}

/// Mangle a field name to a unique env-safe key: uppercase, [A-Z0-9_], with
/// collision suffixes. Emits nothing; the caller reports renames.
fn mangle_env_key(name: &str, seen: &mut std::collections::BTreeMap<String, String>) -> String {
    let base: String = name
        .to_ascii_uppercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let mut candidate = base.clone();
    let mut n = 0;
    while seen.contains_key(&candidate) {
        n += 1;
        candidate = format!("{base}__{n}");
    }
    seen.insert(candidate.clone(), name.to_string());
    candidate
}

/// Escape newlines and backslashes so one value stays one line.
fn escape_env_value(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

/// Load state; passphrase from env var (agent) or TTY (human).
fn load_state_for(
    state: &State,
    passphrase_env: Option<&str>,
) -> Result<(StateConfig, SecStr, cryptile_core::Session), String> {
    if !state.logged_in() {
        return Err("not logged in; run `cryptile login`".into());
    }
    let cfg = state.load_config().map_err(|e| format!("config: {e}"))?;
    let passphrase = match passphrase_env {
        Some(var) => {
            let v = std::env::var(var)
                .map_err(|_| format!("env var '{var}' (keyring passphrase) is not set"))?;
            SecStr::from(v)
        }
        None => {
            if !std::io::stdin().is_terminal() {
                return Err("no passphrase path: pass --passphrase-env VAR or run on a TTY".into());
            }
            rpassword::prompt_password("keyring passphrase: ")
                .map(SecStr::from)
                .map_err(|e| e.to_string())?
        }
    };
    let session = {
        let _guard = tracing::info_span!("keyring_unlock").entered();
        state.load_session(&passphrase)?
    };
    Ok((cfg, passphrase, session))
}

fn reseal(state: &State, session: &cryptile_core::Session, passphrase: &SecStr, before: &str) {
    // Only rewrite the keyring when the session actually changed (token
    // refresh); an unchanged handle means no second Argon2 per command.
    if session.handle == before {
        return;
    }
    if let Err(e) = Keyring::with_path(state.keyring_path()).save(&session.handle, passphrase) {
        eprintln!("warn: could not re-seal refreshed session: {e}");
    }
}
