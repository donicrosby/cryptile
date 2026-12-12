// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! `cryptile agent`: an ssh-agent protocol daemon over vault keys.
//!
//! The daemon loads exactly the allowlisted vault refs at startup
//! (resolve → decrypt → sniff → parse → prove the key signs; any
//! failure is fatal — fail closed), drops its keyring passphrase,
//! session and provider, then serves the ssh-agent protocol (via
//! `ssh-agent-lib`, the same stack goldwarden uses) on a 0600 unix
//! socket. Private keys live only in this process's memory, zeroized
//! on drop. The daemon writes nothing to disk and prints nothing, and
//! it disables core dumps before loading a key, so a crash cannot
//! write one either.
//!
//! Refusals (unknown key, SHA-1 ssh-rsa flag request) are returned as
//! errors from the session methods, which the library answers with
//! `SSH_AGENT_FAILURE` while keeping the connection usable.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cryptile_core::{ExposeSecret, Provider, Ref};
use secrecy::SecretString as SecStr;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::message::{Identity, PublicCredential, SignRequest};
use ssh_agent_lib::proto::{RSA_SHA2_256, RSA_SHA2_512};
use ssh_key::private::KeypairData;
use ssh_key::Signature;

use crate::state::{State, StateConfig};

// ---------------------------------------------------------------------------
// Key store
// ---------------------------------------------------------------------------

/// The smallest RSA modulus the daemon signs with.
const RSA_MIN_BITS: usize = 2048;

/// One loaded, ready-to-sign key. Nothing becomes a `KeyEntry` without
/// first producing a signature its own public half accepts (see
/// `build_key`), so a listed key is always a working key.
pub struct KeyEntry {
    /// Decrypted item label (used as the identity comment).
    pub comment: String,
    /// The public half: what the identities answer lists and what a
    /// sign request is matched against.
    public: ssh_key::public::KeyData,
    /// The signing material, prepared and validated once at load.
    signer: Signer,
}

/// An RSA key is assembled into `rsa`'s own type at load (and validated
/// there); every other kind stays in ssh-key's own type. Both variants
/// are handles, so a key entry stays small however large the key is.
enum Signer {
    SshKey(Arc<ssh_key::PrivateKey>),
    Rsa(Arc<rsa::RsaPrivateKey>),
}

impl std::fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("comment", &self.comment)
            .field(
                "fingerprint",
                &self
                    .public
                    .fingerprint(ssh_key::HashAlg::Sha256)
                    .to_string(),
            )
            .finish_non_exhaustive()
    }
}

impl KeyEntry {
    /// RSA signature with the hash the agent flags select.
    ///
    /// flags bit 2 (0x2) = rsa-sha2-256, bit 4 (0x4) = rsa-sha2-512
    /// (draft-miller-ssh-agent §3.6.1). Anything else on an RSA key —
    /// including flags 0, legacy SHA-1 `ssh-rsa` — is refused.
    fn sign_rsa(
        key: &rsa::RsaPrivateKey,
        data: &[u8],
        flags: u32,
    ) -> Result<Signature, AgentError> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::sha2::{Sha256, Sha512};
        use rsa::signature::SignatureEncoding as _;
        use rsa::traits::PublicKeyParts;
        use signature::Signer;

        let refuse = |reason: &str| AgentError::IO(std::io::Error::other(reason));
        if key.n().bits() < RSA_MIN_BITS {
            return Err(refuse("RSA key below the 2048-bit minimum"));
        }

        // Flag bits per draft-miller-ssh-agent §3.6.1 (constants from
        // ssh-agent-lib). Legacy SHA-1 `ssh-rsa` (flags 0) is refused:
        // deprecated by RFC 8332, off by default in modern OpenSSH.
        let (raw, hash_alg) = if flags & RSA_SHA2_512 != 0 {
            (
                SigningKey::<Sha512>::new(key.clone()).sign(data),
                ssh_key::HashAlg::Sha512,
            )
        } else if flags & RSA_SHA2_256 != 0 {
            (
                SigningKey::<Sha256>::new(key.clone()).sign(data),
                ssh_key::HashAlg::Sha256,
            )
        } else {
            return Err(refuse("ssh-rsa (SHA-1) signatures refused"));
        };
        Signature::new(
            ssh_key::Algorithm::Rsa {
                hash: Some(hash_alg),
            },
            raw.to_vec(),
        )
        .map_err(AgentError::other)
    }

    /// Sign per `req`. ed25519 and ECDSA-p256 sign natively through
    /// ssh-key's `Signer` impls; RSA dispatches on flags for the hash.
    /// RSA runs on the blocking pool: it is synchronous CPU work with
    /// no bound on key size, and on the daemon's single runtime thread
    /// a client piping requests for a large key would stall every
    /// other connection.
    pub async fn sign(&self, req: &SignRequest) -> Result<Signature, AgentError> {
        match &self.signer {
            Signer::Rsa(key) => {
                let key = Arc::clone(key);
                let (data, flags) = (req.data.clone(), req.flags);
                let signed =
                    tokio::task::spawn_blocking(move || Self::sign_rsa(&key, &data, flags));
                signed.await.map_err(|e| {
                    AgentError::IO(std::io::Error::other(format!("rsa signing task: {e}")))
                })?
            }
            Signer::SshKey(private) => {
                use signature::Signer as _;
                private
                    .key_data()
                    .try_sign(&req.data[..])
                    .map_err(AgentError::other)
            }
        }
    }

    /// The same, synchronously: the trial signature at load uses it.
    fn sign_in_place(&self, data: &[u8], flags: u32) -> Result<Signature, AgentError> {
        match &self.signer {
            Signer::Rsa(key) => Self::sign_rsa(key, data, flags),
            Signer::SshKey(private) => {
                use signature::Signer as _;
                private.key_data().try_sign(data).map_err(AgentError::other)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Loading: allowlist → decrypted keys (fail closed)
// ---------------------------------------------------------------------------

/// Parse an OpenSSH private key from its PEM armor, whatever the Base64
/// line width.
///
/// `ssh_key::PrivateKey::from_openssh` accepts only a body wrapped at
/// exactly the width its own encoder writes (70 columns). `ssh-keygen`
/// writes 70, but OpenSSL, Python and most editors wrap at 64, and the
/// decoder then fails with a misleading Base64 error. So the armor is
/// located from the text itself and the decoder is handed the raw bytes.
/// The armor's label is not compared by name: what makes the value an
/// OpenSSH private key is decided by the decoder, which accepts only that
/// structure, so a PEM block of any other type fails there.
///
/// Exactly one armor block is accepted. Anything but whitespace after
/// its END line — a second key, trailing data — is refused: `--allow`
/// names one key, not the first key in a field.
fn parse_openssh_key(value: &str) -> Result<ssh_key::PrivateKey, String> {
    use base64::Engine as _;
    use zeroize::Zeroizing;

    let is_marker = |line: &str, kind: &str| line.starts_with(kind) && line.ends_with("-----");
    // Pre-sized so appending never reallocates: a reallocated-away
    // buffer holding key material is one the wipe on drop never sees.
    let mut body = Zeroizing::new(String::with_capacity(value.len()));
    let mut inside = false;
    let mut after_end: Option<usize> = None;
    let mut offset = 0;
    for raw in value.split_inclusive('\n') {
        let line = raw.trim();
        if !inside {
            if is_marker(line, "-----BEGIN ") {
                inside = true;
            }
        } else if is_marker(line, "-----END ") {
            after_end = Some(offset + raw.len());
            break;
        } else {
            body.push_str(line);
        }
        offset += raw.len();
    }
    let end = match (inside, after_end) {
        (true, Some(end)) => end,
        _ => return Err("not an OpenSSH private key (no complete PEM armor)".to_string()),
    };
    if !value[end..].trim().is_empty() {
        return Err("more than one key, or trailing data, after the PEM armor".to_string());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|e| format!("Base64 body: {e}"));
    let der = Zeroizing::new(decoded?);
    ssh_key::PrivateKey::from_bytes(&der).map_err(|e| e.to_string())
}

/// Prefix a provider error's message with the allowlist ref it concerns while
/// keeping its class, so the CLI still maps a transport failure to exit 4 and
/// a missing item to exit 5.
fn name_ref(e: cryptile_core::ProviderError, spec: &str) -> cryptile_core::ProviderError {
    use cryptile_core::ProviderError::*;
    let named = |m: String| format!("--allow '{spec}': {m}");
    match e {
        Auth(m) => Auth(named(m)),
        Forbidden(m) => Forbidden(named(m)),
        NotFound(m) => NotFound(named(m)),
        Transport(m) => Transport(named(m)),
        Server(m) => Server(named(m)),
        BadRef(m) => BadRef(named(m)),
        Crypto(m) => Crypto(named(m)),
        NoSession => NoSession,
        AuthExpired => AuthExpired,
        TwoFactorRequired { providers } => TwoFactorRequired { providers },
    }
}

/// A parsed key must be usable for signing. A passphrase-protected key
/// parses (its public half is readable) but carries no plaintext secret, so
/// it would be listed and then refuse every signature; refuse it at startup
/// instead, naming the ref.
fn ensure_usable(parsed: &ssh_key::PrivateKey) -> Result<(), String> {
    if parsed.is_encrypted() {
        Err("encrypted SSH key (passphrase-protected); the daemon needs an unencrypted key".into())
    } else {
        Ok(())
    }
}

/// The message every key signs once at load to prove it can. The
/// signature is checked against the key's own public half and dropped;
/// it never leaves the process.
const TRIAL_MESSAGE: &[u8] = b"cryptile agent: startup self-check";

/// Turn one decrypted value into a ready key, or say why it cannot be
/// one. This is where every "listed, then refuses to sign" key is
/// caught: a value that is not a key, armor that does not decode, a
/// passphrase-protected key, and — by the trial signature — an RSA key
/// under 2048 bits, a hardware-backed (`sk-`) key, a key ssh-key does
/// not know how to sign with, and a file whose halves disagree.
fn build_key(comment: String, value: &str) -> Result<KeyEntry, String> {
    use signature::Verifier as _;

    if !crate::agent::looks_like_ssh_private_key(value) {
        return Err("value is not an SSH private key (refusing)".to_string());
    }
    let parsed = parse_openssh_key(value).map_err(|e| format!("unparseable SSH key: {e}"))?;
    ensure_usable(&parsed)?;

    let public = parsed.public_key().key_data().clone();
    let signer = if let KeypairData::Rsa(kp) = parsed.key_data() {
        // ssh-key 0.6.7's own TryFrom<&RsaKeypair> for rsa::RsaPrivateKey
        // feeds from_components vec![p, p] (upstream bug) and fails the
        // mandatory validate(); assemble from the real components instead.
        let component = |m: &ssh_key::Mpint| -> Result<rsa::BigUint, String> {
            let bytes = m
                .as_positive_bytes()
                .ok_or_else(|| "negative or malformed RSA component".to_string())?;
            Ok(rsa::BigUint::from_bytes_be(bytes))
        };
        let key = rsa::RsaPrivateKey::from_components(
            component(&kp.public.n)?,
            component(&kp.public.e)?,
            component(&kp.private.d)?,
            vec![component(&kp.private.p)?, component(&kp.private.q)?],
        )
        .map_err(|e| format!("unusable RSA key: {e}"))?;
        Signer::Rsa(Arc::new(key))
    } else {
        Signer::SshKey(Arc::new(parsed))
    };
    let entry = KeyEntry {
        comment,
        public,
        signer,
    };

    let signature = entry
        .sign_in_place(TRIAL_MESSAGE, RSA_SHA2_256)
        .map_err(|e| format!("key cannot sign: {e}"))?;
    entry
        .public
        .verify(TRIAL_MESSAGE, &signature)
        .map_err(|e| format!("its signatures do not verify under its own public key: {e}"))?;
    Ok(entry)
}

/// `build_key`, with the refusal naming the allowlist ref it concerns.
fn prepare_key(
    spec: &str,
    comment: String,
    value: &str,
) -> Result<KeyEntry, cryptile_core::ProviderError> {
    use cryptile_core::ProviderError::BadRef;
    build_key(comment, value).map_err(|reason| BadRef(format!("--allow '{spec}': {reason}")))
}

/// Resolve, decrypt and prepare every allowlisted ref. Any failure is
/// fatal and names the ref — never key material.
pub async fn load_keys(
    provider: &dyn Provider,
    session: &cryptile_core::Session,
    allow: &[String],
) -> Result<Vec<KeyEntry>, cryptile_core::ProviderError> {
    use cryptile_core::ProviderError::*;
    let mut keys = Vec::with_capacity(allow.len());
    for spec in allow {
        let r = Ref::parse(spec).map_err(|e| BadRef(format!("--allow '{spec}': {e}")))?;
        let secret = provider
            .get_secret(session, &r)
            .await
            .map_err(|e| name_ref(e, spec))?;
        let field = secret.field(&r.field).ok_or_else(|| {
            NotFound(format!("--allow '{spec}': field '{}' not present", r.field))
        })?;
        let comment = r.locus.rsplit('/').next().unwrap_or(spec).to_string();
        keys.push(prepare_key(spec, comment, field.expose_secret())?);
    }
    Ok(keys)
}

/// Typed daemon startup failure, mapped to exit-code classes by the CLI.
#[derive(Debug)]
pub enum StartError {
    /// Flag-level misuse — exit 2.
    Usage(String),
    /// Keyring and state failures — not logged in, no passphrase path,
    /// wrong passphrase, unreadable config — exit 3, the code every
    /// other subcommand returns for the same conditions.
    State(String),
    /// Provider-shaped failure (fetch, not-found) — classified by
    /// `die_provider`.
    Provider(cryptile_core::ProviderError),
    /// Operational failure past classification (socket lifecycle,
    /// server, process hardening) — exit 4 class.
    Fatal(String),
}

// ---------------------------------------------------------------------------
// Session (protocol handler)
// ---------------------------------------------------------------------------

/// The per-connection protocol handler. Cloned per connection from one
/// shared store (the clone is a handle, not a copy of any key); every
/// mutator default (add/remove/lock/...) already fails closed as FAILURE.
#[derive(Clone)]
pub struct VaultAgent {
    keys: Arc<[KeyEntry]>,
}

impl VaultAgent {
    pub fn new(keys: Vec<KeyEntry>) -> Self {
        Self { keys: keys.into() }
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for VaultAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Ok(self
            .keys
            .iter()
            .map(|k| Identity {
                credential: PublicCredential::Key(k.public.clone()),
                comment: k.comment.clone(),
            })
            .collect())
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let wanted = request.credential.key_data();
        let entry = self
            .keys
            .iter()
            .find(|k| &k.public == wanted)
            .ok_or_else(|| {
                AgentError::IO(std::io::Error::other(
                    "sign request for a key not on the allowlist",
                ))
            })?;
        entry.sign(&request).await
    }
}

// ---------------------------------------------------------------------------
// Socket lifecycle
// ---------------------------------------------------------------------------

/// The daemon's socket file name.
const SOCKET_NAME: &str = "cryptile-agent.sock";

/// How long the startup probe waits for an answer before a socket at
/// the target path counts as live: a listener with a full backlog
/// neither accepts nor refuses, and startup must not hang on it.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Resolve the socket path: `--socket` overrides; otherwise the socket
/// file inside `$XDG_RUNTIME_DIR`, or inside the system temp directory
/// when that variable is unset (or empty).
pub fn default_socket_path() -> PathBuf {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty());
    socket_path_in(runtime_dir, std::env::temp_dir())
}

/// The socket path for a runtime directory and a fallback, with no
/// environment access, so the rule is unit-testable.
fn socket_path_in(xdg_runtime_dir: Option<std::ffi::OsString>, fallback: PathBuf) -> PathBuf {
    match xdg_runtime_dir {
        // An empty value would otherwise make the name relative to the
        // working directory; it counts as unset.
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join(SOCKET_NAME),
        _ => fallback.join(SOCKET_NAME),
    }
}

/// What connecting to an existing socket path showed.
enum Probe {
    /// Something accepted the connection: a live agent or a squatter.
    Accepts,
    /// The connection was refused: a socket file nobody listens on.
    Refused,
    /// Neither accepted nor refused — a full backlog answers EAGAIN at
    /// once, an unresponsive one not within `PROBE_TIMEOUT`. Live either
    /// way.
    Unanswered,
    /// Any other error (not a socket, a dangling symlink, permission).
    Failed(std::io::Error),
}

async fn probe(path: &Path) -> Probe {
    use std::io::ErrorKind;
    match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(_stream)) => Probe::Accepts,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Probe::Refused,
        // A non-blocking connect to a listener with a full backlog returns
        // EAGAIN at once: neither accepted nor refused. Live all the same.
        Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => Probe::Unanswered,
        Ok(Err(e)) => Probe::Failed(e),
        Err(_elapsed) => Probe::Unanswered,
    }
}

/// Set the process file-creation mask; returns the previous mask.
fn set_umask(mask: u32) -> u32 {
    // SAFETY: umask(2) reads one integer argument and writes nothing.
    unsafe { libc::umask(mask as libc::mode_t) as u32 }
}

/// Bind the socket per the lifecycle contract. Never steal a socket
/// that is (or may be) live; reclaim only a dead socket file, never any
/// other file; and create the socket owner-only from its first moment,
/// whatever the umask the daemon was started under.
async fn bind_socket(path: &Path) -> Result<tokio::net::UnixListener, String> {
    let name = path.display().to_string();
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspecting {name}: {e}")),
        Ok(meta) => match probe(path).await {
            Probe::Accepts => {
                return Err(format!(
                    "refusing to steal existing socket {name}; stop its owner or pass --socket"
                ))
            }
            Probe::Unanswered => {
                return Err(format!(
                    "refusing to steal existing socket {name} (it neither accepts nor refuses \
                     connections); stop its owner or pass --socket"
                ))
            }
            Probe::Refused => {
                // connect(2) is refused by any non-socket file too. Only
                // a socket file is removed: a path mistyped onto a key or
                // a config file must survive the mistake.
                use std::os::unix::fs::FileTypeExt as _;
                if !meta.file_type().is_socket() {
                    return Err(format!(
                        "{name} exists and is not a socket; remove it or pass --socket"
                    ));
                }
                std::fs::remove_file(path)
                    .map_err(|e| format!("removing dead socket {name}: {e}"))?;
            }
            Probe::Failed(e) => {
                return Err(format!(
                    "existing socket {name} is unusable ({e}); remove it or pass --socket"
                ))
            }
        },
    }

    // bind(2) creates the inode with 0777 & ~umask and starts listening
    // at once; a later chmod would leave a window in which the socket
    // is reachable by group or other. A 077 mask closes the window:
    // the socket never exists with wider permissions than 0600.
    let previous = set_umask(0o077);
    let bound = tokio::net::UnixListener::bind(path);
    set_umask(previous);
    let listener = bound.map_err(|e| format!("binding {name}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("setting mode on {name}: {e}"))?;
    }
    Ok(listener)
}

/// Removes the socket file when dropped, so every exit path after a
/// successful bind — a shutdown signal, a server error, a panic unwinding
/// through `run` — leaves no dead path behind. The shutdown signals are
/// registered before the bind (see `Shutdown`), so none can kill the
/// process and skip this drop.
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The shutdown signals — SIGINT, SIGTERM and SIGHUP (a closing terminal)
/// — registered as one waitable set.
///
/// They MUST be registered before the socket exists. A signal that lands
/// after the bind but before its handler is in place keeps its default
/// meaning: it kills the process outright, and the socket file stays
/// behind, because no destructor runs. A client can connect the instant the
/// socket is bound, so there is no safe "later". Registered first, a signal
/// is queued for the daemon whenever it arrives.
struct Shutdown {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

impl Shutdown {
    fn register() -> std::io::Result<Shutdown> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Shutdown {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    /// Resolves once any shutdown signal has arrived. The caller then
    /// returns normally, so the socket guard removes the file and the keys
    /// are wiped on the way out — never `process::exit`, which skips both.
    async fn recv(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.int.recv() => {}
            _ = self.hup.recv() => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Process hardening
// ---------------------------------------------------------------------------

/// Make a crash unable to put key material on disk: core dumps are
/// disabled outright. Called before any key is loaded. A failure to set
/// the limit is fatal — the daemon's whole posture is that keys never
/// reach disk.
fn disable_core_dumps() -> Result<(), String> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit(2) reads one struct through the given pointer
    // and writes nothing.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc != 0 {
        return Err(format!(
            "disabling core dumps (setrlimit RLIMIT_CORE): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Clear the dumpable flag. Beyond core dumps (already off), this keeps
/// same-user processes out of this one's memory: `/proc/<pid>/mem`,
/// `ptrace`, the environment and the fds all become root-owned. Best
/// effort — a sandbox may refuse it, and the core-dump limit already
/// holds — so a refusal is reported, not fatal.
fn clear_dumpable_flag() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes one integer and no pointers.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Run the daemon: harden, load keys, bind, serve until signaled.
pub async fn run(
    state: &State,
    allow: &[String],
    socket: Option<String>,
    passphrase_env: Option<String>,
) -> Result<(), StartError> {
    if allow.is_empty() {
        return Err(StartError::Usage(
            "cryptile agent requires at least one --allow 'vw://collection/item#field' \
             (fail-closed: no keys are exposed by default)"
                .into(),
        ));
    }
    let socket_path = socket
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    if !socket_path.is_absolute() {
        return Err(StartError::Usage(format!(
            "socket path {} is not absolute; ssh clients resolve SSH_AUTH_SOCK from their own \
             working directory, so it must be — pass an absolute --socket",
            socket_path.display()
        )));
    }

    // In place before anything secret is in memory.
    disable_core_dumps().map_err(StartError::Fatal)?;
    if let Err(e) = clear_dumpable_flag() {
        eprintln!(
            "cryptile agent: warning: could not clear the dumpable flag ({e}); core dumps stay disabled"
        );
    }

    // --- load phase: state → session → keys. On return only the keys
    // are left: the passphrase copy, the config, the provider and the
    // vault session are all dropped inside `load`. ---
    let keys = load(state, allow, passphrase_env).await?;

    // Before the socket exists: see `Shutdown`. Registered any later, a
    // signal landing between the bind and the registration would kill the
    // process outright and leave the socket file behind.
    let mut shutdown = Shutdown::register()
        .map_err(|e| StartError::Fatal(format!("shutdown signal handler: {e}")))?;

    let listener = bind_socket(&socket_path).await.map_err(StartError::Fatal)?;
    let _socket_file = SocketFile(socket_path.clone());

    eprintln!(
        "cryptile agent: serving {} key(s) on {}",
        keys.len(),
        socket_path.display()
    );

    tokio::select! {
        // `_socket_file` is alive on every path out of here, so its drop
        // removes the socket whether a signal or the server ended the run.
        _ = shutdown.recv() => Ok(()),
        result = ssh_agent_lib::agent::listen(listener, VaultAgent::new(keys)) => {
            result.map_err(|e| StartError::Fatal(format!("agent server: {e}")))
        }
    }
}

/// The load phase on its own, so that the copies it makes — the keyring
/// passphrase above all — do not outlive it. (The environment a
/// `--passphrase-env` value was read from belongs to the caller; the
/// non-dumpable flag keeps it from other same-user processes.)
async fn load(
    state: &State,
    allow: &[String],
    passphrase_env: Option<String>,
) -> Result<Vec<KeyEntry>, StartError> {
    if !state.logged_in() {
        return Err(StartError::State(
            "not logged in; run `cryptile login`".into(),
        ));
    }
    let cfg: StateConfig = state
        .load_config()
        .map_err(|e| StartError::State(format!("config: {e}")))?;
    let passphrase: SecStr = match passphrase_env {
        Some(var) => {
            let v = std::env::var(&var).map_err(|_| {
                StartError::State(format!(
                    "env var '{var}' (keyring passphrase) is not set or not valid UTF-8"
                ))
            })?;
            SecStr::from(v)
        }
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(StartError::State(
                    "no passphrase path: pass --passphrase-env VAR or run on a TTY".into(),
                ));
            }
            rpassword::prompt_password("keyring passphrase: ")
                .map(SecStr::from)
                .map_err(|e| StartError::State(format!("passphrase prompt: {e}")))?
        }
    };
    let session = state
        .load_session(&passphrase)
        .map_err(|e| StartError::State(format!("unsealing keyring: {e}")))?;
    let provider = crate::registry::open(&session.provider, Some(&cfg.server), None)
        .map_err(StartError::Usage)?;
    let keys = load_keys(provider.as_ref(), &session, allow)
        .await
        .map_err(StartError::Provider)?;
    drop(session); // no vault I/O after startup: tokens go, keys stay
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Verifier as _;
    use ssh_agent_lib::agent::Session as _;
    use ssh_agent_lib::proto::message::PublicCredential;

    /// Any PEM line width parses. The library's own decoder accepts only its
    /// encoder's 70 columns, so a 64-column body (OpenSSL, Python, editors),
    /// a wider one, an unwrapped one and a CRLF body are all valid keys.
    #[test]
    fn openssh_key_parses_at_any_wrap_width() {
        use ssh_key::rand_core::OsRng;
        let kp = ssh_key::private::Ed25519Keypair::random(&mut OsRng);
        let key =
            ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(kp), "wrap").unwrap();
        let native = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let (begin, end) = armor_lines();
        let joined: String = native
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim_end)
            .collect();
        for (name, width, eol) in [
            ("64-column LF", 64, "\n"),
            ("64-column CRLF", 64, "\r\n"),
            ("76-column LF", 76, "\n"),
            ("unwrapped", usize::MAX, "\n"),
        ] {
            let mut rewrapped = begin.clone();
            rewrapped.push_str(eol);
            for chunk in joined.as_bytes().chunks(width) {
                rewrapped.push_str(std::str::from_utf8(chunk).unwrap());
                rewrapped.push_str(eol);
            }
            rewrapped.push_str(&end);
            let parsed = parse_openssh_key(&rewrapped).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                parsed.to_openssh(ssh_key::LineEnding::LF).unwrap().as_str(),
                native.as_str(),
                "{name}: re-encoded key differs"
            );
        }
    }

    /// The BEGIN and END lines of the armor, taken from the library's own
    /// encoder so the marker is spelled nowhere in this repository.
    fn armor_lines() -> (String, String) {
        use ssh_key::rand_core::OsRng;
        let kp = ssh_key::private::Ed25519Keypair::random(&mut OsRng);
        let key =
            ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(kp), "a").unwrap();
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        (
            pem.lines().next().unwrap().to_string(),
            pem.lines().last().unwrap().to_string(),
        )
    }

    /// Fail closed: no armor, a truncated body, and bytes that are not an
    /// OpenSSH key structure are all refused.
    #[test]
    fn key_that_is_not_an_openssh_private_key_is_refused() {
        let (begin, end) = armor_lines();
        assert!(parse_openssh_key("not a key").is_err());
        assert!(parse_openssh_key(&format!("{begin}\nAAAA\n{end}")).is_err());
        assert!(parse_openssh_key(&format!("{begin}\nAAAA\n")).is_err());
        // A PEM block of another type (a certificate here) is not an OpenSSH
        // private key, whatever its label says.
        let other = format!(
            "-----BEGIN {}-----\nAAAA\n-----END {}-----",
            "CERTIFICATE", "CERTIFICATE"
        );
        assert!(parse_openssh_key(&other).is_err());
    }

    /// `--allow` names one key. Whitespace after the END line is fine; a
    /// second key or any other data is not — the first key in a field is
    /// not what the operator named.
    #[test]
    fn trailing_content_after_the_armor_is_refused() {
        let native = random_key("ed25519")
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let native = native.as_str();
        let (begin, end) = armor_lines();
        assert!(parse_openssh_key(&format!("{native}\n\n   \n")).is_ok());
        assert!(parse_openssh_key(&format!("{native}\n{native}")).is_err());
        assert!(parse_openssh_key(&format!("{native}\ntrailing data")).is_err());
        assert!(
            parse_openssh_key(&format!("{begin}\nAAAA\n{end}\n{begin}\nAAAA\n{end}")).is_err(),
            "two garbage blocks"
        );
    }

    /// An armored OpenSSH envelope whose private section is opaque
    /// ciphertext, with cipher and KDF named: what a passphrase-protected
    /// key looks like to the parser. Assembled by hand around a throwaway
    /// public half, so no private key material exists anywhere.
    fn encrypted_armored_key() -> String {
        fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        use base64::Engine as _;
        use ssh_key::rand_core::OsRng;
        let kp = ssh_key::private::Ed25519Keypair::random(&mut OsRng);
        let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(kp), "e").unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"openssh-key-v1\0");
        put_string(&mut bytes, b"aes256-ctr");
        put_string(&mut bytes, b"bcrypt");
        put_string(&mut bytes, &[0u8; 16]); // kdf options: opaque salt
        bytes.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut bytes, &key.public_key().to_bytes().unwrap());
        put_string(&mut bytes, &[7u8; 32]); // private section: opaque ciphertext, block-aligned
        let body = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let (begin, end) = armor_lines();
        format!("{begin}\n{body}\n{end}")
    }

    /// A passphrase-protected key parses into an "encrypted" placeholder:
    /// it has a readable public half and no usable secret. It must be
    /// refused at startup rather than listed and left unable to sign.
    #[test]
    fn encrypted_key_is_refused_at_startup() {
        let armored = encrypted_armored_key();
        // Whichever layer refuses it, the load fails naming the ref and
        // the key never becomes usable.
        let err = prepare_key("vw://shared/locked#private_key", "locked".into(), &armored)
            .expect_err("encrypted key refused");
        match err {
            cryptile_core::ProviderError::BadRef(m) => {
                assert!(
                    m.contains("--allow 'vw://shared/locked#private_key'"),
                    "names the ref: {m}"
                );
            }
            other => panic!("class changed: {other:?}"),
        }
        match parse_openssh_key(&armored) {
            Err(_) => {}
            Ok(parsed) => assert!(ensure_usable(&parsed).is_err(), "encrypted key accepted"),
        }
        // And the plain, unencrypted form of a key is accepted.
        drop(entry("ed25519"));
    }

    /// Every way a listed key could be dead is caught at load, naming the
    /// ref: armor that is not a key, an incomplete armor, a value that is
    /// not a key at all.
    #[test]
    fn a_key_that_cannot_sign_aborts_the_load_naming_the_ref() {
        use cryptile_core::ProviderError::BadRef;
        let spec = "vw://shared/dead#private_key";
        let (begin, end) = armor_lines();
        let refused = |value: &str| match prepare_key(spec, "dead".into(), value) {
            Err(BadRef(m)) => {
                assert!(
                    m.contains(&format!("--allow '{spec}': ")),
                    "names the ref: {m}"
                );
                m
            }
            Err(other) => panic!("class changed: {other:?}"),
            Ok(_) => panic!("accepted: {value}"),
        };
        assert!(refused(&format!("{begin}\nAAAA\n{end}")).contains("unparseable"));
        assert!(refused(&format!("{begin}\nAAAA\n")).contains("unparseable"));
        assert!(refused("hunter2").contains("not an SSH private key"));
        refused(&encrypted_armored_key());
        // A second key after the END line is trailing data, not a key.
        let native = random_key("ed25519")
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let native = native.as_str();
        assert!(
            refused(&format!("{native}\n{native}")).contains("trailing"),
            "two keys in one value"
        );
    }

    /// A fetch failure names the allowlist ref and keeps its class: the CLI
    /// maps a missing item to exit 5 and a transport failure to exit 4.
    #[test]
    fn fetch_failure_keeps_its_class_and_names_the_ref() {
        use cryptile_core::ProviderError::*;
        match name_ref(Transport("connection refused".into()), "vw://a/b#k") {
            Transport(m) => assert_eq!(m, "--allow 'vw://a/b#k': connection refused"),
            other => panic!("class lost: {other:?}"),
        }
        match name_ref(NotFound("no such item".into()), "vw://a/b#k") {
            NotFound(m) => assert!(m.starts_with("--allow 'vw://a/b#k': no such item")),
            other => panic!("class lost: {other:?}"),
        }
    }

    /// An RSA key under 2048 bits can arrive in a stored file (the library
    /// only refuses to generate one). The load path refuses it outright,
    /// and the signing path refuses it again on its own.
    #[test]
    fn rsa_key_below_2048_bits_is_refused() {
        use ssh_key::rand_core::OsRng;
        let small = rsa::RsaPrivateKey::new(&mut OsRng, 1024).unwrap();
        let armored = ssh_key::PrivateKey::new(
            KeypairData::Rsa(ssh_key::private::RsaKeypair::try_from(&small).unwrap()),
            "small",
        )
        .unwrap();
        let public = armored.public_key().key_data().clone();
        let pem = armored.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let err =
            build_key("small".into(), pem.as_str()).expect_err("an undersized RSA key prepared");
        assert!(err.contains("2048"), "{err}");

        let entry = KeyEntry {
            comment: "small".into(),
            public,
            signer: Signer::Rsa(Arc::new(small)),
        };
        assert!(sign_now(&entry, RSA_SHA2_256).is_err());
        assert!(sign_now(&entry, RSA_SHA2_512).is_err());
    }

    /// Default socket path: inside the runtime directory when it is set,
    /// inside the fallback otherwise — and an empty runtime directory
    /// counts as unset rather than making the name relative.
    #[test]
    fn socket_path_follows_the_runtime_directory() {
        assert_eq!(
            socket_path_in(Some("/run/user/1000".into()), "/tmp/fallback".into()),
            PathBuf::from("/run/user/1000/cryptile-agent.sock")
        );
        assert_eq!(
            socket_path_in(None, "/tmp/fallback".into()),
            PathBuf::from("/tmp/fallback/cryptile-agent.sock")
        );
        assert_eq!(
            socket_path_in(Some("".into()), "/tmp/fallback".into()),
            PathBuf::from("/tmp/fallback/cryptile-agent.sock")
        );
    }

    /// The guard removes the socket file on every drop.
    #[test]
    fn socket_file_guard_removes_the_path_on_drop() {
        let path =
            std::env::temp_dir().join(format!("cryptile-agentd-guard-{}.sock", std::process::id()));
        std::fs::write(&path, b"placeholder").unwrap();
        {
            let _guard = SocketFile(path.clone());
            assert!(path.exists());
        }
        assert!(!path.exists());
    }

    /// Throwaway in-process key of the given family; nothing touches disk.
    fn random_key(kind: &str) -> ssh_key::PrivateKey {
        let mut rng = ssh_key::rand_core::OsRng;
        match kind {
            "ed25519" => {
                ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::random(&mut rng))
            }
            "rsa" => ssh_key::PrivateKey::from(
                ssh_key::private::RsaKeypair::random(&mut rng, 2048).expect("rsa gen"),
            ),
            "p256" => ssh_key::PrivateKey::from(
                ssh_key::private::EcdsaKeypair::random(&mut rng, ssh_key::EcdsaCurve::NistP256)
                    .expect("p256 gen"),
            ),
            other => panic!("unknown kind {other}"),
        }
    }

    /// A loaded key of the given family, built through the real load path
    /// (armor → parse → prepare → trial signature).
    fn entry(kind: &str) -> KeyEntry {
        let pem = random_key(kind)
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        build_key(format!("{kind}-comment"), pem.as_str()).expect("a fresh key prepares")
    }

    fn sign_req(k: &KeyEntry, flags: u32) -> SignRequest {
        SignRequest {
            credential: PublicCredential::Key(k.public.clone()),
            data: b"test payload for signing".to_vec(),
            flags,
        }
    }

    /// Sign through the real path (the blocking pool for RSA) on a
    /// single-thread runtime, as the daemon runs it.
    fn sign_now(k: &KeyEntry, flags: u32) -> Result<Signature, AgentError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(k.sign(&sign_req(k, flags)))
    }

    #[test]
    fn ed25519_signs_and_verifies_against_listed_public_key() {
        let k = entry("ed25519");
        let sig = sign_now(&k, 0).expect("ed25519 signs");
        k.public
            .verify(b"test payload for signing", &sig)
            .expect("verifies");
    }

    #[test]
    fn ecdsa_p256_signs_and_verifies_against_listed_public_key() {
        let k = entry("p256");
        let sig = sign_now(&k, 0).expect("p256 signs");
        k.public
            .verify(b"test payload for signing", &sig)
            .expect("verifies");
    }

    #[test]
    fn rsa_flags_512_and_256_sign_with_matching_hash() {
        let k = entry("rsa");
        let sig512 = sign_now(&k, RSA_SHA2_512).expect("sha512 signs");
        assert!(matches!(
            sig512.algorithm(),
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512)
            }
        ));
        k.public
            .verify(b"test payload for signing", &sig512)
            .expect("rsa-sha2-512 verifies");

        let sig256 = sign_now(&k, RSA_SHA2_256).expect("sha256 signs");
        assert!(matches!(
            sig256.algorithm(),
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha256)
            }
        ));
        k.public
            .verify(b"test payload for signing", &sig256)
            .expect("rsa-sha2-256 verifies");
    }

    #[test]
    fn rsa_flags_zero_is_refused() {
        let k = entry("rsa");
        let err = sign_now(&k, 0).expect_err("sha-1 refused");
        assert!(
            err.to_string().to_lowercase().contains("refused"),
            "refusal should name the sha-1 refusal: {err}"
        );
    }

    #[test]
    fn sign_request_for_unknown_key_is_refused() {
        let known = entry("ed25519");
        let stranger = entry("ed25519");
        let mut agent = VaultAgent::new(vec![known]);
        let req = SignRequest {
            credential: PublicCredential::Key(stranger.public.clone()),
            data: b"payload".to_vec(),
            flags: 0,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(async { agent.sign(req).await })
            .expect_err("unknown key refused");
        assert!(
            err.to_string()
                .to_lowercase()
                .contains("not on the allowlist"),
            "refusal should name the allowlist: {err}"
        );
    }

    #[test]
    fn debug_of_key_entry_leaks_no_key_material() {
        let pem = random_key("ed25519")
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let k = build_key("ed25519-comment".into(), pem.as_str()).unwrap();
        let dbg = format!("{k:?}");
        assert!(dbg.contains("ed25519-comment"));
        assert!(dbg.contains("SHA256:"));
        // Neither end of the serialized private form appears, and the
        // output is too short to hold one.
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim_end)
            .collect();
        let head: String = body.chars().take(32).collect();
        let tail: String = body.chars().skip(body.len() - 32).collect();
        for probe in [head, tail] {
            let probe = probe.to_ascii_lowercase();
            assert!(
                !dbg.to_ascii_lowercase().contains(&probe),
                "Debug carries key material: {dbg}"
            );
        }
        assert!(dbg.len() < 200, "Debug output is unexpectedly long: {dbg}");
    }
}
