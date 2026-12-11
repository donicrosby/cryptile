// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! `cryptile agent`: an ssh-agent protocol daemon over vault keys.
//!
//! The daemon loads exactly the allowlisted vault refs at startup
//! (resolve → decrypt → sniff → parse; any failure is fatal — fail
//! closed), drops its session, then serves the ssh-agent protocol
//! (via `ssh-agent-lib`, the same stack goldwarden uses) on a 0600 unix
//! socket. Private keys live only in memory, zeroized on drop; nothing is
//! ever written to disk or printed.
//!
//! Refusals (unknown key, SHA-1 ssh-rsa flag request) surface as
//! `AgentError::Other` from the session methods, which the library maps to
//! `SSH_AGENT_FAILURE` while keeping the connection usable.

use std::io::IsTerminal;
use std::path::PathBuf;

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

/// One loaded, ready-to-sign key.
#[derive(Clone)]
pub struct KeyEntry {
    /// Decrypted item label (used as the identity comment).
    pub comment: String,
    /// The parsed private key (its `Signer` impls produce `ssh_key::Signature`s).
    pub private: ssh_key::PrivateKey,
}

impl std::fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("comment", &self.comment)
            .field(
                "fingerprint",
                &self
                    .private
                    .fingerprint(ssh_key::HashAlg::Sha256)
                    .to_string(),
            )
            .finish_non_exhaustive()
    }
}

impl KeyEntry {
    /// Sign with the RSA hash the agent flags select.
    ///
    /// flags bit 2 (0x2) = rsa-sha2-256, bit 4 (0x4) = rsa-sha2-512
    /// (draft-miller-ssh-agent §3.6.1). Anything else on an RSA key —
    /// including flags 0, legacy SHA-1 `ssh-rsa` — is refused.
    fn sign_rsa(&self, data: &[u8], flags: u32) -> Result<Signature, AgentError> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::sha2::{Sha256, Sha512};
        use rsa::signature::SignatureEncoding as _;
        use rsa::traits::PublicKeyParts;
        use signature::Signer;

        let KeypairData::Rsa(kp) = self.private.key_data() else {
            return Err(AgentError::IO(std::io::Error::other("not an RSA key")));
        };
        // ssh-key 0.6.7's own TryFrom<&RsaKeypair> for rsa::RsaPrivateKey
        // feeds from_components vec![p, p] (upstream bug) and fails the
        // mandatory validate(); assemble from the real components instead.
        let mp = |m: &ssh_key::Mpint| -> Result<rsa::BigUint, AgentError> {
            let bytes = m.as_positive_bytes().ok_or_else(|| {
                AgentError::IO(std::io::Error::other("negative or malformed RSA component"))
            })?;
            Ok(rsa::BigUint::from_bytes_be(bytes))
        };
        let key = rsa::RsaPrivateKey::from_components(
            mp(&kp.public.n)?,
            mp(&kp.public.e)?,
            mp(&kp.private.d)?,
            vec![mp(&kp.private.p)?, mp(&kp.private.q)?],
        )
        .map_err(AgentError::other)?;
        if key.n().bits() < 2048 {
            return Err(AgentError::IO(std::io::Error::other(
                "RSA key below the 2048-bit minimum",
            )));
        }

        // Flag bits per draft-miller-ssh-agent §3.6.1 (constants from
        // ssh-agent-lib). Legacy SHA-1 `ssh-rsa` (flags 0) is refused:
        // deprecated by RFC 8332, off by default in modern OpenSSH.
        let (raw, hash_alg) = if flags & RSA_SHA2_512 != 0 {
            (
                SigningKey::<Sha512>::new(key).sign(data),
                ssh_key::HashAlg::Sha512,
            )
        } else if flags & RSA_SHA2_256 != 0 {
            (
                SigningKey::<Sha256>::new(key).sign(data),
                ssh_key::HashAlg::Sha256,
            )
        } else {
            return Err(AgentError::IO(std::io::Error::other(
                "ssh-rsa (SHA-1) signatures refused",
            )));
        };
        Signature::new(
            ssh_key::Algorithm::Rsa {
                hash: Some(hash_alg),
            },
            raw.to_vec(),
        )
        .map_err(AgentError::other)
    }

    /// Sign `data` per the `SignRequest` flags. ed25519 and ECDSA-p256
    /// sign natively through ssh-key's `Signer` impls; RSA dispatches on
    /// flags for the hash.
    pub fn sign(&self, req: &SignRequest) -> Result<Signature, AgentError> {
        match self.private.key_data() {
            KeypairData::Rsa(_) => self.sign_rsa(&req.data, req.flags),
            other => {
                use signature::Signer;
                let sig = other.try_sign(&req.data[..]).map_err(AgentError::other)?;
                Ok(sig)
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
fn parse_openssh_key(value: &str) -> Result<ssh_key::PrivateKey, String> {
    use base64::Engine as _;
    use zeroize::Zeroizing;

    let mut body = Zeroizing::new(String::new());
    let mut inside = false;
    let mut ended = false;
    for raw in value.lines() {
        let line = raw.trim();
        if !inside {
            if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
                inside = true;
            }
            continue;
        }
        if line.starts_with("-----END ") && line.ends_with("-----") {
            ended = true;
            break;
        }
        body.push_str(line);
    }
    let decoded = match (inside, ended) {
        (true, true) => base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|e| format!("Base64 body: {e}")),
        _ => Err("not an OpenSSH private key (no complete PEM armor)".to_string()),
    };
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

/// Resolve, decrypt, sniff, and parse every allowlisted ref. Any failure is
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
        let value = field.expose_secret();
        if !crate::agent::looks_like_ssh_private_key(value) {
            return Err(BadRef(format!(
                "--allow '{spec}': value is not an SSH private key (refusing)"
            )));
        }
        let parsed = parse_openssh_key(value)
            .map_err(|e| BadRef(format!("--allow '{spec}': unparseable SSH key: {e}")))?;
        ensure_usable(&parsed).map_err(|e| BadRef(format!("--allow '{spec}': {e}")))?;
        let comment = r.locus.rsplit('/').next().unwrap_or(spec).to_string();
        keys.push(KeyEntry {
            comment,
            private: parsed,
        });
    }
    Ok(keys)
}

/// Typed daemon startup failure, mapped to exit-code classes by the CLI.
#[derive(Debug)]
pub enum StartError {
    /// Flag-level misuse — exit 2.
    Usage(String),
    /// Provider-shaped failure (auth/state/fetch/not-found) — classified
    /// by `die_provider`.
    Provider(cryptile_core::ProviderError),
    /// Operational failure past classification (socket lifecycle, server) —
    /// exit 4 class.
    Fatal(String),
}

// ---------------------------------------------------------------------------
// Session (protocol handler)
// ---------------------------------------------------------------------------

/// The per-connection protocol handler. Cloned from the shared store; every
/// mutator default (add/remove/lock/...) already fails closed as FAILURE.
#[derive(Clone)]
pub struct VaultAgent {
    keys: Vec<KeyEntry>,
}

impl VaultAgent {
    pub fn new(keys: Vec<KeyEntry>) -> Self {
        Self { keys }
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for VaultAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Ok(self
            .keys
            .iter()
            .map(|k| Identity {
                credential: PublicCredential::Key(k.private.public_key().key_data().clone()),
                comment: k.comment.clone(),
            })
            .collect())
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let wanted = request.credential.key_data();
        let entry = self
            .keys
            .iter()
            .find(|k| k.private.public_key().key_data() == wanted)
            .ok_or_else(|| {
                AgentError::IO(std::io::Error::other(
                    "sign request for a key not on the allowlist",
                ))
            })?;
        entry.sign(&request)
    }
}

// ---------------------------------------------------------------------------
// Socket lifecycle
// ---------------------------------------------------------------------------

/// The daemon's socket file name.
const SOCKET_NAME: &str = "cryptile-agent.sock";

/// Resolve the socket path: `--socket` overrides; otherwise the socket file
/// inside `$XDG_RUNTIME_DIR`, or inside the system temp directory when that
/// variable is unset.
pub fn default_socket_path() -> PathBuf {
    socket_path_in(std::env::var_os("XDG_RUNTIME_DIR"), std::env::temp_dir())
}

/// The socket path for a runtime directory and a fallback, with no
/// environment access, so the rule is unit-testable.
fn socket_path_in(xdg_runtime_dir: Option<std::ffi::OsString>, fallback: PathBuf) -> PathBuf {
    match xdg_runtime_dir {
        Some(dir) => PathBuf::from(dir).join(SOCKET_NAME),
        None => fallback.join(SOCKET_NAME),
    }
}

/// Bind the socket per the lifecycle contract: refuse to steal a
/// connectable socket (live agent or squatting process), reclaim a path
/// whose connections are refused, enforce 0600.
fn bind_socket(path: &std::path::Path) -> Result<tokio::net::UnixListener, String> {
    if path.exists() {
        match std::os::unix::net::UnixStream::connect(path) {
            // Someone answers (or at least accepts) — never steal.
            Ok(_) => {
                return Err(format!(
                    "refusing to steal existing socket {}; \
                     stop its owner or pass --socket",
                    path.display()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)
                    .map_err(|e| format!("removing dead socket {}: {e}", path.display()))?;
            }
            Err(e) => {
                return Err(format!(
                    "existing socket {} is unusable ({e}); remove it or pass --socket",
                    path.display()
                ))
            }
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|e| format!("binding {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("setting mode on {}: {e}", path.display()))?;
    }
    Ok(listener)
}

/// Signal-gated socket unlink. Runs alongside `listen`; on SIGINT/SIGTERM
/// the socket file is removed so no dead path is left behind.
async fn unlink_on_signal(path: PathBuf) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    let _ = std::fs::remove_file(&path);
    std::process::exit(0);
}

/// Run the daemon: load keys, bind, serve until signaled.
pub async fn run(
    state: &State,
    allow: &[String],
    socket: Option<String>,
    passphrase_env: Option<String>,
) -> Result<(), StartError> {
    use cryptile_core::ProviderError::*;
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

    // --- load phase: state → session → keys → drop session ---
    if !state.logged_in() {
        return Err(StartError::Provider(Auth(
            "not logged in; run `cryptile login`".into(),
        )));
    }
    let cfg: StateConfig = state
        .load_config()
        .map_err(|e| StartError::Fatal(format!("config: {e}")))?;
    let passphrase: SecStr = match passphrase_env {
        Some(var) => {
            let v = std::env::var(&var).map_err(|_| {
                StartError::Provider(Auth(format!(
                    "env var '{var}' (keyring passphrase) is not set"
                )))
            })?;
            SecStr::from(v)
        }
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(StartError::Provider(Auth(
                    "no passphrase path: pass --passphrase-env VAR or run on a TTY".into(),
                )));
            }
            rpassword::prompt_password("keyring passphrase: ")
                .map(SecStr::from)
                .map_err(|e| StartError::Fatal(format!("passphrase prompt: {e}")))?
        }
    };
    let session = state
        .load_session(&passphrase)
        .map_err(|e| StartError::Fatal(format!("unsealing keyring: {e}")))?;
    let provider = crate::registry::open(&session.provider, Some(&cfg.server), None)
        .map_err(StartError::Usage)?;
    let keys = load_keys(provider.as_ref(), &session, allow)
        .await
        .map_err(StartError::Provider)?;
    drop(session); // no vault I/O after startup: tokens go, keys stay

    let listener = bind_socket(&socket_path).map_err(StartError::Fatal)?;

    eprintln!(
        "cryptile agent: serving {} key(s) on {}",
        keys.len(),
        socket_path.display()
    );

    let unlink_path = socket_path.clone();
    tokio::spawn(unlink_on_signal(unlink_path));

    ssh_agent_lib::agent::listen(listener, VaultAgent::new(keys))
        .await
        .map_err(|e| StartError::Fatal(format!("agent server: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A passphrase-protected key parses into an "encrypted" placeholder:
    /// it has a readable public half and no usable secret. It must be
    /// refused at startup rather than listed and left unable to sign. The
    /// structure is assembled by hand (a valid OpenSSH envelope whose private
    /// section is opaque ciphertext), so no key material exists anywhere.
    #[test]
    fn encrypted_key_is_refused_at_startup() {
        fn put_string(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        use ssh_key::rand_core::OsRng;
        let kp = ssh_key::private::Ed25519Keypair::random(&mut OsRng);
        let key =
            ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(kp), "e").unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"openssh-key-v1\0");
        put_string(&mut bytes, b"aes256-ctr");
        put_string(&mut bytes, b"bcrypt");
        put_string(&mut bytes, &[0u8; 16]); // kdf options: opaque salt
        bytes.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut bytes, &key.public_key().to_bytes().unwrap());
        put_string(&mut bytes, &[7u8; 32]); // private section: opaque ciphertext, block-aligned
        use base64::Engine as _;
        let (begin, end) = armor_lines();
        let body = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let armored = format!("{begin}\n{body}\n{end}");
        match parse_openssh_key(&armored) {
            // Whichever layer refuses it, the key never becomes usable.
            Err(_) => {}
            Ok(parsed) => assert!(ensure_usable(&parsed).is_err(), "encrypted key accepted"),
        }
        // And the plain, unencrypted form of the same key is accepted.
        let plain = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        ensure_usable(&parse_openssh_key(&plain).unwrap()).unwrap();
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
    /// only refuses to generate one), so the daemon refuses to sign with it.
    #[test]
    fn rsa_key_below_2048_bits_is_refused() {
        use ssh_key::rand_core::OsRng;
        let small = rsa::RsaPrivateKey::new(&mut OsRng, 1024).unwrap();
        let kp = ssh_key::private::RsaKeypair::try_from(&small).unwrap();
        let key =
            ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Rsa(kp), "small").unwrap();
        let entry = KeyEntry {
            comment: "small".into(),
            private: key,
        };
        assert!(entry
            .sign(&sign_req(&entry, ssh_agent_lib::proto::RSA_SHA2_256))
            .is_err());
        assert!(entry
            .sign(&sign_req(&entry, ssh_agent_lib::proto::RSA_SHA2_512))
            .is_err());
    }

    /// Default socket path: inside the runtime directory when it is set,
    /// inside the fallback otherwise.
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
    }

    use signature::Verifier as _;
    use ssh_agent_lib::agent::Session as _;
    use ssh_agent_lib::proto::message::PublicCredential;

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

    fn entry(kind: &str) -> KeyEntry {
        KeyEntry {
            comment: format!("{kind}-comment"),
            private: random_key(kind),
        }
    }

    fn sign_req(k: &KeyEntry, flags: u32) -> SignRequest {
        SignRequest {
            credential: PublicCredential::Key(k.private.public_key().key_data().clone()),
            data: b"test payload for signing".to_vec(),
            flags,
        }
    }

    #[test]
    fn ed25519_signs_and_verifies_against_listed_public_key() {
        let k = entry("ed25519");
        let sig = k.sign(&sign_req(&k, 0)).expect("ed25519 signs");
        k.private
            .public_key()
            .key_data()
            .verify(b"test payload for signing", &sig)
            .expect("verifies");
    }

    #[test]
    fn ecdsa_p256_signs_and_verifies_against_listed_public_key() {
        let k = entry("p256");
        let sig = k.sign(&sign_req(&k, 0)).expect("p256 signs");
        k.private
            .public_key()
            .key_data()
            .verify(b"test payload for signing", &sig)
            .expect("verifies");
    }

    #[test]
    fn rsa_flags_512_and_256_sign_with_matching_hash() {
        let k = entry("rsa");
        let sig512 = k.sign(&sign_req(&k, RSA_SHA2_512)).expect("sha512 signs");
        assert!(matches!(
            sig512.algorithm(),
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512)
            }
        ));
        k.private
            .public_key()
            .key_data()
            .verify(b"test payload for signing", &sig512)
            .expect("rsa-sha2-512 verifies");

        let sig256 = k.sign(&sign_req(&k, RSA_SHA2_256)).expect("sha256 signs");
        assert!(matches!(
            sig256.algorithm(),
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha256)
            }
        ));
        k.private
            .public_key()
            .key_data()
            .verify(b"test payload for signing", &sig256)
            .expect("rsa-sha2-256 verifies");
    }

    #[test]
    fn rsa_flags_zero_is_refused() {
        let k = entry("rsa");
        let err = k.sign(&sign_req(&k, 0)).expect_err("sha-1 refused");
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
            credential: PublicCredential::Key(stranger.private.public_key().key_data().clone()),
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
        let k = entry("ed25519");
        let dbg = format!("{k:?}");
        assert!(dbg.contains("ed25519-comment"));
        assert!(dbg.contains("SHA256:"));
        assert!(!dbg.contains("private_key"), "no PEM field in Debug: {dbg}");
    }
}
