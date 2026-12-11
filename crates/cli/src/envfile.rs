// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! Env file reader and parser for `cryptile run`.
//!
//! `load` opens a path and reads it through a bounded 1 MiB window
//! (`std::io::Read::take`, never a seek) so pipes and devices stay bounded;
//! `parse_bytes` is the pure entry the unit tests use. Errors carry the origin
//! path, the line where the rule has one, and the rule violated — never the
//! line's content or a parsed value. The CLI boundary prints them.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Hard cap on any env file, whatever its type: 1 MiB.
pub const ENV_FILE_CAP: usize = 1_048_576;

/// Why an env file was refused. No variant holds parsed text, so the derived
/// `Debug` and the `Display` impl are safe to print.
#[derive(Debug)]
enum Reason {
    OverCap { cap: usize },
    Read(std::io::Error),
    InvalidUtf8,
    Nul,
    MissingEquals,
}

/// A refused env file: origin path, line (where the rule has one), key (where
/// one is known) and the rule violated.
#[derive(Debug)]
pub struct EnvFileError {
    path: PathBuf,
    line: Option<usize>,
    key: Option<String>,
    reason: Reason,
}

impl EnvFileError {
    fn over_cap(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            line: None,
            key: None,
            reason: Reason::OverCap { cap: ENV_FILE_CAP },
        }
    }

    fn read_error(path: &Path, error: std::io::Error) -> Self {
        Self {
            path: path.to_path_buf(),
            line: None,
            key: None,
            reason: Reason::Read(error),
        }
    }

    fn invalid_utf8(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            line: None,
            key: None,
            reason: Reason::InvalidUtf8,
        }
    }

    fn nul(path: &Path, line: usize) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: None,
            reason: Reason::Nul,
        }
    }

    fn missing_equals(path: &Path, line: usize, key: Option<&str>) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: key.map(str::to_string),
            reason: Reason::MissingEquals,
        }
    }
}

impl fmt::Display for EnvFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "env file {}", self.path.display())?;
        if let Some(line) = self.line {
            write!(f, ": line {line}")?;
        }
        write!(f, ": ")?;
        match &self.reason {
            Reason::OverCap { cap } => write!(f, "file exceeds the {cap}-byte cap"),
            Reason::Read(error) => write!(f, "cannot read the file: {error}"),
            Reason::InvalidUtf8 => write!(f, "contents are not valid UTF-8"),
            Reason::Nul => write!(f, "contains a NUL byte"),
            Reason::MissingEquals => write!(f, "expected '=' after the variable name"),
        }
    }
}

impl std::error::Error for EnvFileError {}

/// Read `path` through the cap and parse it. The read never seeks, so every
/// file type — FIFO, device, process substitution, directory — is bounded by
/// [`ENV_FILE_CAP`]; open/read failures are returned, never panicked.
pub fn load(
    path: &Path,
    base: &BTreeMap<String, String>,
    excluded: Option<&str>,
) -> Result<BTreeMap<String, String>, EnvFileError> {
    let file = File::open(path).map_err(|error| EnvFileError::read_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(ENV_FILE_CAP as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| EnvFileError::read_error(path, error))?;
    if bytes.len() > ENV_FILE_CAP {
        return Err(EnvFileError::over_cap(path));
    }
    parse_bytes(&bytes, path, base, excluded)
}

/// The pure parser: UTF-8 validation, BOM skip, NUL scan (with line), CRLF
/// normalization, statements. No I/O.
pub fn parse_bytes(
    bytes: &[u8],
    origin: &Path,
    _base: &BTreeMap<String, String>,
    _excluded: Option<&str>,
) -> Result<BTreeMap<String, String>, EnvFileError> {
    let text = std::str::from_utf8(bytes).map_err(|_| EnvFileError::invalid_utf8(origin))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(pos) = text.find('\0') {
        let line = text[..pos].matches('\n').count() + 1;
        return Err(EnvFileError::nul(origin, line));
    }
    let normalized = if text.contains("\r\n") {
        text.replace("\r\n", "\n")
    } else {
        text.to_string()
    };
    let mut vars = BTreeMap::new();
    for (index, line) in normalized.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match line.split_once('=') {
            Some((key, value)) => {
                vars.insert(key.to_string(), value.to_string());
            }
            None => return Err(EnvFileError::missing_equals(origin, index + 1, None)),
        }
    }
    Ok(vars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Temp dirs live on the big disk: `CARGO_TARGET_TMPDIR` when cargo sets
    /// it (integration tests), the lane `TMPDIR` otherwise. Never `/tmp`.
    fn scratch() -> tempfile::TempDir {
        let root = match std::env::var_os("CARGO_TARGET_TMPDIR") {
            Some(dir) => PathBuf::from(dir),
            None => std::env::temp_dir(),
        };
        fs::create_dir_all(&root).expect("scratch root");
        tempfile::tempdir_in(&root).expect("scratch dir")
    }

    fn parse(text: &str) -> Result<BTreeMap<String, String>, EnvFileError> {
        parse_bytes(text.as_bytes(), Path::new("<test>"), &BTreeMap::new(), None)
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn envfile_over_cap_error() {
        let dir = scratch();
        let path = dir.path().join("over.env");
        fs::File::create(&path)
            .expect("create over-cap file")
            .set_len(ENV_FILE_CAP as u64 + 1)
            .expect("size over-cap file");
        let err = load(&path, &BTreeMap::new(), None).expect_err("over-cap file is refused");
        let msg = err.to_string();
        assert!(
            msg.contains(&path.display().to_string()),
            "names the path: {msg}"
        );
        assert!(msg.contains("cap"), "names the cap rule: {msg}");
    }

    #[test]
    fn envfile_exactly_cap_ok() {
        let dir = scratch();
        let path = dir.path().join("exact.env");
        let body = format!("A={}\n", "x".repeat(ENV_FILE_CAP - 3));
        assert_eq!(body.len(), ENV_FILE_CAP);
        fs::write(&path, &body).expect("write exactly-cap file");
        let vars = load(&path, &BTreeMap::new(), None).expect("exactly-cap file parses");
        assert_eq!(vars["A"].len(), ENV_FILE_CAP - 3);
    }

    #[cfg(unix)]
    #[test]
    fn envfile_dev_zero_bounded() {
        let err = load(Path::new("/dev/zero"), &BTreeMap::new(), None)
            .expect_err("a device is bounded by the cap");
        let msg = err.to_string();
        assert!(msg.contains("/dev/zero"), "names the path: {msg}");
        assert!(msg.contains("cap"), "names the cap rule: {msg}");
    }

    #[test]
    fn utf8_required() {
        let err = parse_bytes(b"A=\xff\n", Path::new("<test>"), &BTreeMap::new(), None)
            .expect_err("invalid UTF-8 is refused");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn bom_skipped() {
        assert_eq!(
            parse("\u{feff}A=1\n").expect("BOM skipped"),
            map(&[("A", "1")])
        );
    }

    #[test]
    fn crlf_accepted() {
        assert_eq!(
            parse("A=1\r\nB=2\r\n").expect("CRLF parses"),
            map(&[("A", "1"), ("B", "2")])
        );
    }

    #[test]
    fn nul_is_error_with_line() {
        let err = parse("A=1\nB=2\0\n").expect_err("NUL is refused");
        let msg = err.to_string();
        assert!(msg.contains("line 2"), "names the line: {msg}");
        assert!(msg.contains("NUL"), "names the rule: {msg}");
    }
}
