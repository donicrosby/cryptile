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
    ExpandedOverCap { cap: usize },
    Read(std::io::Error),
    InvalidUtf8,
    Nul,
    InvalidName,
    MissingEquals,
    UnterminatedQuote { quote: char },
    PassphraseInterpolation,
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

    fn expanded_over_cap(path: &Path, line: usize) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: None,
            reason: Reason::ExpandedOverCap { cap: ENV_FILE_CAP },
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

    fn invalid_name(path: &Path, line: usize) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: None,
            reason: Reason::InvalidName,
        }
    }

    fn unterminated_quote(path: &Path, line: usize, key: &str, quote: char) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: Some(key.to_string()),
            reason: Reason::UnterminatedQuote { quote },
        }
    }

    fn passphrase_interpolation(path: &Path, line: usize, key: &str) -> Self {
        Self {
            path: path.to_path_buf(),
            line: Some(line),
            key: Some(key.to_string()),
            reason: Reason::PassphraseInterpolation,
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
            Reason::OverCap { cap } => write!(f, "file exceeds the {cap}-byte cap")?,
            Reason::ExpandedOverCap { cap } => {
                write!(f, "expanded variables exceed the {cap}-byte cap")?
            }
            Reason::Read(error) => write!(f, "cannot read the file: {error}")?,
            Reason::InvalidUtf8 => write!(f, "contents are not valid UTF-8")?,
            Reason::Nul => write!(f, "contains a NUL byte")?,
            Reason::InvalidName => write!(f, "invalid variable name")?,
            Reason::MissingEquals => write!(f, "expected '=' after the variable name")?,
            Reason::UnterminatedQuote { quote } => write!(f, "unterminated {quote} quote")?,
            Reason::PassphraseInterpolation => {
                write!(f, "value interpolates the passphrase variable")?
            }
        }
        if let Some(key) = &self.key {
            write!(f, " (variable {key})")?;
        }
        Ok(())
    }
}

impl std::error::Error for EnvFileError {
    /// Read failures expose the underlying I/O error so a caller can tell
    /// an absent auto-discovered file (`NotFound`) from a real failure.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.reason {
            Reason::Read(error) => Some(error),
            _ => None,
        }
    }
}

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

/// Cursor over the CRLF-normalized text: byte position plus 1-based line.
struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
        }
    }

    fn eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.src[self.pos..].starts_with(prefix)
    }

    /// Skip spaces and tabs; returns whether anything was skipped.
    fn skip_hspace(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.bump();
        }
        self.pos != start
    }

    fn skip_to_eol(&mut self) {
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            self.bump();
        }
    }

    /// Take `[A-Za-z_][A-Za-z0-9_]*` at the cursor; empty when the next
    /// character cannot start a name.
    fn take_name(&mut self) -> &'a str {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start(c) => {
                self.bump();
            }
            _ => return "",
        }
        while let Some(c) = self.peek() {
            if is_name_continue(c) {
                self.bump();
            } else {
                break;
            }
        }
        &self.src[start..self.pos]
    }
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_name_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The pure parser: UTF-8 validation, BOM skip, NUL scan (with line), CRLF
/// normalization, statements. No I/O.
pub fn parse_bytes(
    bytes: &[u8],
    origin: &Path,
    base: &BTreeMap<String, String>,
    excluded: Option<&str>,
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
    let mut cur = Cursor::new(&normalized);
    let mut vars = BTreeMap::new();
    let mut emitted = 0usize;
    while !cur.eof() {
        cur.skip_hspace();
        match cur.peek() {
            None => break,
            Some('\n') => {
                cur.bump();
                continue;
            }
            Some('#') => {
                cur.skip_to_eol();
                continue;
            }
            _ => {}
        }
        if cur.starts_with("export") {
            let after_export = cur.src[cur.pos + "export".len()..].chars().next();
            if matches!(after_export, Some(' ') | Some('\t')) {
                for _ in 0.."export".len() {
                    cur.bump();
                }
                cur.skip_hspace();
            }
        }
        let line = cur.line;
        let key = cur.take_name();
        if key.is_empty() {
            return Err(EnvFileError::invalid_name(origin, line));
        }
        cur.skip_hspace();
        if cur.peek() != Some('=') {
            return Err(EnvFileError::missing_equals(origin, line, Some(key)));
        }
        cur.bump();
        let preceded_by_ws = cur.skip_hspace();
        let ctx = ValueCtx {
            origin,
            key,
            base,
            vars: &vars,
            excluded,
        };
        // The file's output cap: the keys and expanded values it defines,
        // summed while it is parsed. The value may use what the earlier
        // definitions left; the completion check catches a key alone that
        // does not fit (the value is empty by then).
        let budget = ENV_FILE_CAP.saturating_sub(emitted + key.len());
        let value = parse_value(&mut cur, &ctx, preceded_by_ws, budget)?;
        let total = emitted + key.len() + value.len();
        if total > ENV_FILE_CAP {
            return Err(EnvFileError::expanded_over_cap(origin, line));
        }
        emitted = total;
        vars.insert(key.to_string(), value);
    }
    Ok(vars)
}

/// Per-statement context: diagnostics plus the interpolation lookup view
/// (inherited environment first, then file variables defined so far).
struct ValueCtx<'a> {
    origin: &'a Path,
    key: &'a str,
    base: &'a BTreeMap<String, String>,
    vars: &'a BTreeMap<String, String>,
    excluded: Option<&'a str>,
}

impl ValueCtx<'_> {
    /// Resolve an interpolation name. The variable named by `--passphrase-env`
    /// is absent from every lookup source and refuses interpolation outright;
    /// an undefined name is the empty string.
    fn lookup(&self, name: &str, line: usize) -> Result<String, EnvFileError> {
        if self.excluded == Some(name) {
            return Err(EnvFileError::passphrase_interpolation(
                self.origin,
                line,
                self.key,
            ));
        }
        if let Some(value) = self.base.get(name) {
            return Ok(value.clone());
        }
        if let Some(value) = self.vars.get(name) {
            return Ok(value.clone());
        }
        Ok(String::new())
    }
}

/// One value under construction, refusing to grow past the file's remaining
/// output budget. The check runs before the bytes are appended, so an
/// interpolation that would amplify past the cap is refused before its
/// result is copied in.
struct ValueBuilder<'a> {
    out: String,
    budget: usize,
    origin: &'a Path,
}

impl<'a> ValueBuilder<'a> {
    fn new(budget: usize, origin: &'a Path) -> Self {
        Self {
            out: String::new(),
            budget,
            origin,
        }
    }

    fn push(&mut self, c: char, line: usize) -> Result<(), EnvFileError> {
        if self.out.len() + c.len_utf8() > self.budget {
            return Err(EnvFileError::expanded_over_cap(self.origin, line));
        }
        self.out.push(c);
        Ok(())
    }

    fn push_str(&mut self, text: &str, line: usize) -> Result<(), EnvFileError> {
        if self.out.len() + text.len() > self.budget {
            return Err(EnvFileError::expanded_over_cap(self.origin, line));
        }
        self.out.push_str(text);
        Ok(())
    }

    fn len(&self) -> usize {
        self.out.len()
    }

    fn into_string(self) -> String {
        self.out
    }
}

/// Scan one value as a concatenation of unquoted, double-quoted and
/// single-quoted segments. Trailing whitespace is trimmed only when the value
/// ends in an unquoted segment, so quoted whitespace survives. `budget` is
/// what this value may add before the file's output cap is crossed.
fn parse_value(
    cur: &mut Cursor<'_>,
    ctx: &ValueCtx<'_>,
    preceded_by_ws: bool,
    budget: usize,
) -> Result<String, EnvFileError> {
    let mut out = ValueBuilder::new(budget, ctx.origin);
    let mut last_unquoted = false;
    let mut unquoted_tail_start = 0;
    let mut preceded = preceded_by_ws;
    loop {
        match cur.peek() {
            None | Some('\n') => break,
            Some('#') if preceded => {
                cur.skip_to_eol();
                break;
            }
            Some('"') => {
                scan_double_quoted(cur, ctx, &mut out)?;
                preceded = false;
                last_unquoted = false;
            }
            Some('\'') => {
                scan_single_quoted(cur, ctx, &mut out)?;
                preceded = false;
                last_unquoted = false;
            }
            Some(_) => {
                unquoted_tail_start = out.len();
                scan_unquoted(cur, ctx, &mut out, &mut preceded)?;
                last_unquoted = true;
            }
        }
    }
    let mut out = out.into_string();
    if last_unquoted {
        // Trim only the trailing whitespace the final unquoted run contributed,
        // so whitespace inside a preceding quoted segment survives.
        let tail = &out[unquoted_tail_start..];
        let kept = tail.trim_end_matches([' ', '\t']).len();
        out.truncate(unquoted_tail_start + kept);
    }
    Ok(out)
}

/// An unquoted run: ends at end of line, at the next quote character, or at
/// an inline comment (`#` preceded by whitespace); internal whitespace is
/// kept.
fn scan_unquoted(
    cur: &mut Cursor<'_>,
    ctx: &ValueCtx<'_>,
    out: &mut ValueBuilder<'_>,
    preceded: &mut bool,
) -> Result<(), EnvFileError> {
    loop {
        match cur.peek() {
            None | Some('\n') | Some('"') | Some('\'') => return Ok(()),
            Some('#') if *preceded => {
                cur.skip_to_eol();
                return Ok(());
            }
            Some('\\') => {
                cur.bump();
                match cur.peek() {
                    None | Some('\n') => out.push('\\', cur.line)?,
                    Some(_) => {
                        let escaped = scan_escape(cur);
                        out.push(escaped, cur.line)?;
                    }
                }
                *preceded = false;
            }
            Some('$') => {
                interpolate(cur, ctx, out)?;
                *preceded = false;
            }
            Some(c) => {
                out.push(c, cur.line)?;
                cur.bump();
                *preceded = c == ' ' || c == '\t';
            }
        }
    }
}

/// A double-quoted segment: may span lines; the closing quote is required.
fn scan_double_quoted(
    cur: &mut Cursor<'_>,
    ctx: &ValueCtx<'_>,
    out: &mut ValueBuilder<'_>,
) -> Result<(), EnvFileError> {
    let open_line = cur.line;
    cur.bump(); // opening quote
    loop {
        match cur.peek() {
            None => {
                return Err(EnvFileError::unterminated_quote(
                    ctx.origin, open_line, ctx.key, '"',
                ))
            }
            Some('"') => {
                cur.bump();
                return Ok(());
            }
            Some('\\') => {
                cur.bump();
                let escaped = scan_escape(cur);
                out.push(escaped, cur.line)?;
            }
            Some('$') => interpolate(cur, ctx, out)?,
            Some(c) => {
                out.push(c, cur.line)?;
                cur.bump();
            }
        }
    }
}

/// Interpolate one `$` occurrence in unquoted or double-quoted text:
/// `$NAME` and `${NAME}` substitute the raw value; `${` that is not followed
/// by a name and `}` stays literal; a `$` without a name start stays literal.
fn interpolate(
    cur: &mut Cursor<'_>,
    ctx: &ValueCtx<'_>,
    out: &mut ValueBuilder<'_>,
) -> Result<(), EnvFileError> {
    let line = cur.line;
    cur.bump(); // '$'
    if cur.peek() == Some('{') {
        let brace_pos = cur.pos;
        let brace_line = cur.line;
        cur.bump(); // '{'
        if matches!(cur.peek(), Some(c) if is_name_start(c)) {
            let name = cur.take_name();
            if cur.peek() == Some('}') {
                cur.bump();
                let value = ctx.lookup(name, line)?;
                out.push_str(&value, line)?;
                return Ok(());
            }
        }
        // Not `${NAME}`: rewind to just after the `$` and emit the brace
        // literally, so the rest of the text is scanned as ordinary content.
        cur.pos = brace_pos;
        cur.line = brace_line;
        cur.bump(); // '{'
        out.push_str("${", line)?;
        return Ok(());
    }
    if matches!(cur.peek(), Some(c) if is_name_start(c)) {
        let name = cur.take_name();
        let value = ctx.lookup(name, line)?;
        out.push_str(&value, line)?;
        return Ok(());
    }
    out.push('$', line)?;
    Ok(())
}

/// Consume the character after a backslash and return what it contributes.
/// `\n`, `\r` and `\t` become their control characters; every other `\x`
/// contributes `x` literally (so `\$` cannot start interpolation). A
/// backslash at end of input stays a literal backslash.
fn scan_escape(cur: &mut Cursor<'_>) -> char {
    match cur.peek() {
        None => '\\',
        Some(c) => {
            cur.bump();
            match c {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            }
        }
    }
}

/// A single-quoted segment: copied verbatim, may span lines.
fn scan_single_quoted(
    cur: &mut Cursor<'_>,
    ctx: &ValueCtx<'_>,
    out: &mut ValueBuilder<'_>,
) -> Result<(), EnvFileError> {
    let open_line = cur.line;
    cur.bump(); // opening quote
    loop {
        match cur.peek() {
            None => {
                return Err(EnvFileError::unterminated_quote(
                    ctx.origin, open_line, ctx.key, '\'',
                ))
            }
            Some('\'') => {
                cur.bump();
                return Ok(());
            }
            Some(c) => {
                out.push(c, cur.line)?;
                cur.bump();
            }
        }
    }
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

    fn parse_with(
        text: &str,
        base: &[(&str, &str)],
        excluded: Option<&str>,
    ) -> Result<BTreeMap<String, String>, EnvFileError> {
        parse_bytes(text.as_bytes(), Path::new("<test>"), &map(base), excluded)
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
        assert_eq!(
            parse("C=\"x\r\ny\"\r\n").expect("CRLF inside a quoted value normalizes"),
            map(&[("C", "x\ny")])
        );
    }

    #[test]
    fn nul_is_error_with_line() {
        let err = parse("A=1\nB=2\0\n").expect_err("NUL is refused");
        let msg = err.to_string();
        assert!(msg.contains("line 2"), "names the line: {msg}");
        assert!(msg.contains("NUL"), "names the rule: {msg}");
    }

    #[test]
    fn read_errors_expose_the_io_error() {
        use std::error::Error as _;
        let err = load(Path::new("."), &BTreeMap::new(), None)
            .expect_err("a directory cannot be read as a file");
        let source = err.source().expect("a read failure carries the I/O error");
        let io = source
            .downcast_ref::<std::io::Error>()
            .expect("the source is the I/O error");
        assert_ne!(io.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn parses_key_value() {
        assert_eq!(
            parse("KEY=VALUE\n").expect("a statement parses"),
            map(&[("KEY", "VALUE")])
        );
    }

    #[test]
    fn trims_unquoted_whitespace() {
        assert_eq!(
            parse("  KEY   =   VALUE   \n").expect("whitespace around '=' is trimmed"),
            map(&[("KEY", "VALUE")])
        );
    }

    #[test]
    fn skips_blank_lines() {
        assert_eq!(
            parse("\n   \n\t\nA=1\n").expect("blank lines are skipped"),
            map(&[("A", "1")])
        );
    }

    #[test]
    fn skips_full_line_comments() {
        assert_eq!(
            parse("  # a comment\nA=1\n#another\n").expect("full-line comments are skipped"),
            map(&[("A", "1")])
        );
    }

    #[test]
    fn strips_inline_comments() {
        assert_eq!(
            parse("A=value   # trailing comment\n").expect("inline comment stripped"),
            map(&[("A", "value")])
        );
    }

    #[test]
    fn keeps_hash_without_preceding_whitespace() {
        assert_eq!(
            parse("A=va#lue\n").expect("a '#' without preceding whitespace is content"),
            map(&[("A", "va#lue")])
        );
    }

    #[test]
    fn accepts_export_prefix() {
        assert_eq!(
            parse("export A=1\nexport\tB=2\n").expect("export prefix accepted"),
            map(&[("A", "1"), ("B", "2")])
        );
    }

    #[test]
    fn rejects_invalid_key_names() {
        for text in ["1BAD=x\n", "BAD-NAME=x\n", "BAD NAME=x\n", "NO_EQUALS\n"] {
            let err = parse(text).expect_err("a malformed statement is refused");
            let msg = err.to_string();
            assert!(msg.contains("line 1"), "names the line for {text:?}: {msg}");
            assert!(
                msg.contains("name") || msg.contains("'='"),
                "names the rule for {text:?}: {msg}"
            );
        }
    }

    #[test]
    fn case_sensitive_names() {
        assert_eq!(
            parse("FOO=1\nFoo=2\n").expect("names are case-sensitive"),
            map(&[("FOO", "1"), ("Foo", "2")])
        );
    }

    #[test]
    fn strips_surrounding_quotes() {
        assert_eq!(
            parse("A=\"value\"\nB='value'\n").expect("surrounding quotes are stripped"),
            map(&[("A", "value"), ("B", "value")])
        );
    }

    #[test]
    fn preserves_quoted_whitespace() {
        assert_eq!(
            parse("A=\"  padded  \"\nB='  padded  '\nC=\"kept  \"   \n")
                .expect("quoted whitespace is kept"),
            map(&[("A", "  padded  "), ("B", "  padded  "), ("C", "kept  ")])
        );
    }

    #[test]
    fn concatenates_segments() {
        assert_eq!(
            parse("A=one\" two\"' three'four\n").expect("segments concatenate in order"),
            map(&[("A", "one two threefour")])
        );
    }

    #[test]
    fn double_quoted_keeps_inner_quotes() {
        assert_eq!(
            parse("A=\"it's fine\"\nB='say \"hi\"'\n").expect("inner quotes are literal content"),
            map(&[("A", "it's fine"), ("B", "say \"hi\"")])
        );
    }

    #[test]
    fn empty_value_is_empty_string() {
        assert_eq!(
            parse("A=\nB= \nC=\"\"\nD=''\n").expect("KEY= is the empty string"),
            map(&[("A", ""), ("B", ""), ("C", ""), ("D", "")])
        );
    }

    #[test]
    fn duplicate_key_last_wins() {
        assert_eq!(
            parse("A=first\nA=second\n").expect("the last definition wins"),
            map(&[("A", "second")])
        );
    }

    #[test]
    fn multiline_double_quoted_value() {
        assert_eq!(
            parse("A=\"line1\nline2\"\nB=ok\n").expect("a double-quoted value may span lines"),
            map(&[("A", "line1\nline2"), ("B", "ok")])
        );
    }

    #[test]
    fn multiline_single_quoted_value() {
        assert_eq!(
            parse("A='line1\nline2'\nB=ok\n").expect("a single-quoted value may span lines"),
            map(&[("A", "line1\nline2"), ("B", "ok")])
        );
    }

    #[test]
    fn single_quoted_is_fully_literal() {
        assert_eq!(
            parse("A='back\\slash $NAME \\n'\n").expect("single quotes are fully literal"),
            map(&[("A", "back\\slash $NAME \\n")])
        );
    }

    #[test]
    fn unterminated_quote_is_error() {
        for text in ["A=\"never closes\n", "A='never closes\n"] {
            let err = parse(text).expect_err("an unterminated quote is refused");
            assert!(
                err.to_string().contains("unterminated"),
                "names the rule for {text:?}: {err}"
            );
        }
        let err = parse("A=ok\nB=\"opens\nand runs on\n").expect_err("unterminated quote refused");
        let msg = err.to_string();
        assert!(
            msg.contains("line 2"),
            "names the line the quote opened on: {msg}"
        );
        assert!(msg.contains("unterminated"), "names the rule: {msg}");
    }

    #[test]
    fn unquoted_escapes() {
        assert_eq!(
            parse("A=\\n\\r\\t\\\\\\$\\\"\\'\\q\n").expect("unquoted escapes"),
            map(&[("A", "\n\r\t\\$\"'q")])
        );
    }

    #[test]
    fn double_quoted_escapes() {
        assert_eq!(
            parse("A=\"\\n\\r\\t\\\\\\$\\\"\\'\\q\"\n").expect("double-quoted escapes"),
            map(&[("A", "\n\r\t\\$\"'q")])
        );
    }

    #[test]
    fn interpolates_dollar_name() {
        assert_eq!(
            parse_with("A=$NAME\nB=\"hi $NAME\"\n", &[("NAME", "world")], None)
                .expect("$NAME interpolates"),
            map(&[("A", "world"), ("B", "hi world")])
        );
    }

    #[test]
    fn interpolates_braced_name() {
        assert_eq!(
            parse_with("A=${NAME}\nB=pre${NAME}post\n", &[("NAME", "x")], None)
                .expect("${NAME} interpolates"),
            map(&[("A", "x"), ("B", "prexpost")])
        );
    }

    #[test]
    fn interpolation_sees_shell_first() {
        assert_eq!(
            parse_with("SHARED=file\nA=$SHARED\n", &[("SHARED", "shell")], None)
                .expect("the inherited value wins"),
            map(&[("SHARED", "file"), ("A", "shell")])
        );
    }

    #[test]
    fn interpolation_sees_earlier_file_vars() {
        assert_eq!(
            parse("B=two\nA=$B\n").expect("earlier file variables are visible"),
            map(&[("B", "two"), ("A", "two")])
        );
    }

    #[test]
    fn undefined_name_is_empty() {
        assert_eq!(
            parse("A=pre${MISSING}post\nB=$MISSING\n").expect("an undefined name is empty"),
            map(&[("A", "prepost"), ("B", "")])
        );
    }

    #[test]
    fn forward_reference_is_empty() {
        assert_eq!(
            parse("A=$LATER\nLATER=x\n").expect("a later definition is not visible"),
            map(&[("A", ""), ("LATER", "x")])
        );
    }

    #[test]
    fn dollar_without_name_is_literal() {
        assert_eq!(
            parse("A=$1$-x$\n").expect("a '$' without a name start stays literal"),
            map(&[("A", "$1$-x$")])
        );
    }

    #[test]
    fn unterminated_brace_is_literal() {
        assert_eq!(
            parse_with("A=${NAME\n", &[("NAME", "x")], None)
                .expect("an unterminated brace stays literal"),
            map(&[("A", "${NAME")])
        );
    }

    #[test]
    fn escaped_dollar_is_literal() {
        assert_eq!(
            parse_with("A=\\$NAME\n", &[("NAME", "world")], None)
                .expect("an escaped '$' does not interpolate"),
            map(&[("A", "$NAME")])
        );
    }

    #[test]
    fn no_interpolation_in_single_quotes() {
        assert_eq!(
            parse_with("A='$NAME ${NAME}'\n", &[("NAME", "world")], None)
                .expect("single quotes do not interpolate"),
            map(&[("A", "$NAME ${NAME}")])
        );
    }

    #[test]
    fn default_syntax_stays_literal() {
        assert_eq!(
            parse_with("A=${NAME:-fallback}\n", &[("NAME", "world")], None)
                .expect("default-value syntax is not supported"),
            map(&[("A", "${NAME:-fallback}")])
        );
    }

    #[test]
    fn interpolation_uses_raw_values() {
        assert_eq!(
            parse("REF=vw://coll/item#password\nA=$REF\n")
                .expect("interpolation substitutes the raw text"),
            map(&[
                ("REF", "vw://coll/item#password"),
                ("A", "vw://coll/item#password")
            ])
        );
    }

    #[test]
    fn excluded_name_interpolation_is_error() {
        let base = map(&[("SECRET_PASS", "hunter2")]);
        for text in [
            "A=$SECRET_PASS\n",
            "A=${SECRET_PASS}\n",
            "A=\"pre $SECRET_PASS\"\n",
        ] {
            let err = parse_bytes(
                text.as_bytes(),
                Path::new("<test>"),
                &base,
                Some("SECRET_PASS"),
            )
            .expect_err("interpolating the excluded variable is refused");
            let msg = err.to_string();
            assert!(msg.contains("<test>"), "names the origin: {msg}");
            assert!(msg.contains("line 1"), "names the line: {msg}");
            assert!(msg.contains("(variable A)"), "names the key: {msg}");
            assert!(msg.contains("passphrase"), "names the rule: {msg}");
            assert!(!msg.contains("hunter2"), "never the value: {msg}");
            let debug = format!("{err:?}");
            assert!(
                debug.contains("<test>"),
                "debug carries the origin: {debug}"
            );
            assert!(
                debug.contains("line: Some(1)"),
                "debug carries the line: {debug}"
            );
            assert!(debug.contains('A'), "debug carries the key: {debug}");
            assert!(
                !debug.contains("hunter2"),
                "debug never carries the value: {debug}"
            );
        }
        let err = parse_bytes(
            b"SECRET_PASS=inline\nA=$SECRET_PASS\n",
            Path::new("<test>"),
            &BTreeMap::new(),
            Some("SECRET_PASS"),
        )
        .expect_err("a file-defined excluded name is not interpolatable either");
        assert!(err.to_string().contains("line 2"), "{err}");
        let not_excluded = parse_bytes(
            b"SECRET_PASS=inline\nA=$SECRET_PASS\n",
            Path::new("<test>"),
            &BTreeMap::new(),
            None,
        )
        .expect("None excludes nothing");
        assert_eq!(not_excluded["A"], "inline");
        let from_shell = parse_bytes(b"A=$SECRET_PASS\n", Path::new("<test>"), &base, None)
            .expect("None excludes nothing");
        assert_eq!(from_shell["A"], "hunter2");
    }

    #[test]
    fn expanded_output_at_cap_ok() {
        // Keys plus expanded values sum to exactly ENV_FILE_CAP: one 60,000-byte
        // value referenced by 16 lines, plus a literal tail that fills the rest.
        let big = "x".repeat(60_000);
        let base = map(&[("B", big.as_str())]);
        let mut text = String::from("B=$B\n");
        for index in 1..=16 {
            text.push_str(&format!("K{index:03}=$B\n"));
        }
        text.push_str(&format!("TAIL={}\n", "y".repeat(28_507)));
        let sum = 1 + 60_000 + 16 * (4 + 60_000) + 4 + 28_507;
        assert_eq!(sum, ENV_FILE_CAP, "the fixture sums to the cap exactly");
        let vars = parse_bytes(text.as_bytes(), Path::new("<test>"), &base, None)
            .expect("a file yielding exactly the cap parses");
        assert_eq!(vars.len(), 18);
        assert_eq!(vars["TAIL"].len(), 28_507);
    }

    #[test]
    fn expanded_output_one_byte_over_cap_is_error() {
        // The same fixture, one byte larger: the tail line crosses the cap.
        let big = "x".repeat(60_000);
        let base = map(&[("B", big.as_str())]);
        let mut text = String::from("B=$B\n");
        for index in 1..=16 {
            text.push_str(&format!("K{index:03}=$B\n"));
        }
        text.push_str(&format!("TAIL={}\n", "y".repeat(28_508)));
        let err = match parse_bytes(text.as_bytes(), Path::new("<test>"), &base, None) {
            Ok(_) => panic!("one byte over the cap must be refused"),
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(msg.contains("<test>"), "names the origin: {msg}");
        assert!(msg.contains("line 18"), "names the crossing line: {msg}");
        assert!(
            msg.contains("expanded variables exceed the 1048576-byte cap"),
            "names the rule and the cap: {msg}"
        );
        assert!(!msg.contains("yyyy"), "never the value: {msg}");
    }

    #[test]
    fn expanded_output_names_the_crossing_line() {
        // The value that crosses starts on line 2 but interpolates the large
        // variable on line 3: the crossing line is 3, not the statement line.
        let big = "x".repeat(600_000);
        let base = map(&[("B", big.as_str())]);
        let text = "K1=$B\nK2=\"text\n$B\"\n";
        let err = match parse_bytes(text.as_bytes(), Path::new("<test>"), &base, None) {
            Ok(_) => panic!("the second reference must cross the cap"),
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(msg.contains("line 3"), "names the crossing line: {msg}");
        assert!(
            msg.contains("expanded variables exceed the 1048576-byte cap"),
            "names the rule and the cap: {msg}"
        );
        assert!(!msg.contains("xxxx"), "never the value: {msg}");
    }
}
