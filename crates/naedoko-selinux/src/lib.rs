//! SELinux `selabel_file` port — file_contexts parsing and entry model.
//!
//! Faithful port of libselinux's labeler as implemented in
//! `internal/selinux/selinux.go`.
//! Divergence from Go: Go carries raw bytes, Rust fails loudly on invalid
//! UTF-8 at strict parse boundaries.
//!
//! The public surface is the consumed surface. Port-internal entry points are
//! `pub(crate)` and re-promote on the first external consumer.

use std::collections::BTreeMap;
use std::str::FromStr;

use thiserror::Error;

/// File kind an entry applies to.
///
/// `Any` means no kind restriction — both for entries without a type
/// column and for callers that pass no file kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// No kind restriction.
    Any,
    /// Regular file (`--`).
    Reg,
    /// Directory (`-d`).
    Dir,
    /// Symbolic link (`-l`).
    Lnk,
    /// Character device (`-c`).
    Chr,
    /// Block device (`-b`).
    Blk,
    /// Socket (`-s`).
    Soc,
    /// FIFO (`-p`).
    Fifo,
}

impl FromStr for Kind {
    type Err = String;

    /// Parses the file_contexts type column per `stringToKind`.
    ///
    /// Accepts exactly two characters `-X` where `X` is one of
    /// `b,c,d,p,l,s,-` in the libselinux sense. Anything else is an error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_kind(s).ok_or_else(|| format!("invalid file type {s:?}"))
    }
}

/// Parses a file_contexts type column into a [`Kind`].
///
/// Mirrors `stringToKind` in `selinux.go:50-75`: the string must be
/// exactly two bytes, starting with `-`, with the second byte in
/// `{b,c,d,p,l,s,-}`. Returns `None` for anything else, including
/// strings that would map to `Kind::Any` (there is no spelling for it).
pub(crate) fn parse_kind(s: &str) -> Option<Kind> {
    let bytes = s.as_bytes();
    if bytes.len() != 2 || bytes[0] != b'-' {
        return None;
    }
    match bytes[1] {
        b'-' => Some(Kind::Reg),
        b'd' => Some(Kind::Dir),
        b'l' => Some(Kind::Lnk),
        b'c' => Some(Kind::Chr),
        b'b' => Some(Kind::Blk),
        b's' => Some(Kind::Soc),
        b'p' => Some(Kind::Fifo),
        _ => None,
    }
}

/// Pattern for an entry: either a literal exact-match key or a compiled regex.
#[derive(Debug)]
pub(crate) enum Pattern {
    /// Exact literal match; fast path.
    Literal(String),
    /// Anchored regex `(?s)^(?:pattern)$`.
    Regex(regex::Regex),
}

/// One file_contexts line.
#[derive(Debug)]
pub(crate) struct Entry {
    /// Pattern (literal or regex, never both).
    pub(crate) pattern: Pattern,
    /// Kind restriction.
    pub(crate) kind: Kind,
    /// SELinux context string; `<<none>>` means no label.
    pub(crate) context: String,
    /// Input file ordinal: 0=file_contexts, 1=homedirs, 2=local.
    pub(crate) input: usize,
    /// Line number within the input file (1-indexed).
    pub(crate) line: usize,
}

impl Entry {
    /// Returns whether the entry is a literal.
    pub(crate) fn is_literal(&self) -> bool {
        matches!(self.pattern, Pattern::Literal(_))
    }

    /// Returns the literal key if the entry is a literal.
    pub(crate) fn literal_key(&self) -> Option<&str> {
        match &self.pattern {
            Pattern::Literal(s) => Some(s.as_str()),
            Pattern::Regex(_) => None,
        }
    }

    /// Returns the compiled regex if the entry is a regex.
    pub(crate) fn regex(&self) -> Option<&regex::Regex> {
        match &self.pattern {
            Pattern::Regex(re) => Some(re),
            Pattern::Literal(_) => None,
        }
    }
}

/// One substitution rule from `.subs` / `.subs_dist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Substitution {
    /// Aliased path presented by lookups.
    pub(crate) src: String,
    /// Path as configured in file_contexts.
    pub(crate) dst: String,
    /// Whether `src` contains a whole-component `*`.
    pub(crate) has_wild: bool,
    /// Literal prefix before the `*`.
    pub(crate) prefix: String,
}

/// Labeler holds parsed policy entries and substitution rules.
///
/// Entries are pre-sorted `(input, line)` descending so the first match
/// during lookup is the last line in the last file.
#[derive(Debug)]
pub struct Labeler {
    entries: Vec<Entry>,
    literals: BTreeMap<String, Vec<usize>>,
    subs: Vec<Substitution>,
    dist_subs: Vec<Substitution>,
}

/// Errors from parsing file_contexts and subs files.
#[derive(Debug, Error)]
pub enum SelinuxError {
    /// Parse error with file and line context.
    #[error("{file}: line {line}: {message}")]
    Parse {
        /// File name where the error occurred.
        file: String,
        /// Line number (1-indexed).
        line: usize,
        /// Detail message.
        message: String,
    },
    /// Invalid regex with file and line context.
    #[error("{file}: line {line}: invalid regex {pattern:?}: {cause}")]
    InvalidRegex {
        /// File name.
        file: String,
        /// Line number.
        line: usize,
        /// Pattern that failed to compile.
        pattern: String,
        /// Underlying regex error.
        cause: String,
    },
    /// Empty path lookup.
    #[error("empty path")]
    EmptyPath,
    /// File content is not valid UTF-8.
    #[error("{file}: line {line}: invalid UTF-8")]
    InvalidUtf8 {
        /// File name.
        file: String,
        /// Line number (1-indexed).
        line: usize,
    },
}

impl Labeler {
    /// Parses the policy files.
    ///
    /// `file_contexts` is required; the other slices may be empty,
    /// matching optional files on disk. Entries are sorted by
    /// `(input, line)` descending; literals are indexed for the fast path.
    pub fn new(
        file_contexts: &[u8],
        homedirs: &[u8],
        local: &[u8],
        subs: &[u8],
        subs_dist: &[u8],
    ) -> Result<Self, SelinuxError> {
        let mut entries: Vec<Entry> = Vec::new();

        // Inputs in precedence order.
        let inputs: [(&str, &[u8], usize); 3] = [
            ("file_contexts", file_contexts, 0),
            ("file_contexts.homedirs", homedirs, 1),
            ("file_contexts.local", local, 2),
        ];
        for (name, data, input) in inputs {
            if data.is_empty() {
                continue;
            }
            parse_file(name, data, input, &mut entries)?;
        }

        let subs_parsed = parse_subs_data("subs", subs)?;
        let dist_subs_parsed = parse_subs_data("subs_dist", subs_dist)?;

        // Sort all entries by (input, line) descending: the first match
        // in this order is the winner, reproducing libselinux's
        // literal-first plus reverse-regex scan.
        entries.sort_by(|a, b| {
            if a.input != b.input {
                b.input.cmp(&a.input)
            } else {
                b.line.cmp(&a.line)
            }
        });

        // Populate literals map: BTreeMap<String, Vec<usize>> (literal string to entry indices).
        let mut literals: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, e) in entries.iter().enumerate() {
            if let Some(lit) = e.literal_key() {
                literals.entry(lit.to_string()).or_default().push(idx);
            }
        }

        Ok(Self {
            entries,
            literals,
            subs: subs_parsed,
            dist_subs: dist_subs_parsed,
        })
    }

    /// Returns all entries in `(input, line)` descending order.
    // Used only by this crate's inline tests to verify entry ordering and match behavior; kept out of the public surface per the demotion ruling.
    #[allow(dead_code)]
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Returns the literals map: literal string to entry indices.
    // Used only by this crate's inline tests to verify the literal fast-path map; kept out of the public surface per the demotion ruling.
    #[allow(dead_code)]
    pub(crate) fn literals(&self) -> &BTreeMap<String, Vec<usize>> {
        &self.literals
    }

    /// Returns the subs rules.
    // Retained for inspection of parsed substitution rules in this crate's inline tests; kept out of the public surface per the demotion ruling.
    #[allow(dead_code)]
    pub(crate) fn subs(&self) -> &[Substitution] {
        &self.subs
    }

    /// Returns the dist subs rules.
    // Retained for inspection of parsed dist substitution rules in this crate's inline tests; kept out of the public surface per the demotion ruling.
    #[allow(dead_code)]
    pub(crate) fn dist_subs(&self) -> &[Substitution] {
        &self.dist_subs
    }

    /// Looks up the SELinux context for a path.
    ///
    /// Mirrors `Lookup` in `selinux.go:240-280`: normalizes the key
    /// (collapsing `//` and dropping a trailing `/`), applies the
    /// substitution chain (`.subs` then `.subs_dist`), checks literal
    /// entries first (first kind-compatible entry wins) then regex
    /// entries in `(input, line)` descending order. A `<<none>>`
    /// context suppresses the match.
    ///
    /// Returns `Ok(Some(context))` on a match, `Ok(None)` on no match
    /// (including `<<none>>`), and `Err` on genuine failures such as
    /// an empty path.
    pub fn lookup(&self, path: &str, kind: Kind) -> Result<Option<String>, SelinuxError> {
        if path.is_empty() {
            return Err(SelinuxError::EmptyPath);
        }
        let mut key = normalize_key(path);
        key = self.substitute(&key);

        // Exact literals first: the first kind-compatible entry wins
        // (entries are pre-sorted by (input, line) descending).
        if let Some(indices) = self.literals.get(&key) {
            for &idx in indices {
                let e = &self.entries[idx];
                if kind_matches(e.kind, kind) {
                    if e.context == "<<none>>" {
                        return Ok(None);
                    }
                    return Ok(Some(e.context.clone()));
                }
            }
        }
        // Regex entries in (input, line) descending order: the first
        // full, anchored, kind-compatible match wins.
        for e in &self.entries {
            if e.is_literal() {
                continue;
            }
            if !kind_matches(e.kind, kind) {
                continue;
            }
            let Some(re) = e.regex() else {
                continue;
            };
            if !re.is_match(&key) {
                continue;
            }
            if e.context == "<<none>>" {
                return Ok(None);
            }
            return Ok(Some(e.context.clone()));
        }
        Ok(None)
    }

    /// Applies the substitution chain.
    ///
    /// Mirrors `substitute` in `selinux.go:294-309`: the user subs
    /// (`.subs`) first; if one matched, the dist subs (`.subs_dist`)
    /// are applied to the substituted result, otherwise to the
    /// original key. Each pass applies at most the first matching rule.
    fn substitute(&self, key: &str) -> String {
        apply_subs(&self.subs, key)
            .map(|s| apply_subs(&self.dist_subs, &s).unwrap_or(s))
            .or_else(|| apply_subs(&self.dist_subs, key))
            .unwrap_or_else(|| key.to_string())
    }
}

/// Reports whether an entry of kind `entry` answers a query of kind
/// `query`; `Any` matches on either side.
fn kind_matches(entry: Kind, query: Kind) -> bool {
    query == Kind::Any || entry == Kind::Any || entry == query
}

/// Normalizes a lookup key.
///
/// Mirrors `normalizeKey` in `selinux.go:282-292`: collapses duplicate
/// slashes and drops a trailing slash, reproducing `lookup_all`.
fn normalize_key(path: &str) -> String {
    let mut key = String::with_capacity(path.len());
    let mut prev_slash = false;
    for c in path.chars() {
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        key.push(c);
    }
    if key.len() > 1 && key.ends_with('/') {
        key.pop();
    }
    key
}

/// Applies the first matching substitution rule.
///
/// Mirrors `applySubs` in `selinux.go:311-342`, including the
/// wildcard-component form and the slash-consumption rule for a `/`
/// destination.
fn apply_subs(subs: &[Substitution], key: &str) -> Option<String> {
    for s in subs {
        let consumed = if !s.has_wild {
            if !key.starts_with(s.src.as_str()) {
                continue;
            }
            let rest = &key[s.src.len()..];
            if !rest.is_empty() && !rest.starts_with('/') {
                continue;
            }
            s.src.len()
        } else {
            let Some(n) = s.match_wild(key) else {
                continue;
            };
            n
        };
        let rest = &key[consumed..];
        let rest = if !rest.is_empty() && rest.starts_with('/') && s.dst == "/" {
            &rest[1..]
        } else {
            rest
        };
        return Some(s.dst.clone() + rest);
    }
    None
}

impl Substitution {
    /// Matches a wildcard substitution source.
    ///
    /// Mirrors `matchWild` in `selinux.go:344-361`: a literal prefix plus
    /// a `*` that consumes exactly one non-empty path component. Returns
    /// the number of bytes of the key consumed by the source (the wildcard
    /// stops before the following slash).
    fn match_wild(&self, key: &str) -> Option<usize> {
        if !key.starts_with(self.prefix.as_str()) {
            return None;
        }
        let after = &key[self.prefix.len()..];
        if after.is_empty() || after.starts_with('/') {
            return None;
        }
        if let Some(idx) = after.find('/') {
            Some(self.prefix.len() + idx)
        } else {
            Some(key.len())
        }
    }
}

/// Attempts to simplify a pattern to a literal.
///
/// Returns the literal string when the pattern is exactly a literal
/// with the curated escape set, else `None`.
///
/// Mirrors `simplifyRegex` in `selinux.go:194-226` with the curated
/// escape set verbatim. Bytes above 127 copy into the literal the way
/// Go copies raw bytes: multi-byte UTF-8 holds no ASCII metacharacter,
/// so the scan stays correct on char boundaries.
pub(crate) fn simplify_regex(pattern: &str) -> Option<String> {
    // Curated escapes: the set that may be unescaped and still count as literal.
    // Verbose per spec: curatedEscapes variable at :194-200.
    let curated = |b: u8| {
        matches!(
            b,
            b'.' | b'^'
                | b'$'
                | b'?'
                | b'*'
                | b'+'
                | b'|'
                | b'['
                | b'('
                | b'{'
                | b']'
                | b')'
                | b'}'
                | b'-'
                | b'_'
                | b','
        )
    };

    let mut chars = pattern.chars();
    let mut out = String::with_capacity(pattern.len());
    while let Some(c) = chars.next() {
        match c {
            '.' | '^' | '$' | '?' | '*' | '+' | '|' | '[' | '(' | '{' | ']' | ')' | '}' => {
                return None;
            }
            '\\' => {
                let next = chars.next()?;
                if !next.is_ascii() || !curated(next as u8) {
                    return None;
                }
                out.push(next);
            }
            _ => out.push(c),
        }
    }
    Some(out)
}

/// Parses one input file's bytes into entries.
///
/// Skips blank lines and comments (`#`); a line with a pattern and
/// optional `-d` type column and context; malformed lines are parse
/// errors carrying the file and line.
fn parse_file(
    name: &str,
    data: &[u8],
    input: usize,
    entries: &mut Vec<Entry>,
) -> Result<(), SelinuxError> {
    for (line, s) in content_lines(name, data)? {
        let fields: Vec<&str> = s.split_whitespace().collect();
        if fields.len() < 2 {
            return Err(SelinuxError::Parse {
                file: name.to_string(),
                line,
                message: "is missing fields".to_string(),
            });
        }
        if fields.len() > 3 {
            return Err(SelinuxError::Parse {
                file: name.to_string(),
                line,
                message: "has too many fields".to_string(),
            });
        }
        let pattern = fields[0];
        let mut kind = Kind::Any;
        let mut context = fields[1].to_string();
        if fields.len() == 3 {
            let k = parse_kind(fields[1]);
            match k {
                Some(v) => kind = v,
                None => {
                    return Err(SelinuxError::Parse {
                        file: name.to_string(),
                        line,
                        message: format!("has invalid file type {:?}", fields[1]),
                    });
                }
            }
            context = fields[2].to_string();
        }
        let entry = new_entry(pattern, kind, context, input, line, name)?;
        entries.push(entry);
    }
    Ok(())
}

/// Yields the 1-indexed line number and the left-trimmed text of each
/// non-blank, non-comment line.
///
/// Shared preamble of `parse_file` and `parse_subs_data`: fails loudly
/// on invalid UTF-8 with the file and line mapping of the anchor, and
/// drops blank and `#` lines without error.
fn content_lines<'a>(name: &str, data: &'a [u8]) -> Result<Vec<(usize, &'a str)>, SelinuxError> {
    let text = std::str::from_utf8(data).map_err(|e| {
        // Map invalid byte offset to line number.
        let valid = e.valid_up_to();
        let line = data[..valid].iter().filter(|&&b| b == b'\n').count() + 1;
        SelinuxError::InvalidUtf8 {
            file: name.to_string(),
            line,
        }
    })?;
    Ok(text
        .split('\n')
        .enumerate()
        .map(|(idx, raw)| {
            // TrimLeft " \t\r" only, matching Go's strings.TrimLeft(raw, " \t\r").
            let s = raw.trim_start_matches(|c| [' ', '\t', '\r'].contains(&c));
            (idx + 1, s)
        })
        .filter(|(_, s)| !s.is_empty() && !s.starts_with('#'))
        .collect())
}

/// Creates an entry, compiling the regex if not a literal.
///
/// Compilation anchors as `(?s)^(?:pattern)$`; a bad pattern fails at
/// Labeler construction with file/line context.
fn new_entry(
    pattern: &str,
    kind: Kind,
    context: String,
    input: usize,
    line: usize,
    file: &str,
) -> Result<Entry, SelinuxError> {
    if let Some(lit) = simplify_regex(pattern) {
        return Ok(Entry {
            pattern: Pattern::Literal(lit),
            kind,
            context,
            input,
            line,
        });
    }
    // libselinux anchors as ^(?:pattern)$ with PCRE2_DOTALL. Octal
    // escapes are enabled because Go's regexp accepts them; the regex
    // crate otherwise rejects them as backreferences.
    let anchored = format!("(?s)^(?:{pattern})$");
    regex::RegexBuilder::new(&anchored)
        .octal(true)
        .build()
        .map_err(|e| SelinuxError::InvalidRegex {
            file: file.to_string(),
            line,
            pattern: pattern.to_string(),
            cause: e.to_string(),
        })
        .map(|re| Entry {
            pattern: Pattern::Regex(re),
            kind,
            context,
            input,
            line,
        })
}

/// Parses a substitution file's bytes into rules.
///
/// Lines of `src dst`, `#` starts a comment. A `*` in `src` must be a
/// whole path component. Malformed lines error with file/line context.
fn parse_subs_data(file: &str, data: &[u8]) -> Result<Vec<Substitution>, SelinuxError> {
    let mut out: Vec<Substitution> = Vec::new();
    for (line, s) in content_lines(file, data)? {
        let fields: Vec<&str> = s.split_whitespace().collect();
        if fields.len() != 2 {
            return Err(SelinuxError::Parse {
                file: file.to_string(),
                line,
                message: "want exactly two fields".to_string(),
            });
        }
        let src_raw = fields[0];
        let dst = fields[1].to_string();
        let mut sub = Substitution {
            src: src_raw.to_string(),
            dst,
            has_wild: false,
            prefix: String::new(),
        };
        if let Some(star) = src_raw.find('*') {
            // Whole-component check, mirroring selabel_subs_init.
            let bytes = src_raw.as_bytes();
            let star_idx = star;
            if (star_idx > 0 && bytes[star_idx - 1] != b'/')
                || (star_idx + 1 < bytes.len() && bytes[star_idx + 1] != b'/')
            {
                return Err(SelinuxError::Parse {
                    file: file.to_string(),
                    line,
                    message: format!("'*' in {src_raw:?} is not a whole path component"),
                });
            }
            sub.has_wild = true;
            sub.prefix = src_raw[..star_idx].to_string();
            sub.src = src_raw[..star_idx].to_string();
        }
        out.push(sub);
    }
    Ok(out)
}

/// Parses substitution bytes with the Go file name `subs`.
///
/// Convenience wrapper for callers that only need the subs list.
// Used only by this crate's inline tests to exercise substitution parsing; kept out of the public surface per the demotion ruling.
#[allow(dead_code)]
pub(crate) fn parse_subs(data: &[u8]) -> Result<Vec<Substitution>, SelinuxError> {
    parse_subs_data("subs", data)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn must_labeler(fc: &str) -> Labeler {
        Labeler::new(fc.as_bytes(), &[], &[], &[], &[]).expect("NewLabeler")
    }

    #[test]
    fn parse_basic_entries() {
        let l = must_labeler(
            "
# comment line
/etc(-i)?\tsystem_u:object_r:etc_t:s0
/etc/passwd\t--\tsystem_u:object_r:passwd_file_t:s0
/var/lib(/.*)?\t\tsystem_u:object_r:var_lib_t:s0
",
        );
        assert_eq!(
            l.entries().len(),
            3,
            "parsed {} entries, want 3",
            l.entries().len()
        );
    }

    #[test]
    fn kinds_column() {
        let l = must_labeler(
            "/srv/data\t-d\tsystem_u:object_r:srv_dir_t:s0\n/srv/data\t--\tsystem_u:object_r:srv_file_t:s0\n",
        );
        assert_eq!(l.entries().len(), 2);
        // first entry should be last line after sort; check kinds
        let kinds: Vec<Kind> = l.entries().iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&Kind::Dir));
        assert!(kinds.contains(&Kind::Reg));
    }

    #[test]
    fn none_means_entry_kept() {
        let l = must_labeler("/var/tmp/secret\t--\t<<none>>\n");
        assert_eq!(l.entries().len(), 1);
        assert_eq!(l.entries()[0].context, "<<none>>");
    }

    #[test]
    fn malformed_missing_fields() {
        let err = Labeler::new(b"/only-regex\n", &[], &[], &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("file_contexts"),
            "error {msg:?} must carry file"
        );
        assert!(msg.contains("line 1"), "error {msg:?} must carry line");
    }

    #[test]
    fn malformed_too_many_fields() {
        let err = Labeler::new(b"/a b c d\n", &[], &[], &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("too many fields"), "got {msg:?}");
    }

    #[test]
    fn malformed_invalid_kind() {
        let err =
            Labeler::new(b"/a -x system_u:object_r:foo_t:s0\n", &[], &[], &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid file type"), "got {msg:?}");
    }

    #[test]
    fn multi_file_precedence() {
        let fc = b"/opt(/.*)?\tsystem_u:object_r:opt_base_t:s0\n";
        let homedirs = b"/opt/x\t\tsystem_u:object_r:opt_home_t:s0\n";
        let local = b"/opt/x\t\tsystem_u:object_r:opt_local_t:s0\n";
        let l = Labeler::new(fc, homedirs, local, &[], &[]).unwrap();
        assert_eq!(l.entries().len(), 3);
        // descending (input, line): local entry first
        assert_eq!(l.entries()[0].input, 2);
        assert_eq!(l.entries()[0].context, "system_u:object_r:opt_local_t:s0");
        assert_eq!(l.entries()[1].input, 1);
        assert_eq!(l.entries()[2].input, 0);
    }

    #[test]
    fn literal_detection_escaped_dot() {
        // \. is curated escape -> literal
        let lit = simplify_regex(r"/etc/my\.conf");
        assert_eq!(
            lit.as_deref(),
            Some("/etc/my.conf"),
            "escaped dot should be literal"
        );
        let l = must_labeler(r"/etc/my\.conf	system_u:object_r:etc_t:s0");
        assert_eq!(l.entries().len(), 1);
        assert!(matches!(l.entries()[0].pattern, Pattern::Literal(_)));
        assert_eq!(l.literals().get("/etc/my.conf").unwrap().len(), 1);
    }

    #[test]
    fn literal_detection_character_class_defeats_literal() {
        // [ is metachar -> regex
        let lit = simplify_regex("/etc/[abc]");
        assert!(lit.is_none());
        let l = must_labeler("/dev/pts/\\d+\t-c\tsystem_u:object_r:devpts_t:s0\n");
        // \d is not curated -> regex
        assert!(matches!(l.entries()[0].pattern, Pattern::Regex(_)));
    }

    #[test]
    fn literal_detection_curated_escapes() {
        // \- is curated -> literal
        let lit = simplify_regex(r"/etc/my\-file");
        assert_eq!(lit.as_deref(), Some("/etc/my-file"));
        // \_ and \, also curated
        assert_eq!(simplify_regex(r"/a\_b").as_deref(), Some("/a_b"));
        assert_eq!(simplify_regex(r"/a\,b").as_deref(), Some("/a,b"));
    }

    #[test]
    fn literal_detection_non_curated_escape_defeats() {
        // \d is not curated -> regex
        assert!(simplify_regex(r"/dev/pts/\d+").is_none());
        // trailing backslash with no char -> regex
        assert!(simplify_regex(r"/a\").is_none());
    }

    #[test]
    fn regex_anchors_and_metachars() {
        // ? and * are metachars -> regex
        assert!(simplify_regex("/usr/s?bin/k3s").is_none());
        assert!(simplify_regex("/var/log(/.*)?").is_none());
        assert!(simplify_regex("/etc(-i)?").is_none());
    }

    #[test]
    fn subs_parsing() {
        let subs = parse_subs(b"/etc /var/etc\n/home /var/home\n").unwrap();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[0].src, "/etc");
        assert_eq!(subs[0].dst, "/var/etc");
        assert!(!subs[0].has_wild);
    }

    #[test]
    fn subs_wildcard_parsing() {
        let subs = parse_subs(b"/etc/extensions/* /\n").unwrap();
        assert_eq!(subs.len(), 1);
        assert!(subs[0].has_wild);
        assert_eq!(subs[0].prefix, "/etc/extensions/");
        assert_eq!(subs[0].src, "/etc/extensions/");
    }

    #[test]
    fn subs_malformed_fields() {
        let err = parse_subs(b"/only-one\n").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("line 1"), "got {msg:?}");
        assert!(msg.contains("two fields"), "got {msg:?}");
    }

    #[test]
    fn subs_malformed_wildcard_not_whole_component() {
        let err = parse_subs(b"/a/b*c /dst\n").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("whole path component"), "got {msg:?}");
    }

    #[test]
    fn subs_comments_and_blanks_skipped() {
        let subs = parse_subs(b"# comment\n\n/etc /var/etc\n").unwrap();
        assert_eq!(subs.len(), 1);
    }

    #[test]
    fn string_to_kind() {
        for (s, want) in [
            ("--", Kind::Reg),
            ("-d", Kind::Dir),
            ("-l", Kind::Lnk),
            ("-c", Kind::Chr),
            ("-b", Kind::Blk),
            ("-s", Kind::Soc),
            ("-p", Kind::Fifo),
        ] {
            let got = parse_kind(s).unwrap();
            assert_eq!(got, want, "parse {s:?}");
        }
        for s in ["", "-", "-x", "---", "d", "all", "--x", " -", "-D"] {
            assert!(parse_kind(s).is_none(), "should reject {s:?}");
        }
    }

    #[test]
    fn invalid_regex_fails_loudly() {
        let err = Labeler::new(
            b"/etc/[unclosed\t--\tsystem_u:object_r:etc_t:s0\n",
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("file_contexts"), "must carry file: {msg:?}");
        assert!(msg.contains("line 1"), "must carry line: {msg:?}");
        assert!(msg.contains("invalid regex"), "must mention regex: {msg:?}");
    }

    #[test]
    fn empty_context_none_handling() {
        let l = must_labeler("/x/y\t<<none>>\n");
        assert_eq!(l.entries().len(), 1);
        assert_eq!(l.entries()[0].context, "<<none>>");
    }

    #[test]
    fn input_line_descending_order_within_file() {
        let l = must_labeler("/a\tsystem_u:object_r:a_t:s0\n/b\tsystem_u:object_r:b_t:s0\n");
        assert_eq!(l.entries().len(), 2);
        // later line (line 2) should come first
        assert_eq!(l.entries()[0].line, 2);
        assert_eq!(l.entries()[1].line, 1);
    }

    #[test]
    fn literals_map_populated() {
        let l = must_labeler(
            "/etc\tsystem_u:object_r:etc_t:s0\n/etc/passwd\t--\tsystem_u:object_r:passwd_t:s0\n",
        );
        // both are literals (no metachars, curated escapes only)
        assert!(l.literals().contains_key("/etc"));
        assert!(l.literals().contains_key("/etc/passwd"));
        // regex entry should not be in literals
        let l2 = must_labeler("/var/log(/.*)?\tsystem_u:object_r:var_log_t:s0\n");
        assert!(l2.literals().is_empty());
    }

    // ---- Lookup tests ported from internal/selinux/selinux_test.go ----

    fn lookup(l: &Labeler, path: &str, kind: Kind) -> (Option<String>, bool) {
        let res = l.lookup(path, kind).expect("lookup should not error");
        let found = res.is_some();
        (res, found)
    }

    #[test]
    fn literal_beats_regex() {
        let l = must_labeler(
            "
/etc(/.*)?\t\tsystem_u:object_r:etc_content_t:s0
/etc\t\t\tsystem_u:object_r:etc_exact_t:s0
",
        );
        let (got, ok) = lookup(&l, "/etc", Kind::Any);
        assert!(ok, "expected match");
        assert_eq!(
            got.as_deref(),
            Some("system_u:object_r:etc_exact_t:s0"),
            "literal must beat regex"
        );
    }

    #[test]
    fn regex_last_line_wins() {
        let l = must_labeler(
            "
/var/log(/.*)?\tsystem_u:object_r:var_log_t:s0
/var/log(/.*)?\tsystem_u:object_r:logfile_t:s0
",
        );
        let (got, ok) = lookup(&l, "/var/log/messages", Kind::Any);
        assert!(ok);
        assert_eq!(
            got.as_deref(),
            Some("system_u:object_r:logfile_t:s0"),
            "last matching line must win"
        );
    }

    #[test]
    fn kind_filter() {
        let l = must_labeler(
            "/srv/data\t-d\tsystem_u:object_r:srv_dir_t:s0\n/srv/data\t--\tsystem_u:object_r:srv_file_t:s0\n",
        );
        let (got, _) = lookup(&l, "/srv/data", Kind::Dir);
        assert_eq!(got.as_deref(), Some("system_u:object_r:srv_dir_t:s0"));
        let (got, _) = lookup(&l, "/srv/data", Kind::Reg);
        assert_eq!(got.as_deref(), Some("system_u:object_r:srv_file_t:s0"));
        let (got, ok) = lookup(&l, "/srv/data", Kind::Any);
        assert!(ok, "any-kind lookup should find something");
        assert!(got.is_some());
    }

    #[test]
    fn kind_any_entry_matches_all_kinds() {
        let l = must_labeler("/opt/app(/.*)?\tsystem_u:object_r:opt_t:s0");
        for k in [Kind::Dir, Kind::Reg, Kind::Lnk, Kind::Any] {
            let (got, ok) = lookup(&l, "/opt/app/x", k);
            assert!(ok, "kind {k:?} should match");
            assert_eq!(got.as_deref(), Some("system_u:object_r:opt_t:s0"));
        }
    }

    #[test]
    fn kind_qualified_entry_ignored_when_caller_kind_differs() {
        let l = must_labeler(
            "/usr/bin/tool\t-d\tsystem_u:object_r:bin_dir_t:s0\n/usr/bin/tool(/.*)?\tsystem_u:object_r:bin_t:s0\n",
        );
        let (got, _) = lookup(&l, "/usr/bin/tool", Kind::Reg);
        assert_eq!(
            got.as_deref(),
            Some("system_u:object_r:bin_t:s0"),
            "the -d entry must be skipped for a regular file"
        );
    }

    #[test]
    fn none_means_no_match() {
        let l = must_labeler(
            "/var/tmp(/.*)?\tsystem_u:object_r:tmp_t:s0\n/var/tmp/secret\t--\t<<none>>\n",
        );
        let (_, ok) = lookup(&l, "/var/tmp/secret", Kind::Reg);
        assert!(!ok, "<<none>> entry must report no match");
        let (got, ok) = lookup(&l, "/var/tmp/other", Kind::Reg);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:tmp_t:s0"));
    }

    #[test]
    fn literal_none_blocks_regex() {
        let l = must_labeler("/x/y\t<<none>>\n/x(/.*)?\tsystem_u:object_r:x_t:s0\n");
        let (_, ok) = lookup(&l, "/x/y", Kind::Any);
        assert!(!ok, "literal <<none>> must beat the regex fallback");
    }

    #[test]
    fn anchored_full_match() {
        let l = must_labeler("/etc\t\tsystem_u:object_r:etc_t:s0");
        let (_, ok) = lookup(&l, "/var/lib/etcfoo", Kind::Any);
        assert!(!ok, "unanchored match leaked");
    }

    #[test]
    fn normalization() {
        let l = must_labeler("/var/log\t-d\tsystem_u:object_r:var_log_t:s0");
        let (got, ok) = lookup(&l, "//var///log/", Kind::Dir);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:var_log_t:s0"));
    }

    #[test]
    fn normalize_key_cases() {
        assert_eq!(normalize_key("//var///log/"), "/var/log");
        assert_eq!(normalize_key("/"), "/");
        assert_eq!(normalize_key("//"), "/");
        assert_eq!(normalize_key("a//"), "a");
    }

    #[test]
    fn substitutions_applied() {
        let l = Labeler::new(
            b"/var/etc(/.*)?\tsystem_u:object_r:etc_t:s0\n/etc(/.*)?\tsystem_u:object_r:main_etc_t:s0\n",
            &[],
            &[],
            b"/etc /var/etc\n",
            &[],
        )
        .unwrap();
        let (got, ok) = lookup(&l, "/etc/passwd", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:etc_t:s0"));
    }

    #[test]
    fn subs_chained_through_dist_subs() {
        let l = Labeler::new(
            b"/usr/lib(/.*)?\tsystem_u:object_r:lib_t:s0\n",
            &[],
            &[],
            b"/lib64 /usr/lib64\n",
            b"/usr/lib64 /usr/lib\n",
        )
        .unwrap();
        let (got, ok) = lookup(&l, "/lib64/libfoo.so", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:lib_t:s0"));
    }

    #[test]
    fn subs_wildcard_component() {
        let l = Labeler::new(
            b"/\t-d\tsystem_u:object_r:root_t:s0\n",
            &[],
            &[],
            &[],
            b"/etc/extensions/* /\n",
        )
        .unwrap();
        let (got, ok) = lookup(&l, "/etc/extensions/foo", Kind::Dir);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:root_t:s0"));
        let (_, ok) = lookup(&l, "/etc/extensions/foo/bar", Kind::Dir);
        assert!(!ok, "wildcard consumed more than one component");
    }

    #[test]
    fn subs_boundary() {
        let l = Labeler::new(
            b"/var/home(/.*)?\tsystem_u:object_r:user_home_t:s0\n",
            &[],
            &[],
            b"/home /var/home\n",
            &[],
        )
        .unwrap();
        let (got, ok) = lookup(&l, "/home/core", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:user_home_t:s0"));
        let (_, ok) = lookup(&l, "/homework", Kind::Any);
        assert!(!ok, "substitution matched a path prefix without a boundary");
    }

    #[test]
    fn inputs_override_in_order() {
        let l = Labeler::new(
            b"/opt(/.*)?\tsystem_u:object_r:opt_base_t:s0\n",
            b"/opt/x\t\tsystem_u:object_r:opt_home_t:s0\n",
            b"/opt/x\t\tsystem_u:object_r:opt_local_t:s0\n",
            &[],
            &[],
        )
        .unwrap();
        let (got, _) = lookup(&l, "/opt/x", Kind::Any);
        assert_eq!(
            got.as_deref(),
            Some("system_u:object_r:opt_local_t:s0"),
            "local input must win"
        );
        let (got, _) = lookup(&l, "/opt/y", Kind::Any);
        assert_eq!(got.as_deref(), Some("system_u:object_r:opt_base_t:s0"));
    }

    #[test]
    fn escaped_characters_are_literal() {
        let l = must_labeler("/etc/my\\.conf\tsystem_u:object_r:etc_t:s0");
        let (got, ok) = lookup(&l, "/etc/my.conf", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:etc_t:s0"));
        let (_, ok) = lookup(&l, "/etc/myxconf", Kind::Any);
        assert!(!ok, "escaped dot matched as wildcard");
    }

    #[test]
    fn optional_character_regex() {
        let l = must_labeler("/usr/s?bin/k3s\t--\tsystem_u:object_r:container_runtime_exec_t:s0");
        for p in ["/usr/bin/k3s", "/usr/sbin/k3s"] {
            let (got, ok) = lookup(&l, p, Kind::Reg);
            assert!(ok, "{p} should match");
            assert_eq!(
                got.as_deref(),
                Some("system_u:object_r:container_runtime_exec_t:s0")
            );
        }
        let (_, ok) = lookup(&l, "/usr/local/bin/k3s", Kind::Reg);
        assert!(!ok, "pattern must not match /usr/local/bin/k3s");
    }

    #[test]
    fn duplicate_kind_qualified_entries_allowed() {
        let l = must_labeler(
            "/srv/s\t-d\tsystem_u:object_r:dir_t:s0\n/srv/s\t--\tsystem_u:object_r:file_t:s0\n",
        );
        let (got, _) = lookup(&l, "/srv/s", Kind::Dir);
        assert_eq!(got.as_deref(), Some("system_u:object_r:dir_t:s0"));
        let (got, _) = lookup(&l, "/srv/s", Kind::Reg);
        assert_eq!(got.as_deref(), Some("system_u:object_r:file_t:s0"));
    }

    #[test]
    fn lookup_empty_path_is_error() {
        let l = must_labeler("/.*\tsystem_u:object_r:default_t:s0\n");
        assert!(l.lookup("", Kind::Any).is_err(), "Lookup(\"\") must fail");
    }

    #[test]
    fn subs_first_matching_rule_wins() {
        let l = Labeler::new(
            b"/alpha(/.*)?\tsystem_u:object_r:alpha_t:s0\n/beta(/.*)?\tsystem_u:object_r:beta_t:s0\n",
            &[],
            &[],
            b"/data /alpha\n/data /beta\n",
            &[],
        )
        .unwrap();
        let (got, ok) = lookup(&l, "/data/x", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:alpha_t:s0"));
    }

    #[test]
    fn literal_kind_mismatch_falls_through() {
        let l = must_labeler(
            "/srv/s\t-d\tsystem_u:object_r:dir_t:s0\n/srv/s\t-l\tsystem_u:object_r:lnk_t:s0\n",
        );
        let (got, _) = lookup(&l, "/srv/s", Kind::Lnk);
        assert_eq!(got.as_deref(), Some("system_u:object_r:lnk_t:s0"));
        let (got, _) = lookup(&l, "/srv/s", Kind::Dir);
        assert_eq!(got.as_deref(), Some("system_u:object_r:dir_t:s0"));
        let (_, ok) = lookup(&l, "/srv/s", Kind::Reg);
        assert!(!ok, "regular-file lookup matched a symlink/dir literal");
        let (got, _) = lookup(&l, "/srv/s", Kind::Any);
        assert_eq!(got.as_deref(), Some("system_u:object_r:lnk_t:s0"));
    }

    #[test]
    fn homedirs_override_file_contexts() {
        let l = Labeler::new(
            b"/home(/.*)?\tsystem_u:object_r:base_t:s0\n",
            b"/home(/.*)?\tsystem_u:object_r:home_t:s0\n",
            &[],
            &[],
            &[],
        )
        .unwrap();
        let (got, _) = lookup(&l, "/home/x", Kind::Any);
        assert_eq!(got.as_deref(), Some("system_u:object_r:home_t:s0"));
    }

    #[test]
    fn local_overrides_homedirs() {
        let l = Labeler::new(
            b"/home(/.*)?\tsystem_u:object_r:base_t:s0\n",
            b"/home(/.*)?\tsystem_u:object_r:home_t:s0\n",
            b"/home(/.*)?\tsystem_u:object_r:local_t:s0\n",
            &[],
            &[],
        )
        .unwrap();
        let (got, _) = lookup(&l, "/home/x", Kind::Any);
        assert_eq!(got.as_deref(), Some("system_u:object_r:local_t:s0"));
    }

    #[test]
    fn perl_digit_class_in_regex() {
        let l = must_labeler("/dev/pts/\\d+\t-c\tsystem_u:object_r:devpts_t:s0\n");
        let (got, ok) = lookup(&l, "/dev/pts/7", Kind::Chr);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:devpts_t:s0"));
        let (_, ok) = lookup(&l, "/dev/pts/abc", Kind::Chr);
        assert!(!ok, "digit class matched a non-digit");
    }

    #[test]
    fn curated_escapes_are_literal() {
        let l = must_labeler("/etc/my\\-file\tsystem_u:object_r:etc_t:s0");
        let (got, ok) = lookup(&l, "/etc/my-file", Kind::Any);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:etc_t:s0"));
        let (_, ok) = lookup(&l, "/etc/myxfile", Kind::Any);
        assert!(!ok, "curated escape matched as a wildcard");
    }

    #[test]
    fn root_path_lookup() {
        let l = must_labeler("/\t-d\tsystem_u:object_r:root_t:s0\n");
        let (got, ok) = lookup(&l, "/", Kind::Dir);
        assert!(ok);
        assert_eq!(got.as_deref(), Some("system_u:object_r:root_t:s0"));
    }

    #[test]
    fn parse_file_rejects_invalid_utf8() {
        let err = Labeler::new(&[0xff, 0xfe, b'\n'], &[], &[], &[], &[]).unwrap_err();
        assert!(matches!(err, SelinuxError::InvalidUtf8 { .. }));
    }

    #[test]
    fn parse_subs_rejects_invalid_utf8() {
        let err = Labeler::new(
            b"/a\tsystem_u:object_r:a_t:s0\n",
            &[],
            &[],
            &[0xff, 0xfe],
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, SelinuxError::InvalidUtf8 { .. }));
    }

    #[test]
    fn simplify_regex_accepts_non_ascii_literals() {
        // Go's simplifyRegex copies bytes > 127 verbatim; multi-byte
        // UTF-8 holds no ASCII metacharacter.
        assert_eq!(
            simplify_regex("/home/café/config").as_deref(),
            Some("/home/café/config")
        );
        assert!(simplify_regex("/home/café(x)?").is_none());
    }

    #[test]
    fn non_ascii_literal_beats_overlapping_regex() {
        // The literal fast path must win the contest, as in Go; the
        // report's repro: Rust competed as a regex and re_t answered.
        let l = must_labeler("/home/café/config\tlit_t\n/home/café(/.*)?\tre_t\n");
        let (got, ok) = lookup(&l, "/home/café/config", Kind::Any);
        assert!(ok, "the non-ASCII literal must match");
        assert_eq!(got.as_deref(), Some("lit_t"));
    }

    #[test]
    fn octal_escape_pattern_compiles_and_matches() {
        // Go's regexp accepts RE2 octal escapes; \012 is a newline byte
        // and the trailing 3 is literal, so the rule must build and match.
        let l = must_labeler("/dev/\\0123\tsystem_u:object_r:dev_t:s0\n");
        let (got, ok) = lookup(&l, "/dev/\n3", Kind::Any);
        assert!(ok, "octal-escape pattern must match its byte path");
        assert_eq!(got.as_deref(), Some("system_u:object_r:dev_t:s0"));
    }
}
