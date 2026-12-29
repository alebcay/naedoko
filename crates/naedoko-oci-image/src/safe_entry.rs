//! The `SafeEntry` tar validation layer.
//!
//! The validator is pure: it maps one raw tar entry to a [`SafeEntry`],
//! to an [`ImageError`] for an unsafe name, or to `None` for an entry
//! kind the extractor skips. The path-shape rules are frozen from the
//! Go extractor: names equal to `.`, absolute names, `..`-prefixed
//! names and raw leading slashes are rejected; a containment check
//! runs as a second belt at extraction time. Only directories and
//! regular files pass; symlinks, hardlinks, devices, fifos and other
//! special kinds are skipped, not rejected.

use crate::ImageError;

/// Kind of a validated tar entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeEntryKind {
    /// Directory entry.
    Directory,
    /// Regular-file entry.
    RegularFile,
}

/// A tar entry that passed the path-shape validation.
#[derive(Debug, Clone)]
pub struct SafeEntry {
    /// Kind of the entry.
    pub kind: SafeEntryKind,
    /// Normalized entry name: slash-separated, relative, with no `.`,
    /// `..` or empty components.
    pub name: String,
    /// Size of the entry data, in bytes.
    #[allow(dead_code)] // parsed metadata, read only by unit tests at safe_entry.rs:230-234
    pub size: u64,
    /// Permission bits from the tar header.
    #[allow(dead_code)] // parsed metadata, read only by unit tests at safe_entry.rs:230-234
    pub mode: u32,
    /// Owner user ID from the tar header.
    #[allow(dead_code)] // parsed metadata, read only by unit tests at safe_entry.rs:230-234
    pub uid: u64,
    /// Owner group ID from the tar header.
    #[allow(dead_code)] // parsed metadata, read only by unit tests at safe_entry.rs:230-234
    pub gid: u64,
    /// Modification time from the tar header, in seconds.
    #[allow(dead_code)] // parsed metadata, read only by unit tests at safe_entry.rs:230-234
    pub mtime: u64,
}

impl SafeEntry {
    /// Validates one raw tar entry.
    ///
    /// `raw_name` is the entry name as the `tar` crate resolved it, so
    /// PAX and GNU long names are included. Returns `Ok(None)` for
    /// entry kinds the extractor skips. Names that are not valid UTF-8
    /// are rejected; the error carries the lossy rendering.
    pub(crate) fn from_raw(
        raw_name: &[u8],
        size: u64,
        header: &tar::Header,
    ) -> Result<Option<SafeEntry>, ImageError> {
        // Non-UTF-8 names are rejected loudly, not repaired: the
        // SafeEntry types carry Strings, and the lossy rendering
        // serves the error message only. Go accepted raw bytes here;
        // that behavior is deliberately not preserved.
        let raw = match std::str::from_utf8(raw_name) {
            Ok(name) => name,
            Err(_) => {
                return Err(ImageError::UnsafePath {
                    name: String::from_utf8_lossy(raw_name).into_owned(),
                });
            }
        };
        let name = validate_name(raw)?;
        let kind = match header.entry_type() {
            ty if ty.is_dir() => SafeEntryKind::Directory,
            ty if ty.is_file() => SafeEntryKind::RegularFile,
            // Symlinks, hardlinks, devices, fifos and other special
            // kinds are not needed for image metadata and are skipped.
            _ => return Ok(None),
        };
        Ok(Some(SafeEntry {
            kind,
            name,
            size,
            mode: header.mode()?,
            uid: header.uid()?,
            gid: header.gid()?,
            mtime: header.mtime()?,
        }))
    }
}

/// Validates and normalizes one entry name.
///
/// After cleaning, a name equal to `.`, an absolute name or a
/// `..`-prefixed name is rejected. The raw leading-slash form is
/// rejected too: the cleaned form would not look absolute on Windows.
/// Backslashes are normalized to slashes first so a Windows-style
/// traversal that the tar decoder has already converted, or that it
/// might in a future release, is still rejected on Unix.
fn validate_name(raw: &str) -> Result<String, ImageError> {
    let normalized = raw.replace('\\', "/");
    let cleaned = clean(&normalized);
    if cleaned == "."
        || cleaned.starts_with('/')
        || cleaned.starts_with("..")
        || raw.starts_with('/')
        || raw.contains('\0')
    {
        return Err(ImageError::UnsafePath {
            name: raw.to_string(),
        });
    }
    Ok(cleaned)
}

/// Cleans a slash-separated path the way Go's `filepath.Clean` does on
/// Unix.
pub(crate) fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => match parts.last() {
                Some(last) if *last != ".." => {
                    parts.pop();
                }
                _ if !rooted => parts.push(".."),
                _ => {}
            },
            other => parts.push(other),
        }
    }
    let mut out = String::with_capacity(path.len());
    if rooted {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    if out.is_empty() { ".".to_string() } else { out }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn header_of(ty: tar::EntryType) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(ty);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_uid(1000);
        header.set_gid(2000);
        header.set_mtime(1_700_000_000);
        header
    }

    #[test]
    fn clean_matches_go_filepath_clean() {
        let cases = [
            ("", "."),
            (".", "."),
            ("..", ".."),
            ("../evil", "../evil"),
            ("foo/../../evil", "../evil"),
            ("/absolute/evil", "/absolute/evil"),
            ("/etc/passwd", "/etc/passwd"),
            ("/", "/"),
            ("//", "/"),
            ("/a/../../b", "/b"),
            ("a", "a"),
            ("a/", "a"),
            ("a//b", "a/b"),
            ("./a", "a"),
            ("a/./b", "a/b"),
            ("a/b/..", "a"),
            ("a/..", "."),
            ("a/b/../../../c", "../c"),
            ("..foo", "..foo"),
            ("...", "..."),
        ];
        for (input, want) in cases {
            assert_eq!(clean(input), want, "clean({input:?})");
        }
    }

    #[test]
    fn validate_name_rejects_the_unsafe_shapes() {
        // The frozen table from the Go extractor tests.
        for name in ["../evil", "foo/../../evil", "/absolute/evil", "/etc/passwd"] {
            match validate_name(name) {
                Err(ImageError::UnsafePath { name: reported }) => assert_eq!(reported, name),
                other => panic!("validate_name({name:?}) = {other:?}, want UnsafePath"),
            }
        }
        // The degenerate shapes the cleaning collapses to the
        // destination itself or to nothing.
        for name in [".", "..", "", "./", "a/.."] {
            assert!(
                matches!(validate_name(name), Err(ImageError::UnsafePath { .. })),
                "validate_name({name:?}) should be rejected"
            );
        }
    }

    #[test]
    fn validate_name_accepts_and_normalizes_relative_names() {
        assert_eq!(validate_name("manifest.json").unwrap(), "manifest.json");
        assert_eq!(
            validate_name("sub/./dir//file.txt").unwrap(),
            "sub/dir/file.txt"
        );
        // A drive-letter shape is a relative name on the Linux
        // authority platform; it stays contained by the join.
        assert_eq!(validate_name("C:/weird").unwrap(), "C:/weird");
    }

    #[test]
    fn from_raw_captures_header_fields() {
        let mut header = header_of(tar::EntryType::Regular);
        header.set_size(7);
        let entry = SafeEntry::from_raw(b"dir/file.txt", 7, &header)
            .unwrap()
            .unwrap();
        assert_eq!(entry.kind, SafeEntryKind::RegularFile);
        assert_eq!(entry.name, "dir/file.txt");
        assert_eq!(entry.size, 7);
        assert_eq!(entry.mode, 0o644);
        assert_eq!(entry.uid, 1000);
        assert_eq!(entry.gid, 2000);
        assert_eq!(entry.mtime, 1_700_000_000);
    }

    #[test]
    fn from_raw_directory() {
        let header = header_of(tar::EntryType::Directory);
        let entry = SafeEntry::from_raw(b"sub", 0, &header).unwrap().unwrap();
        assert_eq!(entry.kind, SafeEntryKind::Directory);
    }

    #[test]
    fn from_raw_skips_non_extractable_kinds() {
        for ty in [
            tar::EntryType::Link,
            tar::EntryType::Symlink,
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
            tar::EntryType::Continuous,
            tar::EntryType::GNUSparse,
        ] {
            let header = header_of(ty);
            assert!(
                SafeEntry::from_raw(b"x", 0, &header).unwrap().is_none(),
                "{ty:?} should be skipped"
            );
        }
    }

    #[test]
    fn from_raw_rejects_unsafe_names_before_the_type_filter() {
        // A symlink with an unsafe name is rejected, not skipped: the
        // Go extractor checks the shape before the type switch.
        let header = header_of(tar::EntryType::Symlink);
        assert!(matches!(
            SafeEntry::from_raw(b"../evil", 0, &header),
            Err(ImageError::UnsafePath { .. })
        ));
    }

    #[test]
    fn from_raw_rejects_non_utf8_names() {
        let header = header_of(tar::EntryType::Regular);
        match SafeEntry::from_raw(b"foo\xffbar", 1, &header) {
            Err(ImageError::UnsafePath { name }) => {
                assert!(name.contains("foo") && name.contains("bar"), "{name}");
            }
            other => panic!("from_raw(non-UTF-8) = {other:?}, want UnsafePath"),
        }
    }

    #[test]
    fn validate_name_rejects_nul() {
        assert!(
            matches!(
                validate_name("foo\0bar"),
                Err(ImageError::UnsafePath { .. })
            ),
            "NUL in name must be rejected"
        );
        assert!(
            matches!(validate_name("a/b\0c"), Err(ImageError::UnsafePath { .. })),
            "NUL in segment must be rejected"
        );
    }

    #[test]
    fn from_raw_rejects_nul_names() {
        let header = header_of(tar::EntryType::Regular);
        assert!(matches!(
            SafeEntry::from_raw(b"foo\0bar", 0, &header),
            Err(ImageError::UnsafePath { .. })
        ));
    }
}
