//! Tar extraction and validation.
//!
//! [`extract_tar`] and [`validate_tar`] drive the same [`SafeEntry`]
//! validation: extraction writes only validated entries, validation
//! counts them without writing. [`maybe_gzip`] sniffs a docker-save
//! archive's compression so a caller can pass either form.
#![allow(dead_code)] // demoted items retained for documentation; unused after demotion to pub(crate) but kept for invariant

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;

use crate::{ImageError, SafeEntry, SafeEntryKind};

/// Extracts a tar (already decompressed by [`maybe_gzip`]) into `dst`.
///
/// Names are validated to [`SafeEntry`] first; only directories and
/// regular files are written. Directories get mode `0o755` and files
/// `0o644`, as in the Go extractor; special kinds are skipped.
pub fn extract_tar(dst: &Path, reader: impl Read) -> Result<(), ImageError> {
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_name = entry.path_bytes();
        let Some(safe) = SafeEntry::from_raw(&raw_name, entry.size(), entry.header())? else {
            continue;
        };
        let target = target_path(dst, &safe.name)?;
        match safe.kind {
            SafeEntryKind::Directory => create_dir_all(&target)?,
            SafeEntryKind::RegularFile => {
                if let Some(parent) = target.parent() {
                    create_dir_all(parent)?;
                }
                let mut out = create_file(&target)?;
                io::copy(&mut entry, &mut out)?;
            }
        }
    }
    Ok(())
}

/// Validates a tar without writing anything.
///
/// Returns the number of entries that passed [`SafeEntry`] validation
/// (directories plus regular files).
pub fn validate_tar(reader: impl Read) -> Result<u64, ImageError> {
    let mut archive = tar::Archive::new(reader);
    let mut accepted: u64 = 0;
    for entry in archive.entries()? {
        let entry = entry?;
        let raw_name = entry.path_bytes();
        if SafeEntry::from_raw(&raw_name, entry.size(), entry.header())?.is_some() {
            accepted += 1;
        }
    }
    Ok(accepted)
}

/// Reader over a file that may or may not be gzip-compressed.
enum MaybeGzip<'a> {
    Plain(&'a File),
    Gzip(GzDecoder<&'a mut File>),
}

impl Read for MaybeGzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            MaybeGzip::Plain(file) => file.read(buf),
            MaybeGzip::Gzip(gz) => gz.read(buf),
        }
    }
}

/// Wraps a file in a gzip reader if it starts with the gzip magic
/// (`0x1f 0x8b`), seeking back to the start first.
pub fn maybe_gzip(file: &mut File) -> io::Result<impl Read + '_> {
    let mut magic = [0u8; 2];
    let is_gzip = file.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
    file.seek(SeekFrom::Start(0))?;
    if is_gzip {
        Ok(MaybeGzip::Gzip(GzDecoder::new(file)))
    } else {
        Ok(MaybeGzip::Plain(file))
    }
}

/// Joins a validated name under `dst` and enforces containment.
///
/// Belt and braces, as in the Go extractor: the joined path must stay
/// inside `dst`. The comparison runs on slash-normalized strings so it
/// holds on every platform.
fn target_path(dst: &Path, name: &str) -> Result<PathBuf, ImageError> {
    let dst_norm = dst
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/");
    let dst_clean = crate::safe_entry::clean(&dst_norm);
    let joined = crate::safe_entry::clean(&format!("{dst_clean}/{name}"));
    if !joined.starts_with(&format!("{dst_clean}/")) {
        return Err(ImageError::Traversal {
            path: name.to_string(),
            what: "tar entry".to_string(),
        });
    }
    Ok(PathBuf::from(joined))
}

/// Creates `path` and its missing parents with mode `0o755`, like Go's
/// `os.MkdirAll(target, 0o755)`.
fn create_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Creates or truncates a file with mode `0o644`, like Go's
/// `os.OpenFile(target, O_CREATE|O_WRONLY|O_TRUNC, 0o644)`.
fn create_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::create(path)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::io::Write as _;

    /// Builds a tar of regular files. Names are safe relative paths,
    /// which the tar crate's builder accepts.
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        tar_with_types(
            &entries
                .iter()
                .map(|(name, content)| (tar::EntryType::Regular, *name, *content))
                .collect::<Vec<_>>(),
        )
    }

    /// Builds a tar with explicit entry types. Only safe relative names
    /// can be written through the builder; hostile names need
    /// [`raw_tar`].
    fn tar_with_types(entries: &[(tar::EntryType, &str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut builder = tar::Builder::new(&mut buf);
        for (ty, name, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*ty);
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            if matches!(*ty, tar::EntryType::Link | tar::EntryType::Symlink) {
                header.set_link_name("target").unwrap();
            }
            header.set_path(name).unwrap();
            header.set_cksum();
            builder.append(&header, *content).unwrap();
        }
        builder.into_inner().unwrap();
        buf
    }

    /// Builds a tar from raw 512-byte headers. The builder refuses
    /// `..`, absolute and non-UTF-8 names, so hostile fixtures are
    /// written by hand, one header per entry.
    fn raw_tar(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (name, typeflag, content) in entries {
            push_raw_header(&mut buf, name, *typeflag, content.len() as u64);
            buf.extend_from_slice(content);
            let pad = (512 - content.len() % 512) % 512;
            buf.extend(std::iter::repeat_n(0u8, pad));
        }
        buf.extend(std::iter::repeat_n(0u8, 1024));
        buf
    }

    /// Appends one raw tar header with the given name, type flag and
    /// data size. All other fields carry standard values; the checksum
    /// is computed with the field as spaces, per the format.
    fn push_raw_header(buf: &mut Vec<u8>, name: &[u8], typeflag: u8, size: u64) {
        let mut header = [0u8; 512];
        let n = name.len().min(100);
        header[..n].copy_from_slice(&name[..n]);
        header[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        header[108..116].copy_from_slice(format!("{:07o}\0", 0u64).as_bytes());
        header[116..124].copy_from_slice(format!("{:07o}\0", 0u64).as_bytes());
        header[124..136].copy_from_slice(format!("{:011o}\0", size).as_bytes());
        header[136..148].copy_from_slice(format!("{:011o}\0", 0u64).as_bytes());
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        header[257..265].copy_from_slice(b"ustar  \0");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        buf.extend_from_slice(&header);
    }

    /// Builds one PAX extended-header record `key=value` with the length
    /// prefix the spec requires (`<len> <key>=<value>\n`).
    fn pax_record(key: &[u8], value: &[u8]) -> Vec<u8> {
        let rest_len = 3 + key.len() + value.len();
        let mut len_len = 1;
        let mut max = 10;
        while rest_len + len_len >= max {
            len_len += 1;
            max *= 10;
        }
        let len = rest_len + len_len;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(format!("{len} ").as_bytes());
        out.extend_from_slice(key);
        out.push(b'=');
        out.extend_from_slice(value);
        out.push(b'\n');
        out
    }

    #[test]
    fn extract_tar_rejects_unsafe_paths() {
        // The frozen table from the Go extractor tests.
        for name in ["../evil", "foo/../../evil", "/absolute/evil", "/etc/passwd"] {
            let dst = tempfile::tempdir().unwrap();
            let bytes = raw_tar(&[(name.as_bytes(), b'0', b"x")]);
            match extract_tar(dst.path(), &bytes[..]) {
                Err(ImageError::UnsafePath { name: reported }) => assert_eq!(reported, name),
                other => panic!("extract_tar({name:?}) = {other:?}, want UnsafePath"),
            }
        }
    }

    #[test]
    fn extract_tar_rejects_non_utf8_names() {
        let dst = tempfile::tempdir().unwrap();
        let bytes = raw_tar(&[(b"foo\xffbar", b'0', b"x")]);
        match extract_tar(dst.path(), &bytes[..]) {
            Err(ImageError::UnsafePath { name }) => {
                assert!(name.contains("foo") && name.contains("bar"), "{name}");
            }
            other => panic!("extract_tar(non-UTF-8) = {other:?}, want UnsafePath"),
        }
    }

    #[test]
    fn extract_tar_rejects_escaping_gnu_long_names() {
        // A GNU long-name record that decodes to an escaping path: the
        // validator must see the decoded name, not the truncated
        // header field.
        let long = format!("../{}", "a".repeat(110));
        let mut long_record = long.into_bytes();
        long_record.push(0);
        let bytes = raw_tar(&[
            (b"././@LongLink", b'L', &long_record),
            (b"truncated-name", b'0', b"x"),
        ]);
        let dst = tempfile::tempdir().unwrap();
        match extract_tar(dst.path(), &bytes[..]) {
            Err(ImageError::UnsafePath { name }) => {
                assert_eq!(name, format!("../{}", "a".repeat(110)))
            }
            other => panic!("extract_tar(long escaping name) = {other:?}, want UnsafePath"),
        }
    }

    #[test]
    fn extract_tar_rejects_pax_traversal() {
        // A PAX extended header that decodes to an escaping path: the
        // validator must see the PAX `path=` value, not the placeholder
        // header name. This is the PAX code path in tar-rs (archive.rs
        // pax extensions) versus the GNU `@LongLink` path above.
        let pax_path = b"../evil";
        let pax_data = pax_record(b"path", pax_path);
        let mut buf = Vec::new();
        push_raw_header(&mut buf, b"pax-header", b'x', pax_data.len() as u64);
        buf.extend_from_slice(&pax_data);
        buf.extend(std::iter::repeat_n(0u8, (512 - pax_data.len() % 512) % 512));
        let content = b"x";
        push_raw_header(&mut buf, b"placeholder", b'0', content.len() as u64);
        buf.extend_from_slice(content);
        buf.extend(std::iter::repeat_n(0u8, (512 - content.len() % 512) % 512));
        buf.extend(std::iter::repeat_n(0u8, 1024));
        let dst = tempfile::tempdir().unwrap();
        match extract_tar(dst.path(), &buf[..]) {
            Err(ImageError::UnsafePath { name }) => assert_eq!(name, "../evil"),
            other => panic!("extract_tar(PAX ../evil) = {other:?}, want UnsafePath"),
        }
    }

    #[test]
    fn extract_tar_rejects_backslash_traversal() {
        // A raw entry whose name uses Windows separators: on Windows the
        // tar decoder converts `\` to `/` and the validator must still
        // reject the resulting `../evil`. The fixture goes through the
        // real decoder so a future change in that normalization is pinned.
        let bytes = raw_tar(&[(b"a\\..\\..\\evil", b'0', b"x")]);
        let dst = tempfile::tempdir().unwrap();
        match extract_tar(dst.path(), &bytes[..]) {
            Err(ImageError::UnsafePath { name }) => assert_eq!(name, "a\\..\\..\\evil"),
            other => panic!("extract_tar(backslash traversal) = {other:?}, want UnsafePath"),
        }
    }

    #[test]
    fn extract_tar_extracts_regular_files() {
        // Ported from the Go extractor tests.
        let dst = tempfile::tempdir().unwrap();
        let bytes = tar_of(&[
            ("manifest.json", b"manifest contents"),
            ("sub/dir/file.txt", b"nested"),
        ]);
        extract_tar(dst.path(), &bytes[..]).unwrap();
        assert_eq!(
            std::fs::read(dst.path().join("manifest.json")).unwrap(),
            b"manifest contents"
        );
        assert_eq!(
            std::fs::read(dst.path().join("sub").join("dir").join("file.txt")).unwrap(),
            b"nested"
        );
    }

    #[test]
    fn extract_tar_skips_special_kinds_and_extracts_the_rest() {
        let dst = tempfile::tempdir().unwrap();
        let bytes = tar_with_types(&[
            (tar::EntryType::Directory, "dir", b""),
            (tar::EntryType::Regular, "dir/file.txt", b"content"),
            (tar::EntryType::Symlink, "link", b""),
            (tar::EntryType::Link, "hardlink", b""),
            // The OCI whiteout shape: a character device entry.
            (tar::EntryType::Char, ".wh.whiteout", b""),
            (tar::EntryType::Block, "blockdev", b""),
            (tar::EntryType::Fifo, "fifo", b""),
        ]);
        extract_tar(dst.path(), &bytes[..]).unwrap();
        assert!(dst.path().join("dir").is_dir());
        assert_eq!(
            std::fs::read(dst.path().join("dir").join("file.txt")).unwrap(),
            b"content"
        );
        for absent in ["link", "hardlink", ".wh.whiteout", "blockdev", "fifo"] {
            assert!(
                !dst.path().join(absent).exists(),
                "{absent} was extracted but should be skipped"
            );
        }
    }

    #[test]
    fn extract_tar_empty_archive_succeeds() {
        let dst = tempfile::tempdir().unwrap();
        extract_tar(dst.path(), &b""[..]).unwrap();
        // Only the two EOF blocks: no entries, still a valid archive.
        let eof_only = raw_tar(&[]);
        extract_tar(dst.path(), &eof_only[..]).unwrap();
    }

    #[test]
    fn validate_tar_counts_accepted_entries() {
        let bytes = tar_with_types(&[
            (tar::EntryType::Regular, "a.txt", b"a"),
            (tar::EntryType::Directory, "d", b""),
            (tar::EntryType::Symlink, "l", b""),
            (tar::EntryType::Fifo, "f", b""),
        ]);
        assert_eq!(validate_tar(&bytes[..]).unwrap(), 2);
    }

    #[test]
    fn validate_tar_rejects_unsafe_paths() {
        let bytes = raw_tar(&[(b"../evil", b'0', b"x")]);
        assert!(matches!(
            validate_tar(&bytes[..]),
            Err(ImageError::UnsafePath { .. })
        ));
    }

    #[test]
    fn validate_tar_rejects_garbage() {
        assert!(validate_tar(&b"this is not a tar archive"[..]).is_err());
    }

    #[test]
    fn validate_tar_empty_input_is_zero() {
        assert_eq!(validate_tar(&b""[..]).unwrap(), 0);
    }

    #[test]
    fn maybe_gzip_decompresses_gzip_files() {
        let mut file = tempfile::tempfile().unwrap();
        let original = tar_of(&[("manifest.json", b"{}")]);
        {
            let mut encoder =
                flate2::write::GzEncoder::new(&mut file, flate2::Compression::default());
            encoder.write_all(&original).unwrap();
            encoder.finish().unwrap();
        }
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut out = Vec::new();
        maybe_gzip(&mut file)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, original);
    }

    #[test]
    fn maybe_gzip_passes_plain_files_through() {
        let mut file = tempfile::tempfile().unwrap();
        let original = tar_of(&[("manifest.json", b"{}")]);
        file.write_all(&original).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut out = Vec::new();
        maybe_gzip(&mut file)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, original);
    }

    #[test]
    fn maybe_gzip_rejects_corrupt_gzip() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[0x1f, 0x8b, 0xff, 0xff, 0xff]).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut out = Vec::new();
        // The magic matched, so the gzip path runs; the corrupt header
        // surfaces when the stream is first read.
        assert!(
            maybe_gzip(&mut file)
                .unwrap()
                .read_to_end(&mut out)
                .is_err()
        );
    }

    #[test]
    fn maybe_gzip_short_file_is_plain() {
        // A file shorter than the magic cannot match it and must be
        // passed through unchanged.
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[0x1f]).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut out = Vec::new();
        maybe_gzip(&mut file)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, &[0x1f]);
    }
}
