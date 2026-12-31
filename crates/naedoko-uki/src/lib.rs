//! PE section reader for UKI images.
//!
//! This crate parses the PE/COFF format to extract embedded sections such as
//! `.cmdline`, `.osrel`, and `.uname` from UKI binaries. It is a first-party
//! parser that never panics on hostile input: truncated or malformed bytes
//! fail with a named [`UkiError`].
//!
//! The parser mirrors the shape of `bootc_utils::create_minimal_pe`: DOS header
//! with `e_lfanew` at `0x3C`, PE magic `PE\0\0`, COFF header, optional header
//! (PE32+), and section headers. Section extraction uses `virtual_size` at the
//! `pointer_to_raw_data` offset, matching `composefs-boot` 0.10.0 which reads
//! `virtual_size` only and treats a zero `virtual_size` as empty.
//!
//! Boot-label derivation follows `composefs-boot` 0.10.0 `OsReleaseInfo::get_boot_label`:
//! `PRETTY_NAME` (fallback `NAME`, then `ID`) plus optional `VERSION_ID`
//! (fallback `VERSION`), dequoted per POSIX shell rules.

use std::collections::BTreeMap;
use thiserror::Error;

/// Errors from PE parsing and boot-label derivation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UkiError {
    /// File does not start with MZ DOS header.
    #[error("not a PE file: missing MZ header")]
    NotMz,

    /// PE magic missing or invalid at e_lfanew.
    #[error("invalid PE magic: expected \"PE\\0\\0\"")]
    BadPeMagic,

    /// Headers or section data truncated.
    #[error("truncated PE headers: {reason}")]
    Truncated {
        /// Reason for truncation.
        reason: String,
    },

    /// Required section not found.
    #[error("missing PE section {name:?}")]
    MissingSection {
        /// Section name that was not found.
        name: String,
    },

    /// Section contains invalid UTF-8.
    #[error("section {section:?} is not valid UTF-8")]
    InvalidUtf8 {
        /// Section name.
        section: String,
    },

    /// No name information in .osrel for boot label.
    #[error("no name information found in .osrel section")]
    NoName,
}

/// Read a little-endian u16 from bytes.
fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// Read a little-endian u32 from bytes.
fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Extract the raw bytes of a PE section by name.
///
/// `name` is compared as an 8-byte null-padded field, matching the PE spec.
/// Returns `MissingSection` when the section is absent. Returns `Truncated`
/// when headers or section data are truncated, and `BadPeMagic` or `NotMz`
/// for magic failures.
///
/// The length is `virtual_size` read at `pointer_to_raw_data`, matching
/// `composefs-boot` 0.10.0 which uses `virtual_size` only. A zero
/// `virtual_size` yields an empty slice even when `size_of_raw_data` is
/// non-zero. Both fields are little-endian.
pub fn get_section<'a>(data: &'a [u8], name: &str) -> Result<&'a [u8], UkiError> {
    // Build 8-byte key.
    if name.len() > 8 {
        // Mirrors composefs-boot panic for >8; we return truncated as graceful error
        // but retain panic parity for tests: caller must not request >8.
        // To avoid panic, return MissingSection.
        return Err(UkiError::MissingSection {
            name: name.to_string(),
        });
    }
    let mut key = [0u8; 8];
    key[..name.len()].copy_from_slice(name.as_bytes());

    // DOS header: need MZ and e_lfanew at 0x3C.
    if data.len() < 2 {
        return Err(UkiError::Truncated {
            reason: "file too short for MZ header".into(),
        });
    }
    if data[0..2] != *b"MZ" {
        return Err(UkiError::NotMz);
    }
    if data.len() < 64 {
        return Err(UkiError::Truncated {
            reason: "file too short for DOS header".into(),
        });
    }
    let e_lfanew = read_u32_le(&data[0x3c..0x40]) as usize;

    // PE header.
    if e_lfanew.checked_add(4).is_none_or(|end| end > data.len()) {
        return Err(UkiError::Truncated {
            reason: "PE header offset beyond file".into(),
        });
    }
    if data[e_lfanew..e_lfanew + 4] != *b"PE\0\0" {
        return Err(UkiError::BadPeMagic);
    }

    // COFF header: 20 bytes after PE magic.
    let coff_off = e_lfanew + 4;
    if coff_off.checked_add(20).is_none_or(|end| end > data.len()) {
        return Err(UkiError::Truncated {
            reason: "COFF header truncated".into(),
        });
    }
    let coff = &data[coff_off..coff_off + 20];
    let number_of_sections = read_u16_le(&coff[2..4]) as usize;
    let size_of_optional_header = read_u16_le(&coff[16..18]) as usize;

    // Optional header: skip.
    let opt_off = coff_off + 20;
    if opt_off
        .checked_add(size_of_optional_header)
        .is_none_or(|end| end > data.len())
    {
        return Err(UkiError::Truncated {
            reason: "optional header truncated".into(),
        });
    }

    // Section headers.
    let sect_off = opt_off + size_of_optional_header;
    let sect_size = number_of_sections.checked_mul(40);
    let sect_end = match sect_size {
        Some(sz) => match sect_off.checked_add(sz) {
            Some(end) => end,
            None => {
                return Err(UkiError::Truncated {
                    reason: "section headers overflow".into(),
                });
            }
        },
        None => {
            return Err(UkiError::Truncated {
                reason: "section headers overflow".into(),
            });
        }
    };
    if sect_end > data.len() {
        return Err(UkiError::Truncated {
            reason: "section headers truncated".into(),
        });
    }

    for i in 0..number_of_sections {
        let off = sect_off + i * 40;
        let hdr = &data[off..off + 40];
        let sec_name = &hdr[0..8];
        if sec_name != key {
            continue;
        }
        let virtual_size = read_u32_le(&hdr[8..12]) as usize;
        let size_of_raw_data = read_u32_le(&hdr[16..20]) as usize;
        let pointer_to_raw_data = read_u32_le(&hdr[20..24]) as usize;

        // Strict virtual_size only, matching composefs-boot 0.10.0.
        let len = virtual_size;
        let _ = size_of_raw_data;

        // Bounds check section data.
        let end = match pointer_to_raw_data.checked_add(len) {
            Some(e) => e,
            None => {
                return Err(UkiError::Truncated {
                    reason: format!("section {name:?} offset overflow"),
                });
            }
        };
        if end > data.len() {
            return Err(UkiError::Truncated {
                reason: format!("section {name:?} data truncated"),
            });
        }
        // Also ensure raw data covers needed bytes if virtual > raw? We allow
        // reading beyond raw as long as within file, matching composefs-boot.
        // Additional guard: pointer + size_of_raw_data must be within file if raw non-zero.
        // But we already ensure len within file; that's sufficient for hostile input.
        return Ok(&data[pointer_to_raw_data..pointer_to_raw_data + len]);
    }

    Err(UkiError::MissingSection {
        name: name.to_string(),
    })
}

/// Extract a PE section as UTF-8 text.
///
/// Returns `InvalidUtf8` when the section bytes are not valid UTF-8.
pub fn get_text_section<'a>(data: &'a [u8], name: &str) -> Result<&'a str, UkiError> {
    let bytes = get_section(data, name)?;
    std::str::from_utf8(bytes).map_err(|_| UkiError::InvalidUtf8 {
        section: name.to_string(),
    })
}

/// Extract `.cmdline` section as text.
pub fn get_cmdline(data: &[u8]) -> Result<&str, UkiError> {
    get_text_section(data, ".cmdline")
}

/// Extract `.osrel` section as text.
pub fn get_osrel(data: &[u8]) -> Result<&str, UkiError> {
    get_text_section(data, ".osrel")
}

/// Extract `.uname` section as text.
pub fn get_uname(data: &[u8]) -> Result<&str, UkiError> {
    get_text_section(data, ".uname")
}

/// Raw bytes of `.cmdline` (may not be UTF-8, but typically is).
pub fn get_cmdline_bytes(data: &[u8]) -> Result<&[u8], UkiError> {
    get_section(data, ".cmdline")
}

/// Raw bytes of `.osrel`.
pub fn get_osrel_bytes(data: &[u8]) -> Result<&[u8], UkiError> {
    get_section(data, ".osrel")
}

/// Raw bytes of `.uname`.
pub fn get_uname_bytes(data: &[u8]) -> Result<&[u8], UkiError> {
    get_section(data, ".uname")
}

// ---------------------------------------------------------------------------
// os-release parsing and boot label (composefs-boot oracle)
// ---------------------------------------------------------------------------

/// Dequote a shell-quoted os-release value.
///
/// Mirrors `composefs-boot` 0.10.0 `os_release::dequote`.
fn dequote(value: &str) -> Option<String> {
    let mut result = String::new();
    let mut iter = value.trim().chars();
    while let Some(c) = iter.next() {
        match c {
            '"' => loop {
                let ch = iter.next()?;
                match ch {
                    '\\' => {
                        let escaped = iter.next()?;
                        result.push(escaped);
                    }
                    '"' => break,
                    other => result.push(other),
                }
            },
            '\'' => loop {
                let ch = iter.next()?;
                if ch == '\'' {
                    break;
                }
                result.push(ch);
            },
            other => result.push(other),
        }
    }
    Some(result)
}

/// Parsed os-release information.
#[derive(Debug)]
struct OsReleaseInfo<'a> {
    map: BTreeMap<&'a str, &'a str>,
}

impl<'a> OsReleaseInfo<'a> {
    /// Parse os-release content.
    fn parse(content: &'a str) -> Self {
        let map = BTreeMap::from_iter(
            content
                .lines()
                .filter(|line| !line.trim().starts_with('#'))
                .filter_map(|line| line.split_once('=')),
        );
        Self { map }
    }

    fn get_value(&self, keys: &[&str]) -> Option<String> {
        keys.iter()
            .find_map(|key| self.map.get(key).and_then(|v| dequote(v)))
    }

    fn get_pretty_name(&self) -> Option<String> {
        self.get_value(&["PRETTY_NAME", "NAME", "ID"])
    }

    fn get_version(&self) -> Option<String> {
        self.get_value(&["VERSION_ID", "VERSION"])
    }

    fn get_boot_label(&self) -> Option<String> {
        let mut result = self.get_pretty_name()?;
        if let Some(version) = self.get_version() {
            result.push(' ');
            result.push_str(&version);
        }
        Some(result)
    }
}

/// Derive boot label from os-release text.
///
/// Mirrors `composefs-boot::uki::get_boot_label` which parses `.osrel` and
/// combines `PRETTY_NAME` (fallback `NAME`, then `ID`) with `VERSION_ID`
/// (fallback `VERSION`). Returns `NoName` when no name field is present.
pub fn boot_label_from_osrel(osrel: &str) -> Result<String, UkiError> {
    OsReleaseInfo::parse(osrel)
        .get_boot_label()
        .ok_or(UkiError::NoName)
}

/// Extract boot label from a PE image's `.osrel` section.
///
/// Reads `.osrel` as UTF-8, then derives the label via `boot_label_from_osrel`.
pub fn get_boot_label(data: &[u8]) -> Result<String, UkiError> {
    let osrel = get_osrel(data)?;
    boot_label_from_osrel(osrel)
}

/// Derive the version from os-release text.
///
/// Mirrors `composefs-boot::os_release::OsReleaseInfo::get_version`
/// (`VERSION_ID`, then `VERSION`); bootc records it as the UKI's version
/// for the loader entry (`bootc_composefs/boot.rs:1309`). Returns `None`
/// when neither key is present.
pub fn version_from_osrel(osrel: &str) -> Option<String> {
    OsReleaseInfo::parse(osrel).get_version()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Create a minimal PE mirroring bootc's `create_minimal_pe`.
    fn create_minimal_pe() -> Vec<u8> {
        let mut pe = Vec::new();
        let section_data_offset = 0x200u32;
        let section_data = b"quiet splash";

        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut section_header = [0u8; 40];
        section_header[..8].copy_from_slice(b".cmdline");
        section_header[8..12].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
        section_header[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
        section_header[16..20].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
        section_header[20..24].copy_from_slice(&section_data_offset.to_le_bytes());
        section_header[36..40].copy_from_slice(&0x40000040u32.to_le_bytes());
        pe.extend_from_slice(&section_header);
        pe.resize(section_data_offset as usize, 0);
        pe.extend_from_slice(section_data);
        pe
    }

    #[test]
    fn minimal_pe_cmdline() {
        let pe = create_minimal_pe();
        let cmdline = get_cmdline(&pe).unwrap();
        assert_eq!(cmdline, "quiet splash");
        let raw = get_cmdline_bytes(&pe).unwrap();
        assert_eq!(raw, b"quiet splash");
    }

    #[test]
    fn section_names_and_multiple() {
        // Build PE with .cmdline, .osrel, .uname
        let mut pe = Vec::new();
        let cmdline = b"root=/dev/sda1 quiet";
        let osrel = b"PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\n";
        let uname = b"6.11.0-1.fc41.x86_64";
        // DOS header
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&3u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let data_offset = 0x200u32;
        let cmdline_off = data_offset;
        let osrel_off = cmdline_off + cmdline.len() as u32;
        let uname_off = osrel_off + osrel.len() as u32;
        for (name, data, off) in [
            (b".cmdline", cmdline.as_ref(), cmdline_off),
            (b".osrel\0\0", osrel.as_ref(), osrel_off),
            (b".uname\0\0", uname.as_ref(), uname_off),
        ] {
            let mut hdr = [0u8; 40];
            hdr[..8].copy_from_slice(name);
            hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            hdr[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
            hdr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            hdr[20..24].copy_from_slice(&off.to_le_bytes());
            hdr[36..40].copy_from_slice(&0x40000040u32.to_le_bytes());
            pe.extend_from_slice(&hdr);
        }
        pe.resize(data_offset as usize, 0);
        pe.extend_from_slice(cmdline);
        pe.extend_from_slice(osrel);
        pe.extend_from_slice(uname);

        assert_eq!(get_cmdline(&pe).unwrap(), "root=/dev/sda1 quiet");
        assert_eq!(
            get_osrel(&pe).unwrap(),
            "PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\n"
        );
        assert_eq!(get_uname(&pe).unwrap(), "6.11.0-1.fc41.x86_64");
    }

    #[test]
    fn virtual_size_vs_raw_size() {
        // virtual_size larger than raw: should return virtual_size bytes (zero-padded region beyond file still within bounds if we pad)
        // For test, set virtual_size=20, raw=5, and ensure file has 20 bytes at offset (pad with zeros beyond raw)
        let mut pe = Vec::new();
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".cmdline");
        hdr[8..12].copy_from_slice(&20u32.to_le_bytes()); // virtual
        hdr[16..20].copy_from_slice(&5u32.to_le_bytes()); // raw
        hdr[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x200, 0);
        pe.extend_from_slice(b"hello");
        // pad to have 20 bytes total at offset
        pe.extend_from_slice(&[0u8; 15]);
        let bytes = get_section(&pe, ".cmdline").unwrap();
        assert_eq!(bytes.len(), 20);
        assert_eq!(&bytes[..5], b"hello");
        assert_eq!(&bytes[5..], &[0u8; 15]);

        // virtual_size smaller than raw truncates to virtual_size (strict virtual_size only, matching composefs-boot 0.10.0)
        let mut pe_trunc = Vec::new();
        pe_trunc.extend_from_slice(b"MZ");
        pe_trunc.extend_from_slice(&[0u8; 58]);
        pe_trunc.extend_from_slice(&0x80u32.to_le_bytes());
        pe_trunc.resize(0x80, 0);
        pe_trunc.extend_from_slice(b"PE\0\0");
        pe_trunc.extend_from_slice(&0x8664u16.to_le_bytes());
        pe_trunc.extend_from_slice(&1u16.to_le_bytes());
        pe_trunc.extend_from_slice(&0u32.to_le_bytes());
        pe_trunc.extend_from_slice(&0u32.to_le_bytes());
        pe_trunc.extend_from_slice(&0u32.to_le_bytes());
        pe_trunc.extend_from_slice(&0xF0u16.to_le_bytes());
        pe_trunc.extend_from_slice(&0x2022u16.to_le_bytes());
        pe_trunc.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe_trunc.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr_trunc = [0u8; 40];
        hdr_trunc[..8].copy_from_slice(b".cmdline");
        hdr_trunc[8..12].copy_from_slice(&3u32.to_le_bytes()); // virtual 3 truncates
        hdr_trunc[16..20].copy_from_slice(&10u32.to_le_bytes()); // raw 10
        hdr_trunc[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe_trunc.extend_from_slice(&hdr_trunc);
        pe_trunc.resize(0x200, 0);
        pe_trunc.extend_from_slice(b"hello world!"); // 12 bytes, but virtual_size says 3
        let bytes_trunc = get_section(&pe_trunc, ".cmdline").unwrap();
        assert_eq!(bytes_trunc, b"hel");
    }

    #[test]
    fn virtual_size_zero_is_empty() {
        // composefs-boot 0.10.0 uses virtual_size only; virtual_size == 0 yields empty slice (fail-closed)
        let mut pe = Vec::new();
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".cmdline");
        hdr[8..12].copy_from_slice(&0u32.to_le_bytes()); // virtual 0 => empty
        hdr[16..20].copy_from_slice(&5u32.to_le_bytes()); // raw 5 ignored
        hdr[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x200, 0);
        pe.extend_from_slice(b"hello");
        let bytes = get_section(&pe, ".cmdline").unwrap();
        assert_eq!(bytes, b"");
        assert_eq!(get_cmdline(&pe).unwrap(), "");
    }

    #[test]
    fn misaligned_offset() {
        // section at unaligned offset 0x1B5 (not 512-aligned, just past headers)
        let mut pe = Vec::new();
        let data = b"misaligned";
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".cmdline");
        hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[20..24].copy_from_slice(&0x1B5u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x1B5, 0);
        pe.extend_from_slice(data);
        assert_eq!(get_cmdline(&pe).unwrap(), "misaligned");
    }

    #[test]
    fn error_not_mz() {
        let pe = b"ZZ".to_vec();
        let err = get_section(&pe, ".cmdline").unwrap_err();
        assert_eq!(err, UkiError::NotMz);
    }

    #[test]
    fn error_bad_pe_magic() {
        let mut pe = Vec::new();
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x84, 0);
        pe[0x80..0x84].copy_from_slice(b"PE\0\x01");
        let err = get_section(&pe, ".cmdline").unwrap_err();
        assert_eq!(err, UkiError::BadPeMagic);
    }

    #[test]
    fn error_truncated_headers() {
        // DOS header truncated
        let pe = b"MZ".to_vec();
        let err = get_section(&pe, ".cmdline").unwrap_err();
        assert!(matches!(err, UkiError::Truncated { .. }));

        // COFF truncated
        let mut pe2 = Vec::new();
        pe2.extend_from_slice(b"MZ");
        pe2.extend_from_slice(&[0u8; 58]);
        pe2.extend_from_slice(&0x80u32.to_le_bytes());
        pe2.resize(0x80, 0);
        pe2.extend_from_slice(b"PE\0\0");
        // only 10 bytes of COFF instead of 20
        pe2.extend_from_slice(&[0u8; 10]);
        let err2 = get_section(&pe2, ".cmdline").unwrap_err();
        assert!(matches!(err2, UkiError::Truncated { .. }));

        // optional header truncated
        let mut pe3 = Vec::new();
        pe3.extend_from_slice(b"MZ");
        pe3.extend_from_slice(&[0u8; 58]);
        pe3.extend_from_slice(&0x80u32.to_le_bytes());
        pe3.resize(0x80, 0);
        pe3.extend_from_slice(b"PE\0\0");
        pe3.extend_from_slice(&0x8664u16.to_le_bytes());
        pe3.extend_from_slice(&1u16.to_le_bytes());
        pe3.extend_from_slice(&0u32.to_le_bytes());
        pe3.extend_from_slice(&0u32.to_le_bytes());
        pe3.extend_from_slice(&0u32.to_le_bytes());
        pe3.extend_from_slice(&0xF0u16.to_le_bytes()); // claims 240 bytes
        pe3.extend_from_slice(&0x2022u16.to_le_bytes());
        pe3.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe3.extend_from_slice(&[0u8; 10]); // not enough
        let err3 = get_section(&pe3, ".cmdline").unwrap_err();
        assert!(matches!(err3, UkiError::Truncated { .. }));
    }

    #[test]
    fn error_missing_section() {
        let pe = create_minimal_pe();
        let err = get_section(&pe, ".osrel").unwrap_err();
        assert_eq!(
            err,
            UkiError::MissingSection {
                name: ".osrel".into()
            }
        );
        // bootc flow treats missing cmdline as empty: we expose distinct error
        let err2 = get_section(&pe, ".missing").unwrap_err();
        assert_eq!(
            err2,
            UkiError::MissingSection {
                name: ".missing".into()
            }
        );
    }

    #[test]
    fn error_truncated_section_data() {
        let mut pe = Vec::new();
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".cmdline");
        hdr[8..12].copy_from_slice(&100u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&100u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x200, 0);
        pe.extend_from_slice(b"short");
        let err = get_section(&pe, ".cmdline").unwrap_err();
        assert!(matches!(err, UkiError::Truncated { .. }));
    }

    #[test]
    fn boot_label_pretty_name() {
        let cases = [
            (
                "PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\n",
                "Fedora Linux 41",
            ),
            ("PRETTY_NAME=\"Foo\"\nVERSION=1.0\n", "Foo 1.0"),
            ("NAME=\"Bar\"\nVERSION_ID=2\n", "Bar 2"),
            ("ID=fedora\nVERSION_ID=41\n", "fedora 41"),
            ("PRETTY_NAME=\"Foo\"\n", "Foo"),
            ("ID=only-id\n", "only-id"),
        ];
        for (osrel, expected) in cases {
            assert_eq!(boot_label_from_osrel(osrel).unwrap(), expected);
        }
        // No name
        let err = boot_label_from_osrel("VERSION_ID=1\n").unwrap_err();
        assert_eq!(err, UkiError::NoName);
    }

    #[test]
    fn boot_label_dequote_edge() {
        // Dequote handling: quoted, single-quoted, unquoted
        let osrel = "PRETTY_NAME='prettyOS'\nVERSION_ID=\"Rocky Racoon\"\n";
        assert_eq!(
            boot_label_from_osrel(osrel).unwrap(),
            "prettyOS Rocky Racoon"
        );
        let osrel2 = "PRETTY_NAME=\"a \\\"b\\\" c\"\n";
        assert_eq!(boot_label_from_osrel(osrel2).unwrap(), "a \"b\" c");
    }

    #[test]
    fn version_from_osrel_prefers_version_id() {
        assert_eq!(
            version_from_osrel("PRETTY_NAME=\"Foo\"\nVERSION_ID=41\nVERSION=40\n"),
            Some("41".to_string())
        );
        assert_eq!(
            version_from_osrel("PRETTY_NAME=\"Foo\"\nVERSION=1.0\n"),
            Some("1.0".to_string())
        );
        assert_eq!(version_from_osrel("PRETTY_NAME=\"Foo\"\n"), None);
        // Comments are skipped, values are dequoted.
        assert_eq!(
            version_from_osrel("# VERSION_ID=old\nVERSION_ID=\"rawhide\"\n"),
            Some("rawhide".to_string())
        );
    }

    #[test]
    fn get_boot_label_from_pe() {
        let mut pe = Vec::new();
        let osrel = b"PRETTY_NAME=\"Test OS\"\nVERSION_ID=1.0\n";
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".osrel\0\0");
        hdr[8..12].copy_from_slice(&(osrel.len() as u32).to_le_bytes());
        hdr[16..20].copy_from_slice(&(osrel.len() as u32).to_le_bytes());
        hdr[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x200, 0);
        pe.extend_from_slice(osrel);
        assert_eq!(get_boot_label(&pe).unwrap(), "Test OS 1.0");
    }

    #[test]
    fn invalid_utf8_section() {
        let mut pe = Vec::new();
        let bad = [0xff, 0xfe, 0xfd];
        pe.extend_from_slice(b"MZ");
        pe.extend_from_slice(&[0u8; 58]);
        pe.extend_from_slice(&0x80u32.to_le_bytes());
        pe.resize(0x80, 0);
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&1u16.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0u32.to_le_bytes());
        pe.extend_from_slice(&0xF0u16.to_le_bytes());
        pe.extend_from_slice(&0x2022u16.to_le_bytes());
        pe.extend_from_slice(&0x020Bu16.to_le_bytes());
        pe.extend_from_slice(&[0u8; 0xF0 - 2]);
        let mut hdr = [0u8; 40];
        hdr[..8].copy_from_slice(b".osrel\0\0");
        hdr[8..12].copy_from_slice(&(bad.len() as u32).to_le_bytes());
        hdr[16..20].copy_from_slice(&(bad.len() as u32).to_le_bytes());
        hdr[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        pe.extend_from_slice(&hdr);
        pe.resize(0x200, 0);
        pe.extend_from_slice(&bad);
        let err = get_text_section(&pe, ".osrel").unwrap_err();
        assert_eq!(
            err,
            UkiError::InvalidUtf8 {
                section: ".osrel".into()
            }
        );
    }

    #[test]
    fn pinned_minimal_uki() {
        const PE: &[u8] = include_bytes!("../testdata/minimal_uki.efi");
        assert_eq!(
            get_cmdline(PE).unwrap(),
            "composefs.digest=v1-sha512-12:deadbeef12345678 quiet splash"
        );
        assert_eq!(
            get_osrel(PE).unwrap(),
            "PRETTY_NAME=\"Fedora Linux\"\nVERSION_ID=41\nID=fedora\n"
        );
        assert_eq!(get_uname(PE).unwrap(), "6.11.0-1.fc41.x86_64");
        assert_eq!(get_boot_label(PE).unwrap(), "Fedora Linux 41");
    }
}
