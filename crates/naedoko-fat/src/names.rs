//! 8.3 name handling.

use crate::FatError;

/// Converts a filename to 8.3 uppercase form.
///
/// The rules are ported from `internal/esp/fat32.go:167-191` (`to83`):
/// uppercases, splits on the last dot, validates base and extension
/// lengths, forbids spaces and characters outside `A-Z 0-9 . _ - $ ~`,
/// and rejects an empty filename.
pub fn to83(name: &str) -> Result<String, FatError> {
    if name.is_empty() {
        return Err(FatError::InvalidName {
            name: name.to_owned(),
        });
    }
    let upper = name.to_uppercase();
    let dot = upper.rfind('.');
    let (base, ext) = match dot {
        None => (upper.as_str(), ""),
        Some(idx) => (&upper[..idx], &upper[idx + 1..]),
    };
    if base.is_empty() || base.contains(' ') || base.len() > 8 || ext.len() > 3 {
        return Err(FatError::InvalidName {
            name: name.to_owned(),
        });
    }
    for ch in upper.chars() {
        let ok = ch.is_ascii_uppercase()
            || ch.is_ascii_digit()
            || ch == '.'
            || ch == '_'
            || ch == '-'
            || ch == '$'
            || ch == '~';
        if !ok {
            return Err(FatError::InvalidName {
                name: name.to_owned(),
            });
        }
    }
    Ok(upper)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::to83;
    use crate::FatError;

    #[test]
    fn test_to83_table() {
        for ok in [
            "grubaa64.efi",
            "BOOTAA64.EFI",
            "BOOTAA64.CSV",
            "bootuuid.cfg",
            "grub.cfg",
            "fbaa64.efi",
            "shim.efi",
            "mmaa64.efi",
        ] {
            if let Err(e) = to83(ok) {
                panic!("to83({ok:?}) should succeed, got {e:?}");
            }
        }
        for bad in [
            "",
            "abcdefghi.txt",
            "name.long_ext",
            "white space.efi",
            "uniçode.txt",
        ] {
            if to83(bad).is_ok() {
                panic!("to83({bad:?}) should fail");
            }
        }
    }

    #[test]
    fn to83_rejects_empty() {
        let err = to83("").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_rejects_long_base() {
        let err = to83("abcdefghi.txt").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_rejects_long_ext() {
        let err = to83("name.long_ext").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_rejects_space() {
        let err = to83("white space.efi").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_rejects_unicode() {
        let err = to83("uniçode.txt").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_uppercases() {
        let got = to83("grubaa64.efi").unwrap();
        assert_eq!(got, "GRUBAA64.EFI");
    }

    #[test]
    fn to83_preserves_already_upper() {
        let got = to83("BOOTAA64.EFI").unwrap();
        assert_eq!(got, "BOOTAA64.EFI");
    }

    #[test]
    fn to83_rejects_dot_only() {
        let err = to83(".").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }

    #[test]
    fn to83_rejects_name_with_slash() {
        // Slash is not in allowed charset.
        let err = to83("a/b").unwrap_err();
        assert!(matches!(err, FatError::InvalidName { .. }));
    }
}
