//! Precomputed composefs digest reader for composefs-native images.
//!
//! Bootc's `compute_composefs_digest` produces a bare 128-hex SHA-512 string
//! that uniquely identifies the bootable root filesystem (via fs-verity).
//! When the host stages a deployment it recomputes the same digest and the
//! two must match. For sealed (UKI) images the digest is embedded in the
//! UKI's kernel command line (`composefs.digest=v1-sha512-12:<hex>`); for
//! BLS-native images current bootc versions ship no precomputed digest and
//! the host derives it at staging time.

use serde::Deserialize;

use crate::ImageError;

/// The OCI config label that carries a precomputed composefs digest when
/// the image builder embedded one.
///
/// Follows the `containers.*` namespace used by bootc's `containers.bootc`
/// label (`crates/ostree-ext/src/container/encapsulate.rs:32`).
pub const COMPOSEFS_DIGEST_LABEL: &str = "containers.composefs.digest";

/// Result of reading the composefs digest from an image config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposefsDigest {
    /// The image ships a precomputed digest (bare 128-hex, validated).
    Present {
        /// Bare 128-character lowercase hex SHA-512 fs-verity digest.
        hex: String,
    },
    /// The image ships no precomputed digest; the pipeline must compute
    /// its own (T2) and the staging step (T4) will verify the match.
    Absent,
}

/// Reads the precomputed composefs digest from raw OCI image config JSON.
///
/// Inspects `config.Labels[COMPOSEFS_DIGEST_LABEL]` (and the legacy
/// `composefs.digest` label). Returns [`ComposefsDigest::Absent`] when
/// neither label is present. Validates the format: either bare 128-hex
/// (lowercase or mixed case, normalized to lowercase) or the karg form
/// `v1-sha512-12:<128-hex>` (with optional leading `?` for insecure mode,
/// where the hex is extracted).
///
/// A non-UTF-8 or oversized blob is reported via [`ImageError::BadManifest`];
/// an invalid digest format is reported via [`ImageError::BadDigest`].
pub fn read_composefs_digest(config_json: &[u8]) -> Result<ComposefsDigest, ImageError> {
    if config_json.is_empty() {
        // An empty blob is never a valid image config; treat it as a
        // corrupt manifest so the build fails instead of silently
        // skipping the verify-when-present gate.
        return Err(ImageError::BadManifest {
            detail: "config is empty".to_string(),
        });
    }
    let text = std::str::from_utf8(config_json).map_err(|err| ImageError::BadManifest {
        detail: format!("config is not valid UTF-8: {err}"),
    })?;
    let config: RawConfig = serde_json::from_str(text).map_err(|err| ImageError::BadManifest {
        detail: format!("parse config: {err}"),
    })?;

    let label_value = config
        .config
        .as_ref()
        .and_then(|c| c.labels.as_ref())
        .and_then(|labels| {
            labels
                .get(COMPOSEFS_DIGEST_LABEL)
                .or_else(|| labels.get("composefs.digest"))
        });

    let Some(raw) = label_value else {
        return Ok(ComposefsDigest::Absent);
    };

    let hex = normalize_digest(raw)?;
    Ok(ComposefsDigest::Present { hex })
}

/// Normalizes a raw label value to bare 128-hex.
///
/// Accepts:
/// - Bare `128-hex` (e.g. `ab...` where `ab` is repeated 64 times)
/// - Karg form `v1-sha512-12:<128-hex>` (and `v2-sha512-12:<128-hex>`)
/// - Karg form with leading `?` for insecure mode: `?v1-sha512-12:<128-hex>`
///
/// Returns the lowercase hex string, or an error when the format is invalid.
fn normalize_digest(raw: &str) -> Result<String, ImageError> {
    let trimmed = raw.trim();

    // Try karg form: [?]v{1,2}-sha512-12:<hex>
    if let Some(colon_pos) = trimmed.find(':') {
        let before_colon = &trimmed[..colon_pos];
        let after_colon = &trimmed[colon_pos + 1..];
        // Check if before_colon looks like a versioned descriptor.
        let desc = before_colon.strip_prefix('?').unwrap_or(before_colon);
        if desc == "v1-sha512-12" || desc == "v2-sha512-12" {
            return validate_hex(after_colon);
        }
        // Before colon is not a known descriptor, but contains a colon.
        // Treat as invalid: a bare hex must not contain ':'.
        return Err(ImageError::BadDigest {
            digest: raw.to_string(),
        });
    }

    // Bare hex.
    validate_hex(trimmed)
}

/// Validates that `s` is exactly 128 hex characters; mixed-case is accepted
/// and normalized to lowercase for the returned value.
fn validate_hex(s: &str) -> Result<String, ImageError> {
    let trimmed = s.trim();
    if trimmed.len() != 128 {
        return Err(ImageError::BadDigest {
            digest: s.to_string(),
        });
    }
    if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ImageError::BadDigest {
            digest: s.to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    config: Option<RawImageConfig>,
}

#[derive(Debug, Deserialize)]
struct RawImageConfig {
    #[serde(rename = "Labels", alias = "labels")]
    labels: Option<std::collections::BTreeMap<String, String>>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn hex_128(fill: &str) -> String {
        fill.repeat(64)
    }

    fn config_with_label(label_key: &str, label_value: &str) -> Vec<u8> {
        let json = serde_json::json!({
            "config": {
                "Labels": {
                    label_key: label_value
                }
            }
        });
        serde_json::to_vec(&json).unwrap()
    }

    fn config_no_labels() -> Vec<u8> {
        let json = serde_json::json!({
            "config": {}
        });
        serde_json::to_vec(&json).unwrap()
    }

    fn config_no_config_section() -> Vec<u8> {
        let json = serde_json::json!({});
        serde_json::to_vec(&json).unwrap()
    }

    #[test]
    fn absent_when_no_labels() {
        let got = read_composefs_digest(&config_no_labels()).unwrap();
        assert_eq!(got, ComposefsDigest::Absent);
    }

    #[test]
    fn absent_when_no_config_section() {
        let got = read_composefs_digest(&config_no_config_section()).unwrap();
        assert_eq!(got, ComposefsDigest::Absent);
    }

    #[test]
    fn empty_config_errors() {
        let got = read_composefs_digest(b"").unwrap_err();
        assert!(matches!(got, ImageError::BadManifest { .. }), "got {got:?}");
    }

    #[test]
    fn lowercase_labels_alias_reads_digest() {
        let json = format!(
            r#"{{"config":{{"labels":{{"containers.composefs.digest":"{}"}}}}}}"#,
            "a".repeat(128)
        );
        let got = read_composefs_digest(json.as_bytes()).unwrap();
        assert!(
            matches!(got, ComposefsDigest::Present { .. }),
            "got {got:?}"
        );
    }

    #[test]
    fn absent_when_label_missing() {
        let json = serde_json::json!({
            "config": {
                "Labels": {
                    "other.label": "value"
                }
            }
        });
        let got = read_composefs_digest(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(got, ComposefsDigest::Absent);
    }

    #[test]
    fn present_bare_hex() {
        let hex = hex_128("ab");
        let got = read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &hex)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex: hex.clone() });
    }

    #[test]
    fn present_bare_hex_normalizes_case() {
        let hex_upper = hex_128("AB");
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &hex_upper)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex: hex_128("ab") });
    }

    #[test]
    fn present_karg_form_v1() {
        let hex = hex_128("ab");
        let karg = format!("v1-sha512-12:{hex}");
        let got = read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &karg)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex });
    }

    #[test]
    fn present_karg_form_v2() {
        let hex = hex_128("cd");
        let karg = format!("v2-sha512-12:{hex}");
        let got = read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &karg)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex });
    }

    #[test]
    fn present_karg_form_insecure() {
        let hex = hex_128("ef");
        let karg = format!("?v1-sha512-12:{hex}");
        let got = read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &karg)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex });
    }

    #[test]
    fn present_legacy_label_key() {
        let hex = hex_128("ab");
        let got = read_composefs_digest(&config_with_label("composefs.digest", &hex)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex });
    }

    #[test]
    fn containers_label_takes_precedence_over_legacy() {
        let hex_primary = hex_128("aa");
        let hex_legacy = hex_128("bb");
        let json = serde_json::json!({
            "config": {
                "Labels": {
                    COMPOSEFS_DIGEST_LABEL: hex_primary,
                    "composefs.digest": hex_legacy
                }
            }
        });
        let got = read_composefs_digest(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(
            got,
            ComposefsDigest::Present {
                hex: hex_primary.clone()
            }
        );
    }

    #[test]
    fn bad_digest_too_short() {
        let got = read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, "abc123"))
            .unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_too_long() {
        let hex = "ab".repeat(65);
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &hex)).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_non_hex() {
        let hex = "gg".repeat(64);
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &hex)).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_karg_with_bad_hex() {
        let karg = format!("v1-sha512-12:{}", "zz".repeat(64));
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &karg)).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_karg_wrong_length_hex() {
        let karg = "v1-sha512-12:abc123".to_string();
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &karg)).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_colon_without_descriptor() {
        let got = read_composefs_digest(&config_with_label(
            COMPOSEFS_DIGEST_LABEL,
            "something:ab0123",
        ))
        .unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_empty_label_value() {
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, "")).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_digest_whitespace_only() {
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, "   ")).unwrap_err();
        assert!(matches!(got, ImageError::BadDigest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_manifest_invalid_json() {
        let got = read_composefs_digest(b"not json").unwrap_err();
        assert!(matches!(got, ImageError::BadManifest { .. }), "got {got:?}");
    }

    #[test]
    fn bad_manifest_non_utf8() {
        let got = read_composefs_digest(&[0xff, 0xfe, 0x00]).unwrap_err();
        assert!(matches!(got, ImageError::BadManifest { .. }), "got {got:?}");
    }

    #[test]
    fn bare_hex_with_surrounding_whitespace() {
        let hex = hex_128("ab");
        let padded = format!("  {hex}  ");
        let got =
            read_composefs_digest(&config_with_label(COMPOSEFS_DIGEST_LABEL, &padded)).unwrap();
        assert_eq!(got, ComposefsDigest::Present { hex });
    }

    #[test]
    fn validate_hex_ok() {
        let hex = hex_128("ab");
        assert_eq!(validate_hex(&hex).unwrap(), hex);
    }

    #[test]
    fn validate_hex_wrong_length() {
        assert!(validate_hex("ab").is_err());
        assert!(validate_hex(&"ab".repeat(63)).is_err());
        assert!(validate_hex(&"ab".repeat(65)).is_err());
    }

    #[test]
    fn normalize_digest_bare() {
        let hex = hex_128("ab");
        assert_eq!(normalize_digest(&hex).unwrap(), hex);
    }

    #[test]
    fn normalize_digest_karg() {
        let hex = hex_128("cd");
        let karg = format!("v1-sha512-12:{hex}");
        assert_eq!(normalize_digest(&karg).unwrap(), hex);
    }
}
