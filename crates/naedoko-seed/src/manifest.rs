use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

/// Reserved path owned by the `machine_id` field; a stanza may not name it.
const RESERVED_MACHINE_ID_PATH: &str = "/var/lib/dbus/machine-id";

/// Default file mode when a stanza omits `mode`.
const DEFAULT_MODE: i64 = 0o600;

/// Errors from manifest loading and machine selection.
#[derive(Debug, Error)]
pub enum SeedError {
    /// Failed to read the manifest file.
    #[error("read seed manifest {}: {source}", path.display())]
    ReadManifest {
        /// Manifest path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Failed to parse the manifest TOML.
    #[error("parse seed manifest {}: {message}", path.display())]
    Parse {
        /// Manifest path.
        path: PathBuf,
        /// Error message from the TOML parser.
        message: String,
    },

    /// Manifest contains unknown keys.
    #[error("seed manifest {} holds unknown keys: {keys}", path.display())]
    UnknownKeys {
        /// Manifest path.
        path: PathBuf,
        /// Comma-separated unknown key names.
        keys: String,
    },

    /// Schema version is not supported.
    #[error("seed manifest {}: schema_version {version} is not supported (supported: 1)", path.display())]
    UnsupportedSchemaVersion {
        /// Manifest path.
        path: PathBuf,
        /// The unsupported version value.
        version: i64,
    },

    /// Manifest holds no machines.
    #[error("seed manifest {} holds no machines", path.display())]
    NoMachines {
        /// Manifest path.
        path: PathBuf,
    },

    /// Machine name appears twice.
    #[error("machine name {name:?} appears twice in the manifest")]
    DuplicateMachineName {
        /// Duplicate name.
        name: String,
    },

    /// Machine name is not a valid hostname.
    #[error("name {name:?} is not a valid host name")]
    InvalidMachineName {
        /// Offending name.
        name: String,
    },

    /// Machine ID is not 32 lowercase hex characters.
    #[error("machine_id {machine_id:?} must be 32 lowercase hex characters")]
    InvalidMachineId {
        /// Offending machine ID.
        machine_id: String,
    },

    /// File path appears twice in a machine.
    #[error("file path {path:?} appears twice in machine {machine}")]
    DuplicateStanzaPath {
        /// Duplicate path.
        path: String,
        /// Machine name.
        machine: String,
    },

    /// Stanza has no path.
    #[error("a file stanza needs a path")]
    MissingStanzaPath,

    /// Path is not absolute or contains invalid segments.
    #[error("file stanza: invalid path {path:?}: {reason}")]
    InvalidPath {
        /// Offending path.
        path: String,
        /// Reason.
        reason: String,
    },

    /// Path does not start with `/var/` or `/etc/`.
    #[error(
        "file path {path:?} must start with /var/ or /etc/ (the path names the booted machine, and the prefix picks the destination)"
    )]
    BadPrefix {
        /// Offending path.
        path: String,
    },

    /// Path is reserved for the `machine_id` field.
    #[error("file path {path:?} is reserved for the machine_id field")]
    ReservedPath {
        /// Offending path.
        path: String,
    },

    /// File mode is outside `0..0o7777`.
    #[error("mode {mode:o} of {path:?} is outside 0..0o7777")]
    BadMode {
        /// Offending mode.
        mode: i64,
        /// Stanza path.
        path: String,
    },

    /// Stanza has both or neither `content` and `source`.
    #[error("stanza {path:?} needs exactly one of content and source")]
    ContentSourceConflict {
        /// Stanza path.
        path: String,
    },

    /// Source field is empty.
    #[error("stanza {path:?} has an empty source")]
    EmptySource {
        /// Stanza path.
        path: String,
    },

    /// Failed to read a source file.
    #[error("read source file of stanza {path:?}: {source}")]
    ReadSource {
        /// Stanza path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Label contains invalid characters.
    #[error(
        "label {label:?} of {path:?} is not an SELinux type (letters, digits and underscores only)"
    )]
    InvalidLabel {
        /// Offending label.
        label: String,
        /// Stanza path.
        path: String,
    },

    /// Manifest holds multiple machines but no `--node` was given.
    #[error("the manifest holds {count} machines; name one with --node")]
    NeedNode {
        /// Number of machines.
        count: usize,
    },

    /// No machine with the given name.
    #[error("the manifest has no machine {name:?}")]
    NoSuchMachine {
        /// Requested name.
        name: String,
    },

    /// Machine-level wrapper for stanza errors.
    #[error("machine {machine}: {source}")]
    MachineContext {
        /// Machine name.
        machine: String,
        /// Underlying error.
        source: Box<SeedError>,
    },

    /// BLS entry is missing or not a file.
    #[error("seed: {path} is missing, cannot add the machine-id kernel argument")]
    BlsMissing {
        /// BLS entry path.
        path: String,
    },

    /// BLS entry has no options line.
    #[error("seed: {path} has no options line")]
    BlsNoOptions {
        /// BLS entry path.
        path: String,
    },

    /// Image declares a transient `/etc`.
    #[error(
        "seed: the image declares a transient /etc (prepare-root.conf), and the booted system never reads the deployment /etc; put the files under /var/ instead: {path}"
    )]
    TransientEtc {
        /// Offending stanza path.
        path: String,
    },

    /// Failed to create a directory.
    #[error("seed: create directory {path}: {reason}")]
    CreateDirectory {
        /// Directory path.
        path: String,
        /// Reason.
        reason: String,
    },

    /// Failed to write a file.
    #[error("seed: write {path}: {reason}")]
    WriteFile {
        /// File path.
        path: String,
        /// Reason.
        reason: String,
    },

    /// Manifest file is not valid UTF-8.
    #[error("seed manifest {} is not valid UTF-8", path.display())]
    ManifestNotUtf8 {
        /// Manifest path.
        path: PathBuf,
    },

    /// Source file is not valid UTF-8.
    #[error("source file for stanza {path:?} is not valid UTF-8: {}", source_path.display())]
    SourceNotUtf8 {
        /// Stanza path.
        path: String,
        /// Source file path.
        source_path: PathBuf,
    },

    /// BLS entry is not valid UTF-8.
    #[error("seed: {path} is not valid UTF-8")]
    BlsNotUtf8 {
        /// BLS entry path.
        path: String,
    },

    /// prepare-root.conf is not valid UTF-8.
    #[error("seed: {path} is not valid UTF-8")]
    PrepareRootNotUtf8 {
        /// Config path.
        path: String,
    },

    /// file_contexts holds an invalid SELinux type.
    #[error("file_contexts: invalid SELinux type {typ:?}")]
    InvalidPolicyType {
        /// Offending type.
        typ: String,
    },
}

/// One file of a machine.
#[derive(Debug, Clone)]
pub struct FileStanza {
    /// Booted-machine path. Starts with `/var/` or `/etc/`.
    pub path: String,
    /// File mode, masked to `0o7777`. Default `0o600`.
    pub mode: u32,
    /// File bytes, resolved from `content` or `source`.
    pub content: Vec<u8>,
    /// SELinux type without prefix/suffix, or empty.
    pub label: String,
}

/// One machine of a manifest.
#[derive(Debug, Clone)]
pub struct Machine {
    /// Hostname, validated by the name regex.
    pub name: String,
    /// 32 lowercase hex characters, or empty (generated at build time).
    pub machine_id: String,
    /// File stanzas.
    pub files: Vec<FileStanza>,
}

/// Parsed seed manifest.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// Schema version. Only `1` is supported; absent defaults to `1`.
    pub schema_version: u32,
    /// Machines in the manifest.
    pub machines: Vec<Machine>,
}

// Raw TOML structs with deny_unknown_fields so typos are errors.

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema_version: Option<toml::Value>,
    machines: Option<Vec<RawMachine>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMachine {
    name: String,
    machine_id: Option<String>,
    files: Option<Vec<RawFileStanza>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileStanza {
    path: Option<String>,
    mode: Option<i64>,
    content: Option<String>,
    source: Option<String>,
    label: Option<String>,
}

static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    {
        Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$").unwrap()
    }
});

static MACHINE_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    {
        Regex::new(r"^[0-9a-f]{32}$").unwrap()
    }
});

/// Validates and canonicalizes an absolute slash-separated path.
///
/// Rejects non-absolute paths, `.`, `..`, empty segments, NUL bytes and
/// components longer than 255 bytes. The canonical form has no trailing
/// slash except the root `/`.
fn normalize(path: &str) -> Result<String, SeedError> {
    if !path.starts_with('/') {
        return Err(SeedError::InvalidPath {
            path: path.to_string(),
            reason: format!("path must be absolute: {path:?}"),
        });
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    let mut canon = String::with_capacity(path.len());
    canon.push('/');
    for (i, seg) in path.split('/').skip(1).enumerate() {
        if seg.contains('\0') {
            return Err(SeedError::InvalidPath {
                path: path.to_string(),
                reason: format!("segment {seg:?} contains NUL"),
            });
        }
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SeedError::InvalidPath {
                path: path.to_string(),
                reason: format!("bad segment {seg:?}"),
            });
        }
        if seg.len() > 255 {
            return Err(SeedError::InvalidPath {
                path: path.to_string(),
                reason: format!(
                    "segment {seg:?} is {} bytes; name components are limited to 255 bytes (NAME_MAX)",
                    seg.len()
                ),
            });
        }
        if i > 0 {
            canon.push('/');
        }
        canon.push_str(seg);
    }
    Ok(canon)
}

impl Manifest {
    /// Reads and validates a seed manifest.
    ///
    /// Resolves every `source` reference relative to the manifest's
    /// directory. Unknown TOML keys and unsupported schema versions are
    /// errors.
    pub fn load(path: &Path) -> Result<Self, SeedError> {
        let data = std::fs::read(path).map_err(|source| SeedError::ReadManifest {
            path: path.to_path_buf(),
            source,
        })?;

        let text = String::from_utf8(data).map_err(|_| SeedError::ManifestNotUtf8 {
            path: path.to_path_buf(),
        })?;

        let raw: RawManifest = toml::from_str(&text).map_err(|err| {
            let msg = err.to_string();
            // Serde's deny_unknown_fields produces "unknown field `X`" — map
            // to Go's "holds unknown keys" phrasing so typo tests that look
            // for "unknown keys" keep passing while still naming the key.
            if msg.contains("unknown field") {
                // Extract field names from serde error for "unknown keys" message.
                // The message is like "unknown field `foo`, expected one of ..."
                return SeedError::UnknownKeys {
                    path: path.to_path_buf(),
                    keys: msg.clone(),
                };
            }
            SeedError::Parse {
                path: path.to_path_buf(),
                message: msg,
            }
        })?;

        // Schema version: absent defaults to 1, only 1 accepted.
        let schema_version = parse_schema_version(raw.schema_version, path)?;

        let raw_machines = raw.machines.unwrap_or_default();
        if raw_machines.is_empty() {
            return Err(SeedError::NoMachines {
                path: path.to_path_buf(),
            });
        }

        let manifest_dir = path.parent().unwrap_or_else(|| Path::new("."));

        // Duplicate machine names.
        let mut seen_names: BTreeSet<String> = BTreeSet::new();
        let mut machines: Vec<Machine> = Vec::with_capacity(raw_machines.len());

        for rm in raw_machines {
            if !seen_names.insert(rm.name.clone()) {
                return Err(SeedError::DuplicateMachineName {
                    name: rm.name.clone(),
                });
            }

            let machine_name = rm.name.clone();
            let mc = build_machine(manifest_dir, rm).map_err(|e| SeedError::MachineContext {
                machine: machine_name.clone(),
                source: Box::new(e),
            })?;
            machines.push(mc);
        }

        Ok(Self {
            schema_version,
            machines,
        })
    }

    /// Returns the machine named `node`.
    ///
    /// An empty `node` returns the only machine of the manifest; a
    /// manifest with several machines needs a name.
    pub fn select(&self, node: &str) -> Result<&Machine, SeedError> {
        if node.is_empty() {
            if self.machines.len() == 1 {
                return Ok(&self.machines[0]);
            }
            return Err(SeedError::NeedNode {
                count: self.machines.len(),
            });
        }
        self.machines
            .iter()
            .find(|m| m.name == node)
            .ok_or_else(|| SeedError::NoSuchMachine {
                name: node.to_string(),
            })
    }
}

/// Resolves the schema version of a manifest.
///
/// Absent means 1; an integer other than 1 is unsupported; a
/// non-integer (string, bool, float) is a parse error.
fn parse_schema_version(raw: Option<toml::Value>, path: &Path) -> Result<u32, SeedError> {
    let Some(v) = raw else {
        return Ok(1);
    };
    match v.as_integer() {
        Some(1) => Ok(1),
        Some(n) => Err(SeedError::UnsupportedSchemaVersion {
            path: path.to_path_buf(),
            version: n,
        }),
        None => Err(SeedError::Parse {
            path: path.to_path_buf(),
            message: format!("schema_version must be an integer, got {v}"),
        }),
    }
}

fn build_machine(manifest_dir: &Path, rm: RawMachine) -> Result<Machine, SeedError> {
    if !NAME_RE.is_match(&rm.name) {
        return Err(SeedError::InvalidMachineName {
            name: rm.name.clone(),
        });
    }

    let machine_id = rm.machine_id.unwrap_or_default();
    if !machine_id.is_empty() && !MACHINE_ID_RE.is_match(&machine_id) {
        return Err(SeedError::InvalidMachineId {
            machine_id: machine_id.clone(),
        });
    }

    let raw_files = rm.files.unwrap_or_default();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<FileStanza> = Vec::with_capacity(raw_files.len());

    for rf in raw_files {
        let f = build_file_stanza(manifest_dir, rf)?;
        if !paths.insert(f.path.clone()) {
            return Err(SeedError::DuplicateStanzaPath {
                path: f.path.clone(),
                machine: rm.name.clone(),
            });
        }
        files.push(f);
    }

    Ok(Machine {
        name: rm.name,
        machine_id,
        files,
    })
}

fn build_file_stanza(manifest_dir: &Path, rf: RawFileStanza) -> Result<FileStanza, SeedError> {
    let raw_path = rf.path.ok_or(SeedError::MissingStanzaPath)?;
    if raw_path.is_empty() {
        return Err(SeedError::MissingStanzaPath);
    }

    let p = normalize(&raw_path)?;

    if !p.starts_with("/var/") && !p.starts_with("/etc/") {
        return Err(SeedError::BadPrefix { path: p.clone() });
    }

    if p == RESERVED_MACHINE_ID_PATH {
        return Err(SeedError::ReservedPath { path: p.clone() });
    }

    let mode_val = rf.mode.unwrap_or(DEFAULT_MODE);
    if !(0..=0o7777).contains(&mode_val) {
        return Err(SeedError::BadMode {
            mode: mode_val,
            path: p.clone(),
        });
    }

    let content: Vec<u8> = match (rf.content, rf.source) {
        (Some(c), None) => c.into_bytes(),
        (None, Some(src)) => resolve_source(&src, manifest_dir, &p)?,
        // Both or neither: the stanza must pick exactly one.
        _ => return Err(SeedError::ContentSourceConflict { path: p.clone() }),
    };

    if let Some(ref label) = rf.label
        && !label.is_empty()
        && !crate::SELINUX_TYPE_RE.is_match(label)
    {
        return Err(SeedError::InvalidLabel {
            label: label.clone(),
            path: p.clone(),
        });
    }

    let label = rf.label.unwrap_or_default();

    Ok(FileStanza {
        path: p,
        mode: mode_val as u32 & 0o7777,
        content,
        label,
    })
}

/// Reads a stanza's `source` file, resolved against the manifest
/// directory when not absolute.
///
/// Strict UTF-8 boundary: Go carried raw bytes, Rust fails loudly. See
/// the crate rustdoc for the divergence note.
fn resolve_source(src: &str, manifest_dir: &Path, stanza_path: &str) -> Result<Vec<u8>, SeedError> {
    if src.is_empty() {
        return Err(SeedError::EmptySource {
            path: stanza_path.to_string(),
        });
    }
    let src_path = Path::new(src);
    let full_path = if src_path.is_absolute() {
        src_path.to_path_buf()
    } else {
        manifest_dir.join(src_path)
    };
    let data = std::fs::read(&full_path).map_err(|source| SeedError::ReadSource {
        path: stanza_path.to_string(),
        source,
    })?;
    if std::str::from_utf8(&data).is_err() {
        return Err(SeedError::SourceNotUtf8 {
            path: stanza_path.to_string(),
            source_path: full_path.clone(),
        });
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const VALID_MANIFEST: &str = r#"
[[machines]]
name = "hci-01"
machine_id = "0123456789abcdef0123456789abcdef"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  mode = 0o600
  content = "hci-01\n"
  label = "var_lib_t"
"#;

    fn write_manifest(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("seed.toml");
        std::fs::write(&path, content).expect("write manifest");
        (dir, path)
    }

    #[test]
    fn load_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("hosts"), "127.0.0.1 localhost\n").expect("write hosts");
        let path = dir.path().join("seed.toml");
        let content = r#"
[[machines]]
name = "hci-01"
machine_id = "0123456789abcdef0123456789abcdef"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  mode = 0o600
  content = "hci-01\n"
  label = "var_lib_t"

  [[machines.files]]
  path = "/var/etc/hosts"
  mode = 0o644
  source = "hosts"

  [[machines.files]]
  path = "/var/lib/k3s/config.yaml"
  content = "selinux: true\n"
"#;
        std::fs::write(&path, content).expect("write manifest");

        let m = Manifest::load(&path).expect("Load");
        assert_eq!(m.machines.len(), 1);
        let mc = &m.machines[0];
        assert_eq!(mc.name, "hci-01");
        assert_eq!(mc.machine_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(mc.files.len(), 3);

        let f0 = &mc.files[0];
        assert_eq!(f0.path, "/var/lib/ucore/hostname");
        assert_eq!(f0.mode, 0o600);
        assert_eq!(f0.content, b"hci-01\n");
        assert_eq!(f0.label, "var_lib_t");

        let f1 = &mc.files[1];
        assert_eq!(f1.mode, 0o644);
        assert_eq!(f1.content, b"127.0.0.1 localhost\n");

        let f2 = &mc.files[2];
        assert_eq!(
            f2.mode, 0o600,
            "stanza without mode: mode = {:o}, want 0o600 (the default)",
            f2.mode
        );
    }

    #[test]
    fn load_rejects() {
        let two_machines = r#"
[[machines]]
name = "hci-01"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-01\n"

[[machines]]
name = "hci-02"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-02\n"
"#;
        let cases: Vec<(&str, String, &str)> = vec![
            ("no machines", String::new(), "no machines"),
            (
                "duplicate machine name",
                two_machines.replacen("name = \"hci-02\"", "name = \"hci-01\"", 1),
                "appears twice",
            ),
            (
                "bad machine name",
                VALID_MANIFEST.replacen("name = \"hci-01\"", "name = \"hci_01\"", 1),
                "host name",
            ),
            (
                "bad machine id",
                VALID_MANIFEST.replacen(
                    "machine_id = \"0123456789abcdef0123456789abcdef\"",
                    "machine_id = \"NotHex\"",
                    1,
                ),
                "machine_id",
            ),
            (
                "reserved path",
                VALID_MANIFEST.replacen(
                    "path = \"/var/lib/ucore/hostname\"",
                    "path = \"/var/lib/dbus/machine-id\"",
                    1,
                ),
                "reserved",
            ),
            (
                "path outside var and etc",
                VALID_MANIFEST.replacen(
                    "path = \"/var/lib/ucore/hostname\"",
                    "path = \"/usr/bin/x\"",
                    1,
                ),
                "must start with /var/ or /etc/",
            ),
            (
                "unsafe path",
                VALID_MANIFEST.replacen(
                    "path = \"/var/lib/ucore/hostname\"",
                    "path = \"/var/../etc/hosts\"",
                    1,
                ),
                "invalid path",
            ),
            (
                "name segment too long",
                VALID_MANIFEST.replacen(
                    "path = \"/var/lib/ucore/hostname\"",
                    &format!("path = \"/var/{}\"", "a".repeat(256)),
                    1,
                ),
                "255 bytes",
            ),
            (
                "mode above the range",
                VALID_MANIFEST.replacen("mode = 0o600", "mode = 0o10000", 1),
                "mode",
            ),
            (
                "content and source together",
                VALID_MANIFEST.replacen(
                    "content = \"hci-01\\n\"",
                    "content = \"x\"\n  source = \"hosts\"",
                    1,
                ),
                "exactly one of content and source",
            ),
            (
                "neither content nor source",
                VALID_MANIFEST.replacen(
                    "  content = \"hci-01\\n\"\n  label = \"var_lib_t\"",
                    "  label = \"var_lib_t\"",
                    1,
                ),
                "exactly one of content and source",
            ),
            (
                "missing source file",
                VALID_MANIFEST.replacen("content = \"hci-01\\n\"", "source = \"absent.txt\"", 1),
                "source",
            ),
            (
                "bad label charset",
                VALID_MANIFEST.replacen("label = \"var_lib_t\"", "label = \"var-lib_t!\"", 1),
                "label",
            ),
            (
                "unknown stanza key",
                VALID_MANIFEST.replacen("mode = 0o600", "mode = 0o600\n  lable = \"var_lib_t\"", 1),
                "lable",
            ),
            (
                "unknown machine key",
                VALID_MANIFEST.replacen(
                    "machine_id = \"0123456789abcdef0123456789abcdef\"",
                    "machine_id = \"0123456789abcdef0123456789abcdef\"\nmachine-id = \"x\"",
                    1,
                ),
                "machine-id",
            ),
        ];

        for (name, manifest, want_err) in cases {
            let (_dir, path) = write_manifest(&manifest);
            let err = Manifest::load(&path);
            assert!(err.is_err(), "Load accepted an invalid manifest ({name})");
            let err_str = err.unwrap_err().to_string();
            assert!(
                err_str.contains(want_err),
                "case {name:?}: error = {err_str:?}, want it to mention {want_err:?}"
            );
        }
    }

    #[test]
    fn load_rejects_duplicate_stanza_path() {
        let manifest = VALID_MANIFEST.replacen(
            "content = \"hci-01\\n\"\n  label = \"var_lib_t\"",
            "content = \"hci-01\\n\"\n  label = \"var_lib_t\"\n\n  [[machines.files]]\n  path = \"/var/lib/ucore/hostname\"\n  content = \"again\\n\"",
            1,
        );
        let (_dir, path) = write_manifest(&manifest);
        let err = Manifest::load(&path).expect_err("Load accepted two stanzas with the same path");
        assert!(
            err.to_string().contains("appears twice"),
            "error = {:?}, want it to name the duplicate path",
            err.to_string()
        );
    }

    #[test]
    fn load_rejects_bad_path_prefix() {
        for p in ["/etcy/hosts", "/varfoo/x", "/etc", "/var"] {
            let manifest = VALID_MANIFEST.replacen(
                "path = \"/var/lib/ucore/hostname\"",
                &format!("path = \"{p}\""),
                1,
            );
            let (_dir, path) = write_manifest(&manifest);
            let err = Manifest::load(&path);
            assert!(
                err.is_err(),
                "path {p:?} was accepted; the prefix rule must match /var/ or /etc/ exactly"
            );
            assert!(
                err.unwrap_err()
                    .to_string()
                    .contains("must start with /var/ or /etc/"),
                "path {p:?}: want the prefix rule"
            );
        }
    }

    #[test]
    fn schema_version_default() {
        let (_dir, path) = write_manifest(VALID_MANIFEST);
        let m = Manifest::load(&path).expect("load");
        assert_eq!(
            m.schema_version, 1,
            "SchemaVersion = {}, want 1 when the key is absent",
            m.schema_version
        );

        let with_version = format!("schema_version = 1\n{VALID_MANIFEST}");
        let (_dir2, path2) = write_manifest(&with_version);
        let m2 = Manifest::load(&path2).expect("load with version");
        assert_eq!(
            m2.schema_version, 1,
            "SchemaVersion = {}, want 1",
            m2.schema_version
        );
    }

    #[test]
    fn schema_version_unknown() {
        for v in ["0", "2", "-1"] {
            let manifest = format!("schema_version = {v}\n{VALID_MANIFEST}");
            let (_dir, path) = write_manifest(&manifest);
            let err = Manifest::load(&path);
            assert!(
                err.is_err(),
                "schema_version = {v}: err = {err:?}, want a loud schema_version error"
            );
            assert!(
                err.unwrap_err().to_string().contains("schema_version"),
                "schema_version = {v}: want schema_version in error"
            );
        }
    }

    #[test]
    fn schema_version_wrong_type() {
        for v in [r#""1""#, "true", "1.5"] {
            let manifest = format!("schema_version = {v}\n{VALID_MANIFEST}");
            let (_dir, path) = write_manifest(&manifest);
            let err = Manifest::load(&path);
            assert!(
                err.is_err(),
                "schema_version = {v}: err = nil, want a decode error"
            );
        }
    }

    #[test]
    fn schema_version_typo_rejected() {
        let manifest = format!("schema_versoin = 1\n{VALID_MANIFEST}");
        let (_dir, path) = write_manifest(&manifest);
        let err = Manifest::load(&path);
        assert!(err.is_err(), "err = {err:?}, want the unknown-keys error");
        assert!(
            err.unwrap_err().to_string().contains("unknown keys"),
            "want the unknown-keys error"
        );
    }

    #[test]
    fn select() {
        let (_dir, path) = write_manifest(VALID_MANIFEST);
        let m = Manifest::load(&path).expect("load");

        // Select("") on one machine
        let mc = m.select("").expect("Select(\"\") on one machine");
        assert_eq!(mc.name, "hci-01");

        // Select("hci-01")
        let mc = m.select("hci-01").expect("Select(hci-01)");
        assert_eq!(mc.name, "hci-01");

        // Select("zzz") → "has no machine"
        let err = m.select("zzz").expect_err("Select(zzz) should fail");
        assert!(
            err.to_string().contains("has no machine"),
            "Select(zzz) error = {:?}, want it to name the missing machine",
            err.to_string()
        );

        // Two machines
        let two = r#"
[[machines]]
name = "hci-01"
  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "a\n"

[[machines]]
name = "hci-02"
  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "b\n"
"#;
        let (_dir2, path2) = write_manifest(two);
        let m2 = Manifest::load(&path2).expect("load two");

        // Select("") on two machines → "--node"
        let err = m2
            .select("")
            .expect_err("Select(\"\") on two machines should fail");
        assert!(
            err.to_string().contains("--node"),
            "Select(\"\") on two machines error = {:?}, want it to name --node",
            err.to_string()
        );

        // Select("hci-02")
        let mc = m2.select("hci-02").expect("Select(hci-02)");
        assert_eq!(mc.name, "hci-02");
    }

    #[test]
    fn load_contract_fixtures() {
        let fixtures: [(&str, &str, &[&str]); 3] = [
            (
                "testdata/golden-hci-01.toml",
                "hci-01",
                &[
                    "/var/lib/ucore/hostname",
                    "/var/lib/k3s/env",
                    "/var/lib/k3s/config.yaml",
                ],
            ),
            (
                "testdata/golden-hci-02.toml",
                "hci-02",
                &[
                    "/var/lib/ucore/hostname",
                    "/var/lib/k3s/env",
                    "/var/lib/k3s/config.yaml",
                ],
            ),
            ("testdata/example-hci-01.toml", "hci-01", &[]),
        ];
        for (rel, want_name, want_paths) in fixtures {
            let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
            let m = Manifest::load(&manifest_path)
                .unwrap_or_else(|e| panic!("Load the contract fixture {rel}: {e}"));
            assert_eq!(
                m.schema_version, 1,
                "{rel}: SchemaVersion = {}, want 1",
                m.schema_version
            );
            assert_eq!(
                m.machines.len(),
                1,
                "{rel}: machines = {}, want 1",
                m.machines.len()
            );
            let mc = m
                .select("")
                .unwrap_or_else(|e| panic!("Select({rel}): {e}"));
            assert_eq!(mc.name, want_name);
            assert_eq!(
                mc.machine_id, "",
                "{rel}: machine = {mc:?}, want {want_name} with an empty (generated) machine id"
            );
            assert!(
                !mc.files.is_empty(),
                "{rel}: the machine holds no file stanzas"
            );
            for want in want_paths {
                assert!(
                    mc.files.iter().any(|f| f.path == *want),
                    "{rel} is missing the stanza {want}"
                );
            }
        }
        // Decimal TOML mode pin: golden fixtures write mode = 384 (decimal for 0o600).
        let manifest_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/golden-hci-01.toml");
        let m = Manifest::load(&manifest_path).expect("load golden-hci-01 for mode pin");
        let mc = m.select("").expect("select golden-hci-01");
        let hostname = mc
            .files
            .iter()
            .find(|f| f.path == "/var/lib/ucore/hostname")
            .expect("hostname stanza");
        assert_eq!(
            hostname.mode, 0o600,
            "golden-hci-01 hostname mode = {:o}, want 0o600 (decimal 384)",
            hostname.mode
        );
    }

    #[test]
    fn load_example_seed_manifest() {
        let manifest_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/seed/basic.toml");
        let m = Manifest::load(&manifest_path)
            .unwrap_or_else(|e| panic!("Load(examples/seed/basic.toml): {e}"));
        assert_eq!(
            m.machines.len(),
            1,
            "machines = {}, want 1",
            m.machines.len()
        );
        let mc = m.select("").expect("Select");
        assert_eq!(mc.name, "node-01");
        assert_eq!(
            mc.machine_id, "",
            "want node-01 with an empty (generated) machine id, got {mc:?}"
        );
        assert!(
            !mc.files.is_empty(),
            "the example machine holds no file stanzas"
        );
        assert_eq!(
            m.schema_version, 1,
            "SchemaVersion = {}, want 1",
            m.schema_version
        );
    }

    #[test]
    fn load_rejects_invalid_utf8_manifest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("seed.toml");
        std::fs::write(&path, [0xff, 0xfe, b'\n']).expect("write");
        let err = Manifest::load(&path).unwrap_err();
        assert!(matches!(err, SeedError::ManifestNotUtf8 { .. }));
    }

    #[test]
    fn load_rejects_invalid_utf8_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("bad"), [0xff, 0xfe]).expect("write bad");
        let content = r#"
[[machines]]
name = "hci-01"
  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  source = "bad"
"#;
        let path = dir.path().join("seed.toml");
        std::fs::write(&path, content).expect("write manifest");
        let err = Manifest::load(&path).unwrap_err();
        let s = err.to_string();
        assert!(s.contains("not valid UTF-8") || matches!(err, SeedError::SourceNotUtf8 { .. }));
    }

    #[test]
    fn normalize_rejects_nul() {
        assert!(normalize("/\0a").is_err());
        assert!(normalize("/a/\0b").is_err());
        assert!(normalize("/a/b\0").is_err());
        assert!(normalize("/a/b/c").is_ok());
    }
}
