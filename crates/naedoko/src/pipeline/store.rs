//! Store assembly for the offline pipeline.
//!
//! Detects the image backend, loads or synthesizes the object store,
//! computes the reachability closure, selects the deployment commit and
//! synthesizes the merge commit for repo-backed images.
//!
//! The Go tree in `internal/pipeline/offline_build.go` and
//! `internal/pipeline/repoless.go` anchors observable behaviour.

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

use naedoko_oci_image::{Backend, Extraction, detect};
use naedoko_ostree::{
    ObjectStore, collect_closure, load_object_store_paths, select_commit,
    synth::{
        SynthCommitInput, SynthMetaEntry, SynthMetaValue, SynthObject, SynthOptions,
        SynthRelatedEntry, synth_commit, synthesize_repo,
    },
};
use naedoko_stage::{NodeKind, Tree};

use crate::pipeline::{MetaInputs, OfflineImageMeta, PipelineError, UkiInfo};

/// Fallback timestamp when the image config carries no `created` time.
///
/// 2000-01-01T00:00:00Z, deterministic and clearly not wall-clock.
const REPOPLESS_FALLBACK_TIMESTAMP: u64 = 946_684_800;

/// Commit subject for synthesized commits.
const SYNTH_SUBJECT: &str = "naedoko synthesized deployment";

/// Path to the CoreOS boot mount generator whose presence triggers the
/// fstab opt-out.
const COREOS_GENERATOR: &str = "/usr/lib/systemd/system-generators/coreos-boot-mount-generator";

/// Toplevels whose children are dropped in the commit.
///
/// Matches the composefs transform exactly: `transform_for_oci` empties
/// `/run` (`composefs/src/generic_tree.rs:936-959`, `canonicalize_run`) and
/// `transform_for_boot` empties `/boot` and `/sysroot`
/// (`composefs-boot/src/integration.rs:29-45`,
/// `REQUIRED_TOPLEVEL_TO_EMPTY_DIRS`). No other toplevel is touched:
/// `/tmp`, `/proc`, `/sys`, `/dev` keep their content and own mtimes
/// (measured ground truth 2026-12-31, `docs/composefs-parity.md` transform
/// rules and ledger item 6). The UKI wave kept the wider ostree-ext list
/// (`tmp`, `proc`, `sys`, `dev`) as a deliberate divergence for deployment
/// correctness; this wave reverses it to match `composefs-oci` byte for
/// byte.
const EXCLUDED_TOPLEVELS: &[&str] = &["boot", "sysroot", "run"];

/// Metadata describing the synthesized commit for repoless images and the
/// management keys stamped on the merge commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepolessCommitMeta {
    /// Commit timestamp seconds since epoch.
    pub timestamp: u64,
    /// `org.opencontainers.image.version` label.
    pub version: String,
    /// `sha256:<hex>` of the manifest JSON.
    pub manifest_digest: String,
    /// Raw manifest JSON.
    pub manifest_json: String,
    /// Raw image config JSON.
    pub image_config: String,
}

/// Returns the label map from the image config.
///
/// Mirrors `offlineConfigLabels` in Go: `config.Labels` (capital `L`) under
/// `config`.
#[must_use]
pub fn config_labels(config_json: &[u8]) -> BTreeMap<String, String> {
    if config_json.is_empty() {
        return BTreeMap::new();
    }
    let v: serde_json::Value = match serde_json::from_slice(config_json) {
        Ok(v) => v,
        Err(_) => return BTreeMap::new(),
    };
    let Some(cfg) = v.get("config").and_then(|c| c.as_object()) else {
        return BTreeMap::new();
    };
    // Support both capital and lower case spellings for robustness.
    let labels_val = cfg
        .get("Labels")
        .or_else(|| cfg.get("labels"))
        .and_then(|m| m.as_object());
    let Some(map) = labels_val else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, val) in map {
        if let Some(s) = val.as_str() {
            out.insert(k.clone(), s.to_string());
        }
    }
    out
}

/// Returns the architecture string from the image config.
///
/// Mirrors `offlineConfigArchitecture` in Go: `config.architecture` under
/// `config`. An empty string means the config does not say.
#[must_use]
pub fn config_architecture(config_json: &[u8]) -> String {
    if config_json.is_empty() {
        return String::new();
    }
    let v: serde_json::Value = match serde_json::from_slice(config_json) {
        Ok(v) => v,
        Err(_) => return String::new(),
    };
    let Some(cfg) = v.get("config").and_then(|c| c.as_object()) else {
        return String::new();
    };
    cfg.get("architecture")
        .and_then(|a| a.as_str())
        .unwrap_or("")
        .to_string()
}

/// Computes the commit metadata from config, manifest and labels.
///
/// Mirrors `repolessCommitInfo` in Go.
#[must_use]
pub fn repoless_commit_info(
    config_json: &[u8],
    manifest_json: &[u8],
    labels: &BTreeMap<String, String>,
) -> RepolessCommitMeta {
    let mut meta = RepolessCommitMeta {
        timestamp: REPOPLESS_FALLBACK_TIMESTAMP,
        version: String::new(),
        manifest_digest: String::new(),
        // Divergence: Go keeps raw bytes; Rust decodes via from_utf8_lossy (recorded in corrections).
        manifest_json: String::from_utf8_lossy(manifest_json).into_owned(),
        image_config: String::from_utf8_lossy(config_json).into_owned(),
    };
    if !config_json.is_empty()
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(config_json)
        && let Some(created) = v.get("created").and_then(|c| c.as_str())
        && let Some(ts) = rfc3339_to_unix(created)
    {
        meta.timestamp = ts;
    }
    if let Some(ver) = labels.get("org.opencontainers.image.version") {
        meta.version = ver.clone();
    }
    if !manifest_json.is_empty() {
        meta.manifest_digest = format!("sha256:{}", naedoko_util::sha256_hex(manifest_json));
    }
    meta
}

/// Parses an RFC3339 timestamp to Unix seconds.
///
/// Mirrors `time.Parse(time.RFC3339, created)` in Go for the OCI `created`
/// field. The hand-rolled parser keeps the crate free of a time dependency
/// and covers the grammar Go accepts for this field: `Z` and `z`,
/// `±HH:MM` with a mandatory colon, and optional fractional seconds up to
/// 9 digits. Component range checks (month 1-12, day validated against
/// month length with Go's leap handling, hour 0-23, minute 0-59, second
/// 0-59, offset hour 0-23, offset minute 0-59) reject malformed input,
/// which falls back to `REPOPLESS_FALLBACK_TIMESTAMP` exactly as Go's
/// error path does. A resulting Unix time `<= 0` also falls back, keeping
/// the timestamp nonzero per `repoless.go:65-72` and avoiding the `u64`
/// wrap of negative `base-offset`.
///
/// Residual divergence from Go: Go's `time.RFC3339` rejects fractional
/// seconds and lowercase `z`; this parser accepts both as they appear in
/// real OCI configs. Any other divergence is a bug.
fn rfc3339_to_unix(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if s.ends_with('Z') || s.ends_with('z') {
        let inner = &s[..s.len() - 1];
        let base = parse_datetime_utc(inner)?;
        if base == 0 {
            return None;
        }
        return Some(base);
    }
    let t_pos = s.find('T')?;
    let after_t = &s[t_pos + 1..];
    let plus_pos = after_t.rfind('+');
    let minus_pos = after_t.rfind('-');
    let (sign, rel_pos) = match (plus_pos, minus_pos) {
        (Some(p), Some(m)) => {
            if p > m {
                (1_i64, p)
            } else {
                (-1_i64, m)
            }
        }
        (Some(p), None) => (1_i64, p),
        (None, Some(m)) => (-1_i64, m),
        (None, None) => return None,
    };
    let off_start = t_pos + 1 + rel_pos;
    let dt_part = &s[..off_start];
    let off_part = &s[off_start + 1..];
    if off_part.is_empty() {
        return None;
    }
    let base = parse_datetime_utc(dt_part)?;
    let off = parse_offset(off_part, sign)?;
    let result = base as i64 - off;
    if result <= 0 {
        return None;
    }
    Some(result as u64)
}

fn parse_offset(s: &str, sign: i64) -> Option<i64> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    if parts[0].is_empty() || parts[1].is_empty() {
        return None;
    }
    if !parts[0].chars().all(|c| c.is_ascii_digit())
        || !parts[1].chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let h: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

fn parse_datetime_utc(s: &str) -> Option<u64> {
    let (date_part, time_part) = s.split_once('T')?;
    let dparts: Vec<&str> = date_part.split('-').collect();
    if dparts.len() != 3 {
        return None;
    }
    let year: i32 = dparts[0].parse().ok()?;
    // Divergence: Go's time.Parse rejects years outside 0000..=9999; this
    // bounds the loop in days_since_epoch and restores parity by falling
    // back instead of erroring.
    if !(0..=9999).contains(&year) {
        return None;
    }
    let month: u32 = dparts[1].parse().ok()?;
    let day: u32 = dparts[2].parse().ok()?;
    if month == 0 || month > 12 || day == 0 || day > 31 {
        return None;
    }
    let (time_clean, frac_opt) = match time_part.split_once('.') {
        Some((t, frac)) => {
            if frac.is_empty() || frac.len() > 9 {
                return None;
            }
            if !frac.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (t, Some(frac))
        }
        None => (time_part, None),
    };
    let _ = frac_opt;
    let tparts: Vec<&str> = time_clean.split(':').collect();
    if tparts.len() != 3 {
        return None;
    }
    if tparts[0].is_empty() || tparts[1].is_empty() || tparts[2].is_empty() {
        return None;
    }
    if !tparts[0].chars().all(|c| c.is_ascii_digit())
        || !tparts[1].chars().all(|c| c.is_ascii_digit())
        || !tparts[2].chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let hour: u32 = tparts[0].parse().ok()?;
    let minute: u32 = tparts[1].parse().ok()?;
    let second: u32 = tparts[2].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_since_epoch(year, month, day)?;
    let secs = days
        .checked_mul(86400)?
        .checked_add(u64::from(hour) * 3600)?
        .checked_add(u64::from(minute) * 60)?
        .checked_add(u64::from(second))?;
    Some(secs)
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_since_epoch(year: i32, month: u32, day: u32) -> Option<u64> {
    if year < 1970 {
        return None;
    }
    if month == 0 || month > 12 || day == 0 || day > 31 {
        return None;
    }
    let month_len = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if day > month_len {
        return None;
    }
    let mut days: i64 = 0;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    let month_days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..month {
        let mut md = month_days[(m - 1) as usize];
        if m == 2 && is_leap(year) {
            md = 29;
        }
        days += i64::from(md);
    }
    days += i64::from(day - 1);
    if days < 0 {
        return None;
    }
    Some(days as u64)
}

/// Warns when the image carries layers beyond the OSTree commit layer.
///
/// Mirrors `warnDerivedLayers` in Go. The warning is unconditional.
pub fn warn_derived_layers(config_json: &[u8], w: &mut dyn Write) {
    if config_json.is_empty() {
        return;
    }
    let v: serde_json::Value = match serde_json::from_slice(config_json) {
        Ok(v) => v,
        Err(_) => return,
    };
    let Some(cfg) = v.get("config").and_then(|c| c.as_object()) else {
        return;
    };
    let labels_val = cfg.get("labels").and_then(|m| m.as_object());
    let final_diffid = labels_val
        .and_then(|m| m.get("ostree.final-diffid"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    if final_diffid.is_empty() {
        return;
    }
    let rootfs = cfg.get("rootfs").and_then(|r| r.as_object());
    let Some(rootfs_obj) = rootfs else {
        return;
    };
    let diff_ids = rootfs_obj.get("diff_ids").and_then(|a| a.as_array());
    let Some(ids) = diff_ids else {
        return;
    };
    if ids.is_empty() {
        return;
    }
    let mut idx: Option<usize> = None;
    for (i, id) in ids.iter().enumerate() {
        if id.as_str() == Some(final_diffid) {
            idx = Some(i);
            break;
        }
    }
    let Some(pos) = idx else {
        return;
    };
    if pos == ids.len() - 1 {
        return;
    }
    let remaining = ids.len() - 1 - pos;
    let _ = writeln!(
        w,
        "warning: the image carries {remaining} layer(s) after the ostree commit layer; this tool deploys the commit tree only, so that content will not reach the disk, and bootc will consider the image complete"
    );
}

/// Synthesizes the deployment merge commit for a repo-backed image.
///
/// Mirrors `repoBackedMergeCommit` in Go.
pub fn repo_backed_merge_commit(
    store: &ObjectStore,
    container_commit: &str,
    cm: &RepolessCommitMeta,
) -> Result<(String, Vec<u8>), PipelineError> {
    use naedoko_gvariant::Value;
    use naedoko_ostree::{ObjectId, ObjectKind, parse_commit};

    let oid = ObjectId::new(ObjectKind::Commit, container_commit.to_string());
    let obj = store.get(&oid).ok_or_else(|| {
        PipelineError::Other(format!(
            "container commit {container_commit} is not in the store"
        ))
    })?;
    let data: Vec<u8> = obj.data.to_vec();
    let ci = parse_commit(&data).map_err(|e| {
        PipelineError::Other(format!("parse container commit {container_commit}: {e}"))
    })?;

    // Helper to extract string metadata.
    let str_meta = |key: &str| -> Option<String> {
        let v = ci.metadata.get(key)?;
        if let Value::Variant(inner) = v {
            if let Value::Str(s) = inner.as_ref()
                && !s.is_empty()
            {
                return Some((*s).to_string());
            }
        } else if let Value::Str(s) = v
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
        None
    };

    let mut meta: Vec<SynthMetaEntry> = Vec::new();
    if let Some(v) = str_meta("version") {
        meta.push(SynthMetaEntry {
            key: "version".to_string(),
            value: SynthMetaValue::Str(v),
        });
    } else if !cm.version.is_empty() {
        meta.push(SynthMetaEntry {
            key: "version".to_string(),
            value: SynthMetaValue::Str(cm.version.clone()),
        });
    }

    // ostree.bootable: default true unless explicitly false.
    let mut bootable = true;
    if let Some(v) = ci.metadata.get("ostree.bootable")
        && let Value::Variant(inner) = v
        && let Value::Bool(b) = inner.as_ref()
    {
        bootable = *b;
    }
    meta.push(SynthMetaEntry {
        key: "ostree.bootable".to_string(),
        value: SynthMetaValue::Bool(bootable),
    });

    // composefs digest if present. Permissive: Go's repoless.go:383 handles only the array form;
    // Rust also accepts Bytes (needed to decode real ay metadata).
    if let Some(v) = ci.metadata.get("ostree.composefs.digest.v0")
        && let Value::Variant(inner) = v
    {
        match inner.as_ref() {
            Value::Bytes(b) => {
                if !b.is_empty() {
                    meta.push(SynthMetaEntry {
                        key: "ostree.composefs.digest.v0".to_string(),
                        value: SynthMetaValue::Bytes(b.to_vec()),
                    });
                }
            }
            Value::Array { items, .. } => {
                // Go joins array of bytes; collect as bytes.
                let mut digest = Vec::new();
                for it in items {
                    if let Value::Byte(bb) = it {
                        digest.push(*bb);
                    } else if let Value::Bytes(bb) = it {
                        digest.extend_from_slice(bb);
                    }
                }
                if !digest.is_empty() {
                    meta.push(SynthMetaEntry {
                        key: "ostree.composefs.digest.v0".to_string(),
                        value: SynthMetaValue::Bytes(digest),
                    });
                }
            }
            _ => {}
        }
    }

    if let Some(v) = str_meta("ostree.linux") {
        meta.push(SynthMetaEntry {
            key: "ostree.linux".to_string(),
            value: SynthMetaValue::Str(v),
        });
    }

    if !cm.manifest_digest.is_empty() {
        meta.push(SynthMetaEntry {
            key: "ostree.manifest-digest".to_string(),
            value: SynthMetaValue::Str(cm.manifest_digest.clone()),
        });
    }
    if !cm.manifest_json.is_empty() {
        meta.push(SynthMetaEntry {
            key: "ostree.manifest".to_string(),
            value: SynthMetaValue::Str(cm.manifest_json.clone()),
        });
    }
    if !cm.image_config.is_empty() {
        meta.push(SynthMetaEntry {
            key: "ostree.container.image-config".to_string(),
            value: SynthMetaValue::Str(cm.image_config.clone()),
        });
    }

    let mut related: Vec<SynthRelatedEntry> = Vec::new();
    for r in &ci.related {
        related.push(SynthRelatedEntry {
            key: r.key.clone(),
            checksum: r.hash.clone(),
        });
    }

    let timestamp = if ci.timestamp != 0 {
        ci.timestamp
    } else {
        cm.timestamp
    };

    let input = SynthCommitInput {
        metadata: meta,
        parent: Some(container_commit.to_string()),
        related,
        subject: ci.subject.clone(),
        body: ci.body.clone(),
        timestamp,
        tree_checksum: ci.tree_hash.clone().unwrap_or_default(),
        meta_checksum: ci.dir_meta_hash.clone().unwrap_or_default(),
    };

    let data = synth_commit(&input).map_err(PipelineError::Ostree)?;
    let hash = naedoko_util::sha256_hex(&data);
    Ok((hash, data))
}

// ---------------------------------------------------------------------------
// Repoless helpers
// ---------------------------------------------------------------------------

/// Flattens the container filesystem layers into a stage tree.
///
/// Returns the tree and stats.
pub fn flatten_layers(
    layer_paths: &[std::path::PathBuf],
) -> Result<(Tree, naedoko_ostree::FlattenStats), PipelineError> {
    let store = naedoko_ostree::flatten_paths(layer_paths).map_err(PipelineError::Ostree)?;
    Ok(store)
}

/// Injects the fstab opt-out for CoreOS generator images (ostree/repoless only).
///
/// Native composefs does not use this path; see `build_native_offline_tree`
/// for the bootc-native citation (no `var.mount`, `/boot` via kargs).
pub fn inject_repoless_fstab(
    tree: &mut Tree,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    if !tree.has(COREOS_GENERATOR) {
        return Ok(());
    }
    if tree.has("/etc/fstab") {
        if verbose {
            let _ = writeln!(
                w,
                "warning: image carries its own /etc/fstab; the coreos-boot-mount-generator opt-out is not injected"
            );
        }
        return Ok(());
    }
    let entry = "/sysroot/boot /boot none ro,bind 0 0\n";
    tree.add_file(
        "/etc/fstab",
        Arc::from(entry.as_bytes()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .map_err(PipelineError::Stage)?;

    let unit = "##\n# Shipped by naedoko (mirrors ostree-system-generator's own\n# var.mount; see ostree-impl-system-generator.c). Images that carry\n# coreos-boot-mount-generator make the generator's boot.mount race\n# nondeterministic; this unit keeps /var mounted even when the\n# generator aborts.\n##\n\n[Unit]\nDocumentation=man:ostree(1)\nDefaultDependencies=no\nConditionKernelCommandLine=!systemd.volatile\nAfter=local-fs-pre.target sysroot.mount\nBefore=local-fs.target\n\n[Mount]\nWhere=/var\nWhat=/sysroot/ostree/deploy/default/var\nOptions=bind,slave,shared\n";
    tree.add_file(
        "/usr/lib/systemd/system/var.mount",
        Arc::from(unit.as_bytes()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .map_err(PipelineError::Stage)?;

    tree.add_directory(
        "/usr/lib/systemd/system/local-fs.target.requires",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .map_err(PipelineError::Stage)?;

    tree.add_symlink(
        "/usr/lib/systemd/system/local-fs.target.requires/var.mount",
        "../var.mount",
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .map_err(PipelineError::Stage)?;

    if verbose {
        let _ = writeln!(
            w,
            "image carries coreos-boot-mount-generator; wrote the /boot bind fstab opt-out and a var.mount unit"
        );
    }
    Ok(())
}

fn parse_selinux_type(config_bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(config_bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("SELINUXTYPE") {
            let eq = rest.find('=')?;
            let value = rest[eq + 1..]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .trim();
            if !value.is_empty() {
                // Reject path traversal in policy type.
                if value.contains('/') || value.contains('\0') || value.contains("..") {
                    return None;
                }
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Labels the flattened tree with the image's own SELinux policy.
///
/// Per `docs/composefs-parity.md` SELinux labeling ruling
/// (`composefs-boot/src/selabel.rs:370-404`, `selabel.rs:598-620`):
/// the policy type is read from `/etc/selinux/config`'s `SELINUXTYPE`
/// (not hard-coded `targeted`); every node is relabeled from that policy,
/// symlinks included via the `l` file-type code, with raw context bytes and
/// no trailing NUL, a miss removes the label, and no policy strips all labels.
/// The old layer-label passthrough is removed — the policy pass labels
/// everything in practice (bootc parity is the authority; host-storage
/// labeling via `podstorage.rs:259` is not part of the image tree).
pub fn label_repoless_tree(
    tree: &mut Tree,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    // Read SELINUXTYPE from /etc/selinux/config per the ruling
    // (composefs-boot selabel.rs:370-404, docs/composefs-parity.md).
    let selinux_type = tree
        .node("/etc/selinux/config")
        .filter(|n| n.kind == NodeKind::File)
        .and_then(|n| parse_selinux_type(&n.content));

    // Helper to read policy file content under the discovered type.
    let policy = |name: &str| -> Vec<u8> {
        let Some(ref t) = selinux_type else {
            return Vec::new();
        };
        let path = format!("/etc/selinux/{t}/contexts/files/{name}");
        if let Some(node) = tree.node(&path)
            && node.kind == NodeKind::File
        {
            return node.content.to_vec();
        }
        Vec::new()
    };

    let fcontexts = policy("file_contexts");
    // No policy at all: strip every label (selabel.rs:538-542, ruling).
    if selinux_type.is_none() || fcontexts.is_empty() {
        let paths = tree.paths();
        let mut stripped: usize = 0;
        let mut pending: Vec<(String, BTreeMap<String, Vec<u8>>)> = Vec::new();
        for p in &paths {
            let Some(node) = tree.node(p) else {
                continue;
            };
            if node.xattrs.contains_key("security.selinux") {
                let mut new_xattrs = node.xattrs.clone();
                new_xattrs.remove("security.selinux");
                pending.push((p.clone(), new_xattrs));
                stripped += 1;
            }
        }
        for (path, xattrs) in pending {
            let Some(node) = tree.node(&path).cloned() else {
                continue;
            };
            if path == "/" {
                tree.set_root_attributes(node.mode, node.uid, node.gid, xattrs);
                continue;
            }
            match node.kind {
                NodeKind::Directory => {
                    tree.upsert_directory(&path, node.mode, node.uid, node.gid, xattrs)
                        .map_err(PipelineError::Stage)?;
                }
                NodeKind::File => {
                    tree.upsert_file(
                        &path,
                        Arc::clone(&node.content),
                        node.mode,
                        node.uid,
                        node.gid,
                        xattrs,
                        node.object_hash.clone(),
                    )
                    .map_err(PipelineError::Stage)?;
                }
                NodeKind::Symlink => {
                    tree.upsert_symlink(
                        &path,
                        &node.target,
                        node.uid,
                        node.gid,
                        xattrs,
                        node.object_hash.clone(),
                    )
                    .map_err(PipelineError::Stage)?;
                }
            }
        }
        if verbose {
            let _ = writeln!(
                w,
                "no SELinux policy found; stripped {stripped} labels (all labels removed per ruling)"
            );
        }
        return Ok(());
    }
    let homedirs = policy("file_contexts.homedirs");
    let local = policy("file_contexts.local");
    let subs = policy("file_contexts.subs");
    let subs_dist = policy("file_contexts.subs_dist");

    let labeler = naedoko_selinux::Labeler::new(&fcontexts, &homedirs, &local, &subs, &subs_dist)
        .map_err(PipelineError::Selinux)?;

    let paths = tree.paths();
    let mut labeled: usize = 0;
    let mut unlabeled: usize = 0;

    // Collect mutations to avoid borrowing conflicts.
    let mut pending: Vec<(String, BTreeMap<String, Vec<u8>>)> = Vec::new();

    for p in &paths {
        let Some(node) = tree.node(p) else {
            continue;
        };
        let kind = match node.kind {
            NodeKind::Directory => naedoko_selinux::Kind::Dir,
            NodeKind::File => naedoko_selinux::Kind::Reg,
            NodeKind::Symlink => naedoko_selinux::Kind::Lnk,
        };
        let ctx = labeler.lookup(p, kind).map_err(PipelineError::Selinux)?;
        match ctx {
            Some(c) => {
                // Raw context bytes with no trailing NUL per ruling
                // (selabel.rs:420-429; divergence item 5).
                let mut new_xattrs = node.xattrs.clone();
                let val = c.into_bytes();
                let needs_insert = new_xattrs.get("security.selinux") != Some(&val);
                if needs_insert {
                    new_xattrs.insert("security.selinux".to_string(), val);
                    pending.push((p.clone(), new_xattrs));
                }
                labeled += 1;
            }
            None => {
                // Policy miss removes the label (selabel.rs:420-429).
                if node.xattrs.contains_key("security.selinux") {
                    let mut new_xattrs = node.xattrs.clone();
                    new_xattrs.remove("security.selinux");
                    pending.push((p.clone(), new_xattrs));
                }
                unlabeled += 1;
            }
        }
    }

    for (path, xattrs) in pending {
        let Some(node) = tree.node(&path).cloned() else {
            continue;
        };
        if path == "/" {
            tree.set_root_attributes(node.mode, node.uid, node.gid, xattrs);
            continue;
        }
        match node.kind {
            NodeKind::Directory => {
                tree.upsert_directory(&path, node.mode, node.uid, node.gid, xattrs)
                    .map_err(PipelineError::Stage)?;
            }
            NodeKind::File => {
                tree.upsert_file(
                    &path,
                    Arc::clone(&node.content),
                    node.mode,
                    node.uid,
                    node.gid,
                    xattrs,
                    node.object_hash.clone(),
                )
                .map_err(PipelineError::Stage)?;
            }
            NodeKind::Symlink => {
                tree.upsert_symlink(
                    &path,
                    &node.target,
                    node.uid,
                    node.gid,
                    xattrs,
                    node.object_hash.clone(),
                )
                .map_err(PipelineError::Stage)?;
            }
        }
    }

    if verbose {
        let _ = writeln!(
            w,
            "labeled {labeled} nodes with the image's own policy ({unlabeled} without a match)"
        );
    }
    Ok(())
}

/// Applies the bootc commit-tree semantics to the flattened tree.
///
/// `remap_etc` follows the ostree commit-tree convention (the container
/// `/etc` moves to `/usr/etc`); the composefs-native image keeps the
/// container `/etc` in place — bootc's `transform_for_boot` empties only
/// `/boot`, `/sysroot` and `/run` (composefs-rs `crates/composefs-oci/src/
/// design.rs`, "Emptied directories for boot"), so the image's `/etc` is
/// the lowerdir that `bootc-root-setup.service` overlays for the transient
/// `[etc]` mount (bootc-src `crates/initramfs/src/lib.rs`,
/// `MountType::Transient` opens `etc` on the mounted image).
pub fn repoless_commit_tree(
    tree: &mut Tree,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    commit_tree_with(tree, verbose, w, true)
}

/// The composefs-native variant: the container `/etc` stays in the image.
pub fn native_commit_tree(
    tree: &mut Tree,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(), PipelineError> {
    commit_tree_with(tree, verbose, w, false)
}

#[allow(clippy::collapsible_if)]
fn commit_tree_with(
    tree: &mut Tree,
    verbose: bool,
    w: &mut dyn Write,
    remap_etc: bool,
) -> Result<(), PipelineError> {
    if !remap_etc && !tree.has("/etc") && !tree.has("/usr/etc") {
        return Err(PipelineError::Other(
            "image has neither /etc nor /usr/etc; there is no deployment configuration".to_string(),
        ));
    }
    match (tree.has("/etc"), tree.has("/usr/etc")) {
        (true, true) if remap_etc => {
            return Err(PipelineError::Other(
                "image carries both /etc and /usr/etc; cannot decide which is the deployment configuration".to_string(),
            ));
        }
        // Native mode keeps the container's /etc; a /usr/etc alongside it
        // is the shipped pristine copy, which bootc's own images also carry.
        (true, true) => {}
        // Native mode with only /etc: nothing to remap.
        (true, false) if !remap_etc => {}
        (true, false) => {
            let Some(n) = tree.node("/etc") else {
                return Err(PipelineError::Other("/etc missing".to_string()));
            };
            if n.kind != NodeKind::Directory {
                return Err(PipelineError::Other("/etc is not a directory".to_string()));
            }
            tree.move_subtree("/etc", "/usr/etc")
                .map_err(PipelineError::Stage)?;
            // MoveSubtree leaves source root behind.
            tree.remove("/etc");
            if verbose {
                let _ = writeln!(
                    w,
                    "commit tree: container /etc remapped to usr/etc (bootc semantics)"
                );
            }
        }
        _ => {}
    }

    // The ostree commit tree requires /usr/etc; the composefs-native image
    // may carry only the container's /etc, which the deployment-state
    // seeding falls back to.
    if remap_etc && !tree.has("/usr/etc") {
        return Err(PipelineError::Other(
            "image has neither /etc nor /usr/etc; there is no deployment configuration to seed /etc from".to_string(),
        ));
    }

    // Capture /usr mtime for normalization (composefs-boot integration.rs:29-45 and generic_tree.rs:936-959)
    let usr_mtime = tree.node("/usr").map(|n| (n.mtime_sec, n.mtime_nsec));
    for name in EXCLUDED_TOPLEVELS {
        let p = format!("/{name}");
        if !tree.has(&p) {
            continue;
        }
        let Some(n) = tree.node(&p) else {
            continue;
        };
        if n.kind != NodeKind::Directory {
            return Err(PipelineError::Other(format!("/{name} is not a directory")));
        }
        let dropped = tree.remove_children(&p);
        // Bootc empties only /boot, /sysroot, /run and sets each to /usr's
        // mtime (composefs-boot integration.rs:29-45, generic_tree.rs:936-959).
        // Task 3 narrowed EXCLUDED_TOPLEVELS to those three (reversing the
        // UKI wave's wider ostree-ext list); /tmp, /proc, /sys, /dev are no
        // longer emptied. Only the native path carries real mtimes, so only
        // it copies /usr's mtime (ostree/repoless keep uniform zero).
        if !remap_etc {
            if matches!(name, &"boot" | &"sysroot" | &"run") {
                if let Some((sec, nsec)) = usr_mtime {
                    let _ = tree.set_mtime(&p, sec, nsec);
                }
            }
        }
        if dropped > 0 && verbose {
            let _ = writeln!(
                w,
                "commit tree: dropped {dropped} children of /{name} (emptied toplevel)"
            );
        }
    }
    // copy_root_metadata_from_usr: root inherits /usr's mtime (generic_tree.rs:851-871).
    // Labels come from the policy pass alone; only mtime is normalized to /usr's.
    if !remap_etc {
        if let Some(usr) = tree.node("/usr").cloned() {
            let _ = tree.set_mtime("/", usr.mtime_sec, usr.mtime_nsec);
        }
    }
    Ok(())
}

/// Builds the repoless store front end: flatten, label, commit-tree, synthesize.
///
/// Returns the synthesized repo and the store view.
pub fn build_repoless_store(
    layer_paths: &[std::path::PathBuf],
    cm: RepolessCommitMeta,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(Vec<SynthObject>, String, ObjectStore), PipelineError> {
    let (mut flat, stats) = flatten_layers(layer_paths)?;

    if verbose {
        let _ = writeln!(
            w,
            "flattened container filesystem: {} layers, {} directories, {} files, {} symlinks, {} hardlinks",
            stats.layers, stats.directories, stats.files, stats.symlinks, stats.hardlinks
        );
    }

    inject_repoless_fstab(&mut flat, verbose, w)?;
    label_repoless_tree(&mut flat, verbose, w)?;
    repoless_commit_tree(&mut flat, verbose, w)?;

    // Build metadata entries.
    let mut metadata: Vec<SynthMetaEntry> = Vec::new();
    if !cm.version.is_empty() {
        metadata.push(SynthMetaEntry {
            key: "version".to_string(),
            value: SynthMetaValue::Str(cm.version.clone()),
        });
    }
    metadata.push(SynthMetaEntry {
        key: "ostree.bootable".to_string(),
        value: SynthMetaValue::Bool(true),
    });
    if !cm.manifest_digest.is_empty() {
        metadata.push(SynthMetaEntry {
            key: "ostree.manifest-digest".to_string(),
            value: SynthMetaValue::Str(cm.manifest_digest.clone()),
        });
    }
    if !cm.manifest_json.is_empty() {
        metadata.push(SynthMetaEntry {
            key: "ostree.manifest".to_string(),
            value: SynthMetaValue::Str(cm.manifest_json.clone()),
        });
    }
    if !cm.image_config.is_empty() {
        metadata.push(SynthMetaEntry {
            key: "ostree.container.image-config".to_string(),
            value: SynthMetaValue::Str(cm.image_config.clone()),
        });
    }

    let opts = SynthOptions {
        subject: SYNTH_SUBJECT.to_string(),
        body: String::new(),
        timestamp: cm.timestamp,
        metadata,
    };

    let repo = synthesize_repo(&flat, &opts).map_err(PipelineError::Ostree)?;

    if verbose {
        let _ = writeln!(
            w,
            "synthesized commit {} ({} objects)",
            repo.commit,
            repo.objects.len()
        );
    }

    let store = ObjectStore::from_synth_repo(&repo);
    // Collect objects for return? We need repo objects for later staging but task 5 stub keeps seam.
    // Return commit hash, objects via store already; repo objects accessible via repo.
    Ok((repo.objects, repo.commit, store))
}

/// Assembles the sysroot tree via the sysroot seam.
///
/// Delegates to `crate::pipeline::sysroot::assemble_sysroot_tree` so the
/// helper logic lives in `sysroot.rs` and `materialize.rs` per the task
/// file structure. The store, closure and merge-commit data are retained
/// from the store assembly steps and passed through without re-derivation.
#[allow(clippy::too_many_arguments)]
fn assemble_sysroot_tree(
    store: &ObjectStore,
    closure: &std::collections::BTreeSet<String>,
    merge_commit: Option<(String, Vec<u8>)>,
    meta: &mut OfflineImageMeta,
    verbose: bool,
    w: &mut dyn Write,
    layer_paths: &[std::path::PathBuf],
    manifest_json: &[u8],
    backend: Backend,
    container_commit: Option<&str>,
) -> Result<Tree, PipelineError> {
    crate::pipeline::sysroot::assemble_sysroot_tree(
        store,
        closure,
        merge_commit,
        meta,
        verbose,
        w,
        layer_paths,
        manifest_json,
        backend,
        container_commit,
    )
}

/// Builds the offline tree from layers.
///
/// Assembles the full sysroot tree: backend detection, store load or
/// synthesize, reachability closure, commit selection and merge-commit
/// synthesis, sysroot staging, checkout, boot tail and labeling. The
/// returned `Tree` is the bootable filesystem; no placeholder remains.
///
/// # Errors
///
/// Returns an error if the backend cannot be detected, the store cannot
/// be loaded, closure cannot be computed, or the commit cannot be
/// selected.
pub fn build_offline_tree_from_layers(
    extraction: &Extraction,
    meta_inputs: &MetaInputs,
    verbose: bool,
    w: &mut dyn Write,
) -> Result<(Tree, OfflineImageMeta), PipelineError> {
    let labels = config_labels(&extraction.config_json);
    let architecture = config_architecture(&extraction.config_json);

    let layer_paths = &extraction.layer_paths;

    // 0. Detect backend.
    let detection = detect(layer_paths).map_err(|e| PipelineError::Backend(e.to_string()))?;
    let backend = detection.backend;
    if verbose {
        let _ = writeln!(w, "image backend: {backend}");
    }

    if backend == Backend::ComposefsNative {
        return build_native_offline_tree(
            extraction,
            meta_inputs,
            verbose,
            w,
            &labels,
            &architecture,
            detection.uki,
        );
    }

    if backend != Backend::Composefs {
        warn_derived_layers(&extraction.config_json, w);
    }

    // 1. Load or synthesize the object store.
    let cm = repoless_commit_info(&extraction.config_json, &extraction.manifest_json, &labels);

    let (mut store, commit, is_synth) = if backend == Backend::Repoless {
        let (_objs, commit_hash, st) = build_repoless_store(layer_paths, cm.clone(), verbose, w)?;
        (st, commit_hash, true)
    } else {
        let st = load_object_store_paths(layer_paths).map_err(PipelineError::Ostree)?;
        (st, String::new(), false)
    };

    // Reachability closure.
    let roots: Vec<String> = if is_synth {
        vec![commit.clone()]
    } else {
        store
            .iter()
            .filter(|(id, _)| id.kind == naedoko_ostree::ObjectKind::Commit)
            .map(|(id, _)| id.hash.clone())
            .collect()
    };

    let closure = collect_closure(&store, &roots).map_err(PipelineError::Ostree)?;

    let total = store.len();
    if verbose {
        let _ = writeln!(
            w,
            "repository closure: {} of {total} objects kept",
            closure.len()
        );
        let files = store.count_kind(naedoko_ostree::ObjectKind::File);
        let dirmetas = store.count_kind(naedoko_ostree::ObjectKind::DirMeta);
        let dirtrees = store.count_kind(naedoko_ostree::ObjectKind::DirTree);
        let commits = store.count_kind(naedoko_ostree::ObjectKind::Commit);
        let links = store.count_kind(naedoko_ostree::ObjectKind::FileXattrsLink);
        let _ = writeln!(
            w,
            "objects: {files} files, {dirmetas} dirmetas, {dirtrees} dirtrees, {commits} commits, {links} xattrs-links"
        );
    }

    // 2. Select the commit.
    let mut container_commit_opt: Option<String> = None;
    let (final_commit, merge_data) = if is_synth {
        if verbose {
            let _ = writeln!(w, "using synthesized commit {commit}");
        }
        (commit, None)
    } else {
        // Mirrors Go's `commit = labels["ostree.commit"]` in offline_build.go:500-511:
        // an absent or empty label selects the newest commit; a present label
        // must exist in the store.
        let commit_label = labels
            .get("ostree.commit")
            .map(|s| s.as_str())
            .unwrap_or("");
        let selected = if commit_label.is_empty() {
            let sel = select_commit(&store).map_err(|e| {
                PipelineError::Other(format!(
                    "no ostree.commit label and no commit in image: {e}"
                ))
            })?;
            if verbose {
                let _ = writeln!(w, "no ostree.commit label; using newest commit {sel}");
            }
            sel
        } else {
            let oid = naedoko_ostree::ObjectId::new(
                naedoko_ostree::ObjectKind::Commit,
                commit_label.to_string(),
            );
            if !store.contains(&oid) {
                return Err(PipelineError::Other(format!(
                    "image label ostree.commit={commit_label} not found in repository objects"
                )));
            }
            if verbose {
                let _ = writeln!(w, "using commit {commit_label} (from image label)");
            }
            commit_label.to_string()
        };

        // Merge commit synthesis.
        let container_commit = selected.clone();
        container_commit_opt = Some(container_commit.clone());
        let (merge_hash, merge_bytes) = repo_backed_merge_commit(&store, &container_commit, &cm)?;
        // Insert merge commit into store.
        let oid =
            naedoko_ostree::ObjectId::new(naedoko_ostree::ObjectKind::Commit, merge_hash.clone());
        let obj = naedoko_ostree::Object {
            data: Arc::from(merge_bytes.clone()),
            mode: 0o644,
            uid: 0,
            gid: 0,
            symlink: None,
            is_symlink: false,
        };
        store.insert(oid, obj);
        if verbose {
            let _ = writeln!(
                w,
                "synthesized merge commit {merge_hash} (container commit {container_commit})"
            );
        }
        (merge_hash, Some(merge_bytes))
    };

    // Kernel version source: labels["ostree.linux"] if present else empty (later step fills from tree).
    let kernel = labels.get("ostree.linux").cloned().unwrap_or_default();

    let mut meta = OfflineImageMeta {
        commit: final_commit.clone(),
        composefs_digest: String::new(),
        etc_transient: false,
        kernel,
        rootfs_uuid: meta_inputs.rootfs_uuid.clone(),
        bootfs_uuid: meta_inputs.bootfs_uuid.clone(),
        manifest_sha256: extraction.manifest_sha256.clone(),
        manifest_digest: extraction.manifest_digest.clone(),
        canonical_ref: extraction.canonical_ref.clone(),
        architecture,
        labels,
        uki: None,
    };

    // Retain store/closure/merge data to avoid re-derivation.
    let merge_commit = merge_data.map(|data| (meta.commit.clone(), data));
    let tree = assemble_sysroot_tree(
        &store,
        &closure,
        merge_commit,
        &mut meta,
        verbose,
        w,
        layer_paths,
        &extraction.manifest_json,
        backend,
        container_commit_opt.as_deref(),
    )?;

    Ok((tree, meta))
}

/// Mirrors bootc's `get_etc_mount_type` (crates/initramfs/src/lib.rs):
/// the `[etc]` table names a mount type where `transient` (alias
/// `volatile`) is transient, and a bare `transient = true` also means
/// transient.
fn native_etc_transient(flat: &Tree) -> Result<bool, PipelineError> {
    #[derive(serde::Deserialize, Default)]
    struct MountConf {
        mount: Option<String>,
        #[serde(default)]
        transient: bool,
    }
    #[derive(serde::Deserialize, Default)]
    struct SetupConf {
        #[serde(default)]
        etc: MountConf,
    }
    let node = match flat.node("/usr/lib/composefs/setup-root-conf.toml") {
        Some(n) => n,
        // Detection requires the marker for the native backend, so the
        // flat tree always carries it here.
        None => return Ok(false),
    };
    let text = String::from_utf8_lossy(&node.content);
    let conf: SetupConf = toml::from_str(&text)
        .map_err(|e| PipelineError::Other(format!("parse setup-root-conf.toml: {e}")))?;
    Ok(match conf.etc.mount.as_deref() {
        Some("transient") | Some("volatile") => true,
        Some(_) => false,
        None => conf.etc.transient,
    })
}

/// One composefs digest candidate parsed from a UKI `.cmdline` section.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UkiCandidate {
    /// Lowercase 128-hex fs-verity digest.
    hex: String,
    /// Whether the karg carried the `?` insecure marker.
    insecure: bool,
    /// Whether the karg is the verified V1 form
    /// (`composefs.digest=v1-sha512-12:<hex>`). The legacy
    /// `composefs=<hex>` shorthand and the explicit v2 descriptor are
    /// read but not verified: naedoko emits V1 images, and bootc embeds
    /// both forms for legacy clients (bootc-src
    /// `crates/lib/src/boot_artifact.rs:184-200`).
    v1: bool,
}

/// Splits a kernel command line on unquoted whitespace, mirroring
/// composefs-boot 0.10.0 `cmdline::split_cmdline`: double quotes toggle
/// quoting, and whitespace inside quotes stays part of the token.
fn split_kernel_cmdline(cmdline: &str) -> impl Iterator<Item = &str> {
    let mut in_quotes = false;
    cmdline.split(move |c: char| {
        if c == '"' {
            in_quotes = !in_quotes;
        }
        !in_quotes && c.is_ascii_whitespace()
    })
}

/// Validates a 128-character hex digest, lowercasing it.
fn uki_validate_hex(value: &str, path: &str) -> Result<String, PipelineError> {
    if value.len() != 128 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an invalid composefs digest karg: {value:?} is not 128 hex characters"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

/// Parses one `composefs.digest=[?]<descriptor>:<hex>` value.
///
/// Mirrors composefs-boot 0.10.0 `cmdline::parse_digest_value` plus its
/// sha512-compatibility skip: an unknown version, hash or block size, or
/// a bad hex digest hard-fails; a sha256 descriptor is a different
/// client's karg and is skipped.
fn parse_digest_karg_value(
    value: &str,
    insecure: bool,
    path: &str,
) -> Result<Option<UkiCandidate>, PipelineError> {
    let Some((descriptor, hex)) = value.split_once(':') else {
        return Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an invalid composefs.digest= value: {value:?} (expected '<version>-<hash>-<blocksize>:<hex>')"
        )));
    };
    let Some((version, hash_and_bs)) = descriptor.split_once('-') else {
        return Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an invalid composefs.digest= descriptor: {descriptor:?} (expected 'v<N>-<hash>-<blocksize>')"
        )));
    };
    let v1 = match version {
        "v1" => true,
        "v2" => false,
        other => {
            return Err(PipelineError::Other(format!(
                "the UKI at /{path} carries an unsupported composefs format version {other:?} in {value:?}"
            )));
        }
    };
    let Some((hash, blocksize)) = hash_and_bs.rsplit_once('-') else {
        return Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an invalid composefs.digest= algorithm: {hash_and_bs:?}"
        )));
    };
    let blocksize: u8 = blocksize.parse().map_err(|_| {
        PipelineError::Other(format!(
            "the UKI at /{path} carries an invalid composefs.digest= block size {blocksize:?}"
        ))
    })?;
    if blocksize != 12 {
        return Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an unsupported composefs.digest= block size {blocksize} (only 12 is supported)"
        )));
    }
    match hash {
        // A sha256 digest is a different client's karg: composefs-boot's
        // from_cmdline skips algorithm-incompatible descriptors instead
        // of failing, so a dual-algorithm UKI still seals its sha512
        // form.
        "sha256" => Ok(None),
        "sha512" => Ok(Some(UkiCandidate {
            hex: uki_validate_hex(hex, path)?,
            insecure,
            v1,
        })),
        other => Err(PipelineError::Other(format!(
            "the UKI at /{path} carries an unsupported composefs.digest= hash {other:?} (expected sha256 or sha512)"
        ))),
    }
}

/// Parses every composefs digest karg from a UKI `.cmdline` section.
///
/// Mirrors bootc's `parse_uki_composefs_candidates` (bootc-src
/// `crates/lib/src/bootc_composefs/boot.rs:1090-1135`): both
/// `composefs.digest=` and the legacy `composefs=` record candidates; a
/// karg without a value, a duplicate legacy karg, or a malformed value
/// hard-fails.
fn parse_composefs_candidates(
    cmdline: &str,
    path: &str,
) -> Result<Vec<UkiCandidate>, PipelineError> {
    let mut candidates = Vec::new();
    let mut seen_legacy = false;
    for token in split_kernel_cmdline(cmdline) {
        let (legacy, value) = if let Some(value) = token.strip_prefix("composefs.digest=") {
            (false, value)
        } else if let Some(value) = token.strip_prefix("composefs=") {
            (true, value)
        } else if token == "composefs.digest" || token == "composefs" {
            return Err(PipelineError::Other(format!(
                "the UKI at /{path} carries a composefs kernel argument without a value"
            )));
        } else {
            continue;
        };
        if legacy {
            if seen_legacy {
                return Err(PipelineError::Other(format!(
                    "the UKI at /{path} carries a duplicate composefs= kernel argument"
                )));
            }
            seen_legacy = true;
        }
        let (value, insecure) = match value.strip_prefix('?') {
            Some(rest) => (rest, true),
            None => (value, false),
        };
        let candidate = if legacy {
            Some(UkiCandidate {
                hex: uki_validate_hex(value, path)?,
                insecure,
                v1: false,
            })
        } else {
            parse_digest_karg_value(value, insecure, path)?
        };
        if let Some(candidate) = candidate {
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

/// Reads and validates the image's sealed UKI from the flattened tree.
///
/// Runs before [`native_commit_tree`] empties `/boot`, so the UKI bytes
/// come from the filesystem the image shipped; the emptied composefs
/// image therefore never embeds them, which is how the embedded digest
/// stays valid (composefs-oci `design.rs`, "Emptied directories for
/// boot"). Every failure closes the build: a missing `.cmdline` section,
/// a `.cmdline` without composefs candidates, an insecure `?`-prefixed
/// digest (naedoko has no opt-in), or a UKI without the verified
/// `composefs.digest=v1-sha512-12` form (bootc parity: "No composefs
/// cmdline found in UKI", `bootc_composefs/boot.rs:2101`).
fn extract_uki(flat: &Tree, path: &str) -> Result<UkiInfo, PipelineError> {
    let abs = format!("/{path}");
    let Some(node) = flat.node(&abs) else {
        return Err(PipelineError::Other(format!(
            "detection recorded a UKI at {abs} but the flattened image does not carry it"
        )));
    };
    if node.kind != NodeKind::File {
        return Err(PipelineError::Other(format!(
            "the UKI at {abs} is not a regular file"
        )));
    }
    let bytes = node.content.to_vec();
    let cmdline = match naedoko_uki::get_cmdline(&bytes) {
        Ok(cmdline) => cmdline,
        Err(naedoko_uki::UkiError::MissingSection { .. }) => {
            return Err(PipelineError::Other(format!(
                "no composefs cmdline found in the UKI at {abs}: the .cmdline section is missing"
            )));
        }
        Err(e) => {
            return Err(PipelineError::Other(format!("read the UKI at {abs}: {e}")));
        }
    };
    let candidates = parse_composefs_candidates(cmdline, path)?;
    if candidates.is_empty() {
        return Err(PipelineError::Other(format!(
            "no composefs cmdline found in the UKI at {abs}: the .cmdline section carries no composefs digest karg"
        )));
    }
    if candidates.iter().any(|c| c.insecure) {
        return Err(PipelineError::Other(format!(
            "the UKI at {abs} requests insecure composefs operation (a ?-prefixed digest); naedoko has no opt-in"
        )));
    }
    // naedoko verifies only the v1 form: the legacy and v2 forms are
    // read (the insecure check above covers them) but never verified,
    // because naedoko emits V1 images.
    let Some(v1) = candidates.iter().find(|c| c.v1) else {
        return Err(PipelineError::Other(format!(
            "the UKI at {abs} seals no composefs.digest=v1-sha512-12 karg; naedoko verifies only the v1 form"
        )));
    };
    let osrel = naedoko_uki::get_osrel(&bytes)
        .map_err(|e| PipelineError::Other(format!("read the UKI boot label at {abs}: {e}")))?;
    let boot_label = naedoko_uki::boot_label_from_osrel(osrel)
        .map_err(|e| PipelineError::Other(format!("read the UKI boot label at {abs}: {e}")))?;
    let version = naedoko_uki::version_from_osrel(osrel);
    Ok(UkiInfo {
        path: path.to_string(),
        bytes,
        boot_label,
        version,
        composefs_digest: v1.hex.clone(),
    })
}

/// Builds the offline tree for the composefs-native backend.
///
/// Flattens layers directly, applies the repoless fstab and labeling stages,
/// and delegates to the native sysroot assembly which emits the composefs
/// image, verifies the digest (ruling 2) and builds the repository layout.
/// The `expected` digest is the image's precomputed `composefs.digest`
/// label when present; the native sysroot verifier hard-fails on mismatch.
/// The `uki` path comes from detection; when present the UKI is read from
/// the flattened tree before `native_commit_tree` empties `/boot`, and the
/// native sysroot assembly verifies its embedded composefs digest.
#[allow(clippy::too_many_arguments)]
fn build_native_offline_tree(
    extraction: &Extraction,
    meta_inputs: &MetaInputs,
    verbose: bool,
    w: &mut dyn Write,
    labels: &BTreeMap<String, String>,
    architecture: &str,
    uki_path: Option<String>,
) -> Result<(Tree, OfflineImageMeta), PipelineError> {
    let layer_paths = &extraction.layer_paths;
    let expected = match naedoko_oci_image::read_composefs_digest(&extraction.config_json) {
        Ok(naedoko_oci_image::ComposefsDigest::Present { hex }) => Some(hex),
        Ok(naedoko_oci_image::ComposefsDigest::Absent) => None,
        Err(e) => return Err(PipelineError::Other(format!("read composefs digest: {e}"))),
    };
    let (mut flat, stats) = flatten_layers(layer_paths)?;
    if verbose {
        let _ = writeln!(
            w,
            "flattened container filesystem: {} layers, {} directories, {} files, {} symlinks, {} hardlinks",
            stats.layers, stats.directories, stats.files, stats.symlinks, stats.hardlinks
        );
    }
    // The UKI must be read before native_commit_tree empties /boot below;
    // after that the bytes are gone from the staged tree.
    let uki = match &uki_path {
        Some(path) => Some(extract_uki(&flat, path)?),
        None => None,
    };
    // Do not inject the repoless fstab opt-out for native: bootc-native
    // has no `var.mount` unit (generator.rs:180-181: "neither
    // ostree-remount nor a var.mount unit exist" on native) and handles
    // `/boot` via `systemd.mount-extra=` kargs (bootc_composefs/boot.rs:851,
    // citing #1388) rather than `/etc/fstab`. The ostree path's
    // `What=/sysroot/ostree/deploy/default/var` and `/sysroot/boot`
    // bind would be wrong for native.
    label_repoless_tree(&mut flat, verbose, w)?;
    native_commit_tree(&mut flat, verbose, w)?;
    let kernel = labels.get("ostree.linux").cloned().unwrap_or_default();
    let etc_transient = native_etc_transient(&flat)?;
    let mut meta = OfflineImageMeta {
        commit: String::new(),
        composefs_digest: expected.clone().unwrap_or_default(),
        etc_transient,
        kernel,
        rootfs_uuid: meta_inputs.rootfs_uuid.clone(),
        bootfs_uuid: meta_inputs.bootfs_uuid.clone(),
        manifest_sha256: extraction.manifest_sha256.clone(),
        manifest_digest: extraction.manifest_digest.clone(),
        canonical_ref: extraction.canonical_ref.clone(),
        architecture: architecture.to_string(),
        labels: labels.clone(),
        uki: None,
    };
    let tree = crate::pipeline::sysroot::assemble_native_sysroot_tree(
        flat, expected, uki, &mut meta, verbose, w,
    )?;
    Ok((tree, meta))
}

/// Splits the `/boot` subtree off into a new tree.
///
/// The split runs after the seed step so seed-injected BLS kargs land in
/// the boot tree.
pub fn split_boot_tree(tree: &mut Tree) -> Result<Tree, PipelineError> {
    tree.split_off("/boot").map_err(PipelineError::Stage)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn rfc3339_large_year_falls_back() {
        // 10-digit year must fall back (fast) to REPOPLESS_FALLBACK_TIMESTAMP
        let config = br#"{"created":"2147483647-01-01T00:00:00Z","config":{"Labels":{}}}"#;
        let labels = config_labels(config);
        let cm = repoless_commit_info(config, b"", &labels);
        assert_eq!(cm.timestamp, REPOPLESS_FALLBACK_TIMESTAMP);
        // Ensure it completes quickly (no 2.1e9 loop)
        let start = std::time::Instant::now();
        let _ = rfc3339_to_unix("2147483647-01-01T00:00:00Z");
        assert!(start.elapsed().as_millis() < 100, "should be fast");
    }

    #[test]
    fn rfc3339_normal_parses() {
        // Normal timestamp parses identically to before
        let ts = rfc3339_to_unix("2024-01-02T03:04:05Z").unwrap();
        assert_eq!(ts, 1_704_164_645);
        // With offset
        let ts2 = rfc3339_to_unix("2024-01-02T03:04:05+00:00").unwrap();
        assert_eq!(ts2, 1_704_164_645);
        // Year 0..9999 allowed, but days_since_epoch for <1970 returns None => fallback
        assert!(rfc3339_to_unix("0000-01-01T00:00:00Z").is_none());
        // Year out of range falls back
        assert!(rfc3339_to_unix("10000-01-01T00:00:00Z").is_none());
    }

    fn marker_tree(content: &[u8]) -> Tree {
        let mut t = Tree::new();
        t.add_file(
            "/usr/lib/composefs/setup-root-conf.toml",
            std::sync::Arc::from(content),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        t
    }

    #[test]
    fn native_etc_transient_parses_bootc_forms() {
        assert!(native_etc_transient(&marker_tree(b"[etc]\ntransient = true\n")).unwrap());
        assert!(native_etc_transient(&marker_tree(b"[etc]\nmount = \"transient\"\n")).unwrap());
        assert!(native_etc_transient(&marker_tree(b"[etc]\nmount = \"volatile\"\n")).unwrap());
        assert!(!native_etc_transient(&marker_tree(b"[etc]\ntransient = false\n")).unwrap());
        assert!(!native_etc_transient(&marker_tree(b"")).unwrap());
        assert!(!native_ets_transient_missing_marker());
    }

    fn native_ets_transient_missing_marker() -> bool {
        native_etc_transient(&Tree::new()).unwrap()
    }

    #[test]
    fn native_etc_transient_rejects_garbage() {
        assert!(native_etc_transient(&marker_tree(b"not toml {{{")).is_err());
    }

    fn commit_tree_with_boot_sysroot_fixture(remap_etc: bool) -> Tree {
        let mut t = Tree::new();
        // Minimal /etc layout to satisfy commit_tree_with preconditions.
        if remap_etc {
            t.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
                .unwrap();
            t.add_file(
                "/etc/hosts",
                Arc::from(b"127.0.0.1 localhost\n".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
        } else {
            t.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
                .unwrap();
            t.add_file(
                "/etc/hostname",
                Arc::from(b"test\n".as_slice()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            )
            .unwrap();
            // Native images may carry both; keep one to exercise the keep-both branch.
            t.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
                .unwrap();
            t.add_directory("/usr/etc", 0o755, 0, 0, BTreeMap::new())
                .unwrap();
        }
        for dir in ["/boot", "/sysroot", "/run", "/tmp", "/proc", "/sys", "/dev"] {
            t.add_directory(dir, 0o755, 0, 0, BTreeMap::new()).unwrap();
        }
        // Content under the emptied three must be removed; content under the
        // surviving four must survive (ground truth: only boot, sysroot, run
        // are emptied, docs/composefs-parity.md transform rules, ledger
        // item 6). This reverses the UKI wave's wider ostree-ext list.
        for (path, data) in [
            ("/boot/leftover", b"uki-bytes" as &[u8]),
            ("/boot/EFI/Linux/uki.efi", b"efi" as &[u8]),
            ("/sysroot/leftover", b"ostree-content" as &[u8]),
            ("/run/leftover", b"runtime" as &[u8]),
            ("/tmp/cache", b"tmp" as &[u8]),
            ("/tmp/leftover", b"tmp-keep" as &[u8]),
            ("/proc/note", b"proc" as &[u8]),
            ("/sys/note", b"sys" as &[u8]),
            ("/dev/note", b"dev" as &[u8]),
        ] {
            // Ensure parents exist for nested paths.
            if let Some(parent) = naedoko_util::parent_of(path)
                && parent != "/"
                && !t.has(&parent)
            {
                t.add_directory(&parent, 0o755, 0, 0, BTreeMap::new())
                    .unwrap();
            }
            t.add_file(path, Arc::from(data), 0o644, 0, 0, BTreeMap::new(), None)
                .unwrap();
        }
        // A file that must survive the emptying.
        t.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
            .unwrap_or(());
        t.add_file(
            "/usr/lib/os-release",
            Arc::from(b"ID=fedora\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        // Set distinct mtimes so the transform's mtime normalization is
        // observable: /usr is the source, emptied dirs must inherit it,
        // survivors keep their own. Mirrors the fixture tar's mtimes.
        let _ = t.set_mtime("/", 1, 0);
        let _ = t.set_mtime("/usr", 1798243200, 0);
        let _ = t.set_mtime("/boot", 1790000300, 0);
        let _ = t.set_mtime("/sysroot", 1790000302, 0);
        let _ = t.set_mtime("/run", 1790000304, 0);
        let _ = t.set_mtime("/tmp", 1790000306, 0);
        let _ = t.set_mtime("/proc", 1790000308, 0);
        let _ = t.set_mtime("/sys", 1790000309, 0);
        let _ = t.set_mtime("/dev", 1790000310, 0);
        // File mtimes for the surviving content (kept verbatim).
        let _ = t.set_mtime("/tmp/leftover", 1790000307, 0);
        let _ = t.set_mtime("/proc/note", 1790000311, 0);
        let _ = t.set_mtime("/sys/note", 1790000312, 0);
        let _ = t.set_mtime("/dev/note", 1790000313, 0);
        t
    }

    #[test]
    fn commit_tree_empties_boot_and_sysroot_native() {
        let mut tree = commit_tree_with_boot_sysroot_fixture(false);
        let mut log = Vec::new();
        native_commit_tree(&mut tree, false, &mut log).unwrap();
        // Emptied toplevels: boot, sysroot, run — content removed and mtime
        // normalized to /usr's (generic_tree.rs:936-959, integration.rs:29-45).
        for dir in ["/boot", "/sysroot", "/run"] {
            assert!(tree.has(dir), "{dir} must remain as empty directory");
            let node = tree.node(dir).unwrap();
            assert_eq!(
                node.kind,
                NodeKind::Directory,
                "{dir} must stay a directory"
            );
            assert!(
                !tree.has(&format!("{dir}/leftover")),
                "{dir}/leftover must be removed"
            );
            assert_eq!(
                (node.mtime_sec, node.mtime_nsec),
                (1798243200, 0),
                "{dir} must carry /usr's mtime"
            );
        }
        assert!(
            !tree.has("/boot/EFI/Linux/uki.efi"),
            "nested boot content must be removed"
        );
        // Root inherits /usr's mtime (generic_tree.rs:851-871).
        let root = tree.node("/").unwrap();
        assert_eq!((root.mtime_sec, root.mtime_nsec), (1798243200, 0));
        // Survivors: tmp, proc, sys, dev keep content and own mtimes (ledger
        // item 6, ground truth 2026-12-31: bootc does not empty them).
        for (dir, file, mtime) in [
            ("/tmp", "/tmp/leftover", 1790000306u64),
            ("/proc", "/proc/note", 1790000308u64),
            ("/sys", "/sys/note", 1790000309u64),
            ("/dev", "/dev/note", 1790000310u64),
        ] {
            assert!(tree.has(dir), "{dir} must remain");
            let node = tree.node(dir).unwrap();
            assert_eq!(node.kind, NodeKind::Directory);
            assert_eq!(
                (node.mtime_sec, node.mtime_nsec),
                (mtime, 0),
                "{dir} must keep its own mtime"
            );
            assert!(tree.has(file), "{file} must survive the transform");
        }
        // File mtimes of survivors are preserved verbatim.
        assert_eq!(tree.node("/tmp/leftover").unwrap().mtime_sec, 1790000307);
        assert_eq!(tree.node("/proc/note").unwrap().mtime_sec, 1790000311);
        assert!(
            tree.has("/usr/lib/os-release"),
            "non-emptied content must survive"
        );
        assert!(
            tree.has("/etc/hostname"),
            "container /etc must survive in native mode"
        );
    }

    #[test]
    fn commit_tree_empties_boot_and_sysroot_repoless() {
        let mut tree = commit_tree_with_boot_sysroot_fixture(true);
        // Add /usr/lib/modules for repoless path completeness (not required by commit_tree_with itself,
        // but ensures subsequent stages would succeed).
        tree.add_directory("/usr", 0o755, 0, 0, BTreeMap::new())
            .unwrap_or(());
        tree.add_directory("/usr/lib", 0o755, 0, 0, BTreeMap::new())
            .unwrap_or(());
        tree.add_directory("/usr/lib/modules", 0o755, 0, 0, BTreeMap::new())
            .unwrap_or(());
        let mut log = Vec::new();
        repoless_commit_tree(&mut tree, false, &mut log).unwrap();
        for dir in ["/boot", "/sysroot", "/run"] {
            assert!(tree.has(dir), "{dir} must remain as empty directory");
            assert!(
                !tree.has(&format!("{dir}/leftover")),
                "{dir}/leftover must be removed"
            );
        }
        assert!(
            !tree.has("/boot/EFI/Linux/uki.efi"),
            "nested boot content must be removed"
        );
        // Survivors: tmp, proc, sys, dev were the deferred minor — the UKI
        // wave emptied all seven, Task 3 narrows to boot, sysroot, run to
        // match composefs-oci (ledger item 6).
        for file in ["/tmp/leftover", "/proc/note", "/sys/note", "/dev/note"] {
            assert!(tree.has(file), "{file} must survive in repoless mode");
        }
        // /etc is remapped to /usr/etc in repoless mode.
        assert!(
            !tree.has("/etc"),
            "/etc must be moved to /usr/etc in repoless mode"
        );
        assert!(
            tree.has("/usr/etc/hosts"),
            "/usr/etc must contain remapped content"
        );
    }
}
