//! Composefs repository layout writer and deployment skeleton.
//!
//! Produces the on-disk content for `/sysroot/composefs` (the content-
//! addressed object store and EROFS image entry) and the deployment state
//! at `/sysroot/state/deploy/<id>/`. The writer is memory-backed:
//! callers receive a [`RepoEntry`] map and materialise it onto their
//! stage tree in the pipeline (T4).
//!
//! # Citations
//!
//! - `meta.json` shape: `cfsrs-src/crates/composefs/src/repository.rs:341-475`
//!   (`RepoMetadata`: `version`, `algorithm`, `features`, `erofs_formats`).
//! - `algorithm` string: `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:226-364`
//!   (`Algorithm::SHA512` → `"fsverity-sha512-12"`).
//! - Object-store shard addressing: `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:104-117`
//!   (`to_object_pathname` = `"{:02x}/{}", b[0], hex::encode(&b[1..])`).
//! - Image entry as symlink: `cfsrs-src/crates/composefs/src/repository.rs:2960-2975`
//!   (`write_image`: `images/<hex>` symlink → `../objects/<2>/<126>`).
//! - Symlink relative-path rule: `cfsrs-src/crates/composefs/src/repository.rs:3182-3217`
//!   (`symlink_impl` computes `../` prefixes and relative tail).
//! - Deployment state skeleton: `bootc-src/crates/lib/src/bootc_composefs/state.rs:258-336`
//!   (`write_composefs_state`: `state/deploy/<id>/`, `etc/`, `var` symlink,
//!   `<id>.origin` with `[origin]`, `[boot]`, `[image]` INI sections).
//! - Deployment id = image (EROFS) fs-verity digest: `bootc-src/crates/lib/src/bootc_composefs/update.rs:203,252,305,382,486`
//!   (`id.to_hex()` where `id: Sha512HashValue` is the composefs image digest;
//!   `depl_id: deploy_id.to_hex()` in the state directory name and origin filename).
//! - No `streams/` for offline disks: the composefs-rs reference notes it as the
//!   OCI splitstream area (`repository_format.rs:196-377`, `repository.rs:44-377`);
//!   bootc only reads `streams/` when resolving OCI manifests via splitstream GC
//!   roots, and the offline disk has no OCI registry to pull — the TMT/mounted
//!   expectations in `bootc-src/crates/lib/src/testutils.rs:93-113` check only
//!   `composefs/images/` and `state/deploy/`, never `streams/`.
//! - `staged-deployment` is a `/run` transient: `bootc-src/crates/lib/src/composefs_consts.rs:2-4`
//!   (`COMPOSEFS_TRANSIENT_STATE_DIR = "/run/composefs"`,
//!   `COMPOSEFS_STAGED_DEPLOYMENT_FNAME = "staged-deployment"`),
//!   created by `state.rs:339-351` (`write_staged_deployment`) and read by
//!   `status.rs:965-1007` at boot; not written to `/sysroot` by `write_composefs_state`.

// Must not pull in std::os::unix.

use std::collections::BTreeMap;

use crate::ErofsError;
use crate::digest::{ImageDigest, ObjectDigest};
use crate::fsverity::{LG_BLOCKSIZE, SHA512_KERNEL_ID};

// ---------------------------------------------------------------------------
// Repo layout model (no naedoko-stage dependency)
// ---------------------------------------------------------------------------

/// Kind of a repository entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoEntryKind {
    /// Regular file with content bytes.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
}

/// One entry in the repository or deployment layout.
///
/// Paths are repo-relative (for example `"meta.json"` or
/// `"objects/ab/cdef..."`) or sysroot-relative for deployment content
/// (for example `"state/deploy/<id>/etc"`). Mode is the permission
/// bits (`0o777` for directories, `0o644`/`0o755` for files,
/// `0o777` for symlinks — the kernel ignores symlink mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoEntry {
    /// Kind of this entry.
    pub kind: RepoEntryKind,
    /// Permission bits (`0o7777` mask).
    pub mode: u16,
    /// Content: regular file bytes, symlink target, or empty for directories.
    pub content: RepoContent,
}

/// Content of a [`RepoEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoContent {
    /// Regular file: raw bytes.
    File(Vec<u8>),
    /// Symbolic link: target string (relative or absolute).
    Symlink(String),
    /// Directory: no content.
    Directory,
}

// ---------------------------------------------------------------------------
// meta.json bytes (exact, deterministic)
// ---------------------------------------------------------------------------

/// The exact `meta.json` bytes written at the repository root.
///
/// Deterministic: field order and formatting are pinned by test.
///
/// From `cfsrs-src/crates/composefs/src/repository.rs:341-475`
/// (`RepoMetadata`): `version=1`, `algorithm="fsverity-sha512-12"`,
/// `features={read-only-compatible: ["v1_erofs"]}`, `erofs_formats`
/// with `default=1` and `extra=[2]` per the plan's V1-only ruling
/// (V1 is the authored format; `extra=[2]` declares the repository
/// dual-format-capable so that V2-aware readers accept it).
///
/// Pretty-printed with a trailing newline, matching `RepoMetadata::to_json`
/// in `repository.rs:464-468` (`to_vec_pretty` + `push(b'\n')`).
#[must_use]
pub fn meta_json_bytes() -> Vec<u8> {
    // Hand-rolled JSON to pin exact bytes without adding serde_json.
    // Field order: version, algorithm, features, erofs_formats — matching
    // the struct field order in RepoMetadata (serde respects declaration
    // order). The feature keys are kebab-case: composefs-rs serializes
    // FeatureFlags with rename_all="kebab-case", and the snake_case
    // spelling is silently dropped by its readers, defeating the legacy
    // V1 fallback the read-only-compatible flag exists for. The
    // default=1, extra=[2] pair matches bootc's set_dual_erofs_formats.
    // Pretty-printed with 2-space indent, trailing newline.
    let s = concat!(
        "{\n",
        "  \"version\": 1,\n",
        "  \"algorithm\": \"fsverity-sha512-12\",\n",
        "  \"features\": {\n",
        "    \"compatible\": [],\n",
        "    \"read-only-compatible\": [\n",
        "      \"v1_erofs\"\n",
        "    ],\n",
        "    \"incompatible\": []\n",
        "  },\n",
        "  \"erofs_formats\": {\n",
        "    \"default\": 1,\n",
        "    \"extra\": [\n",
        "      2\n",
        "    ]\n",
        "  }\n",
        "}\n",
    );
    s.as_bytes().to_vec()
}

/// Algorithm identifier string for this repository.
///
/// From `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:360-364`
/// (`Algorithm::SHA512` → `"fsverity-sha512-12"`).
pub const ALGORITHM_STR: &str = "fsverity-sha512-12";

/// Repository format version (base version integer).
///
/// From `cfsrs-src/crates/composefs/src/repository.rs:214-219`
/// (`REPO_FORMAT_VERSION = 1`).
pub const REPO_FORMAT_VERSION: u32 = 1;

/// Kernel hash id for SHA-512.
///
/// Re-exported from `crate::fsverity` for callers that need the
/// `digest_algo` value without importing two crates.
pub use crate::fsverity::SHA512_KERNEL_ID as REPO_SHA512_KERNEL_ID;

/// Log2 block size for fs-verity (4096 = 2^12).
///
/// Re-exported from `crate::fsverity`.
pub use crate::fsverity::LG_BLOCKSIZE as REPO_LG_BLOCKSIZE;

// Suppress unused-import warnings for the re-exported-then-used-again pattern.
const _: () = {
    let _ = LG_BLOCKSIZE;
    let _ = SHA512_KERNEL_ID;
};

// ---------------------------------------------------------------------------
// Composefs repository (objects + images)
// ---------------------------------------------------------------------------

/// Content-addressed composefs repository at `composefs/` inside `/sysroot`.
///
/// Holds `meta.json`, `objects/<2>/<126>` (one file per object, keyed by
/// fs-verity digest), and `images/<128-hex>` (symlink to the object that
/// holds the EROFS bytes). The layout mirrors
/// `cfsrs-src/crates/composefs/src/repository.rs:2960-2975` (`write_image`)
/// and `cfsrs-src/crates/composefs/src/fsverity/hashvalue.rs:104-117`
/// (`to_object_pathname`).
///
/// No `streams/` area is produced: the offline disk has no OCI splitstream
/// registry to populate (see module doc for citation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposefsRepo {
    entries: BTreeMap<String, RepoEntry>,
}

impl ComposefsRepo {
    /// Builds the repository from the EROFS image bytes and the object store.
    ///
    /// `image` is the raw EROFS/composefs image (V1, with `OverlayMetacopy`
    /// payloads). Its fs-verity digest becomes the image key `images/<hex>`.
    /// `objects` maps each per-file fs-verity digest to its content bytes;
    /// each is stored at `objects/<2>/<126>` and the image's metacopy xattrs
    /// already bind each file to its digest (no sidecar needed beyond the
    /// xattr payload `metacopy.rs:30-42`).
    #[must_use]
    pub fn new(image: &[u8], objects: &BTreeMap<ObjectDigest, Vec<u8>>) -> Self {
        let mut entries = BTreeMap::new();

        // meta.json — regular file, 0o644
        entries.insert(
            "meta.json".to_string(),
            RepoEntry {
                kind: RepoEntryKind::File,
                mode: 0o644,
                content: RepoContent::File(meta_json_bytes()),
            },
        );

        // objects/<2>/<126> — one regular file per object, 0o644
        for (digest, bytes) in objects {
            let path = format!("objects/{}", digest.object_pathname());
            entries.insert(
                path,
                RepoEntry {
                    kind: RepoEntryKind::File,
                    mode: 0o644,
                    content: RepoContent::File(bytes.clone()),
                },
            );
        }

        // The EROFS image itself is also an object: it is stored at
        // objects/<2>/<126> keyed by its own fs-verity (ImageDigest).
        let image_digest = ImageDigest::of_image(image);
        let image_object_path = format!("objects/{}", image_digest_object_pathname(&image_digest));
        // Only insert the image-as-object if no per-file object already
        // occupies that path (hash collision is cryptographically negligible;
        // the file content is the EROFS bytes, not a regular file's content).
        // If a regular file happened to hash to the same digest as the image,
        // we keep the regular file's bytes (caller can ensure disjointness).
        entries
            .entry(image_object_path.clone())
            .or_insert_with(|| RepoEntry {
                kind: RepoEntryKind::File,
                mode: 0o644,
                content: RepoContent::File(image.to_vec()),
            });

        // images/<128-hex> — symlink to ../objects/<2>/<126>
        //
        // From repository.rs:2960-2975: image_path = "images/<hex>",
        // object_path = "objects/<2>/<126>", symlink_impl computes the
        // relative target as "../objects/<2>/<126>" (one ".." for the
        // "images/" ancestor, then the tail "objects/<2>/<126>").
        let image_hex = image_digest.to_hex();
        let object_pathname = image_digest_object_pathname(&image_digest);
        let symlink_target = format!("../objects/{object_pathname}");
        entries.insert(
            format!("images/{image_hex}"),
            RepoEntry {
                kind: RepoEntryKind::Symlink,
                mode: 0o777,
                content: RepoContent::Symlink(symlink_target),
            },
        );

        Self { entries }
    }

    /// Returns the repo entries keyed by repo-relative path.
    ///
    /// Sorted by path (B-tree order) for deterministic iteration.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, RepoEntry> {
        &self.entries
    }

    /// Returns the EROFS image digest that was used for the `images/` entry.
    #[must_use]
    pub fn image_digest_hex(&self) -> Option<String> {
        for key in self.entries.keys() {
            if let Some(hex) = key.strip_prefix("images/") {
                return Some(hex.to_string());
            }
        }
        None
    }
}

/// Object pathname for an image digest.
///
/// Images use the same `to_object_pathname` form as per-file objects:
/// `<2-hex>/<126-hex>` (see `hashvalue.rs:104-117`).
fn image_digest_object_pathname(d: &ImageDigest) -> String {
    format!("{:02x}/{}", d.as_bytes()[0], hex_encode(&d.as_bytes()[1..]))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit(u32::from(*b) >> 4, 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(*b) & 0xf, 16).unwrap_or('0'));
    }
    s
}

// ---------------------------------------------------------------------------
// Deployment skeleton (/sysroot/state/deploy/<id>/)
// ---------------------------------------------------------------------------

/// Origin-file sub-sections (INI) expected by bootc.
///
/// From `bootc-src/crates/lib/src/composefs_consts.rs:21-31` (`ORIGIN_KEY_BOOT`,
/// `ORIGIN_KEY_BOOT_TYPE`, `ORIGIN_KEY_BOOT_DIGEST`, `ORIGIN_KEY_IMAGE`,
/// `ORIGIN_KEY_MANIFEST_DIGEST`) and `state.rs:300-324` (`write_composefs_state`
/// writes `[origin]`, `[boot]`, `[image]` sections via `tini::Ini`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginSpec {
    /// Container image reference (for example `"ostree-unverified-image:docker://..."`).
    ///
    /// Written as the `container-image-reference` key in the `[origin]` section
    /// (`state.rs:303`: `ORIGIN_CONTAINER`).
    pub container_image_reference: String,
    /// Boot type string (`"bls"` or `"uki"`).
    ///
    /// Written as `boot_type` in `[boot]` (`composefs_consts.rs:24`).
    pub boot_type: String,
    /// Boot digest (SHA-256 hex of vmlinuz + initrd).
    ///
    /// Written as `digest` in `[boot]` (`composefs_consts.rs:26`).
    pub boot_digest: String,
    /// OCI manifest digest (`"sha256:..."`).
    ///
    /// Written as `manifest_digest` in `[image]` (`composefs_consts.rs:31`).
    pub manifest_digest: String,
}

impl OriginSpec {
    /// Creates an origin spec with the given fields.
    #[must_use]
    pub fn new(
        container_image_reference: impl Into<String>,
        boot_type: impl Into<String>,
        boot_digest: impl Into<String>,
        manifest_digest: impl Into<String>,
    ) -> Self {
        Self {
            container_image_reference: container_image_reference.into(),
            boot_type: boot_type.into(),
            boot_digest: boot_digest.into(),
            manifest_digest: manifest_digest.into(),
        }
    }
}

/// Deployment id: the image (EROFS) fs-verity digest in hex.
///
/// From `bootc-src/crates/lib/src/bootc_composefs/state.rs:265-278,300-310`
/// (`write_composefs_state` takes `deployment_id: &Sha512HashValue` and
/// creates `state/deploy/<id>/` and `<id>.origin` where `id = Sha512HashValue::to_hex()`).
/// The same id is used in `update.rs:486,506` (`depl_id: deploy_id.to_hex()`
/// stored in `StagedDeployment` and the state directory name).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeploymentId(pub String);

impl DeploymentId {
    /// Creates a deployment id from the EROFS image bytes (fs-verity digest).
    #[must_use]
    pub fn from_image(image: &[u8]) -> Self {
        Self(ImageDigest::of_image(image).to_hex())
    }

    /// Creates a deployment id from a pre-computed hex string.
    ///
    /// The hex must be 128 lowercase hex chars (SHA-512 fs-verity);
    /// anything else errors so an invalid deployment id cannot build
    /// state paths.
    pub fn from_hex(hex: impl Into<String>) -> Result<Self, ErofsError> {
        let s = hex.into();
        if !DeploymentId(s.clone()).is_valid() {
            return Err(ErofsError::BadObjectHash { hash: s });
        }
        Ok(Self(s))
    }

    /// Returns the hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validates that the id is 128 lowercase hex chars.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.0.len() == 128
            && self
                .0
                .chars()
                .all(|c| c.is_ascii_hexdigit() && (c.is_ascii_digit() || c.is_ascii_lowercase()))
    }
}

/// Layout writer for the deployment state directory.
///
/// Produces entries for `/sysroot/state/deploy/<deployment-id>/`:
/// - `state/deploy/<id>/` (directory, `0o755`)
/// - `state/deploy/<id>/etc/` (directory, `0o755`)
/// - `state/deploy/<id>/var` (symlink to `../../os/default/var`, matching
///   `bootc-src/crates/lib/src/bootc_composefs/state.rs:282-290`:
///   `SHARED_VAR_PATH = "state/os/default/var"`; the symlink target is
///   computed relative to the state directory via `path_relative_to`).
/// - `state/deploy/<id>/<id>.origin` (regular file, `0o644`, INI content
///   from `write_composefs_state`'s `tini::Ini` encoding).
///
/// The shared `state/os/default/var` directory itself and the `/run`
/// transient are not produced here (see module doc for the marker ruling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentState {
    entries: BTreeMap<String, RepoEntry>,
    deployment_id: DeploymentId,
}

impl DeploymentState {
    /// Builds the deployment state layout for `deployment_id` with `origin`.
    ///
    /// `var_target` is the symlink target for `var` relative to the deployment
    /// directory. When `None`, the writer uses the bootc convention
    /// `../../os/default/var` (the relative path from
    /// `state/deploy/<id>/var` to `state/os/default/var` computed by
    /// `path_relative_to` in `state.rs:286`).
    #[must_use]
    pub fn new(deployment_id: DeploymentId, origin: &OriginSpec, var_target: Option<&str>) -> Self {
        let mut entries = BTreeMap::new();
        let id_hex = deployment_id.0.clone();
        let deploy_prefix = format!("state/deploy/{id_hex}");

        // state/deploy/<id>/ — directory
        entries.insert(
            deploy_prefix.clone(),
            RepoEntry {
                kind: RepoEntryKind::Directory,
                mode: 0o755,
                content: RepoContent::Directory,
            },
        );

        // state/deploy/<id>/etc/ — directory (populated from the image's /etc via initialize_state)
        entries.insert(
            format!("{deploy_prefix}/etc"),
            RepoEntry {
                kind: RepoEntryKind::Directory,
                mode: 0o755,
                content: RepoContent::Directory,
            },
        );

        // state/deploy/<id>/var — symlink to shared var
        let target = var_target.unwrap_or("../../os/default/var");
        entries.insert(
            format!("{deploy_prefix}/var"),
            RepoEntry {
                kind: RepoEntryKind::Symlink,
                mode: 0o777,
                content: RepoContent::Symlink(target.to_string()),
            },
        );

        // state/deploy/<id>/<id>.origin — INI file, 0o644
        let origin_bytes = render_origin_ini(origin);
        entries.insert(
            format!("{deploy_prefix}/{id_hex}.origin"),
            RepoEntry {
                kind: RepoEntryKind::File,
                mode: 0o644,
                content: RepoContent::File(origin_bytes),
            },
        );

        Self {
            entries,
            deployment_id,
        }
    }

    /// Returns the deployment entries keyed by sysroot-relative path.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, RepoEntry> {
        &self.entries
    }

    /// Returns the deployment id.
    #[must_use]
    pub fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }
}

/// Renders the `.origin` INI file for `origin`.
///
/// Mirrors `bootc-src/crates/lib/src/bootc_composefs/state.rs:300-333`
/// (`write_composefs_state` builds a `tini::Ini` with sections
/// `[origin]` (`container-image-reference`), `[boot]` (`boot_type`,
/// `digest`), and `[image]` (`manifest_digest`), then writes
/// `ini.to_string()`). `tini::Ini::to_string` emits sections in insertion
/// order with one `key = value` per line, a trailing newline per section,
/// and no extra blank lines (verified against `testutils.rs:315-330`).
///
/// The optional `[bootc] source-image` branch from `state.rs:305-310`
/// (`if source_imgref != target_imgref { config.section(ORIGIN_BOOTC)
/// .item(ORIGIN_SOURCE_IMAGE, source) }`) is omitted here: on a fresh
/// offline install the source and target refs are equal, so the condition
/// is false and no `[bootc]` section is written.
fn render_origin_ini(origin: &OriginSpec) -> Vec<u8> {
    // tini encodes as:
    // [origin]
    // container-image-reference = <value>
    // [boot]
    // boot_type = <value>
    // digest = <value>
    // [image]
    // manifest_digest = <value>
    //
    // Each section header on its own line, each key as "key = value",
    // in insertion order (origin → boot → image). Values are not quoted
    // unless they contain special characters (tini quotes only when needed).
    // For our values (no newlines, no "=" in keys), they are emitted bare.
    // Verified against testutils.rs:315-327 which uses identical tini calls.
    let mut out = String::new();
    out.push_str("[origin]\n");
    out.push_str(&format!(
        "container-image-reference = {}\n",
        origin.container_image_reference
    ));
    out.push_str("[boot]\n");
    out.push_str(&format!("boot_type = {}\n", origin.boot_type));
    out.push_str(&format!("digest = {}\n", origin.boot_digest));
    out.push_str("[image]\n");
    out.push_str(&format!("manifest_digest = {}\n", origin.manifest_digest));
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// Shared-var directory (state/os/default/var)
// ---------------------------------------------------------------------------

/// The shared var directory path inside `/sysroot`.
///
/// From `bootc-src/crates/lib/src/composefs_consts.rs:19`
/// (`SHARED_VAR_PATH = "state/os/default/var"`).
pub const SHARED_VAR_PATH: &str = "state/os/default/var";

/// The state-deploy prefix inside `/sysroot`.
///
/// From `bootc-src/crates/lib/src/composefs_consts.rs:9`
/// (`STATE_DIR_RELATIVE = "state/deploy"`).
pub const STATE_DIR_RELATIVE: &str = "state/deploy";

/// Returns a directory entry for the shared var path.
///
/// Produces `state/os/default/var` as a directory (`0o755`). Callers
/// that already have it (from another deployment) can deduplicate by path.
#[must_use]
pub fn shared_var_entry() -> (String, RepoEntry) {
    (
        SHARED_VAR_PATH.to_string(),
        RepoEntry {
            kind: RepoEntryKind::Directory,
            mode: 0o755,
            content: RepoContent::Directory,
        },
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn fake_bytes(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_add(seed)).collect()
    }

    // -----------------------------------------------------------------------
    // meta.json exact bytes
    // -----------------------------------------------------------------------

    #[test]
    fn meta_json_exact_bytes() {
        let got = meta_json_bytes();
        let want = concat!(
            "{\n",
            "  \"version\": 1,\n",
            "  \"algorithm\": \"fsverity-sha512-12\",\n",
            "  \"features\": {\n",
            "    \"compatible\": [],\n",
            "    \"read-only-compatible\": [\n",
            "      \"v1_erofs\"\n",
            "    ],\n",
            "    \"incompatible\": []\n",
            "  },\n",
            "  \"erofs_formats\": {\n",
            "    \"default\": 1,\n",
            "    \"extra\": [\n",
            "      2\n",
            "    ]\n",
            "  }\n",
            "}\n",
        );
        assert_eq!(
            String::from_utf8(got).unwrap(),
            want,
            "meta.json exact bytes must be pinned"
        );
    }

    #[test]
    fn meta_json_is_valid_json() {
        let bytes = meta_json_bytes();
        // Must parse as JSON (basic structural check without serde_json).
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains("\"version\": 1"));
        assert!(s.contains("\"algorithm\": \"fsverity-sha512-12\""));
        assert!(s.contains("\"v1_erofs\""));
        assert!(s.contains("\"default\": 1"));
        assert!(s.contains("\"extra\""));
        assert!(s.ends_with('\n'), "meta.json must end with newline");
    }

    #[test]
    fn meta_json_algorithm_matches_constant() {
        assert_eq!(ALGORITHM_STR, "fsverity-sha512-12");
        let bytes = meta_json_bytes();
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains(ALGORITHM_STR));
    }

    #[test]
    fn meta_json_deterministic() {
        let a = meta_json_bytes();
        let b = meta_json_bytes();
        assert_eq!(a, b);
    }

    // -----------------------------------------------------------------------
    // Object store: shard addressing
    // -----------------------------------------------------------------------

    #[test]
    fn object_shard_addressing() {
        // Digest [0xab; 64] → object pathname "ab/<126 hex of remaining>"
        let digest = ObjectDigest([0xab; 64]);
        let pathname = digest.object_pathname();
        assert_eq!(pathname.len(), 2 + 1 + 126);
        assert_eq!(&pathname[0..2], "ab");
        assert_eq!(&pathname[2..3], "/");
        assert!(
            pathname[3..]
                .chars()
                .all(|c| c.is_ascii_hexdigit() && c.is_ascii_lowercase())
        );

        // Repo stores at objects/<2>/<126>
        let image = fake_bytes(1024, 0x42);
        let objects = BTreeMap::from([(digest.clone(), b"hello".to_vec())]);
        let repo = ComposefsRepo::new(&image, &objects);
        let want_path = format!("objects/{pathname}");
        assert!(
            repo.entries().contains_key(&want_path),
            "objects shard path missing: {want_path}"
        );
        let entry = repo.entries().get(&want_path).unwrap();
        assert_eq!(entry.kind, RepoEntryKind::File);
        assert_eq!(entry.mode, 0o644);
        assert_eq!(entry.content, RepoContent::File(b"hello".to_vec()));
    }

    #[test]
    fn object_shard_with_real_digest() {
        // Use a real fs-verity digest for correctness.
        let data = b"test object content";
        let digest = ObjectDigest::of_bytes(data);
        let pathname = digest.object_pathname();
        // Verify the first byte maps correctly.
        let first_hex = format!("{:02x}", digest.0[0]);
        assert_eq!(&pathname[0..2], first_hex);
        // Remaining 63 bytes as 126 hex chars.
        assert_eq!(pathname.len(), 129);
    }

    #[test]
    fn objects_are_content_addressed_and_deduped() {
        let d1 = ObjectDigest([0x11; 64]);
        let d2 = ObjectDigest([0x22; 64]);
        let mut objects = BTreeMap::new();
        objects.insert(d1.clone(), b"first".to_vec());
        objects.insert(d2.clone(), b"second".to_vec());
        // Duplicate key is naturally deduplicated by BTreeMap.
        objects.insert(d1.clone(), b"first-again".to_vec());
        let image = fake_bytes(512, 0x01);
        let repo = ComposefsRepo::new(&image, &objects);
        // Two distinct object shards + meta.json + image-as-object + images/ symlink
        // (image-as-object may collide with an existing object; count accordingly)
        assert!(
            repo.entries()
                .contains_key(&format!("objects/{}", d1.object_pathname()))
        );
        assert!(
            repo.entries()
                .contains_key(&format!("objects/{}", d2.object_pathname()))
        );
        // Dedup: d1 appears once.
        let d1_path = format!("objects/{}", d1.object_pathname());
        let d1_count = repo.entries().keys().filter(|k| *k == &d1_path).count();
        assert_eq!(d1_count, 1);
    }

    // -----------------------------------------------------------------------
    // Image entry: shape (symlink to ../objects/<2>/<126>)
    // -----------------------------------------------------------------------

    #[test]
    fn image_entry_is_symlink_to_object() {
        let image = fake_bytes(2048, 0x77);
        let repo = ComposefsRepo::new(&image, &BTreeMap::new());
        let digest = ImageDigest::of_image(&image);
        let hex = digest.to_hex();
        let want_key = format!("images/{hex}");
        let entry = repo.entries().get(&want_key).unwrap_or_else(|| {
            panic!(
                "images/<hex> entry missing: want {want_key}, have {:?}",
                repo.entries().keys().collect::<Vec<_>>()
            )
        });
        assert_eq!(entry.kind, RepoEntryKind::Symlink);
        assert_eq!(entry.mode, 0o777);
        // Target must be ../objects/<2>/<126> (relative, one ".." for images/).
        let RepoContent::Symlink(target) = &entry.content else {
            panic!("images entry must be symlink");
        };
        let obj_pathname = image_digest_object_pathname(&digest);
        assert_eq!(target, &format!("../objects/{obj_pathname}"));
        // No .file suffix (native store is bare; ostree store uses .file).
        assert!(!target.ends_with(".file"));
    }

    #[test]
    fn image_object_is_also_in_objects() {
        let image = fake_bytes(4096, 0x99);
        let repo = ComposefsRepo::new(&image, &BTreeMap::new());
        let digest = ImageDigest::of_image(&image);
        let obj_path = format!("objects/{}", image_digest_object_pathname(&digest));
        let entry = repo
            .entries()
            .get(&obj_path)
            .expect("image-as-object missing");
        assert_eq!(entry.kind, RepoEntryKind::File);
        assert_eq!(entry.content, RepoContent::File(image.clone()));
    }

    #[test]
    fn image_is_not_regular_file() {
        let image = fake_bytes(100, 0x00);
        let repo = ComposefsRepo::new(&image, &BTreeMap::new());
        let digest = ImageDigest::of_image(&image);
        let hex = digest.to_hex();
        let image_key = format!("images/{hex}");
        let entry = repo.entries().get(&image_key).unwrap();
        assert_eq!(
            entry.kind,
            RepoEntryKind::Symlink,
            "images/<hex> must be symlink, not regular file"
        );
    }

    #[test]
    fn image_digest_object_pathname_shape() {
        let image = fake_bytes(100, 0xab);
        let digest = ImageDigest::of_image(&image);
        let p = image_digest_object_pathname(&digest);
        assert_eq!(p.len(), 129, "image object pathname 2+1+126=129");
        assert_eq!(p.chars().filter(|&c| c == '/').count(), 1);
    }

    // -----------------------------------------------------------------------
    // No streams/ for offline disks
    // -----------------------------------------------------------------------

    #[test]
    fn repo_has_no_streams() {
        let image = fake_bytes(100, 0x01);
        let objects = BTreeMap::from([(ObjectDigest([0x11; 64]), b"data".to_vec())]);
        let repo = ComposefsRepo::new(&image, &objects);
        for key in repo.entries().keys() {
            assert!(
                !key.starts_with("streams"),
                "offline repo must not contain streams/: found {key}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Deployment skeleton
    // -----------------------------------------------------------------------

    #[test]
    fn deployment_skeleton_layout() {
        let image = fake_bytes(1024, 0x55);
        let did = DeploymentId::from_image(&image);
        assert!(did.is_valid());
        assert_eq!(did.0.len(), 128);

        let origin = OriginSpec::new(
            "ostree-unverified-image:docker://quay.io/example/os:latest",
            "bls",
            "abc123bootdigest",
            "sha256:deadbeef",
        );
        let state = DeploymentState::new(did.clone(), &origin, None);
        let id_hex = did.0.clone();
        let prefix = format!("state/deploy/{id_hex}");

        // Deployment directory
        let dir = state.entries().get(&prefix).expect("deploy dir missing");
        assert_eq!(dir.kind, RepoEntryKind::Directory);
        assert_eq!(dir.mode, 0o755);

        // etc/ directory
        let etc = state
            .entries()
            .get(&format!("{prefix}/etc"))
            .expect("etc missing");
        assert_eq!(etc.kind, RepoEntryKind::Directory);
        assert_eq!(etc.mode, 0o755);

        // var symlink
        let var = state
            .entries()
            .get(&format!("{prefix}/var"))
            .expect("var missing");
        assert_eq!(var.kind, RepoEntryKind::Symlink);
        assert_eq!(
            var.content,
            RepoContent::Symlink("../../os/default/var".to_string())
        );

        // .origin file
        let origin_key = format!("{prefix}/{id_hex}.origin");
        let origin_entry = state.entries().get(&origin_key).expect(".origin missing");
        assert_eq!(origin_entry.kind, RepoEntryKind::File);
        assert_eq!(origin_entry.mode, 0o644);
        let RepoContent::File(origin_bytes) = &origin_entry.content else {
            panic!(".origin must be file")
        };
        let origin_str = String::from_utf8(origin_bytes.clone()).unwrap();
        assert!(origin_str.contains("[origin]"), ".origin missing [origin]");
        assert!(
            origin_str.contains("container-image-reference"),
            ".origin missing container-image-reference"
        );
        assert!(origin_str.contains("[boot]"), ".origin missing [boot]");
        assert!(
            origin_str.contains("boot_type = bls"),
            ".origin missing boot_type"
        );
        assert!(
            origin_str.contains("digest = abc123bootdigest"),
            ".origin missing boot digest"
        );
        assert!(origin_str.contains("[image]"), ".origin missing [image]");
        assert!(
            origin_str.contains("manifest_digest = sha256:deadbeef"),
            ".origin missing manifest_digest"
        );
    }

    #[test]
    fn origin_ini_exact_shape() {
        let origin = OriginSpec::new(
            "ostree-unverified-image:docker://quay.io/example/os:latest",
            "bls",
            "deadbeef",
            "sha256:abcd",
        );
        let bytes = render_origin_ini(&origin);
        let s = String::from_utf8(bytes).unwrap();
        let want = concat!(
            "[origin]\n",
            "container-image-reference = ostree-unverified-image:docker://quay.io/example/os:latest\n",
            "[boot]\n",
            "boot_type = bls\n",
            "digest = deadbeef\n",
            "[image]\n",
            "manifest_digest = sha256:abcd\n",
        );
        assert_eq!(s, want, ".origin INI exact shape must be pinned");
    }

    #[test]
    fn deployment_id_is_image_digest() {
        let image = fake_bytes(2048, 0x33);
        let did = DeploymentId::from_image(&image);
        let expected = ImageDigest::of_image(&image).to_hex();
        assert_eq!(
            did.0, expected,
            "deployment id must equal image fs-verity hex"
        );
    }

    #[test]
    fn deployment_id_from_hex() {
        let hex = "ab".repeat(64);
        let did = DeploymentId::from_hex(hex.clone()).unwrap();
        assert_eq!(did.as_str(), hex);
        assert!(did.is_valid());
    }

    #[test]
    fn deployment_state_custom_var_target() {
        let did = DeploymentId::from_hex("ab".repeat(64)).unwrap();
        let origin = OriginSpec::new("ref", "bls", "digest", "sha256:abc");
        let state = DeploymentState::new(did.clone(), &origin, Some("custom/var"));
        let prefix = format!("state/deploy/{}", did.0);
        let var = state.entries().get(&format!("{prefix}/var")).unwrap();
        assert_eq!(var.content, RepoContent::Symlink("custom/var".to_string()));
    }

    #[test]
    fn shared_var_entry_shape() {
        let (path, entry) = shared_var_entry();
        assert_eq!(path, "state/os/default/var");
        assert_eq!(entry.kind, RepoEntryKind::Directory);
        assert_eq!(entry.mode, 0o755);
        assert_eq!(entry.content, RepoContent::Directory);
    }

    #[test]
    fn deployment_has_no_staged_marker() {
        let did = DeploymentId::from_hex("ab".repeat(64)).unwrap();
        let origin = OriginSpec::new("ref", "bls", "digest", "sha256:abc");
        let state = DeploymentState::new(did, &origin, None);
        for key in state.entries().keys() {
            assert!(
                !key.contains("staged-deployment"),
                "deployment state must not contain staged-deployment marker: {key}"
            );
            assert!(
                !key.starts_with("run/"),
                "deployment state must not contain /run content: {key}"
            );
        }
    }

    #[test]
    fn repo_and_deployment_do_not_overlap_paths() {
        let image = fake_bytes(512, 0x42);
        let repo = ComposefsRepo::new(&image, &BTreeMap::new());
        let did = DeploymentId::from_image(&image);
        let origin = OriginSpec::new("ref", "bls", "digest", "sha256:abc");
        let state = DeploymentState::new(did, &origin, None);
        for rk in repo.entries().keys() {
            assert!(
                !state.entries().contains_key(rk),
                "repo and deployment paths must not overlap: {rk}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Determinism: same inputs → same layout bytes
    // -----------------------------------------------------------------------

    #[test]
    fn repo_determinism() {
        let image = fake_bytes(1024, 0x42);
        let mut objects = BTreeMap::new();
        objects.insert(ObjectDigest([0x11; 64]), b"hello".to_vec());
        objects.insert(ObjectDigest([0x22; 64]), b"world".to_vec());
        let a = ComposefsRepo::new(&image, &objects);
        let b = ComposefsRepo::new(&image, &objects);
        assert_eq!(a, b, "same inputs must produce same repo layout");
        // Keys are sorted.
        let keys_a: Vec<_> = a.entries().keys().cloned().collect();
        let mut keys_sorted = keys_a.clone();
        keys_sorted.sort();
        assert_eq!(keys_a, keys_sorted, "repo keys must be sorted");
    }

    #[test]
    fn deployment_determinism() {
        let did = DeploymentId::from_hex("ab".repeat(64)).unwrap();
        let origin = OriginSpec::new("ref", "bls", "digest", "sha256:abc");
        let a = DeploymentState::new(did.clone(), &origin, None);
        let b = DeploymentState::new(did, &origin, None);
        assert_eq!(a, b);
    }

    // -----------------------------------------------------------------------
    // Mode bits are exact
    // -----------------------------------------------------------------------

    #[test]
    fn repo_mode_bits() {
        let image = fake_bytes(100, 0x01);
        let objects = BTreeMap::from([(ObjectDigest([0xee; 64]), b"data".to_vec())]);
        let repo = ComposefsRepo::new(&image, &objects);
        for (path, entry) in repo.entries() {
            if path == "meta.json" || path.starts_with("objects/") {
                assert_eq!(entry.mode, 0o644, "regular file mode for {path}");
            } else if path.starts_with("images/") {
                assert_eq!(entry.mode, 0o777, "symlink mode for {path}");
            }
        }
    }

    #[test]
    fn deployment_mode_bits() {
        let did = DeploymentId::from_hex("ab".repeat(64)).unwrap();
        let origin = OriginSpec::new("ref", "bls", "digest", "sha256:abc");
        let state = DeploymentState::new(did.clone(), &origin, None);
        let prefix = format!("state/deploy/{}", did.0);
        assert_eq!(state.entries().get(&prefix).unwrap().mode, 0o755);
        assert_eq!(
            state.entries().get(&format!("{prefix}/etc")).unwrap().mode,
            0o755
        );
        assert_eq!(
            state.entries().get(&format!("{prefix}/var")).unwrap().mode,
            0o777
        );
        assert_eq!(
            state
                .entries()
                .get(&format!("{prefix}/{}.origin", did.0))
                .unwrap()
                .mode,
            0o644
        );
    }

    // -----------------------------------------------------------------------
    // Edge: empty objects, small image
    // -----------------------------------------------------------------------

    #[test]
    fn empty_image_still_produces_repo() {
        let image = Vec::new();
        let repo = ComposefsRepo::new(&image, &BTreeMap::new());
        // meta.json + image-as-object + images/ symlink
        assert!(repo.entries().contains_key("meta.json"));
        let hex = ImageDigest::of_image(&image).to_hex();
        assert!(repo.entries().contains_key(&format!("images/{hex}")));
        assert_ne!(hex, "0".repeat(128));
    }

    // -----------------------------------------------------------------------
    // Deployment id validation
    // -----------------------------------------------------------------------

    #[test]
    fn deployment_id_validation() {
        assert!(DeploymentId::from_hex("ab".repeat(64)).unwrap().is_valid());
        assert!(DeploymentId::from_hex("AB".repeat(64)).is_err());
        assert!(DeploymentId::from_hex("ab".repeat(63)).is_err());
        assert!(
            DeploymentId::from_hex("ab".repeat(64) + "a").is_err(),
            "long invalid"
        );
        assert!(DeploymentId::from_hex(String::new()).is_err());
    }

    // -----------------------------------------------------------------------
    // RepoEntry equality and cloning
    // -----------------------------------------------------------------------

    #[test]
    fn repo_entry_clone_eq() {
        let e = RepoEntry {
            kind: RepoEntryKind::File,
            mode: 0o644,
            content: RepoContent::File(b"hello".to_vec()),
        };
        assert_eq!(e.clone(), e);
        let d = RepoEntry {
            kind: RepoEntryKind::Directory,
            mode: 0o755,
            content: RepoContent::Directory,
        };
        assert_ne!(e, d);
    }
}
