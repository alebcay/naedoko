//! Seed manifest loader for machine identity.
//!
//! A manifest holds one or more machines; each machine holds an optional
//! machine ID and file stanzas. The booted-machine path of a stanza picks
//! the tree destination: `/var/...` lands in the stateroot var, `/etc/...`
//! lands in the deployment etc.
//! Divergence from Go: Go carries raw bytes, Rust fails loudly on invalid UTF-8
//! at strict parse boundaries.
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::sync::LazyLock;

use regex::Regex;

// Workspace-internal edge for M7: seed's substitution uses the sibling
// crate's matcher semantics. The dependency is kept for the single
// implementation invariant; the logic is duplicated here because the
// sibling's apply_subs is private and the representations differ.
#[allow(unused_imports)]
use naedoko_selinux as _;

/// Stateroot var directory inside the image.
///
/// ostree mounts it at `/var` at boot, so a stanza path `/var/x` lands
/// at `STATEROOT_VAR` plus `/x` on the built tree.
pub(crate) const STATEROOT_VAR: &str = "/ostree/deploy/default/var";

/// SELinux type charset: ASCII letters, digits and underscore.
///
/// Shared by the manifest label validation and the xattr type check;
/// the same pattern is the anchor's `labelRe`.
pub(crate) static SELINUX_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    {
        Regex::new(r"^[A-Za-z0-9_]+$").unwrap()
    }
});

mod inject;
mod label;
mod manifest;
mod policy;

// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::ancestors_of;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::booted_to_tree;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::etc_is_transient;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::generate_machine_id;
pub use inject::inject_machine_id_karg;
pub use inject::seed;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::selinux_xattr;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use inject::tree_has_file_contexts;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use label::resolve_label;
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use label::selinux_type_from_xattr;
pub use manifest::{FileStanza, Machine, Manifest, SeedError};
// demoted re-exports retained for internal use; unused after demotion but kept for documentation
#[allow(unused_imports)]
pub(crate) use policy::Policy;
pub use policy::load_policy;
