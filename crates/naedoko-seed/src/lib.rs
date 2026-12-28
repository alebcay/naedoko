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

/// Stateroot var directory inside the image.
///
/// ostree mounts it at `/var` at boot, so a stanza path `/var/x` lands
/// at `STATEROOT_VAR` plus `/x` on the built tree.
pub const STATEROOT_VAR: &str = "/ostree/deploy/default/var";

mod inject;
mod label;
mod manifest;
mod policy;

pub use inject::{
    ancestors_of, booted_to_tree, etc_is_transient, generate_machine_id, inject_machine_id_karg,
    seed, selinux_xattr, tree_has_file_contexts,
};
pub use label::{resolve_label, selinux_type_from_xattr};
pub use manifest::{FileStanza, Machine, Manifest, SeedError};
pub use policy::{Policy, load_policy};
