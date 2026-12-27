//! Seed manifest loader for machine identity.
//!
//! A manifest holds one or more machines; each machine holds an optional
//! machine ID and file stanzas. The booted-machine path of a stanza picks
//! the tree destination: `/var/...` lands in the stateroot var, `/etc/...`
//! lands in the deployment etc.

#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

mod manifest;
mod policy;

pub use manifest::{FileStanza, Machine, Manifest, SeedError};
pub use policy::Policy;
