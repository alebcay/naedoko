//! Emitter input model and collection.
//!
//! This module owns the spec shape (`model`) through collection
//! (`collect`). Xattr encoding, layout and rendering are tasks 3-5.

pub mod collect;
pub mod layout;
pub mod model;
pub mod xattrs;

pub use collect::{CollectedKind, CollectedNode, SynthesizedXattr, collect};
pub use model::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec, WhiteoutSpec};
