//! The GVariant type-string parser.
//!
//! GVariant, the serialization format of OSTree metadata, describes
//! every value with a type string such as `(a{sv}aya(say)sstayay)`.
//! [`Type::parse`] turns such a string into a [`Type`] that reports
//! the kind, the alignment, the fixed size and the element or member
//! types of the parsed type.

/// The maximum nesting depth of a GVariant type.
///
/// Each nesting level costs one or two characters in a type string, so
/// a hostile string can nest deeper than the stack can handle. The
/// parser returns [`TypeError::TooDeep`] when a type nests deeper than
/// this.
pub const MAX_DEPTH: usize = 128;

mod ty;

pub use ty::{Kind, Type, TypeError};
