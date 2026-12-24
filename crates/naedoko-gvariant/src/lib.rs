//! The GVariant type-string parser and value decoder.
//!
//! GVariant, the serialization format of OSTree metadata, describes
//! every value with a type string such as `(a{sv}aya(say)sstayay)`.
//! [`Type::parse`] turns such a string into a [`Type`] that reports
//! the kind, the alignment, the fixed size and the element or member
//! types of the parsed type. [`decode`] turns the serialized bytes of
//! a value into a [`Value`] that borrows its strings from the input.
//!
//! Decoding tightens two corners of the Go decoder in
//! `internal/ostree/gvariant.go`: a string, object path or signature
//! must end in a NUL byte and hold valid UTF-8, and malformed input
//! fails with a [`DecodeError`] instead of being tolerated.

/// The maximum nesting depth of a GVariant type.
///
/// Each nesting level costs one or two characters in a type string, so
/// a hostile string can nest deeper than the stack can handle. The
/// parser returns [`TypeError::TooDeep`] when a type nests deeper than
/// this.
pub const MAX_DEPTH: usize = 128;

mod decode;
mod ty;
mod value;

pub use decode::{DecodeError, decode};
pub use ty::{Kind, Type, TypeError};
pub use value::Value;
