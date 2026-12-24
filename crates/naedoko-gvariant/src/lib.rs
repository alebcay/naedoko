//! The GVariant type-string parser and value decoder.
//!
//! GVariant, the serialization format of OSTree metadata, describes
//! every value with a type string such as `(a{sv}aya(say)sstayay)`.
//! [`Type::parse`] turns such a string into a [`Type`] that reports
//! the kind, the alignment, the fixed size and the element or member
//! types of the parsed type. [`decode`] turns the serialized bytes of
//! a value into a [`Value`] that borrows its strings from the input.
//!
//! Decoding is tighter than the Go decoder in
//! `internal/ostree/gvariant.go` that this code mirrors:
//!
//! - a string, object path or signature must end in a NUL byte and
//!   hold valid UTF-8;
//! - a fixed-size value must hold exactly its type's size;
//! - framing the Go decoder tolerates by returning an empty value
//!   fails with [`DecodeError::BadFraming`] instead: a partial
//!   fixed-array remainder, an offset that points past the buffer, a
//!   table that is not a normal table, and a variant with no NUL
//!   before its type string.
//!
//! Input in the normal form, everything GLib serializes, decodes
//! correctly. The one divergence on normal-form input is a Go bug,
//! not a choice here: an array of variable-size elements may hold
//! zero-length elements, such as an empty `ay` or a Nothing `m`,
//! and the Go decoder replaces each with a bogus empty array
//! instead of decoding it.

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
