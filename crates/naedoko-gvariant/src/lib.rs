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
//!
//! The round trip through `decode` and `encode` holds for every
//! value the corpus covers, with one recorded gap: a variant
//! wrapping a `Nothing` decodes, but `encode` rejects it with
//! [`EncodeError::TypeMismatch`], because a `Nothing` keeps no
//! element type to infer the child type from. GLib round-trips such
//! a value.
//!
//! This crate exposes an introspection surface for testing: [`Type`]
//! methods, [`Kind`], [`TypeError`], [`MAX_DEPTH`] and
//! [`Value::print`]. They are consumed by the crate's own
//! decoder, type and depth test suites. [`Kind`] and [`TypeError`]
//! also appear in public function signatures, which locks their
//! visibility regardless. The `pub` on these items is deliberate.

/// The maximum nesting depth of a GVariant type.
///
/// Each nesting level costs one or two characters in a type string, so
/// a hostile string can nest deeper than the stack can handle. The
/// parser returns [`TypeError::TooDeep`] when a type nests deeper than
/// this.
///
/// Introspection surface consumed by the crate's own depth test suite
/// alongside [`Type`] and [`Value::print`].
pub const MAX_DEPTH: usize = 128;

/// The maximum number of members in a single tuple or dictionary entry.
///
/// OSTree objects use at most eight members (the commit type
/// `(a{sv}aya(say)sstayay)` is the widest at 8), so 4096 is far above
/// any legitimate object while bounding the `Vec<Type>` allocation an
/// attacker can force with a width-wide type string such as
/// `"(y*500_000)"`. The parser rejects wider types with
/// [`TypeError::TooLarge`], a fuzz-facing bound that guarantees the
/// crate never allocates wildly.
pub(crate) const MAX_MEMBERS: usize = 4096;

/// The maximum length in bytes of a type string.
///
/// The variant payload embeds a second attacker-controlled type string
/// after the last `NUL`; without a length cap that string could be
/// arbitrarily large. 8192 keeps every real OSTree type (the longest
/// is 24 bytes) while rejecting hostile variant type strings before
/// the parser allocates. The bound leaves room for nesting beyond the
/// [`MAX_MEMBERS`] width limit.
pub(crate) const MAX_TYPE_LEN: usize = 8192;

/// The maximum number of elements an array or tuple decode may produce.
///
/// OSTree objects hold far fewer than 10_000 elements; 1_000_000 is
/// far above any legitimate object while bounding the `Vec<Value>`
/// allocation an attacker can force with a hostile framing table. The
/// decoder rejects larger counts with [`DecodeError::TooLarge`].
pub(crate) const MAX_ELEMENTS: usize = 1_000_000;

mod decode;
mod encode;
mod framing;
mod ty;
mod value;

pub use decode::{DecodeError, decode};
pub use encode::{EncodeError, encode};
pub use ty::{Kind, Type, TypeError};
pub use value::Value;
