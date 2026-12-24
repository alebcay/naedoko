//! The decoded GVariant value: `Value`.

/// A decoded GVariant value.
///
/// The integer variants keep the raw wire bytes so callers can apply
/// either byte order: GVariant stores little-endian integers, OSTree
/// metadata stores big-endian ones. [`Value::Double`] holds a ready
/// [`f64`] because doubles are little-endian in both formats. The
/// string variants borrow the decoded input and exclude the
/// terminating NUL.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    /// A `b` value: true when the serialized byte is nonzero.
    Bool(bool),
    /// A `y` value.
    Byte(u8),
    /// An `n` value, raw bytes.
    Int16([u8; 2]),
    /// A `q` value, raw bytes.
    Uint16([u8; 2]),
    /// An `i` or `h` value, raw bytes.
    Int32([u8; 4]),
    /// A `u` value, raw bytes.
    Uint32([u8; 4]),
    /// An `x` value, raw bytes.
    Int64([u8; 8]),
    /// A `t` value, raw bytes.
    Uint64([u8; 8]),
    /// A `d` value, read as a little-endian `f64`.
    Double(f64),
    /// An `s` value, without the terminating NUL.
    Str(&'a str),
    /// An `o` value, without the terminating NUL.
    ObjectPath(&'a str),
    /// A `g` value, without the terminating NUL.
    Signature(&'a str),
    /// The members of a tuple, in order.
    Tuple(Vec<Value<'a>>),
}
