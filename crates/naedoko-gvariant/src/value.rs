//! The decoded GVariant value: `Value`.

use crate::ty::Type;

/// A decoded GVariant value.
///
/// The integer variants keep the raw wire bytes so callers can apply
/// either byte order: GVariant stores little-endian integers, OSTree
/// metadata stores big-endian ones. [`Value::Double`] holds a ready
/// [`f64`] because doubles are little-endian in both formats. The
/// string variants and [`Value::Bytes`] borrow the decoded input; the
/// strings exclude the terminating NUL.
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
    /// The bytes of an `ay` value, borrowed from the decoded input.
    Bytes(&'a [u8]),
    /// An `a` value.
    Array {
        /// The element type.
        element: Type,
        /// The elements, in order.
        items: Vec<Value<'a>>,
    },
    /// A `{...}` value: the key and the value, in order.
    DictEntry(Box<Value<'a>>, Box<Value<'a>>),
    /// A `v` value: the wrapped child value.
    Variant(Box<Value<'a>>),
    /// An `m` value: `None` is Nothing, `Some` holds the Just value.
    Maybe(Option<Box<Value<'a>>>),
}

impl Value<'_> {
    /// Reads a `u` value's raw bytes as a little-endian `u32`.
    ///
    /// GVariant stores its own integers in little-endian byte order.
    /// Returns `None` for every variant other than [`Value::Uint32`],
    /// including the [`Value::Int32`] that an `i` or `h` value
    /// decodes to.
    pub fn u32_le(&self) -> Option<u32> {
        match self {
            Value::Uint32(raw) => Some(u32::from_le_bytes(*raw)),
            _ => None,
        }
    }

    /// Reads a `u` value's raw bytes as a big-endian `u32`.
    ///
    /// OSTree stores the uid, gid and mode fields of dirmeta objects
    /// in big-endian byte order. Returns `None` for every variant
    /// other than [`Value::Uint32`], including the [`Value::Int32`]
    /// that an `i` or `h` value decodes to.
    pub fn u32_be(&self) -> Option<u32> {
        match self {
            Value::Uint32(raw) => Some(u32::from_be_bytes(*raw)),
            _ => None,
        }
    }

    /// Reads a `t` value's raw bytes as a little-endian `u64`.
    ///
    /// Returns `None` for every variant other than [`Value::Uint64`],
    /// including the [`Value::Int64`] that an `x` value decodes to.
    pub fn u64_le(&self) -> Option<u64> {
        match self {
            Value::Uint64(raw) => Some(u64::from_le_bytes(*raw)),
            _ => None,
        }
    }

    /// Reads a `t` value's raw bytes as a big-endian `u64`.
    ///
    /// OSTree stores commit timestamps in big-endian byte order.
    /// Returns `None` for every variant other than [`Value::Uint64`],
    /// including the [`Value::Int64`] that an `x` value decodes to.
    pub fn u64_be(&self) -> Option<u64> {
        match self {
            Value::Uint64(raw) => Some(u64::from_be_bytes(*raw)),
            _ => None,
        }
    }
}
