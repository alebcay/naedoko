//! The GVariant decoder: `DecodeError` and `decode`.

use crate::MAX_DEPTH;
use crate::ty::{Kind, Type};
use crate::value::Value;
use thiserror::Error;

/// An error from decoding a GVariant value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// The buffer holds fewer bytes than the type needs.
    #[error("the buffer holds fewer bytes than the type needs")]
    Truncated,
    /// The buffer holds more bytes than the fixed-size type needs.
    #[error("the buffer holds more bytes than the fixed-size type needs")]
    SizeMismatch,
    /// A string, object path or signature ends without a NUL byte.
    #[error("the string ends without a NUL byte")]
    MissingNul,
    /// A string, object path or signature holds invalid UTF-8.
    #[error("the string holds invalid UTF-8")]
    InvalidUtf8,
    /// The value nests deeper than [`MAX_DEPTH`](crate::MAX_DEPTH) levels.
    #[error("the value nests deeper than {} levels", MAX_DEPTH)]
    TooDeep,
}

/// Decodes one GVariant value of type `ty` from `bytes`.
///
/// The returned [`Value`] borrows its strings from `bytes`. All reads
/// are bytewise, so `bytes` can start at any offset: OSTree packs its
/// objects unaligned.
///
/// This version decodes the basic kinds and tuples whose members all
/// have a fixed size. Maybe, array, dict entry and variant values,
/// and tuples with variable-size members, need framing rules this
/// decoder does not read; every buffer of those kinds fails with
/// [`DecodeError::Truncated`].
///
/// Two corners are tighter than the Go decoder in
/// `internal/ostree/gvariant.go` that this code mirrors: a string,
/// object path or signature must end in a NUL byte and hold valid
/// UTF-8, and the byte count of a fixed-size value must match its
/// type exactly.
///
/// A chain of nested values deeper than
/// [`MAX_DEPTH`](crate::MAX_DEPTH) fails with [`DecodeError::TooDeep`]
/// before the recursion can exhaust the stack. The outermost value
/// decodes at depth 0 and every nested value one level deeper, the
/// counting the Go decoder uses.
pub fn decode<'a>(ty: &Type, bytes: &'a [u8]) -> Result<Value<'a>, DecodeError> {
    decode_at(ty, bytes, 0)
}

/// Decodes the value at nesting level `depth`; the outermost value is
/// depth 0.
fn decode_at<'a>(ty: &Type, bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    if depth > MAX_DEPTH {
        return Err(DecodeError::TooDeep);
    }
    match ty.kind() {
        Kind::Basic => decode_basic(ty, bytes),
        Kind::Tuple => decode_tuple(ty, bytes, depth),
        // Maybe, array, dict entry and variant values need framing
        // rules this decoder does not read, so no buffer can satisfy
        // them. Failing keeps the result honest: the caller gets an
        // error instead of a guessed value.
        Kind::Maybe | Kind::Array | Kind::DictEntry | Kind::Variant => Err(DecodeError::Truncated),
    }
}

/// Decodes a value of one of the 13 basic kinds.
fn decode_basic<'a>(ty: &Type, bytes: &'a [u8]) -> Result<Value<'a>, DecodeError> {
    match ty.as_str() {
        "b" => {
            check_exact_size(bytes, 1)?;
            Ok(Value::Bool(bytes[0] != 0))
        }
        "y" => {
            check_exact_size(bytes, 1)?;
            Ok(Value::Byte(bytes[0]))
        }
        "n" => raw_bytes(bytes).map(Value::Int16),
        "q" => raw_bytes(bytes).map(Value::Uint16),
        "i" | "h" => raw_bytes(bytes).map(Value::Int32),
        "u" => raw_bytes(bytes).map(Value::Uint32),
        "x" => raw_bytes(bytes).map(Value::Int64),
        "t" => raw_bytes(bytes).map(Value::Uint64),
        "d" => raw_bytes(bytes)
            .map(|raw: [u8; 8]| Value::Double(f64::from_bits(u64::from_le_bytes(raw)))),
        "s" => decode_string(bytes).map(Value::Str),
        "o" => decode_string(bytes).map(Value::ObjectPath),
        "g" => decode_string(bytes).map(Value::Signature),
        // The parser builds every basic type from the characters
        // matched above, so no value reaches this arm. The error keeps
        // decode free of panics over every `Type` the parser emits.
        _ => Err(DecodeError::Truncated),
    }
}

/// Decodes a tuple.
///
/// A tuple whose members all have a fixed size lays them out in
/// order, each at the next multiple of its alignment; the padding
/// between members and at the tail stays unread. A tuple with
/// variable-size members reads its member bounds from a tail offset
/// table, a framing rule this decoder does not read.
fn decode_tuple<'a>(ty: &Type, bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    let Some(size) = ty.fixed_size() else {
        return Err(DecodeError::Truncated);
    };
    check_exact_size(bytes, size)?;
    let members = ty.members();
    let mut items = Vec::with_capacity(members.len());
    let mut offset: u64 = 0;
    for member in members {
        let align = member.alignment();
        let member_size = match member.fixed_size() {
            Some(s) => s,
            // A tuple reports a fixed size only when every member is
            // fixed-size, so this arm cannot run.
            None => return Err(DecodeError::Truncated),
        };
        offset = (offset + align - 1) & !(align - 1);
        let start = offset as usize;
        let end = (offset + member_size) as usize;
        items.push(decode_at(member, &bytes[start..end], depth + 1)?);
        offset += member_size;
    }
    Ok(Value::Tuple(items))
}

/// Decodes the payload of an `s`, `o` or `g` value: NUL-terminated
/// UTF-8.
///
/// The returned string excludes the NUL. The decoder checks no
/// grammar beyond the NUL and the UTF-8, like the Go decoder it
/// mirrors.
fn decode_string(bytes: &[u8]) -> Result<&str, DecodeError> {
    let Some((&last, payload)) = bytes.split_last() else {
        return Err(DecodeError::MissingNul);
    };
    if last != 0 {
        return Err(DecodeError::MissingNul);
    }
    str::from_utf8(payload).map_err(|_| DecodeError::InvalidUtf8)
}

/// Checks that `bytes` holds exactly `size` bytes.
///
/// Fewer bytes is [`DecodeError::Truncated`], more bytes is
/// [`DecodeError::SizeMismatch`].
fn check_exact_size(bytes: &[u8], size: u64) -> Result<(), DecodeError> {
    let len = bytes.len() as u64;
    if len < size {
        Err(DecodeError::Truncated)
    } else if len > size {
        Err(DecodeError::SizeMismatch)
    } else {
        Ok(())
    }
}

/// Checks the exact size, then copies the raw bytes of a fixed-size
/// basic value.
fn raw_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DecodeError> {
    check_exact_size(bytes, N as u64)?;
    let mut raw = [0u8; N];
    raw.copy_from_slice(bytes);
    Ok(raw)
}
