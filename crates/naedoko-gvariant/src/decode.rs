//! The GVariant decoder: `DecodeError` and `decode`.

use crate::framing::{read_offset, read_slot, table_start, takes_tail_slot, width_for_total};
use crate::ty::{Kind, Type, TypeError, align_up};
use crate::value::Value;
use crate::{MAX_DEPTH, MAX_ELEMENTS, MAX_MEMBERS, MAX_TYPE_LEN};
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
    #[error("the string, object path or signature ends without a NUL byte")]
    MissingNul,
    /// A string, object path or signature holds invalid UTF-8.
    #[error("the string, object path or signature holds invalid UTF-8")]
    InvalidUtf8,
    /// The value nests deeper than [`MAX_DEPTH`](crate::MAX_DEPTH) levels.
    #[error("the value nests deeper than {} levels", MAX_DEPTH)]
    TooDeep,
    /// A maybe value holds neither Nothing nor a whole Just: the bytes
    /// are not 0, a fixed-size element's exact size, or a
    /// variable-size element's bytes plus one NUL.
    #[error("the maybe value holds an invalid number of bytes")]
    InvalidMaybe,
    /// The bytes do not frame a value of the type: an offset points
    /// outside the buffer, an offset table is not a normal table, or
    /// a variant carries no type string after a NUL.
    ///
    /// Non-UTF-8 variant type strings also map here (internal anchor:
    /// variant-utf8-is-framing).
    #[error("the bytes do not frame a value of the type")]
    BadFraming,
    /// The value would need more than [`MAX_ELEMENTS`](crate::MAX_ELEMENTS) elements.
    ///
    /// The bound is fuzz-facing: hostile framing can claim millions of
    /// elements; 1_000_000 is far above any legitimate OSTree object
    /// while guaranteeing the decoder never allocates wildly on
    /// attacker-controlled input.
    #[error("the value is too large")]
    TooLarge,
}

/// Decodes one GVariant value of type `ty` from `bytes`.
///
/// The returned [`Value`] borrows its strings and byte arrays from
/// `bytes`. All reads are bytewise, so `bytes` can start at any
/// offset: OSTree packs its objects unaligned.
///
/// A value nested deeper than [`MAX_DEPTH`](crate::MAX_DEPTH) fails
/// with [`DecodeError::TooDeep`] before the recursion can exhaust
/// the stack. The outermost value decodes at depth 0 and every
/// nested value one level deeper, the counting the Go decoder uses.
///
/// The decoder is tighter than the Go decoder in
/// `internal/ostree/gvariant.go` that this code mirrors:
///
/// - a string, object path or signature must end in a NUL byte and
///   hold valid UTF-8;
/// - a fixed-size value must hold exactly its type's size;
/// - framing the Go decoder tolerates by returning an empty value
///   fails with [`DecodeError::BadFraming`] instead: a partial
///   fixed-array remainder, an offset that points past the buffer, a
///   table that is not a normal table, and a variant with no NUL
///   before its type string.
///
/// Input in the normal form, everything GLib serializes, decodes
/// correctly. The one divergence on normal-form input is a Go bug,
/// not a choice here: an array of variable-size elements may hold
/// zero-length elements, such as an empty `ay` or a Nothing `m`,
/// and the Go decoder replaces each with a bogus empty array
/// instead of decoding it.
pub fn decode<'a>(ty: &Type, bytes: &'a [u8]) -> Result<Value<'a>, DecodeError> {
    decode_at(ty, bytes, 0)
}

/// Rejects element counts that would allocate wildly on hostile framing.
///
/// The bound fires before `Vec::with_capacity` so hostile sizes never
/// allocate; see `MAX_ELEMENTS`.
fn ensure_not_too_large(count: usize) -> Result<(), DecodeError> {
    if count > MAX_ELEMENTS {
        return Err(DecodeError::TooLarge);
    }
    Ok(())
}

/// Decodes the value at nesting level `depth`; the outermost value is
/// depth 0.
fn decode_at<'a>(ty: &Type, bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    if depth > MAX_DEPTH {
        return Err(DecodeError::TooDeep);
    }
    match ty.kind() {
        Kind::Basic => decode_basic(ty, bytes),
        Kind::Tuple => decode_tuple_members(ty, bytes, depth).map(Value::Tuple),
        Kind::DictEntry => decode_dict_entry(ty, bytes, depth),
        Kind::Array => decode_array(ty, bytes, depth),
        Kind::Maybe => decode_maybe(ty, bytes, depth),
        Kind::Variant => decode_variant(bytes, depth),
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
        // matched above, so no value reaches this arm. No bytes frame
        // a value of a type the parser never builds.
        _ => Err(DecodeError::BadFraming),
    }
}

/// Decodes the members of a tuple or dictionary entry and returns
/// them in order.
///
/// A tuple whose members all have a fixed size lays them out in
/// order, each at the next multiple of its alignment, and the buffer
/// must hold exactly the tuple's size. Every other tuple reads its
/// member bounds from a tail offset table.
fn decode_tuple_members<'a>(
    ty: &Type,
    bytes: &'a [u8],
    depth: usize,
) -> Result<Vec<Value<'a>>, DecodeError> {
    let members = ty.members();
    ensure_not_too_large(members.len())?;
    if let Some((layout, total)) = crate::ty::fixed_member_layout(members, ty.alignment()) {
        check_exact_size(bytes, total)?;
        let mut items = Vec::with_capacity(members.len());
        for (field, member) in layout.iter().zip(members) {
            let start = field.offset as usize;
            let end = start
                .checked_add(field.size as usize)
                .ok_or(DecodeError::BadFraming)?;
            // The layout ends at the tuple's total size, which the
            // exact-size check just matched to the buffer.
            let Some(member_bytes) = bytes.get(start..end) else {
                return Err(DecodeError::BadFraming);
            };
            items.push(decode_at(member, member_bytes, depth + 1)?);
        }
        return Ok(items);
    }
    decode_table_tuple(ty, bytes, depth)
}

/// Decodes a tuple or dictionary entry with at least one
/// variable-size member.
///
/// The tail holds one offset slot for every variable-size member
/// except the last, in reverse order: the slot for the k-th
/// variable member's end sits before the slot for the (k-1)-th, and
/// the last variable member ends where the table begins. The
/// `(a, b, c)` constants of each member fold its alignment and the
/// fixed members before it into the slot arithmetic, the walk in
/// `tuple_generate_table` of GLib's `gvarianttypeinfo.c`: the member
/// starts at `(slot + a) & b | c`.
fn member_bounds(
    member: &Type,
    info: &MemberInfo,
    is_last: bool,
    bytes: &[u8],
    size: usize,
    os: usize,
    head_end: usize,
) -> Result<(u64, u64), DecodeError> {
    let mut start: u64 = 0;
    if info.nvar > 0 {
        start = read_slot(bytes, size, os, info.nvar)?;
    }
    // Wrapping math mirrors Go's uint64 decoder; the parser caps
    // type width far below the u64 edge, so no real OSTree type
    // wraps — this keeps Go parity on absurd types.
    start = start.wrapping_add(info.a) & info.b | info.c;
    let end: u64 = if is_last {
        head_end as u64
    } else if let Some(fixed) = member.fixed_size() {
        start.wrapping_add(fixed)
    } else {
        read_slot(bytes, size, os, info.nvar + 1)?
    };
    // An empty member (end == start) is valid: an empty string or
    // array still frames.
    if end < start || end > head_end as u64 {
        return Err(DecodeError::BadFraming);
    }
    Ok((start, end))
}

fn decode_table_tuple<'a>(
    ty: &Type,
    bytes: &'a [u8],
    depth: usize,
) -> Result<Vec<Value<'a>>, DecodeError> {
    let members = ty.members();
    ensure_not_too_large(members.len())?;
    let size = bytes.len();
    let os = width_for_total(size);
    let infos = member_infos(members);

    // One tail slot for every variable-size member that is not the
    // last member.
    let nslots = members
        .iter()
        .enumerate()
        .filter(|(i, m)| takes_tail_slot(m, i + 1 == members.len()))
        .count();
    // A zero-byte value stores no offsets; any variable member would
    // need a slot, so reject cleanly rather than synthesising bounds
    // from the (a,b,c) constants.
    if size == 0 && nslots > 0 {
        return Err(DecodeError::BadFraming);
    }
    // The table cannot claim more slots than the buffer holds.
    let head_end = table_start(size, os, nslots)?;

    let mut items = Vec::with_capacity(members.len());
    for (idx, (member, info)) in members.iter().zip(&infos).enumerate() {
        let is_last = idx + 1 == members.len();
        let (start, end) = member_bounds(member, info, is_last, bytes, size, os, head_end)?;
        let Some(member_bytes) = bytes.get(start as usize..end as usize) else {
            return Err(DecodeError::BadFraming);
        };
        items.push(decode_at(member, member_bytes, depth + 1)?);
    }
    Ok(items)
}

/// Decodes a dictionary entry: the key and the value framed like the
/// two-member tuple it is.
fn decode_dict_entry<'a>(
    ty: &Type,
    bytes: &'a [u8],
    depth: usize,
) -> Result<Value<'a>, DecodeError> {
    let mut items = decode_tuple_members(ty, bytes, depth)?.into_iter();
    // The parser builds every dictionary entry with exactly two
    // members, so the tuple machinery returns the key, then the
    // value, then nothing.
    let (Some(key), Some(value), None) = (items.next(), items.next(), items.next()) else {
        return Err(DecodeError::BadFraming);
    };
    Ok(Value::DictEntry(Box::new(key), Box::new(value)))
}

/// Decodes an array value.
///
/// Fixed-size elements sit back to back, a whole number of them.
/// Variable-size elements sit in order with their end offsets in a
/// table at the tail, in forward order, so the last table entry
/// holds the size of the element region.
fn decode_array<'a>(ty: &Type, bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    // The parser always pairs an array type with its element type.
    let elem = ty.element().ok_or(DecodeError::BadFraming)?;

    // 'ay' borrows the input instead of decoding a Vec of Byte.
    if elem.as_str() == "y" {
        return Ok(Value::Bytes(bytes));
    }

    if let Some(elem_size) = elem.fixed_size() {
        let len = bytes.len() as u64;
        // A partial element at the end is framing the Go decoder
        // tolerates as an empty array; this decoder rejects it.
        if !len.is_multiple_of(elem_size) {
            return Err(DecodeError::BadFraming);
        }
        let n = (len / elem_size) as usize;
        ensure_not_too_large(n)?;
        let mut items = Vec::with_capacity(n);
        let mut offset: u64 = 0;
        for _ in 0..n {
            let start = offset as usize;
            let next = offset
                .checked_add(elem_size)
                .ok_or(DecodeError::BadFraming)?;
            let end = next as usize;
            let Some(element_bytes) = bytes.get(start..end) else {
                return Err(DecodeError::BadFraming);
            };
            items.push(decode_at(elem, element_bytes, depth + 1)?);
            offset = next;
        }
        return Ok(Value::Array {
            element: elem.clone(),
            items,
        });
    }

    // Variable-size elements.
    if bytes.is_empty() {
        return Ok(Value::Array {
            element: elem.clone(),
            items: Vec::new(),
        });
    }
    let size = bytes.len();
    let os = width_for_total(size);
    // A zero-byte variable array is empty (handled above), so size>0
    // guarantees os>0 and size>=os; the slot read maps the theoretical
    // underflow to BadFraming.
    let last_end = read_slot(bytes, size, os, 1)?;
    if last_end > size as u64 {
        // The Go decoder returns an empty array here; this decoder
        // rejects the offset.
        return Err(DecodeError::BadFraming);
    }
    let last_end = last_end as usize;
    let table_size = size.checked_sub(last_end).ok_or(DecodeError::BadFraming)?;
    if !table_size.is_multiple_of(os) {
        // The table does not hold a whole number of offsets.
        return Err(DecodeError::BadFraming);
    }
    let n_offsets = table_size / os;
    ensure_not_too_large(n_offsets)?;
    let align = elem.alignment();
    let mut items = Vec::with_capacity(n_offsets);
    let mut start: u64 = 0;
    for i in 0..n_offsets {
        let pos = last_end
            .checked_add(i * os)
            .ok_or(DecodeError::BadFraming)?;
        let end = read_offset(bytes, pos, os)?;
        // Each element runs from the aligned start to its end offset,
        // and every end stays inside the element region. A
        // zero-length element (end == start) is normal form: an empty
        // 'ay' or a Nothing 'm' serializes to no bytes.
        if end < start || end > last_end as u64 {
            return Err(DecodeError::BadFraming);
        }
        let Some(element_bytes) = bytes.get(start as usize..end as usize) else {
            return Err(DecodeError::BadFraming);
        };
        items.push(decode_at(elem, element_bytes, depth + 1)?);
        start = align_up(end, align).ok_or(DecodeError::BadFraming)?;
    }
    Ok(Value::Array {
        element: elem.clone(),
        items,
    })
}

/// Decodes a maybe value.
///
/// Nothing is 0 bytes. Just is the element's exact bytes when the
/// element has a fixed size, or the element's bytes plus one NUL
/// when it varies.
fn decode_maybe<'a>(ty: &Type, bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    // The parser always pairs a maybe type with its element type.
    let elem = ty.element().ok_or(DecodeError::BadFraming)?;
    if bytes.is_empty() {
        return Ok(Value::Maybe(None));
    }
    if let Some(elem_size) = elem.fixed_size() {
        if bytes.len() as u64 != elem_size {
            return Err(DecodeError::InvalidMaybe);
        }
        let child = decode_at(elem, bytes, depth + 1)?;
        return Ok(Value::Maybe(Some(Box::new(child))));
    }
    // A Just of a variable-size element ends with one NUL after the
    // child bytes.
    let last = bytes[bytes.len() - 1];
    if last != 0 {
        return Err(DecodeError::InvalidMaybe);
    }
    let child = decode_at(elem, &bytes[..bytes.len() - 1], depth + 1)?;
    Ok(Value::Maybe(Some(Box::new(child))))
}

/// Decodes a variant value: the child bytes, one NUL, then the
/// child's type string.
fn decode_variant<'a>(bytes: &'a [u8], depth: usize) -> Result<Value<'a>, DecodeError> {
    // The type string holds no NUL, so the last NUL is always the
    // separator and the type string is the suffix after it.
    let Some(sep) = bytes.iter().rposition(|&b| b == 0) else {
        // No NUL: the bytes carry no type string. The Go decoder
        // returns an empty tuple here; this decoder rejects.
        return Err(DecodeError::BadFraming);
    };
    let type_start = sep.checked_add(1).ok_or(DecodeError::BadFraming)?;
    // Non-UTF-8 variant type strings map to BadFraming (anchor:
    // variant-utf8-is-framing) to keep a single framing bucket; the
    // caller cannot distinguish this from a missing NUL.
    let type_string = str::from_utf8(&bytes[type_start..]).map_err(|_| DecodeError::BadFraming)?;
    if type_string.len() > MAX_TYPE_LEN {
        return Err(DecodeError::TooLarge);
    }
    let child_bytes = &bytes[..sep];
    let child_ty = Type::parse_at_depth(type_string, depth + 1).map_err(|e| match e {
        TypeError::TooDeep => DecodeError::TooDeep,
        TypeError::TooLarge => DecodeError::TooLarge,
        _ => DecodeError::BadFraming,
    })?;
    let child = decode_at(&child_ty, child_bytes, depth + 1)?;
    Ok(Value::Variant(Box::new(child)))
}

/// The tail-table constants for one tuple member.
struct MemberInfo {
    /// How many variable-size members come before this member. When
    /// the count is not 0, the member's start offset sits in tail
    /// slot `nvar`, and, when the member is variable-size and not
    /// the last, its end offset sits in slot `nvar + 1`. A member
    /// with no variable member before it reads no slot: the
    /// constants alone give its start.
    nvar: usize,
    /// The constant added to the slot value before the mask.
    a: u64,
    /// The alignment mask applied after the addition.
    b: u64,
    /// The bits set after the mask.
    c: u64,
}

/// Computes the tail-table constants for every member of a tuple.
///
/// The walk mirrors `tuple_generate_table` and `tuple_table_append`
/// of GLib's `gvarianttypeinfo.c`. The constants stay far below the
/// `u64` edge for every type the parser can build; the wrapping
/// arithmetic matches the Go decoder's `uint64` math on absurd
/// types.
fn member_infos(members: &[Type]) -> Vec<MemberInfo> {
    // Wrapping arithmetic mirrors Go's uint64 decoder; the parser's
    // MAX_MEMBERS (4096) cap keeps running offsets far below u64::MAX,
    // so wrapping is unreachable on any type the parser builds.
    debug_assert!(members.len() <= MAX_MEMBERS);
    let mut nvar = 0;
    let mut a: u64 = 0;
    let mut b: u64 = 0;
    let mut c: u64 = 0;
    let mut infos = Vec::with_capacity(members.len());
    for member in members {
        // d masks the member's alignment; e is its fixed size, None
        // when it varies.
        let d = if member.alignment() > 1 {
            member.alignment() - 1
        } else {
            0
        };
        let e = member.fixed_size();

        if d <= b {
            c = c.wrapping_add(c.wrapping_neg() & d);
        } else {
            a = a.wrapping_add(c.wrapping_add(c.wrapping_neg() & b));
            b = d;
            c = 0;
        }
        a = a.wrapping_add(!b & c);
        c &= b;
        infos.push(MemberInfo {
            nvar,
            a: a.wrapping_add(b),
            b: !b,
            c,
        });

        // A variable member starts a new run at the next tail slot;
        // a fixed one just grows the current run.
        match e {
            None => {
                nvar += 1;
                a = 0;
                b = 0;
                c = 0;
            }
            Some(size) => c = c.wrapping_add(size),
        }
    }
    infos
}

/// Returns the payload before the final byte of a NUL-terminated
/// value, or `None` when the buffer is empty or does not end in NUL.
///
/// The string decoder accepts a payload that holds more NUL bytes;
/// the bytestring printer requires the final NUL to be the only one,
/// so it filters on top of this rule.
pub(crate) fn nul_payload(bytes: &[u8]) -> Option<&[u8]> {
    match bytes.split_last() {
        Some((&0, payload)) => Some(payload),
        _ => None,
    }
}

/// Decodes the payload of an `s`, `o` or `g` value: NUL-terminated
/// UTF-8.
///
/// The returned string excludes the NUL. The decoder checks no
/// grammar beyond the NUL and the UTF-8, like the Go decoder it
/// mirrors.
fn decode_string(bytes: &[u8]) -> Result<&str, DecodeError> {
    let payload = nul_payload(bytes).ok_or(DecodeError::MissingNul)?;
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn member_infos_pinned() {
        // The (a, b, c) constants of the reverse-order tail table, as
        // GLib's tuple_generate_table computes them: a member starts at
        // (slot + a) & b | c. The four tuples cover a run of same-size
        // strings, mixed alignments and a fixed tail.
        type Constants = (usize, u64, u64, u64);
        let expected: &[(&str, &[Constants])] = &[
            ("(sss)", &[(0, 0, !0, 0), (1, 0, !0, 0), (2, 0, !0, 0)]),
            (
                "(syus)",
                &[
                    (0, 0, !0, 0),
                    (1, 0, !0, 0),
                    // The u and the final s align to 4: mask !3.
                    (1, 4, !3, 0),
                    (1, 8, !3, 0),
                ],
            ),
            (
                "(siy)",
                // The i and the y align to 4: mask !3.
                &[(0, 0, !0, 0), (1, 3, !3, 0), (1, 7, !3, 0)],
            ),
            ("(ssy)", &[(0, 0, !0, 0), (1, 0, !0, 0), (2, 0, !0, 0)]),
        ];
        for (type_str, want) in expected {
            let ty = Type::parse(type_str).unwrap();
            let infos = member_infos(ty.members());
            let got: Vec<(usize, u64, u64, u64)> =
                infos.iter().map(|i| (i.nvar, i.a, i.b, i.c)).collect();
            assert_eq!(&got, want, "constants for {type_str}");
        }
    }
}
