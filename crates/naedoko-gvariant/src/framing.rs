//! The offset-table framing shared by the decoder and the encoder.
//!
//! GVariant stores the bounds of variable-size members in tail offset
//! tables. The width of one offset is the smallest of 1, 2, 4, 8
//! bytes that fits the container's own size: the decoder reads that
//! width from the size of the buffer it holds, the encoder computes it
//! from the body it has written plus the table it will append. Tuple
//! tables sit at the tail in reverse member order and array tables in
//! forward order; both record a member's end before the alignment
//! padding that follows it.

use crate::decode::DecodeError;
use crate::ty::Type;

/// Reports whether a value of `total` bytes fits offset storage of
/// `width` bytes. Both width functions read this one threshold table.
fn fits(total: usize, width: usize) -> bool {
    match width {
        1 => total <= u8::MAX as usize,
        2 => total <= u16::MAX as usize,
        4 => total <= u32::MAX as usize,
        8 => true,
        _ => false,
    }
}

/// Returns the width in bytes of the offsets a value of `total` bytes
/// stores in its tail table.
///
/// GVariant picks the smallest width that can hold the value's own
/// size. A zero-byte value stores no offsets.
pub(crate) fn width_for_total(total: usize) -> usize {
    if total == 0 {
        0
    } else if fits(total, 1) {
        1
    } else if fits(total, 2) {
        2
    } else if fits(total, 4) {
        4
    } else {
        8
    }
}

/// Returns the offset width for a body of `body_len` bytes followed by
/// a table of `n_slots` offsets.
///
/// The total depends on the width, so the walk tries each width in
/// turn and keeps the smallest that fits, the same threshold table
/// `width_for_total` reads from a finished total. Width 8 exists for
/// symmetry with the decoder and is unreachable below 4 GiB (the Go
/// anchor stops at 4).
pub(crate) fn width_for_body(body_len: usize, n_slots: usize) -> usize {
    for width in [1, 2, 4] {
        let Some(table) = n_slots.checked_mul(width) else {
            continue;
        };
        let Some(total) = body_len.checked_add(table) else {
            continue;
        };
        if fits(total, width) {
            return width;
        }
    }
    8
}

/// Returns the position where tail slot `slot` begins, where slot 1 is
/// the last `width` bytes of the buffer, slot 2 the `width` bytes
/// before them, and so on. Slot 0 names no field: it is the empty
/// position at the very end of the buffer.
///
/// Returns [`DecodeError::BadFraming`] when the slot does not fit,
/// which is the Go decoder's check that the table cannot claim more
/// slots than the buffer holds.
fn slot_pos(size: usize, width: usize, slot: usize) -> Result<usize, DecodeError> {
    let before_end = width.checked_mul(slot).ok_or(DecodeError::BadFraming)?;
    size.checked_sub(before_end).ok_or(DecodeError::BadFraming)
}

/// Returns the position where a tail table of `n_slots` slots begins:
/// the end of the last member the table does not bound.
pub(crate) fn table_start(size: usize, width: usize, n_slots: usize) -> Result<usize, DecodeError> {
    slot_pos(size, width, n_slots)
}

/// Reads a little-endian offset `width` bytes wide at `pos`.
///
/// Returns [`DecodeError::BadFraming`] when the full width does not
/// sit inside the buffer.
pub(crate) fn read_offset(bytes: &[u8], pos: usize, width: usize) -> Result<u64, DecodeError> {
    let end = pos.checked_add(width).ok_or(DecodeError::BadFraming)?;
    let Some(field) = bytes.get(pos..end) else {
        return Err(DecodeError::BadFraming);
    };
    // The width comes from the width functions, so it is 0, 1, 2, 4
    // or 8.
    let mut raw = [0u8; 8];
    raw[..width].copy_from_slice(field);
    Ok(u64::from_le_bytes(raw))
}

/// Reads tail slot `slot`: the reverse-order table primitive of
/// tuples, where slot `k` holds the end of the k-th variable member.
pub(crate) fn read_slot(
    bytes: &[u8],
    size: usize,
    width: usize,
    slot: usize,
) -> Result<u64, DecodeError> {
    let pos = slot_pos(size, width, slot)?;
    read_offset(bytes, pos, width)
}

/// Appends one little-endian offset `width` bytes wide, the write-side
/// counterpart of [`read_offset`].
pub(crate) fn write_slot(buf: &mut Vec<u8>, value: u64, width: usize) {
    match width {
        1 => buf.push(value as u8),
        2 => buf.extend_from_slice(&(value as u16).to_le_bytes()),
        4 => buf.extend_from_slice(&(value as u32).to_le_bytes()),
        8 => buf.extend_from_slice(&value.to_le_bytes()),
        _ => unreachable!("offset width must be 1,2,4,8"),
    }
}

/// Reports whether a tuple member takes a tail slot: a variable-size
/// member that is not the last member. The last variable member ends
/// where the table begins, so it needs no slot of its own, and a
/// fixed-size member never does.
pub(crate) fn takes_tail_slot(member: &Type, is_last: bool) -> bool {
    member.fixed_size().is_none() && !is_last
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn width_table_pinned() {
        // GVariant picks the smallest offset width that can hold the
        // value's own size. Both width functions read the same
        // thresholds: 255/256, 65535/65536 and the 4 GiB edge.
        assert_eq!(width_for_total(0), 0);
        assert_eq!(width_for_total(1), 1);
        assert_eq!(width_for_total(255), 1);
        assert_eq!(width_for_total(256), 2);
        assert_eq!(width_for_total(65535), 2);
        assert_eq!(width_for_total(65536), 4);
        assert_eq!(width_for_total(0xffff_ffff), 4);
        assert_eq!(width_for_total(0x1_0000_0000), 8);

        assert_eq!(width_for_body(0, 0), 1);
        assert_eq!(width_for_body(254, 1), 1);
        assert_eq!(width_for_body(255, 1), 2);
        assert_eq!(width_for_body(65533, 1), 2);
        assert_eq!(width_for_body(65534, 1), 4);
        assert_eq!(width_for_body(250, 5), 1);
        assert_eq!(width_for_body(251, 5), 2);
        // Width 8 only fits a total past 4 GiB, which no real object
        // reaches; the Go anchor stops at width 4.
        assert_eq!(width_for_body(0xffff_fffb, 1), 4);
        assert_eq!(width_for_body(0xffff_fffc, 1), 8);
    }

    #[test]
    fn read_slot_walks_back_from_the_end() {
        // A 10-byte buffer with 2-byte offsets: slot 1 reads the last
        // two bytes, slot 2 the two before them. A table that claims
        // more slots than the buffer holds is BadFraming, the Go
        // decoder's table bound. Slot 0 is the empty position at the
        // very end, so reading it finds no bytes.
        let mut bytes = vec![0u8; 10];
        bytes[8] = 5;
        assert_eq!(read_slot(&bytes, 10, 2, 1), Ok(5));
        assert_eq!(read_slot(&bytes, 10, 2, 2), Ok(0));
        assert_eq!(read_slot(&bytes, 10, 2, 5), Ok(0));
        assert_eq!(read_slot(&bytes, 10, 2, 6), Err(DecodeError::BadFraming));
        assert_eq!(read_slot(&bytes, 10, 2, 0), Err(DecodeError::BadFraming));
    }
}
