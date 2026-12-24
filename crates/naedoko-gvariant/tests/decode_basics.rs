//! Tests for the GVariant decoder's basic kinds and fixed-size tuples.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{DecodeError, MAX_DEPTH, Type, Value, decode};

#[test]
fn decodes_scalars() {
    // "i" keeps the raw little-endian bytes.
    let ty = Type::parse("i").unwrap();
    assert_eq!(decode(&ty, &[1, 0, 0, 0]), Ok(Value::Int32([1, 0, 0, 0])));

    // "b": any nonzero byte is true.
    let ty = Type::parse("b").unwrap();
    assert_eq!(decode(&ty, &[0x01]), Ok(Value::Bool(true)));
    assert_eq!(decode(&ty, &[0xff]), Ok(Value::Bool(true)));
    assert_eq!(decode(&ty, &[0x00]), Ok(Value::Bool(false)));

    let ty = Type::parse("y").unwrap();
    assert_eq!(decode(&ty, &[0xab]), Ok(Value::Byte(0xab)));

    let ty = Type::parse("n").unwrap();
    assert_eq!(decode(&ty, &[0x34, 0x12]), Ok(Value::Int16([0x34, 0x12])));

    let ty = Type::parse("q").unwrap();
    assert_eq!(decode(&ty, &[0x78, 0x56]), Ok(Value::Uint16([0x78, 0x56])));

    // "h" is a 32-bit handle and lands in Int32 like "i".
    let ty = Type::parse("h").unwrap();
    assert_eq!(decode(&ty, &[9, 0, 0, 0]), Ok(Value::Int32([9, 0, 0, 0])));

    let ty = Type::parse("u").unwrap();
    assert_eq!(decode(&ty, &[1, 2, 3, 4]), Ok(Value::Uint32([1, 2, 3, 4])));

    // "x" and "t" keep 8 raw bytes.
    let ty = Type::parse("x").unwrap();
    assert_eq!(
        decode(&ty, &[1, 2, 3, 4, 5, 6, 7, 8]),
        Ok(Value::Int64([1, 2, 3, 4, 5, 6, 7, 8]))
    );
    let ty = Type::parse("t").unwrap();
    assert_eq!(
        decode(&ty, &[8, 7, 6, 5, 4, 3, 2, 1]),
        Ok(Value::Uint64([8, 7, 6, 5, 4, 3, 2, 1]))
    );

    // "d" round-trips through f64::to_bits, little-endian.
    let ty = Type::parse("d").unwrap();
    let v = -27.625_f64;
    assert_eq!(
        decode(&ty, &v.to_bits().to_le_bytes()),
        Ok(Value::Double(v))
    );

    // Every fixed-size basic type enforces its exact size.
    let fixed: &[(&str, usize)] = &[
        ("b", 1),
        ("y", 1),
        ("n", 2),
        ("q", 2),
        ("i", 4),
        ("u", 4),
        ("h", 4),
        ("x", 8),
        ("t", 8),
        ("d", 8),
    ];
    for &(s, size) in fixed {
        let ty = Type::parse(s).unwrap();
        let bytes = vec![0u8; size];
        assert!(decode(&ty, &bytes).is_ok(), "{s} decodes at its exact size");
        assert_eq!(decode(&ty, &bytes[..size - 1]), Err(DecodeError::Truncated));
        let mut long = bytes;
        long.push(0);
        assert_eq!(decode(&ty, &long), Err(DecodeError::SizeMismatch));
    }
}

#[test]
fn decodes_string() {
    let ty = Type::parse("s").unwrap();
    assert_eq!(decode(&ty, b"ab\0"), Ok(Value::Str("ab")));
    assert_eq!(decode(&ty, b"\0"), Ok(Value::Str("")));

    // "o" and "g" borrow like "s"; the decoder checks no grammar.
    let ty = Type::parse("o").unwrap();
    assert_eq!(decode(&ty, b"/o\0"), Ok(Value::ObjectPath("/o")));
    let ty = Type::parse("g").unwrap();
    assert_eq!(decode(&ty, b"as\0"), Ok(Value::Signature("as")));
}

#[test]
fn rejects_string_without_nul() {
    let ty = Type::parse("s").unwrap();
    assert_eq!(decode(&ty, b"ab"), Err(DecodeError::MissingNul));
    // Zero bytes hold no NUL either.
    assert_eq!(decode(&ty, b""), Err(DecodeError::MissingNul));
    // "o" and "g" share the rule.
    let ty = Type::parse("o").unwrap();
    assert_eq!(decode(&ty, b"/o"), Err(DecodeError::MissingNul));
    let ty = Type::parse("g").unwrap();
    assert_eq!(decode(&ty, b"as"), Err(DecodeError::MissingNul));
}

#[test]
fn rejects_invalid_utf8() {
    let ty = Type::parse("s").unwrap();
    assert_eq!(decode(&ty, &[0xff, 0x00]), Err(DecodeError::InvalidUtf8));
    // A broken multi-byte sequence in the middle also fails.
    assert_eq!(
        decode(&ty, &[b'a', 0xe0, 0x80, 0x00]),
        Err(DecodeError::InvalidUtf8)
    );
}

#[test]
fn decodes_fixed_tuple() {
    let ty = Type::parse("(ii)").unwrap();
    let bytes = [1, 0, 0, 0, 2, 0, 0, 0];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Tuple(vec![
            Value::Int32([1, 0, 0, 0]),
            Value::Int32([2, 0, 0, 0]),
        ]))
    );
    assert_eq!(decode(&ty, &bytes[..7]), Err(DecodeError::Truncated));
    assert_eq!(decode(&ty, &[0; 9]), Err(DecodeError::SizeMismatch));
}

#[test]
fn decodes_empty_tuple() {
    let ty = Type::parse("()").unwrap();
    // GLib serializes the empty tuple as one byte.
    assert_eq!(decode(&ty, &[0x00]), Ok(Value::Tuple(vec![])));
    assert_eq!(decode(&ty, &[]), Err(DecodeError::Truncated));
    assert_eq!(decode(&ty, &[0x00, 0x00]), Err(DecodeError::SizeMismatch));
}

#[test]
fn pads_member_alignment() {
    let ty = Type::parse("(ix)").unwrap();
    let mut bytes = [0u8; 16];
    // Bytes 4..8 are padding; their content must stay unread.
    bytes[4..8].fill(0xff);
    // The x bytes land at offset 8.
    bytes[8..16].copy_from_slice(&9u64.to_le_bytes());
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Tuple(vec![
            Value::Int32([0, 0, 0, 0]),
            Value::Int64(9u64.to_le_bytes()),
        ]))
    );
}

#[test]
fn rejects_truncated() {
    let ty = Type::parse("i").unwrap();
    assert_eq!(decode(&ty, &[1, 0, 0]), Err(DecodeError::Truncated));
    assert_eq!(decode(&ty, &[]), Err(DecodeError::Truncated));
}

#[test]
fn rejects_size_mismatch() {
    let ty = Type::parse("i").unwrap();
    assert_eq!(
        decode(&ty, &[1, 0, 0, 0, 0]),
        Err(DecodeError::SizeMismatch)
    );
}

#[test]
fn decode_depth_parity_128() {
    // A type nested as deep as the parser accepts decodes like the
    // Go decoder: the outermost value sits at depth 0 and the
    // innermost b at depth 128, within the MAX_DEPTH bound.
    // The parser rejects deeper nesting (see depth_cap_at_128 in
    // tests/type_parse.rs), so plain types cannot reach the decoder's
    // own depth check; variant payloads, which embed fresh type
    // strings whose nesting adds to the chain, can.
    let deep = format!("{}{}", "(b".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
    let ty = Type::parse(&deep).unwrap();
    let mut v = decode(&ty, &[0u8; MAX_DEPTH]).unwrap();
    let mut levels = 0;
    while let Value::Tuple(mut items) = v {
        assert!(matches!(items.first(), Some(Value::Bool(_))));
        v = items.pop().unwrap();
        levels += 1;
    }
    assert_eq!(levels, MAX_DEPTH);
    assert_eq!(v, Value::Bool(false));
}
