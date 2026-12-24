//! Tests for the GVariant decoder's composite kinds: arrays, dict entries, variants, maybes and tuples with variable-size members.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{DecodeError, Type, Value, decode};

#[test]
fn decodes_string_array() {
    // GLib's own test vector: three strings, ends 4, 8 and 11 in a
    // forward tail table.
    let ty = Type::parse("as").unwrap();
    let bytes = [
        0x66, 0x6f, 0x6f, 0x00, 0x62, 0x61, 0x72, 0x00, 0x73, 0x65, 0x00, 0x04, 0x08, 0x0b,
    ];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Array {
            element: Type::parse("s").unwrap(),
            items: vec![Value::Str("foo"), Value::Str("bar"), Value::Str("se")],
        })
    );
}

#[test]
fn decodes_tuple_with_variable_members() {
    // The tuple table sits at the tail in reverse order: the end of
    // the second string (6) first, then the end of the first (3).
    let ty = Type::parse("(sss)").unwrap();
    let bytes = [
        0x61, 0x62, 0x00, 0x63, 0x64, 0x00, 0x65, 0x66, 0x00, 0x06, 0x03,
    ];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Tuple(vec![
            Value::Str("ab"),
            Value::Str("cd"),
            Value::Str("ef"),
        ]))
    );
}

#[test]
fn decodes_syus() {
    // The three 00 bytes after aa are the alignment padding before
    // the four-byte u; the tail byte 04 is the end of the string.
    let ty = Type::parse("(syus)").unwrap();
    let bytes = [
        0x73, 0x74, 0x72, 0x00, 0xaa, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x74, 0x68, 0x65,
        0x65, 0x6e, 0x64, 0x00, 0x04,
    ];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Tuple(vec![
            Value::Str("str"),
            Value::Byte(0xaa),
            Value::Uint32([0x01, 0x01, 0x01, 0x01]),
            Value::Str("theend"),
        ]))
    );
}

#[test]
fn decodes_bytestring_array() {
    let ty = Type::parse("ay").unwrap();
    let bytes: Vec<u8> = (0..32).collect();
    // 'ay' borrows the input instead of building a Vec of Byte.
    match decode(&ty, &bytes) {
        Ok(Value::Bytes(b)) => {
            assert_eq!(b, bytes.as_slice());
            assert!(std::ptr::eq(b.as_ptr(), bytes.as_ptr()));
        }
        _ => panic!("ay must decode to Bytes"),
    }
}

#[test]
fn decodes_empty_arrays() {
    let ty = Type::parse("as").unwrap();
    assert_eq!(
        decode(&ty, &[]),
        Ok(Value::Array {
            element: Type::parse("s").unwrap(),
            items: Vec::new(),
        })
    );
    let ty = Type::parse("ay").unwrap();
    assert_eq!(decode(&ty, &[]), Ok(Value::Bytes(&[])));
}

#[test]
fn decodes_dict_entry_array() {
    // One entry: "k" to Str("x"). The byte 02 is the entry's own
    // table, the end of the key; the byte 0d is the array's table,
    // the end of the entry.
    let ty = Type::parse("a{sv}").unwrap();
    let bytes = [
        0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x73, 0x02, 0x0d,
    ];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Array {
            element: Type::parse("{sv}").unwrap(),
            items: vec![Value::DictEntry(
                Box::new(Value::Str("k")),
                Box::new(Value::Variant(Box::new(Value::Str("x")))),
            )],
        })
    );
}

#[test]
fn decodes_variant() {
    // The child bytes, one NUL, then the type string "s".
    let ty = Type::parse("v").unwrap();
    let bytes = [0x61, 0x62, 0x00, 0x00, 0x73];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Variant(Box::new(Value::Str("ab"))))
    );
}

#[test]
fn decodes_maybe_fixed() {
    let ty = Type::parse("mi").unwrap();
    // Just holds exactly the element's four bytes.
    assert_eq!(
        decode(&ty, &[0x01, 0x00, 0x00, 0x00]),
        Ok(Value::Maybe(Some(Box::new(Value::Int32([
            0x01, 0x00, 0x00, 0x00
        ])))))
    );
    // Nothing holds zero bytes.
    assert_eq!(decode(&ty, &[]), Ok(Value::Maybe(None)));
}

#[test]
fn decodes_maybe_variable() {
    // Just: the child string plus the maybe's trailing NUL.
    let ty = Type::parse("ms").unwrap();
    assert_eq!(
        decode(&ty, &[0x61, 0x62, 0x00, 0x00]),
        Ok(Value::Maybe(Some(Box::new(Value::Str("ab")))))
    );
}

#[test]
fn decodes_empty_elements_in_array() {
    // GLib serializes the array [[], "ab"] to these bytes and reports
    // them as normal form: the first element is zero bytes long, so
    // the first table entry is 0. The Go decoder misdecodes the empty
    // element as a bogus empty array.
    let ty = Type::parse("aay").unwrap();
    let bytes = [0x61, 0x62, 0x00, 0x02];
    assert_eq!(
        decode(&ty, &bytes),
        Ok(Value::Array {
            element: Type::parse("ay").unwrap(),
            items: vec![Value::Bytes(&[]), Value::Bytes(&[0x61, 0x62])],
        })
    );
}

#[test]
fn decodes_nothing_maybe_in_array() {
    // GLib serializes the array [Nothing] to one zero byte and
    // reports it as normal form: the single element is zero bytes
    // long and the table holds its end, 0.
    let ty = Type::parse("ams").unwrap();
    assert_eq!(
        decode(&ty, &[0x00]),
        Ok(Value::Array {
            element: Type::parse("ms").unwrap(),
            items: vec![Value::Maybe(None)],
        })
    );
}

#[test]
fn rejects_partial_fixed_array() {
    // Two bytes are not a whole number of four-byte elements. The
    // Go decoder returns an empty array; this decoder rejects.
    let ty = Type::parse("ai").unwrap();
    assert_eq!(decode(&ty, &[0x01, 0x00]), Err(DecodeError::BadFraming));
}

#[test]
fn rejects_offset_past_end() {
    let ty = Type::parse("as").unwrap();
    // The table start read from the tail points past the buffer.
    assert_eq!(
        decode(&ty, &[0x66, 0x6f, 0x6f, 0x00, 0xff]),
        Err(DecodeError::BadFraming)
    );
    // The first stored offset points past the end of the body.
    assert_eq!(
        decode(&ty, &[0x66, 0x6f, 0x6f, 0x00, 0x08, 0x04]),
        Err(DecodeError::BadFraming)
    );
}

#[test]
fn rejects_non_normal_table() {
    // 257 bytes make the offset width two bytes; a body of 200
    // leaves 57 table bytes, not a multiple of two.
    let ty = Type::parse("as").unwrap();
    let mut bytes = Vec::new();
    for _ in 0..100 {
        bytes.extend_from_slice(b"a\0");
    }
    bytes.resize(255, 0x00);
    bytes.extend_from_slice(&200u16.to_le_bytes());
    assert_eq!(bytes.len(), 257);
    assert_eq!(decode(&ty, &bytes), Err(DecodeError::BadFraming));
}

#[test]
fn rejects_bad_maybe_size() {
    // A fixed-element maybe holds 0 or exactly the element's size.
    let ty = Type::parse("mi").unwrap();
    assert_eq!(decode(&ty, &[0x01, 0x00]), Err(DecodeError::InvalidMaybe));
    // A variable-element maybe ends in the NUL after its child.
    let ty = Type::parse("ms").unwrap();
    assert_eq!(decode(&ty, &[0x61, 0x62]), Err(DecodeError::InvalidMaybe));
}

#[test]
fn unaligned_buffer_decode() {
    // The same (sss) vector as above, starting one byte into a
    // larger buffer: no offset in the input is aligned.
    let ty = Type::parse("(sss)").unwrap();
    let payload = [
        0x61, 0x62, 0x00, 0x63, 0x64, 0x00, 0x65, 0x66, 0x00, 0x06, 0x03,
    ];
    let mut buf = vec![0xff; payload.len() + 1];
    buf[1..].copy_from_slice(&payload);
    assert_eq!(
        decode(&ty, &buf[1..]),
        Ok(Value::Tuple(vec![
            Value::Str("ab"),
            Value::Str("cd"),
            Value::Str("ef"),
        ]))
    );
}

#[test]
fn decode_depth_cap_through_variants() {
    // Each "\0v" wraps one more variant level around the innermost
    // value, and every embedded type string parses fresh and
    // shallow, so only the decoder's own depth counting can stop
    // the chain.
    let ty = Type::parse("v").unwrap();
    let innermost = [0x61, 0x62, 0x00, 0x00, 0x73]; // v holding "ab"

    // 128 levels: the innermost value decodes at depth 128, the
    // deepest level the cap allows.
    let mut chain = innermost.to_vec();
    for _ in 0..127 {
        chain.push(0x00);
        chain.push(b'v');
    }
    let mut v = decode(&ty, &chain).unwrap();
    let mut levels = 0;
    while let Value::Variant(inner) = v {
        v = *inner;
        levels += 1;
    }
    assert_eq!(levels, 128);
    assert_eq!(v, Value::Str("ab"));

    // chain_130: two more levels pass the cap.
    let mut deep = chain;
    for _ in 0..2 {
        deep.push(0x00);
        deep.push(b'v');
    }
    assert_eq!(decode(&ty, &deep), Err(DecodeError::TooDeep));
}
