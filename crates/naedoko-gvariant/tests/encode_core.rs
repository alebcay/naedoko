//! Encoder core tests: round-trip over corpus plus unit cases.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{EncodeError, Type, Value, decode, encode};
use std::path::PathBuf;

fn random_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/random")
}

#[test]
fn round_trip_full_corpus() {
    let mut passed = 0;
    let mut deferred = 0;
    let mut i = 0;
    loop {
        let type_path = random_dir().join(format!("random-{i}.type"));
        if !type_path.exists() {
            break;
        }
        let type_text = std::fs::read_to_string(&type_path).unwrap();
        let type_line = type_text.strip_suffix('\n').unwrap_or(&type_text);
        let ty = Type::parse(type_line).unwrap();
        let bytes = std::fs::read(random_dir().join(format!("random-{i}.gv"))).unwrap();
        let value = decode(&ty, &bytes).unwrap();
        match encode(&ty, &value) {
            Ok(encoded) => {
                let redecoded = decode(&ty, &encoded).unwrap();
                assert!(
                    values_equal(&value, &redecoded),
                    "round-trip mismatch for random-{i} type {type_line}: {value:?} vs {redecoded:?}"
                );
                passed += 1;
            }
            Err(e) => match e {
                EncodeError::TypeMismatch { .. } => deferred += 1,
                other => {
                    panic!("unexpected encode error for random-{i} type {type_line}: {other:?}")
                }
            },
        }
        i += 1;
    }
    assert_eq!(passed, 64, "expected 64 passed vectors");
    assert_eq!(deferred, 0, "expected 0 deferred vectors");
    assert_eq!(i, 64, "expected 64 total vectors");
    println!("round-trip corpus: passed={passed} deferred={deferred}");
}

#[test]
fn fixed_size_tuples() {
    let ty = Type::parse("(ii)").unwrap();
    let value = Value::Tuple(vec![Value::Int32([1, 0, 0, 0]), Value::Int32([2, 0, 0, 0])]);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, vec![1, 0, 0, 0, 2, 0, 0, 0]);
    let decoded = decode(&ty, &bytes).unwrap();
    assert_eq!(decoded, value);
}

#[test]
fn strings_nul_termination() {
    let ty = Type::parse("s").unwrap();
    let value = Value::Str("hello");
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"hello\0");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("o").unwrap();
    let value = Value::ObjectPath("/org/example");
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"/org/example\0");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn ay_raw_members() {
    let ty = Type::parse("ay").unwrap();
    let payload: Vec<u8> = (0..32).collect();
    let value = Value::Bytes(&payload);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, payload);
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn nested_tuples() {
    let ty = Type::parse("((ii)s)").unwrap();
    let inner = Value::Tuple(vec![Value::Int32([5, 0, 0, 0]), Value::Int32([6, 0, 0, 0])]);
    let value = Value::Tuple(vec![inner, Value::Str("hi")]);
    let bytes = encode(&ty, &value).unwrap();
    let decoded = decode(&ty, &bytes).unwrap();
    assert_eq!(decoded, value);
}

#[test]
fn empty_arrays_zero_bytes() {
    let ty = Type::parse("as").unwrap();
    let value = Value::Array {
        element: Type::parse("s").unwrap(),
        items: Vec::new(),
    };
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes.len(), 0);
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("ay").unwrap();
    let value = Value::Bytes(&[]);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes.len(), 0);
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("ai").unwrap();
    let value = Value::Array {
        element: Type::parse("i").unwrap(),
        items: Vec::new(),
    };
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes.len(), 0);
}

#[test]
fn offset_width_selection() {
    // 1-byte width: small tuple with one slot.
    let ty = Type::parse("(ss)").unwrap();
    let value = Value::Tuple(vec![Value::Str("a"), Value::Str("b")]);
    let bytes = encode(&ty, &value).unwrap();
    // body "a\0b\0" 4 bytes + 1 slot 1 byte =5 total <256 => width 1
    assert_eq!(bytes.len(), 5);
    assert_eq!(bytes[4], 2); // first string end 2

    // 2-byte width: build a tuple whose total needs 2 bytes.
    // Use (s) with large string >255 bytes to force width 2.
    let ty = Type::parse("(ss)").unwrap();
    let big = "x".repeat(200);
    let value = Value::Tuple(vec![Value::Str(&big), Value::Str("end")]);
    let _bytes = encode(&ty, &value).unwrap();
    // body = big+NUL (201) + "end\0" (4) =205 +1 slot =>206 <256 => still 1-byte
    // Need larger to cross 256: use 260 bytes string
    let huge = "x".repeat(260);
    let value = Value::Tuple(vec![Value::Str(&huge), Value::Str("end")]);
    let bytes = encode(&ty, &value).unwrap();
    // body 261+4=265 +1*2? total 267 -> width 2
    // Check width is 2 by length: total 265+2=267
    assert_eq!(bytes.len(), 267);
    // Last 2 bytes are LE 261
    let off = u16::from_le_bytes([bytes[265], bytes[266]]);
    assert_eq!(off, 261);

    // 4-byte width: huge tuple crossing 65536
    let ty = Type::parse("(ss)").unwrap();
    let huge2 = "x".repeat(70000);
    let value = Value::Tuple(vec![Value::Str(&huge2), Value::Str("end")]);
    let bytes = encode(&ty, &value).unwrap();
    // body 70001+4=70005 +4 =>70009
    assert_eq!(bytes.len(), 70009);
    let off = u32::from_le_bytes([bytes[70005], bytes[70006], bytes[70007], bytes[70008]]);
    assert_eq!(off, 70001);
}

#[test]
fn type_mismatch_and_successes() {
    let ty = Type::parse("u").unwrap();
    let value = Value::Str("not a u");
    let err = encode(&ty, &value).unwrap_err();
    match err {
        naedoko_gvariant::EncodeError::TypeMismatch { .. } => {}
        _ => panic!("expected TypeMismatch, got {err:?}"),
    }

    let ty = Type::parse("v").unwrap();
    let value = Value::Variant(Box::new(Value::Str("x")));
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"x\0\0s");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("{sv}").unwrap();
    let value = Value::DictEntry(
        Box::new(Value::Str("k")),
        Box::new(Value::Variant(Box::new(Value::Str("v")))),
    );
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("ms").unwrap();
    let value = Value::Maybe(Some(Box::new(Value::Str("hi"))));
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"hi\0\0");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);

    let ty = Type::parse("as").unwrap();
    let value = Value::Array {
        element: Type::parse("s").unwrap(),
        items: vec![Value::Str("a")],
    };
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"a\0\x02");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn variant_wrapping_nothing_round_trip_gap() {
    // GLib normal form: a variant wrapping a Nothing maybe. The child
    // bytes are empty, so the NUL doubles as the separator and the
    // type string "ms" follows it. The decoder accepts the value; the
    // encoder cannot re-encode it, because a Nothing carries no
    // element type to infer the child type from. GLib round-trips
    // this input; this gap is the one recorded round-trip divergence.
    let ty = Type::parse("v").unwrap();
    let value = decode(&ty, &[0x00, b'm', b's']).unwrap();
    assert_eq!(value, Value::Variant(Box::new(Value::Maybe(None))));
    assert_eq!(
        encode(&ty, &value),
        Err(EncodeError::TypeMismatch {
            expected: "variant child type".to_string(),
            found: "maybe".to_string(),
        })
    );
}

#[test]
fn type_mismatch_payloads_stay_pinned() {
    // The `expected` and `found` strings of a TypeMismatch are part of
    // the error contract; pin them so cleanup of the encode arms
    // cannot change a label.
    let ty = Type::parse("u").unwrap();
    assert_eq!(
        encode(&ty, &Value::Str("x")),
        Err(EncodeError::TypeMismatch {
            expected: "u".to_string(),
            found: "string".to_string(),
        })
    );
    let ty = Type::parse("(ii)").unwrap();
    assert_eq!(
        encode(&ty, &Value::Tuple(vec![Value::Byte(1)])),
        Err(EncodeError::TypeMismatch {
            expected: "(ii)".to_string(),
            found: "tuple with 1 members".to_string(),
        })
    );
    let ty = Type::parse("v").unwrap();
    assert_eq!(
        encode(&ty, &Value::Byte(1)),
        Err(EncodeError::TypeMismatch {
            expected: "v".to_string(),
            found: "byte".to_string(),
        })
    );
    let ty = Type::parse("ay").unwrap();
    assert_eq!(
        encode(&ty, &Value::Str("x")),
        Err(EncodeError::TypeMismatch {
            expected: "ay".to_string(),
            found: "string".to_string(),
        })
    );
}

#[test]
fn empty_tuple_one_byte() {
    let ty = Type::parse("()").unwrap();
    let value = Value::Tuple(vec![]);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, vec![0]);
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn fixed_array_ai() {
    let ty = Type::parse("ai").unwrap();
    let value = Value::Array {
        element: Type::parse("i").unwrap(),
        items: vec![
            Value::Int32([1, 0, 0, 0]),
            Value::Int32([2, 0, 0, 0]),
            Value::Int32([3, 0, 0, 0]),
        ],
    };
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, vec![1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn be_payload_passthrough() {
    // OSTree stores uid/gid/mode big-endian inside little-endian container.
    let ty = Type::parse("u").unwrap();
    let be_bytes = 0x12345678u32.to_be_bytes();
    let value = Value::Uint32(be_bytes);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, be_bytes.to_vec());
    // Decode should preserve raw bytes.
    let decoded = decode(&ty, &bytes).unwrap();
    assert_eq!(decoded.u32_be(), Some(0x12345678));

    let ty = Type::parse("t").unwrap();
    let be_bytes = 0x1122334455667788u64.to_be_bytes();
    let value = Value::Uint64(be_bytes);
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, be_bytes.to_vec());
    assert_eq!(
        decode(&ty, &bytes).unwrap().u64_be(),
        Some(0x1122334455667788)
    );
}

#[test]
fn signature_nul() {
    let ty = Type::parse("g").unwrap();
    let value = Value::Signature("as");
    let bytes = encode(&ty, &value).unwrap();
    assert_eq!(bytes, b"as\0");
    assert_eq!(decode(&ty, &bytes).unwrap(), value);
}

#[test]
fn limit_exceeded_elements() {
    let ty = Type::parse("ai").unwrap();
    let items = vec![Value::Int32([0, 0, 0, 0]); 1_000_001];
    let value = Value::Array {
        element: Type::parse("i").unwrap(),
        items,
    };
    let err = encode(&ty, &value).unwrap_err();
    match err {
        naedoko_gvariant::EncodeError::LimitExceeded { what } => assert_eq!(what, "elements"),
        _ => panic!("expected LimitExceeded, got {err:?}"),
    }
}

#[test]
fn depth_at_cap_succeeds() {
    let mut deep_ty_str = String::new();
    for _ in 0..128 {
        deep_ty_str.push('(');
    }
    deep_ty_str.push('y');
    for _ in 0..128 {
        deep_ty_str.push(')');
    }
    let ty = Type::parse(&deep_ty_str).unwrap();
    let mut value = Value::Byte(0x42);
    for _ in 0..128 {
        value = Value::Tuple(vec![value]);
    }
    let result = encode(&ty, &value);
    assert!(result.is_ok(), "depth 128 should be ok: {result:?}");
}

fn values_equal(a: &Value<'_>, b: &Value<'_>) -> bool {
    match (a, b) {
        (Value::Double(x), Value::Double(y)) => x.to_bits() == y.to_bits(),
        (Value::Tuple(a_items), Value::Tuple(b_items)) => {
            a_items.len() == b_items.len()
                && a_items
                    .iter()
                    .zip(b_items.iter())
                    .all(|(x, y)| values_equal(x, y))
        }
        (
            Value::Array {
                element: ea,
                items: ia,
            },
            Value::Array {
                element: eb,
                items: ib,
            },
        ) => {
            ea == eb
                && ia.len() == ib.len()
                && ia.iter().zip(ib.iter()).all(|(x, y)| values_equal(x, y))
        }
        (Value::DictEntry(ak, av), Value::DictEntry(bk, bv)) => {
            values_equal(ak, bk) && values_equal(av, bv)
        }
        (Value::Variant(a), Value::Variant(b)) => values_equal(a, b),
        (Value::Maybe(a), Value::Maybe(b)) => match (a, b) {
            (None, None) => true,
            (Some(x), Some(y)) => values_equal(x, y),
            _ => false,
        },
        _ => a == b,
    }
}
