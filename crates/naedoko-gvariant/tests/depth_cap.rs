//! Tests for the depth cap on caller-built values: `encode` returns
//! [`naedoko_gvariant::EncodeError::DepthCapExceeded`] and `print`
//! stops at a marker instead of recursing without a bound.
//!
//! Wire data cannot build a value deeper than the cap: the decoder
//! stops at [`naedoko_gvariant::MAX_DEPTH`] levels. Only a caller can
//! nest deeper, by building the value iteratively, so these tests do
//! the same.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{EncodeError, Type, Value, decode, encode};

/// Builds a tuple nested `levels` deep around one byte.
fn deep_tuple(levels: usize) -> Value<'static> {
    let mut value = Value::Byte(0x42);
    for _ in 0..levels {
        value = Value::Tuple(vec![value]);
    }
    value
}

#[test]
fn deep_variant_encode_hits_the_cap() {
    // A variant is the only public path past the parser's own depth
    // cap, because the encoder infers the child type from the value.
    // A 50,000-deep child must return the cap error, not abort the
    // process by driving the type inference past the stack.
    let ty = Type::parse("v").unwrap();
    let value = Value::Variant(Box::new(deep_tuple(50_000)));
    assert_eq!(encode(&ty, &value), Err(EncodeError::DepthCapExceeded));
    // Dropping a value this deep recurses past the stack as well;
    // the test only needs the value for the encode call above.
    std::mem::forget(value);
}

#[test]
fn two_hundred_deep_variant_encode_hits_the_cap() {
    // 200 levels: past the cap, shallow enough to drop safely.
    let ty = Type::parse("v").unwrap();
    let value = Value::Variant(Box::new(deep_tuple(200)));
    assert_eq!(encode(&ty, &value), Err(EncodeError::DepthCapExceeded));
}

#[test]
fn deep_variant_within_the_cap_encodes() {
    // 100 levels nest within the cap and must still encode and
    // round-trip; the cap rejects only values past it.
    let ty = Type::parse("v").unwrap();
    let value = Value::Variant(Box::new(deep_tuple(100)));
    let bytes = encode(&ty, &value).unwrap();
    let redecoded = decode(&ty, &bytes).unwrap();
    // One variant level wraps the 100 tuple levels around the byte.
    let mut cur = &redecoded;
    let mut levels = 0;
    while let Some(inner) = match cur {
        Value::Variant(inner) => Some(&**inner),
        Value::Tuple(items) => items.first(),
        _ => None,
    } {
        cur = inner;
        levels += 1;
    }
    assert_eq!(levels, 101);
    assert_eq!(cur, &Value::Byte(0x42));
}

#[test]
fn deep_print_stops_at_the_marker() {
    let value = deep_tuple(50_000);
    let printed = value.print();
    assert!(printed.contains("<max-depth>"), "{printed}");
    // The marker replaces everything past the cap, so the output
    // stays bounded instead of growing one open per level.
    assert!(printed.len() < 500);
    std::mem::forget(value);
}

#[test]
fn print_marker_starts_past_the_cap() {
    // 128 tuple levels put the innermost byte at depth 128, the
    // deepest level the cap allows; 129 levels put it past the cap.
    let within = deep_tuple(128);
    let printed = within.print();
    assert!(!printed.contains("<max-depth>"), "{printed}");
    assert!(printed.contains("0x42"), "{printed}");

    let past = deep_tuple(129);
    let printed = past.print();
    assert!(printed.contains("<max-depth>"), "{printed}");
    assert!(!printed.contains("0x42"), "{printed}");
}

#[test]
fn deep_maybe_chain_print_stops_at_the_marker() {
    // A chain of justs walks iteratively, but the endpoint still
    // prints through the capped recursion.
    let mut value = Value::Str("x");
    for _ in 0..50_000 {
        value = Value::Maybe(Some(Box::new(value)));
    }
    let printed = value.print();
    assert!(printed.contains("<max-depth>"), "{printed}");
    assert!(printed.len() < 500);
    std::mem::forget(value);
}
