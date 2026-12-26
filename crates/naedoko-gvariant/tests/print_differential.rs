//! Differential-tests Value::print against g_variant_print output committed from GLib.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{Type, Value, decode};
use std::path::PathBuf;

/// Returns the committed testdata/random directory of this crate.
fn random_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/random")
}

/// Reads one fixture triple for `random-<i>` and returns the type, the
/// serialised bytes and the committed print line.
fn load_fixture(i: usize) -> (Type, Vec<u8>, String) {
    let dir = random_dir();
    let stem = dir.join(format!("random-{i}"));
    let type_text = std::fs::read_to_string(stem.with_extension("type"))
        .unwrap_or_else(|e| panic!("read random-{i}.type: {e}"));
    // Both text fixtures hold one LF-terminated line, the form the
    // generator writes and .gitattributes pins. Reading exactly that
    // keeps a line-ending-broken checkout failing at this file's own
    // parse instead of silently passing a trimmed read.
    let type_line = type_text.strip_suffix('\n').unwrap_or(&type_text);
    let ty = Type::parse(type_line)
        .unwrap_or_else(|e| panic!("parse random-{i}.type {type_text:?}: {e:?}"));
    let bytes = std::fs::read(stem.with_extension("gv"))
        .unwrap_or_else(|e| panic!("read random-{i}.gv: {e}"));
    let print_text = std::fs::read_to_string(stem.with_extension("print"))
        .unwrap_or_else(|e| panic!("read random-{i}.print: {e}"));
    let line = print_text.strip_suffix('\n').unwrap_or(&print_text);
    (ty, bytes, line.to_string())
}

#[test]
fn random_trees_print_like_glib() {
    // The generator (tests/fixtures/gen_golden.c --random 64 1) built
    // each tree with GLib and committed g_variant_print's own output
    // as the oracle.
    let mut checked = 0;
    for i in 0.. {
        if !random_dir().join(format!("random-{i}.type")).exists() {
            break;
        }
        let (ty, bytes, expected) = load_fixture(i);
        let value = decode(&ty, &bytes).unwrap_or_else(|e| panic!("decode random-{i}: {e:?}"));
        assert_eq!(value.print(), expected, "random-{i} must print like GLib");
        checked += 1;
    }
    assert!(
        checked >= 64,
        "the corpus must hold the 64 committed trees, found {checked}"
    );
}

#[test]
fn print_branches_the_random_corpus_misses() {
    // Values built by hand, each with the g_variant_print output of
    // GLib 2.90.3 (the generator host) as the expectation. They pin
    // the branches the seed-1 corpus does not reach: bytestring escape
    // forms, the signed zero, the annotated empty containers, and the
    // maybe chains.
    let cases: Vec<(Value<'_>, &str)> = vec![
        // A single quote in the payload switches to double quotes.
        (Value::Bytes(b"it's\0"), "b\"it's\""),
        // The bytestring escaper has no \a case: 0x07 is octal.
        (Value::Bytes(b"x\x07y\0"), "b'x\\007y'"),
        (Value::Bytes(b"a\tb\rc\0"), "b'a\\tb\\rc'"),
        (Value::Bytes(b"\x08\x0c\x0b\0"), "b'\\b\\f\\v'"),
        (Value::Double(-0.0), "-0.0"),
        // Empty containers nested in a variant print with their type.
        (
            Value::Variant(Box::new(Value::Array {
                element: Type::parse("{sv}").unwrap(),
                items: Vec::new(),
            })),
            "<@a{sv} {}>",
        ),
        (Value::Variant(Box::new(Value::Bytes(&[]))), "<@ay []>"),
        // A Just maybe under a variant prints with its reconstructed
        // type string and unwrapped.
        (
            Value::Variant(Box::new(Value::Maybe(Some(Box::new(Value::Str("x")))))),
            "<@ms 'x'>",
        ),
        // Maybe chains: a Nothing inside prints one just per level
        // above it; a fully just chain prints its endpoint.
        (
            Value::Maybe(Some(Box::new(Value::Maybe(None)))),
            "just nothing",
        ),
        (
            Value::Maybe(Some(Box::new(Value::Maybe(Some(Box::new(Value::Int32(
                [4, 0, 0, 0],
            ))))))),
            "4",
        ),
        (Value::Maybe(None), "nothing"),
        // Tuples: one member keeps a trailing comma, zero members
        // print the unit tuple.
        (Value::Tuple(vec![Value::Str("single")]), "('single',)"),
        (Value::Tuple(Vec::new()), "()"),
        // A dict entry outside an array prints with a comma.
        (
            Value::DictEntry(
                Box::new(Value::Str("k")),
                Box::new(Value::Variant(Box::new(Value::Int32([1, 0, 0, 0])))),
            ),
            "{'k', <1>}",
        ),
        // Object paths and signatures print single-quoted, annotated
        // only under a variant.
        (Value::ObjectPath("/org/example"), "'/org/example'"),
        (Value::Signature("a{sv}"), "'a{sv}'"),
        (
            Value::Variant(Box::new(Value::ObjectPath("/org/example"))),
            "<objectpath '/org/example'>",
        ),
        (
            Value::Variant(Box::new(Value::Signature("ii"))),
            "<signature 'ii'>",
        ),
        (Value::Variant(Box::new(Value::Str("deep"))), "<'deep'>"),
        // The string alphabet of the corpus holds no control
        // characters; the string escaper, unlike the bytestring
        // escaper, does give 0x07 an \a case.
        (Value::Str("a\u{7}x"), "'a\\ax'"),
        (Value::Str("a\u{1}b"), "'a\\u0001b'"),
        (Value::Str("line\nbreak"), "'line\\nbreak'"),
        (Value::Str("d\u{7f}el"), "'d\\u007fel'"),
    ];
    for (value, expected) in cases {
        assert_eq!(value.print(), expected, "printing {value:?}");
    }
}

#[test]
fn print_format_char_is_raw() {
    // GLib escapes format characters such as U+2066, but this port
    // checks only control characters and prints format chars raw.
    // Pin the current output as a permanent divergence.
    let v = Value::Str("a\u{2066}b");
    assert_eq!(v.print(), "'a\u{2066}b'");
    // Surrogate and unassigned classes are not constructible as Rust
    // char, but control is covered above.
}
