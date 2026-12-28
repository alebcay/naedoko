//! Tests for the GVariant type-string parser.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use naedoko_gvariant::{Kind, MAX_DEPTH, Type, TypeError};

#[test]
fn parses_all_basic_types() {
    // Fixed-size basics: (type string, alignment, fixed size).
    let fixed: &[(&str, u64)] = &[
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
    for (s, size) in fixed {
        let ty = Type::parse(s).unwrap();
        assert_eq!(ty.as_str(), *s);
        assert_eq!(ty.kind(), Kind::Basic);
        assert_eq!(ty.alignment(), *size);
        assert_eq!(ty.fixed_size(), Some(*size));
        assert!(ty.element().is_none());
        assert!(ty.members().is_empty());
    }

    // String-like basics: alignment 1, no fixed size.
    for s in ["s", "o", "g"] {
        let ty = Type::parse(s).unwrap();
        assert_eq!(ty.as_str(), s);
        assert_eq!(ty.kind(), Kind::Basic);
        assert_eq!(ty.alignment(), 1);
        assert_eq!(ty.fixed_size(), None);
    }

    // The variant type.
    let ty = Type::parse("v").unwrap();
    assert_eq!(ty.kind(), Kind::Variant);
    assert_eq!(ty.alignment(), 8);
    assert_eq!(ty.fixed_size(), None);

    // The maybe form.
    let ty = Type::parse("ms").unwrap();
    assert_eq!(ty.kind(), Kind::Maybe);
    assert_eq!(ty.alignment(), 1);
    assert_eq!(ty.fixed_size(), None);
    assert_eq!(ty.element().unwrap().kind(), Kind::Basic);

    // The array form.
    let ty = Type::parse("ai").unwrap();
    assert_eq!(ty.kind(), Kind::Array);
    assert_eq!(ty.alignment(), 4);
    assert_eq!(ty.element().unwrap().as_str(), "i");

    // The tuple form.
    let ty = Type::parse("(ii)").unwrap();
    assert_eq!(ty.kind(), Kind::Tuple);
    assert_eq!(ty.members().len(), 2);

    // The dict entry form.
    let ty = Type::parse("{sv}").unwrap();
    assert_eq!(ty.kind(), Kind::DictEntry);
    assert_eq!(ty.members().len(), 2);
    assert_eq!(ty.members()[0].as_str(), "s");
    assert_eq!(ty.members()[1].as_str(), "v");
}

#[test]
fn parses_ostree_object_types() {
    // The dirmeta object type.
    let ty = Type::parse("(uuua(ayay))").unwrap();
    assert_eq!(ty.as_str(), "(uuua(ayay))");
    assert_eq!(ty.kind(), Kind::Tuple);
    assert_eq!(ty.members().len(), 4);
    for member in &ty.members()[0..3] {
        assert_eq!(member.as_str(), "u");
    }
    let xattrs = &ty.members()[3];
    assert_eq!(xattrs.as_str(), "a(ayay)");
    assert_eq!(xattrs.kind(), Kind::Array);
    let entry = xattrs.element().unwrap();
    assert_eq!(entry.kind(), Kind::Tuple);
    assert_eq!(entry.members().len(), 2);
    assert_eq!(entry.members()[0].as_str(), "ay");
    assert_eq!(entry.members()[1].as_str(), "ay");

    // The dirtree object type.
    let ty = Type::parse("(a(say)a(sayay))").unwrap();
    assert_eq!(ty.members().len(), 2);
    let files = &ty.members()[0];
    assert_eq!(files.as_str(), "a(say)");
    assert_eq!(files.kind(), Kind::Array);
    let file_entry = files.element().unwrap();
    assert_eq!(file_entry.kind(), Kind::Tuple);
    assert_eq!(file_entry.members().len(), 2);
    assert_eq!(file_entry.members()[0].as_str(), "s");
    assert_eq!(file_entry.members()[1].as_str(), "ay");
    let dirs = &ty.members()[1];
    assert_eq!(dirs.as_str(), "a(sayay)");
    let dir_entry = dirs.element().unwrap();
    assert_eq!(dir_entry.kind(), Kind::Tuple);
    assert_eq!(dir_entry.members().len(), 3);
    assert_eq!(dir_entry.members()[0].as_str(), "s");
    assert_eq!(dir_entry.members()[1].as_str(), "ay");
    assert_eq!(dir_entry.members()[2].as_str(), "ay");

    // The commit object type.
    let ty = Type::parse("(a{sv}aya(say)sstayay)").unwrap();
    assert_eq!(ty.members().len(), 8);
    let metadata = &ty.members()[0];
    assert_eq!(metadata.as_str(), "a{sv}");
    assert_eq!(metadata.kind(), Kind::Array);
    let entry = metadata.element().unwrap();
    assert_eq!(entry.kind(), Kind::DictEntry);
    assert_eq!(entry.members().len(), 2);
    assert_eq!(entry.members()[0].as_str(), "s");
    assert_eq!(entry.members()[1].kind(), Kind::Variant);
    assert_eq!(ty.members()[1].as_str(), "ay");
    assert_eq!(ty.members()[2].as_str(), "a(say)");
    assert_eq!(ty.members()[3].as_str(), "s");
    assert_eq!(ty.members()[4].as_str(), "s");
    assert_eq!(ty.members()[5].as_str(), "t");
    assert_eq!(ty.members()[6].as_str(), "ay");
    assert_eq!(ty.members()[7].as_str(), "ay");
}

#[test]
fn alignment_and_fixed_size() {
    let ty = Type::parse("b").unwrap();
    assert_eq!((ty.alignment(), ty.fixed_size()), (1, Some(1)));
    let ty = Type::parse("q").unwrap();
    assert_eq!((ty.alignment(), ty.fixed_size()), (2, Some(2)));
    let ty = Type::parse("t").unwrap();
    assert_eq!((ty.alignment(), ty.fixed_size()), (8, Some(8)));
    let ty = Type::parse("s").unwrap();
    assert_eq!(ty.alignment(), 1);
    assert_eq!(ty.fixed_size(), None);
    let ty = Type::parse("ai").unwrap();
    assert_eq!(ty.alignment(), 4);
    assert_eq!(ty.fixed_size(), None);
    let ty = Type::parse("(ii)").unwrap();
    assert_eq!(ty.alignment(), 4);
    assert_eq!(ty.fixed_size(), Some(8));
    let ty = Type::parse("()").unwrap();
    assert_eq!(ty.alignment(), 1);
    assert_eq!(ty.fixed_size(), Some(1));
}

#[test]
fn rejects_unterminated_tuple() {
    assert_eq!(Type::parse("(ii").unwrap_err(), TypeError::Unterminated);
    assert_eq!(Type::parse("(").unwrap_err(), TypeError::Unterminated);
    assert_eq!(Type::parse("(ii(").unwrap_err(), TypeError::Unterminated);
    // The same end-of-input error covers arrays and dict entries.
    assert_eq!(Type::parse("a").unwrap_err(), TypeError::Unterminated);
    assert_eq!(Type::parse("{sv").unwrap_err(), TypeError::Unterminated);
}

#[test]
fn rejects_trailing_input() {
    assert_eq!(Type::parse("sX").unwrap_err(), TypeError::Trailing);
    assert_eq!(Type::parse("ii").unwrap_err(), TypeError::Trailing);
}

#[test]
fn rejects_invalid_dict_key() {
    assert_eq!(Type::parse("{vy}").unwrap_err(), TypeError::BadDictKey('v'));
    assert_eq!(Type::parse("{ay}").unwrap_err(), TypeError::BadDictKey('a'));
    assert_eq!(Type::parse("{?i}").unwrap_err(), TypeError::BadDictKey('?'));
}

#[test]
fn rejects_dict_entry_value_edges() {
    // A `}` where the value member belongs reads as a bad type
    // character; a second member means no `}` followed the value;
    // end of input after the key is an unterminated entry.
    assert_eq!(Type::parse("{s}").unwrap_err(), TypeError::BadChar('}'));
    assert_eq!(Type::parse("{svs}").unwrap_err(), TypeError::Unterminated);
    assert_eq!(Type::parse("{s").unwrap_err(), TypeError::Unterminated);
}

#[test]
fn rejects_empty() {
    assert_eq!(Type::parse("").unwrap_err(), TypeError::Empty);
}

#[test]
fn depth_cap_at_128() {
    assert_eq!(MAX_DEPTH, 128);

    let ok = format!("{}i{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
    let ty = Type::parse(&ok).unwrap();
    assert_eq!(ty.as_str(), ok);
    let mut node = &ty;
    while node.kind() == Kind::Tuple {
        node = &node.members()[0];
    }
    assert_eq!(node.as_str(), "i");

    let too_deep = format!(
        "{}i{}",
        "(".repeat(MAX_DEPTH + 1),
        ")".repeat(MAX_DEPTH + 1)
    );
    assert_eq!(Type::parse(&too_deep).unwrap_err(), TypeError::TooDeep);

    // Deep arrays hit the cap long before the input runs out.
    let hostile = format!("{}i", "a".repeat(500));
    assert_eq!(Type::parse(&hostile).unwrap_err(), TypeError::TooDeep);
}

#[test]
fn rejects_wide_tuple_500k() {
    // A width-wide tuple with 500k members would allocate a huge
    // Vec<Type> without the MAX_MEMBERS bound; it must error, not
    // OOM.
    let hostile = format!("({})", "y".repeat(500_000));
    assert_eq!(Type::parse(&hostile).unwrap_err(), TypeError::TooLarge);
}

#[test]
fn rejects_wide_tuple_over_4096() {
    let hostile = format!("({})", "y".repeat(4097));
    assert_eq!(Type::parse(&hostile).unwrap_err(), TypeError::TooLarge);
    // Exactly at the limit still parses.
    let ok = format!("({})", "y".repeat(4096));
    assert!(Type::parse(&ok).is_ok());
}

#[test]
fn rejects_indefinite_star() {
    assert_eq!(Type::parse("*").unwrap_err(), TypeError::BadChar('*'));
    // '?' is only rejected as a dict key; it never appears as a
    // bare type because the grammar has no indefinite wildcard.
    assert_eq!(Type::parse("{?i}").unwrap_err(), TypeError::BadDictKey('?'));
}

#[test]
fn rejects_too_long_type_string() {
    // MAX_TYPE_LEN is 8192; a string longer than that must error
    // even if its members count is within MAX_MEMBERS.
    let hostile = "a".repeat(8193) + "y";
    assert_eq!(Type::parse(&hostile).unwrap_err(), TypeError::TooLarge);
}
