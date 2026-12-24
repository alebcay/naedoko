//! GLib's own test vectors: the serialiser table, and the normal-checking offset cases.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// Byte data transcribed verbatim from GLib:
//
// The serialiser test-case table comes from glib/tests/gvariant-serialiser.c
// of GLib's gvariant development branch. The file never shipped in a GLib
// release: the February 2010 merge into glib master replaced it with the
// random-instance serialiser tests. The table's last state is commit
// 7c0ace0acde2031bd5acd53a2b91c3a3a974b923 (2010-01-13), which changed only
// the expected markup; the file was created in
// b77c1dfe85b1e418c6d5cc3477d8c99a041b0445 (2009-10-31). Both commits are
// archived at
// https://mail.gnome.org/archives/commits-list/2009-October/msg08382.html and
// https://mail.gnome.org/archives/commits-list/2010-January/msg04106.html.
//
// The corrupt-offset vectors come from the test_normal_checking_* functions
// of glib/tests/gvariant.c at tag glib-2-90:
// https://raw.githubusercontent.com/GNOME/glib/glib-2-90/glib/tests/gvariant.c
//
// GLib normalises every corrupt-offset input and carries on. This decoder
// rejects eleven of the thirteen vectors below with DecodeError::BadFraming;
// the two minimal-sized vectors decode, as their own comments record. Only
// the three array rejections are the divergence pinned in the plan: the Go
// decoder's array framing tolerates those inputs and returns empty values.
// Its tuple framing and its variant type-string parse, like this decoder,
// already reject the other eight.
//
// The byteswap and the string grammar-validation tables of the same file
// are not ported: the crate has no byteswap, and it checks s, o and g for
// a NUL and UTF-8 but for no grammar. Only the missing grammar checks
// match the Go decoder; the NUL and UTF-8 checks are the string
// divergence pinned in the plan.
//
// The C testcase() macro stores `sizeof binary - 1` bytes, so each C string
// loses its own terminating NUL. Rust byte strings carry no implicit NUL,
// so the literals below hold the same bytes.

mod glib_vectors {
    use naedoko_gvariant::{DecodeError, Type, Value, decode};

    // GLib's serialiser test-case table. Each entry holds a type, the
    // serialised bytes, and the markup GLib expects to print for them. The
    // expected structures below transcribe that markup.

    #[test]
    fn serialiser_table_as() {
        // testcase ("as", "foo\0bar\0se\0\x4\x8\xb") is an array of the
        // strings "foo", "bar" and "se"; the tail bytes 04 08 0b are their
        // ends.
        let ty = Type::parse("as").unwrap();
        let data = b"foo\0bar\0se\0\x04\x08\x0b";
        assert_eq!(
            decode(&ty, data),
            Ok(Value::Array {
                element: Type::parse("s").unwrap(),
                items: vec![Value::Str("foo"), Value::Str("bar"), Value::Str("se")],
            })
        );
    }

    #[test]
    fn serialiser_table_syus() {
        // testcase ("(syus)", "str\0\xaa\0\0\0\x1\x1\x1\x1theend\0\x4") is
        // <string>str</string><byte>0xaa</byte><uint32>16843009</uint32>
        // <string>theend</string>. The three zero bytes after 0xaa pad the u
        // to its alignment; the tail byte 04 ends the first string.
        let ty = Type::parse("(syus)").unwrap();
        let data = b"str\0\xaa\0\0\0\x01\x01\x01\x01theend\0\x04";
        assert_eq!(
            decode(&ty, data),
            Ok(Value::Tuple(vec![
                Value::Str("str"),
                Value::Byte(0xaa),
                Value::Uint32([0x01, 0x01, 0x01, 0x01]),
                Value::Str("theend"),
            ]))
        );
    }

    #[test]
    fn serialiser_table_a_sss() {
        // testcase ("a(sss)", ...): three string tuples. Each tuple ends in
        // its own two-slot offset table, and the array's tail table holds
        // the tuple ends 0x17, 0x2e and 0x3a.
        let ty = Type::parse("a(sss)").unwrap();
        let data = b"hello\0world\0gvariant\0\x0c\x06\
                     this\0hopefully\0works\0\x0f\x05\
                     k\0thx\0bye\0\x06\x02\
                     \x17\x2e\x3a";
        assert_eq!(
            decode(&ty, data),
            Ok(Value::Array {
                element: Type::parse("(sss)").unwrap(),
                items: vec![
                    Value::Tuple(vec![
                        Value::Str("hello"),
                        Value::Str("world"),
                        Value::Str("gvariant"),
                    ]),
                    Value::Tuple(vec![
                        Value::Str("this"),
                        Value::Str("hopefully"),
                        Value::Str("works"),
                    ]),
                    Value::Tuple(vec![Value::Str("k"), Value::Str("thx"), Value::Str("bye"),]),
                ],
            })
        );
    }

    // The corrupt-offset vectors, one test per test_normal_checking_* function
    // of glib/tests/gvariant.c. GLib normalises each input; the decoder
    // must reject each corrupt input with BadFraming and never panic,
    // except the two minimal-sized cases below, which decode.

    #[test]
    fn normal_checking_tuples() {
        // A variant holding "a(aoaoaaoaao)". The array's last offset, 0x02,
        // makes the ninth element two bytes, too few for the tuple type's
        // three-slot offset table. GLib test /gvariant/normal-checking/tuples.
        let ty = Type::parse("v").unwrap();
        let data = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, b'a', b'(',
            b'a', b'o', b'a', b'o', b'a', b'a', b'o', b'a', b'a', b'o', b')',
        ];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_array_offsets_overlapped() {
        // The stored offset 0x01 points past the end of the element region,
        // which the last offset 0x00 sets to zero. GLib normalises this to
        // two empty arrays. GLib test
        // /gvariant/normal-checking/array-offsets/overlapped.
        let ty = Type::parse("aay").unwrap();
        let data = [0x01, 0x00];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_array_offsets() {
        // A variant holding "aaaaaaaaaaaaaag", thirteen nested arrays of
        // signatures. The first stored offset, 0x07, points past the element
        // region, which the last offset 0x00 sets to zero. GLib test
        // /gvariant/normal-checking/array-offsets.
        let ty = Type::parse("v").unwrap();
        let data = [
            0x07, 0xe5, 0x00, 0x07, 0x00, 0x07, 0x00, 0x00, b'a', b'a', b'a', b'a', b'a', b'a',
            b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'g',
        ];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_array_offsets2() {
        // A seven-deep nested array of strings. Every level frames one
        // element, and the innermost as frames the string "hi"; its second
        // table entry, 0x00, points before the start the first element
        // leaves. GLib normalises this to a tree of empty arrays around
        // ["hi", "", ""]. GLib test /gvariant/normal-checking/array-offsets2.
        let ty = Type::parse("aaaaaaas").unwrap();
        let data = [
            b'h', b'i', 0x00, 0x03, 0x00, 0x03, 0x06, 0x00, 0x06, 0x09, 0x00, 0x09, 0x0c, 0x00,
            0x0c, 0x0f, 0x00, 0x0f, 0x12, 0x00, 0x12, 0x15, 0x00, 0x15,
        ];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_array_offsets_minimal_sized() {
        // An array of 128 empty ay elements. The normal form is 128 zero
        // bytes with one-byte offsets. The 256-byte form stores the same
        // value with two-byte offsets, which GLib holds to be non-normal and
        // normalises back to 128 bytes. This decoder accepts both forms: the
        // offset width follows the buffer size and the framing stays
        // consistent. The minimal-width rule of the normal form is not part
        // of the pinned divergences, and the Go decoder accepts both forms
        // too. GLib test /gvariant/normal-checking/array-offsets/minimal-sized.
        let ty = Type::parse("aay").unwrap();
        let expected = Ok(Value::Array {
            element: Type::parse("ay").unwrap(),
            items: vec![Value::Bytes(&[]); 128],
        });
        assert_eq!(decode(&ty, &[0u8; 128]), expected.clone());
        assert_eq!(decode(&ty, &[0u8; 256]), expected);
    }

    #[test]
    fn normal_checking_tuple_offsets() {
        // A variant whose type string starts with the stray byte 0x07, so no
        // type follows the last NUL. GLib reads the unit tuple here and
        // normalises. GLib test /gvariant/normal-checking/tuple-offsets.
        let ty = Type::parse("v").unwrap();
        let data = [
            0x07, 0xe5, 0x00, 0x07, 0x00, 0x07, b'(', b'a', b's', b'a', b's', b'a', b's', b'a',
            b's', b'a', b's', b'a', b's', b')',
        ];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets2() {
        // A (yyaiyyaiyy) of five bytes. The stored offset 0x01 makes the
        // first ai end before its aligned start. GLib normalises this to
        // (0x12, 0x34, [], 0, 0, [], 0, 0). GLib test
        // /gvariant/normal-checking/tuple-offsets2.
        let ty = Type::parse("(yyaiyyaiyy)").unwrap();
        let data = [0x12, 0x34, 0x56, 0x78, 0x01];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets3() {
        // An (ayayiay) of three bytes. The first stored offset 0x02 makes
        // the first ay end past the head of the offset table. GLib
        // normalises this to ([], [], 0, []). GLib test
        // /gvariant/normal-checking/tuple-offsets3.
        let ty = Type::parse("(ayayiay)").unwrap();
        let data = [0x01, 0x00, 0x02];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets4() {
        // An (ayayay) of three bytes, the same corruption as the test above
        // with the i removed. GLib normalises this to ([], [], []). GLib
        // test /gvariant/normal-checking/tuple-offsets4.
        let ty = Type::parse("(ayayay)").unwrap();
        let data = [0x01, 0x00, 0x02];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets5() {
        // A single byte for a (sss), too few for the two-slot offset table
        // the type claims. GLib normalises this to ("", "", ""). GLib test
        // /gvariant/normal-checking/tuple-offsets5.
        let ty = Type::parse("(sss)").unwrap();
        let data = [0xaa];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets6() {
        // A single byte for a (ynqiuxthdsog), too few for the two-slot
        // offset table the s and o members claim. GLib normalises this to
        // zero values, empty strings and the base object path "/". GLib
        // test /gvariant/normal-checking/tuple-offsets6.
        let ty = Type::parse("(ynqiuxthdsog)").unwrap();
        let data = [0x28];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }

    #[test]
    fn normal_checking_tuple_offsets_minimal_sized() {
        // A tuple of 129 empty ay members. The normal form is 128 zero bytes
        // with one-byte offsets; the 256-byte form stores the same value
        // with two-byte offsets. As in the array case above, GLib holds the
        // wide form to be non-normal and this decoder accepts both. GLib
        // test /gvariant/normal-checking/tuple-offsets/minimal-sized.
        let mut type_string = String::from("(");
        for _ in 0..129 {
            type_string.push_str("ay");
        }
        type_string.push(')');
        let ty = Type::parse(&type_string).unwrap();
        let expected = Ok(Value::Tuple(vec![Value::Bytes(&[]); 129]));
        assert_eq!(decode(&ty, &[0u8; 128]), expected.clone());
        assert_eq!(decode(&ty, &[0u8; 256]), expected);
    }

    #[test]
    fn normal_checking_empty_object_path() {
        // A variant holding "(h(aiabio))". The inner tuple gets one byte,
        // too few for the two-slot offset table its first two members claim,
        // so the empty object path never frames. GLib normalises the object
        // path to "/". GLib test
        // /gvariant/normal-checking/empty-object-path.
        let ty = Type::parse("v").unwrap();
        let data = [
            0x20, 0x20, 0x00, 0x00, 0x00, 0x00, b'(', b'h', b'(', b'a', b'i', b'a', b'b', b'i',
            b'o', b')', b')',
        ];
        assert_eq!(decode(&ty, &data), Err(DecodeError::BadFraming));
    }
}
