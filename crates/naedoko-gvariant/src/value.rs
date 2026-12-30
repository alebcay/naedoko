//! The decoded GVariant value: `Value`.

use crate::MAX_DEPTH;
use crate::decode::nul_payload;
use crate::ty::{Kind, Type};
use std::fmt::Write as _;

/// Why a value's type string cannot be inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypeStringError {
    /// A `Nothing` maybe carries no element type.
    Nothing,
    /// The value nests deeper than [`MAX_DEPTH`] levels.
    TooDeep,
}

/// A decoded GVariant value.
///
/// The integer variants keep the raw wire bytes so callers can apply
/// either byte order: GVariant stores little-endian integers, OSTree
/// metadata stores big-endian ones. [`Value::Double`] holds a ready
/// [`f64`] because doubles are little-endian in both formats. The
/// string variants and [`Value::Bytes`] borrow the decoded input; the
/// strings exclude the terminating NUL.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    /// A `b` value: true when the serialized byte is nonzero.
    Bool(bool),
    /// A `y` value.
    Byte(u8),
    /// An `n` value, raw bytes.
    Int16([u8; 2]),
    /// A `q` value, raw bytes.
    Uint16([u8; 2]),
    /// An `i` or `h` value, raw bytes.
    Int32([u8; 4]),
    /// A `u` value, raw bytes.
    Uint32([u8; 4]),
    /// An `x` value, raw bytes.
    Int64([u8; 8]),
    /// A `t` value, raw bytes.
    Uint64([u8; 8]),
    /// A `d` value, read as a little-endian `f64`.
    Double(f64),
    /// An `s` value, without the terminating NUL.
    Str(&'a str),
    /// An `o` value, without the terminating NUL.
    ObjectPath(&'a str),
    /// A `g` value, without the terminating NUL.
    Signature(&'a str),
    /// The members of a tuple, in order.
    Tuple(Vec<Value<'a>>),
    /// The bytes of an `ay` value, borrowed from the decoded input.
    Bytes(&'a [u8]),
    /// An `a` value.
    Array {
        /// The element type.
        element: Type,
        /// The elements, in order.
        items: Vec<Value<'a>>,
    },
    /// A `{...}` value: the key and the value, in order.
    DictEntry(Box<Value<'a>>, Box<Value<'a>>),
    /// A `v` value: the wrapped child value.
    Variant(Box<Value<'a>>),
    /// An `m` value: `None` is Nothing, `Some` holds the Just value.
    Maybe(Option<Box<Value<'a>>>),
}

/// Builds one raw-byte accessor: the method matches a single integer
/// variant and converts its raw bytes with the named converter. Each
/// accessor carries its own doc, which states the byte-order
/// divergence it serves.
macro_rules! raw_accessor {
    (
        $(#[$doc:meta])*
        $name:ident($variant:ident -> $prim:ty, $conv:ident)
    ) => {
        $(#[$doc])*
        pub fn $name(&self) -> Option<$prim> {
            match self {
                Value::$variant(raw) => Some(<$prim>::$conv(*raw)),
                _ => None,
            }
        }
    };
}

impl Value<'_> {
    raw_accessor! {
        /// Reads a `u` value's raw bytes as a little-endian `u32`.
        ///
        /// GVariant stores its own integers in little-endian byte order.
        /// Returns `None` for every variant other than [`Value::Uint32`],
        /// including the [`Value::Int32`] that an `i` or `h` value
        /// decodes to.
        u32_le(Uint32 -> u32, from_le_bytes)
    }

    raw_accessor! {
        /// Reads a `u` value's raw bytes as a big-endian `u32`.
        ///
        /// OSTree stores the uid, gid and mode fields of dirmeta objects
        /// in big-endian byte order. Returns `None` for every variant
        /// other than [`Value::Uint32`], including the [`Value::Int32`]
        /// that an `i` or `h` value decodes to.
        u32_be(Uint32 -> u32, from_be_bytes)
    }

    raw_accessor! {
        /// Reads a `t` value's raw bytes as a little-endian `u64`.
        ///
        /// Returns `None` for every variant other than [`Value::Uint64`],
        /// including the [`Value::Int64`] that an `x` value decodes to.
        u64_le(Uint64 -> u64, from_le_bytes)
    }

    raw_accessor! {
        /// Reads a `t` value's raw bytes as a big-endian `u64`.
        ///
        /// OSTree stores commit timestamps in big-endian byte order.
        /// Returns `None` for every variant other than [`Value::Uint64`],
        /// including the [`Value::Int64`] that an `x` value decodes to.
        u64_be(Uint64 -> u64, from_be_bytes)
    }

    /// Formats the value like `g_variant_print` of GLib with default
    /// flags.
    ///
    /// The differential corpus in `tests/print_differential.rs` pins
    /// this output against GLib for random trees. Three values print
    /// differently from GLib, because a [`Value`] holds less type
    /// information than GLib has:
    ///
    /// - an `h` prints like the `i` it decodes to, where GLib writes
    ///   `handle` inside a variant;
    /// - a `Nothing` nested inside a variant prints without the
    ///   `@m…` type prefix, because a `Nothing` keeps no element type;
    /// - a string that holds a character GLib classifies as format or
    ///   unassigned prints that character raw, where GLib escapes it.
    ///
    /// Doubles print like C's `%.17g`, with `.0` appended when the
    /// result holds no `.`, `e` or `n`.
    ///
    /// A value nested deeper than [`MAX_DEPTH`] levels prints the
    /// marker `<max-depth>` where the cap fires, instead of the
    /// value below it. Only a caller can build such a value: the
    /// decoder rejects wire data past the same cap.
    ///
    /// Introspection surface consumed by the crate's own type and
    /// decoder test suites.
    pub fn print(&self) -> String {
        let mut out = String::new();
        self.print_into(&mut out, false, 0);
        out
    }

    /// Appends the printed form of the value.
    ///
    /// `annotate` turns on the type annotations `g_variant_print`
    /// writes for values nested inside a variant. Arrays and
    /// dictionaries annotate their first element only; tuples annotate
    /// every member; a maybe annotates nothing below its prefix.
    ///
    /// `depth` is the value's nesting level; past [`MAX_DEPTH`] the
    /// append stops with the `<max-depth>` marker, which keeps `print`
    /// infallible on caller-built values of any depth.
    fn print_into(&self, out: &mut String, mut annotate: bool, depth: usize) {
        if depth > MAX_DEPTH {
            out.push_str("<max-depth>");
            return;
        }
        match self {
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Byte(b) => {
                annotate_prefix(out, annotate, "byte ");
                let _ = write!(out, "0x{b:02x}");
            }
            Value::Int16(raw) => print_int(out, annotate, "int16 ", i16::from_le_bytes(*raw)),
            Value::Uint16(raw) => print_int(out, annotate, "uint16 ", u16::from_le_bytes(*raw)),
            // Int32 also holds an h. GLib never annotates an int32; a
            // handle it would annotate, which the decoded value cannot
            // tell apart.
            Value::Int32(raw) => {
                let _ = write!(out, "{}", i32::from_le_bytes(*raw));
            }
            Value::Uint32(raw) => print_int(out, annotate, "uint32 ", u32::from_le_bytes(*raw)),
            Value::Int64(raw) => print_int(out, annotate, "int64 ", i64::from_le_bytes(*raw)),
            Value::Uint64(raw) => print_int(out, annotate, "uint64 ", u64::from_le_bytes(*raw)),
            Value::Double(d) => print_double(*d, out),
            Value::Str(s) => print_string_value(s, out),
            Value::ObjectPath(s) => write_quoted(out, s, annotate, "objectpath "),
            Value::Signature(s) => write_quoted(out, s, annotate, "signature "),
            Value::Tuple(items) => {
                out.push('(');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.print_into(out, annotate, depth + 1);
                }
                if items.len() == 1 {
                    out.push(',');
                }
                out.push(')');
            }
            Value::Bytes(bytes) => print_ay(bytes, out, annotate),
            Value::Array { element, items } => {
                let dictionary = element.kind() == Kind::DictEntry;
                if items.is_empty() {
                    if annotate {
                        let _ = write!(out, "@a{} ", element.as_str());
                    }
                    out.push_str(if dictionary { "{}" } else { "[]" });
                } else if dictionary {
                    out.push('{');
                    for (i, entry) in items.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        match entry {
                            Value::DictEntry(key, val) => {
                                key.print_into(out, annotate, depth + 1);
                                out.push_str(": ");
                                val.print_into(out, annotate, depth + 1);
                            }
                            // decode pairs every element of a
                            // dictionary array with a DictEntry;
                            // hand-built values print as themselves.
                            other => other.print_into(out, annotate, depth + 1),
                        }
                        annotate = false;
                    }
                    out.push('}');
                } else {
                    out.push('[');
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        item.print_into(out, annotate, depth + 1);
                        annotate = false;
                    }
                    out.push(']');
                }
            }
            Value::DictEntry(key, val) => {
                out.push('{');
                key.print_into(out, annotate, depth + 1);
                out.push_str(", ");
                val.print_into(out, annotate, depth + 1);
                out.push('}');
            }
            Value::Variant(inner) => {
                out.push('<');
                inner.print_into(out, true, depth + 1);
                out.push('>');
            }
            Value::Maybe(_) => print_maybe(self, out, annotate, depth),
        }
    }

    /// Returns the type string this value decodes from.
    ///
    /// `depth` is the value's nesting level. The call fails where the
    /// value does not carry enough information: a `Nothing` maybe
    /// keeps no element type, and the `h` behind an [`Value::Int32`]
    /// reads as the `i` it decodes to. Past [`MAX_DEPTH`] levels the
    /// call stops with [`TypeStringError::TooDeep`] instead of
    /// recursing without a bound.
    pub(crate) fn type_string(&self, depth: usize) -> Result<String, TypeStringError> {
        if depth > MAX_DEPTH {
            return Err(TypeStringError::TooDeep);
        }
        Ok(match self {
            Value::Bool(_) => String::from("b"),
            Value::Byte(_) => String::from("y"),
            Value::Int16(_) => String::from("n"),
            Value::Uint16(_) => String::from("q"),
            Value::Int32(_) => String::from("i"),
            Value::Uint32(_) => String::from("u"),
            Value::Int64(_) => String::from("x"),
            Value::Uint64(_) => String::from("t"),
            Value::Double(_) => String::from("d"),
            Value::Str(_) => String::from("s"),
            Value::ObjectPath(_) => String::from("o"),
            Value::Signature(_) => String::from("g"),
            Value::Tuple(items) => {
                let mut s = String::from("(");
                for item in items {
                    s.push_str(&item.type_string(depth + 1)?);
                }
                s.push(')');
                s
            }
            Value::Bytes(_) => String::from("ay"),
            Value::Array { element, .. } => format!("a{}", element.as_str()),
            Value::DictEntry(key, val) => {
                format!(
                    "{{{}{}}}",
                    key.type_string(depth + 1)?,
                    val.type_string(depth + 1)?
                )
            }
            Value::Variant(_) => String::from("v"),
            Value::Maybe(Some(inner)) => format!("m{}", inner.type_string(depth + 1)?),
            Value::Maybe(None) => return Err(TypeStringError::Nothing),
        })
    }
}

/// Appends a maybe like `g_variant_print`: a chain of justs prints its
/// endpoint with no prefix, a nothing inside the chain prints one
/// `just` per level above it, and a top-level nothing prints bare.
///
/// Under `annotate`, GLib prefixes the maybe's full type string. That
/// string needs the element type, which a `Nothing` does not carry
/// and a value past the depth cap does not report, so such values
/// print without the prefix.
fn print_maybe(value: &Value, out: &mut String, annotate: bool, depth: usize) {
    if annotate && let Ok(ty) = value.type_string(depth) {
        out.push('@');
        out.push_str(&ty);
        out.push(' ');
    }
    let (justs, leaf) = just_chain_end(value);
    print_maybe_chain(out, justs, leaf, depth + justs);
}

/// Returns how many `just` levels a maybe chain wraps around its
/// endpoint, and the endpoint itself.
fn just_chain_end<'v>(value: &'v Value<'v>) -> (usize, &'v Value<'v>) {
    let mut justs = 0;
    let mut cur = value;
    while let Value::Maybe(Some(inner)) = cur {
        justs += 1;
        cur = &**inner;
    }
    (justs, cur)
}

/// Appends the endpoint of a maybe chain wrapped in `justs` levels.
fn print_maybe_chain(out: &mut String, justs: usize, leaf: &Value<'_>, depth: usize) {
    match leaf {
        Value::Maybe(None) => {
            for _ in 0..justs {
                out.push_str("just ");
            }
            out.push_str("nothing");
        }
        other => other.print_into(out, false, depth),
    }
}

/// Appends an annotated integer: the label under `annotate`, then the
/// little-endian value.
fn print_int<T: std::fmt::Display>(out: &mut String, annotate: bool, label: &str, value: T) {
    annotate_prefix(out, annotate, label);
    let _ = write!(out, "{value}");
}

/// Appends a string like `g_variant_print`: single quotes, double
/// quotes when the text holds a single quote, a backslash before the
/// chosen quote and the backslash, and `\uXXXX` escapes for the rest.
fn print_string_value(s: &str, out: &mut String) {
    let quote = if s.as_bytes().contains(&b'\'') {
        '"'
    } else {
        '\''
    };
    out.push(quote);
    for c in s.chars() {
        if c == quote || c == '\\' {
            out.push('\\');
        }
        if is_print(c) {
            out.push(c);
        } else {
            out.push('\\');
            match c {
                '\u{7}' => out.push('a'),
                '\u{8}' => out.push('b'),
                '\u{c}' => out.push('f'),
                '\n' => out.push('n'),
                '\r' => out.push('r'),
                '\t' => out.push('t'),
                '\u{b}' => out.push('v'),
                c if (c as u32) < 0x10000 => {
                    let _ = write!(out, "u{:04x}", c as u32);
                }
                c => {
                    let _ = write!(out, "U{:08x}", c as u32);
                }
            }
        }
    }
    out.push(quote);
}

/// Reports whether `g_variant_print` writes the character raw.
///
/// GLib rejects control, format, unassigned and surrogate characters.
/// This port checks control only; the other three classes do not occur
/// in the corpus.
fn is_print(c: char) -> bool {
    !c.is_control()
}

fn annotate_prefix(out: &mut String, annotate: bool, label: &str) {
    if annotate {
        out.push_str(label);
    }
}

fn write_quoted(out: &mut String, s: &str, annotate: bool, label: &str) {
    annotate_prefix(out, annotate, label);
    out.push('\'');
    out.push_str(s);
    out.push('\'');
}

/// Appends an `ay` value: the `b'...'` bytestring form when the only
/// NUL is the final byte, the `[0x..]` byte array otherwise.
fn print_ay(bytes: &[u8], out: &mut String, annotate: bool) {
    let bytestring = nul_payload(bytes).filter(|head| !head.contains(&0));
    if let Some(content) = bytestring {
        let quote = if content.contains(&b'\'') { '"' } else { '\'' };
        out.push('b');
        out.push(quote);
        print_bytestring(content, out);
        out.push(quote);
        return;
    }
    if bytes.is_empty() {
        annotate_prefix(out, annotate, "@ay ");
        out.push_str("[]");
        return;
    }
    out.push('[');
    let mut ann = annotate;
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        if ann {
            out.push_str("byte ");
        }
        let _ = write!(out, "0x{b:02x}");
        ann = false;
    }
    out.push(']');
}

/// Appends bytes like `g_strescape`, the escaper of the bytestring
/// form: C escapes for `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\` and
/// `\"`, and a three-digit octal escape for every other byte under
/// 0x20 or from 0x7f up.
///
/// Unlike the string escaper, 0x07 has no `\a` case and stays octal.
fn print_bytestring(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        match b {
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x0b => out.push_str("\\v"),
            0x5c => out.push_str("\\\\"),
            0x22 => out.push_str("\\\""),
            b if !(0x20..0x7f).contains(&b) => {
                out.push('\\');
                out.push((b'0' + (b >> 6)) as char);
                out.push((b'0' + ((b >> 3) & 7)) as char);
                out.push((b'0' + (b & 7)) as char);
            }
            b => out.push(b as char),
        }
    }
}

/// Appends a double like `g_variant_print`: the `%.17g` form that
/// `g_ascii_dtostr` produces, with `.0` appended when the result holds
/// no `.`, `e`, `n` or `N`.
fn print_double(d: f64, out: &mut String) {
    let mut s = format_double_17g(d);
    if !s.bytes().any(|b| matches!(b, b'.' | b'e' | b'n' | b'N')) {
        s.push_str(".0");
    }
    out.push_str(&s);
}

/// Formats a double like C's `%.17g` in the C locale.
fn format_double_17g(d: f64) -> String {
    if d.is_nan() {
        return String::from("nan");
    }
    if d.is_infinite() {
        return String::from(if d.is_sign_negative() { "-inf" } else { "inf" });
    }
    // {:.16e} writes the 17 significant digits, correctly rounded, as
    // [-]d.dddddddddddddddde<exp>, with the exponent unpadded.
    let sci = format!("{:.16e}", d);
    let Some((mantissa, exponent)) = sci.split_once('e') else {
        return sci;
    };
    let Ok(exponent) = exponent.parse::<i32>() else {
        return sci;
    };
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa
        .trim_start_matches('-')
        .chars()
        .filter(|c| *c != '.')
        .collect();
    let mut out = String::with_capacity(sci.len() + 3);
    if negative {
        out.push('-');
    }
    // %.17g picks the fixed form for an exponent from -4 to 16, and
    // the e form outside; both drop trailing zeros of the fraction.
    if (-4..17).contains(&exponent) {
        if exponent >= 0 {
            let int_end = (exponent + 1) as usize;
            out.push_str(&digits[..int_end]);
            let fraction = digits[int_end..].trim_end_matches('0');
            if !fraction.is_empty() {
                out.push('.');
                out.push_str(fraction);
            }
        } else {
            out.push_str("0.");
            for _ in 0..-exponent - 1 {
                out.push('0');
            }
            out.push_str(digits.trim_end_matches('0'));
        }
    } else {
        let mantissa = digits.trim_end_matches('0');
        out.push_str(mantissa.get(..1).unwrap_or("0"));
        if mantissa.len() > 1 {
            out.push('.');
            out.push_str(&mantissa[1..]);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        if exponent.abs() < 10 {
            out.push('0');
        }
        let _ = write!(out, "{}", exponent.abs());
    }
    out
}
