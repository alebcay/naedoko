//! The GVariant type string parser: `Kind`, `Type` and `TypeError`.
//!
//! This module is public introspection surface. [`Kind`] and
//! [`TypeError`] appear in public function signatures and their `pub` is
//! signature-locked. The [`Type`] accessors and the module's items are
//! consumed by the crate's own decoder, type and depth test suites.

use crate::{MAX_DEPTH, MAX_MEMBERS, MAX_TYPE_LEN};
use thiserror::Error;

/// The kind of a GVariant type.
///
/// Introspection surface consumed by the crate's own type and decoder
/// test suites. This type also appears in public function signatures
/// and its `pub` is signature-locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A one-character scalar type: `b`, `y`, `n`, `q`, `i`, `u`, `h`,
    /// `x`, `t`, `d`, `s`, `o` or `g`.
    Basic,
    /// A maybe type: `m` followed by the element type.
    Maybe,
    /// An array type: `a` followed by the element type.
    Array,
    /// A tuple type: member types between `(` and `)`.
    Tuple,
    /// A dictionary entry type: a key and a value type between `{` and `}`.
    DictEntry,
    /// The variant type `v`.
    Variant,
}

/// An error from parsing a GVariant type string.
///
/// Introspection surface consumed by the crate's own type and decoder
/// test suites. This type also appears in public function signatures
/// and its `pub` is signature-locked.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TypeError {
    /// The type string is empty.
    #[error("the type string is empty")]
    Empty,
    /// The type string ends before the type is complete.
    #[error("the type string ends before the type is complete")]
    Unterminated,
    /// The type string holds extra characters after a complete type.
    #[error("the type string holds extra characters after the type")]
    Trailing,
    /// A dictionary entry key is not a basic type character.
    ///
    /// The indefinite wildcard `?` is rejected here as `BadDictKey('?')`;
    /// `*` is rejected as [`TypeError::BadChar`]('`'`*`'`).
    #[error("the dictionary key `{0}` is not a basic type character")]
    BadDictKey(char),
    /// A character that no GVariant type uses.
    ///
    /// The indefinite wildcard `*` is rejected here; `?` in a
    /// dictionary key position is [`TypeError::BadDictKey`]('`'`?`'`).
    #[error("the character `{0}` is not part of any GVariant type")]
    BadChar(char),
    /// The type nests deeper than [`MAX_DEPTH`](crate::MAX_DEPTH) levels.
    #[error("the type nests deeper than {} levels", MAX_DEPTH)]
    TooDeep,
    /// The type string is too large to be an OSTree type.
    ///
    /// The bound is fuzz-facing: it rejects width-wide type strings such
    /// as `"(y*500_000)"` that would otherwise allocate a huge
    /// `Vec<Type>`. The crate's contract is to never allocate wildly on
    /// attacker-controlled input; 4096 members and an 8192-byte length
    /// cap keep every real OSTree object well inside the limit.
    #[error("the type string is too large")]
    TooLarge,
}

/// A parsed GVariant type.
///
/// A `Type` owns its type string and answers layout questions about
/// it. [`Type::parse`](Type::parse) builds it from a complete type
/// string such as `"(a{sv}aya(say)sstayay)"`.
#[derive(Debug, Clone, PartialEq)]
pub struct Type {
    raw: Box<str>,
    kind: Kind,
    element: Option<Box<Type>>,
    members: Vec<Type>,
    alignment: u64,
    fixed_size: Option<u64>,
}

impl Type {
    /// Parses a complete type string as [`Type::parse`] does, with
    /// `depth` nesting levels counted above it.
    ///
    /// A variant's type string parses inside a value that is already
    /// nested; passing that value's depth keeps the parser's own
    /// depth cap honest.
    pub(crate) fn parse_at_depth(s: &str, depth: usize) -> Result<Type, TypeError> {
        if s.is_empty() {
            return Err(TypeError::Empty);
        }
        if s.len() > MAX_TYPE_LEN {
            return Err(TypeError::TooLarge);
        }
        let (ty, end) = parse_at(s, 0, depth)?;
        if end != s.len() {
            return Err(TypeError::Trailing);
        }
        Ok(ty)
    }

    /// Parses a complete GVariant type string.
    ///
    /// The string must hold exactly one type. An empty string, a type
    /// that ends early, leftover characters after the type, an unknown
    /// character, an invalid dictionary key and nesting deeper than
    /// [`MAX_DEPTH`](crate::MAX_DEPTH) are all errors.
    ///
    /// Indefinite types `*` and `?` are rejected: `*` maps to
    /// [`TypeError::BadChar`] and `?` in a dictionary key to
    /// [`TypeError::BadDictKey`]; the crate only parses definite types
    /// needed for OSTree.
    pub fn parse(s: &str) -> Result<Type, TypeError> {
        Type::parse_at_depth(s, 0)
    }

    /// Returns the type string this type was parsed from.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the kind of this type.
    ///
    /// Introspection surface consumed by the crate's own type and decoder
    /// test suites.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Returns the alignment in bytes of this type's values.
    ///
    /// The alignment is a power of two between 1 and 8.
    ///
    /// Introspection surface consumed by the crate's own type and decoder
    /// test suites.
    pub fn alignment(&self) -> u64 {
        self.alignment
    }

    /// Returns the size in bytes shared by every value of this type, or
    /// `None` when values of this type have different sizes.
    ///
    /// The empty tuple `()` is fixed-size one byte.
    ///
    /// Introspection surface consumed by the crate's own type and decoder
    /// test suites.
    pub fn fixed_size(&self) -> Option<u64> {
        self.fixed_size
    }

    /// Returns the element type of a maybe or array type, and `None`
    /// for every other kind.
    ///
    /// Introspection surface consumed by the crate's own type and decoder
    /// test suites.
    pub fn element(&self) -> Option<&Type> {
        self.element.as_deref()
    }

    /// Returns the member types of a tuple or dictionary entry, and an
    /// empty slice for every other kind.
    ///
    /// Introspection surface consumed by the crate's own type and decoder
    /// test suites.
    pub fn members(&self) -> &[Type] {
        &self.members
    }

    /// Builds a basic type from its single type character.
    fn for_basic(c: char) -> Type {
        let (alignment, fixed_size) = match c {
            'b' | 'y' => (1, Some(1)),
            'n' | 'q' => (2, Some(2)),
            'i' | 'u' | 'h' => (4, Some(4)),
            'x' | 't' | 'd' => (8, Some(8)),
            // String-like basics have no fixed size.
            _ => (1, None),
        };
        Type {
            raw: c.to_string().into_boxed_str(),
            kind: Kind::Basic,
            element: None,
            members: Vec::new(),
            alignment,
            fixed_size,
        }
    }

    /// Builds the variant type.
    fn for_variant() -> Type {
        Type {
            raw: "v".into(),
            kind: Kind::Variant,
            element: None,
            members: Vec::new(),
            alignment: 8,
            fixed_size: None,
        }
    }

    /// Builds a maybe or array type around its element type.
    fn for_container(kind: Kind, raw: &str, element: Type) -> Type {
        let alignment = element.alignment;
        Type {
            raw: raw.into(),
            kind,
            element: Some(Box::new(element)),
            members: Vec::new(),
            alignment,
            fixed_size: None,
        }
    }

    /// Builds a tuple or dictionary entry from its member types.
    fn for_composite(kind: Kind, raw: &str, members: Vec<Type>) -> Type {
        let alignment = members.iter().map(|m| m.alignment).max().unwrap_or(1);
        let fixed_size = fixed_member_layout(&members, alignment).map(|(_, total)| total);
        Type {
            raw: raw.into(),
            kind,
            element: None,
            members,
            alignment,
            fixed_size,
        }
    }
}

/// Parses one type at byte position `pos` and returns it with the
/// position just past its end.
///
/// `depth` is the nesting level of the type being parsed; the top
/// level starts at 0.
fn parse_at(s: &str, pos: usize, depth: usize) -> Result<(Type, usize), TypeError> {
    if depth > MAX_DEPTH {
        return Err(TypeError::TooDeep);
    }
    let Some(c) = char_at(s, pos) else {
        return Err(TypeError::Unterminated);
    };
    match c {
        '(' => parse_tuple(s, pos, depth),
        '{' => parse_dict_entry(s, pos, depth),
        'a' | 'm' => {
            // pos < s.len() was just verified by char_at, so pos+1 cannot overflow.
            let next = pos + 1;
            let (element, end) = parse_at(s, next, depth + 1)?;
            let kind = if c == 'a' { Kind::Array } else { Kind::Maybe };
            Ok((Type::for_container(kind, &s[pos..end], element), end))
        }
        'v' => {
            // pos < s.len() was just verified by char_at, so pos+1 cannot overflow.
            let next = pos + 1;
            Ok((Type::for_variant(), next))
        }
        'b' | 'y' | 'n' | 'q' | 'i' | 'u' | 'h' | 'x' | 't' | 'd' | 's' | 'o' | 'g' => {
            // pos < s.len() was just verified by char_at, so pos+1 cannot overflow.
            let next = pos + 1;
            Ok((Type::for_basic(c), next))
        }
        c => Err(TypeError::BadChar(c)),
    }
}

/// Parses a tuple that starts at `start`, which holds `(`.
fn parse_tuple(s: &str, start: usize, depth: usize) -> Result<(Type, usize), TypeError> {
    let open_end = start.checked_add(1).ok_or(TypeError::Unterminated)?;
    let (members, close) = parse_members_until(s, open_end, depth, ')')?;
    let end = close.checked_add(1).ok_or(TypeError::Trailing)?;
    Ok((
        Type::for_composite(Kind::Tuple, &s[start..end], members),
        end,
    ))
}

/// Parses a dictionary entry that starts at `start`, which holds `{`.
fn parse_dict_entry(s: &str, start: usize, depth: usize) -> Result<(Type, usize), TypeError> {
    let key_pos = start.checked_add(1).ok_or(TypeError::Unterminated)?;
    let Some(key) = char_at(s, key_pos) else {
        return Err(TypeError::Unterminated);
    };
    // The key is exactly one basic-type character, the set GLib's
    // dict-entry rule allows.
    if !matches!(
        key,
        'b' | 'y' | 'n' | 'q' | 'i' | 'h' | 'u' | 't' | 'x' | 'd' | 's' | 'o' | 'g'
    ) {
        return Err(TypeError::BadDictKey(key));
    }
    let value_pos = key_pos.checked_add(1).ok_or(TypeError::Trailing)?;
    let (values, close) = parse_members_until(s, value_pos, depth, '}')?;
    if values.len() > 1 {
        // A dict entry holds exactly one value member; a second member
        // means the value ended where no `}` followed.
        return Err(TypeError::Unterminated);
    }
    let Some(value) = values.into_iter().next() else {
        // The `}` sits where the value member belongs; read as a type
        // character it is a bad one, the error the direct parse gave.
        return Err(TypeError::BadChar('}'));
    };
    let end = close.checked_add(1).ok_or(TypeError::Trailing)?;
    let members = vec![Type::for_basic(key), value];
    Ok((
        Type::for_composite(Kind::DictEntry, &s[start..end], members),
        end,
    ))
}

/// Parses member types until the closing `terminator` and returns them
/// with the position of the terminator itself.
///
/// The members parse one level below `depth`, the nesting level of the
/// composite being parsed. A list longer than [`MAX_MEMBERS`] is
/// rejected before the next member parses.
fn parse_members_until(
    s: &str,
    pos: usize,
    depth: usize,
    terminator: char,
) -> Result<(Vec<Type>, usize), TypeError> {
    let mut members = Vec::new();
    let mut pos = pos;
    loop {
        match char_at(s, pos) {
            None => return Err(TypeError::Unterminated),
            Some(c) if c == terminator => return Ok((members, pos)),
            Some(_) => {
                if members.len() >= MAX_MEMBERS {
                    return Err(TypeError::TooLarge);
                }
                let (member, end) = parse_at(s, pos, depth + 1)?;
                members.push(member);
                pos = end;
            }
        }
    }
}

/// Returns the character at byte position `pos`, or `None` at or past
/// the end of the string.
///
/// The parser keeps `pos` on character boundaries: it advances only
/// past whole characters and successfully parsed types.
fn char_at(s: &str, pos: usize) -> Option<char> {
    s.get(pos..).and_then(|rest| rest.chars().next())
}

/// Rounds `n` up to the next multiple of `a`, a power of two.
///
/// Returns `None` when the rounded value does not fit in a `u64`.
pub(crate) fn align_up(n: u64, a: u64) -> Option<u64> {
    n.checked_add(a - 1).map(|v| v & !(a - 1))
}

/// The position of one fixed-size member inside its tuple.
pub(crate) struct Field {
    /// The member's byte offset from the start of the tuple body.
    pub(crate) offset: u64,
    /// The member's fixed size in bytes.
    pub(crate) size: u64,
}

/// Lays out a tuple whose members all have a fixed size: the position
/// of every member, with the tuple's total size, or `None` when any
/// member is variable-size.
///
/// The empty tuple has no members and a total size of one byte, the
/// size GLib gives it so that arrays of empty tuples stay
/// well-defined.
pub(crate) fn fixed_member_layout(members: &[Type], alignment: u64) -> Option<(Vec<Field>, u64)> {
    if members.is_empty() {
        return Some((Vec::new(), 1));
    }
    let mut layout = Vec::with_capacity(members.len());
    let mut offset = 0;
    for member in members {
        let size = member.fixed_size()?;
        offset = align_up(offset, member.alignment)?;
        layout.push(Field { offset, size });
        offset = offset.checked_add(size)?;
    }
    let total = align_up(offset, alignment)?;
    Some((layout, total))
}
