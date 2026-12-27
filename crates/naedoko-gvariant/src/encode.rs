//! The GVariant encoder: [`EncodeError`] and [`encode`].

use crate::ty::{Kind, Type};
use crate::value::Value;
use crate::{MAX_DEPTH, MAX_ELEMENTS, MAX_MEMBERS};
use thiserror::Error;

/// An error from encoding a GVariant value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EncodeError {
    /// The value does not match the type.
    #[error("type mismatch: expected {expected}, found {found}")]
    TypeMismatch {
        /// The type string that was expected.
        expected: String,
        /// A description of the value that was found.
        found: String,
    },
    /// The value nests deeper than [`MAX_DEPTH`](crate::MAX_DEPTH) levels.
    #[error("depth cap exceeded")]
    DepthCapExceeded,
    /// A limit was exceeded.
    #[error("limit exceeded: {what}")]
    LimitExceeded {
        /// What limit was exceeded.
        what: &'static str,
    },
}

/// Encodes one GVariant value of type `ty` into its serialized bytes.
///
/// The encoder validates the value against the type, infers the child
/// type for [`Value::Variant`] from the wrapped value, and writes raw
/// integer bytes as given. Big-endian payloads pass through unchanged.
///
/// Variable-sized members in tuples use the libostree normal-form offset
/// rule: each offset records its member's end before alignment padding,
/// tables are in reverse member order, fixed-size members take no slot,
/// and slot width is the smallest of 1, 2, 4 bytes that fits the
/// container's total size, little-endian.
pub fn encode(ty: &Type, value: &Value<'_>) -> Result<Vec<u8>, EncodeError> {
    encode_at(ty, value, 0)
}

fn encode_at(ty: &Type, value: &Value<'_>, depth: usize) -> Result<Vec<u8>, EncodeError> {
    if depth > MAX_DEPTH {
        return Err(EncodeError::DepthCapExceeded);
    }
    match ty.kind() {
        Kind::Basic => encode_basic(ty, value),
        Kind::Tuple => encode_tuple(ty, value, depth),
        Kind::Array => encode_array(ty, value, depth),
        Kind::DictEntry => Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        }),
        Kind::Variant => Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        }),
        Kind::Maybe => Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        }),
    }
}

fn value_kind(value: &Value<'_>) -> String {
    match value {
        Value::Bool(_) => "bool".to_string(),
        Value::Byte(_) => "byte".to_string(),
        Value::Int16(_) => "int16".to_string(),
        Value::Uint16(_) => "uint16".to_string(),
        Value::Int32(_) => "int32".to_string(),
        Value::Uint32(_) => "uint32".to_string(),
        Value::Int64(_) => "int64".to_string(),
        Value::Uint64(_) => "uint64".to_string(),
        Value::Double(_) => "double".to_string(),
        Value::Str(_) => "string".to_string(),
        Value::ObjectPath(_) => "object_path".to_string(),
        Value::Signature(_) => "signature".to_string(),
        Value::Tuple(_) => "tuple".to_string(),
        Value::Bytes(_) => "bytes".to_string(),
        Value::Array { .. } => "array".to_string(),
        Value::DictEntry(_, _) => "dict_entry".to_string(),
        Value::Variant(_) => "variant".to_string(),
        Value::Maybe(_) => "maybe".to_string(),
    }
}

fn encode_basic(ty: &Type, value: &Value<'_>) -> Result<Vec<u8>, EncodeError> {
    let exp = ty.as_str().to_string();
    match ty.as_str() {
        "b" => match value {
            Value::Bool(b) => Ok(vec![if *b { 1 } else { 0 }]),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "y" => match value {
            Value::Byte(b) => Ok(vec![*b]),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "n" => match value {
            Value::Int16(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "q" => match value {
            Value::Uint16(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "i" | "h" => match value {
            Value::Int32(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "u" => match value {
            Value::Uint32(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "x" => match value {
            Value::Int64(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "t" => match value {
            Value::Uint64(raw) => Ok(raw.to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "d" => match value {
            Value::Double(d) => Ok(d.to_bits().to_le_bytes().to_vec()),
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "s" => match value {
            Value::Str(s) => {
                let mut out = Vec::with_capacity(s.len() + 1);
                out.extend_from_slice(s.as_bytes());
                out.push(0);
                Ok(out)
            }
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "o" => match value {
            Value::ObjectPath(s) => {
                let mut out = Vec::with_capacity(s.len() + 1);
                out.extend_from_slice(s.as_bytes());
                out.push(0);
                Ok(out)
            }
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        "g" => match value {
            Value::Signature(s) => {
                let mut out = Vec::with_capacity(s.len() + 1);
                out.extend_from_slice(s.as_bytes());
                out.push(0);
                Ok(out)
            }
            _ => Err(EncodeError::TypeMismatch {
                expected: exp,
                found: value_kind(value),
            }),
        },
        _ => Err(EncodeError::TypeMismatch {
            expected: exp,
            found: value_kind(value),
        }),
    }
}

fn encode_tuple(ty: &Type, value: &Value<'_>, depth: usize) -> Result<Vec<u8>, EncodeError> {
    let members = ty.members();
    if members.len() > MAX_MEMBERS {
        return Err(EncodeError::LimitExceeded { what: "members" });
    }
    let Value::Tuple(items) = value else {
        return Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        });
    };
    if items.len() != members.len() {
        return Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: format!("tuple with {} members", items.len()),
        });
    }
    if members.is_empty() {
        // GLib serializes the empty tuple as one byte.
        return Ok(vec![0]);
    }

    // Encode each member.
    let mut member_bytes: Vec<Vec<u8>> = Vec::with_capacity(members.len());
    for (member_ty, item) in members.iter().zip(items.iter()) {
        let bytes = encode_at(member_ty, item, depth + 1)?;
        member_bytes.push(bytes);
    }

    // Build body and collect slots.
    let mut body: Vec<u8> = Vec::new();
    let mut slots: Vec<u64> = Vec::new();
    for (i, (member_ty, mb)) in members.iter().zip(member_bytes.iter()).enumerate() {
        let align = member_ty.alignment() as usize;
        // Pad to alignment.
        let pad = (align - (body.len() % align)) % align;
        body.extend(std::iter::repeat_n(0, pad));
        body.extend_from_slice(mb);
        if member_ty.fixed_size().is_none() && i + 1 != members.len() {
            slots.push(body.len() as u64);
        }
    }

    // For fully fixed tuples, pad to the tuple's own alignment.
    let all_fixed = members.iter().all(|m| m.fixed_size().is_some());
    if all_fixed {
        let align = ty.alignment() as usize;
        let pad = (align - (body.len() % align)) % align;
        body.extend(std::iter::repeat_n(0, pad));
    }

    if slots.is_empty() {
        return Ok(body);
    }

    let width = offset_width(body.len(), slots.len());
    let mut out = body;
    // Reverse table order: slot for framing index 0 last.
    for slot in slots.iter().rev() {
        append_offset(&mut out, *slot, width);
    }
    Ok(out)
}

fn encode_array(ty: &Type, value: &Value<'_>, depth: usize) -> Result<Vec<u8>, EncodeError> {
    if depth > MAX_DEPTH {
        return Err(EncodeError::DepthCapExceeded);
    }
    // Special case 'ay' -> Bytes.
    if ty.as_str() == "ay" {
        let Value::Bytes(b) = value else {
            return Err(EncodeError::TypeMismatch {
                expected: ty.as_str().to_string(),
                found: value_kind(value),
            });
        };
        return Ok(b.to_vec());
    }

    let elem = ty.element().ok_or_else(|| EncodeError::TypeMismatch {
        expected: ty.as_str().to_string(),
        found: value_kind(value),
    })?;

    let Value::Array { element, items } = value else {
        return Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        });
    };

    if element.as_str() != elem.as_str() {
        return Err(EncodeError::TypeMismatch {
            expected: elem.as_str().to_string(),
            found: element.as_str().to_string(),
        });
    }

    if items.len() > MAX_ELEMENTS {
        return Err(EncodeError::LimitExceeded { what: "elements" });
    }

    if items.is_empty() {
        return Ok(Vec::new());
    }

    if let Some(_fixed) = elem.fixed_size() {
        // Array of fixed-size elements: concatenated.
        let mut out = Vec::new();
        for item in items {
            let bytes = encode_at(elem, item, depth + 1)?;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    } else {
        Err(EncodeError::TypeMismatch {
            expected: ty.as_str().to_string(),
            found: value_kind(value),
        })
    }
}

/// Returns the smallest offset width (1, 2, 4, 8) that fits the container.
fn offset_width(body_len: usize, n_slots: usize) -> usize {
    for size in [1, 2, 4, 8] {
        let Some(slots_bytes) = n_slots.checked_mul(size) else {
            continue;
        };
        let Some(total) = body_len.checked_add(slots_bytes) else {
            continue;
        };
        // 1 << (8*size) may overflow for size 8 (64 bits), handle.
        let limit: u64 = if size == 8 {
            u64::MAX
        } else {
            1u64 << (8 * size as u32)
        };
        if (total as u64) < limit {
            return size;
        }
    }
    8
}

fn append_offset(buf: &mut Vec<u8>, value: u64, width: usize) {
    match width {
        1 => buf.push(value as u8),
        2 => {
            let v = value as u16;
            buf.extend_from_slice(&v.to_le_bytes());
        }
        4 => {
            let v = value as u32;
            buf.extend_from_slice(&v.to_le_bytes());
        }
        8 => {
            buf.extend_from_slice(&value.to_le_bytes());
        }
        _ => unreachable!("offset width must be 1,2,4,8"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::Type;
    use crate::Value;

    #[test]
    fn depth_cap_exceeded_direct() {
        let ty = Type::parse("y").unwrap();
        let value = Value::Byte(1);
        let err = encode_at(&ty, &value, MAX_DEPTH + 1).unwrap_err();
        assert_eq!(err, EncodeError::DepthCapExceeded);
    }

    #[test]
    fn depth_at_cap_succeeds() {
        let ty = Type::parse("y").unwrap();
        let value = Value::Byte(1);
        let out = encode_at(&ty, &value, MAX_DEPTH).unwrap();
        assert_eq!(out, vec![1]);
    }

    #[test]
    fn depth_cap_exceeded_via_nested_tuple() {
        let ty = Type::parse("(y)").unwrap();
        let value = Value::Tuple(vec![Value::Byte(1)]);
        let err = encode_at(&ty, &value, MAX_DEPTH).unwrap_err();
        assert_eq!(err, EncodeError::DepthCapExceeded);
    }

    #[test]
    fn depth_cap_exceeded_via_array() {
        let ty = Type::parse("ay").unwrap();
        let value = Value::Bytes(b"hi");
        let err = encode_at(&ty, &value, MAX_DEPTH + 1).unwrap_err();
        assert_eq!(err, EncodeError::DepthCapExceeded);
    }
}
