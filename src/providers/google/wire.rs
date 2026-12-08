//! Generic protobuf wire codec (subset: wire types 0, 1, 2, 5).
//!
//! Responses are decoded generically because gpmc has no complete response
//! typedef (see PLAN.md "Proto strategy"); requests are static templates
//! whose token fields (1.4 resume / 1.6 sync) we patch. Ported from the
//! verified spike.
//!
//! Invariants: parsing never panics on malformed or truncated input, and
//! nesting is depth-capped by callers via [`sub_fields`].

use crate::error::AppError;

pub const MAX_PROTO_DEPTH: usize = 8;
/// Maximum legal protobuf field number (`2^29 - 1`, per the protobuf wire spec).
pub const MAX_FIELD_NUMBER: u32 = 536_870_911;

#[derive(Debug, Clone, PartialEq)]
pub enum Wire {
    Varint(u64),
    Fixed64([u8; 8]),
    Len(Vec<u8>),
    Fixed32([u8; 4]),
}

pub type Fields = Vec<(u32, Wire)>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("truncated varint")]
    TruncatedVarint,
    #[error("varint overflows u64")]
    VarintOverflow,
    #[error("varint too long")]
    VarintTooLong,
    #[error("field number 0")]
    FieldZero,
    #[error("invalid field number {0} (must be 1..=536870911)")]
    InvalidFieldNumber(u64),
    #[error("truncated fixed-width field")]
    TruncatedFixed,
    #[error("truncated length-delimited field")]
    TruncatedLen,
    #[error("length overflow")]
    LengthOverflow,
    #[error("media item without media_key (field 1)")]
    MalformedItem,
    #[error("malformed deletion entry: {0}")]
    MalformedDeletion(#[source] Box<WireError>),
    #[error("deletion entry without media_key (field 1.2.1)")]
    MissingDeletionKey,
    #[error("unsupported wire type {0} (groups/invalid)")]
    UnsupportedWireType(u8),
    #[error("proto nesting too deep")]
    TooDeep,
    #[error("template missing field 1")]
    MissingTemplateField,
}

impl From<WireError> for AppError {
    fn from(e: WireError) -> Self {
        Self::Upstream(format!("protobuf decode failed: {e}"))
    }
}

pub type WireResult<T> = Result<T, WireError>;

fn read_varint(data: &[u8], pos: &mut usize) -> WireResult<u64> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let byte = *data.get(*pos).ok_or(WireError::TruncatedVarint)?;
        *pos += 1;
        if i == 9 && byte > 1 {
            return Err(WireError::VarintOverflow);
        }
        result |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err(WireError::VarintTooLong)
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        // Masked to 7 bits, so the conversion is exact.
        let byte = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Parse one message level. Never panics on malformed/truncated input.
pub fn parse_fields(data: &[u8]) -> WireResult<Fields> {
    let mut fields = Fields::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let raw_num = key >> 3;
        if raw_num == 0 {
            return Err(WireError::FieldZero);
        }
        let num = u32::try_from(raw_num)
            .ok()
            .filter(|&n| n <= MAX_FIELD_NUMBER)
            .ok_or(WireError::InvalidFieldNumber(raw_num))?;
        let wire_type = u8::try_from(key & 0x7).unwrap_or(u8::MAX);
        let value = match wire_type {
            0 => Wire::Varint(read_varint(data, &mut pos)?),
            1 => {
                let end = pos.checked_add(8).ok_or(WireError::LengthOverflow)?;
                let raw: [u8; 8] = data
                    .get(pos..end)
                    .ok_or(WireError::TruncatedFixed)?
                    .try_into()
                    .map_err(|_| WireError::TruncatedFixed)?;
                pos = end;
                Wire::Fixed64(raw)
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?)
                    .map_err(|_| WireError::LengthOverflow)?;
                let end = pos.checked_add(len).ok_or(WireError::LengthOverflow)?;
                let raw = data.get(pos..end).ok_or(WireError::TruncatedLen)?;
                pos = end;
                Wire::Len(raw.to_vec())
            }
            5 => {
                let end = pos.checked_add(4).ok_or(WireError::LengthOverflow)?;
                let raw: [u8; 4] = data
                    .get(pos..end)
                    .ok_or(WireError::TruncatedFixed)?
                    .try_into()
                    .map_err(|_| WireError::TruncatedFixed)?;
                pos = end;
                Wire::Fixed32(raw)
            }
            other => return Err(WireError::UnsupportedWireType(other)),
        };
        fields.push((num, value));
    }
    Ok(fields)
}

pub fn encode_fields(fields: &Fields) -> Vec<u8> {
    let mut out = Vec::new();
    for (num, value) in fields {
        let wire_type: u64 = match value {
            Wire::Varint(_) => 0,
            Wire::Fixed64(_) => 1,
            Wire::Len(_) => 2,
            Wire::Fixed32(_) => 5,
        };
        write_varint(&mut out, (u64::from(*num) << 3) | wire_type);
        match value {
            Wire::Varint(v) => write_varint(&mut out, *v),
            Wire::Fixed64(raw) => out.extend_from_slice(raw),
            Wire::Len(raw) => {
                write_varint(&mut out, u64::try_from(raw.len()).unwrap_or(u64::MAX));
                out.extend_from_slice(raw);
            }
            Wire::Fixed32(raw) => out.extend_from_slice(raw),
        }
    }
    out
}

/// Replace (or insert, keeping field order) a length-delimited token field
/// inside the top-level field-1 message of a request template.
pub fn patch_token(template: &[u8], token_field: u32, token: &str) -> WireResult<Vec<u8>> {
    let mut top = parse_fields(template)?;
    let Some((_, inner_value)) = top
        .iter_mut()
        .find(|(n, v)| *n == 1 && matches!(v, Wire::Len(_)))
    else {
        return Err(WireError::MissingTemplateField);
    };
    let Wire::Len(inner_bytes) = inner_value.clone() else {
        return Err(WireError::MissingTemplateField);
    };
    let mut inner = parse_fields(&inner_bytes)?;
    if let Some(existing) = inner.iter_mut().find(|(n, _)| *n == token_field) {
        existing.1 = Wire::Len(token.as_bytes().to_vec());
    } else {
        let at = inner.partition_point(|(n, _)| *n < token_field);
        inner.insert(at, (token_field, Wire::Len(token.as_bytes().to_vec())));
    }
    *inner_value = Wire::Len(encode_fields(&inner));
    Ok(encode_fields(&top))
}

// --- typed accessors over generic fields -----------------------------------

pub fn get_len(fields: &Fields, num: u32) -> Option<&[u8]> {
    fields
        .iter()
        .rfind(|(n, _)| *n == num)
        .and_then(|(_, v)| match v {
            Wire::Len(raw) => Some(raw.as_slice()),
            Wire::Varint(_) | Wire::Fixed64(_) | Wire::Fixed32(_) => None,
        })
}

pub fn get_all_len(fields: &Fields, num: u32) -> Vec<&[u8]> {
    fields
        .iter()
        .filter(|(n, _)| *n == num)
        .filter_map(|(_, v)| match v {
            Wire::Len(raw) => Some(raw.as_slice()),
            Wire::Varint(_) | Wire::Fixed64(_) | Wire::Fixed32(_) => None,
        })
        .collect()
}

pub fn get_varint(fields: &Fields, num: u32) -> Option<u64> {
    fields
        .iter()
        .rfind(|(n, _)| *n == num)
        .and_then(|(_, v)| match v {
            Wire::Varint(x) => Some(*x),
            Wire::Fixed64(_) | Wire::Len(_) | Wire::Fixed32(_) => None,
        })
}

pub fn get_string(fields: &Fields, num: u32) -> Option<String> {
    get_len(fields, num).and_then(|raw| String::from_utf8(raw.to_vec()).ok())
}

pub fn sub_fields(fields: &Fields, num: u32, depth: usize) -> WireResult<Option<Fields>> {
    if depth > MAX_PROTO_DEPTH {
        return Err(WireError::TooDeep);
    }
    match get_len(fields, num) {
        Some(raw) => Ok(Some(parse_fields(raw)?)),
        None => Ok(None),
    }
}

pub fn nested_string(fields: &Fields, path: &[u32], depth: usize) -> WireResult<Option<String>> {
    let mut current: Option<Fields> = None;
    for (i, num) in path.iter().enumerate() {
        let scope = match &current {
            Some(f) => f,
            None => fields,
        };
        if i + 1 == path.len() {
            return Ok(get_string(scope, *num));
        }
        let next_depth = depth
            .checked_add(i)
            .and_then(|d| d.checked_add(1))
            .ok_or(WireError::TooDeep)?;
        current = sub_fields(scope, *num, next_depth)?;
        if current.is_none() {
            return Ok(None);
        }
    }
    Ok(None)
}

pub fn nested_varint(fields: &Fields, path: &[u32], depth: usize) -> WireResult<Option<u64>> {
    let mut current: Option<Fields> = None;
    for (i, num) in path.iter().enumerate() {
        let scope = match &current {
            Some(f) => f,
            None => fields,
        };
        if i + 1 == path.len() {
            return Ok(get_varint(scope, *num));
        }
        let next_depth = depth
            .checked_add(i)
            .and_then(|d| d.checked_add(1))
            .ok_or(WireError::TooDeep)?;
        current = sub_fields(scope, *num, next_depth)?;
        if current.is_none() {
            return Ok(None);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE: &[u8] = include_bytes!("../../../tests/fixtures/get_library_state.bin");
    const PAGE_INIT: &[u8] = include_bytes!("../../../tests/fixtures/get_library_page_init.bin");
    const PAGE: &[u8] = include_bytes!("../../../tests/fixtures/get_library_page.bin");

    #[test]
    fn empty_token_patch_reproduces_fixture_byte_for_byte() {
        assert_eq!(patch_token(STATE, 6, "").expect("patch"), STATE);
        assert_eq!(patch_token(PAGE_INIT, 4, "").expect("patch"), PAGE_INIT);
        assert_eq!(patch_token(PAGE, 4, "").expect("patch"), PAGE);
        assert_eq!(patch_token(PAGE, 6, "").expect("patch"), PAGE);
    }

    #[test]
    fn patched_token_is_field_exact_and_others_preserved() {
        let patched = patch_token(PAGE_INIT, 4, "RESUME123").expect("patch");
        let top = parse_fields(&patched).expect("parse");
        let inner = sub_fields(&top, 1, 0).expect("sub").expect("inner");
        assert_eq!(get_string(&inner, 4).as_deref(), Some("RESUME123"));
        let orig = parse_fields(PAGE_INIT).expect("parse");
        let orig_inner = sub_fields(&orig, 1, 0).expect("sub").expect("inner");
        assert_eq!(get_string(&orig_inner, 4).as_deref(), Some(""));
        assert_ne!(patched, PAGE_INIT);
    }

    #[test]
    fn truncated_prefixes_never_panic() {
        for fixture in [STATE, PAGE_INIT, PAGE] {
            for end in 0..fixture.len() {
                drop(parse_fields(&fixture[..end]));
                drop(patch_token(&fixture[..end], 6, "x"));
            }
        }
    }

    #[test]
    fn invalid_field_numbers_return_error() {
        let encode_varint_field = |raw_num: u64, val: u64| {
            let mut buf = Vec::new();
            write_varint(&mut buf, raw_num << 3);
            write_varint(&mut buf, val);
            buf
        };

        assert_eq!(
            parse_fields(&encode_varint_field(0, 1)),
            Err(WireError::FieldZero)
        );

        let max_valid = u64::from(MAX_FIELD_NUMBER);
        assert_eq!(
            parse_fields(&encode_varint_field(max_valid, 42)),
            Ok(vec![(MAX_FIELD_NUMBER, Wire::Varint(42))])
        );

        let just_over_max = max_valid + 1;
        assert_eq!(
            parse_fields(&encode_varint_field(just_over_max, 1)),
            Err(WireError::InvalidFieldNumber(just_over_max))
        );

        let over_u32_max = u64::from(u32::MAX) + 1;
        assert_eq!(
            parse_fields(&encode_varint_field(over_u32_max, 1)),
            Err(WireError::InvalidFieldNumber(over_u32_max))
        );

        let max_61_bit = u64::MAX >> 3;
        assert_eq!(
            parse_fields(&encode_varint_field(max_61_bit, 1)),
            Err(WireError::InvalidFieldNumber(max_61_bit))
        );
    }

    #[test]
    fn repeated_scalar_fields_use_last_wins_semantics() {
        let encoded = encode_fields(&vec![
            (1, Wire::Varint(10)),
            (1, Wire::Varint(20)),
            (2, Wire::Len(b"first".to_vec())),
            (2, Wire::Len(b"second".to_vec())),
            (3, Wire::Len(b"old".to_vec())),
            (3, Wire::Len(b"new".to_vec())),
        ]);
        let fields = parse_fields(&encoded).expect("parse");

        assert_eq!(get_varint(&fields, 1), Some(20));
        assert_eq!(get_len(&fields, 2), Some(b"second".as_slice()));
        assert_eq!(get_string(&fields, 3).as_deref(), Some("new"));
        assert_eq!(
            get_all_len(&fields, 2),
            vec![b"first".as_slice(), b"second".as_slice()]
        );
    }

    #[test]
    fn nested_string_and_varint_enforce_caller_depth_cap() {
        let inner = encode_fields(&vec![
            (1, Wire::Len(b"ok".to_vec())),
            (2, Wire::Varint(42)),
        ]);
        let outer = encode_fields(&vec![(1, Wire::Len(inner))]);
        let fields = parse_fields(&outer).expect("parse");

        assert_eq!(
            nested_string(&fields, &[1, 1], 0).expect("depth 0"),
            Some("ok".to_string())
        );
        assert_eq!(
            nested_varint(&fields, &[1, 2], 0).expect("depth 0"),
            Some(42)
        );
        assert_eq!(
            nested_string(&fields, &[1, 1], MAX_PROTO_DEPTH),
            Err(WireError::TooDeep)
        );
        assert_eq!(
            nested_varint(&fields, &[1, 2], MAX_PROTO_DEPTH),
            Err(WireError::TooDeep)
        );
    }
}
