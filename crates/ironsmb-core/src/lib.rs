#![doc = include_str!("../README.md")]

mod cursor;
mod error;

pub use cursor::{ReadCursor, WriteBuf};
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};

/// A type that can be encoded into its SMB wire representation.
pub trait Encode {
    /// Appends the wire representation of `self` to `dst`.
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()>;

    /// Returns a stable name for the encoded structure, used in error messages.
    fn name(&self) -> &'static str;

    /// Returns the exact number of bytes [`Encode::encode`] will write, when cheaply known.
    fn size_hint(&self) -> usize {
        0
    }
}

/// A type that can be decoded from its SMB wire representation.
pub trait Decode<'de>: Sized {
    /// Decodes a value from the cursor, advancing it past the consumed bytes.
    ///
    /// On error, the cursor position is unspecified.
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self>;
}

/// Encodes `value` into a freshly allocated vector.
pub fn encode_vec<T: Encode + ?Sized>(value: &T) -> EncodeResult<Vec<u8>> {
    let mut buf = WriteBuf::with_capacity(value.size_hint());
    value.encode(&mut buf)?;
    Ok(buf.into_inner())
}

/// Decodes a value from `bytes`, requiring that all bytes are consumed.
pub fn decode_exact<'de, T: Decode<'de>>(bytes: &'de [u8]) -> DecodeResult<T> {
    let mut cursor = ReadCursor::new(bytes);
    let value = T::decode(&mut cursor)?;
    if cursor.is_empty() {
        Ok(value)
    } else {
        Err(DecodeError::invalid_field(
            "decode_exact",
            "trailing data",
            "unexpected trailing bytes",
        ))
    }
}

/// Ensures that `cursor` holds at least `size` bytes, or returns a "not enough bytes" error.
#[macro_export]
macro_rules! ensure_size {
    (ctx: $ctx:expr, in: $cursor:expr, size: $size:expr) => {{
        let received = $cursor.len();
        let expected = $size;
        if received < expected {
            return Err($crate::DecodeError::not_enough_bytes($ctx, received, expected));
        }
    }};
}

/// Rounds `value` up to the next multiple of `align` (a power of two).
pub const fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

/// Encodes a string as UTF-16LE without a terminator.
pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Number of bytes of the UTF-16LE encoding of `s`.
pub fn utf16le_len(s: &str) -> usize {
    s.encode_utf16().count() * 2
}

/// Decodes UTF-16LE bytes; unpaired surrogates are replaced with U+FFFD.
pub fn from_utf16le(context: &'static str, bytes: &[u8]) -> DecodeResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DecodeError::invalid_field(context, "string", "odd UTF-16 byte length"));
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    Ok(char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// Returns `len` bytes at `offset` of `message` (offsets in SMB2 are relative to the start of the header).
pub fn slice_at<'a>(context: &'static str, message: &'a [u8], offset: usize, len: usize) -> DecodeResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| DecodeError::invalid_field(context, "offset", "buffer offset overflows"))?;
    message.get(offset..end).ok_or_else(|| {
        DecodeError::invalid_field(
            context,
            "offset",
            format!("buffer [{offset}..{end}] outside of a {}-byte message", message.len()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip() {
        let bytes = utf16le("dir\\fïle.txt");
        assert_eq!(bytes.len(), utf16le_len("dir\\fïle.txt"));
        assert_eq!(from_utf16le("test", &bytes).unwrap(), "dir\\fïle.txt");
        assert!(from_utf16le("test", &[0x41]).is_err());
    }

    #[test]
    fn alignment() {
        assert_eq!(align_up(0, 8), 0);
        assert_eq!(align_up(1, 8), 8);
        assert_eq!(align_up(8, 8), 8);
        assert_eq!(align_up(13, 4), 16);
    }

    #[test]
    fn slices() {
        let msg = [0u8, 1, 2, 3];
        assert_eq!(slice_at("t", &msg, 1, 2).unwrap(), &[1, 2]);
        assert!(slice_at("t", &msg, 3, 2).is_err());
        assert!(slice_at("t", &msg, usize::MAX, 2).is_err());
        assert_eq!(slice_at("t", &msg, 100, 0).unwrap(), &[] as &[u8]);
    }
}
