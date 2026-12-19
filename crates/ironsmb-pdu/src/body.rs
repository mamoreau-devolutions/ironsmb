//! Helpers shared by the message body codecs.

pub(crate) use ironsmb_core::slice_at;
use ironsmb_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

/// Reads `StructureSize` and checks it.
pub(crate) fn read_structure_size(src: &mut ReadCursor<'_>, context: &'static str, expected: u16) -> DecodeResult<()> {
    let size = src.read_u16()?;
    if size == expected {
        Ok(())
    } else {
        Err(DecodeError::invalid_field(
            context,
            "StructureSize",
            format!("expected {expected}, got {size}"),
        ))
    }
}

/// Converts a buffer offset (relative to the header) to `u16`.
pub(crate) fn offset_u16(context: &'static str, offset: usize) -> EncodeResult<u16> {
    u16::try_from(offset).map_err(|_| EncodeError::invalid_field(context, "offset", "offset does not fit in 16 bits"))
}

pub(crate) fn len_u16(context: &'static str, len: usize) -> EncodeResult<u16> {
    u16::try_from(len).map_err(|_| EncodeError::invalid_field(context, "length", "buffer longer than 65535 bytes"))
}

pub(crate) fn len_u32(context: &'static str, len: usize) -> EncodeResult<u32> {
    u32::try_from(len).map_err(|_| EncodeError::invalid_field(context, "length", "buffer longer than 4 GiB"))
}

/// Writes the variable part of a body whose `StructureSize` counts one byte of it: when `data` is empty a
/// padding byte is written so the message has the advertised size.
pub(crate) fn write_variable(dst: &mut WriteBuf, data: &[u8]) {
    if data.is_empty() {
        dst.write_u8(0);
    } else {
        dst.write_slice(data);
    }
}
