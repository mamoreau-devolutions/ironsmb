//! SMB2 ERROR Response ([MS-SMB2] 2.2.2).

use ironsmb_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::body::{len_u32, read_structure_size};

/// SMB2 ERROR Response, sent with an error status (and for interim `STATUS_PENDING` responses).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrorResponse {
    pub error_context_count: u8,
    /// Error data: error contexts for 3.1.1, or a single structure such as the symbolic link error response.
    pub error_data: Vec<u8>,
}

impl ErrorResponse {
    pub const STRUCTURE_SIZE: u16 = 9;
    const CTX: &'static str = "ErrorResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.error_context_count);
        dst.write_u8(0);
        dst.write_u32(len_u32(Self::CTX, self.error_data.len())?);
        if self.error_data.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.error_data);
        }
        Ok(())
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let error_context_count = src.read_u8()?;
        src.advance(1)?;
        let len = src.read_u32()? as usize;
        // Some servers send fewer bytes than ByteCount announces (or omit the padding byte).
        let available = len.min(src.len());
        Ok(Self {
            error_context_count,
            error_data: src.read_slice(available)?.to_vec(),
        })
    }
}
