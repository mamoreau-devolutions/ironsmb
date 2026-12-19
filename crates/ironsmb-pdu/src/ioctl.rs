//! SMB2 IOCTL ([MS-SMB2] 2.2.31, 2.2.32) and the structures of FSCTL_VALIDATE_NEGOTIATE_INFO.

use bitflags::bitflags;
use ironsmb_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf, align_up};

use crate::body::{len_u16, len_u32, read_structure_size, slice_at};
use crate::{Capabilities, Dialect, FileId, SecurityMode};

bitflags! {
    /// IOCTL flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct IoctlFlags: u32 {
        /// The request is an FSCTL (otherwise an IOCTL).
        const IS_FSCTL = 0x0000_0001;
    }
}

/// SMB2 IOCTL Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IoctlRequest {
    pub ctl_code: u32,
    pub file_id: FileId,
    pub input: Vec<u8>,
    pub max_input_response: u32,
    pub max_output_response: u32,
    pub flags: IoctlFlags,
}

impl IoctlRequest {
    pub const STRUCTURE_SIZE: u16 = 57;
    const CTX: &'static str = "IoctlRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
        dst.write_u32(self.ctl_code);
        self.file_id.encode(dst);
        let input_offset = if self.input.is_empty() { 0 } else { dst.len() + 32 };
        dst.write_u32(input_offset as u32);
        dst.write_u32(len_u32(Self::CTX, self.input.len())?);
        dst.write_u32(self.max_input_response);
        dst.write_u32(0); // OutputOffset
        dst.write_u32(0); // OutputCount
        dst.write_u32(self.max_output_response);
        dst.write_u32(self.flags.bits());
        dst.write_u32(0);
        if self.input.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.input);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        src.advance(2)?;
        let ctl_code = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        let input_offset = src.read_u32()? as usize;
        let input_count = src.read_u32()? as usize;
        let max_input_response = src.read_u32()?;
        src.advance(8)?;
        let max_output_response = src.read_u32()?;
        let flags = IoctlFlags::from_bits_retain(src.read_u32()?);
        Ok(Self {
            ctl_code,
            file_id,
            input: slice_at(Self::CTX, message, input_offset, input_count)?.to_vec(),
            max_input_response,
            max_output_response,
            flags,
        })
    }
}

/// SMB2 IOCTL Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IoctlResponse {
    pub ctl_code: u32,
    pub file_id: FileId,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
}

impl IoctlResponse {
    pub const STRUCTURE_SIZE: u16 = 49;
    const CTX: &'static str = "IoctlResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
        dst.write_u32(self.ctl_code);
        self.file_id.encode(dst);
        let input_offset = dst.len() + 24;
        let output_offset = align_up(input_offset + self.input.len(), 8);
        dst.write_u32(input_offset as u32);
        dst.write_u32(len_u32(Self::CTX, self.input.len())?);
        dst.write_u32(output_offset as u32);
        dst.write_u32(len_u32(Self::CTX, self.output.len())?);
        dst.write_u32(0); // Flags
        dst.write_u32(0);
        dst.write_slice(&self.input);
        dst.write_zeroes(output_offset - dst.len());
        dst.write_slice(&self.output);
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        src.advance(2)?;
        let ctl_code = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        let input_offset = src.read_u32()? as usize;
        let input_count = src.read_u32()? as usize;
        let output_offset = src.read_u32()? as usize;
        let output_count = src.read_u32()? as usize;
        Ok(Self {
            ctl_code,
            file_id,
            input: slice_at(Self::CTX, message, input_offset, input_count)?.to_vec(),
            output: slice_at(Self::CTX, message, output_offset, output_count)?.to_vec(),
        })
    }
}

/// Input of FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidateNegotiateInfoRequest {
    pub capabilities: Capabilities,
    pub guid: [u8; 16],
    pub security_mode: SecurityMode,
    pub dialects: Vec<Dialect>,
}

impl ValidateNegotiateInfoRequest {
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        dst.write_u32(self.capabilities.bits());
        dst.write_slice(&self.guid);
        dst.write_u16(self.security_mode.bits());
        dst.write_u16(len_u16("ValidateNegotiateInfoRequest", self.dialects.len())?);
        for dialect in &self.dialects {
            dst.write_u16(dialect.0);
        }
        Ok(dst.into_inner())
    }

    pub fn decode(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        let capabilities = Capabilities::from_bits_retain(src.read_u32()?);
        let guid = src.read_array()?;
        let security_mode = SecurityMode::from_bits_retain(src.read_u16()?);
        let count = usize::from(src.read_u16()?);
        let dialects = (0..count)
            .map(|_| src.read_u16().map(Dialect))
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            capabilities,
            guid,
            security_mode,
            dialects,
        })
    }
}

/// Output of FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.32.6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidateNegotiateInfoResponse {
    pub capabilities: Capabilities,
    pub guid: [u8; 16],
    pub security_mode: SecurityMode,
    pub dialect: Dialect,
}

impl ValidateNegotiateInfoResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u32(self.capabilities.bits());
        dst.write_slice(&self.guid);
        dst.write_u16(self.security_mode.bits());
        dst.write_u16(self.dialect.0);
        dst.into_inner()
    }

    pub fn decode(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        Ok(Self {
            capabilities: Capabilities::from_bits_retain(src.read_u32()?),
            guid: src.read_array()?,
            security_mode: SecurityMode::from_bits_retain(src.read_u16()?),
            dialect: Dialect(src.read_u16()?),
        })
    }
}
