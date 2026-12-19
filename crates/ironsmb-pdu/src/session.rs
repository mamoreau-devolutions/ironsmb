//! SMB2 SESSION_SETUP ([MS-SMB2] 2.2.5, 2.2.6) and LOGOFF (2.2.7, 2.2.8).

use bitflags::bitflags;
use ironsmb_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::body::{len_u16, offset_u16, read_structure_size, slice_at, write_variable};
use crate::{Capabilities, SecurityMode};

bitflags! {
    /// SESSION_SETUP request flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SessionSetupFlags: u8 {
        const BINDING = 0x01;
    }
}

bitflags! {
    /// SESSION_SETUP response flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SessionFlags: u16 {
        const IS_GUEST = 0x0001;
        const IS_NULL = 0x0002;
        const ENCRYPT_DATA = 0x0004;
    }
}

/// SMB2 SESSION_SETUP Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionSetupRequest {
    pub flags: SessionSetupFlags,
    /// Only the low byte of [`SecurityMode`] is sent.
    pub security_mode: SecurityMode,
    pub capabilities: Capabilities,
    pub channel: u32,
    pub previous_session_id: u64,
    /// GSS token.
    pub security_buffer: Vec<u8>,
}

impl SessionSetupRequest {
    pub const STRUCTURE_SIZE: u16 = 25;
    const CTX: &'static str = "SessionSetupRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.flags.bits());
        dst.write_u8(self.security_mode.bits() as u8);
        dst.write_u32(self.capabilities.bits());
        dst.write_u32(self.channel);
        let offset = dst.len() + 12;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u16(len_u16(Self::CTX, self.security_buffer.len())?);
        dst.write_u64(self.previous_session_id);
        write_variable(dst, &self.security_buffer);
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let flags = SessionSetupFlags::from_bits_retain(src.read_u8()?);
        let security_mode = SecurityMode::from_bits_retain(u16::from(src.read_u8()?));
        let capabilities = Capabilities::from_bits_retain(src.read_u32()?);
        let channel = src.read_u32()?;
        let offset = usize::from(src.read_u16()?);
        let len = usize::from(src.read_u16()?);
        let previous_session_id = src.read_u64()?;
        Ok(Self {
            flags,
            security_mode,
            capabilities,
            channel,
            previous_session_id,
            security_buffer: slice_at(Self::CTX, message, offset, len)?.to_vec(),
        })
    }
}

/// SMB2 SESSION_SETUP Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionSetupResponse {
    pub session_flags: SessionFlags,
    /// GSS token.
    pub security_buffer: Vec<u8>,
}

impl SessionSetupResponse {
    pub const STRUCTURE_SIZE: u16 = 9;
    const CTX: &'static str = "SessionSetupResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.session_flags.bits());
        let offset = dst.len() + 4;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u16(len_u16(Self::CTX, self.security_buffer.len())?);
        write_variable(dst, &self.security_buffer);
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let session_flags = SessionFlags::from_bits_retain(src.read_u16()?);
        let offset = usize::from(src.read_u16()?);
        let len = usize::from(src.read_u16()?);
        Ok(Self {
            session_flags,
            security_buffer: slice_at(Self::CTX, message, offset, len)?.to_vec(),
        })
    }
}

/// Bodies made of `StructureSize` (4) and a reserved `u16`: LOGOFF, TREE_DISCONNECT, ECHO, CANCEL, FLUSH
/// response and LOCK response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EmptyBody;

impl EmptyBody {
    pub const STRUCTURE_SIZE: u16 = 4;

    #[expect(clippy::unused_self, reason = "same shape as the other bodies")]
    pub(crate) fn encode_body(self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>, context: &'static str) -> DecodeResult<Self> {
        read_structure_size(src, context, Self::STRUCTURE_SIZE)?;
        // Some servers omit the reserved field.
        let _ = src.read_u16();
        Ok(Self)
    }
}
