//! SMB2 TREE_CONNECT ([MS-SMB2] 2.2.9, 2.2.10).

use bitflags::bitflags;
use ironsmb_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::body::{len_u16, offset_u16, read_structure_size, slice_at, write_variable};
use crate::fscc::AccessMask;

/// SMB2 TREE_CONNECT Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeConnectRequest {
    /// `Flags` (3.1.1) or `Reserved`.
    pub flags: u16,
    /// UNC path of the share, such as `\\server\share`.
    pub path: String,
}

impl TreeConnectRequest {
    pub const STRUCTURE_SIZE: u16 = 9;
    const CTX: &'static str = "TreeConnectRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let path = ironsmb_core::utf16le(&self.path);
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.flags);
        let offset = dst.len() + 4;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u16(len_u16(Self::CTX, path.len())?);
        write_variable(dst, &path);
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let flags = src.read_u16()?;
        let offset = usize::from(src.read_u16()?);
        let len = usize::from(src.read_u16()?);
        let path = ironsmb_core::from_utf16le(Self::CTX, slice_at(Self::CTX, message, offset, len)?)?;
        Ok(Self { flags, path })
    }
}

/// Type of a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareType(pub u8);

impl ShareType {
    pub const DISK: Self = Self(0x01);
    pub const PIPE: Self = Self(0x02);
    pub const PRINT: Self = Self(0x03);
}

impl Default for ShareType {
    fn default() -> Self {
        Self::DISK
    }
}

bitflags! {
    /// `ShareFlags` of TREE_CONNECT responses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ShareFlags: u32 {
        const MANUAL_CACHING = 0x0000_0000;
        const AUTO_CACHING = 0x0000_0010;
        const VDO_CACHING = 0x0000_0020;
        const NO_CACHING = 0x0000_0030;
        const DFS = 0x0000_0001;
        const DFS_ROOT = 0x0000_0002;
        const RESTRICT_EXCLUSIVE_OPENS = 0x0000_0100;
        const FORCE_SHARED_DELETE = 0x0000_0200;
        const ALLOW_NAMESPACE_CACHING = 0x0000_0400;
        const ACCESS_BASED_DIRECTORY_ENUM = 0x0000_0800;
        const FORCE_LEVELII_OPLOCK = 0x0000_1000;
        const ENABLE_HASH_V1 = 0x0000_2000;
        const ENABLE_HASH_V2 = 0x0000_4000;
        const ENCRYPT_DATA = 0x0000_8000;
        const IDENTITY_REMOTING = 0x0004_0000;
        const COMPRESS_DATA = 0x0010_0000;
        const ISOLATED_TRANSPORT = 0x0020_0000;
    }
}

bitflags! {
    /// `Capabilities` of TREE_CONNECT responses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ShareCapabilities: u32 {
        const DFS = 0x0000_0008;
        const CONTINUOUS_AVAILABILITY = 0x0000_0010;
        const SCALEOUT = 0x0000_0020;
        const CLUSTER = 0x0000_0040;
        const ASYMMETRIC = 0x0000_0080;
        const REDIRECT_TO_OWNER = 0x0000_0100;
    }
}

/// SMB2 TREE_CONNECT Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeConnectResponse {
    pub share_type: ShareType,
    pub share_flags: ShareFlags,
    pub capabilities: ShareCapabilities,
    pub maximal_access: AccessMask,
}

impl TreeConnectResponse {
    pub const STRUCTURE_SIZE: u16 = 16;
    const CTX: &'static str = "TreeConnectResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.share_type.0);
        dst.write_u8(0);
        dst.write_u32(self.share_flags.bits());
        dst.write_u32(self.capabilities.bits());
        dst.write_u32(self.maximal_access.bits());
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let share_type = ShareType(src.read_u8()?);
        src.advance(1)?;
        Ok(Self {
            share_type,
            share_flags: ShareFlags::from_bits_retain(src.read_u32()?),
            capabilities: ShareCapabilities::from_bits_retain(src.read_u32()?),
            maximal_access: AccessMask::from_bits_retain(src.read_u32()?),
        })
    }
}
