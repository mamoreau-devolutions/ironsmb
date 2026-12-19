//! SMB2 READ ([MS-SMB2] 2.2.19, 2.2.20), WRITE (2.2.21, 2.2.22) and LOCK (2.2.26, 2.2.27).

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::FileId;
use crate::body::{len_u16, len_u32, offset_u16, read_structure_size, slice_at};

/// SMB2 READ Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadRequest {
    pub padding: u8,
    pub flags: u8,
    pub length: u32,
    pub offset: u64,
    pub file_id: FileId,
    pub minimum_count: u32,
    pub remaining_bytes: u32,
}

impl ReadRequest {
    pub const STRUCTURE_SIZE: u16 = 49;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.padding);
        dst.write_u8(self.flags);
        dst.write_u32(self.length);
        dst.write_u64(self.offset);
        self.file_id.encode(dst);
        dst.write_u32(self.minimum_count);
        dst.write_u32(0); // Channel
        dst.write_u32(self.remaining_bytes);
        dst.write_u16(0); // ReadChannelInfoOffset
        dst.write_u16(0); // ReadChannelInfoLength
        dst.write_u8(0); // Buffer
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "ReadRequest", Self::STRUCTURE_SIZE)?;
        let padding = src.read_u8()?;
        let flags = src.read_u8()?;
        let length = src.read_u32()?;
        let offset = src.read_u64()?;
        let file_id = FileId::decode(src)?;
        let minimum_count = src.read_u32()?;
        src.advance(4)?;
        let remaining_bytes = src.read_u32()?;
        Ok(Self {
            padding,
            flags,
            length,
            offset,
            file_id,
            minimum_count,
            remaining_bytes,
        })
    }
}

/// SMB2 READ Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadResponse {
    pub data_remaining: u32,
    pub data: Vec<u8>,
}

impl ReadResponse {
    pub const STRUCTURE_SIZE: u16 = 17;
    const CTX: &'static str = "ReadResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        let offset = dst.len() + 14;
        dst.write_u8(u8::try_from(offset).map_err(|_| {
            ironsmb_core::EncodeError::invalid_field(Self::CTX, "DataOffset", "offset does not fit in 8 bits")
        })?);
        dst.write_u8(0);
        dst.write_u32(len_u32(Self::CTX, self.data.len())?);
        dst.write_u32(self.data_remaining);
        dst.write_u32(0);
        if self.data.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.data);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let offset = usize::from(src.read_u8()?);
        src.advance(1)?;
        let len = src.read_u32()? as usize;
        let data_remaining = src.read_u32()?;
        Ok(Self {
            data_remaining,
            data: slice_at(Self::CTX, message, offset, len)?.to_vec(),
        })
    }
}

bitflags! {
    /// WRITE request flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct WriteFlags: u32 {
        const WRITE_THROUGH = 0x0000_0001;
        const WRITE_UNBUFFERED = 0x0000_0002;
    }
}

/// SMB2 WRITE Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteRequest {
    pub offset: u64,
    pub file_id: FileId,
    pub remaining_bytes: u32,
    pub flags: WriteFlags,
    pub data: Vec<u8>,
}

impl WriteRequest {
    pub const STRUCTURE_SIZE: u16 = 49;
    const CTX: &'static str = "WriteRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        let offset = dst.len() + 46;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u32(len_u32(Self::CTX, self.data.len())?);
        dst.write_u64(self.offset);
        self.file_id.encode(dst);
        dst.write_u32(0); // Channel
        dst.write_u32(self.remaining_bytes);
        dst.write_u16(0); // WriteChannelInfoOffset
        dst.write_u16(0); // WriteChannelInfoLength
        dst.write_u32(self.flags.bits());
        if self.data.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.data);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let data_offset = usize::from(src.read_u16()?);
        let len = src.read_u32()? as usize;
        let offset = src.read_u64()?;
        let file_id = FileId::decode(src)?;
        src.advance(4)?;
        let remaining_bytes = src.read_u32()?;
        src.advance(4)?;
        let flags = WriteFlags::from_bits_retain(src.read_u32()?);
        Ok(Self {
            offset,
            file_id,
            remaining_bytes,
            flags,
            data: slice_at(Self::CTX, message, data_offset, len)?.to_vec(),
        })
    }
}

/// SMB2 WRITE Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteResponse {
    pub count: u32,
    pub remaining: u32,
}

impl WriteResponse {
    pub const STRUCTURE_SIZE: u16 = 17;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
        dst.write_u32(self.count);
        dst.write_u32(self.remaining);
        dst.write_u16(0);
        dst.write_u16(0);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "WriteResponse", Self::STRUCTURE_SIZE)?;
        src.advance(2)?;
        Ok(Self {
            count: src.read_u32()?,
            remaining: src.read_u32()?,
        })
    }
}

bitflags! {
    /// Flags of a lock element.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct LockFlags: u32 {
        const SHARED_LOCK = 0x0000_0001;
        const EXCLUSIVE_LOCK = 0x0000_0002;
        const UNLOCK = 0x0000_0004;
        const FAIL_IMMEDIATELY = 0x0000_0010;
    }
}

/// A byte range to lock or unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockElement {
    pub offset: u64,
    pub length: u64,
    pub flags: LockFlags,
}

/// SMB2 LOCK Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockRequest {
    pub lock_sequence: u32,
    pub file_id: FileId,
    pub locks: Vec<LockElement>,
}

impl LockRequest {
    pub const STRUCTURE_SIZE: u16 = 48;
    const CTX: &'static str = "LockRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        if self.locks.is_empty() {
            return Err(ironsmb_core::EncodeError::invalid_field(
                Self::CTX,
                "Locks",
                "at least one lock",
            ));
        }
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(len_u16(Self::CTX, self.locks.len())?);
        dst.write_u32(self.lock_sequence);
        self.file_id.encode(dst);
        for lock in &self.locks {
            dst.write_u64(lock.offset);
            dst.write_u64(lock.length);
            dst.write_u32(lock.flags.bits());
            dst.write_u32(0);
        }
        Ok(())
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let count = usize::from(src.read_u16()?);
        if count == 0 {
            return Err(DecodeError::invalid_field(Self::CTX, "LockCount", "zero"));
        }
        let lock_sequence = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        let locks = (0..count)
            .map(|_| {
                let lock = LockElement {
                    offset: src.read_u64()?,
                    length: src.read_u64()?,
                    flags: LockFlags::from_bits_retain(src.read_u32()?),
                };
                src.advance(4)?;
                Ok(lock)
            })
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            lock_sequence,
            file_id,
            locks,
        })
    }
}
