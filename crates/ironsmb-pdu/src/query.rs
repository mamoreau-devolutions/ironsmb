//! SMB2 QUERY_DIRECTORY ([MS-SMB2] 2.2.33, 2.2.34), CHANGE_NOTIFY (2.2.35, 2.2.36),
//! QUERY_INFO (2.2.37, 2.2.38) and SET_INFO (2.2.39, 2.2.40).

use bitflags::bitflags;
use ironsmb_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::FileId;
use crate::body::{len_u16, len_u32, offset_u16, read_structure_size, slice_at};
use crate::fscc::{FileInformationClass, InfoType};

bitflags! {
    /// QUERY_DIRECTORY flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct QueryDirectoryFlags: u8 {
        const RESTART_SCANS = 0x01;
        const RETURN_SINGLE_ENTRY = 0x02;
        const INDEX_SPECIFIED = 0x04;
        const REOPEN = 0x10;
    }
}

/// SMB2 QUERY_DIRECTORY Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryDirectoryRequest {
    pub file_information_class: FileInformationClass,
    pub flags: QueryDirectoryFlags,
    pub file_index: u32,
    pub file_id: FileId,
    pub output_buffer_length: u32,
    /// Search pattern, such as `*`.
    pub pattern: String,
}

impl QueryDirectoryRequest {
    pub const STRUCTURE_SIZE: u16 = 33;
    const CTX: &'static str = "QueryDirectoryRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let pattern = ironsmb_core::utf16le(&self.pattern);
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.file_information_class.0);
        dst.write_u8(self.flags.bits());
        dst.write_u32(self.file_index);
        self.file_id.encode(dst);
        let offset = dst.len() + 8;
        dst.write_u16(if pattern.is_empty() {
            0
        } else {
            offset_u16(Self::CTX, offset)?
        });
        dst.write_u16(len_u16(Self::CTX, pattern.len())?);
        dst.write_u32(self.output_buffer_length);
        if pattern.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&pattern);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let file_information_class = FileInformationClass(src.read_u8()?);
        let flags = QueryDirectoryFlags::from_bits_retain(src.read_u8()?);
        let file_index = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        let offset = usize::from(src.read_u16()?);
        let len = usize::from(src.read_u16()?);
        let output_buffer_length = src.read_u32()?;
        let pattern = ironsmb_core::from_utf16le(Self::CTX, slice_at(Self::CTX, message, offset, len)?)?;
        Ok(Self {
            file_information_class,
            flags,
            file_index,
            file_id,
            output_buffer_length,
            pattern,
        })
    }
}

/// Response body shared by QUERY_DIRECTORY, CHANGE_NOTIFY and QUERY_INFO: an output buffer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OutputBufferResponse {
    pub buffer: Vec<u8>,
}

impl OutputBufferResponse {
    pub const STRUCTURE_SIZE: u16 = 9;
    const CTX: &'static str = "OutputBufferResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        let offset = dst.len() + 6;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u32(len_u32(Self::CTX, self.buffer.len())?);
        if self.buffer.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.buffer);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let offset = usize::from(src.read_u16()?);
        let len = src.read_u32()? as usize;
        Ok(Self {
            buffer: slice_at(Self::CTX, message, offset, len)?.to_vec(),
        })
    }
}

bitflags! {
    /// CHANGE_NOTIFY flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ChangeNotifyFlags: u16 {
        const WATCH_TREE = 0x0001;
    }
}

bitflags! {
    /// What changes CHANGE_NOTIFY reports.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct CompletionFilter: u32 {
        const FILE_NAME = 0x0000_0001;
        const DIR_NAME = 0x0000_0002;
        const ATTRIBUTES = 0x0000_0004;
        const SIZE = 0x0000_0008;
        const LAST_WRITE = 0x0000_0010;
        const LAST_ACCESS = 0x0000_0020;
        const CREATION = 0x0000_0040;
        const EA = 0x0000_0080;
        const SECURITY = 0x0000_0100;
        const STREAM_NAME = 0x0000_0200;
        const STREAM_SIZE = 0x0000_0400;
        const STREAM_WRITE = 0x0000_0800;
    }
}

/// SMB2 CHANGE_NOTIFY Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChangeNotifyRequest {
    pub flags: ChangeNotifyFlags,
    pub output_buffer_length: u32,
    pub file_id: FileId,
    pub completion_filter: CompletionFilter,
}

impl ChangeNotifyRequest {
    pub const STRUCTURE_SIZE: u16 = 32;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.flags.bits());
        dst.write_u32(self.output_buffer_length);
        self.file_id.encode(dst);
        dst.write_u32(self.completion_filter.bits());
        dst.write_u32(0);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "ChangeNotifyRequest", Self::STRUCTURE_SIZE)?;
        Ok(Self {
            flags: ChangeNotifyFlags::from_bits_retain(src.read_u16()?),
            output_buffer_length: src.read_u32()?,
            file_id: FileId::decode(src)?,
            completion_filter: CompletionFilter::from_bits_retain(src.read_u32()?),
        })
    }
}

/// SMB2 QUERY_INFO Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryInfoRequest {
    pub info_type: InfoType,
    /// A [`FileInformationClass`] or [`FsInformationClass`](crate::fscc::FsInformationClass) value.
    pub file_info_class: u8,
    pub output_buffer_length: u32,
    pub input: Vec<u8>,
    /// Security information flags (`OWNER_SECURITY_INFORMATION`...) for security queries.
    pub additional_information: u32,
    pub flags: u32,
    pub file_id: FileId,
}

impl QueryInfoRequest {
    pub const STRUCTURE_SIZE: u16 = 41;
    const CTX: &'static str = "QueryInfoRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.info_type.0);
        dst.write_u8(self.file_info_class);
        dst.write_u32(self.output_buffer_length);
        let offset = dst.len() + 32;
        dst.write_u16(if self.input.is_empty() {
            0
        } else {
            offset_u16(Self::CTX, offset)?
        });
        dst.write_u16(0);
        dst.write_u32(len_u32(Self::CTX, self.input.len())?);
        dst.write_u32(self.additional_information);
        dst.write_u32(self.flags);
        self.file_id.encode(dst);
        if self.input.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.input);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let info_type = InfoType(src.read_u8()?);
        let file_info_class = src.read_u8()?;
        let output_buffer_length = src.read_u32()?;
        let input_offset = usize::from(src.read_u16()?);
        src.advance(2)?;
        let input_len = src.read_u32()? as usize;
        let additional_information = src.read_u32()?;
        let flags = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        Ok(Self {
            info_type,
            file_info_class,
            output_buffer_length,
            input: slice_at(Self::CTX, message, input_offset, input_len)?.to_vec(),
            additional_information,
            flags,
            file_id,
        })
    }
}

/// SMB2 SET_INFO Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetInfoRequest {
    pub info_type: InfoType,
    pub file_info_class: u8,
    pub additional_information: u32,
    pub file_id: FileId,
    pub buffer: Vec<u8>,
}

impl SetInfoRequest {
    pub const STRUCTURE_SIZE: u16 = 33;
    const CTX: &'static str = "SetInfoRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.info_type.0);
        dst.write_u8(self.file_info_class);
        dst.write_u32(len_u32(Self::CTX, self.buffer.len())?);
        let offset = dst.len() + 24;
        dst.write_u16(offset_u16(Self::CTX, offset)?);
        dst.write_u16(0);
        dst.write_u32(self.additional_information);
        self.file_id.encode(dst);
        if self.buffer.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&self.buffer);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let info_type = InfoType(src.read_u8()?);
        let file_info_class = src.read_u8()?;
        let len = src.read_u32()? as usize;
        let offset = usize::from(src.read_u16()?);
        src.advance(2)?;
        let additional_information = src.read_u32()?;
        let file_id = FileId::decode(src)?;
        Ok(Self {
            info_type,
            file_info_class,
            additional_information,
            file_id,
            buffer: slice_at(Self::CTX, message, offset, len)?.to_vec(),
        })
    }
}

/// SMB2 SET_INFO Response: `StructureSize` (2) only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetInfoResponse;

impl SetInfoResponse {
    pub const STRUCTURE_SIZE: u16 = 2;

    #[expect(clippy::unused_self, reason = "same shape as the other bodies")]
    pub(crate) fn encode_body(self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "SetInfoResponse", Self::STRUCTURE_SIZE)?;
        Ok(Self)
    }
}
