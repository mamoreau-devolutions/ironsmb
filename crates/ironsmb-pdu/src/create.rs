//! SMB2 CREATE ([MS-SMB2] 2.2.13, 2.2.14), CLOSE (2.2.15, 2.2.16) and FLUSH (2.2.17, 2.2.18).

use core::fmt;

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, align_up};

use crate::body::{len_u16, len_u32, offset_u16, read_structure_size, slice_at};
use crate::fscc::{
    AccessMask, CreateAction, CreateDisposition, CreateOptions, FileAttributes, FileTime, ImpersonationLevel,
    OplockLevel, ShareAccess,
};

/// An SMB2 file handle.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FileId {
    pub persistent: u64,
    pub volatile: u64,
}

impl FileId {
    /// The handle of the previous operation in a related compound chain.
    pub const RELATED: Self = Self {
        persistent: u64::MAX,
        volatile: u64::MAX,
    };

    pub fn encode(self, dst: &mut WriteBuf) {
        dst.write_u64(self.persistent);
        dst.write_u64(self.volatile);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            persistent: src.read_u64()?,
            volatile: src.read_u64()?,
        })
    }
}

impl fmt::Debug for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileId({:016x}:{:016x})", self.persistent, self.volatile)
    }
}

/// A create context: a named blob attached to CREATE requests and responses ([MS-SMB2] 2.2.13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateContext {
    /// Usually a 4-byte ASCII tag such as `MxAc` or `QFid`, or a 16-byte GUID.
    pub name: Vec<u8>,
    pub data: Vec<u8>,
}

impl CreateContext {
    /// Query maximal access (`SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST`).
    pub const QUERY_MAXIMAL_ACCESS: &'static [u8; 4] = b"MxAc";
    /// Query the on-disk file id (`SMB2_CREATE_QUERY_ON_DISK_ID`).
    pub const QUERY_ON_DISK_ID: &'static [u8; 4] = b"QFid";
    /// Durable handle request (`SMB2_CREATE_DURABLE_HANDLE_REQUEST`).
    pub const DURABLE_HANDLE_REQUEST: &'static [u8; 4] = b"DHnQ";
    /// Durable handle reconnect (`SMB2_CREATE_DURABLE_HANDLE_RECONNECT`).
    pub const DURABLE_HANDLE_RECONNECT: &'static [u8; 4] = b"DHnC";
    /// Durable handle request, version 2 (`SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2`, SMB 3.x).
    pub const DURABLE_HANDLE_REQUEST_V2: &'static [u8; 4] = b"DH2Q";
    /// Durable handle reconnect, version 2 (`SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2`, SMB 3.x).
    pub const DURABLE_HANDLE_RECONNECT_V2: &'static [u8; 4] = b"DH2C";
    /// Lease request (`SMB2_CREATE_REQUEST_LEASE`).
    pub const REQUEST_LEASE: &'static [u8; 4] = b"RqLs";
    /// Timewarp token (`SMB2_CREATE_TIMEWARP_TOKEN`).
    pub const TIMEWARP_TOKEN: &'static [u8; 4] = b"TWrp";

    pub fn new(name: &[u8], data: Vec<u8>) -> Self {
        Self {
            name: name.to_vec(),
            data,
        }
    }

    fn encode_list(contexts: &[Self], dst: &mut WriteBuf) -> EncodeResult<()> {
        const CTX: &str = "CreateContext";
        for (i, context) in contexts.iter().enumerate() {
            let start = dst.len();
            dst.write_u32(0); // Next
            let name_offset = 16usize;
            dst.write_u16(offset_u16(CTX, name_offset)?);
            dst.write_u16(len_u16(CTX, context.name.len())?);
            dst.write_u16(0);
            let data_offset = if context.data.is_empty() {
                0
            } else {
                align_up(name_offset + context.name.len(), 8)
            };
            dst.write_u16(offset_u16(CTX, data_offset)?);
            dst.write_u32(len_u32(CTX, context.data.len())?);
            dst.write_slice(&context.name);
            if !context.data.is_empty() {
                dst.write_zeroes(start + data_offset - dst.len());
                dst.write_slice(&context.data);
            }
            if i + 1 < contexts.len() {
                dst.write_zeroes(align_up(dst.len() - start, 8) - (dst.len() - start));
                let next = (dst.len() - start) as u32;
                dst.patch_u32(start, next);
            }
        }
        Ok(())
    }

    fn decode_list(buffer: &[u8]) -> DecodeResult<Vec<Self>> {
        const CTX: &str = "CreateContext";
        let mut contexts = Vec::new();
        let mut pos = 0usize;
        while pos < buffer.len() {
            let entry = &buffer[pos..];
            let mut src = ReadCursor::new(entry);
            let next = src.read_u32()? as usize;
            let name_offset = usize::from(src.read_u16()?);
            let name_len = usize::from(src.read_u16()?);
            src.advance(2)?;
            let data_offset = usize::from(src.read_u16()?);
            let data_len = src.read_u32()? as usize;
            let name = slice_at(CTX, entry, name_offset, name_len)?.to_vec();
            let data = slice_at(CTX, entry, data_offset, data_len)?.to_vec();
            contexts.push(Self { name, data });
            if next == 0 {
                break;
            }
            if next < 16 {
                return Err(DecodeError::invalid_field(CTX, "Next", "offset smaller than a context"));
            }
            pos += next;
        }
        Ok(contexts)
    }
}

/// Finds a create context by name.
pub fn find_create_context<'a>(contexts: &'a [CreateContext], name: &[u8]) -> Option<&'a CreateContext> {
    contexts.iter().find(|c| c.name == name)
}

/// SMB2 CREATE Request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CreateRequest {
    pub requested_oplock_level: OplockLevel,
    pub impersonation_level: ImpersonationLevel,
    pub desired_access: AccessMask,
    pub file_attributes: FileAttributes,
    pub share_access: ShareAccess,
    pub create_disposition: CreateDisposition,
    pub create_options: CreateOptions,
    /// Path relative to the share, with backslashes and no leading separator. Empty for the share root.
    pub name: String,
    pub contexts: Vec<CreateContext>,
}

impl CreateRequest {
    pub const STRUCTURE_SIZE: u16 = 57;
    const CTX: &'static str = "CreateRequest";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let name = ironsmb_core::utf16le(&self.name);
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(0); // SecurityFlags
        dst.write_u8(self.requested_oplock_level.0);
        dst.write_u32(self.impersonation_level.0);
        dst.write_u64(0); // SmbCreateFlags
        dst.write_u64(0); // Reserved
        dst.write_u32(self.desired_access.bits());
        dst.write_u32(self.file_attributes.bits());
        dst.write_u32(self.share_access.bits());
        dst.write_u32(self.create_disposition.0);
        dst.write_u32(self.create_options.bits());
        let name_offset = dst.len() + 12;
        dst.write_u16(offset_u16(Self::CTX, name_offset)?);
        dst.write_u16(len_u16(Self::CTX, name.len())?);
        let contexts_pos = dst.len();
        dst.write_u32(0);
        dst.write_u32(0);
        if name.is_empty() {
            dst.write_u8(0);
        } else {
            dst.write_slice(&name);
        }
        if !self.contexts.is_empty() {
            dst.write_zeroes(align_up(dst.len(), 8) - dst.len());
            let start = dst.len();
            CreateContext::encode_list(&self.contexts, dst)?;
            dst.patch_u32(contexts_pos, start as u32);
            dst.patch_u32(contexts_pos + 4, len_u32(Self::CTX, dst.len() - start)?);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        src.advance(1)?;
        let requested_oplock_level = OplockLevel(src.read_u8()?);
        let impersonation_level = ImpersonationLevel(src.read_u32()?);
        src.advance(16)?;
        let desired_access = AccessMask::from_bits_retain(src.read_u32()?);
        let file_attributes = FileAttributes::from_bits_retain(src.read_u32()?);
        let share_access = ShareAccess::from_bits_retain(src.read_u32()?);
        let create_disposition = CreateDisposition(src.read_u32()?);
        let create_options = CreateOptions::from_bits_retain(src.read_u32()?);
        let name_offset = usize::from(src.read_u16()?);
        let name_len = usize::from(src.read_u16()?);
        let contexts_offset = src.read_u32()? as usize;
        let contexts_len = src.read_u32()? as usize;
        let name = ironsmb_core::from_utf16le(Self::CTX, slice_at(Self::CTX, message, name_offset, name_len)?)?;
        let contexts = CreateContext::decode_list(slice_at(Self::CTX, message, contexts_offset, contexts_len)?)?;
        Ok(Self {
            requested_oplock_level,
            impersonation_level,
            desired_access,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            name,
            contexts,
        })
    }
}

bitflags! {
    /// CREATE response flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct CreateResponseFlags: u8 {
        const REPARSEPOINT = 0x01;
    }
}

/// SMB2 CREATE Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CreateResponse {
    pub oplock_level: OplockLevel,
    pub flags: CreateResponseFlags,
    pub create_action: CreateAction,
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: FileAttributes,
    pub file_id: FileId,
    pub contexts: Vec<CreateContext>,
}

impl CreateResponse {
    pub const STRUCTURE_SIZE: u16 = 89;
    const CTX: &'static str = "CreateResponse";

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.oplock_level.0);
        dst.write_u8(self.flags.bits());
        dst.write_u32(self.create_action.0);
        dst.write_u64(self.creation_time.0);
        dst.write_u64(self.last_access_time.0);
        dst.write_u64(self.last_write_time.0);
        dst.write_u64(self.change_time.0);
        dst.write_u64(self.allocation_size);
        dst.write_u64(self.end_of_file);
        dst.write_u32(self.file_attributes.bits());
        dst.write_u32(0);
        self.file_id.encode(dst);
        let contexts_pos = dst.len();
        dst.write_u32(0);
        dst.write_u32(0);
        if self.contexts.is_empty() {
            dst.write_u8(0);
        } else {
            let start = dst.len();
            CreateContext::encode_list(&self.contexts, dst)?;
            dst.patch_u32(contexts_pos, start as u32);
            dst.patch_u32(contexts_pos + 4, len_u32(Self::CTX, dst.len() - start)?);
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, Self::CTX, Self::STRUCTURE_SIZE)?;
        let oplock_level = OplockLevel(src.read_u8()?);
        let flags = CreateResponseFlags::from_bits_retain(src.read_u8()?);
        let create_action = CreateAction(src.read_u32()?);
        let creation_time = FileTime(src.read_u64()?);
        let last_access_time = FileTime(src.read_u64()?);
        let last_write_time = FileTime(src.read_u64()?);
        let change_time = FileTime(src.read_u64()?);
        let allocation_size = src.read_u64()?;
        let end_of_file = src.read_u64()?;
        let file_attributes = FileAttributes::from_bits_retain(src.read_u32()?);
        src.advance(4)?;
        let file_id = FileId::decode(src)?;
        let contexts_offset = src.read_u32()? as usize;
        let contexts_len = src.read_u32()? as usize;
        let contexts = CreateContext::decode_list(slice_at(Self::CTX, message, contexts_offset, contexts_len)?)?;
        Ok(Self {
            oplock_level,
            flags,
            create_action,
            creation_time,
            last_access_time,
            last_write_time,
            change_time,
            allocation_size,
            end_of_file,
            file_attributes,
            file_id,
            contexts,
        })
    }
}

bitflags! {
    /// CLOSE flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct CloseFlags: u16 {
        /// Return the file attributes in the response.
        const POSTQUERY_ATTRIB = 0x0001;
    }
}

/// SMB2 CLOSE Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CloseRequest {
    pub flags: CloseFlags,
    pub file_id: FileId,
}

impl CloseRequest {
    pub const STRUCTURE_SIZE: u16 = 24;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.flags.bits());
        dst.write_u32(0);
        self.file_id.encode(dst);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "CloseRequest", Self::STRUCTURE_SIZE)?;
        let flags = CloseFlags::from_bits_retain(src.read_u16()?);
        src.advance(4)?;
        Ok(Self {
            flags,
            file_id: FileId::decode(src)?,
        })
    }
}

/// SMB2 CLOSE Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CloseResponse {
    pub flags: CloseFlags,
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: FileAttributes,
}

impl CloseResponse {
    pub const STRUCTURE_SIZE: u16 = 60;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.flags.bits());
        dst.write_u32(0);
        dst.write_u64(self.creation_time.0);
        dst.write_u64(self.last_access_time.0);
        dst.write_u64(self.last_write_time.0);
        dst.write_u64(self.change_time.0);
        dst.write_u64(self.allocation_size);
        dst.write_u64(self.end_of_file);
        dst.write_u32(self.file_attributes.bits());
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "CloseResponse", Self::STRUCTURE_SIZE)?;
        let flags = CloseFlags::from_bits_retain(src.read_u16()?);
        src.advance(4)?;
        Ok(Self {
            flags,
            creation_time: FileTime(src.read_u64()?),
            last_access_time: FileTime(src.read_u64()?),
            last_write_time: FileTime(src.read_u64()?),
            change_time: FileTime(src.read_u64()?),
            allocation_size: src.read_u64()?,
            end_of_file: src.read_u64()?,
            file_attributes: FileAttributes::from_bits_retain(src.read_u32()?),
        })
    }
}

/// SMB2 FLUSH Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlushRequest {
    pub file_id: FileId,
}

impl FlushRequest {
    pub const STRUCTURE_SIZE: u16 = 24;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
        dst.write_u32(0);
        self.file_id.encode(dst);
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "FlushRequest", Self::STRUCTURE_SIZE)?;
        src.advance(6)?;
        Ok(Self {
            file_id: FileId::decode(src)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Header, HeaderFlags, Message, RequestBody, ResponseBody};

    #[test]
    fn create_roundtrip() {
        let request = CreateRequest {
            desired_access: AccessMask::GENERIC_READ,
            share_access: ShareAccess::READ | ShareAccess::WRITE,
            create_disposition: CreateDisposition::OPEN_IF,
            create_options: CreateOptions::NON_DIRECTORY_FILE,
            name: String::from("dir\\file.txt"),
            contexts: vec![
                CreateContext::new(CreateContext::QUERY_MAXIMAL_ACCESS, Vec::new()),
                CreateContext::new(CreateContext::QUERY_ON_DISK_ID, vec![1, 2, 3]),
            ],
            ..CreateRequest::default()
        };
        let bytes = Message::request(Header::new(Command::Create), RequestBody::Create(request.clone()))
            .encode()
            .unwrap();
        assert_eq!(
            Message::decode_request(&bytes).unwrap().body,
            RequestBody::Create(request)
        );

        let response = CreateResponse {
            create_action: CreateAction::CREATED,
            end_of_file: 42,
            file_id: FileId {
                persistent: 1,
                volatile: 2,
            },
            contexts: vec![CreateContext::new(CreateContext::QUERY_MAXIMAL_ACCESS, vec![0; 8])],
            ..CreateResponse::default()
        };
        let mut header = Header::new(Command::Create);
        header.flags = HeaderFlags::SERVER_TO_REDIR;
        let bytes = Message::response(header, ResponseBody::Create(response.clone()))
            .encode()
            .unwrap();
        assert_eq!(
            Message::decode_response(&bytes).unwrap().body,
            ResponseBody::Create(response)
        );
    }

    #[test]
    fn root_create_has_name_padding() {
        let bytes = Message::request(
            Header::new(Command::Create),
            RequestBody::Create(CreateRequest::default()),
        )
        .encode()
        .unwrap();
        assert_eq!(bytes.len(), 64 + 57);
    }
}
