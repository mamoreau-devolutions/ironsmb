//! File system control codes and information classes ([MS-FSCC]) used by SMB2.

use core::time::Duration;
use std::time::SystemTime;

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, align_up};

use crate::body::len_u32;

/// A Windows `FILETIME`: 100-nanosecond intervals since 1601-01-01 UTC. Zero means "not set".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FileTime(pub u64);

/// 100 ns intervals between 1601-01-01 and 1970-01-01.
const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;

impl FileTime {
    pub const ZERO: Self = Self(0);

    pub fn now() -> Self {
        Self::from(SystemTime::now())
    }

    /// Converts to a [`SystemTime`]; `None` for zero (not set).
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.0 == 0 {
            return None;
        }
        let since_unix = i128::from(self.0) - i128::from(UNIX_EPOCH_FILETIME);
        let nanos = since_unix * 100;
        if nanos >= 0 {
            let nanos = u64::try_from(nanos).ok()?;
            SystemTime::UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
        } else {
            let nanos = u64::try_from(-nanos).ok()?;
            SystemTime::UNIX_EPOCH.checked_sub(Duration::from_nanos(nanos))
        }
    }
}

impl From<SystemTime> for FileTime {
    fn from(time: SystemTime) -> Self {
        let ticks = match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => i128::from(UNIX_EPOCH_FILETIME) + (d.as_nanos() / 100) as i128,
            Err(e) => i128::from(UNIX_EPOCH_FILETIME) - (e.duration().as_nanos() / 100) as i128,
        };
        Self(u64::try_from(ticks.max(1)).unwrap_or(u64::MAX))
    }
}

bitflags! {
    /// File, directory and generic access rights ([MS-SMB2] 2.2.13.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct AccessMask: u32 {
        const FILE_READ_DATA = 0x0000_0001;
        const FILE_WRITE_DATA = 0x0000_0002;
        const FILE_APPEND_DATA = 0x0000_0004;
        const FILE_READ_EA = 0x0000_0008;
        const FILE_WRITE_EA = 0x0000_0010;
        const FILE_EXECUTE = 0x0000_0020;
        const FILE_DELETE_CHILD = 0x0000_0040;
        const FILE_READ_ATTRIBUTES = 0x0000_0080;
        const FILE_WRITE_ATTRIBUTES = 0x0000_0100;
        const DELETE = 0x0001_0000;
        const READ_CONTROL = 0x0002_0000;
        const WRITE_DAC = 0x0004_0000;
        const WRITE_OWNER = 0x0008_0000;
        const SYNCHRONIZE = 0x0010_0000;
        const ACCESS_SYSTEM_SECURITY = 0x0100_0000;
        const MAXIMUM_ALLOWED = 0x0200_0000;
        const GENERIC_ALL = 0x1000_0000;
        const GENERIC_EXECUTE = 0x2000_0000;
        const GENERIC_WRITE = 0x4000_0000;
        const GENERIC_READ = 0x8000_0000;

        /// `FILE_LIST_DIRECTORY` (same bit as `FILE_READ_DATA`).
        const FILE_LIST_DIRECTORY = 0x0000_0001;
        /// `FILE_ADD_FILE` (same bit as `FILE_WRITE_DATA`).
        const FILE_ADD_FILE = 0x0000_0002;
        /// `FILE_ADD_SUBDIRECTORY` (same bit as `FILE_APPEND_DATA`).
        const FILE_ADD_SUBDIRECTORY = 0x0000_0004;
        /// `FILE_TRAVERSE` (same bit as `FILE_EXECUTE`).
        const FILE_TRAVERSE = 0x0000_0020;
    }
}

impl AccessMask {
    /// Rights implied by `FILE_GENERIC_READ`.
    pub const FILE_GENERIC_READ: Self = Self::from_bits_retain(0x0012_0089);
    /// Rights implied by `FILE_GENERIC_WRITE`.
    pub const FILE_GENERIC_WRITE: Self = Self::from_bits_retain(0x0012_0116);
    /// Rights implied by `FILE_ALL_ACCESS`.
    pub const FILE_ALL_ACCESS: Self = Self::from_bits_retain(0x001F_01FF);
}

bitflags! {
    /// File attributes ([MS-FSCC] 2.6).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct FileAttributes: u32 {
        const READONLY = 0x0000_0001;
        const HIDDEN = 0x0000_0002;
        const SYSTEM = 0x0000_0004;
        const DIRECTORY = 0x0000_0010;
        const ARCHIVE = 0x0000_0020;
        const NORMAL = 0x0000_0080;
        const TEMPORARY = 0x0000_0100;
        const SPARSE_FILE = 0x0000_0200;
        const REPARSE_POINT = 0x0000_0400;
        const COMPRESSED = 0x0000_0800;
        const OFFLINE = 0x0000_1000;
        const NOT_CONTENT_INDEXED = 0x0000_2000;
        const ENCRYPTED = 0x0000_4000;
        const INTEGRITY_STREAM = 0x0000_8000;
        const NO_SCRUB_DATA = 0x0002_0000;
    }
}

bitflags! {
    /// Sharing mode of an open.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ShareAccess: u32 {
        const READ = 0x0000_0001;
        const WRITE = 0x0000_0002;
        const DELETE = 0x0000_0004;
    }
}

bitflags! {
    /// Options of a CREATE request ([MS-SMB2] 2.2.13).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct CreateOptions: u32 {
        const DIRECTORY_FILE = 0x0000_0001;
        const WRITE_THROUGH = 0x0000_0002;
        const SEQUENTIAL_ONLY = 0x0000_0004;
        const NO_INTERMEDIATE_BUFFERING = 0x0000_0008;
        const SYNCHRONOUS_IO_ALERT = 0x0000_0010;
        const SYNCHRONOUS_IO_NONALERT = 0x0000_0020;
        const NON_DIRECTORY_FILE = 0x0000_0040;
        const COMPLETE_IF_OPLOCKED = 0x0000_0100;
        const NO_EA_KNOWLEDGE = 0x0000_0200;
        const RANDOM_ACCESS = 0x0000_0800;
        const DELETE_ON_CLOSE = 0x0000_1000;
        const OPEN_BY_FILE_ID = 0x0000_2000;
        const OPEN_FOR_BACKUP_INTENT = 0x0000_4000;
        const NO_COMPRESSION = 0x0000_8000;
        const OPEN_REMOTE_INSTANCE = 0x0000_0400;
        const OPEN_REQUIRING_OPLOCK = 0x0001_0000;
        const DISALLOW_EXCLUSIVE = 0x0002_0000;
        const RESERVE_OPFILTER = 0x0010_0000;
        const OPEN_REPARSE_POINT = 0x0020_0000;
        const OPEN_NO_RECALL = 0x0040_0000;
        const OPEN_FOR_FREE_SPACE_QUERY = 0x0080_0000;
    }
}

/// What to do when the file exists or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CreateDisposition(pub u32);

impl CreateDisposition {
    /// Replace if it exists, create otherwise.
    pub const SUPERSEDE: Self = Self(0);
    /// Open if it exists, fail otherwise.
    pub const OPEN: Self = Self(1);
    /// Fail if it exists, create otherwise.
    pub const CREATE: Self = Self(2);
    /// Open if it exists, create otherwise.
    pub const OPEN_IF: Self = Self(3);
    /// Overwrite if it exists, fail otherwise.
    pub const OVERWRITE: Self = Self(4);
    /// Overwrite if it exists, create otherwise.
    pub const OVERWRITE_IF: Self = Self(5);
}

impl Default for CreateDisposition {
    fn default() -> Self {
        Self::OPEN
    }
}

/// Outcome of a CREATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CreateAction(pub u32);

impl CreateAction {
    pub const SUPERSEDED: Self = Self(0);
    pub const OPENED: Self = Self(1);
    pub const CREATED: Self = Self(2);
    pub const OVERWRITTEN: Self = Self(3);
}

/// Impersonation level of a CREATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImpersonationLevel(pub u32);

impl ImpersonationLevel {
    pub const ANONYMOUS: Self = Self(0);
    pub const IDENTIFICATION: Self = Self(1);
    pub const IMPERSONATION: Self = Self(2);
    pub const DELEGATE: Self = Self(3);
}

impl Default for ImpersonationLevel {
    fn default() -> Self {
        Self::IMPERSONATION
    }
}

/// Oplock level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OplockLevel(pub u8);

impl OplockLevel {
    pub const NONE: Self = Self(0x00);
    pub const II: Self = Self(0x01);
    pub const EXCLUSIVE: Self = Self(0x08);
    pub const BATCH: Self = Self(0x09);
    pub const LEASE: Self = Self(0xFF);
}

/// The kind of information of QUERY_INFO and SET_INFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct InfoType(pub u8);

impl InfoType {
    pub const FILE: Self = Self(0x01);
    pub const FILESYSTEM: Self = Self(0x02);
    pub const SECURITY: Self = Self(0x03);
    pub const QUOTA: Self = Self(0x04);
}

/// File information classes ([MS-FSCC] 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FileInformationClass(pub u8);

impl FileInformationClass {
    pub const DIRECTORY: Self = Self(1);
    pub const FULL_DIRECTORY: Self = Self(2);
    pub const BOTH_DIRECTORY: Self = Self(3);
    pub const BASIC: Self = Self(4);
    pub const STANDARD: Self = Self(5);
    pub const INTERNAL: Self = Self(6);
    pub const EA: Self = Self(7);
    pub const ACCESS: Self = Self(8);
    pub const NAME: Self = Self(9);
    pub const RENAME: Self = Self(10);
    pub const NAMES: Self = Self(12);
    pub const DISPOSITION: Self = Self(13);
    pub const POSITION: Self = Self(14);
    pub const MODE: Self = Self(16);
    pub const ALIGNMENT: Self = Self(17);
    pub const ALL: Self = Self(18);
    pub const ALLOCATION: Self = Self(19);
    pub const END_OF_FILE: Self = Self(20);
    pub const STREAM: Self = Self(22);
    pub const NETWORK_OPEN: Self = Self(34);
    pub const ATTRIBUTE_TAG: Self = Self(35);
    pub const ID_BOTH_DIRECTORY: Self = Self(37);
    pub const ID_FULL_DIRECTORY: Self = Self(38);
    pub const DISPOSITION_EX: Self = Self(64);
}

/// File system information classes ([MS-FSCC] 2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FsInformationClass(pub u8);

impl FsInformationClass {
    pub const VOLUME: Self = Self(1);
    pub const SIZE: Self = Self(3);
    pub const DEVICE: Self = Self(4);
    pub const ATTRIBUTE: Self = Self(5);
    pub const FULL_SIZE: Self = Self(7);
    pub const SECTOR_SIZE: Self = Self(11);
}

/// `FileBasicInformation` ([MS-FSCC] 2.4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileBasicInformation {
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub file_attributes: FileAttributes,
}

impl FileBasicInformation {
    pub const SIZE: usize = 40;

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u64(self.creation_time.0);
        dst.write_u64(self.last_access_time.0);
        dst.write_u64(self.last_write_time.0);
        dst.write_u64(self.change_time.0);
        dst.write_u32(self.file_attributes.bits());
        dst.write_u32(0);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let info = Self {
            creation_time: FileTime(src.read_u64()?),
            last_access_time: FileTime(src.read_u64()?),
            last_write_time: FileTime(src.read_u64()?),
            change_time: FileTime(src.read_u64()?),
            file_attributes: FileAttributes::from_bits_retain(src.read_u32()?),
        };
        // Reserved: some servers send only 36 bytes.
        let _ = src.read_u32();
        Ok(info)
    }
}

/// `FileStandardInformation` ([MS-FSCC] 2.4.47).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileStandardInformation {
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub number_of_links: u32,
    pub delete_pending: bool,
    pub directory: bool,
}

impl FileStandardInformation {
    pub const SIZE: usize = 24;

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u64(self.allocation_size);
        dst.write_u64(self.end_of_file);
        dst.write_u32(self.number_of_links);
        dst.write_u8(u8::from(self.delete_pending));
        dst.write_u8(u8::from(self.directory));
        dst.write_u16(0);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let info = Self {
            allocation_size: src.read_u64()?,
            end_of_file: src.read_u64()?,
            number_of_links: src.read_u32()?,
            delete_pending: src.read_u8()? != 0,
            directory: src.read_u8()? != 0,
        };
        let _ = src.read_u16();
        Ok(info)
    }
}

/// `FileNetworkOpenInformation` ([MS-FSCC] 2.4.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileNetworkOpenInformation {
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: FileAttributes,
}

impl FileNetworkOpenInformation {
    pub const SIZE: usize = 56;

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u64(self.creation_time.0);
        dst.write_u64(self.last_access_time.0);
        dst.write_u64(self.last_write_time.0);
        dst.write_u64(self.change_time.0);
        dst.write_u64(self.allocation_size);
        dst.write_u64(self.end_of_file);
        dst.write_u32(self.file_attributes.bits());
        dst.write_u32(0);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let info = Self {
            creation_time: FileTime(src.read_u64()?),
            last_access_time: FileTime(src.read_u64()?),
            last_write_time: FileTime(src.read_u64()?),
            change_time: FileTime(src.read_u64()?),
            allocation_size: src.read_u64()?,
            end_of_file: src.read_u64()?,
            file_attributes: FileAttributes::from_bits_retain(src.read_u32()?),
        };
        let _ = src.read_u32();
        Ok(info)
    }
}

/// `FileAllInformation` ([MS-FSCC] 2.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileAllInformation {
    pub basic: FileBasicInformation,
    pub standard: FileStandardInformation,
    pub index_number: u64,
    pub ea_size: u32,
    pub access_flags: AccessMask,
    pub current_byte_offset: u64,
    pub mode: u32,
    pub alignment_requirement: u32,
    pub name: String,
}

impl FileAllInformation {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.basic.encode(dst);
        self.standard.encode(dst);
        dst.write_u64(self.index_number);
        dst.write_u32(self.ea_size);
        dst.write_u32(self.access_flags.bits());
        dst.write_u64(self.current_byte_offset);
        dst.write_u32(self.mode);
        dst.write_u32(self.alignment_requirement);
        let name = ironsmb_core::utf16le(&self.name);
        dst.write_u32(len_u32("FileAllInformation", name.len())?);
        dst.write_slice(&name);
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let basic = FileBasicInformation::decode(src)?;
        let standard = FileStandardInformation::decode(src)?;
        let index_number = src.read_u64()?;
        let ea_size = src.read_u32()?;
        let access_flags = AccessMask::from_bits_retain(src.read_u32()?);
        let current_byte_offset = src.read_u64()?;
        let mode = src.read_u32()?;
        let alignment_requirement = src.read_u32()?;
        let name_len = src.read_u32()? as usize;
        // The name may be truncated (STATUS_BUFFER_OVERFLOW): keep what is there.
        let available = name_len.min(src.len()) & !1;
        let name = ironsmb_core::from_utf16le("FileAllInformation", src.read_slice(available)?)?;
        Ok(Self {
            basic,
            standard,
            index_number,
            ea_size,
            access_flags,
            current_byte_offset,
            mode,
            alignment_requirement,
            name,
        })
    }
}

/// `FileRenameInformation` for SMB2 ([MS-FSCC] 2.4.42.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileRenameInformation {
    pub replace_if_exists: bool,
    pub root_directory: u64,
    /// New name, relative to the share root.
    pub file_name: String,
}

impl FileRenameInformation {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let name = ironsmb_core::utf16le(&self.file_name);
        dst.write_u8(u8::from(self.replace_if_exists));
        dst.write_zeroes(7);
        dst.write_u64(self.root_directory);
        dst.write_u32(len_u32("FileRenameInformation", name.len())?);
        dst.write_slice(&name);
        // Windows requires at least 24 bytes (the name buffer is declared with one WCHAR).
        if name.len() < 4 {
            dst.write_zeroes(4 - name.len());
        }
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let replace_if_exists = src.read_u8()? != 0;
        src.advance(7)?;
        let root_directory = src.read_u64()?;
        let len = src.read_u32()? as usize;
        let file_name = ironsmb_core::from_utf16le("FileRenameInformation", src.read_slice(len)?)?;
        Ok(Self {
            replace_if_exists,
            root_directory,
            file_name,
        })
    }
}

/// `FileFsSizeInformation` ([MS-FSCC] 2.5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileFsSizeInformation {
    pub total_allocation_units: u64,
    pub available_allocation_units: u64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
}

impl FileFsSizeInformation {
    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u64(self.total_allocation_units);
        dst.write_u64(self.available_allocation_units);
        dst.write_u32(self.sectors_per_allocation_unit);
        dst.write_u32(self.bytes_per_sector);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            total_allocation_units: src.read_u64()?,
            available_allocation_units: src.read_u64()?,
            sectors_per_allocation_unit: src.read_u32()?,
            bytes_per_sector: src.read_u32()?,
        })
    }
}

/// `FileFsFullSizeInformation` ([MS-FSCC] 2.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileFsFullSizeInformation {
    pub total_allocation_units: u64,
    pub caller_available_allocation_units: u64,
    pub actual_available_allocation_units: u64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
}

impl FileFsFullSizeInformation {
    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u64(self.total_allocation_units);
        dst.write_u64(self.caller_available_allocation_units);
        dst.write_u64(self.actual_available_allocation_units);
        dst.write_u32(self.sectors_per_allocation_unit);
        dst.write_u32(self.bytes_per_sector);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            total_allocation_units: src.read_u64()?,
            caller_available_allocation_units: src.read_u64()?,
            actual_available_allocation_units: src.read_u64()?,
            sectors_per_allocation_unit: src.read_u32()?,
            bytes_per_sector: src.read_u32()?,
        })
    }

    /// Total size of the volume in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_allocation_units
            .saturating_mul(u64::from(self.sectors_per_allocation_unit))
            .saturating_mul(u64::from(self.bytes_per_sector))
    }

    /// Bytes available to the caller.
    pub fn available_bytes(&self) -> u64 {
        self.caller_available_allocation_units
            .saturating_mul(u64::from(self.sectors_per_allocation_unit))
            .saturating_mul(u64::from(self.bytes_per_sector))
    }
}

/// `FileFsVolumeInformation` ([MS-FSCC] 2.5.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileFsVolumeInformation {
    pub volume_creation_time: FileTime,
    pub volume_serial_number: u32,
    pub supports_objects: bool,
    pub volume_label: String,
}

impl FileFsVolumeInformation {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let label = ironsmb_core::utf16le(&self.volume_label);
        dst.write_u64(self.volume_creation_time.0);
        dst.write_u32(self.volume_serial_number);
        dst.write_u32(len_u32("FileFsVolumeInformation", label.len())?);
        dst.write_u8(u8::from(self.supports_objects));
        dst.write_u8(0);
        dst.write_slice(&label);
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let volume_creation_time = FileTime(src.read_u64()?);
        let volume_serial_number = src.read_u32()?;
        let len = src.read_u32()? as usize;
        let supports_objects = src.read_u8()? != 0;
        src.advance(1)?;
        let available = len.min(src.len()) & !1;
        let volume_label = ironsmb_core::from_utf16le("FileFsVolumeInformation", src.read_slice(available)?)?;
        Ok(Self {
            volume_creation_time,
            volume_serial_number,
            supports_objects,
            volume_label,
        })
    }
}

/// `FileFsAttributeInformation` ([MS-FSCC] 2.5.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileFsAttributeInformation {
    pub file_system_attributes: u32,
    pub maximum_component_name_length: u32,
    pub file_system_name: String,
}

impl FileFsAttributeInformation {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let name = ironsmb_core::utf16le(&self.file_system_name);
        dst.write_u32(self.file_system_attributes);
        dst.write_u32(self.maximum_component_name_length);
        dst.write_u32(len_u32("FileFsAttributeInformation", name.len())?);
        dst.write_slice(&name);
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let file_system_attributes = src.read_u32()?;
        let maximum_component_name_length = src.read_u32()?;
        let len = src.read_u32()? as usize;
        let available = len.min(src.len()) & !1;
        let file_system_name = ironsmb_core::from_utf16le("FileFsAttributeInformation", src.read_slice(available)?)?;
        Ok(Self {
            file_system_attributes,
            maximum_component_name_length,
            file_system_name,
        })
    }
}

/// `Action` of a [`FileNotifyInformation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileAction(pub u32);

impl FileAction {
    pub const ADDED: Self = Self(1);
    pub const REMOVED: Self = Self(2);
    pub const MODIFIED: Self = Self(3);
    pub const RENAMED_OLD_NAME: Self = Self(4);
    pub const RENAMED_NEW_NAME: Self = Self(5);
}

/// FILE_NOTIFY_INFORMATION ([MS-FSCC] 2.7.1): one change reported by CHANGE_NOTIFY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNotifyInformation {
    pub action: FileAction,
    /// Name relative to the watched directory, `\`-separated.
    pub file_name: String,
}

impl FileNotifyInformation {
    const CTX: &'static str = "FileNotifyInformation";

    /// Encodes a chain of entries, each padded to 4 bytes.
    pub fn encode_list(entries: &[Self]) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        for (index, entry) in entries.iter().enumerate() {
            let start = dst.len();
            let name: Vec<u8> = entry.file_name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let len = align_up(12 + name.len(), 4);
            let next = if index + 1 == entries.len() { 0 } else { len };
            dst.write_u32(len_u32(Self::CTX, next)?);
            dst.write_u32(entry.action.0);
            dst.write_u32(len_u32(Self::CTX, name.len())?);
            dst.write_slice(&name);
            dst.write_zeroes(start + len - dst.len());
        }
        Ok(dst.into_inner())
    }

    pub fn decode_list(buffer: &[u8]) -> DecodeResult<Vec<Self>> {
        let mut entries = Vec::new();
        let mut offset = 0usize;
        while offset < buffer.len() {
            let mut src = ReadCursor::new(buffer.get(offset..).unwrap_or_default());
            let next = src.read_u32()? as usize;
            let action = FileAction(src.read_u32()?);
            let len = src.read_u32()? as usize;
            let name = src.read_slice(len)?;
            entries.push(Self {
                action,
                file_name: ironsmb_core::from_utf16le(Self::CTX, name)?,
            });
            if next == 0 {
                break;
            }
            if !next.is_multiple_of(4) || next < 12 {
                return Err(DecodeError::invalid_field(
                    Self::CTX,
                    "NextEntryOffset",
                    "misaligned or too small",
                ));
            }
            offset += next;
        }
        Ok(entries)
    }
}

/// One entry of a directory listing, for any of the directory information classes.
///
/// Fields that a class does not carry are left at their default value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectoryEntry {
    pub file_index: u32,
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub end_of_file: u64,
    pub allocation_size: u64,
    pub file_attributes: FileAttributes,
    pub ea_size: u32,
    pub short_name: String,
    pub file_id: u64,
    pub file_name: String,
}

impl DirectoryEntry {
    const CTX: &'static str = "DirectoryEntry";

    /// `true` for the `.` and `..` entries.
    pub fn is_dot_entry(&self) -> bool {
        self.file_name == "." || self.file_name == ".."
    }

    pub fn is_directory(&self) -> bool {
        self.file_attributes.contains(FileAttributes::DIRECTORY)
    }

    /// `true` when `class` is a directory information class this crate can decode and encode.
    pub fn supports(class: FileInformationClass) -> bool {
        matches!(
            class,
            FileInformationClass::DIRECTORY
                | FileInformationClass::FULL_DIRECTORY
                | FileInformationClass::BOTH_DIRECTORY
                | FileInformationClass::NAMES
                | FileInformationClass::ID_BOTH_DIRECTORY
                | FileInformationClass::ID_FULL_DIRECTORY
        )
    }

    /// Decodes a QUERY_DIRECTORY output buffer.
    pub fn decode_list(class: FileInformationClass, buffer: &[u8]) -> DecodeResult<Vec<Self>> {
        if !Self::supports(class) {
            return Err(DecodeError::unsupported(
                Self::CTX,
                format!("information class {}", class.0),
            ));
        }
        let mut entries = Vec::new();
        let mut pos = 0usize;
        loop {
            let rest = buffer
                .get(pos..)
                .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "NextEntryOffset", "past the buffer"))?;
            let mut src = ReadCursor::new(rest);
            let next = src.read_u32()? as usize;
            entries.push(Self::decode_one(class, &mut src)?);
            if next == 0 {
                return Ok(entries);
            }
            pos = pos
                .checked_add(next)
                .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "NextEntryOffset", "overflow"))?;
        }
    }

    fn decode_one(class: FileInformationClass, src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let mut entry = Self {
            file_index: src.read_u32()?,
            ..Self::default()
        };
        if class == FileInformationClass::NAMES {
            let len = src.read_u32()? as usize;
            entry.file_name = ironsmb_core::from_utf16le(Self::CTX, src.read_slice(len)?)?;
            return Ok(entry);
        }
        entry.creation_time = FileTime(src.read_u64()?);
        entry.last_access_time = FileTime(src.read_u64()?);
        entry.last_write_time = FileTime(src.read_u64()?);
        entry.change_time = FileTime(src.read_u64()?);
        entry.end_of_file = src.read_u64()?;
        entry.allocation_size = src.read_u64()?;
        entry.file_attributes = FileAttributes::from_bits_retain(src.read_u32()?);
        let name_len = src.read_u32()? as usize;
        if class != FileInformationClass::DIRECTORY {
            entry.ea_size = src.read_u32()?;
        }
        match class {
            FileInformationClass::BOTH_DIRECTORY | FileInformationClass::ID_BOTH_DIRECTORY => {
                let short_len = usize::from(src.read_u8()?).min(24);
                src.advance(1)?;
                let short = src.read_slice(24)?;
                entry.short_name = ironsmb_core::from_utf16le(Self::CTX, &short[..short_len & !1])?;
                if class == FileInformationClass::ID_BOTH_DIRECTORY {
                    src.advance(2)?;
                    entry.file_id = src.read_u64()?;
                }
            }
            FileInformationClass::ID_FULL_DIRECTORY => {
                src.advance(4)?;
                entry.file_id = src.read_u64()?;
            }
            _ => {}
        }
        entry.file_name = ironsmb_core::from_utf16le(Self::CTX, src.read_slice(name_len)?)?;
        Ok(entry)
    }

    /// Encodes one entry (with a zero `NextEntryOffset`) for a QUERY_DIRECTORY output buffer.
    pub fn encode(&self, class: FileInformationClass, dst: &mut WriteBuf) -> EncodeResult<()> {
        let name = ironsmb_core::utf16le(&self.file_name);
        let name_len = len_u32(Self::CTX, name.len())?;
        dst.write_u32(0); // NextEntryOffset
        dst.write_u32(self.file_index);
        if class == FileInformationClass::NAMES {
            dst.write_u32(name_len);
            dst.write_slice(&name);
            return Ok(());
        }
        dst.write_u64(self.creation_time.0);
        dst.write_u64(self.last_access_time.0);
        dst.write_u64(self.last_write_time.0);
        dst.write_u64(self.change_time.0);
        dst.write_u64(self.end_of_file);
        dst.write_u64(self.allocation_size);
        dst.write_u32(self.file_attributes.bits());
        dst.write_u32(name_len);
        if class != FileInformationClass::DIRECTORY {
            dst.write_u32(self.ea_size);
        }
        match class {
            FileInformationClass::BOTH_DIRECTORY | FileInformationClass::ID_BOTH_DIRECTORY => {
                let mut short = ironsmb_core::utf16le(&self.short_name);
                short.truncate(24);
                dst.write_u8(short.len() as u8);
                dst.write_u8(0);
                dst.write_slice(&short);
                dst.write_zeroes(24 - short.len());
                if class == FileInformationClass::ID_BOTH_DIRECTORY {
                    dst.write_u16(0);
                    dst.write_u64(self.file_id);
                }
            }
            FileInformationClass::ID_FULL_DIRECTORY => {
                dst.write_u32(0);
                dst.write_u64(self.file_id);
            }
            _ => {}
        }
        dst.write_slice(&name);
        Ok(())
    }

    /// Encodes entries into a QUERY_DIRECTORY output buffer of at most `max_len` bytes.
    ///
    /// Returns the buffer and the number of entries that fit.
    pub fn encode_list(
        class: FileInformationClass,
        entries: &[Self],
        max_len: usize,
    ) -> EncodeResult<(Vec<u8>, usize)> {
        let mut out = WriteBuf::new();
        let mut previous_start: Option<usize> = None;
        let mut count = 0;
        for entry in entries {
            let start = align_up(out.len(), 8);
            let mut one = WriteBuf::new();
            entry.encode(class, &mut one)?;
            if start + one.len() > max_len {
                break;
            }
            out.write_zeroes(start - out.len());
            if let Some(prev) = previous_start {
                out.patch_u32(prev, (start - prev) as u32);
            }
            out.write_slice(one.as_slice());
            previous_start = Some(start);
            count += 1;
        }
        Ok((out.into_inner(), count))
    }
}

/// FSCTL and IOCTL codes used by SMB2 clients.
pub mod fsctl {
    pub const DFS_GET_REFERRALS: u32 = 0x0006_0194;
    pub const PIPE_PEEK: u32 = 0x0011_400C;
    pub const PIPE_WAIT: u32 = 0x0011_0018;
    pub const PIPE_TRANSCEIVE: u32 = 0x0011_C017;
    pub const SRV_COPYCHUNK: u32 = 0x0014_40F2;
    pub const SRV_ENUMERATE_SNAPSHOTS: u32 = 0x0014_4064;
    pub const SRV_REQUEST_RESUME_KEY: u32 = 0x0014_0078;
    pub const SRV_READ_HASH: u32 = 0x0014_41BB;
    pub const SRV_COPYCHUNK_WRITE: u32 = 0x0014_80F2;
    pub const LMR_REQUEST_RESILIENCY: u32 = 0x0014_01D4;
    pub const QUERY_NETWORK_INTERFACE_INFO: u32 = 0x0014_01FC;
    pub const SET_REPARSE_POINT: u32 = 0x0009_00A4;
    pub const GET_REPARSE_POINT: u32 = 0x0009_00A8;
    pub const DFS_GET_REFERRALS_EX: u32 = 0x0006_01B0;
    pub const FILE_LEVEL_TRIM: u32 = 0x0009_8208;
    pub const VALIDATE_NEGOTIATE_INFO: u32 = 0x0014_0204;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_information_round_trip() {
        let entries = vec![
            FileNotifyInformation {
                action: FileAction::RENAMED_OLD_NAME,
                file_name: "a.txt".to_owned(),
            },
            FileNotifyInformation {
                action: FileAction::RENAMED_NEW_NAME,
                file_name: "dir\\b.txt".to_owned(),
            },
        ];
        let bytes = FileNotifyInformation::encode_list(&entries).expect("encode");
        assert_eq!(&bytes[..4], &24u32.to_le_bytes(), "12 + 10 bytes padded to 24");
        assert!(bytes.len().is_multiple_of(4));
        assert_eq!(FileNotifyInformation::decode_list(&bytes).expect("decode"), entries);
        assert!(FileNotifyInformation::decode_list(&[]).expect("empty").is_empty());
    }

    #[test]
    fn filetime_conversion() {
        let t = FileTime(UNIX_EPOCH_FILETIME);
        assert_eq!(t.to_system_time(), Some(SystemTime::UNIX_EPOCH));
        assert_eq!(FileTime::from(SystemTime::UNIX_EPOCH), t);
        assert_eq!(FileTime::ZERO.to_system_time(), None);
        let now = SystemTime::now();
        let back = FileTime::from(now).to_system_time().unwrap();
        let diff = now.duration_since(back).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_micros(1));
    }

    #[test]
    fn directory_entries_roundtrip() {
        for class in [
            FileInformationClass::DIRECTORY,
            FileInformationClass::FULL_DIRECTORY,
            FileInformationClass::BOTH_DIRECTORY,
            FileInformationClass::NAMES,
            FileInformationClass::ID_BOTH_DIRECTORY,
            FileInformationClass::ID_FULL_DIRECTORY,
        ] {
            let entries = vec![
                DirectoryEntry {
                    file_name: String::from("."),
                    file_attributes: FileAttributes::DIRECTORY,
                    ..DirectoryEntry::default()
                },
                DirectoryEntry {
                    file_name: String::from("hello world.txt"),
                    end_of_file: 1234,
                    allocation_size: 4096,
                    creation_time: FileTime(5),
                    last_write_time: FileTime(6),
                    file_attributes: FileAttributes::ARCHIVE,
                    ..DirectoryEntry::default()
                },
            ];
            let (buffer, count) = DirectoryEntry::encode_list(class, &entries, 65536).unwrap();
            assert_eq!(count, 2);
            let decoded = DirectoryEntry::decode_list(class, &buffer).unwrap();
            assert_eq!(decoded.len(), 2);
            assert_eq!(decoded[1].file_name, "hello world.txt");
            if class != FileInformationClass::NAMES {
                assert_eq!(decoded[1].end_of_file, 1234);
                assert_eq!(decoded[0].file_attributes, FileAttributes::DIRECTORY);
            }

            let (_, count) = DirectoryEntry::encode_list(class, &entries, 100).unwrap();
            assert!(count < 2 || class == FileInformationClass::NAMES);
        }
    }

    #[test]
    fn all_information_roundtrip() {
        let info = FileAllInformation {
            standard: FileStandardInformation {
                end_of_file: 10,
                number_of_links: 1,
                ..FileStandardInformation::default()
            },
            name: String::from("\\dir\\file"),
            ..FileAllInformation::default()
        };
        let mut buf = WriteBuf::new();
        info.encode(&mut buf).unwrap();
        let decoded = FileAllInformation::decode(&mut ReadCursor::new(buf.as_slice())).unwrap();
        assert_eq!(decoded, info);
    }

    #[test]
    fn rename_information_roundtrip() {
        let info = FileRenameInformation {
            replace_if_exists: true,
            root_directory: 0,
            file_name: String::from("new\\name.txt"),
        };
        let mut buf = WriteBuf::new();
        info.encode(&mut buf).unwrap();
        assert_eq!(
            FileRenameInformation::decode(&mut ReadCursor::new(buf.as_slice())).unwrap(),
            info
        );
    }
}
