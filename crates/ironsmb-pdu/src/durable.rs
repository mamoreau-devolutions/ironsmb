//! Durable handle create contexts ([MS-SMB2] 2.2.13.2.3, 2.2.13.2.4, 2.2.13.2.11, 2.2.13.2.12, 2.2.14.2.3,
//! 2.2.14.2.12).

use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

use crate::create::FileId;

/// `SMB2_DHANDLE_FLAG_PERSISTENT`.
const FLAG_PERSISTENT: u32 = 0x0000_0002;

/// SMB2_CREATE_DURABLE_HANDLE_REQUEST (`DHnQ`): 16 reserved bytes.
pub fn durable_request_v1() -> Vec<u8> {
    vec![0; 16]
}

/// SMB2_CREATE_DURABLE_HANDLE_RESPONSE (`DHnQ`): 8 reserved bytes.
pub fn durable_response_v1() -> Vec<u8> {
    vec![0; 8]
}

/// SMB2_CREATE_DURABLE_HANDLE_RECONNECT (`DHnC`): the `FileId` of the open to reestablish.
pub fn durable_reconnect_v1(file_id: FileId) -> Vec<u8> {
    let mut dst = WriteBuf::with_capacity(16);
    file_id.encode(&mut dst);
    dst.into_inner()
}

/// Decodes SMB2_CREATE_DURABLE_HANDLE_RECONNECT.
pub fn decode_durable_reconnect_v1(data: &[u8]) -> DecodeResult<FileId> {
    if data.len() != 16 {
        return Err(DecodeError::invalid_field("DurableReconnect", "length", "not 16 bytes"));
    }
    FileId::decode(&mut ReadCursor::new(data))
}

/// SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 (`DH2Q`, SMB 3.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DurableRequestV2 {
    /// Milliseconds the server keeps the handle after a disconnection; 0 lets the server choose.
    pub timeout_ms: u32,
    pub persistent: bool,
    /// Identifies the create request.
    pub create_guid: [u8; 16],
}

impl DurableRequestV2 {
    pub const SIZE: usize = 32;
    const CTX: &'static str = "DurableRequestV2";

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(Self::SIZE);
        dst.write_u32(self.timeout_ms);
        dst.write_u32(if self.persistent { FLAG_PERSISTENT } else { 0 });
        dst.write_u64(0);
        dst.write_slice(&self.create_guid);
        dst.into_inner()
    }

    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        if data.len() != Self::SIZE {
            return Err(DecodeError::invalid_field(Self::CTX, "length", "not 32 bytes"));
        }
        let mut src = ReadCursor::new(data);
        let timeout_ms = src.read_u32()?;
        let persistent = src.read_u32()? & FLAG_PERSISTENT != 0;
        src.read_u64()?;
        Ok(Self {
            timeout_ms,
            persistent,
            create_guid: src.read_array()?,
        })
    }
}

/// SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2 (`DH2Q`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DurableResponseV2 {
    pub timeout_ms: u32,
    pub persistent: bool,
}

impl DurableResponseV2 {
    pub const SIZE: usize = 8;
    const CTX: &'static str = "DurableResponseV2";

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(Self::SIZE);
        dst.write_u32(self.timeout_ms);
        dst.write_u32(if self.persistent { FLAG_PERSISTENT } else { 0 });
        dst.into_inner()
    }

    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        if data.len() != Self::SIZE {
            return Err(DecodeError::invalid_field(Self::CTX, "length", "not 8 bytes"));
        }
        let mut src = ReadCursor::new(data);
        Ok(Self {
            timeout_ms: src.read_u32()?,
            persistent: src.read_u32()? & FLAG_PERSISTENT != 0,
        })
    }
}

/// SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 (`DH2C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DurableReconnectV2 {
    pub file_id: FileId,
    pub create_guid: [u8; 16],
    pub persistent: bool,
}

impl DurableReconnectV2 {
    pub const SIZE: usize = 36;
    const CTX: &'static str = "DurableReconnectV2";

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(Self::SIZE);
        self.file_id.encode(&mut dst);
        dst.write_slice(&self.create_guid);
        dst.write_u32(if self.persistent { FLAG_PERSISTENT } else { 0 });
        dst.into_inner()
    }

    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        if data.len() != Self::SIZE {
            return Err(DecodeError::invalid_field(Self::CTX, "length", "not 36 bytes"));
        }
        let mut src = ReadCursor::new(data);
        Ok(Self {
            file_id: FileId::decode(&mut src)?,
            create_guid: src.read_array()?,
            persistent: src.read_u32()? & FLAG_PERSISTENT != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_round_trip() {
        let file_id = FileId {
            persistent: 0x1122,
            volatile: 0x3344,
        };
        assert_eq!(
            decode_durable_reconnect_v1(&durable_reconnect_v1(file_id)).expect("v1"),
            file_id
        );
        let request = DurableRequestV2 {
            timeout_ms: 60_000,
            persistent: true,
            create_guid: [5; 16],
        };
        assert_eq!(DurableRequestV2::decode(&request.encode()).expect("request"), request);
        let response = DurableResponseV2 {
            timeout_ms: 30_000,
            persistent: false,
        };
        assert_eq!(
            DurableResponseV2::decode(&response.encode()).expect("response"),
            response
        );
        let reconnect = DurableReconnectV2 {
            file_id,
            create_guid: [6; 16],
            persistent: false,
        };
        assert_eq!(
            DurableReconnectV2::decode(&reconnect.encode()).expect("reconnect"),
            reconnect
        );
        assert!(DurableRequestV2::decode(&[0; 31]).is_err());
    }
}
