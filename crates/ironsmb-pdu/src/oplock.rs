//! Oplocks and leases: the lease create contexts ([MS-SMB2] 2.2.13.2.8, 2.2.13.2.10, 2.2.14.2.10,
//! 2.2.14.2.11) and the OPLOCK_BREAK notifications, acknowledgments and responses (2.2.23 to 2.2.25).

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

use crate::body::read_structure_size;
use crate::create::FileId;
use crate::fscc::OplockLevel;

/// Identifies the owner of a lease; opens with the same key share the lease.
pub type LeaseKey = [u8; 16];

bitflags! {
    /// What a lease lets the client cache.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct LeaseState: u32 {
        const READ = 0x01;
        const HANDLE = 0x02;
        const WRITE = 0x04;
    }
}

impl LeaseState {
    pub const RH: Self = Self::READ.union(Self::HANDLE);
    pub const RW: Self = Self::READ.union(Self::WRITE);
    pub const RWH: Self = Self::READ.union(Self::HANDLE).union(Self::WRITE);
}

bitflags! {
    /// Flags of the lease create contexts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct LeaseFlags: u32 {
        /// In a response: a break of the lease is in progress.
        const BREAK_IN_PROGRESS = 0x02;
        /// Version 2: `parent_lease_key` is set.
        const PARENT_LEASE_KEY_SET = 0x04;
    }
}

/// SMB2_CREATE_REQUEST_LEASE(_V2) and SMB2_CREATE_RESPONSE_LEASE(_V2): the same layout in both directions.
/// Version 1 (SMB 2.1) has no parent key or epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeaseContext {
    pub key: LeaseKey,
    pub state: LeaseState,
    pub flags: LeaseFlags,
    /// Version 2 (SMB 3.x).
    pub v2: bool,
    pub parent_key: LeaseKey,
    pub epoch: u16,
}

impl LeaseContext {
    const CTX: &'static str = "LeaseContext";
    pub const V1_SIZE: usize = 32;
    pub const V2_SIZE: usize = 52;

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(Self::V2_SIZE);
        dst.write_slice(&self.key);
        dst.write_u32(self.state.bits());
        dst.write_u32(self.flags.bits());
        dst.write_u64(0);
        if self.v2 {
            dst.write_slice(&self.parent_key);
            dst.write_u16(self.epoch);
            dst.write_u16(0);
        }
        dst.into_inner()
    }

    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        let v2 = match data.len() {
            Self::V1_SIZE => false,
            Self::V2_SIZE => true,
            _ => {
                return Err(DecodeError::invalid_field(
                    Self::CTX,
                    "length",
                    "neither 32 nor 52 bytes",
                ));
            }
        };
        let mut src = ReadCursor::new(data);
        let key = src.read_array()?;
        let state = LeaseState::from_bits_retain(src.read_u32()?);
        let flags = LeaseFlags::from_bits_retain(src.read_u32()?);
        src.read_u64()?;
        let (parent_key, epoch) = if v2 {
            (src.read_array()?, src.read_u16()?)
        } else {
            ([0; 16], 0)
        };
        Ok(Self {
            key,
            state,
            flags,
            v2,
            parent_key,
            epoch,
        })
    }
}

/// Oplock Break Notification, Acknowledgment and Response: the same 24-byte structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OplockBreak {
    pub oplock_level: OplockLevel,
    pub file_id: FileId,
}

impl OplockBreak {
    pub const STRUCTURE_SIZE: u16 = 24;

    fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u8(self.oplock_level.0);
        dst.write_u8(0);
        dst.write_u32(0);
        self.file_id.encode(dst);
    }

    fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "OplockBreak", Self::STRUCTURE_SIZE)?;
        let oplock_level = OplockLevel(src.read_u8()?);
        src.read_u8()?;
        src.read_u32()?;
        Ok(Self {
            oplock_level,
            file_id: FileId::decode(src)?,
        })
    }
}

/// Lease Break Notification (2.2.23.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeaseBreakNotification {
    pub new_epoch: u16,
    /// `SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED`.
    pub ack_required: bool,
    pub lease_key: LeaseKey,
    pub current_state: LeaseState,
    pub new_state: LeaseState,
}

impl LeaseBreakNotification {
    pub const STRUCTURE_SIZE: u16 = 44;

    fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.new_epoch);
        dst.write_u32(u32::from(self.ack_required));
        dst.write_slice(&self.lease_key);
        dst.write_u32(self.current_state.bits());
        dst.write_u32(self.new_state.bits());
        dst.write_zeroes(12);
    }

    fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "LeaseBreakNotification", Self::STRUCTURE_SIZE)?;
        let new_epoch = src.read_u16()?;
        let ack_required = src.read_u32()? & 1 != 0;
        let lease_key = src.read_array()?;
        let current_state = LeaseState::from_bits_retain(src.read_u32()?);
        let new_state = LeaseState::from_bits_retain(src.read_u32()?);
        Ok(Self {
            new_epoch,
            ack_required,
            lease_key,
            current_state,
            new_state,
        })
    }
}

/// Lease Break Acknowledgment and Response (2.2.24.2, 2.2.25.2): the same 36-byte structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeaseBreakAck {
    pub lease_key: LeaseKey,
    pub state: LeaseState,
}

impl LeaseBreakAck {
    pub const STRUCTURE_SIZE: u16 = 36;

    fn encode_body(&self, dst: &mut WriteBuf) {
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(0);
        dst.write_u32(0);
        dst.write_slice(&self.lease_key);
        dst.write_u32(self.state.bits());
        dst.write_u64(0);
    }

    fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "LeaseBreakAck", Self::STRUCTURE_SIZE)?;
        src.read_u16()?;
        src.read_u32()?;
        Ok(Self {
            lease_key: src.read_array()?,
            state: LeaseState::from_bits_retain(src.read_u32()?),
        })
    }
}

fn peek_structure_size(src: &ReadCursor<'_>) -> DecodeResult<u16> {
    let mut peek = *src;
    peek.read_u16()
}

/// SMB2 OPLOCK_BREAK request: an acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OplockBreakRequest {
    Oplock(OplockBreak),
    Lease(LeaseBreakAck),
}

impl OplockBreakRequest {
    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        match self {
            Self::Oplock(body) => body.encode_body(dst),
            Self::Lease(body) => body.encode_body(dst),
        }
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        match peek_structure_size(src)? {
            LeaseBreakAck::STRUCTURE_SIZE => LeaseBreakAck::decode_body(src).map(Self::Lease),
            _ => OplockBreak::decode_body(src).map(Self::Oplock),
        }
    }
}

/// SMB2 OPLOCK_BREAK from the server: a break notification (`MessageId` 0xFFFFFFFFFFFFFFFF) or the response to
/// an acknowledgment, told apart by their structure size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OplockBreakResponse {
    /// Oplock Break Notification or Response.
    Oplock(OplockBreak),
    LeaseNotification(LeaseBreakNotification),
    /// Lease Break Response.
    Lease(LeaseBreakAck),
}

impl OplockBreakResponse {
    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) {
        match self {
            Self::Oplock(body) => body.encode_body(dst),
            Self::LeaseNotification(body) => body.encode_body(dst),
            Self::Lease(body) => body.encode_body(dst),
        }
    }

    pub(crate) fn decode_body(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        match peek_structure_size(src)? {
            LeaseBreakNotification::STRUCTURE_SIZE => {
                LeaseBreakNotification::decode_body(src).map(Self::LeaseNotification)
            }
            LeaseBreakAck::STRUCTURE_SIZE => LeaseBreakAck::decode_body(src).map(Self::Lease),
            _ => OplockBreak::decode_body(src).map(Self::Oplock),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_contexts_round_trip() {
        let v1 = LeaseContext {
            key: [7; 16],
            state: LeaseState::RWH,
            ..LeaseContext::default()
        };
        assert_eq!(v1.encode().len(), LeaseContext::V1_SIZE);
        assert_eq!(LeaseContext::decode(&v1.encode()).expect("v1"), v1);
        let v2 = LeaseContext {
            v2: true,
            flags: LeaseFlags::PARENT_LEASE_KEY_SET,
            parent_key: [9; 16],
            epoch: 3,
            ..v1
        };
        assert_eq!(v2.encode().len(), LeaseContext::V2_SIZE);
        assert_eq!(LeaseContext::decode(&v2.encode()).expect("v2"), v2);
        assert!(LeaseContext::decode(&[0; 40]).is_err());
    }

    #[test]
    fn break_messages_round_trip() {
        let responses = [
            OplockBreakResponse::Oplock(OplockBreak {
                oplock_level: OplockLevel::II,
                file_id: FileId {
                    persistent: 1,
                    volatile: 2,
                },
            }),
            OplockBreakResponse::LeaseNotification(LeaseBreakNotification {
                new_epoch: 4,
                ack_required: true,
                lease_key: [1; 16],
                current_state: LeaseState::RWH,
                new_state: LeaseState::RH,
            }),
            OplockBreakResponse::Lease(LeaseBreakAck {
                lease_key: [2; 16],
                state: LeaseState::READ,
            }),
        ];
        for response in responses {
            let mut dst = WriteBuf::new();
            response.encode_body(&mut dst);
            let decoded = OplockBreakResponse::decode_body(&mut ReadCursor::new(dst.as_slice())).expect("decode");
            assert_eq!(decoded, response);
        }
        for request in [
            OplockBreakRequest::Oplock(OplockBreak::default()),
            OplockBreakRequest::Lease(LeaseBreakAck::default()),
        ] {
            let mut dst = WriteBuf::new();
            request.encode_body(&mut dst);
            assert_eq!(
                OplockBreakRequest::decode_body(&mut ReadCursor::new(dst.as_slice())).expect("decode"),
                request
            );
        }
    }
}
