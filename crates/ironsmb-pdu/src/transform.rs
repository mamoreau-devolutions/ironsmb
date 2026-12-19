//! SMB2 TRANSFORM_HEADER ([MS-SMB2] 2.2.41), which carries encrypted messages.

use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

/// `0xFD 'S' 'M' 'B'`.
pub const TRANSFORM_PROTOCOL_ID: [u8; 4] = [0xFD, b'S', b'M', b'B'];
/// `0xFC 'S' 'M' 'B'`: a compressed message ([MS-SMB2] 2.2.42).
pub const COMPRESSION_PROTOCOL_ID: [u8; 4] = [0xFC, b'S', b'M', b'B'];
/// Size of the transform header.
pub const TRANSFORM_HEADER_SIZE: usize = 52;
/// The authenticated data of the AEAD cipher: the transform header from `Nonce` to its end.
pub const TRANSFORM_AAD_OFFSET: usize = 20;

/// SMB2 TRANSFORM_HEADER.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransformHeader {
    /// AEAD authentication tag.
    pub signature: [u8; 16],
    /// 11 bytes used for AES-CCM, 12 bytes for AES-GCM; the rest is zero.
    pub nonce: [u8; 16],
    pub original_message_size: u32,
    /// `Flags` (3.1.1) or `EncryptionAlgorithm` (3.0, 3.0.2): always 1 (encrypted).
    pub flags: u16,
    pub session_id: u64,
}

impl TransformHeader {
    pub const FLAG_ENCRYPTED: u16 = 0x0001;

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_slice(&TRANSFORM_PROTOCOL_ID);
        dst.write_slice(&self.signature);
        dst.write_slice(&self.nonce);
        dst.write_u32(self.original_message_size);
        dst.write_u16(0);
        dst.write_u16(self.flags);
        dst.write_u64(self.session_id);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        ironsmb_core::ensure_size!(ctx: "TransformHeader", in: src, size: TRANSFORM_HEADER_SIZE);
        let protocol: [u8; 4] = src.read_array()?;
        if protocol != TRANSFORM_PROTOCOL_ID {
            return Err(DecodeError::invalid_field(
                "TransformHeader",
                "ProtocolId",
                "expected FD 'SMB'",
            ));
        }
        let signature = src.read_array()?;
        let nonce = src.read_array()?;
        let original_message_size = src.read_u32()?;
        src.advance(2)?;
        let flags = src.read_u16()?;
        let session_id = src.read_u64()?;
        Ok(Self {
            signature,
            nonce,
            original_message_size,
            flags,
            session_id,
        })
    }
}

/// What kind of message a transport frame carries, from its protocol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// A plain SMB2 message or compound chain.
    Smb2,
    /// An encrypted message.
    Transform,
    /// A compressed message.
    Compressed,
    /// An SMB1 message (such as a multi-protocol NEGOTIATE).
    Smb1,
}

impl FrameKind {
    pub fn detect(frame: &[u8]) -> DecodeResult<Self> {
        let protocol: [u8; 4] = frame
            .get(..4)
            .and_then(|p| p.try_into().ok())
            .ok_or_else(|| DecodeError::not_enough_bytes("frame", frame.len(), 4))?;
        match protocol {
            crate::header::PROTOCOL_ID => Ok(Self::Smb2),
            TRANSFORM_PROTOCOL_ID => Ok(Self::Transform),
            COMPRESSION_PROTOCOL_ID => Ok(Self::Compressed),
            crate::header::SMB1_PROTOCOL_ID => Ok(Self::Smb1),
            other => Err(DecodeError::invalid_field(
                "frame",
                "ProtocolId",
                format!("unknown protocol identifier {other:02X?}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let header = TransformHeader {
            signature: [1; 16],
            nonce: [2; 16],
            original_message_size: 100,
            flags: TransformHeader::FLAG_ENCRYPTED,
            session_id: 0x55,
        };
        let mut buf = WriteBuf::new();
        header.encode(&mut buf);
        assert_eq!(buf.len(), TRANSFORM_HEADER_SIZE);
        assert_eq!(FrameKind::detect(buf.as_slice()).unwrap(), FrameKind::Transform);
        assert_eq!(
            TransformHeader::decode(&mut ReadCursor::new(buf.as_slice())).unwrap(),
            header
        );
    }
}
