//! The SMB2 packet header ([MS-SMB2] section 2.2.1) and the Direct TCP transport framing ([MS-SMB2] 2.1).

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

use crate::NtStatus;

/// `0xFE 'S' 'M' 'B'`.
pub const PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];
/// `0xFF 'S' 'M' 'B'`: an SMB1 message.
pub const SMB1_PROTOCOL_ID: [u8; 4] = [0xFF, b'S', b'M', b'B'];
/// Size of the SMB2 header.
pub const HEADER_SIZE: usize = 64;
/// Offset of the 16-byte signature in the header.
pub const SIGNATURE_OFFSET: usize = 48;
/// Offset of the `Flags` field in the header.
pub const FLAGS_OFFSET: usize = 16;
/// Offset of the `NextCommand` field in the header.
pub const NEXT_COMMAND_OFFSET: usize = 20;
/// Offset of the `MessageId` field in the header.
pub const MESSAGE_ID_OFFSET: usize = 24;
/// `MessageId` of unsolicited server messages (oplock and lease breaks).
pub const UNSOLICITED_MESSAGE_ID: u64 = u64::MAX;
/// Largest Direct TCP frame payload (24-bit length).
pub const MAX_TRANSPORT_FRAME: usize = 0x00FF_FFFF;

/// SMB2 command codes ([MS-SMB2] 2.2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Command {
    Negotiate = 0x0000,
    SessionSetup = 0x0001,
    Logoff = 0x0002,
    TreeConnect = 0x0003,
    TreeDisconnect = 0x0004,
    Create = 0x0005,
    Close = 0x0006,
    Flush = 0x0007,
    Read = 0x0008,
    Write = 0x0009,
    Lock = 0x000A,
    Ioctl = 0x000B,
    Cancel = 0x000C,
    Echo = 0x000D,
    QueryDirectory = 0x000E,
    ChangeNotify = 0x000F,
    QueryInfo = 0x0010,
    SetInfo = 0x0011,
    OplockBreak = 0x0012,
}

impl Command {
    pub fn from_u16(value: u16) -> Option<Self> {
        Some(match value {
            0x0000 => Self::Negotiate,
            0x0001 => Self::SessionSetup,
            0x0002 => Self::Logoff,
            0x0003 => Self::TreeConnect,
            0x0004 => Self::TreeDisconnect,
            0x0005 => Self::Create,
            0x0006 => Self::Close,
            0x0007 => Self::Flush,
            0x0008 => Self::Read,
            0x0009 => Self::Write,
            0x000A => Self::Lock,
            0x000B => Self::Ioctl,
            0x000C => Self::Cancel,
            0x000D => Self::Echo,
            0x000E => Self::QueryDirectory,
            0x000F => Self::ChangeNotify,
            0x0010 => Self::QueryInfo,
            0x0011 => Self::SetInfo,
            0x0012 => Self::OplockBreak,
            _ => return None,
        })
    }
}

bitflags! {
    /// SMB2 header flags ([MS-SMB2] 2.2.1.2).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct HeaderFlags: u32 {
        const SERVER_TO_REDIR = 0x0000_0001;
        const ASYNC_COMMAND = 0x0000_0002;
        const RELATED_OPERATIONS = 0x0000_0004;
        const SIGNED = 0x0000_0008;
        const PRIORITY_MASK = 0x0000_0070;
        const DFS_OPERATIONS = 0x1000_0000;
        const REPLAY_OPERATION = 0x2000_0000;
    }
}

/// The 64-byte SMB2 header, in its synchronous or asynchronous form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    pub credit_charge: u16,
    /// `Status` in responses; `ChannelSequence`/`Reserved` in requests (3.x).
    pub status: NtStatus,
    pub command: u16,
    /// `CreditRequest` in requests, `CreditResponse` in responses.
    pub credits: u16,
    pub flags: HeaderFlags,
    pub next_command: u32,
    pub message_id: u64,
    /// `AsyncId` when `flags` contains `ASYNC_COMMAND`.
    pub async_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub signature: [u8; 16],
}

impl Header {
    pub fn new(command: Command) -> Self {
        Self {
            command: command as u16,
            ..Self::default()
        }
    }

    pub fn command(&self) -> Option<Command> {
        Command::from_u16(self.command)
    }

    pub fn is_response(&self) -> bool {
        self.flags.contains(HeaderFlags::SERVER_TO_REDIR)
    }

    pub fn is_async(&self) -> bool {
        self.flags.contains(HeaderFlags::ASYNC_COMMAND)
    }

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_slice(&PROTOCOL_ID);
        dst.write_u16(HEADER_SIZE as u16);
        dst.write_u16(self.credit_charge);
        dst.write_u32(self.status.0);
        dst.write_u16(self.command);
        dst.write_u16(self.credits);
        dst.write_u32(self.flags.bits());
        dst.write_u32(self.next_command);
        dst.write_u64(self.message_id);
        if self.is_async() {
            dst.write_u64(self.async_id);
        } else {
            dst.write_u32(0); // Reserved (ProcessId)
            dst.write_u32(self.tree_id);
        }
        dst.write_u64(self.session_id);
        dst.write_slice(&self.signature);
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        ironsmb_core::ensure_size!(ctx: "Header", in: src, size: HEADER_SIZE);
        let protocol: [u8; 4] = src.read_array()?;
        if protocol != PROTOCOL_ID {
            return Err(DecodeError::invalid_field(
                "Header",
                "ProtocolId",
                format!("expected FE 'SMB', got {protocol:02X?}"),
            ));
        }
        let structure_size = src.read_u16()?;
        if usize::from(structure_size) != HEADER_SIZE {
            return Err(DecodeError::invalid_field(
                "Header",
                "StructureSize",
                format!("expected 64, got {structure_size}"),
            ));
        }
        let credit_charge = src.read_u16()?;
        let status = NtStatus(src.read_u32()?);
        let command = src.read_u16()?;
        let credits = src.read_u16()?;
        let flags = HeaderFlags::from_bits_retain(src.read_u32()?);
        let next_command = src.read_u32()?;
        let message_id = src.read_u64()?;
        let (async_id, tree_id) = if flags.contains(HeaderFlags::ASYNC_COMMAND) {
            (src.read_u64()?, 0)
        } else {
            src.advance(4)?;
            (0, src.read_u32()?)
        };
        let session_id = src.read_u64()?;
        let signature = src.read_array()?;
        Ok(Self {
            credit_charge,
            status,
            command,
            credits,
            flags,
            next_command,
            message_id,
            async_id,
            tree_id,
            session_id,
            signature,
        })
    }
}

/// Prefixes an SMB2 message (or a compound chain, or a transform) with the 4-byte Direct TCP header.
pub fn transport_frame(payload: &[u8]) -> DecodeResult<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|&len| len as usize <= MAX_TRANSPORT_FRAME)
        .ok_or_else(|| DecodeError::invalid_field("transport", "length", "message larger than 16 MiB"))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes the 4-byte Direct TCP header and returns the payload length.
pub fn transport_frame_len(header: [u8; 4]) -> DecodeResult<usize> {
    if header[0] != 0 {
        return Err(DecodeError::invalid_field(
            "transport",
            "zero",
            format!("unexpected NetBIOS session message type 0x{:02X}", header[0]),
        ));
    }
    Ok(usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]))
}

/// Splits a compound chain into its messages, following `NextCommand`.
///
/// Each returned slice starts at an SMB2 header and includes the padding up to the next message.
pub fn split_compound(mut chain: &[u8]) -> DecodeResult<Vec<&[u8]>> {
    let mut messages = Vec::new();
    loop {
        if chain.len() < HEADER_SIZE {
            return Err(DecodeError::not_enough_bytes("compound", chain.len(), HEADER_SIZE));
        }
        let next = u32::from_le_bytes([
            chain[NEXT_COMMAND_OFFSET],
            chain[NEXT_COMMAND_OFFSET + 1],
            chain[NEXT_COMMAND_OFFSET + 2],
            chain[NEXT_COMMAND_OFFSET + 3],
        ]) as usize;
        if next == 0 {
            messages.push(chain);
            return Ok(messages);
        }
        if next < HEADER_SIZE || next > chain.len() || !next.is_multiple_of(8) {
            return Err(DecodeError::invalid_field(
                "compound",
                "NextCommand",
                format!("invalid offset {next} in a {}-byte chain", chain.len()),
            ));
        }
        let (message, rest) = chain.split_at(next);
        messages.push(message);
        chain = rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let header = Header {
            credit_charge: 1,
            status: NtStatus::ACCESS_DENIED,
            command: Command::Create as u16,
            credits: 31,
            flags: HeaderFlags::SERVER_TO_REDIR | HeaderFlags::SIGNED,
            next_command: 0,
            message_id: 7,
            async_id: 0,
            tree_id: 5,
            session_id: 0x1122_3344_5566_7788,
            signature: [0xAB; 16],
        };
        let mut buf = WriteBuf::new();
        header.encode(&mut buf);
        assert_eq!(buf.len(), HEADER_SIZE);
        let decoded = Header::decode(&mut ReadCursor::new(buf.as_slice())).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(decoded.command(), Some(Command::Create));

        let async_header = Header {
            flags: HeaderFlags::SERVER_TO_REDIR | HeaderFlags::ASYNC_COMMAND,
            async_id: 99,
            tree_id: 0,
            ..header
        };
        let mut buf = WriteBuf::new();
        async_header.encode(&mut buf);
        assert_eq!(
            Header::decode(&mut ReadCursor::new(buf.as_slice())).unwrap(),
            async_header
        );
    }

    #[test]
    fn framing() {
        let framed = transport_frame(&[1, 2, 3]).unwrap();
        assert_eq!(framed, [0, 0, 0, 3, 1, 2, 3]);
        assert_eq!(transport_frame_len([0, 1, 2, 3]).unwrap(), 0x010203);
        assert!(transport_frame_len([0x85, 0, 0, 0]).is_err());
    }
}
