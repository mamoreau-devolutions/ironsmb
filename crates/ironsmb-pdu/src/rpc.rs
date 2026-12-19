//! Connection-oriented DCE/RPC over named pipes (\[C706\] chapter 12, [MS-RPCE] 2.2.2) and the one call this
//! crate needs: srvsvc `NetrShareEnum` ([MS-SRVS] 3.1.4.8), which lists the shares of a server.
//!
//! Only what share enumeration needs is implemented: BIND / BIND_ACK, REQUEST / RESPONSE / FAULT, without
//! authentication (named pipes are protected by the SMB session).

use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, from_utf16le, utf16le};

use crate::body::len_u16;

/// An interface or transfer syntax: UUID (in wire order) and version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxId {
    pub uuid: [u8; 16],
    pub version: u32,
}

impl SyntaxId {
    /// Builds a syntax from the text form of its UUID fields.
    pub const fn new(time_low: u32, time_mid: u16, time_hi: u16, rest: [u8; 8], major: u16, minor: u16) -> Self {
        let tl = time_low.to_le_bytes();
        let tm = time_mid.to_le_bytes();
        let th = time_hi.to_le_bytes();
        Self {
            uuid: [
                tl[0], tl[1], tl[2], tl[3], tm[0], tm[1], th[0], th[1], rest[0], rest[1], rest[2], rest[3], rest[4],
                rest[5], rest[6], rest[7],
            ],
            version: major as u32 | ((minor as u32) << 16),
        }
    }

    fn encode(&self, dst: &mut WriteBuf) {
        dst.write_slice(&self.uuid);
        dst.write_u32(self.version);
    }

    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            uuid: src.read_array()?,
            version: src.read_u32()?,
        })
    }
}

/// The srvsvc interface, 4B324FC8-1670-01D3-1278-5A47BF6EE188 version 3.0.
pub const SRVSVC: SyntaxId = SyntaxId::new(
    0x4B32_4FC8,
    0x1670,
    0x01D3,
    [0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88],
    3,
    0,
);

/// The NDR 2.0 transfer syntax, 8A885D04-1CEB-11C9-9FE8-08002B104860.
pub const NDR: SyntaxId = SyntaxId::new(
    0x8A88_5D04,
    0x1CEB,
    0x11C9,
    [0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60],
    2,
    0,
);

/// Fragment size this crate offers and accepts.
pub const MAX_FRAGMENT: u16 = 4280;

const HEADER_SIZE: usize = 16;
const FIRST_FRAG: u8 = 0x01;
const LAST_FRAG: u8 = 0x02;
/// Little-endian integers, ASCII characters, IEEE floats.
const DATA_REPRESENTATION: [u8; 4] = [0x10, 0, 0, 0];

/// `nca_s_op_rng_error`: the server does not implement the operation.
pub const NCA_S_OP_RNG_ERROR: u32 = 0x1C01_0002;
/// `nca_s_proto_error`.
pub const NCA_S_PROTO_ERROR: u32 = 0x1C01_000B;

/// One connection-oriented PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    Bind {
        call_id: u32,
        max_xmit_frag: u16,
        max_recv_frag: u16,
        /// Presentation contexts: id, abstract syntax, transfer syntaxes.
        contexts: Vec<(u16, SyntaxId, Vec<SyntaxId>)>,
    },
    BindAck {
        call_id: u32,
        max_xmit_frag: u16,
        max_recv_frag: u16,
        assoc_group_id: u32,
        secondary_address: String,
        /// Per context: result (0 accepted), reason, transfer syntax.
        results: Vec<(u16, u16, SyntaxId)>,
    },
    BindNak {
        call_id: u32,
        reason: u16,
    },
    Request {
        call_id: u32,
        context_id: u16,
        opnum: u16,
        first: bool,
        last: bool,
        stub: Vec<u8>,
    },
    Response {
        call_id: u32,
        context_id: u16,
        first: bool,
        last: bool,
        stub: Vec<u8>,
    },
    Fault {
        call_id: u32,
        status: u32,
    },
}

const PTYPE_REQUEST: u8 = 0;
const PTYPE_RESPONSE: u8 = 2;
const PTYPE_FAULT: u8 = 3;
const PTYPE_BIND: u8 = 11;
const PTYPE_BIND_ACK: u8 = 12;
const PTYPE_BIND_NAK: u8 = 13;

fn flags(first: bool, last: bool) -> u8 {
    (if first { FIRST_FRAG } else { 0 }) | (if last { LAST_FRAG } else { 0 })
}

impl Pdu {
    const CTX: &'static str = "RpcPdu";

    pub fn call_id(&self) -> u32 {
        match self {
            Self::Bind { call_id, .. }
            | Self::BindAck { call_id, .. }
            | Self::BindNak { call_id, .. }
            | Self::Request { call_id, .. }
            | Self::Response { call_id, .. }
            | Self::Fault { call_id, .. } => *call_id,
        }
    }

    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut body = WriteBuf::new();
        let (ptype, pfc_flags) = match self {
            Self::Bind {
                max_xmit_frag,
                max_recv_frag,
                contexts,
                ..
            } => {
                body.write_u16(*max_xmit_frag);
                body.write_u16(*max_recv_frag);
                body.write_u32(0);
                body.write_u8(u8::try_from(contexts.len()).unwrap_or(u8::MAX));
                body.write_zeroes(3);
                for (id, abstract_syntax, transfer) in contexts {
                    body.write_u16(*id);
                    body.write_u8(u8::try_from(transfer.len()).unwrap_or(u8::MAX));
                    body.write_u8(0);
                    abstract_syntax.encode(&mut body);
                    for syntax in transfer {
                        syntax.encode(&mut body);
                    }
                }
                (PTYPE_BIND, FIRST_FRAG | LAST_FRAG)
            }
            Self::BindAck {
                max_xmit_frag,
                max_recv_frag,
                assoc_group_id,
                secondary_address,
                results,
                ..
            } => {
                body.write_u16(*max_xmit_frag);
                body.write_u16(*max_recv_frag);
                body.write_u32(*assoc_group_id);
                let address = secondary_address.as_bytes();
                body.write_u16(len_u16(Self::CTX, address.len() + 1)?);
                body.write_slice(address);
                body.write_u8(0);
                // Align to 4 relative to the start of the PDU.
                while !(HEADER_SIZE + body.len()).is_multiple_of(4) {
                    body.write_u8(0);
                }
                body.write_u8(u8::try_from(results.len()).unwrap_or(u8::MAX));
                body.write_zeroes(3);
                for (result, reason, syntax) in results {
                    body.write_u16(*result);
                    body.write_u16(*reason);
                    syntax.encode(&mut body);
                }
                (PTYPE_BIND_ACK, FIRST_FRAG | LAST_FRAG)
            }
            Self::BindNak { reason, .. } => {
                body.write_u16(*reason);
                body.write_u8(0);
                (PTYPE_BIND_NAK, FIRST_FRAG | LAST_FRAG)
            }
            Self::Request {
                context_id,
                opnum,
                first,
                last,
                stub,
                ..
            } => {
                body.write_u32(u32::try_from(stub.len()).unwrap_or(u32::MAX));
                body.write_u16(*context_id);
                body.write_u16(*opnum);
                body.write_slice(stub);
                (PTYPE_REQUEST, flags(*first, *last))
            }
            Self::Response {
                context_id,
                first,
                last,
                stub,
                ..
            } => {
                body.write_u32(u32::try_from(stub.len()).unwrap_or(u32::MAX));
                body.write_u16(*context_id);
                body.write_u8(0);
                body.write_u8(0);
                body.write_slice(stub);
                (PTYPE_RESPONSE, flags(*first, *last))
            }
            Self::Fault { status, .. } => {
                body.write_u32(0);
                body.write_u16(0);
                body.write_u8(0);
                body.write_u8(0);
                body.write_u32(*status);
                body.write_u32(0);
                (PTYPE_FAULT, FIRST_FRAG | LAST_FRAG)
            }
        };
        let mut dst = WriteBuf::with_capacity(HEADER_SIZE + body.len());
        dst.write_u8(5);
        dst.write_u8(0);
        dst.write_u8(ptype);
        dst.write_u8(pfc_flags);
        dst.write_slice(&DATA_REPRESENTATION);
        dst.write_u16(len_u16(Self::CTX, HEADER_SIZE + body.len())?);
        dst.write_u16(0);
        dst.write_u32(self.call_id());
        dst.write_slice(body.as_slice());
        Ok(dst.into_inner())
    }

    /// Length of the first PDU of `bytes`, once its header is there.
    pub fn frame_len(bytes: &[u8]) -> Option<usize> {
        let len = bytes.get(8..10)?;
        Some(usize::from(u16::from_le_bytes([len[0], len[1]])))
    }

    /// Decodes one PDU (exactly `frag_length` bytes).
    pub fn decode(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        let version = src.read_u8()?;
        let _minor = src.read_u8()?;
        let ptype = src.read_u8()?;
        let pfc_flags = src.read_u8()?;
        let drep = src.read_array::<4>()?;
        let frag_length = usize::from(src.read_u16()?);
        let auth_length = src.read_u16()?;
        let call_id = src.read_u32()?;
        if version != 5 {
            return Err(DecodeError::unsupported(Self::CTX, format!("RPC version {version}")));
        }
        if drep[0] & 0xF0 != 0x10 {
            return Err(DecodeError::unsupported(Self::CTX, "big-endian data representation"));
        }
        if auth_length != 0 {
            return Err(DecodeError::unsupported(Self::CTX, "authenticated RPC"));
        }
        let body = bytes
            .get(HEADER_SIZE..frag_length)
            .ok_or_else(|| DecodeError::not_enough_bytes(Self::CTX, bytes.len(), frag_length))?;
        let mut src = ReadCursor::new(body);
        let first = pfc_flags & FIRST_FRAG != 0;
        let last = pfc_flags & LAST_FRAG != 0;
        Ok(match ptype {
            PTYPE_BIND => {
                let max_xmit_frag = src.read_u16()?;
                let max_recv_frag = src.read_u16()?;
                let _assoc_group = src.read_u32()?;
                let count = src.read_u8()?;
                src.advance(3)?;
                let mut contexts = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let id = src.read_u16()?;
                    let transfer_count = src.read_u8()?;
                    src.advance(1)?;
                    let abstract_syntax = SyntaxId::decode(&mut src)?;
                    let transfer = (0..transfer_count)
                        .map(|_| SyntaxId::decode(&mut src))
                        .collect::<DecodeResult<_>>()?;
                    contexts.push((id, abstract_syntax, transfer));
                }
                Self::Bind {
                    call_id,
                    max_xmit_frag,
                    max_recv_frag,
                    contexts,
                }
            }
            PTYPE_BIND_ACK => {
                let max_xmit_frag = src.read_u16()?;
                let max_recv_frag = src.read_u16()?;
                let assoc_group_id = src.read_u32()?;
                let address_len = usize::from(src.read_u16()?);
                let address = src.read_slice(address_len)?;
                let secondary_address =
                    String::from_utf8_lossy(address.strip_suffix(&[0]).unwrap_or(address)).into_owned();
                let used = HEADER_SIZE + 10 + address_len;
                src.advance(used.next_multiple_of(4) - used)?;
                let count = src.read_u8()?;
                src.advance(3)?;
                let mut results = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let result = src.read_u16()?;
                    let reason = src.read_u16()?;
                    results.push((result, reason, SyntaxId::decode(&mut src)?));
                }
                Self::BindAck {
                    call_id,
                    max_xmit_frag,
                    max_recv_frag,
                    assoc_group_id,
                    secondary_address,
                    results,
                }
            }
            PTYPE_BIND_NAK => Self::BindNak {
                call_id,
                reason: src.read_u16()?,
            },
            PTYPE_REQUEST => {
                let _alloc_hint = src.read_u32()?;
                let context_id = src.read_u16()?;
                let opnum = src.read_u16()?;
                Self::Request {
                    call_id,
                    context_id,
                    opnum,
                    first,
                    last,
                    stub: src.remaining().to_vec(),
                }
            }
            PTYPE_RESPONSE => {
                let _alloc_hint = src.read_u32()?;
                let context_id = src.read_u16()?;
                src.advance(2)?;
                Self::Response {
                    call_id,
                    context_id,
                    first,
                    last,
                    stub: src.remaining().to_vec(),
                }
            }
            PTYPE_FAULT => {
                src.advance(8)?;
                Self::Fault {
                    call_id,
                    status: src.read_u32()?,
                }
            }
            other => return Err(DecodeError::unsupported(Self::CTX, format!("PDU type {other}"))),
        })
    }

    /// Splits a response stub into RESPONSE fragments of at most `max_fragment` bytes.
    pub fn response_fragments(call_id: u32, context_id: u16, stub: &[u8], max_fragment: u16) -> Vec<Self> {
        // Header (16) and response fields (8).
        let room = usize::from(max_fragment).saturating_sub(HEADER_SIZE + 8).max(8) & !7;
        let chunks: Vec<&[u8]> = if stub.is_empty() {
            vec![stub]
        } else {
            stub.chunks(room).collect()
        };
        let count = chunks.len();
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| Self::Response {
                call_id,
                context_id,
                first: i == 0,
                last: i + 1 == count,
                stub: chunk.to_vec(),
            })
            .collect()
    }
}

/// NDR encoding with the alignment rules of [C706] chapter 14 (offsets relative to the stub start).
#[derive(Default)]
struct NdrWriter {
    buf: WriteBuf,
    next_referent: u32,
}

impl NdrWriter {
    fn align(&mut self, n: usize) {
        while !self.buf.len().is_multiple_of(n) {
            self.buf.write_u8(0);
        }
    }

    fn u32(&mut self, value: u32) {
        self.align(4);
        self.buf.write_u32(value);
    }

    /// A non-null unique or full pointer.
    fn pointer(&mut self) {
        self.next_referent += 4;
        self.u32(0x0002_0000 + self.next_referent);
    }

    /// A conformant varying string of `wchar_t`, terminator included.
    fn string(&mut self, s: &str) {
        let count = u32::try_from(s.encode_utf16().count() + 1).unwrap_or(u32::MAX);
        self.u32(count);
        self.u32(0);
        self.u32(count);
        self.buf.write_slice(&utf16le(s));
        self.buf.write_u16(0);
    }

    fn into_inner(self) -> Vec<u8> {
        self.buf.into_inner()
    }
}

struct NdrReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> NdrReader<'a> {
    const CTX: &'static str = "Ndr";

    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn align(&mut self, n: usize) {
        self.position = self.position.next_multiple_of(n);
    }

    fn take(&mut self, n: usize) -> DecodeResult<&'a [u8]> {
        let slice = self
            .bytes
            .get(self.position..self.position + n)
            .ok_or_else(|| DecodeError::not_enough_bytes(Self::CTX, self.bytes.len(), self.position + n))?;
        self.position += n;
        Ok(slice)
    }

    fn u32(&mut self) -> DecodeResult<u32> {
        self.align(4);
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self) -> DecodeResult<String> {
        let _max = self.u32()?;
        let offset = self.u32()? as usize;
        let actual = self.u32()? as usize;
        self.take(offset * 2)?;
        let bytes = self.take(actual * 2)?;
        let s = from_utf16le(Self::CTX, bytes)?;
        Ok(s.trim_end_matches('\0').to_owned())
    }
}

/// `STYPE_DISKTREE`.
pub const STYPE_DISKTREE: u32 = 0x0000_0000;
/// `STYPE_IPC`.
pub const STYPE_IPC: u32 = 0x0000_0003;
/// `STYPE_SPECIAL`: administrative shares such as `IPC$` and `C$`.
pub const STYPE_SPECIAL: u32 = 0x8000_0000;

/// `NetrShareEnum` operation number.
pub const OPNUM_NETR_SHARE_ENUM: u16 = 15;

/// A share, as `SHARE_INFO_1` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareInfo1 {
    pub name: String,
    /// `STYPE_*` value.
    pub share_type: u32,
    pub remark: String,
}

/// NetrShareEnum request, at information level 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetShareEnumRequest {
    /// `\\server`.
    pub server_name: String,
    pub level: u32,
    pub prefered_maximum_length: u32,
    pub resume_handle: Option<u32>,
}

impl NetShareEnumRequest {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            level: 1,
            prefered_maximum_length: u32::MAX,
            resume_handle: Some(0),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut ndr = NdrWriter::default();
        // ServerName: [in, string, unique] wchar_t*.
        ndr.pointer();
        ndr.string(&self.server_name);
        // InfoStruct: [in, out] LPSHARE_ENUM_STRUCT (a reference pointer: no referent id).
        ndr.u32(self.level);
        ndr.u32(self.level); // union discriminant
        ndr.pointer(); // SHARE_INFO_1_CONTAINER*
        ndr.u32(0); // EntriesRead
        ndr.u32(0); // Buffer: null
        ndr.u32(self.prefered_maximum_length);
        match self.resume_handle {
            Some(handle) => {
                ndr.pointer();
                ndr.u32(handle);
            }
            None => ndr.u32(0),
        }
        ndr.into_inner()
    }

    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut ndr = NdrReader::new(stub);
        let server_name = if ndr.u32()? == 0 { String::new() } else { ndr.string()? };
        let level = ndr.u32()?;
        let _discriminant = ndr.u32()?;
        if ndr.u32()? != 0 {
            let _entries = ndr.u32()?;
            let _buffer = ndr.u32()?;
        }
        let prefered_maximum_length = ndr.u32()?;
        let resume_handle = if ndr.u32()? == 0 { None } else { Some(ndr.u32()?) };
        Ok(Self {
            server_name,
            level,
            prefered_maximum_length,
            resume_handle,
        })
    }
}

/// NetrShareEnum response, at information level 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetShareEnumResponse {
    pub shares: Vec<ShareInfo1>,
    pub total_entries: u32,
    pub resume_handle: Option<u32>,
    /// Win32 error code (`0` for success).
    pub status: u32,
}

impl NetShareEnumResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut ndr = NdrWriter::default();
        ndr.u32(1); // Level
        ndr.u32(1); // union discriminant
        ndr.pointer(); // SHARE_INFO_1_CONTAINER*
        let count = u32::try_from(self.shares.len()).unwrap_or(u32::MAX);
        ndr.u32(count); // EntriesRead
        if self.shares.is_empty() {
            ndr.u32(0);
        } else {
            ndr.pointer(); // Buffer
            ndr.u32(count); // conformance
            for share in &self.shares {
                ndr.pointer(); // shi1_netname
                ndr.u32(share.share_type);
                ndr.pointer(); // shi1_remark
            }
        }
        for share in &self.shares {
            ndr.string(&share.name);
            ndr.string(&share.remark);
        }
        ndr.u32(self.total_entries);
        match self.resume_handle {
            Some(handle) => {
                ndr.pointer();
                ndr.u32(handle);
            }
            None => ndr.u32(0),
        }
        ndr.u32(self.status);
        ndr.into_inner()
    }

    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        const CTX: &str = "NetShareEnumResponse";
        let mut ndr = NdrReader::new(stub);
        let level = ndr.u32()?;
        let _discriminant = ndr.u32()?;
        let mut shares = Vec::new();
        if ndr.u32()? != 0 {
            if level != 1 {
                return Err(DecodeError::unsupported(CTX, format!("information level {level}")));
            }
            let entries = ndr.u32()?;
            if ndr.u32()? != 0 {
                let count = ndr.u32()?;
                if count != entries {
                    return Err(DecodeError::invalid_field(
                        CTX,
                        "EntriesRead",
                        "does not match the array size",
                    ));
                }
                let mut fixed = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let name = ndr.u32()?;
                    let share_type = ndr.u32()?;
                    let remark = ndr.u32()?;
                    fixed.push((name, share_type, remark));
                }
                for (name, share_type, remark) in fixed {
                    let name = if name == 0 { String::new() } else { ndr.string()? };
                    let remark = if remark == 0 { String::new() } else { ndr.string()? };
                    shares.push(ShareInfo1 {
                        name,
                        share_type,
                        remark,
                    });
                }
            }
        }
        let total_entries = ndr.u32()?;
        let resume_handle = if ndr.u32()? == 0 { None } else { Some(ndr.u32()?) };
        let status = ndr.u32()?;
        Ok(Self {
            shares,
            total_entries,
            resume_handle,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_ids_are_in_wire_order() {
        assert_eq!(
            SRVSVC.uuid,
            [
                0xC8, 0x4F, 0x32, 0x4B, 0x70, 0x16, 0xD3, 0x01, 0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88
            ]
        );
        assert_eq!(SRVSVC.version, 3);
        assert_eq!(NDR.version, 2);
    }

    #[test]
    fn pdus_round_trip() {
        let pdus = [
            Pdu::Bind {
                call_id: 1,
                max_xmit_frag: MAX_FRAGMENT,
                max_recv_frag: MAX_FRAGMENT,
                contexts: vec![(0, SRVSVC, vec![NDR])],
            },
            Pdu::BindAck {
                call_id: 1,
                max_xmit_frag: 4280,
                max_recv_frag: 4280,
                assoc_group_id: 0x1234,
                secondary_address: "\\PIPE\\srvsvc".to_owned(),
                results: vec![(0, 0, NDR)],
            },
            Pdu::BindNak { call_id: 1, reason: 4 },
            Pdu::Request {
                call_id: 2,
                context_id: 0,
                opnum: 15,
                first: true,
                last: true,
                stub: vec![1, 2, 3, 4],
            },
            Pdu::Response {
                call_id: 2,
                context_id: 0,
                first: true,
                last: false,
                stub: vec![9; 16],
            },
            Pdu::Fault {
                call_id: 2,
                status: NCA_S_OP_RNG_ERROR,
            },
        ];
        for pdu in pdus {
            let bytes = pdu.encode().expect("encode");
            assert_eq!(Pdu::frame_len(&bytes), Some(bytes.len()));
            assert_eq!(Pdu::decode(&bytes).expect("decode"), pdu);
        }
    }

    #[test]
    fn share_enum_round_trip() {
        let request = NetShareEnumRequest::new("\\\\server");
        assert_eq!(NetShareEnumRequest::decode(&request.encode()).expect("decode"), request);

        let response = NetShareEnumResponse {
            shares: vec![
                ShareInfo1 {
                    name: "data".to_owned(),
                    share_type: STYPE_DISKTREE,
                    remark: "Some data".to_owned(),
                },
                ShareInfo1 {
                    name: "IPC$".to_owned(),
                    share_type: STYPE_IPC | STYPE_SPECIAL,
                    remark: "Remote IPC".to_owned(),
                },
            ],
            total_entries: 2,
            resume_handle: Some(0),
            status: 0,
        };
        assert_eq!(
            NetShareEnumResponse::decode(&response.encode()).expect("decode"),
            response
        );

        let empty = NetShareEnumResponse {
            shares: Vec::new(),
            total_entries: 0,
            resume_handle: None,
            status: 0,
        };
        assert_eq!(NetShareEnumResponse::decode(&empty.encode()).expect("decode"), empty);
    }

    #[test]
    fn response_fragments() {
        let stub = vec![7u8; 10_000];
        let fragments = Pdu::response_fragments(3, 0, &stub, 1024);
        assert!(fragments.len() > 1);
        let mut joined = Vec::new();
        for (i, fragment) in fragments.iter().enumerate() {
            let bytes = fragment.encode().expect("encode");
            assert!(bytes.len() <= 1024);
            let Pdu::Response { first, last, stub, .. } = Pdu::decode(&bytes).expect("decode") else {
                panic!("not a response");
            };
            assert_eq!(first, i == 0);
            assert_eq!(last, i + 1 == fragments.len());
            joined.extend(stub);
        }
        assert_eq!(joined, stub);
    }
}
