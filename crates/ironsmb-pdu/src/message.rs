//! Whole SMB2 messages: a header and a command-specific body.

use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, align_up};

use crate::header::{HEADER_SIZE, NEXT_COMMAND_OFFSET};
use crate::oplock::{OplockBreakRequest, OplockBreakResponse};
use crate::session::EmptyBody;
use crate::{
    ChangeNotifyRequest, CloseRequest, CloseResponse, Command, CreateRequest, CreateResponse, ErrorResponse,
    FlushRequest, Header, HeaderFlags, IoctlRequest, IoctlResponse, LockRequest, NegotiateRequest, NegotiateResponse,
    NtStatus, OutputBufferResponse, QueryDirectoryRequest, QueryInfoRequest, ReadRequest, ReadResponse,
    SessionSetupRequest, SessionSetupResponse, SetInfoRequest, SetInfoResponse, TreeConnectRequest,
    TreeConnectResponse, WriteRequest, WriteResponse,
};

/// Body of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestBody {
    Negotiate(NegotiateRequest),
    SessionSetup(SessionSetupRequest),
    Logoff,
    TreeConnect(TreeConnectRequest),
    TreeDisconnect,
    Create(CreateRequest),
    Close(CloseRequest),
    Flush(FlushRequest),
    Read(ReadRequest),
    Write(WriteRequest),
    Lock(LockRequest),
    Ioctl(IoctlRequest),
    Cancel,
    Echo,
    QueryDirectory(QueryDirectoryRequest),
    ChangeNotify(ChangeNotifyRequest),
    QueryInfo(QueryInfoRequest),
    SetInfo(SetInfoRequest),
    /// OPLOCK_BREAK acknowledgment, kept as raw body bytes.
    OplockBreak(OplockBreakRequest),
}

impl RequestBody {
    pub fn command(&self) -> Command {
        match self {
            Self::Negotiate(_) => Command::Negotiate,
            Self::SessionSetup(_) => Command::SessionSetup,
            Self::Logoff => Command::Logoff,
            Self::TreeConnect(_) => Command::TreeConnect,
            Self::TreeDisconnect => Command::TreeDisconnect,
            Self::Create(_) => Command::Create,
            Self::Close(_) => Command::Close,
            Self::Flush(_) => Command::Flush,
            Self::Read(_) => Command::Read,
            Self::Write(_) => Command::Write,
            Self::Lock(_) => Command::Lock,
            Self::Ioctl(_) => Command::Ioctl,
            Self::Cancel => Command::Cancel,
            Self::Echo => Command::Echo,
            Self::QueryDirectory(_) => Command::QueryDirectory,
            Self::ChangeNotify(_) => Command::ChangeNotify,
            Self::QueryInfo(_) => Command::QueryInfo,
            Self::SetInfo(_) => Command::SetInfo,
            Self::OplockBreak(_) => Command::OplockBreak,
        }
    }

    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::Negotiate(b) => b.encode_body(dst)?,
            Self::SessionSetup(b) => b.encode_body(dst)?,
            Self::Logoff | Self::TreeDisconnect | Self::Cancel | Self::Echo => EmptyBody.encode_body(dst),
            Self::TreeConnect(b) => b.encode_body(dst)?,
            Self::Create(b) => b.encode_body(dst)?,
            Self::Close(b) => b.encode_body(dst),
            Self::Flush(b) => b.encode_body(dst),
            Self::Read(b) => b.encode_body(dst),
            Self::Write(b) => b.encode_body(dst)?,
            Self::Lock(b) => b.encode_body(dst)?,
            Self::Ioctl(b) => b.encode_body(dst)?,
            Self::QueryDirectory(b) => b.encode_body(dst)?,
            Self::ChangeNotify(b) => b.encode_body(dst),
            Self::QueryInfo(b) => b.encode_body(dst)?,
            Self::SetInfo(b) => b.encode_body(dst)?,
            Self::OplockBreak(b) => b.encode_body(dst),
        }
        Ok(())
    }

    fn decode(command: Command, message: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(message);
        src.advance(HEADER_SIZE)?;
        let src = &mut src;
        Ok(match command {
            Command::Negotiate => Self::Negotiate(NegotiateRequest::decode_body(message, src)?),
            Command::SessionSetup => Self::SessionSetup(SessionSetupRequest::decode_body(message, src)?),
            Command::Logoff => {
                EmptyBody::decode_body(src, "LogoffRequest")?;
                Self::Logoff
            }
            Command::TreeConnect => Self::TreeConnect(TreeConnectRequest::decode_body(message, src)?),
            Command::TreeDisconnect => {
                EmptyBody::decode_body(src, "TreeDisconnectRequest")?;
                Self::TreeDisconnect
            }
            Command::Create => Self::Create(CreateRequest::decode_body(message, src)?),
            Command::Close => Self::Close(CloseRequest::decode_body(src)?),
            Command::Flush => Self::Flush(FlushRequest::decode_body(src)?),
            Command::Read => Self::Read(ReadRequest::decode_body(src)?),
            Command::Write => Self::Write(WriteRequest::decode_body(message, src)?),
            Command::Lock => Self::Lock(LockRequest::decode_body(src)?),
            Command::Ioctl => Self::Ioctl(IoctlRequest::decode_body(message, src)?),
            Command::Cancel => {
                EmptyBody::decode_body(src, "CancelRequest")?;
                Self::Cancel
            }
            Command::Echo => {
                EmptyBody::decode_body(src, "EchoRequest")?;
                Self::Echo
            }
            Command::QueryDirectory => Self::QueryDirectory(QueryDirectoryRequest::decode_body(message, src)?),
            Command::ChangeNotify => Self::ChangeNotify(ChangeNotifyRequest::decode_body(src)?),
            Command::QueryInfo => Self::QueryInfo(QueryInfoRequest::decode_body(message, src)?),
            Command::SetInfo => Self::SetInfo(SetInfoRequest::decode_body(message, src)?),
            Command::OplockBreak => Self::OplockBreak(OplockBreakRequest::decode_body(src)?),
        })
    }
}

/// Body of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseBody {
    Negotiate(NegotiateResponse),
    SessionSetup(SessionSetupResponse),
    Logoff,
    TreeConnect(TreeConnectResponse),
    TreeDisconnect,
    Create(CreateResponse),
    Close(CloseResponse),
    Flush,
    Read(ReadResponse),
    Write(WriteResponse),
    Lock,
    Ioctl(IoctlResponse),
    Echo,
    QueryDirectory(OutputBufferResponse),
    ChangeNotify(OutputBufferResponse),
    QueryInfo(OutputBufferResponse),
    SetInfo,
    /// Oplock or lease break notification or response, kept as raw body bytes.
    OplockBreak(OplockBreakResponse),
    /// An error response, for any command.
    Error(ErrorResponse),
}

impl ResponseBody {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::Negotiate(b) => b.encode_body(dst)?,
            Self::SessionSetup(b) => b.encode_body(dst)?,
            Self::Logoff | Self::TreeDisconnect | Self::Flush | Self::Lock | Self::Echo => {
                EmptyBody.encode_body(dst);
            }
            Self::TreeConnect(b) => b.encode_body(dst),
            Self::Create(b) => b.encode_body(dst)?,
            Self::Close(b) => b.encode_body(dst),
            Self::Read(b) => b.encode_body(dst)?,
            Self::Write(b) => b.encode_body(dst),
            Self::Ioctl(b) => b.encode_body(dst)?,
            Self::QueryDirectory(b) | Self::ChangeNotify(b) | Self::QueryInfo(b) => b.encode_body(dst)?,
            Self::SetInfo => SetInfoResponse.encode_body(dst),
            Self::OplockBreak(b) => b.encode_body(dst),
            Self::Error(b) => b.encode_body(dst)?,
        }
        Ok(())
    }

    /// `true` when a response to `command` with `status` carries an ERROR body.
    fn is_error_body(command: Command, status: NtStatus, structure_size: u16) -> bool {
        if status == NtStatus::SUCCESS {
            return false;
        }
        if command == Command::SessionSetup && status == NtStatus::MORE_PROCESSING_REQUIRED {
            return false;
        }
        if status == NtStatus::BUFFER_OVERFLOW
            && matches!(
                command,
                Command::Read | Command::Ioctl | Command::QueryInfo | Command::ChangeNotify
            )
        {
            return false;
        }
        // Some failures carry the regular body (such as IOCTL errors with output); error bodies have size 9.
        structure_size == ErrorResponse::STRUCTURE_SIZE
    }

    fn decode(header: &Header, command: Command, message: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(message);
        src.advance(HEADER_SIZE)?;
        let structure_size = {
            let mut peek = src;
            peek.read_u16()?
        };
        let src = &mut src;
        if Self::is_error_body(command, header.status, structure_size) {
            return Ok(Self::Error(ErrorResponse::decode_body(src)?));
        }
        Ok(match command {
            Command::Negotiate => Self::Negotiate(NegotiateResponse::decode_body(message, src)?),
            Command::SessionSetup => Self::SessionSetup(SessionSetupResponse::decode_body(message, src)?),
            Command::Logoff => {
                EmptyBody::decode_body(src, "LogoffResponse")?;
                Self::Logoff
            }
            Command::TreeConnect => Self::TreeConnect(TreeConnectResponse::decode_body(src)?),
            Command::TreeDisconnect => {
                EmptyBody::decode_body(src, "TreeDisconnectResponse")?;
                Self::TreeDisconnect
            }
            Command::Create => Self::Create(CreateResponse::decode_body(message, src)?),
            Command::Close => Self::Close(CloseResponse::decode_body(src)?),
            Command::Flush => {
                EmptyBody::decode_body(src, "FlushResponse")?;
                Self::Flush
            }
            Command::Read => Self::Read(ReadResponse::decode_body(message, src)?),
            Command::Write => Self::Write(WriteResponse::decode_body(src)?),
            Command::Lock => {
                EmptyBody::decode_body(src, "LockResponse")?;
                Self::Lock
            }
            Command::Ioctl => Self::Ioctl(IoctlResponse::decode_body(message, src)?),
            Command::Echo => {
                EmptyBody::decode_body(src, "EchoResponse")?;
                Self::Echo
            }
            Command::QueryDirectory => Self::QueryDirectory(OutputBufferResponse::decode_body(message, src)?),
            Command::ChangeNotify => Self::ChangeNotify(OutputBufferResponse::decode_body(message, src)?),
            Command::QueryInfo => Self::QueryInfo(OutputBufferResponse::decode_body(message, src)?),
            Command::SetInfo => {
                SetInfoResponse::decode_body(src)?;
                Self::SetInfo
            }
            Command::OplockBreak => Self::OplockBreak(OplockBreakResponse::decode_body(src)?),
            Command::Cancel => {
                return Err(DecodeError::invalid_field(
                    "Response",
                    "Command",
                    "CANCEL has no response",
                ));
            }
        })
    }
}

/// A header and a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<B> {
    pub header: Header,
    pub body: B,
}

impl<B> Message<B> {
    pub fn command(&self) -> Option<Command> {
        self.header.command()
    }
}

impl RequestBody {
    /// Encodes a request made of `header` and this body, with a zero signature. The header's command is taken
    /// from the body; the body is borrowed, so a request can be encoded again (to retry it).
    pub fn encode_request(&self, header: &Header) -> EncodeResult<Vec<u8>> {
        let mut header = header.clone();
        header.command = self.command() as u16;
        header.flags.remove(HeaderFlags::SERVER_TO_REDIR);
        let mut dst = WriteBuf::with_capacity(HEADER_SIZE + 128);
        header.encode(&mut dst);
        self.encode(&mut dst)?;
        Ok(dst.into_inner())
    }
}

impl Message<RequestBody> {
    /// Builds a request; the header's command is taken from the body.
    pub fn request(mut header: Header, body: RequestBody) -> Self {
        header.command = body.command() as u16;
        header.flags.remove(HeaderFlags::SERVER_TO_REDIR);
        Self { header, body }
    }

    /// Encodes the message with a zero signature.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        self.body.encode_request(&self.header)
    }

    /// Decodes one request (not a compound chain: see [`split_compound`](crate::split_compound)).
    pub fn decode_request(message: &[u8]) -> DecodeResult<Self> {
        let header = Header::decode(&mut ReadCursor::new(message))?;
        let command = header
            .command()
            .ok_or_else(|| DecodeError::unsupported("Request", format!("command 0x{:04X}", header.command)))?;
        let body = RequestBody::decode(command, message)?;
        Ok(Self { header, body })
    }
}

impl Message<ResponseBody> {
    /// Builds a response; the `SERVER_TO_REDIR` flag is set.
    pub fn response(mut header: Header, body: ResponseBody) -> Self {
        header.flags.insert(HeaderFlags::SERVER_TO_REDIR);
        Self { header, body }
    }

    /// Encodes the message with a zero signature.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::with_capacity(HEADER_SIZE + 128);
        self.header.encode(&mut dst);
        self.body.encode(&mut dst)?;
        Ok(dst.into_inner())
    }

    /// Decodes one response (not a compound chain: see [`split_compound`](crate::split_compound)).
    pub fn decode_response(message: &[u8]) -> DecodeResult<Self> {
        let header = Header::decode(&mut ReadCursor::new(message))?;
        let command = header
            .command()
            .ok_or_else(|| DecodeError::unsupported("Response", format!("command 0x{:04X}", header.command)))?;
        let body = ResponseBody::decode(&header, command, message)?;
        Ok(Self { header, body })
    }
}

/// Chains encoded messages into a compound: pads each one to 8 bytes and sets `NextCommand`.
///
/// Messages must be signed after this step, since padding and `NextCommand` are covered by the signature.
pub fn chain_compound(messages: &mut [Vec<u8>]) {
    let count = messages.len();
    for (i, message) in messages.iter_mut().enumerate() {
        if i + 1 < count {
            let padded = align_up(message.len(), 8);
            message.resize(padded, 0);
            let next = u32::try_from(padded).unwrap_or(0);
            message[NEXT_COMMAND_OFFSET..NEXT_COMMAND_OFFSET + 4].copy_from_slice(&next.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fscc::{FileInformationClass, InfoType};
    use crate::{FileId, split_compound};

    fn u16_at(bytes: &[u8], pos: usize) -> u16 {
        u16::from_le_bytes([bytes[pos], bytes[pos + 1]])
    }

    fn u32_at(bytes: &[u8], pos: usize) -> u32 {
        u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
    }

    /// Buffers follow the fixed part of the body: offset == 64 + (StructureSize & !1).
    #[test]
    fn buffer_offsets_follow_fixed_part() {
        let file_id = FileId::default();
        let cases: Vec<(RequestBody, usize)> = vec![
            (
                RequestBody::SessionSetup(SessionSetupRequest {
                    security_buffer: vec![1, 2],
                    ..SessionSetupRequest::default()
                }),
                12,
            ),
            (
                RequestBody::TreeConnect(TreeConnectRequest {
                    flags: 0,
                    path: String::from("\\\\s\\x"),
                }),
                4,
            ),
            (
                RequestBody::Create(CreateRequest {
                    name: String::from("a"),
                    ..CreateRequest::default()
                }),
                44,
            ),
            (
                RequestBody::Write(WriteRequest {
                    data: vec![1],
                    ..WriteRequest::default()
                }),
                2,
            ),
            (
                RequestBody::Ioctl(IoctlRequest {
                    input: vec![1],
                    ..IoctlRequest::default()
                }),
                24,
            ),
            (
                RequestBody::QueryDirectory(QueryDirectoryRequest {
                    file_information_class: FileInformationClass::ID_BOTH_DIRECTORY,
                    pattern: String::from("*"),
                    file_id,
                    ..QueryDirectoryRequest::default()
                }),
                24,
            ),
            (
                RequestBody::QueryInfo(QueryInfoRequest {
                    info_type: InfoType::FILE,
                    input: vec![1],
                    ..QueryInfoRequest::default()
                }),
                8,
            ),
            (
                RequestBody::SetInfo(SetInfoRequest {
                    info_type: InfoType::FILE,
                    buffer: vec![1],
                    ..SetInfoRequest::default()
                }),
                8,
            ),
        ];
        for (body, offset_pos) in cases {
            let command = body.command();
            let size = match &body {
                RequestBody::SessionSetup(_) => SessionSetupRequest::STRUCTURE_SIZE,
                RequestBody::TreeConnect(_) => TreeConnectRequest::STRUCTURE_SIZE,
                RequestBody::Create(_) => CreateRequest::STRUCTURE_SIZE,
                RequestBody::Write(_) => WriteRequest::STRUCTURE_SIZE,
                RequestBody::Ioctl(_) => IoctlRequest::STRUCTURE_SIZE,
                RequestBody::QueryDirectory(_) => QueryDirectoryRequest::STRUCTURE_SIZE,
                RequestBody::QueryInfo(_) => QueryInfoRequest::STRUCTURE_SIZE,
                RequestBody::SetInfo(_) => SetInfoRequest::STRUCTURE_SIZE,
                _ => unreachable!(),
            };
            let bytes = Message::request(Header::default(), body).encode().unwrap();
            let pos = HEADER_SIZE + offset_pos;
            let offset = if command == Command::Ioctl {
                u32_at(&bytes, pos) as usize
            } else {
                usize::from(u16_at(&bytes, pos))
            };
            assert_eq!(offset, HEADER_SIZE + usize::from(size & !1), "{command:?}");
        }
    }

    #[test]
    fn error_body_selection() {
        let mut header = Header::new(Command::QueryDirectory);
        header.status = NtStatus::NO_MORE_FILES;
        let bytes = Message::response(header.clone(), ResponseBody::Error(ErrorResponse::default()))
            .encode()
            .unwrap();
        assert!(matches!(
            Message::decode_response(&bytes).unwrap().body,
            ResponseBody::Error(_)
        ));

        header.command = Command::SessionSetup as u16;
        header.status = NtStatus::MORE_PROCESSING_REQUIRED;
        let bytes = Message::response(
            header,
            ResponseBody::SessionSetup(SessionSetupResponse {
                security_buffer: vec![1, 2, 3],
                ..SessionSetupResponse::default()
            }),
        )
        .encode()
        .unwrap();
        assert!(matches!(
            Message::decode_response(&bytes).unwrap().body,
            ResponseBody::SessionSetup(_)
        ));
    }

    #[test]
    fn compound_chain() {
        let mut messages = vec![
            Message::request(Header::default(), RequestBody::Echo).encode().unwrap(),
            Message::request(Header::default(), RequestBody::Echo).encode().unwrap(),
        ];
        chain_compound(&mut messages);
        assert_eq!(messages[0].len(), 72);
        let chain = messages.concat();
        let parts = split_compound(&chain).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(Message::decode_request(parts[1]).unwrap().body, RequestBody::Echo);
    }
}
