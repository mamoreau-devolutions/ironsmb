#![doc = include_str!("../README.md")]

mod body;
mod create;
pub mod dfs;
pub mod durable;
mod error;
pub mod fscc;
mod header;
mod io;
mod ioctl;
mod message;
mod negotiate;
pub mod network;
pub mod oplock;
mod query;
pub mod rpc;
mod session;
mod status;
mod transform;
mod tree;

pub use create::{
    CloseFlags, CloseRequest, CloseResponse, CreateContext, CreateRequest, CreateResponse, CreateResponseFlags, FileId,
    FlushRequest, find_create_context,
};
pub use error::ErrorResponse;
pub use header::{
    Command, FLAGS_OFFSET, HEADER_SIZE, Header, HeaderFlags, MAX_TRANSPORT_FRAME, MESSAGE_ID_OFFSET,
    NEXT_COMMAND_OFFSET, PROTOCOL_ID, SIGNATURE_OFFSET, SMB1_PROTOCOL_ID, UNSOLICITED_MESSAGE_ID, split_compound,
    transport_frame, transport_frame_len,
};
pub use io::{LockElement, LockFlags, LockRequest, ReadRequest, ReadResponse, WriteFlags, WriteRequest, WriteResponse};
pub use ioctl::{IoctlFlags, IoctlRequest, IoctlResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse};
pub use ironsmb_core::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};
pub use message::{Message, RequestBody, ResponseBody, chain_compound};
pub use negotiate::{
    Capabilities, CipherId, Dialect, HashAlgorithm, NegotiateContext, NegotiateRequest, NegotiateResponse,
    SecurityMode, SigningAlgorithmId,
};
pub use query::{
    ChangeNotifyFlags, ChangeNotifyRequest, CompletionFilter, OutputBufferResponse, QueryDirectoryFlags,
    QueryDirectoryRequest, QueryInfoRequest, SetInfoRequest, SetInfoResponse,
};
pub use session::{EmptyBody, SessionFlags, SessionSetupFlags, SessionSetupRequest, SessionSetupResponse};
pub use status::NtStatus;
pub use transform::{
    COMPRESSION_PROTOCOL_ID, FrameKind, TRANSFORM_AAD_OFFSET, TRANSFORM_HEADER_SIZE, TRANSFORM_PROTOCOL_ID,
    TransformHeader,
};
pub use tree::{ShareCapabilities, ShareFlags, ShareType, TreeConnectRequest, TreeConnectResponse};
