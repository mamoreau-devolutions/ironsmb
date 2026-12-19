//! The `\PIPE\srvsvc` named pipe on `IPC$`: DCE/RPC with the one call clients use to list shares,
//! `NetrShareEnum` ([MS-SRVS] 3.1.4.8), at information level 1.

use std::collections::VecDeque;

use ironsmb_pdu::rpc::{
    MAX_FRAGMENT, NCA_S_OP_RNG_ERROR, NCA_S_PROTO_ERROR, NDR, NetShareEnumRequest, NetShareEnumResponse,
    OPNUM_NETR_SHARE_ENUM, Pdu, SRVSVC, ShareInfo1,
};
use tracing::debug;

/// `ERROR_INVALID_LEVEL`.
const ERROR_INVALID_LEVEL: u32 = 124;
/// Bind rejection reason: abstract syntax not supported.
const ABSTRACT_SYNTAX_NOT_SUPPORTED: u16 = 1;
/// Bind rejection reason: proposed transfer syntaxes not supported.
const TRANSFER_SYNTAXES_NOT_SUPPORTED: u16 = 2;

/// Pipe names the server serves.
pub(crate) fn is_known(name: &str) -> bool {
    let name = name.trim_start_matches('\\');
    let name = name
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("PIPE\\"))
        .map_or(name, |_| name.get(5..).unwrap_or_default());
    name.eq_ignore_ascii_case("srvsvc")
}

/// State of an open srvsvc pipe. Every PDU the server writes is one pipe message.
pub(crate) struct SrvsvcPipe {
    shares: Vec<ShareInfo1>,
    input: Vec<u8>,
    output: VecDeque<Vec<u8>>,
    bound_context: Option<u16>,
    max_xmit: u16,
    /// Stub of a fragmented request being received.
    request: Vec<u8>,
}

impl SrvsvcPipe {
    pub(crate) fn new(shares: Vec<ShareInfo1>) -> Self {
        Self {
            shares,
            input: Vec::new(),
            output: VecDeque::new(),
            bound_context: None,
            max_xmit: MAX_FRAGMENT,
            request: Vec::new(),
        }
    }

    /// Takes PDUs written by the client; answers each complete one.
    pub(crate) fn write(&mut self, data: &[u8]) {
        self.input.extend_from_slice(data);
        while let Some(len) = Pdu::frame_len(&self.input)
            && self.input.len() >= len
        {
            let frame: Vec<u8> = self.input.drain(..len).collect();
            let replies = match Pdu::decode(&frame) {
                Ok(pdu) => self.handle(pdu),
                Err(error) => {
                    debug!(%error, "malformed RPC PDU");
                    vec![Pdu::Fault {
                        call_id: 0,
                        status: NCA_S_PROTO_ERROR,
                    }]
                }
            };
            for reply in replies {
                match reply.encode() {
                    Ok(bytes) => self.output.push_back(bytes),
                    Err(error) => debug!(%error, "failed to encode an RPC PDU"),
                }
            }
        }
    }

    /// Reads up to `max` bytes of the next message; `true` when the message has more (`STATUS_BUFFER_OVERFLOW`).
    pub(crate) fn read(&mut self, max: usize) -> Option<(Vec<u8>, bool)> {
        let message = self.output.front_mut()?;
        if message.len() > max {
            let rest = message.split_off(max);
            let head = std::mem::replace(message, rest);
            return Some((head, true));
        }
        self.output.pop_front().map(|m| (m, false))
    }

    fn handle(&mut self, pdu: Pdu) -> Vec<Pdu> {
        match pdu {
            Pdu::Bind {
                call_id,
                max_recv_frag,
                contexts,
                ..
            } => {
                self.max_xmit = max_recv_frag.clamp(256, MAX_FRAGMENT);
                let results = contexts
                    .iter()
                    .map(|(id, abstract_syntax, transfer)| {
                        if *abstract_syntax != SRVSVC {
                            (
                                2,
                                ABSTRACT_SYNTAX_NOT_SUPPORTED,
                                ironsmb_pdu::rpc::SyntaxId {
                                    uuid: [0; 16],
                                    version: 0,
                                },
                            )
                        } else if transfer.contains(&NDR) {
                            if self.bound_context.is_none() {
                                self.bound_context = Some(*id);
                            }
                            (0, 0, NDR)
                        } else {
                            (
                                2,
                                TRANSFER_SYNTAXES_NOT_SUPPORTED,
                                ironsmb_pdu::rpc::SyntaxId {
                                    uuid: [0; 16],
                                    version: 0,
                                },
                            )
                        }
                    })
                    .collect();
                vec![Pdu::BindAck {
                    call_id,
                    max_xmit_frag: self.max_xmit,
                    max_recv_frag: MAX_FRAGMENT,
                    assoc_group_id: 0x53F0,
                    secondary_address: "\\PIPE\\srvsvc".to_owned(),
                    results,
                }]
            }
            Pdu::Request {
                call_id,
                context_id,
                opnum,
                first,
                last,
                stub,
            } => {
                if self.bound_context != Some(context_id) {
                    return vec![Pdu::Fault {
                        call_id,
                        status: NCA_S_PROTO_ERROR,
                    }];
                }
                if first {
                    self.request.clear();
                }
                self.request.extend(stub);
                if !last {
                    return Vec::new();
                }
                let stub = std::mem::take(&mut self.request);
                match opnum {
                    OPNUM_NETR_SHARE_ENUM => {
                        let response = self.share_enum(&stub);
                        Pdu::response_fragments(call_id, context_id, &response.encode(), self.max_xmit)
                    }
                    other => {
                        debug!(opnum = other, "srvsvc operation not implemented");
                        vec![Pdu::Fault {
                            call_id,
                            status: NCA_S_OP_RNG_ERROR,
                        }]
                    }
                }
            }
            other => vec![Pdu::Fault {
                call_id: other.call_id(),
                status: NCA_S_PROTO_ERROR,
            }],
        }
    }

    fn share_enum(&self, stub: &[u8]) -> NetShareEnumResponse {
        let level = NetShareEnumRequest::decode(stub).map_or(u32::MAX, |r| r.level);
        if level != 1 {
            return NetShareEnumResponse {
                shares: Vec::new(),
                total_entries: 0,
                resume_handle: None,
                status: ERROR_INVALID_LEVEL,
            };
        }
        NetShareEnumResponse {
            total_entries: u32::try_from(self.shares.len()).unwrap_or(u32::MAX),
            shares: self.shares.clone(),
            resume_handle: Some(0),
            status: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names() {
        assert!(is_known("srvsvc"));
        assert!(is_known("\\PIPE\\SrvSvc"));
        assert!(!is_known("lsarpc"));
    }

    #[test]
    fn long_messages_are_read_in_parts() {
        let mut pipe = SrvsvcPipe::new(Vec::new());
        pipe.output.push_back(vec![1; 10]);
        assert_eq!(pipe.read(4), Some((vec![1; 4], true)));
        assert_eq!(pipe.read(4), Some((vec![1; 4], true)));
        assert_eq!(pipe.read(4), Some((vec![1; 2], false)));
        assert_eq!(pipe.read(4), None);
    }
}
