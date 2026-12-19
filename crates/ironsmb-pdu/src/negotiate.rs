//! SMB2 NEGOTIATE ([MS-SMB2] 2.2.3, 2.2.4) and negotiate contexts (2.2.3.1).

use core::fmt;

use bitflags::bitflags;
use ironsmb_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf, align_up};

use crate::body::{read_structure_size, slice_at};

/// An SMB2 dialect revision.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dialect(pub u16);

impl Dialect {
    pub const SMB_2_0_2: Self = Self(0x0202);
    pub const SMB_2_1: Self = Self(0x0210);
    pub const SMB_3_0: Self = Self(0x0300);
    pub const SMB_3_0_2: Self = Self(0x0302);
    pub const SMB_3_1_1: Self = Self(0x0311);
    /// `SMB 2.???`: answer to a multi-protocol SMB1 negotiate.
    pub const WILDCARD: Self = Self(0x02FF);

    /// All dialects this crate implements, oldest first.
    pub const ALL: [Self; 5] = [
        Self::SMB_2_0_2,
        Self::SMB_2_1,
        Self::SMB_3_0,
        Self::SMB_3_0_2,
        Self::SMB_3_1_1,
    ];

    /// `true` for the SMB 3.x dialect family.
    pub fn is_smb3(self) -> bool {
        self >= Self::SMB_3_0 && self != Self::WILDCARD
    }

    /// `true` when this dialect is one of [`Dialect::ALL`].
    pub fn is_known(self) -> bool {
        Self::ALL.contains(&self)
    }

    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SMB_2_0_2 => "2.0.2",
            Self::SMB_2_1 => "2.1",
            Self::SMB_3_0 => "3.0",
            Self::SMB_3_0_2 => "3.0.2",
            Self::SMB_3_1_1 => "3.1.1",
            Self::WILDCARD => "2.???",
            _ => return None,
        })
    }
}

impl fmt::Debug for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "SMB {name}"),
            None => write!(f, "Dialect(0x{:04X})", self.0),
        }
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::str::FromStr for Dialect {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s
            .trim()
            .trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == ' ');
        Ok(match s {
            "2.0.2" | "2.02" | "2" => Self::SMB_2_0_2,
            "2.1" | "2.10" => Self::SMB_2_1,
            "3.0" | "3" => Self::SMB_3_0,
            "3.0.2" | "3.02" => Self::SMB_3_0_2,
            "3.1.1" | "3.11" => Self::SMB_3_1_1,
            other => return Err(format!("unknown SMB dialect `{other}`")),
        })
    }
}

bitflags! {
    /// `SecurityMode` of NEGOTIATE and SESSION_SETUP.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SecurityMode: u16 {
        const SIGNING_ENABLED = 0x0001;
        const SIGNING_REQUIRED = 0x0002;
    }
}

bitflags! {
    /// Global capabilities ([MS-SMB2] 2.2.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Capabilities: u32 {
        const DFS = 0x0000_0001;
        const LEASING = 0x0000_0002;
        const LARGE_MTU = 0x0000_0004;
        const MULTI_CHANNEL = 0x0000_0008;
        const PERSISTENT_HANDLES = 0x0000_0010;
        const DIRECTORY_LEASING = 0x0000_0020;
        const ENCRYPTION = 0x0000_0040;
        const NOTIFICATIONS = 0x0000_0080;
    }
}

/// Preauthentication integrity hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HashAlgorithm(pub u16);

impl HashAlgorithm {
    pub const SHA_512: Self = Self(0x0001);
}

/// Encryption cipher ([MS-SMB2] 2.2.3.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CipherId(pub u16);

impl CipherId {
    pub const NONE: Self = Self(0x0000);
    pub const AES_128_CCM: Self = Self(0x0001);
    pub const AES_128_GCM: Self = Self(0x0002);
    pub const AES_256_CCM: Self = Self(0x0003);
    pub const AES_256_GCM: Self = Self(0x0004);
}

/// Signing algorithm ([MS-SMB2] 2.2.3.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SigningAlgorithmId(pub u16);

impl SigningAlgorithmId {
    pub const HMAC_SHA256: Self = Self(0x0000);
    pub const AES_CMAC: Self = Self(0x0001);
    pub const AES_GMAC: Self = Self(0x0002);
}

/// A negotiate context ([MS-SMB2] 2.2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiateContext {
    PreauthIntegrity {
        hash_algorithms: Vec<HashAlgorithm>,
        salt: Vec<u8>,
    },
    Encryption {
        ciphers: Vec<CipherId>,
    },
    Signing {
        algorithms: Vec<SigningAlgorithmId>,
    },
    /// Server name the client connects to (`SMB2_NETNAME_NEGOTIATE_CONTEXT_ID`).
    NetName(String),
    /// A context this crate does not interpret (compression, transport, RDMA...).
    Other {
        context_type: u16,
        data: Vec<u8>,
    },
}

impl NegotiateContext {
    pub const PREAUTH_INTEGRITY_CAPABILITIES: u16 = 0x0001;
    pub const ENCRYPTION_CAPABILITIES: u16 = 0x0002;
    pub const COMPRESSION_CAPABILITIES: u16 = 0x0003;
    pub const NETNAME_NEGOTIATE_CONTEXT_ID: u16 = 0x0005;
    pub const TRANSPORT_CAPABILITIES: u16 = 0x0006;
    pub const RDMA_TRANSFORM_CAPABILITIES: u16 = 0x0007;
    pub const SIGNING_CAPABILITIES: u16 = 0x0008;

    pub fn context_type(&self) -> u16 {
        match self {
            Self::PreauthIntegrity { .. } => Self::PREAUTH_INTEGRITY_CAPABILITIES,
            Self::Encryption { .. } => Self::ENCRYPTION_CAPABILITIES,
            Self::Signing { .. } => Self::SIGNING_CAPABILITIES,
            Self::NetName(_) => Self::NETNAME_NEGOTIATE_CONTEXT_ID,
            Self::Other { context_type, .. } => *context_type,
        }
    }

    fn encode_data(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::PreauthIntegrity { hash_algorithms, salt } => {
                dst.write_u16(count_u16(hash_algorithms.len())?);
                dst.write_u16(count_u16(salt.len())?);
                for alg in hash_algorithms {
                    dst.write_u16(alg.0);
                }
                dst.write_slice(salt);
            }
            Self::Encryption { ciphers } => {
                dst.write_u16(count_u16(ciphers.len())?);
                for cipher in ciphers {
                    dst.write_u16(cipher.0);
                }
            }
            Self::Signing { algorithms } => {
                dst.write_u16(count_u16(algorithms.len())?);
                for alg in algorithms {
                    dst.write_u16(alg.0);
                }
            }
            Self::NetName(name) => dst.write_slice(&ironsmb_core::utf16le(name)),
            Self::Other { data, .. } => dst.write_slice(data),
        }
        Ok(())
    }

    fn decode_data(context_type: u16, data: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(data);
        Ok(match context_type {
            Self::PREAUTH_INTEGRITY_CAPABILITIES => {
                let count = usize::from(src.read_u16()?);
                let salt_len = usize::from(src.read_u16()?);
                let hash_algorithms = (0..count)
                    .map(|_| src.read_u16().map(HashAlgorithm))
                    .collect::<DecodeResult<_>>()?;
                let salt = src.read_slice(salt_len)?.to_vec();
                Self::PreauthIntegrity { hash_algorithms, salt }
            }
            Self::ENCRYPTION_CAPABILITIES => {
                let count = usize::from(src.read_u16()?);
                let ciphers = (0..count)
                    .map(|_| src.read_u16().map(CipherId))
                    .collect::<DecodeResult<_>>()?;
                Self::Encryption { ciphers }
            }
            Self::SIGNING_CAPABILITIES => {
                let count = usize::from(src.read_u16()?);
                let algorithms = (0..count)
                    .map(|_| src.read_u16().map(SigningAlgorithmId))
                    .collect::<DecodeResult<_>>()?;
                Self::Signing { algorithms }
            }
            Self::NETNAME_NEGOTIATE_CONTEXT_ID => Self::NetName(ironsmb_core::from_utf16le("NetNameContext", data)?),
            other => Self::Other {
                context_type: other,
                data: data.to_vec(),
            },
        })
    }
}

fn count_u16(n: usize) -> EncodeResult<u16> {
    u16::try_from(n).map_err(|_| ironsmb_core::EncodeError::invalid_field("NegotiateContext", "count", "too many"))
}

/// Writes a negotiate context list; the list must start 8-byte aligned (relative to the header).
fn encode_contexts(contexts: &[NegotiateContext], dst: &mut WriteBuf) -> EncodeResult<()> {
    for (i, context) in contexts.iter().enumerate() {
        if i > 0 {
            dst.write_zeroes(align_up(dst.len(), 8) - dst.len());
        }
        dst.write_u16(context.context_type());
        let len_pos = dst.len();
        dst.write_u16(0);
        dst.write_u32(0); // Reserved
        let start = dst.len();
        context.encode_data(dst)?;
        let len = u16::try_from(dst.len() - start)
            .map_err(|_| ironsmb_core::EncodeError::invalid_field("NegotiateContext", "DataLength", "too long"))?;
        dst.patch_u16(len_pos, len);
    }
    Ok(())
}

fn decode_contexts(message: &[u8], offset: usize, count: usize) -> DecodeResult<Vec<NegotiateContext>> {
    let mut contexts = Vec::with_capacity(count);
    let mut pos = offset;
    for _ in 0..count {
        pos = align_up(pos, 8);
        let header = slice_at("NegotiateContext", message, pos, 8)?;
        let context_type = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let data = slice_at("NegotiateContext", message, pos + 8, len)?;
        contexts.push(NegotiateContext::decode_data(context_type, data)?);
        pos += 8 + len;
    }
    Ok(contexts)
}

/// SMB2 NEGOTIATE Request ([MS-SMB2] 2.2.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NegotiateRequest {
    pub security_mode: SecurityMode,
    pub capabilities: Capabilities,
    pub client_guid: [u8; 16],
    pub dialects: Vec<Dialect>,
    /// Sent only when 3.1.1 is offered.
    pub contexts: Vec<NegotiateContext>,
}

impl NegotiateRequest {
    pub const STRUCTURE_SIZE: u16 = 36;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let with_contexts = self.dialects.contains(&Dialect::SMB_3_1_1) && !self.contexts.is_empty();
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(count_u16(self.dialects.len())?);
        dst.write_u16(self.security_mode.bits());
        dst.write_u16(0);
        dst.write_u32(self.capabilities.bits());
        dst.write_slice(&self.client_guid);
        let context_offset_pos = dst.len();
        dst.write_u32(0); // NegotiateContextOffset
        dst.write_u16(if with_contexts {
            count_u16(self.contexts.len())?
        } else {
            0
        });
        dst.write_u16(0);
        for dialect in &self.dialects {
            dst.write_u16(dialect.0);
        }
        if with_contexts {
            dst.write_zeroes(align_up(dst.len(), 8) - dst.len());
            let offset = dst.len() as u32;
            dst.patch_u32(context_offset_pos, offset);
            encode_contexts(&self.contexts, dst)?;
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "NegotiateRequest", Self::STRUCTURE_SIZE)?;
        let dialect_count = usize::from(src.read_u16()?);
        let security_mode = SecurityMode::from_bits_retain(src.read_u16()?);
        src.advance(2)?;
        let capabilities = Capabilities::from_bits_retain(src.read_u32()?);
        let client_guid = src.read_array()?;
        let context_offset = src.read_u32()? as usize;
        let context_count = usize::from(src.read_u16()?);
        src.advance(2)?;
        let dialects: Vec<Dialect> = (0..dialect_count)
            .map(|_| src.read_u16().map(Dialect))
            .collect::<DecodeResult<_>>()?;
        let contexts = if dialects.contains(&Dialect::SMB_3_1_1) && context_count > 0 {
            decode_contexts(message, context_offset, context_count)?
        } else {
            Vec::new()
        };
        Ok(Self {
            security_mode,
            capabilities,
            client_guid,
            dialects,
            contexts,
        })
    }
}

/// SMB2 NEGOTIATE Response ([MS-SMB2] 2.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NegotiateResponse {
    pub security_mode: SecurityMode,
    pub dialect: Dialect,
    pub server_guid: [u8; 16],
    pub capabilities: Capabilities,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    pub system_time: u64,
    pub server_start_time: u64,
    /// GSS token (usually SPNEGO `NegTokenInit2`); may be empty.
    pub security_buffer: Vec<u8>,
    /// Present for dialect 3.1.1.
    pub contexts: Vec<NegotiateContext>,
}

impl Default for Dialect {
    fn default() -> Self {
        Self::SMB_2_0_2
    }
}

impl NegotiateResponse {
    pub const STRUCTURE_SIZE: u16 = 65;

    pub(crate) fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let with_contexts = self.dialect == Dialect::SMB_3_1_1 && !self.contexts.is_empty();
        dst.write_u16(Self::STRUCTURE_SIZE);
        dst.write_u16(self.security_mode.bits());
        dst.write_u16(self.dialect.0);
        dst.write_u16(if with_contexts {
            count_u16(self.contexts.len())?
        } else {
            0
        });
        dst.write_slice(&self.server_guid);
        dst.write_u32(self.capabilities.bits());
        dst.write_u32(self.max_transact_size);
        dst.write_u32(self.max_read_size);
        dst.write_u32(self.max_write_size);
        dst.write_u64(self.system_time);
        dst.write_u64(self.server_start_time);
        let buffer_offset = dst.len() + 8;
        dst.write_u16(if self.security_buffer.is_empty() {
            0
        } else {
            buffer_offset as u16
        });
        dst.write_u16(count_u16(self.security_buffer.len())?);
        let context_offset_pos = dst.len();
        dst.write_u32(0);
        dst.write_slice(&self.security_buffer);
        if self.security_buffer.is_empty() {
            dst.write_u8(0);
        }
        if with_contexts {
            dst.write_zeroes(align_up(dst.len(), 8) - dst.len());
            let offset = dst.len() as u32;
            dst.patch_u32(context_offset_pos, offset);
            encode_contexts(&self.contexts, dst)?;
        }
        Ok(())
    }

    pub(crate) fn decode_body(message: &[u8], src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        read_structure_size(src, "NegotiateResponse", Self::STRUCTURE_SIZE)?;
        let security_mode = SecurityMode::from_bits_retain(src.read_u16()?);
        let dialect = Dialect(src.read_u16()?);
        let context_count = usize::from(src.read_u16()?);
        let server_guid = src.read_array()?;
        let capabilities = Capabilities::from_bits_retain(src.read_u32()?);
        let max_transact_size = src.read_u32()?;
        let max_read_size = src.read_u32()?;
        let max_write_size = src.read_u32()?;
        let system_time = src.read_u64()?;
        let server_start_time = src.read_u64()?;
        let buffer_offset = usize::from(src.read_u16()?);
        let buffer_len = usize::from(src.read_u16()?);
        let context_offset = src.read_u32()? as usize;
        let security_buffer = slice_at("NegotiateResponse", message, buffer_offset, buffer_len)?.to_vec();
        let contexts = if dialect == Dialect::SMB_3_1_1 {
            if context_count == 0 {
                return Err(DecodeError::invalid_field(
                    "NegotiateResponse",
                    "NegotiateContextCount",
                    "SMB 3.1.1 response without negotiate contexts",
                ));
            }
            decode_contexts(message, context_offset, context_count)?
        } else {
            Vec::new()
        };
        Ok(Self {
            security_mode,
            dialect,
            server_guid,
            capabilities,
            max_transact_size,
            max_read_size,
            max_write_size,
            system_time,
            server_start_time,
            security_buffer,
            contexts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Header, Message, RequestBody, ResponseBody};

    #[test]
    fn request_roundtrip_with_contexts() {
        let request = NegotiateRequest {
            security_mode: SecurityMode::SIGNING_ENABLED,
            capabilities: Capabilities::LARGE_MTU | Capabilities::ENCRYPTION,
            client_guid: [7; 16],
            dialects: Dialect::ALL.to_vec(),
            contexts: vec![
                NegotiateContext::PreauthIntegrity {
                    hash_algorithms: vec![HashAlgorithm::SHA_512],
                    salt: vec![1; 32],
                },
                NegotiateContext::Encryption {
                    ciphers: vec![CipherId::AES_128_GCM, CipherId::AES_128_CCM],
                },
                NegotiateContext::NetName(String::from("server")),
                NegotiateContext::Signing {
                    algorithms: vec![SigningAlgorithmId::AES_GMAC],
                },
            ],
        };
        let bytes = Message::request(Header::new(Command::Negotiate), RequestBody::Negotiate(request.clone()))
            .encode()
            .unwrap();
        let decoded = Message::decode_request(&bytes).unwrap();
        assert_eq!(decoded.body, RequestBody::Negotiate(request));
    }

    #[test]
    fn response_roundtrip() {
        let response = NegotiateResponse {
            security_mode: SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED,
            dialect: Dialect::SMB_3_1_1,
            server_guid: [3; 16],
            capabilities: Capabilities::LARGE_MTU,
            max_transact_size: 65536,
            max_read_size: 1 << 20,
            max_write_size: 1 << 20,
            system_time: 1,
            server_start_time: 0,
            security_buffer: vec![0x60, 0x01, 0x00],
            contexts: vec![
                NegotiateContext::PreauthIntegrity {
                    hash_algorithms: vec![HashAlgorithm::SHA_512],
                    salt: vec![9; 32],
                },
                NegotiateContext::Encryption {
                    ciphers: vec![CipherId::AES_256_GCM],
                },
            ],
        };
        let mut header = Header::new(Command::Negotiate);
        header.flags |= crate::HeaderFlags::SERVER_TO_REDIR;
        let bytes = Message::response(header, ResponseBody::Negotiate(response.clone()))
            .encode()
            .unwrap();
        let decoded = Message::decode_response(&bytes).unwrap();
        assert_eq!(decoded.body, ResponseBody::Negotiate(response));
    }

    #[test]
    fn dialect_parsing() {
        assert_eq!("3.1.1".parse::<Dialect>().unwrap(), Dialect::SMB_3_1_1);
        assert_eq!("SMB 2.1".parse::<Dialect>().unwrap(), Dialect::SMB_2_1);
        assert!(Dialect::SMB_3_0.is_smb3());
        assert!(!Dialect::SMB_2_1.is_smb3());
        assert!(!Dialect::WILDCARD.is_smb3());
    }
}
