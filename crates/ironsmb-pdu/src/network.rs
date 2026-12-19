//! Network interfaces of a server, for multichannel ([MS-SMB2] 2.2.32.5): the output of
//! `FSCTL_QUERY_NETWORK_INTERFACE_INFO`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

/// Size of one `NETWORK_INTERFACE_INFO` entry.
const ENTRY_SIZE: usize = 152;
const SOCKADDR_STORAGE_SIZE: usize = 128;
const AF_INET: u16 = 0x0002;
const AF_INET6: u16 = 0x0017;

bitflags::bitflags! {
    /// `NETWORK_INTERFACE_INFO.Capability`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct InterfaceCapability: u32 {
        const RSS_CAPABLE = 0x0000_0001;
        const RDMA_CAPABLE = 0x0000_0002;
    }
}

/// One network interface of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub if_index: u32,
    pub capability: InterfaceCapability,
    /// Bits per second.
    pub link_speed: u64,
    /// The address, with the port the server reports (often 0: use the port of the current connection).
    pub address: SocketAddr,
}

impl NetworkInterfaceInfo {
    const CTX: &'static str = "NetworkInterfaceInfo";

    /// Encodes a list of interfaces, each linked to the next.
    pub fn encode_list(interfaces: &[Self]) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(interfaces.len() * ENTRY_SIZE);
        for (i, interface) in interfaces.iter().enumerate() {
            let next = if i + 1 < interfaces.len() { ENTRY_SIZE as u32 } else { 0 };
            dst.write_u32(next);
            dst.write_u32(interface.if_index);
            dst.write_u32(interface.capability.bits());
            dst.write_u32(0);
            dst.write_u64(interface.link_speed);
            let mut storage = [0u8; SOCKADDR_STORAGE_SIZE];
            let port = interface.address.port().to_be_bytes();
            match interface.address.ip() {
                // SOCKADDR_IN: port and address in network byte order.
                IpAddr::V4(ip) => {
                    storage[..2].copy_from_slice(&AF_INET.to_le_bytes());
                    storage[2..4].copy_from_slice(&port);
                    storage[4..8].copy_from_slice(&ip.octets());
                }
                // SOCKADDR_IN6: port, flow info, address and scope id.
                IpAddr::V6(ip) => {
                    storage[..2].copy_from_slice(&AF_INET6.to_le_bytes());
                    storage[2..4].copy_from_slice(&port);
                    storage[8..24].copy_from_slice(&ip.octets());
                }
            }
            dst.write_slice(&storage);
        }
        dst.into_inner()
    }

    /// Decodes a list of interfaces; entries of unknown address families are skipped.
    pub fn decode_list(data: &[u8]) -> DecodeResult<Vec<Self>> {
        let mut interfaces = Vec::new();
        let mut offset = 0usize;
        loop {
            let entry = data
                .get(offset..)
                .filter(|rest| rest.len() >= ENTRY_SIZE)
                .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "Next", "past the end of the buffer"))?;
            let mut src = ReadCursor::new(entry);
            let next = src.read_u32()? as usize;
            let if_index = src.read_u32()?;
            let capability = InterfaceCapability::from_bits_retain(src.read_u32()?);
            src.read_u32()?;
            let link_speed = src.read_u64()?;
            let storage: [u8; SOCKADDR_STORAGE_SIZE] = src.read_array()?;
            let family = u16::from_le_bytes([storage[0], storage[1]]);
            let port = u16::from_be_bytes([storage[2], storage[3]]);
            let ip = match family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
                    storage[4], storage[5], storage[6], storage[7],
                ))),
                AF_INET6 => {
                    let octets: [u8; 16] = storage[8..24].try_into().expect("16 bytes");
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => None,
            };
            if let Some(ip) = ip {
                interfaces.push(Self {
                    if_index,
                    capability,
                    link_speed,
                    address: SocketAddr::new(ip, port),
                });
            }
            if next == 0 {
                return Ok(interfaces);
            }
            if next < ENTRY_SIZE {
                return Err(DecodeError::invalid_field(Self::CTX, "Next", "overlaps the entry"));
            }
            offset += next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_round_trip() {
        let interfaces = [
            NetworkInterfaceInfo {
                if_index: 3,
                capability: InterfaceCapability::RSS_CAPABLE,
                link_speed: 10_000_000_000,
                address: "192.168.1.20:445".parse().expect("address"),
            },
            NetworkInterfaceInfo {
                if_index: 4,
                capability: InterfaceCapability::empty(),
                link_speed: 1_000_000_000,
                address: "[fe80::1]:0".parse().expect("address"),
            },
        ];
        let encoded = NetworkInterfaceInfo::encode_list(&interfaces);
        assert_eq!(encoded.len(), 2 * ENTRY_SIZE);
        // Family in little endian, port and address in network byte order.
        assert_eq!(&encoded[24..32], &[0x02, 0x00, 0x01, 0xBD, 192, 168, 1, 20]);
        assert_eq!(NetworkInterfaceInfo::decode_list(&encoded).expect("decode"), interfaces);
        assert!(NetworkInterfaceInfo::decode_list(&encoded[..100]).is_err());
    }
}
