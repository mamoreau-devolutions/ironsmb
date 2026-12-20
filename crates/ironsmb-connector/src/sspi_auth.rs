//! SPNEGO authentication through `sspi-rs` or the system security library.
//!
//! SMB carries GSS tokens in SESSION_SETUP security buffers ([MS-SMB2] 3.2.5.3). With `sspi-rs` the client always
//! uses the `Negotiate` provider, which wraps the NTLM or Kerberos tokens in SPNEGO (with `mechListMIC`), restricted
//! to the configured package.

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use sspi::negotiate::ProtocolConfig;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, KerberosConfig, Negotiate,
    NegotiateConfig, NetworkProtocol, NetworkRequest, SecurityBuffer, SecurityStatus, Sspi, SspiImpl, Username,
};

use crate::config::{Credentials, SspiBackend, SspiPackage};
use crate::{ConnectorError, ConnectorResult};

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;

/// Outcome of one `InitializeSecurityContext` call.
#[derive(Debug)]
pub struct SspiOutput {
    /// Token to send to the server; may be empty.
    pub token: Vec<u8>,
    /// `true` when the security context is complete on the client side.
    pub complete: bool,
}

struct PortableContext {
    provider: Negotiate,
    credentials: <Negotiate as SspiImpl>::CredentialsHandle,
}

enum Provider {
    Portable(Box<PortableContext>),
    #[cfg(windows)]
    System(Box<crate::system_sspi::SystemContext>),
}

/// Client side of an SSPI security context exchange.
pub struct SspiSession {
    provider: Provider,
    target: String,
    network: Arc<dyn NetworkClient + Send + Sync>,
    complete: bool,
    kerberos_possible: bool,
}

impl core::fmt::Debug for SspiSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let backend = match self.provider {
            Provider::Portable(_) => "sspi-rs",
            #[cfg(windows)]
            Provider::System(_) => "system",
        };
        f.debug_struct("SspiSession")
            .field("backend", &backend)
            .field("target", &self.target)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl SspiSession {
    /// Creates a client context for `target` (the SPN, such as `cifs/fs.example.com`).
    pub fn new(
        credentials: &Credentials,
        target: String,
        client_computer_name: &str,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let backend = credentials.backend.resolve(credentials);
        tracing::debug!(?backend, package = ?credentials.package, %target, "starting SSPI");
        let kerberos_possible = credentials.package != SspiPackage::Ntlm;
        if backend == SspiBackend::System {
            return Self::new_system(credentials, target, network, kerberos_possible);
        }
        if credentials.username.is_empty() {
            return Err(ConnectorError::config(
                "sspi-rs needs a user name and password; the system security library can use the current user",
            ));
        }

        let username = parse_username(&credentials.username, credentials.domain.as_deref())?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };

        let kerberos_config = || match &credentials.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, client_computer_name.to_owned()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), client_computer_name.to_owned()),
        };
        let (protocol_config, package_list): (Box<dyn ProtocolConfig>, &str) = match credentials.package {
            SspiPackage::Ntlm => (Box::new(NtlmConfig::new(client_computer_name.to_owned())), "ntlm"),
            SspiPackage::Kerberos => (Box::new(kerberos_config()), "kerberos"),
            // Without an explicit KDC, start from NTLM: sspi-rs switches to Kerberos when it discovers a KDC for
            // the user's realm. Starting from Kerberos would fail without falling back once the server answered.
            SspiPackage::Negotiate => match &credentials.kdc_url {
                Some(_) => (Box::new(kerberos_config()), "kerberos,ntlm"),
                None => (
                    Box::new(NtlmConfig::new(client_computer_name.to_owned())),
                    "kerberos,ntlm",
                ),
            },
        };
        let config = NegotiateConfig::new(
            protocol_config,
            Some(String::from(package_list)),
            client_computer_name.to_owned(),
        );
        let mut provider = Negotiate::new_client(config)?;
        let handle = provider
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut provider)?
            .credentials_handle;

        Ok(Self {
            provider: Provider::Portable(Box::new(PortableContext {
                provider,
                credentials: handle,
            })),
            target,
            network,
            complete: false,
            kerberos_possible,
        })
    }

    #[cfg(windows)]
    fn new_system(
        credentials: &Credentials,
        target: String,
        network: Arc<dyn NetworkClient + Send + Sync>,
        kerberos_possible: bool,
    ) -> ConnectorResult<Self> {
        let context = crate::system_sspi::SystemContext::new(credentials, &target)?;
        Ok(Self {
            provider: Provider::System(Box::new(context)),
            target,
            network,
            complete: false,
            kerberos_possible,
        })
    }

    #[cfg(not(windows))]
    fn new_system(
        _: &Credentials,
        _: String,
        _: Arc<dyn NetworkClient + Send + Sync>,
        _: bool,
    ) -> ConnectorResult<Self> {
        Err(ConnectorError::config(
            "no system security library on this platform (GSSAPI is not supported yet): use sspi-rs",
        ))
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// `true` when a step may talk to the KDC (and block).
    pub fn may_block(&self) -> bool {
        self.kerberos_possible && matches!(self.provider, Provider::Portable(_))
    }

    /// Runs one `InitializeSecurityContext` round with the server token (none for the first round).
    ///
    /// This may block while talking to the KDC.
    pub fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SspiOutput> {
        let (status, token) = match &mut self.provider {
            Provider::Portable(ctx) => isc(ctx, &self.target, server_token, self.network.as_ref())?,
            #[cfg(windows)]
            Provider::System(ctx) => {
                let (token, complete) = ctx.step(server_token)?;
                let status = if complete {
                    SecurityStatus::Ok
                } else {
                    SecurityStatus::ContinueNeeded
                };
                (status, token)
            }
        };

        tracing::debug!(?status, token_len = token.len(), "SSPI InitializeSecurityContext");

        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::protocol(format!("unexpected SSPI status {other:?}")));
            }
        };

        Ok(SspiOutput {
            token,
            complete: self.complete,
        })
    }

    /// The session key of the established context (`SECPKG_ATTR_SESSION_KEY`).
    pub fn session_key(&self) -> ConnectorResult<Vec<u8>> {
        match &self.provider {
            Provider::Portable(ctx) => {
                use secrecy::ExposeSecret as _;
                let keys = ctx.provider.query_context_session_key()?;
                Ok(keys.session_key.expose_secret().to_vec())
            }
            #[cfg(windows)]
            Provider::System(ctx) => ctx.session_key(),
        }
    }
}

fn isc(
    ctx: &mut PortableContext,
    target: &str,
    server_token: Option<&[u8]>,
    network: &(dyn NetworkClient + Send + Sync),
) -> ConnectorResult<(SecurityStatus, Vec<u8>)> {
    // Kerberos needs an input buffer list even on the first round (it looks for channel bindings in it).
    let mut input = Vec::with_capacity(1);
    if let Some(token) = server_token {
        input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
    }
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

    let status = {
        let mut builder = ctx
            .provider
            .initialize_security_context()
            .with_credentials_handle(&mut ctx.credentials)
            .with_context_requirements(
                // No USE_SESSION_KEY: sspi-rs would start Kerberos user-to-user, which servers reject.
                ClientRequestFlags::ALLOCATE_MEMORY | ClientRequestFlags::MUTUAL_AUTH | ClientRequestFlags::INTEGRITY,
            )
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target)
            .with_input(&mut input)
            .with_output(&mut output);

        let result = ctx
            .provider
            .initialize_security_context_impl(&mut builder)?
            .resolve_with_client(network)?;
        result.status
    };

    let [out] = output;
    Ok((status, out.buffer))
}

/// Parses `DOMAIN\user`, `user@REALM` or `user` (with an optional separate domain).
pub(crate) fn parse_username(username: &str, domain: Option<&str>) -> ConnectorResult<Username> {
    let result = if let Some((domain, user)) = username.split_once('\\') {
        Username::new_down_level_logon_name(user, domain)
    } else if let Some(domain) = domain {
        Username::new(username, Some(domain))
    } else {
        Username::parse(username)
    };
    result.map_err(|e| ConnectorError::config(format!("invalid user name `{username}`: {e}")))
}

/// A blocking [`NetworkClient`] talking to the KDC directly over TCP or UDP with `std::net`, or through a KDC
/// proxy ([MS-KKDCP]) for `https://` (and `http://`) URLs with the `kdc-proxy` feature.
///
/// The KDC proxy client verifies the proxy's certificate against the system's trusted roots (or the PEM file
/// named by `SSL_CERT_FILE`), and negotiates TLS with rustls and the aws-lc-rs provider, which prefers the
/// post-quantum hybrid key exchange X25519MLKEM768.
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
#[derive(Debug, Clone, Copy, Default)]
pub struct KdcClient;

impl KdcClient {
    fn address(request: &NetworkRequest) -> sspi::Result<String> {
        let host = request
            .url
            .host_str()
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC URL without a host"))?;
        Ok(format!("{host}:{}", request.url.port().unwrap_or(DEFAULT_KDC_PORT)))
    }

    fn send_tcp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        let mut last_error = None;
        let mut stream = None;
        for addr in addr.to_socket_addrs().map_err(kdc_error)? {
            match TcpStream::connect_timeout(&addr, KDC_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let mut stream = match (stream, last_error) {
            (Some(s), _) => s,
            (None, Some(e)) => return Err(kdc_error(e)),
            (None, None) => {
                return Err(sspi::Error::new(
                    sspi::ErrorKind::NoAuthenticatingAuthority,
                    "KDC host did not resolve",
                ));
            }
        };
        stream.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        stream.set_write_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;

        // The request is already framed with its 4-byte big-endian length.
        stream.write_all(&request.data).map_err(kdc_error)?;

        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        let body_len = usize::try_from(u32::from_be_bytes(len))
            .map_err(|_| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;
        let mut reply = vec![0u8; 4 + body_len];
        reply[..4].copy_from_slice(&len);
        stream.read_exact(&mut reply[4..]).map_err(kdc_error)?;
        Ok(reply)
    }

    fn send_udp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        let socket = UdpSocket::bind("0.0.0.0:0")
            .or_else(|_| UdpSocket::bind("[::]:0"))
            .map_err(kdc_error)?;
        socket.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        socket.send_to(&request.data, addr).map_err(kdc_error)?;

        let mut buf = vec![0u8; 0xFFFF];
        let n = socket.recv(&mut buf).map_err(kdc_error)?;
        let n_u32 = u32::try_from(n)
            .map_err(|_| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;

        // sspi expects the reply framed like a TCP reply.
        let mut reply = Vec::with_capacity(n + 4);
        reply.extend_from_slice(&n_u32.to_be_bytes());
        reply.extend_from_slice(&buf[..n]);
        Ok(reply)
    }
}

fn kdc_error(e: std::io::Error) -> sspi::Error {
    sspi::Error::new(
        sspi::ErrorKind::NoAuthenticatingAuthority,
        format!("KDC I/O error: {e}"),
    )
}

impl NetworkClient for KdcClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        match request.protocol {
            NetworkProtocol::Tcp => Self::send_tcp(request),
            NetworkProtocol::Udp => Self::send_udp(request),
            #[cfg(feature = "kdc-proxy")]
            NetworkProtocol::Http | NetworkProtocol::Https => {
                sspi::network_client::reqwest_network_client::ReqwestNetworkClient.send(request)
            }
            #[cfg(not(feature = "kdc-proxy"))]
            NetworkProtocol::Http | NetworkProtocol::Https => Err(sspi::Error::new(
                sspi::ErrorKind::NoAuthenticatingAuthority,
                "KDC proxy (HTTP/HTTPS) support is not built in (the `kdc-proxy` feature); use a tcp:// or udp:// \
                 KDC URL",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spnego_first_token() {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        let credentials = Credentials {
            backend: SspiBackend::Portable,
            ..credentials
        };
        let mut session = SspiSession::new(
            &credentials,
            String::from("cifs/fs.contoso.com"),
            "client",
            Arc::new(KdcClient),
        )
        .expect("NTLM context");
        let out = session.step(None).expect("first round");
        assert!(!out.complete);
        // SPNEGO NegTokenInit: [APPLICATION 0] (0x60).
        assert_eq!(out.token.first(), Some(&0x60));
    }

    #[test]
    fn kdc_proxy_urls_go_over_https() {
        // Nothing listens on the port: the request gets as far as the HTTPS client.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let request = NetworkRequest {
            protocol: NetworkProtocol::Https,
            url: url::Url::parse(&format!("https://127.0.0.1:{port}/KdcProxy")).expect("URL"),
            data: vec![0, 0, 0, 1, 0],
        };
        let error = KdcClient.send(&request).expect_err("no proxy there").to_string();
        if cfg!(feature = "kdc-proxy") {
            assert!(error.contains("KDC Proxy"), "{error}");
        } else {
            assert!(error.contains("not built in"), "{error}");
        }
    }
}
