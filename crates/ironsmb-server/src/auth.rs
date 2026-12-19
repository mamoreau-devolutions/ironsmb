//! SPNEGO/NTLM acceptor on top of sspi-rs.

use secrecy::ExposeSecret as _;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, Negotiate, NegotiateConfig,
    SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl, Username,
};

use crate::config::ServerConfig;

/// Outcome of one acceptor step.
pub(crate) enum AuthStep {
    /// The exchange continues: send the token with `STATUS_MORE_PROCESSING_REQUIRED`.
    Continue(Vec<u8>),
    /// The client is authenticated: send the (possibly empty) token with `STATUS_SUCCESS`.
    Done {
        token: Vec<u8>,
        user: String,
        session_key: Vec<u8>,
    },
}

pub(crate) struct Acceptor {
    negotiate: Negotiate,
    handle: <Negotiate as SspiImpl>::CredentialsHandle,
}

impl Acceptor {
    pub(crate) fn new(config: &ServerConfig) -> sspi::Result<Self> {
        // sspi-rs matches the user name and the domain exactly: a user with a domain is registered both as
        // `DOMAIN\user` and as `user`.
        let mut identities = Vec::new();
        for user in &config.users {
            let mut domains = vec![None];
            if let Some(domain) = user.domain.as_deref() {
                domains.push(Some(domain));
            }
            for domain in domains {
                let username = Username::new(&user.username, domain)
                    .map_err(|e| sspi::Error::new(sspi::ErrorKind::InvalidParameter, e.to_string()))?;
                identities.push(AuthIdentity {
                    username,
                    password: user.password.clone().into(),
                });
            }
        }

        let ntlm = NtlmConfig::new(config.computer_name.clone());
        let mut negotiate = Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(ntlm),
                Some("ntlm,!kerberos".to_owned()),
                config.computer_name.clone(),
            ),
            identities.clone(),
        )?;

        let auth_data = identities.first().cloned().map(Credentials::AuthIdentity);
        let mut builder = negotiate
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound);
        if let Some(auth_data) = auth_data.as_ref() {
            builder = builder.with_auth_data(auth_data);
        }
        let handle = builder.execute(&mut negotiate)?.credentials_handle;

        Ok(Self { negotiate, handle })
    }

    pub(crate) fn step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = {
            let builder = self
                .negotiate
                .accept_security_context()
                .with_credentials_handle(&mut self.handle)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            self.negotiate
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status
        };

        let status = if matches!(
            status,
            SecurityStatus::CompleteAndContinue | SecurityStatus::CompleteNeeded
        ) {
            let completed = self.negotiate.complete_auth_token(&mut output)?;
            if status == SecurityStatus::CompleteAndContinue {
                SecurityStatus::ContinueNeeded
            } else {
                completed
            }
        } else {
            status
        };

        let token = std::mem::take(&mut output[0].buffer);
        match status {
            SecurityStatus::ContinueNeeded => Ok(AuthStep::Continue(token)),
            SecurityStatus::Ok => {
                let names = self.negotiate.query_context_names()?;
                let user = names.username.account_name().to_owned();
                let keys = self.negotiate.query_context_session_key()?;
                let session_key = keys.session_key.expose_secret().to_vec();
                Ok(AuthStep::Done {
                    token,
                    user,
                    session_key,
                })
            }
            other => Err(sspi::Error::new(
                sspi::ErrorKind::InternalError,
                format!("unexpected security status {other:?}"),
            )),
        }
    }
}
