//! The Windows SSPI library (`secur32.dll`) as an SSPI backend.
//!
//! Unlike `sspi-rs`, it can log in as the current user (no user name and password), and it uses the system's
//! Kerberos ticket cache, KDC discovery and policies.
//!
//! Credentials handles are shared by all the contexts of one identity: acquiring explicit credentials for a user
//! while another context of that user is between rounds makes that context fail with `SEC_E_INVALID_TOKEN`.

#![expect(unsafe_code, reason = "calls into secur32.dll")]

use core::ptr;
use std::collections::HashMap;
use std::hash::RandomState;
use std::sync::{Mutex, OnceLock, PoisonError};

use windows_sys::Win32::Foundation::{
    SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, CompleteAuthToken, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW,
    QueryContextAttributesW, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_SESSION_KEY, SECPKG_CRED_OUTBOUND,
    SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc, SecPkgContext_SessionKey,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};

use crate::config::{Credentials, SspiPackage};
use crate::{ConnectorError, ConnectorResult};

/// A client security context of the Windows SSPI library.
pub(crate) struct SystemContext {
    credentials: SharedCredentials,
    context: Option<SecHandle>,
    target: Vec<u16>,
}

impl SystemContext {
    pub(crate) fn new(credentials: &Credentials, target: &str) -> ConnectorResult<Self> {
        Ok(Self {
            credentials: SharedCredentials::acquire(credentials)?,
            context: None,
            target: wide(target),
        })
    }

    /// Runs one `InitializeSecurityContextW` round, returning the token to send and whether the context is
    /// complete.
    pub(crate) fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<(Vec<u8>, bool)> {
        // SSPI takes mutable pointers to input buffers but does not write to them; copies keep this sound.
        let mut token = server_token.map(<[u8]>::to_vec);

        let mut input_buffers = Vec::with_capacity(1);
        if let Some(token) = token.as_mut() {
            input_buffers.push(SecBuffer {
                cbBuffer: len_u32(token.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: token.as_mut_ptr().cast(),
            });
        }
        let input = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: len_u32(input_buffers.len())?,
            pBuffers: input_buffers.as_mut_ptr(),
        };

        let mut output_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };

        let mut new_context = self.context.unwrap_or_default();
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        let context_ptr = match &self.context {
            Some(context) => ptr::from_ref(context),
            None => ptr::null(),
        };
        // SAFETY: the handles come from earlier SSPI calls, `target` is NUL-terminated, the input buffers point
        // to vectors alive for the call, and SSPI allocates the output token (ISC_REQ_ALLOCATE_MEMORY).
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credentials.handle,
                context_ptr,
                self.target.as_ptr(),
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY,
                0,
                SECURITY_NATIVE_DREP,
                if input_buffers.is_empty() { ptr::null() } else { &input },
                0,
                &mut new_context,
                &mut output,
                &mut attributes,
                &mut expiry,
            )
        };

        if status < 0 {
            drop(take_output(&mut output_buffer));
            tracing::debug!(
                status = format_args!("0x{status:08X}"),
                first_round = self.context.is_none(),
                server_token = ?server_token.map(|t| (t.len(), t.get(..16).unwrap_or(t).to_vec())),
                "InitializeSecurityContextW failed"
            );
            return Err(ConnectorError::SystemSspi {
                function: "InitializeSecurityContextW",
                status,
            });
        }
        self.context = Some(new_context);

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            // SAFETY: the context was just initialized and `output` still describes the SSPI-allocated token.
            let completed = unsafe { CompleteAuthToken(&new_context, &output) };
            if let Err(error) = check("CompleteAuthToken", completed) {
                drop(take_output(&mut output_buffer));
                return Err(error);
            }
        }
        let out_token = take_output(&mut output_buffer);

        let complete = match status {
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => true,
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => false,
            other => {
                return Err(ConnectorError::protocol(format!(
                    "unexpected SSPI status 0x{other:08X}"
                )));
            }
        };
        Ok((out_token, complete))
    }

    /// Queries `SECPKG_ATTR_SESSION_KEY` of the established context.
    pub(crate) fn session_key(&self) -> ConnectorResult<Vec<u8>> {
        let context = self
            .context
            .as_ref()
            .ok_or(ConnectorError::InvalidState("no security context"))?;
        let mut key = SecPkgContext_SessionKey {
            SessionKeyLength: 0,
            SessionKey: ptr::null_mut(),
        };
        // SAFETY: the context handle is valid and `key` is the structure this attribute fills.
        let status =
            unsafe { QueryContextAttributesW(context, SECPKG_ATTR_SESSION_KEY, ptr::from_mut(&mut key).cast()) };
        check("QueryContextAttributesW", status)?;
        if key.SessionKey.is_null() {
            return Ok(Vec::new());
        }
        let len = usize::try_from(key.SessionKeyLength).unwrap_or(0);
        // SAFETY: SSPI allocated `SessionKeyLength` bytes at `SessionKey`.
        let bytes = unsafe { core::slice::from_raw_parts(key.SessionKey, len) }.to_vec();
        // SAFETY: the key buffer was allocated by SSPI and is freed once.
        let _ = unsafe { FreeContextBuffer(key.SessionKey.cast()) };
        Ok(bytes)
    }
}

impl Drop for SystemContext {
    fn drop(&mut self) {
        if let Some(context) = self.context.take() {
            // SAFETY: the context handle came from InitializeSecurityContextW and is deleted once.
            let _ = unsafe { DeleteSecurityContext(&context) };
        }
        // The shared credentials are released when `self.credentials` drops, after the context.
    }
}

/// Package and identity a credentials handle was acquired for. A keyed hash of the password is part of it, so
/// that a changed password gets new credentials without keeping the password in the table.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CredentialsKey {
    package: Vec<u16>,
    user: Vec<u16>,
    domain: Vec<u16>,
    password_hash: u64,
    /// `false` for the current user's credentials.
    explicit: bool,
}

struct CredentialsEntry {
    handle: SecHandle,
    users: usize,
}

static CREDENTIALS: Mutex<Option<HashMap<CredentialsKey, CredentialsEntry>>> = Mutex::new(None);

/// A reference to a process-wide credentials handle shared by the contexts of one identity.
struct SharedCredentials {
    key: CredentialsKey,
    handle: SecHandle,
}

impl SharedCredentials {
    fn acquire(credentials: &Credentials) -> ConnectorResult<Self> {
        let package = wide(match credentials.package {
            SspiPackage::Negotiate => "Negotiate",
            SspiPackage::Kerberos => "Kerberos",
            SspiPackage::Ntlm => "NTLM",
        });
        let explicit = !credentials.username.is_empty();
        // `DOMAIN\user` is split; `user@REALM` is passed whole as the user name, which SSPI accepts.
        let (domain, user) = match credentials.username.split_once('\\') {
            Some((domain, user)) => (domain, user),
            None => (
                credentials.domain.as_deref().unwrap_or(""),
                credentials.username.as_str(),
            ),
        };
        let key = CredentialsKey {
            package,
            user: wide_no_nul(user),
            domain: wide_no_nul(domain),
            password_hash: if explicit {
                password_hash(&credentials.password)
            } else {
                0
            },
            explicit,
        };

        let mut table = CREDENTIALS.lock().unwrap_or_else(PoisonError::into_inner);
        let table = table.get_or_insert_with(HashMap::new);
        if let Some(entry) = table.get_mut(&key) {
            entry.users += 1;
            return Ok(Self {
                handle: entry.handle,
                key,
            });
        }

        let handle = acquire_credentials_handle(&key, &credentials.password)?;
        table.insert(key.clone(), CredentialsEntry { handle, users: 1 });
        Ok(Self { key, handle })
    }
}

impl Drop for SharedCredentials {
    fn drop(&mut self) {
        let mut table = CREDENTIALS.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(table) = table.as_mut() else { return };
        let Some(entry) = table.get_mut(&self.key) else { return };
        entry.users -= 1;
        if entry.users == 0 {
            table.remove(&self.key);
            // SAFETY: the handle came from AcquireCredentialsHandleW and no context uses it anymore.
            let _ = unsafe { FreeCredentialsHandle(&self.handle) };
        }
    }
}

fn password_hash(password: &str) -> u64 {
    use std::hash::BuildHasher as _;
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    KEYS.get_or_init(RandomState::new).hash_one(password)
}

fn acquire_credentials_handle(key: &CredentialsKey, password: &str) -> ConnectorResult<SecHandle> {
    // SSPI takes mutable pointers to the identity strings but copies them; these copies keep that sound.
    let mut user = key.user.clone();
    let mut domain = key.domain.clone();
    let mut password = if key.explicit {
        wide_no_nul(password)
    } else {
        Vec::new()
    };
    let identity = SEC_WINNT_AUTH_IDENTITY_W {
        User: user.as_mut_ptr(),
        UserLength: len_u32(user.len())?,
        Domain: domain.as_mut_ptr(),
        DomainLength: len_u32(domain.len())?,
        Password: password.as_mut_ptr(),
        PasswordLength: len_u32(password.len())?,
        Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
    };
    let auth_data = if key.explicit {
        ptr::from_ref(&identity).cast()
    } else {
        ptr::null()
    };

    let mut handle = SecHandle::default();
    let mut expiry = 0i64;
    // SAFETY: `package` is NUL-terminated, `auth_data` is null or points to `identity`, whose strings outlive the
    // call, and the out pointers are valid.
    let status = unsafe {
        AcquireCredentialsHandleW(
            ptr::null(),
            key.package.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            ptr::null(),
            auth_data,
            None,
            ptr::null(),
            &mut handle,
            &mut expiry,
        )
    };
    password.fill(0);
    check("AcquireCredentialsHandleW", status)?;
    Ok(handle)
}

/// Copies and frees an SSPI-allocated output buffer.
fn take_output(buffer: &mut SecBuffer) -> Vec<u8> {
    if buffer.pvBuffer.is_null() {
        return Vec::new();
    }
    let len = usize::try_from(buffer.cbBuffer).unwrap_or(0);
    // SAFETY: SSPI allocated `cbBuffer` bytes at `pvBuffer`.
    let token = unsafe { core::slice::from_raw_parts(buffer.pvBuffer.cast::<u8>(), len) }.to_vec();
    // SAFETY: the buffer was allocated by SSPI (ISC_REQ_ALLOCATE_MEMORY) and is freed once.
    let _ = unsafe { FreeContextBuffer(buffer.pvBuffer) };
    buffer.pvBuffer = ptr::null_mut();
    token
}

fn check(function: &'static str, status: i32) -> ConnectorResult<()> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(ConnectorError::SystemSspi { function, status })
    }
}

fn len_u32(len: usize) -> ConnectorResult<u32> {
    u32::try_from(len).map_err(|_| ConnectorError::config("SSPI buffer too large"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn wide_no_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}
