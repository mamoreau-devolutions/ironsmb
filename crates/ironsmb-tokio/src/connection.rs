//! A multiplexed SMB2 connection: requests from many tasks share one transport, responses are matched by
//! message id ([MS-SMB2] 3.2.4.1, 3.2.5.1).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironsmb_core::ReadCursor;
use ironsmb_crypto::{EncryptionKey, Signer, transform_session_id};
use ironsmb_pdu::{
    Command, FrameKind, Header, HeaderFlags, Message, NtStatus, RequestBody, ResponseBody, UNSOLICITED_MESSAGE_ID,
    split_compound,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use crate::transport::{read_frame, write_frame};
use crate::{Error, Result};

/// Size of one credit's worth of payload ([MS-SMB2] 3.1.5.2).
const CREDIT_UNIT: usize = 65536;
/// Credits asked for on top of what each request consumes.
const EXTRA_CREDITS: u32 = 8;
/// Credit balance the client asks for: enough for a few pipelined 8 MiB requests.
const TARGET_CREDITS: u32 = 512;

/// Keys of a session, shared with the reader task.
#[derive(Debug)]
pub(crate) struct SessionCrypto {
    pub(crate) signer: Option<Signer>,
    pub(crate) encryption: Option<EncryptionKey>,
    pub(crate) decryption: Option<EncryptionKey>,
    pub(crate) signing_required: bool,
}

/// A decoded response.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) header: Header,
    pub(crate) body: ResponseBody,
    /// The message bytes, from the SMB2 header.
    pub(crate) raw: Vec<u8>,
    pub(crate) encrypted: bool,
}

impl Response {
    /// Fails with the status of an error response.
    pub(crate) fn check(self, command: Command) -> Result<Self> {
        if matches!(self.body, ResponseBody::Error(_)) {
            return Err(Error::Status {
                command,
                status: self.header.status,
            });
        }
        Ok(self)
    }
}

/// How to send one request.
pub(crate) struct Request<'a> {
    /// Borrowed when the caller may send the request again (after reauthenticating).
    pub(crate) body: Cow<'a, RequestBody>,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) session: Option<&'a SessionCrypto>,
    pub(crate) encrypt: bool,
    /// Largest of the request payload and the expected response payload, for the credit charge.
    pub(crate) payload_size: usize,
    /// Extra header flags (`SMB2_FLAGS_DFS_OPERATIONS`).
    pub(crate) flags: HeaderFlags,
}

impl Request<'_> {
    pub(crate) fn new(body: RequestBody) -> Self {
        Self {
            body: Cow::Owned(body),
            session_id: 0,
            tree_id: 0,
            session: None,
            encrypt: false,
            payload_size: 0,
            flags: HeaderFlags::empty(),
        }
    }
}

struct Pending {
    tx: oneshot::Sender<Result<Response>>,
    /// `AsyncId` from an interim response, which a CANCEL must use.
    async_id: Option<u64>,
}

struct State {
    next_message_id: u64,
    credits: u32,
    pending: HashMap<u64, Pending>,
    sessions: HashMap<u64, Arc<SessionCrypto>>,
    closed: Option<String>,
}

pub(crate) struct Inner {
    writer: tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    state: Mutex<State>,
    credits_available: Notify,
    reader: Mutex<Option<JoinHandle<()>>>,
    large_mtu: std::sync::atomic::AtomicBool,
    request_timeout: Mutex<Option<Duration>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.get_mut().unwrap_or_else(PoisonError::into_inner).take() {
            reader.abort();
        }
    }
}

/// Handle to a connection; clones share it.
#[derive(Clone)]
pub(crate) struct Connection {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Starts the reader task on `stream`.
    pub(crate) fn start<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);
        let inner = Arc::new(Inner {
            writer: tokio::sync::Mutex::new(Box::new(writer)),
            state: Mutex::new(State {
                next_message_id: 0,
                credits: 1,
                pending: HashMap::new(),
                sessions: HashMap::new(),
                closed: None,
            }),
            credits_available: Notify::new(),
            reader: Mutex::new(None),
            large_mtu: std::sync::atomic::AtomicBool::new(false),
            request_timeout: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            let mut reader = reader;
            let error = loop {
                let frame = match read_frame(&mut reader).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break String::from("the server closed the connection"),
                    Err(e) => break format!("read failed: {e}"),
                };
                let Some(inner) = weak.upgrade() else { return };
                if let Err(e) = inner.dispatch(frame) {
                    break e;
                }
            };
            if let Some(inner) = weak.upgrade() {
                inner.close(error);
            }
        });
        *inner.reader.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
        Self { inner }
    }

    pub(crate) fn set_large_mtu(&self, enabled: bool) {
        self.inner
            .large_mtu
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn set_request_timeout(&self, timeout: Option<Duration>) {
        *self
            .inner
            .request_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = timeout;
    }

    pub(crate) fn register_session(&self, session_id: u64, crypto: Arc<SessionCrypto>) {
        self.inner.lock_state().sessions.insert(session_id, crypto);
    }

    pub(crate) fn unregister_session(&self, session_id: u64) {
        self.inner.lock_state().sessions.remove(&session_id);
    }

    /// Sends a request and waits for its final response (interim `STATUS_PENDING` responses are skipped).
    pub(crate) async fn send(&self, request: Request<'_>) -> Result<Response> {
        self.send_inspect(request, |_| {}).await
    }

    /// Like [`Connection::send`]; `sent` sees the message exactly as written (before encryption), for the
    /// preauthentication integrity hash.
    pub(crate) async fn send_inspect(&self, request: Request<'_>, sent: impl FnOnce(&[u8])) -> Result<Response> {
        let encrypt = request.encrypt;
        let session_id = request.session_id;
        let (message_id, rx) = self.write_request(request, sent).await?;
        // Dropping this future (or timing out) before the response arrives cancels the request on the server.
        let mut guard = CancelOnDrop {
            connection: self.clone(),
            message_id,
            session_id,
            encrypt,
            armed: true,
        };
        let timeout = *self
            .inner
            .request_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let result = match timeout {
            Some(t) => tokio::time::timeout(t, rx).await.map_err(|_| Error::Timeout)?,
            None => rx.await,
        };
        guard.armed = false;
        let response = result.map_err(|_| Error::Closed(self.inner.closed_reason()))??;
        if encrypt && !response.encrypted {
            return Err(Error::protocol("the response to an encrypted request is not encrypted"));
        }
        Ok(response)
    }

    async fn write_request(
        &self,
        request: Request<'_>,
        sent: impl FnOnce(&[u8]),
    ) -> Result<(u64, oneshot::Receiver<Result<Response>>)> {
        let large_mtu = self.inner.large_mtu.load(std::sync::atomic::Ordering::Relaxed);
        let charge = if large_mtu {
            u16::try_from(request.payload_size.saturating_sub(1) / CREDIT_UNIT + 1).unwrap_or(u16::MAX)
        } else {
            1
        };

        // The writer lock keeps requests in message id order; tokio's mutex is fair.
        let mut writer = self.inner.writer.lock().await;
        let (message_id, rx, credit_request) = loop {
            let notified = self.inner.credits_available.notified();
            {
                let mut state = self.inner.lock_state();
                if let Some(reason) = &state.closed {
                    return Err(Error::Closed(reason.clone()));
                }
                if state.credits >= u32::from(charge) {
                    state.credits -= u32::from(charge);
                    let message_id = state.next_message_id;
                    state.next_message_id += u64::from(charge);
                    let (tx, rx) = oneshot::channel();
                    state.pending.insert(message_id, Pending { tx, async_id: None });
                    // Ask for what this request consumes, plus enough to reach the target balance.
                    let wanted = u32::from(charge) + TARGET_CREDITS.saturating_sub(state.credits).max(EXTRA_CREDITS);
                    break (message_id, rx, u16::try_from(wanted).unwrap_or(u16::MAX));
                }
                if state.pending.is_empty() {
                    // No response is coming to grant more credits.
                    return Err(Error::protocol(format!(
                        "the server granted {} credits, a {charge}-credit request cannot be sent",
                        state.credits
                    )));
                }
                tracing::trace!(credits = state.credits, charge, "waiting for credits");
            }
            notified.await;
        };

        let result = self
            .encode_and_write(&mut **writer, request, message_id, charge, credit_request, sent)
            .await;
        if let Err(e) = result {
            self.inner.lock_state().pending.remove(&message_id);
            return Err(e);
        }
        Ok((message_id, rx))
    }

    /// Sends SMB2 CANCEL for an outstanding request ([MS-SMB2] 3.2.4.24): with the `AsyncId` of its interim
    /// response when there was one, else with its `MessageId`. CANCEL consumes no credit and gets no response.
    pub(crate) async fn cancel(&self, message_id: u64, session_id: u64, encrypt: bool) -> Result<()> {
        let mut writer = self.inner.writer.lock().await;
        let (async_id, session) = {
            let state = self.inner.lock_state();
            if state.closed.is_some() {
                return Ok(());
            }
            let Some(pending) = state.pending.get(&message_id) else {
                // Already answered.
                return Ok(());
            };
            (pending.async_id, state.sessions.get(&session_id).cloned())
        };
        let mut header = Header::new(Command::Cancel);
        header.session_id = session_id;
        // The MessageId of the request in both cases; it consumes no sequence number.
        header.message_id = message_id;
        if let Some(async_id) = async_id {
            header.flags |= HeaderFlags::ASYNC_COMMAND;
            header.async_id = async_id;
        }
        let encryption = if encrypt {
            session.as_ref().and_then(|s| s.encryption.clone())
        } else {
            None
        };
        let signer = match (&encryption, &session) {
            (None, Some(s)) => s.signer.clone(),
            _ => None,
        };
        if signer.is_some() {
            header.flags |= HeaderFlags::SIGNED;
        }
        let mut message = RequestBody::Cancel.encode_request(&header)?;
        if let Some(signer) = signer {
            signer.sign(&mut message)?;
        }
        tracing::debug!(message_id, ?async_id, "cancel");
        let frame = match encryption {
            Some(key) => key.encrypt(session_id, &message)?,
            None => message,
        };
        write_frame(&mut **writer, &frame).await.map_err(|e| {
            self.inner.close(format!("write failed: {e}"));
            Error::Io(e)
        })
    }

    async fn encode_and_write(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        request: Request<'_>,
        message_id: u64,
        charge: u16,
        credit_request: u16,
        sent: impl FnOnce(&[u8]),
    ) -> Result<()> {
        let command = request.body.command();
        let mut header = Header::new(command);
        header.message_id = message_id;
        header.credit_charge = if self.inner.large_mtu.load(std::sync::atomic::Ordering::Relaxed) {
            charge
        } else {
            0
        };
        header.credits = credit_request;
        header.session_id = request.session_id;
        header.tree_id = request.tree_id;
        header.flags |= request.flags;

        let session = request.session;
        let encryption = if request.encrypt {
            Some(
                session
                    .and_then(|s| s.encryption.as_ref())
                    .ok_or_else(|| Error::protocol("encryption required but the session has no key"))?,
            )
        } else {
            None
        };
        let signer = match (encryption, session) {
            (None, Some(s)) => s.signer.as_ref(),
            _ => None,
        };
        if signer.is_some() {
            header.flags |= HeaderFlags::SIGNED;
        }

        let mut message = request.body.encode_request(&header)?;
        if let Some(signer) = signer {
            signer.sign(&mut message)?;
        }
        sent(&message);
        tracing::trace!(
            ?command,
            message_id,
            len = message.len(),
            encrypted = encryption.is_some(),
            "send"
        );
        let frame = match encryption {
            Some(key) => key.encrypt(request.session_id, &message)?,
            None => message,
        };
        write_frame(writer, &frame).await.map_err(|e| {
            self.inner.close(format!("write failed: {e}"));
            Error::Io(e)
        })
    }
}

/// Cancels a request whose response is no longer awaited.
struct CancelOnDrop {
    connection: Connection,
    message_id: u64,
    session_id: u64,
    encrypt: bool,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let connection = self.connection.clone();
        let (message_id, session_id, encrypt) = (self.message_id, self.session_id, self.encrypt);
        runtime.spawn(async move {
            if let Err(error) = connection.cancel(message_id, session_id, encrypt).await {
                tracing::debug!(%error, message_id, "cancel failed");
            }
        });
    }
}

impl Inner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed_reason(&self) -> String {
        self.lock_state()
            .closed
            .clone()
            .unwrap_or_else(|| String::from("connection dropped"))
    }

    fn close(&self, reason: String) {
        tracing::debug!(%reason, "connection closed");
        let pending = {
            let mut state = self.lock_state();
            if state.closed.is_none() {
                state.closed = Some(reason.clone());
            }
            core::mem::take(&mut state.pending)
        };
        for (_, p) in pending {
            let _ = p.tx.send(Err(Error::Closed(reason.clone())));
        }
        self.credits_available.notify_waiters();
    }

    /// Handles one frame from the server. An error closes the connection.
    fn dispatch(&self, frame: Vec<u8>) -> core::result::Result<(), String> {
        let (plain, encrypted) = match FrameKind::detect(&frame).map_err(|e| e.to_string())? {
            FrameKind::Smb2 => (frame, false),
            FrameKind::Transform => {
                let session_id = transform_session_id(&frame).unwrap_or(0);
                let key = self
                    .lock_state()
                    .sessions
                    .get(&session_id)
                    .and_then(|s| s.decryption.clone())
                    .ok_or_else(|| format!("encrypted message for unknown session {session_id:#x}"))?;
                let plain = key
                    .decrypt(&frame)
                    .map_err(|e| format!("cannot decrypt a message: {e}"))?;
                (plain, true)
            }
            FrameKind::Compressed => return Err(String::from("compressed messages are not supported")),
            FrameKind::Smb1 => return Err(String::from("the server answered with SMB1, which is not supported")),
        };
        let messages = split_compound(&plain).map_err(|e| e.to_string())?;
        for message in messages {
            self.dispatch_message(message, encrypted);
        }
        Ok(())
    }

    fn dispatch_message(&self, message: &[u8], encrypted: bool) {
        let header = match Header::decode(&mut ReadCursor::new(message)) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable response header");
                return;
            }
        };
        if header.message_id == UNSOLICITED_MESSAGE_ID {
            tracing::debug!(
                command = header.command,
                "ignoring unsolicited server message (oplock or lease break)"
            );
            return;
        }

        let session = self.lock_state().sessions.get(&header.session_id).cloned();
        let signature_error = session.as_ref().and_then(|s| {
            if encrypted {
                return None;
            }
            if header.flags.contains(HeaderFlags::SIGNED) {
                let signer = s.signer.as_ref()?;
                if signer.verify(message) {
                    None
                } else {
                    Some(String::from("invalid response signature"))
                }
            } else if s.signing_required
                && !matches!(
                    header.status,
                    NtStatus::PENDING | NtStatus::USER_SESSION_DELETED | NtStatus::NETWORK_SESSION_EXPIRED
                )
                // Intermediate responses of a reauthentication are not signed.
                && !(header.command == Command::SessionSetup as u16
                    && header.status == NtStatus::MORE_PROCESSING_REQUIRED)
            {
                Some(String::from("unsigned response on a session that requires signing"))
            } else {
                None
            }
        });

        let interim = header.status == NtStatus::PENDING && header.is_async();
        let pending = {
            let mut state = self.lock_state();
            state.credits = state.credits.saturating_add(u32::from(header.credits));
            if interim {
                if let Some(pending) = state.pending.get_mut(&header.message_id) {
                    pending.async_id = Some(header.async_id);
                }
                None
            } else {
                state.pending.remove(&header.message_id)
            }
        };
        self.credits_available.notify_waiters();
        if interim {
            tracing::trace!(
                message_id = header.message_id,
                async_id = header.async_id,
                "interim response"
            );
            return;
        }
        let Some(pending) = pending else {
            tracing::debug!(message_id = header.message_id, "response without a pending request");
            return;
        };

        let result = match signature_error {
            Some(e) => Err(Error::Protocol(e)),
            None => Message::decode_response(message)
                .map(|m| Response {
                    header: m.header,
                    body: m.body,
                    raw: message.to_vec(),
                    encrypted,
                })
                .map_err(Error::from),
        };
        let _ = pending.tx.send(result);
    }
}
