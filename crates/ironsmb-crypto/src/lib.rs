#![doc = include_str!("../README.md")]

use core::fmt;

use aes::{Aes128, Aes256};
use aes_gcm::aead::array::Array;
use aes_gcm::{AeadInOut, AesGcm, KeyInit};
use ccm::Ccm;
use ccm::consts::{U11, U12, U16};
use cmac::{Cmac, Mac};
use hmac::Hmac;
use ironsmb_core::WriteBuf;
use ironsmb_pdu::{
    CipherId, Command, Dialect, FLAGS_OFFSET, HEADER_SIZE, HeaderFlags, MESSAGE_ID_OFFSET, SIGNATURE_OFFSET,
    SigningAlgorithmId, TRANSFORM_AAD_OFFSET, TRANSFORM_HEADER_SIZE, TRANSFORM_PROTOCOL_ID, TransformHeader,
};
use picky::hash::HashAlgorithm;
use sha2::Sha256;

/// An error of the SMB cryptography.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// A key has the wrong length for its algorithm.
    InvalidKey,
    /// A message is too short or malformed.
    InvalidMessage(&'static str),
    /// The AEAD tag of an encrypted message does not verify.
    DecryptionFailed,
    /// The operating system random generator failed.
    Random,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid key length"),
            Self::InvalidMessage(reason) => write!(f, "invalid message: {reason}"),
            Self::DecryptionFailed => f.write_str("decryption failed: the message is not authentic"),
            Self::Random => f.write_str("the random number generator failed"),
        }
    }
}

impl core::error::Error for CryptoError {}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// SP800-108 key derivation in counter mode with HMAC-SHA256 and `r = 32` ([MS-SMB2] 3.1.4.2).
///
/// `label` and `context` must include their terminating NUL where the specification counts it.
pub fn kdf(key: &[u8], label: &[u8], context: &[u8], output_len: usize) -> Vec<u8> {
    let l_bits = u32::try_from(output_len * 8).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(output_len);
    let mut counter: u32 = 1;
    while out.len() < output_len {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key"));
        mac.update(&counter.to_be_bytes());
        mac.update(label);
        mac.update(&[0]);
        mac.update(context);
        mac.update(&l_bits.to_be_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        counter += 1;
    }
    out.truncate(output_len);
    out
}

/// SHA-512 preauthentication integrity hash ([MS-SMB2] 3.2.5.2, 3.3.5.4).
#[derive(Clone, PartialEq, Eq)]
pub struct PreauthHash([u8; 64]);

impl Default for PreauthHash {
    fn default() -> Self {
        Self([0; 64])
    }
}

impl fmt::Debug for PreauthHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PreauthHash(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "...)")
    }
}

impl PreauthHash {
    /// `H(i) = SHA-512(H(i-1) || message)`.
    pub fn update(&mut self, message: &[u8]) {
        let mut input = Vec::with_capacity(self.0.len() + message.len());
        input.extend_from_slice(&self.0);
        input.extend_from_slice(message);
        self.0.copy_from_slice(&HashAlgorithm::SHA2_512.digest(&input));
    }

    pub fn value(&self) -> &[u8; 64] {
        &self.0
    }
}

/// A message signing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// SMB 2.0.2 and 2.1.
    HmacSha256,
    /// SMB 3.0, 3.0.2, and 3.1.1 by default.
    AesCmac,
    /// SMB 3.1.1 with the signing capabilities context.
    AesGmac,
}

impl SigningAlgorithm {
    /// The algorithm of a dialect, with the one negotiated through the 3.1.1 signing context if any.
    pub fn for_dialect(dialect: Dialect, negotiated: Option<SigningAlgorithmId>) -> Self {
        if !dialect.is_smb3() {
            return Self::HmacSha256;
        }
        match negotiated {
            Some(SigningAlgorithmId::AES_GMAC) if dialect == Dialect::SMB_3_1_1 => Self::AesGmac,
            Some(SigningAlgorithmId::HMAC_SHA256) if dialect == Dialect::SMB_3_1_1 => Self::HmacSha256,
            _ => Self::AesCmac,
        }
    }

    pub fn id(self) -> SigningAlgorithmId {
        match self {
            Self::HmacSha256 => SigningAlgorithmId::HMAC_SHA256,
            Self::AesCmac => SigningAlgorithmId::AES_CMAC,
            Self::AesGmac => SigningAlgorithmId::AES_GMAC,
        }
    }

    pub fn from_id(id: SigningAlgorithmId) -> Option<Self> {
        match id {
            SigningAlgorithmId::HMAC_SHA256 => Some(Self::HmacSha256),
            SigningAlgorithmId::AES_CMAC => Some(Self::AesCmac),
            SigningAlgorithmId::AES_GMAC => Some(Self::AesGmac),
            _ => None,
        }
    }
}

/// A key and algorithm that sign and verify SMB2 messages ([MS-SMB2] 3.1.4.1, 3.1.5.1).
#[derive(Clone)]
pub struct Signer {
    algorithm: SigningAlgorithm,
    key: [u8; 16],
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// `key` is the session key for HMAC-SHA256 (padded or truncated to 16 bytes) or the derived signing key.
    pub fn new(algorithm: SigningAlgorithm, key: &[u8]) -> Self {
        let mut k = [0u8; 16];
        let n = key.len().min(16);
        k[..n].copy_from_slice(&key[..n]);
        Self { algorithm, key: k }
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    fn compute(&self, message: &[u8]) -> CryptoResult<[u8; 16]> {
        if message.len() < HEADER_SIZE {
            return Err(CryptoError::InvalidMessage("shorter than an SMB2 header"));
        }
        // The signature is computed with a zeroed signature field.
        let before = &message[..SIGNATURE_OFFSET];
        let after = &message[SIGNATURE_OFFSET + 16..];
        let zero = [0u8; 16];
        let mut out = [0u8; 16];
        match self.algorithm {
            SigningAlgorithm::HmacSha256 => {
                let mut mac =
                    <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).map_err(|_| CryptoError::InvalidKey)?;
                mac.update(before);
                mac.update(&zero);
                mac.update(after);
                out.copy_from_slice(&mac.finalize().into_bytes()[..16]);
            }
            SigningAlgorithm::AesCmac => {
                let mut mac =
                    <Cmac<Aes128> as KeyInit>::new_from_slice(&self.key).map_err(|_| CryptoError::InvalidKey)?;
                mac.update(before);
                mac.update(&zero);
                mac.update(after);
                out.copy_from_slice(&mac.finalize().into_bytes());
            }
            SigningAlgorithm::AesGmac => {
                let message_id = &message[MESSAGE_ID_OFFSET..MESSAGE_ID_OFFSET + 8];
                let flags = u32::from_le_bytes([
                    message[FLAGS_OFFSET],
                    message[FLAGS_OFFSET + 1],
                    message[FLAGS_OFFSET + 2],
                    message[FLAGS_OFFSET + 3],
                ]);
                let command = u16::from_le_bytes([message[12], message[13]]);
                let mut role = 0u32;
                if flags & HeaderFlags::SERVER_TO_REDIR.bits() != 0 {
                    role |= 1;
                }
                if command == Command::Cancel as u16 {
                    role |= 2;
                }
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(message_id);
                nonce[8..].copy_from_slice(&role.to_le_bytes());

                let mut aad = Vec::with_capacity(message.len());
                aad.extend_from_slice(before);
                aad.extend_from_slice(&zero);
                aad.extend_from_slice(after);
                let cipher = AesGcm::<Aes128, U12>::new_from_slice(&self.key).map_err(|_| CryptoError::InvalidKey)?;
                let nonce = Array::<u8, U12>::from(nonce);
                let tag = cipher
                    .encrypt_inout_detached(&nonce, &aad, (&mut [][..]).into())
                    .map_err(|_| CryptoError::InvalidMessage("message too long"))?;
                out.copy_from_slice(&tag);
            }
        }
        Ok(out)
    }

    /// Computes the signature of `message` (one message of a compound, padding included) and writes it to the
    /// header. The caller sets `SMB2_FLAGS_SIGNED` beforehand.
    pub fn sign(&self, message: &mut [u8]) -> CryptoResult<()> {
        let signature = self.compute(message)?;
        message[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16].copy_from_slice(&signature);
        Ok(())
    }

    /// Checks the signature of `message`.
    pub fn verify(&self, message: &[u8]) -> bool {
        match self.compute(message) {
            Ok(expected) => constant_time_eq(&expected, &message[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16]),
            Err(_) => false,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// An encryption cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes128Ccm,
    Aes128Gcm,
    Aes256Ccm,
    Aes256Gcm,
}

impl Cipher {
    /// Ciphers in the order this crate prefers them.
    pub const PREFERENCE: [Self; 4] = [Self::Aes128Gcm, Self::Aes128Ccm, Self::Aes256Gcm, Self::Aes256Ccm];

    pub fn id(self) -> CipherId {
        match self {
            Self::Aes128Ccm => CipherId::AES_128_CCM,
            Self::Aes128Gcm => CipherId::AES_128_GCM,
            Self::Aes256Ccm => CipherId::AES_256_CCM,
            Self::Aes256Gcm => CipherId::AES_256_GCM,
        }
    }

    pub fn from_id(id: CipherId) -> Option<Self> {
        match id {
            CipherId::AES_128_CCM => Some(Self::Aes128Ccm),
            CipherId::AES_128_GCM => Some(Self::Aes128Gcm),
            CipherId::AES_256_CCM => Some(Self::Aes256Ccm),
            CipherId::AES_256_GCM => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Ccm | Self::Aes128Gcm => 16,
            Self::Aes256Ccm | Self::Aes256Gcm => 32,
        }
    }

    fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Ccm | Self::Aes256Ccm => 11,
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
        }
    }

    pub fn is_256(self) -> bool {
        self.key_len() == 32
    }
}

/// A key that encrypts or decrypts messages with the transform header ([MS-SMB2] 3.1.4.3, 3.2.5.1.1.1).
#[derive(Clone)]
pub struct EncryptionKey {
    cipher: Cipher,
    key: Vec<u8>,
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

fn seal<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8]) -> CryptoResult<[u8; 16]> {
    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce).map_err(|_| CryptoError::InvalidKey)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, data.into())
        .map_err(|_| CryptoError::InvalidMessage("message too long"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn open<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> CryptoResult<()> {
    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce).map_err(|_| CryptoError::InvalidKey)?;
    let tag = aes_gcm::aead::Tag::<C>::try_from(tag).map_err(|_| CryptoError::DecryptionFailed)?;
    cipher
        .decrypt_inout_detached(&nonce, aad, data.into(), &tag)
        .map_err(|_| CryptoError::DecryptionFailed)
}

type Aes128Ccm = Ccm<Aes128, U16, U11>;
type Aes256Ccm = Ccm<Aes256, U16, U11>;
type Aes128Gcm = AesGcm<Aes128, U12>;
type Aes256Gcm = AesGcm<Aes256, U12>;

impl EncryptionKey {
    pub fn new(cipher: Cipher, key: Vec<u8>) -> CryptoResult<Self> {
        if key.len() != cipher.key_len() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self { cipher, key })
    }

    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// Encrypts `message` (an SMB2 message or compound chain) into a transform header followed by the
    /// ciphertext, with a random nonce.
    pub fn encrypt(&self, session_id: u64, message: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce[..self.cipher.nonce_len()]).map_err(|_| CryptoError::Random)?;
        self.encrypt_with_nonce(session_id, message, nonce)
    }

    /// Encrypts with the given nonce (only its first 11 or 12 bytes are used). The nonce must never repeat for a
    /// key.
    pub fn encrypt_with_nonce(&self, session_id: u64, message: &[u8], mut nonce: [u8; 16]) -> CryptoResult<Vec<u8>> {
        let nonce_len = self.cipher.nonce_len();
        nonce[nonce_len..].fill(0);
        let header = TransformHeader {
            signature: [0; 16],
            nonce,
            original_message_size: u32::try_from(message.len())
                .map_err(|_| CryptoError::InvalidMessage("message too long"))?,
            flags: TransformHeader::FLAG_ENCRYPTED,
            session_id,
        };
        let mut buf = WriteBuf::with_capacity(TRANSFORM_HEADER_SIZE + message.len());
        header.encode(&mut buf);
        let mut out = buf.into_inner();
        out.extend_from_slice(message);
        let (head, body) = out.split_at_mut(TRANSFORM_HEADER_SIZE);
        let aad = &head[TRANSFORM_AAD_OFFSET..];
        let nonce = &nonce[..nonce_len];
        let tag = match self.cipher {
            Cipher::Aes128Ccm => seal::<Aes128Ccm>(&self.key, nonce, aad, body)?,
            Cipher::Aes256Ccm => seal::<Aes256Ccm>(&self.key, nonce, aad, body)?,
            Cipher::Aes128Gcm => seal::<Aes128Gcm>(&self.key, nonce, aad, body)?,
            Cipher::Aes256Gcm => seal::<Aes256Gcm>(&self.key, nonce, aad, body)?,
        };
        out[4..20].copy_from_slice(&tag);
        Ok(out)
    }

    /// Decrypts a transform message (header included) and returns the SMB2 message or compound chain.
    pub fn decrypt(&self, transform: &[u8]) -> CryptoResult<Vec<u8>> {
        if transform.len() < TRANSFORM_HEADER_SIZE || transform[..4] != TRANSFORM_PROTOCOL_ID {
            return Err(CryptoError::InvalidMessage("not a transform header"));
        }
        let original_size = u32::from_le_bytes([transform[36], transform[37], transform[38], transform[39]]) as usize;
        if original_size != transform.len() - TRANSFORM_HEADER_SIZE {
            return Err(CryptoError::InvalidMessage(
                "OriginalMessageSize does not match the payload",
            ));
        }
        let tag = &transform[4..20];
        let nonce = &transform[20..20 + self.cipher.nonce_len()];
        let aad = &transform[TRANSFORM_AAD_OFFSET..TRANSFORM_HEADER_SIZE];
        let mut body = transform[TRANSFORM_HEADER_SIZE..].to_vec();
        match self.cipher {
            Cipher::Aes128Ccm => open::<Aes128Ccm>(&self.key, nonce, aad, &mut body, tag)?,
            Cipher::Aes256Ccm => open::<Aes256Ccm>(&self.key, nonce, aad, &mut body, tag)?,
            Cipher::Aes128Gcm => open::<Aes128Gcm>(&self.key, nonce, aad, &mut body, tag)?,
            Cipher::Aes256Gcm => open::<Aes256Gcm>(&self.key, nonce, aad, &mut body, tag)?,
        }
        Ok(body)
    }
}

/// Session id of a transform header.
pub fn transform_session_id(transform: &[u8]) -> Option<u64> {
    let bytes = transform.get(44..52)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// The keys of an authenticated session ([MS-SMB2] 3.2.5.3.1, 3.3.5.5.3).
#[derive(Debug, Clone)]
pub struct SessionKeys {
    /// Signs messages in both directions.
    pub signer: Signer,
    /// Encrypts client-to-server messages (`Session.EncryptionKey` of the client, `DecryptionKey` of the server).
    pub client_to_server: Option<EncryptionKey>,
    /// Encrypts server-to-client messages.
    pub server_to_client: Option<EncryptionKey>,
    /// `Session.ApplicationKey` (3.x), or the session key (2.x).
    pub application_key: Vec<u8>,
}

impl SessionKeys {
    /// Derives the keys of a session.
    ///
    /// - `gss_key`: the key queried from the GSS mechanism (NTLM exported session key, Kerberos subkey).
    /// - `preauth`: the session's preauthentication integrity hash, for 3.1.1.
    /// - `cipher`: the cipher, when the connection supports encryption (3.x).
    /// - `signing`: the signing algorithm.
    pub fn derive(
        dialect: Dialect,
        gss_key: &[u8],
        preauth: Option<&PreauthHash>,
        cipher: Option<Cipher>,
        signing: SigningAlgorithm,
    ) -> Self {
        let mut session_key = [0u8; 16];
        let n = gss_key.len().min(16);
        session_key[..n].copy_from_slice(&gss_key[..n]);

        if !dialect.is_smb3() {
            return Self {
                signer: Signer::new(SigningAlgorithm::HmacSha256, &session_key),
                client_to_server: None,
                server_to_client: None,
                application_key: session_key.to_vec(),
            };
        }

        let smb311 = dialect == Dialect::SMB_3_1_1;
        let preauth_context: &[u8] = match preauth {
            Some(hash) if smb311 => hash.value(),
            _ => &[],
        };
        let context = |legacy: &'static [u8]| if smb311 { preauth_context } else { legacy };

        let signing_key = if smb311 {
            kdf(&session_key, b"SMBSigningKey\0", context(b""), 16)
        } else {
            kdf(&session_key, b"SMB2AESCMAC\0", b"SmbSign\0", 16)
        };
        let application_key = if smb311 {
            kdf(&session_key, b"SMBAppKey\0", context(b""), 16)
        } else {
            kdf(&session_key, b"SMB2APP\0", b"SmbRpc\0", 16)
        };

        let (client_to_server, server_to_client) = match cipher {
            Some(cipher) => {
                let key_len = cipher.key_len();
                // AES-256 derives from the full GSS key (3.1.1).
                let derivation_key: &[u8] = if smb311 && cipher.is_256() {
                    gss_key
                } else {
                    &session_key
                };
                let (c2s, s2c) = if smb311 {
                    (
                        kdf(derivation_key, b"SMBC2SCipherKey\0", preauth_context, key_len),
                        kdf(derivation_key, b"SMBS2CCipherKey\0", preauth_context, key_len),
                    )
                } else {
                    (
                        kdf(derivation_key, b"SMB2AESCCM\0", b"ServerIn \0", key_len),
                        kdf(derivation_key, b"SMB2AESCCM\0", b"ServerOut\0", key_len),
                    )
                };
                (
                    EncryptionKey::new(cipher, c2s).ok(),
                    EncryptionKey::new(cipher, s2c).ok(),
                )
            }
            None => (None, None),
        };

        Self {
            signer: Signer::new(signing, &signing_key),
            client_to_server,
            server_to_client,
            application_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use ironsmb_pdu::{Header, Message, RequestBody};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn smb311_keys_depend_on_preauth_hash() {
        let session_key = [0x27; 16];
        let derive = |hash: &PreauthHash, cipher| {
            SessionKeys::derive(
                Dialect::SMB_3_1_1,
                &session_key,
                Some(hash),
                Some(cipher),
                SigningAlgorithm::AesCmac,
            )
        };
        let mut other = PreauthHash::default();
        other.update(b"x");
        let a = derive(&PreauthHash::default(), Cipher::Aes128Gcm);
        let b = derive(&other, Cipher::Aes128Gcm);
        assert_ne!(a.application_key, b.application_key);
        assert_ne!(
            a.client_to_server.as_ref().unwrap().key,
            b.client_to_server.as_ref().unwrap().key
        );
        assert_ne!(a.client_to_server.unwrap().key, a.server_to_client.unwrap().key);
        let wide = derive(&other, Cipher::Aes256Gcm);
        assert_eq!(wide.client_to_server.unwrap().key.len(), 32);
    }

    /// SMB 3.0 signing key from the "SMB 2 and SMB 3 security in Windows 10" blog vector.
    #[test]
    fn smb30_signing_key_vector() {
        let session_key = hex("B4546771B515F766A86735532DD6C4F0");
        let signing_key = kdf(&session_key, b"SMB2AESCMAC\0", b"SmbSign\0", 16);
        assert_eq!(signing_key, hex("F773CD23C18FD1E08EE510CADA7CF852"));
    }

    #[test]
    fn kdf_lengths() {
        assert_eq!(kdf(b"k", b"l\0", b"c", 16).len(), 16);
        let long = kdf(b"k", b"l\0", b"c", 32);
        assert_eq!(long.len(), 32);
        // L is part of the input, so a 32-byte output does not start with the 16-byte output.
        assert_ne!(&long[..16], &kdf(b"k", b"l\0", b"c", 16)[..]);
    }

    fn sample_message() -> Vec<u8> {
        let mut header = Header::new(Command::Echo);
        header.message_id = 5;
        header.flags = HeaderFlags::SIGNED;
        Message::request(header, RequestBody::Echo).encode().unwrap()
    }

    #[test]
    fn sign_and_verify() {
        for alg in [
            SigningAlgorithm::HmacSha256,
            SigningAlgorithm::AesCmac,
            SigningAlgorithm::AesGmac,
        ] {
            let signer = Signer::new(alg, &[7; 16]);
            let mut message = sample_message();
            signer.sign(&mut message).unwrap();
            assert_ne!(&message[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16], &[0; 16]);
            assert!(signer.verify(&message), "{alg:?}");
            message[HEADER_SIZE] ^= 1;
            assert!(!signer.verify(&message), "{alg:?}");
        }
    }

    #[test]
    fn gmac_nonce_depends_on_role() {
        let signer = Signer::new(SigningAlgorithm::AesGmac, &[7; 16]);
        let mut request = sample_message();
        signer.sign(&mut request).unwrap();
        let mut response = sample_message();
        response[FLAGS_OFFSET] |= HeaderFlags::SERVER_TO_REDIR.bits() as u8;
        signer.sign(&mut response).unwrap();
        assert_ne!(
            &request[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16],
            &response[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16]
        );
    }

    #[test]
    fn encrypt_and_decrypt() {
        for cipher in Cipher::PREFERENCE {
            let key = EncryptionKey::new(cipher, vec![3; cipher.key_len()]).unwrap();
            let message = sample_message();
            let transform = key.encrypt(0x1234, &message).unwrap();
            assert_eq!(transform.len(), TRANSFORM_HEADER_SIZE + message.len());
            assert_eq!(transform_session_id(&transform), Some(0x1234));
            assert_eq!(key.decrypt(&transform).unwrap(), message, "{cipher:?}");

            let mut tampered = transform.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert_eq!(key.decrypt(&tampered), Err(CryptoError::DecryptionFailed));
            let mut tampered = transform;
            tampered[44] ^= 1; // session id is authenticated
            assert_eq!(key.decrypt(&tampered), Err(CryptoError::DecryptionFailed));
        }
    }

    #[test]
    fn preauth_chain() {
        let mut hash = PreauthHash::default();
        hash.update(b"negotiate request");
        let first = hash.clone();
        hash.update(b"negotiate response");
        assert_ne!(first, hash);
        assert_ne!(hash.value(), &[0; 64]);
    }
}
