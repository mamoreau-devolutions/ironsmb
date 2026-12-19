# ironsmb-crypto

Cryptography of [MS-SMB2]:

- SP800-108 counter-mode key derivation (HMAC-SHA256) of the signing, encryption, decryption and application keys
- message signing with HMAC-SHA256 (2.0.2, 2.1), AES-128-CMAC (3.0, 3.0.2, 3.1.1) and AES-128-GMAC (3.1.1)
- message encryption with AES-128-CCM, AES-128-GCM, AES-256-CCM and AES-256-GCM (transform header)
- SHA-512 preauthentication integrity (3.1.1), with SHA-512 from [picky](https://github.com/Devolutions/picky-rs); the MAC and AEAD primitives, which picky does not expose, come from RustCrypto

The implementations come from the [RustCrypto] project; no `ring` or OpenSSL.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[RustCrypto]: https://github.com/RustCrypto
