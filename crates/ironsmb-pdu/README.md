# ironsmb-pdu

Encoding and decoding of the [MS-SMB2] wire format (dialects 2.0.2 through 3.1.1): the SMB2 header, every
command used by a file client, negotiate contexts, create contexts, the transform header used by encryption,
and the [MS-FSCC] information classes carried by QUERY_INFO, SET_INFO and QUERY_DIRECTORY.

This crate performs no I/O and no cryptography.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[MS-FSCC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/
