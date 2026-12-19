//! End-to-end tests for ironsmb (see `tests/`).
//!
//! - `local`: the `ironsmb` client against the in-process `ironsmb-server`, for every dialect, signing algorithm
//!   and cipher.
//! - `remote`: the client against a real SMB server, when `IRONSMB_TEST_SERVER` is set (see `tests/e2e/remote.rs`).
