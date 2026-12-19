use crate::{DecodeError, DecodeResult};

/// A read cursor over a borrowed byte slice.
///
/// Every read is bounds-checked and returns [`DecodeError::not_enough_bytes`] when the input is
/// exhausted, which lets streaming decoders retry once more data is available.
#[derive(Debug, Clone, Copy)]
pub struct ReadCursor<'a> {
    inner: &'a [u8],
    pos: usize,
}

macro_rules! read_int {
    ($name:ident, $ty:ty, $from:ident) => {
        #[doc = concat!("Reads a `", stringify!($ty), "` (", stringify!($from), ").")]
        pub fn $name(&mut self) -> DecodeResult<$ty> {
            Ok(<$ty>::$from(self.read_array()?))
        }
    };
}

impl<'a> ReadCursor<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { inner: bytes, pos: 0 }
    }

    /// Number of bytes left to read.
    pub const fn len(&self) -> usize {
        self.inner.len() - self.pos
    }

    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of bytes consumed so far.
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// The bytes left to read.
    pub fn remaining(&self) -> &'a [u8] {
        &self.inner[self.pos..]
    }

    /// The underlying slice, including consumed bytes.
    pub const fn inner(&self) -> &'a [u8] {
        self.inner
    }

    fn need(&self, n: usize) -> DecodeResult<()> {
        if self.len() < n {
            Err(DecodeError::not_enough_bytes("ReadCursor", self.len(), n))
        } else {
            Ok(())
        }
    }

    /// Reads exactly `n` bytes.
    pub fn read_slice(&mut self, n: usize) -> DecodeResult<&'a [u8]> {
        self.need(n)?;
        let slice = &self.inner[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    /// Reads a fixed-size array.
    pub fn read_array<const N: usize>(&mut self) -> DecodeResult<[u8; N]> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Skips `n` bytes.
    pub fn advance(&mut self, n: usize) -> DecodeResult<()> {
        self.need(n)?;
        self.pos += n;
        Ok(())
    }

    /// Returns the next byte without consuming it.
    pub fn peek_u8(&self) -> DecodeResult<u8> {
        self.need(1)?;
        Ok(self.inner[self.pos])
    }

    /// Splits off a sub-cursor over the next `n` bytes and advances past them.
    pub fn split(&mut self, n: usize) -> DecodeResult<ReadCursor<'a>> {
        Ok(ReadCursor::new(self.read_slice(n)?))
    }

    pub fn read_u8(&mut self) -> DecodeResult<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_i8(&mut self) -> DecodeResult<i8> {
        Ok(i8::from_le_bytes(self.read_array()?))
    }

    read_int!(read_u16, u16, from_le_bytes);
    read_int!(read_u16_be, u16, from_be_bytes);
    read_int!(read_i16, i16, from_le_bytes);
    read_int!(read_u32, u32, from_le_bytes);
    read_int!(read_u32_be, u32, from_be_bytes);
    read_int!(read_i32, i32, from_le_bytes);
    read_int!(read_u64, u64, from_le_bytes);
    read_int!(read_i64, i64, from_le_bytes);
    read_int!(read_f32, f32, from_le_bytes);
    read_int!(read_f64, f64, from_le_bytes);

    /// Reads an unsigned little-endian integer of `n` bytes (`n <= 8`).
    pub fn read_uint_n(&mut self, n: usize) -> DecodeResult<u64> {
        debug_assert!(n <= 8);
        let bytes = self.read_slice(n)?;
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(buf))
    }
}

/// A growable write buffer with little/big-endian helpers.
#[derive(Debug, Default, Clone)]
pub struct WriteBuf {
    inner: Vec<u8>,
}

macro_rules! write_int {
    ($name:ident, $ty:ty, $to:ident) => {
        #[doc = concat!("Writes a `", stringify!($ty), "` (", stringify!($to), ").")]
        pub fn $name(&mut self, value: $ty) {
            self.inner.extend_from_slice(&value.$to());
        }
    };
}

impl WriteBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Vec::with_capacity(capacity),
        }
    }

    pub fn from_vec(inner: Vec<u8>) -> Self {
        Self { inner }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.inner
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.inner
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }

    pub fn write_slice(&mut self, bytes: &[u8]) {
        self.inner.extend_from_slice(bytes);
    }

    pub fn write_u8(&mut self, value: u8) {
        self.inner.push(value);
    }

    pub fn write_i8(&mut self, value: i8) {
        self.inner.extend_from_slice(&value.to_le_bytes());
    }

    write_int!(write_u16, u16, to_le_bytes);
    write_int!(write_u16_be, u16, to_be_bytes);
    write_int!(write_i16, i16, to_le_bytes);
    write_int!(write_u32, u32, to_le_bytes);
    write_int!(write_u32_be, u32, to_be_bytes);
    write_int!(write_i32, i32, to_le_bytes);
    write_int!(write_u64, u64, to_le_bytes);
    write_int!(write_i64, i64, to_le_bytes);
    write_int!(write_f32, f32, to_le_bytes);
    write_int!(write_f64, f64, to_le_bytes);

    /// Writes the `n` low bytes of `value`, little-endian (`n <= 8`).
    pub fn write_uint_n(&mut self, value: u64, n: usize) {
        debug_assert!(n <= 8);
        self.inner.extend_from_slice(&value.to_le_bytes()[..n]);
    }

    /// Writes `count` zero bytes.
    pub fn write_zeroes(&mut self, count: usize) {
        self.inner.resize(self.inner.len() + count, 0);
    }

    /// Overwrites a little-endian `u16` at `offset`.
    pub fn patch_u16(&mut self, offset: usize, value: u16) {
        self.inner[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    /// Overwrites a big-endian `u16` at `offset`.
    pub fn patch_u16_be(&mut self, offset: usize, value: u16) {
        self.inner[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }

    /// Overwrites a little-endian `u32` at `offset`.
    pub fn patch_u32(&mut self, offset: usize, value: u32) {
        self.inner[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
}

impl From<WriteBuf> for Vec<u8> {
    fn from(buf: WriteBuf) -> Self {
        buf.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_write_roundtrip() {
        let mut buf = WriteBuf::new();
        buf.write_u8(1);
        buf.write_u16(0x0203);
        buf.write_u16_be(0x0405);
        buf.write_u32(0x0607_0809);
        buf.write_uint_n(0x0A0B0C, 3);
        let bytes = buf.into_inner();
        assert_eq!(bytes, [1, 3, 2, 4, 5, 9, 8, 7, 6, 0x0C, 0x0B, 0x0A]);

        let mut cursor = ReadCursor::new(&bytes);
        assert_eq!(cursor.read_u8().unwrap(), 1);
        assert_eq!(cursor.read_u16().unwrap(), 0x0203);
        assert_eq!(cursor.read_u16_be().unwrap(), 0x0405);
        assert_eq!(cursor.read_u32().unwrap(), 0x0607_0809);
        assert_eq!(cursor.read_uint_n(3).unwrap(), 0x0A0B0C);
        assert!(cursor.is_empty());
        assert!(cursor.read_u8().unwrap_err().is_incomplete());
    }
}
