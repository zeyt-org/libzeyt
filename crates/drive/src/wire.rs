// SPDX-License-Identifier: Apache-2.0
//! The byte layout of every structure here: big-endian integers, fixed arrays, and byte strings with a length prefix.
//! One way to write each value, so what is signed is what is read.

use crate::{DriveError, Result};

#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn u8(&mut self, value: u8) -> &mut Self {
        self.0.push(value);
        self
    }

    pub(crate) fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub(crate) fn u64(&mut self, value: u64) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.0.extend_from_slice(value);
        self
    }

    /// A string of at most 255 bytes, after a one-byte length. Callers check the bound first.
    pub(crate) fn short(&mut self, value: &[u8]) -> &mut Self {
        let length = u8::try_from(value.len()).unwrap_or(u8::MAX);
        self.0.push(length);
        self.0.extend_from_slice(&value[..usize::from(length)]);
        self
    }

    /// A string of at most 65 535 bytes, after a two-byte length. Callers check the bound first.
    pub(crate) fn long(&mut self, value: &[u8]) -> &mut Self {
        let length = u16::try_from(value.len()).unwrap_or(u16::MAX);
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(&value[..usize::from(length)]);
        self
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

#[derive(Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self { bytes, what }
    }

    fn malformed(&self) -> DriveError {
        DriveError::Malformed(self.what)
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.bytes.len() < count {
            return Err(self.malformed());
        }
        let (head, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn short(&mut self) -> Result<&'a [u8]> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    /// The bytes read so far are all there is.
    pub(crate) fn end(&self) -> Result<()> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(self.malformed())
        }
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.bytes
    }
}

/// An account id as the structures carry it: 1 to 64 bytes of UTF-8.
pub(crate) fn account_id(value: &str) -> Result<&[u8]> {
    if value.is_empty() || value.len() > zeyt_keys::ACCOUNT_ID_MOST {
        return Err(DriveError::Invalid("account id"));
    }
    Ok(value.as_bytes())
}

/// Whether `sorted` is exactly 1, 2, …, `generation` − 1: a history's generations. Compared without building that list,
/// whose length an author picks (a generation of u32::MAX would need 16 GiB before the check said no).
pub(crate) fn exactly_below(sorted: &[u32], generation: u32) -> bool {
    u64::try_from(sorted.len()).is_ok_and(|n| n + 1 == u64::from(generation)) && sorted.iter().zip(1u32..).all(|(n, i)| *n == i)
}
