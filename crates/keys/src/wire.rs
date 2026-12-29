// SPDX-License-Identifier: Apache-2.0
//! The byte layout of every structure here: big-endian integers, fixed arrays, and byte strings with a length prefix.
//! One way to write each value, so what is signed is what is read.

use crate::{KeyError, Result};

#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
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

    fn malformed(&self) -> KeyError {
        KeyError::Malformed(self.what)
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

    pub(crate) fn long(&mut self) -> Result<&'a [u8]> {
        let length = u16::from_be_bytes(self.array()?);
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
    if value.is_empty() || value.len() > crate::ACCOUNT_ID_MOST {
        return Err(KeyError::Invalid("account id"));
    }
    Ok(value.as_bytes())
}

pub(crate) fn read_account_id(reader: &mut Reader<'_>) -> Result<String> {
    let bytes = reader.short()?;
    let text = std::str::from_utf8(bytes).map_err(|_| reader.malformed())?;
    account_id(text).map_err(|_| reader.malformed())?;
    Ok(text.to_owned())
}
