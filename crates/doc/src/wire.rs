// SPDX-License-Identifier: Apache-2.0
//! The byte layout: big-endian integers, fixed arrays, strings and lists after a length. Unlike libzeyt
//! drive's `Writer`, which cuts a long string silently, this one refuses; the reader checks every length against what is
//! left and against its bound before it allocates anything.

use crate::{DocError, Result};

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

    pub(crate) fn u16(&mut self, value: u16) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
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

    /// The author: `short(account) | device`. Callers check the account first ([`crate::Author::check`]).
    pub(crate) fn author(&mut self, author: &crate::Author) -> &mut Self {
        let account = author.account.as_bytes();
        self.0.push(u8::try_from(account.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(account);
        self.0.extend_from_slice(&author.device);
        self
    }

    /// At most 255 bytes after a one-byte length.
    pub(crate) fn short(&mut self, value: &[u8], what: &'static str) -> Result<&mut Self> {
        let length = u8::try_from(value.len()).map_err(|_| DocError::Invalid(what))?;
        self.0.push(length);
        self.0.extend_from_slice(value);
        Ok(self)
    }

    /// At most `most` (≤ 65 535) bytes after a two-byte length.
    pub(crate) fn long(&mut self, value: &[u8], most: usize, what: &'static str) -> Result<&mut Self> {
        if value.len() > most {
            return Err(DocError::Invalid(what));
        }
        let length = u16::try_from(value.len()).map_err(|_| DocError::Invalid(what))?;
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(value);
        Ok(self)
    }

    /// At most `most` bytes after a four-byte length.
    pub(crate) fn blob32(&mut self, value: &[u8], most: usize, what: &'static str) -> Result<&mut Self> {
        if value.len() > most {
            return Err(DocError::Invalid(what));
        }
        let length = u32::try_from(value.len()).map_err(|_| DocError::Invalid(what))?;
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(value);
        Ok(self)
    }

    /// A list's count, at most `most`.
    pub(crate) fn count(&mut self, count: usize, most: usize, what: &'static str) -> Result<&mut Self> {
        if count > most {
            return Err(DocError::Invalid(what));
        }
        let count = u32::try_from(count).map_err(|_| DocError::Invalid(what))?;
        self.0.extend_from_slice(&count.to_be_bytes());
        Ok(self)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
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

    pub(crate) fn malformed(&self) -> DocError {
        DocError::Malformed(self.what)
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

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// The format number, which must be [`crate::FORMAT`]; a greater one is a newer app's.
    pub(crate) fn format(&mut self) -> Result<()> {
        match self.u8()? {
            crate::FORMAT => Ok(()),
            n if n > crate::FORMAT => Err(crate::DocError::Newer("format")),
            _ => Err(self.malformed()),
        }
    }

    pub(crate) fn short(&mut self) -> Result<&'a [u8]> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    /// The author: an account of 1–64 bytes of UTF-8, not `org:…`, and the device.
    pub(crate) fn author(&mut self) -> Result<crate::Author> {
        let account = std::str::from_utf8(self.short()?).map_err(|_| self.malformed())?.to_owned();
        if !crate::account_ok(&account) {
            return Err(self.malformed());
        }
        Ok(crate::Author { account, device: self.array()? })
    }

    pub(crate) fn long(&mut self, most: usize) -> Result<&'a [u8]> {
        let length = usize::from(self.u16()?);
        if length > most {
            return Err(self.malformed());
        }
        self.take(length)
    }

    pub(crate) fn blob32(&mut self, most: usize) -> Result<&'a [u8]> {
        let length = usize::try_from(self.u32()?).map_err(|_| self.malformed())?;
        if length > most {
            return Err(self.malformed());
        }
        self.take(length)
    }

    /// A list's count: at most `most`, and no more items than the bytes left can hold at `least` bytes each.
    pub(crate) fn count(&mut self, most: usize, least: usize) -> Result<usize> {
        let count = usize::try_from(self.u32()?).map_err(|_| self.malformed())?;
        if count > most || count.saturating_mul(least) > self.bytes.len() {
            return Err(self.malformed());
        }
        Ok(count)
    }

    /// The bytes read so far are all there is.
    pub(crate) fn end(&self) -> Result<()> {
        if self.bytes.is_empty() { Ok(()) } else { Err(self.malformed()) }
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.bytes
    }
}
