// SPDX-License-Identifier: Apache-2.0
//! Files of chats and stories as the bucket keeps them: Google Tink's
//! AES-GCM-HKDF-Streaming, byte for byte, with one random key per file.
//!
//! | Tink parameter | Value |
//! | --- | --- |
//! | input key | the file's key, 32 random bytes |
//! | derived key | AES-256, HKDF-SHA256 |
//! | ciphertext segment | 65 536 bytes |
//! | associated data | `zeyt-media-v1` |
//!
//! ```text
//! header = header length (1 byte = 40) | salt (32) | nonce prefix (7)
//! segment key = HKDF-SHA256(ikm = file key, salt = salt, info = associated data), 32 bytes
//! nonce i = nonce prefix (7) | i (u32, big-endian) | 1 for the last segment, else 0
//! segment i = AES-256-GCM(segment key, nonce i, plaintext i) | tag (16)
//! ```
//!
//! Segment 0 holds the header and 65 480 bytes of content, every other one 65 520; segment `i ≥ 1` starts at byte
//! `i × 65 536`. A player asks for a range, the phone fetches the segments that cover it and opens each on its own
//! ([`Reader`]); the number in the nonce keeps them in order, the last-segment flag keeps the file from being cut short,
//! and a changed header derives another key, so no segment opens.
//!
//! Before encryption the content is padded with zeros to Signal's size buckets ([`padded_size`]): the bucket does not
//! learn a file's exact size. The real size and the SHA-256 of the whole object travel in the message.
//!
//! What Tink's own Java library makes, this code opens, and the other way round: `tests/tink.rs` holds files that Tink
//! Java encrypted, and `interop/` lets Tink Java open what this code writes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::ops::Range;
use std::path::Path;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The file's key: Tink's input key material.
pub const KEY_BYTES: usize = 32;
/// Tink's ciphertext segment size.
pub const SEGMENT_BYTES: u64 = 65_536;
/// Tink's header: its own length, the salt and the nonce prefix.
pub const HEADER_BYTES: u64 = 1 + SALT_BYTES as u64 + PREFIX_BYTES as u64;
/// Tink's associated data, which goes into HKDF as `info`.
pub const ASSOCIATED_DATA: &[u8] = b"zeyt-media-v1";
/// The smallest padded size, as Signal's.
pub const MIN_PADDED_BYTES: u64 = 541;

const SALT_BYTES: usize = KEY_BYTES;
const PREFIX_BYTES: usize = 7;
const TAG_BYTES: u64 = 16;
const PLAIN_SEGMENT: u64 = SEGMENT_BYTES - TAG_BYTES;
const FIRST_PLAIN_SEGMENT: u64 = PLAIN_SEGMENT - HEADER_BYTES;
/// The segment number is a 32-bit integer in the nonce.
const MAX_SEGMENTS: u64 = 1 << 32;

/// Why a file could not be encrypted or opened.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    /// Reading or writing failed.
    #[error("reading or writing the file failed: {0}")]
    Io(#[from] io::Error),
    /// The bytes do not start as a file of this format, or have a size no such file has.
    #[error("not a file of this format")]
    BadHeader,
    /// A segment does not open: another key, or changed bytes.
    #[error("the file does not open with this key, or it was changed")]
    Corrupt,
    /// The object's SHA-256 is not the one the message names.
    #[error("the file is not the one the message names")]
    Digest,
    /// More than the format's 2³² segments.
    #[error("the file is too large")]
    TooLarge,
    /// The system gave no random bytes.
    #[error("the system gave no random bytes")]
    Random,
    /// A wrong argument, as the words say.
    #[error("{0}")]
    Invalid(&'static str),
}

/// A result of this crate.
pub type Result<T, E = MediaError> = std::result::Result<T, E>;

/// One file's key. It never encrypts a second file: a forward points at the same object.
#[derive(Clone, Eq)]
pub struct FileKey(Zeroizing<[u8; KEY_BYTES]>);

impl PartialEq for FileKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&a, &b) in self.0.as_ref().iter().zip(other.0.as_ref()) {
            diff |= std::hint::black_box(a ^ b);
        }
        std::hint::black_box(diff) == 0
    }
}

impl FileKey {
    /// A new random key.
    ///
    /// # Errors
    /// [`MediaError::Random`] when the system has no random bytes to give.
    pub fn generate() -> Result<Self> {
        Ok(Self(random()?))
    }

    /// The key a message carries.
    ///
    /// # Errors
    /// [`MediaError::Invalid`] for anything but 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key: [u8; KEY_BYTES] = bytes
            .try_into()
            .map_err(|_| MediaError::Invalid("a file key is 32 bytes"))?;
        Ok(Self(Zeroizing::new(key)))
    }

    /// The key's 32 bytes, as a message carries them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey(…)")
    }
}

/// Signal's size buckets: `max(541, ⌊1.05^⌈log₁.₀₅ size⌉⌋)`, never less than the size itself. Only the sender pads, so
/// a last-digit difference between platforms' floating point changes nothing a reader relies on.
#[must_use]
pub fn padded_size(size: u64) -> u64 {
    if size <= MIN_PADDED_BYTES {
        return MIN_PADDED_BYTES;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let bucket = 1.05_f64
        .powf(((size as f64).ln() / 1.05_f64.ln()).ceil())
        .floor() as u64;
    bucket.max(size)
}

/// Where the segments of one object lie, from its ciphertext size alone, as Tink's seekable channel reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    ciphertext_size: u64,
    segments: u64,
}

impl Layout {
    /// The layout of `plain_size` bytes (padding included) once encrypted.
    ///
    /// # Errors
    /// [`MediaError::TooLarge`] past Tink's 2³² segments.
    pub fn of_plaintext(plain_size: u64) -> Result<Self> {
        let segments = if plain_size <= FIRST_PLAIN_SEGMENT {
            1
        } else {
            1 + (plain_size - FIRST_PLAIN_SEGMENT).div_ceil(PLAIN_SEGMENT)
        };
        if segments > MAX_SEGMENTS {
            return Err(MediaError::TooLarge);
        }
        Ok(Self {
            ciphertext_size: HEADER_BYTES + plain_size + segments * TAG_BYTES,
            segments,
        })
    }

    /// The layout of an object of `ciphertext_size` bytes.
    ///
    /// # Errors
    /// [`MediaError::BadHeader`] when no Tink file has that size: shorter than a header and a tag, or a last segment
    /// too short for its tag.
    pub fn of_ciphertext(ciphertext_size: u64) -> Result<Self> {
        if ciphertext_size < HEADER_BYTES + TAG_BYTES {
            return Err(MediaError::BadHeader);
        }
        let segments = ciphertext_size.div_ceil(SEGMENT_BYTES);
        if segments > MAX_SEGMENTS {
            return Err(MediaError::TooLarge);
        }
        let last = ciphertext_size - (segments - 1) * SEGMENT_BYTES;
        if segments > 1 && last < TAG_BYTES {
            return Err(MediaError::BadHeader);
        }
        Ok(Self {
            ciphertext_size,
            segments,
        })
    }

    /// The object's size.
    #[must_use]
    pub fn ciphertext_size(&self) -> u64 {
        self.ciphertext_size
    }

    /// The content's size with its padding.
    #[must_use]
    pub fn plain_size(&self) -> u64 {
        self.ciphertext_size - HEADER_BYTES - self.segments * TAG_BYTES
    }

    /// How many segments the object has.
    #[must_use]
    pub fn segments(&self) -> u64 {
        self.segments
    }

    /// The segment that holds the content's byte `offset`; past the end, the last one.
    #[must_use]
    pub fn segment_of(&self, offset: u64) -> u64 {
        let index = if offset < FIRST_PLAIN_SEGMENT {
            0
        } else {
            1 + (offset - FIRST_PLAIN_SEGMENT) / PLAIN_SEGMENT
        };
        index.min(self.segments - 1)
    }

    /// The bytes of segment `index` in the object, its tag included and the header left out.
    /// Out-of-bounds indices return an empty range at `ciphertext_size`.
    #[must_use]
    pub fn ciphertext_range(&self, index: u64) -> Range<u64> {
        if index >= self.segments {
            return self.ciphertext_size..self.ciphertext_size;
        }
        let start = if index == 0 {
            HEADER_BYTES
        } else {
            index.saturating_mul(SEGMENT_BYTES)
        };
        let end = index
            .saturating_add(1)
            .saturating_mul(SEGMENT_BYTES)
            .min(self.ciphertext_size);
        start.min(end)..end
    }

    /// The content segment `index` decrypts to, padding included.
    /// Out-of-bounds indices return an empty range at `plain_size`.
    #[must_use]
    pub fn plain_range(&self, index: u64) -> Range<u64> {
        if index >= self.segments {
            let size = self.plain_size();
            return size..size;
        }
        let start = if index == 0 {
            0
        } else {
            FIRST_PLAIN_SEGMENT.saturating_add((index - 1).saturating_mul(PLAIN_SEGMENT))
        };
        let ciphertext = self.ciphertext_range(index);
        let len = ciphertext
            .end
            .saturating_sub(ciphertext.start)
            .saturating_sub(TAG_BYTES);
        start..start.saturating_add(len)
    }
}

/// What a message says of an encrypted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted {
    /// The new key the file was encrypted with.
    pub key: FileKey,
    /// SHA-256 of the whole object.
    pub sha256: [u8; 32],
    /// The content's real size, without padding.
    pub size: u64,
    /// The object's size: what the upload sends.
    pub ciphertext_size: u64,
}

/// Encrypts the `size` bytes `input` gives into `output`, padded to their bucket.
///
/// # Errors
/// [`MediaError::Io`] when `input` ends early or `output` fails; [`MediaError::TooLarge`]; [`MediaError::Random`].
pub fn encrypt(input: impl Read, size: u64, output: impl Write) -> Result<Encrypted> {
    let key = FileKey::generate()?;
    let salt = random::<SALT_BYTES>()?;
    let prefix = random::<PREFIX_BYTES>()?;
    let (sha256, ciphertext_size) =
        encrypt_with(&key, &salt, &prefix, input, size, padded_size(size), output)?;
    Ok(Encrypted {
        key,
        sha256,
        size,
        ciphertext_size,
    })
}

/// [`encrypt`] from one file into another; a failure leaves no output behind.
///
/// # Errors
/// As [`encrypt`].
pub fn encrypt_file(source: &Path, destination: &Path) -> Result<Encrypted> {
    let input = File::open(source)?;
    let size = input.metadata()?.len();
    let result = File::create(destination)
        .map_err(MediaError::from)
        .and_then(|output| {
            let mut output = BufWriter::new(output);
            let encrypted = encrypt(BufReader::new(input.take(size)), size, &mut output)?;
            output
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?
                .sync_all()?;
            Ok(encrypted)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(destination);
    }
    result
}

fn encrypt_with(
    key: &FileKey,
    salt: &[u8; SALT_BYTES],
    prefix: &[u8; PREFIX_BYTES],
    mut input: impl Read,
    size: u64,
    plain_size: u64,
    output: impl Write,
) -> Result<([u8; 32], u64)> {
    let layout = Layout::of_plaintext(plain_size)?;
    let segments = Segments::new(key, salt, *prefix)?;
    let mut output = Hashing::new(output);
    output.write_all(&[HEADER_BYTES as u8])?;
    output.write_all(salt)?;
    output.write_all(prefix)?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(SEGMENT_BYTES as usize));
    for index in 0..layout.segments() {
        let range = layout.plain_range(index);
        let real = range.end.min(size).saturating_sub(range.start);
        buffer.clear();
        buffer.resize(usize_of(range.end - range.start), 0);
        input.read_exact(&mut buffer[..usize_of(real)])?;
        segments.seal(index, index + 1 == layout.segments(), &mut buffer)?;
        output.write_all(&buffer)?;
    }
    output.flush()?;
    Ok((output.finish(), layout.ciphertext_size()))
}

/// Decrypts a whole object from `input` into `output`: the first `size` bytes of its content, without the padding. The
/// object must be the one whose SHA-256 the message gives.
///
/// # Errors
/// [`MediaError::BadHeader`], [`MediaError::Corrupt`] for a segment that does not open, [`MediaError::Digest`] for
/// another object, [`MediaError::Invalid`] for a size that is not the content's (`check_size`, `check_padding`);
/// [`MediaError::Io`]. Bytes already written to `output` are then not the file: discard them.
pub fn decrypt(
    key: &FileKey,
    sha256: &[u8; 32],
    size: u64,
    ciphertext_size: u64,
    input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    let layout = Layout::of_ciphertext(ciphertext_size)?;
    check_size(size, layout.plain_size())?;
    let mut input = Hashing::new(input);
    let mut header = [0u8; HEADER_BYTES as usize];
    input.read_exact(&mut header)?;
    let segments = Segments::from_header(key, &header)?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(SEGMENT_BYTES as usize));
    for index in 0..layout.segments() {
        let range = layout.ciphertext_range(index);
        buffer.clear();
        buffer.resize(usize_of(range.end - range.start), 0);
        input.read_exact(&mut buffer)?;
        let plain = segments.open(index, index + 1 == layout.segments(), &mut buffer)?;
        let wanted = layout.plain_range(index);
        let real = wanted.end.min(size).saturating_sub(wanted.start);
        let (content, padding) = plain.split_at(usize_of(real));
        check_padding(padding)?;
        output.write_all(content)?;
    }
    if input.read(&mut [0u8; 1])? != 0 {
        return Err(MediaError::Digest);
    }
    if input.finish() != *sha256 {
        return Err(MediaError::Digest);
    }
    output.flush()?;
    Ok(())
}

/// [`decrypt`] from one file into another; a failure leaves no output behind.
///
/// # Errors
/// As [`decrypt`].
pub fn decrypt_file(
    key: &FileKey,
    sha256: &[u8; 32],
    size: u64,
    source: &Path,
    destination: &Path,
) -> Result<()> {
    let input = File::open(source)?;
    let ciphertext_size = input.metadata()?.len();
    let result = File::create(destination)
        .map_err(MediaError::from)
        .and_then(|output| {
            let mut output = BufWriter::new(output);
            decrypt(
                key,
                sha256,
                size,
                ciphertext_size,
                BufReader::new(input),
                &mut output,
            )?;
            output
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?
                .sync_all()?;
            Ok(())
        });
    if result.is_err() {
        let _ = std::fs::remove_file(destination);
    }
    result
}

/// Opens one segment at a time, for players that read a range: the header first, then any segment in any order.
#[derive(Debug)]
pub struct Reader {
    segments: Segments,
    layout: Layout,
    size: u64,
}

impl Reader {
    /// `header` is the object's first [`HEADER_BYTES`] bytes.
    ///
    /// # Errors
    /// [`MediaError::BadHeader`] for a header or a size of no Tink file, [`MediaError::Invalid`] for a real size past
    /// the content or with more padding than a sender adds.
    pub fn new(key: &FileKey, header: &[u8], ciphertext_size: u64, size: u64) -> Result<Self> {
        let layout = Layout::of_ciphertext(ciphertext_size)?;
        check_size(size, layout.plain_size())?;
        Ok(Self {
            segments: Segments::from_header(key, header)?,
            layout,
            size,
        })
    }

    /// Where the object's segments lie.
    #[must_use]
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// The content's real size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The content of segment `index` up to the real size; `ciphertext` is exactly
    /// [`Layout::ciphertext_range`] of the object.
    ///
    /// # Errors
    /// [`MediaError::Invalid`] for a segment that does not exist, bytes of the wrong length or a real size that ends
    /// before the content does (a byte of it in the padding), [`MediaError::Corrupt`]
    /// for a segment that does not open.
    pub fn open(&self, index: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if index >= self.layout.segments() {
            return Err(MediaError::Invalid("no such segment"));
        }
        let range = self.layout.ciphertext_range(index);
        if ciphertext.len() as u64 != range.end - range.start {
            return Err(MediaError::Invalid("a segment of the wrong length"));
        }
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plain_len = self
            .segments
            .open(index, index + 1 == self.layout.segments(), &mut buffer)?
            .len();
        let wanted = self.layout.plain_range(index);
        let real =
            usize_of(wanted.end.min(self.size).saturating_sub(wanted.start)).min(plain_len);
        check_padding(&buffer[real..plain_len])?;
        buffer.truncate(real);
        Ok(std::mem::take(&mut *buffer))
    }
}

/// Whether `size`, the real size the message gives, can be that of an object whose content with padding is
/// `plain_size` bytes: not past the content, and leaving no more padding than [`padded_size`] adds (5 % above its
/// smallest bucket), counted in integers with a byte to spare, so that the sender's floating point never decides.
///
/// The size is the sender's word, and the padding is zeros: past this and [`check_padding`], a size that differs from
/// the content's only by zeros at its end cannot be told from it, and it is the content of an honest file of that size
/// (a sender who wants those zeros can always send them). What is refused is a size that cuts off a byte of content
/// or leaves more padding than any sender adds.
fn check_size(size: u64, plain_size: u64) -> Result<()> {
    if size > plain_size {
        return Err(MediaError::Invalid("the size is larger than the file"));
    }
    if plain_size > MIN_PADDED_BYTES
        && plain_size.saturating_mul(100) > size.saturating_mul(105).saturating_add(100)
    {
        return Err(MediaError::Invalid("the size is not the file's"));
    }
    Ok(())
}

/// The padding past the real size is zeros, as the sender wrote it: a size short of the content leaves a byte of it here.
fn check_padding(padding: &[u8]) -> Result<()> {
    if padding.iter().any(|b| *b != 0) {
        return Err(MediaError::Invalid("the size is not the file's"));
    }
    Ok(())
}

/// The key and nonce prefix of one object's segments.
struct Segments {
    key: LessSafeKey,
    prefix: [u8; PREFIX_BYTES],
}

impl fmt::Debug for Segments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Segments(…)")
    }
}

impl Segments {
    fn new(key: &FileKey, salt: &[u8; SALT_BYTES], prefix: [u8; PREFIX_BYTES]) -> Result<Self> {
        let prk = Salt::new(HKDF_SHA256, salt).extract(key.as_bytes());
        let okm = prk
            .expand(&[ASSOCIATED_DATA], &AES_256_GCM)
            .map_err(|_| MediaError::Invalid("HKDF refused the length"))?;
        Ok(Self {
            key: LessSafeKey::new(UnboundKey::from(okm)),
            prefix,
        })
    }

    fn from_header(key: &FileKey, header: &[u8]) -> Result<Self> {
        if header.len() as u64 != HEADER_BYTES || u64::from(header[0]) != HEADER_BYTES {
            return Err(MediaError::BadHeader);
        }
        let salt: &[u8; SALT_BYTES] = header[1..1 + SALT_BYTES]
            .try_into()
            .map_err(|_| MediaError::BadHeader)?;
        let prefix: [u8; PREFIX_BYTES] = header[1 + SALT_BYTES..]
            .try_into()
            .map_err(|_| MediaError::BadHeader)?;
        Self::new(key, salt, prefix)
    }

    fn nonce(&self, index: u64, last: bool) -> Result<Nonce> {
        let index = u32::try_from(index).map_err(|_| MediaError::TooLarge)?;
        let mut nonce = [0u8; 12];
        nonce[..PREFIX_BYTES].copy_from_slice(&self.prefix);
        nonce[PREFIX_BYTES..11].copy_from_slice(&index.to_be_bytes());
        nonce[11] = u8::from(last);
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    /// Encrypts `buffer` in place and appends the tag.
    fn seal(&self, index: u64, last: bool, buffer: &mut Vec<u8>) -> Result<()> {
        self.key
            .seal_in_place_append_tag(self.nonce(index, last)?, Aad::empty(), buffer)
            .map_err(|_| MediaError::Invalid("AES-GCM refused the segment"))
    }

    fn open<'a>(&self, index: u64, last: bool, buffer: &'a mut [u8]) -> Result<&'a mut [u8]> {
        self.key
            .open_in_place(self.nonce(index, last)?, Aad::empty(), buffer)
            .map_err(|_| MediaError::Corrupt)
    }
}

/// A reader or writer that hashes every byte that passes.
struct Hashing<T> {
    inner: T,
    hash: Sha256,
}

impl<T> Hashing<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
        }
    }

    fn finish(self) -> [u8; 32] {
        self.hash.finalize().into()
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.hash.update(&buffer[..read]);
        Ok(read)
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| MediaError::Random)?;
    Ok(bytes)
}

/// A segment's length: at most [`SEGMENT_BYTES`], so it always fits.
#[allow(clippy::cast_possible_truncation)]
fn usize_of(length: u64) -> usize {
    length as usize
}

#[cfg(test)]
mod tests;
