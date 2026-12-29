// SPDX-License-Identifier: Apache-2.0
//! The sealed records of a protected chat: a message, the text of its notification, a
//! person's reactions on a message, a draft. The content is a `ZeytContent` (proto/content.proto) the apps build; this
//! crate pads it, has the device sign it and seals it under a key of the group's content ring. It keeps no state: the
//! keys come from the group (`zeyt-mls`), and the server uses the same code to check what a report discloses.
//!
//! ```text
//! padded = length (u32) | content | zeros up to 256 B, 1, 4, 16 or 64 KiB
//! bound = label | 0x00 | 1 (format) | group id (u16 length) | conversation id (i64) | entry id (u16 length)
//!         | ring version (u32)
//! signed = bound | SHA-256(padded) Ed25519, the device's MLS signature key
//! key = HKDF-SHA256(secret, salt: entry id, info: label)
//! block = 1 (format) | ring version (u32) | nonce (12)
//!         | AES-256-GCM(signature (64) | certificate (u16 length) | padded), AAD: bound | tag (16)
//! ```
//!
//! The label names the kind of record — `zeyt-message-v1`, `zeyt-notice-v1`, `zeyt-reaction-v1`, `zeyt-draft-v1`, `zeyt-profile-v1`, `zeyt-contact-v1` — so
//! a block of one kind never passes for another. The secret is the ring version's key, except for a notice: that is
//! sealed under a key derived from it (`zeyt-notice-root-v1`), the only one the iOS notification extension is given.
//!
//! The device's certificate travels inside the block, so a reader checks the author years later without asking anyone:
//! the signature is the device's, the certificate is the account key's, and the account key is the one the group's
//! roster pins for the author ([`Opened::check_author`]).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "schema")]
pub mod schema {
    //! The Rust types of proto/content.proto (`zeyt.content.v1`).
    #![allow(missing_docs, clippy::all, clippy::pedantic)]
    /// The `prost` these types are built with: whoever reads or writes them uses its `Message`.
    pub use prost;
    include!(concat!(env!("OUT_DIR"), "/zeyt.content.v1.rs"));
}

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use zeroize::Zeroizing;
use zeyt_keys::{AccountPublic, DeviceCert, SIGNATURE_BYTES};

const FORMAT: u8 = 1;
const NOTICE_ROOT_INFO: &[u8] = b"zeyt-notice-root-v1";
const LENGTH_BYTES: usize = 4;
const HEADER_BYTES: usize = 1 + 4 + NONCE_LEN;
const TAG_BYTES: usize = 16;
/// The sizes a padded content takes: the server sees which step, not the length.
pub const STEPS: [usize; 5] = [256, 1024, 4096, 16 * 1024, 64 * 1024];
/// The longest content: the last step without the length prefix.
pub const CONTENT_MOST: usize = 64 * 1024 - LENGTH_BYTES;
/// The longest group id, as MLS groups of Zeyt have them.
pub const GROUP_ID_MOST: usize = 64;
/// The longest entry id: a `client_message_id` or 16 random bytes.
pub const ENTRY_ID_MOST: usize = 128;

/// What can go wrong; nothing here panics on bytes from the network.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentError {
    /// Bytes that are not a block of this format.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The block does not open with this key in this place: another chat, entry, kind or key, or changed bytes.
    #[error("cannot decrypt")]
    Undecryptable,
    /// The block opened, but its author is not who the reader was told: the app shows «Не удалось проверить сообщение».
    #[error("unverified: {0}")]
    Unverified(&'static str),
    /// A wrong argument.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The random source or a primitive failed.
    #[error("cryptography failed: {0}")]
    Failed(&'static str),
}

/// The crate's result.
pub type Result<T, E = ContentError> = std::result::Result<T, E>;

/// The kind of a sealed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A message or an edit of one; the entry id is its `client_message_id`.
    Message,
    /// The text of a message's notification; the entry id is the message's `client_message_id`.
    Notice,
    /// A person's reactions on a message; the entry id is 16 random bytes sent with the block.
    Reaction,
    /// A draft, under the ring of the account's own group; the entry id is 16 random bytes sent with the block.
    Draft,
    /// A group chat's name, description and photo; the entry id is 16 random
    /// bytes sent with the block.
    Profile,
    /// A personal name and note one person keeps for another,
    /// under the ring of the account's own group; the conversation id is 0 and the entry id 16 random bytes sent with
    /// the block.
    Contact,
}

impl Kind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Message => b"zeyt-message-v1",
            Self::Notice => b"zeyt-notice-v1",
            Self::Reaction => b"zeyt-reaction-v1",
            Self::Draft => b"zeyt-draft-v1",
            Self::Profile => b"zeyt-profile-v1",
            Self::Contact => b"zeyt-contact-v1",
        }
    }
}

/// Where a record belongs. Everything here is signed and bound to the ciphertext: a block opens only in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The kind of record.
    pub kind: Kind,
    /// The MLS group whose ring seals it.
    pub group_id: &'a [u8],
    /// The chat, as the server numbers it.
    pub conversation_id: i64,
    /// The record's id: the bytes of the `client_message_id` exactly as the server keeps it, or 16 random bytes.
    pub entry_id: &'a [u8],
}

/// The key a record is sealed under.
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    /// A version of the group's content ring. It seals and opens every kind.
    Ring(&'a [u8; 32]),
    /// The notice key of a ring version ([`notice_root`]): notices only.
    NoticeRoot(&'a [u8; 32]),
}

impl std::fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ring(_) => "Secret::Ring",
            Self::NoticeRoot(_) => "Secret::NoticeRoot",
        })
    }
}

struct KeyLength;

impl KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf(secret: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Salt::new(HKDF_SHA256, salt)
        .extract(secret)
        .expand(&[info], KeyLength)
        .and_then(|okm| okm.fill(key.as_mut()))
        .map_err(|_| ContentError::Failed("hkdf"))?;
    Ok(key)
}

/// The notice key of a ring version: what the iOS notification extension keeps instead of the ring. It opens the
/// texts of notifications and nothing of the history.
pub fn notice_root(ring_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    hkdf(ring_key, &[], NOTICE_ROOT_INFO)
}

fn entry_key(place: &Place<'_>, secret: Secret<'_>) -> Result<Zeroizing<[u8; 32]>> {
    let label = place.kind.label();
    match (place.kind, secret) {
        (Kind::Notice, Secret::Ring(ring)) => {
            hkdf(notice_root(ring)?.as_ref(), place.entry_id, label)
        }
        (Kind::Notice, Secret::NoticeRoot(root)) => hkdf(root, place.entry_id, label),
        (_, Secret::Ring(ring)) => hkdf(ring, place.entry_id, label),
        (_, Secret::NoticeRoot(_)) => Err(ContentError::Invalid("a notice key opens only notices")),
    }
}

/// Pads a content to its step: the length, the content, zeros.
pub fn pad(content: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if content.len() > CONTENT_MOST {
        return Err(ContentError::Invalid("content longer than 64 KiB"));
    }
    let step = STEPS
        .iter()
        .copied()
        .find(|step| content.len() + LENGTH_BYTES <= *step)
        .ok_or(ContentError::Invalid("content longer than 64 KiB"))?;
    let mut padded = Zeroizing::new(Vec::with_capacity(step));
    padded.extend_from_slice(&(content.len() as u32).to_be_bytes());
    padded.extend_from_slice(content);
    padded.resize(step, 0);
    Ok(padded)
}

/// The content of a padded one. Strict: a size that is not a step, a length past the end or a non-zero filler is
/// malformed, so a content has one padded spelling.
pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    const BAD: ContentError = ContentError::Malformed("padding");
    if !STEPS.contains(&padded.len()) {
        return Err(BAD);
    }
    let (length, rest) = padded.split_first_chunk::<LENGTH_BYTES>().ok_or(BAD)?;
    let length = u32::from_be_bytes(*length) as usize;
    if length > rest.len() {
        return Err(BAD);
    }
    let (content, filler) = rest.split_at(length);
    // The smallest step that fits, and nothing but zeros after the content.
    let fits_smaller = STEPS
        .iter()
        .any(|step| *step < padded.len() && length + LENGTH_BYTES <= *step);
    if fits_smaller || filler.iter().any(|byte| *byte != 0) {
        return Err(BAD);
    }
    Ok(content)
}

/// What the signature and the ciphertext are bound to.
fn bound(place: &Place<'_>, ring_version: u32) -> Result<Vec<u8>> {
    if place.group_id.is_empty() || place.group_id.len() > GROUP_ID_MOST {
        return Err(ContentError::Invalid("group id"));
    }
    if place.entry_id.is_empty() || place.entry_id.len() > ENTRY_ID_MOST {
        return Err(ContentError::Invalid("entry id"));
    }
    let label = place.kind.label();
    let mut out =
        Vec::with_capacity(label.len() + 20 + place.group_id.len() + place.entry_id.len());
    out.extend_from_slice(label);
    out.push(0);
    out.push(FORMAT);
    out.extend_from_slice(&(place.group_id.len() as u16).to_be_bytes());
    out.extend_from_slice(place.group_id);
    out.extend_from_slice(&place.conversation_id.to_be_bytes());
    out.extend_from_slice(&(place.entry_id.len() as u16).to_be_bytes());
    out.extend_from_slice(place.entry_id);
    out.extend_from_slice(&ring_version.to_be_bytes());
    Ok(out)
}

fn signed(bound: &[u8], padded: &[u8]) -> Vec<u8> {
    [bound, digest(&SHA256, padded).as_ref()].concat()
}

fn aead(key: &[u8; 32]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| ContentError::Failed("aead key"))?,
    ))
}

fn verify_signature(cert: &DeviceCert, message: &[u8], signature: &[u8]) -> Result<()> {
    UnparsedPublicKey::new(&ED25519, cert.fields().signature_key)
        .verify(message, signature)
        .map_err(|_| ContentError::Unverified("the signature is not the device's"))
}

/// Seals `content` for its place under `secret`, the key of ring version `ring_version`. `sign` is the device's MLS
/// signature key over the bytes it is given; `cert` is that device's certificate. A signature that the certificate's
/// key does not verify is refused here, before anything leaves the device.
pub fn seal(
    place: &Place<'_>,
    ring_version: u32,
    secret: Secret<'_>,
    cert: &DeviceCert,
    content: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ContentError::Failed("random"))?;
    seal_with(place, ring_version, secret, cert, content, sign, nonce)
}

fn seal_with(
    place: &Place<'_>,
    ring_version: u32,
    secret: Secret<'_>,
    cert: &DeviceCert,
    content: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let padded = pad(content)?;
    let bound = bound(place, ring_version)?;
    let message = signed(&bound, &padded);
    let signature = sign(&message)?;
    verify_signature(cert, &message, &signature)
        .map_err(|_| ContentError::Invalid("a signature of another key than the certificate's"))?;
    assemble(
        place,
        ring_version,
        secret,
        &bound,
        &signature,
        cert.to_bytes(),
        &padded,
        nonce,
    )
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    place: &Place<'_>,
    ring_version: u32,
    secret: Secret<'_>,
    bound: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
    cert: &[u8],
    padded: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let cert_length =
        u16::try_from(cert.len()).map_err(|_| ContentError::Invalid("certificate"))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(
        SIGNATURE_BYTES + 2 + cert.len() + padded.len() + TAG_BYTES,
    ));
    plain.extend_from_slice(signature);
    plain.extend_from_slice(&cert_length.to_be_bytes());
    plain.extend_from_slice(cert);
    plain.extend_from_slice(padded);
    let key = entry_key(place, secret)?;
    aead(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(bound),
            &mut *plain,
        )
        .map_err(|_| ContentError::Failed("aead seal"))?;
    let mut block = Vec::with_capacity(HEADER_BYTES + plain.len());
    block.push(FORMAT);
    block.extend_from_slice(&ring_version.to_be_bytes());
    block.extend_from_slice(&nonce);
    block.extend_from_slice(&plain);
    Ok(block)
}

/// For the fuzzer: a block whose inside is `plain` as it is — what a member of the chat, who holds the ring, can send
/// in place of `signature | certificate | padded`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn seal_raw(
    place: &Place<'_>,
    ring_version: u32,
    secret: Secret<'_>,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let bound = bound(place, ring_version)?;
    let key = entry_key(place, secret)?;
    let nonce = [0x24; NONCE_LEN];
    let mut sealed = plain.to_vec();
    aead(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&bound[..]),
            &mut sealed,
        )
        .map_err(|_| ContentError::Failed("aead seal"))?;
    let mut block = vec![FORMAT];
    block.extend_from_slice(&ring_version.to_be_bytes());
    block.extend_from_slice(&nonce);
    block.extend_from_slice(&sealed);
    Ok(block)
}

/// The longest a well-formed block can be: header, signature, 2-byte cert length, cert (<= 1 KiB), largest step, tag.
const BLOCK_MOST: usize = HEADER_BYTES + SIGNATURE_BYTES + 2 + 1024 + 64 * 1024 + TAG_BYTES;

/// The ring version a block was sealed with: the reader looks its key up before [`open`].
pub fn ring_version_of(block: &[u8]) -> Result<u32> {
    const BAD: ContentError = ContentError::Malformed("block");
    // The smallest block: a signature, an empty certificate's length and the first step.
    if block.len() < HEADER_BYTES + SIGNATURE_BYTES + 2 + STEPS[0] + TAG_BYTES
        || block.len() > BLOCK_MOST
        || block[0] != FORMAT
    {
        return Err(BAD);
    }
    Ok(u32::from_be_bytes(block[1..5].try_into().map_err(|_| BAD)?))
}

/// An opened record: its content, and who signed it. The signature has been checked against the certificate in the
/// block and the certificate against the account key it names; whether that account key is the author's is
/// [`Opened::check_author`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The ring version it was sealed with.
    pub ring_version: u32,
    /// The content: an encoded `ZeytContent`.
    pub content: Vec<u8>,
    /// The certificate of the device that signed it.
    pub cert: DeviceCert,
    /// The device's signature, for a report ([`check_disclosed`]).
    pub signature: [u8; SIGNATURE_BYTES],
}

/// Opens a block in its place with the key of the ring version it names ([`ring_version_of`]).
pub fn open(place: &Place<'_>, secret: Secret<'_>, block: &[u8]) -> Result<Opened> {
    let ring_version = ring_version_of(block)?;
    let bound = bound(place, ring_version)?;
    let key = entry_key(place, secret)?;
    let nonce = Nonce::try_assume_unique_for_key(&block[5..HEADER_BYTES])
        .map_err(|_| ContentError::Malformed("block"))?;
    let mut buffer = Zeroizing::new(block[HEADER_BYTES..].to_vec());
    let length = aead(&key)?
        .open_in_place(nonce, Aad::from(&bound[..]), buffer.as_mut_slice())
        .map_err(|_| ContentError::Undecryptable)?
        .len();
    let plain = &buffer[..length];

    const BAD: ContentError = ContentError::Malformed("sealed record");
    let (signature, rest) = plain.split_first_chunk::<SIGNATURE_BYTES>().ok_or(BAD)?;
    let (cert_length, rest) = rest.split_first_chunk::<2>().ok_or(BAD)?;
    let cert_length = usize::from(u16::from_be_bytes(*cert_length));
    if rest.len() < cert_length {
        return Err(BAD);
    }
    let (cert, padded) = rest.split_at(cert_length);
    let cert = DeviceCert::parse(cert)
        .map_err(|_| ContentError::Unverified("the device's certificate is not valid"))?;
    let content = unpad(padded)?;
    verify_signature(&cert, &signed(&bound, padded), signature)?;
    Ok(Opened {
        ring_version,
        content: content.to_vec(),
        cert,
        signature: *signature,
    })
}

/// Whether the device of `cert` wrote for `account_id`: the certificate is that account's, signed by an account key
/// the group's roster pins for it (`pinned`: the current key or an earlier one), and the device was not revoked
/// before the server recorded the message (`revoked_at` and `recorded_at` in Unix seconds).
pub fn check_cert(
    cert: &DeviceCert,
    account_id: &str,
    pinned: impl FnOnce(&AccountPublic) -> bool,
    revoked_at: Option<u64>,
    recorded_at: u64,
) -> Result<()> {
    if cert.fields().account_id != account_id {
        return Err(ContentError::Unverified(
            "signed by a device of another account",
        ));
    }
    if !pinned(cert.account_key()) {
        return Err(ContentError::Unverified(
            "the device is not certified by the author's pinned account key",
        ));
    }
    if revoked_at.is_some_and(|revoked| recorded_at == 0 || revoked <= recorded_at) {
        return Err(ContentError::Unverified("signed by a revoked device"));
    }
    Ok(())
}

fn read_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, &byte) in bytes.iter().take(10).enumerate() {
        if i == 9 && byte > 0x01 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (i * 7);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[i + 1..]));
        }
    }
    None
}

/// Extracts the highest field 1 (`uint64 sent_at`, Unix ms) across the entire `ZeytContent` protobuf wire payload
/// regardless of field ordering or duplicate field-1 tags.
fn signed_sent_at_secs(content: &[u8]) -> Option<u64> {
    let mut rest = content;
    let mut max_sent_at: Option<u64> = None;
    while !rest.is_empty() {
        let Some((tag, after_tag)) = read_varint(rest) else {
            break;
        };
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 {
            break;
        }
        match wire_type {
            0 => {
                let Some((value, next)) = read_varint(after_tag) else {
                    break;
                };
                // Only treat realistic Unix millisecond timestamps (>= 2001-09-09) as signed `sent_at`.
                if field_number == 1 && value >= 1_000_000_000_000 {
                    let secs = value / 1000;
                    max_sent_at = Some(max_sent_at.map_or(secs, |prev| prev.max(secs)));
                }
                rest = next;
            }
            1 => {
                if after_tag.len() < 8 {
                    break;
                }
                rest = &after_tag[8..];
            }
            2 => {
                let Some((len, next)) = read_varint(after_tag) else {
                    break;
                };
                let Ok(len) = usize::try_from(len) else {
                    break;
                };
                if next.len() < len {
                    break;
                }
                rest = &next[len..];
            }
            5 => {
                if after_tag.len() < 4 {
                    break;
                }
                rest = &after_tag[4..];
            }
            _ => break,
        }
    }
    max_sent_at
}

impl Opened {
    /// [`check_cert`] for the device that signed this record. Compares `revoked_at` against both the server's
    /// `recorded_at` and the signed `sent_at` inside `ZeytContent` so a server cannot backdate a post-revocation
    /// message below `revoked_at`.
    pub fn check_author(
        &self,
        account_id: &str,
        pinned: impl FnOnce(&AccountPublic) -> bool,
        revoked_at: Option<u64>,
        recorded_at: u64,
    ) -> Result<()> {
        let effective_at = if recorded_at == 0 {
            0
        } else {
            recorded_at.max(signed_sent_at_secs(&self.content).unwrap_or(0))
        };
        check_cert(&self.cert, account_id, pinned, revoked_at, effective_at)
    }
}

/// Checks what a report discloses without any key: that the device of `cert` signed exactly `content`
/// for this place and ring version. Returns the certificate; whose account key signed it the server looks up itself.
pub fn check_disclosed(
    place: &Place<'_>,
    ring_version: u32,
    content: &[u8],
    signature: &[u8],
    cert: &[u8],
) -> Result<DeviceCert> {
    let cert = DeviceCert::parse(cert)
        .map_err(|_| ContentError::Unverified("the device's certificate is not valid"))?;
    let padded = pad(content)?;
    verify_signature(
        &cert,
        &signed(&bound(place, ring_version)?, &padded),
        signature,
    )?;
    Ok(cert)
}

#[cfg(test)]
mod tests;
