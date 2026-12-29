// SPDX-License-Identifier: Apache-2.0
//! Presence: a cursor, a selection and the heads a device has applied, sent by every role, never
//! stored. Heads that stay apart for minutes show a server that hides edits.
//!
//! ```text
//! header = 1 | volume | doc_id | H(epoch) | account | device | session | counter (< 2^63 − 1) — 98 + account
//! body = AEAD(k_pres, aad = header, 1 | last applied server number (u64) | heads digest (hash) | long(selection)
//!               | padding) — ≤ 4 KiB
//! ```

use zeyt_drive::{DeviceKeys, DevicePublic};

use crate::crypto::SEAL_OVERHEAD;
use crate::epoch::EpochKeys;
use crate::update::body_length_ok;
use crate::wire::{Reader, Writer};
use crate::{Author, COUNTER_MOST, DocError, Hash, Place, Result, Signature, crypto, labels};

/// The most bytes of a presence body.
pub const BODY_MOST: usize = 4 * 1024;
/// The most bytes of the engine's selection.
pub const SELECTION_MOST: usize = 2 * 1024;

/// A presence record's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceHeader {
    /// The volume and document.
    pub place: Place,
    /// `H(epoch)` whose k_pres seals the body.
    pub epoch: Hash,
    /// The signing author.
    pub author: Author,
    /// Random for each opening of the document.
    pub session: u64,
    /// Grows within the session.
    pub counter: u64,
}

impl PresenceHeader {
    /// Its bytes: 98 + the account's length.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.counter >= COUNTER_MOST {
            return Err(DocError::Invalid("presence header"));
        }
        self.author.check()?;
        Ok(Writer::new()
            .u8(crate::FORMAT)
            .bytes(&self.place.volume)
            .bytes(&self.place.doc_id)
            .bytes(&self.epoch)
            .author(&self.author)
            .u64(self.session)
            .u64(self.counter)
            .finish())
    }

    /// Reads a header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "presence header");
        reader.format()?;
        let header = Self {
            place: Place { volume: reader.array()?, doc_id: reader.array()? },
            epoch: reader.array()?,
            author: reader.author()?,
            session: reader.u64()?,
            counter: reader.u64()?,
        };
        reader.end()?;
        if header.counter >= COUNTER_MOST {
            return Err(DocError::Malformed("presence header"));
        }
        Ok(header)
    }
}

/// What a presence body holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceContent {
    /// The last server number the device applied.
    pub applied: u64,
    /// [`crate::snapshot::heads_digest`] of the state it applied.
    pub heads: Hash,
    /// The engine's cursor and selection.
    pub selection: Vec<u8>,
}

impl PresenceContent {
    pub(crate) fn to_plain(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut writer = Writer::new();
        writer.u8(crate::FORMAT).u64(self.applied).bytes(&self.heads).long(&self.selection, SELECTION_MOST, "selection")?;
        let plain = crypto::pad(writer.finish());
        if plain.len() + SEAL_OVERHEAD > BODY_MOST {
            return Err(DocError::Invalid("presence"));
        }
        Ok(plain)
    }

    pub(crate) fn from_plain(plain: &[u8]) -> Result<Self> {
        const WHAT: &str = "presence content";
        if plain.len() + SEAL_OVERHEAD > BODY_MOST {
            return Err(DocError::Malformed(WHAT));
        }
        let mut reader = Reader::new(plain, WHAT);
        reader.format()?;
        let applied = reader.u64()?;
        let heads = reader.array()?;
        let selection = reader.long(SELECTION_MOST)?.to_vec();
        crypto::padding(plain, reader.rest(), WHAT)?;
        Ok(Self { applied, heads, selection })
    }
}

/// A presence record: header, sealed body and the device's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    /// The header.
    pub header: PresenceHeader,
    /// `nonce | ciphertext | tag`.
    pub body: Vec<u8>,
    /// The device's signature over header | body.
    pub signature: Signature,
}

impl Presence {
    /// Seals and signs a presence record.
    pub fn seal(device: &DeviceKeys, keys: &EpochKeys, header: PresenceHeader, content: &PresenceContent) -> Result<Self> {
        Self::seal_with(device, keys, header, content, None)
    }

    /// Seals a new record without signing it: the signature is zeros until the device signs [`Presence::to_sign`] (through
    /// the storage extension, which holds the device's key) and it is set. Its hash does not depend on the signature.
    pub fn seal_unsigned(keys: &EpochKeys, header: PresenceHeader, content: &PresenceContent) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.presence, None, &head, &content.to_plain()?)?;
        Ok(Self { header, body, signature: [0; 64] })
    }

    /// What the device signs: the label `presence` and `header | body`.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::PRESENCE, header: self.header.to_bytes()?, body: self.body.clone() })
    }

    pub(crate) fn seal_with(
        device: &DeviceKeys,
        keys: &EpochKeys,
        header: PresenceHeader,
        content: &PresenceContent,
        nonce: Option<[u8; 12]>,
    ) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.presence, nonce, &head, &content.to_plain()?)?;
        let signature = crypto::sign(device, labels::PRESENCE, &[&head, &body])?;
        Ok(Self { header, body, signature })
    }

    /// Reads a record as the server relays it. Checks the layout only.
    pub fn from_parts(header: &[u8], body: &[u8], signature: &[u8]) -> Result<Self> {
        let header = PresenceHeader::from_bytes(header)?;
        if !body_length_ok(body.len(), BODY_MOST) {
            return Err(DocError::Malformed("presence body"));
        }
        let signature = signature.try_into().map_err(|_| DocError::Malformed("signature"))?;
        Ok(Self { header, body: body.to_vec(), signature })
    }

    /// Checks the signature.
    pub fn verify(&self, device: &DevicePublic) -> Result<()> {
        crypto::verify(device, labels::PRESENCE, &[&self.header.to_bytes()?, &self.body], &self.signature)
    }

    /// Opens the body.
    pub fn open(&self, keys: &EpochKeys) -> Result<PresenceContent> {
        let plain = crypto::open(&keys.presence, &self.header.to_bytes()?, &self.body, "presence")?;
        PresenceContent::from_plain(&plain)
    }
}
