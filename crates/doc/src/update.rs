// SPDX-License-Identifier: Apache-2.0
//! An edit: changes of CRDT peer `p` with counters `[n, n + len)`, sealed under k_upd with the header
//! as aad and signed by the device over header and body. The edits of one `p` are a chain by `prev`.
//!
//! ```text
//! header = 1 | volume | doc_id | H(epoch) | account | device | p (u64) | n (u64) | len (u32, ≥ 1) | prev — 134 + account
//! body = AEAD(k_upd, aad = header, 1 | kind (u8: 1) | engine (u16) | blob32(changes) | padding) — ≤ 256 KiB + 28
//! hash = SHA(header | body); signed "zeyt-doc-update-v1" over header | body
//! ```

use zeyt_drive::{DeviceKeys, DevicePublic};

use crate::crypto::{PAD, SEAL_OVERHEAD};
use crate::epoch::EpochKeys;
use crate::wire::{Reader, Writer};
use crate::{Author, COUNTER_MOST, DocError, EngineId, Hash, Place, Result, Signature, crypto, labels};

/// The most bytes of an edit's padded plaintext.
pub const PLAIN_MOST: usize = 256 * 1024;
/// The most bytes of an edit's body.
pub const BODY_MOST: usize = PLAIN_MOST + SEAL_OVERHEAD;
/// The one kind of edit: changes of the CRDT peer `p`.
const KIND_CHANGES: u8 = 1;

/// An edit's header: what the server sees and the body's aad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateHeader {
    /// The volume and document.
    pub place: Place,
    /// `H(epoch)` of the epoch whose k_upd seals the body.
    pub epoch: Hash,
    /// The signing author.
    pub author: Author,
    /// The CRDT peer.
    pub peer: u64,
    /// The first counter.
    pub n: u64,
    /// How many counters, from 1.
    pub len: u32,
    /// The hash of the previous edit of `peer`; zeros at `n = 0`.
    pub prev: Hash,
}

impl UpdateHeader {
    /// The counter after the edit: `n + len`.
    pub fn end(&self) -> u64 {
        self.n.saturating_add(u64::from(self.len))
    }

    fn valid(&self) -> bool {
        self.len >= 1
            && self.n.checked_add(u64::from(self.len)).is_some_and(|end| end <= COUNTER_MOST)
            && (self.n != 0 || self.prev == [0; 32])
    }

    /// Its bytes: 134 + the account's length.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !self.valid() {
            return Err(DocError::Invalid("update header"));
        }
        self.author.check()?;
        Ok(Writer::new()
            .u8(crate::FORMAT)
            .bytes(&self.place.volume)
            .bytes(&self.place.doc_id)
            .bytes(&self.epoch)
            .author(&self.author)
            .u64(self.peer)
            .u64(self.n)
            .u32(self.len)
            .bytes(&self.prev)
            .finish())
    }

    /// Reads a header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "update header");
        reader.format()?;
        let header = Self {
            place: Place { volume: reader.array()?, doc_id: reader.array()? },
            epoch: reader.array()?,
            author: reader.author()?,
            peer: reader.u64()?,
            n: reader.u64()?,
            len: reader.u32()?,
            prev: reader.array()?,
        };
        reader.end()?;
        if !header.valid() {
            return Err(DocError::Malformed("update header"));
        }
        Ok(header)
    }
}

/// What an edit's body holds: the engine's bytes, not read by this format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateContent {
    /// The engine the changes are of.
    pub engine: EngineId,
    /// The engine's changes of peer `p`, counters `[n, n + len)`.
    pub changes: Vec<u8>,
}

impl UpdateContent {
    /// The padded plaintext.
    pub(crate) fn to_plain(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut writer = Writer::new();
        writer.u8(crate::FORMAT).u8(KIND_CHANGES).u16(self.engine.number()).blob32(&self.changes, PLAIN_MOST, "changes")?;
        if writer.len() > PLAIN_MOST {
            return Err(DocError::Invalid("changes"));
        }
        Ok(crypto::pad(writer.finish()))
    }

    /// Reads the padded plaintext.
    pub(crate) fn from_plain(plain: &[u8]) -> Result<Self> {
        const WHAT: &str = "update content";
        if plain.len() > PLAIN_MOST {
            return Err(DocError::Malformed(WHAT));
        }
        let mut reader = Reader::new(plain, WHAT);
        reader.format()?;
        if reader.u8()? != KIND_CHANGES {
            return Err(DocError::Malformed(WHAT));
        }
        let engine = EngineId::from_number(reader.u16()?)?;
        let changes = reader.blob32(PLAIN_MOST)?.to_vec();
        crypto::padding(plain, reader.rest(), WHAT)?;
        Ok(Self { engine, changes })
    }
}

/// An edit: header, sealed body and the device's signature beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// The header.
    pub header: UpdateHeader,
    /// `nonce | ciphertext | tag`.
    pub body: Vec<u8>,
    /// The device's signature over header | body.
    pub signature: Signature,
}

/// Whether a body's length is `28 + 256·k`, `k ≥ 1`, within the bound.
pub(crate) fn body_length_ok(length: usize, most: usize) -> bool {
    length >= SEAL_OVERHEAD + PAD && length <= most && (length - SEAL_OVERHEAD).is_multiple_of(PAD)
}

impl Update {
    /// Seals and signs a new edit.
    pub fn seal(device: &DeviceKeys, keys: &EpochKeys, header: UpdateHeader, content: &UpdateContent) -> Result<Self> {
        Self::seal_with(device, keys, header, content, None)
    }

    /// Seals a new record without signing it: the signature is zeros until the device signs [`Update::to_sign`] (through
    /// the storage extension, which holds the device's key) and it is set. Its hash does not depend on the signature.
    pub fn seal_unsigned(keys: &EpochKeys, header: UpdateHeader, content: &UpdateContent) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.updates, None, &head, &content.to_plain()?)?;
        Ok(Self { header, body, signature: [0; 64] })
    }

    /// What the device signs: the label `update` and `header | body`.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::UPDATE, header: self.header.to_bytes()?, body: self.body.clone() })
    }

    pub(crate) fn seal_with(
        device: &DeviceKeys,
        keys: &EpochKeys,
        header: UpdateHeader,
        content: &UpdateContent,
        nonce: Option<[u8; 12]>,
    ) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.updates, nonce, &head, &content.to_plain()?)?;
        let signature = crypto::sign(device, labels::UPDATE, &[&head, &body])?;
        Ok(Self { header, body, signature })
    }

    /// Reads an edit as the server hands it: header bytes, body and signature. Checks the layout only.
    pub fn from_parts(header: &[u8], body: &[u8], signature: &[u8]) -> Result<Self> {
        let header = UpdateHeader::from_bytes(header)?;
        if !body_length_ok(body.len(), BODY_MOST) {
            return Err(DocError::Malformed("update body"));
        }
        let signature = signature.try_into().map_err(|_| DocError::Malformed("signature"))?;
        Ok(Self { header, body: body.to_vec(), signature })
    }

    /// `SHA(header | body)`: what the next edit of the peer names as `prev`.
    pub fn hash(&self) -> Result<Hash> {
        Ok(crypto::sha256(&[&self.header.to_bytes()?, &self.body]))
    }

    /// Checks the signature against the device's key.
    pub fn verify(&self, device: &DevicePublic) -> Result<()> {
        crypto::verify(device, labels::UPDATE, &[&self.header.to_bytes()?, &self.body], &self.signature)
    }

    /// Opens the body with the epoch's keys.
    pub fn open(&self, keys: &EpochKeys) -> Result<UpdateContent> {
        let plain = crypto::open(&keys.updates, &self.header.to_bytes()?, &self.body, "update")?;
        UpdateContent::from_plain(&plain)
    }
}
