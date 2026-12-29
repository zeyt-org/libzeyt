// SPDX-License-Identifier: Apache-2.0
//! The epoch: the document's key k_e, sealed under the volume key of generation g, and the keys of
//! the epoch derived from it. A new generation of the volume key means a new epoch.
//!
//! ```text
//! epoch = 1 | volume | doc_id | e (u32, ≥ 1) | g (u32, ≥ 1) | account | device | long(sealed k_e) — ≤ 8 KiB
//! sealed k_e = AEAD(KDF(K_g, "zeyt-doc-epoch-key-v1", ""), aad = 1 | volume | doc_id | e | g, k_e)
//! ctx = volume | doc_id | e (u32); k_upd, k_cmt, k_pres, k_wrap = KDF(k_e, "zeyt-doc-…-v1", ctx)
//! ```

use zeyt_drive::{DeviceKeys, DevicePublic, Key};

use crate::wire::{Reader, Writer};
use crate::{Author, DocError, Hash, Place, Result, Signature, crypto, labels};

/// The most bytes of an epoch record.
pub const EPOCH_MOST: usize = 8 * 1024;
/// The fixed part of an epoch record: everything but the account and the sealed key.
const FIXED: usize = 1 + 16 + 16 + 4 + 4 + 1 + 16 + 2;

/// The document's key of one epoch.
#[derive(Debug, Clone)]
pub struct EpochKey(Key);

impl EpochKey {
    /// A new random key, for a new epoch.
    pub fn generate() -> Result<Self> {
        Ok(Self(Key::generate()?))
    }

    /// From its 32 bytes, as the device's own store keeps it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Key::from_bytes(bytes)?))
    }

    /// Its bytes, for the device's own store only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// The keys of the epoch.
    pub fn derive(&self, place: &Place, epoch: u32) -> Result<EpochKeys> {
        let context = Writer::new().bytes(&place.volume).bytes(&place.doc_id).u32(epoch).finish();
        Ok(EpochKeys {
            updates: crypto::kdf(&self.0, labels::UPDATES_KEY, &context)?,
            comments: crypto::kdf(&self.0, labels::COMMENTS_KEY, &context)?,
            presence: crypto::kdf(&self.0, labels::PRESENCE, &context)?,
            snapshot_wrap: crypto::kdf(&self.0, labels::SNAPSHOT, &context)?,
        })
    }
}

/// The keys of one epoch, each for one kind of record.
#[derive(Debug, Clone)]
pub struct EpochKeys {
    /// k_upd: edits.
    pub updates: Key,
    /// k_cmt: comment events.
    pub comments: Key,
    /// k_pres: presence.
    pub presence: Key,
    /// k_wrap: what snapshot keys are sealed with.
    pub snapshot_wrap: Key,
}

/// An epoch record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    /// The volume and document.
    pub place: Place,
    /// The epoch's number, from 1.
    pub epoch: u32,
    /// The volume key's generation that seals k_e, from 1.
    pub generation: u32,
    /// The signing author.
    pub author: Author,
    /// k_e under the volume key.
    pub sealed_key: Vec<u8>,
}

fn key_aad(place: &Place, epoch: u32, generation: u32) -> Vec<u8> {
    Writer::new().u8(crate::FORMAT).bytes(&place.volume).bytes(&place.doc_id).u32(epoch).u32(generation).finish()
}

impl Epoch {
    /// A new epoch record with `key` sealed under the volume key K_g of `generation`: in a share its seal key
    /// (`ShareKey::seal_key`), in a personal volume the root's node key of that generation — never a node's own key.
    pub fn seal(volume_key: &Key, place: Place, epoch: u32, generation: u32, author: Author, key: &EpochKey) -> Result<Self> {
        Self::seal_with(volume_key, place, epoch, generation, author, key, None)
    }

    pub(crate) fn seal_with(
        volume_key: &Key,
        place: Place,
        epoch: u32,
        generation: u32,
        author: Author,
        key: &EpochKey,
        nonce: Option<[u8; 12]>,
    ) -> Result<Self> {
        if epoch == 0 || generation == 0 {
            return Err(DocError::Invalid("epoch"));
        }
        let wrap = crypto::kdf(volume_key, labels::EPOCH_KEY, b"")?;
        let sealed_key = crypto::seal_with(&wrap, nonce, &key_aad(&place, epoch, generation), key.as_bytes())?;
        Ok(Self { place, epoch, generation, author, sealed_key })
    }

    /// Opens k_e with the volume key of the record's generation.
    pub fn open_key(&self, volume_key: &Key) -> Result<EpochKey> {
        let wrap = crypto::kdf(volume_key, labels::EPOCH_KEY, b"")?;
        let plain = crypto::open(&wrap, &key_aad(&self.place, self.epoch, self.generation), &self.sealed_key, "epoch key")?;
        if plain.len() != 32 {
            return Err(DocError::Malformed("epoch key"));
        }
        EpochKey::from_bytes(&plain)
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.epoch == 0 || self.generation == 0 || self.sealed_key.is_empty() {
            return Err(DocError::Invalid("epoch"));
        }
        self.author.check()?;
        let mut writer = Writer::new();
        writer
            .u8(crate::FORMAT)
            .bytes(&self.place.volume)
            .bytes(&self.place.doc_id)
            .u32(self.epoch)
            .u32(self.generation)
            .author(&self.author)
            .long(&self.sealed_key, EPOCH_MOST - FIXED - self.author.account.len(), "sealed epoch key")?;
        Ok(writer.finish())
    }

    /// Reads an epoch record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > EPOCH_MOST {
            return Err(DocError::Malformed("epoch"));
        }
        let mut reader = Reader::new(bytes, "epoch");
        reader.format()?;
        let volume = reader.array()?;
        let doc_id = reader.array()?;
        let epoch = reader.u32()?;
        let generation = reader.u32()?;
        let author = reader.author()?;
        let sealed_key = reader.long(EPOCH_MOST - FIXED - author.account.len())?.to_vec();
        reader.end()?;
        if epoch == 0 || generation == 0 || sealed_key.is_empty() {
            return Err(DocError::Malformed("epoch"));
        }
        Ok(Self { place: Place { volume, doc_id }, epoch, generation, author, sealed_key })
    }

    /// `H(epoch)`: what every edit, snapshot, comment and presence record of the epoch names.
    pub fn hash(&self) -> Result<Hash> {
        Ok(crypto::sha256(&[&self.to_bytes()?]))
    }

    /// Signed by the device.
    pub fn sign(&self, device: &DeviceKeys) -> Result<Signature> {
        crypto::sign(device, labels::EPOCH, &[&self.to_bytes()?])
    }

    /// What the device signs, for a signature made elsewhere (the storage extension): the label and the record.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::EPOCH, header: self.to_bytes()?, body: Vec::new() })
    }

    /// Checks the device's signature.
    pub fn verify(&self, device: &DevicePublic, signature: &[u8]) -> Result<()> {
        crypto::verify(device, labels::EPOCH, &[&self.to_bytes()?], signature)
    }
}
