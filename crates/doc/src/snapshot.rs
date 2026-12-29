// SPDX-License-Identifier: Apache-2.0
//! A snapshot: a blob of the volume in libzeyt drive's blob format under the snapshot key k_s, and the
//! manifest that names it, signed by its author. The heads say exactly which edits it covers.
//!
//! ```text
//! manifest = 1 | volume | doc_id | H(epoch) | account | device | snapshot id | H(previous manifest) | covered (u64) | blob (id)
//!          | list(head, 16 384) | long(sealed k_s) — ≤ 1 MiB
//! head = p (u64) | next n (u64, ≥ 1) | hash of p's last edit — by p ascending, no repeats
//! sealed k_s = AEAD(k_wrap, aad = 1 | volume | doc_id | H(epoch) | snapshot id, k_s); signed "zeyt-doc-snapshot-v1"
//! state = 1 | kind (u8: 1) | engine (u16) | the engine's state with history, to the end
//! ```

use zeyt_drive::{ContentKey, DeviceKeys, DevicePublic, Key};

use crate::epoch::EpochKeys;
use crate::wire::{Reader, Writer};
use crate::{Author, COUNTER_MOST, DocError, EngineId, Hash, Id, Place, Result, Signature, crypto, labels};

/// The most bytes of a manifest.
pub const MANIFEST_MOST: usize = 1024 * 1024;
/// The most heads in a manifest.
pub const HEADS_MOST: usize = 16_384;
/// A head's bytes.
const HEAD_BYTES: usize = 48;
/// The one kind of snapshot: the CRDT state with its history.
const KIND_STATE: u8 = 1;

/// The end of one CRDT peer's chain: its next counter and the hash of its last edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Head {
    /// The peer.
    pub peer: u64,
    /// The counter after its last edit.
    pub next: u64,
    /// The hash of its last edit.
    pub hash: Hash,
}

/// The digest of all heads: SHA of `p | next | hash` of each, by `p` ascending.
pub fn heads_digest(heads: &[Head]) -> Hash {
    let mut sorted: Vec<&Head> = heads.iter().collect();
    sorted.sort_by_key(|head| head.peer);
    let mut joined = Vec::with_capacity(heads.len() * HEAD_BYTES);
    for head in sorted {
        joined.extend_from_slice(&head.peer.to_be_bytes());
        joined.extend_from_slice(&head.next.to_be_bytes());
        joined.extend_from_slice(&head.hash);
    }
    crypto::sha256(&[&joined])
}

/// A snapshot's key k_s: the content key of its blob.
#[derive(Debug, Clone)]
pub struct SnapshotKey(Key);

impl SnapshotKey {
    /// A new random key, for a new snapshot.
    pub fn generate() -> Result<Self> {
        Ok(Self(Key::generate()?))
    }

    /// From its 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Key::from_bytes(bytes)?))
    }

    /// Its bytes, for the device's own store only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// The blob's content key in libzeyt drive's blob format.
    pub fn content_key(&self) -> Result<ContentKey> {
        Ok(ContentKey::from_bytes(self.0.as_bytes())?)
    }
}

/// A snapshot's manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The volume and document.
    pub place: Place,
    /// `H(epoch)` whose k_wrap seals k_s.
    pub epoch: Hash,
    /// The signing author.
    pub author: Author,
    /// The snapshot's id.
    pub snapshot: Id,
    /// `H(manifest)` of the previous snapshot; zeros for the first.
    pub prev: Hash,
    /// The server's number up to which edits are covered.
    pub covered: u64,
    /// The blob with the state.
    pub blob: Id,
    /// For each peer with edits numbered up to `covered`: its head after the last of them.
    pub heads: Vec<Head>,
    /// k_s under k_wrap.
    pub sealed_key: Vec<u8>,
}

fn key_aad(place: &Place, epoch: &Hash, snapshot: &Id) -> Vec<u8> {
    Writer::new().u8(crate::FORMAT).bytes(&place.volume).bytes(&place.doc_id).bytes(epoch).bytes(snapshot).finish()
}

fn heads_valid(heads: &[Head]) -> bool {
    heads.len() <= HEADS_MOST
        && heads.windows(2).all(|pair| pair[0].peer < pair[1].peer)
        && heads.iter().all(|head| head.next >= 1 && head.next <= COUNTER_MOST)
}

impl Manifest {
    /// Seals `key` into a manifest's field under the epoch's k_wrap.
    pub fn seal_key(keys: &EpochKeys, place: &Place, epoch: &Hash, snapshot: &Id, key: &SnapshotKey) -> Result<Vec<u8>> {
        Self::seal_key_with(keys, place, epoch, snapshot, key, None)
    }

    pub(crate) fn seal_key_with(
        keys: &EpochKeys,
        place: &Place,
        epoch: &Hash,
        snapshot: &Id,
        key: &SnapshotKey,
        nonce: Option<[u8; 12]>,
    ) -> Result<Vec<u8>> {
        crypto::seal_with(&keys.snapshot_wrap, nonce, &key_aad(place, epoch, snapshot), key.as_bytes())
    }

    /// Opens k_s.
    pub fn open_key(&self, keys: &EpochKeys) -> Result<SnapshotKey> {
        let plain = crypto::open(&keys.snapshot_wrap, &key_aad(&self.place, &self.epoch, &self.snapshot), &self.sealed_key, "snapshot key")?;
        if plain.len() != 32 {
            return Err(DocError::Malformed("snapshot key"));
        }
        SnapshotKey::from_bytes(&plain)
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !heads_valid(&self.heads) || self.covered > COUNTER_MOST || self.sealed_key.is_empty() {
            return Err(DocError::Invalid("manifest"));
        }
        self.author.check()?;
        let mut writer = Writer::new();
        writer
            .u8(crate::FORMAT)
            .bytes(&self.place.volume)
            .bytes(&self.place.doc_id)
            .bytes(&self.epoch)
            .author(&self.author)
            .bytes(&self.snapshot)
            .bytes(&self.prev)
            .u64(self.covered)
            .bytes(&self.blob)
            .count(self.heads.len(), HEADS_MOST, "heads")?;
        for head in &self.heads {
            writer.u64(head.peer).u64(head.next).bytes(&head.hash);
        }
        writer.long(&self.sealed_key, usize::from(u16::MAX), "sealed snapshot key")?;
        if writer.len() > MANIFEST_MOST {
            return Err(DocError::Invalid("manifest"));
        }
        Ok(writer.finish())
    }

    /// Reads a manifest.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "manifest";
        if bytes.len() > MANIFEST_MOST {
            return Err(DocError::Malformed(WHAT));
        }
        let mut reader = Reader::new(bytes, WHAT);
        reader.format()?;
        let place = Place { volume: reader.array()?, doc_id: reader.array()? };
        let epoch = reader.array()?;
        let author = reader.author()?;
        let snapshot = reader.array()?;
        let prev = reader.array()?;
        let covered = reader.u64()?;
        let blob = reader.array()?;
        let count = reader.count(HEADS_MOST, HEAD_BYTES)?;
        let mut heads = Vec::with_capacity(count);
        for _ in 0..count {
            heads.push(Head { peer: reader.u64()?, next: reader.u64()?, hash: reader.array()? });
        }
        let sealed_key = reader.long(usize::from(u16::MAX))?.to_vec();
        reader.end()?;
        if !heads_valid(&heads) || covered > COUNTER_MOST || sealed_key.is_empty() {
            return Err(DocError::Malformed(WHAT));
        }
        Ok(Self { place, epoch, author, snapshot, prev, covered, blob, heads, sealed_key })
    }

    /// `H(manifest)`: what the next snapshot names as `prev`.
    pub fn hash(&self) -> Result<Hash> {
        Ok(crypto::sha256(&[&self.to_bytes()?]))
    }

    /// Signed by the device.
    pub fn sign(&self, device: &DeviceKeys) -> Result<Signature> {
        crypto::sign(device, labels::SNAPSHOT, &[&self.to_bytes()?])
    }

    /// What the device signs, for a signature made elsewhere (the storage extension): the label and the record.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::SNAPSHOT, header: self.to_bytes()?, body: Vec::new() })
    }

    /// Checks the device's signature.
    pub fn verify(&self, device: &DevicePublic, signature: &[u8]) -> Result<()> {
        crypto::verify(device, labels::SNAPSHOT, &[&self.to_bytes()?], signature)
    }
}

/// The blob's plaintext: the engine's state with its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotState {
    /// The engine.
    pub engine: EngineId,
    /// The engine's bytes.
    pub state: Vec<u8>,
}

impl SnapshotState {
    /// Its bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new().u8(crate::FORMAT).u8(KIND_STATE).u16(self.engine.number()).bytes(&self.state).finish()
    }

    /// Reads the blob's plaintext; the state is everything after the head.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "snapshot state");
        reader.format()?;
        if reader.u8()? != KIND_STATE {
            return Err(reader.malformed());
        }
        let engine = EngineId::from_number(reader.u16()?)?;
        Ok(Self { engine, state: reader.rest().to_vec() })
    }
}
