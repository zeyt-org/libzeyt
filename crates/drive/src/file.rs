// SPDX-License-Identifier: Apache-2.0
//! A file's content (Proton Drive's revision; a blob of the journal). Each version has its own content key; blocks of
//! at most 4 MiB are encrypted with keys derived from it and bound to their place, so the server can neither swap nor
//! reorder them. The file seal, signed by the author, gives the content key (sealed under the node key) and the
//! metadata; the blob's manifest lists the digests of the parts' content, sealed under the content key.
//!
//! ```text
//! block i = AES-GCM(HKDF(content key, "zeyt-drive-block-v1", blob | i), aad = blob | i) of the bytes
//! tag i = AES-GCM(HKDF(content key, "zeyt-drive-tag-v1"), aad = blob | i) of the part's digest
//! parts = AES-GCM(HKDF(content key, "zeyt-drive-parts-v1"), aad = blob) of 1 | size (8) | count (4) | digest*
//! file seal = content key under HKDF(node key, "zeyt-drive-content-v1"), aad = item | blob
//!           | metadata under HKDF(node key, "zeyt-drive-xattr-v1"), aad = item | blob
//!           | Ed25519 by the author over 1 | item | blob | sealed content key | sealed metadata
//! attribute = name hash: HMAC(HKDF(node key, "zeyt-drive-attr-name-v1"), name)
//!           | value: AES-GCM(HKDF(node key, "zeyt-drive-attr-v1"), aad = item | name hash) of name (short) | value
//! ```
//!
//! Blocks a file's versions share (BorgBackup's chunk ids under a keyed id): a version sent in
//! reuse mode names each block by its content under the node's reuse key, so the next version of the same file finds
//! the blocks it did not change and sends only the others. The parts list (format 2) says which generation of the node
//! key it was; another file, another volume or a new generation of the key gives other ids, and nothing is shared.
//!
//! ```text
//! reuse key = HKDF(node key of generation g, "zeyt-drive-reuse-v1")
//!             in a share: HKDF(share seal key of generation g, "zeyt-drive-reuse-v1", item)
//! block id = HMAC-SHA256(HKDF(reuse key, "zeyt-drive-reuse-id-v1"), SHA-256 of the block's bytes) (32 bytes)
//! block = AES-GCM(HKDF(reuse key, "zeyt-drive-reuse-block-v1", id), random nonce, aad = id) of the bytes
//! parts = AES-GCM(HKDF(content key, "zeyt-drive-parts-v1"), aad = blob)
//!             of 2 | g (4) | reuse key (32) | size (8) | count (4) | digest*
//! ```
//!
//! A block opens only under its id's key and only if its bytes give that id again. Each key is for one content: the nonce
//! is random, so the same block sealed twice (two devices at once) is safe too, and either copy reads. The parts list
//! carries the reuse key, so whoever reads the version — another volume it was moved to, a link — opens its blocks with
//! the content key alone; the server never sees it, and it has the ids already.

use crate::device::{DeviceKeys, DevicePublic};
use crate::wire::{Reader, Writer};
use crate::{BLOCK_BYTES, DriveError, ID_BYTES, Key, Result};

const FORMAT: u8 = 1;
const CONTENT_LABEL: &[u8] = b"zeyt-drive-content-v1";
const BLOCK_LABEL: &[u8] = b"zeyt-drive-block-v1";
const TAG_LABEL: &[u8] = b"zeyt-drive-tag-v1";
const PARTS_LABEL: &[u8] = b"zeyt-drive-parts-v1";
const XATTR_LABEL: &[u8] = b"zeyt-drive-xattr-v1";
const ATTR_NAME_LABEL: &[u8] = b"zeyt-drive-attr-name-v1";
const ATTR_LABEL: &[u8] = b"zeyt-drive-attr-v1";
const FILE_LABEL: &str = "zeyt-drive-file-v1";
const MANIFEST_LABEL: &str = "zeyt-drive-manifest-v1";
const PARTS_MOST: usize = 10_240;
const REUSE_FORMAT: u8 = 2;
const REUSE_LABEL: &[u8] = b"zeyt-drive-reuse-v1";
const REUSE_ID_LABEL: &[u8] = b"zeyt-drive-reuse-id-v1";
const REUSE_BLOCK_LABEL: &[u8] = b"zeyt-drive-reuse-block-v1";

type Id = [u8; ID_BYTES];

/// A version's content key.
#[derive(Debug, Clone)]
pub struct ContentKey(Key);

fn place(blob: &Id, index: u32) -> Vec<u8> {
    Writer::new().bytes(blob).u32(index).finish()
}

impl ContentKey {
    /// A new one, for a new version.
    pub fn generate() -> Result<Self> {
        Ok(Self(Key::generate()?))
    }

    /// From its bytes, as the device keeps it until the version is sent.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Key::from_bytes(bytes)?))
    }

    /// Its bytes, for the device's own store only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Encrypts part `index` of a blob.
    pub fn seal_block(&self, blob: &Id, index: u32, plain: &[u8]) -> Result<Block> {
        if plain.is_empty() || plain.len() > BLOCK_BYTES {
            return Err(DriveError::Invalid("block size"));
        }
        let aad = place(blob, index);
        let ciphertext = crate::seal(&self.0.derive(BLOCK_LABEL, &aad)?, &aad, plain)?;
        Ok(Block { sha256: crate::sha256(&[&ciphertext]), ciphertext })
    }

    /// Opens part `index` of a blob: a block of another blob or place does not open.
    pub fn open_part(&self, blob: &Id, index: u32, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let aad = place(blob, index);
        Ok(crate::open(&self.0.derive(BLOCK_LABEL, &aad)?, &aad, ciphertext, "block")?.to_vec())
    }

    /// Opens block `index` after checking it is the one a signed manifest names.
    pub fn open_block(&self, blob: &Id, index: u32, ciphertext: &[u8], manifest: &Manifest) -> Result<Vec<u8>> {
        let expected = manifest.blocks.get(index as usize).ok_or(DriveError::Mismatch("block index"))?;
        if crate::sha256(&[ciphertext]) != *expected {
            return Err(DriveError::Mismatch("block digest"));
        }
        self.open_part(blob, index, ciphertext)
    }

    /// The digest of a part's content, sealed for the server to keep beside the block.
    pub fn seal_tag(&self, blob: &Id, index: u32, digest: &[u8; 32]) -> Result<Vec<u8>> {
        crate::seal(&self.0.derive(TAG_LABEL, b"")?, &place(blob, index), digest)
    }

    /// Opens [`ContentKey::seal_tag`].
    pub fn open_tag(&self, blob: &Id, index: u32, sealed: &[u8]) -> Result<[u8; 32]> {
        let plain = crate::open(&self.0.derive(TAG_LABEL, b"")?, &place(blob, index), sealed, "tag")?;
        plain.as_slice().try_into().map_err(|_| DriveError::Malformed("tag"))
    }

    /// The blob's size and the digests of its parts' content, sealed.
    pub fn seal_parts(&self, blob: &Id, size: u64, parts: &[[u8; 32]]) -> Result<Vec<u8>> {
        if parts.len() > PARTS_MOST {
            return Err(DriveError::Invalid("parts"));
        }
        let mut writer = Writer::new();
        writer.u8(FORMAT).u64(size).u32(parts.len() as u32);
        for part in parts {
            writer.bytes(part);
        }
        crate::seal(&self.0.derive(PARTS_LABEL, b"")?, blob, &writer.finish())
    }

    /// Opens [`ContentKey::seal_parts`].
    pub fn open_parts(&self, blob: &Id, sealed: &[u8]) -> Result<(u64, Vec<[u8; 32]>)> {
        let plain = crate::open(&self.0.derive(PARTS_LABEL, b"")?, blob, sealed, "parts")?;
        let mut reader = Reader::new(&plain, "parts");
        if reader.u8()? != FORMAT {
            return Err(DriveError::Malformed("parts"));
        }
        let size = reader.u64()?;
        let count = reader.u32()? as usize;
        if count > PARTS_MOST {
            return Err(DriveError::Malformed("parts"));
        }
        let parts = (0..count).map(|_| reader.array::<32>()).collect::<Result<Vec<_>>>()?;
        reader.end()?;
        Ok((size, parts))
    }

    /// [`ContentKey::seal_parts`] of a version whose blocks are under `reuse`, the node's reuse key of `generation`.
    pub fn seal_reused_parts(&self, blob: &Id, generation: u32, reuse: &ReuseKey, size: u64, parts: &[[u8; 32]]) -> Result<Vec<u8>> {
        if parts.len() > PARTS_MOST || generation == 0 {
            return Err(DriveError::Invalid("parts"));
        }
        let mut writer = Writer::new();
        writer.u8(REUSE_FORMAT).u32(generation).bytes(reuse.0.as_bytes()).u64(size).u32(parts.len() as u32);
        for part in parts {
            writer.bytes(part);
        }
        crate::seal(&self.0.derive(PARTS_LABEL, b"")?, blob, &writer.finish())
    }

    /// Opens either format: the size, the parts' digests and, for a version in reuse mode, the generation of the node key
    /// its blocks are under.
    pub fn open_any_parts(&self, blob: &Id, sealed: &[u8]) -> Result<Parts> {
        let plain = crate::open(&self.0.derive(PARTS_LABEL, b"")?, blob, sealed, "parts")?;
        let mut reader = Reader::new(&plain, "parts");
        let reuse = match reader.u8()? {
            FORMAT => None,
            REUSE_FORMAT => match reader.u32()? {
                0 => return Err(DriveError::Malformed("parts")),
                generation => Some((generation, ReuseKey(Key::from_bytes(&reader.array::<32>()?)?))),
            },
            _ => return Err(DriveError::Malformed("parts")),
        };
        let size = reader.u64()?;
        let count = reader.u32()? as usize;
        if count > PARTS_MOST {
            return Err(DriveError::Malformed("parts"));
        }
        let parts = (0..count).map(|_| reader.array::<32>()).collect::<Result<Vec<_>>>()?;
        reader.end()?;
        Ok(Parts { size, parts, reuse })
    }
}

/// A version's parts list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    /// The file's size.
    pub size: u64,
    /// SHA-256 of each part's bytes.
    pub parts: Vec<[u8; 32]>,
    /// The generation of the node key and its reuse key, which the blocks are under; None: under the content key.
    pub reuse: Option<(u32, ReuseKey)>,
}

impl PartialEq for ReuseKey {
    fn eq(&self, other: &Self) -> bool {
        let a = self.0.as_bytes();
        let b = other.0.as_bytes();
        let diff = a
            .iter()
            .zip(b.iter())
            .fold(0u8, |acc, (&x, &y)| std::hint::black_box(acc | (x ^ y)));
        a.len() == b.len() && std::hint::black_box(diff) == 0
    }
}

impl Eq for ReuseKey {}

/// The key of a node's shared blocks, one per generation of the node key (see the module's description).
#[derive(Debug, Clone)]
pub struct ReuseKey(Key);

impl ReuseKey {
    /// The reuse key of a node key: each generation has its own.
    pub fn of(node: &Key) -> Result<Self> {
        Ok(Self(node.derive(REUSE_LABEL, b"")?))
    }

    /// The reuse key of a file in a share, whose node key is new at every place: from the share's seal key of a
    /// generation and the file's id, so it survives renames and moves within the share, and a new generation (a member
    /// removed) gives new ids.
    pub fn of_shared(seal: &Key, item: &Id) -> Result<Self> {
        Ok(Self(seal.derive(REUSE_LABEL, item)?))
    }

    /// The id of a block with this SHA-256 of its bytes: the same content of the same node and generation, the same id.
    pub fn block_id(&self, digest: &[u8; 32]) -> Result<[u8; 32]> {
        let key = self.0.derive(REUSE_ID_LABEL, b"")?;
        let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()), digest);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    /// The key of the block named `id`.
    pub(crate) fn block_key(&self, id: &[u8; 32]) -> Result<Key> {
        self.0.derive(REUSE_BLOCK_LABEL, id)
    }

    /// Encrypts a block under the key of its id; the id goes beside it, as its name.
    pub fn seal_block(&self, plain: &[u8]) -> Result<([u8; 32], Block)> {
        if plain.is_empty() || plain.len() > BLOCK_BYTES {
            return Err(DriveError::Invalid("block size"));
        }
        let id = self.block_id(&crate::sha256(&[plain]))?;
        let ciphertext = crate::seal(&self.block_key(&id)?, &id, plain)?;
        Ok((id, Block { sha256: crate::sha256(&[&ciphertext]), ciphertext }))
    }

    /// Opens the block named `id`: one of another id, node or generation does not open, and bytes that do not give the
    /// id again are refused.
    pub fn open_block(&self, id: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let plain = crate::open(&self.block_key(id)?, id, ciphertext, "block")?;
        if self.block_id(&crate::sha256(&[&plain]))? != *id {
            return Err(DriveError::Mismatch("block id"));
        }
        Ok(plain.to_vec())
    }
}

/// An encrypted block and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// What goes to the bucket.
    pub ciphertext: Vec<u8>,
    /// SHA-256 of the ciphertext: the server checks the upload with it.
    pub sha256: [u8; 32],
}

/// A version's metadata, encrypted for the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    /// Bytes of content.
    pub size: u64,
    /// Modified, Unix seconds.
    pub modified: u64,
    /// The digest the sync engine compares contents by.
    pub sha256: [u8; 32],
}

impl Metadata {
    fn to_bytes(self) -> Vec<u8> {
        Writer::new().u8(FORMAT).u64(self.size).u64(self.modified).bytes(&self.sha256).finish()
    }

    fn from_bytes(plain: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(plain, "metadata");
        if reader.u8()? != FORMAT {
            return Err(DriveError::Malformed("metadata"));
        }
        let metadata = Self { size: reader.u64()?, modified: reader.u64()?, sha256: reader.array()? };
        reader.end()?;
        Ok(metadata)
    }

    /// Encrypts it for a version.
    pub fn seal(&self, node: &Key, revision: &Id) -> Result<Vec<u8>> {
        crate::seal(&node.derive(XATTR_LABEL, b"")?, revision, &self.to_bytes())
    }

    /// Decrypts it.
    pub fn open(sealed: &[u8], node: &Key, revision: &Id) -> Result<Self> {
        Self::from_bytes(&crate::open(&node.derive(XATTR_LABEL, b"")?, revision, sealed, "metadata")?)
    }
}

/// What an operation that creates or edits a file says about its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSeal {
    /// The content key, sealed under the node key.
    pub content_key: Vec<u8>,
    /// The metadata, sealed under the node key.
    pub metadata: Vec<u8>,
    /// The author's signature.
    pub signature: [u8; 64],
}

impl FileSeal {
    fn body(item: &Id, blob: &Id, content_key: &[u8], metadata: &[u8]) -> Vec<u8> {
        Writer::new().u8(FORMAT).bytes(item).bytes(blob).long(content_key).long(metadata).finish()
    }

    /// Seals a version of the file `item` stored as `blob`.
    pub fn create(device: &DeviceKeys, node: &Key, item: &Id, blob: &Id, content: &ContentKey, metadata: &Metadata) -> Result<Self> {
        let aad = [item.as_slice(), blob].concat();
        let content_key = crate::seal(&node.derive(CONTENT_LABEL, b"")?, &aad, content.as_bytes())?;
        let metadata = crate::seal(&node.derive(XATTR_LABEL, b"")?, &aad, &metadata.to_bytes())?;
        let signature = device.sign(FILE_LABEL, &Self::body(item, blob, &content_key, &metadata));
        Ok(Self { content_key, metadata, signature })
    }

    /// Checks the author's signature and opens the content key and the metadata.
    pub fn open(&self, author: &DevicePublic, node: &Key, item: &Id, blob: &Id) -> Result<(ContentKey, Metadata)> {
        author.verify(FILE_LABEL, &Self::body(item, blob, &self.content_key, &self.metadata), &self.signature)?;
        let aad = [item.as_slice(), blob].concat();
        let key = crate::open(&node.derive(CONTENT_LABEL, b"")?, &aad, &self.content_key, "content key")?;
        let metadata = Metadata::from_bytes(&crate::open(&node.derive(XATTR_LABEL, b"")?, &aad, &self.metadata, "metadata")?)?;
        Ok((ContentKey::from_bytes(&key)?, metadata))
    }
}

/// The keyed hash of an attribute's name under its node: the server keeps one value per name without reading it.
pub fn attribute_hash(node: &Key, name: &str) -> Result<[u8; 32]> {
    let key = node.derive(ATTR_NAME_LABEL, b"")?;
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()), name.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// Seals an attribute (a Finder tag, a date) of the item: its name and value.
pub fn seal_attribute(node: &Key, item: &Id, name: &str, value: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    seal_attribute_in(node, node, item, name, value)
}

/// Opens an attribute and checks its name against the hash the server keeps it under.
pub fn open_attribute(node: &Key, item: &Id, hash: &[u8; 32], sealed: &[u8]) -> Result<(String, Vec<u8>)> {
    open_attribute_in(node, node, item, hash, sealed)
}

/// [`seal_attribute`] with the name hashed under another key: in a share the value is sealed with the generation's seal
/// key and the name hashed with the share's names key, so one name keeps one hash across generations.
pub fn seal_attribute_in(node: &Key, names: &Key, item: &Id, name: &str, value: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    if name.is_empty() || name.len() > 255 || value.is_empty() || value.len() > 65_000 {
        return Err(DriveError::Invalid("attribute"));
    }
    let hash = attribute_hash(names, name)?;
    let plain = Writer::new().short(name.as_bytes()).bytes(value).finish();
    let aad = [item.as_slice(), &hash].concat();
    Ok((hash, crate::seal(&node.derive(ATTR_LABEL, b"")?, &aad, &plain)?))
}

/// Opens [`seal_attribute_in`].
pub fn open_attribute_in(node: &Key, names: &Key, item: &Id, hash: &[u8; 32], sealed: &[u8]) -> Result<(String, Vec<u8>)> {
    let aad = [item.as_slice(), hash].concat();
    let plain = crate::open(&node.derive(ATTR_LABEL, b"")?, &aad, sealed, "attribute")?;
    let mut reader = Reader::new(&plain, "attribute");
    let name = String::from_utf8(reader.short()?.to_vec()).map_err(|_| DriveError::Malformed("attribute"))?;
    let value = reader.rest().to_vec();
    if attribute_hash(names, &name)? != *hash || value.is_empty() {
        return Err(DriveError::Mismatch("attribute"));
    }
    Ok((name, value))
}

/// For the fuzzer only: `plain` sealed as a parts list is, for the readers behind AES-GCM in
/// [`ContentKey::open_parts`] and [`ContentKey::open_any_parts`].
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parts(content: &ContentKey, blob: &Id, plain: &[u8]) -> Result<Vec<u8>> {
    crate::seal(&content.0.derive(PARTS_LABEL, b"")?, blob, plain)
}

/// For the fuzzer only: `plain` sealed as a version's metadata is, for the reader in [`Metadata::open`].
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_metadata(node: &Key, revision: &Id, plain: &[u8]) -> Result<Vec<u8>> {
    crate::seal(&node.derive(XATTR_LABEL, b"")?, revision, plain)
}

/// For the fuzzer only: `plain` sealed as an attribute kept under `hash` is, for the reader in [`open_attribute_in`].
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_attribute(node: &Key, item: &Id, hash: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    crate::seal(&node.derive(ATTR_LABEL, b"")?, &[item.as_slice(), hash].concat(), plain)
}

/// The block digests of a version in order, signed by its author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// SHA-256 of each block's ciphertext.
    pub blocks: Vec<[u8; 32]>,
}

impl Manifest {
    fn body(&self, revision: &Id, metadata: &[u8]) -> Result<Vec<u8>> {
        let count = u32::try_from(self.blocks.len()).map_err(|_| DriveError::Invalid("block count"))?;
        let mut writer = Writer::new();
        writer.u8(FORMAT).bytes(revision).bytes(&crate::sha256(&[metadata])).u32(count);
        for block in &self.blocks {
            writer.bytes(block);
        }
        Ok(writer.finish())
    }

    /// The author's signature.
    pub fn sign(&self, device: &DeviceKeys, revision: &Id, metadata: &[u8]) -> Result<[u8; 64]> {
        Ok(device.sign(MANIFEST_LABEL, &self.body(revision, metadata)?))
    }

    /// Checks the signature against the digests the server listed.
    pub fn verify(&self, author: &DevicePublic, revision: &Id, metadata: &[u8], signature: &[u8]) -> Result<()> {
        author.verify(MANIFEST_LABEL, &self.body(revision, metadata)?, signature)
    }
}
