// SPDX-License-Identifier: Apache-2.0
//! A snapshot's blob as the app hands it to the storage client to upload (`put_doc_blob`) and gets it back
//! (`get_doc_blob`): the document's state sealed under k_s in libzeyt drive's blob format, blocks of 4 MiB, with the id
//! the app chose (the manifest names it; blocks and tags are tied to it). The container, agreed with the storage
//! (big-endian):
//!
//! ```text
//! 1 | blob_id (16) | count (u32) | [ len (u32) | ciphertext | sha256(ciphertext) (32) | tag_len (u16) | tag ]* | parts_len (u32) | parts
//! block i = ContentKey::seal_block(id, i, part);  tag = seal_tag(id, i, sha256(part));  parts = seal_parts(id, size, [sha256(part)])
//! ```

use zeyt_drive::{BLOCK_BYTES, ContentKey};

use super::{DocNetError, NetOut};

const FORMAT: u8 = 1;
/// The most blocks of a snapshot: the model's largest state (64 MiB, `zeyt_doc_model::MAX_STATE`) and its header fit in
/// 17 blocks of 4 MiB. A co-author's snapshot with a larger blob is refused before anything is opened.
const BLOCKS_MOST: usize = 17;
/// The most bytes of a container: the blocks, their AEAD, digests and tags, and the sealed parts.
const CONTAINER_MOST: usize = BLOCKS_MOST * (BLOCK_BYTES + 1024) + 64 * 1024;

/// The most bytes of a blob of a document (a snapshot or a picture) a screen reads into memory: check the file's size
/// against it before reading it for `docSnapshotUnpack` or `docImageUnpack`.
#[uniffi::export]
pub fn doc_blob_most() -> u64 {
    CONTAINER_MOST as u64
}

fn key(snapshot_key: &[u8]) -> NetOut<ContentKey> {
    ContentKey::from_bytes(snapshot_key).map_err(|_| DocNetError::invalid("snapshot key"))
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    zeyt_doc::sha256(&[bytes])
}

/// Seals a snapshot's state (`DocNewSnapshot.statePlain`) under its k_s into the container, with the blob id the
/// manifest names.
#[uniffi::export]
pub fn doc_snapshot_pack(blob_id: Vec<u8>, snapshot_key: Vec<u8>, state: Vec<u8>) -> NetOut<Vec<u8>> {
    let id: [u8; 16] = blob_id.as_slice().try_into().map_err(|_| DocNetError::invalid("blob id"))?;
    let key = key(&snapshot_key)?;
    if state.is_empty() || state.len().div_ceil(BLOCK_BYTES) > BLOCKS_MOST {
        return Err(DocNetError::invalid("snapshot size"));
    }
    let fail = |e: zeyt_drive::DriveError| DocNetError::invalid(format!("snapshot blob: {e}"));
    let parts: Vec<&[u8]> = state.chunks(BLOCK_BYTES).collect();
    let mut out = vec![FORMAT];
    out.extend_from_slice(&id);
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    let mut digests = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let block = key.seal_block(&id, i as u32, part).map_err(fail)?;
        let digest = sha(part);
        let tag = key.seal_tag(&id, i as u32, &digest).map_err(fail)?;
        out.extend_from_slice(&(block.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&block.ciphertext);
        out.extend_from_slice(&block.sha256);
        out.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        out.extend_from_slice(&tag);
        digests.push(digest);
    }
    let sealed = key.seal_parts(&id, state.len() as u64, &digests).map_err(fail)?;
    out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// A snapshot's blob opened: its id and the state.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocSnapshotBlob {
    pub blob_id: Vec<u8>,
    pub state: Vec<u8>,
}

/// Opens the container with k_s: every block's digest, tag and the sealed parts are checked; any other id, order, block
/// or size does not open. The state then goes to the model's `checkSnapshotState`.
#[uniffi::export]
pub fn doc_snapshot_unpack(container: Vec<u8>, snapshot_key: Vec<u8>) -> NetOut<DocSnapshotBlob> {
    let bad = || DocNetError::invalid("snapshot blob");
    if container.len() > CONTAINER_MOST {
        return Err(bad());
    }
    let key = key(&snapshot_key)?;
    let mut at = 0usize;
    let mut take = |n: usize| -> NetOut<&[u8]> {
        let end = at.checked_add(n).filter(|&e| e <= container.len()).ok_or_else(bad)?;
        let slice = &container[at..end];
        at = end;
        Ok(slice)
    };
    if take(1)? != [FORMAT] {
        return Err(bad());
    }
    let id: [u8; 16] = take(16)?.try_into().map_err(|_| bad())?;
    let count = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
    if count == 0 || count > BLOCKS_MOST {
        return Err(bad());
    }
    let mut state = Vec::new();
    let mut digests = Vec::with_capacity(count);
    for i in 0..count {
        let len = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
        let ciphertext = take(len)?.to_vec();
        let sha256: [u8; 32] = take(32)?.try_into().map_err(|_| bad())?;
        if sha(&ciphertext) != sha256 {
            return Err(bad());
        }
        let tag_len = u16::from_be_bytes(take(2)?.try_into().map_err(|_| bad())?) as usize;
        let tag = take(tag_len)?.to_vec();
        let part = key.open_part(&id, i as u32, &ciphertext).map_err(|_| bad())?;
        let digest = sha(&part);
        if key.open_tag(&id, i as u32, &tag).map_err(|_| bad())? != digest {
            return Err(bad());
        }
        digests.push(digest);
        state.extend_from_slice(&part);
    }
    let parts_len = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
    let sealed = take(parts_len)?.to_vec();
    if at != container.len() {
        return Err(bad());
    }
    let (size, listed) = key.open_parts(&id, &sealed).map_err(|_| bad())?;
    if size != state.len() as u64 || listed != digests {
        return Err(bad());
    }
    Ok(DocSnapshotBlob { blob_id: id.to_vec(), state })
}

// --- Pictures of a document ---------------------------------------------------

/// The largest picture a document takes, in bytes (the screen compresses a photo before).
pub const IMAGE_BYTES_MOST: usize = 20 * 1024 * 1024;
/// The most pixels a picture may have by its header (as an imported `.docx`'s).
pub const IMAGE_PIXELS_MOST: u64 = 50_000_000;
/// How a document's picture names its blob: `zb1:<blob id hex>.<key base64url>`.
const IMAGE_PREFIX: &str = "zb1:";

/// A picture sealed for the storage: the container for `putDocBlob`, its blob id for `getDocBlob`, and the reference
/// to put in the document (`insertImage`, or `setImageBlob` for an import's picture).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocPackedImage {
    pub container: Vec<u8>,
    pub blob_id: Vec<u8>,
    pub image: crate::model::DocImageRef,
}

/// The type of a picture by its first bytes, and its size by its header: JPEG, PNG or GIF (a photo in HEIC or WebP is
/// turned into JPEG by the screen first). Nothing else is a picture of a document.
fn picture(bytes: &[u8]) -> NetOut<(&'static str, u32, u32)> {
    let mime = if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        "image/png"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "image/gif"
    } else {
        return Err(DocNetError::invalid("picture type"));
    };
    if bytes.len() > IMAGE_BYTES_MOST {
        return Err(DocNetError::invalid("picture size"));
    }
    let (w, h) = zeyt_doc_model::docx::picture_size(bytes).ok_or_else(|| DocNetError::invalid("picture header"))?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > IMAGE_PIXELS_MOST {
        return Err(DocNetError::invalid("picture pixels"));
    }
    Ok((mime, w, h))
}

/// Seals a picture for the document under a key of its own (random, 32 bytes) in a new blob (random id): the key goes
/// into the reference inside the document, so it is under the document's epoch like the text, and the storage sees
/// only the container. A blob is never shared between documents or pictures. The type and size are checked first.
#[uniffi::export]
pub fn doc_image_pack(bytes: Vec<u8>, alt: String) -> NetOut<DocPackedImage> {
    use base64::Engine as _;
    let (mime, width, height) = picture(&bytes)?;
    let key = ContentKey::generate().map_err(|_| DocNetError::invalid("picture key"))?;
    // The blob's id from the system's random source too (a second key's bytes, hashed): 16 bytes nobody chose.
    let seed = ContentKey::generate().map_err(|_| DocNetError::invalid("picture id"))?;
    let mut blob_id = [0u8; 16];
    blob_id.copy_from_slice(&sha(seed.as_bytes())[..16]);
    let container = doc_snapshot_pack(blob_id.to_vec(), key.as_bytes().to_vec(), bytes)?;
    let hex: String = blob_id.iter().map(|b| format!("{b:02x}")).collect();
    let blob = format!("{IMAGE_PREFIX}{hex}.{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()));
    Ok(DocPackedImage {
        container,
        blob_id: blob_id.to_vec(),
        image: crate::model::DocImageRef { blob, mime: mime.into(), width, height, alt },
    })
}

/// The blob id of a document's picture, for `getDocBlob`; none for a reference that is not an uploaded picture (a
/// local one, an import's key not yet uploaded).
#[uniffi::export]
pub fn doc_image_blob_id(image: crate::model::DocImageRef) -> Option<Vec<u8>> {
    image_key(&image.blob).ok().map(|(id, _)| id.to_vec())
}

fn image_key(blob: &str) -> NetOut<([u8; 16], Vec<u8>)> {
    use base64::Engine as _;
    let bad = || DocNetError::invalid("picture reference");
    let rest = blob.strip_prefix(IMAGE_PREFIX).ok_or_else(bad)?;
    let (hex, key) = rest.split_once('.').ok_or_else(bad)?;
    if hex.len() != 32 {
        return Err(bad());
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key).map_err(|_| bad())?;
    if key.len() != 32 {
        return Err(bad());
    }
    Ok((id, key))
}

/// Opens a picture's blob (`getDocBlob`) with the key in its reference: the container must be that blob, and the bytes
/// must be the picture the reference says — type, size and pixels checked again before anything shows them.
#[uniffi::export]
pub fn doc_image_unpack(container: Vec<u8>, image: crate::model::DocImageRef) -> NetOut<Vec<u8>> {
    // A picture is ≤ 20 MiB: its container, a few blocks, is refused past that before it is opened.
    if container.len() > IMAGE_BYTES_MOST + IMAGE_BYTES_MOST.div_ceil(BLOCK_BYTES) * 1024 + 64 * 1024 {
        return Err(DocNetError::invalid("picture size"));
    }
    let (id, key) = image_key(&image.blob)?;
    let opened = doc_snapshot_unpack(container, key)?;
    if opened.blob_id != id {
        return Err(DocNetError::invalid("another picture's blob"));
    }
    let (mime, _, _) = picture(&opened.state)?;
    if mime != image.mime {
        return Err(DocNetError::invalid("picture type"));
    }
    Ok(opened.state)
}
