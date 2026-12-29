// SPDX-License-Identifier: Apache-2.0
//! Keys and encryption of Zeyt's storage, the same on every client. The layout follows
//! Proton Drive and Keybase:
//!
//! ```text
//! device keys ─┐ ┌→ child node key → …
//! code key ────┴→ person key (generation h) → root key ──┤
//!                                                         └→ file node key → content key → blocks (≤ 4 MiB)
//! ```
//!
//! - [`device`]: a device's own storage keys (Ed25519 to sign, X25519 to receive), certified by the account key.
//! - [`person`]: the person's key by generations, sealed for every full device and for the recovery code; a new
//!   generation carries the earlier ones.
//! - [`node`]: a folder's or file's key sealed under its parent's, its encrypted name and the keyed name hash the
//!   server keeps names unique by, and the device's signature over all of it.
//! - [`file`]: the content key, blocks, encrypted metadata and the signed manifest of block digests.
//! - [`link`]: a link for people without Zeyt: the share key sealed with a secret of the URL and, with a password, OPAQUE's
//!   export key.
//! - [`share`]: a shared folder's or file's key by generations, sealed for each member's person key; inside a share
//!   everything is sealed straight with it.
//!
//! Only standard primitives (AES-256-GCM, HKDF-SHA256, HMAC-SHA256, Ed25519, HPKE X25519, Argon2id, OPAQUE); what is ours is
//! the layout. Every label is distinct, so nothing sealed or signed for one purpose opens or verifies for another.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod device;
pub mod file;
pub mod link;
pub mod node;
pub mod person;
pub mod share;
mod wire;

#[cfg(test)]
mod tests;

use hpke::rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

/// A node's id as the server gives it: 16 bytes of a UUID.
pub const ID_BYTES: usize = 16;
/// A symmetric key: a node's, a file's content key, a person key's seed.
pub const KEY_BYTES: usize = 32;
/// The most content one block holds (Proton's block size).
pub const BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// What can go wrong; nothing here panics on bytes from the network.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DriveError {
    /// The bytes are not a structure of this format.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A signature does not match.
    #[error("bad signature")]
    BadSignature,
    /// Does not open with this key, or was changed.
    #[error("does not open: {0}")]
    Sealed(&'static str),
    /// A valid structure that is not the expected one.
    #[error("mismatch: {0}")]
    Mismatch(&'static str),
    /// Out of range.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The random source or a primitive failed.
    #[error("cryptography failed: {0}")]
    Failed(&'static str),
}

/// The crate's result.
pub type Result<T, E = DriveError> = std::result::Result<T, E>;

/// A 32-byte secret that is wiped when dropped.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; KEY_BYTES]>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    /// A new random key.
    pub fn generate() -> Result<Self> {
        Ok(Self(random()?))
    }

    /// From its 32 bytes, as the device's keychain keeps it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| DriveError::Invalid("key"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Its bytes, for the device's keychain only.
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// A key for one purpose: HKDF-SHA256 with the label as info.
    pub(crate) fn derive(&self, label: &[u8], context: &[u8]) -> Result<Key> {
        Ok(Key(hkdf(label, self.0.as_ref(), context)?))
    }
}

pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    use ring::rand::SecureRandom as _;
    let mut bytes = Zeroizing::new([0u8; N]);
    ring::rand::SystemRandom::new().fill(bytes.as_mut()).map_err(|_| DriveError::Failed("random"))?;
    Ok(bytes)
}

/// AES-256-GCM with a random nonce: `nonce (12) | ciphertext | tag (16)`.
pub(crate) fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let nonce = random::<12>()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| DriveError::Failed("aead key"))?);
    let mut body = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut *body)
        .map_err(|_| DriveError::Failed("aead seal"))?;
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens [`seal`]; another key or any changed byte is [`DriveError::Sealed`].
pub(crate) fn open(key: &Key, aad: &[u8], sealed: &[u8], what: &'static str) -> Result<Zeroizing<Vec<u8>>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(DriveError::Sealed(what));
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| DriveError::Sealed(what))?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| DriveError::Failed("aead key"))?);
    let mut buffer = Zeroizing::new(body.to_vec());
    let plain = key.open_in_place(nonce, Aad::from(aad), buffer.as_mut_slice()).map_err(|_| DriveError::Sealed(what))?.len();
    buffer.truncate(plain);
    Ok(buffer)
}

/// What a device keeps of the storage on its own disk — its cache of folder and file keys — sealed with a key that
/// never leaves the device (the keychain): AES-256-GCM under a key derived for `purpose`, which is also bound in.
pub fn seal_local(storage: &[u8; 32], purpose: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let key = Key(hkdf(b"zeyt-drive-local-v1", storage, purpose.as_bytes())?);
    seal(&key, purpose.as_bytes(), plain)
}

/// Opens [`seal_local`]; another key, purpose or any changed byte is [`DriveError::Sealed`].
pub fn open_local(storage: &[u8; 32], purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let key = Key(hkdf(b"zeyt-drive-local-v1", storage, purpose.as_bytes())?);
    open(&key, purpose.as_bytes(), sealed, "local state")
}

/// HKDF-SHA256 to 32 bytes; the label is the salt, so keys of different purposes never coincide.
pub(crate) fn hkdf(label: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use ring::hkdf::{HKDF_SHA256, Salt};
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [info];
    Salt::new(HKDF_SHA256, label)
        .extract(ikm)
        .expand(&info, HKDF_SHA256)
        .and_then(|okm| okm.fill(out.as_mut()))
        .map_err(|_| DriveError::Failed("hkdf"))?;
    Ok(out)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// What a signature covers: `label | 0x00 | body`, as in zeyt-keys.
pub(crate) fn signed(label: &str, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(label.len() + 1 + body.len());
    message.extend_from_slice(label.as_bytes());
    message.push(0);
    message.extend_from_slice(body);
    message
}

/// HPKE's ephemeral key from the system's source through ring.
pub(crate) struct SystemRng;

impl RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        use ring::rand::SecureRandom as _;
        // rand_core gives no way to fail here. The system's source does not fail on the platforms libzeyt ships to;
        // if it ever did, UniFFI turns the panic into an error of the call, as in zeyt-keys.
        #[allow(clippy::expect_used)]
        ring::rand::SystemRandom::new().fill(dest).expect("system random source");
    }
}

impl CryptoRng for SystemRng {}

pub use device::{DeviceKeys, DevicePublic, DeviceRecord, DeviceRemoval};
pub use file::{Block, ContentKey, FileSeal, Manifest, Metadata, Parts, ReuseKey};
pub use node::{Generations, NodeKey, NodeSeal, OpenedNode};
pub use person::{CodeKey, CodeLock, PersonGeneration, PersonKey};
pub use share::{ShareCut, ShareGeneration, ShareId, ShareKey};
