// SPDX-License-Identifier: Apache-2.0
//! Account and device keys of Zeyt's end-to-end encryption, the same on every client.
//!
//! - [`AccountSecret`] / [`AccountPublic`]: the account's Ed25519 key. It lives on the person's full devices and in the
//!   backup under the recovery code; the server never has it.
//! - [`DeviceCert`] and [`Revocation`]: what the account key says about a device. Only a device that holds a
//!   certificate becomes a member of an encrypted group; a revoked one is removed.
//! - [`link`]: a new device gets its certificate (and, if it is a full device, the account key) from an old one, by a
//!   QR code or by an 8-digit code (SPAKE2), through the server's relay without the server learning anything.
//! - [`recovery`]: the recovery code and the backup it opens.
//! - [`copy`]: the copy of the account's content keys, sealed to a key derived from its account key.
//! - [`archive`]: what the account keeps under its newer key to read its earlier groups with.
//! - [`SafetyNumber`]: the 60 digits and the QR two people compare.
//!
//! Every signed or sealed structure starts with a format byte and is read strictly: unknown values and trailing bytes
//! are errors. Signatures cover a label and the body (`label | 0x00 | body`), so a signature of one kind never passes
//! for another.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod account;
pub mod archive;
mod base32;
mod cert;
pub mod copy;
pub mod link;
pub mod recovery;
mod safety;
mod wire;
mod xwing;

pub use account::{AccountPublic, AccountSecret};
pub use cert::{AgentMode, DeviceCert, DeviceCertFields, DeviceKind, Revocation};
pub use safety::SafetyNumber;

use zeroize::Zeroizing;

/// The length of an account id in bytes, at most: `accounts` makes 32 base64url characters.
pub const ACCOUNT_ID_MOST: usize = 64;
/// A device's id: 16 random bytes it makes itself.
pub const DEVICE_ID_BYTES: usize = 16;
/// An Ed25519 public key.
pub const PUBLIC_KEY_BYTES: usize = 32;
/// An Ed25519 signature.
pub const SIGNATURE_BYTES: usize = 64;

/// What can go wrong; nothing here panics on bytes from the network.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The bytes are not a structure of this format: cut short, too long, an unknown version or value.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A signature does not match its key and content.
    #[error("bad signature")]
    BadSignature,
    /// A valid structure that is not the expected one: another account, device or key.
    #[error("mismatch: {0}")]
    Mismatch(&'static str),
    /// A code (recovery or linking) is wrong, or what it should open was changed.
    #[error("wrong code or changed data")]
    BadCode,
    /// A key or parameter is out of range.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The system's random source or a primitive failed.
    #[error("cryptography failed: {0}")]
    Failed(&'static str),
}

/// The crate's result.
pub type Result<T, E = KeyError> = std::result::Result<T, E>;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    use ring::rand::SecureRandom as _;
    let mut bytes = Zeroizing::new([0u8; N]);
    ring::rand::SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| KeyError::Failed("random"))?;
    Ok(bytes)
}

/// Equal in time that does not depend on where the slices differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// AES-256-GCM with a random nonce: `nonce (12) | ciphertext | tag (16)`.
fn seal_aead(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let nonce = random::<12>()?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| KeyError::Failed("aead key"))?,
    );
    let mut out = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(aad),
        &mut *out,
    )
    .map_err(|_| KeyError::Failed("aead seal"))?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&out);
    Ok(sealed)
}

/// Opens [`seal_aead`]; any change or another key is [`KeyError::BadCode`].
fn open_aead(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(KeyError::BadCode);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| KeyError::BadCode)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| KeyError::Failed("aead key"))?,
    );
    let mut buffer = Zeroizing::new(body.to_vec());
    let plain = key
        .open_in_place(nonce, Aad::from(aad), buffer.as_mut_slice())
        .map_err(|_| KeyError::BadCode)?
        .len();
    buffer.truncate(plain);
    Ok(buffer)
}

/// HKDF-SHA256 to a 32-byte key.
fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use ring::hkdf::{HKDF_SHA256, Salt};
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [info];
    Salt::new(HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&info, HKDF_SHA256)
        .and_then(|okm| okm.fill(out.as_mut()))
        .map_err(|_| KeyError::Failed("hkdf"))?;
    Ok(out)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}
